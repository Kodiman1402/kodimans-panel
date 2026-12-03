//! PHP pool of one site: the browser side of `Request::PhpSettings` /
//! `PhpSave`.
//!
//! The pool file belongs to `php-fpm`, so `panel-web` never touches it: it sends
//! the five values and the daemon validates, writes and reloads. Only the
//! tunables have a field — `open_basedir`, `disable_functions` and the socket
//! are the isolation of the site and stay generated.
//!
//! A rejected save is rendered with the daemon's message **and** the submitted
//! values, so a typo does not cost the operator the whole form.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{PhpSettingsReport, Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::Site;
use crate::http::{html, internal_error, not_found, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav, PhpDraft};

#[derive(Debug, Deserialize)]
pub struct PhpForm {
    pub csrf: String,
    /// Installed version whose pool the page showed; empty means "the one with
    /// a pool", the same rule as the GET.
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub memory_mb: String,
    #[serde(default)]
    pub upload_mb: String,
    #[serde(default)]
    pub post_mb: String,
    #[serde(default)]
    pub max_execution_secs: String,
    #[serde(default)]
    pub max_children: String,
    /// An unchecked checkbox sends nothing at all.
    #[serde(default)]
    pub display_errors: Option<String>,
}

impl PhpForm {
    /// The values as the operator typed them, for the error page.
    fn draft(&self) -> PhpDraft {
        PhpDraft {
            memory_mb: self.memory_mb.clone(),
            upload_mb: self.upload_mb.clone(),
            post_mb: self.post_mb.clone(),
            max_execution_secs: self.max_execution_secs.clone(),
            max_children: self.max_children.clone(),
            display_errors: self.display_errors.is_some(),
        }
    }

    /// `None` when a field is not a number; the ranges are the daemon's job.
    fn settings(&self) -> Option<PhpSettingsReport> {
        Some(PhpSettingsReport {
            memory_mb: self.memory_mb.trim().parse().ok()?,
            upload_mb: self.upload_mb.trim().parse().ok()?,
            post_mb: self.post_mb.trim().parse().ok()?,
            max_execution_secs: self.max_execution_secs.trim().parse().ok()?,
            max_children: self.max_children.trim().parse().ok()?,
            display_errors: self.display_errors.is_some(),
        })
    }
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("saved"), _) => Some(Flash {
            ok: true,
            text: "Pool gespeichert. php-fpm liest die Datei beim nächsten Neuladen.",
        }),
        _ => None,
    }
}

/// What the page says above the form: either a flash, or a reason plus the
/// status that goes with it.
struct Notice<'a> {
    flash: Option<Flash<'static>>,
    error: Option<&'a str>,
    status: StatusCode,
}

impl<'a> Notice<'a> {
    /// A plain read: `200`, a flash if a redirect left one.
    fn read(flash: Option<Flash<'static>>) -> Self {
        Notice {
            flash,
            error: None,
            status: StatusCode::OK,
        }
    }

    /// A value the panel or the daemon refused: `422` with the reason.
    fn refused(error: &'a str) -> Self {
        Notice {
            flash: None,
            error: Some(error),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

/// Read the pool and render the page.
///
/// `draft` overrides the values from the pool, so a rejected save comes back
/// with what was typed; the status in [`Notice`] lets the caller answer `422`.
async fn render(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    version: &str,
    draft: Option<PhpDraft>,
    notice: Notice<'_>,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "PHP", Nav::Sites);
    let request = Request::PhpSettings {
        slug: site.slug.clone(),
        version: version.to_string(),
    };

    match state::call(state, &request).await {
        Ok(IpcResponse::Php(report)) => {
            let draft = draft.unwrap_or_else(|| PhpDraft::new(&report.settings));
            html(
                notice.status,
                view::site_php(
                    &page,
                    site,
                    &report,
                    &draft,
                    session.can_write(),
                    notice.flash.as_ref(),
                    notice.error,
                ),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected PhpSettings response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        // The error that matters is already in `error`; a second failure only
        // replaces the form with the reason.
        Err(DaemonError::Remote(error)) => html(
            notice.status,
            view::site_php_failed(&page, site, error.message.as_str()),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The pool page; every signed-in account may look.
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    render(
        &state,
        &session,
        &site,
        "",
        None,
        Notice::read(flash(&query)),
    )
    .await
}

/// Write the pool. `admin` or `operator` only.
pub async fn save(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<PhpForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(parsed) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(parsed.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    // Only "is a number" is checked here; the ranges belong to the daemon, which
    // the pool file has to survive.
    let Some(settings) = form.settings() else {
        return render(
            &state,
            &session,
            &site,
            &form.version,
            Some(form.draft()),
            Notice::refused("Bitte alle Felder als ganze Zahl angeben."),
        )
        .await;
    };

    let request = Request::PhpSave {
        slug: site.slug.clone(),
        version: form.version.clone(),
        settings,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Php(report)) => {
            let detail = format!(
                "memory {} MiB, upload {} MiB, post {} MiB, exec {} s, children {}{}",
                settings.memory_mb,
                settings.upload_mb,
                settings.post_mb,
                settings.max_execution_secs,
                settings.max_children,
                if report.reloaded { ", reloaded" } else { "" },
            );
            audit(
                &state,
                &session.user.username,
                "php_save",
                Some(parsed.as_str()),
                Some(&detail),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{parsed}/php?ok=saved"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected PhpSave response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // The daemon validated and refused: the page keeps the typed values
            // next to its message, so nothing has to be entered twice.
            render(
                &state,
                &session,
                &site,
                &form.version,
                Some(form.draft()),
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
