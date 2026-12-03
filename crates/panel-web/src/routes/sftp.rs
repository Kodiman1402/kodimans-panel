//! SFTP accounts of one site: the browser side of `Request::Sftp*`.
//!
//! Adding an account takes a name and a **public** key. The daemon creates the
//! system user, the chroot directory, `authorized_keys` (root-owned) and the
//! `sshd` `Match` block. This layer only rejects empty fields — the rest is the
//! daemon's validation, whose message is shown unchanged.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::Site;
use crate::http::{html, internal_error, not_found, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav, SftpDraft};

#[derive(Debug, Deserialize)]
pub struct AddForm {
    pub csrf: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub key: String,
}

#[derive(Debug, Deserialize)]
pub struct KeyForm {
    pub csrf: String,
    pub name: String,
    #[serde(default)]
    pub key: String,
    /// Set when the form asks to remove that key; empty means "add".
    #[serde(default)]
    pub index: String,
}

#[derive(Debug, Deserialize)]
pub struct RemoveForm {
    pub csrf: String,
    pub name: String,
}

/// Feedback after a redirect; only fixed strings are rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("added"), _) => Some(Flash {
            ok: true,
            text: "Konto angelegt. Die Anmeldung ist sofort möglich (sshd wurde neu geladen).",
        }),
        (Some("key"), _) => Some(Flash {
            ok: true,
            text: "Schlüssel gespeichert.",
        }),
        (Some("key-removed"), _) => Some(Flash {
            ok: true,
            text: "Schlüssel entfernt.",
        }),
        (Some("removed"), _) => Some(Flash {
            ok: true,
            text: "Konto entfernt. Die Dateien im Verzeichnis bleiben liegen.",
        }),
        _ => None,
    }
}

struct Notice<'a> {
    flash: Option<Flash<'static>>,
    error: Option<&'a str>,
    status: StatusCode,
}

impl<'a> Notice<'a> {
    fn read(flash: Option<Flash<'static>>) -> Self {
        Notice {
            flash,
            error: None,
            status: StatusCode::OK,
        }
    }

    fn refused(error: &'a str) -> Self {
        Notice {
            flash: None,
            error: Some(error),
            status: StatusCode::UNPROCESSABLE_ENTITY,
        }
    }
}

/// Read the accounts and render the page.
async fn render(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    draft: SftpDraft,
    notice: Notice<'_>,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "SFTP", Nav::Sites);

    match state::call(
        state,
        &Request::SftpList {
            slug: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Sftp(report)) => html(
            notice.status,
            view::site_sftp(
                &page,
                site,
                &report,
                &draft,
                session.can_write(),
                notice.flash.as_ref(),
                notice.error,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SftpList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            notice.status,
            view::site_sftp_failed(&page, site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The SFTP page; every signed-in account may look.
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
        SftpDraft::default(),
        Notice::read(flash(&query)),
    )
    .await
}

/// Create an account. `admin` or `operator` only.
pub async fn add(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<AddForm>,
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

    let draft = SftpDraft {
        name: form.name.clone(),
        key: form.key.clone(),
    };
    if form.name.trim().is_empty() {
        return render(
            &state,
            &session,
            &site,
            draft,
            Notice::refused("Bitte einen Kontonamen angeben."),
        )
        .await;
    }
    if form.key.trim().is_empty() {
        return render(
            &state,
            &session,
            &site,
            SftpDraft {
                key: String::new(),
                ..draft
            },
            Notice::refused("Bitte einen öffentlichen Schlüssel einfügen."),
        )
        .await;
    }

    match state::call(
        &state,
        &Request::SftpAdd {
            slug: site.slug.clone(),
            name: form.name.trim().to_string(),
            key: form.key.trim().to_string(),
        },
    )
    .await
    {
        Ok(IpcResponse::Sftp(_)) => {
            audit(
                &state,
                &session.user.username,
                "sftp_add",
                Some(parsed.as_str()),
                Some(&format!("Konto `{}`", form.name.trim())),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{parsed}/sftp?ok=added"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SftpAdd response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                &site,
                draft,
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Add a key, or remove the one at `index`: the form's hidden field decides.
///
/// One handler for both because the page sends the account name either way and
/// both answers are the same report.
pub async fn key(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<KeyForm>,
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

    let index = form.index.trim().parse::<u32>().ok();
    let (request, action, ok) = match index {
        Some(index) => (
            Request::SftpKeyRemove {
                slug: site.slug.clone(),
                name: form.name.clone(),
                index,
            },
            "sftp_key_remove",
            "key-removed",
        ),
        None => (
            Request::SftpKeyAdd {
                slug: site.slug.clone(),
                name: form.name.clone(),
                key: form.key.trim().to_string(),
            },
            "sftp_key_add",
            "key",
        ),
    };
    let detail = match index {
        Some(index) => format!("Konto `{}`, Schlüssel {index}", form.name),
        None => format!("Konto `{}`", form.name),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Sftp(_)) => {
            audit(
                &state,
                &session.user.username,
                action,
                Some(parsed.as_str()),
                Some(&detail),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{parsed}/sftp?ok={ok}"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SftpKey response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                &site,
                SftpDraft {
                    name: String::new(),
                    key: form.key.clone(),
                },
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Delete an account. `admin` or `operator` only.
pub async fn remove(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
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

    match state::call(
        &state,
        &Request::SftpRemove {
            slug: site.slug.clone(),
            name: form.name.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::Sftp(_)) => {
            audit(
                &state,
                &session.user.username,
                "sftp_remove",
                Some(parsed.as_str()),
                Some(&format!("Konto `{}`", form.name)),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{parsed}/sftp?ok=removed"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SftpRemove response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                &site,
                SftpDraft::default(),
                Notice::refused(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
