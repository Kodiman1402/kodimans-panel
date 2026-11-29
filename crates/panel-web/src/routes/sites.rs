//! Site CRUD: the browser side of `Request::SiteApply` / `Request::SiteRemove`.
//!
//! Every mutation is a POST with a session-bound CSRF token. The daemon is the
//! only component that touches nginx; this module records the outcome in the
//! panel database so that the list can show failures the daemon reported.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::{SiteKind, SiteSpec, Slug};
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::{unix_now, NewSite};
use crate::http::{forbidden, html, internal_error, not_found, redirect};
use crate::routes::{guard_write, page_for};
use crate::siteform::SiteDraft;
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash};

#[derive(Debug, Default, Deserialize)]
pub struct FlashQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SiteForm {
    pub csrf: String,
    pub name: String,
    pub primary_domain: String,
    #[serde(default)]
    pub aliases: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub preset: String,
    #[serde(default)]
    pub tls: String,
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnly {
    pub csrf: String,
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("created"), _) => Some(Flash {
            ok: true,
            text: "Site angelegt und der nginx-Vhost ist aktiv.",
        }),
        (Some("deleted"), _) => Some(Flash {
            ok: true,
            text: "Site entfernt und der nginx-Vhost gelöscht.",
        }),
        (_, Some("remove")) => Some(Flash {
            ok: false,
            text:
                "Der Daemon konnte die Site nicht entfernen. Der letzte Fehler steht in der Liste.",
        }),
        _ => None,
    }
}

async fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    detail: Option<&str>,
    ip: &str,
) {
    if let Err(err) = state
        .db
        .audit(actor, action, Some(target), detail, Some(ip))
        .await
    {
        tracing::warn!(error = %err, action = action, "cannot write audit entry");
    }
}

fn form_error(
    state: &AppState,
    session: &state::Session,
    draft: &SiteDraft,
    message: &str,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Neue Site");
    html(
        StatusCode::UNPROCESSABLE_ENTITY,
        view::site_form(&page, &csrf, draft, Some(message)),
    )
}

pub async fn list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let sites = match state.db.list_sites().await {
        Ok(sites) => sites,
        Err(err) => return internal_error(&err),
    };
    // The daemon's view is optional: a stopped daemon must not break the page.
    let active = state::diagnose(&state)
        .await
        .ok()
        .map(|report| report.sites);

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Sites");
    html(
        StatusCode::OK,
        view::sites(
            &page,
            &sites,
            active.as_deref(),
            session.can_write(),
            flash(&query).as_ref(),
        ),
    )
}

pub async fn new_form(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Neue Site");
    html(
        StatusCode::OK,
        view::site_form(&page, &csrf, &SiteDraft::default(), None),
    )
}

/// Row values for the database; pointers borrow from the caller's values.
fn new_site<'a>(
    draft: &'a SiteDraft,
    spec: &'a SiteSpec,
    domains: &'a [String],
    docroot: &'a str,
    upstream: &'a Option<String>,
    status: &'a str,
    last_error: Option<&'a str>,
) -> NewSite<'a> {
    NewSite {
        slug: spec.slug.as_str(),
        name: draft.name.trim(),
        kind: spec.kind.as_str(),
        upstream: upstream.as_deref(),
        preset: spec.preset.as_str(),
        tls: spec.tls.as_str(),
        status,
        docroot,
        last_error,
        domains,
    }
}

pub async fn create(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SiteForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let draft = SiteDraft {
        name: form.name,
        primary_domain: form.primary_domain,
        aliases: form.aliases,
        kind: form.kind,
        upstream: form.upstream,
        preset: form.preset,
        tls: form.tls,
    };

    let spec = match draft.to_spec() {
        Ok(spec) => spec,
        Err(message) => return form_error(&state, &session, &draft, &message),
    };

    let domains: Vec<String> = spec
        .all_domains()
        .map(|domain| domain.as_str().to_string())
        .collect();

    // A domain belongs to exactly one site; catch the conflict before the
    // daemon writes anything. The site's own row (e.g. left over from a
    // rejected attempt) must not count as a conflict.
    let existing_id = match state.db.site_by_slug(spec.slug.as_str()).await {
        Ok(site) => site.map(|site| site.id),
        Err(err) => return internal_error(&err),
    };
    match state.db.domains_taken(&domains, existing_id).await {
        Ok(taken) if !taken.is_empty() => {
            let message = format!(
                "Bereits einer anderen Site zugeordnet: {}. Bitte dort zuerst entfernen.",
                taken.join(", ")
            );
            return form_error(&state, &session, &draft, &message);
        }
        Ok(_) => {}
        Err(err) => return internal_error(&err),
    }

    let docroot = state.layout.docroot(&spec.slug).display().to_string();
    let upstream = match &spec.kind {
        SiteKind::ReverseProxy { upstream } => Some(upstream.to_string()),
        SiteKind::Static => None,
    };

    match state::call(&state, &Request::SiteApply { spec: spec.clone() }).await {
        Ok(IpcResponse::SiteApplied(report)) => {
            let record = new_site(&draft, &spec, &domains, &docroot, &upstream, "active", None);
            if let Err(err) = state.db.save_site(&record, unix_now()).await {
                return internal_error(&err);
            }
            audit(
                &state,
                &session.user.username,
                "site_apply",
                spec.slug.as_str(),
                Some(&format!("domains: {}", domains.join(", "))),
                &ip,
            )
            .await;
            tracing::info!(
                slug = spec.slug.as_str(),
                reloaded = report.reloaded,
                "site applied"
            );
            redirect("/sites?ok=created")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteApply response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            let detail = format!("{}: {}", error.code, error.message);
            let record = new_site(
                &draft,
                &spec,
                &domains,
                &docroot,
                &upstream,
                "error",
                Some(&detail),
            );
            if let Err(err) = state.db.save_site(&record, unix_now()).await {
                tracing::error!(error = %err, "cannot store the failed site");
            }
            audit(
                &state,
                &session.user.username,
                "site_apply_failed",
                spec.slug.as_str(),
                Some(&detail),
                &ip,
            )
            .await;
            form_error(
                &state,
                &session,
                &draft,
                &format!("Der Daemon hat den Vhost abgelehnt: {detail}"),
            )
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

pub async fn delete_confirm(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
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

    if !session.can_write() {
        return forbidden();
    }

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Site löschen");
    html(StatusCode::OK, view::site_delete(&page, &site, &csrf))
}

pub async fn destroy(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnly>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let request = Request::SiteRemove {
        slug: slug.as_str().to_string(),
    };

    match state::call(&state, &request).await {
        Ok(_) => {
            match state.db.delete_site(slug.as_str()).await {
                Ok(true) => {}
                Ok(false) => tracing::warn!(
                    slug = slug.as_str(),
                    "daemon removed a site the panel did not know"
                ),
                Err(err) => return internal_error(&err),
            }
            audit(
                &state,
                &session.user.username,
                "site_remove",
                slug.as_str(),
                None,
                &ip,
            )
            .await;
            redirect("/sites?ok=deleted")
        }
        Err(DaemonError::Remote(error)) => {
            let detail = format!("{}: {}", error.code, error.message);
            if let Err(err) = state
                .db
                .set_site_status(slug.as_str(), "error", Some(&detail), unix_now())
                .await
            {
                tracing::warn!(error = %err, "cannot store the remove error");
            }
            audit(
                &state,
                &session.user.username,
                "site_remove_failed",
                slug.as_str(),
                Some(&detail),
                &ip,
            )
            .await;
            redirect("/sites?err=remove")
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
