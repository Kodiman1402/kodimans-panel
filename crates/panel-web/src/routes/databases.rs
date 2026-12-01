//! MariaDB databases per site: the browser side of `Database*`.
//!
//! The daemon derives the database and account names from the slug and
//! generates the password; this module stores what came back, shows it and asks
//! for confirmation before a `DROP DATABASE`. Reading the page shows
//! credentials, so it is limited to roles that may write.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::{unix_now, Site};
use crate::http::{forbidden, html, internal_error, not_found, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct DatabaseForm {
    pub csrf: String,
    pub site: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeleteQuery {
    pub site: Option<String>,
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("created"), _) => Some(Flash {
            ok: true,
            text: "Datenbank und Benutzer angelegt; das Passwort steht in der Tabelle.",
        }),
        (Some("rotated"), _) => Some(Flash {
            ok: true,
            text: "Neues Passwort gesetzt — die Anwendung muss es übernehmen.",
        }),
        (Some("dropped"), _) => Some(Flash {
            ok: true,
            text: "Datenbank und Benutzer gelöscht.",
        }),
        (_, Some("database")) => Some(Flash {
            ok: false,
            text: "MariaDB hat die Anfrage abgelehnt — Details im Journal \
                   (`journalctl -u paneld`).",
        }),
        _ => None,
    }
}

/// The credentials hang on a site row; the daemon only knows the directory.
/// Resolving the row *before* the daemon call keeps a stale `/var/www/<slug>`
/// (a directory without a row) from leaving a database behind that no page
/// could store or ever drop — the mirror image of the daemon's own check.
const NO_SITE_ROW: &str = "Diese Site fehlt in der Datenbank des Panels, ihr \
     Verzeichnis existiert. Ohne die Zeile lässt sich kein Passwort speichern — \
     es wurde nichts geändert.";

async fn site_row(
    state: &AppState,
    session: &state::Session,
    slug: &Slug,
) -> Result<Site, Box<Response>> {
    match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => Ok(site),
        Ok(None) => Err(Box::new(
            render(
                state,
                session,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                Some(NO_SITE_ROW),
            )
            .await,
        )),
        Err(err) => Err(Box::new(internal_error(&err))),
    }
}

async fn render(
    state: &AppState,
    session: &state::Session,
    status: StatusCode,
    flash: Option<Flash<'_>>,
    error: Option<&str>,
) -> Response {
    let databases = match state.db.site_databases().await {
        Ok(databases) => databases,
        Err(err) => return internal_error(&err),
    };
    let sites = match state.db.list_sites().await {
        Ok(sites) => sites,
        Err(err) => return internal_error(&err),
    };
    // Best effort: without an answer the page explains that the client is
    // missing instead of pretending the button works.
    let report = match state::call(state, &Request::DatabaseStatus).await {
        Ok(IpcResponse::Database(report)) => Some(report),
        _ => None,
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Datenbanken", Nav::Databases);
    html(
        status,
        view::databases(
            &page,
            &csrf,
            report.as_ref(),
            &databases,
            &sites,
            flash.as_ref(),
            error,
        ),
    )
}

pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    render(&state, &session, StatusCode::OK, flash(&query), None).await
}

/// Create (or repair) the database of one site and store the credentials.
pub async fn create(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<DatabaseForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&form.site) else {
        return render(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some("Unbekannte Site."),
        )
        .await;
    };
    let site = match site_row(&state, &session, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DatabaseCreate {
            site: slug.as_str().to_string(),
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseCreated(report)) => {
            if let Err(err) = save(&state, &site, &report).await {
                return internal_error(&err);
            }
            audit(
                &state,
                &session.user.username,
                "database_create",
                Some(slug.as_str()),
                Some(&report.name),
                &ip,
            )
            .await;
            redirect("/databases?ok=created")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DatabaseCreate response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                Some(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Store what the daemon answered; the row was resolved before the call.
async fn save(
    state: &AppState,
    site: &Site,
    report: &panel_ipc::DatabaseAccessReport,
) -> anyhow::Result<()> {
    state
        .db
        .save_site_database(
            site.id,
            &report.name,
            &report.user,
            &report.password,
            unix_now(),
        )
        .await
}

/// A new password for the site's database account.
pub async fn rotate(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<DatabaseForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&form.site) else {
        return render(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some("Unbekannte Site."),
        )
        .await;
    };
    let site = match site_row(&state, &session, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DatabaseRotate {
            site: slug.as_str().to_string(),
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseRotated(report)) => {
            if let Err(err) = save(&state, &site, &report).await {
                return internal_error(&err);
            }
            audit(
                &state,
                &session.user.username,
                "database_rotate",
                Some(slug.as_str()),
                Some(&report.user),
                &ip,
            )
            .await;
            redirect("/databases?ok=rotated")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DatabaseRotate response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                Some(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Second step of a deletion: the drop itself is a POST.
pub async fn delete_confirm(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<DeleteQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let Some(slug) = query
        .site
        .as_deref()
        .and_then(|site| Slug::parse(site).ok())
    else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    let database = match state.db.site_databases().await {
        Ok(databases) => databases
            .into_iter()
            .find(|database| database.site_id == site.id),
        Err(err) => return internal_error(&err),
    };
    let Some(database) = database else {
        return redirect("/databases");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Datenbank löschen", Nav::Databases);
    html(
        StatusCode::OK,
        view::database_delete(&page, &csrf, &site, &database),
    )
}

/// Drop the database and the account, then forget them.
pub async fn drop(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<DatabaseForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&form.site) else {
        return render(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some("Unbekannte Site."),
        )
        .await;
    };
    let site = match site_row(&state, &session, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DatabaseDrop {
            site: slug.as_str().to_string(),
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseDropped { .. }) => {
            if let Err(err) = state.db.delete_site_database(site.id).await {
                tracing::warn!(error = %err, "cannot delete the database row");
            }
            audit(
                &state,
                &session.user.username,
                "database_drop",
                Some(slug.as_str()),
                None,
                &ip,
            )
            .await;
            redirect("/databases?ok=dropped")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DatabaseDrop response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            render(
                &state,
                &session,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                Some(&error.message),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
