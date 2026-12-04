//! `/databases/postgres`: PostgreSQL-Datenbanken, die **das Panel** anlegt.
//!
//! Die Schreibseite zur lesenden Karte auf `/databases`. Alles geht durch die
//! Namensgrenze im Daemon: Datenbank `site_<stamm>`, Rolle `s_<stamm>`, und die
//! Rolle kommt hier aus der Zeile in `pg_databases` — nie aus dem Formular.
//! Damit kann ein manipulierter Request höchstens die eigene Datenbank treffen.
//!
//! Anlegen, Passwort, Löschen sind zwei Schritte (Formular → Bestätigung →
//! POST), weil ein `DROP DATABASE` nicht rückgängig zu machen ist. Der Dump ist
//! eine eigene Route und wird eigens auditiert: „wer hat eine Kopie der Daten“
//! ist die Frage, die ein Audit-Log beantworten muss.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::{unix_now, PgDatabase};
use crate::http::{attachment, forbidden, html, internal_error, not_found, plain, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct CreateForm {
    pub csrf: String,
    /// The short name the operator typed; the daemon adds the prefixes.
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct DatabaseForm {
    pub csrf: String,
    /// The full database name (`site_<stem>`) from the table.
    pub database: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct DatabaseQuery {
    pub database: Option<String>,
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("created"), _) => Some(Flash {
            ok: true,
            text: "Datenbank und Rolle angelegt; das Passwort steht in der Tabelle.",
        }),
        (Some("rotated"), _) => Some(Flash {
            ok: true,
            text: "Neues Passwort gesetzt — die Anwendung muss es übernehmen.",
        }),
        (Some("dropped"), _) => Some(Flash {
            ok: true,
            text: "Datenbank und Rolle gelöscht.",
        }),
        (_, Some("database")) => Some(Flash {
            ok: false,
            text: "PostgreSQL hat die Anfrage abgelehnt — Details im Journal \
                   (`journalctl -u paneld`).",
        }),
        _ => None,
    }
}

/// The page, with the cluster state and the panel's own rows.
async fn render(
    state: &AppState,
    session: &state::Session,
    status: StatusCode,
    flash: Option<Flash<'_>>,
    error: Option<&str>,
) -> Response {
    let databases = match state.db.pg_databases().await {
        Ok(databases) => databases,
        Err(err) => return internal_error(&err),
    };
    // Both best effort: a missing `psql` is a state the page explains, not a
    // reason to lose the list of what the panel already created.
    let report = match state::call(state, &Request::PostgresStatus).await {
        Ok(IpcResponse::Postgres(report)) => Some(report),
        _ => None,
    };
    let activity = match state::call(state, &Request::PostgresActivity).await {
        Ok(IpcResponse::PostgresActivity(report)) => Some(report),
        _ => None,
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "PostgreSQL", Nav::Databases);
    html(
        status,
        view::postgres(
            &page,
            &csrf,
            report.as_ref(),
            &databases,
            activity.as_ref(),
            flash.as_ref(),
            error,
        ),
    )
}

/// One row of `pg_databases`, addressed by its full name.
async fn row(state: &SharedState, name: Option<&str>) -> Result<PgDatabase, Box<Response>> {
    let Some(name) = name else {
        return Err(Box::new(not_found()));
    };
    match state.db.pg_database(name).await {
        Ok(Some(row)) => Ok(row),
        Ok(None) => Err(Box::new(not_found())),
        Err(err) => Err(Box::new(internal_error(&err))),
    }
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

/// Create (or repair) the database, its role and the grants, then record it.
pub async fn create(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CreateForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let name = form.name.trim();
    if name.is_empty() {
        return render(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some("Bitte einen Namen für die Datenbank angeben."),
        )
        .await;
    }

    match state::call(
        &state,
        &Request::PostgresCreate {
            name: name.to_string(),
        },
    )
    .await
    {
        Ok(IpcResponse::PostgresCreated(report)) => {
            if let Err(err) = state
                .db
                .save_pg_database(&report.database, &report.role, &report.password, unix_now())
                .await
            {
                return internal_error(&err);
            }
            audit(
                &state,
                &session.user.username,
                "postgres_create",
                Some(&report.database),
                Some(&report.role),
                &ip,
            )
            .await;
            redirect("/databases/postgres?ok=created")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected PostgresCreate response");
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

/// A new password for the role that belongs to this row.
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
    let database = match row(&state, Some(&form.database)).await {
        Ok(row) => row,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::PostgresRotate {
            database: database.name.clone(),
            role: database.db_role.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::PostgresRotated(report)) => {
            if let Err(err) = state
                .db
                .save_pg_database(&report.database, &report.role, &report.password, unix_now())
                .await
            {
                return internal_error(&err);
            }
            audit(
                &state,
                &session.user.username,
                "postgres_rotate",
                Some(&report.database),
                Some(&report.role),
                &ip,
            )
            .await;
            redirect("/databases/postgres?ok=rotated")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected PostgresRotate response");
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
/// Tables and sizes of one panel database.
pub async fn detail(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<DatabaseQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let database = match row(&state, query.database.as_deref()).await {
        Ok(row) => row,
        Err(response) => return *response,
    };

    let (tables, error) = match state::call(
        &state,
        &Request::PostgresTables {
            database: database.name.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::PostgresTables(report)) => (Some(report), None),
        Ok(other) => {
            tracing::error!(?other, "unexpected PostgresTables response");
            (None, Some("unerwartete Antwort vom Daemon".to_string()))
        }
        Err(DaemonError::Remote(error)) => (None, Some(error.message)),
        Err(error) if error.is_unavailable() => {
            return super::daemon_down(&state, &session, &error)
        }
        Err(error) => (None, Some(error.message())),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "PostgreSQL", Nav::Databases);
    html(
        StatusCode::OK,
        view::postgres_detail(&page, &database, tables.as_ref(), error.as_deref()),
    )
}

/// Second step of a deletion: the drop itself is a POST.
pub async fn delete_confirm(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<DatabaseQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let database = match row(&state, query.database.as_deref()).await {
        Ok(row) => row,
        Err(response) => return *response,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Datenbank löschen", Nav::Databases);
    html(
        StatusCode::OK,
        view::postgres_delete(&page, &csrf, &database),
    )
}

/// Drop the database and its role, then forget the row.
///
/// The row is deleted only after the daemon confirmed: if the drop fails, the
/// panel keeps showing the database — the alternative would hide a database
/// that still exists.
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
    let database = match row(&state, Some(&form.database)).await {
        Ok(row) => row,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::PostgresDrop {
            database: database.name.clone(),
            role: database.db_role.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::PostgresDropped { database: dropped }) => {
            if let Err(err) = state.db.delete_pg_database(&dropped).await {
                tracing::warn!(error = %err, "cannot delete the pg_databases row");
            }
            audit(
                &state,
                &session.user.username,
                "postgres_drop",
                Some(&dropped),
                None,
                &ip,
            )
            .await;
            redirect("/databases/postgres?ok=dropped")
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected PostgresDrop response");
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

/// `pg_dump` of one panel database as a download.
pub async fn dump(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Query(query): Query<DatabaseQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let database = match row(&state, query.database.as_deref()).await {
        Ok(row) => row,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::PostgresDump {
            database: database.name.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::PostgresDump(report)) => {
            let ip = state::client_ip(&state, &headers, peer.as_ref()).addr;
            audit(
                &state,
                &session.user.username,
                "postgres_dump",
                Some(&report.database),
                None,
                &ip,
            )
            .await;
            attachment(
                report.script,
                "application/sql; charset=utf-8",
                &format!("{}.sql", report.database),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected PostgresDump response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => plain(
            StatusCode::UNPROCESSABLE_ENTITY,
            &format!("{}\n", error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
