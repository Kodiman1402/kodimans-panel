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

use axum::extract::{ConnectInfo, Extension, Multipart, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{
    PostgresRestoreReport, PostgresTablesReport, Request, Response as IpcResponse,
    MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES,
};
use serde::Deserialize;

use crate::auth;
use crate::db::{unix_now, PgDatabase};
use crate::http::{attachment, forbidden, html, internal_error, not_found, plain, redirect};
use crate::routes::dbinfo::{stop, Stop};
use crate::routes::deploy::{self, Failure};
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
    /// Redirect feedback after a restore (`ok=restored`); never rendered as
    /// text, only mapped to a fixed message.
    pub ok: Option<String>,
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
                .save_pg_database(
                    &report.database,
                    &report.role,
                    &report.password,
                    None,
                    unix_now(),
                )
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
                .save_pg_database(
                    &report.database,
                    &report.role,
                    &report.password,
                    None,
                    unix_now(),
                )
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

    let (tables, error) = match tables_of(&state, &database).await {
        Ok(found) => found,
        Err(error) => return super::daemon_down(&state, &session, &error),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "PostgreSQL", Nav::Databases);
    html(
        StatusCode::OK,
        view::postgres_detail(
            &page,
            &csrf,
            &database,
            tables.as_ref(),
            restore_flash(&query).as_ref(),
            error.as_deref(),
        ),
    )
}

/// Tables and sizes, or the reason they could not be read.
///
/// Separate from [`detail`] because the restore path needs the same page after
/// a refused import: the operator should land on a complete page, not on one
/// that has forgotten what the database contains.
async fn tables_of(
    state: &AppState,
    database: &PgDatabase,
) -> std::result::Result<(Option<PostgresTablesReport>, Option<String>), DaemonError> {
    let request = Request::PostgresTables {
        database: database.name.clone(),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::PostgresTables(report)) => Ok((Some(report), None)),
        Ok(other) => {
            tracing::error!(?other, "unexpected PostgresTables response");
            Ok((None, Some("unerwartete Antwort vom Daemon".to_string())))
        }
        Err(DaemonError::Remote(error)) => Ok((None, Some(error.message))),
        Err(error) if error.is_unavailable() => Err(error),
        Err(error) => Ok((None, Some(error.message()))),
    }
}

/// Redirect feedback after a restore. Only a fixed string, never query input.
fn restore_flash(query: &DatabaseQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("restored") => Some(Flash {
            ok: true,
            text: "Dump eingespielt. Der Stand davor liegt als Sicherung im Dump-Verzeichnis; \
                   den Dateinamen nennen Audit-Log und Journal.",
        }),
        _ => None,
    }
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

/// `POST /databases/postgres/restore?database=<name>` — a dump becomes the
/// database's new state.
///
/// The body is streamed into the daemon's staging area with the site-free
/// upload protocol ([`deploy::begin_detached`], [`deploy::send_detached_chunk`],
/// abort through [`deploy::give_up`]): a dump is not a release of any site, so
/// it must not be staged as one. The CSRF token has to arrive before the file,
/// or not one byte of a foreign dump is forwarded.
pub async fn restore(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Query(query): Query<DatabaseQuery>,
    multipart: Multipart,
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

    match receive(&state, &session, &database, multipart).await {
        Ok(report) => {
            audit(
                &state,
                &session.user.username,
                "postgres_restore",
                Some(&report.database),
                Some(&format!(
                    "{} aus {} Bytes eingespielt, Sicherung {}",
                    report.database, report.bytes, report.backup
                )),
                &state::client_ip(&state, &headers, peer.as_ref()).addr,
            )
            .await;
            tracing::info!(
                database = report.database,
                backup = report.backup,
                bytes = report.bytes,
                "postgres database restored"
            );
            redirect(&format!(
                "/databases/postgres/detail?database={}&ok=restored",
                report.database
            ))
        }
        Err(Stop::Down(error)) => super::daemon_down(&state, &session, &error),
        Err(Stop::Text(message)) => {
            // Same chrome, same tables: a refused import should not look like a
            // different page, and the operator wants to see what is still there.
            let (tables, _) = match tables_of(&state, &database).await {
                Ok(found) => found,
                Err(error) => return super::daemon_down(&state, &session, &error),
            };
            let csrf = session.csrf(&state);
            let page = page_for(&state, &session, &csrf, "PostgreSQL", Nav::Databases);
            html(
                StatusCode::BAD_REQUEST,
                view::postgres_detail(
                    &page,
                    &csrf,
                    &database,
                    tables.as_ref(),
                    None,
                    Some(&message),
                ),
            )
        }
    }
}

/// Read the multipart body and drive the daemon through the site-free upload.
///
/// This is the same loop as `dbinfo::receive` with one difference that matters:
/// the staging file is opened with [`deploy::begin_detached`], so the daemon
/// knows the upload belongs to no site and `DatabaseRestore` would refuse it.
async fn receive(
    state: &AppState,
    session: &state::Session,
    database: &PgDatabase,
    mut multipart: Multipart,
) -> std::result::Result<PostgresRestoreReport, Stop> {
    let expected = session.csrf(state);
    let mut csrf_ok = false;
    let mut upload: Option<String> = None;
    let mut buffer: Vec<u8> = Vec::with_capacity(UPLOAD_CHUNK_BYTES);
    let mut received: u64 = 0;

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(err) => {
                let failure = Failure::Body(err.to_string());
                return Err(stop(
                    deploy::give_up(state, upload.as_deref(), failure).await,
                ));
            }
        };

        match field.name() {
            Some("csrf") => {
                let token = match field.text().await {
                    Ok(token) => token,
                    Err(err) => {
                        let failure = Failure::Body(err.to_string());
                        return Err(stop(
                            deploy::give_up(state, upload.as_deref(), failure).await,
                        ));
                    }
                };
                if !auth::const_eq(&expected, &token) {
                    let failure = Failure::Csrf;
                    return Err(stop(
                        deploy::give_up(state, upload.as_deref(), failure).await,
                    ));
                }
                csrf_ok = true;
            }
            Some("file") => {
                if !csrf_ok {
                    return Err(stop(Failure::Form(
                        "Das Formular ist unvollständig (CSRF-Token fehlt). Bitte neu laden.",
                    )));
                }
                if upload.is_some() {
                    let failure = Failure::Form("Bitte nur eine Datei pro Import übertragen.");
                    return Err(stop(
                        deploy::give_up(state, upload.as_deref(), failure).await,
                    ));
                }

                loop {
                    let chunk = match field.chunk().await {
                        Ok(Some(chunk)) => chunk,
                        Ok(None) => break,
                        Err(err) => {
                            let failure = Failure::Body(err.to_string());
                            return Err(stop(
                                deploy::give_up(state, upload.as_deref(), failure).await,
                            ));
                        }
                    };

                    // The staging file starts with the first byte, so an empty
                    // file input never touches the daemon at all.
                    if upload.is_none() {
                        upload = Some(deploy::begin_detached(state).await.map_err(stop)?);
                    }

                    received = received.saturating_add(chunk.len() as u64);
                    if received > MAX_UPLOAD_BYTES {
                        let failure = Failure::Form(
                            "Die Datei ist größer als 64 MiB. Bitte auf dem Server mit `psql` \
                             einspielen.",
                        );
                        return Err(stop(
                            deploy::give_up(state, upload.as_deref(), failure).await,
                        ));
                    }

                    buffer.extend_from_slice(&chunk);
                    while buffer.len() >= UPLOAD_CHUNK_BYTES {
                        let tail = buffer.split_off(UPLOAD_CHUNK_BYTES);
                        let full = std::mem::replace(&mut buffer, tail);
                        let Some(id) = upload.as_deref() else {
                            unreachable!("an upload id exists once the first byte arrived");
                        };
                        if let Err(failure) = deploy::send_detached_chunk(state, id, &full).await {
                            return Err(stop(
                                deploy::give_up(state, upload.as_deref(), failure).await,
                            ));
                        }
                    }
                }
            }
            // Unknown fields are drained by the extractor; nothing to do.
            _ => {}
        }
    }

    let Some(id) = upload else {
        return Err(Stop::Text(
            "Es wurde keine Datei übertragen. Erwartet wird ein `.sql`-Dump aus `pg_dump`.".into(),
        ));
    };

    if !buffer.is_empty() {
        if let Err(failure) = deploy::send_detached_chunk(state, &id, &buffer).await {
            return Err(stop(deploy::give_up(state, Some(&id), failure).await));
        }
    }

    let request = Request::PostgresRestore {
        database: database.name.clone(),
        upload: id.clone(),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::PostgresRestored(report)) => Ok(report),
        Ok(other) => {
            let failure = Failure::Unexpected(format!(
                "unerwartete Antwort auf PostgresRestore: {other:?}"
            ));
            Err(stop(deploy::give_up(state, Some(&id), failure).await))
        }
        Err(error) => Err(stop(Failure::Daemon(error))),
    }
}
