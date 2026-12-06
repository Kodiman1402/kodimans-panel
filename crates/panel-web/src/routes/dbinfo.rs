//! `/databases/{slug}`: tables, sizes and the server's connections.
//!
//! Read-only for writers (the page is reachable where the credentials are
//! visible, and those are already writer-only). The dump is a second route
//! because it is a download, not a page, and because it is audited on its own:
//! "who took a copy of the data" is the question an audit log has to answer.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{
    DatabaseGrantsReport, DatabaseProcessReport, DatabaseRestoreReport, Request,
    Response as IpcResponse, MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES,
};
use serde::Deserialize;

use crate::auth;
use crate::db::Site;
use crate::http::{attachment, forbidden, html, internal_error, not_found, redirect};
use crate::routes::deploy::{self, Failure};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

/// Find the site and its `site_databases` row.
async fn resolve(
    state: &SharedState,
    slug: &str,
) -> Result<(Site, crate::db::SiteDatabase), Box<Response>> {
    let Ok(parsed) = Slug::parse(slug) else {
        return Err(Box::new(not_found()));
    };
    let site = match state.db.site_by_slug(parsed.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return Err(Box::new(not_found())),
        Err(err) => return Err(Box::new(internal_error(&err))),
    };
    let databases = match state.db.site_databases().await {
        Ok(rows) => rows,
        Err(err) => return Err(Box::new(internal_error(&err))),
    };
    match databases.into_iter().find(|row| row.site_slug == site.slug) {
        Some(row) => Ok((site, row)),
        None => Err(Box::new(not_found())),
    }
}

pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    let tables = match state::call(
        &state,
        &Request::DatabaseTables {
            site: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseTables(report)) => Some(report),
        Ok(other) => {
            tracing::warn!(?other, "unexpected DatabaseTables response");
            None
        }
        Err(error) => {
            return render_error(&state, &session, &site, &row, &error).await;
        }
    };

    // A blocked site query is often blocked by a connection of another
    // database, so the list is the server's, not the site's.
    let processes = match state::call(&state, &Request::DatabaseProcesses).await {
        Ok(IpcResponse::DatabaseProcesses(report)) => Some(report),
        Ok(other) => {
            tracing::warn!(?other, "unexpected DatabaseProcesses response");
            None
        }
        Err(error) => {
            tracing::warn!(error = %error.message(), "cannot list the database connections");
            None
        }
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Datenbank", Nav::Databases);
    html(
        StatusCode::OK,
        view::database_detail(
            &page,
            &site,
            &row,
            tables.as_ref(),
            processes.as_ref(),
            None,
        ),
    )
}

async fn render_error(
    state: &SharedState,
    session: &state::Session,
    site: &Site,
    row: &crate::db::SiteDatabase,
    error: &DaemonError,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Datenbank", Nav::Databases);
    html(
        StatusCode::BAD_GATEWAY,
        view::database_detail(&page, site, row, None, None, Some(&error.message())),
    )
}

/// Form of the SQL console.
#[derive(Debug, Deserialize)]
pub struct SqlForm {
    pub csrf: String,
    /// One reading statement; the daemon checks it again.
    #[serde(default)]
    pub sql: String,
}

/// How much of a statement the audit log keeps.
///
/// The log answers "who asked what", but a `SELECT` can name a column such as
/// `password`; 200 characters are enough to recognise the query without copying
/// a whole statement into a table that is exported to CSV.
const AUDIT_SQL_LEN: usize = 200;

fn audit_sql(statement: &str) -> String {
    let flat = statement.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.len() <= AUDIT_SQL_LEN {
        return flat;
    }
    let mut end = AUDIT_SQL_LEN;
    while !flat.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &flat[..end])
}

/// `GET /databases/{slug}/sql` — the empty console.
pub async fn sql_page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "SQL-Konsole", Nav::Databases);
    html(
        StatusCode::OK,
        view::database_sql(&page, &site, &row, "", None, None),
    )
}

/// `POST /databases/{slug}/sql` — run one read-only statement and show its rows.
///
/// A refusal answers `200` with the message on the page: the guard's text tells
/// the operator what to change, and a `4xx` would only replace it with a generic
/// error page. Only a broken daemon becomes an error status.
pub async fn sql_run(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SqlForm>,
) -> Response {
    let guard = match super::guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => guard,
        Err(response) => return *response,
    };
    let session = guard.session;

    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    let statement = form.sql.clone();
    let report = match state::call(
        &state,
        &Request::DatabaseQuery {
            site: site.slug.clone(),
            sql: form.sql,
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseQuery(report)) => report,
        Ok(other) => {
            tracing::error!(?other, "unexpected DatabaseQuery response");
            return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
        }
        Err(DaemonError::Remote(error)) => {
            let csrf = session.csrf(&state);
            let page = page_for(&state, &session, &csrf, "SQL-Konsole", Nav::Databases);
            return html(
                StatusCode::OK,
                view::database_sql(&page, &site, &row, &statement, None, Some(&error.message)),
            );
        }
        Err(error) if error.is_unavailable() => {
            return super::daemon_down(&state, &session, &error)
        }
        Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
    };

    audit(
        &state,
        &session.user.username,
        "database_query",
        Some(&site.slug),
        Some(&format!(
            "{} · {} Zeilen · {} ms · {}",
            audit_sql(&report.sql),
            report.rows.len(),
            report.milliseconds,
            report.database
        )),
        &guard.ip,
    )
    .await;

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "SQL-Konsole", Nav::Databases);
    html(
        StatusCode::OK,
        view::database_sql(&page, &site, &row, &statement, Some(&report), None),
    )
}

/// `mysqldump` of the site's database as a download; audited.
pub async fn dump(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DatabaseDump {
            site: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseDump(report)) => {
            let bytes = report.script.len();
            audit(
                &state,
                &session.user.username,
                "database_dump",
                Some(&site.slug),
                Some(&format!("{} Datenbank, {bytes} Bytes", report.database)),
                &state::client_ip(&state, &headers, peer.as_ref()).addr,
            )
            .await;
            let filename = format!("{}.sql", row.name);
            attachment(report.script, "application/sql; charset=utf-8", &filename)
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DatabaseDump response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::BAD_GATEWAY,
            view::database_detail(
                &page_for(
                    &state,
                    &session,
                    &session.csrf(&state),
                    "Datenbank",
                    Nav::Databases,
                ),
                &site,
                &row,
                None,
                None,
                Some(&error.message),
            ),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Why a restore attempt stopped.
pub(crate) enum Stop {
    /// Something the operator can act on; the upload is already discarded.
    Text(String),
    /// `panel-web` cannot reach `paneld`; the page becomes the daemon page.
    Down(DaemonError),
}

/// Translate the upload layer's verdict into the two cases a page cares about.
pub(crate) fn stop(failure: Failure) -> Stop {
    match failure {
        Failure::Daemon(error) if error.is_unavailable() => Stop::Down(error),
        Failure::Daemon(error) => Stop::Text(error.message()),
        Failure::Csrf => Stop::Text(
            "Das CSRF-Token stimmt nicht. Bitte die Seite neu laden und erneut versuchen.".into(),
        ),
        Failure::Role => Stop::Text("Dieses Konto darf nichts ändern.".into()),
        Failure::Body(text) => Stop::Text(format!("Upload abgebrochen: {text}")),
        Failure::Form(text) => Stop::Text(text.to_string()),
        Failure::Unexpected(text) => Stop::Text(text),
    }
}

/// `POST /databases/{slug}/restore` — import an uploaded dump.
///
/// The body is streamed into the daemon's staging area with exactly the
/// protocol a ZIP deploy uses ([`deploy::begin`], [`deploy::send_chunk`],
/// [`deploy::give_up`]); only the commit step differs. The CSRF token must
/// arrive before the file, so not one byte of a foreign dump is forwarded.
pub async fn restore(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    match receive(&state, &session, &site, multipart).await {
        Ok(report) => {
            audit(
                &state,
                &session.user.username,
                "database_restore",
                Some(&site.slug),
                Some(&format!(
                    "{} aus {} Bytes eingespielt, Sicherung {}",
                    report.database, report.bytes, report.backup
                )),
                &state::client_ip(&state, &headers, peer.as_ref()).addr,
            )
            .await;
            tracing::info!(
                slug = site.slug,
                database = report.database,
                backup = report.backup,
                bytes = report.bytes,
                "database restored"
            );
            redirect("/databases?ok=restored")
        }
        Err(Stop::Down(error)) => super::daemon_down(&state, &session, &error),
        Err(Stop::Text(message)) => html(
            StatusCode::BAD_REQUEST,
            view::database_detail(
                &page_for(
                    &state,
                    &session,
                    &session.csrf(&state),
                    "Datenbank",
                    Nav::Databases,
                ),
                &site,
                &row,
                None,
                None,
                Some(&message),
            ),
        ),
    }
}

/// Redirect feedback for the grants page; only fixed strings, never query input.
fn grants_flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("saved"), _) => Some(Flash {
            ok: true,
            text: "Rechte gespeichert. Neue Verbindungen der Anwendung übernehmen sie sofort; \
                   offene behalten ihre Rechte bis zum Ende.",
        }),
        _ => None,
    }
}

/// `GET /databases/{slug}/grants` — the account's privileges as checkboxes.
///
/// Read-only for writers, like the rest of this page family: it shows what the
/// credentials on `/databases` can do, and those are already writer-only.
pub async fn grants_page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    let (report, error) = match state::call(
        &state,
        &Request::DatabaseGrants {
            site: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseGrants(report)) => (Some(report), None),
        Ok(other) => {
            tracing::warn!(?other, "unexpected DatabaseGrants response");
            (None, None)
        }
        Err(DaemonError::Remote(error)) => (None, Some(error.message)),
        Err(error) if error.is_unavailable() => {
            return super::daemon_down(&state, &session, &error)
        }
        Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Datenbankrechte", Nav::Databases);
    html(
        StatusCode::OK,
        view::database_grants(
            &page,
            &site,
            &row,
            report.as_ref(),
            grants_flash(&query).as_ref(),
            error.as_deref(),
        ),
    )
}

/// `POST /databases/{slug}/grants` — replace the privileges; audited.
///
/// The body is read as pairs, not as a `struct`: a checkbox list repeats the
/// name `privileges`, which `serde_urlencoded` cannot collect into a `Vec`.
pub async fn grants_save(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let mut csrf = String::new();
    let mut privileges = Vec::new();
    for (key, value) in fields {
        match key.as_str() {
            "csrf" => csrf = value,
            // An unticked list sends nothing at all, which the daemon refuses
            // with a message: silently revoking everything would take the site
            // offline.
            "privileges" => privileges.push(value),
            _ => {}
        }
    }

    let (session, ip) = match super::guard_write(&state, &headers, peer.as_ref(), &csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    match state::call(
        &state,
        &Request::DatabaseGrantSave {
            site: site.slug.clone(),
            privileges,
        },
    )
    .await
    {
        Ok(IpcResponse::DatabaseGrants(report)) => {
            audit(
                &state,
                &session.user.username,
                "database_grants",
                Some(&site.slug),
                Some(&granted_text(&report)),
                &ip,
            )
            .await;
            redirect(&format!("/databases/{}/grants?ok=saved", site.slug))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DatabaseGrantSave response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::database_grants(
                &page_for(
                    &state,
                    &session,
                    &session.csrf(&state),
                    "Datenbankrechte",
                    Nav::Databases,
                ),
                &site,
                &row,
                None,
                None,
                Some(&error.message),
            ),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The audit detail: which privileges the account has now.
fn granted_text(report: &DatabaseGrantsReport) -> String {
    if report.granted.is_empty() {
        return format!("{}: keine Rechte", report.database);
    }
    format!("{}: {}", report.database, report.granted.join(", "))
}

/// Query of the kill pages: which connection, and whether the last kill worked.
///
/// `id` arrives as text on purpose: a hand-written `?id=abc` then gets a German
/// explanation from [`parse_id`] instead of a bare extractor rejection.
#[derive(Debug, Deserialize)]
pub struct KillQuery {
    pub id: Option<String>,
    /// `killed` after a successful POST.
    pub ok: Option<String>,
}

/// A connection id as a number, or the reason it is not one.
fn parse_id(raw: Option<&str>) -> std::result::Result<u64, String> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Err(
            "Die Verbindungs-ID fehlt. Bitte die Datenbankseite neu laden und die \
                    Verbindung dort auswählen."
                .into(),
        );
    };
    match raw.parse::<u64>() {
        Ok(id) => Ok(id),
        Err(_) => Err(format!(
            "`{raw}` ist keine Verbindungs-ID. Die Nummer steht in der ersten Spalte der \
             Verbindungsliste."
        )),
    }
}

/// The chrome and the row header of a kill page, so both handlers agree on it.
///
/// A struct instead of eight parameters: the handlers differ only in what comes
/// after the header (the form, a refusal, an "already gone" note).
struct KillPage<'a> {
    state: &'a AppState,
    session: &'a state::Session,
    site: &'a Site,
    row: &'a crate::db::SiteDatabase,
    id: u64,
}

impl KillPage<'_> {
    fn render(
        &self,
        target: Option<&DatabaseProcessReport>,
        flash: Option<&Flash<'_>>,
        error: Option<&str>,
    ) -> String {
        let csrf = self.session.csrf(self.state);
        let page = page_for(
            self.state,
            self.session,
            &csrf,
            "Verbindung beenden",
            Nav::Databases,
        );
        view::database_kill(&page, self.site, self.row, self.id, target, flash, error)
    }
}

/// `GET /databases/{slug}/kill?id=N` — the confirmation page.
///
/// Two steps because a kill cannot be undone: the request only happens from the
/// form on this page, after the operator has seen the statement and its age.
pub async fn kill_page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<KillQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };

    // One closure for every rendering of this page: chrome, header and CSRF
    // token are the same, only the outcome differs.
    let kill = |id: u64,
                target: Option<&DatabaseProcessReport>,
                flash: Option<&Flash<'_>>,
                error: Option<&str>|
     -> String {
        KillPage {
            state: &state,
            session: &session,
            site: &site,
            row: &row,
            id,
        }
        .render(target, flash, error)
    };

    let id = match parse_id(query.id.as_deref()) {
        Ok(id) => id,
        Err(message) => return html(StatusCode::BAD_REQUEST, kill(0, None, None, Some(&message))),
    };

    let target = match state::call(&state, &Request::DatabaseProcesses).await {
        Ok(IpcResponse::DatabaseProcesses(report)) => report
            .processes
            .into_iter()
            .find(|process| process.id == id),
        Ok(other) => {
            tracing::warn!(?other, "unexpected DatabaseProcesses response");
            return html(
                StatusCode::BAD_GATEWAY,
                kill(
                    id,
                    None,
                    None,
                    Some("Die Verbindungsliste ist gerade nicht lesbar."),
                ),
            );
        }
        Err(DaemonError::Remote(error)) => {
            return html(
                StatusCode::BAD_GATEWAY,
                kill(id, None, None, Some(&error.message)),
            )
        }
        Err(error) if error.is_unavailable() => {
            return super::daemon_down(&state, &session, &error)
        }
        Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
    };

    let killed = match query.ok.as_deref() {
        Some("killed") => Some(format!(
            "Verbindung {id} wurde beendet. Die Anwendung sieht einen Verbindungsabbruch \
             und muss die Abfrage erneut senden oder den Fehler anzeigen."
        )),
        _ => None,
    };
    let flash = killed.as_deref().map(|text| Flash { ok: true, text });

    html(
        StatusCode::OK,
        kill(id, target.as_ref(), flash.as_ref(), None),
    )
}

/// `POST /databases/{slug}/kill` — end the connection; audited.
///
/// The body is read as pairs for the same reason as the grants form: the id has
/// to stay text until [`parse_id`] has seen it.
pub async fn kill(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let mut csrf = String::new();
    let mut raw = None;
    for (key, value) in fields {
        match key.as_str() {
            "csrf" => csrf = value,
            "id" => raw = Some(value),
            _ => {}
        }
    }

    let (session, ip) = match super::guard_write(&state, &headers, peer.as_ref(), &csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let (site, row) = match resolve(&state, &slug).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    // Same chrome, same header: the POST answers with the page too when the
    // daemon refuses, so the operator stays where the action happened.
    let render = |id: u64,
                  target: Option<&DatabaseProcessReport>,
                  flash: Option<&Flash<'_>>,
                  error: Option<&str>|
     -> String {
        KillPage {
            state: &state,
            session: &session,
            site: &site,
            row: &row,
            id,
        }
        .render(target, flash, error)
    };
    let id = match parse_id(raw.as_deref()) {
        Ok(id) => id,
        Err(message) => {
            return html(
                StatusCode::BAD_REQUEST,
                render(0, None, None, Some(&message)),
            )
        }
    };

    match state::call(&state, &Request::DatabaseKill { id }).await {
        Ok(IpcResponse::DatabaseKilled(report)) => {
            audit(
                &state,
                &session.user.username,
                "database_kill",
                Some(&site.slug),
                Some(&format!(
                    "Verbindung {} ({}, {} s) beendet",
                    report.id, report.database, report.seconds
                )),
                &ip,
            )
            .await;
            tracing::info!(
                slug = site.slug,
                id = report.id,
                database = report.database,
                seconds = report.seconds,
                "database connection killed"
            );
            redirect(&format!("/databases/{}/kill?id={id}&ok=killed", site.slug))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected DatabaseKill response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            let status = if error.code == "not_found" {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            html(status, render(id, None, None, Some(&error.message)))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Read the multipart body and drive the daemon through the upload protocol.
async fn receive(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    mut multipart: Multipart,
) -> std::result::Result<DatabaseRestoreReport, Stop> {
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
                        upload = Some(deploy::begin(state, site).await.map_err(stop)?);
                    }

                    received = received.saturating_add(chunk.len() as u64);
                    if received > MAX_UPLOAD_BYTES {
                        let failure = Failure::Form(
                            "Die Datei ist größer als 64 MiB. Bitte auf dem Server mit `mysql` einspielen.",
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
                        if let Err(failure) = deploy::send_chunk(state, id, &full).await {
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
            "Es wurde keine Datei übertragen. Erwartet wird ein `.sql`-Dump.".into(),
        ));
    };

    if !buffer.is_empty() {
        if let Err(failure) = deploy::send_chunk(state, &id, &buffer).await {
            return Err(stop(deploy::give_up(state, Some(&id), failure).await));
        }
    }

    let request = Request::DatabaseRestore {
        site: site.slug.clone(),
        upload: id.clone(),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::DatabaseRestored(report)) => Ok(report),
        Ok(other) => {
            let failure = Failure::Unexpected(format!(
                "unerwartete Antwort auf DatabaseRestore: {other:?}"
            ));
            Err(stop(deploy::give_up(state, Some(&id), failure).await))
        }
        Err(error) => Err(stop(Failure::Daemon(error))),
    }
}
