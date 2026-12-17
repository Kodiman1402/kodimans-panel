//! Route table of the panel UI.
//!
//! Every mutating handler starts with one of the [`guard_session`],
//! [`guard_write`] or [`guard_admin`] checks, so session, CSRF and role are
//! verified in exactly one place.

pub mod account;
pub mod api;
pub mod apps;
pub mod audit;
pub mod backups;
pub mod certificates;
pub mod cron;
pub mod daemonconf;
pub mod databases;
pub mod dbinfo;
pub mod deploy;
pub mod docker;
pub mod domain;
pub mod fail2ban;
pub mod files;
pub mod firewall;
pub mod git;
pub mod history;
pub mod integrity;
pub mod logs;
pub mod monitoring;
pub mod net;
pub mod notifications;
pub mod php;
pub mod phpext;
pub mod postgres;
pub mod project;
pub mod protect;
pub mod registries;
pub mod remote;
pub mod security;
pub mod services;
pub mod settings;
pub mod sftp;
pub mod sites;
pub mod ssh;
pub mod status;
pub mod system;
pub mod tokens;
pub mod update;
pub mod users;
pub mod wordpress;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;

use crate::auth;
use crate::hook;
use crate::http::{csrf_failure, forbidden, html, redirect};
use crate::state::{self, AppState, DaemonError};
use crate::view::{self, Nav, Page};

/// How much a request must prove before the handler runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    /// Any valid session (`/account`).
    Session,
    /// `admin` or `operator` (site CRUD).
    Write,
    /// `admin` only (user management).
    Admin,
}

/// A session that passed the CSRF and role gate.
pub(crate) struct Guard {
    pub session: state::Session,
    pub ip: String,
}

async fn guard_with(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
    need: Need,
) -> Result<Guard, Box<Response>> {
    let bearer = headers.contains_key(axum::http::header::AUTHORIZATION);
    let Some(session) = state::session(state, headers).await else {
        // A machine client gets a status code it can act on, not a redirect to
        // an HTML login page it cannot follow.
        if bearer {
            return Err(Box::new(crate::http::plain(
                StatusCode::UNAUTHORIZED,
                "Token unbekannt, abgelaufen oder widerrufen.\n",
            )));
        }
        return Err(Box::new(redirect("/login")));
    };
    // A bearer token is an explicit credential: it cannot be sent by a foreign
    // page, so there is no cross-site request to protect against.
    if !session.csrf_exempt() && !auth::const_eq(&session.csrf(state), csrf) {
        return Err(Box::new(csrf_failure()));
    }
    let allowed = match need {
        Need::Session => true,
        Need::Write => session.can_write(),
        Need::Admin => session.is_admin(),
    };
    if !allowed {
        return Err(Box::new(forbidden()));
    }
    Ok(Guard {
        session,
        ip: state::client_ip(state, headers, peer).addr,
    })
}

pub(crate) async fn guard_session(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
) -> Result<Guard, Box<Response>> {
    guard_with(state, headers, peer, csrf, Need::Session).await
}

/// `admin` or `operator`: may create and remove sites.
pub(crate) async fn guard_write(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
) -> Result<Guard, Box<Response>> {
    guard_with(state, headers, peer, csrf, Need::Write).await
}

/// `admin` only: may manage accounts.
pub(crate) async fn guard_admin(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
    csrf: &str,
) -> Result<Guard, Box<Response>> {
    guard_with(state, headers, peer, csrf, Need::Admin).await
}

/// Page chrome for a logged-in request. `nav` is the entry of the menu bar that
/// belongs to the page and gets the "current" colour.
pub(crate) fn page_for<'a>(
    state: &'a AppState,
    session: &'a state::Session,
    csrf: &'a str,
    title: &'a str,
    nav: Nav,
) -> Page<'a> {
    Page {
        title,
        profile: state.config.profile.as_str(),
        user: Some(session.user.username.as_str()),
        role: Some(session.user.role.as_str()),
        csrf: Some(csrf),
        nav,
    }
}

/// Audit helper that never fails the request it belongs to.
pub(crate) async fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
    ip: &str,
) {
    if let Err(err) = state
        .db
        .audit(actor, action, target, detail, Some(ip))
        .await
    {
        tracing::warn!(error = %err, action = action, "cannot write audit entry");
    }
}

/// Standard page when the daemon socket or token is missing. It replaces the
/// page the user asked for, so no menu entry is marked current.
pub(crate) fn daemon_down(
    state: &AppState,
    session: &state::Session,
    error: &DaemonError,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Daemon nicht erreichbar", Nav::None);
    html(
        StatusCode::SERVICE_UNAVAILABLE,
        view::daemon_down(
            &page,
            &state.layout.socket_path().display().to_string(),
            &error.message(),
        ),
    )
}

/// Admin accounts as the hardening check needs them.
///
/// Only the two facts the audit compares leave the database: the name and
/// whether the second factor is confirmed. A read error is logged and yields an
/// empty list — the audit then reports that check as unanswered instead of
/// failing the page.
pub(crate) async fn security_admins(state: &AppState) -> Vec<panel_ipc::SecurityAdmin> {
    match state.db.admin_accounts().await {
        Ok(accounts) => accounts
            .into_iter()
            .map(|account| panel_ipc::SecurityAdmin {
                username: account.username,
                two_factor: account.two_factor,
            })
            .collect(),
        Err(err) => {
            tracing::warn!(error = %err, "cannot read the admin accounts for the audit");
            Vec::new()
        }
    }
}

/// All routes of the panel. `with_state` lives here, so handlers only see
/// `State<Arc<AppState>>`.
pub fn router(state: Arc<AppState>) -> Router {
    let gate = Arc::clone(&state);
    Router::new()
        .route("/", get(status::index))
        .route("/healthz", get(status::healthz))
        // The mascot in the sidebar header. A constant from the binary, no
        // session and no state: it also has to load on `/login`, `/setup` and
        // on the notice page of the address filter.
        .route("/brand/icon.png", get(crate::brand::icon))
        .route("/api/diagnose", get(status::api_diagnose))
        // Read-only JSON API v1: the numbers the pages show, for a dashboard or
        // a cron job. Deliberately no `POST` — writing would need CSRF, audit
        // and a second design (see `docs/ARCHITECTURE.md`).
        .route("/api/v1/sites", get(api::sites))
        .route("/api/v1/monitoring", get(api::monitoring))
        .route("/api/v1/certificates", get(api::certificates))
        // Read-only history of the host metrics; open to every session.
        .route("/monitoring", get(monitoring::page))
        // Read-only hardening check; the daemon measures, this page renders.
        .route("/security", get(security::page))
        // Host SSH settings: read for everybody, write behind the CSRF/role
        // guard inside the handler.
        .route("/security/ssh", get(ssh::page).post(ssh::save))
        // A test message leaves the host; the handler is admin-only.
        .route("/notify/test", post(status::notify_test))
        .route(
            "/setup",
            get(account::setup_page).post(account::setup_submit),
        )
        .route(
            "/login",
            get(account::login_page).post(account::login_submit),
        )
        .route(
            "/login/2fa",
            get(account::login_two_factor_page).post(account::login_two_factor_submit),
        )
        .route("/logout", post(account::logout))
        .route("/account", get(account::account_page))
        .route("/account/password", post(account::change_password))
        .route("/account/sessions/revoke", post(account::revoke_sessions))
        .route(
            // API tokens for machine callers; the list is per account, the
            // admin view adds the tokens of the other accounts.
            "/account/tokens",
            get(tokens::page),
        )
        .route("/account/tokens/create", post(tokens::create))
        .route("/account/tokens/revoke", post(tokens::revoke))
        // Second factor: setup and confirmation are separate posts, because the
        // secret only becomes a credential after one valid code.
        .route("/account/2fa", get(account::two_factor_page))
        .route("/account/2fa/start", post(account::two_factor_start))
        .route("/account/2fa/confirm", post(account::two_factor_confirm))
        .route("/account/2fa/disable", post(account::two_factor_disable))
        .route("/sites", get(sites::list).post(sites::create))
        .route("/sites/new", get(sites::new_form))
        // Static path, so it wins over `/sites/{slug}` regardless of order.
        .route("/sites/import", get(sites::import_form).post(sites::import))
        .route(
            // Prefilled form and rewrite of one site; the slug is the identity,
            // so the route stays put while the display name may change.
            "/sites/{slug}",
            get(sites::edit_form).post(sites::update),
        )
        .route(
            // Read-only: the daemon returns the tail of nginx's vhost log.
            "/sites/{slug}/logs",
            get(sites::logs),
        )
        .route(
            // Read-only: requests per day, error ratio and top URLs, counted by
            // the daemon from the access log. `?days=` picks the window.
            "/sites/{slug}/stats",
            get(sites::stats),
        )
        .route(
            // Read-only: the stored day-by-day history (up to 90 days), which
            // survives a log rotation. `?days=` picks 7, 30 or 90.
            "/sites/{slug}/stats/history",
            get(sites::stats_history),
        )
        .route(
            // Read-only: validity, issuer and SANs of the site's certificate.
            "/sites/{slug}/certificate",
            get(sites::certificate),
        )
        .route(
            // Read-only: the DNS traffic light of the site's domains (A, AAAA,
            // CAA, MX). The daemon asks the resolver of the host; every role
            // may look, because finding a broken entry is not a change.
            "/sites/{slug}/check",
            get(domain::check),
        )
        .route(
            // Write: verifies and installs an uploaded chain/key pair, then
            // switches the site to `tls = imported` and re-renders the vhost.
            // Body limit: two PEM fields, each capped at 128 KiB by the daemon.
            "/sites/{slug}/certificate/import",
            post(sites::certificate_import).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            // Write: two-step dns-01 for wildcard names. `start` creates the
            // order and shows the TXT records, `finish` validates them and
            // renders the vhost with the new pair.
            "/sites/{slug}/certificate/dns-start",
            post(sites::dns_start),
        )
        .route(
            "/sites/{slug}/certificate/dns-finish",
            post(sites::dns_finish),
        )
        .route(
            // Recursive chown of the active release to `web_user`; the form sits
            // on the edit page, because that is where an operator looks after a
            // "permission denied" in the site.
            "/sites/{slug}/fix-ownership",
            post(sites::fix_ownership),
        )
        .route(
            // The daemon owns /etc/cron.d; this page reads and rewrites the
            // site's file. Removing a job is a second POST because its name
            // must not travel in a link.
            "/sites/{slug}/cron",
            get(cron::page).post(cron::save),
        )
        .route("/sites/{slug}/cron/remove", post(cron::remove))
        .route(
            // The host-wide job file. Admin-only: these jobs run as root, and
            // the page is part of the "System" group for the same reason.
            "/cron",
            get(cron::system_page),
        )
        .route("/cron/save", post(cron::system_save))
        .route("/cron/remove", post(cron::system_remove))
        .route(
            // The panel's own knobs (`panel.toml`). Admin-only, because the
            // address filter and the session lifetime decide who gets in.
            "/settings",
            get(settings::page),
        )
        .route("/settings/save", post(settings::save))
        .route(
            // One `POST` to the CA, separate from the save above: it is a
            // network call and has to be repeatable on its own.
            "/settings/acme-account",
            post(settings::update_account),
        )
        .route(
            // Channels and per-event subscriptions. Admin-only: the page shows
            // and edits outbound credentials.
            "/notifications",
            get(notifications::page),
        )
        .route("/notifications/save", post(notifications::save))
        .route(
            // The panel's own upload page: pick a site, then pick files. Writes
            // like the per-site page, hence the same gate.
            "/files",
            get(files::global_page),
        )
        .route(
            // Read-only browser of the active release. Admin and operator only:
            // a release can contain `.env`, keys and dumps.
            "/sites/{slug}/files",
            get(files::page),
        )
        .route(
            // Beginning of one file; binary content comes back as base64.
            "/sites/{slug}/files/preview",
            get(files::preview),
        )
        .route(
            // The whole file, assembled from `SiteFileChunk` answers.
            "/sites/{slug}/files/download",
            get(files::download_file),
        )
        .route(
            // What was deleted, newest first — restorable for 14 days.
            "/sites/{slug}/files/trash",
            get(files::trash_page),
        )
        // Writing: admin and operator only, every action audited. The daemon
        // checks the same jail as the read paths, so a crafted form cannot
        // reach outside the active release.
        .route("/sites/{slug}/files/new", post(files::create_entry))
        .route("/sites/{slug}/files/save", post(files::save_file))
        .route("/sites/{slug}/files/rename", post(files::rename_entry))
        .route("/sites/{slug}/files/delete", post(files::delete_entry))
        .route(
            // Puts one trashed entry back; the path comes from the trash's own
            // record, so the form carries only an id.
            "/sites/{slug}/files/trash/restore",
            post(files::restore_entry),
        )
        .route("/sites/{slug}/files/mode", post(files::chmod_entry))
        .route(
            // One request body that is a deploy-sized transfer: the default of
            // 2 MiB is far below one file, and the form may carry a batch. The
            // daemon still caps each single file at 64 MiB.
            "/sites/{slug}/files/upload",
            post(files::upload).layer(DefaultBodyLimit::max(view::MAX_UPLOAD_BODY_BYTES)),
        )
        .route(
            // The PHP pool: reading is open to every session, writing is not.
            "/sites/{slug}/php",
            get(php::page).post(php::save),
        )
        .route(
            // The application project: unit, start command, environment, port.
            // Saving re-applies the vhost as a reverse proxy to that port.
            "/sites/{slug}/project",
            get(project::page).post(project::save),
        )
        .route("/sites/{slug}/project/remove", post(project::remove))
        .route("/sites/{slug}/project/action", post(project::act))
        .route(
            // Read-only: version, plugins, themes, updates and the core
            // checksum. Every account may look; nothing here changes the host.
            "/sites/{slug}/wordpress",
            get(wordpress::page),
        )
        .route(
            // SFTP accounts: reading is open, the three mutations are not.
            "/sites/{slug}/sftp",
            get(sftp::page).post(sftp::add),
        )
        .route("/sites/{slug}/sftp/key", post(sftp::key))
        .route("/sites/{slug}/sftp/remove", post(sftp::remove))
        .route(
            // Directory protection. Every mutation returns the full state, so a
            // failed reload cannot leave the page showing a wrong switch.
            "/sites/{slug}/protect",
            get(protect::page),
        )
        .route("/sites/{slug}/protect/enable", post(protect::enable))
        .route("/sites/{slug}/protect/disable", post(protect::disable))
        .route("/sites/{slug}/protect/user", post(protect::add_user))
        .route("/sites/{slug}/protect/remove", post(protect::remove_user))
        .route(
            // Read-only overview of every certificate the daemon knows about.
            "/certificates",
            get(certificates::page),
        )
        .route("/certificates/contact", post(certificates::save_contact))
        .route("/backups", get(backups::page))
        .route(
            // A second host for the copies: `rclone` target, retention and a
            // download that lands in the local directory.
            "/backups/remote",
            get(remote::page),
        )
        .route("/backups/remote/action", post(remote::act))
        .route("/backups/remote/file", post(remote::file))
        .route(
            // The modules of every installed PHP version. Read-only for every
            // account; installing is admin-only and decided in the handler.
            "/php",
            get(phpext::page),
        )
        .route("/php/extensions", post(phpext::install))
        .route(
            // Read-only for every account; a probe sends traffic and therefore
            // needs write access.
            "/net",
            get(net::page),
        )
        .route("/net/probe", post(net::probe))
        .route(
            // Read-only for every account; adding, deleting and switching a
            // rule is admin-only because a wrong rule cuts the SSH connection.
            "/firewall",
            get(firewall::page),
        )
        .route("/firewall/add", post(firewall::add))
        .route("/firewall/remove", post(firewall::remove))
        .route("/firewall/toggle", post(firewall::toggle))
        .route("/firewall/icmp", post(firewall::icmp))
        .route("/firewall/forward/add", post(firewall::forward_add))
        .route("/firewall/forward/remove", post(firewall::forward_remove))
        .route(
            // Read-only for every account; banning, lifting a ban and switching
            // a jail are admin-only and decided inside the handlers.
            "/fail2ban",
            get(fail2ban::page),
        )
        .route("/fail2ban/ban", post(fail2ban::ban))
        .route("/fail2ban/unban", post(fail2ban::unban))
        .route("/fail2ban/toggle", post(fail2ban::toggle))
        .route(
            // Read-only list of systemd units. Acting is admin-only: a stopped
            // nginx takes every site down at once.
            "/services",
            get(services::page),
        )
        .route("/services/action", post(services::act))
        .route(
            // Read-only for every account: process table, filesystems and the
            // diagnosis form. `?target=`/`?port=` runs one probe.
            "/system",
            get(system::page),
        )
        // A signal is admin-only and audited: a wrong PID ends a service.
        .route("/system/kill", post(system::kill))
        .route(
            // Containers: reading for every account, acting for writers and
            // only behind `docker_allowed_prefixes`. `?id=` shows one log.
            "/docker",
            get(docker::page),
        )
        .route("/docker/action", post(docker::act))
        .route("/docker/apps", get(apps::page).post(apps::install))
        .route("/docker/apps/approve", post(apps::approve))
        .route("/docker/create", post(docker::create))
        .route("/docker/remove", post(docker::remove))
        // Images are host-wide: pull and `rmi` are admin-only and audited.
        .route("/docker/image/pull", post(docker::image_pull))
        .route("/docker/image/remove", post(docker::image_remove))
        // Compose stacks come from `docker_stacks`; the file they need is
        // generated by the daemon, never sent by the page.
        .route("/docker/stack/action", post(docker::stack_act))
        // Private registries: docker keeps the credentials in its own
        // `config.json`, the panel stores nothing.
        .route("/docker/registries", get(registries::page))
        .route("/docker/registries/login", post(registries::login))
        .route("/docker/registries/logout", post(registries::logout))
        // `daemon.json` is host-wide: the save restarts the daemon and rolls
        // the file back when it does not come up again.
        .route("/docker/daemon", get(daemonconf::page))
        .route("/docker/daemon/save", post(daemonconf::save))
        .route(
            // Versions from apt; starting an upgrade is admin-only and runs in
            // its own systemd unit, so a panel update cannot kill the request.
            "/update",
            get(update::page),
        )
        .route("/update/start", post(update::start))
        .route(
            // `apt-get update` in its own unit: it installs nothing and makes
            // the "Verfügbar" column fresh again.
            "/update/refresh",
            post(update::refresh),
        )
        .route(
            // Read-only host logs; the source id and the line count are checked
            // by the daemon again, so a hand-written URL cannot read anything
            // the daemon does not offer.
            "/logs",
            get(logs::page),
        )
        .route("/databases", get(databases::page))
        .route(
            // The server's slow-query log. Static, so it wins against
            // `/databases/{slug}`; a site can no longer shadow this page
            // because `slow` is a reserved slug in panel-core.
            "/databases/slow",
            get(databases::slow_page).post(databases::slow_save),
        )
        .route(
            // PostgreSQL databases the panel owns. Static as well, so it wins
            // against `/databases/{slug}`.
            "/databases/postgres",
            get(postgres::page),
        )
        .route("/databases/postgres/create", post(postgres::create))
        .route("/databases/postgres/rotate", post(postgres::rotate))
        .route("/databases/postgres/drop", post(postgres::drop))
        // Two steps: the drop itself is a POST behind a confirmation page.
        .route("/databases/postgres/delete", get(postgres::delete_confirm))
        .route("/databases/postgres/detail", get(postgres::detail))
        .route("/databases/postgres/dump", get(postgres::dump))
        .route(
            "/databases/postgres/restore",
            post(postgres::restore).layer(DefaultBodyLimit::max(deploy::MAX_BODY_BYTES)),
        )
        .route(
            // Tables, sizes and the server's connections; the dump is a
            // separate route because it is a download and is audited.
            "/databases/{slug}",
            get(dbinfo::page),
        )
        .route("/databases/{slug}/dump", get(dbinfo::dump))
        .route(
            // What the account may do on its database; saving revokes and
            // grants in one run, scoped to that database.
            "/databases/{slug}/grants",
            get(dbinfo::grants_page).post(dbinfo::grants_save),
        )
        .route(
            // Two steps, because a kill cannot be undone: the page shows the
            // statement and its age, and only its form sends the request.
            "/databases/{slug}/kill",
            get(dbinfo::kill_page).post(dbinfo::kill),
        )
        .route(
            // Read-only SQL console: one SELECT/SHOW/DESCRIBE per request, no
            // comment, no `;`, 200 rows, ten seconds.
            "/databases/{slug}/sql",
            get(dbinfo::sql_page).post(dbinfo::sql_run),
        )
        .route(
            // Import a `mysqldump` script; streamed and capped like a deploy.
            "/databases/{slug}/restore",
            post(dbinfo::restore).layer(DefaultBodyLimit::max(deploy::MAX_BODY_BYTES)),
        )
        .route("/databases/create", post(databases::create))
        .route("/databases/rotate", post(databases::rotate))
        // Two steps: the drop itself is a POST behind a confirmation page.
        .route("/databases/delete", get(databases::delete_confirm))
        .route("/databases/drop", post(databases::drop))
        .route(
            // Starts panel-backup.service; admin or operator only, audited.
            "/backups/start",
            post(backups::start),
        )
        .route(
            // Starts the restore probe; admin or operator only, audited.
            "/backups/probe",
            post(backups::probe),
        )
        .route(
            // Restores one site from a www-*.tgz archive into a new release.
            "/backups/restore",
            post(backups::restore),
        )
        .route(
            // Deleting a copy is permanent: confirmation page first, then the
            // POST. The file name travels as a query parameter, not a path
            // segment, because it may contain dots only.
            "/backups/delete",
            get(backups::delete_confirm).post(backups::destroy),
        )
        .route(
            // The archive is the only request body in the panel that is larger
            // than axum's 2 MiB default, so the limit is raised per route.
            "/sites/{slug}/deploy",
            get(deploy::page)
                .post(deploy::upload)
                .layer(DefaultBodyLimit::max(deploy::MAX_BODY_BYTES)),
        )
        .route(
            // Detecting changes is read-only; accepting a new baseline is a
            // POST and admin only (the handler guards it).
            "/sites/{slug}/integrity",
            get(integrity::page).post(integrity::accept),
        )
        .route(
            // The change log of one site: reading is open to every session,
            // restoring a stored state is a POST (see `history::restore`).
            "/sites/{slug}/changes",
            get(history::page),
        )
        .route("/sites/{slug}/changes/restore", post(history::restore))
        .route(
            "/sites/{slug}/delete",
            get(sites::delete_confirm).post(sites::destroy),
        )
        .route(
            // Rollback: only the `current` symlink moves, the body is a form.
            "/sites/{slug}/deploy/activate",
            post(deploy::activate),
        )
        .route(
            // Store the Git source; `action=pull` also deploys right away.
            "/sites/{slug}/deploy/git",
            post(git::save),
        )
        .route(
            // A new token invalidates the old webhook URL immediately.
            "/sites/{slug}/deploy/git/token",
            post(git::rotate_token),
        )
        .route(
            // The only route without a session: the token in the path is the
            // credential, so the handler compares it in constant time and
            // audits every attempt. Bodies are forge payloads, never uploads.
            "/hooks/git/{slug}/{token}",
            post(git::webhook).layer(DefaultBodyLimit::max(hook::MAX_BODY_BYTES)),
        )
        .route(
            // The webhook secret is optional; an empty value removes it.
            "/sites/{slug}/deploy/git/secret",
            post(git::set_secret),
        )
        .route(
            // Deleting a release is permanent: confirmation page first, then the
            // POST. The release name is a path segment, so no query parsing.
            "/sites/{slug}/deploy/remove/{release}",
            get(deploy::remove_confirm).post(deploy::remove),
        )
        .route("/users", get(users::list).post(users::create))
        .route(
            // Read-only, so a plain GET without CSRF token is fine; the role
            // check happens inside the handler.
            "/audit",
            get(audit::page),
        )
        .route(
            // Same filters as the page, no paging: the export is a download.
            "/audit.csv",
            get(audit::export),
        )
        .route("/users/{id}/role", post(users::change_role))
        .route(
            "/users/{id}/delete",
            get(users::delete_confirm).post(users::destroy),
        )
        .with_state(state)
        // The second-factor gate sits *inside* the address filter: an address
        // that is not allowed must not even learn whether a session exists.
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&gate),
            two_factor_gate,
        ))
        // Outermost layer: the address filter must run before a handler can
        // touch the database, the daemon or a form.
        .layer(axum::middleware::from_fn_with_state(gate, network_gate))
        .fallback(fallback)
}

/// Send an admin without a confirmed second factor to the one page that can
/// change that.
///
/// `require_2fa_for_admins` in `panel.toml` turns the TOTP setup from a
/// recommendation into a condition. A middleware and not a check inside
/// `guard_*`: the pages that matter most are the read-only ones (`/sites`,
/// `/monitoring`, `/backups`), and those carry no role guard — they only ask
/// whether a session exists.
///
/// Reachable stays the way out of the state and nothing else: `/account*`
/// (the setup lives there), the login and logout routes, `/setup` (before the
/// first account exists), `/healthz` (a proxy's probe must not fail because
/// of a missing second factor) and `/brand/` (the mascot — it stands in the
/// header of exactly these pages, and a redirect there would only produce a
/// broken image). Everything else answers with a redirect — or,
/// for a bearer token that no browser sent and no page can redirect, with a
/// `403` and a sentence the operator can act on.
///
/// The session is read a second time here, the handler reads it again; that
/// cost is paid only while the requirement is switched on. A database error
/// yields no session and therefore no gate: the handlers behind it fail the
/// same way, and a check that turned a broken database into "forbidden for
/// everyone" would hide the real problem.
async fn two_factor_gate(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if !state.config.require_2fa_for_admins {
        return next.run(request).await;
    }

    let path = request.uri().path();
    // Read before the first `next.run(request)`: afterwards the request is
    // moved, and a borrow of its path would not live long enough.
    let is_api = path.starts_with("/api/");
    let open = path == "/healthz"
        || path == "/logout"
        || path.starts_with("/brand/")
        || path == "/account"
        || path.starts_with("/account/")
        || path.starts_with("/login")
        || path.starts_with("/setup");
    if open {
        return next.run(request).await;
    }

    let Some(session) = state::session(&state, request.headers()).await else {
        return next.run(request).await;
    };
    if session.user.role != "admin" || session.user.totp_confirmed_at.is_some() {
        return next.run(request).await;
    }

    // An API client asked for JSON and cannot follow a redirect in a meaningful
    // way: tell it in its own language instead of sending the login page it
    // would then have to parse. This branch comes first because a bearer token
    // on `/api/` is exactly that client.
    if is_api {
        return crate::http::api_error(
            StatusCode::FORBIDDEN,
            "Für Admin-Konten ist ein zweiter Faktor Pflicht (require_2fa_for_admins) — \
             einmal im Browser unter /account/2fa einrichten",
        );
    }
    if session.token.is_some() {
        return crate::http::plain(
            StatusCode::FORBIDDEN,
            "Für Admin-Konten ist ein zweiter Faktor Pflicht (require_2fa_for_admins).\n\
             Einmal im Browser unter /account/2fa einrichten — bis dahin antwortet die\n\
             API für dieses Konto nur auf den Konto-Seiten.\n",
        );
    }
    redirect("/account")
}

/// Refuse every request whose client address is outside `allowed_networks`.
///
/// A middleware rather than a check inside `guard_*`, because the login page
/// and every read-only page are reachable without a session. `/healthz` stays
/// open: a proxy on the same host probes it from loopback, which is exactly the
/// address an external filter excludes — a health check that reports the panel
/// as down because of the panel's own filter would be a trap. `/brand/` stays
/// open for the same sort of reason turned around: the notice page that
/// reports the filter names the panel in words and would only add a broken
/// image, while the picture itself is a constant from the binary and says
/// nothing that page does not.
async fn network_gate(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    // `/healthz` and the mascot are the only answers outside the filter: a
    // probe from loopback must not fail because of the filter, and the picture
    // is a constant from the binary — the notice page it appears on already
    // says which panel answered. Everything else stays unanswered.
    let path = request.uri().path();
    if path == "/healthz" || path.starts_with("/brand/") {
        return next.run(request).await;
    }

    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .cloned();
    let ip = state::client_ip(&state, request.headers(), peer.map(Extension).as_ref());
    let parsed = ip.addr.parse::<std::net::IpAddr>().ok();
    // A poisoned lock (a panic while the policy was held) must not switch the
    // filter off: read the value anyway. `unwrap_or(true)` would fail *open*,
    // which is the one direction this check must never take.
    let allowed = state
        .policy
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .allows(parsed);
    if !allowed {
        if path.starts_with("/api/") {
            return crate::http::api_error(
                StatusCode::FORBIDDEN,
                "diese Adresse ist nicht im Adressfilter der Einstellungen — \
                 ein Administrator muss sie unter /settings freigeben",
            );
        }
        return html(
            StatusCode::FORBIDDEN,
            view::notice(
                "Nicht erlaubt",
                "Adresse nicht erlaubt",
                "Diese Adresse ist nicht im Adressfilter der Einstellungen. \
                 Ein Administrator muss sie unter /settings freigeben.",
                "/",
                "Zum Dashboard",
            ),
        );
    }

    next.run(request).await
}

/// Axum only accepts async handlers, so the shared 404 builder gets a shim.
async fn fallback() -> Response {
    crate::http::not_found()
}
