//! Shared application state, session resolution and daemon access.
//!
//! Everything that talks to `paneld` goes through [`call`], so there is exactly
//! one place that knows about the socket, the token and the error mapping.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::Result;
use axum::extract::{ConnectInfo, Extension};
use axum::http::{header, HeaderMap};
use panel_ipc::{Client, DiagnoseReport, IpcError, Request, Response as IpcResponse, RpcError};
use panel_system::{Config, Layout};

use crate::auth::{self, LoginThrottle, SESSION_COOKIE};
use crate::db::{unix_now, Db, User};
use crate::hook::HookLimiter;

pub struct AppState {
    pub config: Config,
    pub layout: Layout,
    /// IPC token as read at startup. Only a fallback: [`call`] prefers the file
    /// on disk, because `paneld` writes a new token when it restarts.
    pub token: Option<String>,
    pub db: Db,
    /// Server secret for CSRF derivation, persisted in `settings`.
    pub secret: String,
    pub throttle: LoginThrottle,
    /// Cooldown per site for webhook deploys (see [`crate::hook`]).
    pub hooks: HookLimiter,
}

/// A resolved login session.
#[derive(Debug, Clone)]
pub struct Session {
    pub user: User,
    /// Hash of the cookie value, i.e. the `sessions.id` column.
    pub id: String,
}

impl Session {
    /// CSRF token bound to this session (`logout`, site forms).
    pub fn csrf(&self, state: &AppState) -> String {
        auth::csrf_token(&state.secret, &self.id)
    }

    /// `viewer` accounts may look, but not change anything.
    pub fn can_write(&self) -> bool {
        matches!(self.user.role.as_str(), "admin" | "operator")
    }

    /// Only admins may manage accounts and roles.
    pub fn is_admin(&self) -> bool {
        self.user.role == "admin"
    }
}

/// Look up the session cookie and resolve it against the database.
pub async fn session(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    let cookie = headers.get(header::COOKIE).and_then(|v| v.to_str().ok());
    let token = auth::cookie_value(cookie, SESSION_COOKIE)?;
    if token.is_empty() {
        return None;
    }

    let id = auth::session_id_for(&token);
    let user = state.db.session_user(&id, unix_now()).await.ok()??;
    Some(Session { user, id })
}

/// Create a session row and return the `Set-Cookie` value for the client.
pub async fn start_session(
    state: &AppState,
    user: &User,
    ip: &str,
    headers: &HeaderMap,
) -> Result<String> {
    let token = auth::new_token();
    let id = auth::session_id_for(&token);
    let now = unix_now();
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let secure = crate::http::secure_request(state, headers);

    state
        .db
        .create_session(
            &id,
            user.id,
            now,
            now + auth::SESSION_TTL_SECS,
            Some(ip),
            agent,
        )
        .await?;
    state.db.mark_login(user.id, now).await?;

    Ok(auth::session_cookie(&token, secure))
}

/// Why a daemon call failed.
#[derive(Debug)]
pub enum DaemonError {
    /// Socket missing, connection refused or the token was rejected.
    Unavailable(String),
    /// The daemon answered with a structured error (`nginx -t` failed, ...).
    Remote(RpcError),
    /// Unexpected response shape: a bug, not a user error.
    Unexpected(String),
}

impl DaemonError {
    pub fn message(&self) -> String {
        match self {
            DaemonError::Unavailable(detail) => detail.clone(),
            DaemonError::Remote(err) => format!("{}: {}", err.code, err.message),
            DaemonError::Unexpected(detail) => detail.clone(),
        }
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, DaemonError::Unavailable(_))
    }
}

/// Read the IPC token from disk.
///
/// `paneld` writes it on its first start, so on a cold boot the UI may come up
/// before the file exists — and both units race, because `Type=simple` tells
/// systemd nothing about readiness. The token is therefore re-read on demand
/// instead of being cached from startup, otherwise a lost race would leave the
/// UI reporting the daemon as unreachable until `panel-web` restarts.
fn token_from_disk(path: &std::path::Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(raw) if !raw.trim().is_empty() => Some(raw.trim().to_string()),
        _ => None,
    }
}

/// The token to authenticate the next call with.
///
/// The file wins over the copy from startup: `paneld` generates a new token on
/// every start, so a cached one turns every request into an authentication
/// error after `systemctl restart paneld` — the UI would report the daemon as
/// unreachable until `panel-web` restarted too. Reading it per call costs one
/// `open(2)` on tmpfs, which is nothing next to the socket round trip. The
/// startup value stays as the fallback for a token file that is not reachable
/// from here (tests) or has disappeared.
fn token_for_call(path: &std::path::Path, cached: Option<&str>) -> Option<String> {
    token_from_disk(path).or_else(|| cached.map(str::to_string))
}

/// Send one request to `paneld` on a fresh connection.
///
/// One connection per request keeps the web layer stateless; the daemon forks a
/// task per connection, so the overhead is a `connect(2)` on a unix socket.
pub async fn call(
    state: &AppState,
    request: &Request,
) -> std::result::Result<IpcResponse, DaemonError> {
    let socket = state.layout.socket_path();
    let token =
        token_for_call(&state.layout.token_path(), state.token.as_deref()).ok_or_else(|| {
            DaemonError::Unavailable(format!(
                "Kein IPC-Token unter {} — paneld wurde noch nicht gestartet.",
                state.layout.token_path().display()
            ))
        })?;

    let mut client = Client::connect(&socket, &token).await.map_err(|err| {
        DaemonError::Unavailable(format!(
            "paneld nicht erreichbar ({}): {err}",
            socket.display()
        ))
    })?;

    client.call(request).await.map_err(|err| match err {
        IpcError::Remote(remote) => DaemonError::Remote(remote),
        other => DaemonError::Unavailable(format!("Verbindung zu paneld verloren: {other}")),
    })
}

pub async fn diagnose(state: &AppState) -> std::result::Result<DiagnoseReport, DaemonError> {
    match call(state, &Request::Diagnose).await? {
        IpcResponse::Diagnose(report) => Ok(report),
        other => Err(DaemonError::Unexpected(format!(
            "unerwartete Antwort vom Daemon: {other:?}"
        ))),
    }
}

/// Where a request came from.
///
/// Directly connected, `panel-web` only ever sees the loopback address of the
/// reverse proxy: every client would look the same. The real address therefore
/// comes from a header, and only if the operator opted in with `trust_proxy`,
/// because anything that can reach the loopback port could send that header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIp {
    /// Address for logs, audit rows and the per-client login lockout.
    pub addr: String,
    /// `true` when [`ClientIp::addr`] is a real client address taken from the
    /// proxy. `false` means it is the peer address, which behind the proxy is
    /// `127.0.0.1` for every client — callers must not key anything per client
    /// on that.
    pub forwarded: bool,
}

/// Client address for logs, audit and the login lockout.
pub fn client_ip(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<&Extension<ConnectInfo<SocketAddr>>>,
) -> ClientIp {
    let socket = peer.map(|Extension(info)| info.0.ip());

    // The process refuses to bind anything but loopback (see `main`), so a
    // forwarded header is only believable when the caller is that local proxy.
    if state.config.trust_proxy && socket.is_some_and(|ip| ip.is_loopback()) {
        if let Some(addr) = forwarded_addr(headers) {
            return ClientIp {
                addr,
                forwarded: true,
            };
        }
    }

    ClientIp {
        addr: socket
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unbekannt".to_string()),
        forwarded: false,
    }
}

/// The address the reverse proxy reports for this request.
///
/// nginx overwrites `X-Real-IP` with `$remote_addr` but only *appends* to
/// `X-Forwarded-For` (`$proxy_add_x_forwarded_for`). In the latter the first hop
/// is whatever the client sent, so the last hop is the proxy's own observation:
/// `X-Forwarded-For: 1.1.1.1` from a client therefore cannot pass for the client.
/// Anything that is not an IP address is ignored instead of being stored.
fn forwarded_addr(headers: &HeaderMap) -> Option<String> {
    if let Some(addr) = header_ip(headers, "x-real-ip") {
        return Some(addr);
    }
    let chain = headers.get("x-forwarded-for")?.to_str().ok()?;
    chain.rsplit(',').find_map(parse_ip)
}

fn header_ip(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_ip)
}

fn parse_ip(value: &str) -> Option<String> {
    value.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// The state is shared by every request; cloning the `Arc` is cheap.
pub type SharedState = Arc<AppState>;

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn token_from_disk_reads_the_trimmed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ipc.token");
        std::fs::write(&path, "deadbeef\n").unwrap();
        assert_eq!(token_from_disk(&path).as_deref(), Some("deadbeef"));
    }

    #[test]
    fn token_from_disk_treats_empty_and_missing_as_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ipc.token");
        // A cold boot: paneld has not written the token yet.
        assert_eq!(token_from_disk(&path), None);
        std::fs::write(&path, "   \n").unwrap();
        assert_eq!(token_from_disk(&path), None);
    }

    #[test]
    fn the_token_file_wins_over_the_startup_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ipc.token");
        // paneld restarted and wrote a new token: the stale copy must not win.
        std::fs::write(&path, "neu\n").unwrap();
        assert_eq!(token_for_call(&path, Some("alt")).as_deref(), Some("neu"));
        // Nothing on disk: the startup value is still better than nothing.
        std::fs::remove_file(&path).unwrap();
        assert_eq!(token_for_call(&path, Some("alt")).as_deref(), Some("alt"));
        assert_eq!(token_for_call(&path, None), None);
        // An empty file counts as absent, so the fallback applies again.
        std::fs::write(&path, "\n").unwrap();
        assert_eq!(token_for_call(&path, Some("alt")).as_deref(), Some("alt"));
    }

    #[test]
    fn forwarded_addresses_prefer_the_proxy_own_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(forwarded_addr(&headers), None);

        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.7"));
        assert_eq!(forwarded_addr(&headers).as_deref(), Some("203.0.113.7"));

        // A client that sends its own chain cannot override `X-Real-IP`.
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 203.0.113.7"),
        );
        assert_eq!(forwarded_addr(&headers).as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn forwarded_addresses_use_the_last_hop_of_a_chain() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, 198.51.100.9, 203.0.113.7"),
        );
        // The first hops are whatever the client sent; nginx appends the rest.
        assert_eq!(forwarded_addr(&headers).as_deref(), Some("203.0.113.7"));

        headers.insert("x-forwarded-for", HeaderValue::from_static("2001:db8::1"));
        assert_eq!(forwarded_addr(&headers).as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn forwarded_addresses_ignore_what_is_not_an_address() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("vom-proxy"));
        assert_eq!(forwarded_addr(&headers), None);

        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.1.1.1, unbekannt"),
        );
        // The believable hop of the chain still counts.
        assert_eq!(forwarded_addr(&headers).as_deref(), Some("1.1.1.1"));

        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.7:4711"));
        // A port makes it a socket, not an address: fall back to the chain.
        assert_eq!(forwarded_addr(&headers).as_deref(), Some("1.1.1.1"));
    }
}
