//! First-run wizard, login and logout.
//!
//! Both forms are unauthenticated and therefore use the double-submit cookie
//! (`rp_csrf`) instead of a session-derived token.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::auth::{self, CSRF_COOKIE};
use crate::db::unix_now;
use crate::http::{
    csrf_failure, csrf_matches, html, internal_error, redirect, secure_request, with_cookie,
};
use crate::routes::{audit, guard_session, page_for};
use crate::state::{self, AppState, Session, SharedState};
use crate::totp;
use crate::view::{self, AccountTwoFactor, Flash, Nav, Page, TwoFactorView};

/// Name shown in the authenticator app.
const TOTP_ISSUER: &str = "Kodimans Server Panel";

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
    pub csrf: String,
}

#[derive(Debug, Deserialize)]
pub struct SetupForm {
    pub username: String,
    pub password: String,
    pub password_confirm: String,
    pub csrf: String,
}

#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    pub csrf: String,
}

fn anonymous_page<'a>(state: &'a AppState, title: &'a str) -> Page<'a> {
    Page {
        title,
        profile: state.config.profile.as_str(),
        user: None,
        role: None,
        csrf: None,
        nav: Nav::None,
    }
}

pub async fn setup_page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    match state.db.user_count().await {
        Ok(0) => {}
        Ok(_) => return redirect("/login"),
        Err(err) => return internal_error(&err),
    }

    let csrf = auth::new_token();
    let page = anonymous_page(&state, "Einrichtung");

    with_cookie(
        html(StatusCode::OK, view::setup(&page, &csrf, "", None)),
        auth::csrf_cookie(&csrf, secure_request(&state, &headers)),
    )
}

pub async fn setup_submit(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SetupForm>,
) -> Response {
    let ip = state::client_ip(&state, &headers, peer.as_ref()).addr;

    if !csrf_matches(&headers, &form.csrf, CSRF_COOKIE) {
        return csrf_failure();
    }

    match state.db.user_count().await {
        Ok(0) => {}
        Ok(_) => {
            return html(
                StatusCode::CONFLICT,
                view::notice(
                    "Bereits eingerichtet",
                    "Bereits eingerichtet",
                    "Es existiert bereits ein Benutzer. Bitte melde dich an.",
                    "/login",
                    "Zur Anmeldung",
                ),
            )
        }
        Err(err) => return internal_error(&err),
    }

    let username = form.username.trim();
    if let Err(message) = auth::validate_username(username)
        .and_then(|()| state.validate_password(username, &form.password, &form.password_confirm))
    {
        return setup_error(&state, &headers, username, &message);
    }

    let hash = match auth::hash_password(&form.password) {
        Ok(hash) => hash,
        Err(err) => return internal_error(&anyhow::anyhow!(err)),
    };

    let now = crate::db::unix_now();
    let user = match state.db.create_user(username, &hash, "admin", now).await {
        Ok(user) => user,
        Err(err) => {
            tracing::error!(error = %err, "cannot create the initial admin");
            return setup_error(
                &state,
                &headers,
                username,
                "Das Konto konnte nicht angelegt werden. Bitte erneut versuchen.",
            );
        }
    };

    let _ = state
        .db
        .audit(
            &user.username,
            "setup",
            None,
            Some("initial admin"),
            Some(&ip),
        )
        .await;
    tracing::info!(user = %user.username, "initial admin created");

    match state::start_session(&state, &user, &ip, &headers).await {
        Ok(cookie) => with_cookie(redirect("/"), cookie),
        Err(err) => internal_error(&err),
    }
}

fn setup_error(state: &AppState, headers: &HeaderMap, username: &str, message: &str) -> Response {
    let csrf = auth::new_token();
    let page = anonymous_page(state, "Einrichtung");

    with_cookie(
        html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::setup(&page, &csrf, username, Some(message)),
        ),
        auth::csrf_cookie(&csrf, secure_request(state, headers)),
    )
}

pub async fn login_page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if state::session(&state, &headers).await.is_some() {
        return redirect("/");
    }
    // A password was already accepted; the only missing piece is the code.
    if pending_user(&state, &headers).is_some() {
        return redirect("/login/2fa");
    }

    match state.db.user_count().await {
        Ok(0) => return redirect("/setup"),
        Ok(_) => {}
        Err(err) => return internal_error(&err),
    }

    let csrf = auth::new_token();
    let page = anonymous_page(&state, "Anmelden");

    with_cookie(
        html(StatusCode::OK, view::login(&page, &csrf, "", None)),
        auth::csrf_cookie(&csrf, secure_request(&state, &headers)),
    )
}

pub async fn login_submit(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let client = state::client_ip(&state, &headers, peer.as_ref());
    let ip = client.addr.as_str();

    if !csrf_matches(&headers, &form.csrf, CSRF_COOKIE) {
        return csrf_failure();
    }

    let username = form.username.trim();
    let account = auth::account_key(username, ip);
    // Second bucket: one client across all accounts, so rotating the username
    // does not hand out a fresh allowance per guess. It needs a real client
    // address — without one every request looks like the proxy, and a single
    // attacker could lock out everybody.
    let by_client = client.forwarded.then(|| auth::client_key(ip));

    let wait = state.throttle.locked_for(&account).or_else(|| {
        by_client
            .as_deref()
            .and_then(|key| state.throttle.locked_for(key))
    });

    if let Some(wait) = wait {
        let seconds = wait.as_secs().max(1);
        tracing::warn!(ip = %ip, user = %username, seconds, "login locked out");
        return html(
            StatusCode::TOO_MANY_REQUESTS,
            view::notice(
                "Zu viele Versuche",
                "Kurzzeitig gesperrt",
                &format!(
                    "Zu viele Fehlversuche. Ein neuer Versuch ist in {seconds} Sekunden möglich."
                ),
                "/login",
                "Zurück zur Anmeldung",
            ),
        );
    }

    let found = state.db.find_user(username).await.unwrap_or(None);

    // Hash even when the user does not exist so that response times do not
    // reveal whether a username is known.
    let (verified, user) = match found {
        Some(user) => (
            auth::verify_password(&user.password_hash, &form.password),
            Some(user),
        ),
        None => {
            let _ = auth::hash_password(&form.password);
            (false, None)
        }
    };

    let Some(user) = user.filter(|_| verified) else {
        state.throttle.record_failure(&account);
        if let Some(key) = &by_client {
            state.throttle.record_failure(key);
        }
        let _ = state
            .db
            .audit(username, "login_failed", None, None, Some(ip))
            .await;

        return login_error(
            &state,
            &headers,
            username,
            "Benutzername oder Passwort ist falsch.",
        );
    };

    state.throttle.record_success(&account);
    if let Some(key) = &by_client {
        state.throttle.record_success(key);
    }

    // With a confirmed secret the password is only the first factor: the
    // response carries a five-minute pending cookie, never a session.
    if user.totp_confirmed_at.is_some() {
        let expires_at = unix_now() + auth::PENDING_TTL_SECS;
        let value = auth::pending_value(&state.secret, user.id, expires_at);
        let _ = state
            .db
            .audit(&user.username, "login_2fa_challenge", None, None, Some(ip))
            .await;
        return with_cookie(
            redirect("/login/2fa"),
            auth::pending_cookie(&value, secure_request(&state, &headers)),
        );
    }

    match state::start_session(&state, &user, ip, &headers).await {
        Ok(cookie) => {
            let _ = state
                .db
                .audit(&user.username, "login", None, None, Some(ip))
                .await;
            tracing::info!(user = %user.username, ip = %ip, "login succeeded");
            with_cookie(redirect("/"), cookie)
        }
        Err(err) => internal_error(&err),
    }
}

fn login_error(state: &AppState, headers: &HeaderMap, username: &str, message: &str) -> Response {
    let csrf = auth::new_token();
    let page = anonymous_page(state, "Anmelden");

    with_cookie(
        html(
            StatusCode::UNAUTHORIZED,
            view::login(&page, &csrf, username, Some(message)),
        ),
        auth::csrf_cookie(&csrf, secure_request(state, headers)),
    )
}

/// The account a pending cookie points at, while its signature is valid.
fn pending_user(state: &AppState, headers: &HeaderMap) -> Option<i64> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    let value = auth::cookie_value(Some(raw), auth::PENDING_COOKIE)?;
    auth::pending_user(&state.secret, &value, unix_now())
}

/// Second login step: the password was correct, the code is missing.
pub async fn login_two_factor_page(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    let Some(user_id) = pending_user(&state, &headers) else {
        return redirect("/login");
    };
    match state.db.user_by_id(user_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return with_cookie(
                redirect("/login"),
                auth::clear_pending_cookie(secure_request(&state, &headers)),
            )
        }
        Err(err) => return internal_error(&err),
    }

    let csrf = auth::new_token();
    let page = anonymous_page(&state, "Bestätigung");
    with_cookie(
        html(StatusCode::OK, view::login_2fa(&page, &csrf, None)),
        auth::csrf_cookie(&csrf, secure_request(&state, &headers)),
    )
}

#[derive(Debug, Deserialize)]
pub struct TwoFactorLoginForm {
    pub csrf: String,
    pub code: String,
}

fn two_factor_login_error(state: &AppState, headers: &HeaderMap, message: &str) -> Response {
    let csrf = auth::new_token();
    let page = anonymous_page(state, "Bestätigung");
    with_cookie(
        html(
            StatusCode::UNAUTHORIZED,
            view::login_2fa(&page, &csrf, Some(message)),
        ),
        auth::csrf_cookie(&csrf, secure_request(state, headers)),
    )
}

/// The 30-second step a code belongs to, or `None` for a wrong or replayed code.
fn totp_step(secret: &str, code: &str, last_step: Option<i64>, now: i64) -> Option<i64> {
    let secret = totp::base32_decode(secret).ok()?;
    let code = totp::parse_code(code)?;
    totp::verify(&secret, code, now, last_step)
}

/// Burn a recovery code; `true` when it matched an unused one.
async fn use_recovery_code(
    state: &AppState,
    user_id: i64,
    raw: &str,
    now: i64,
) -> anyhow::Result<bool> {
    let normalized = totp::normalize_recovery_code(raw);
    if normalized.len() < 8 {
        return Ok(false);
    }
    for (id, hash) in state.db.recovery_codes(user_id).await? {
        if auth::verify_password(&hash, &normalized) {
            state.db.use_recovery_code(id, now).await?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub async fn login_two_factor_submit(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<TwoFactorLoginForm>,
) -> Response {
    let client = state::client_ip(&state, &headers, peer.as_ref());
    let ip = client.addr.as_str();

    if !csrf_matches(&headers, &form.csrf, CSRF_COOKIE) {
        return csrf_failure();
    }

    let Some(user_id) = pending_user(&state, &headers) else {
        return with_cookie(
            redirect("/login"),
            auth::clear_pending_cookie(secure_request(&state, &headers)),
        );
    };
    let user = match state.db.user_by_id(user_id).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return with_cookie(
                redirect("/login"),
                auth::clear_pending_cookie(secure_request(&state, &headers)),
            )
        }
        Err(err) => return internal_error(&err),
    };

    // The same buckets as the password step: an attacker who already knows the
    // password must not get an unlimited number of code guesses.
    let account = auth::account_key(&user.username, ip);
    let by_client = client.forwarded.then(|| auth::client_key(ip));
    let wait = state.throttle.locked_for(&account).or_else(|| {
        by_client
            .as_deref()
            .and_then(|key| state.throttle.locked_for(key))
    });
    if let Some(wait) = wait {
        let seconds = wait.as_secs().max(1);
        return two_factor_login_error(
            &state,
            &headers,
            &format!("Zu viele Fehlversuche. Ein neuer Versuch ist in {seconds} Sekunden möglich."),
        );
    }

    let now = unix_now();
    let accepted = match totp::parse_code(&form.code) {
        Some(_) => user
            .totp_secret
            .as_deref()
            .and_then(|secret| totp_step(secret, &form.code, user.totp_last_step, now)),
        None => match use_recovery_code(&state, user.id, &form.code, now).await {
            Ok(true) => Some(0),
            Ok(false) => None,
            Err(err) => return internal_error(&err),
        },
    };

    let Some(step) = accepted else {
        state.throttle.record_failure(&account);
        if let Some(key) = &by_client {
            state.throttle.record_failure(key);
        }
        let _ = state
            .db
            .audit(&user.username, "login_2fa_failed", None, None, Some(ip))
            .await;
        return two_factor_login_error(&state, &headers, "Der Code ist falsch oder abgelaufen.");
    };

    // A recovery code has no step; only a real TOTP code advances the counter.
    if step > 0 {
        if let Err(err) = state.db.set_totp_step(user.id, step).await {
            tracing::warn!(error = %err, "cannot store the TOTP step");
        }
    }

    state.throttle.record_success(&account);
    if let Some(key) = &by_client {
        state.throttle.record_success(key);
    }

    match state::start_session(&state, &user, ip, &headers).await {
        Ok(cookie) => {
            let _ = state
                .db
                .audit(&user.username, "login", None, Some("2fa"), Some(ip))
                .await;
            tracing::info!(user = %user.username, ip = %ip, "login succeeded with second factor");
            let response = with_cookie(redirect("/"), cookie);
            with_cookie(
                response,
                auth::clear_pending_cookie(secure_request(&state, &headers)),
            )
        }
        Err(err) => internal_error(&err),
    }
}

pub async fn logout(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return with_cookie(
            redirect("/login"),
            auth::clear_session_cookie(secure_request(&state, &headers)),
        );
    };

    if !auth::const_eq(&session.csrf(&state), &form.csrf) {
        return csrf_failure();
    }

    if let Err(err) = state.db.delete_session(&session.id).await {
        tracing::warn!(error = %err, "cannot delete session");
    }
    let _ = state
        .db
        .audit(&session.user.username, "logout", None, None, None)
        .await;

    with_cookie(
        redirect("/login"),
        auth::clear_session_cookie(secure_request(&state, &headers)),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct AccountQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PasswordForm {
    pub csrf: String,
    pub current_password: String,
    pub new_password: String,
    pub new_password_confirm: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub csrf: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub session: String,
}

/// Redirect feedback; fixed strings only, query input is never rendered.
fn account_flash(query: &AccountQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("password"), _) => Some(Flash {
            ok: true,
            text: "Passwort geändert. Alle anderen Sitzungen dieses Kontos wurden abgemeldet.",
        }),
        (Some("revoked"), _) => Some(Flash {
            ok: true,
            text: "Sitzung beendet.",
        }),
        (Some("2fa-off"), _) => Some(Flash {
            ok: true,
            text: "Zwei-Faktor-Authentifizierung deaktiviert. Alle anderen Sitzungen \
                   dieses Kontos wurden abgemeldet.",
        }),
        (_, Some("current")) => Some(Flash {
            ok: false,
            text: "Die aktuelle Sitzung lässt sich hier nicht beenden — nutze „Abmelden“.",
        }),
        (_, Some("missing")) => Some(Flash {
            ok: false,
            text: "Die Sitzung existiert nicht mehr.",
        }),
        (_, Some("invalid")) => Some(Flash {
            ok: false,
            text: "Die Anfrage war unvollständig.",
        }),
        _ => None,
    }
}

async fn render_account(
    state: &AppState,
    session: &Session,
    status: StatusCode,
    flash: Option<Flash<'_>>,
    error: Option<&str>,
) -> Response {
    let sessions = match state.db.list_sessions(session.user.id, unix_now()).await {
        Ok(sessions) => sessions,
        Err(err) => return internal_error(&err),
    };
    let recovery_left = state
        .db
        .recovery_codes_left(session.user.id)
        .await
        .unwrap_or(0);
    let two_factor = AccountTwoFactor {
        enabled: session.user.totp_confirmed_at.is_some(),
        pending: session.user.totp_secret.is_some() && session.user.totp_confirmed_at.is_none(),
        recovery_left,
        // Only the admin role is bound by `require_2fa_for_admins`; operators
        // and viewers keep every page without a second factor.
        required: state.config.require_2fa_for_admins && session.user.role == "admin",
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Konto", Nav::Account);
    html(
        status,
        view::account(
            &page,
            &csrf,
            &view::AccountView {
                user: &session.user,
                sessions: &sessions,
                current_id: &session.id,
                flash: flash.as_ref(),
                error,
                two_factor: &two_factor,
            },
        ),
    )
}

pub async fn account_page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<AccountQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    render_account(
        &state,
        &session,
        StatusCode::OK,
        account_flash(&query),
        None,
    )
    .await
}

pub async fn change_password(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    let (session, ip) = match guard_session(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    if !auth::verify_password(&session.user.password_hash, &form.current_password) {
        audit(
            &state,
            &session.user.username,
            "password_change_failed",
            None,
            None,
            &ip,
        )
        .await;
        return render_account(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some("Das aktuelle Passwort ist falsch."),
        )
        .await;
    }

    if form.new_password == form.current_password {
        return render_account(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some("Das neue Passwort muss sich vom bisherigen unterscheiden."),
        )
        .await;
    }

    if let Err(message) = state.validate_password(
        &session.user.username,
        &form.new_password,
        &form.new_password_confirm,
    ) {
        return render_account(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some(&message),
        )
        .await;
    }

    let hash = match auth::hash_password(&form.new_password) {
        Ok(hash) => hash,
        Err(err) => return internal_error(&anyhow::anyhow!(err)),
    };

    if let Err(err) = state
        .db
        .set_password(session.user.id, &hash, unix_now())
        .await
    {
        return internal_error(&err);
    }

    // A new password invalidates every other browser that still holds the old
    // credential; the session doing the change stays logged in.
    let revoked = match state
        .db
        .delete_other_sessions(session.user.id, &session.id)
        .await
    {
        Ok(revoked) => revoked,
        Err(err) => return internal_error(&err),
    };

    audit(
        &state,
        &session.user.username,
        "password_change",
        None,
        Some(&format!("sessions revoked: {revoked}")),
        &ip,
    )
    .await;
    tracing::info!(user = %session.user.username, revoked, "password changed");

    redirect("/account?ok=password")
}

pub async fn revoke_sessions(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let (session, ip) = match guard_session(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match form.scope.as_str() {
        "others" => {
            let revoked = match state
                .db
                .delete_other_sessions(session.user.id, &session.id)
                .await
            {
                Ok(revoked) => revoked,
                Err(err) => return internal_error(&err),
            };
            audit(
                &state,
                &session.user.username,
                "sessions_revoked",
                None,
                Some(&format!("others: {revoked}")),
                &ip,
            )
            .await;
            redirect("/account?ok=revoked")
        }
        "one" => {
            let id = form.session.trim();
            // The current session ends via /logout, never through this form.
            if id.is_empty() || id == session.id {
                return redirect("/account?err=current");
            }
            match state.db.delete_user_session(session.user.id, id).await {
                Ok(true) => {
                    audit(
                        &state,
                        &session.user.username,
                        "session_revoked",
                        Some(id),
                        None,
                        &ip,
                    )
                    .await;
                    redirect("/account?ok=revoked")
                }
                Ok(false) => redirect("/account?err=missing"),
                Err(err) => internal_error(&err),
            }
        }
        _ => redirect("/account?err=invalid"),
    }
}

/// Render `/account/2fa` from the *current* database row.
///
/// The session snapshot predates a setup or confirmation, so the page must not
/// render from it: after `start` the page has to show the new secret.
async fn render_two_factor(
    state: &AppState,
    session: &Session,
    status: StatusCode,
    error: Option<&str>,
    flash: Option<Flash<'_>>,
) -> Response {
    let user = match state.db.user_by_id(session.user.id).await {
        Ok(Some(user)) => user,
        Ok(None) => return redirect("/login"),
        Err(err) => return internal_error(&err),
    };
    let recovery_left = state.db.recovery_codes_left(user.id).await.unwrap_or(0);
    let enabled = user.totp_confirmed_at.is_some();
    // An unconfirmed secret is the setup in progress; never show one that is
    // already active (it is a credential, not a status label).
    let secret = user.totp_secret.as_deref().filter(|_| !enabled);
    let uri = secret.map(|secret| totp::otpauth_uri(TOTP_ISSUER, &user.username, secret));

    let csrf = session.csrf(state);
    let page = page_for(
        state,
        session,
        &csrf,
        "Zwei-Faktor-Authentifizierung",
        Nav::Account,
    );
    html(
        status,
        view::two_factor(
            &page,
            &csrf,
            &TwoFactorView {
                enabled,
                pending: secret.is_some(),
                recovery_left,
                required: state.config.require_2fa_for_admins && user.role == "admin",
                secret,
                uri: uri.as_deref(),
                error,
                flash: flash.as_ref(),
            },
        ),
    )
}

pub async fn two_factor_page(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    render_two_factor(&state, &session, StatusCode::OK, None, None).await
}

#[derive(Debug, Deserialize)]
pub struct TwoFactorStartForm {
    pub csrf: String,
}

/// Create a fresh secret. It stays inactive until a code confirms it.
pub async fn two_factor_start(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<TwoFactorStartForm>,
) -> Response {
    let (session, ip) = match guard_session(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    if session.user.totp_confirmed_at.is_some() {
        return render_two_factor(
            &state,
            &session,
            StatusCode::CONFLICT,
            Some("Zwei-Faktor-Authentifizierung ist bereits aktiv. Deaktiviere sie zuerst."),
            None,
        )
        .await;
    }

    let secret = totp::new_secret();
    if let Err(err) = state
        .db
        .start_totp(session.user.id, Some(&secret), unix_now())
        .await
    {
        return internal_error(&err);
    }
    audit(
        &state,
        &session.user.username,
        "totp_setup_started",
        None,
        None,
        &ip,
    )
    .await;

    render_two_factor(&state, &session, StatusCode::OK, None, None).await
}

#[derive(Debug, Deserialize)]
pub struct TwoFactorCodeForm {
    pub csrf: String,
    pub code: String,
}

/// Confirm the pending secret with its first valid code; answers with the
/// recovery codes, which are shown exactly once.
pub async fn two_factor_confirm(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<TwoFactorCodeForm>,
) -> Response {
    let (session, ip) = match guard_session(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let user = match state.db.user_by_id(session.user.id).await {
        Ok(Some(user)) => user,
        Ok(None) => return redirect("/login"),
        Err(err) => return internal_error(&err),
    };
    if user.totp_confirmed_at.is_some() {
        return redirect("/account/2fa");
    }
    let Some(secret) = user.totp_secret.as_deref() else {
        return render_two_factor(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("Es läuft keine Einrichtung — bitte zuerst „Einrichten“ wählen."),
            None,
        )
        .await;
    };

    let now = unix_now();
    let Some(step) = totp_step(secret, &form.code, user.totp_last_step, now) else {
        return render_two_factor(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("Der Code stimmt nicht. Prüfe die Uhrzeit des Telefons und versuche es erneut."),
            None,
        )
        .await;
    };

    // Hash the recovery codes *before* enabling 2FA: if Argon2 fails, the
    // account must not end up protected without a way back in.
    let codes = totp::new_recovery_codes();
    let mut hashes = Vec::with_capacity(codes.len());
    for code in &codes {
        match auth::hash_password(&totp::normalize_recovery_code(code)) {
            Ok(hash) => hashes.push(hash),
            Err(err) => return internal_error(&anyhow::anyhow!(err)),
        }
    }
    if let Err(err) = state.db.store_recovery_codes(user.id, &hashes).await {
        return internal_error(&err);
    }
    if let Err(err) = state.db.confirm_totp(user.id, now).await {
        return internal_error(&err);
    }
    if let Err(err) = state.db.set_totp_step(user.id, step).await {
        tracing::warn!(error = %err, "cannot store the TOTP step");
    }

    // A session that never saw the second factor must not outlive the change.
    let revoked = state
        .db
        .delete_other_sessions(user.id, &session.id)
        .await
        .unwrap_or(0);
    audit(
        &state,
        &session.user.username,
        "totp_enabled",
        None,
        Some(&format!("sessions revoked: {revoked}")),
        &ip,
    )
    .await;
    tracing::info!(user = %session.user.username, "two-factor authentication enabled");

    let csrf = session.csrf(&state);
    let page = page_for(
        &state,
        &session,
        &csrf,
        "Zwei-Faktor-Authentifizierung",
        Nav::Account,
    );
    html(StatusCode::OK, view::recovery_codes(&page, &codes))
}

#[derive(Debug, Deserialize)]
pub struct TwoFactorDisableForm {
    pub csrf: String,
    pub password: String,
    pub code: String,
}

/// Turn 2FA off. Password *and* a valid code are required, so a stolen session
/// alone cannot remove the second factor.
pub async fn two_factor_disable(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<TwoFactorDisableForm>,
) -> Response {
    let (session, ip) = match guard_session(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    if session.user.totp_confirmed_at.is_none() {
        return render_two_factor(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("Zwei-Faktor-Authentifizierung ist nicht aktiv."),
            None,
        )
        .await;
    }

    // `require_2fa_for_admins` would be one POST away from being void if the
    // session it protects could switch the factor off. The way out is the
    // config file and a restart — the same path that helps when the device is
    // lost, and the only one a stolen session cannot take.
    if state.config.require_2fa_for_admins && session.user.role == "admin" {
        audit(
            &state,
            &session.user.username,
            "totp_disable_failed",
            None,
            Some("required by configuration"),
            &ip,
        )
        .await;
        return render_two_factor(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some(
                "Der zweite Faktor ist für Admin-Konten Pflicht (require_2fa_for_admins) und \
                 lässt sich hier nicht abschalten. Wer ihn abbestellen will, entfernt den \
                 Schlüssel in panel.toml und startet panel-web neu.",
            ),
            None,
        )
        .await;
    }

    if !auth::verify_password(&session.user.password_hash, &form.password) {
        audit(
            &state,
            &session.user.username,
            "totp_disable_failed",
            None,
            Some("wrong password"),
            &ip,
        )
        .await;
        return render_two_factor(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("Das Passwort ist falsch."),
            None,
        )
        .await;
    }

    let now = unix_now();
    let valid = match totp::parse_code(&form.code) {
        Some(_) => session.user.totp_secret.as_deref().is_some_and(|secret| {
            totp_step(secret, &form.code, session.user.totp_last_step, now).is_some()
        }),
        None => match use_recovery_code(&state, session.user.id, &form.code, now).await {
            Ok(used) => used,
            Err(err) => return internal_error(&err),
        },
    };
    if !valid {
        return render_two_factor(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("Der Code ist falsch oder wurde bereits benutzt."),
            None,
        )
        .await;
    }

    if let Err(err) = state.db.clear_totp(session.user.id, now).await {
        return internal_error(&err);
    }
    let revoked = state
        .db
        .delete_other_sessions(session.user.id, &session.id)
        .await
        .unwrap_or(0);
    audit(
        &state,
        &session.user.username,
        "totp_disabled",
        None,
        Some(&format!("sessions revoked: {revoked}")),
        &ip,
    )
    .await;
    tracing::info!(user = %session.user.username, "two-factor authentication disabled");

    redirect("/account?ok=2fa-off")
}
