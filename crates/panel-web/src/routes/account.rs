//! First-run wizard, login and logout.
//!
//! Both forms are unauthenticated and therefore use the double-submit cookie
//! (`rp_csrf`) instead of a session-derived token.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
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
use crate::view::{self, Flash, Page};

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
        .and_then(|()| auth::validate_password(username, &form.password, &form.password_confirm))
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

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Konto");
    html(
        status,
        view::account(
            &page,
            &csrf,
            &session.user,
            &sessions,
            &session.id,
            flash.as_ref(),
            error,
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

    if let Err(message) = auth::validate_password(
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
