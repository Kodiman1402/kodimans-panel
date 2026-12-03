//! Account management (admins only): create, re-role and delete accounts.
//!
//! Every mutation is a POST with a session-bound CSRF token. Two invariants are
//! enforced in SQL as well as in the UI: there is always at least one admin, and
//! nobody can change or delete their own account here.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::auth;
use crate::db::{unix_now, UserRow};
use crate::http::{forbidden, html, internal_error, not_found, redirect};
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, Session, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Default, Deserialize)]
pub struct UsersQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct NewUserForm {
    pub csrf: String,
    pub username: String,
    #[serde(default)]
    pub role: String,
    pub password: String,
    pub password_confirm: String,
}

#[derive(Debug, Deserialize)]
pub struct RoleForm {
    pub csrf: String,
    #[serde(default)]
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnly {
    pub csrf: String,
}

/// Redirect feedback; fixed strings only, query input is never rendered.
fn users_flash(query: &UsersQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("created"), _) => Some(Flash {
            ok: true,
            text: "Benutzer angelegt.",
        }),
        (Some("role"), _) => Some(Flash {
            ok: true,
            text: "Rolle geändert. Die Änderung gilt sofort, auch für laufende Sitzungen.",
        }),
        (Some("deleted"), _) => Some(Flash {
            ok: true,
            text: "Benutzer gelöscht. Seine Sitzungen sind damit beendet.",
        }),
        (_, Some("lastadmin")) => Some(Flash {
            ok: false,
            text: "Der letzte Administrator kann weder herabgestuft noch gelöscht werden.",
        }),
        (_, Some("self")) => Some(Flash {
            ok: false,
            text: "Das eigene Konto lässt sich hier nicht ändern — nutze „Konto“.",
        }),
        (_, Some("missing")) => Some(Flash {
            ok: false,
            text: "Der Benutzer existiert nicht mehr.",
        }),
        (_, Some("role")) => Some(Flash {
            ok: false,
            text: "Unbekannte Rolle.",
        }),
        _ => None,
    }
}

async fn render(
    state: &AppState,
    session: &Session,
    status: StatusCode,
    flash: Option<Flash<'_>>,
    draft_username: &str,
    draft_role: &str,
    error: Option<&str>,
) -> Response {
    let users = match state.db.list_users().await {
        Ok(users) => users,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Benutzer", Nav::Users);
    html(
        status,
        view::users(
            &page,
            &csrf,
            &users,
            &session.user.username,
            &view::UserDraft {
                username: draft_username,
                role: draft_role,
            },
            error,
            flash.as_ref(),
        ),
    )
}

pub async fn list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<UsersQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.is_admin() {
        return forbidden();
    }

    render(
        &state,
        &session,
        StatusCode::OK,
        users_flash(&query),
        "",
        "",
        None,
    )
    .await
}

pub async fn create(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<NewUserForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let username = form.username.trim();
    if let Err(message) = auth::validate_username(username)
        .and_then(|()| state.validate_password(username, &form.password, &form.password_confirm))
    {
        return render(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            username,
            &form.role,
            Some(&message),
        )
        .await;
    }

    let role = match form.role.trim() {
        "" => "viewer",
        role => role,
    };
    if !view::ROLES.contains(&role) {
        return render(
            &state,
            &session,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            username,
            &form.role,
            Some("Unbekannte Rolle."),
        )
        .await;
    }

    match state.db.find_user(username).await {
        Ok(Some(_)) => {
            return render(
                &state,
                &session,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                username,
                role,
                Some("Dieser Benutzername ist bereits vergeben."),
            )
            .await
        }
        Ok(None) => {}
        Err(err) => return internal_error(&err),
    }

    let hash = match auth::hash_password(&form.password) {
        Ok(hash) => hash,
        Err(err) => return internal_error(&anyhow::anyhow!(err)),
    };

    let user = match state
        .db
        .create_user(username, &hash, role, unix_now())
        .await
    {
        Ok(user) => user,
        Err(err) => {
            tracing::error!(error = %err, username, "cannot create user");
            return render(
                &state,
                &session,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                username,
                role,
                Some("Das Konto konnte nicht angelegt werden. Bitte erneut versuchen."),
            )
            .await;
        }
    };

    audit(
        &state,
        &session.user.username,
        "user_create",
        Some(&user.username),
        Some(&format!("role: {role}")),
        &ip,
    )
    .await;
    tracing::info!(actor = %session.user.username, user = %user.username, role, "user created");

    redirect("/users?ok=created")
}

pub async fn change_role(
    State(state): State<SharedState>,
    Path(id): Path<i64>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RoleForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let role = form.role.trim();
    if !view::ROLES.contains(&role) {
        return redirect("/users?err=role");
    }

    let target = match state.db.user_by_id(id).await {
        Ok(Some(target)) => target,
        Ok(None) => return redirect("/users?err=missing"),
        Err(err) => return internal_error(&err),
    };
    if target.id == session.user.id {
        return redirect("/users?err=self");
    }

    match state.db.set_user_role(id, role, unix_now()).await {
        Ok(true) => {
            audit(
                &state,
                &session.user.username,
                "user_role",
                Some(&target.username),
                Some(&format!("{} -> {role}", target.role)),
                &ip,
            )
            .await;
            redirect("/users?ok=role")
        }
        Ok(false) => redirect("/users?err=lastadmin"),
        Err(err) => internal_error(&err),
    }
}

/// The account to delete, or the response explaining why there is none.
async fn target_user(state: &AppState, id: i64) -> Result<UserRow, Box<Response>> {
    let users = state
        .db
        .list_users()
        .await
        .map_err(|err| Box::new(internal_error(&err)))?;
    users
        .into_iter()
        .find(|user| user.id == id)
        .ok_or_else(|| Box::new(not_found()))
}

pub async fn delete_confirm(
    State(state): State<SharedState>,
    Path(id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.is_admin() {
        return forbidden();
    }
    if session.user.id == id {
        return redirect("/users?err=self");
    }

    let target = match target_user(&state, id).await {
        Ok(target) => target,
        Err(response) => return *response,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Benutzer löschen", Nav::Users);
    html(StatusCode::OK, view::user_delete(&page, &csrf, &target))
}

pub async fn destroy(
    State(state): State<SharedState>,
    Path(id): Path<i64>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnly>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    if session.user.id == id {
        return redirect("/users?err=self");
    }

    let target = match state.db.user_by_id(id).await {
        Ok(Some(target)) => target,
        Ok(None) => return redirect("/users?err=missing"),
        Err(err) => return internal_error(&err),
    };

    match state.db.delete_user(id).await {
        Ok(true) => {
            audit(
                &state,
                &session.user.username,
                "user_delete",
                Some(&target.username),
                Some(&format!("role: {}", target.role)),
                &ip,
            )
            .await;
            redirect("/users?ok=deleted")
        }
        Ok(false) => redirect("/users?err=lastadmin"),
        Err(err) => internal_error(&err),
    }
}
