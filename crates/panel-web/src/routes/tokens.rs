//! `/account/tokens`: API tokens for machine callers.
//!
//! A token is created here, shown exactly once, and never again — the database
//! only keeps its SHA-256. The scopes are clamped to the role of the owner, so
//! an operator cannot mint an admin token by editing the form.
//!
//! Admins see every token, not just their own: a token that keeps working after
//! its owner left the team is an incident, and it has to be visible.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use serde::Deserialize;

use crate::auth;
use crate::db::ApiToken;
use crate::http::{html, internal_error, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_session, page_for};
use crate::state::{self, Scope, SharedState};
use crate::view::{self, Flash, Nav};

/// Upper bound for a token label; the field is a name, not a description.
pub const MAX_NAME_LEN: usize = 40;
/// Longest expiry the form offers.
pub const MAX_EXPIRY_DAYS: u32 = 365 * 5;

#[derive(Debug, Deserialize)]
pub struct CreateForm {
    pub csrf: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub scope_write: Option<String>,
    #[serde(default)]
    pub scope_admin: Option<String>,
    /// Empty or `0` means "no expiry".
    #[serde(default)]
    pub expires_days: String,
}

impl CreateForm {
    /// The requested scopes, trimmed to `role`.
    ///
    /// `read` is always included: a token without any scope could authenticate
    /// but do nothing, which is a support case, not a feature.
    pub fn scopes(&self, role: &str) -> Vec<Scope> {
        let ceiling = Scope::ceiling(role);
        let mut wanted = vec![Scope::Read];
        if self.scope_write.is_some() {
            wanted.push(Scope::Write);
        }
        if self.scope_admin.is_some() {
            wanted.push(Scope::Admin);
        }
        wanted.retain(|scope| ceiling.contains(scope));
        wanted
    }

    /// Days until expiry, `None` for "never".
    pub fn expires_days(&self) -> Result<Option<u32>, &'static str> {
        let raw = self.expires_days.trim();
        if raw.is_empty() {
            return Ok(None);
        }
        let days: u32 = raw
            .parse()
            .map_err(|_| "Die Laufzeit muss eine ganze Zahl in Tagen sein.")?;
        if days == 0 {
            return Ok(None);
        }
        if days > MAX_EXPIRY_DAYS {
            return Err("Die Laufzeit darf höchstens 1825 Tage betragen.");
        }
        Ok(Some(days))
    }
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub csrf: String,
    /// Decimal row id; parsed strictly so a form cannot address "all".
    #[serde(default)]
    pub id: String,
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("revoked"), _) => Some(Flash {
            ok: true,
            text: "Token widerrufen. Er funktioniert ab sofort nicht mehr.",
        }),
        (_, Some("notfound")) => Some(Flash {
            ok: false,
            text: "Diesen Token gibt es nicht (mehr) oder er gehört einem anderen Konto.",
        }),
        _ => None,
    }
}

async fn render(
    state: &SharedState,
    session: &state::Session,
    flash: Option<Flash<'static>>,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let own = match state.db.api_tokens(Some(session.user.id)).await {
        Ok(tokens) => tokens,
        Err(err) => return internal_error(&err),
    };
    let others: Option<Vec<ApiToken>> = if session.is_admin() {
        match state.db.api_tokens(None).await {
            Ok(all) => Some(
                all.into_iter()
                    .filter(|token| token.user_id != session.user.id)
                    .collect(),
            ),
            Err(err) => return internal_error(&err),
        }
    } else {
        None
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "API-Token", Nav::Account);
    let now = crate::db::unix_now();
    html(
        status,
        view::tokens_page(
            &page,
            &csrf,
            &view::TokensView {
                own: &own,
                others: others.as_deref(),
                now,
                limit: MAX_EXPIRY_DAYS,
            },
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
    render(&state, &session, flash(&query), None, StatusCode::OK).await
}

pub async fn create(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CreateForm>,
) -> Response {
    let (session, ip) = match guard_session(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return render(
            &state,
            &session,
            None,
            Some("Der Name muss zwischen 1 und 40 Zeichen lang sein."),
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
    }
    let expires_days = match form.expires_days() {
        Ok(days) => days,
        Err(message) => {
            return render(
                &state,
                &session,
                None,
                Some(message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await
        }
    };

    let scopes = form.scopes(&session.user.role);
    let scope_names: Vec<String> = scopes.iter().map(|s| s.as_str().to_string()).collect();
    let secret = auth::new_api_token();
    let hash = auth::api_token_hash(&secret);
    let now = crate::db::unix_now();
    let expires_at = expires_days.map(|days| now + i64::from(days) * 86_400);

    if let Err(err) = state
        .db
        .create_api_token(session.user.id, name, &hash, &scope_names, now, expires_at)
        .await
    {
        return internal_error(&err);
    }

    audit(
        &state,
        &session.user.username,
        "api_token_create",
        Some(name),
        Some(&format!(
            "scopes {}; {}",
            scope_names.join(","),
            match expires_days {
                Some(days) => format!("{days} Tage"),
                None => "unbegrenzt".to_string(),
            }
        )),
        &ip,
    )
    .await;

    // The only moment the secret exists in a response. `no-store` is on every
    // HTML answer, so it cannot end up in a browser cache either.
    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "API-Token", Nav::Account);
    html(
        StatusCode::OK,
        view::token_created(&page, name, &secret, &scope_names, &ip),
    )
}

pub async fn revoke(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let (session, ip) = match guard_session(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let Ok(id) = form.id.trim().parse::<i64>() else {
        return redirect("/account/tokens?err=notfound");
    };
    // An admin may revoke any token; everybody else only their own.
    let owner = (!session.is_admin()).then_some(session.user.id);
    match state.db.delete_api_token(id, owner).await {
        Ok(true) => {
            audit(
                &state,
                &session.user.username,
                "api_token_revoke",
                Some(&id.to_string()),
                None,
                &ip,
            )
            .await;
            redirect("/account/tokens?ok=revoked")
        }
        Ok(false) => redirect("/account/tokens?err=notfound"),
        Err(err) => internal_error(&err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> CreateForm {
        CreateForm {
            csrf: "x".into(),
            name: "cli".into(),
            scope_write: Some("on".into()),
            scope_admin: Some("on".into()),
            expires_days: String::new(),
        }
    }

    #[test]
    fn scopes_are_clamped_to_the_role() {
        assert_eq!(
            form().scopes("admin"),
            vec![Scope::Read, Scope::Write, Scope::Admin]
        );
        assert_eq!(form().scopes("operator"), vec![Scope::Read, Scope::Write]);
        assert_eq!(form().scopes("viewer"), vec![Scope::Read]);
    }

    #[test]
    fn read_is_always_part_of_a_token() {
        let mut only_write = form();
        only_write.scope_write = Some("on".into());
        assert!(only_write.scopes("operator").contains(&Scope::Read));
    }

    #[test]
    fn expiry_is_optional_and_bounded() {
        assert_eq!(form().expires_days(), Ok(None));

        let mut zero = form();
        zero.expires_days = "0".into();
        assert_eq!(zero.expires_days(), Ok(None));

        let mut thirty = form();
        thirty.expires_days = "30".into();
        assert_eq!(thirty.expires_days(), Ok(Some(30)));

        let mut too_long = form();
        too_long.expires_days = "9999".into();
        assert!(too_long.expires_days().is_err());

        let mut word = form();
        word.expires_days = "bald".into();
        assert!(word.expires_days().is_err());
    }
}
