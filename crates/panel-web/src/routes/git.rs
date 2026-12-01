//! Git deploys: repository configuration, manual pull and the webhook.
//!
//! A site stores one repository plus branch. Saving the form never pulls by
//! itself; the `Speichern und ziehen` button and the webhook do. The webhook is
//! the only route without a session: its credential is the unguessable token in
//! the path, compared in constant time, optionally backed by a per-site secret
//! the forge signs the body with. Foreign events, tags and pushes to other
//! branches are confirmed without a deploy, and one site deploys at most once
//! per [`crate::hook::MIN_INTERVAL`]. Every call — accepted or refused — lands
//! in the audit log with the peer address.
//!
//! Deploys are only offered for static sites: a reverse proxy serves whatever
//! its upstream provides, so publishing files there would be misleading.

use std::net::SocketAddr;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{GitReport, Request, Response as IpcResponse};
use panel_system::{GitAuth, GitSource, SshKey};
use serde::Deserialize;

use crate::auth;
use crate::db::{unix_now, Site};
use crate::hook;
use crate::http::{html, internal_error, not_found, plain, redirect};
use crate::routes::deploy::{HISTORY_LIMIT, STATIC_ONLY};
use crate::routes::sites::CsrfOnly;
use crate::routes::{audit, daemon_down, guard_write, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

/// The Git form: an empty URL disables Git deploys again.
#[derive(Debug, Deserialize)]
pub struct GitForm {
    pub csrf: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub branch: String,
    /// Access token for a private repository; empty keeps the stored one.
    ///
    /// A password-type field the page never fills in: the token is write-only,
    /// so a browser that showed it again would hand it to any XSS.
    #[serde(default)]
    pub token: String,
    /// User name next to the token; empty means the daemon default.
    #[serde(default)]
    pub token_user: String,
    /// `save` (default), `pull` or `drop_token` — the submit buttons.
    #[serde(default)]
    pub action: String,
}

/// The secret form: an empty value turns the signature check off again.
#[derive(Debug, Deserialize)]
pub struct SecretForm {
    pub csrf: String,
    #[serde(default)]
    pub secret: String,
}

/// Short form of a commit hash, as shown in messages and the history.
fn short_commit(commit: &str) -> String {
    commit.chars().take(7).collect()
}

/// The credential to use for one deploy: the submitted token wins, then the
/// stored one — unless the form asked to drop it.
///
/// A stored token that no longer validates (an old row, a hand-edited database)
/// is reported instead of being silently ignored: a deploy without it would
/// fail against the forge anyway, and the message says why.
fn credential_for(site: &Site, form: &GitForm) -> Result<Option<GitAuth>, String> {
    if form.action == "drop_token" {
        return Ok(None);
    }
    let entered = form.token.trim();
    if !entered.is_empty() {
        return GitAuth::new(&form.token_user, entered)
            .map(Some)
            .map_err(|err| err.to_string());
    }
    match site.git_token.as_deref() {
        Some(stored) => GitAuth::new(site.git_token_user.as_deref().unwrap_or_default(), stored)
            .map(Some)
            .map_err(|err| {
                format!("Das gespeicherte Token ist ungültig ({err}) — bitte neu eintragen.")
            }),
        None => Ok(None),
    }
}

/// The deploy key for a URL, when it is an `ssh://` source.
///
/// Everything is checked before a `git` process starts — SSH enabled, key
/// present and `0600`, host pinned — so the form shows "no key yet" instead of
/// an SSH error that means nothing to the operator.
fn ssh_key_for(state: &AppState, site: &Site, url: &str) -> Result<Option<SshKey>, String> {
    if !url.trim().starts_with("ssh://") {
        return Ok(None);
    }
    let slug = Slug::parse(&site.slug).map_err(|err| err.to_string())?;
    state
        .config
        .git_ssh(&state.layout, &slug)
        .map(Some)
        .map_err(|err| err.to_string())
}

/// Re-render the deploy page with a message, so a broken form loses nothing.
async fn render(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    status: StatusCode,
    flash: Option<&Flash<'_>>,
) -> Response {
    let deploys = match state.db.deploys(site.id, HISTORY_LIMIT).await {
        Ok(deploys) => deploys,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(state);
    let chrome = page_for(state, session, &csrf, "Deploy", Nav::Sites);
    html(
        status,
        view::deploy(&chrome, site, &deploys, &csrf, session.can_write(), flash),
    )
}

/// `POST /sites/{slug}/deploy/git` — store the source (and optionally pull).
pub async fn save(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<GitForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    if site.kind != "static" {
        let flash = Flash {
            ok: false,
            text: STATIC_ONLY,
        };
        return render(
            &state,
            &session,
            &site,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some(&flash),
        )
        .await;
    }

    // An empty URL turns Git deploys off; the webhook token stays, so the URL
    // the forge posts to keeps working when Git is enabled again.
    if form.url.trim().is_empty() {
        if let Err(err) = state
            .db
            .set_git_config(&site.slug, None, None, unix_now())
            .await
        {
            return internal_error(&err);
        }
        audit(
            &state,
            &session.user.username,
            "site_git_save",
            Some(&site.slug),
            Some("Git-Deploy deaktiviert"),
            &ip,
        )
        .await;
        return redirect(&format!("/sites/{}/deploy?ok=git-saved", site.slug));
    }

    // A field that was left empty keeps what is stored — otherwise changing
    // the branch would silently drop the credential. The checkbox is the only
    // way to clear it.
    let entered = form.token.trim();
    let auth = match credential_for(&site, &form) {
        Ok(auth) => auth,
        Err(message) => {
            let flash = Flash {
                ok: false,
                text: &message,
            };
            return render(
                &state,
                &session,
                &site,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&flash),
            )
            .await;
        }
    };

    let ssh = match ssh_key_for(&state, &site, &form.url) {
        Ok(ssh) => ssh,
        Err(message) => {
            let flash = Flash {
                ok: false,
                text: &message,
            };
            return render(
                &state,
                &session,
                &site,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&flash),
            )
            .await;
        }
    };

    let source = match GitSource::with_credentials(&form.url, &form.branch, auth, ssh) {
        Ok(source) => source,
        Err(err) => {
            let message = format!("{err}");
            let flash = Flash {
                ok: false,
                text: &message,
            };
            return render(
                &state,
                &session,
                &site,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&flash),
            )
            .await;
        }
    };

    // Only touch the stored token when the form actually changed it.
    let drop_token = form.action == "drop_token";
    if !entered.is_empty() || drop_token {
        let user = form.token_user.trim();
        let user = (!entered.is_empty() && !user.is_empty()).then_some(user);
        let token = (!entered.is_empty()).then_some(entered);
        if let Err(err) = state
            .db
            .set_git_token(&site.slug, user, token, unix_now())
            .await
        {
            return internal_error(&err);
        }
    }

    // The first save also creates the webhook, so the URL can be copied right
    // away.
    if site.hook_token.is_none() {
        let token = auth::new_token();
        if let Err(err) = state
            .db
            .set_hook_token(&site.slug, Some(&token), unix_now())
            .await
        {
            return internal_error(&err);
        }
    }
    if let Err(err) = state
        .db
        .set_git_config(
            &site.slug,
            Some(source.url()),
            Some(source.branch()),
            unix_now(),
        )
        .await
    {
        return internal_error(&err);
    }

    audit(
        &state,
        &session.user.username,
        "site_git_save",
        Some(&site.slug),
        // The token is a credential: the audit line names the URL, the branch
        // and whether one is configured — never the value.
        Some(&format!(
            "{} ({}){}",
            source.url(),
            source.branch(),
            if source.auth().is_some() {
                " · mit Zugangstoken"
            } else if source.ssh().is_some() {
                " · mit Deploy-Key"
            } else {
                ""
            }
        )),
        &ip,
    )
    .await;

    if form.action == "pull" {
        // Re-read the row: the pull has to use what was just stored (token,
        // branch), not the values this request started with.
        let current = state
            .db
            .site_by_slug(&site.slug)
            .await
            .ok()
            .flatten()
            .unwrap_or(site);
        return pull_for_ui(&state, &session, &current, &ip).await;
    }

    redirect(&format!("/sites/{}/deploy?ok=git-saved", site.slug))
}

/// Ask the daemon for a pull; `Err` carries the reason.
///
/// The URL, branch and credentials come from the stored row, so a webhook and a
/// click on `Ziehen` deploy exactly the same source.
async fn run_pull(state: &AppState, site: &Site) -> Result<GitReport, DaemonError> {
    let request = Request::GitPull {
        slug: site.slug.clone(),
        url: site.git_url.clone().unwrap_or_default(),
        branch: site.git_branch.clone().unwrap_or_default(),
        token: site.git_token.clone(),
        token_user: site.git_token_user.clone(),
    };

    match state::call(state, &request).await? {
        IpcResponse::GitDeployed(report) => Ok(report),
        IpcResponse::Error(err) => Err(DaemonError::Remote(err)),
        other => Err(DaemonError::Unexpected(format!(
            "unerwartete Antwort auf GitPull: {other:?}"
        ))),
    }
}

/// Store a successful pull in the deploy history and the audit log.
async fn record(
    state: &AppState,
    site: &Site,
    report: &GitReport,
    actor: &str,
    action: &str,
    ip: &str,
) {
    let bytes = i64::try_from(report.bytes).ok();
    if let Err(err) = state
        .db
        .record_deploy(
            site.id,
            &report.release,
            "git",
            bytes,
            Some(&report.commit),
            unix_now(),
        )
        .await
    {
        tracing::error!(
            error = %err,
            slug = site.slug,
            release = report.release,
            "git deploy not recorded"
        );
    }

    audit(
        state,
        actor,
        action,
        Some(&site.slug),
        Some(&format!(
            "release {} · commit {} · {} Dateien, {} Bytes",
            report.release,
            short_commit(&report.commit),
            report.files,
            report.bytes
        )),
        ip,
    )
    .await;
}

/// Manual pull: redirect on success, page with a message on failure.
async fn pull_for_ui(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    ip: &str,
) -> Response {
    match run_pull(state, site).await {
        Ok(report) => {
            tracing::info!(
                slug = site.slug,
                release = report.release,
                commit = report.commit,
                files = report.files,
                bytes = report.bytes,
                "git release activated"
            );
            record(
                state,
                site,
                &report,
                &session.user.username,
                "site_git_pull",
                ip,
            )
            .await;
            redirect(&format!("/sites/{}/deploy?ok=git-pulled", site.slug))
        }
        Err(error) if error.is_unavailable() => {
            audit(
                state,
                &session.user.username,
                "site_git_pull_failed",
                Some(&site.slug),
                Some(&error.message()),
                ip,
            )
            .await;
            daemon_down(state, session, &error)
        }
        Err(error) => {
            let message = error.message();
            audit(
                state,
                &session.user.username,
                "site_git_pull_failed",
                Some(&site.slug),
                Some(&message),
                ip,
            )
            .await;
            let text = format!("Der Git-Deploy ist fehlgeschlagen: {message}");
            let flash = Flash {
                ok: false,
                text: &text,
            };
            // The form was stored before the pull, so show the saved source and
            // the new webhook instead of the values this request started with.
            let current = state
                .db
                .site_by_slug(&site.slug)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| site.clone());
            render(
                state,
                session,
                &current,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&flash),
            )
            .await
        }
    }
}

/// `POST /hooks/git/{slug}/{token}` — deploy from the forge, no session.
///
/// The token is the only mandatory credential, so a wrong one must not reveal
/// whether the site exists: both cases answer 404. A site with a secret also
/// has to prove it knows it (401 otherwise). Calls that are no push to the
/// configured branch answer 200 without a deploy, a burst is throttled with
/// 429, accepted pulls return 202 with the release and commit, and failures
/// return 502/503 so the forge shows a red build.
pub async fn webhook(
    State(state): State<SharedState>,
    Path((slug, token)): Path<(String, String)>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = state::client_ip(&state, &headers, peer.as_ref()).addr;
    let Ok(slug) = Slug::parse(&slug) else {
        return plain(StatusCode::NOT_FOUND, "unbekannte Site\n");
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return plain(StatusCode::NOT_FOUND, "unbekannte Site\n"),
        Err(err) => return internal_error(&err),
    };

    let expected = site.hook_token.as_deref().unwrap_or_default();
    if expected.is_empty() || !auth::const_eq(expected, &token) {
        audit(
            &state,
            "webhook",
            "site_git_hook_denied",
            Some(&site.slug),
            Some("ungültiges Webhook-Token"),
            &ip,
        )
        .await;
        return plain(StatusCode::NOT_FOUND, "unbekannte Site\n");
    }

    if site.kind != "static" {
        return plain(
            StatusCode::CONFLICT,
            "Git-Deploys sind nur für statische Sites vorgesehen\n",
        );
    }
    let Some(url) = site.git_url.as_deref() else {
        return plain(
            StatusCode::CONFLICT,
            "Für diese Site ist kein Repository hinterlegt\n",
        );
    };
    // A private repository needs its stored token; without one the clone fails
    // against the forge and the message below says so.
    let auth = match site.git_token.as_deref() {
        Some(token) => {
            match GitAuth::new(site.git_token_user.as_deref().unwrap_or_default(), token) {
                Ok(auth) => Some(auth),
                Err(err) => {
                    return plain(
                        StatusCode::CONFLICT,
                        &format!(
                            "Das gespeicherte Zugangstoken ist ungültig: {err}\n\
                             Bitte auf der Deploy-Seite neu eintragen.\n"
                        ),
                    )
                }
            }
        }
        None => None,
    };
    let ssh = match ssh_key_for(&state, &site, url) {
        Ok(ssh) => ssh,
        Err(message) => {
            return plain(
                StatusCode::CONFLICT,
                &format!(
                    "Der SSH-Deploy ist nicht einsatzbereit: {message}\n\
                     Auf der Deploy-Seite steht, welcher Schritt fehlt.\n"
                ),
            )
        }
    };
    let source = match GitSource::with_credentials(
        url,
        site.git_branch.as_deref().unwrap_or_default(),
        auth,
        ssh,
    ) {
        Ok(source) => source,
        Err(err) => {
            return plain(
                StatusCode::CONFLICT,
                &format!("Die gespeicherte Git-Quelle ist ungültig: {err}\n"),
            )
        }
    };

    // A configured secret is a second credential: the token in the path ends up
    // in proxy logs and `Referer` headers, the signature does not.
    if let Some(secret) = site.hook_secret.as_deref() {
        if !hook::signature_ok(secret, &headers, &body) {
            audit(
                &state,
                "webhook",
                "site_git_hook_denied",
                Some(&site.slug),
                Some("Signatur fehlt oder ist ungültig"),
                &ip,
            )
            .await;
            return plain(
                StatusCode::UNAUTHORIZED,
                "Webhook-Signatur fehlt oder ist ungültig\n",
            );
        }
    }

    // A ping, a tag or a push to another branch would clone the repository for
    // nothing; answer 200 so the forge does not show a red build.
    if let hook::Verdict::Skip(reason) = hook::verdict(&headers, &body, source.branch()) {
        tracing::debug!(slug = site.slug, reason, ip = %ip, "webhook call skipped");
        return plain(StatusCode::OK, &format!("Kein Deploy: {reason}\n"));
    }

    // Only now is the caller authorised, so only now may it consume the slot:
    // otherwise a stranger could block the real deploy of a site.
    if let Some(wait) = state.hooks.allow(&site.slug) {
        let secs = wait.as_secs().max(1);
        tracing::info!(slug = site.slug, retry_after = secs, ip = %ip, "webhook throttled");
        let mut response = plain(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Zu viele Deploys für diese Site — bitte in {secs} s erneut.\n"),
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        return response;
    }

    match run_pull(&state, &site).await {
        Ok(report) => {
            tracing::info!(
                slug = site.slug,
                release = report.release,
                commit = report.commit,
                files = report.files,
                bytes = report.bytes,
                ip = ip,
                "git release activated by webhook"
            );
            record(&state, &site, &report, "webhook", "site_git_hook", &ip).await;
            plain(
                StatusCode::ACCEPTED,
                &format!(
                    "Release {} · Commit {}\n",
                    report.release,
                    short_commit(&report.commit)
                ),
            )
        }
        Err(DaemonError::Unavailable(detail)) => {
            audit(
                &state,
                "webhook",
                "site_git_pull_failed",
                Some(&site.slug),
                Some(&detail),
                &ip,
            )
            .await;
            plain(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("paneld nicht erreichbar: {detail}\n"),
            )
        }
        Err(error) => {
            let message = error.message();
            audit(
                &state,
                "webhook",
                "site_git_pull_failed",
                Some(&site.slug),
                Some(&message),
                &ip,
            )
            .await;
            plain(
                StatusCode::BAD_GATEWAY,
                &format!("Deploy fehlgeschlagen: {message}\n"),
            )
        }
    }
}

/// `POST /sites/{slug}/deploy/git/token` — rotate the webhook token.
///
/// The old URL stops working immediately; the deploy history is untouched.
pub async fn rotate_token(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnly>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    if site.kind != "static" {
        let flash = Flash {
            ok: false,
            text: STATIC_ONLY,
        };
        return render(
            &state,
            &session,
            &site,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some(&flash),
        )
        .await;
    }

    let token = auth::new_token();
    if let Err(err) = state
        .db
        .set_hook_token(&site.slug, Some(&token), unix_now())
        .await
    {
        return internal_error(&err);
    }

    audit(
        &state,
        &session.user.username,
        "site_git_token",
        Some(&site.slug),
        None,
        &ip,
    )
    .await;

    redirect(&format!("/sites/{}/deploy?ok=git-token", site.slug))
}

/// `POST /sites/{slug}/deploy/git/secret` — set or clear the webhook secret.
///
/// The secret is optional: without one the token in the URL stays the single
/// credential, which is what webhook URLs created before this feature rely on.
/// Submitting an empty field removes the signature check again.
pub async fn set_secret(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SecretForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    if site.kind != "static" {
        let flash = Flash {
            ok: false,
            text: STATIC_ONLY,
        };
        return render(
            &state,
            &session,
            &site,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some(&flash),
        )
        .await;
    }

    let trimmed = form.secret.trim();
    let secret = if trimmed.is_empty() {
        None
    } else {
        if let Err(message) = hook::validate_secret(trimmed) {
            let flash = Flash {
                ok: false,
                text: &message,
            };
            return render(
                &state,
                &session,
                &site,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&flash),
            )
            .await;
        }
        Some(trimmed)
    };

    if let Err(err) = state
        .db
        .set_hook_secret(&site.slug, secret, unix_now())
        .await
    {
        return internal_error(&err);
    }

    audit(
        &state,
        &session.user.username,
        "site_git_secret",
        Some(&site.slug),
        Some(if secret.is_some() {
            "Signaturprüfung aktiviert"
        } else {
            "Signaturprüfung entfernt"
        }),
        &ip,
    )
    .await;

    redirect(&format!("/sites/{}/deploy?ok=git-secret", site.slug))
}
