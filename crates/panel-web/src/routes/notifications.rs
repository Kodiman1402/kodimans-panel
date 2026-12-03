//! `/notifications`: channels, level and per-event subscriptions.
//!
//! The settings live in `panel.toml`, so the page writes the file (through
//! `panel_system::NotifySettings`, which keeps every other key) and then asks
//! the daemon to rebuild its notifier — a new channel works without a restart
//! of `paneld`.
//!
//! Admin-only: a channel is an outbound connection with a credential, and the
//! address it posts to is chosen here.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{NotifyReport, Request, Response as IpcResponse};
use panel_system::notify::{EventClass, Level};
use panel_system::settings::NotifySettings;
use serde::Deserialize;

use crate::http::{html, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct NotifyForm {
    pub csrf: String,
    #[serde(default)]
    pub mail: String,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub webhook: String,
    #[serde(default)]
    pub telegram_token: String,
    #[serde(default)]
    pub telegram_chat: String,
    #[serde(default)]
    pub min_level: String,
    /// One checkbox per class; an unchecked box sends nothing at all.
    #[serde(default)]
    pub event_certificate: Option<String>,
    #[serde(default)]
    pub event_backup: Option<String>,
    #[serde(default)]
    pub event_monitor: Option<String>,
    #[serde(default)]
    pub event_site: Option<String>,
    #[serde(default)]
    pub event_access: Option<String>,
}

impl NotifyForm {
    fn settings(&self) -> NotifySettings {
        let mut events = Vec::new();
        for (class, checked) in [
            (EventClass::Certificate, self.event_certificate.is_some()),
            (EventClass::Backup, self.event_backup.is_some()),
            (EventClass::Monitor, self.event_monitor.is_some()),
            (EventClass::Site, self.event_site.is_some()),
            (EventClass::Access, self.event_access.is_some()),
        ] {
            if checked {
                events.push(class.as_str().to_string());
            }
        }

        NotifySettings {
            mail: self.mail.clone(),
            from: self.from.clone(),
            webhook: self.webhook.clone(),
            telegram_token: self.telegram_token.clone(),
            telegram_chat: self.telegram_chat.clone(),
            min_level: Level::parse(&self.min_level),
            events,
        }
    }
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("saved") => Some(Flash {
            ok: true,
            text: "Benachrichtigungen gespeichert und von paneld neu geladen.",
        }),
        // The file is written, but no daemon answered the reload request.
        Some("stored") => Some(Flash {
            ok: true,
            text: "Benachrichtigungen gespeichert. paneld war nicht erreichbar und liest die Datei beim nächsten Start.",
        }),
        _ => None,
    }
}

async fn render(
    state: &SharedState,
    session: &state::Session,
    settings: &NotifySettings,
    flash: Option<Flash<'static>>,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(
        state,
        session,
        &csrf,
        "Benachrichtigungen",
        Nav::Notifications,
    );
    let config_path = state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone());

    // The open topics come from the daemon; a missing socket only means the
    // page cannot show them, not that the form is unusable.
    let report: Option<NotifyReport> = match state::call(state, &Request::NotifyStatus).await {
        Ok(IpcResponse::Notify(report)) => Some(report),
        Ok(other) => {
            tracing::warn!(?other, "unexpected NotifyStatus response");
            None
        }
        Err(DaemonError::Remote(err)) => {
            tracing::warn!(code = %err.code, "cannot read the notification status");
            None
        }
        Err(_) => None,
    };

    html(
        status,
        view::notifications_page(
            &page,
            settings,
            report.as_ref(),
            config_path.as_deref(),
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
    if !session.is_admin() {
        return crate::http::forbidden();
    }
    render(
        &state,
        &session,
        &NotifySettings::from_config(&state.config),
        flash(&query),
        None,
        StatusCode::OK,
    )
    .await
}

pub async fn save(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<NotifyForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let settings = form.settings();
    let path = state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone());
    let Some(path) = path else {
        return render(
            &state,
            &session,
            &settings,
            None,
            Some(
                "panel-web wurde ohne Konfigurationsdatei gestartet (PANEL_CONFIG fehlt). \
                 Die Werte lassen sich hier nicht speichern.",
            ),
            StatusCode::CONFLICT,
        )
        .await;
    };

    // Render here, write in the daemon: `/etc/kodimans` is read-only for
    // `panelweb` (`ProtectSystem=strict`), so a UI-side write answered
    // "Read-only file system (os error 30)" on the first save.
    let body = match settings.render(&path, Some(state.config.profile.as_str())) {
        Ok(body) => body,
        Err(err) => {
            let message = err.to_string();
            return render(
                &state,
                &session,
                &settings,
                None,
                Some(&message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await;
        }
    };
    match state::call(&state, &Request::ConfigWrite { body }).await {
        Ok(IpcResponse::ConfigWritten { .. }) => {}
        Ok(other) => {
            tracing::warn!(?other, "unexpected ConfigWrite response");
            let message = format!(
                "Der Daemon hat {} nicht geschrieben (unerwartete Antwort). \
                 Es wurde nichts geändert.",
                path.display()
            );
            return render(
                &state,
                &session,
                &settings,
                None,
                Some(&message),
                StatusCode::BAD_GATEWAY,
            )
            .await;
        }
        Err(err) => {
            tracing::warn!(error = %err.message(), "cannot write the configuration");
            let message = format!(
                "Der Daemon hat {} nicht geschrieben: {}. Es wurde nichts geändert.",
                path.display(),
                err.message()
            );
            return render(
                &state,
                &session,
                &settings,
                None,
                Some(&message),
                StatusCode::UNPROCESSABLE_ENTITY,
            )
            .await;
        }
    }

    // Apply it now. A daemon that is not running is not an error: the file is
    // written, and the next start reads it.
    let applied = match state::call(&state, &Request::NotifyReload).await {
        Ok(IpcResponse::Notify(_)) => true,
        Ok(other) => {
            tracing::warn!(?other, "unexpected NotifyReload response");
            false
        }
        Err(err) => {
            tracing::warn!(error = %err.message(), "cannot reload the notifier");
            false
        }
    };

    let detail = format!(
        "mail {}, webhook {}, telegram {}, level {}, events {}",
        filled(settings.mail.trim()),
        set_label(settings.webhook.trim()),
        set_label(settings.telegram_token.trim()),
        settings.min_level.as_str(),
        if settings.events.is_empty() {
            "alle".to_string()
        } else {
            settings.events.join(",")
        },
    );
    audit(
        &state,
        &session.user.username,
        "notify_save",
        Some(&path.display().to_string()),
        Some(&detail),
        &ip,
    )
    .await;

    if applied {
        redirect("/notifications?ok=saved")
    } else {
        redirect("/notifications?ok=stored")
    }
}

/// The recipient for the audit detail, or `-`.
fn filled(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

/// Credentials are recorded as "set", never with their value.
fn set_label(value: &str) -> &'static str {
    if value.is_empty() {
        "-"
    } else {
        "gesetzt"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> NotifyForm {
        NotifyForm {
            csrf: "x".into(),
            mail: "admin@example.com".into(),
            from: String::new(),
            webhook: "https://hooks.example.com/x".into(),
            telegram_token: "123:abc".into(),
            telegram_chat: "-100".into(),
            min_level: "critical".into(),
            event_certificate: Some("on".into()),
            event_backup: None,
            event_monitor: Some("on".into()),
            event_site: None,
            event_access: None,
        }
    }

    #[test]
    fn only_ticked_classes_become_subscriptions() {
        let settings = form().settings();
        assert_eq!(settings.events, vec!["certificate", "monitor"]);
        assert_eq!(settings.min_level, Level::Critical);
    }

    #[test]
    fn no_box_means_every_class() {
        let mut open = form();
        open.event_certificate = None;
        open.event_monitor = None;
        assert!(open.settings().events.is_empty());
    }

    #[test]
    fn an_unknown_level_falls_back_to_warning() {
        let mut odd = form();
        odd.min_level = "dringend".into();
        assert_eq!(odd.settings().min_level, Level::Warning);
    }

    #[test]
    fn the_audit_detail_never_carries_a_credential() {
        assert_eq!(set_label(""), "-");
        assert_eq!(set_label("123:abc"), "gesetzt");
        assert_eq!(filled(""), "-");
        assert_eq!(filled("admin@example.com"), "admin@example.com");
    }
}
