//! `/settings`: the panel's own knobs, stored in `panel.toml`.
//!
//! Admin-only, because the values decide who may reach the UI at all and how
//! long a session lives. The page edits a fixed set of keys through
//! `panel_system::Settings`, which keeps the rest of the file — including the
//! operator's comments — untouched.
//!
//! Three of the values apply immediately: they are copied into the in-memory
//! [`crate::state::Policy`] before the redirect. `listen`, `audit_keep_days` and
//! `timezone` need a restart, and the page says so next to the field instead of
//! pretending otherwise.

use std::net::SocketAddr;
use std::path::Path;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_system::settings::Settings;
use serde::Deserialize;

use crate::http::{html, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct SettingsForm {
    pub csrf: String,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub session_hours: String,
    #[serde(default)]
    pub password_min_len: String,
    /// One address or range per line; empty lifts the restriction.
    #[serde(default)]
    pub allowed_networks: String,
    /// Empty keeps the audit log forever.
    #[serde(default)]
    pub audit_keep_days: String,
    #[serde(default)]
    pub timezone: String,
}

impl SettingsForm {
    /// The submitted values, in the shape the module validates.
    ///
    /// Numbers stay strings here: `""` for `audit_keep_days` means "forever",
    /// while a non-number must produce a message about *that* field instead of
    /// silently falling back to the stored value.
    fn parse(&self) -> Result<Settings, &'static str> {
        let session_hours = self
            .session_hours
            .trim()
            .parse::<u32>()
            .map_err(|_| "Die Sitzungsdauer muss eine ganze Zahl in Stunden sein.")?;
        let password_min_len = self
            .password_min_len
            .trim()
            .parse::<usize>()
            .map_err(|_| "Die Mindestlänge des Passworts muss eine ganze Zahl sein.")?;
        let audit_keep_days = match self.audit_keep_days.trim() {
            "" => None,
            raw => Some(
                raw.parse::<u32>()
                    .map_err(|_| "Die Aufbewahrung muss eine ganze Zahl in Tagen sein.")?,
            ),
        };

        Ok(Settings {
            listen: self.listen.clone(),
            session_hours,
            password_min_len,
            allowed_networks: self.networks(),
            audit_keep_days,
            timezone: self.timezone.clone(),
        })
    }

    /// One range per line, blanks dropped.
    fn networks(&self) -> Vec<String> {
        self.allowed_networks
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect()
    }
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    matches!(query.ok.as_deref(), Some("saved")).then_some(Flash {
        ok: true,
        text: "Einstellungen gespeichert. Werte mit dem Hinweis „nach Neustart“ greifen erst beim nächsten Start von panel-web.",
    })
}

/// The page; admins only, because `listen` and the address filter decide who
/// can reach the panel.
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
        &Settings::from_config(&state.config),
        flash(&query),
        None,
        StatusCode::OK,
    )
}

fn render(
    state: &SharedState,
    session: &state::Session,
    settings: &Settings,
    flash: Option<Flash<'static>>,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Einstellungen", Nav::Settings);
    let config_path = state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone());
    html(
        status,
        view::settings_page(
            &page,
            settings,
            config_path.as_deref(),
            state.config.profile.as_str(),
            flash.as_ref(),
            error,
        ),
    )
}

/// Write the file and swap the runtime policy. `admin` only.
pub async fn save(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let parsed = match form.parse() {
        Ok(settings) => settings,
        Err(message) => {
            // Keep what was typed: a rejected form must not reset every field.
            let draft = Settings {
                listen: form.listen.clone(),
                session_hours: form.session_hours.trim().parse().unwrap_or_default(),
                password_min_len: form.password_min_len.trim().parse().unwrap_or_default(),
                allowed_networks: form.networks(),
                audit_keep_days: form.audit_keep_days.trim().parse().ok(),
                timezone: form.timezone.clone(),
            };
            return render(
                &state,
                &session,
                &draft,
                None,
                Some(message),
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        }
    };

    let path = match state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone())
    {
        Some(path) => path,
        None => {
            return render(
                &state,
                &session,
                &parsed,
                None,
                Some(
                    "panel-web wurde ohne Konfigurationsdatei gestartet (PANEL_CONFIG fehlt). \
                     Die Werte lassen sich hier nicht speichern.",
                ),
                StatusCode::CONFLICT,
            )
        }
    };

    // The UI renders, the daemon writes: `/etc/kodimans` is read-only for
    // `panelweb` (`ProtectSystem=strict`), and a UI that may not touch the file
    // also cannot repoint `sites_enabled` or `php_etc` behind the daemon's back.
    let body = match parsed.render(&path, Some(state.config.profile.as_str())) {
        Ok(body) => body,
        Err(err) => {
            let message = err.to_string();
            return render(
                &state,
                &session,
                &parsed,
                None,
                Some(&message),
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        }
    };

    match state::call(&state, &panel_ipc::Request::ConfigWrite { body }).await {
        Ok(panel_ipc::Response::ConfigWritten { .. }) => {}
        Ok(other) => {
            tracing::warn!(?other, "unexpected ConfigWrite response");
            let message = format!(
                "Der Daemon hat {} nicht geschrieben (unerwartete Antwort). \
                 Die Datei ist unverändert.",
                path.display()
            );
            return render(
                &state,
                &session,
                &parsed,
                None,
                Some(&message),
                StatusCode::BAD_GATEWAY,
            );
        }
        Err(err) => {
            let message = write_failed(&path, &err);
            return render(
                &state,
                &session,
                &parsed,
                None,
                Some(&message),
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        }
    }

    // The page promised "applies now" for these three, so they must not wait
    // for a restart.
    if let Ok(mut policy) = state.policy.write() {
        policy.session_hours = parsed.session_hours;
        policy.password_min_len = parsed.password_min_len;
        policy.allowed_networks = parsed.networks().unwrap_or_default();
    }

    let detail = format!(
        "listen {}, session {} h, password >= {}, audit {}, networks {}, zone {}",
        parsed.listen.trim(),
        parsed.session_hours,
        parsed.password_min_len,
        parsed
            .audit_keep_days
            .map(|days| format!("{days} d"))
            .unwrap_or_else(|| "unbegrenzt".into()),
        if parsed.allowed_networks.is_empty() {
            "alle".to_string()
        } else {
            parsed.allowed_networks.join(",")
        },
        if parsed.timezone.trim().is_empty() {
            "Host".to_string()
        } else {
            parsed.timezone.trim().to_string()
        },
    );
    audit(
        &state,
        &session.user.username,
        "settings_save",
        Some(&path.display().to_string()),
        Some(&detail),
        &ip,
    )
    .await;

    redirect("/settings?ok=saved")
}

/// The operator-facing text when the daemon refused to write the file.
///
/// A rejected value arrives as a German sentence from `panel_system::settings`
/// and is shown as it is. A filesystem error is English and needs the path; if
/// it says "Read-only file system", the running unit is older than this code
/// and the answer is not "fix your input" but "install the package".
fn write_failed(path: &Path, err: &state::DaemonError) -> String {
    if err.is_unavailable() {
        return format!(
            "Der Daemon ist nicht erreichbar, {} ist unverändert: {}",
            path.display(),
            err.message()
        );
    }
    let message = match err {
        state::DaemonError::Remote(rpc) => rpc.message.clone(),
        other => other.message(),
    };
    let hint = if message.contains("Read-only file system") {
        " Die laufende Unit erlaubt paneld kein Schreiben in dieses Verzeichnis: Paket \
         aktualisieren, dann `systemctl daemon-reload` und `systemctl restart paneld`."
    } else {
        ""
    };
    format!(
        "Die Datei {} wurde nicht geändert: {message}{hint}",
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> SettingsForm {
        SettingsForm {
            csrf: "x".into(),
            listen: "127.0.0.1:8444".into(),
            session_hours: "8".into(),
            password_min_len: "14".into(),
            allowed_networks: " 203.0.113.0/24 \n\n 10.0.0.0/8 ".into(),
            audit_keep_days: "".into(),
            timezone: " UTC ".into(),
        }
    }

    #[test]
    fn blank_lines_do_not_become_ranges() {
        let parsed = form().parse().unwrap();
        assert_eq!(
            parsed.allowed_networks,
            vec!["203.0.113.0/24".to_string(), "10.0.0.0/8".to_string()]
        );
        assert_eq!(parsed.session_hours, 8);
        assert_eq!(parsed.password_min_len, 14);
        assert_eq!(parsed.audit_keep_days, None);
    }

    #[test]
    fn a_word_where_a_number_belongs_is_refused() {
        let mut bad = form();
        bad.session_hours = "acht".into();
        assert!(bad.parse().is_err());

        let mut bad = form();
        bad.password_min_len = "viel".into();
        assert!(bad.parse().is_err());

        let mut bad = form();
        bad.audit_keep_days = "ewig".into();
        assert!(bad.parse().is_err());
    }
}
