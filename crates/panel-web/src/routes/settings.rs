//! `/settings`: the panel's own knobs, stored in `panel.toml`.
//!
//! Admin-only, because the values decide who may reach the UI at all and how
//! long a session lives. The page edits a fixed set of keys through
//! `panel_system::Settings`, which keeps the rest of the file — including the
//! operator's comments — untouched.
//!
//! The form shows the file, not the start-up snapshot in `state.config`: a
//! value saved a minute ago would otherwise look unsaved until the next
//! restart, and `acme_email` applies immediately. If the file cannot be read or
//! no longer loads, the start-up values stand in.
//!
//! Three of the values apply immediately: they are copied into the in-memory
//! [`crate::state::Policy`] before the redirect. `listen`, `audit_keep_days` and
//! `timezone` need a restart, and the page says so next to the field instead of
//! pretending otherwise.
//!
//! `acme_email`/`acme_directory` are the exception on the daemon's side: after
//! the write, `paneld` re-reads `panel.toml` and swaps its ACME issuer, so a
//! contact address takes effect for the next order without a restart. An
//! already registered CA account keeps the address it was created with — the
//! update is a `POST` to the account URL, so it has its own button
//! ([`update_account`]) instead of riding along with every save.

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
    /// Contact address of the ACME account; empty switches Let's Encrypt off.
    #[serde(default)]
    pub acme_email: String,
    /// CA directory URL; empty means Let's Encrypt production.
    #[serde(default)]
    pub acme_directory: String,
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
            acme_email: self.acme_email.clone(),
            acme_directory: self.acme_directory.clone(),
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

/// The account button carries nothing but the token: the address it sends is
/// the one in the form above (i.e. the one in `panel.toml`).
#[derive(Debug, Deserialize)]
pub struct AccountForm {
    pub csrf: String,
}

/// Fixed redirect feedback; query input is never rendered.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("saved") => Some(Flash {
            ok: true,
            text: "Einstellungen gespeichert. Die ACME-Adresse gilt für die nächste Ausstellung sofort; \
                   Werte mit dem Hinweis „nach Neustart“ greifen erst beim nächsten Start von panel-web.",
        }),
        Some("acme") => Some(Flash {
            ok: true,
            text: "Konto bei der Zertifizierungsstelle aktualisiert: die Adresse aus dem Feld \
                   „Kontaktadresse“ gilt jetzt auch für Erinnerungen der CA (etwa den Hinweis vor \
                   Ablauf eines Zertifikats).",
        }),
        _ => None,
    }
}

/// The values the form shows.
///
/// `state.config` is the snapshot from start-up. A value saved since then is in
/// the file (written by `paneld`, readable for the UI's group — `0640
/// root:kodimans`), so the file wins. A path that does not load falls back to
/// the snapshot: a broken file must not hide the page.
fn current(state: &SharedState, path: Option<&Path>) -> Settings {
    match path.map(panel_system::Config::load) {
        Some(Ok(config)) => Settings::from_config(&config),
        _ => Settings::from_config(&state.config),
    }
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
    let path = state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone());
    render(
        &state,
        &session,
        &current(&state, path.as_deref()),
        flash(&query),
        None,
        StatusCode::OK,
    )
}

fn render(
    state: &SharedState,
    session: &state::Session,
    settings: &Settings,
    flash: Option<Flash<'_>>,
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
                acme_email: form.acme_email.clone(),
                acme_directory: form.acme_directory.clone(),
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
        "listen {}, session {} h, password >= {}, audit {}, networks {}, zone {}, acme {}",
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
        if parsed.acme_email.trim().is_empty() {
            "aus".to_string()
        } else {
            parsed.acme_email.trim().to_string()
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

/// Send the contact address to the CA account that already exists.
///
/// Its own POST because it is a network call: a save must not wait for the CA,
/// and the operator has to be able to repeat the request without touching
/// `panel.toml`. The reason for a refusal is the daemon's text, shown verbatim
/// like every other message from `paneld`.
pub async fn update_account(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<AccountForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    match state::call(&state, &panel_ipc::Request::AcmeAccountUpdate).await {
        // Nothing registered yet: the address is used by the first order, so
        // there is nothing to change — and nothing went wrong either, hence the
        // green line and no error box.
        Ok(panel_ipc::Response::AcmeAccountUpdated {
            registered: false,
            directory,
            ..
        }) => render_note(
            &state,
            &session,
            &format!(
                "Bei {directory} gibt es noch kein Konto: die Adresse wird mit der ersten \
                 Ausstellung registriert. Es gibt nichts zu ändern."
            ),
        ),
        Ok(panel_ipc::Response::AcmeAccountUpdated {
            contacts,
            directory,
            ..
        }) => {
            let detail = format!("{}: {}", directory, contacts.join(","));
            audit(
                &state,
                &session.user.username,
                "acme_account_update",
                Some(&directory),
                Some(&detail),
                &ip,
            )
            .await;
            redirect("/settings?ok=acme")
        }
        Ok(other) => {
            tracing::warn!(?other, "unexpected AcmeAccountUpdate response");
            render_error(
                &state,
                &session,
                "Der Daemon hat unerwartet geantwortet; die Adresse ist unverändert.",
                StatusCode::BAD_GATEWAY,
            )
        }
        Err(err) if err.is_unavailable() => super::daemon_down(&state, &session, &err),
        Err(err) => {
            let message = format!("Die Kontaktadresse wurde nicht geändert: {}", err.message());
            render_error(&state, &session, &message, StatusCode::UNPROCESSABLE_ENTITY)
        }
    }
}

/// The page again, with the values from the file and one message on top.
fn render_error(
    state: &SharedState,
    session: &state::Session,
    message: &str,
    status: StatusCode,
) -> Response {
    let path = state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone());
    render(
        state,
        session,
        &current(state, path.as_deref()),
        None,
        Some(message),
        status,
    )
}

/// The page again, with an informational line instead of a red box: nothing
/// failed, there was simply nothing to update.
fn render_note(state: &SharedState, session: &state::Session, message: &str) -> Response {
    let path = state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone());
    render(
        state,
        session,
        &current(state, path.as_deref()),
        Some(Flash {
            ok: true,
            text: message,
        }),
        None,
        StatusCode::OK,
    )
}

/// The operator-facing text when the daemon refused to write the file.
///
/// A rejected value arrives as a German sentence from `panel_system::settings`
/// and is shown as it is. A filesystem error is English and needs the path; if
/// it says "Read-only file system", the running unit is older than this code
/// and the answer is not "fix your input" but "install the package".
pub(super) fn write_failed(path: &Path, err: &state::DaemonError) -> String {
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
            acme_email: " ops@example.com ".into(),
            acme_directory: "".into(),
        }
    }

    #[test]
    fn the_acme_fields_reach_the_daemon_document() {
        let parsed = form().parse().unwrap();
        assert_eq!(parsed.acme_email, " ops@example.com ");
        assert!(parsed.acme_directory.is_empty());
        // Validation trims before it writes; the route hands the raw text over.
        parsed.validate().unwrap();
    }

    #[test]
    fn a_broken_acme_address_is_refused_before_the_write() {
        let mut bad = form();
        bad.acme_email = "kein-at".into();
        let parsed = bad.parse().expect("parsing itself does not validate");
        assert!(parsed.validate().is_err());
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
