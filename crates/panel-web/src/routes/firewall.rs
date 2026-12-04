//! Host firewall: the browser side of `Request::FirewallStatus` /
//! `FirewallAdd` / `FirewallRemove` / `FirewallToggle`.
//!
//! `panel-web` never calls `ufw` and never reads `/etc/ufw`: it sends the
//! fields of the form and renders the report the daemon answers with. That
//! report is always the live state, so the table cannot drift from the host.
//!
//! Reading is open to every signed-in account; changing a rule is admin-only,
//! because a wrong rule can cut the operator's own SSH connection.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::http::{html, internal_error, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_admin, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, FirewallDraft, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct FirewallAddForm {
    pub csrf: String,
    #[serde(default)]
    pub action: String,
    /// Kept as text: `0`, `abc` and `70000` deserve a sentence, not a 400.
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub proto: String,
    /// Empty means "Anywhere".
    #[serde(default)]
    pub from: String,
}

#[derive(Debug, Deserialize)]
pub struct FirewallRemoveForm {
    pub csrf: String,
    pub action: String,
    pub port: String,
    pub proto: String,
    #[serde(default)]
    pub from: String,
}

#[derive(Debug, Deserialize)]
pub struct FirewallToggleForm {
    pub csrf: String,
    /// `enable` or `disable`; anything else is refused.
    pub target: String,
}

#[derive(Debug, Deserialize)]
pub struct FirewallIcmpForm {
    pub csrf: String,
    /// `on` or `off` — die Beschriftung des Knopfes, nicht ein Zustand.
    pub target: String,
}

#[derive(Debug, Deserialize)]
pub struct FirewallForwardAddForm {
    pub csrf: String,
    #[serde(default)]
    pub proto: String,
    /// Kept as text: `abc` und `70000` verdienen einen Satz, kein 400.
    #[serde(default)]
    pub port: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub to_port: String,
    /// Leer heißt „egal welche Schnittstelle“.
    #[serde(default)]
    pub iface: String,
    /// Die Checkbox schickt nur etwas, wenn sie gesetzt ist.
    #[serde(default)]
    pub masquerade: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FirewallForwardRemoveForm {
    pub csrf: String,
    pub proto: String,
    pub port: u16,
    pub to_port: u16,
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("added") => Some(Flash {
            ok: true,
            text: "Regel hinzugefügt.",
        }),
        Some("removed") => Some(Flash {
            ok: true,
            text: "Regel entfernt.",
        }),
        Some("enabled") => Some(Flash {
            ok: true,
            text: "Firewall aktiviert.",
        }),
        Some("disabled") => Some(Flash {
            ok: true,
            text: "Firewall deaktiviert.",
        }),
        Some("ping-on") => Some(Flash {
            ok: true,
            text: "Der Server antwortet wieder auf Ping.",
        }),
        Some("ping-off") => Some(Flash {
            ok: true,
            text: "Der Server verwirft jetzt Ping-Anfragen.",
        }),
        Some("forward-added") => Some(Flash {
            ok: true,
            text: "Weiterleitung gespeichert.",
        }),
        Some("forward-removed") => Some(Flash {
            ok: true,
            text: "Weiterleitung entfernt.",
        }),
        _ => None,
    }
}

/// Read-only list, add form and the on/off switch.
pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Firewall", Nav::Firewall);

    match state::call(&state, &Request::FirewallStatus).await {
        Ok(IpcResponse::Firewall(report)) => html(
            StatusCode::OK,
            view::firewall(
                &page,
                session.is_admin(),
                &report,
                &FirewallDraft::new(),
                flash(&query).as_ref(),
                None,
            ),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected FirewallStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            html(StatusCode::OK, view::firewall_failed(&page, &error.message))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// What one mutation sends, how it is audited and which flash it earns.
struct Change<'a> {
    request: Request,
    audit_action: &'a str,
    audit_detail: &'a str,
    ok: &'static str,
}

/// Send one mutation and render its outcome.
///
/// Success is a redirect, so a reload cannot repeat the change. A refusal is a
/// 422 with the fresh report and the daemon's reason; the report is re-read
/// because the refused step may still have changed nothing but the page must
/// show the current truth.
async fn apply(
    state: &AppState,
    session: &state::Session,
    ip: &str,
    change: Change<'_>,
    draft: &FirewallDraft,
) -> Response {
    match state::call(state, &change.request).await {
        Ok(IpcResponse::Firewall(_)) => {
            audit(
                state,
                &session.user.username,
                change.audit_action,
                Some("firewall"),
                Some(change.audit_detail),
                ip,
            )
            .await;
            redirect(&format!("/firewall?ok={}", change.ok))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected firewall mutation response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => rejected(state, session, draft, &error.message).await,
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Re-render the page with the daemon's complaint and the submitted values.
async fn rejected(
    state: &AppState,
    session: &state::Session,
    draft: &FirewallDraft,
    message: &str,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Firewall", Nav::Firewall);

    match state::call(state, &Request::FirewallStatus).await {
        Ok(IpcResponse::Firewall(report)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::firewall(
                &page,
                session.is_admin(),
                &report,
                draft,
                None,
                Some(message),
            ),
        ),
        _ => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::firewall_failed(&page, message),
        ),
    }
}

/// The form's port as a number, or the sentence the operator gets to read.
///
/// Empty is a valid answer: a rule without a port covers every port of one
/// source (`ufw deny from 203.0.113.7`). The daemon refuses that combination
/// without a source, and the page says so before sending.
fn parse_port(raw: &str) -> Result<Option<u16>, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    match text.parse::<u16>() {
        Ok(0) => Err("Port 0 gibt es nicht — erlaubt sind 1 bis 65535.".into()),
        Ok(port) => Ok(Some(port)),
        Err(_) => Err(format!(
            "`{}` ist kein Port — erlaubt sind 1 bis 65535, oder das Feld bleibt für \
             „alle Ports“ leer.",
            text
        )),
    }
}

/// How a rule reads in the audit log: `deny 22/tcp von 203.0.113.7`.
fn describe(action: &str, port: Option<u16>, source: Option<&str>) -> String {
    let target = match port {
        Some(port) => port.to_string(),
        None => "alle Ports".to_string(),
    };
    match source {
        Some(source) => format!("{} {} von {}", action.trim(), target, source),
        None => format!("{} {}", action.trim(), target),
    }
}

/// Add one rule.
pub async fn add(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FirewallAddForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let draft = FirewallDraft {
        action: form.action.clone(),
        port: form.port.clone(),
        proto: form.proto.clone(),
        from: form.from.clone(),
        ..FirewallDraft::new()
    };

    let port = match parse_port(&form.port) {
        Ok(port) => port,
        Err(message) => return rejected(&state, &session, &draft, &message).await,
    };

    let from = Some(form.from.trim().to_string()).filter(|value| !value.is_empty());
    if port.is_none() && from.is_none() {
        return rejected(
            &state,
            &session,
            &draft,
            "Eine Regel ohne Port gilt für jede Adresse und jeden Port — bitte eine Quelle \
             angeben oder einen Port.",
        )
        .await;
    }
    let detail = describe(&form.action, port, from.as_deref());

    let request = Request::FirewallAdd {
        action: form.action.trim().to_string(),
        port,
        proto: form.proto.trim().to_string(),
        from,
    };

    apply(
        &state,
        &session,
        &ip,
        Change {
            request,
            audit_action: "firewall_add",
            audit_detail: &detail,
            ok: "added",
        },
        &draft,
    )
    .await
}

/// Delete one rule the table shows.
pub async fn remove(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FirewallRemoveForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let port = match parse_port(&form.port) {
        Ok(port) => port,
        Err(message) => return rejected(&state, &session, &FirewallDraft::new(), &message).await,
    };

    let from = Some(form.from.trim().to_string()).filter(|value| !value.is_empty());
    let detail = describe(&form.action, port, from.as_deref());

    let request = Request::FirewallRemove {
        action: form.action.trim().to_string(),
        port,
        proto: form.proto.trim().to_string(),
        from,
    };

    apply(
        &state,
        &session,
        &ip,
        Change {
            request,
            audit_action: "firewall_remove",
            audit_detail: &detail,
            ok: "removed",
        },
        &FirewallDraft::new(),
    )
    .await
}

/// Switch the firewall on or off.
///
/// The form sends `target=enable|disable`, so a stale page cannot do the
/// opposite of what its button said.
pub async fn toggle(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FirewallToggleForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let (enabled, ok) = match form.target.as_str() {
        "enable" => (true, "enabled"),
        "disable" => (false, "disabled"),
        _ => {
            return rejected(
                &state,
                &session,
                &FirewallDraft::new(),
                "Unbekannte Aktion — bitte die Seite neu laden.",
            )
            .await
        }
    };
    let detail = if enabled { "aktiviert" } else { "deaktiviert" };

    apply(
        &state,
        &session,
        &ip,
        Change {
            request: Request::FirewallToggle { enabled },
            audit_action: "firewall_toggle",
            audit_detail: detail,
            ok,
        },
        &FirewallDraft::new(),
    )
    .await
}

/// Ping von außen an- oder abschalten.
///
/// Der Knopf sendet `target=on|off`; ein unbekannter Wert wird abgelehnt, damit
/// eine veraltete Seite nicht das Gegenteil ihres Textes tut.
pub async fn icmp(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FirewallIcmpForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let echo_request = match form.target.as_str() {
        "on" => true,
        "off" => false,
        _ => {
            return rejected(
                &state,
                &session,
                &FirewallDraft::new(),
                "Unbekannte Aktion — bitte die Seite neu laden.",
            )
            .await
        }
    };
    let (detail, ok) = if echo_request {
        ("Ping erlaubt", "ping-on")
    } else {
        ("Ping verworfen", "ping-off")
    };

    apply(
        &state,
        &session,
        &ip,
        Change {
            request: Request::FirewallIcmp { echo_request },
            audit_action: "firewall_icmp",
            audit_detail: detail,
            ok,
        },
        &FirewallDraft::new(),
    )
    .await
}

/// Der Formular-Port als Zahl, oder der Satz, den der Operator lesen soll.
fn required_port(raw: &str, label: &str) -> Result<u16, String> {
    match parse_port(raw)? {
        Some(port) => Ok(port),
        None => Err(format!(
            "Bitte einen {label} angeben — erlaubt sind 1 bis 65535."
        )),
    }
}

/// Eine Port-Weiterleitung speichern.
pub async fn forward_add(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FirewallForwardAddForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let draft = FirewallDraft {
        forward_port: form.port.clone(),
        forward_proto: form.proto.clone(),
        forward_to: form.to.clone(),
        forward_to_port: form.to_port.clone(),
        forward_iface: form.iface.clone(),
        forward_masquerade: form.masquerade.is_some(),
        ..FirewallDraft::default()
    };

    let port = match required_port(&form.port, "öffentlichen Port") {
        Ok(port) => port,
        Err(message) => return rejected(&state, &session, &draft, &message).await,
    };
    let to_port = match required_port(&form.to_port, "Ziel-Port") {
        Ok(port) => port,
        Err(message) => return rejected(&state, &session, &draft, &message).await,
    };

    if form.to.trim().is_empty() {
        return rejected(
            &state,
            &session,
            &draft,
            "Bitte eine Ziel-Adresse angeben — Beispiele: 10.0.0.5 oder 192.168.1.20.",
        )
        .await;
    }

    let iface = Some(form.iface.trim().to_string()).filter(|value| !value.is_empty());
    let detail = format!(
        "{}/{} → {}:{}",
        port,
        form.proto.trim(),
        form.to.trim(),
        to_port
    );

    let request = Request::FirewallForwardAdd {
        proto: form.proto.trim().to_string(),
        port,
        to: form.to.trim().to_string(),
        to_port,
        masquerade: form.masquerade.is_some(),
        iface,
    };

    apply(
        &state,
        &session,
        &ip,
        Change {
            request,
            audit_action: "firewall_forward_add",
            audit_detail: &detail,
            ok: "forward-added",
        },
        &draft,
    )
    .await
}

/// Eine Port-Weiterleitung entfernen.
pub async fn forward_remove(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FirewallForwardRemoveForm>,
) -> Response {
    let (session, ip) = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let detail = format!(
        "{}/{} → Port {}",
        form.port,
        form.proto.trim(),
        form.to_port
    );

    apply(
        &state,
        &session,
        &ip,
        Change {
            request: Request::FirewallForwardRemove {
                proto: form.proto.trim().to_string(),
                port: form.port,
                to_port: form.to_port,
            },
            audit_action: "firewall_forward_remove",
            audit_detail: &detail,
            ok: "forward-removed",
        },
        &FirewallDraft::new(),
    )
    .await
}
