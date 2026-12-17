//! Certificate overview: the browser side of `Request::CertificateList`.
//!
//! The list is open to every role, but only admins see or edit ACME contacts.
//! The overview shows what
//! nginx serves today, and finding an expired certificate is exactly what an
//! operator with "viewer" rights needs to report to whoever can renew it.

use super::{audit, guard_admin, sites::FlashQuery};
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;
use std::net::SocketAddr;

use crate::http::{html, internal_error, redirect};
use crate::routes::page_for;
use crate::state::{self, SharedState};
use crate::view::{self, Nav};

pub async fn page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let flash = (query.ok.as_deref() == Some("contact")).then_some(view::Flash {
        ok: true, text: "Kontaktadressen gespeichert. Bei einem bestehenden ACME-Konto bitte noch „Konto aktualisieren“ wählen.",
    });
    render(&state, &session, None, flash, StatusCode::OK).await
}

async fn render(
    state: &SharedState,
    session: &state::Session,
    draft: Option<&str>,
    flash: Option<view::Flash<'_>>,
    status: StatusCode,
) -> Response {
    // Names for slugs: the daemon only knows certificate directories.
    let sites = match state.db.list_sites().await {
        Ok(sites) => sites,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Zertifikate", Nav::Certificates);

    match state::call(state, &Request::CertificateList).await {
        Ok(IpcResponse::Certificates(report)) => {
            let contact = session.is_admin().then(|| {
                let path = state.policy.read().ok()?.config_path.clone()?;
                let config = panel_system::Config::load(&path).ok()?;
                Some(config.acme_email.unwrap_or_default())
            });
            let card = match contact {
                Some(Some(saved)) => view::certificate_contact(&csrf, &saved, draft, flash.as_ref()),
                Some(None) => "<p class=\"hint\">ACME-Kontakte können ohne lesbare Konfigurationsdatei nicht bearbeitet werden.</p>".into(),
                None => String::new(),
            };
            html(status, view::certificates(&page, &report, &sites, &card))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected CertificateList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

#[derive(Deserialize)]
pub struct ContactForm {
    csrf: String,
    acme_email: String,
}

pub async fn save_contact(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ContactForm>,
) -> Response {
    let guard = match guard_admin(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => guard,
        Err(response) => return *response,
    };
    let path = state
        .policy
        .read()
        .ok()
        .and_then(|policy| policy.config_path.clone());
    let Some(path) = path else {
        return render(&state, &guard.session, None, None, StatusCode::CONFLICT).await;
    };
    let message = match panel_system::settings::render_acme_contacts(&path, &form.acme_email) {
        Err(err) => err.to_string(),
        Ok(body) => match state::call(&state, &Request::ConfigWrite { body }).await {
            Ok(IpcResponse::ConfigWritten { .. }) => {
                audit(
                    &state,
                    &guard.session.user.username,
                    "acme_contacts_save",
                    None,
                    None,
                    &guard.ip,
                )
                .await;
                return redirect("/certificates?ok=contact");
            }
            Ok(_) => "Der Daemon hat das Speichern nicht bestätigt.".to_string(),
            Err(err) => super::settings::write_failed(&path, &err),
        },
    };
    render(
        &state,
        &guard.session,
        Some(&form.acme_email),
        Some(view::Flash {
            ok: false,
            text: &message,
        }),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await
}
