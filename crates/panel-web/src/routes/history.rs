//! Der Änderungsverlauf einer Site: die Seite hinter „Diesen Stand
//! wiederherstellen“.
//!
//! Lesen darf jede Sitzung; Zurückrollen ist `write` (admin und operator) —
//! es ist dieselbe Strecke wie ein Speichern im Formular, nur ohne Tippen:
//! `SiteDraft::from_site` baut aus dem Snapshot einen Entwurf, `to_spec_for`
//! daraus die Spec, der Daemon rendert den Vhost.
//!
//! Der Snapshot *vor* dem Zurückrollen ist Absicht: auch ein Revert ist eine
//! Änderung und muss selbst rückgängig zu machen sein.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use panel_core::{SiteKind, Slug};
use panel_ipc::{Request, Response as IpcResponse};
use serde::Deserialize;

use crate::db::{unix_now, Db, NewSite, Site};
use crate::http::{html, internal_error, not_found, redirect};
use crate::routes::sites::FlashQuery;
use crate::routes::{audit, guard_write, page_for};
use crate::siteform::SiteDraft;
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Deserialize)]
pub struct RestoreForm {
    pub csrf: String,
    /// Id des Snapshots als Text: ein kaputter Wert wird zur 404 wie eine
    /// unbekannte Id, nicht zu einem 400 aus dem Formular-Extraktor.
    pub id: String,
}

/// Load the site or answer with the right error page.
async fn site_or_error(state: &SharedState, slug: &str) -> Result<Site, Box<Response>> {
    let Ok(slug) = Slug::parse(slug) else {
        return Err(Box::new(not_found()));
    };
    match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => Ok(site),
        Ok(None) => Err(Box::new(not_found())),
        Err(err) => Err(Box::new(internal_error(&err))),
    }
}

/// Meldung nach einem Redirect; `?err=` nennt den Grund, `?ok=` den Erfolg.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("restored"), _) => Some(Flash {
            ok: true,
            text: "Stand wiederhergestellt: die Werte stehen in der Datenbank und \
                   der nginx-Vhost wurde neu geladen.",
        }),
        (_, Some("gone")) => Some(Flash {
            ok: false,
            text: "Diesen Stand gibt es nicht mehr — ältere Einträge fallen nach \
                   fünfzig Änderungen weg.",
        }),
        (_, Some("taken")) => Some(Flash {
            ok: false,
            text: "Eine Domain dieses Stands gehört inzwischen einer anderen Site. \
                   Bitte dort zuerst entfernen.",
        }),
        (_, Some("daemon")) => Some(Flash {
            ok: false,
            text: "Der Daemon hat den Vhost abgelehnt; die Site steht mit dem Fehler \
                   in der Liste und behält ihren alten Zustand.",
        }),
        (_, Some("broken")) => Some(Flash {
            ok: false,
            text: "Der gespeicherte Stand lässt sich nicht mehr in ein Formular \
                   übersetzen (etwa aus einer älteren Version). Bitte von Hand \
                   eintragen.",
        }),
        _ => None,
    }
}

/// `GET /sites/{slug}/changes`
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    Query(query): Query<FlashQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };
    render(&state, &session, &site, flash(&query)).await
}

async fn render(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    flash: Option<Flash<'_>>,
) -> Response {
    let entries = match state.db.site_history(site.id, Db::SITE_HISTORY_KEEP).await {
        Ok(entries) => entries,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Änderungen", Nav::Sites);
    html(
        StatusCode::OK,
        view::site_change_history(
            &page,
            site,
            &entries,
            session.can_write(),
            &csrf,
            flash.as_ref(),
        ),
    )
}

/// `POST /sites/{slug}/changes/restore` — den gespeicherten Stand zurückschreiben.
pub async fn restore(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<RestoreForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };
    let back = format!("/sites/{}/changes", site.slug);

    let Ok(id) = form.id.trim().parse::<i64>() else {
        return redirect(&format!("{back}?err=gone"));
    };
    let entry = match state.db.site_history_entry(site.id, id).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return redirect(&format!("{back}?err=gone")),
        Err(err) => return internal_error(&err),
    };

    // Der Slug ist die Identität und ändert sich nicht; das Docroot bleibt das
    // der aktuellen Zeile, dort liegen die Releases. Alles andere kommt aus dem
    // Snapshot.
    let restored = entry.to_site(&site);
    let Ok(target) = Slug::parse(restored.slug.as_str()) else {
        return redirect(&format!("{back}?err=broken"));
    };
    let draft = SiteDraft::from_site(&restored);
    let spec = match draft.to_spec_for(&target) {
        Ok(spec) => spec,
        Err(_) => return redirect(&format!("{back}?err=broken")),
    };

    let domains: Vec<String> = spec
        .all_domains()
        .map(|domain| domain.as_str().to_string())
        .collect();
    // Eine Domain, die inzwischen einer anderen Site gehört, würde beim
    // Zurückschreiben zwei vhosts auf denselben Namen zeigen lassen.
    match state.db.domains_taken(&domains, Some(site.id)).await {
        Ok(taken) if !taken.is_empty() => return redirect(&format!("{back}?err=taken")),
        Ok(_) => {}
        Err(err) => return internal_error(&err),
    }

    let now = unix_now();
    // Der Revert ist selbst eine Änderung: erst den aktuellen Zustand
    // festhalten, dann schreiben. Sonst wäre der Weg zurück einseitig.
    if let Err(err) = state
        .db
        .snapshot_site(&site, "site_revert", &session.user.username, now)
        .await
    {
        return internal_error(&err);
    }

    match state::call(&state, &Request::SiteApply { spec: spec.clone() }).await {
        Ok(IpcResponse::SiteApplied(report)) => {
            let upstream = match &spec.kind {
                SiteKind::ReverseProxy { upstream } => Some(upstream.to_string()),
                SiteKind::Static => None,
            };
            let record = NewSite {
                slug: spec.slug.as_str(),
                name: draft.name.trim(),
                kind: spec.kind.as_str(),
                upstream: upstream.as_deref(),
                preset: spec.preset.as_str(),
                tls: spec.tls.as_str(),
                php: spec.php.as_ref().map(|version| version.as_str()),
                status: "active",
                docroot: site.docroot.as_str(),
                last_error: None,
                domains: &domains,
                vhost: spec.vhost.clone(),
                routes: &spec.routes,
                quota_bytes: spec.quota_bytes.and_then(|bytes| i64::try_from(bytes).ok()),
                database_engine: spec.database_engine.as_str(),
            };
            if let Err(err) = state.db.save_site(&record, now).await {
                return internal_error(&err);
            }
            audit(
                &state,
                &session.user.username,
                "site_revert",
                Some(site.slug.as_str()),
                Some(&format!(
                    "Stand {id} · {} Domains · TLS {}{}",
                    domains.len(),
                    spec.tls.as_str(),
                    if report.reloaded {
                        " · Vhost neu geladen"
                    } else {
                        ""
                    }
                )),
                &ip,
            )
            .await;
            tracing::info!(slug = site.slug.as_str(), id = id, "site state restored");
            redirect(&format!("{back}?ok=restored"))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteApply response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // Der Daemon hat abgelehnt: die Zeile bleibt, wie sie war, und
            // bekommt nur den Grund — genau wie beim Speichern im Formular.
            let detail = format!("{}: {}", error.code, error.message);
            if let Err(err) = state
                .db
                .set_site_status(site.slug.as_str(), "error", Some(&detail), now)
                .await
            {
                tracing::warn!(error = %err, "cannot store the revert error");
            }
            audit(
                &state,
                &session.user.username,
                "site_revert_failed",
                Some(site.slug.as_str()),
                Some(&detail),
                &ip,
            )
            .await;
            redirect(&format!("{back}?err=daemon"))
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
