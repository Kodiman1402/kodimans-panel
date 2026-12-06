//! ZIP deploys: the browser side of `DeployBegin` / `DeployChunk` / `DeployCommit`.
//!
//! The archive is never buffered as a whole. The multipart field is streamed,
//! cut into [`UPLOAD_CHUNK_BYTES`] slices and forwarded to the daemon, which
//! writes the staging file and only unpacks it on `DeployCommit`. Every error
//! path aborts the upload, so a broken transfer leaves neither a staging file
//! nor a half-written release.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{
    encode_upload_chunk, DeployReport, Request, Response as IpcResponse, MAX_UPLOAD_BYTES,
    UPLOAD_CHUNK_BYTES,
};
use serde::Deserialize;

use crate::auth;
use crate::db::{unix_now, Site};
use crate::http::{csrf_failure, forbidden, html, internal_error, not_found, redirect};
use crate::routes::sites::{CsrfOnly, FlashQuery};
use crate::routes::{audit, daemon_down, page_for};
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

/// Multipart overhead (boundaries, part headers, the CSRF field) on top of the
/// archive itself.
const BODY_OVERHEAD: usize = 256 * 1024;

/// Axum rejects bigger bodies before a single byte is read. A 64 MiB archive
/// plus the form overhead therefore still fits.
pub const MAX_BODY_BYTES: usize = MAX_UPLOAD_BYTES as usize + BODY_OVERHEAD;

/// How many releases the deploy page lists.
pub(crate) const HISTORY_LIMIT: i64 = 8;

/// Deploys only make sense for archives the panel serves itself.
pub(crate) const STATIC_ONLY: &str = "Deploys sind nur für statische Sites vorgesehen — ein Reverse-Proxy liefert seine Inhalte selbst aus.";

/// Deleting the release `current` points at would take the site offline.
const ACTIVE_RELEASE: &str =
    "Das aktive Release kann nicht gelöscht werden — vorher ein anderes Release aktivieren.";

/// Why an upload attempt stopped.
pub(crate) enum Failure {
    /// The multipart body could not be read (dropped connection, too large).
    Body(String),
    /// CSRF token missing or wrong.
    Csrf,
    /// The account may look, but not deploy.
    Role,
    /// The daemon answered with an error.
    Daemon(DaemonError),
    /// The form itself was unusable (no file, wrong site kind, too large).
    Form(&'static str),
    /// The daemon answered in a shape this version does not know.
    Unexpected(String),
}

/// The deploy page: current release, history and the upload form.
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    let deploys = match state.db.deploys(site.id, HISTORY_LIMIT).await {
        Ok(deploys) => deploys,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let chrome = page_for(&state, &session, &csrf, "Deploy", Nav::Sites);
    html(
        StatusCode::OK,
        view::deploy(
            &chrome,
            &site,
            &deploys,
            &csrf,
            session.can_write(),
            flash(&query).as_ref(),
        ),
    )
}

/// `POST /sites/{slug}/deploy` — stream a ZIP archive to the daemon.
pub async fn upload(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    let ip = state::client_ip(&state, &headers, peer.as_ref()).addr;

    let report = match receive(&state, &session, &site, multipart).await {
        Ok(report) => report,
        Err(failure) => return failure_page(&state, &session, &site, failure).await,
    };

    // The release is live at this point; a failing history write must not turn
    // a successful deploy into an error page.
    let bytes = i64::try_from(report.bytes).ok();
    if let Err(err) = state
        .db
        .record_deploy(site.id, &report.release, "zip", bytes, None, unix_now())
        .await
    {
        tracing::error!(error = %err, slug = site.slug, release = report.release, "deploy not recorded");
    }

    audit(
        &state,
        &session.user.username,
        "site_deploy",
        Some(&site.slug),
        Some(&format!(
            "release {} ({} Dateien, {} Bytes)",
            report.release, report.files, report.bytes
        )),
        &ip,
    )
    .await;

    tracing::info!(
        slug = site.slug,
        release = report.release,
        files = report.files,
        bytes = report.bytes,
        "release activated"
    );

    redirect(&format!("/sites/{}/deploy?ok=deployed", site.slug))
}

/// `POST /sites/{slug}/deploy/activate` — roll back to an older release.
///
/// Only the `current` symlink moves, so no archive is touched and nothing is
/// deleted; repeatable in both directions. The history keeps its `created_at`,
/// only `activated_at` is updated.
pub async fn activate(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<ReleaseForm>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let failure = if !auth::const_eq(&session.csrf(&state), &form.csrf) {
        Failure::Csrf
    } else if !session.can_write() {
        Failure::Role
    } else if site.kind != "static" {
        Failure::Form(STATIC_ONLY)
    } else {
        let request = Request::ReleaseActivate {
            slug: site.slug.clone(),
            release: form.release.clone(),
        };
        match state::call(&state, &request).await {
            Ok(IpcResponse::Ok) => {
                // The symlink moved already; a failing history write must not
                // turn a successful rollback into an error page.
                if let Err(err) = state
                    .db
                    .mark_activated(site.id, &form.release, unix_now())
                    .await
                {
                    tracing::error!(
                        error = %err,
                        slug = site.slug,
                        release = form.release,
                        "activation not recorded"
                    );
                }

                let ip = state::client_ip(&state, &headers, peer.as_ref()).addr;
                audit(
                    &state,
                    &session.user.username,
                    "site_release_activate",
                    Some(&site.slug),
                    Some(&format!("release {}", form.release)),
                    &ip,
                )
                .await;

                tracing::info!(
                    slug = site.slug,
                    release = form.release,
                    "release re-activated"
                );
                return redirect(&format!("/sites/{}/deploy?ok=activated", site.slug));
            }
            Ok(other) => Failure::Unexpected(format!(
                "unerwartete Antwort auf ReleaseActivate: {other:?}"
            )),
            Err(error) => Failure::Daemon(error),
        }
    };

    failure_page(&state, &session, &site, failure).await
}

/// The release buttons in the history (`Aktivieren` and `Löschen`).
#[derive(Debug, Deserialize)]
pub struct ReleaseForm {
    pub csrf: String,
    /// Release directory name, taken from the row the button belongs to.
    pub release: String,
}

/// `GET /sites/{slug}/deploy/remove/{release}` — confirm deleting a release.
///
/// Deleting is permanent, so the `Löschen` link never posts directly but opens
/// this page first, exactly like deleting a site or an account.
pub async fn remove_confirm(
    State(state): State<SharedState>,
    Path((slug, release)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    if !session.can_write() {
        return forbidden();
    }
    let row = match state.db.deploy_row(site.id, &release).await {
        Ok(row) => row,
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let chrome = page_for(&state, &session, &csrf, "Release löschen", Nav::Sites);
    html(
        StatusCode::OK,
        view::release_delete(&chrome, &site, &release, row.as_ref(), &csrf),
    )
}

/// `POST /sites/{slug}/deploy/remove/{release}` — delete one release directory.
///
/// The daemon owns the files and refuses to delete the active release; only the
/// history row is removed here, and only after the directory is gone.
pub async fn remove(
    State(state): State<SharedState>,
    Path((slug, release)): Path<(String, String)>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnly>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let failure = if !auth::const_eq(&session.csrf(&state), &form.csrf) {
        Failure::Csrf
    } else if !session.can_write() {
        Failure::Role
    } else if site.kind != "static" {
        Failure::Form(STATIC_ONLY)
    } else {
        let request = Request::ReleaseRemove {
            slug: site.slug.clone(),
            release: release.clone(),
        };
        match state::call(&state, &request).await {
            Ok(IpcResponse::Ok) => {
                // The directory is gone; a failing history write must not turn
                // the delete into an error page.
                match state.db.delete_deploy(site.id, &release).await {
                    Ok(true) => {}
                    Ok(false) => tracing::warn!(
                        slug = site.slug,
                        release,
                        "the daemon removed a release that was not in the history"
                    ),
                    Err(err) => tracing::error!(
                        error = %err,
                        slug = site.slug,
                        release,
                        "removed release still in the history"
                    ),
                }

                let ip = state::client_ip(&state, &headers, peer.as_ref()).addr;
                audit(
                    &state,
                    &session.user.username,
                    "site_release_remove",
                    Some(&site.slug),
                    Some(&format!("release {release}")),
                    &ip,
                )
                .await;

                tracing::info!(slug = site.slug, release, "release removed");
                return redirect(&format!("/sites/{}/deploy?ok=removed", site.slug));
            }
            Ok(other) => {
                Failure::Unexpected(format!("unerwartete Antwort auf ReleaseRemove: {other:?}"))
            }
            Err(DaemonError::Remote(error)) if error.code == "release_active" => {
                Failure::Form(ACTIVE_RELEASE)
            }
            Err(error) => Failure::Daemon(error),
        }
    };

    failure_page(&state, &session, &site, failure).await
}

/// Read the multipart body and drive the daemon through the upload protocol.
///
/// The CSRF token must arrive before the file: it is checked while the body is
/// still being read, so not a single byte of a foreign archive is forwarded.
async fn receive(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    mut multipart: Multipart,
) -> Result<DeployReport, Failure> {
    if !session.can_write() {
        return Err(Failure::Role);
    }
    if site.kind != "static" {
        return Err(Failure::Form(STATIC_ONLY));
    }

    let expected = session.csrf(state);
    let mut csrf_ok = false;
    let mut upload: Option<String> = None;
    let mut buffer: Vec<u8> = Vec::with_capacity(UPLOAD_CHUNK_BYTES);
    let mut received: u64 = 0;

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(err) => {
                return Err(give_up(state, upload.as_deref(), Failure::Body(err.to_string())).await)
            }
        };

        match field.name() {
            Some("csrf") => {
                let token = match field.text().await {
                    Ok(token) => token,
                    Err(err) => {
                        return Err(give_up(
                            state,
                            upload.as_deref(),
                            Failure::Body(err.to_string()),
                        )
                        .await)
                    }
                };
                if !auth::const_eq(&expected, &token) {
                    return Err(give_up(state, upload.as_deref(), Failure::Csrf).await);
                }
                csrf_ok = true;
            }
            Some("file") => {
                if !csrf_ok {
                    return Err(Failure::Form(
                        "Das Formular ist unvollständig (CSRF-Token fehlt). Bitte neu laden.",
                    ));
                }
                if upload.is_some() {
                    return Err(give_up(
                        state,
                        upload.as_deref(),
                        Failure::Form("Bitte nur ein Archiv pro Deploy übertragen."),
                    )
                    .await);
                }

                loop {
                    let chunk = match field.chunk().await {
                        Ok(Some(chunk)) => chunk,
                        Ok(None) => break,
                        Err(err) => {
                            return Err(give_up(
                                state,
                                upload.as_deref(),
                                Failure::Body(err.to_string()),
                            )
                            .await)
                        }
                    };

                    // The staging file starts with the first byte, so an empty
                    // file input never touches the daemon at all.
                    if upload.is_none() {
                        upload = Some(begin(state, site).await?);
                    }

                    received = received.saturating_add(chunk.len() as u64);
                    if received > MAX_UPLOAD_BYTES {
                        return Err(give_up(
                            state,
                            upload.as_deref(),
                            Failure::Form("Das Archiv ist größer als 64 MiB."),
                        )
                        .await);
                    }

                    buffer.extend_from_slice(&chunk);
                    // Send whole chunks only: a single chunk must stay below
                    // `MAX_FRAME_LEN`, and hyper may hand over large slices.
                    while buffer.len() >= UPLOAD_CHUNK_BYTES {
                        let tail = buffer.split_off(UPLOAD_CHUNK_BYTES);
                        let full = std::mem::replace(&mut buffer, tail);
                        let Some(id) = upload.as_deref() else {
                            unreachable!("an upload id exists once the first byte arrived");
                        };
                        if let Err(failure) = send_chunk(state, id, &full).await {
                            return Err(give_up(state, upload.as_deref(), failure).await);
                        }
                    }
                }
            }
            // Unknown fields are drained by the extractor; nothing to do.
            _ => {}
        }
    }

    let Some(id) = upload else {
        return Err(Failure::Form("Es wurde keine Archivdatei übertragen."));
    };

    if !buffer.is_empty() {
        if let Err(failure) = send_chunk(state, &id, &buffer).await {
            return Err(give_up(state, Some(&id), failure).await);
        }
    }

    match commit(state, &id).await {
        Ok(report) => Ok(report),
        Err(failure) => Err(give_up(state, Some(&id), failure).await),
    }
}

/// `DeployBegin`: the daemon creates the staging file and returns its id.
pub(crate) async fn begin(state: &AppState, site: &Site) -> Result<String, Failure> {
    let request = Request::DeployBegin {
        slug: site.slug.clone(),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::DeployStarted { upload, .. }) => Ok(upload),
        Ok(other) => Err(Failure::Unexpected(format!(
            "unerwartete Antwort auf DeployBegin: {other:?}"
        ))),
        Err(error) => Err(Failure::Daemon(error)),
    }
}

/// `UploadBegin`: a staging file that belongs to **no** site.
///
/// A PostgreSQL dump is not a release of any site, so it cannot use
/// [`begin`] — the daemon would refuse a slug that is not a site, and a dump
/// staged under a site's name would be addressable from that site's deploy.
pub(crate) async fn begin_detached(state: &AppState) -> Result<String, Failure> {
    match state::call(state, &Request::UploadBegin).await {
        Ok(IpcResponse::UploadStarted { upload, .. }) => Ok(upload),
        Ok(other) => Err(Failure::Unexpected(format!(
            "unerwartete Antwort auf UploadBegin: {other:?}"
        ))),
        Err(error) => Err(Failure::Daemon(error)),
    }
}

/// `DeployChunk`: append one base64 chunk to the staging file.
pub(crate) async fn send_chunk(
    state: &AppState,
    upload: &str,
    bytes: &[u8],
) -> Result<(), Failure> {
    let request = Request::DeployChunk {
        upload: upload.to_string(),
        data: encode_upload_chunk(bytes),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::Ok) => Ok(()),
        Ok(other) => Err(Failure::Unexpected(format!(
            "unerwartete Antwort auf DeployChunk: {other:?}"
        ))),
        Err(error) => Err(Failure::Daemon(error)),
    }
}

/// `UploadChunk`: the same chunk for a site-free upload.
///
/// The daemon keys chunks by upload id, so a `DeployChunk` would work too —
/// but only by accident, and a request that says "deploy" must not be the one
/// that fills a database dump.
pub(crate) async fn send_detached_chunk(
    state: &AppState,
    upload: &str,
    bytes: &[u8],
) -> Result<(), Failure> {
    let request = Request::UploadChunk {
        upload: upload.to_string(),
        data: encode_upload_chunk(bytes),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::Ok) => Ok(()),
        Ok(other) => Err(Failure::Unexpected(format!(
            "unerwartete Antwort auf UploadChunk: {other:?}"
        ))),
        Err(error) => Err(Failure::Daemon(error)),
    }
}

/// `DeployCommit`: unpack, activate and report the new release.
async fn commit(state: &AppState, upload: &str) -> Result<DeployReport, Failure> {
    let request = Request::DeployCommit {
        upload: upload.to_string(),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::Deployed(report)) => Ok(report),
        Ok(other) => Err(Failure::Unexpected(format!(
            "unerwartete Antwort auf DeployCommit: {other:?}"
        ))),
        Err(error) => Err(Failure::Daemon(error)),
    }
}

/// Best-effort cleanup: an aborted upload must never keep a staging file alive.
pub(crate) async fn give_up(state: &AppState, upload: Option<&str>, failure: Failure) -> Failure {
    if let Some(upload) = upload {
        let request = Request::DeployAbort {
            upload: upload.to_string(),
        };
        if let Err(error) = state::call(state, &request).await {
            tracing::warn!(upload = upload, error = %error.message(), "cannot abort an upload");
        }
    }
    failure
}

/// Turn a [`Failure`] into the page the browser sees.
async fn failure_page(
    state: &AppState,
    session: &state::Session,
    site: &Site,
    failure: Failure,
) -> Response {
    let message = match failure {
        Failure::Csrf => return csrf_failure(),
        Failure::Role => return forbidden(),
        Failure::Daemon(error) if error.is_unavailable() => {
            return daemon_down(state, session, &error)
        }
        Failure::Daemon(error) => error.message(),
        Failure::Form(message) => message.to_string(),
        Failure::Body(detail) => format!("Die Übertragung wurde abgebrochen: {detail}"),
        Failure::Unexpected(detail) => {
            tracing::error!(detail = %detail, "unexpected daemon answer during a deploy");
            return internal_error(&anyhow::anyhow!(detail));
        }
    };

    let deploys = state
        .db
        .deploys(site.id, HISTORY_LIMIT)
        .await
        .unwrap_or_default();
    let csrf = session.csrf(state);
    let chrome = page_for(state, session, &csrf, "Deploy", Nav::Sites);
    let flash = Flash {
        ok: false,
        text: &message,
    };
    html(
        StatusCode::UNPROCESSABLE_ENTITY,
        view::deploy(
            &chrome,
            site,
            &deploys,
            &csrf,
            session.can_write(),
            Some(&flash),
        ),
    )
}

/// Feedback after the redirect back to the deploy page.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match query.ok.as_deref() {
        Some("deployed") => Some(Flash {
            ok: true,
            text: "Archiv entpackt: neues Release ist aktiv und über current erreichbar.",
        }),
        Some("activated") => Some(Flash {
            ok: true,
            text: "Das gewählte Release ist wieder aktiv; die Dateien des vorherigen Releases bleiben erhalten.",
        }),
        Some("removed") => Some(Flash {
            ok: true,
            text: "Das Release wurde gelöscht; ein Rollback darauf ist nicht mehr möglich.",
        }),
        Some("git-saved") => Some(Flash {
            ok: true,
            text: "Git-Quelle gespeichert. Der Webhook bleibt bestehen, bis du ein neues Token erzeugst.",
        }),
        Some("git-pulled") => Some(Flash {
            ok: true,
            text: "Repository geklont: das neue Release ist aktiv und über current erreichbar.",
        }),
        Some("git-token") => Some(Flash {
            ok: true,
            text: "Webhook-Token erneuert — die alte Adresse ist ab sofort ungültig.",
        }),
        Some("git-secret") => Some(Flash {
            ok: true,
            text: "Webhook-Secret gespeichert. Die Forge muss ihre Aufrufe ab jetzt signieren; ein leeres Feld hebt die Prüfung wieder auf.",
        }),
        _ => None,
    }
}
