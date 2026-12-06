//! File browser of one site: the browser side of `Request::SiteFiles`,
//! `SiteFilePreview`, `SiteFileChunk` and the writing operations.
//!
//! Limited to `admin` and `operator`: a release can contain `.env`, keys and
//! backups, so looking at it is as sensitive as editing the site. Writes go
//! through the daemon, which owns the jail, the ownership and the mode — the
//! panel never touches `/var/www` itself.
//!
//! A download is a loop of `SiteFileChunk` calls: the answer says when `eof` is
//! reached, so the panel does not have to trust a size. The loop stops at
//! [`MAX_DOWNLOAD_BYTES`], because the whole file is buffered before it is sent.
//!
//! An upload is the mirror image: every `file` field of the multipart body is
//! streamed into `SiteFileUploadChunk` frames, the daemon stages them in a
//! private directory and only `SiteFileUploadCommit` puts the bytes into the
//! release. A dropped connection therefore leaves a staging file (purged on the
//! next daemon start), never a half-written file in the docroot. One form can
//! carry several files ([`MAX_UPLOAD_FILES`] at most); they are committed one
//! after the other, and a refusal of a later file names the ones that landed.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::Slug;
use panel_ipc::{
    decode_bytes, encode_upload_chunk, Request, Response as IpcResponse, UPLOAD_CHUNK_BYTES,
};
use panel_system::files::MAX_CHUNK_BYTES;
use serde::Deserialize;

use crate::auth;
use crate::http::{forbidden, html, internal_error, not_found, redirect};
use crate::routes::{audit, guard_write, page_for};
use crate::state::{self, DaemonError, SharedState};
use crate::view::{self, url_component, Nav, MAX_UPLOAD_FILES};

/// Upper bound of one download, mirroring `MAX_UPLOAD_BYTES`.
///
/// The file is collected in memory before it is handed to axum, so a release
/// with a 2 GiB database dump must not take the panel down with it.
const MAX_DOWNLOAD_BYTES: u64 = panel_ipc::MAX_UPLOAD_BYTES;

#[derive(Debug, Deserialize)]
pub struct FileQuery {
    /// Relative to the docroot; absent or empty means the root itself.
    pub path: Option<String>,
    /// Set by the redirect after an upload: how many files landed.
    ///
    /// A string, not a number: a hand-written `?ok=` with an empty value must
    /// not turn the listing into a `400`, it simply shows nothing.
    pub ok: Option<String>,
}

fn want(query: &FileQuery) -> String {
    query.path.clone().unwrap_or_default()
}

/// Load the site or answer with the right error page.
///
/// Boxed, because a `Response` is large and the happy path returns a `Site`.
async fn site_or_error(state: &SharedState, slug: &str) -> Result<crate::db::Site, Box<Response>> {
    let Ok(slug) = Slug::parse(slug) else {
        return Err(Box::new(not_found()));
    };
    match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => Ok(site),
        Ok(None) => Err(Box::new(not_found())),
        Err(err) => Err(Box::new(internal_error(&err))),
    }
}

/// One directory of the active release.
pub async fn page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Dateien", Nav::Sites);
    let path = want(&query);

    // The count comes from the redirect of an upload, never from a body: the
    // page only has to say how many files landed.
    let flash_text = match query.ok.as_deref().and_then(|ok| ok.parse::<usize>().ok()) {
        Some(1) => Some("Eine Datei hochgeladen.".to_string()),
        Some(count) if count > 1 => Some(format!("{count} Dateien hochgeladen.")),
        _ => None,
    };
    let flash = flash_text
        .as_deref()
        .map(|text| view::Flash { ok: true, text });

    let request = Request::SiteFiles {
        slug: site.slug.clone(),
        path: path.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Files(listing)) => html(
            StatusCode::OK,
            view::site_files(&page, &site, &listing, flash.as_ref()),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteFiles response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_files_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The beginning of one file, or its download.
pub async fn preview(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Datei", Nav::Sites);
    let path = want(&query);

    let request = Request::SiteFilePreview {
        slug: site.slug.clone(),
        path: path.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::FilePreview(preview)) => html(
            StatusCode::OK,
            view::site_file_preview(&page, &site, &preview),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteFilePreview response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_files_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Turn a file name into something a `Content-Disposition` header survives.
///
/// Everything outside `A-Za-z0-9._-` becomes `_`: a release may contain a file
/// called `Bestellung Müller.pdf`, and a quote or a line break in the header
/// would be an injection. The stored file is not renamed by this.
fn safe_filename(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '-' | '_' => c,
            _ => '_',
        })
        .collect();
    if cleaned.trim_matches('.').is_empty() {
        "datei".to_string()
    } else {
        cleaned
    }
}

/// Download one file of the active release.
///
/// The chunks are collected until `eof`, so the panel needs no size from a
/// listing that could be stale by the time the download starts.
pub async fn download_file(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FileQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Datei", Nav::Sites);
    let path = want(&query);
    if path.is_empty() {
        return not_found();
    }

    let mut bytes = Vec::new();
    let mut offset = 0u64;
    loop {
        let request = Request::SiteFileChunk {
            slug: site.slug.clone(),
            path: path.clone(),
            offset,
            length: MAX_CHUNK_BYTES,
        };

        let chunk = match state::call(&state, &request).await {
            Ok(IpcResponse::FileChunk(chunk)) => chunk,
            Ok(other) => {
                tracing::error!(?other, "unexpected SiteFileChunk response");
                return internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"));
            }
            Err(DaemonError::Remote(error)) => {
                return html(
                    StatusCode::OK,
                    view::site_files_failed(&page, &site, &error.message),
                )
            }
            Err(error) if error.is_unavailable() => {
                return super::daemon_down(&state, &session, &error)
            }
            Err(error) => return internal_error(&anyhow::anyhow!(error.message())),
        };

        let Ok(block) = decode_bytes(&chunk.data) else {
            tracing::error!(path = %chunk.path, "daemon sent invalid base64");
            return internal_error(&anyhow::anyhow!("ungültige Antwort vom Daemon"));
        };

        bytes.extend_from_slice(&block);
        if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
            return html(
                StatusCode::OK,
                view::site_files_too_large(&page, &site, &chunk.path, MAX_DOWNLOAD_BYTES),
            );
        }

        // A chunk that does not move forward would loop forever; the daemon
        // never sends one, but the loop must not depend on that.
        if chunk.eof || block.is_empty() {
            break;
        }
        offset = chunk.offset + block.len() as u64;
    }

    crate::http::download(bytes, "application/octet-stream", &safe_filename(&path))
}

// ---------------------------------------------------------- writing files --

/// The "Neu anlegen" form: one name field and two buttons.
#[derive(Debug, Deserialize)]
pub struct NewEntryForm {
    pub csrf: String,
    /// Directory shown when the form was submitted; empty means the root.
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub name: String,
    /// `file` or `dir`, chosen by the button that was clicked.
    #[serde(default)]
    pub kind: String,
}

#[derive(Debug, Deserialize)]
pub struct RenameEntryForm {
    pub csrf: String,
    pub path: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct SaveFileForm {
    pub csrf: String,
    pub path: String,
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteEntryForm {
    pub csrf: String,
    pub path: String,
}

/// Rechte setzen: `dir` + `name` wie bei den anderen Aktionen, `mode` oktal.
#[derive(Debug, serde::Deserialize)]
pub struct ModeForm {
    pub csrf: String,
    pub dir: String,
    pub name: String,
    pub mode: String,
}

/// `644`, `0644` oder `0o644` → `0o644`; alles andere nennt den Grund.
///
/// Octal is parsed here, not by the daemon: a typo should land on the form with
/// the typed value, and `8` in an octal number is a typo, not a request.
fn parse_mode(raw: &str) -> Result<u32, String> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);
    if digits.is_empty() || digits.len() > 4 || !digits.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(format!(
            "Rechte „{trimmed}“ sind keine Oktalzahl zwischen 0 und 777."
        ));
    }
    let mode = u32::from_str_radix(digits, 8)
        .map_err(|_| format!("Rechte „{trimmed}“ sind keine Oktalzahl."))?;
    // `4755` parses fine but is a privilege escalation, not a permission fix.
    if mode > 0o777 {
        return Err(format!(
            "Rechte „{trimmed}“ sind zu hoch — höchstens 777 (kein setuid/setgid/sticky)."
        ));
    }
    Ok(mode)
}

/// `dir` + `name` as one relative path; the daemon normalises it again.
fn join(dir: &str, name: &str) -> String {
    let name = name.trim();
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Directory that holds `path`, for the redirect after a mutation.
fn parent_of(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

/// Where the browser goes back to after a mutation.
fn listing_url(slug: &str, dir: &str) -> String {
    if dir.is_empty() {
        format!("/sites/{slug}/files")
    } else {
        format!("/sites/{slug}/files?path={}", url_component(dir))
    }
}

/// Listing URL that tells the page how many files the upload committed.
///
/// The count is a fixed number the route wrote, so the page can render it
/// without trusting anything else from the URL.
fn uploaded_url(slug: &str, dir: &str, count: usize) -> String {
    let base = listing_url(slug, dir);
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}ok={count}")
}

/// Run one mutation, audit it and return to the directory it happened in.
///
/// A refusal from the daemon (name taken, link in the way, directory not
/// empty) re-renders the failure page with that message instead of redirecting:
/// a redirect would lose the reason.
#[allow(clippy::too_many_arguments)]
async fn mutate(
    state: &SharedState,
    session: &state::Session,
    ip: &str,
    site: &crate::db::Site,
    request: Request,
    back_to: &str,
    action: &str,
    detail: &str,
) -> Response {
    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Dateien", Nav::Sites);

    match state::call(state, &request).await {
        Ok(IpcResponse::FileChanged { .. }) => {
            audit(
                state,
                &session.user.username,
                action,
                Some(&site.slug),
                Some(detail),
                ip,
            )
            .await;
            redirect(&listing_url(&site.slug, back_to))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected file mutation response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::site_files_failed(&page, site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Create one file (empty) or directory in the shown directory.
pub async fn create_entry(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Form(form): Form<NewEntryForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let dir = form.path.trim().to_string();
    let path = join(&dir, &form.name);
    let is_dir = form.kind == "dir";
    let request = if is_dir {
        Request::SiteFileMkdir {
            slug: site.slug.clone(),
            path: path.clone(),
        }
    } else {
        Request::SiteFileWrite {
            slug: site.slug.clone(),
            path: path.clone(),
            text: String::new(),
        }
    };

    mutate(
        &state,
        &session,
        &ip,
        &site,
        request,
        &dir,
        if is_dir { "file_mkdir" } else { "file_create" },
        &path,
    )
    .await
}

/// Rename one entry inside the shown directory.
pub async fn rename_entry(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Form(form): Form<RenameEntryForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let dir = parent_of(&form.path);
    let to = join(&dir, &form.name);
    let request = Request::SiteFileRename {
        slug: site.slug.clone(),
        from: form.path.clone(),
        to: to.clone(),
    };

    mutate(
        &state,
        &session,
        &ip,
        &site,
        request,
        &dir,
        "file_rename",
        &format!("{} → {to}", form.path),
    )
    .await
}

/// Save one text file.
pub async fn save_file(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Form(form): Form<SaveFileForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let dir = parent_of(&form.path);
    let request = Request::SiteFileWrite {
        slug: site.slug.clone(),
        path: form.path.clone(),
        text: form.text.clone(),
    };

    mutate(
        &state,
        &session,
        &ip,
        &site,
        request,
        &dir,
        "file_write",
        &form.path,
    )
    .await
}

/// Delete one file, link or empty directory.
pub async fn delete_entry(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Form(form): Form<DeleteEntryForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let dir = parent_of(&form.path);
    let request = Request::SiteFileTrash {
        slug: site.slug.clone(),
        path: form.path.clone(),
    };

    mutate(
        &state,
        &session,
        &ip,
        &site,
        request,
        &dir,
        "file_trash",
        &form.path,
    )
    .await
}

/// `?ok=1` marks the redirect after a restore; anything else shows nothing.
#[derive(Debug, Deserialize)]
pub struct TrashQuery {
    pub ok: Option<String>,
}

/// The trash of one site: what was deleted, and the way back.
pub async fn trash_page(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<TrashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Papierkorb", Nav::Sites);
    let flash = (query.ok.as_deref() == Some("1")).then_some(view::Flash {
        ok: true,
        text: "Eintrag wiederhergestellt.",
    });

    match state::call(
        &state,
        &Request::SiteFileTrashList {
            slug: site.slug.clone(),
        },
    )
    .await
    {
        Ok(IpcResponse::FileTrash(report)) => html(
            StatusCode::OK,
            view::site_files_trash(&page, &site, &report, flash.as_ref()),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteFileTrashList response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::UNPROCESSABLE_ENTITY,
            view::site_files_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The form of one restore: only the id travels, because the path comes from
/// the trash's own record (a hand-written form cannot name another file).
#[derive(Debug, Deserialize)]
pub struct RestoreForm {
    pub csrf: String,
    pub id: String,
}

/// Put one trashed entry back into the active release.
pub async fn restore_entry(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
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

    let request = Request::SiteFileRestore {
        slug: site.slug.clone(),
        id: form.id.clone(),
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::FileChanged { path }) => {
            audit(
                &state,
                &session.user.username,
                "file_restore",
                Some(&site.slug),
                Some(&format!("{path} ({})", form.id)),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{}/files/trash?ok=1", site.slug))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteFileRestore response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        // Refused (the path exists again, the entry is gone): show the trash
        // with the reason instead of a bare error page.
        Err(DaemonError::Remote(error)) => {
            let csrf = session.csrf(&state);
            let page = page_for(&state, &session, &csrf, "Papierkorb", Nav::Sites);
            match state::call(
                &state,
                &Request::SiteFileTrashList {
                    slug: site.slug.clone(),
                },
            )
            .await
            {
                Ok(IpcResponse::FileTrash(report)) => {
                    let flash = view::Flash {
                        ok: false,
                        text: &error.message,
                    };
                    html(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        view::site_files_trash(&page, &site, &report, Some(&flash)),
                    )
                }
                _ => super::daemon_down(&state, &session, &DaemonError::Remote(error)),
            }
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Set the permission bits of one entry of the shown directory.
///
/// The mode is parsed here so a typo is a page with a reason; the daemon refuses
/// anything above `0o777` again, because a hand-written frame is exactly the
/// input that matters.
pub async fn chmod_entry(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Form(form): Form<ModeForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };

    let mode = match parse_mode(&form.mode) {
        Ok(mode) => mode,
        Err(message) => {
            let csrf = session.csrf(&state);
            let page = page_for(&state, &session, &csrf, "Dateien", Nav::Sites);
            return html(
                StatusCode::UNPROCESSABLE_ENTITY,
                view::site_files_failed(&page, &site, &message),
            );
        }
    };

    let path = join(&form.dir, &form.name);
    let request = Request::SiteFileMode {
        slug: site.slug.clone(),
        path: path.clone(),
        mode,
    };

    mutate(
        &state,
        &session,
        &ip,
        &site,
        request,
        &form.dir,
        "file_chmod",
        &format!("{path} 0{mode:03o}"),
    )
    .await
}

// ---------------------------------------------------------- the upload page --

/// Query of the panel's upload page.
#[derive(Debug, Deserialize)]
pub struct UploadQuery {
    /// Site the form should upload into; absent means "not chosen yet".
    pub site: Option<String>,
}

/// `GET /files`: pick a site, then pick files.
///
/// The upload form only existed on `/sites/{slug}/files`, so an operator had to
/// know the site's URL before there was anything to click. This page has a menu
/// entry of its own: it lists the sites, keeps the choice in `?site=` — no
/// JavaScript, no session state, a bookmarkable address — and renders the form
/// for the chosen site. The form posts to the site's own route, so the limits,
/// the audit and the redirect stay one code path.
///
/// A slug that no longer exists is a stale bookmark, not a `404`: the page says
/// so and shows the picker again.
pub async fn global_page(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<UploadQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let sites = match state.db.list_sites().await {
        Ok(sites) => sites,
        Err(err) => return internal_error(&err),
    };

    let wanted = query.site.as_deref().filter(|slug| !slug.is_empty());
    let known = wanted.and_then(|slug| sites.iter().find(|site| site.slug == slug));
    // The message stays even when there is a fallback: an old bookmark should
    // not silently land on a different site.
    let unknown = wanted.filter(|_| known.is_none());
    // One site: skip the first step. Nobody wants to choose from a list of one.
    let selected = known.or(match sites.as_slice() {
        [only] => Some(only),
        _ => None,
    });

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Dateien", Nav::Files);
    html(
        StatusCode::OK,
        view::upload_page(&page, &sites, selected, unknown),
    )
}

// -------------------------------------------------------- uploading files --

/// Upload one or more binary files into the shown directory.
///
/// The body is streamed: every `file` field is cut into [`UPLOAD_CHUNK_BYTES`]
/// slices and forwarded to the daemon, which writes a private staging file and
/// only moves it into the release on commit. Every error path aborts, so an
/// interrupted transfer leaves neither a staging file nor a half-written file in
/// the docroot — the files that were already committed stay, and the answer says
/// which ones they are.
///
/// The name comes from the browser's `filename`. Only the base name is used
/// (`C:\…\logo.png` and `../../etc/passwd` both become `logo.png`); the daemon
/// runs the same name check again and refuses an existing name, because an
/// upload never overwrites a file the operator has not seen.
pub async fn upload(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    multipart: Multipart,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }
    let site = match site_or_error(&state, &slug).await {
        Ok(site) => site,
        Err(response) => return *response,
    };
    let ip = state::client_ip(&state, &headers, peer.as_ref()).addr;

    match receive(&state, &site, &session, multipart).await {
        Ok(uploaded) => {
            // One audit line per file: the log is read per path, and a batch of
            // ten files must not read as one.
            for (path, bytes) in &uploaded.files {
                audit(
                    &state,
                    &session.user.username,
                    "file_upload",
                    Some(&site.slug),
                    Some(&format!("{path} ({bytes} Bytes)")),
                    &ip,
                )
                .await;
            }

            redirect(&uploaded_url(
                &site.slug,
                &uploaded.dir,
                uploaded.files.len(),
            ))
        }
        Err(UploadFailure::Daemon(error)) if error.is_unavailable() => {
            super::daemon_down(&state, &session, &error)
        }
        Err(failure) => {
            let message = failure.message();
            let csrf = session.csrf(&state);
            let page = page_for(&state, &session, &csrf, "Dateien", Nav::Sites);
            html(
                StatusCode::UNPROCESSABLE_ENTITY,
                view::site_files_failed(&page, &site, &message),
            )
        }
    }
}

/// What the upload route reports back to the page.
struct Uploaded {
    /// Directory the form pointed at; every file landed in it.
    dir: String,
    /// Committed paths with their size, in the order they arrived.
    files: Vec<(String, u64)>,
}

/// Why an upload stopped. The staging file is already gone when one of these is
/// returned; only the page is left to write.
enum UploadFailure {
    /// A sentence for the operator (form problem, jail, size).
    Message(String),
    /// The daemon answered with an error.
    Daemon(DaemonError),
}

impl UploadFailure {
    fn message(self) -> String {
        match self {
            Self::Message(message) => message,
            Self::Daemon(error) => error.message(),
        }
    }
}

/// The base name of a browser-supplied file name, or `None` when there is none.
///
/// Browsers send a full path (`C:\Bilder\logo.png`) and a hand-written request
/// can send anything; the daemon's `check_name` is the second gate, this is the
/// first. A name of only dots is no name.
fn base_name(raw: &str) -> Option<String> {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim()
        .to_string();
    if base.is_empty() || base.chars().all(|c| c == '.') {
        None
    } else {
        Some(base)
    }
}

/// Read the multipart body and drive the daemon through the upload protocol.
///
/// The form carries one `file` field per chosen file, in the order the browser
/// lists them; each one is staged, streamed and committed before the next field
/// is read. That keeps at most one staging file alive per request and lets the
/// answer name the files that did land when a later one is refused.
async fn receive(
    state: &SharedState,
    site: &crate::db::Site,
    session: &state::Session,
    mut multipart: Multipart,
) -> Result<Uploaded, UploadFailure> {
    let expected = session.csrf(state);
    let mut csrf_ok = false;
    let mut dir = String::new();
    let mut files: Vec<(String, u64)> = Vec::new();

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(err) => {
                let failure =
                    UploadFailure::Message(format!("Die Übertragung wurde abgebrochen: {err}"));
                return Err(partial(&files, failure));
            }
        };

        match field.name() {
            Some("csrf") => {
                let token = match field.text().await {
                    Ok(token) => token,
                    Err(err) => {
                        let failure = UploadFailure::Message(format!(
                            "Die Übertragung wurde abgebrochen: {err}"
                        ));
                        return Err(partial(&files, failure));
                    }
                };
                if !auth::const_eq(&expected, &token) {
                    let failure = UploadFailure::Message(
                        "Das Formular ist abgelaufen. Bitte die Seite neu laden.".to_string(),
                    );
                    return Err(partial(&files, failure));
                }
                csrf_ok = true;
            }
            Some("dir") => {
                dir = field.text().await.unwrap_or_default().trim().to_string();
            }
            Some("file") => {
                if !csrf_ok {
                    return Err(UploadFailure::Message(
                        "Das Formular ist unvollständig (CSRF-Token fehlt). Bitte neu laden."
                            .to_string(),
                    ));
                }
                if files.len() >= MAX_UPLOAD_FILES {
                    let failure = UploadFailure::Message(format!(
                        "Mehr als {MAX_UPLOAD_FILES} Dateien in einem Vorgang — bitte in \
                         mehreren Schritten hochladen."
                    ));
                    return Err(partial(&files, failure));
                }

                let raw = field.file_name().unwrap_or_default().to_string();
                let Some(name) = base_name(&raw) else {
                    return Err(partial(
                        &files,
                        UploadFailure::Message(
                            "Der Upload enthält keinen Dateinamen — bitte eine Datei auswählen."
                                .to_string(),
                        ),
                    ));
                };
                let path = join(&dir, &name);

                // One file at a time: the daemon validates the target before it
                // stages a byte, and the previous file is committed before the
                // next one is opened.
                match store(state, site, &path, &mut field).await {
                    Ok(bytes) => files.push((path, bytes)),
                    Err(failure) => return Err(partial(&files, failure)),
                }
            }
            // Unknown fields are drained by the extractor; nothing to do.
            _ => {}
        }
    }

    if files.is_empty() {
        return Err(UploadFailure::Message(
            "Es wurde keine Datei übertragen.".to_string(),
        ));
    }

    Ok(Uploaded { dir, files })
}

/// Prefix a refusal with what already landed.
///
/// Without that sentence the page would read as if nothing happened, while the
/// first files of the batch are already in the release. At most three paths are
/// named, so the message stays a sentence and not a listing.
fn partial(files: &[(String, u64)], failure: UploadFailure) -> UploadFailure {
    if files.is_empty() {
        return failure;
    }

    let mut listed = files
        .iter()
        .take(3)
        .map(|(path, _)| path.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if files.len() > 3 {
        listed.push_str(", …");
    }

    let mut message = if files.len() == 1 {
        format!("Eine Datei ist bereits im Release ({listed}); der Rest wurde nicht übertragen: ")
    } else {
        format!(
            "{} Dateien sind bereits im Release ({listed}); der Rest wurde nicht übertragen: ",
            files.len()
        )
    };
    message.push_str(&failure.message());
    UploadFailure::Message(message)
}

/// Stage, stream and commit one file; the answer is the number of bytes that
/// went through this field.
///
/// Every error path aborts the staging file, so the daemon never keeps a partial
/// upload alive after the request is gone.
async fn store(
    state: &SharedState,
    site: &crate::db::Site,
    path: &str,
    field: &mut axum::extract::multipart::Field<'_>,
) -> Result<u64, UploadFailure> {
    let (id, limit) = begin(state, site, path).await?;
    let mut buffer: Vec<u8> = Vec::with_capacity(UPLOAD_CHUNK_BYTES);
    let mut received: u64 = 0;

    loop {
        let chunk = match field.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(err) => {
                let failure =
                    UploadFailure::Message(format!("Die Übertragung wurde abgebrochen: {err}"));
                return Err(give_up(state, Some(&id), failure).await);
            }
        };

        received = received.saturating_add(chunk.len() as u64);
        if received > limit {
            let failure = UploadFailure::Message(format!(
                "Die Datei „{}“ ist größer als {} MiB.",
                base_name(field.file_name().unwrap_or_default()).unwrap_or_default(),
                limit / (1024 * 1024)
            ));
            return Err(give_up(state, Some(&id), failure).await);
        }

        buffer.extend_from_slice(&chunk);
        // Whole chunks only: one frame must stay below `MAX_FRAME_LEN`, and hyper
        // may hand over larger slices.
        while buffer.len() >= UPLOAD_CHUNK_BYTES {
            let tail = buffer.split_off(UPLOAD_CHUNK_BYTES);
            let full = std::mem::replace(&mut buffer, tail);
            if let Err(failure) = send_chunk(state, &id, &full).await {
                return Err(give_up(state, Some(&id), failure).await);
            }
        }
    }

    if !buffer.is_empty() {
        if let Err(failure) = send_chunk(state, &id, &buffer).await {
            return Err(give_up(state, Some(&id), failure).await);
        }
    }

    match commit(state, &id).await {
        Ok(_) => Ok(received),
        Err(failure) => Err(give_up(state, Some(&id), failure).await),
    }
}

/// `SiteFileUploadBegin`: the daemon validates the target and opens the staging
/// file, and the answer carries the size limit it will enforce.
async fn begin(
    state: &SharedState,
    site: &crate::db::Site,
    path: &str,
) -> Result<(String, u64), UploadFailure> {
    let request = Request::SiteFileUploadBegin {
        slug: site.slug.clone(),
        path: path.to_string(),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::FileUploadStarted { upload, max_bytes }) => Ok((upload, max_bytes)),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteFileUploadBegin response");
            Err(UploadFailure::Message(
                "unerwartete Antwort vom Daemon".to_string(),
            ))
        }
        Err(error) => Err(UploadFailure::Daemon(error)),
    }
}

/// `SiteFileUploadChunk`: append one base64 chunk.
async fn send_chunk(state: &SharedState, upload: &str, bytes: &[u8]) -> Result<(), UploadFailure> {
    let request = Request::SiteFileUploadChunk {
        upload: upload.to_string(),
        data: encode_upload_chunk(bytes),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::Ok) => Ok(()),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteFileUploadChunk response");
            Err(UploadFailure::Message(
                "unerwartete Antwort vom Daemon".to_string(),
            ))
        }
        Err(error) => Err(UploadFailure::Daemon(error)),
    }
}

/// `SiteFileUploadCommit`: the daemon moves the bytes into the release.
async fn commit(state: &SharedState, upload: &str) -> Result<String, UploadFailure> {
    let request = Request::SiteFileUploadCommit {
        upload: upload.to_string(),
    };
    match state::call(state, &request).await {
        Ok(IpcResponse::FileChanged { path }) => Ok(path),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteFileUploadCommit response");
            Err(UploadFailure::Message(
                "unerwartete Antwort vom Daemon".to_string(),
            ))
        }
        Err(error) => Err(UploadFailure::Daemon(error)),
    }
}

/// Best effort cleanup: an aborted upload must never keep a staging file alive.
async fn give_up(
    state: &SharedState,
    upload: Option<&str>,
    failure: UploadFailure,
) -> UploadFailure {
    if let Some(upload) = upload {
        let request = Request::SiteFileUploadAbort {
            upload: upload.to_string(),
        };
        if let Err(error) = state::call(state, &request).await {
            tracing::warn!(upload = upload, error = %error.message(), "cannot abort an upload");
        }
    }
    failure
}
