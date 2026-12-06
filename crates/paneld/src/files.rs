//! `Request::SiteFiles` / `SiteFilePreview` / `SiteFileChunk`: a read-only
//! browser for one site's active release.
//!
//! `panelweb` cannot read `/var/www`; the daemon can. The walking itself lives
//! in `panel_system::files` and stays inside the canonicalised release, so this
//! module adds no path handling of its own — that is exactly where a jail is
//! lost. It only translates to the wire format.

use panel_core::Slug;
use panel_ipc::{
    encode_bytes, FileChunkReport, FileEntryReport, FileListingReport, FilePreviewReport,
    FileTrashEntryReport, FileTrashReport, Response, RpcError, MAX_FRAME_LEN,
};
use panel_system::{files, Layout};

/// Room for the JSON envelope around the entries (paths, flags, framing).
const FRAME_RESERVE: usize = 8 * 1024;

fn parse_slug(raw: &str) -> Result<Slug, RpcError> {
    Slug::parse(raw).map_err(|err| RpcError::from_validation(&err))
}

/// Wrap a system error the way every other handler does.
fn failed(err: panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
}

/// Drop entries from the end until the report fits into one IPC frame.
///
/// `MAX_ENTRIES` bounds the count, but a directory with 2000 long names and
/// symlink targets can still exceed [`MAX_FRAME_LEN`]. Sending fewer entries and
/// saying so beats an answer the daemon cannot transmit at all.
fn fit_frame(report: &mut FileListingReport) {
    let budget = MAX_FRAME_LEN.saturating_sub(FRAME_RESERVE);
    while serde_json::to_string(report)
        .map(|frame| frame.len())
        .unwrap_or(usize::MAX)
        > budget
    {
        if report.entries.is_empty() {
            break;
        }
        report.entries.pop();
        report.truncated = true;
    }
}

/// List `path` below the active release of `raw_slug`.
pub fn listing(layout: &Layout, raw_slug: &str, path: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    match files::listing(layout, &slug, path) {
        Ok(listing) => {
            let mut report = FileListingReport {
                slug: slug.to_string(),
                path: listing.path,
                absolute: listing.absolute,
                entries: listing
                    .entries
                    .into_iter()
                    .map(|entry| FileEntryReport {
                        name: entry.name,
                        kind: entry.kind.as_str().to_string(),
                        size: entry.size,
                        modified: entry.modified,
                        target: entry.target,
                    })
                    .collect(),
                truncated: listing.truncated,
                missing: listing.missing,
            };
            fit_frame(&mut report);
            Response::Files(report)
        }
        Err(err) => failed(err),
    }
}

/// Read the beginning of `path`.
pub fn preview(layout: &Layout, raw_slug: &str, path: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    match files::preview(layout, &slug, path) {
        Ok(preview) => {
            let (text, data) = match preview.content {
                files::Content::Text(text) => (Some(text), None),
                files::Content::Binary(bytes) => (None, Some(encode_bytes(&bytes))),
            };
            Response::FilePreview(FilePreviewReport {
                slug: slug.to_string(),
                path: preview.path,
                absolute: preview.absolute,
                size: preview.size,
                text,
                data,
                truncated: preview.truncated,
            })
        }
        Err(err) => failed(err),
    }
}

/// Read one block of `path` for a download.
pub fn chunk(layout: &Layout, raw_slug: &str, path: &str, offset: u64, length: u32) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    match files::chunk(layout, &slug, path, offset, length) {
        Ok(chunk) => Response::FileChunk(FileChunkReport {
            slug: slug.to_string(),
            path: chunk.path,
            absolute: chunk.absolute,
            size: chunk.size,
            offset: chunk.offset,
            data: encode_bytes(&chunk.bytes),
            eof: chunk.eof,
        }),
        Err(err) => failed(err),
    }
}

/// `Request::SiteFileMkdir`
pub fn mkdir(layout: &Layout, raw_slug: &str, path: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match files::mkdir(layout, &slug, path) {
        Ok(path) => Response::FileChanged { path },
        Err(err) => failed(err),
    }
}

/// `Request::SiteFileWrite`
pub fn write(layout: &Layout, raw_slug: &str, path: &str, text: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match files::write_text(layout, &slug, path, text) {
        Ok(path) => Response::FileChanged { path },
        Err(err) => failed(err),
    }
}

/// `Request::SiteFileRename`
pub fn rename(layout: &Layout, raw_slug: &str, from: &str, to: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match files::rename(layout, &slug, from, to) {
        Ok(path) => Response::FileChanged { path },
        Err(err) => failed(err),
    }
}

/// `Request::SiteFileTrash`
///
/// The answer names the path, so the page reloads the listing and says what
/// left it. The entry is not gone: it waits in the site's trash.
pub fn trash(layout: &Layout, raw_slug: &str, path: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match files::trash(layout, &slug, path) {
        Ok(path) => Response::FileChanged { path },
        Err(err) => failed(err),
    }
}

/// `Request::SiteFileTrashList`
pub fn trash_list(layout: &Layout, raw_slug: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match files::trash_entries(layout, &slug) {
        Ok(entries) => Response::FileTrash(FileTrashReport {
            slug: slug.to_string(),
            keep_days: files::TRASH_KEEP_DAYS,
            entries: entries
                .into_iter()
                .map(|entry| FileTrashEntryReport {
                    id: entry.id,
                    day: entry.day,
                    path: entry.path,
                    kind: entry.kind.as_str().to_string(),
                    size: entry.size,
                })
                .collect(),
        }),
        Err(err) => failed(err),
    }
}

/// `Request::SiteFileRestore`
pub fn restore(layout: &Layout, raw_slug: &str, id: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match files::restore(layout, &slug, id) {
        Ok(path) => Response::FileChanged { path },
        Err(err) => failed(err),
    }
}

/// `Request::SiteFileMode`
///
/// The mode arrives as a number; the daemon refuses everything above `0o777`
/// (no setuid/setgid) and never follows a symlink. The answer names the path, so
/// the page reloads the listing and shows the new mode.
pub fn chmod(layout: &Layout, raw_slug: &str, path: &str, mode: u32) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    match files::set_mode(layout, &slug, path, mode) {
        Ok(path) => Response::FileChanged { path },
        Err(err) => failed(err),
    }
}
