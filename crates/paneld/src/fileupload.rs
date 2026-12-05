//! Staging for binary file uploads into the active release.
//!
//! The bytes travel as base64 chunks (`SiteFileUploadChunk`) into a private
//! staging file below `uploads/`; only `SiteFileUploadCommit` moves them into
//! the release, and only through [`panel_system::files::publish_upload`], which
//! owns the jail. A browser that closes its tab therefore leaves a staged file,
//! never a half-written file in the docroot — and `uploads/` is purged when the
//! daemon starts, so a crash does not accumulate them either. While the daemon
//! runs, [`MAX_OPEN_UPLOADS`] bounds what an abandoned transfer can hold.
//!
//! The registry is deliberately separate from [`crate::deploy::Uploads`]: a
//! deployed archive may be *taken* by another consumer, a file upload has
//! exactly one destination. Both share the directory and the purge rules, not
//! the ids.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

use panel_core::Slug;
use panel_ipc::{decode_upload_chunk, Response, RpcError};
use panel_system::{files, Layout};

/// One upload that is still being received.
struct Staged {
    slug: Slug,
    /// Destination relative to the docroot, normalised by `files`.
    rel: String,
    path: PathBuf,
    file: std::fs::File,
    received: u64,
    /// When the staging file was opened; the oldest entry is the one that gets
    /// dropped when the registry is full.
    started: std::time::Instant,
}

/// How many staged uploads may be open at the same time.
///
/// A browser needs exactly one: the form is sent field by field. The cap keeps
/// an abandoned transfer from becoming a leak — a tab closed mid-upload leaves
/// its staging file and an open handle behind, and the directory is only purged
/// when the daemon starts. At the cap the *oldest* entry is dropped, because an
/// active transfer is always the newest one: reclaiming an abandoned upload is
/// better than refusing the operator who did nothing wrong.
pub const MAX_OPEN_UPLOADS: usize = 32;

/// The staging area for file uploads, shared by all IPC connections.
pub struct FileUploads {
    dir: PathBuf,
    /// Largest file one upload may carry, in bytes.
    limit: u64,
    open: Mutex<HashMap<String, Staged>>,
}

impl FileUploads {
    pub fn new(layout: &Layout) -> Self {
        Self::with_limit(layout, files::MAX_UPLOAD_BYTES)
    }

    /// Same staging area with an explicit limit; the tests use it to keep a
    /// "too large" case small.
    pub fn with_limit(layout: &Layout, limit: u64) -> Self {
        Self {
            dir: layout.uploads.clone(),
            limit,
            open: Mutex::new(HashMap::new()),
        }
    }

    /// `Request::SiteFileUploadBegin`: validate the destination and open a
    /// staging file.
    ///
    /// The jail and the "already exists" check run *before* a single byte is
    /// staged: a wrong path costs no disk space, and the operator sees the
    /// refusal on the form instead of after a finished transfer.
    pub fn begin(&self, layout: &Layout, raw_slug: &str, rel: &str) -> Response {
        let slug = match Slug::parse(raw_slug) {
            Ok(slug) => slug,
            Err(err) => return Response::Error(RpcError::from_validation(&err)),
        };

        if let Err(err) = files::upload_target(layout, &slug, rel) {
            return Response::Error(RpcError::new(crate::error_code(&err), err.to_string()));
        }

        if let Err(err) = std::fs::create_dir_all(&self.dir) {
            return Response::Error(RpcError::new(
                "io",
                format!("cannot create `{}`: {err}", self.dir.display()),
            ));
        }
        if let Some((evicted, bytes)) = self.evict_oldest() {
            tracing::warn!(
                upload = %evicted,
                bytes,
                "dropped the oldest staged upload to make room"
            );
        }

        let id = match crate::deploy::random_hex(16) {
            Ok(id) => id,
            Err(err) => {
                return Response::Error(RpcError::new(
                    "io",
                    format!("cannot read /dev/urandom: {err}"),
                ))
            }
        };
        let path = self.dir.join(format!("{id}.files"));

        let file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(err) => {
                return Response::Error(RpcError::new(
                    "io",
                    format!("cannot create `{}`: {err}", path.display()),
                ))
            }
        };
        if let Err(err) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(path = %path.display(), error = %err, "cannot restrict a staged upload");
        }

        let rel = files::normalize(rel).unwrap_or_else(|_| rel.to_string());
        self.lock().insert(
            id.clone(),
            Staged {
                slug: slug.clone(),
                rel,
                path,
                file,
                received: 0,
                started: std::time::Instant::now(),
            },
        );
        tracing::debug!(upload = %id, slug = %slug, "file upload started");

        Response::FileUploadStarted {
            upload: id,
            max_bytes: self.limit,
        }
    }

    /// `Request::SiteFileUploadChunk`: append decoded bytes to a staging file.
    pub fn chunk(&self, upload: &str, data: &str) -> Response {
        let bytes = match decode_upload_chunk(data) {
            Ok(bytes) => bytes,
            Err(err) => return Response::Error(err),
        };

        let mut open = self.lock();
        let Some(received) = open.get(upload).map(|entry| entry.received) else {
            return Response::Error(unknown_upload());
        };

        let total = received.saturating_add(bytes.len() as u64);
        if total > self.limit {
            let entry = open.remove(upload).expect("upload was looked up above");
            drop(open);
            let path = entry.path.clone();
            discard(entry);
            tracing::warn!(path = %path.display(), "file upload exceeded the size limit");
            return Response::Error(RpcError::new(
                "upload_too_large",
                format!("the file exceeds the limit of {} bytes", self.limit),
            ));
        }

        let write = open
            .get_mut(upload)
            .expect("upload was looked up above")
            .file
            .write_all(&bytes);
        if let Err(err) = write {
            let entry = open.remove(upload).expect("upload was looked up above");
            drop(open);
            let path = entry.path.clone();
            discard(entry);
            return Response::Error(RpcError::new(
                "io",
                format!("cannot write `{}`: {err}", path.display()),
            ));
        }
        if let Some(entry) = open.get_mut(upload) {
            entry.received = total;
        }

        Response::Ok
    }

    /// `Request::SiteFileUploadCommit`: publish the staged bytes.
    ///
    /// The staging file is removed whether the publish succeeded or not: the
    /// release is the only place where the bytes belong.
    pub fn commit(&self, layout: &Layout, upload: &str) -> Response {
        let Some(entry) = self.lock().remove(upload) else {
            return Response::Error(unknown_upload());
        };
        let Staged {
            slug,
            rel,
            path,
            file,
            received,
            ..
        } = entry;
        // Close before copying, so the bytes on disk are the bytes we measured.
        drop(file);

        let outcome = files::publish_upload(layout, &slug, &rel, &path);
        discard_path(&path);

        match outcome {
            Ok(published) => {
                tracing::info!(
                    slug = %slug,
                    path = %published.path,
                    bytes = published.bytes,
                    uploaded = received,
                    "file uploaded"
                );
                Response::FileChanged {
                    path: published.path,
                }
            }
            Err(err) => {
                tracing::warn!(slug = %slug, path = %rel, error = %err, "upload rejected");
                Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
            }
        }
    }

    /// `Request::SiteFileUploadAbort`: forget an upload. Idempotent, so a client
    /// that retries after a lost response still gets a success.
    pub fn abort(&self, upload: &str) -> Response {
        let entry = self.lock().remove(upload);
        if let Some(entry) = entry {
            tracing::debug!(upload = %upload, "file upload aborted");
            discard(entry);
        }
        Response::Ok
    }

    /// Drop the oldest staged upload while the registry is full.
    ///
    /// Returns its id and the number of bytes it had received, so the log says
    /// what was thrown away. The oldest entry cannot be an active transfer: the
    /// panel opens one upload per file and opens it right before the bytes come
    /// in, so anything else in the map has been waiting.
    fn evict_oldest(&self) -> Option<(String, u64)> {
        let mut open = self.lock();
        if open.len() < MAX_OPEN_UPLOADS {
            return None;
        }
        let oldest = open
            .iter()
            .min_by_key(|(_, entry)| entry.started)
            .map(|(id, _)| id.clone())?;
        let entry = open.remove(&oldest)?;
        drop(open);

        let received = entry.received;
        discard(entry);
        Some((oldest, received))
    }

    /// A poisoned mutex only means another request panicked; the map itself is
    /// still consistent, so recover instead of failing every later upload.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Staged>> {
        self.open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn unknown_upload() -> RpcError {
    RpcError::new(
        "unknown_upload",
        "unknown or already finished upload; start a new one",
    )
}

fn discard(entry: Staged) {
    drop(entry.file);
    discard_path(&entry.path);
}

/// Best effort: a leftover staging file costs disk space, not safety, and
/// failing a successful upload over it would be worse.
fn discard_path(path: &std::path::Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "cannot remove a staged upload")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_ipc::encode_upload_chunk;
    use panel_system::ProfileKind;

    /// One site with one active release `0000000001-000000000`.
    fn sandbox() -> (tempfile::TempDir, Layout, String) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();

        let slug = Slug::parse("demo").unwrap();
        let release = layout.releases(&slug).join("0000000001-000000000");
        std::fs::create_dir_all(release.join("assets")).unwrap();
        std::os::unix::fs::symlink(&release, layout.current_link(&slug)).unwrap();

        (dir, layout, slug.to_string())
    }

    fn open(uploads: &FileUploads, layout: &Layout, slug: &str, path: &str) -> String {
        match uploads.begin(layout, slug, path) {
            Response::FileUploadStarted { upload, .. } => upload,
            other => panic!("expected a started upload, got {other:?}"),
        }
    }

    #[test]
    fn an_upload_is_staged_and_only_the_commit_reaches_the_release() {
        let (_dir, layout, slug) = sandbox();
        let uploads = FileUploads::new(&layout);
        let id = open(&uploads, &layout, &slug, "assets/logo.png");

        let target = layout
            .docroot(&Slug::parse(&slug).unwrap())
            .join("assets/logo.png");
        for part in [&b"\x89PNG"[..], &[0u8, 1, 2][..]] {
            assert!(matches!(
                uploads.chunk(&id, &encode_upload_chunk(part)),
                Response::Ok
            ));
            assert!(!target.exists(), "nothing lands before the commit");
        }

        assert_eq!(
            uploads.commit(&layout, &id),
            Response::FileChanged {
                path: "assets/logo.png".into()
            }
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"\x89PNG\x00\x01\x02");

        // The staging directory is empty again — no `.files` left for the next
        // start to purge.
        assert_eq!(std::fs::read_dir(&layout.uploads).unwrap().count(), 0);
    }

    #[test]
    fn an_aborted_upload_leaves_no_staging_file() {
        let (_dir, layout, slug) = sandbox();
        let uploads = FileUploads::new(&layout);
        let id = open(&uploads, &layout, &slug, "assets/abort.bin");
        uploads.chunk(&id, &encode_upload_chunk(b"halb"));
        assert_eq!(std::fs::read_dir(&layout.uploads).unwrap().count(), 1);

        assert_eq!(uploads.abort(&id), Response::Ok);
        assert_eq!(std::fs::read_dir(&layout.uploads).unwrap().count(), 0);
        // Repeating the abort is not an error: a retried request must not fail.
        assert_eq!(uploads.abort(&id), Response::Ok);

        assert!(!layout
            .docroot(&Slug::parse(&slug).unwrap())
            .join("assets/abort.bin")
            .exists());
    }

    #[test]
    fn a_taken_name_and_an_unknown_id_are_refused() {
        let (_dir, layout, slug) = sandbox();
        let uploads = FileUploads::new(&layout);
        let root = layout.docroot(&Slug::parse(&slug).unwrap());
        std::fs::write(root.join("index.html"), "alt").unwrap();

        // The name is checked before a staging file exists.
        match uploads.begin(&layout, &slug, "index.html") {
            Response::Error(error) => assert!(error.message.contains("gibt es schon"), "{error:?}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(std::fs::read_dir(&layout.uploads).unwrap().count(), 0);

        match uploads.chunk("gibt-es-nicht", &encode_upload_chunk(b"x")) {
            Response::Error(error) => assert_eq!(error.code, "unknown_upload"),
            other => panic!("expected an error, got {other:?}"),
        }
        match uploads.commit(&layout, "gibt-es-nicht") {
            Response::Error(error) => assert_eq!(error.code, "unknown_upload"),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// An abandoned upload must not accumulate forever: at the cap the oldest
    /// entry is dropped together with its staging file, and the newest one still
    /// takes its bytes.
    #[test]
    fn the_oldest_upload_is_dropped_when_the_registry_is_full() {
        let (_dir, layout, slug) = sandbox();
        let uploads = FileUploads::new(&layout);

        let first = open(&uploads, &layout, &slug, "assets/eins.bin");
        let mut newest = first.clone();
        for index in 1..=MAX_OPEN_UPLOADS {
            newest = open(&uploads, &layout, &slug, &format!("assets/f{index}.bin"));
        }

        assert_eq!(
            std::fs::read_dir(&layout.uploads).unwrap().count(),
            MAX_OPEN_UPLOADS,
            "the registry and the staging directory stay bounded"
        );
        match uploads.chunk(&first, &encode_upload_chunk(b"x")) {
            Response::Error(error) => assert_eq!(error.code, "unknown_upload"),
            other => panic!("expected the oldest upload to be gone, got {other:?}"),
        }
        assert!(
            matches!(
                uploads.chunk(&newest, &encode_upload_chunk(b"x")),
                Response::Ok
            ),
            "the newest upload has to survive the eviction"
        );
    }

    #[test]
    fn a_chunk_above_the_limit_drops_the_upload() {
        let (_dir, layout, slug) = sandbox();
        let uploads = FileUploads::with_limit(&layout, 8);
        let id = open(&uploads, &layout, &slug, "assets/gross.bin");

        assert!(matches!(
            uploads.chunk(&id, &encode_upload_chunk(b"12345678")),
            Response::Ok
        ));
        match uploads.chunk(&id, &encode_upload_chunk(b"9")) {
            Response::Error(error) => {
                assert_eq!(error.code, "upload_too_large");
                assert!(error.message.contains("8"), "{error:?}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // The half-written staging file is gone, and the id is finished: a
        // commit after the limit cannot publish the first eight bytes.
        assert_eq!(std::fs::read_dir(&layout.uploads).unwrap().count(), 0);
        assert!(matches!(uploads.commit(&layout, &id), Response::Error(_)));
        assert!(!layout
            .docroot(&Slug::parse(&slug).unwrap())
            .join("assets/gross.bin")
            .exists());
    }
}
