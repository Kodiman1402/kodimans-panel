//! Staging of ZIP uploads and their hand-over to the release machinery.
//!
//! The daemon never trusts the archive: chunks are written to a private file
//! below `uploads/`, and only [`panel_system::Deployer`] turns that file into a
//! release, validating every entry before it touches the site directory.
//!
//! Uploads are keyed by an opaque random id, so two parallel deploys never
//! share a staging file and a client cannot address another site's upload.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use panel_core::Slug;
use panel_ipc::{
    decode_upload_chunk, DeployReport, ReleaseListReport, Response, RpcError, MAX_UPLOAD_BYTES,
};
use panel_system::{
    git, Deployer, GitAuth, GitSource, Layout, ReleaseManager, Removal, SshKey, SystemError,
};

/// Age after which an unfinished upload counts as abandoned.
///
/// The web layer aborts explicitly, but a browser tab that is closed mid-upload
/// or a restart of `panel-web` leaves the staging file behind.
pub const STALE_UPLOAD_AGE: Duration = Duration::from_secs(60 * 60);

/// One archive that is still being received.
struct Upload {
    /// The site the upload was opened for; `None` for an upload that belongs
    /// to no site ([`Uploads::begin_detached`]).
    slug: Option<Slug>,
    path: PathBuf,
    file: std::fs::File,
    received: u64,
    /// When the staging file was opened; the oldest entry is the one that gets
    /// dropped when the registry is full.
    started: std::time::Instant,
}

/// How many staged uploads may be open at the same time.
///
/// The panel sends one file after the other, so a single transfer stays far
/// below this. The cap is what keeps an abandoned transfer from becoming a leak:
/// a browser closed mid-upload leaves an open handle behind (the file itself is
/// purged by [`purge`], the entry was not), and without a bound a client that
/// repeats that would hold a handle per attempt for the lifetime of the daemon.
/// At the cap the *oldest* entry is dropped — an active transfer is always the
/// newest one, so this reclaims an abandoned upload instead of refusing the
/// operator who did nothing wrong.
pub const MAX_OPEN_UPLOADS: usize = 32;

/// A finished upload, handed to a consumer that is not a ZIP deploy
/// ([`Uploads::take`]).
///
/// Removing the file in `Drop` is deliberate: the SQL it holds is the site's
/// data, and every path through the restore — imported, refused, half-read —
/// ends with the value going out of scope.
pub struct Staged {
    /// The site the upload was opened for. A restore refuses a mismatch, so an
    /// upload id cannot be smuggled from one site to another. `None` means the
    /// upload belongs to no site: only a consumer that expects no site may
    /// take it, and the two directions refuse each other.
    pub slug: Option<Slug>,
    pub path: PathBuf,
    /// Bytes received, so the report can name what was imported.
    pub bytes: u64,
}

impl Drop for Staged {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(path = %self.path.display(), error = %err, "cannot remove a staged upload");
            }
        }
    }
}

/// The staging area, shared by all IPC connections.
pub struct Uploads {
    dir: PathBuf,
    open: Mutex<HashMap<String, Upload>>,
}

impl Uploads {
    /// Create the staging area and drop leftovers from a previous run.
    ///
    /// Everything in `uploads/` is by definition an unfinished transfer: a
    /// committed archive is always deleted again.
    pub fn new(layout: &Layout) -> Self {
        let dir = layout.uploads.clone();
        let removed = purge(&dir, Duration::ZERO);
        if removed > 0 {
            tracing::info!(dir = %dir.display(), removed, "discarded abandoned uploads");
        }

        Self {
            dir,
            open: Mutex::new(HashMap::new()),
        }
    }

    /// `Request::DeployBegin`: open a staging file and return its id.
    pub fn begin(&self, deployer: &Deployer, raw_slug: &str) -> Response {
        let slug = match Slug::parse(raw_slug) {
            Ok(slug) => slug,
            Err(err) => return Response::Error(RpcError::from_validation(&err)),
        };

        if !deployer.layout().site_root(&slug).is_dir() {
            return Response::Error(RpcError::new(
                "not_found",
                format!("site `{slug}` does not exist yet"),
            ));
        }

        match self.open(Some(slug)) {
            Ok(upload) => Response::DeployStarted {
                upload,
                max_bytes: MAX_UPLOAD_BYTES,
            },
            Err(response) => *response,
        }
    }

    /// `Request::UploadBegin`: open a staging file that belongs to no site.
    ///
    /// A PostgreSQL restore is the first consumer: a dump is not a release of
    /// any site, so there is no site directory to check it against. The file
    /// lands in the same private directory under the same size limit and the
    /// same purge; only the ownership stays `None`, and that is exactly what
    /// [`crate::postgres::restore`] requires — an upload opened for a site can
    /// never be imported as a database dump, and this one can never become a
    /// release.
    pub fn begin_detached(&self) -> Response {
        match self.open(None) {
            Ok(upload) => Response::UploadStarted {
                upload,
                max_bytes: MAX_UPLOAD_BYTES,
            },
            Err(response) => *response,
        }
    }

    /// The shared part of both `begin`s: purge, bound, allocate, create.
    fn open(&self, slug: Option<Slug>) -> std::result::Result<String, Box<Response>> {
        if let Err(err) = std::fs::create_dir_all(&self.dir) {
            return Err(Box::new(Response::Error(RpcError::new(
                "io",
                format!("cannot create `{}`: {err}", self.dir.display()),
            ))));
        }
        purge(&self.dir, STALE_UPLOAD_AGE);
        if let Some((evicted, bytes)) = self.evict_oldest() {
            tracing::warn!(
                upload = %evicted,
                bytes,
                "dropped the oldest staged upload to make room"
            );
        }

        let id = match random_hex(16) {
            Ok(id) => id,
            Err(err) => {
                return Err(Box::new(Response::Error(RpcError::new(
                    "io",
                    format!("cannot read /dev/urandom: {err}"),
                ))))
            }
        };
        // Not `.zip`: the same staging path carries SQL dumps for
        // `DatabaseRestore`, and the extension is the only place where that
        // difference would show up while debugging.
        let path = self.dir.join(format!("{id}.upload"));

        let file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(err) => {
                return Err(Box::new(Response::Error(RpcError::new(
                    "io",
                    format!("cannot create `{}`: {err}", path.display()),
                ))))
            }
        };
        if let Err(err) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(path = %path.display(), error = %err, "cannot restrict a staged archive");
        }

        let mut open = self.lock();
        open.insert(
            id.clone(),
            Upload {
                slug,
                path,
                file,
                received: 0,
                started: std::time::Instant::now(),
            },
        );
        drop(open);

        tracing::debug!(upload = %id, "upload started");

        Ok(id)
    }

    /// `Request::DeployChunk`: append decoded bytes to a staging file.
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
        if total > MAX_UPLOAD_BYTES {
            let entry = open.remove(upload).expect("upload was looked up above");
            drop(open);
            let path = entry.path.clone();
            discard(entry);
            tracing::warn!(path = %path.display(), "upload exceeded the size limit");
            return Response::Error(RpcError::new(
                "upload_too_large",
                format!("the archive exceeds the limit of {MAX_UPLOAD_BYTES} bytes"),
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

    /// `Request::DeployCommit`: unpack the archive and activate the release.
    pub fn commit(&self, deployer: &Deployer, upload: &str) -> Response {
        let entry = self.lock().remove(upload);
        let Some(entry) = entry else {
            return Response::Error(unknown_upload());
        };
        let Upload {
            slug,
            path,
            file,
            received,
            ..
        } = entry;
        // Dropping the handle before the daemon re-opens the file keeps the
        // sequence "write, close, unpack" obvious.
        drop(file);

        // A site-free upload is never a release: it was opened through
        // `UploadBegin`, and only a dump consumer may take it.
        let Some(slug) = slug else {
            if let Err(err) = std::fs::remove_file(&path) {
                tracing::warn!(path = %path.display(), error = %err, "cannot remove a staged archive");
            }
            return Response::Error(RpcError::new(
                "validation",
                "Dieser Upload wurde ohne Site geöffnet und lässt sich nicht als Release auspacken.",
            ));
        };

        let started = std::time::Instant::now();
        let outcome = deployer.deploy_zip(&slug, &path);
        if let Err(err) = std::fs::remove_file(&path) {
            tracing::warn!(path = %path.display(), error = %err, "cannot remove a staged archive");
        }

        match outcome {
            Ok(outcome) => {
                tracing::info!(
                    slug = %slug,
                    release = %outcome.release_name(),
                    files = outcome.files,
                    bytes = outcome.bytes,
                    uploaded = received,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "release deployed"
                );
                Response::Deployed(DeployReport {
                    slug: slug.to_string(),
                    release: outcome.release_name(),
                    files: outcome.files,
                    bytes: outcome.bytes,
                })
            }
            Err(err) => {
                tracing::warn!(slug = %slug, error = %err, "deploy rejected");
                Response::Error(RpcError::new(deploy_code(&err), err.to_string()))
            }
        }
    }

    /// `Request::DatabaseRestore`: hand a finished upload to another consumer.
    ///
    /// The staging file is *not* deleted here: the returned [`Staged`] removes
    /// it when it goes out of scope, which covers both "imported" and
    /// "rejected" in one place — a copy of the site's data must not survive in
    /// `uploads/` either way.
    pub fn take(&self, upload: &str) -> Option<Staged> {
        let Upload {
            slug,
            path,
            file,
            received,
            ..
        } = self.lock().remove(upload)?;
        drop(file);
        Some(Staged {
            slug,
            path,
            bytes: received,
        })
    }

    /// `Request::DeployAbort`: forget an upload. Idempotent, so a client that
    /// retries the abort after a lost response still gets a success.
    pub fn abort(&self, upload: &str) -> Response {
        let entry = self.lock().remove(upload);
        if let Some(entry) = entry {
            tracing::debug!(upload = %upload, "upload aborted");
            discard(entry);
        }
        Response::Ok
    }

    /// Drop the oldest staged upload while the registry is full.
    ///
    /// Returns its id and the number of bytes it had received, so the log says
    /// what was thrown away. The oldest entry cannot be an active transfer: the
    /// panel opens one upload per request and opens it right before the bytes
    /// come in, so anything else in the map has been waiting.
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
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Upload>> {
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

/// `Request::GitPull`: clone a repository, deploy the working tree and report
/// the commit.
///
/// The checkout lives in the same staging area as unfinished uploads, so a
/// crash leaves nothing behind that the next start would not purge.
///
/// `token`/`token_user` are the optional credentials for a private repository.
/// They only reach `git` as a host-scoped environment header and are never
/// logged; the audit trail the web layer writes knows the URL, not the token.
/// `ssh` is the deploy key for an `ssh://` source; the caller builds it from
/// the panel's allowlist and the site's key, so this function never guesses a
/// credential.
pub fn git_pull(
    deployer: &Deployer,
    ssh: Option<&SshKey>,
    raw_slug: &str,
    url: &str,
    branch: &str,
    token: Option<&str>,
    token_user: Option<&str>,
) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    if !deployer.layout().site_root(&slug).is_dir() {
        return Response::Error(RpcError::new(
            "not_found",
            format!("site `{slug}` does not exist yet"),
        ));
    }

    // An empty token is "no token": a form field that was left alone must not
    // turn into an empty credential.
    let auth = match token.map(str::trim).filter(|token| !token.is_empty()) {
        Some(token) => match GitAuth::new(token_user.unwrap_or_default(), token) {
            Ok(auth) => Some(auth),
            Err(err) => return Response::Error(RpcError::new("validation", err.to_string())),
        },
        None => None,
    };

    let source = match GitSource::with_credentials(url, branch, auth, ssh.cloned()) {
        Ok(source) => source,
        Err(err) => return Response::Error(RpcError::new("validation", err.to_string())),
    };

    let id = match random_hex(8) {
        Ok(id) => id,
        Err(err) => {
            return Response::Error(RpcError::new(
                "io",
                format!("cannot read /dev/urandom: {err}"),
            ))
        }
    };
    let staging = deployer.layout().uploads.join(format!("git-{id}"));

    let started = std::time::Instant::now();
    let checkout = match git::checkout(&source, &staging) {
        Ok(checkout) => checkout,
        Err(err) => {
            remove_staging(&staging);
            tracing::warn!(slug = %slug, url = source.url(), error = %err, "git checkout failed");
            return Response::Error(RpcError::new("git", err.to_string()));
        }
    };

    let outcome = deployer.deploy_tree(&slug, &checkout.dir);
    // The checkout has served its purpose whether the copy worked or not.
    remove_staging(&staging);

    match outcome {
        Ok(outcome) => {
            tracing::info!(
                slug = %slug,
                release = %outcome.release_name(),
                commit = %checkout.commit,
                files = outcome.files,
                bytes = outcome.bytes,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "git release deployed"
            );
            Response::GitDeployed(panel_ipc::GitReport {
                slug: slug.to_string(),
                release: outcome.release_name(),
                files: outcome.files,
                bytes: outcome.bytes,
                commit: checkout.commit,
            })
        }
        Err(err) => {
            tracing::warn!(slug = %slug, error = %err, "git deploy rejected");
            Response::Error(RpcError::new(deploy_code(&err), err.to_string()))
        }
    }
}

/// Best-effort removal of a staging checkout.
fn remove_staging(path: &Path) {
    match std::fs::remove_dir_all(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "cannot remove the git staging directory")
        }
    }
}

/// `Request::ReleaseActivate`: point `current` back at an existing release.
///
/// Only the symlink moves, so this works without touching any files. The name
/// is resolved against the release directories that exist, which keeps path
/// traversal out of the daemon.
pub fn activate(releases: &ReleaseManager, raw_slug: &str, release: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    match releases.activate(&slug, release) {
        Ok(Some(path)) => {
            tracing::info!(slug = %slug, release = %release, path = %path.display(), "release activated");
            Response::Ok
        }
        Ok(None) => Response::Error(RpcError::new(
            "not_found",
            format!("release `{release}` does not exist for site `{slug}`"),
        )),
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

/// `Request::ReleaseRemove`: delete a release that is not active.
///
/// The active release is refused instead of deleted: `current` would point at a
/// directory that no longer exists, so the site would serve 404s until the next
/// deploy. Deletion is permanent, there is no restore.
pub fn remove(releases: &ReleaseManager, raw_slug: &str, release: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    match releases.remove(&slug, release) {
        Ok(Removal::Removed(path)) => {
            tracing::info!(slug = %slug, release = %release, path = %path.display(), "release removed");
            Response::Ok
        }
        Ok(Removal::Unknown) => Response::Error(RpcError::new(
            "not_found",
            format!("release `{release}` does not exist for site `{slug}`"),
        )),
        Ok(Removal::Active(_)) => Response::Error(RpcError::new(
            "release_active",
            format!("release `{release}` is the active one and cannot be removed"),
        )),
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

/// `Request::ReleaseList`: the release directories of a site, newest first.
///
/// Only directory names leave the daemon, never paths: `panelctl` and the web
/// layer display them and pass one back to [`activate`] or [`remove`], which
/// resolve it against the releases that actually exist. A site that was never
/// deployed (or removed) is not an error — it simply has no releases.
pub fn list(releases: &ReleaseManager, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    let mut names: Vec<String> = match releases.list(&slug) {
        Ok(paths) => paths
            .iter()
            .filter_map(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect(),
        Err(err) => {
            return Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
        }
    };
    // Release names start with a zero-padded timestamp, so one sort in reverse
    // is enough to report newest first without reading the directories again.
    names.sort();
    names.reverse();

    let active = releases.active_release(&slug).and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });

    Response::Releases(ReleaseListReport {
        slug: slug.to_string(),
        releases: names,
        active,
    })
}

fn purge(dir: &Path, max_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };

    let now = SystemTime::now();
    let mut removed = 0;
    for entry in entries.filter_map(|entry| entry.ok()) {
        let age = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .unwrap_or_default();
        if age >= max_age && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Close the handle first (so the file can be unlinked on every platform) and
/// then delete the staging file. A leftover is harmless: it is purged later.
fn discard(upload: Upload) {
    let Upload { path, file, .. } = upload;
    drop(file);
    if let Err(err) = std::fs::remove_file(&path) {
        tracing::warn!(path = %path.display(), error = %err, "cannot remove a staged archive");
    }
}

/// `deploy` for archive problems, the shared mapping for everything else.
fn deploy_code(err: &SystemError) -> &'static str {
    match err {
        SystemError::Other(_) => "deploy",
        other => crate::error_code(other),
    }
}

/// Hex-encoded random bytes, used for upload ids and the IPC token.
pub fn random_hex(len: usize) -> std::io::Result<String> {
    use std::io::Read;

    let mut bytes = vec![0u8; len];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_ipc::encode_upload_chunk;

    fn layout() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(
            dir.path().to_path_buf(),
            panel_system::ProfileKind::LocalNginx,
        );
        layout.ensure_dirs().unwrap();
        (dir, layout)
    }

    #[test]
    fn random_hex_is_hex_and_unique() {
        let first = random_hex(16).unwrap();
        let second = random_hex(16).unwrap();
        assert_eq!(first.len(), 32);
        assert!(first.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn rejects_unknown_uploads() {
        let (_dir, layout) = layout();
        let uploads = Uploads::new(&layout);
        let response = uploads.chunk("gibt-es-nicht", "");
        assert!(matches!(response, Response::Error(ref err) if err.code == "unknown_upload"));
        // Aborting an unknown upload is a no-op, not an error.
        assert_eq!(uploads.abort("gibt-es-nicht"), Response::Ok);
    }

    #[test]
    fn begin_requires_an_existing_site() {
        let (_dir, layout) = layout();
        let uploads = Uploads::new(&layout);
        let deployer = Deployer::new(layout.clone());

        let response = uploads.begin(&deployer, "fehlt");
        assert!(matches!(response, Response::Error(ref err) if err.code == "not_found"));
        let response = uploads.begin(&deployer, "../etc");
        assert!(matches!(response, Response::Error(ref err) if err.code == "validation"));
    }

    #[test]
    fn begin_stages_a_private_file_and_abort_removes_it() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let Response::DeployStarted { upload, max_bytes } = uploads.begin(&deployer, "demo") else {
            panic!("begin must start an upload");
        };
        assert_eq!(max_bytes, MAX_UPLOAD_BYTES);

        let staged = layout.uploads.join(format!("{upload}.upload"));
        let mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "staged archives must not be world readable");

        assert_eq!(
            uploads.chunk(&upload, &encode_upload_chunk(b"PK\x03\x04")),
            Response::Ok
        );
        assert_eq!(std::fs::read(&staged).unwrap(), b"PK\x03\x04");

        assert_eq!(uploads.abort(&upload), Response::Ok);
        assert!(!staged.exists(), "abort must delete the staging file");
    }

    /// An abandoned transfer must not accumulate handles forever: at the cap the
    /// oldest staging file is dropped, the newest upload still takes its bytes,
    /// and the directory stays bounded.
    #[test]
    fn the_oldest_upload_is_dropped_when_the_registry_is_full() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let mut first = String::new();
        let mut newest = String::new();
        for index in 0..=MAX_OPEN_UPLOADS {
            let Response::DeployStarted { upload, .. } = uploads.begin(&deployer, "demo") else {
                panic!("begin must start an upload");
            };
            if index == 0 {
                first = upload.clone();
            }
            newest = upload;
        }

        assert_eq!(
            std::fs::read_dir(&layout.uploads).unwrap().count(),
            MAX_OPEN_UPLOADS,
            "registry and staging directory stay bounded"
        );
        assert!(matches!(
            uploads.chunk(&first, &encode_upload_chunk(b"PK")),
            Response::Error(ref err) if err.code == "unknown_upload"
        ));
        assert_eq!(
            uploads.chunk(&newest, &encode_upload_chunk(b"PK")),
            Response::Ok
        );
    }

    #[test]
    fn oversized_uploads_are_dropped() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();
        let Response::DeployStarted { upload, .. } = uploads.begin(&deployer, "demo") else {
            panic!("begin must start an upload");
        };

        // Lie about the size instead of sending 64 MiB: the counter is what the
        // limit checks.
        uploads.lock().get_mut(&upload).unwrap().received = MAX_UPLOAD_BYTES;

        let response = uploads.chunk(&upload, &encode_upload_chunk(b"x"));
        assert!(matches!(response, Response::Error(ref err) if err.code == "upload_too_large"));
        assert!(!layout.uploads.join(format!("{upload}.upload")).exists());
        assert!(matches!(
            uploads.chunk(&upload, ""),
            Response::Error(ref err) if err.code == "unknown_upload"
        ));
    }

    /// A stored-only archive; the daemon only needs a valid central directory.
    fn archive(entries: &[(&str, &str)]) -> Vec<u8> {
        use zip::write::SimpleFileOptions;
        use zip::{CompressionMethod, ZipWriter};

        let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for (name, body) in entries {
            writer.start_file(*name, options).unwrap();
            std::io::Write::write_all(&mut writer, body.as_bytes()).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    /// Begin, send `bytes` in small chunks and return the upload id.
    fn upload(deployer: &Deployer, uploads: &Uploads, slug: &str, bytes: &[u8]) -> String {
        let Response::DeployStarted { upload, .. } = uploads.begin(deployer, slug) else {
            panic!("begin must start an upload");
        };
        for chunk in bytes.chunks(64) {
            assert_eq!(
                uploads.chunk(&upload, &encode_upload_chunk(chunk)),
                Response::Ok
            );
        }
        upload
    }

    #[test]
    fn committed_archives_become_the_active_release() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let bytes = archive(&[("index.html", "<h1>hi</h1>"), ("assets/app.js", "1")]);
        let upload = upload(&deployer, &uploads, "demo", &bytes);

        let Response::Deployed(report) = uploads.commit(&deployer, &upload) else {
            panic!("commit must deploy the archive");
        };
        assert_eq!(report.slug, "demo");
        assert_eq!(report.files, 2);
        assert_eq!(report.bytes, 12);
        assert!(!layout.uploads.join(format!("{upload}.upload")).exists());
        assert!(matches!(
            uploads.commit(&deployer, &upload),
            Response::Error(ref err) if err.code == "unknown_upload"
        ));

        let active = deployer.active(&slug).expect("a release is active");
        assert_eq!(
            active.file_name().unwrap().to_string_lossy(),
            report.release
        );
        assert_eq!(
            std::fs::read_to_string(active.join("index.html")).unwrap(),
            "<h1>hi</h1>"
        );
    }

    #[test]
    fn rejected_archives_leave_no_release() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let bytes = archive(&[("../escape.html", "nope")]);
        let upload = upload(&deployer, &uploads, "demo", &bytes);

        let response = uploads.commit(&deployer, &upload);
        // A path that escapes the release is a validation error, everything
        // else the extractor rejects is reported as `deploy`.
        assert!(matches!(response, Response::Error(ref err) if err.code == "validation"));
        assert!(deployer.active(&slug).is_none());
        assert!(!layout.uploads.join(format!("{upload}.upload")).exists());
    }

    #[test]
    fn stale_staging_files_are_purged_at_startup() {
        let (_dir, layout) = layout();
        let stale = layout.uploads.join("abgebrochen.zip");
        std::fs::write(&stale, b"PK").unwrap();

        let fresh = layout.uploads.join("gerade-erst.zip");
        std::fs::write(&fresh, b"PK").unwrap();
        // `new` purges everything, so both files are the "previous run" here.
        Uploads::new(&layout);
        assert!(!stale.exists());
        assert!(!fresh.exists());
    }

    #[test]
    fn activation_rolls_back_to_an_older_release() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);
        let releases = ReleaseManager::new(layout.clone());

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let first = upload(
            &deployer,
            &uploads,
            "demo",
            &archive(&[("index.html", "v1")]),
        );
        let Response::Deployed(first) = uploads.commit(&deployer, &first) else {
            panic!("the first archive must deploy");
        };
        let second = upload(
            &deployer,
            &uploads,
            "demo",
            &archive(&[("index.html", "v2")]),
        );
        let Response::Deployed(second) = uploads.commit(&deployer, &second) else {
            panic!("the second archive must deploy");
        };

        let served = |name: &str| {
            std::fs::read_to_string(layout.current_link(&slug).join(name)).unwrap_or_default()
        };
        assert_eq!(served("index.html"), "v2");

        // Rolling back only moves the symlink; the release itself stays.
        assert_eq!(activate(&releases, "demo", &first.release), Response::Ok);
        assert_eq!(served("index.html"), "v1");
        assert_eq!(deployer.list(&slug).unwrap().len(), 2);

        // ... and forward again: rolling back is repeatable in both directions.
        assert_eq!(activate(&releases, "demo", &second.release), Response::Ok);
        assert_eq!(served("index.html"), "v2");
        assert_eq!(activate(&releases, "demo", &first.release), Response::Ok);
        assert_eq!(served("index.html"), "v1");

        // Unknown names and traversal attempts are refused and change nothing.
        for name in ["", "..", "../etc", "/etc/passwd", "gibt-es-nicht"] {
            assert!(
                matches!(activate(&releases, "demo", name), Response::Error(ref err) if err.code == "not_found"),
                "name {name:?} must be refused"
            );
        }
        assert_eq!(served("index.html"), "v1");

        // A slug that cannot be parsed never reaches the filesystem.
        assert!(matches!(
            activate(&releases, "../etc", &first.release),
            Response::Error(ref err) if err.code == "validation"
        ));
    }

    #[test]
    fn removal_deletes_old_releases_but_never_the_active_one() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);
        let releases = ReleaseManager::new(layout.clone());

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let mut report = Vec::new();
        for body in ["v1", "v2"] {
            let upload = upload(
                &deployer,
                &uploads,
                "demo",
                &archive(&[("index.html", body)]),
            );
            let Response::Deployed(deployed) = uploads.commit(&deployer, &upload) else {
                panic!("every archive must deploy");
            };
            report.push(deployed);
        }
        let (old, active) = (&report[0], &report[1]);

        // The inactive release disappears: the site keeps serving the other one.
        assert_eq!(remove(&releases, "demo", &old.release), Response::Ok);
        assert_eq!(
            std::fs::read_to_string(layout.current_link(&slug).join("index.html")).unwrap(),
            "v2"
        );
        assert_eq!(deployer.list(&slug).unwrap().len(), 1);

        // The active release is protected ...
        assert!(matches!(
            remove(&releases, "demo", &active.release),
            Response::Error(ref err) if err.code == "release_active"
        ));
        assert_eq!(
            std::fs::read_to_string(layout.current_link(&slug).join("index.html")).unwrap(),
            "v2"
        );

        // ... and so are names that were never a release of this site.
        for name in ["", "..", "../etc", "/etc/passwd", "gibt-es-nicht"] {
            assert!(
                matches!(remove(&releases, "demo", name), Response::Error(ref err) if err.code == "not_found"),
                "name {name:?} must be refused"
            );
        }
        assert!(matches!(
            remove(&releases, "../etc", &active.release),
            Response::Error(ref err) if err.code == "validation"
        ));
        assert_eq!(deployer.list(&slug).unwrap().len(), 1);
    }

    #[test]
    fn listing_reports_newest_first_and_marks_the_active_release() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let uploads = Uploads::new(&layout);
        let releases = ReleaseManager::new(layout.clone());
        let slug = Slug::parse("demo").unwrap();

        // A site that was never deployed has no releases and no active one.
        assert_eq!(
            list(&releases, "demo"),
            Response::Releases(ReleaseListReport {
                slug: "demo".into(),
                releases: Vec::new(),
                active: None,
            }),
            "an empty site must not be an error"
        );

        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();
        let mut reports = Vec::new();
        for body in ["v1", "v2", "v3"] {
            let upload = upload(
                &deployer,
                &uploads,
                "demo",
                &archive(&[("index.html", body)]),
            );
            let Response::Deployed(deployed) = uploads.commit(&deployer, &upload) else {
                panic!("every archive must deploy");
            };
            reports.push(deployed);
        }

        let Response::Releases(report) = list(&releases, "demo") else {
            panic!("listing must answer with releases");
        };
        let expected: Vec<String> = reports.iter().rev().map(|r| r.release.clone()).collect();
        assert_eq!(report.releases, expected, "newest release comes first");
        assert_eq!(report.active.as_deref(), Some(reports[2].release.as_str()));

        // Rolling back moves the marker, not the order: the list stays stable
        // and only `active` follows `current`.
        assert_eq!(
            activate(&releases, "demo", &reports[0].release),
            Response::Ok
        );
        let Response::Releases(report) = list(&releases, "demo") else {
            panic!("listing must answer with releases");
        };
        assert_eq!(report.releases, expected);
        assert_eq!(report.active.as_deref(), Some(reports[0].release.as_str()));

        // Like every other release request, the slug is validated first.
        assert!(matches!(
            list(&releases, "../etc"),
            Response::Error(ref err) if err.code == "validation"
        ));
    }

    /// A local repository with one commit; `None` when git is missing.
    fn git_repo() -> Option<(tempfile::TempDir, String)> {
        if git::version().is_none() {
            eprintln!("skipping: git is not installed");
            return None;
        }

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        std::fs::write(repo.join("index.html"), "<h1>aus git</h1>").unwrap();
        std::fs::create_dir_all(repo.join("assets")).unwrap();
        std::fs::write(repo.join("assets/app.js"), "1").unwrap();

        for args in [
            vec!["init", "--quiet"],
            vec!["add", "."],
            vec!["commit", "--quiet", "-m", "erster Stand"],
        ] {
            let status = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=Panel Test",
                    "-c",
                    "user.email=test@example.com",
                    "-c",
                    "init.defaultBranch=main",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .arg("-C")
                .arg(repo)
                .args(&args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        }

        let output = std::process::Command::new("git")
            .args(["-C"])
            .arg(repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();

        Some((dir, commit))
    }

    fn file_url(dir: &Path) -> String {
        format!("file://{}", dir.display())
    }

    #[test]
    fn git_pull_deploys_and_cleans_up_the_staging_directory() {
        let Some((repo, commit)) = git_repo() else {
            return;
        };
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());

        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let response = git_pull(
            &deployer,
            None,
            "demo",
            &file_url(repo.path()),
            "main",
            None,
            None,
        );
        let Response::GitDeployed(report) = response else {
            panic!("git_pull must deploy the repository, got {response:?}");
        };
        assert_eq!(report.slug, "demo");
        assert_eq!(report.commit, commit);
        assert_eq!(report.files, 2);
        assert_eq!(report.bytes, 16 + 1);

        let served = layout.current_link(&slug);
        assert_eq!(
            std::fs::read_to_string(served.join("index.html")).unwrap(),
            "<h1>aus git</h1>"
        );
        assert!(!served.join(".git").exists());
        assert_eq!(
            deployer.active(&slug).unwrap().file_name().unwrap(),
            report.release.as_str()
        );

        // Nothing but the finished repository stays behind.
        let leftovers: Vec<_> = std::fs::read_dir(&layout.uploads)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .collect();
        assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");
    }

    #[test]
    fn git_pull_validates_url_branch_and_site() {
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        for (slug_arg, url) in [
            ("demo", "http://example.com/repo.git"),
            ("demo", "ext::sh -c id"),
            ("demo", "https://example.com/repo.git\n--upload-pack=sh"),
            ("../etc", "https://example.com/repo.git"),
        ] {
            assert!(
                matches!(
                    git_pull(&deployer, None, slug_arg, url, "main", None, None),
                    Response::Error(ref err) if err.code == "validation"
                ),
                "{slug_arg}/{url} must be refused"
            );
        }
        assert!(matches!(
            git_pull(
                &deployer,
                None,
                "demo",
                "https://example.com/repo.git",
                "-main",
                None,
                None
            ),
            Response::Error(ref err) if err.code == "validation"
        ));

        // The site must exist before a clone can be published to it.
        assert!(matches!(
            git_pull(
                &deployer,
                None,
                "fehlt",
                "https://example.com/repo.git",
                "main",
                None,
                None
            ),
            Response::Error(ref err) if err.code == "not_found"
        ));
    }

    #[test]
    fn git_pull_takes_a_token_only_for_https() {
        let Some((repo, commit)) = git_repo() else {
            return;
        };
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        // A token that is only whitespace is "no token": the daemon must not
        // turn an untouched form field into a credential.
        let response = git_pull(
            &deployer,
            None,
            "demo",
            &file_url(repo.path()),
            "main",
            Some("   \n"),
            Some("oauth2"),
        );
        let Response::GitDeployed(report) = response else {
            panic!("whitespace token must behave like no token, got {response:?}");
        };
        assert_eq!(report.commit, commit);

        // `file://` cannot carry an HTTP header — refuse instead of silently
        // deploying without the credential the operator just entered.
        assert!(matches!(
            git_pull(
                &deployer,
                None,
                "demo",
                &file_url(repo.path()),
                "main",
                Some("ghp_secret"),
                None
            ),
            Response::Error(ref err) if err.code == "validation"
        ));
    }

    #[test]
    fn failed_clones_leave_no_staging_directory() {
        let Some((repo, _)) = git_repo() else {
            return;
        };
        let (_dir, layout) = layout();
        let deployer = Deployer::new(layout.clone());
        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let missing = repo.path().join("gibt-es-nicht");
        let response = git_pull(
            &deployer,
            None,
            "demo",
            &file_url(&missing),
            "main",
            None,
            None,
        );
        assert!(
            matches!(response, Response::Error(ref err) if err.code == "git"),
            "unexpected: {response:?}"
        );

        assert!(deployer.list(&slug).unwrap().is_empty());
        let leftovers: Vec<_> = std::fs::read_dir(&layout.uploads)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .collect();
        assert!(leftovers.is_empty(), "staging leftovers: {leftovers:?}");
    }
}
