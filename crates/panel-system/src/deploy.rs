//! Deploy a ZIP archive or a Git checkout into a new release.
//!
//! Both inputs are untrusted, so the release is built defensively:
//!
//! * every ZIP entry name goes through [`panel_core::sanitize_zip_entry`] (no
//!   `..`, no absolute paths, no NUL bytes, backslashes normalised), and the
//!   joined path is checked again with [`panel_core::ensure_within`];
//! * symlinks and other special entries are rejected instead of written — for
//!   archives and for Git worktrees alike;
//! * the number of entries and the size are capped, so a "zip bomb" or a huge
//!   repository fails instead of filling the disk;
//! * nothing touches the live directory — extraction happens in a fresh
//!   `releases/<ts>` folder, `current` is swapped only after all files landed,
//!   and a failed run removes the half-written release again.
//!
//! Git checkouts are produced by [`crate::git::checkout`] (clone, `HEAD`, remove
//! `.git`); [`Deployer::deploy_tree`] then copies the working tree with the same
//! rules as an archive.

use std::collections::HashSet;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use panel_core::{ensure_within, sanitize_zip_entry, Slug};

use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::release::ReleaseManager;

/// Releases kept after a deploy (the active one included).
pub const KEEP_RELEASES: usize = 5;

/// Guard rails for untrusted archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeployLimits {
    /// Largest accepted archive file.
    pub max_archive_bytes: u64,
    /// Largest number of entries in the central directory.
    pub max_entries: usize,
    /// Largest total size after decompression.
    pub max_unpacked_bytes: u64,
}

impl Default for DeployLimits {
    fn default() -> Self {
        Self {
            // Matches `MAX_UPLOAD_BYTES` in `panel-ipc` and nginx'
            // `client_max_body_size`.
            max_archive_bytes: 64 * 1024 * 1024,
            max_entries: 20_000,
            max_unpacked_bytes: 512 * 1024 * 1024,
        }
    }
}

/// What a deploy produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployOutcome {
    /// Absolute path of the new release directory.
    pub release: PathBuf,
    /// Number of regular files written.
    pub files: u64,
    /// Number of bytes written (uncompressed).
    pub bytes: u64,
}

impl DeployOutcome {
    /// Release directory name, e.g. `0000000001-000000000`.
    pub fn release_name(&self) -> String {
        self.release
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

pub struct Deployer {
    layout: Layout,
    releases: ReleaseManager,
    limits: DeployLimits,
    /// Releases kept after a deploy (the active one included).
    keep: usize,
}

impl Deployer {
    pub fn new(layout: Layout) -> Self {
        Self::with_limits(layout, DeployLimits::default())
    }

    pub fn with_limits(layout: Layout, limits: DeployLimits) -> Self {
        Self::with_keep(layout, limits, KEEP_RELEASES)
    }

    /// History length for one site; `keep` below 1 would delete the release it
    /// is supposed to keep, so it is clamped.
    pub fn with_keep(layout: Layout, limits: DeployLimits, keep: usize) -> Self {
        let releases = ReleaseManager::new(layout.clone());
        Self {
            layout,
            releases,
            limits,
            keep: keep.max(1),
        }
    }

    /// Releases kept after a deploy.
    pub fn keep(&self) -> usize {
        self.keep
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// All releases of `slug`, oldest first.
    pub fn list(&self, slug: &Slug) -> Result<Vec<PathBuf>> {
        self.releases.list(slug)
    }

    /// Release `current` points at, if the site has been deployed.
    pub fn active(&self, slug: &Slug) -> Option<PathBuf> {
        self.releases.active_release(slug)
    }

    /// Unpack `archive` into a new release and make it the active one.
    pub fn deploy_zip(&self, slug: &Slug, archive: &Path) -> Result<DeployOutcome> {
        let meta = std::fs::metadata(archive).map_err(|e| SystemError::io(archive, e))?;
        if !meta.is_file() {
            return Err(SystemError::Other(format!(
                "archive `{}` is not a regular file",
                archive.display()
            )));
        }
        if meta.len() == 0 {
            return Err(SystemError::Other("the uploaded archive is empty".into()));
        }
        if meta.len() > self.limits.max_archive_bytes {
            return Err(SystemError::Other(format!(
                "archive is {} bytes, the limit is {} bytes",
                meta.len(),
                self.limits.max_archive_bytes
            )));
        }

        let file = std::fs::File::open(archive).map_err(|e| SystemError::io(archive, e))?;
        self.deploy_from(slug, std::io::BufReader::new(file))
    }

    /// Same as [`Self::deploy_zip`], but for any seekable reader (tests).
    pub fn deploy_from<R: Read + Seek>(&self, slug: &Slug, reader: R) -> Result<DeployOutcome> {
        let release = self.releases.prepare(slug)?;

        let extracted = self.extract(&release, reader);
        let (files, bytes) = match extracted {
            Ok(counts) => counts,
            Err(err) => {
                self.discard(&release);
                return Err(err);
            }
        };

        if files == 0 {
            self.discard(&release);
            return Err(SystemError::Other(
                "the archive contains no files, refusing to activate an empty release".into(),
            ));
        }

        if let Err(err) = self.releases.publish(slug, &release) {
            self.discard(&release);
            return Err(err);
        }

        self.prune(slug);
        self.record_manifest(slug, &release);

        Ok(DeployOutcome {
            release,
            files,
            bytes,
        })
    }

    /// Copy an already checked-out working tree into a new release.
    ///
    /// The caller (the daemon) cloned it with [`crate::git::checkout`]; this
    /// method only copies, so a repository can never write outside the release
    /// and the publish/prune sequence stays identical to ZIP deploys.
    pub fn deploy_tree(&self, slug: &Slug, tree: &Path) -> Result<DeployOutcome> {
        if !tree.is_dir() {
            return Err(SystemError::Other(format!(
                "`{}` is not a directory",
                tree.display()
            )));
        }

        let release = self.releases.prepare(slug)?;

        let copied = self.copy_tree(tree, &release);
        let (files, bytes) = match copied {
            Ok(counts) => counts,
            Err(err) => {
                self.discard(&release);
                return Err(err);
            }
        };

        if files == 0 {
            self.discard(&release);
            return Err(SystemError::Other(
                "the repository contains no files, refusing to activate an empty release".into(),
            ));
        }

        if let Err(err) = self.releases.publish(slug, &release) {
            self.discard(&release);
            return Err(err);
        }

        self.prune(slug);
        self.record_manifest(slug, &release);

        Ok(DeployOutcome {
            release,
            files,
            bytes,
        })
    }

    /// Copy every regular file below `source` into `release`; returns
    /// `(files, bytes)`.
    ///
    /// `symlink_metadata` is used throughout, so a link inside the checkout is
    /// detected and refused instead of being followed out of the release.
    /// `.git` is skipped as well: callers remove it already, and a second guard
    /// costs nothing.
    fn copy_tree(&self, source: &Path, release: &Path) -> Result<(u64, u64)> {
        let mut files = 0u64;
        let mut bytes = 0u64;
        let mut pending: Vec<PathBuf> = vec![PathBuf::new()];

        while let Some(relative) = pending.pop() {
            let dir = source.join(&relative);
            let entries = std::fs::read_dir(&dir).map_err(|e| SystemError::io(&dir, e))?;
            let mut children: Vec<std::fs::DirEntry> = entries
                .collect::<std::io::Result<Vec<_>>>()
                .map_err(|e| SystemError::io(&dir, e))?;
            // Stable order, so a limit trips on the same file every time.
            children.sort_by_key(|entry| entry.file_name());

            for child in children {
                let name = child.file_name();
                if name == std::ffi::OsStr::new(".git") {
                    continue;
                }

                let child_relative = relative.join(&name);
                let path = child.path();
                let meta =
                    std::fs::symlink_metadata(&path).map_err(|e| SystemError::io(&path, e))?;

                if meta.file_type().is_symlink() {
                    return Err(SystemError::Other(format!(
                        "`{}` is a symbolic link, which is not supported",
                        child_relative.display()
                    )));
                }

                if meta.is_dir() {
                    let target = ensure_within(release, &release.join(&child_relative))?;
                    create_dir(&target)?;
                    pending.push(child_relative);
                    continue;
                }

                if !meta.is_file() {
                    return Err(SystemError::Other(format!(
                        "`{}` is not a regular file",
                        child_relative.display()
                    )));
                }

                files += 1;
                if files > self.limits.max_entries as u64 {
                    return Err(SystemError::Other(format!(
                        "the repository has more than {} files",
                        self.limits.max_entries
                    )));
                }
                bytes = bytes.saturating_add(meta.len());
                if bytes > self.limits.max_unpacked_bytes {
                    return Err(SystemError::Other(format!(
                        "the repository is larger than {} bytes",
                        self.limits.max_unpacked_bytes
                    )));
                }

                let target = ensure_within(release, &release.join(&child_relative))?;
                std::fs::copy(&path, &target).map_err(|e| SystemError::io(&target, e))?;
                set_mode(&target, 0o644)?;
            }
        }

        Ok((files, bytes))
    }

    /// Hash the new release and store its manifest outside the docroot.
    ///
    /// Best effort by design: the release is live at this point, and a site that
    /// serves is more valuable than a manifest. A failure (too many files, a full
    /// disk) leaves the page saying "kein Manifest".
    fn record_manifest(&self, slug: &Slug, release: &Path) {
        match crate::integrity::record(&self.layout, slug, release) {
            Ok(path) => tracing::debug!(
                slug = slug.as_str(),
                manifest = %path.display(),
                "integrity manifest recorded"
            ),
            Err(err) => tracing::warn!(
                slug = slug.as_str(),
                release = %release.display(),
                error = %err,
                "integrity manifest not recorded"
            ),
        }
    }

    /// Drop old releases; failures are logged, never propagated.
    fn prune(&self, slug: &Slug) {
        match self.releases.prune(slug, self.keep) {
            Ok(removed) if !removed.is_empty() => tracing::info!(
                slug = slug.as_str(),
                removed = removed.len(),
                "pruned old releases"
            ),
            Ok(_) => {}
            Err(err) => tracing::warn!(
                slug = slug.as_str(),
                error = %err,
                "could not prune old releases"
            ),
        }
    }

    fn discard(&self, release: &Path) {
        if let Err(err) = std::fs::remove_dir_all(release) {
            tracing::warn!(
                release = %release.display(),
                error = %err,
                "could not remove the failed release directory"
            );
        }
    }

    /// Extract every entry into `release`; returns `(files, bytes)`.
    fn extract<R: Read + Seek>(&self, release: &Path, reader: R) -> Result<(u64, u64)> {
        let mut archive = zip::ZipArchive::new(reader)
            .map_err(|err| SystemError::Other(format!("not a readable ZIP archive: {err}")))?;

        if archive.len() > self.limits.max_entries {
            return Err(SystemError::Other(format!(
                "archive has {} entries, the limit is {}",
                archive.len(),
                self.limits.max_entries
            )));
        }

        let mut seen: HashSet<PathBuf> = HashSet::new();
        let mut files = 0u64;
        let mut bytes = 0u64;

        for index in 0..archive.len() {
            let mut entry = archive.by_index(index).map_err(|err| {
                SystemError::Other(format!("cannot read zip entry {index}: {err}"))
            })?;

            // zip 9 returns the name as a `Result` (the local header and the
            // central directory may disagree); treating that as an error is
            // exactly what we want for attacker-supplied archives.
            let name = entry
                .name()
                .map_err(|err| {
                    SystemError::Other(format!("cannot read the name of zip entry {index}: {err}"))
                })?
                .to_string();
            let relative = sanitize_zip_entry(&name)?;
            let target = ensure_within(release, &release.join(&relative))?;

            if !seen.insert(relative.clone()) {
                return Err(SystemError::Other(format!(
                    "archive contains the path `{}` more than once",
                    relative.display()
                )));
            }

            if entry.is_dir() {
                create_dir(&target)?;
                continue;
            }

            // Only regular files: a symlink entry would point outside the
            // release without ever writing there.
            if let Some(mode) = entry.unix_mode() {
                match mode & 0o170000 {
                    // No type bits (many writers store plain permissions) or a
                    // regular file.
                    0 | 0o100000 => {}
                    0o120000 => {
                        return Err(SystemError::Other(format!(
                            "archive entry `{name}` is a symbolic link, which is not supported"
                        )))
                    }
                    other => {
                        return Err(SystemError::Other(format!(
                            "archive entry `{name}` has unsupported file type {other:o}"
                        )))
                    }
                }
            }
            if !entry.is_file() {
                return Err(SystemError::Other(format!(
                    "archive entry `{name}` is not a regular file"
                )));
            }

            let leftover = self.limits.max_unpacked_bytes - bytes;
            let written = self.write_entry(&mut entry, &target, leftover)?;
            files += 1;
            bytes += written;
        }

        Ok((files, bytes))
    }

    /// Copy one entry, refusing to write more than `leftover` bytes.
    fn write_entry<R: Read>(&self, entry: &mut R, target: &Path, leftover: u64) -> Result<u64> {
        if let Some(parent) = target.parent() {
            create_dir(parent)?;
        }

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target)
            .map_err(|e| SystemError::io(target, e))?;

        // Read one byte past the budget so an oversized entry is detected
        // instead of silently truncated.
        let written = std::io::copy(&mut entry.take(leftover + 1), &mut file)
            .map_err(|e| SystemError::io(target, e))?;

        if written > leftover {
            return Err(SystemError::Other(format!(
                "archive unpacks to more than {} bytes",
                self.limits.max_unpacked_bytes
            )));
        }

        file.flush().map_err(|e| SystemError::io(target, e))?;
        set_mode(target, 0o644)?;
        Ok(written)
    }
}

fn create_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|e| SystemError::io(path, e))?;
    set_mode(path, 0o755)
}

/// Site files are readable by nginx but never writable by it.
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| SystemError::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;
    use std::io::Cursor;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn setup(limits: Option<DeployLimits>) -> (tempfile::TempDir, Deployer, Slug) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);
        layout.ensure_dirs().unwrap();
        let deployer = match limits {
            Some(limits) => Deployer::with_limits(layout, limits),
            None => Deployer::new(layout),
        };
        (dir, deployer, Slug::parse("demo").unwrap())
    }

    /// Build an archive from `(name, contents, unix mode)` triples.
    fn zip_with(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut buffer);
            for (name, data, mode) in entries {
                let mut options =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                if let Some(mode) = mode {
                    options = options.unix_permissions(*mode);
                }
                writer.start_file(*name, options).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        buffer.into_inner()
    }

    fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let owned: Vec<(&str, &[u8], Option<u32>)> = entries
            .iter()
            .map(|(name, data)| (*name, *data, None))
            .collect();
        zip_with(&owned)
    }

    /// Archive with one symlink entry plus a regular file.
    fn zip_with_symlink(name: &str, target: &str) -> Vec<u8> {
        let mut buffer = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut buffer);
            writer
                .add_symlink(name, target, SimpleFileOptions::default())
                .unwrap();
            writer
                .start_file("index.html", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"ok").unwrap();
            writer.finish().unwrap();
        }
        buffer.into_inner()
    }

    fn deploy(deployer: &Deployer, slug: &Slug, bytes: Vec<u8>) -> Result<DeployOutcome> {
        deployer.deploy_from(slug, Cursor::new(bytes))
    }

    #[test]
    fn deploys_files_and_activates_the_new_release() {
        use std::os::unix::fs::MetadataExt;

        let (_dir, deployer, slug) = setup(None);
        let archive = zip(&[
            ("index.html", b"<h1>Hallo</h1>"),
            ("assets/app.js", b"console.log(1)"),
        ]);

        let outcome = deploy(&deployer, &slug, archive).unwrap();
        assert_eq!(outcome.files, 2);
        assert_eq!(outcome.bytes, 14 + 14);
        assert_eq!(outcome.release_name().len(), 20);
        assert_eq!(
            ReleaseManager::new(deployer.layout().clone())
                .active_release(&slug)
                .unwrap(),
            outcome.release
        );

        let served = deployer.layout().current_link(&slug).join("assets/app.js");
        assert_eq!(std::fs::read_to_string(&served).unwrap(), "console.log(1)");
        assert_eq!(std::fs::metadata(&served).unwrap().mode() & 0o777, 0o644);
        assert_eq!(
            std::fs::metadata(outcome.release.join("assets"))
                .unwrap()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[test]
    fn every_deploy_creates_a_new_release_and_keeps_the_previous_one() {
        let (_dir, deployer, slug) = setup(None);
        let first = deploy(&deployer, &slug, zip(&[("index.html", b"one")])).unwrap();
        let second = deploy(&deployer, &slug, zip(&[("index.html", b"two")])).unwrap();

        assert_ne!(first.release, second.release);
        assert!(first.release.is_dir(), "old release stays for rollback");
        let served = deployer.layout().current_link(&slug).join("index.html");
        assert_eq!(std::fs::read_to_string(served).unwrap(), "two");
    }

    #[test]
    fn rejects_zip_slip_and_leaves_the_site_untouched() {
        let (dir, deployer, slug) = setup(None);
        deploy(&deployer, &slug, zip(&[("index.html", b"one")])).unwrap();
        let before = deployer.list(&slug).unwrap();

        let err = deploy(
            &deployer,
            &slug,
            zip(&[("index.html", b"two"), ("../evil.txt", b"pwned")]),
        )
        .unwrap_err();
        assert!(err.to_string().contains("path"), "unexpected error: {err}");

        assert!(!dir.path().join("evil.txt").exists());
        assert!(!dir.path().join("www/evil.txt").exists());
        assert_eq!(deployer.list(&slug).unwrap(), before);
        let served = deployer.layout().current_link(&slug).join("index.html");
        assert_eq!(std::fs::read_to_string(served).unwrap(), "one");
    }

    #[test]
    fn rejects_absolute_entry_names() {
        let (_dir, deployer, slug) = setup(None);
        let err = deploy(&deployer, &slug, zip(&[("/etc/passwd", b"x")])).unwrap_err();
        assert!(err.to_string().contains("path"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_symlink_entries() {
        let (_dir, deployer, slug) = setup(None);
        let archive = zip_with_symlink("link", "/etc/passwd");
        let err = deploy(&deployer, &slug, archive).unwrap_err();
        assert!(
            err.to_string().contains("symbolic link"),
            "unexpected: {err}"
        );
        assert!(deployer.list(&slug).unwrap().is_empty());
    }

    #[test]
    fn rejects_duplicate_paths_after_normalisation() {
        let (_dir, deployer, slug) = setup(None);
        // Windows archives use `\`; both entries name the same file.
        let archive = zip(&[("a/b.txt", b"one"), ("a\\b.txt", b"two")]);
        let err = deploy(&deployer, &slug, archive).unwrap_err();
        assert!(
            err.to_string().contains("more than once"),
            "unexpected: {err}"
        );
        assert!(deployer.list(&slug).unwrap().is_empty());
    }

    #[test]
    fn rejects_garbage_and_keeps_the_active_release() {
        let (_dir, deployer, slug) = setup(None);
        let active = deploy(&deployer, &slug, zip(&[("index.html", b"one")]))
            .unwrap()
            .release;

        let err = deploy(&deployer, &slug, b"kein zip".to_vec()).unwrap_err();
        assert!(
            err.to_string().contains("not a readable ZIP archive"),
            "unexpected: {err}"
        );

        assert_eq!(deployer.list(&slug).unwrap(), vec![active.clone()]);
        assert_eq!(deployer.active(&slug), Some(active));
    }

    #[test]
    fn rejects_archives_without_files() {
        let (_dir, deployer, slug) = setup(None);
        // Directory-only archive: a served docroot without an index would be a
        // silent 403, so the deploy is refused.
        let archive = zip_with(&[("assets/", b"", Some(0o040_755))]);
        let err = deploy(&deployer, &slug, archive).unwrap_err();
        assert!(err.to_string().contains("no files"), "unexpected: {err}");
        assert!(deployer.list(&slug).unwrap().is_empty());
    }

    #[test]
    fn enforces_entry_and_size_limits() {
        let (_dir, deployer, slug) = setup(Some(DeployLimits {
            max_archive_bytes: 64 * 1024 * 1024,
            max_entries: 2,
            max_unpacked_bytes: 8,
        }));

        let too_many = zip(&[("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")]);
        let err = deploy(&deployer, &slug, too_many).unwrap_err();
        assert!(err.to_string().contains("entries"), "unexpected: {err}");

        let too_large = zip(&[("a.txt", b"12345678"), ("b.txt", b"9")]);
        let err = deploy(&deployer, &slug, too_large).unwrap_err();
        assert!(
            err.to_string().contains("more than 8 bytes"),
            "unexpected: {err}"
        );

        assert!(deployer.list(&slug).unwrap().is_empty());
    }

    #[test]
    fn prunes_older_releases_but_keeps_the_active_one() {
        let (_dir, deployer, slug) = setup(None);
        let mut last = None;
        for index in 0..KEEP_RELEASES + 2 {
            last = Some(
                deploy(
                    &deployer,
                    &slug,
                    zip(&[("index.html", format!("v{index}").as_bytes())]),
                )
                .unwrap(),
            );
        }
        let active = deployer.active(&slug).unwrap();
        assert_eq!(active, last.unwrap().release);

        let releases = deployer.list(&slug).unwrap();
        assert_eq!(releases.len(), KEEP_RELEASES);
        assert!(releases.contains(&active));
        assert_eq!(
            std::fs::read_to_string(deployer.layout().current_link(&slug).join("index.html"))
                .unwrap(),
            format!("v{}", KEEP_RELEASES + 1)
        );
    }

    #[test]
    fn release_names_are_unique_per_deploy() {
        let (_dir, deployer, slug) = setup(None);
        let mut names = std::collections::HashSet::new();
        for _ in 0..4 {
            let outcome = deploy(&deployer, &slug, zip(&[("index.html", b"x")])).unwrap();
            assert!(
                names.insert(outcome.release_name()),
                "release directory names must not repeat"
            );
        }
    }

    /// A checkout-like directory: files and subdirectories, no archive.
    fn working_tree(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in files {
            let path = dir.path().join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, body).unwrap();
        }
        dir
    }

    #[test]
    fn deploys_a_working_tree_like_an_archive() {
        use std::os::unix::fs::MetadataExt;

        let (_dir, deployer, slug) = setup(None);
        let tree = working_tree(&[
            ("index.html", b"<h1>git</h1>"),
            ("assets/app.js", b"console.log(1)"),
            // A leftover repository must never reach the docroot.
            (".git/config", b"url = https://secret@example.com"),
        ]);

        let outcome = deployer.deploy_tree(&slug, tree.path()).unwrap();
        assert_eq!(outcome.files, 2);
        assert_eq!(outcome.bytes, 12 + 14);
        assert_eq!(
            ReleaseManager::new(deployer.layout().clone())
                .active_release(&slug)
                .unwrap(),
            outcome.release
        );

        let served = deployer.layout().current_link(&slug);
        assert_eq!(
            std::fs::read_to_string(served.join("index.html")).unwrap(),
            "<h1>git</h1>"
        );
        assert_eq!(
            std::fs::metadata(served.join("assets/app.js"))
                .unwrap()
                .mode()
                & 0o777,
            0o644
        );
        assert!(!served.join(".git").exists());
    }

    #[test]
    fn a_tree_deploy_makes_the_new_release_active_and_keeps_the_old_one() {
        let (_dir, deployer, slug) = setup(None);
        let first = working_tree(&[("index.html", b"eins")]);
        let second = working_tree(&[("index.html", b"zwei")]);

        let one = deployer.deploy_tree(&slug, first.path()).unwrap();
        let two = deployer.deploy_tree(&slug, second.path()).unwrap();
        assert_ne!(one.release, two.release);
        assert!(one.release.is_dir());
        assert_eq!(
            std::fs::read_to_string(deployer.layout().current_link(&slug).join("index.html"))
                .unwrap(),
            "zwei"
        );
    }

    #[test]
    fn tree_deploys_reject_symlinks_and_empty_trees() {
        let (_dir, deployer, slug) = setup(None);

        let empty = tempfile::tempdir().unwrap();
        let err = deployer.deploy_tree(&slug, empty.path()).unwrap_err();
        assert!(err.to_string().contains("no files"), "unexpected: {err}");
        assert!(deployer.list(&slug).unwrap().is_empty());

        let tree = working_tree(&[("index.html", b"ok")]);
        std::os::unix::fs::symlink("/etc/passwd", tree.path().join("passwd")).unwrap();
        let err = deployer.deploy_tree(&slug, tree.path()).unwrap_err();
        assert!(
            err.to_string().contains("symbolic link"),
            "unexpected: {err}"
        );

        // Nothing was published and no half-written release stayed behind.
        assert!(deployer.list(&slug).unwrap().is_empty());
        assert!(!deployer.layout().current_link(&slug).exists());
    }

    #[test]
    fn tree_deploys_enforce_the_file_and_size_limits() {
        let (_dir, deployer, slug) = setup(Some(DeployLimits {
            max_archive_bytes: 64 * 1024 * 1024,
            max_entries: 2,
            max_unpacked_bytes: 8,
        }));

        let many = working_tree(&[("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")]);
        let err = deployer.deploy_tree(&slug, many.path()).unwrap_err();
        assert!(
            err.to_string().contains("more than 2 files"),
            "unexpected: {err}"
        );

        let large = working_tree(&[("a.txt", b"12345678"), ("b.txt", b"9")]);
        let err = deployer.deploy_tree(&slug, large.path()).unwrap_err();
        assert!(
            err.to_string().contains("larger than 8"),
            "unexpected: {err}"
        );

        assert!(deployer.list(&slug).unwrap().is_empty());
    }

    #[test]
    fn a_missing_tree_is_refused_without_touching_the_site() {
        let (_dir, deployer, slug) = setup(None);
        let missing = deployer.layout().root.join("gibt-es-nicht");

        let err = deployer.deploy_tree(&slug, &missing).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");
        assert!(deployer.list(&slug).unwrap().is_empty());
    }
}
