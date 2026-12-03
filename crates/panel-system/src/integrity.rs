//! SHA-256 integrity manifest per release.
//!
//! A deploy is the only moment where the panel knows what the docroot *should*
//! contain. [`record`] writes that state once (after the release is published)
//! to `<site_root>/manifests/<release>.json`, outside the docroot, and
//! [`compare`] hashes the active release through the same jail the file browser
//! uses ([`crate::files::root`]) and reports what appeared, changed or vanished.
//!
//! Symlinks are neither followed nor listed: a deploy never writes one, so a
//! link in the release is already suspicious and is not part of a file's hash.
//! Sockets and other special files are skipped for the same reason.
//!
//! The manifest is a diagnostic, not a signature: whoever can write the release
//! can also write the manifest (both belong to root, and `paneld` writes both).
//! It catches an edit through the panel, an SFTP account or a plugin — not a
//! compromised root account.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use panel_core::Slug;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, SystemError};
use crate::files;
use crate::layout::Layout;

/// Largest number of files one manifest covers.
///
/// A site with more than this is not a static site the panel should hash every
/// six hours; the page says so instead of spending minutes on IO.
pub const MAX_FILES: usize = 20_000;

/// Largest total size one manifest covers (512 MiB).
pub const MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Most deviations the report carries; the counters stay complete.
pub const MAX_REPORT_ROWS: usize = 200;

/// One file in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Relative to the release root, `/` separated.
    pub path: String,
    /// Lower-case hex SHA-256 of the content.
    pub sha256: String,
    pub size: u64,
}

/// The state of one release, as the deploy left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub slug: String,
    pub release: String,
    /// Unix timestamp of when the manifest was written.
    pub created: i64,
    /// Sorted by `path`.
    pub files: Vec<ManifestEntry>,
}

impl Manifest {
    /// Total size of the covered files.
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|entry| entry.size).sum()
    }
}

/// Result of [`compare`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Name of the active release (`""` when there is none).
    pub release: String,
    /// False when there was nothing to compare; `reason` says why.
    pub available: bool,
    pub reason: Option<String>,
    /// Number of files the manifest covers.
    pub manifest_files: usize,
    pub manifest_bytes: u64,
    /// When the manifest was written.
    pub manifest_created: Option<i64>,
    /// Files in the release that the manifest does not know, up to
    /// [`MAX_REPORT_ROWS`].
    pub added: Vec<String>,
    /// Files whose content differs, up to [`MAX_REPORT_ROWS`].
    pub modified: Vec<String>,
    /// Files the manifest knows that are gone, up to [`MAX_REPORT_ROWS`].
    pub missing: Vec<String>,
    /// Complete counts, also when a list was cut.
    pub added_count: usize,
    pub modified_count: usize,
    pub missing_count: usize,
    /// True when at least one list was cut at [`MAX_REPORT_ROWS`].
    pub truncated: bool,
}

impl Report {
    /// Nothing differs from the manifest.
    pub fn clean(&self) -> bool {
        self.added_count == 0 && self.modified_count == 0 && self.missing_count == 0
    }

    /// There is a manifest and the release differs from it — the alarm case.
    pub fn deviates(&self) -> bool {
        self.available && !self.clean()
    }
}

fn unavailable(release: String, reason: impl Into<String>) -> Report {
    Report {
        release,
        available: false,
        reason: Some(reason.into()),
        ..Report::default()
    }
}

fn too_large(what: String) -> SystemError {
    SystemError::Invalid(format!("{what} — zu groß für ein Manifest."))
}

/// Hash every regular file below `root`; symlinks are skipped, not followed.
///
/// Returns the entries sorted by path and the number of bytes hashed. The size
/// comes from the bytes that were read, not from the metadata, so an entry is
/// consistent with its hash even if the file changed while it was read.
fn scan(root: &Path) -> Result<(Vec<ManifestEntry>, u64)> {
    let mut entries: Vec<ManifestEntry> = Vec::new();
    let mut bytes = 0u64;
    // Iterative walk: a deep tree must not overflow the stack, and the order is
    // made deterministic by sorting afterwards.
    let mut pending: Vec<PathBuf> = vec![PathBuf::new()];

    while let Some(relative) = pending.pop() {
        let dir = root.join(&relative);
        let read = std::fs::read_dir(&dir).map_err(|err| SystemError::io(&dir, err))?;
        let mut children: Vec<std::fs::DirEntry> = read
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|err| SystemError::io(&dir, err))?;
        children.sort_by_key(|entry| entry.file_name());

        for child in children {
            let child_relative = relative.join(child.file_name());
            let path = child.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                // A file can vanish between `read_dir` and the stat; a deploy
                // never does that, a running plugin might.
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(SystemError::io(&path, err)),
            };

            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                pending.push(child_relative);
                continue;
            }
            if !meta.is_file() {
                continue;
            }

            if entries.len() >= MAX_FILES {
                return Err(too_large(format!(
                    "Der Release hat mehr als {MAX_FILES} Dateien"
                )));
            }
            bytes = bytes.saturating_add(meta.len());
            if bytes > MAX_BYTES {
                return Err(too_large(format!(
                    "Der Release ist größer als {} MiB",
                    MAX_BYTES / (1024 * 1024)
                )));
            }

            let (sha256, size) = hash_file(&path)?;
            entries.push(ManifestEntry {
                path: child_relative
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/"),
                sha256,
                size,
            });
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((entries, bytes))
}

/// Step size for reading a file into the hasher.
const CHUNK: usize = 64 * 1024;

fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut file = std::fs::File::open(path).map_err(|err| SystemError::io(path, err))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut size = 0u64;

    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| SystemError::io(path, err))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }

    Ok((hex(&hasher.finalize()), size))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a `String` cannot fail.
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Name of the release directory (`0000000001-000000000`).
fn release_name(release: &Path) -> String {
    release
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Path of the manifest that belongs to `release`.
pub fn manifest_path(layout: &Layout, slug: &Slug, release: &str) -> PathBuf {
    layout.manifests(slug).join(format!("{release}.json"))
}

/// Build the manifest of `release` without writing it.
pub fn build(slug: &Slug, release: &Path) -> Result<Manifest> {
    let (files, _) = scan(release)?;
    Ok(Manifest {
        slug: slug.to_string(),
        release: release_name(release),
        created: now(),
        files,
    })
}

/// Seconds since the epoch; `0` if the clock is before it (a broken host).
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

/// Write `manifest` into the site's manifest directory (`0644`).
///
/// Written to a temporary name and renamed, so a crash cannot leave half a JSON
/// file that [`load`] would refuse forever.
pub fn write(layout: &Layout, manifest: &Manifest) -> Result<PathBuf> {
    let slug = Slug::parse(&manifest.slug)
        .map_err(|err| SystemError::Invalid(format!("ungültiger Slug: {err}")))?;
    let dir = layout.manifests(&slug);
    std::fs::create_dir_all(&dir).map_err(|err| SystemError::io(&dir, err))?;

    let target = manifest_path(layout, &slug, &manifest.release);
    let scratch = target.with_extension("json.tmp");
    let body = serde_json::to_vec(manifest)
        .map_err(|err| SystemError::Other(format!("cannot encode the manifest: {err}")))?;

    std::fs::write(&scratch, &body).map_err(|err| SystemError::io(&scratch, err))?;
    std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o644))
        .map_err(|err| SystemError::io(&scratch, err))?;
    if let Err(err) = std::fs::rename(&scratch, &target) {
        // Nothing else cleans the scratch file up; the manifest is best effort.
        let _ = std::fs::remove_file(&scratch);
        return Err(SystemError::io(&target, err));
    }

    Ok(target)
}

/// Record the manifest of a freshly deployed release.
///
/// The caller decides whether a failure matters; a deploy that worked must not
/// be turned into an error page because a manifest could not be written.
pub fn record(layout: &Layout, slug: &Slug, release: &Path) -> Result<PathBuf> {
    let manifest = build(slug, release)?;
    write(layout, &manifest)
}

/// Load the manifest of `release`, if one exists.
pub fn load(layout: &Layout, slug: &Slug, release: &str) -> Result<Option<Manifest>> {
    let path = manifest_path(layout, slug, release);
    let body = match std::fs::read(&path) {
        Ok(body) => body,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(SystemError::io(&path, err)),
    };
    serde_json::from_slice(&body).map(Some).map_err(|err| {
        SystemError::Other(format!("Manifest `{}` ist unlesbar: {err}", path.display()))
    })
}

/// Compare the active release with its manifest.
///
/// The jail is [`files::root`]: a tampered `current` that points out of the site
/// is refused, exactly like in the file browser.
pub fn compare(layout: &Layout, slug: &Slug) -> Result<Report> {
    let Some(root) = files::root(layout, slug)? else {
        return Ok(unavailable(
            String::new(),
            "Die Site hat noch kein aktives Release.",
        ));
    };
    let release = release_name(&root);

    let manifest = match load(layout, slug, &release)? {
        Some(manifest) => manifest,
        None => {
            return Ok(unavailable(
                release,
                "Für dieses Release gibt es kein Manifest — bitte „Manifest neu aufnehmen“.",
            ))
        }
    };

    let (files, _) = match scan(&root) {
        Ok(scanned) => scanned,
        Err(err) => return Ok(unavailable(release, err.to_string())),
    };

    let known: BTreeMap<&str, &ManifestEntry> = manifest
        .files
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let present: BTreeMap<&str, &ManifestEntry> = files
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();

    let mut report = Report {
        release,
        available: true,
        reason: None,
        manifest_files: manifest.files.len(),
        manifest_bytes: manifest.bytes(),
        manifest_created: Some(manifest.created),
        ..Report::default()
    };

    for (path, entry) in &present {
        match known.get(path) {
            None => {
                report.added_count += 1;
                report.added.push((*path).to_string());
            }
            Some(before) if before.sha256 != entry.sha256 || before.size != entry.size => {
                report.modified_count += 1;
                report.modified.push((*path).to_string());
            }
            Some(_) => {}
        }
    }
    for path in known.keys() {
        if !present.contains_key(path) {
            report.missing_count += 1;
            report.missing.push((*path).to_string());
        }
    }

    // Both walks are sorted, so the lists are stable without another sort; the
    // cut keeps the first `MAX_REPORT_ROWS` in path order.
    report.truncated = [&mut report.added, &mut report.modified, &mut report.missing]
        .iter_mut()
        .any(|list| {
            let cut = list.len() > MAX_REPORT_ROWS;
            list.truncate(MAX_REPORT_ROWS);
            cut
        });

    Ok(report)
}

/// Accept the current state as the new reference (`IntegrityAccept`).
pub fn accept(layout: &Layout, slug: &Slug) -> Result<Report> {
    let Some(root) = files::root(layout, slug)? else {
        return Ok(unavailable(
            String::new(),
            "Die Site hat noch kein aktives Release.",
        ));
    };

    record(layout, slug, &root)?;
    compare(layout, slug)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;

    /// One site with one active release `0000000001-000000000`.
    fn sandbox() -> (tempfile::TempDir, Layout, Slug, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();

        let slug = Slug::parse("demo").unwrap();
        let release = layout.releases(&slug).join("0000000001-000000000");
        std::fs::create_dir_all(release.join("assets")).unwrap();
        std::fs::write(release.join("index.html"), "<h1>hallo</h1>").unwrap();
        std::fs::write(release.join("assets/app.css"), "body{}").unwrap();
        std::os::unix::fs::symlink(&release, layout.current_link(&slug)).unwrap();

        (dir, layout, slug, release)
    }

    #[test]
    fn a_manifest_roundtrips_and_a_clean_release_compares_empty() {
        let (_dir, layout, slug, release) = sandbox();
        std::fs::write(release.join("abc.txt"), "abc").unwrap();

        let path = record(&layout, &slug, &release).unwrap();
        assert_eq!(
            path,
            layout.manifests(&slug).join("0000000001-000000000.json")
        );
        assert!(
            !path.starts_with(&release),
            "the manifest must live outside the docroot"
        );
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o644);

        let manifest = load(&layout, &slug, "0000000001-000000000")
            .unwrap()
            .expect("the manifest was written");
        let names: Vec<&str> = manifest
            .files
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(names, vec!["abc.txt", "assets/app.css", "index.html"]);
        // A known vector: SHA-256("abc") has been public since 2001.
        assert_eq!(
            manifest.files[0].sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(manifest.files[0].size, 3);
        assert!(manifest.created > 0);

        let report = compare(&layout, &slug).unwrap();
        assert!(report.available, "{:?}", report.reason);
        assert!(report.clean());
        assert!(!report.deviates());
        assert_eq!(report.release, "0000000001-000000000");
        assert_eq!(report.manifest_files, 3);
        assert_eq!(report.manifest_bytes, 3 + 6 + 14);
    }

    #[test]
    fn a_changed_added_and_missing_file_are_reported() {
        let (_dir, layout, slug, release) = sandbox();
        record(&layout, &slug, &release).unwrap();

        std::fs::write(release.join("index.html"), "<h1>neu</h1>").unwrap();
        std::fs::write(release.join("assets/logo.png"), [0x89, b'P']).unwrap();
        std::fs::remove_file(release.join("assets/app.css")).unwrap();

        let report = compare(&layout, &slug).unwrap();
        assert!(report.available);
        assert!(report.deviates());
        assert_eq!(report.modified, vec!["index.html"]);
        assert_eq!(report.added, vec!["assets/logo.png"]);
        assert_eq!(report.missing, vec!["assets/app.css"]);
        assert_eq!(
            (
                report.added_count,
                report.modified_count,
                report.missing_count
            ),
            (1, 1, 1)
        );

        // Accepting is the only way to make the report clean again.
        let accepted = accept(&layout, &slug).unwrap();
        assert!(accepted.clean(), "{accepted:?}");
        assert!(compare(&layout, &slug).unwrap().clean());
    }

    #[test]
    fn a_symlink_is_neither_manifested_nor_followed() {
        let (_dir, layout, slug, release) = sandbox();
        std::os::unix::fs::symlink("/etc/passwd", release.join("link")).unwrap();
        record(&layout, &slug, &release).unwrap();

        let manifest = load(&layout, &slug, "0000000001-000000000")
            .unwrap()
            .unwrap();
        assert!(
            !manifest.files.iter().any(|entry| entry.path == "link"),
            "{manifest:?}"
        );

        // A new link is not a deviation either: it is not a regular file, and
        // following it would hash a file outside the release.
        std::os::unix::fs::symlink("/etc/hosts", release.join("zweiter")).unwrap();
        let report = compare(&layout, &slug).unwrap();
        assert!(report.clean(), "{report:?}");
    }

    #[test]
    fn a_release_without_a_manifest_is_reported_as_such() {
        let (_dir, layout, slug, release) = sandbox();

        let report = compare(&layout, &slug).unwrap();
        assert!(!report.available);
        assert!(report
            .reason
            .as_ref()
            .unwrap_or(&String::new())
            .contains("kein Manifest"));
        assert!(!report.deviates(), "no manifest is not a deviation");

        // Accepting records the current state and leaves nothing to compare.
        let accepted = accept(&layout, &slug).unwrap();
        assert!(accepted.available && accepted.clean(), "{accepted:?}");
        assert!(load(&layout, &slug, "0000000001-000000000")
            .unwrap()
            .is_some());
        assert!(release.is_dir());
    }

    #[test]
    fn a_site_without_a_release_has_nothing_to_compare() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();
        let slug = Slug::parse("frisch").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let report = compare(&layout, &slug).unwrap();
        assert!(!report.available);
        assert!(report
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("kein aktives Release"));
        // Accepting cannot invent a release either; it answers with the same
        // "nothing to compare" instead of an error.
        assert!(!accept(&layout, &slug).unwrap().available);
    }

    #[test]
    fn the_report_is_cut_at_the_row_limit_but_the_counters_stay_complete() {
        let (_dir, layout, slug, release) = sandbox();
        record(&layout, &slug, &release).unwrap();

        for index in 0..MAX_REPORT_ROWS + 5 {
            std::fs::write(release.join(format!("neu-{index:04}")), "x").unwrap();
        }

        let report = compare(&layout, &slug).unwrap();
        assert!(report.truncated);
        assert_eq!(report.added_count, MAX_REPORT_ROWS + 5);
        assert_eq!(report.added.len(), MAX_REPORT_ROWS);
        // The first 200 are kept in path order.
        assert_eq!(report.added[0], "neu-0000");
        assert_eq!(report.added[MAX_REPORT_ROWS - 1], "neu-0199");
        assert!(!report.clean());
    }

    #[test]
    fn a_current_link_out_of_the_site_is_refused_by_the_jail() {
        let (_dir, layout, slug, _release) = sandbox();
        std::fs::remove_file(layout.current_link(&slug)).unwrap();
        std::os::unix::fs::symlink("/etc", layout.current_link(&slug)).unwrap();

        let err = compare(&layout, &slug).unwrap_err().to_string();
        assert!(err.contains("aus dem Site-Verzeichnis heraus"), "{err}");
    }
}
