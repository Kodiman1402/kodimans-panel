//! Restoring one site from a `www-YYYY-MM-DD[_HHMMSS].tgz` backup.
//!
//! `panel-backup` archives `/var/www` with `tar -C /var/www -czf … .`, so an
//! entry looks like `./<slug>/releases/<release>/index.html` and
//! `./<slug>/current` is a symlink to `releases/<release>`. Restoring means:
//!
//! 1. read the archive twice — once to find the release `current` pointed at
//!    (falling back to the newest one), once to extract exactly that release
//!    into a staging directory,
//! 2. hand the staging directory to [`crate::Deployer::deploy_tree`], which
//!    copies it into a *new* release and swaps the `current` symlink.
//!
//! The site is therefore never written in place: a restore that fails halfway
//! leaves the live release untouched, and the previous release stays available
//! for a rollback.
//!
//! Hardening rules: only relative paths below `<slug>/releases/<release>` are
//! accepted, never symlinks, hardlinks, devices or FIFOs, never the archived
//! `current` symlink (the live one belongs to the release manager), with a hard
//! cap on entry count and uncompressed bytes. Permissions come from the panel
//! (0644/0755), not from the archive — a backup cannot smuggle a setuid bit or
//! a world-writable file into a release.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use panel_core::Slug;
use tar::Archive;

use crate::error::{Result, SystemError};

/// Largest accepted number of entries in one archive.
pub const MAX_ENTRIES: usize = 200_000;

/// Largest accepted number of bytes after decompression.
pub const MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// What [`extract_site`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// Release directory the data came from, e.g. `0000000001-000000000`.
    pub source_release: String,
    /// Regular files written into the staging directory.
    pub files: usize,
    /// Bytes written into the staging directory.
    pub bytes: u64,
    /// Entries that were skipped on purpose (symlinks, hardlinks, …).
    pub skipped: usize,
}

/// Extract the active release of `slug` from `archive` into `dest`.
///
/// `dest` must be an existing, empty directory; the caller owns and removes it.
pub fn extract_site(archive: &Path, slug: &Slug, dest: &Path) -> Result<RestoreReport> {
    if !dest.is_dir() {
        return Err(SystemError::Other(format!(
            "`{}` is not a directory",
            dest.display()
        )));
    }

    let index = index_archive(archive, slug)?;
    let source_release = index.choose(slug)?;

    let (files, bytes, skipped) = extract_release(archive, slug, &source_release, dest)?;
    if files == 0 {
        return Err(SystemError::Other(format!(
            "release `{source_release}` in `{}` contains no regular files",
            archive.display()
        )));
    }

    Ok(RestoreReport {
        source_release,
        files,
        bytes,
        skipped,
    })
}

/// Release names inside the archive, plus what `current` pointed at.
#[derive(Debug, Default, PartialEq, Eq)]
struct ArchiveIndex {
    releases: BTreeSet<String>,
    current: Option<String>,
}

impl ArchiveIndex {
    /// The release to restore: the archived `current` when it exists, else the
    /// newest one by name (release names are `<seconds>-<nanos>`, so
    /// lexicographic order is chronological).
    fn choose(&self, slug: &Slug) -> Result<String> {
        if let Some(current) = &self.current {
            if self.releases.contains(current) {
                return Ok(current.clone());
            }
        }

        self.releases.iter().next_back().cloned().ok_or_else(|| {
            SystemError::Other(format!(
                "the archive contains no release for site `{slug}`; expected \
                 `<slug>/releases/<release>/…`"
            ))
        })
    }
}

fn open(archive: &Path) -> Result<Archive<GzDecoder<BufReader<File>>>> {
    let file = File::open(archive).map_err(|e| SystemError::io(archive, e))?;
    Ok(Archive::new(GzDecoder::new(BufReader::new(file))))
}

fn index_archive(archive: &Path, slug: &Slug) -> Result<ArchiveIndex> {
    let mut index = ArchiveIndex::default();
    let mut entries = 0usize;

    for entry in open(archive)?.entries().map_err(|e| gzip(archive, e))? {
        let entry = entry.map_err(|e| gzip(archive, e))?;
        entries += 1;
        if entries > MAX_ENTRIES {
            return Err(SystemError::Other(format!(
                "`{}` has more than {MAX_ENTRIES} entries",
                archive.display()
            )));
        }

        let path = entry.path().map_err(|e| gzip(archive, e))?;
        let Some(parts) = site_parts(&path, slug) else {
            continue;
        };

        if parts.len() >= 3 && parts[0] == "releases" {
            if let Some(release) = safe_component(&parts[1]) {
                index.releases.insert(release);
            }
        } else if parts.len() == 1 && parts[0] == "current" {
            index.current = entry
                .link_name()
                .ok()
                .flatten()
                .and_then(|target| target.file_name().map(|name| name.to_owned()))
                .and_then(|name| name.to_str().and_then(safe_component));
        }
    }

    Ok(index)
}

fn extract_release(
    archive: &Path,
    slug: &Slug,
    release: &str,
    dest: &Path,
) -> Result<(usize, u64, usize)> {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut skipped = 0usize;
    let mut entries = 0usize;

    let mut reader = open(archive)?;
    reader.set_preserve_permissions(false);
    reader.set_preserve_mtime(false);
    reader.set_unpack_xattrs(false);

    for entry in reader.entries().map_err(|e| gzip(archive, e))? {
        let mut entry = entry.map_err(|e| gzip(archive, e))?;
        entries += 1;
        if entries > MAX_ENTRIES {
            return Err(SystemError::Other(format!(
                "`{}` has more than {MAX_ENTRIES} entries",
                archive.display()
            )));
        }

        let path = entry.path().map_err(|e| gzip(archive, e))?;
        let Some(parts) = site_parts(&path, slug) else {
            continue;
        };
        if parts.len() < 2 || parts[0] != "releases" || parts[1] != release {
            continue;
        }
        let rest = &parts[2..];

        let kind = entry.header().entry_type();
        if kind.is_dir() {
            if rest.is_empty() {
                continue;
            }
            create_dir(&join_normal(dest, rest))?;
            continue;
        }

        if !kind.is_file() || rest.is_empty() {
            // Symlinks, hardlinks, devices and FIFOs are never materialised.
            skipped += 1;
            continue;
        }

        let target = join_normal(dest, rest);
        if let Some(parent) = target.parent() {
            create_dir(parent)?;
        }

        if bytes >= MAX_BYTES {
            return Err(limit_error(archive));
        }
        let remaining = MAX_BYTES - bytes;

        let mut out = File::create(&target).map_err(|e| SystemError::io(&target, e))?;
        let written = io::copy(&mut entry.by_ref().take(remaining + 1), &mut out)
            .map_err(|e| gzip(archive, e))?;
        if written > remaining {
            return Err(limit_error(archive));
        }
        bytes += written;
        files += 1;

        set_permissions(&target, 0o644)?;
    }

    Ok((files, bytes, skipped))
}

/// Components of `path` below the site directory, or `None` when the entry does
/// not belong to `slug` or tries to leave it.
fn site_parts(path: &Path, slug: &Slug) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_str()?.to_string()),
            // Absolute paths and `..` are never part of a site backup.
            Component::RootDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
    }

    if parts.first().map(String::as_str) != Some(slug.as_str()) {
        return None;
    }
    parts.remove(0);
    Some(parts)
}

/// A single path component from an archive, or `None` when it is not one.
fn safe_component(raw: &str) -> Option<String> {
    let ok = !raw.is_empty()
        && raw != "."
        && raw != ".."
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    ok.then(|| raw.to_string())
}

fn join_normal(dest: &Path, parts: &[String]) -> PathBuf {
    let mut path = dest.to_path_buf();
    for part in parts {
        path.push(part);
    }
    path
}

fn create_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|e| SystemError::io(path, e))?;
    set_permissions(path, 0o755)
}

fn set_permissions(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| SystemError::io(path, e))
}

fn limit_error(archive: &Path) -> SystemError {
    SystemError::Other(format!(
        "`{}` expands to more than {MAX_BYTES} bytes",
        archive.display()
    ))
}

fn gzip(path: &Path, err: io::Error) -> SystemError {
    SystemError::Other(format!(
        "`{}` is not a readable gzip/tar archive: {err}",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use tar::{Builder, EntryType, Header};

    fn slug() -> Slug {
        Slug::parse("demo").unwrap()
    }

    /// One entry of the synthetic backup.
    enum Item<'a> {
        File(&'a str, &'a [u8]),
        Dir(&'a str),
        Symlink(&'a str, &'a str),
    }

    fn build(dir: &Path, items: &[Item<'_>]) -> PathBuf {
        let path = dir.join("www-2026-11-29.tgz");
        let file = File::create(&path).unwrap();
        let encoder = GzEncoder::new(file, Compression::fast());
        let mut builder = Builder::new(encoder);

        for item in items {
            let mut header = Header::new_gnu();
            match item {
                Item::File(name, data) => {
                    header.set_entry_type(EntryType::Regular);
                    header.set_size(data.len() as u64);
                    header.set_mode(0o644);
                    builder.append_data(&mut header, name, *data).unwrap();
                }
                Item::Dir(name) => {
                    header.set_entry_type(EntryType::Directory);
                    header.set_size(0);
                    header.set_mode(0o755);
                    builder.append_data(&mut header, name, io::empty()).unwrap();
                }
                Item::Symlink(name, target) => {
                    header.set_entry_type(EntryType::Symlink);
                    header.set_size(0);
                    header.set_mode(0o777);
                    header.set_link_name(target).unwrap();
                    builder.append_data(&mut header, name, io::empty()).unwrap();
                }
            }
        }

        builder.into_inner().unwrap().finish().unwrap();
        path
    }

    fn backup(dir: &Path) -> PathBuf {
        build(
            dir,
            &[
                Item::Dir("./demo/"),
                Item::Dir("./demo/releases/"),
                Item::Dir("./demo/releases/0000000001-000000000/"),
                Item::File(
                    "./demo/releases/0000000001-000000000/index.html",
                    b"<h1>alt</h1>",
                ),
                Item::File(
                    "./demo/releases/0000000001-000000000/css/app.css",
                    b"body{}",
                ),
                Item::Dir("./demo/releases/0000000002-000000000/"),
                Item::File(
                    "./demo/releases/0000000002-000000000/index.html",
                    b"<h1>neu</h1>",
                ),
                Item::Symlink("./demo/current", "releases/0000000001-000000000"),
                // Another site in the same archive must never be touched.
                Item::File("./other/releases/0000000009-000000000/secret.txt", b"x"),
            ],
        )
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn restores_the_release_current_pointed_at() {
        let dir = tempfile::tempdir().unwrap();
        let archive = backup(dir.path());
        let dest = dir.path().join("staging");
        std::fs::create_dir(&dest).unwrap();

        let report = extract_site(&archive, &slug(), &dest).unwrap();

        assert_eq!(report.source_release, "0000000001-000000000");
        assert_eq!(report.files, 2);
        assert_eq!(report.bytes, 12 + 6);
        assert_eq!(read(&dest.join("index.html")), "<h1>alt</h1>");
        assert_eq!(read(&dest.join("css/app.css")), "body{}");
        // The newer release and the foreign site stay out of the staging area.
        assert!(!dest.join("secret.txt").exists());
        assert!(!dest.join("current").exists());
    }

    #[test]
    fn without_a_current_symlink_the_newest_release_wins() {
        let dir = tempfile::tempdir().unwrap();
        let archive = build(
            dir.path(),
            &[
                Item::File("./demo/releases/0000000001-000000000/a.txt", b"alt"),
                Item::File("./demo/releases/0000000002-000000000/a.txt", b"neu"),
            ],
        );
        let dest = dir.path().join("staging");
        std::fs::create_dir(&dest).unwrap();

        let report = extract_site(&archive, &slug(), &dest).unwrap();
        assert_eq!(report.source_release, "0000000002-000000000");
        assert_eq!(read(&dest.join("a.txt")), "neu");
    }

    #[test]
    fn symlinks_inside_the_release_are_skipped_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let archive = build(
            dir.path(),
            &[
                Item::File("./demo/releases/1/index.html", b"ok"),
                Item::Symlink("./demo/releases/1/passwd", "/etc/passwd"),
            ],
        );
        let dest = dir.path().join("staging");
        std::fs::create_dir(&dest).unwrap();

        let report = extract_site(&archive, &slug(), &dest).unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.skipped, 1);
        assert!(!dest.join("passwd").exists());
    }

    #[test]
    fn an_archive_without_the_site_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let archive = build(dir.path(), &[Item::File("./other/releases/1/a.txt", b"x")]);
        let dest = dir.path().join("staging");
        std::fs::create_dir(&dest).unwrap();

        let err = extract_site(&archive, &slug(), &dest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no release for site `demo`"), "{err}");
    }

    #[test]
    fn a_missing_staging_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let archive = backup(dir.path());

        assert!(extract_site(&archive, &slug(), &dir.path().join("nope")).is_err());
    }

    #[test]
    fn paths_that_leave_the_site_are_rejected() {
        assert_eq!(
            site_parts(Path::new("./demo/index.html"), &slug()),
            Some(vec!["index.html".to_string()])
        );
        assert_eq!(site_parts(Path::new("/demo/index.html"), &slug()), None);
        assert_eq!(
            site_parts(Path::new("demo/../../etc/passwd"), &slug()),
            None
        );
        assert_eq!(site_parts(Path::new("other/releases/1/a"), &slug()), None);
        assert_eq!(site_parts(Path::new("demo"), &slug()), Some(Vec::new()));
    }

    #[test]
    fn release_components_must_stay_single_path_segments() {
        assert_eq!(
            safe_component("0000000001-000000000").as_deref(),
            Some("0000000001-000000000")
        );
        for bad in ["", ".", "..", "a/b", "a\\b", "../x"] {
            assert_eq!(safe_component(bad), None, "component {bad:?}");
        }
    }
}
