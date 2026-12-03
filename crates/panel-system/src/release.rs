//! Release directories and the atomic `current` symlink.
//!
//! Deploys never write into the live directory: a new `releases/<ts>` folder is
//! populated and `current` is swapped with a single `rename`, which is atomic
//! on POSIX. A failed deploy therefore never breaks a running site.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use panel_core::{ensure_within, Slug};

use crate::error::{Result, SystemError};
use crate::layout::Layout;

/// Placeholder page for sites that have not been deployed yet.
const PLACEHOLDER_HTML: &str = "<!doctype html>\n<html lang=\"de\">\n<head>\n<meta charset=\"utf-8\">\n<title>Website bereit</title>\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n</head>\n<body style=\"font-family:system-ui;margin:3rem auto;max-width:40rem;line-height:1.5\">\n<h1>Diese Website ist bereit.</h1>\n<p>Lade Dateien hoch oder verbinde ein Git-Repository, um Inhalte zu ver&ouml;ffentlichen.</p>\n</body>\n</html>\n";

pub struct ReleaseManager {
    layout: Layout,
}

/// Outcome of [`ReleaseManager::remove`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Removal {
    /// The directory was deleted.
    Removed(PathBuf),
    /// No release with that name exists; nothing changed.
    Unknown,
    /// The release is the one `current` points at, so it was kept.
    Active(PathBuf),
}

impl ReleaseManager {
    pub fn new(layout: Layout) -> Self {
        Self { layout }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn current(&self, slug: &Slug) -> PathBuf {
        self.layout.current_link(slug)
    }

    /// Create a fresh release directory.
    pub fn prepare(&self, slug: &Slug) -> Result<PathBuf> {
        let releases = self.layout.releases(slug);
        std::fs::create_dir_all(&releases).map_err(|e| SystemError::io(&releases, e))?;

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| SystemError::Other(format!("system clock is broken: {e}")))?;

        let mut candidate = releases.join(format!(
            "{:010}-{:09}",
            stamp.as_secs(),
            stamp.subsec_nanos()
        ));

        while candidate.exists() {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|s| s.subsec_nanos())
                .unwrap_or_default();
            candidate = releases.join(format!("{:010}-{:09}", stamp.as_secs(), nanos));
        }

        std::fs::create_dir_all(&candidate).map_err(|e| SystemError::io(&candidate, e))?;
        Ok(candidate)
    }

    /// Atomically point `current` at `release`.
    pub fn publish(&self, slug: &Slug, release: &Path) -> Result<()> {
        let site_root = self.layout.site_root(slug);
        let release = ensure_within(&site_root, release)?;

        if !release.is_dir() {
            return Err(SystemError::Other(format!(
                "release `{}` does not exist",
                release.display()
            )));
        }

        let current = self.layout.current_link(slug);
        let tmp_link = site_root.join(format!(".current.tmp-{}", std::process::id()));

        let _ = std::fs::remove_file(&tmp_link);
        std::os::unix::fs::symlink(&release, &tmp_link)
            .map_err(|e| SystemError::io(&tmp_link, e))?;

        std::fs::rename(&tmp_link, &current).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_link);
            SystemError::io(&current, e)
        })?;

        Ok(())
    }

    /// Resolve `current` to the release directory it points at.
    pub fn active_release(&self, slug: &Slug) -> Option<PathBuf> {
        std::fs::read_link(self.layout.current_link(slug)).ok()
    }

    /// Look up a single release by its directory name.
    ///
    /// The name is matched against the releases that actually exist instead of
    /// being joined onto a path, so `..`, `/` or an absolute path can never
    /// address anything outside `releases/`.
    pub fn find(&self, slug: &Slug, name: &str) -> Result<Option<PathBuf>> {
        let wanted = std::ffi::OsStr::new(name);
        Ok(self
            .list(slug)?
            .into_iter()
            .find(|path| path.file_name() == Some(wanted)))
    }

    /// Point `current` at an existing release again (rollback).
    ///
    /// Returns `Ok(None)` when no release with that name exists; nothing is
    /// touched in that case. `publish` re-checks that the target stays inside
    /// the site root.
    pub fn activate(&self, slug: &Slug, name: &str) -> Result<Option<PathBuf>> {
        let Some(release) = self.find(slug, name)? else {
            return Ok(None);
        };
        self.publish(slug, &release)?;
        Ok(Some(release))
    }

    /// Delete one release directory that `current` does not point at.
    ///
    /// Deleting the active release would leave the docroot dangling, so it is
    /// refused. The name is resolved through [`ReleaseManager::find`], which
    /// keeps traversal out of the filesystem.
    pub fn remove(&self, slug: &Slug, name: &str) -> Result<Removal> {
        let Some(release) = self.find(slug, name)? else {
            return Ok(Removal::Unknown);
        };
        if self.active_release(slug).as_ref() == Some(&release) {
            return Ok(Removal::Active(release));
        }

        match std::fs::remove_dir_all(&release) {
            Ok(()) => {
                self.forget_manifest(slug, &release);
                Ok(Removal::Removed(release))
            }
            Err(err) => Err(SystemError::io(release, err)),
        }
    }

    /// Drop the integrity manifest of a release that no longer exists.
    ///
    /// Best effort: the manifest lives next to `releases/`, so without this a
    /// removed release would leave a map of a directory nobody can look at.
    fn forget_manifest(&self, slug: &Slug, release: &Path) {
        let Some(name) = release.file_name() else {
            return;
        };
        let path = self
            .layout
            .manifests(slug)
            .join(format!("{}.json", name.to_string_lossy()));

        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "cannot remove a manifest")
            }
        }
    }

    /// All releases, oldest first.
    pub fn list(&self, slug: &Slug) -> Result<Vec<PathBuf>> {
        let releases = self.layout.releases(slug);
        let entries = match std::fs::read_dir(&releases) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(SystemError::io(&releases, err)),
        };

        let mut paths: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.path())
            .collect();

        paths.sort();
        Ok(paths)
    }

    /// Write a first release with a placeholder page when none exists.
    pub fn ensure_placeholder(&self, slug: &Slug) -> Result<PathBuf> {
        if let Some(active) = self.active_release(slug) {
            if active.is_dir() {
                return Ok(active);
            }
        }

        let release = self.prepare(slug)?;
        let index = release.join("index.html");
        std::fs::write(&index, PLACEHOLDER_HTML).map_err(|e| SystemError::io(&index, e))?;
        self.publish(slug, &release)?;
        Ok(release)
    }

    /// Keep the `keep` newest releases; the active one is never deleted.
    pub fn prune(&self, slug: &Slug, keep: usize) -> Result<Vec<PathBuf>> {
        let active = self.active_release(slug);
        let releases = self.list(slug)?;
        let mut removed = Vec::new();

        if releases.len() <= keep {
            return Ok(removed);
        }

        let excess = releases.len() - keep;
        for release in releases.iter().take(excess) {
            if Some(release) == active.as_ref() {
                continue;
            }
            match std::fs::remove_dir_all(release) {
                Ok(()) => {
                    self.forget_manifest(slug, release);
                    removed.push(release.clone());
                }
                Err(err) => return Err(SystemError::io(release, err)),
            }
        }

        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, ReleaseManager, Slug) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(
            dir.path().to_path_buf(),
            crate::config::ProfileKind::LocalNginx,
        );
        layout.ensure_dirs().unwrap();
        (
            dir,
            ReleaseManager::new(layout),
            Slug::parse("demo").unwrap(),
        )
    }

    #[test]
    fn prepare_creates_unique_directories() {
        let (_dir, manager, slug) = setup();
        let first = manager.prepare(&slug).unwrap();
        let second = manager.prepare(&slug).unwrap();

        assert!(first.is_dir());
        assert!(second.is_dir());
        assert_ne!(first, second);
        assert_eq!(manager.list(&slug).unwrap().len(), 2);
    }

    #[test]
    fn publish_swaps_current_atomically() {
        let (_dir, manager, slug) = setup();
        let first = manager.prepare(&slug).unwrap();
        std::fs::write(first.join("index.html"), "one").unwrap();
        manager.publish(&slug, &first).unwrap();
        assert_eq!(manager.active_release(&slug).unwrap(), first);

        let second = manager.prepare(&slug).unwrap();
        std::fs::write(second.join("index.html"), "two").unwrap();
        manager.publish(&slug, &second).unwrap();

        assert_eq!(manager.active_release(&slug).unwrap(), second);
        let served = std::fs::read_to_string(manager.current(&slug).join("index.html")).unwrap();
        assert_eq!(served, "two");

        let leftovers: Vec<_> = std::fs::read_dir(manager.layout().site_root(&slug))
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".current.tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn activate_switches_back_to_an_older_release() {
        let (_dir, manager, slug) = setup();
        let first = manager.prepare(&slug).unwrap();
        std::fs::write(first.join("index.html"), "one").unwrap();
        manager.publish(&slug, &first).unwrap();

        let second = manager.prepare(&slug).unwrap();
        std::fs::write(second.join("index.html"), "two").unwrap();
        manager.publish(&slug, &second).unwrap();

        let name = first.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(
            manager.find(&slug, &name).unwrap().as_deref(),
            Some(&*first)
        );
        assert_eq!(manager.activate(&slug, &name).unwrap(), Some(first.clone()));

        assert_eq!(manager.active_release(&slug).unwrap(), first);
        let served = std::fs::read_to_string(manager.current(&slug).join("index.html")).unwrap();
        assert_eq!(served, "one");
        // Both releases still exist: a rollback never deletes anything.
        assert_eq!(manager.list(&slug).unwrap().len(), 2);
    }

    #[test]
    fn activate_ignores_names_outside_the_release_directory() {
        let (_dir, manager, slug) = setup();
        let release = manager.prepare(&slug).unwrap();
        manager.publish(&slug, &release).unwrap();

        for name in ["", "..", "../etc", "/etc/passwd", "gibt-es-nicht", "."] {
            assert_eq!(manager.find(&slug, name).unwrap(), None, "name {name:?}");
            assert_eq!(
                manager.activate(&slug, name).unwrap(),
                None,
                "name {name:?}"
            );
        }
        // `current` still points at the untouched release.
        assert_eq!(manager.active_release(&slug).unwrap(), release);
    }

    #[test]
    fn remove_deletes_a_release_that_is_not_active() {
        let (_dir, manager, slug) = setup();
        let first = manager.prepare(&slug).unwrap();
        std::fs::write(first.join("index.html"), "one").unwrap();
        manager.publish(&slug, &first).unwrap();

        let second = manager.prepare(&slug).unwrap();
        std::fs::write(second.join("index.html"), "two").unwrap();
        manager.publish(&slug, &second).unwrap();

        let name = first.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(
            manager.remove(&slug, &name).unwrap(),
            Removal::Removed(first.clone())
        );
        assert!(!first.exists());

        // The site still serves the active release.
        assert_eq!(manager.list(&slug).unwrap(), vec![second.clone()]);
        assert_eq!(manager.active_release(&slug).unwrap(), second);
        assert_eq!(
            std::fs::read_to_string(manager.current(&slug).join("index.html")).unwrap(),
            "two"
        );
    }

    #[test]
    fn remove_keeps_the_active_release_and_ignores_unknown_names() {
        let (_dir, manager, slug) = setup();
        let release = manager.prepare(&slug).unwrap();
        manager.publish(&slug, &release).unwrap();

        let name = release.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(
            manager.remove(&slug, &name).unwrap(),
            Removal::Active(release.clone())
        );
        assert!(release.is_dir(), "the active release must survive");

        for name in ["", "..", "../etc", "/etc/passwd", "gibt-es-nicht", "."] {
            assert_eq!(
                manager.remove(&slug, name).unwrap(),
                Removal::Unknown,
                "name {name:?}"
            );
        }
        assert_eq!(manager.list(&slug).unwrap().len(), 1);
        assert_eq!(manager.active_release(&slug).unwrap(), release);
    }

    #[test]
    fn publish_rejects_releases_outside_the_site_root() {
        let (_dir, manager, slug) = setup();
        let outside = manager.layout().root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        assert!(manager.publish(&slug, &outside).is_err());
    }

    #[test]
    fn placeholder_is_created_once() {
        let (_dir, manager, slug) = setup();
        let release = manager.ensure_placeholder(&slug).unwrap();
        assert!(release.join("index.html").is_file());

        let again = manager.ensure_placeholder(&slug).unwrap();
        assert_eq!(release, again);
        assert_eq!(manager.list(&slug).unwrap().len(), 1);
    }

    #[test]
    fn prune_keeps_newest_and_never_the_active_release() {
        let (_dir, manager, slug) = setup();
        let mut releases = Vec::new();
        for index in 0..5 {
            let release = manager.prepare(&slug).unwrap();
            std::fs::write(release.join("index.html"), format!("v{index}")).unwrap();
            manager.publish(&slug, &release).unwrap();
            releases.push(release);
        }
        let active = manager.active_release(&slug).unwrap();

        let removed = manager.prune(&slug, 2).unwrap();
        assert_eq!(removed.len(), 3);
        assert!(!removed.contains(&active));
        assert!(active.is_dir());

        let remaining = manager.list(&slug).unwrap();
        assert_eq!(remaining.len(), 2);
        assert!(remaining.contains(&active));
    }

    /// A manifest belongs to one release: when the release goes, its map goes
    /// with it, both on an explicit removal and on a prune.
    #[test]
    fn removing_a_release_removes_its_manifest() {
        let (_dir, manager, slug) = setup();
        let manifests = manager.layout().manifests(&slug);
        std::fs::create_dir_all(&manifests).unwrap();

        let mut paths = Vec::new();
        for index in 0..4 {
            let release = manager.prepare(&slug).unwrap();
            std::fs::write(release.join("index.html"), format!("v{index}")).unwrap();
            manager.publish(&slug, &release).unwrap();
            let name = release.file_name().unwrap().to_string_lossy().into_owned();
            std::fs::write(manifests.join(format!("{name}.json")), "{}").unwrap();
            paths.push((name, release));
        }

        // The active one is refused, and its manifest has to stay as well.
        let active_name = paths[3].0.clone();
        assert!(matches!(
            manager.remove(&slug, &active_name).unwrap(),
            Removal::Active(_)
        ));
        assert!(manifests.join(format!("{active_name}.json")).exists());

        // An explicit removal takes the manifest of that release only.
        assert!(matches!(
            manager.remove(&slug, &paths[1].0).unwrap(),
            Removal::Removed(_)
        ));
        assert!(!manifests.join(format!("{}.json", paths[1].0)).exists());
        assert!(manifests.join(format!("{}.json", paths[0].0)).exists());

        // A prune takes the manifests of everything it deletes.
        let removed = manager.prune(&slug, 1).unwrap();
        assert!(!removed.is_empty());
        let left: Vec<String> = std::fs::read_dir(&manifests)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, vec![format!("{active_name}.json")]);
    }
}
