//! Recursive ownership repair for site trees.
//!
//! Every deploy path ends with files that belong to `root`: an uploaded ZIP is
//! unpacked by the daemon, a git clone runs as the daemon, and a restored
//! tarball carries whatever uid the backup had. PHP-FPM runs as the site user
//! (`web_user`, normally `www-data`) and cannot write into a root-owned
//! `wp-content/`, so the first upload in WordPress fails with "permission
//! denied" and nothing in the panel explains why.
//!
//! [`chown_tree`] fixes that in one pass. It never follows symlinks — neither
//! for re-owning nor for walking — because a link inside a release may point at
//! `/etc/shadow`, and root must not hand that file to the web server.

use std::path::Path;

use crate::error::{Result, SystemError};
use crate::users::{chown_owner, resolve_gid, resolve_uid};

/// How many failures a report keeps; the rest is counted by [`ChownReport`].
const MAX_FAILURES: usize = 5;

/// The account a site's files belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Name as it appears in `panel.toml` (`web_user`); for the message.
    pub user: String,
    pub uid: u32,
    pub gid: u32,
}

impl Owner {
    /// Resolve `user` against `/etc/passwd` and `/etc/group`.
    pub fn resolve(user: &str) -> Result<Self> {
        Ok(Self {
            user: user.to_string(),
            uid: resolve_uid(user)?,
            // Debian's `www-data` owns a group of the same name; a host that
            // names them differently still works because the group is looked
            // up by the same string.
            gid: resolve_gid(user)?,
        })
    }
}

/// What one [`chown_tree`] pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChownReport {
    /// Entries visited (files, directories and symlinks).
    pub entries: u64,
    /// Paths that could not be changed, with the reason; at most five.
    pub failures: Vec<String>,
}

impl ChownReport {
    pub fn is_clean(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Give `root` and everything below it to `owner`.
///
/// Symlinks are re-owned with `lchown` and never followed; directories are
/// entered only when `file_type()` says they are real directories, which also
/// stops a symlink loop. A failure on one entry does not abort the pass — a
/// single unreadable file must not keep the rest of the release root-owned.
pub fn chown_tree(root: &Path, owner: &Owner) -> Result<ChownReport> {
    // `symlink_metadata` so that a `current` link is not mistaken for the
    // release it points at.
    let meta = std::fs::symlink_metadata(root).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SystemError::Invalid(format!("`{}` gibt es nicht.", root.display()))
        } else {
            SystemError::io(root, err)
        }
    })?;
    if !meta.is_dir() {
        return Err(SystemError::Invalid(format!(
            "`{}` ist kein Verzeichnis.",
            root.display()
        )));
    }

    let mut report = ChownReport::default();
    visit(root, owner, &mut report);
    Ok(report)
}

fn visit(path: &Path, owner: &Owner, report: &mut ChownReport) {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            record(report, path, &err);
            return;
        }
    };
    report.entries += 1;

    // A symlink is re-owned itself, never its target.
    let outcome = if meta.file_type().is_symlink() {
        chown_symlink(path, owner)
    } else {
        chown_owner(path, owner.uid, Some(owner.gid))
    };
    if let Err(err) = outcome {
        record(report, path, &err);
    }

    if meta.file_type().is_dir() {
        let entries = match std::fs::read_dir(path) {
            Ok(entries) => entries,
            Err(err) => {
                record(report, path, &err);
                return;
            }
        };
        for entry in entries {
            match entry {
                Ok(entry) => visit(&entry.path(), owner, report),
                Err(err) => record(report, path, &err),
            }
        }
    }
}

fn record(report: &mut ChownReport, path: &Path, err: &std::io::Error) {
    if report.failures.len() < MAX_FAILURES {
        report.failures.push(format!("{}: {err}", path.display()));
    }
}

/// `lchown`, so the link itself changes and its target does not.
fn chown_symlink(path: &Path, owner: &Owner) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    // SAFETY: `c_path` is a valid NUL-terminated path and the owner values are
    // plain integers; `lchown` does not retain the pointer.
    let rc = unsafe { libc::lchown(c_path.as_ptr(), owner.uid, owner.gid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    use super::*;

    /// The test process' own account: `chown` to the current owner is the only
    /// ownership change an unprivileged test may perform.
    fn myself() -> Owner {
        // SAFETY: `geteuid`/`getegid` have no preconditions and no side effects.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Owner {
            user: "self".into(),
            uid,
            gid,
        }
    }

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        std::fs::write(dir.path().join("sub/b.txt"), b"b").unwrap();
        std::fs::set_permissions(
            dir.path().join("a.txt"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        dir
    }

    #[test]
    fn visits_every_entry_without_following_links() {
        let dir = tree();
        // A link back to the root: following it would recurse forever.
        symlink(dir.path(), dir.path().join("loop")).unwrap();

        let report = chown_tree(dir.path(), &myself()).expect("chown");

        assert!(report.is_clean(), "{:?}", report.failures);
        assert_eq!(report.entries, 5, "root, a.txt, sub, sub/b.txt, loop");
        let owner = myself();
        for path in [
            dir.path().to_path_buf(),
            dir.path().join("a.txt"),
            dir.path().join("sub"),
            dir.path().join("sub/b.txt"),
        ] {
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.uid(), owner.uid, "{}", path.display());
            assert_eq!(meta.gid(), owner.gid, "{}", path.display());
        }
        // The mode is not part of ownership: a 0640 file stays 0640.
        let mode = std::fs::metadata(dir.path().join("a.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640);
    }

    #[test]
    fn refuses_a_missing_path_and_a_file() {
        let dir = tree();
        let err = chown_tree(&dir.path().join("missing"), &myself()).expect_err("missing");
        assert!(err.to_string().contains("gibt es nicht"), "{err}");

        let err = chown_tree(&dir.path().join("a.txt"), &myself()).expect_err("file");
        assert!(err.to_string().contains("kein Verzeichnis"), "{err}");
    }

    #[test]
    fn resolves_a_numeric_account_and_names_a_typo() {
        // A numeric uid works without `/etc/passwd` — containers, and macOS
        // where the interactive accounts live in Directory Services.
        let root = Owner::resolve("0").expect("numeric uid");
        assert_eq!(root.user, "0");
        assert_eq!((root.uid, root.gid), (0, 0));

        let err = Owner::resolve("gibt-es-nicht-xyz").expect_err("unknown user");
        assert!(err.to_string().contains("gibt-es-nicht-xyz"), "{err}");
    }
}
