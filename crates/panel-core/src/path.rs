use std::path::{Component, Path, PathBuf};

use crate::error::ValidationError;

/// Lexically normalise a path **without touching the filesystem**.
///
/// This is deliberately not `fs::canonicalize`: the target usually does not
/// exist yet, and a symlink that appears between check and use would not be
/// caught by canonicalisation either way. Prefer this function only for paths
/// built from already validated components (slug + fixed layout).
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();

    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                // a/.. -> a
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                // "/" is the floor, "/.." stays "/"
                Some(Component::RootDir) => {}
                // ".." on top of ".." is kept, otherwise "../../x" would
                // silently turn into "x"
                _ => out.push(".."),
            },
            other => out.push(other.as_os_str()),
        }
    }

    out
}

/// Ensure `candidate` stays inside `root` after lexical normalisation.
///
/// Used as the last line of defense for every path that is derived from user
/// input (upload, unzip, delete, download).
pub fn ensure_within(root: &Path, candidate: &Path) -> Result<PathBuf, ValidationError> {
    let root_norm = normalize(root);
    let candidate_norm = normalize(candidate);

    if !candidate_norm.starts_with(&root_norm) {
        return Err(ValidationError::PathTraversal(
            candidate.display().to_string(),
        ));
    }

    Ok(candidate_norm)
}

/// Turn a zip entry name into a safe relative path.
///
/// Rejects absolute paths, drive prefixes, `..` segments, NUL bytes and empty
/// names ("zip slip"). Backslashes are treated as separators because archives
/// created on Windows contain them.
pub fn sanitize_zip_entry(name: &str) -> Result<PathBuf, ValidationError> {
    if name.is_empty() || name.contains('\0') {
        return Err(ValidationError::PathNotRelative(name.to_string()));
    }

    let unified = name.replace('\\', "/");
    let path = Path::new(&unified);

    if path.is_absolute() {
        return Err(ValidationError::PathNotRelative(name.to_string()));
    }

    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    return Err(ValidationError::PathNotRelative(name.to_string()));
                }
                out.push(seg);
            }
            _ => return Err(ValidationError::PathNotRelative(name.to_string())),
        }
    }

    if out.as_os_str().is_empty() {
        return Err(ValidationError::PathNotRelative(name.to_string()));
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_dot_and_parent_segments() {
        assert_eq!(normalize(Path::new("a/./b/../c")), PathBuf::from("a/c"));
        assert_eq!(
            normalize(Path::new("/srv/www/./demo")),
            PathBuf::from("/srv/www/demo")
        );
        assert_eq!(
            normalize(Path::new("../../etc/passwd")),
            PathBuf::from("../../etc/passwd")
        );
    }

    #[test]
    fn normalization_cannot_escape_root() {
        assert_eq!(normalize(Path::new("/../../etc")), PathBuf::from("/etc"));
    }

    #[test]
    fn accepts_paths_inside_root() {
        let root = Path::new("/srv/www/demo");
        assert_eq!(
            ensure_within(root, Path::new("/srv/www/demo/current/index.html")).unwrap(),
            PathBuf::from("/srv/www/demo/current/index.html")
        );
        assert!(ensure_within(root, Path::new("/srv/www/demo")).is_ok());
    }

    #[test]
    fn rejects_paths_outside_root() {
        let root = Path::new("/srv/www/demo");
        for candidate in [
            "/srv/www/demo/../other/secret",
            "/srv/www/demo-evil/index.html",
            "/etc/passwd",
            "/srv/www",
        ] {
            assert!(
                ensure_within(root, Path::new(candidate)).is_err(),
                "`{candidate}` must be rejected"
            );
        }
    }

    #[test]
    fn rejects_relative_traversal_against_relative_root() {
        let root = Path::new("sandbox/www/demo");
        assert!(ensure_within(root, Path::new("sandbox/www/demo/../../x")).is_err());
        assert!(ensure_within(root, Path::new("sandbox/www/demo/a/b.txt")).is_ok());
    }

    #[test]
    fn sanitizes_zip_entries() {
        assert_eq!(
            sanitize_zip_entry("sub/dir/file.txt").unwrap(),
            PathBuf::from("sub/dir/file.txt")
        );
        assert_eq!(
            sanitize_zip_entry("sub\\dir\\file.txt").unwrap(),
            PathBuf::from("sub/dir/file.txt")
        );
    }

    #[test]
    fn rejects_zip_slip_entries() {
        for bad in [
            "",
            "/etc/passwd",
            "../etc/passwd",
            "a/../../b",
            "./..",
            "..",
            "a\0b",
            "\\\\server\\share\\x",
        ] {
            assert!(
                sanitize_zip_entry(bad).is_err(),
                "zip entry `{bad}` must be rejected"
            );
        }
    }
}
