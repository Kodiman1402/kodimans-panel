//! Unix group helpers for the IPC socket and token.
//!
//! By default both are `0600` and therefore root-only. A packaged install runs
//! the UI as its own unprivileged user, so `paneld` shares the socket and the
//! token with a group instead: mode `0660`/`0640` plus `chown` to that group.
//!
//! The group is resolved by reading `/etc/group` (Linux and macOS both keep it
//! there) instead of linking `libc` just for `getgrnam`. A numeric gid in the
//! config is taken as is, which also works inside containers without
//! `/etc/group` entries.

use std::path::Path;

use crate::error::{Result, SystemError};

/// `/etc/group` of the running system.
const GROUP_FILE: &str = "/etc/group";

/// Resolve a group name (or a numeric gid) to a gid.
pub fn resolve_gid(name: &str) -> Result<u32> {
    resolve_gid_in(Path::new(GROUP_FILE), name)
}

fn resolve_gid_in(path: &Path, name: &str) -> Result<u32> {
    if let Ok(gid) = name.parse::<u32>() {
        return Ok(gid);
    }

    let body = std::fs::read_to_string(path).map_err(|e| SystemError::io(path, e))?;
    parse_group(&body, name).ok_or_else(|| {
        SystemError::Config(format!(
            "group `{name}` is not in {}; create it (groupadd -r {name}) \
             or use a numeric gid",
            path.display()
        ))
    })
}

/// Find `name` in `/etc/group` content (`name:x:gid:members` per line).
fn parse_group(body: &str, name: &str) -> Option<u32> {
    body.lines().find_map(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let mut fields = line.split(':');
        let group = fields.next()?;
        let _password = fields.next()?;
        let gid = fields.next()?;
        if group == name {
            gid.parse().ok()
        } else {
            None
        }
    })
}

/// Give `path` to `gid` without changing its owner.
pub fn chown_group(path: &Path, gid: u32) -> std::io::Result<()> {
    std::os::unix::fs::chown(path, None, Some(gid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_gid_needs_no_group_file() {
        let missing = Path::new("/nonexistent/group");
        assert_eq!(resolve_gid_in(missing, "4242").unwrap(), 4242);
    }

    #[test]
    fn group_file_is_parsed() {
        let body = "# comment\n\nroot:x:0:\nstaff:x:20:alice\nkodimans:x:998:panelweb\n";
        assert_eq!(parse_group(body, "kodimans"), Some(998));
        assert_eq!(parse_group(body, "staff"), Some(20));
        assert_eq!(parse_group(body, "root"), Some(0));
        assert_eq!(parse_group(body, "nginx"), None);
        // A name that only appears as a member is not a group.
        assert_eq!(parse_group(body, "alice"), None);
    }

    #[test]
    fn unknown_group_names_mention_groupadd() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group");
        std::fs::write(&path, "root:x:0:\n").unwrap();

        let err = resolve_gid_in(&path, "kodimans").unwrap_err();
        assert!(err.to_string().contains("groupadd"), "got: {err}");
    }

    #[test]
    fn chown_group_keeps_the_owner() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "x").unwrap();
        let before = std::fs::metadata(&path).unwrap();

        // Chown to the group the file already has: no privileges needed, but
        // the call path (chown with uid=None) is exercised.
        chown_group(&path, before.gid()).unwrap();

        let after = std::fs::metadata(&path).unwrap();
        assert_eq!(after.uid(), before.uid());
        assert_eq!(after.gid(), before.gid());
    }
}
