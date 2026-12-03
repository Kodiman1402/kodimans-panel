//! Reading the tail of a site's nginx log.
//!
//! The panel shows the last lines of `<logs>/<slug>.access.log` and
//! `<slug>.error.log`. Those files belong to root (nginx writes them), so the
//! unprivileged UI cannot read them; `paneld` reads a bounded window and sends
//! the lines over the socket.
//!
//! Two limits matter: a log grows without bound, so only the last
//! [`MAX_TAIL_BYTES`] are read instead of the whole file, and only a requested
//! number of lines leaves the daemon. Everything here is read-only.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::error::{Result, SystemError};

/// How much of the end of a log file is read at most (256 KiB).
///
/// Access logs can reach gigabytes between two rotations; reading such a file
/// into a request would swap the host for nothing. 256 KiB is far more than the
/// few hundred lines the UI shows.
pub const MAX_TAIL_BYTES: u64 = 256 * 1024;

/// The last lines of a log file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTail {
    /// The requested lines, oldest first. Empty when the file is missing or
    /// empty.
    pub lines: Vec<String>,
    /// Size of the whole file at the time it was read (0 when missing).
    pub bytes: u64,
    /// True when older lines were dropped: either the file is longer than the
    /// read window or it holds more lines than were asked for.
    pub truncated: bool,
    /// True when the file does not exist yet, e.g. a site that never received
    /// a request. That is a normal state, not an error.
    pub missing: bool,
}

/// Read up to `lines` lines from the end of `path`.
///
/// A missing file is reported as [`LogTail::missing`] instead of an error: nginx
/// creates a vhost log with the first request. Symlinks and directories are
/// refused — a log is a plain file, and following a link would let a
/// misconfiguration point the panel at an arbitrary file.
pub fn tail(path: &Path, lines: usize) -> Result<LogTail> {
    tail_window(path, lines, MAX_TAIL_BYTES)
}

/// Like [`tail`], with an explicit read window.
///
/// The statistics page counts a whole window instead of showing a few lines, so
/// it asks for more bytes than [`MAX_TAIL_BYTES`]. The line cap still applies.
pub fn tail_window(path: &Path, lines: usize, window: u64) -> Result<LogTail> {
    let requested = lines.max(1);
    let window = window.max(1);

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LogTail {
                lines: Vec::new(),
                bytes: 0,
                truncated: false,
                missing: true,
            })
        }
        Err(err) => return Err(SystemError::io(path, err)),
    };

    if meta.file_type().is_symlink() {
        return Err(SystemError::Other(format!(
            "{} is a symlink; logs are only read from regular files",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(SystemError::Other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }

    let bytes = meta.len();
    let start = bytes.saturating_sub(window);

    let mut file = File::open(path).map_err(|err| SystemError::io(path, err))?;
    file.seek(SeekFrom::Start(start))
        .map_err(|err| SystemError::io(path, err))?;
    let mut buf = Vec::new();
    file.take(window)
        .read_to_end(&mut buf)
        .map_err(|err| SystemError::io(path, err))?;

    // Lossy on purpose: a log that is written to while nginx rotates it can hold
    // a broken UTF-8 sequence at the window border, and refusing to show the
    // rest would be worse than a replacement character.
    let text = String::from_utf8_lossy(&buf);
    let mut parts: Vec<&str> = text.split('\n').collect();
    if start > 0 {
        // The window starts in the middle of a line; drop its remainder.
        parts.remove(0);
    }
    if parts.last().is_some_and(|line| line.is_empty()) {
        // A trailing newline does not start another line.
        parts.pop();
    }

    let mut truncated = start > 0;
    if parts.len() > requested {
        truncated = true;
    }
    let from = parts.len().saturating_sub(requested);

    Ok(LogTail {
        lines: parts[from..].iter().map(|line| line.to_string()).collect(),
        bytes,
        truncated,
        missing: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn write(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn returns_the_last_lines_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "demo.access.log", b"a\nb\nc\n");

        let tail = tail(&path, 2).unwrap();

        assert_eq!(tail.lines, ["b", "c"]);
        assert_eq!(tail.bytes, 6);
        assert!(tail.truncated, "a dropped line has to be visible");
        assert!(!tail.missing);
    }

    #[test]
    fn a_short_file_is_reported_completely() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "demo.access.log", b"a\nb\n");

        let tail = tail(&path, 10).unwrap();

        assert_eq!(tail.lines, ["a", "b"]);
        assert!(!tail.truncated);
    }

    #[test]
    fn a_missing_file_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nichts.error.log");

        let tail = tail(&path, 10).unwrap();

        assert!(tail.missing);
        assert!(tail.lines.is_empty());
        assert_eq!(tail.bytes, 0);
        assert!(!tail.truncated);
    }

    #[test]
    fn an_empty_file_has_no_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "demo.error.log", b"");

        let tail = tail(&path, 10).unwrap();

        assert!(tail.lines.is_empty());
        assert!(!tail.missing);
        assert!(!tail.truncated);
    }

    #[test]
    fn a_last_line_without_a_newline_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "demo.access.log", b"a\nletzte");

        let tail = tail(&path, 1).unwrap();

        assert_eq!(tail.lines, ["letzte"]);
    }

    #[test]
    fn a_file_larger_than_the_window_drops_the_cut_line() {
        let dir = tempfile::tempdir().unwrap();
        let mut content = vec![b'x'; MAX_TAIL_BYTES as usize];
        content.extend_from_slice(b"\nletzte\n");
        let path = write(dir.path(), "demo.access.log", &content);

        let tail = tail(&path, 10).unwrap();

        assert_eq!(tail.lines, ["letzte"]);
        assert!(tail.truncated);
        assert_eq!(tail.bytes, MAX_TAIL_BYTES + 8);
    }

    #[test]
    #[cfg(unix)]
    fn a_symlink_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = write(dir.path(), "passwd", b"root:x:0:0\n");
        let link = dir.path().join("demo.access.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = tail(&link, 10).unwrap_err();

        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn a_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();

        let err = tail(dir.path(), 10).unwrap_err();

        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    /// After a rotation the new file is short and the rotated one keeps its
    /// lines; both stay readable.
    #[test]
    fn rotation_leaves_a_fresh_file_behind() {
        let dir = tempfile::tempdir().unwrap();
        let rotated = write(dir.path(), "demo.access.log.1", b"alt\n");
        let path = write(dir.path(), "demo.access.log", b"neu\n");

        assert_eq!(tail(&path, 5).unwrap().lines, ["neu"]);
        assert_eq!(tail(&rotated, 5).unwrap().lines, ["alt"]);
    }

    /// A log read while nginx writes it can end in the middle of a UTF-8
    /// sequence; that must not be an error.
    #[test]
    fn invalid_utf8_does_not_fail() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "demo.error.log", &[b'a', 0xff, b'\n']);

        let tail = tail(&path, 5).unwrap();

        assert_eq!(tail.lines.len(), 1);
        assert!(tail.lines[0].starts_with('a'));
    }
}
