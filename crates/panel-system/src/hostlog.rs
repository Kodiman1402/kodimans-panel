//! Reading the host's own logs (journald, nginx, auth, fail2ban).
//!
//! The site logs (`<slug>.access.log`) live in [`crate::logs`]; this module is
//! about the logs an operator needs when a *service* misbehaves. Two sources are
//! possible and both have the same shape:
//!
//! * **journald** for the panel's own units — `journalctl -u paneld -n 200`. A
//!   host without systemd (macOS sandbox, container) answers `missing` instead
//!   of an error, so the page explains the situation rather than failing.
//! * **files** below [`Layout::host_logs`] — nginx, `auth.log`, `syslog`,
//!   fail2ban. That is `/var/log` in production and a directory below the
//!   sandbox root everywhere else, so a test never reads the machine's own
//!   logs. Debian and RHEL disagree about the names (`auth.log` vs `secure`),
//!   so each source carries a list of candidates and the first existing one
//!   wins.
//!
//! Everything is read-only and bounded: the same [`crate::logs`] window as the
//! site logs, and at most [`MAX_LINES`] lines leave the daemon.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::logs::tail;

/// Most lines one request may ask for.
pub const MAX_LINES: u32 = 2000;
/// What the page shows when the request carries no count.
pub const DEFAULT_LINES: u32 = 200;

/// One selectable log source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Paneld,
    PanelWeb,
    NginxError,
    Auth,
    Syslog,
    Fail2ban,
}

impl Source {
    /// Every source, in the order the page lists them.
    pub const ALL: [Source; 6] = [
        Source::Paneld,
        Source::PanelWeb,
        Source::NginxError,
        Source::Auth,
        Source::Fail2ban,
        Source::Syslog,
    ];

    /// Parse the query parameter. An unknown value is `None`, never a default:
    /// a typo has to fall back to something the page also offers.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "paneld" => Some(Source::Paneld),
            "panel-web" | "panelweb" | "web" => Some(Source::PanelWeb),
            "nginx" | "nginx-error" | "nginx_error" => Some(Source::NginxError),
            "auth" => Some(Source::Auth),
            "syslog" | "system" => Some(Source::Syslog),
            "fail2ban" => Some(Source::Fail2ban),
            _ => None,
        }
    }

    /// The source a request without a preference gets.
    ///
    /// `Request::HostLog` arrives with an empty `source` when the operator
    /// simply opens `/logs` — that is "no preference", not a typo, and the
    /// answer is the first entry of [`Source::ALL`], exactly the first link the
    /// switcher lists. An unknown *name* still fails in [`Source::parse`]:
    /// only the empty request may fall back.
    pub fn default_source() -> Self {
        Self::ALL[0]
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Source::Paneld => "paneld",
            Source::PanelWeb => "panel-web",
            Source::NginxError => "nginx",
            Source::Auth => "auth",
            Source::Syslog => "syslog",
            Source::Fail2ban => "fail2ban",
        }
    }

    /// German label for the switcher.
    pub fn label(self) -> &'static str {
        match self {
            Source::Paneld => "paneld (Daemon)",
            Source::PanelWeb => "panel-web (Oberfläche)",
            Source::NginxError => "nginx (Fehlerlog)",
            Source::Auth => "Systemanmeldungen",
            Source::Syslog => "Syslog",
            Source::Fail2ban => "fail2ban",
        }
    }

    /// The systemd unit, for the sources that come out of journald.
    pub fn unit(self) -> Option<&'static str> {
        match self {
            Source::Paneld => Some("paneld"),
            Source::PanelWeb => Some("panel-web"),
            _ => None,
        }
    }

    /// Candidate files, in the order they are tried.
    fn candidates(self, layout: &Layout) -> Vec<PathBuf> {
        match self {
            Source::Paneld | Source::PanelWeb => Vec::new(),
            // `layout.logs` is `/var/log/nginx` in production; the dev profile
            // keeps it below the sandbox root, so a local run can read its own.
            Source::NginxError => vec![layout.logs.join("error.log")],
            Source::Auth => vec![
                layout.host_logs.join("auth.log"),
                layout.host_logs.join("secure"),
            ],
            Source::Syslog => vec![
                layout.host_logs.join("syslog"),
                layout.host_logs.join("messages"),
            ],
            Source::Fail2ban => vec![
                layout.host_logs.join("fail2ban.log"),
                layout.host_logs.join("fail2ban.log.1"),
            ],
        }
    }
}

/// What one request answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLog {
    pub source: Source,
    /// Where the lines came from: the file path or the `journalctl` call.
    pub origin: String,
    /// Oldest first, at most the requested number of lines.
    pub lines: Vec<String>,
    /// True when older lines exist (a bounded window or a line limit).
    pub truncated: bool,
    /// True when there is nothing to read: no unit, no file, no journalctl.
    pub missing: bool,
}

/// `journalctl` behind a trait, so tests never call the host's journal.
pub trait Journal: Send + Sync {
    /// Last `lines` lines of `unit`. `Ok(None)` means journalctl is not
    /// installed, `Ok(Some(lines))` an answer — possibly empty.
    fn unit_tail(&self, unit: &str, lines: usize) -> Result<Option<Vec<String>>>;
}

/// Calls `journalctl` with `--no-pager`.
pub struct Journalctl {
    bin: PathBuf,
}

impl Journalctl {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }
}

impl Journal for Journalctl {
    fn unit_tail(&self, unit: &str, lines: usize) -> Result<Option<Vec<String>>> {
        let output = match Command::new(&self.bin)
            .arg("--no-pager")
            .arg("--output=short-iso")
            .arg("--unit")
            .arg(unit)
            .arg("--lines")
            .arg(lines.to_string())
            .stdin(Stdio::null())
            .output()
        {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(SystemError::io(&self.bin, err)),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(SystemError::Command {
                cmd: format!("{} --unit {unit}", self.bin.display()),
                stderr,
            });
        }

        let text = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<String> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| line.to_string())
            .collect();

        Ok(Some(lines))
    }
}

/// Read one source, clamped to [`MAX_LINES`].
pub fn read(source: Source, lines: u32, layout: &Layout, journal: &dyn Journal) -> Result<HostLog> {
    let requested = lines.clamp(1, MAX_LINES) as usize;

    if let Some(unit) = source.unit() {
        return match journal.unit_tail(unit, requested)? {
            Some(lines) => {
                let truncated = lines.len() >= requested;
                Ok(HostLog {
                    source,
                    origin: format!("journalctl --unit {unit}"),
                    missing: lines.is_empty(),
                    lines,
                    truncated,
                })
            }
            None => Ok(HostLog {
                source,
                origin: "journalctl (nicht installiert)".to_string(),
                lines: Vec::new(),
                truncated: false,
                missing: true,
            }),
        };
    }

    let mut first_missing = None;
    for candidate in source.candidates(layout) {
        let tail = tail(&candidate, requested)?;
        if tail.missing {
            first_missing.get_or_insert(candidate);
            continue;
        }
        return Ok(HostLog {
            source,
            origin: candidate.display().to_string(),
            lines: tail.lines,
            truncated: tail.truncated,
            missing: false,
        });
    }

    Ok(HostLog {
        source,
        origin: first_missing
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "(kein Pfad)".to_string()),
        lines: Vec::new(),
        truncated: false,
        missing: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;

    struct NoJournal;

    impl Journal for NoJournal {
        fn unit_tail(&self, _unit: &str, _lines: usize) -> Result<Option<Vec<String>>> {
            Ok(None)
        }
    }

    struct FixedJournal(Vec<String>);

    impl Journal for FixedJournal {
        fn unit_tail(&self, _unit: &str, lines: usize) -> Result<Option<Vec<String>>> {
            Ok(Some(self.0.iter().take(lines).cloned().collect()))
        }
    }

    fn layout(root: &std::path::Path) -> Layout {
        let layout = Layout::new(root.to_path_buf(), ProfileKind::LocalNginx);
        std::fs::create_dir_all(&layout.logs).unwrap();
        layout
    }

    #[test]
    fn parses_every_source_and_rejects_typos() {
        for source in Source::ALL {
            assert_eq!(Source::parse(source.as_str()), Some(source));
        }
        assert_eq!(Source::parse(" PANEL-WEB "), Some(Source::PanelWeb));
        assert_eq!(Source::parse("nginx_error"), Some(Source::NginxError));
        assert_eq!(Source::parse("dmesg"), None);
        assert_eq!(Source::parse(""), None);
    }

    /// An empty request is a preference, not a name: it gets the first entry,
    /// while the parser stays strict about names.
    #[test]
    fn the_default_source_is_the_first_entry() {
        assert_eq!(Source::default_source(), Source::ALL[0]);
        assert_eq!(Source::default_source().as_str(), "paneld");
        assert_eq!(Source::default_source().label(), "paneld (Daemon)");
    }

    #[test]
    fn only_the_panel_units_come_from_journald() {
        assert_eq!(Source::Paneld.unit(), Some("paneld"));
        assert_eq!(Source::PanelWeb.unit(), Some("panel-web"));
        assert_eq!(Source::NginxError.unit(), None);
        assert_eq!(Source::Auth.unit(), None);
    }

    #[test]
    fn a_unit_is_read_through_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let journal = FixedJournal(vec!["2026-01-01 paneld started".into(), "boom".into()]);

        let log = read(Source::Paneld, 10, &layout, &journal).unwrap();

        assert_eq!(log.lines.len(), 2);
        assert_eq!(log.origin, "journalctl --unit paneld");
        assert!(!log.missing);
        assert!(!log.truncated);
    }

    #[test]
    fn asking_for_two_lines_of_three_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let journal = FixedJournal(vec!["a".into(), "b".into(), "c".into()]);

        let log = read(Source::Paneld, 2, &layout, &journal).unwrap();

        assert_eq!(log.lines, ["a", "b"]);
        assert!(log.truncated);
    }

    #[test]
    fn a_missing_journalctl_is_a_state_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());

        let log = read(Source::PanelWeb, 10, &layout, &NoJournal).unwrap();

        assert!(log.missing);
        assert!(log.lines.is_empty());
        assert!(log.origin.contains("journalctl"), "{}", log.origin);
    }

    #[test]
    fn nginx_reads_the_error_log_below_the_layout() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        std::fs::write(layout.logs.join("error.log"), b"a\nb\nc\n").unwrap();

        let log = read(Source::NginxError, 2, &layout, &NoJournal).unwrap();

        assert_eq!(log.lines, ["b", "c"]);
        assert!(log.truncated);
        assert_eq!(
            log.origin,
            layout.logs.join("error.log").display().to_string()
        );
    }

    #[test]
    fn a_host_file_that_does_not_exist_reports_missing() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());

        let log = read(Source::Auth, 10, &layout, &NoJournal).unwrap();

        assert!(log.missing);
        assert!(log.lines.is_empty());
        // The answer names the sandbox path, not `/var/log/auth.log`: those
        // files belong to the host and are not this test's business.
        let expected = layout.host_logs.join("auth.log").display().to_string();
        assert_eq!(log.origin, expected);
    }

    /// The candidates really come from the layout — a host file below the
    /// sandbox root is found and read like the real one would be.
    #[test]
    fn a_host_file_below_the_layout_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        std::fs::create_dir_all(&layout.host_logs).unwrap();
        std::fs::write(layout.host_logs.join("syslog"), b"one\ntwo\nthree\n").unwrap();

        let log = read(Source::Syslog, 2, &layout, &NoJournal).unwrap();

        assert!(!log.missing);
        assert_eq!(log.lines, ["two", "three"]);
        assert!(log.truncated);
        assert_eq!(
            log.origin,
            layout.host_logs.join("syslog").display().to_string()
        );
    }

    #[test]
    fn the_line_count_is_clamped() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());

        // 0 would read nothing, 1e9 would be a whole file: both are clamped to
        // a window the daemon is willing to send.
        assert!(read(Source::Auth, 0, &layout, &NoJournal).unwrap().missing);
        assert!(
            read(Source::Auth, u32::MAX, &layout, &NoJournal)
                .unwrap()
                .missing
        );
    }

    #[test]
    fn an_unknown_journalctl_binary_is_reported_as_missing() {
        let journal = Journalctl::new("/nonexistent/journalctl");
        assert_eq!(journal.unit_tail("paneld", 5).unwrap(), None);
    }
}
