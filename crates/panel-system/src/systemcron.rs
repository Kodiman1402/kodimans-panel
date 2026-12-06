//! Host-wide cron jobs: `<cron_dir>/kodimans-system`, run as `root`.
//!
//! The per-site jobs live in [`crate::cron`] and run as the site's user; this
//! module is the counterpart for work that needs root — a database dump read
//! over MariaDB's socket, the nightly backup unit, or an operator's own
//! maintenance command.
//!
//! Design decisions, in the spirit of the other adapters:
//! * **The file is the truth.** The panel renders `<cron_dir>/kodimans-system`
//!   from the validated job list and reads it back; a hand-written line of the
//!   same shape survives.
//! * **Types instead of free-form SQL.** A job is a `kind` (`shell`, `dump`,
//!   `backup`) plus a target: a validated command, a site slug, or nothing. The
//!   database name of a dump is derived from the slug, never typed by hand.
//! * **Every run reports its exit code.** The rendered line appends
//!   `kodimans-exit=<code> <timestamp> <name>` to a log, so the page can show
//!   the last runs without a wrapper script and without logging the command's
//!   output twice.
//!
//! A job runs as root, so only an admin may write here; the web layer enforces
//! that, and the daemon re-validates every field anyway.

use panel_core::Slug;

use crate::cron::{validate_command, validate_name, validate_schedule};
use crate::error::{Result, SystemError};
use crate::layout::Layout;

/// Name of the file cron(8) reads from `<cron_dir>`.
pub const FILE_NAME: &str = "kodimans-system";
/// Upper bound of system jobs; the page has to stay readable.
pub const MAX_JOBS: usize = 16;

/// First line of the file.
const MARKER: &str = "# Managed by Kodimans Server Panel";

/// What a system job does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A validated shell command, run as root in `/`.
    Shell,
    /// `mysqldump` of one site's database into `<root>/dumps/`.
    Dump,
    /// `systemctl start panel-backup.service`.
    Backup,
}

impl Kind {
    /// Value that appears in `# kind:` and in IPC requests.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Shell => "shell",
            Kind::Dump => "dump",
            Kind::Backup => "backup",
        }
    }

    /// German label for the form and the table.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Shell => "Shell-Befehl",
            Kind::Dump => "Datenbank-Dump",
            Kind::Backup => "Backup-Lauf",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "shell" => Ok(Kind::Shell),
            "dump" => Ok(Kind::Dump),
            "backup" => Ok(Kind::Backup),
            other => Err(SystemError::Invalid(format!(
                "Unbekannter Job-Typ `{other}` — erlaubt sind shell, dump und backup."
            ))),
        }
    }
}

/// One system job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub name: String,
    /// Normalised five-field expression.
    pub schedule: String,
    pub kind: Kind,
    /// Shell: the command. Dump: the site slug. Backup: empty.
    pub target: String,
}

impl Job {
    /// Validate every part and return the normalised job.
    pub fn new(name: &str, schedule: &str, kind: Kind, target: &str) -> Result<Self> {
        let target = match kind {
            Kind::Shell => validate_command(target)?,
            Kind::Dump => Slug::parse(target.trim())
                .map_err(|err| {
                    SystemError::Invalid(format!(
                        "`{}` ist keine gültige Site: {err}",
                        target.trim()
                    ))
                })?
                .as_str()
                .to_string(),
            Kind::Backup => String::new(),
        };

        Ok(Self {
            name: validate_name(name)?,
            schedule: validate_schedule(schedule)?,
            kind,
            target,
        })
    }

    /// The shell line this job runs, without schedule and user.
    ///
    /// `\%` in a crontab is an escaped `%`; cron turns it back into `%` before
    /// the shell sees the line, so `date +\%F` becomes `date +%F`.
    pub fn command(&self, layout: &Layout) -> String {
        match self.kind {
            Kind::Shell => self.target.clone(),
            Kind::Dump => {
                let (database, _) = crate::database::names_for(&self.target);
                format!(
                    "mkdir -p {dir} && mysqldump --single-transaction --routines --events {database} \
                     > {dir}/{database}-$(date +\\%F).sql",
                    dir = shell_quote(&layout.dumps.display().to_string()),
                )
            }
            Kind::Backup => format!("systemctl start {}", crate::backup::UNIT),
        }
    }
}

/// `'…'` with `'` escaped, so a path with spaces or quotes stays one word.
fn shell_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Path of the rendered file.
pub fn path(layout: &Layout) -> std::path::PathBuf {
    layout.cron_dir.join(FILE_NAME)
}

/// Path of the run log.
pub fn log_path(layout: &Layout) -> std::path::PathBuf {
    layout.cron_logs.join("system.log")
}

/// Suffix that makes the exit code visible in the log.
fn exit_suffix(layout: &Layout, name: &str) -> String {
    format!(
        "; echo \"kodimans-exit=$? $(date -u +\\%Y-\\%m-\\%dT\\%H:\\%M:\\%SZ) {name}\" >> {}",
        shell_quote(&log_path(layout).display().to_string())
    )
}

/// Render the complete file for `jobs`.
pub fn render(layout: &Layout, jobs: &[Job]) -> String {
    let mut out = String::new();
    out.push_str(MARKER);
    out.push_str(" — do not edit, the panel rewrites this file.\n");
    out.push_str("# Jobs run as root; only an admin may change them.\n");
    out.push_str("SHELL=/bin/sh\n");
    out.push_str("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n");
    out.push_str("MAILTO=\"\"\n");

    for job in jobs {
        out.push_str(&format!("\n# job: {}\n", job.name));
        out.push_str(&format!("# kind: {}\n", job.kind.as_str()));
        if !job.target.is_empty() {
            out.push_str(&format!("# target: {}\n", job.target));
        }
        out.push_str(&format!(
            "{} root {}{}\n",
            job.schedule,
            job.command(layout),
            exit_suffix(layout, &job.name)
        ));
    }

    out
}

/// Read the file back into jobs.
///
/// The meta comments carry everything the page needs; the cron line itself is
/// only checked for its schedule, so a hand-edited command cannot be silently
/// replaced by a stale comment.
///
/// Every `# job:` block starts with an empty target: a `# target:` line belongs
/// to exactly one job. Without that reset a block whose own metadata was
/// unreadable would inherit the command of the block above it — the page would
/// then show, and the next [`store`] would persist, a command that never ran
/// under that name.
pub fn parse(layout: &Layout, content: &str) -> Vec<Job> {
    let mut jobs: Vec<Job> = Vec::new();
    let mut name: Option<String> = None;
    let mut kind: Option<Kind> = None;
    let mut target = String::new();

    for raw in content.lines() {
        let line = raw.trim();
        if let Some(value) = line.strip_prefix("# job:") {
            name = Some(value.trim().to_string());
            target.clear();
            continue;
        }
        if let Some(value) = line.strip_prefix("# kind:") {
            kind = Kind::parse(value.trim()).ok();
            continue;
        }
        if let Some(value) = line.strip_prefix("# target:") {
            target = value.trim().to_string();
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `SHELL=/bin/sh` and the sibling settings are not jobs.
        if !line.contains(' ') && line.contains('=') {
            continue;
        }

        let Some(schedule) = schedule_of(line) else {
            continue;
        };
        let (Some(name), Some(kind)) = (name.take(), kind.take()) else {
            continue;
        };
        let Ok(name) = validate_name(&name) else {
            continue;
        };
        let Ok(schedule) = validate_schedule(&schedule) else {
            continue;
        };
        if matches!(kind, Kind::Shell | Kind::Dump) && target.is_empty() {
            continue;
        }

        jobs.push(Job {
            name,
            schedule,
            kind,
            target: std::mem::take(&mut target),
        });
    }

    let _ = layout;
    jobs
}

/// The five schedule fields at the start of a rendered line.
fn schedule_of(line: &str) -> Option<String> {
    let mut fields = Vec::with_capacity(5);
    for field in line.split_whitespace() {
        if fields.len() == 5 {
            break;
        }
        fields.push(field);
    }
    (fields.len() == 5).then(|| fields.join(" "))
}

/// Read the job list; a missing file is an empty list.
pub fn load(layout: &Layout) -> Result<Vec<Job>> {
    let path = path(layout);
    match std::fs::read_to_string(&path) {
        Ok(content) => Ok(parse(layout, &content)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(SystemError::io(&path, err)),
    }
}

/// Write the job list, or delete the file when the list is empty.
pub fn store(layout: &Layout, jobs: &[Job]) -> Result<()> {
    if jobs.len() > MAX_JOBS {
        return Err(SystemError::Invalid(format!(
            "Höchstens {MAX_JOBS} System-Jobs sind möglich."
        )));
    }

    let path = path(layout);
    if jobs.is_empty() {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(SystemError::io(&path, err)),
        };
    }

    ensure_log(layout)?;
    crate::nginx::write_atomic(&path, &render(layout, jobs))
}

/// Create the run log (root, `0640`) so cron can append to it.
fn ensure_log(layout: &Layout) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::create_dir_all(&layout.cron_logs)
        .map_err(|e| SystemError::io(&layout.cron_logs, e))?;
    let path = log_path(layout);
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(&path)
        .map_err(|e| SystemError::io(&path, e))?;
    Ok(())
}

/// One recorded run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// Job name as written in the log line.
    pub name: String,
    /// Exit code the command reported.
    pub code: i32,
    /// UTC timestamp the job wrote (`2026-12-01T03:00:00Z`), empty when the
    /// line came from a job written by an older panel version.
    pub at: String,
    /// Start stamp of the same run (`2026-12-01T03:00:00Z`).
    ///
    /// Only the per-site wrapper writes one (see [`crate::cron`]); a run
    /// without a start line has no duration and says nothing about it.
    pub started: Option<String>,
    /// Seconds between start and end, when both stamps are known.
    pub duration_secs: Option<i64>,
}

/// The last `limit` runs in the log, oldest first.
pub fn runs(layout: &Layout, limit: usize) -> Vec<Run> {
    let Ok(content) = std::fs::read_to_string(log_path(layout)) else {
        return Vec::new();
    };

    let mut runs: Vec<Run> = content.lines().filter_map(parse_run).collect();
    if runs.len() > limit {
        runs.drain(..runs.len() - limit);
    }
    runs
}

/// `kodimans-exit=<code> <stamp> <name>`
pub(crate) fn parse_run(line: &str) -> Option<Run> {
    let rest = line.trim().strip_prefix("kodimans-exit=")?;
    let mut parts = rest.split_whitespace();
    let code = parts.next()?.parse::<i32>().ok()?;
    let mut at = String::new();
    let mut name = String::new();
    for part in parts {
        // The timestamp contains `T` and ends in `Z`; a name never does.
        if at.is_empty() && part.contains('T') && part.ends_with('Z') {
            at = part.to_string();
        } else if name.is_empty() {
            name = part.to_string();
        }
    }
    if name.is_empty() {
        return None;
    }

    Some(Run {
        name: validate_name(&name).ok()?,
        code,
        at,
        // A plain `kodimans-exit=` line carries no start; pairing it with one
        // is the caller's job (only the per-site log has start lines).
        started: None,
        duration_secs: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;
    use std::path::Path;

    fn layout(root: &Path) -> Layout {
        Layout::new(root.to_path_buf(), ProfileKind::Dev)
    }

    fn job(name: &str, kind: Kind, target: &str) -> Job {
        Job::new(name, "0 3 * * *", kind, target).unwrap()
    }

    #[test]
    fn a_shell_job_needs_a_command_that_survives_validation() {
        let err = Job::new("nightly", "0 3 * * *", Kind::Shell, "  ")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Kommando"), "{err}");

        let err = Job::new("nightly", "0 3 * * *", Kind::Shell, "echo a\nreboot")
            .unwrap_err()
            .to_string();
        assert!(!err.is_empty(), "a newline must be refused");
    }

    #[test]
    fn a_dump_job_takes_a_slug_and_derives_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let dump = job("db-nightly", Kind::Dump, "demo");

        assert_eq!(dump.target, "demo");
        let command = dump.command(&layout(dir.path()));
        assert!(
            command.contains("mysqldump --single-transaction"),
            "{command}"
        );
        assert!(command.contains("site_demo"), "{command}");
        // `%` has to be escaped, otherwise cron would turn it into a newline.
        assert!(command.contains("$(date +\\%F)"), "{command}");
        assert!(command.contains("dumps"), "{command}");
    }

    #[test]
    fn a_dump_job_refuses_something_that_is_not_a_slug() {
        let err = Job::new("db-nightly", "0 3 * * *", Kind::Dump, "../etc")
            .unwrap_err()
            .to_string();
        assert!(err.contains("keine gültige Site"), "{err}");
    }

    #[test]
    fn a_backup_job_ignores_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let backup = job("backup", Kind::Backup, "egal");

        assert!(backup.target.is_empty());
        assert_eq!(
            backup.command(&layout(dir.path())),
            "systemctl start panel-backup.service"
        );
    }

    #[test]
    fn the_rendered_file_carries_the_meta_and_the_exit_log() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());

        let file = render(&layout, &[job("backup", Kind::Backup, "")]);

        assert!(file.starts_with(MARKER), "{file}");
        assert!(file.contains("# job: backup"), "{file}");
        assert!(file.contains("# kind: backup"), "{file}");
        assert!(
            file.contains("0 3 * * * root systemctl start panel-backup.service"),
            "{file}"
        );
        assert!(file.contains("kodimans-exit=$?"), "{file}");
        assert!(file.contains("system.log"), "{file}");
    }

    #[test]
    fn render_and_parse_are_a_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let jobs = vec![
            job("backup", Kind::Backup, ""),
            job("db-nightly", Kind::Dump, "demo"),
            job("cleanup", Kind::Shell, "find /tmp -mtime +7 -delete"),
        ];

        let parsed = parse(&layout, &render(&layout, &jobs));

        assert_eq!(parsed, jobs);
    }

    #[test]
    fn foreign_lines_and_comments_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let content = "\
# Managed by hand
SHELL=/bin/sh
17 * * * * root /usr/local/bin/php /var/www/nextcloud/cron.php
# job: cleanup
# kind: shell
# target: echo ok
*/5 * * * * root echo ok
";

        let jobs = parse(&layout, content);

        assert_eq!(jobs.len(), 1, "{jobs:?}");
        assert_eq!(jobs[0].name, "cleanup");
        assert_eq!(jobs[0].kind, Kind::Shell);
        assert_eq!(jobs[0].target, "echo ok");
    }

    #[test]
    fn a_job_without_meta_comments_does_not_appear() {
        let dir = tempfile::tempdir().unwrap();

        assert!(
            parse(&layout(dir.path()), "0 3 * * * root /usr/bin/true\n").is_empty(),
            "nothing the panel cannot describe may show up as an editable job"
        );
    }

    /// A block whose own metadata is unreadable must not inherit the command of
    /// the block above it: the page would show, and the next [`store`] would
    /// keep, a command that never ran under that name.
    #[test]
    fn a_target_does_not_leak_into_the_next_job() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let content = "\
# Managed by Kodimans Server Panel
# job: kaputt
# kind: shell
# target: echo aus-dem-nachbarn
kein-zeitplan
# job: backup
# kind: backup

0 3 * * * root systemctl start panel-backup.service
";

        let jobs = parse(&layout, content);

        assert_eq!(jobs.len(), 1, "{jobs:?}");
        assert_eq!(jobs[0].name, "backup");
        assert!(
            jobs[0].target.is_empty(),
            "the target of the block above must not survive: {jobs:?}"
        );
    }

    /// A dump job without a site would render `mysqldump … > <dumps>/-<day>.sql`
    /// — a line that can only fail. Skipping it is honest; inventing a target is
    /// not.
    #[test]
    fn a_dump_job_without_a_site_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let content = "\
# job: db-nightly
# kind: dump

0 3 * * * root /usr/bin/true
";

        assert!(parse(&layout(dir.path()), content).is_empty());
    }

    #[test]
    fn store_and_load_write_and_read_the_same_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let jobs = vec![job("backup", Kind::Backup, "")];

        store(&layout, &jobs).unwrap();
        assert_eq!(load(&layout).unwrap(), jobs);
        assert!(log_path(&layout).is_file(), "the run log must exist");

        store(&layout, &[]).unwrap();
        assert!(!path(&layout).exists(), "an empty list removes the file");
        assert!(load(&layout).unwrap().is_empty());
    }

    #[test]
    fn runs_are_read_from_the_log_with_their_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        store(&layout, &[job("backup", Kind::Backup, "")]).unwrap();
        std::fs::write(
            log_path(&layout),
            "\
2026-12-01 03:00:01 backup output
kodimans-exit=0 2026-12-01T03:00:01Z backup
kodimans-exit=2 2026-12-02T03:00:01Z db-nightly
garbage
kodimans-exit=kaputt 2026-12-03T03:00:01Z backup
",
        )
        .unwrap();

        let recorded = runs(&layout, 10);

        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[0].name, "backup");
        assert_eq!(recorded[0].code, 0);
        assert_eq!(recorded[0].at, "2026-12-01T03:00:01Z");
        assert_eq!(recorded[1].name, "db-nightly");
        assert_eq!(recorded[1].code, 2);

        let last = runs(&layout, 1);
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].name, "db-nightly", "the newest run is last");
    }

    #[test]
    fn a_missing_log_has_no_runs() {
        let dir = tempfile::tempdir().unwrap();

        assert!(runs(&layout(dir.path()), 10).is_empty());
    }
}
