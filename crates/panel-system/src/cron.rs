//! Per-site cron jobs.
//!
//! Every site owns one file `<cron_dir>/kodimans-<slug>` in the five-field
//! crontab format that cron(8) reads from `/etc/cron.d`. The panel is the only
//! writer, so the file is always rendered from the validated job list instead of
//! being edited in place.
//!
//! Safety rules, mirroring the nginx and PHP adapters:
//! * A job is a `name`, a five-field schedule and a shell command; every part
//!   is validated before it can reach a file (no newlines, no `%`, no path
//!   separators in the name, cron field values inside their ranges).
//! * The command runs as the site's user (`www-data`), never as root, and in
//!   the site's docroot (`current`, so a deploy is picked up automatically).
//! * Output goes to `<cron_logs>/<slug>.cron.log`; the same file is opened as
//!   the site's user so the job can write it without extra privileges.
//! * An empty job list removes the file instead of leaving an empty crontab.

use panel_core::Slug;

use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::nginx::write_atomic;

/// Upper bound of jobs per site. A crontab with hundreds of entries is an
/// operational mistake, and the page has to stay readable.
pub const MAX_JOBS: usize = 32;
/// Longest accepted job name.
pub const MAX_NAME_LEN: usize = 32;
/// Longest accepted shell command.
pub const MAX_COMMAND_LEN: usize = 512;
/// Longest accepted schedule expression.
pub const MAX_SCHEDULE_LEN: usize = 64;

/// First line of every file the panel writes.
const MARKER: &str = "# Managed by Kodimans Server Panel";

/// One cron job of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronJob {
    /// Stable identifier inside the file; appears as `# job: <name>`.
    pub name: String,
    /// Normalised five-field expression (`minute hour dom month dow`).
    pub schedule: String,
    /// Shell command, relative to the site's docroot.
    pub command: String,
}

impl CronJob {
    /// Validate all three parts and return the normalised job.
    pub fn new(name: &str, schedule: &str, command: &str) -> Result<Self> {
        Ok(Self {
            name: validate_name(name)?,
            schedule: validate_schedule(schedule)?,
            command: validate_command(command)?,
        })
    }
}

/// Lowercase identifier: letters, digits, `-` and `_`.
///
/// The name ends up in a comment line, so it must not be able to start a new
/// directive or a new job; the character class makes that impossible.
pub fn validate_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(SystemError::Invalid(
            "Der Job braucht einen Namen (z. B. `nightly`).".into(),
        ));
    }
    if name.len() > MAX_NAME_LEN {
        return Err(SystemError::Invalid(format!(
            "Der Name darf höchstens {MAX_NAME_LEN} Zeichen lang sein."
        )));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(SystemError::Invalid(
            "Der Name darf nur Kleinbuchstaben, Ziffern, `-` und `_` enthalten.".into(),
        ));
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(SystemError::Invalid(
            "Der Name muss mit einem Buchstaben oder einer Ziffer beginnen.".into(),
        ));
    }
    Ok(name.to_string())
}

/// Validate and normalise a five-field cron expression.
///
/// Supported per field: `*`, a number, a range `a-b`, and a step suffix
/// (`*/n`, `a-b/n`, `a/n`). Names (`mon`, `jan`) and `@daily` are rejected on
/// purpose: the UI offers presets, and a rejected expression produces a clear
/// error instead of a job that silently never runs.
pub fn validate_schedule(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(SystemError::Invalid(
            "Der Zeitplan fehlt (fünf Felder, z. B. `0 3 * * *`).".into(),
        ));
    }
    if raw.len() > MAX_SCHEDULE_LEN {
        return Err(SystemError::Invalid(format!(
            "Der Zeitplan darf höchstens {MAX_SCHEDULE_LEN} Zeichen lang sein."
        )));
    }

    let fields: Vec<&str> = raw.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(SystemError::Invalid(format!(
            "Der Zeitplan braucht genau fünf Felder (Minute Stunde Tag Monat Wochentag), \
             nicht {}.",
            fields.len()
        )));
    }

    // (label, min, max) per field, in cron order.
    let limits = [
        ("Minute", 0, 59),
        ("Stunde", 0, 23),
        ("Tag", 1, 31),
        ("Monat", 1, 12),
        ("Wochentag", 0, 7),
    ];

    for (field, (label, min, max)) in fields.iter().zip(limits) {
        validate_field(field, label, min, max)?;
    }

    Ok(fields.join(" "))
}

fn validate_field(field: &str, label: &str, min: u32, max: u32) -> Result<()> {
    for part in field.split(',') {
        if part.is_empty() {
            return Err(invalid_field(field, label, "ein leeres Listenelement"));
        }

        let (base, step) = match part.split_once('/') {
            Some((base, step)) => {
                if step.is_empty() || !step.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid_field(field, label, "keinen gültigen Schritt"));
                }
                let step: u32 = step
                    .parse()
                    .map_err(|_| invalid_field(field, label, "einen zu großen Schritt"))?;
                if step == 0 {
                    return Err(invalid_field(field, label, "Schritt 0"));
                }
                (base, Some(step))
            }
            None => (part, None),
        };

        if base == "*" {
            continue;
        }
        if base.is_empty() {
            return Err(invalid_field(field, label, "einen leeren Bereich"));
        }

        let (start, end) = match base.split_once('-') {
            Some((start, end)) => {
                let start = parse_value(start, field, label, min, max)?;
                let end = parse_value(end, field, label, min, max)?;
                if start > end {
                    return Err(invalid_field(
                        field,
                        label,
                        "einen Bereich von oben nach unten",
                    ));
                }
                (start, end)
            }
            None => {
                let start = parse_value(base, field, label, min, max)?;
                (start, start)
            }
        };
        let _ = (start, end);

        if let Some(step) = step {
            // `5/10` means "from 5, every 10" up to the range end; a step larger
            // than the span is pointless but cron accepts it, so it is capped
            // only to keep the numbers small.
            if step > max.saturating_sub(min) + 1 {
                return Err(invalid_field(field, label, "einen zu großen Schritt"));
            }
        }
    }

    Ok(())
}

fn parse_value(raw: &str, field: &str, label: &str, min: u32, max: u32) -> Result<u32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_field(field, label, "keinen Zahlenwert"));
    }
    let value: u32 = raw
        .parse()
        .map_err(|_| invalid_field(field, label, "einen zu großen Wert"))?;
    if !(min..=max).contains(&value) {
        return Err(SystemError::Invalid(format!(
            "Im Feld „{label}“ liegt `{raw}` außerhalb von {min}–{max} (in `{field}`)."
        )));
    }
    Ok(value)
}

fn invalid_field(field: &str, label: &str, what: &str) -> SystemError {
    SystemError::Invalid(format!(
        "Im Feld „{label}“ enthält `{field}` {what}. Erlaubt sind `*`, Zahlen, \
         Bereiche (`1-5`) und Schritte (`*/15`)."
    ))
}

/// Validate the shell command that runs in the site's docroot.
///
/// The command is the only free-form part of a job, so it is limited to one
/// line and rejects `%`: cron turns an unescaped `%` into a newline and feeds
/// the rest of the line to the command on stdin, which is never what the person
/// who typed it expects.
pub fn validate_command(raw: &str) -> Result<String> {
    let command = raw.trim();
    if command.is_empty() {
        return Err(SystemError::Invalid(
            "Das Kommando fehlt (z. B. `php artisan schedule:run`).".into(),
        ));
    }
    if command.len() > MAX_COMMAND_LEN {
        return Err(SystemError::Invalid(format!(
            "Das Kommando darf höchstens {MAX_COMMAND_LEN} Zeichen lang sein."
        )));
    }
    if command.contains('%') {
        return Err(SystemError::Invalid(
            "Das Kommando darf kein `%` enthalten — cron ersetzt es durch einen \
             Zeilenumbruch."
                .into(),
        ));
    }
    if command.chars().any(|c| c.is_control()) {
        return Err(SystemError::Invalid(
            "Das Kommando muss einzeilig sein (keine Steuerzeichen).".into(),
        ));
    }
    Ok(command.to_string())
}

/// Insert a job or replace the job with the same name in place.
pub fn upsert(jobs: &mut Vec<CronJob>, job: CronJob) -> Result<()> {
    if let Some(slot) = jobs.iter_mut().find(|existing| existing.name == job.name) {
        *slot = job;
        return Ok(());
    }
    if jobs.len() >= MAX_JOBS {
        return Err(SystemError::Invalid(format!(
            "Pro Site sind höchstens {MAX_JOBS} Cronjobs möglich."
        )));
    }
    jobs.push(job);
    Ok(())
}

/// Drop the job called `name`; `true` when it existed.
pub fn remove(jobs: &mut Vec<CronJob>, name: &str) -> bool {
    let before = jobs.len();
    jobs.retain(|job| job.name != name);
    jobs.len() != before
}

/// Directory each job starts in: the `current` symlink, so a deploy with a new
/// release is picked up without editing the job.
fn docroot(layout: &Layout, slug: &Slug) -> String {
    shell_quote(&layout.current_link(slug).display().to_string())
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

/// Render the complete file for `jobs`; `user` is the account cron runs the
/// command as, `log` receives stdout and stderr.
pub fn render(layout: &Layout, slug: &Slug, user: &str, jobs: &[CronJob]) -> String {
    let log = shell_quote(&layout.cron_log(slug).display().to_string());
    let dir = docroot(layout, slug);

    let mut out = String::new();
    out.push_str(MARKER);
    out.push_str(" — do not edit, the panel rewrites this file.\n");
    out.push_str(&format!("# Site: {}\n", slug.as_str()));
    out.push_str("SHELL=/bin/sh\n");
    out.push_str("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n");
    out.push_str("MAILTO=\"\"\n");

    for job in jobs {
        out.push_str(&format!("\n# job: {}\n", job.name));
        out.push_str(&format!(
            "{} {} cd {} && {} >> {} 2>&1{}\n",
            job.schedule,
            user,
            dir,
            job.command,
            log,
            exit_suffix(&log, &job.name)
        ));
    }

    out
}

/// `; echo "kodimans-exit=$? <stamp> <name>" >> <log>`
///
/// The exit code is the status of the command that just ran, so the page can
/// show whether a job succeeded — cron itself only mails output. `\%` is an
/// escaped `%`: cron turns it back before the shell parses the line.
fn exit_suffix(log: &str, name: &str) -> String {
    format!(
        "; echo \"kodimans-exit=$? $(date -u +\\%Y-\\%m-\\%dT\\%H:\\%M:\\%SZ) {name}\" >> {log}"
    )
}

/// Split `line` into `count` whitespace-separated fields and return the rest
/// (the command) untouched, including its internal spacing.
fn split_head(line: &str, count: usize) -> Option<(Vec<&str>, &str)> {
    let bytes = line.as_bytes();
    let mut fields = Vec::with_capacity(count);
    let mut i = 0;

    while fields.len() < count {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        fields.push(&line[start..i]);
    }

    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    Some((fields, &line[i..]))
}

/// Read a job file back into jobs.
///
/// Only what [`render`] writes (plus hand-written lines of the same shape) is
/// understood: `# job: <name>` names the next line, the line itself starts with
/// the five schedule fields and the user. The trailing redirect to this site's
/// log is removed again; a line without it (hand-edited) keeps its command.
pub fn parse(layout: &Layout, slug: &Slug, content: &str) -> Vec<CronJob> {
    let redirect = format!(
        " >> {} 2>&1",
        shell_quote(&layout.cron_log(slug).display().to_string())
    );
    // The panel runs every job in `current`; the directory is not part of the
    // stored command, so it is cut off again on the way back.
    let prefix = format!("cd {} && ", docroot(layout, slug));
    let mut jobs: Vec<CronJob> = Vec::new();
    let mut pending: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("# job:") {
            pending = Some(name.trim().to_string());
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        // `SHELL=/bin/sh` and the sibling settings are not jobs.
        if !line.contains(' ') && line.contains('=') {
            continue;
        }

        let Some((fields, rest)) = split_head(line, 6) else {
            continue;
        };
        let schedule = fields[..5].join(" ");
        // The rendered line ends with the exit marker; the command is what
        // comes before it (see `exit_suffix`).
        let rest = rest
            .split("; echo \"kodimans-exit=$? ")
            .next()
            .unwrap_or(rest)
            .trim();
        let command = rest.strip_suffix(&redirect).unwrap_or(rest).trim();
        let command = command.strip_prefix(&prefix).unwrap_or(command).trim();
        if command.is_empty() {
            continue;
        }

        let name = match pending.take().map(|name| validate_name(&name)) {
            Some(Ok(name)) => name,
            // A nameless (or invalid) hand-written line still shows up, so it
            // can be deleted instead of silently disappearing.
            _ => format!("job-{}", jobs.len() + 1),
        };

        jobs.push(CronJob {
            name,
            schedule,
            command: command.to_string(),
        });
    }

    jobs
}

/// Read the site's jobs; a missing file is an empty list.
pub fn load(layout: &Layout, slug: &Slug) -> Result<Vec<CronJob>> {
    let path = layout.cron_file(slug);
    match std::fs::read_to_string(&path) {
        Ok(content) => Ok(parse(layout, slug, &content)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(SystemError::io(&path, err)),
    }
}

/// The last `limit` runs of this site's jobs, oldest first.
///
/// Cron itself only mails output; the rendered line appends one
/// `kodimans-exit=<code> <stamp> <name>` line per run (see [`render`]), and this
/// function reads them back. A job written by an older panel version has no
/// such lines, which simply means "no runs recorded yet".
pub fn runs(layout: &Layout, slug: &Slug, limit: usize) -> Vec<crate::systemcron::Run> {
    let Ok(content) = std::fs::read_to_string(layout.cron_log(slug)) else {
        return Vec::new();
    };

    let mut runs: Vec<crate::systemcron::Run> = content
        .lines()
        .filter_map(crate::systemcron::parse_run)
        .collect();
    if runs.len() > limit {
        runs.drain(..runs.len() - limit);
    }
    runs
}

/// Write the job list, or delete the file when the list is empty.
///
/// `user` is the account the jobs run as; the log file is created and handed to
/// it, so output redirection works without loosening a system directory.
pub fn store(layout: &Layout, slug: &Slug, user: &str, jobs: &[CronJob]) -> Result<()> {
    if jobs.len() > MAX_JOBS {
        return Err(SystemError::Invalid(format!(
            "Pro Site sind höchstens {MAX_JOBS} Cronjobs möglich."
        )));
    }

    let path = layout.cron_file(slug);
    if jobs.is_empty() {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(SystemError::io(&path, err)),
        };
    }

    ensure_log(layout, slug, user)?;
    write_atomic(&path, &render(layout, slug, user, jobs))
}

/// Create the log file (append-only, `0640`) and give it to the job's user.
///
/// Best effort on the owner: if the account cannot be resolved the job still
/// runs, cron only reports that the redirect failed — the file is then written
/// by cron's child, which runs as `user` anyway.
fn ensure_log(layout: &Layout, slug: &Slug, user: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let dir = &layout.cron_logs;
    std::fs::create_dir_all(dir).map_err(|e| SystemError::io(dir, e))?;

    let path = layout.cron_log(slug);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o640)
        .open(&path)
        .map_err(|e| SystemError::io(&path, e))?;
    drop(file);

    if let Ok(uid) = crate::users::resolve_uid(user) {
        if let Err(err) = crate::users::chown_owner(&path, uid, None) {
            tracing::warn!(
                user,
                path = %path.display(),
                error = %err,
                "cannot hand the cron log to the job user"
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;
    use std::path::Path;

    fn layout(root: &Path) -> Layout {
        Layout::new(root.to_path_buf(), ProfileKind::Dev)
    }

    fn slug() -> Slug {
        Slug::parse("demo").unwrap()
    }

    /// A uid that `chown` accepts without privileges: the test's own.
    fn own_uid(path: &Path) -> String {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).unwrap().uid().to_string()
    }

    fn job(name: &str, schedule: &str, command: &str) -> CronJob {
        CronJob::new(name, schedule, command).unwrap()
    }

    #[test]
    fn names_are_lowercase_identifiers() {
        assert_eq!(validate_name("nightly").unwrap(), "nightly");
        assert_eq!(validate_name("backup-2").unwrap(), "backup-2");
        assert_eq!(validate_name("  a_b  ").unwrap(), "a_b");

        for bad in [
            "", "  ", "Nightly", "a b", "a/b", "../x", "x\ny", "_x", "-x",
        ] {
            assert!(validate_name(bad).is_err(), "accepted {bad:?}");
        }

        let long = "a".repeat(MAX_NAME_LEN + 1);
        assert!(validate_name(&long).is_err());
    }

    #[test]
    fn schedules_accept_the_usual_forms() {
        assert_eq!(validate_schedule("0 3 * * *").unwrap(), "0 3 * * *");
        assert_eq!(validate_schedule("*/15  *  * * *").unwrap(), "*/15 * * * *");
        assert_eq!(
            validate_schedule("0-30/5 1,2 1-7 1-12 0-7").unwrap(),
            "0-30/5 1,2 1-7 1-12 0-7"
        );
        // `5/10` is accepted by cron: every ten minutes, starting at five.
        assert_eq!(validate_schedule("5/10 * * * *").unwrap(), "5/10 * * * *");
        assert_eq!(validate_schedule("0 0 1 1 7").unwrap(), "0 0 1 1 7");
    }

    #[test]
    fn schedules_reject_out_of_range_and_junk() {
        for bad in [
            "",
            "0 3 * *",
            "0 3 * * * *",
            "60 * * * *",
            "* 24 * * *",
            "0 0 0 * *",
            "0 0 * 13 *",
            "0 0 * * 8",
            "@daily",
            "a b c d e",
            "*/0 * * * *",
            "5-1 * * * *",
            "1,,2 * * * *",
            "1/ * * * *",
            "0 0 * * *; rm -rf /",
        ] {
            assert!(validate_schedule(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn commands_stay_on_one_line() {
        assert_eq!(
            validate_command(" php artisan schedule:run ").unwrap(),
            "php artisan schedule:run"
        );
        assert!(validate_command("").is_err());
        assert!(validate_command("a\nb").is_err());
        assert!(validate_command("a\tb").is_err());
        assert!(validate_command("date +%Y").is_err());
        assert!(validate_command(&"x".repeat(MAX_COMMAND_LEN + 1)).is_err());
    }

    #[test]
    fn upsert_replaces_in_place_and_removal_reports_whether_it_hit() {
        let mut jobs = vec![job("a", "0 1 * * *", "one"), job("b", "0 2 * * *", "two")];

        upsert(&mut jobs, job("a", "0 5 * * *", "five")).unwrap();
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].schedule, "0 5 * * *");
        assert_eq!(jobs[0].command, "five");

        assert!(remove(&mut jobs, "b"));
        assert!(!remove(&mut jobs, "b"));
        assert_eq!(jobs.len(), 1);
    }

    #[test]
    fn upsert_stops_at_the_cap() {
        let mut jobs = Vec::new();
        for index in 0..MAX_JOBS {
            upsert(&mut jobs, job(&format!("j{index}"), "0 0 * * *", "true")).unwrap();
        }

        let err = upsert(&mut jobs, job("one-more", "0 0 * * *", "true")).unwrap_err();
        assert!(err.to_string().contains("höchstens"), "got: {err}");

        // Replacing an existing job still works at the cap.
        upsert(&mut jobs, job("j0", "0 1 * * *", "true")).unwrap();
    }

    #[test]
    fn render_writes_header_schedule_and_redirect() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let jobs = [job("nightly", "0 3 * * *", "php artisan schedule:run")];

        let text = render(&layout, &slug(), "www-data", &jobs);
        assert!(text.starts_with(MARKER), "got: {text}");
        assert!(text.contains("# Site: demo"));
        assert!(text.contains("SHELL=/bin/sh"));
        assert!(text.contains("MAILTO=\"\""));
        assert!(text.contains("# job: nightly"));
        let line = format!(
            "0 3 * * * www-data cd '{}' && php artisan schedule:run",
            layout.current_link(&slug()).display()
        );
        assert!(text.contains(&line), "got: {text}");
        assert!(text.contains("demo.cron.log' 2>&1"));
        // Exactly one job line, nothing else starts with the schedule.
        assert_eq!(
            text.lines().filter(|line| line.starts_with("0 3")).count(),
            1
        );
    }

    #[test]
    fn shell_quote_survives_apostrophes_and_spaces() {
        assert_eq!(shell_quote("/var/www/demo"), "'/var/www/demo'");
        assert_eq!(shell_quote("/tmp/a b"), "'/tmp/a b'");
        assert_eq!(shell_quote("/tmp/it's"), "'/tmp/it'\\''s'");
    }

    #[test]
    fn render_parse_roundtrip_keeps_every_field() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let jobs = vec![
            job("nightly", "0 3 * * *", "php artisan schedule:run"),
            job(
                "warm-cache",
                "*/10 * * * *",
                "curl -fsS http://127.0.0.1/ >/dev/null && echo ok",
            ),
        ];

        let text = render(&layout, &slug(), "www-data", &jobs);
        assert_eq!(parse(&layout, &slug(), &text), jobs);
    }

    #[test]
    fn parse_skips_settings_and_keeps_hand_written_lines() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let text = "\
SHELL=/bin/sh
PATH=/usr/bin:/bin
MAILTO=\"\"
# a free comment
# job: written
15 4 * * * www-data /usr/bin/true
7 1 * * * www-data /usr/bin/false >> '/tmp/elsewhere.log' 2>&1
";
        let jobs = parse(&layout, &slug(), text);
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].name, "written");
        assert_eq!(jobs[0].command, "/usr/bin/true");
        // No `# job:` comment: the job still shows up under a generated name.
        assert_eq!(jobs[1].name, "job-2");
        assert!(jobs[1].command.contains(">> '/tmp/elsewhere.log' 2>&1"));
    }

    #[test]
    fn store_load_and_delete_roundtrip() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let user = own_uid(dir.path());
        let jobs = vec![job("nightly", "0 3 * * *", "true")];

        store(&layout, &slug(), &user, &jobs).unwrap();

        let path = layout.cron_file(&slug());
        assert!(path.is_file());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "cron ignores files with a different mode");
        assert_eq!(load(&layout, &slug()).unwrap(), jobs);
        assert!(layout.cron_log(&slug()).is_file());

        store(&layout, &slug(), &user, &[]).unwrap();
        assert!(!path.exists());
        assert!(load(&layout, &slug()).unwrap().is_empty());
    }

    #[test]
    fn store_refuses_more_jobs_than_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let jobs: Vec<CronJob> = (0..=MAX_JOBS)
            .map(|index| job(&format!("j{index}"), "0 0 * * *", "true"))
            .collect();

        let err = store(&layout, &slug(), "0", &jobs).unwrap_err();
        assert!(err.to_string().contains("höchstens"), "got: {err}");
        assert!(!layout.cron_file(&slug()).exists());
    }

    #[test]
    fn load_without_a_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&layout(dir.path()), &slug()).unwrap().is_empty());
    }
}
