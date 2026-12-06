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
//!
//! ## What one run leaves behind
//!
//! A line that only says `php artisan schedule:run` looks the same whether the
//! job succeeded an hour ago or has failed since March. The rendered line
//! therefore wraps every command in three things:
//!
//! ```text
//! cd '<current>' && flock -n '<lock>' /bin/sh -c '<payload>' >> '<log>' 2>&1
//! ```
//!
//! * **`flock -n`** — a run that is still going keeps its lock, so the next
//!   tick skips the job instead of stacking a second copy on top of it. A
//!   skipped tick writes nothing at all; "no line" is the honest answer there,
//!   whereas a recorded failure would be a lie.
//! * **`kodimans-start=<stamp> <name>`** before and
//!   **`kodimans-exit=<code> <stamp> <name>`** after the command — two lines
//!   inside the same `sh`, so a finished run is a pair and a run that was
//!   killed is a lone start. [`states`] turns that into "last exit 0 four
//!   minutes ago", "running since four minutes" or "died without an end".
//! * **The command stays the command.** The payload is quoted with
//!   `shell_quote`, so `$(…)`, `&&` and pipes keep working exactly as the
//!   person who typed them expects.
//!
//! Files written by an older panel version carry the plain command plus the
//! old `; echo "kodimans-exit=…"` suffix. [`parse`] still reads them, and the
//! next save rewrites them in the new shape — that is the whole migration.

use panel_core::Slug;

use std::collections::BTreeMap;

use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::nginx::write_atomic;
use crate::systemcron::Run;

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
            "{} {} {}\n",
            job.schedule,
            user,
            line(layout, slug, &job.name, &job.command)
        ));
    }

    out
}

/// The whole command part of one line, without schedule and user.
fn line(layout: &Layout, slug: &Slug, name: &str, command: &str) -> String {
    let (head, tail) = wrapper(layout, slug, name);
    format!(
        "{head}{}{tail}",
        shell_quote(&escape_percent(&payload(name, command)))
    )
}

/// `cd '<current>' && flock -n '<lock>' /bin/sh -c ` … ` >> '<log>' 2>&1`
///
/// Split out so [`parse`] can take exactly this off a rendered line again,
/// instead of guessing where a wrapper ends and a command begins.
fn wrapper(layout: &Layout, slug: &Slug, name: &str) -> (String, String) {
    let lock = shell_quote(&layout.cron_lock(slug, name).display().to_string());
    let log = shell_quote(&layout.cron_log(slug).display().to_string());
    (
        format!(
            "cd {} && flock -n {} /bin/sh -c ",
            docroot(layout, slug),
            lock
        ),
        format!(" >> {log} 2>&1"),
    )
}

/// Prefix and suffix the wrapper shell adds around the operator's command.
///
/// `printf` instead of `echo` because a name is validated but a stamp is not
/// worth trusting to `echo`'s escape rules. `rc=$?` captures the status of the
/// command that just ran — after the start marker, so the marker cannot eat it.
fn payload(name: &str, command: &str) -> String {
    let (prefix, suffix) = payload_wrapper(name);
    format!("{prefix}{command}{suffix}")
}

/// The two halves of [`payload`], so [`parse`] can strip them again.
fn payload_wrapper(name: &str) -> (String, String) {
    let prefix = format!("printf \"kodimans-start=%s {name}\\n\" \"$(date -u +%FT%TZ)\"; ");
    let suffix = format!(
        "; rc=$?; printf \"kodimans-exit=%s %s {name}\\n\" \"$rc\" \"$(date -u +%FT%TZ)\"; exit $rc"
    );
    (prefix, suffix)
}

/// `\%` for every `%`: cron turns an unescaped `%` into a newline and an
/// escaped one back into `%`, so the shell sees the timestamp format we wrote.
///
/// Only the wrapper's own `%` is escaped — [`validate_command`] rejects a `%`
/// in the command itself.
fn escape_percent(text: &str) -> String {
    text.replace('%', "\\%")
}

/// The reverse, for [`parse`]: cron has done its unescaping, the file has not.
fn unescape_percent(text: &str) -> String {
    text.replace("\\%", "%")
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
/// the five schedule fields and the user. The wrapper around the command is
/// taken off again; a line without it — written by an older panel version or by
/// hand — keeps its command as it stands.
pub fn parse(layout: &Layout, slug: &Slug, content: &str) -> Vec<CronJob> {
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

        // A nameless (or invalid) hand-written line still shows up, so it can
        // be deleted instead of silently disappearing.
        let name = match pending.as_deref().map(validate_name) {
            Some(Ok(name)) => name,
            _ => format!("job-{}", jobs.len() + 1),
        };

        let Some(command) = unwrap_rendered(layout, slug, &name, rest)
            .or_else(|| legacy_command(layout, slug, rest))
        else {
            continue;
        };

        jobs.push(CronJob {
            name,
            schedule,
            command,
        });
        pending = None;
    }

    jobs
}

/// Take the wrapper of [`render`] off a rendered line; `None` for any other
/// shape, so a hand-written line falls through to [`legacy_command`].
fn unwrap_rendered(layout: &Layout, slug: &Slug, name: &str, rest: &str) -> Option<String> {
    let (head, tail) = wrapper(layout, slug, name);
    let inner = rest
        .strip_prefix(head.as_str())?
        .strip_suffix(tail.as_str())?;
    // The file holds what cron reads: `\%`. The shell sees `%` again, which is
    // what the wrapper's own halves are written in.
    let payload = unescape_percent(&shell_unquote(inner)?);

    let (prefix, suffix) = payload_wrapper(name);
    let command = payload.strip_prefix(&prefix)?.strip_suffix(&suffix)?.trim();
    (!command.is_empty()).then(|| command.to_string())
}

/// The shape older panel versions wrote: `cd '<current>' && <command> >> <log>`,
/// followed by an `echo` that appended the exit code.
fn legacy_command(layout: &Layout, slug: &Slug, rest: &str) -> Option<String> {
    let redirect = format!(
        " >> {} 2>&1",
        shell_quote(&layout.cron_log(slug).display().to_string())
    );
    let prefix = format!("cd {} && ", docroot(layout, slug));

    let rest = rest
        .split("; echo \"kodimans-exit=$? ")
        .next()
        .unwrap_or(rest)
        .trim();
    let command = rest.strip_suffix(&redirect).unwrap_or(rest).trim();
    let command = command.strip_prefix(&prefix).unwrap_or(command).trim();
    (!command.is_empty()).then(|| command.to_string())
}

/// Reverse of [`shell_quote`]: `'…'` with every `'` written as `'\''`.
fn shell_unquote(text: &str) -> Option<String> {
    let body = text.trim().strip_prefix('\'')?.strip_suffix('\'')?;

    let mut out = String::with_capacity(body.len());
    let mut rest = body;
    while let Some(index) = rest.find('\'') {
        out.push_str(&rest[..index]);
        rest = rest[index..].strip_prefix("'\\''")?;
    }
    out.push_str(rest);
    Some(out)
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

/// The last `limit` finished runs of this site's jobs, oldest first.
///
/// Cron itself only mails output; the wrapper appends one
/// `kodimans-start=…` and one `kodimans-exit=…` line per run (see [`render`]),
/// and this function pairs them back into one [`Run`]. A job written by an
/// older panel version has no start line, which means "no duration known",
/// not "no run".
pub fn runs(layout: &Layout, slug: &Slug, limit: usize) -> Vec<Run> {
    history(layout, slug, limit).0
}

/// How much of the log is read from the end.
///
/// A job that prints a megabyte per run still leaves its markers in the last
/// few kilobytes; reading a year of output on every ten-minute scan (and on
/// every page view) would be slow for nothing. The first line of a cut is
/// usually partial and simply does not parse as a marker.
const LOG_TAIL: u64 = 256 * 1024;

/// The newest part of the site's run log; empty when there is none.
fn log_tail(layout: &Layout, slug: &Slug) -> String {
    use std::io::{Read as _, Seek as _, SeekFrom};

    let path = layout.cron_log(slug);
    let Ok(mut file) = std::fs::File::open(&path) else {
        return String::new();
    };
    let length = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    if length > LOG_TAIL && file.seek(SeekFrom::Start(length - LOG_TAIL)).is_err() {
        return String::new();
    }

    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return String::new();
    }
    // The cut can split a UTF-8 sequence; a replacement character beats
    // dropping the whole tail.
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Finished runs (oldest first) and, per job name, the start stamp of a run
/// whose end never reached the log.
fn history(layout: &Layout, slug: &Slug, limit: usize) -> (Vec<Run>, BTreeMap<String, String>) {
    let content = log_tail(layout, slug);
    if content.is_empty() {
        return (Vec::new(), BTreeMap::new());
    }

    let mut runs: Vec<Run> = Vec::new();
    let mut open: BTreeMap<String, String> = BTreeMap::new();

    for line in content.lines() {
        match event(line) {
            Some(Event::Start { name, at }) => {
                // A second start without an end means the previous run never
                // reported back; the newer stamp is the one that matters.
                open.insert(name, at);
            }
            Some(Event::End(mut run)) => {
                if let Some(started) = open.remove(&run.name) {
                    run.duration_secs = duration(&started, &run.at);
                    run.started = Some(started);
                }
                runs.push(run);
            }
            None => {}
        }
    }

    if runs.len() > limit {
        runs.drain(..runs.len() - limit);
    }
    (runs, open)
}

/// One line of the run log, as far as this module cares.
enum Event {
    /// `kodimans-start=<stamp> <name>`
    Start { name: String, at: String },
    /// `kodimans-exit=<code> <stamp> <name>`
    End(Run),
}

fn event(line: &str) -> Option<Event> {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix("kodimans-start=") {
        let mut parts = rest.split_whitespace();
        let at = parts.next()?.to_string();
        let name = validate_name(parts.next()?).ok()?;
        return Some(Event::Start { name, at });
    }
    crate::systemcron::parse_run(line).map(Event::End)
}

/// Seconds between two stamps; `None` when either is unreadable or the clock
/// went backwards (a stamp in the future, e.g. after a manual edit).
fn duration(started: &str, ended: &str) -> Option<i64> {
    let seconds = stamp_secs(ended)?.checked_sub(stamp_secs(started)?)?;
    (seconds >= 0).then_some(seconds)
}

/// Seconds since the Unix epoch for the `2026-12-01T03:00:00Z` stamps the
/// wrapper writes (`date -u +%FT%TZ`).
///
/// Civil date to day number with Howard Hinnant's `days_from_civil`: UTC needs
/// no leap-second table here, and a stamp that does not parse is `None` rather
/// than a guess.
pub fn stamp_secs(stamp: &str) -> Option<i64> {
    let body = stamp.trim().strip_suffix('Z')?;
    let (date, time) = body.split_once('T')?;

    let mut fields = date.split('-');
    let year: i64 = fields.next()?.parse().ok()?;
    let month: i64 = fields.next()?.parse().ok()?;
    let day: i64 = fields.next()?.parse().ok()?;
    if fields.next().is_some() {
        return None;
    }

    let mut fields = time.split(':');
    let hour: i64 = fields.next()?.parse().ok()?;
    let minute: i64 = fields.next()?.parse().ok()?;
    let second: i64 = fields.next()?.parse().ok()?;
    if fields.next().is_some() {
        return None;
    }

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..61).contains(&second)
    {
        return None;
    }

    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;

    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// What the log and the lock say about one job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobState {
    pub name: String,
    /// Newest finished run, if the log has one.
    pub last: Option<Run>,
    /// Runs in a row that ended with a non-zero code, counting from the newest.
    pub failures: u32,
    /// Start stamp of a run that has not ended yet.
    pub open_since: Option<String>,
    /// How long that run has been going, from `now`.
    pub open_for_secs: Option<i64>,
    /// A start without an end whose lock is free: the process died mid-run
    /// (killed, OOM) or the host rebooted. Neither "running" nor "ok".
    pub aborted: bool,
}

/// How many runs one status pass looks at. Two dozen is far more than the two
/// failures the alert needs and keeps the pass cheap on a long log.
const HISTORY_LIMIT: usize = 24;

/// State of every job in `jobs`, in the same order.
///
/// Read-only over the log, the lock files and `now`: no host, no cron run, no
/// panel database — which is what makes the thresholds testable.
pub fn states(layout: &Layout, slug: &Slug, jobs: &[CronJob], now: i64) -> Vec<JobState> {
    let (runs, open) = history(layout, slug, HISTORY_LIMIT);

    jobs.iter()
        .map(|job| {
            let mut last: Option<Run> = None;
            let mut failures = 0;
            for run in runs.iter().rev().filter(|run| run.name == job.name) {
                if last.is_none() {
                    last = Some(run.clone());
                }
                if run.code == 0 {
                    break;
                }
                failures += 1;
            }

            let open_since = open.get(&job.name).cloned();
            // A start without an end only means "running" while the lock is
            // held: a killed process leaves the start behind forever.
            let held = running(layout, slug, &job.name);
            let open_for_secs = match (&open_since, held) {
                (Some(start), true) => stamp_secs(start).map(|start| now.saturating_sub(start)),
                _ => None,
            };

            JobState {
                name: job.name.clone(),
                last,
                failures,
                aborted: open_since.is_some() && !held,
                open_since,
                open_for_secs,
            }
        })
        .collect()
}

/// Whether the job's lock is held right now.
///
/// The same question the wrapper asks — an exclusive `flock` on the same file —
/// asked through `File::try_lock`, which is `flock(2)` on Unix. A missing file
/// means the job never ran under this name.
pub fn running(layout: &Layout, slug: &Slug, name: &str) -> bool {
    use std::fs::TryLockError;

    let Ok(file) = std::fs::File::open(layout.cron_lock(slug, name)) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::WouldBlock) => true,
        // A filesystem without locks cannot answer; claiming "running" would
        // be worse than leaving the page with the log line it already has.
        Err(TryLockError::Error(_)) => false,
    }
}

/// Write the job list, or delete the file when the list is empty.
///
/// `user` is the account the jobs run as; the log file is created and handed to
/// it, so output redirection works without loosening a system directory. The
/// lock file per job is created here too — it has to exist before cron runs the
/// line, because the wrapper only takes a lock, it never creates one.
pub fn store(layout: &Layout, slug: &Slug, user: &str, jobs: &[CronJob]) -> Result<()> {
    if jobs.len() > MAX_JOBS {
        return Err(SystemError::Invalid(format!(
            "Pro Site sind höchstens {MAX_JOBS} Cronjobs möglich."
        )));
    }

    let path = layout.cron_file(slug);
    if jobs.is_empty() {
        let _ = std::fs::remove_dir_all(layout.cron_state.join(slug.as_str()));
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(SystemError::io(&path, err)),
        };
    }

    ensure_log(layout, slug, user)?;
    ensure_locks(layout, slug, user, jobs)?;
    write_atomic(&path, &render(layout, slug, user, jobs))
}

/// Create one lock file per job and drop the ones whose job is gone.
///
/// The wrapper opens the file and takes an exclusive `flock` on it, so the file
/// has to exist *before* cron runs the line and has to be readable for the job
/// user. `0640 root:<group of user>` is the normal case; without a group for
/// that account the file stays world-readable (`0644`) — the lock says "a run
/// is in progress", which is not a secret, and an unreadable file would mean a
/// job that never starts again.
fn ensure_locks(layout: &Layout, slug: &Slug, user: &str, jobs: &[CronJob]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::fs::PermissionsExt as _;

    let dir = layout.cron_state.join(slug.as_str());
    std::fs::create_dir_all(&dir).map_err(|e| SystemError::io(&dir, e))?;
    let gid = crate::users::resolve_gid(user).ok();

    for job in jobs {
        let path = layout.cron_lock(slug, &job.name);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o640)
            .open(&path)
            .map_err(|e| SystemError::io(&path, e))?;
        drop(file);

        // Idempotent for an existing file: a lock that once got `0644` because
        // the account was unknown has to become private again.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
            .map_err(|e| SystemError::io(&path, e))?;
        if let Some(gid) = gid {
            if crate::users::chown_owner(&path, 0, Some(gid)).is_err() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                    .map_err(|e| SystemError::io(&path, e))?;
            }
        } else {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| SystemError::io(&path, e))?;
        }
    }

    // A removed job must not leave a lock behind: the next job with the same
    // name would otherwise start out looking "still running".
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "lock") {
                continue;
            }
            let name = path.file_stem().and_then(|stem| stem.to_str());
            if name.is_some_and(|name| !jobs.iter().any(|job| job.name == name)) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    Ok(())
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

    /// Write the site's run log, creating the directory if needed.
    fn write_log(layout: &Layout, content: &str) {
        std::fs::create_dir_all(&layout.cron_logs).unwrap();
        std::fs::write(layout.cron_log(&slug()), content).unwrap();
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
    fn render_wraps_each_job_in_a_lock_and_two_markers() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let jobs = [job("nightly", "0 3 * * *", "php artisan schedule:run")];

        let text = render(&layout, &slug(), "www-data", &jobs);
        assert!(text.starts_with(MARKER), "got: {text}");
        assert!(text.contains("# Site: demo"));
        assert!(text.contains("SHELL=/bin/sh"));
        assert!(text.contains("MAILTO=\"\""));
        assert!(text.contains("# job: nightly"));

        let line = text
            .lines()
            .find(|line| line.starts_with("0 3 "))
            .unwrap_or_else(|| panic!("no job line in: {text}"));
        let current = shell_quote(&layout.current_link(&slug()).display().to_string());
        let lock = shell_quote(&layout.cron_lock(&slug(), "nightly").display().to_string());
        let log = shell_quote(&layout.cron_log(&slug()).display().to_string());

        assert!(
            line.starts_with(&format!(
                "0 3 * * * www-data cd {current} && flock -n {lock} /bin/sh -c '"
            )),
            "got: {line}"
        );
        assert!(line.ends_with(&format!(" >> {log} 2>&1")), "got: {line}");
        // Start and end marker, both with cron's escaped `%`.
        assert!(line.contains("kodimans-start=\\%s nightly"), "got: {line}");
        assert!(
            line.contains("kodimans-exit=\\%s \\%s nightly"),
            "got: {line}"
        );
        assert!(line.contains("; php artisan schedule:run;"), "got: {line}");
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
    fn a_line_from_an_older_panel_version_keeps_its_command() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let current = shell_quote(&layout.current_link(&slug()).display().to_string());
        let log = shell_quote(&layout.cron_log(&slug()).display().to_string());
        let text = format!(
            "# job: nightly\n0 3 * * * www-data cd {current} && php artisan schedule:run \
             >> {log} 2>&1; echo \"kodimans-exit=$? $(date -u +\\%FT\\%TZ) nightly\" >> {log}\n"
        );

        let jobs = parse(&layout, &slug(), &text);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].command, "php artisan schedule:run");
    }

    #[test]
    fn stamps_are_seconds_since_the_epoch() {
        assert_eq!(stamp_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(stamp_secs("2026-12-01T03:00:00Z"), Some(1_796_094_000));
        // A leap day, so the day count is not just 365 per year.
        assert_eq!(stamp_secs("2024-02-29T12:34:56Z"), Some(1_709_210_096));

        for bad in [
            "",
            "2026-12-01",
            "2026-13-01T00:00:00Z",
            "2026-12-01T24:00:00Z",
            "2026-12-01T00:00:00",
            "2026-12-01T00:00:00Zx",
        ] {
            assert_eq!(stamp_secs(bad), None, "accepted {bad:?}");
        }
    }

    #[test]
    fn a_run_pairs_its_start_with_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        write_log(
            &layout,
            "some output\n\
             kodimans-start=2026-12-01T03:00:00Z nightly\n\
             more output\n\
             kodimans-exit=0 2026-12-01T03:00:12Z nightly\n",
        );

        let paired = runs(&layout, &slug(), 10);
        assert_eq!(paired.len(), 1);
        assert_eq!(paired[0].started.as_deref(), Some("2026-12-01T03:00:00Z"));
        assert_eq!(paired[0].duration_secs, Some(12));
        // An exit line without a start (an older job) still counts as a run.
        write_log(&layout, "kodimans-exit=3 2026-12-01T04:00:00Z nightly\n");
        let alone = runs(&layout, &slug(), 10);
        assert_eq!(alone.len(), 1);
        assert_eq!(alone[0].code, 3);
        assert_eq!(alone[0].duration_secs, None);
    }

    #[test]
    fn states_count_failures_in_a_row_and_stop_at_the_first_success() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let job = job("nightly", "0 3 * * *", "true");

        write_log(
            &layout,
            "kodimans-start=2026-12-01T03:00:00Z nightly\n\
             kodimans-exit=1 2026-12-01T03:00:10Z nightly\n\
             kodimans-start=2026-12-02T03:00:00Z nightly\n\
             kodimans-exit=2 2026-12-02T03:00:30Z nightly\n",
        );
        let state = states(&layout, &slug(), std::slice::from_ref(&job), 0).remove(0);
        assert_eq!(state.failures, 2);
        assert_eq!(state.last.as_ref().map(|run| run.code), Some(2));
        assert_eq!(
            state.last.as_ref().and_then(|run| run.duration_secs),
            Some(30)
        );
        assert!(state.open_since.is_none());
        assert!(!state.aborted);

        write_log(
            &layout,
            "kodimans-start=2026-12-01T03:00:00Z nightly\n\
             kodimans-exit=1 2026-12-01T03:00:10Z nightly\n\
             kodimans-start=2026-12-02T03:00:00Z nightly\n\
             kodimans-exit=0 2026-12-02T03:00:30Z nightly\n",
        );
        let state = states(&layout, &slug(), std::slice::from_ref(&job), 0).remove(0);
        assert_eq!(state.failures, 0);
        assert_eq!(state.last.as_ref().map(|run| run.code), Some(0));
    }

    #[test]
    fn an_open_start_is_running_only_while_the_lock_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let job = job("nightly", "0 3 * * *", "true");
        let started = 1_796_094_000; // 2026-12-01T03:00:00Z

        write_log(&layout, "kodimans-start=2026-12-01T03:00:00Z nightly\n");
        let state = states(&layout, &slug(), std::slice::from_ref(&job), started + 240).remove(0);
        assert!(state.open_since.is_some());
        assert!(
            state.aborted,
            "a start without an end and without a lock is a dead run"
        );
        assert!(state.open_for_secs.is_none());

        // The lock file is what `store` creates; hold it the way cron's child
        // would. Only Linux reports a lock held by another open file of the
        // same process, and only there can this test see the difference.
        let lock = layout.cron_lock(&slug(), "nightly");
        std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
        let file = std::fs::File::create(&lock).unwrap();
        if file.try_lock().is_ok() {
            #[cfg(target_os = "linux")]
            {
                let state =
                    states(&layout, &slug(), std::slice::from_ref(&job), started + 240).remove(0);
                assert!(!state.aborted, "the lock is held, so the run is alive");
                assert_eq!(state.open_for_secs, Some(240));
                assert!(running(&layout, &slug(), "nightly"));
            }
            let _ = file.unlock();
        }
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
        // The wrapper only takes a lock, it never creates one.
        assert!(
            layout.cron_lock(&slug(), "nightly").is_file(),
            "store has to create the lock file before cron runs the line"
        );

        store(&layout, &slug(), &user, &[]).unwrap();
        assert!(!path.exists());
        assert!(load(&layout, &slug()).unwrap().is_empty());
        assert!(
            !layout.cron_state.join("demo").exists(),
            "an empty job list leaves no locks behind"
        );
    }

    #[test]
    fn a_renamed_job_does_not_keep_the_old_lock() {
        let dir = tempfile::tempdir().unwrap();
        let layout = layout(dir.path());
        let user = own_uid(dir.path());

        store(
            &layout,
            &slug(),
            &user,
            &[job("nightly", "0 3 * * *", "true")],
        )
        .unwrap();
        let old = layout.cron_lock(&slug(), "nightly");
        assert!(old.is_file());

        store(
            &layout,
            &slug(),
            &user,
            &[job("evening", "0 21 * * *", "true")],
        )
        .unwrap();
        assert!(!old.exists(), "the lock of a removed job has to go");
        assert!(layout.cron_lock(&slug(), "evening").is_file());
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
