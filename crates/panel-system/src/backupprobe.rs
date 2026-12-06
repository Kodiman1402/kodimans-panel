//! The restore probe: a backup that cannot be played back is not one.
//!
//! `panel-backup` writes four files per run; nobody notices a broken archive
//! until the day it is needed. This module reads the newest file of each kind
//! and answers one question per part: *would a restore from this work?*
//!
//! * **Read-only, and never unpacked.** Every archive is streamed through
//!   `gzip` + `tar` and each entry is read to the end — a truncated gzip stream
//!   and a tar that ends mid-file both fail here. Nothing is written to disk, so
//!   a probe cannot fill the host it is supposed to protect, and the order of
//!   the entries does not matter.
//! * **The active release, not the whole tree.** Hashing every release of every
//!   site would cost gigabytes per week for a statement nobody needs. The probe
//!   takes the release the archived `current` symlink points at (or the newest
//!   one, like [`crate::restore`]) and compares *its* files against the
//!   manifest the panel wrote at deploy time ([`crate::integrity`]).
//! * **The database copy is opened, not trusted.** A `.db` snapshot is a plain
//!   SQLite file; the header, the page size and the page count must agree with
//!   the file size. When the `sqlite3` CLI is installed the probe also asks it
//!   for `PRAGMA integrity_check` — the helper uses the same tool, so a host
//!   that can write a backup can also verify one.
//!
//! The result lands in `<root>/backup-probe.json` (`0600`, atomic rename). It is
//! a file and not a database column on purpose: the probe runs in `paneld`, and
//! `paneld` never opens `panel.db` — the same split as `<stats>/<slug>.quota`.
//!
//! What the probe does **not** prove: that the nginx configuration still parses
//! against the installed nginx, that a package is installed, or that the
//! database opens in the version `panel-web` builds against. It proves the bytes
//! are there, complete, and unchanged since the deploy wrote the manifest.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backup::{self, BackupKind};
use crate::error::{Result, SystemError};
use crate::integrity::Manifest;

/// File name of the state file below `<root>`.
pub const STATE_FILE: &str = "backup-probe.json";

/// How often a probe is due: weekly. The copies are rewritten nightly, so a
/// week is early enough to catch a broken helper and late enough to be cheap.
pub const INTERVAL_SECS: i64 = 7 * 24 * 60 * 60;

/// Age at which the last probe stops counting as evidence: eight days leave one
/// day of slack for a host that was off during the scheduled run.
pub const STALE_SECS: i64 = 8 * 24 * 60 * 60;

/// Largest accepted number of entries in one archive — the same cap as the
/// site restore, so a decompression bomb stops here instead of in memory.
pub const MAX_ENTRIES: usize = 200_000;

/// Largest total number of bytes the probe decompresses and hashes.
///
/// A manifest covers at most 512 MiB per site ([`crate::integrity::MAX_BYTES`]);
/// one gibibyte leaves room for two such sites and keeps a probe short. Beyond
/// it the probe stops with a clear problem line instead of running for an hour.
pub const MAX_BYTES: u64 = 1024 * 1024 * 1024;

/// Most problems one report carries; the counters stay complete.
pub const MAX_PROBLEMS: usize = 20;

/// How one part of the backup fared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    /// Read completely and consistent.
    Ok,
    /// Present, but the probe found something wrong.
    Failed,
    /// No file of this kind is in the directory.
    Missing,
}

impl ProbeStatus {
    /// Lowercase word for the report and the page.
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeStatus::Ok => "ok",
            ProbeStatus::Failed => "failed",
            ProbeStatus::Missing => "missing",
        }
    }
}

/// One part of the backup and what the probe made of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartResult {
    pub kind: BackupKind,
    /// Name of the file that was read, `None` when the part is missing.
    pub file: Option<String>,
    pub status: ProbeStatus,
    /// One sentence for the page: what was checked, or why it failed.
    pub detail: String,
}

/// Result of one probe run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    /// Unix seconds of the run.
    pub at: i64,
    /// True when no part failed and nothing is missing.
    pub ok: bool,
    pub duration_secs: u64,
    /// The directory that was probed.
    pub dir: PathBuf,
    pub parts: Vec<PartResult>,
    /// Sites with an active release in the website archive.
    pub sites: usize,
    /// Of those: sites whose active release could be checked against a manifest.
    pub releases: usize,
    /// Files whose SHA-256 matched the manifest.
    pub files: usize,
    /// Bytes of those files.
    pub bytes: u64,
    /// Sites the probe skipped on purpose (no manifest, no `current`, too many).
    pub skipped: usize,
    /// What went wrong, up to [`MAX_PROBLEMS`].
    pub problems: Vec<String>,
}

impl Report {
    /// The last probe found a problem.
    pub fn failed(&self) -> bool {
        !self.ok
    }

    /// True when the probe is older than [`STALE_SECS`] at `now`.
    pub fn stale(&self, now: i64) -> bool {
        now.saturating_sub(self.at) > STALE_SECS
    }

    /// One line for the notifier: what was checked, or the first problem.
    pub fn summary(&self) -> String {
        if self.ok {
            format!(
                "{} Site(s) aus dem Backup geprüft, {} Dateien, {} Bytes — alle Prüfsummen stimmen",
                self.releases, self.files, self.bytes
            )
        } else if self.problems.is_empty() {
            "Die Restore-Probe ist fehlgeschlagen".to_string()
        } else {
            format!("Die Restore-Probe ist fehlgeschlagen: {}", self.problems[0])
        }
    }
}

/// `<root>/backup-probe.json`.
pub fn state_path(root: &Path) -> PathBuf {
    root.join(STATE_FILE)
}

/// The last report, `None` when the probe never ran.
///
/// A broken or half-written file counts as "never ran": the page shows the
/// button instead of an error nobody can act on, and the next run overwrites it.
pub fn read_state(root: &Path) -> Option<Report> {
    let raw = std::fs::read(state_path(root)).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Write the report atomically: `…tmp` + `rename`, mode `0600`.
///
/// The file names the backup directory and the sites it covers — root only, in
/// the same directory as `notify.json`.
pub fn write_state(root: &Path, report: &Report) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let path = state_path(root);
    let tmp = path.with_extension("json.tmp");
    let raw = serde_json::to_vec_pretty(report)
        .map_err(|err| SystemError::Other(format!("cannot encode the probe report: {err}")))?;
    std::fs::write(&tmp, &raw).map_err(|err| SystemError::io(&tmp, err))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|err| SystemError::io(&tmp, err))?;
    std::fs::rename(&tmp, &path).map_err(|err| SystemError::io(&path, err))
}

/// The four parts a complete backup holds, in the order the page shows them.
pub const KINDS: [BackupKind; 4] = [
    BackupKind::Database,
    BackupKind::PaneldEtc,
    BackupKind::NginxSites,
    BackupKind::Www,
];

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// Run the probe over `dir`.
///
/// Never returns an error: an unreadable directory, a truncated archive and a
/// missing part are statements about the backup, and a report that cannot be
/// written is worse than one that says "broken".
pub fn run(dir: &Path) -> Report {
    let started = Instant::now();
    let mut report = Report {
        at: unix_now(),
        dir: dir.to_path_buf(),
        ..Report::default()
    };

    let files = match backup::list(dir) {
        Ok(files) => files,
        Err(err) => {
            report
                .problems
                .push(format!("`{}` lässt sich nicht lesen: {err}", dir.display()));
            report.parts = KINDS
                .iter()
                .map(|kind| PartResult {
                    kind: *kind,
                    file: None,
                    status: ProbeStatus::Missing,
                    detail: "Das Backup-Verzeichnis ist nicht lesbar.".to_string(),
                })
                .collect();
            report.duration_secs = started.elapsed().as_secs();
            return report;
        }
    };

    let mut budget = MAX_BYTES;
    for kind in KINDS {
        let Some(file) = files.iter().find(|file| file.kind == kind) else {
            report.parts.push(PartResult {
                kind,
                file: None,
                status: ProbeStatus::Missing,
                detail: format!("Kein `{}`-Teil im Verzeichnis.", label(kind)),
            });
            report.problems.push(format!(
                "Für `{}` liegt keine Sicherung im Verzeichnis.",
                label(kind)
            ));
            continue;
        };

        let path = dir.join(&file.name);
        let (status, detail) = match kind {
            BackupKind::Database => check_database(&path),
            BackupKind::PaneldEtc | BackupKind::NginxSites => check_config(&path, kind),
            BackupKind::Www => {
                let counts = check_www(&path, &mut budget);
                report.sites = counts.sites;
                report.releases = counts.releases;
                report.files = counts.files;
                report.bytes = counts.bytes;
                report.skipped = counts.skipped;
                for problem in &counts.problems {
                    report.problems.push(problem.clone());
                }
                (counts.status.unwrap_or(ProbeStatus::Failed), counts.detail)
            }
            BackupKind::Other => (ProbeStatus::Missing, String::new()),
        };

        if status == ProbeStatus::Failed && problems_room(&report) {
            report.problems.push(format!("{}: {detail}", label(kind)));
        }
        report.parts.push(PartResult {
            kind,
            file: Some(file.name.clone()),
            status,
            detail,
        });
    }

    report.problems.truncate(MAX_PROBLEMS);
    report.ok = report.problems.is_empty()
        && report
            .parts
            .iter()
            .all(|part| part.status == ProbeStatus::Ok);
    report.duration_secs = started.elapsed().as_secs();
    report
}

fn problems_room(report: &Report) -> bool {
    report.problems.len() < MAX_PROBLEMS
}

/// German label for a part; the same words `panel-web` and `hostrestore` use.
pub fn label(kind: BackupKind) -> &'static str {
    match kind {
        BackupKind::Database => "Datenbank",
        BackupKind::PaneldEtc => "Einstellungen und Zertifikate",
        BackupKind::NginxSites => "nginx-Sites",
        BackupKind::Www => "Web-Verzeichnisse",
        BackupKind::Other => "unbekannt",
    }
}

/// `SQLite format 3\0` — the 16-byte magic of every SQLite file.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Largest manifest the probe reads out of the website archive (8 MiB).
///
/// A manifest of 20 000 files with 64 hex characters each is about 3 MiB; the
/// cap keeps a crafted archive from turning into memory pressure.
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

/// Open an archive for streaming: no extraction, just the entry sequence.
fn open(path: &Path) -> Result<tar::Archive<GzDecoder<std::io::BufReader<std::fs::File>>>> {
    let file = std::fs::File::open(path).map_err(|err| SystemError::io(path, err))?;
    Ok(tar::Archive::new(GzDecoder::new(std::io::BufReader::new(
        file,
    ))))
}

/// `name` without a leading `./`, split into its components; `None` when it is
/// not a safe relative path.
///
/// The helper archives with `tar -C <dir> -czf … .`, so every name starts with
/// `./`, and `tar` writes every directory as its own entry with a trailing
/// slash — `./`, `paneld/`, `nginx/sites-available/`. Those entries carry no
/// path of their own, so for a directory the empty result is the archive root
/// and a trailing slash is dropped; for a file both stay rejected, because a
/// name that ends in `/` cannot be a file. Anything absolute, any `..` and any
/// empty component is rejected either way — the same gate the restore uses,
/// only here nothing is written at all.
fn clean_name(name: &str, is_dir: bool) -> Option<Vec<&str>> {
    if name.starts_with('/') {
        return None;
    }
    let name = name.strip_prefix("./").unwrap_or(name);
    let name = if is_dir {
        name.strip_suffix('/').unwrap_or(name)
    } else {
        name
    };
    if name.is_empty() || name == "." {
        return if is_dir { Some(Vec::new()) } else { None };
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return None;
    }
    Some(parts)
}

/// Check the newest database copy: header, page geometry, and — when the tool
/// is installed — `PRAGMA integrity_check`.
///
/// The helper takes the snapshot with `sqlite3 .backup` (or Python's
/// `Connection.backup`), so the copy is a self-contained file without a WAL.
/// Its header carries the page size and, when the "in-header size" flag is set,
/// the page count; both have to match the file size. That catches the two ways a
/// copy breaks in practice: a truncated write (disk full) and a file that is not
/// a database at all.
fn check_database(path: &Path) -> (ProbeStatus, String) {
    use std::io::Read;

    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            return (
                ProbeStatus::Failed,
                format!("`{}` lässt sich nicht lesen: {err}", path.display()),
            )
        }
    };
    if meta.len() < 100 {
        return (
            ProbeStatus::Failed,
            format!("nur {} Bytes — kein SQLite-Kopf", meta.len()),
        );
    }

    let mut header = [0u8; 100];
    if let Err(err) = std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut header)) {
        return (
            ProbeStatus::Failed,
            format!("`{}` lässt sich nicht lesen: {err}", path.display()),
        );
    }
    if &header[..16] != SQLITE_MAGIC {
        return (
            ProbeStatus::Failed,
            "kein SQLite-Kopf (`SQLite format 3`) — die Kopie ist keine Datenbank".to_string(),
        );
    }

    let raw_page_size = u16::from_be_bytes([header[16], header[17]]);
    let page_size = if raw_page_size == 1 {
        65_536
    } else {
        u64::from(raw_page_size)
    };
    if page_size < 512 || !page_size.is_power_of_two() {
        return (
            ProbeStatus::Failed,
            format!("unplausible Seitengröße {page_size} im Kopf"),
        );
    }

    // Bytes 24..28 and 92..96 carry the same counter when the page count in the
    // header is current. If they differ the header size is stale, and the probe
    // skips the arithmetic instead of inventing a verdict.
    let change_counter = u32::from_be_bytes([header[24], header[25], header[26], header[27]]);
    let valid_for = u32::from_be_bytes([header[92], header[93], header[94], header[95]]);
    let pages = u64::from(u32::from_be_bytes([
        header[28], header[29], header[30], header[31],
    ]));
    if change_counter == valid_for && pages > 0 {
        let expected = page_size * pages;
        if meta.len() != expected {
            return (
                ProbeStatus::Failed,
                format!(
                    "{} Bytes, der Kopf nennt {} ({} Seiten à {}) — die Kopie ist abgeschnitten",
                    meta.len(),
                    expected,
                    pages,
                    page_size
                ),
            );
        }
    }

    let pages = if pages > 0 {
        pages
    } else {
        meta.len() / page_size
    };
    match sqlite_integrity(path) {
        Ok(Some(_)) => (
            ProbeStatus::Ok,
            format!("Kopf und Größe stimmen ({pages} Seiten), `PRAGMA integrity_check` → ok"),
        ),
        Ok(None) => (
            ProbeStatus::Ok,
            format!("Kopf und Größe stimmen ({pages} Seiten); sqlite3 ist nicht installiert"),
        ),
        Err(problem) => (
            ProbeStatus::Failed,
            format!("`PRAGMA integrity_check` meldet: {problem}"),
        ),
    }
}

/// `Some(output)` when the check ran and passed, `None` when `sqlite3` is
/// missing, `Err` with the first line of the report otherwise.
fn sqlite_integrity(path: &Path) -> std::result::Result<Option<String>, String> {
    use std::process::Command;

    let output = match Command::new("sqlite3")
        .args(["-batch", "-readonly"])
        .arg(path)
        .arg("PRAGMA integrity_check;")
        .env("LC_ALL", "C")
        .output()
    {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("sqlite3 lässt sich nicht starten: {err}")),
    };

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() && stdout == "ok" {
        return Ok(Some(stdout));
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let first = if stdout.is_empty() {
        if stderr.is_empty() {
            format!("sqlite3 endete mit {}", output.status)
        } else {
            stderr
        }
    } else {
        stdout
    };
    Err(first.lines().next().unwrap_or_default().to_string())
}

/// Check one configuration archive: every entry is read to the end, every name
/// has to be a safe relative path, and the archive has to hold what the restore
/// of this part needs.
fn check_config(path: &Path, kind: BackupKind) -> (ProbeStatus, String) {
    let mut archive = match open(path) {
        Ok(archive) => archive,
        Err(err) => return (ProbeStatus::Failed, err.to_string()),
    };
    let entries = match archive.entries() {
        Ok(entries) => entries,
        Err(err) => {
            return (
                ProbeStatus::Failed,
                format!("`{}` ist kein tar.gz: {err}", path.display()),
            )
        }
    };

    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut skipped = 0usize;
    let mut wanted = false;

    for entry in entries {
        files += 1;
        if files > MAX_ENTRIES {
            return (
                ProbeStatus::Failed,
                format!("mehr als {MAX_ENTRIES} Einträge — kein brauchbares Archiv"),
            );
        }
        let mut entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                return (
                    ProbeStatus::Failed,
                    format!("Eintrag {files} ist unlesbar: {err}"),
                )
            }
        };
        let entry_type = entry.header().entry_type();
        let name = entry
            .path()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some(parts) = clean_name(&name, entry_type == tar::EntryType::Directory) else {
            return (
                ProbeStatus::Failed,
                format!("unsicherer Pfad `{name}` im Archiv"),
            );
        };

        if wants_path(kind, &parts) {
            wanted = true;
        }

        match entry_type {
            tar::EntryType::Regular | tar::EntryType::Continuous => {}
            tar::EntryType::Directory | tar::EntryType::Symlink => continue,
            _ => {
                skipped += 1;
                continue;
            }
        }
        // Read the content: a tar whose last entry is cut short fails here.
        match std::io::copy(&mut entry, &mut std::io::sink()) {
            Ok(count) => bytes += count,
            Err(err) => {
                return (
                    ProbeStatus::Failed,
                    format!("`{name}` ist abgeschnitten: {err}"),
                )
            }
        }
    }

    if files == 0 {
        return (ProbeStatus::Failed, "das Archiv ist leer".to_string());
    }
    if !wanted {
        let expected = if kind == BackupKind::PaneldEtc {
            "`paneld/` oder `kodimans/`"
        } else {
            "`nginx/sites-available/`"
        };
        return (ProbeStatus::Failed, format!("dem Archiv fehlt {expected}"));
    }

    let tail = if skipped == 0 {
        String::new()
    } else {
        format!(", {skipped} Sondereinträge übersprungen")
    };
    (
        ProbeStatus::Ok,
        format!("{files} Einträge gelesen, {bytes} Bytes{tail}"),
    )
}

/// Whether `parts` is something the restore of this part needs.
fn wants_path(kind: BackupKind, parts: &[&str]) -> bool {
    match kind {
        BackupKind::PaneldEtc => matches!(parts.first(), Some(&"paneld") | Some(&"kodimans")),
        // `tar -C /etc … nginx/sites-available` — the directory itself and
        // everything below it.
        BackupKind::NginxSites => {
            parts.len() >= 2 && parts[0] == "nginx" && parts[1] == "sites-available"
        }
        _ => false,
    }
}

/// What the website archive check found.
#[derive(Debug, Default)]
struct WwwCounts {
    status: Option<ProbeStatus>,
    detail: String,
    sites: usize,
    releases: usize,
    files: usize,
    bytes: u64,
    skipped: usize,
    problems: Vec<String>,
}

impl WwwCounts {
    /// A check that cannot say "restorable" says why.
    fn failed(mut self, problem: String) -> Self {
        self.status = Some(ProbeStatus::Failed);
        self.detail = problem.clone();
        self.problems.push(problem);
        self
    }
}

/// What the first pass over the website archive found.
#[derive(Debug, Default)]
struct WwwIndex {
    /// `<slug>/current` → release the symlink pointed at.
    active: BTreeMap<String, String>,
    /// `<slug>` → manifest of the active release.
    manifests: BTreeMap<String, Manifest>,
    /// `<slug>` → every release name in the archive.
    releases: BTreeMap<String, std::collections::BTreeSet<String>>,
}

/// Check the website archive: index it once, then hash the active release of
/// every site against the manifest the deploy wrote.
fn check_www(path: &Path, budget: &mut u64) -> WwwCounts {
    let mut counts = WwwCounts::default();

    let index = match index_www(path) {
        Ok(index) => index,
        Err(problem) => return counts.failed(problem),
    };

    counts.sites = index.releases.len();
    if index.releases.is_empty() {
        return counts.failed(format!(
            "`{}` enthält kein Release (`<slug>/releases/<release>/…`)",
            path.display()
        ));
    }

    // Per site: the release the archived `current` pointed at, else the newest
    // one — the same choice `restore::extract_site` makes.
    let mut jobs: Vec<(&str, &str, Option<&Manifest>)> = Vec::new();
    for (slug, releases) in &index.releases {
        let release = index
            .active
            .get(slug)
            .filter(|release| releases.contains(*release))
            .or_else(|| releases.iter().next_back());
        let Some(release) = release else { continue };
        let manifest = index
            .manifests
            .get(slug)
            .filter(|manifest| manifest.release == *release);
        jobs.push((slug.as_str(), release.as_str(), manifest));
    }

    let outcome = hash_active(path, &jobs, budget);
    counts.releases = jobs.iter().filter(|job| job.2.is_some()).count();
    counts.files = outcome.files;
    counts.bytes = outcome.bytes;
    counts.skipped = jobs.iter().filter(|job| job.2.is_none()).count();

    for slug in outcome.missing.iter().take(MAX_PROBLEMS) {
        counts.problems.push(format!("`{slug}` fehlt im Archiv"));
    }
    for row in outcome.mismatched.iter().take(MAX_PROBLEMS) {
        counts
            .problems
            .push(format!("`{row}` stimmt nicht mit dem Manifest überein"));
    }
    if outcome.budget_hit {
        counts.problems.push(format!(
            "Das Budget von {} Bytes ist erschöpft — der Rest des Archivs wurde nicht geprüft",
            MAX_BYTES
        ));
    }
    counts.problems.truncate(MAX_PROBLEMS);

    if !counts.problems.is_empty() {
        counts.status = Some(ProbeStatus::Failed);
        counts.detail = counts.problems[0].clone();
        return counts;
    }

    counts.status = Some(ProbeStatus::Ok);
    counts.detail = if counts.releases == 0 {
        format!(
            "{} Site(s) im Archiv, keine Manifeste — Prüfsummen nicht prüfbar",
            counts.sites
        )
    } else {
        format!(
            "{} Site(s), {} Release(s) mit Manifest: {} Dateien, {} Bytes — alle Prüfsummen stimmen",
            counts.sites, counts.releases, counts.files, counts.bytes
        )
    };
    counts
}

/// First pass: read every entry, but keep only the small facts — the `current`
/// links, the manifests and the release names. File contents go to a sink; the
/// second pass hashes what matters.
fn index_www(path: &Path) -> std::result::Result<WwwIndex, String> {
    use std::io::Read;

    let mut index = WwwIndex::default();
    let mut archive = open(path).map_err(|err| err.to_string())?;
    let entries = archive
        .entries()
        .map_err(|err| format!("`{}` ist kein tar.gz: {err}", path.display()))?;

    let mut count = 0usize;
    for entry in entries {
        count += 1;
        if count > MAX_ENTRIES {
            return Err(format!(
                "mehr als {MAX_ENTRIES} Einträge — kein brauchbares Archiv"
            ));
        }
        let mut entry = entry.map_err(|err| format!("Eintrag {count} ist unlesbar: {err}"))?;
        let entry_type = entry.header().entry_type();
        let name = entry
            .path()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some(parts) = clean_name(&name, entry_type == tar::EntryType::Directory) else {
            return Err(format!("unsicherer Pfad `{name}` im Archiv"));
        };
        if parts.len() < 2 {
            continue;
        }
        let slug = parts[0].to_string();

        match (parts.len(), parts[1]) {
            // `<slug>/current` → `releases/<release>`
            (2, "current") if entry.header().entry_type() == tar::EntryType::Symlink => {
                if let Some(target) = entry.link_name().ok().flatten() {
                    let target = target.to_string_lossy().to_string();
                    let release = match target.rsplit_once("releases/") {
                        Some((_, release)) => release.trim_end_matches('/').to_string(),
                        None => target.rsplit('/').next().unwrap_or_default().to_string(),
                    };
                    if !release.is_empty() {
                        index.active.insert(slug, release);
                    }
                }
            }
            // `<slug>/manifests/<release>.json`
            (3, "manifests") => {
                let Some(release) = parts[2].strip_suffix(".json") else {
                    continue;
                };
                if entry.size() > MAX_MANIFEST_BYTES {
                    continue;
                }
                let mut raw = Vec::new();
                if (&mut entry)
                    .take(MAX_MANIFEST_BYTES)
                    .read_to_end(&mut raw)
                    .is_err()
                {
                    continue;
                }
                if let Ok(manifest) = serde_json::from_slice::<Manifest>(&raw) {
                    if manifest.release == release {
                        index.manifests.entry(slug.clone()).or_insert(manifest);
                    }
                }
            }
            // `<slug>/releases/<release>/…`
            (len, "releases") if len >= 3 => {
                index
                    .releases
                    .entry(slug)
                    .or_default()
                    .insert(parts[2].to_string());
            }
            // Everything else is drained so the stream stays valid.
            _ => {
                std::io::copy(&mut entry, &mut std::io::sink())
                    .map_err(|err| format!("`{name}` ist abgeschnitten: {err}"))?;
            }
        }
    }

    if count == 0 {
        return Err(format!("`{}` ist leer", path.display()));
    }
    Ok(index)
}

/// What the second pass found.
#[derive(Debug, Default)]
struct HashOutcome {
    /// Files that were in the archive and compared with a manifest entry.
    files: usize,
    bytes: u64,
    /// `<slug>/<release>/<path>` rows the manifest knows and the archive does not.
    missing: Vec<String>,
    /// Paths whose content differs from the manifest.
    mismatched: Vec<String>,
    /// True when [`MAX_BYTES`] stopped the pass before the end.
    budget_hit: bool,
}

/// Second pass: hash the active release of every job and compare it with the
/// manifest. Only regular files below `<slug>/releases/<release>/` are read;
/// everything else is drained unread.
fn hash_active(
    path: &Path,
    jobs: &[(&str, &str, Option<&Manifest>)],
    budget: &mut u64,
) -> HashOutcome {
    let mut outcome = HashOutcome::default();
    let mut archive = match open(path) {
        Ok(archive) => archive,
        Err(err) => {
            outcome.missing.push(err.to_string());
            return outcome;
        }
    };
    let Ok(entries) = archive.entries() else {
        return outcome;
    };

    // Which job does a `<slug>/releases/<release>/…` entry belong to?
    let mut by_name: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (position, (slug, release, manifest)) in jobs.iter().enumerate() {
        if manifest.is_some() {
            by_name.insert((slug, release), position);
        }
    }
    let mut seen: Vec<std::collections::BTreeSet<String>> = vec![Default::default(); jobs.len()];

    for entry in entries.flatten() {
        let mut entry = entry;
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let name = entry
            .path()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some(parts) = clean_name(&name, false) else {
            continue;
        };
        if parts.len() < 4 || parts[1] != "releases" {
            continue;
        }
        let Some(&position) = by_name.get(&(parts[0], parts[2])) else {
            continue;
        };
        let Some(manifest) = jobs[position].2 else {
            continue;
        };
        let relative = parts[3..].join("/");
        let Some(expected) = manifest.files.iter().find(|file| file.path == relative) else {
            // A file the manifest does not know: the deploy never wrote it, so
            // it is not part of the state the manifest vouches for.
            continue;
        };

        let (digest, size, done) = digest_entry(&mut entry, budget);
        if !done {
            outcome.budget_hit = true;
            return outcome;
        }
        seen[position].insert(relative.clone());
        outcome.files += 1;
        outcome.bytes += size;
        if digest != expected.sha256 || size != expected.size {
            outcome
                .mismatched
                .push(format!("{}/{}/{}", parts[0], parts[2], relative));
        }
    }

    for (position, (slug, release, manifest)) in jobs.iter().enumerate() {
        let Some(manifest) = manifest else { continue };
        for file in &manifest.files {
            if !seen[position].contains(&file.path) {
                outcome
                    .missing
                    .push(format!("{slug}/{release}/{}", file.path));
            }
        }
    }

    outcome
}

/// SHA-256 of one entry, the number of bytes it held, and `false` when the byte
/// budget ran out first.
fn digest_entry(entry: &mut tar::Entry<'_, impl Read>, budget: &mut u64) -> (String, u64, bool) {
    use std::io::Read;

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let read = match entry.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(_) => break,
        };
        *budget = budget.saturating_sub(read as u64);
        hasher.update(&buffer[..read]);
        size += read as u64;
        if *budget == 0 {
            return (format!("{:x}", hasher.finalize()), size, false);
        }
    }
    (format!("{:x}", hasher.finalize()), size, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::ManifestEntry;
    use std::io::Write;

    /// Write a `.tgz` with regular files and symlinks, the way the helper does.
    fn tgz(path: &Path, files: &[(&str, &[u8])], links: &[(&str, &str)]) {
        tgz_with_dirs(path, &[], files, links);
    }

    /// The same, plus the directory entries `tar` writes on its own: `./`,
    /// `paneld/`, `nginx/sites-available/`.
    ///
    /// A real backup archive always carries them — the fixtures without them
    /// hid a bug that made every probe on a real host fail with „unsicherer
    /// Pfad“, so every archive built here starts with its directories.
    fn tgz_with_dirs(path: &Path, dirs: &[&str], files: &[(&str, &[u8])], links: &[(&str, &str)]) {
        let file = std::fs::File::create(path).unwrap();
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            file,
            flate2::Compression::fast(),
        ));
        for name in dirs {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, name, std::io::empty())
                .unwrap();
        }
        for (name, content) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, *content).unwrap();
        }
        for (name, target) in links {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_link_name(target).unwrap();
            header.set_cksum();
            builder
                .append_data(&mut header, name, std::io::empty())
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    /// A file that *looks* like a SQLite copy: magic, page size, page count.
    ///
    /// The content of the pages is zeroes — enough for the header check, not
    /// enough for `PRAGMA integrity_check`, which is why the tests that need a
    /// real database create one with the `sqlite3` CLI and skip without it.
    fn fake_database(path: &Path, pages: u32, written: u64) {
        let page_size: u32 = 4096;
        let mut header = vec![0u8; 100];
        header[..16].copy_from_slice(SQLITE_MAGIC);
        header[16..18].copy_from_slice(&(page_size as u16).to_be_bytes());
        header[18] = 1;
        header[19] = 1;
        // change counter == valid-for, so the header page count counts.
        header[24..28].copy_from_slice(&1u32.to_be_bytes());
        header[28..32].copy_from_slice(&pages.to_be_bytes());
        header[92..96].copy_from_slice(&1u32.to_be_bytes());

        let mut file = std::fs::File::create(path).unwrap();
        file.write_all(&header).unwrap();
        if written > 100 {
            file.set_len(written).unwrap();
        }
    }

    /// A real database through the CLI the helper uses; `false` without it.
    fn real_database(path: &Path) -> bool {
        std::process::Command::new("sqlite3")
            .arg(path)
            .arg("CREATE TABLE t (a INTEGER); INSERT INTO t VALUES (1);")
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    fn manifest(slug: &str, release: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let entries: Vec<ManifestEntry> = files
            .iter()
            .map(|(path, content)| ManifestEntry {
                path: (*path).to_string(),
                sha256: format!("{:x}", Sha256::digest(content)),
                size: content.len() as u64,
            })
            .collect();
        serde_json::to_vec(&Manifest {
            slug: slug.to_string(),
            release: release.to_string(),
            created: 1,
            files: entries,
        })
        .unwrap()
    }

    /// A complete directory: settings, nginx sites, database and one site.
    fn complete_backup(dir: &Path) {
        fake_database(&dir.join("panel-2026-12-05.db"), 1, 4096);
        // Both archives carry the directory entries `tar -C … .` writes, so a
        // probe that refuses them fails here instead of only on a real host.
        tgz_with_dirs(
            &dir.join("paneld-etc-2026-12-05.tgz"),
            &["./", "paneld/", "paneld/ssl/"],
            &[("paneld/panel.toml", b"profile = \"production\"\n")],
            &[],
        );
        tgz_with_dirs(
            &dir.join("nginx-sites-2026-12-05.tgz"),
            &["./", "nginx/", "nginx/sites-available/"],
            &[("nginx/sites-available/example.conf", b"server {}\n")],
            &[],
        );
    }

    fn part(report: &Report, kind: BackupKind) -> &PartResult {
        report
            .parts
            .iter()
            .find(|part| part.kind == kind)
            .expect("part is in the report")
    }

    #[test]
    fn a_missing_part_is_named_in_the_problems() {
        let dir = tempfile::tempdir().unwrap();
        complete_backup(dir.path());

        let report = run(dir.path());
        assert!(!report.ok);
        assert_eq!(part(&report, BackupKind::Www).status, ProbeStatus::Missing);
        assert!(report
            .problems
            .iter()
            .any(|problem| problem.contains("Web-Verzeichnisse")));
        // The parts that are there are not blamed for it.
        assert_eq!(part(&report, BackupKind::PaneldEtc).status, ProbeStatus::Ok);
    }

    #[test]
    fn an_empty_directory_reports_every_part_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let report = run(dir.path());
        assert!(!report.ok);
        assert_eq!(report.parts.len(), 4);
        assert!(report
            .parts
            .iter()
            .all(|part| part.status == ProbeStatus::Missing));
        assert!(report.problems.len() >= 4);
    }

    #[test]
    fn a_truncated_database_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        // The header claims four pages, the file holds one.
        fake_database(&dir.path().join("panel-2026-12-05.db"), 4, 4096);

        let (status, detail) = check_database(&dir.path().join("panel-2026-12-05.db"));
        assert_eq!(status, ProbeStatus::Failed);
        assert!(detail.contains("abgeschnitten"), "got: {detail}");
    }

    #[test]
    fn something_that_is_not_a_database_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel-2026-12-05.db");
        std::fs::write(
            &path,
            b"not a database at all, just some text that is long enough",
        )
        .unwrap();

        let (status, detail) = check_database(&path);
        assert_eq!(status, ProbeStatus::Failed);
        assert!(detail.contains("kein SQLite-Kopf"), "got: {detail}");

        // A file shorter than a header is refused before it is read.
        let short = dir.path().join("short.db");
        std::fs::write(&short, b"abc").unwrap();
        let (status, detail) = check_database(&short);
        assert_eq!(status, ProbeStatus::Failed);
        assert!(detail.contains("kein SQLite-Kopf"), "got: {detail}");
    }

    #[test]
    fn a_real_database_copy_passes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel-2026-12-05.db");
        if !real_database(&path) {
            // No `sqlite3` on this machine: the header check is what the test
            // can say something about.
            fake_database(&path, 1, 4096);
        }

        let (status, detail) = check_database(&path);
        assert_eq!(status, ProbeStatus::Ok, "got: {detail}");
    }

    #[test]
    fn an_etc_archive_without_the_settings_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paneld-etc-2026-12-05.tgz");
        tgz(&path, &[("unrelated/file.txt", b"x")], &[]);

        let (status, detail) = check_config(&path, BackupKind::PaneldEtc);
        assert_eq!(status, ProbeStatus::Failed);
        assert!(detail.contains("fehlt"), "got: {detail}");

        // The nginx archive needs its own directory.
        let sites = dir.path().join("nginx-sites-2026-12-05.tgz");
        tgz(&sites, &[("paneld/panel.toml", b"x")], &[]);
        let (status, detail) = check_config(&sites, BackupKind::NginxSites);
        assert_eq!(status, ProbeStatus::Failed);
        assert!(detail.contains("sites-available"), "got: {detail}");
    }

    #[test]
    fn a_path_that_escapes_the_directory_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paneld-etc-2026-12-05.tgz");
        // `tar::Builder` refuses `..`, a crafted archive does not — the raw
        // header is how such an entry gets in.
        let file = std::fs::File::create(&path).unwrap();
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            file,
            flate2::Compression::fast(),
        ));
        let mut header = tar::Header::new_gnu();
        {
            let old = header.as_old_mut();
            let name = b"../etc/passwd";
            old.name[..name.len()].copy_from_slice(name);
        }
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &b"root"[..]).unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let (status, detail) = check_config(&path, BackupKind::PaneldEtc);
        assert_eq!(status, ProbeStatus::Failed);
        assert!(detail.contains("unsicherer Pfad"), "got: {detail}");
    }

    #[test]
    fn a_directory_entry_that_escapes_the_directory_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paneld-etc-2026-12-05.tgz");
        // `tar::Builder` refuses `..`, a crafted archive does not. A directory
        // entry with `..` is refused by the name check, not by the entry type.
        let file = std::fs::File::create(&path).unwrap();
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            file,
            flate2::Compression::fast(),
        ));
        let mut header = tar::Header::new_gnu();
        {
            let old = header.as_old_mut();
            let name = b"../etc/";
            old.name[..name.len()].copy_from_slice(name);
        }
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
        builder.into_inner().unwrap().finish().unwrap();

        let (status, detail) = check_config(&path, BackupKind::PaneldEtc);
        assert_eq!(status, ProbeStatus::Failed);
        assert!(detail.contains("unsicherer Pfad"), "got: {detail}");
    }

    #[test]
    fn an_archive_that_is_not_gzip_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paneld-etc-2026-12-05.tgz");
        std::fs::write(&path, b"this is not gzip").unwrap();

        let (status, _) = check_config(&path, BackupKind::PaneldEtc);
        assert_eq!(status, ProbeStatus::Failed);
    }

    #[test]
    fn clean_name_rejects_everything_that_is_not_relative() {
        assert_eq!(
            clean_name("./www/site/current", false),
            Some(vec!["www", "site", "current"])
        );
        assert_eq!(
            clean_name("paneld/panel.toml", false),
            Some(vec!["paneld", "panel.toml"])
        );
        for bad in ["", "/etc/passwd", "./../etc", "a//b", "a/./b", "./"] {
            assert_eq!(clean_name(bad, false), None, "{bad}");
        }
        // A name that ends in `/` cannot be a file, but it is what `tar` writes
        // for a directory — and the root entry is `./`.
        for bad in ["paneld/", "nginx/sites-available/", ".", "b/../"] {
            assert_eq!(clean_name(bad, false), None, "{bad}");
        }
        assert_eq!(clean_name("paneld/", true), Some(vec!["paneld"]));
        assert_eq!(
            clean_name("nginx/sites-available/", true),
            Some(vec!["nginx", "sites-available"])
        );
        assert_eq!(clean_name("./", true), Some(Vec::new()));
        assert_eq!(clean_name(".", true), Some(Vec::new()));
        // Still no way out of the directory, not even for a directory entry.
        for bad in ["/etc/", "/", "..", "../etc/", "a/../b/", "a//"] {
            assert_eq!(clean_name(bad, true), None, "{bad}");
        }
    }

    #[test]
    fn a_website_archive_with_matching_manifests_passes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("www-2026-12-05.tgz");
        let index = b"<h1>hi</h1>";
        let css = b"body{}";
        let manifest = manifest(
            "example",
            "0000000001-000000000",
            &[("index.html", index), ("assets/app.css", css)],
        );
        tgz_with_dirs(
            &path,
            &[
                "./",
                "./example/",
                "./example/releases/0000000001-000000000/",
            ],
            &[
                ("./example/releases/0000000001-000000000/index.html", index),
                (
                    "./example/releases/0000000001-000000000/assets/app.css",
                    css,
                ),
                ("./example/manifests/0000000001-000000000.json", &manifest),
            ],
            &[("./example/current", "releases/0000000001-000000000")],
        );

        let mut budget = MAX_BYTES;
        let counts = check_www(&path, &mut budget);
        assert_eq!(counts.status, Some(ProbeStatus::Ok), "{}", counts.detail);
        assert_eq!(counts.sites, 1);
        assert_eq!(counts.releases, 1);
        assert_eq!(counts.files, 2);
        assert_eq!(counts.bytes, (index.len() + css.len()) as u64);
        assert_eq!(counts.skipped, 0);
        assert!(counts.problems.is_empty());
    }

    #[test]
    fn a_changed_file_against_the_manifest_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("www-2026-12-05.tgz");
        let manifest = manifest("example", "1", &[("index.html", b"original")]);
        tgz(
            &path,
            &[
                ("./example/releases/1/index.html", b"tampered"),
                ("./example/manifests/1.json", &manifest),
            ],
            &[("./example/current", "releases/1")],
        );

        let mut budget = MAX_BYTES;
        let counts = check_www(&path, &mut budget);
        assert_eq!(counts.status, Some(ProbeStatus::Failed));
        assert!(
            counts
                .problems
                .iter()
                .any(|problem| problem.contains("stimmt nicht")),
            "got: {:?}",
            counts.problems
        );
        assert!(counts.problems[0].contains("example/1/index.html"));
    }

    #[test]
    fn a_file_the_manifest_knows_and_the_archive_lacks_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("www-2026-12-05.tgz");
        let manifest = manifest(
            "example",
            "1",
            &[("index.html", b"original"), ("missing.txt", b"gone")],
        );
        tgz(
            &path,
            &[
                ("./example/releases/1/index.html", b"original"),
                ("./example/manifests/1.json", &manifest),
            ],
            &[("./example/current", "releases/1")],
        );

        let mut budget = MAX_BYTES;
        let counts = check_www(&path, &mut budget);
        assert_eq!(counts.status, Some(ProbeStatus::Failed));
        assert!(
            counts
                .problems
                .iter()
                .any(|problem| problem.contains("missing.txt")),
            "got: {:?}",
            counts.problems
        );
    }

    #[test]
    fn the_active_release_is_the_one_current_points_at() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("www-2026-12-05.tgz");
        // Only the *old* release has a manifest, and `current` points at it.
        let manifest = manifest("example", "1", &[("index.html", b"old but good")]);
        tgz(
            &path,
            &[
                ("./example/releases/1/index.html", b"old but good"),
                ("./example/releases/2/index.html", b"never deployed"),
                ("./example/manifests/1.json", &manifest),
            ],
            &[("./example/current", "releases/1")],
        );

        let mut budget = MAX_BYTES;
        let counts = check_www(&path, &mut budget);
        assert_eq!(counts.status, Some(ProbeStatus::Ok), "{}", counts.detail);
        assert_eq!(counts.releases, 1);
        assert_eq!(counts.files, 1);
    }

    #[test]
    fn a_site_without_a_manifest_is_counted_as_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("www-2026-12-05.tgz");
        tgz(
            &path,
            &[("./legacy/releases/1/index.html", b"no manifest here")],
            &[("./legacy/current", "releases/1")],
        );

        let mut budget = MAX_BYTES;
        let counts = check_www(&path, &mut budget);
        assert_eq!(counts.status, Some(ProbeStatus::Ok), "{}", counts.detail);
        assert_eq!(counts.sites, 1);
        assert_eq!(counts.releases, 0);
        assert_eq!(counts.skipped, 1);
        assert!(
            counts.detail.contains("keine Manifeste"),
            "{}",
            counts.detail
        );
    }

    #[test]
    fn an_archive_without_a_release_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("www-2026-12-05.tgz");
        tgz(&path, &[("./example/index.html", b"flat tree")], &[]);

        let mut budget = MAX_BYTES;
        let counts = check_www(&path, &mut budget);
        assert_eq!(counts.status, Some(ProbeStatus::Failed));
        assert!(counts.problems[0].contains("kein Release"));
    }

    #[test]
    fn the_state_file_round_trips_and_is_root_only() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        assert!(read_state(root.path()).is_none());

        let report = Report {
            at: 1_700_000_000,
            ok: true,
            duration_secs: 3,
            dir: PathBuf::from("/var/backups/kodimans-panel"),
            parts: vec![PartResult {
                kind: BackupKind::Database,
                file: Some("panel-2026-12-05.db".to_string()),
                status: ProbeStatus::Ok,
                detail: "ok".to_string(),
            }],
            sites: 2,
            releases: 2,
            files: 7,
            bytes: 4096,
            skipped: 0,
            problems: Vec::new(),
        };
        write_state(root.path(), &report).unwrap();

        let path = state_path(root.path());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the report is root only");
        assert_eq!(read_state(root.path()).unwrap(), report);

        // A broken file reads as "never ran" instead of as an error.
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(read_state(root.path()).is_none());
    }

    #[test]
    fn a_probe_older_than_eight_days_is_stale() {
        let report = Report {
            at: 1_000,
            ..Report::default()
        };
        assert!(!report.stale(1_000 + STALE_SECS));
        assert!(report.stale(1_000 + STALE_SECS + 1));
        assert!(report.stale(1_000 + INTERVAL_SECS * 2));
    }

    #[test]
    fn the_summary_names_the_work_and_the_first_problem() {
        let ok = Report {
            ok: true,
            releases: 2,
            files: 9,
            bytes: 1024,
            ..Report::default()
        };
        assert!(ok.summary().contains("2 Site(s)"));
        assert!(ok.summary().contains("9 Dateien"));

        let failed = Report {
            ok: false,
            problems: vec!["Datenbank: abgeschnitten".to_string()],
            ..Report::default()
        };
        assert!(failed.summary().contains("abgeschnitten"));
    }

    #[test]
    fn a_complete_directory_with_a_real_database_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel-2026-12-05.db");
        if !real_database(&path) {
            return;
        }
        tgz(
            &dir.path().join("paneld-etc-2026-12-05.tgz"),
            &[("kodimans/panel.toml", b"x")],
            &[],
        );
        tgz(
            &dir.path().join("nginx-sites-2026-12-05.tgz"),
            &[("nginx/sites-available/a.conf", b"server {}\n")],
            &[],
        );
        let index = b"hello";
        let manifest = manifest("example", "1", &[("index.html", index)]);
        tgz(
            &dir.path().join("www-2026-12-05.tgz"),
            &[
                ("./example/releases/1/index.html", index),
                ("./example/manifests/1.json", &manifest),
            ],
            &[("./example/current", "releases/1")],
        );

        let report = run(dir.path());
        assert!(report.ok, "{:?}", report.problems);
        assert_eq!(report.dir, dir.path());
        assert_eq!(report.sites, 1);
        assert_eq!(report.files, 1);
        assert!(report.summary().contains("alle Prüfsummen stimmen"));
        // Nothing was written into the backup directory by the probe.
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 4, "got: {names:?}");
    }
}
