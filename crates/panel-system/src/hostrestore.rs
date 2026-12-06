//! `panelctl restore-host`: den ganzen Host aus dem Backup-Verzeichnis
//! zurückholen.
//!
//! `panel-backup` writes four files (see `packaging/bin/panel-backup`): the
//! SQLite copy of the UI database, `/etc/paneld` + `/etc/kodimans`, the nginx
//! site files and `/var/www`. Restoring them means copying and unpacking behind
//! each other — the interesting part is *not* the order but what the command
//! refuses to do:
//!
//! * **Two phases.** [`plan`] only reads: it picks the newest file of each kind,
//!   hashes it and prints where it would go. [`apply`] writes, and only after
//!   the caller said `--apply --yes`. Nothing here starts on its own.
//! * **The hash is checked twice.** Once while planning, once right before the
//!   file is used. A backup that changed between both readings — a running
//!   `panel-backup`, a full disk, a truncated copy — stops the apply.
//! * **Nothing is deleted.** Unpacking goes *over* the existing tree, so a file
//!   that exists only on the host survives. The price is honest: the restore
//!   puts the state of the backup back, it does not turn the host into the
//!   backup.
//! * **A way back for the small parts.** Database, `/etc` and the site files are
//!   archived into `vor-restore-<stamp>.tgz` in the backup directory before they
//!   are touched. `/var/www` is exempt: it is the large part, and its old state
//!   is already the previous release of every site.
//!
//! What the command does **not** do: install packages, create users, write
//! `panel.toml`. Those belong to the base system, and guessing them from an
//! archive is how a restore turns into a reinstall. `panelctl doctor` afterwards
//! reports what is still missing.

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::backup::{self, BackupFile, BackupKind};
use crate::error::{Result, SystemError};
use crate::layout::Layout;

/// Largest accepted number of entries in one archive.
///
/// The same cap as the site restore: a `www` archive of a busy host stays far
/// below it, and a decompression bomb does not.
pub const MAX_ENTRIES: usize = 200_000;

/// Where the parts belong.
///
/// Derived from [`Layout`] by [`Targets::from_layout`], but passed in as a plain
/// value so that a test can restore into a temporary tree instead of `/etc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Targets {
    /// The SQLite file `panel-web` opens (`config.db_path()`).
    pub db: PathBuf,
    /// Directory the `paneld-etc-*.tgz` archive is unpacked into.
    ///
    /// `/etc` in production, because the archive holds `paneld/` and
    /// `kodimans/` below it; the profile root in a sandbox.
    pub etc: PathBuf,
    /// Directory `nginx-sites-*.tgz` is unpacked into (the same `/etc`) and —
    /// more important — the directory the safety copy takes from: the archive
    /// names its entries `nginx/sites-available/…`, while the layout knows
    /// where the vhosts really live.
    pub sites_available: PathBuf,
    /// `/var/www` (or the sandbox equivalent).
    pub www: PathBuf,
}

impl Targets {
    /// Paths of this host. `db` comes from the caller because only the config
    /// knows whether the database lives beside the root or in a state dir.
    pub fn from_layout(layout: &Layout, db: PathBuf) -> Self {
        Self {
            db,
            etc: etc_base(layout),
            sites_available: layout.sites_available.clone(),
            www: layout.www.clone(),
        }
    }
}

/// `/etc/paneld/ssl` → `/etc`; `<root>/certs` → `<root>`.
///
/// The two profiles put the certificate directory at different depths, and the
/// archive names its entries relative to `/etc` (`paneld/…`, `kodimans/…`). The
/// parent chain is therefore one level shorter in production than in a sandbox.
fn etc_base(layout: &Layout) -> PathBuf {
    let parent = layout.ssl.parent().unwrap_or(layout.ssl.as_path());
    if parent.file_name().and_then(|name| name.to_str()) == Some("paneld") {
        parent
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| parent.to_path_buf())
    } else {
        parent.to_path_buf()
    }
}

/// One part of the backup and where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub kind: BackupKind,
    pub file: BackupFile,
    /// SHA-256 of the file at plan time, lowercase hex.
    pub sha256: String,
    /// Destination as printed in the report.
    pub destination: PathBuf,
}

/// What the restore would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPlan {
    pub dir: PathBuf,
    pub parts: Vec<Part>,
    /// Kinds the directory holds no file of.
    pub missing: Vec<BackupKind>,
    /// Whether `/var/www` is part of the plan.
    pub with_www: bool,
}

impl HostPlan {
    /// True when every part except the optional `www` archive is present.
    pub fn complete(&self) -> bool {
        self.missing.iter().all(|kind| *kind == BackupKind::Www)
    }
}

/// German label for the report; the same words the backup page uses.
pub fn label(kind: BackupKind) -> &'static str {
    match kind {
        BackupKind::Database => "Datenbank",
        BackupKind::PaneldEtc => "Einstellungen und Zertifikate",
        BackupKind::NginxSites => "nginx-Sites",
        BackupKind::Www => "Web-Verzeichnisse",
        BackupKind::Other => "unbekannt",
    }
}

/// SHA-256 of a file, lowercase hex.
pub fn sha256(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path).map_err(|err| SystemError::io(path, err))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| SystemError::io(path, err))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Pick the newest file of each kind and hash it — read-only.
pub fn plan(dir: &Path, targets: &Targets, with_www: bool) -> Result<HostPlan> {
    let files = backup::list(dir)?;
    let mut parts = Vec::new();
    let mut missing = Vec::new();

    for kind in [
        BackupKind::Database,
        BackupKind::PaneldEtc,
        BackupKind::NginxSites,
        BackupKind::Www,
    ] {
        if kind == BackupKind::Www && !with_www {
            continue;
        }
        // `list` sorts newest first, so the first hit of a kind is the one to
        // use.
        let Some(file) = files.iter().find(|file| file.kind == kind) else {
            missing.push(kind);
            continue;
        };
        let sha256 = sha256(&dir.join(&file.name))?;
        parts.push(Part {
            kind,
            file: file.clone(),
            sha256,
            destination: destination(kind, targets),
        });
    }

    Ok(HostPlan {
        dir: dir.to_path_buf(),
        parts,
        missing,
        with_www,
    })
}

fn destination(kind: BackupKind, targets: &Targets) -> PathBuf {
    match kind {
        BackupKind::Database => targets.db.clone(),
        BackupKind::PaneldEtc => targets.etc.clone(),
        // The archive names its entries `nginx/sites-available/…`, so it is
        // unpacked beside that directory — `/etc` in production.
        BackupKind::NginxSites => targets.etc.clone(),
        BackupKind::Www => targets.www.clone(),
        BackupKind::Other => PathBuf::new(),
    }
}

/// What [`apply`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    /// One line per restored part.
    pub steps: Vec<String>,
    /// Copy of the previous database, `None` when there was none.
    pub database_backup: Option<PathBuf>,
    /// Archive of the previous `/etc` parts and site files.
    pub safety: Option<PathBuf>,
}

/// Restore every part of `plan`.
///
/// `stamp` becomes the suffix of the safety copy (`vor-restore-<stamp>`); the
/// caller builds it from the local clock so the name sorts like the file names
/// the helper writes.
pub fn apply(plan: &HostPlan, targets: &Targets, stamp: &str) -> Result<ApplyReport> {
    let mut steps = Vec::new();
    let mut database_backup = None;
    let mut safety: Option<PathBuf> = None;

    // 1. Nothing is written before every part matched its plan-time hash. A
    //    half-restored host is worse than an untouched one.
    for part in &plan.parts {
        let path = plan.dir.join(&part.file.name);
        let now = sha256(&path)?;
        if now != part.sha256 {
            return Err(SystemError::Other(format!(
                "`{}` changed since the plan was made ({} → {now}); run the plan again",
                part.file.name, part.sha256
            )));
        }
    }

    // 2. The way back for the small parts, before anything is overwritten.
    let mut archived: Vec<PathBuf> = Vec::new();
    for part in &plan.parts {
        for covered in covered_paths(part.kind, targets) {
            if covered.exists() {
                archived.push(covered);
            }
        }
    }
    if !archived.is_empty() {
        let path = plan.dir.join(format!("vor-restore-{stamp}.tgz"));
        archive_paths(&archived, &path)?;
        safety = Some(path.clone());
        steps.push(format!(
            "Sicherung des bisherigen Stands: {}",
            path.display()
        ));
    }

    // 3. The database is a file copy, not an unpack: the archive holds a
    //    consistent SQLite snapshot, and an old `-wal` beside it would make
    //    SQLite replay a log that belongs to the previous file.
    for part in &plan.parts {
        if part.kind != BackupKind::Database {
            continue;
        }
        let source = plan.dir.join(&part.file.name);
        if targets.db.exists() {
            let copy = plan.dir.join(format!("panel-vor-restore-{stamp}.db"));
            std::fs::copy(&targets.db, &copy).map_err(|err| SystemError::io(&copy, err))?;
            database_backup = Some(copy);
        }
        if let Some(parent) = targets.db.parent() {
            std::fs::create_dir_all(parent).map_err(|err| SystemError::io(parent, err))?;
        }
        std::fs::copy(&source, &targets.db).map_err(|err| SystemError::io(&targets.db, err))?;
        set_mode(&targets.db, 0o600)?;
        for suffix in ["-wal", "-shm"] {
            let side = PathBuf::from(format!("{}{suffix}", targets.db.display()));
            if side.exists() {
                std::fs::remove_file(&side).map_err(|err| SystemError::io(&side, err))?;
            }
        }
        steps.push(format!(
            "Datenbank: {} → {}",
            part.file.name,
            targets.db.display()
        ));
    }

    // 4. The three archives go over the existing trees.
    for part in &plan.parts {
        let (dir, keep_permissions) = match part.kind {
            BackupKind::Database => continue,
            BackupKind::PaneldEtc => (targets.etc.clone(), true),
            BackupKind::NginxSites => (targets.etc.clone(), true),
            BackupKind::Www => (targets.www.clone(), false),
            BackupKind::Other => continue,
        };
        let source = plan.dir.join(&part.file.name);
        let (entries, skipped) = unpack(&source, &dir, keep_permissions)?;
        steps.push(format!(
            "{}: {} → {} ({entries} Einträge{})",
            label(part.kind),
            part.file.name,
            dir.display(),
            if skipped > 0 {
                format!(", {skipped} Verknüpfungen übersprungen")
            } else {
                String::new()
            }
        ));
    }

    Ok(ApplyReport {
        steps,
        database_backup,
        safety,
    })
}

/// Paths a part overwrites — the content of the safety archive.
///
/// `/var/www` is left out on purpose: it is the large part, and its previous
/// state is the previous release of every site (see the module docs).
fn covered_paths(kind: BackupKind, targets: &Targets) -> Vec<PathBuf> {
    match kind {
        BackupKind::Database => Vec::new(),
        BackupKind::PaneldEtc => {
            let mut paths = Vec::new();
            for name in ["paneld", "kodimans"] {
                let path = targets.etc.join(name);
                if path.exists() {
                    paths.push(path);
                }
            }
            paths
        }
        BackupKind::NginxSites => vec![targets.sites_available.clone()],
        BackupKind::Www => Vec::new(),
        BackupKind::Other => Vec::new(),
    }
}

/// Write `paths` (files or directories) into one `.tgz`, named by their last
/// component. The archive is the way back: unpacking it into the parent of each
/// name gives the previous state.
fn archive_paths(paths: &[PathBuf], dest: &Path) -> Result<()> {
    let file = std::fs::File::create(dest).map_err(|err| SystemError::io(dest, err))?;
    set_mode(dest, 0o600)?;

    let encoder = GzEncoder::new(file, Compression::fast());
    let mut builder = tar::Builder::new(encoder);

    for path in paths {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                SystemError::Other(format!("`{}` has no usable name", path.display()))
            })?;
        if path.is_dir() {
            builder
                .append_dir_all(name, path)
                .map_err(|err| SystemError::io(path, err))?;
        } else {
            builder
                .append_path_with_name(path, name)
                .map_err(|err| SystemError::io(path, err))?;
        }
    }

    let encoder = builder
        .into_inner()
        .map_err(|err| SystemError::Other(format!("cannot finish `{}`: {err}", dest.display())))?;
    encoder.finish().map_err(|err| SystemError::io(dest, err))?;
    Ok(())
}

/// Unpack `archive` into `dest`; returns entries read and entries skipped.
///
/// `keep_permissions` decides whether the archive's modes are applied:
/// `/etc/paneld` holds private keys, so their `0600` has to survive; a release
/// below `/var/www` gets `0644`/`0755` from the entry's own content instead of
/// whatever a backup carried (a setuid bit has no business in a web root).
///
/// Two gates keep a crafted archive inside the tree: a path with a `..` or a
/// root component aborts the whole restore (no legitimate backup has one), and a
/// link — symbolic or hard — whose target is absolute or climbs out with `..` is
/// skipped instead of created. The second rule is not cosmetic: `/var/www`
/// carries `<slug>/current -> releases/<release>`, which has to survive, while a
/// `current -> /etc/shadow` must not.
fn unpack(archive: &Path, dest: &Path, keep_permissions: bool) -> Result<(usize, usize)> {
    std::fs::create_dir_all(dest).map_err(|err| SystemError::io(dest, err))?;

    let file = std::fs::File::open(archive).map_err(|err| SystemError::io(archive, err))?;
    let mut reader = Archive::new(GzDecoder::new(io::BufReader::new(file)));
    reader.set_preserve_permissions(keep_permissions);
    reader.set_preserve_mtime(true);
    reader.set_unpack_xattrs(false);

    let mut entries = 0usize;
    let mut skipped = 0usize;
    for entry in reader.entries().map_err(|err| gzip(archive, err))? {
        let mut entry = entry.map_err(|err| gzip(archive, err))?;
        entries += 1;
        if entries > MAX_ENTRIES {
            return Err(SystemError::Other(format!(
                "`{}` has more than {MAX_ENTRIES} entries",
                archive.display()
            )));
        }

        let path = entry.path().map_err(|err| gzip(archive, err))?.into_owned();
        if !inside(&path) {
            return Err(SystemError::Other(format!(
                "`{}` contains `{}`, which would leave `{}`",
                archive.display(),
                path.display(),
                dest.display()
            )));
        }

        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() {
            let target = entry
                .link_name()
                .map_err(|err| gzip(archive, err))?
                .map(|target| target.into_owned());
            if !target.as_deref().is_some_and(safe_link) {
                // A link out of the tree is not restored. The count in the
                // report makes it visible instead of silent.
                skipped += 1;
                continue;
            }
        }

        let unpacked = entry
            .unpack_in(dest)
            .map_err(|err| SystemError::io(&path, err))?;
        if !unpacked {
            return Err(SystemError::Other(format!(
                "`{}` contains `{}`, which would leave `{}`",
                archive.display(),
                path.display(),
                dest.display()
            )));
        }
    }

    Ok((entries, skipped))
}

/// A path that stays below the directory it is unpacked into.
fn inside(path: &Path) -> bool {
    !path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

/// A link target that stays inside the tree: relative and without a `..` step.
fn safe_link(target: &Path) -> bool {
    target.is_relative() && !target.components().any(|c| c == Component::ParentDir)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|err| SystemError::io(path, err))
}

fn gzip(path: &Path, err: io::Error) -> SystemError {
    SystemError::Other(format!(
        "`{}` is not a readable gzip/tar archive: {err}",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;
    use std::time::{Duration, SystemTime};

    /// A target tree in a temporary directory, so nothing touches `/etc`.
    fn targets(root: &Path) -> Targets {
        Targets {
            db: root.join("panel.db"),
            etc: root.join("etc"),
            sites_available: root.join("etc/nginx/sites-available"),
            www: root.join("www"),
        }
    }

    /// `/etc/paneld/ssl` is one level deeper than `<root>/certs`.
    #[test]
    fn the_etc_directory_follows_the_profile() {
        let dev = crate::Layout::new(PathBuf::from("/tmp/rp"), ProfileKind::Dev);
        assert_eq!(etc_base(&dev), PathBuf::from("/tmp/rp"));

        let production =
            crate::Layout::new(PathBuf::from("/var/lib/paneld"), ProfileKind::Production);
        assert_eq!(etc_base(&production), PathBuf::from("/etc"));
    }

    /// Write a tar.gz whose entries are `(name, content)`.
    fn archive(path: &Path, entries: &[(&str, &str)]) {
        items(path, entries);
    }

    /// Same, with `(name, content)` files plus symlinks.
    fn items(path: &Path, entries: &[(&str, &str)]) {
        let file = std::fs::File::create(path).unwrap();
        let encoder = GzEncoder::new(file, Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        for (name, content) in entries {
            // A name beginning with `@` is a symlink, the content is its target.
            let (name, target) = match name.strip_prefix('@') {
                Some(name) => (name, Some(*content)),
                None => (*name, None),
            };
            let mut header = tar::Header::new_gnu();
            match target {
                Some(target) => {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    header.set_mode(0o777);
                    header.set_link_name(target).unwrap();
                    builder
                        .append_data(&mut header, name, std::io::empty())
                        .unwrap();
                }
                None => {
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(content.len() as u64);
                    header.set_mode(0o644);
                    builder
                        .append_data(&mut header, name, content.as_bytes())
                        .unwrap();
                }
            }
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    /// Write `name` with `content` and an mtime `age` seconds in the past.
    fn put(dir: &Path, name: &str, content: &[u8], age: u64) {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        let modified = SystemTime::now() - Duration::from_secs(age);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
    }

    /// A backup directory as `panel-backup` would leave it.
    fn backup_dir(dir: &Path) {
        put(dir, "panel-2026-12-04.db", b"SQLite format 3\0neu", 30);
        put(dir, "panel-2026-12-03.db", b"SQLite format 3\0alt", 90);
        archive(
            &dir.join("paneld-etc-2026-12-04.tgz"),
            &[
                ("kodimans/panel.toml", "profile = \"production\"\n"),
                (
                    "paneld/ssl/demo/fullchain.pem",
                    "-----BEGIN CERTIFICATE-----\n",
                ),
            ],
        );
        archive(
            &dir.join("nginx-sites-2026-12-04.tgz"),
            &[("nginx/sites-available/demo.conf", "server { listen 80; }\n")],
        );
        archive(
            &dir.join("www-2026-12-04.tgz"),
            &[("demo/releases/1/index.html", "<h1>neu</h1>")],
        );
    }

    #[test]
    fn the_plan_names_every_part_and_its_destination() {
        let dir = tempfile::tempdir().unwrap();
        backup_dir(dir.path());
        let targets = targets(dir.path());

        let plan = plan(dir.path(), &targets, true).unwrap();
        assert!(plan.complete());
        assert!(plan.missing.is_empty());
        assert_eq!(plan.parts.len(), 4);

        let database = &plan.parts[0];
        assert_eq!(database.kind, BackupKind::Database);
        assert_eq!(database.file.name, "panel-2026-12-04.db");
        assert_eq!(database.destination, targets.db);
        assert_eq!(database.sha256.len(), 64);
        assert!(database.sha256.chars().all(|c| c.is_ascii_hexdigit()));

        // The hash is what the file contains, not what its name says.
        assert_eq!(
            database.sha256,
            sha256(&dir.path().join("panel-2026-12-04.db")).unwrap()
        );
        assert_ne!(
            database.sha256,
            sha256(&dir.path().join("panel-2026-12-03.db")).unwrap()
        );
    }

    #[test]
    fn without_www_the_large_part_stays_out_of_the_plan() {
        let dir = tempfile::tempdir().unwrap();
        backup_dir(dir.path());
        let targets = targets(dir.path());

        let plan = plan(dir.path(), &targets, false).unwrap();
        assert!(plan.complete(), "www is optional");
        assert_eq!(plan.parts.len(), 3);
        assert!(!plan.parts.iter().any(|part| part.kind == BackupKind::Www));
    }

    #[test]
    fn a_missing_part_is_reported_and_blocks_a_full_restore() {
        let dir = tempfile::tempdir().unwrap();
        backup_dir(dir.path());
        std::fs::remove_file(dir.path().join("nginx-sites-2026-12-04.tgz")).unwrap();

        let plan = plan(dir.path(), &targets(dir.path()), false).unwrap();
        assert!(!plan.complete());
        assert_eq!(plan.missing, vec![BackupKind::NginxSites]);
        assert_eq!(plan.parts.len(), 2);
    }

    #[test]
    fn an_empty_directory_lists_every_part_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let plan = plan(dir.path(), &targets(dir.path()), false).unwrap();
        assert!(!plan.complete());
        assert_eq!(
            plan.missing,
            vec![
                BackupKind::Database,
                BackupKind::PaneldEtc,
                BackupKind::NginxSites
            ]
        );
    }

    #[test]
    fn the_restore_brings_database_etc_sites_and_www_back() {
        let dir = tempfile::tempdir().unwrap();
        backup_dir(dir.path());
        let targets = targets(dir.path());

        // The state before the restore, with one file the backup does not know.
        std::fs::create_dir_all(targets.etc.join("kodimans")).unwrap();
        std::fs::write(targets.etc.join("kodimans/panel.toml"), "alt\n").unwrap();
        std::fs::create_dir_all(targets.etc.join("nginx/sites-available")).unwrap();
        std::fs::write(
            targets.etc.join("nginx/sites-available/hand.conf"),
            "hand\n",
        )
        .unwrap();
        std::fs::write(&targets.db, b"SQLite format 3\0alt").unwrap();

        let plan = plan(dir.path(), &targets, true).unwrap();
        let report = apply(&plan, &targets, "2026-12-05_120000").unwrap();
        // The safety copy plus one line per part.
        assert_eq!(report.steps.len(), 5, "{:?}", report.steps);

        // The database file is the copy, its previous state is beside it.
        assert_eq!(std::fs::read(&targets.db).unwrap(), b"SQLite format 3\0neu");
        let copy = report.database_backup.unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"SQLite format 3\0alt");

        // Settings and certificates.
        assert_eq!(
            std::fs::read_to_string(targets.etc.join("kodimans/panel.toml")).unwrap(),
            "profile = \"production\"\n"
        );
        assert!(targets.etc.join("paneld/ssl/demo/fullchain.pem").is_file());

        // The site file is back, the hand-written one was not deleted.
        assert!(targets
            .etc
            .join("nginx/sites-available/demo.conf")
            .is_file());
        assert!(targets
            .etc
            .join("nginx/sites-available/hand.conf")
            .is_file());

        // The web tree.
        assert_eq!(
            std::fs::read_to_string(targets.www.join("demo/releases/1/index.html")).unwrap(),
            "<h1>neu</h1>"
        );

        // The way back holds the previous state, not the restored one.
        let safety = report.safety.unwrap();
        let file = std::fs::File::open(&safety).unwrap();
        let mut archive = tar::Archive::new(GzDecoder::new(file));
        let mut previous = String::new();
        let mut names: Vec<String> = Vec::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            if path.ends_with("panel.toml") {
                entry.read_to_string(&mut previous).unwrap();
            }
            names.push(path.display().to_string());
        }
        assert_eq!(previous, "alt\n");
        assert!(
            names
                .iter()
                .any(|name| name.ends_with("sites-available/hand.conf")),
            "the site files are part of the way back: {names:?}"
        );
    }

    #[test]
    fn a_backup_that_changed_after_the_plan_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        backup_dir(dir.path());
        let targets = targets(dir.path());
        let plan = plan(dir.path(), &targets, false).unwrap();

        // A second `panel-backup` run while the operator was reading the plan.
        std::fs::write(dir.path().join("panel-2026-12-04.db"), b"anders").unwrap();

        let err = apply(&plan, &targets, "stamp").unwrap_err().to_string();
        assert!(err.contains("changed since the plan"), "{err}");
        // Nothing was written: not even the file that still matched.
        assert!(!targets.db.exists());
        assert!(!targets.etc.exists());
    }

    #[test]
    fn the_www_archive_is_only_unpacked_when_it_was_planned() {
        let dir = tempfile::tempdir().unwrap();
        backup_dir(dir.path());
        let targets = targets(dir.path());

        let plan = plan(dir.path(), &targets, false).unwrap();
        apply(&plan, &targets, "stamp").unwrap();

        assert!(targets.db.is_file());
        assert!(!targets.www.exists(), "no www on a plan without it");
    }

    #[test]
    fn an_entry_that_leaves_the_target_directory_is_refused() {
        // The gate itself, because `tar::Header::set_path` already refuses to
        // *write* such a name — a hostile archive does not go through that API.
        assert!(inside(Path::new("demo/releases/1/index.html")));
        assert!(inside(Path::new("./demo/current")));
        for bad in ["../evil.txt", "/etc/passwd", "demo/../../etc/passwd"] {
            assert!(!inside(Path::new(bad)), "{bad} must not pass");
        }
    }

    #[test]
    fn a_link_that_points_outside_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        backup_dir(dir.path());
        // The newest www archive carries the release link (must survive) and a
        // link out of the tree (must not be created).
        items(
            &dir.path().join("www-2026-12-05.tgz"),
            &[
                ("demo/releases/1/index.html", "<h1>neu</h1>"),
                ("@demo/current", "releases/1"),
                ("@demo/evil", "/etc/passwd"),
                ("@demo/up", "../escape"),
            ],
        );
        let targets = targets(dir.path());

        let plan = plan(dir.path(), &targets, true).unwrap();
        let report = apply(&plan, &targets, "stamp").unwrap();

        assert!(targets.www.join("demo/current").is_symlink());
        assert_eq!(
            std::fs::read_link(targets.www.join("demo/current")).unwrap(),
            PathBuf::from("releases/1")
        );
        assert!(!targets.www.join("demo/evil").exists());
        assert!(!targets.www.join("demo/up").exists());
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.contains("2 Verknüpfungen übersprungen")),
            "{:?}",
            report.steps
        );
    }
}
