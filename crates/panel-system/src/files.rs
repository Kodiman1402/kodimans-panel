//! Read-only file browser for one site.
//!
//! `panel-web` runs unprivileged and must not walk `/var/www` itself, so the
//! daemon lists and reads and the answer travels over the socket.
//!
//! The jail is the **active release** of the site: every request is resolved
//! against [`Layout::docroot`], and the path the client sends is re-parsed here.
//! A request cannot name anything outside the docroot, cannot follow a symlink
//! out of it and cannot read a directory as text.
//!
//! Symlinks *inside* the docroot are listed — an operator has to see them — but
//! never followed: a `current` that points at `/etc` is refused by [`root`], and
//! a link such as `downloads -> /srv/files` shows up as a link with its target
//! instead of as content.

use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use panel_core::Slug;

use crate::clock;
use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::users::chown_owner;

/// A listing returns at most this many entries; a directory with more makes the
/// page say so instead of building a table nobody can scroll.
pub const MAX_ENTRIES: usize = 2000;

/// Largest file the preview reads (256 KiB).
///
/// The preview is one IPC frame. A viewer that pulls a 500 MiB log into a
/// browser tab helps nobody; anything larger is reported with its size and can
/// still be downloaded in [`MAX_CHUNK_BYTES`] steps.
pub const MAX_PREVIEW_BYTES: u64 = 256 * 1024;

/// Largest raw block one [`chunk`] call returns (512 KiB).
///
/// Base64 turns that into ~683 KiB, which keeps a full frame below
/// `panel_ipc::MAX_FRAME_LEN`. A download therefore is a sequence of chunks
/// driven by the caller.
pub const MAX_CHUNK_BYTES: u32 = 512 * 1024;

/// What an entry is. `Link` is never resolved, see the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Link,
    /// Socket, FIFO, device: shown, so nothing in the directory is invisible.
    Other,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Link => "link",
            Self::Other => "other",
        }
    }

    fn of(meta: &std::fs::Metadata) -> Self {
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            Self::Link
        } else if file_type.is_dir() {
            Self::Dir
        } else if file_type.is_file() {
            Self::File
        } else {
            Self::Other
        }
    }
}

/// One entry of a [`Listing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: Kind,
    /// Size in bytes; `0` for a directory.
    pub size: u64,
    /// Modification time as a Unix timestamp, `None` when the filesystem has
    /// none (some container layers).
    pub modified: Option<i64>,
    /// Where a symlink points, as the filesystem stores it. Never followed.
    pub target: Option<String>,
}

/// Result of [`listing`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// The directory that was read, relative to the docroot (`""` is the root).
    pub path: String,
    /// Absolute path on the host, so an operator can `ls` it.
    pub absolute: String,
    pub entries: Vec<Entry>,
    /// True when the directory holds more than [`MAX_ENTRIES`] entries.
    pub truncated: bool,
    /// True when the site has no active release yet.
    pub missing: bool,
}

/// Payload of a [`Preview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Valid UTF-8 without NUL bytes.
    Text(String),
    /// Anything else; the caller base64-encodes it for the wire.
    Binary(Vec<u8>),
}

/// Result of [`preview`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub path: String,
    pub absolute: String,
    /// Size of the whole file, not only of what was read.
    pub size: u64,
    pub content: Content,
    /// True when the preview shows only the beginning of the file.
    pub truncated: bool,
}

/// Result of [`chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub path: String,
    pub absolute: String,
    pub size: u64,
    pub offset: u64,
    pub bytes: Vec<u8>,
    /// True when this chunk reaches the end of the file.
    pub eof: bool,
}

/// Normalise a client supplied path.
///
/// A leading `/` and `.` segments are dropped (a browser sends both), `..` is
/// refused outright instead of being resolved: a path that tries to climb is an
/// attempt, not a request the panel should interpret.
pub fn normalize(rel: &str) -> Result<String> {
    let mut parts: Vec<&str> = Vec::new();

    for part in rel.trim().split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                return Err(SystemError::Invalid(
                    "`..` ist im Dateibrowser nicht erlaubt.".to_string(),
                ))
            }
            _ => {}
        }
        if part.chars().any(char::is_control) {
            return Err(SystemError::Invalid(
                "Der Pfad enthält Steuerzeichen.".to_string(),
            ));
        }
        parts.push(part);
    }

    Ok(parts.join("/"))
}

/// Canonical docroot of `slug`, or `None` when the site has no active release.
///
/// Both the site root and the docroot are canonicalised, and the result must
/// stay below the site root. That is the check that makes the jail a jail: a
/// `current` link pointing at `/etc` resolves outside `www/<slug>` and is
/// refused, instead of turning `/etc` into the browser's root.
pub fn root(layout: &Layout, slug: &Slug) -> Result<Option<PathBuf>> {
    let site_root = match std::fs::canonicalize(layout.site_root(slug)) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(SystemError::io(layout.site_root(slug), err)),
    };

    let docroot = layout.docroot(slug);
    let resolved = match std::fs::canonicalize(&docroot) {
        Ok(path) => path,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(SystemError::io(&docroot, err)),
    };

    if !resolved.starts_with(&site_root) {
        return Err(SystemError::Other(format!(
            "`{}` zeigt nach `{}` und damit aus dem Site-Verzeichnis heraus; \
             der Dateibrowser bleibt innerhalb von `{}`.",
            docroot.display(),
            resolved.display(),
            site_root.display()
        )));
    }

    Ok(Some(resolved))
}

/// Resolve `rel` inside `root` without following a single symlink.
///
/// Every component is `symlink_metadata`-checked as it is appended. [`normalize`]
/// already removed `..`, so the only way out is a link — and that is exactly
/// what is refused here.
fn walk(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut path = root.to_path_buf();

    for part in rel.split('/').filter(|part| !part.is_empty()) {
        path.push(part);

        let meta = std::fs::symlink_metadata(&path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                SystemError::Invalid(format!("`{rel}` gibt es nicht."))
            } else {
                SystemError::io(&path, err)
            }
        })?;

        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&path)
                .map(|target| target.display().to_string())
                .unwrap_or_else(|_| "?".to_string());
            return Err(SystemError::Invalid(format!(
                "`{rel}` führt über die Verknüpfung `{}` (→ {target}); \
                 der Dateibrowser folgt keinen Verknüpfungen.",
                path.file_name()
                    .map(|name| name.to_string_lossy().to_string())
                    .unwrap_or_default()
            )));
        }
    }

    Ok(path)
}

fn stamp(meta: &std::fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|since| since.as_secs() as i64)
}

/// Read one directory below the docroot of `slug`.
///
/// A site without an active release answers with `missing: true` and no
/// entries: that is the state right after a site is created, not an error.
pub fn listing(layout: &Layout, slug: &Slug, rel: &str) -> Result<Listing> {
    let rel = normalize(rel)?;

    let Some(root) = root(layout, slug)? else {
        return Ok(Listing {
            path: rel,
            missing: true,
            ..Listing::default()
        });
    };

    let dir = walk(&root, &rel)?;
    let meta = std::fs::symlink_metadata(&dir).map_err(|err| SystemError::io(&dir, err))?;
    if !meta.is_dir() {
        return Err(SystemError::Invalid(format!(
            "`{}` ist kein Verzeichnis.",
            if rel.is_empty() { "/" } else { &rel }
        )));
    }

    let read = std::fs::read_dir(&dir).map_err(|err| SystemError::io(&dir, err))?;

    let mut entries = Vec::new();
    let mut truncated = false;

    for entry in read {
        if entries.len() >= MAX_ENTRIES {
            truncated = true;
            break;
        }
        let entry = entry.map_err(|err| SystemError::io(&dir, err))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();

        // `DirEntry::metadata` follows links; the listing must not.
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            // A file can vanish between `read_dir` and the stat. Skipping it is
            // better than failing the whole listing.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(SystemError::io(&path, err)),
        };

        let kind = Kind::of(&meta);
        entries.push(Entry {
            target: match kind {
                Kind::Link => std::fs::read_link(&path)
                    .ok()
                    .map(|target| target.display().to_string()),
                _ => None,
            },
            size: if kind == Kind::File { meta.len() } else { 0 },
            modified: stamp(&meta),
            name,
            kind,
        });
    }

    // Directories first, then by name — the order a file manager shows. `ls`
    // puts files first; this is a deliberate choice for the page, not a default.
    entries.sort_by(|a, b| {
        let left = (a.kind != Kind::Dir, a.name.to_lowercase());
        let right = (b.kind != Kind::Dir, b.name.to_lowercase());
        left.cmp(&right)
    });

    Ok(Listing {
        path: rel,
        absolute: dir.display().to_string(),
        entries,
        truncated,
        missing: false,
    })
}

/// Read the beginning of one file below the docroot of `slug`.
pub fn preview(layout: &Layout, slug: &Slug, rel: &str) -> Result<Preview> {
    let rel = normalize(rel)?;

    let Some(root) = root(layout, slug)? else {
        return Err(SystemError::Invalid(
            "Die Site hat noch kein aktives Release — es gibt keine Dateien.".to_string(),
        ));
    };

    let file = walk(&root, &rel)?;
    let meta = std::fs::symlink_metadata(&file).map_err(|err| SystemError::io(&file, err))?;

    if meta.is_dir() {
        return Err(SystemError::Invalid(format!(
            "`{rel}` ist ein Verzeichnis."
        )));
    }
    if !meta.is_file() {
        return Err(SystemError::Invalid(format!(
            "`{rel}` ist keine reguläre Datei."
        )));
    }

    let size = meta.len();
    let budget = size.min(MAX_PREVIEW_BYTES);

    let mut bytes = Vec::with_capacity(budget as usize);
    {
        let handle = std::fs::File::open(&file).map_err(|err| SystemError::io(&file, err))?;
        handle
            .take(budget)
            .read_to_end(&mut bytes)
            .map_err(|err| SystemError::io(&file, err))?;
    }

    let content = if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
        Content::Binary(bytes)
    } else {
        // A cut in the middle of a multi-byte character is why `from_utf8_lossy`
        // is still the right tool for a file that was truncated above.
        Content::Text(String::from_utf8_lossy(&bytes).to_string())
    };

    Ok(Preview {
        path: rel,
        absolute: file.display().to_string(),
        size,
        content,
        truncated: size > budget,
    })
}

/// Read one block of a file below the docroot of `slug`.
///
/// The caller walks the file with `offset = 0, MAX_CHUNK_BYTES, …` until `eof`.
/// `length` is clamped to `1..=MAX_CHUNK_BYTES`, so no single answer can exceed
/// one frame.
pub fn chunk(layout: &Layout, slug: &Slug, rel: &str, offset: u64, length: u32) -> Result<Chunk> {
    let rel = normalize(rel)?;
    let length = length.clamp(1, MAX_CHUNK_BYTES);

    let Some(root) = root(layout, slug)? else {
        return Err(SystemError::Invalid(
            "Die Site hat noch kein aktives Release — es gibt keine Dateien.".to_string(),
        ));
    };

    let file = walk(&root, &rel)?;
    let meta = std::fs::symlink_metadata(&file).map_err(|err| SystemError::io(&file, err))?;

    if !meta.is_file() {
        return Err(SystemError::Invalid(format!(
            "`{rel}` ist keine reguläre Datei."
        )));
    }

    let size = meta.len();
    let mut bytes = Vec::new();

    if offset < size {
        let mut handle = std::fs::File::open(&file).map_err(|err| SystemError::io(&file, err))?;
        handle
            .seek(SeekFrom::Start(offset))
            .map_err(|err| SystemError::io(&file, err))?;
        handle
            .take(u64::from(length))
            .read_to_end(&mut bytes)
            .map_err(|err| SystemError::io(&file, err))?;
    }

    Ok(Chunk {
        path: rel,
        absolute: file.display().to_string(),
        size,
        offset,
        eof: offset.saturating_add(bytes.len() as u64) >= size,
        bytes,
    })
}

/// Largest text the editor writes (256 KiB, the same bound as the preview).
///
/// A browser form posts the whole file; above this size the answer is "lade die
/// Datei herunter, ändere sie lokal und deploye neu" instead of a 30 MB body.
pub const MAX_WRITE_BYTES: usize = MAX_PREVIEW_BYTES as usize;

/// Longest single name the panel creates (`NAME_MAX` is 255 on Linux).
pub const MAX_NAME_CHARS: usize = 200;

/// Split a *normalised* path into (`parent`, `name`). The parent of a top-level
/// entry is the empty string, which [`parent_dir`] maps to the docroot itself.
fn split(rel: &str) -> (&str, &str) {
    match rel.rsplit_once('/') {
        Some((parent, name)) => (parent, name),
        None => ("", rel),
    }
}

/// Reject a name the panel must not create.
fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(SystemError::Invalid(
            "Bitte einen Namen angeben.".to_string(),
        ));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(SystemError::Invalid(format!(
            "Der Name ist länger als {MAX_NAME_CHARS} Zeichen."
        )));
    }
    if name.contains('/') || name.chars().any(char::is_control) {
        return Err(SystemError::Invalid(
            "Der Name enthält ein Zeichen, das nicht erlaubt ist.".to_string(),
        ));
    }
    Ok(())
}

/// The active release of `slug`, or the "no release yet" error.
fn active_root(layout: &Layout, slug: &Slug) -> Result<PathBuf> {
    root(layout, slug)?.ok_or_else(|| {
        SystemError::Invalid(
            "Die Site hat noch kein aktives Release — es gibt keine Dateien.".to_string(),
        )
    })
}

/// The directory that will hold a new or changed entry.
///
/// `parent_rel` is walked with [`walk`], so a symlink on the way is refused
/// instead of being used as a door out of the release.
fn parent_dir(root: &Path, parent_rel: &str) -> Result<PathBuf> {
    let dir = if parent_rel.is_empty() {
        root.to_path_buf()
    } else {
        walk(root, parent_rel)?
    };
    let meta = std::fs::symlink_metadata(&dir).map_err(|err| SystemError::io(&dir, err))?;
    if !meta.is_dir() {
        return Err(SystemError::Invalid(format!(
            "`{}` ist kein Verzeichnis.",
            if parent_rel.is_empty() {
                "/"
            } else {
                parent_rel
            }
        )));
    }
    Ok(dir)
}

/// Create one directory below the docroot.
///
/// One level only: a `mkdir -p` would hide a typo in the parent path, and the
/// operator can create the parent first.
pub fn mkdir(layout: &Layout, slug: &Slug, rel: &str) -> Result<String> {
    let rel = normalize(rel)?;
    let (parent_rel, name) = split(&rel);
    check_name(name)?;

    let root = active_root(layout, slug)?;
    let parent = parent_dir(&root, parent_rel)?;
    let target = parent.join(name);
    match std::fs::symlink_metadata(&target) {
        Ok(_) => return Err(SystemError::Invalid(format!("`{rel}` gibt es schon."))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SystemError::io(&target, err)),
    }

    std::fs::create_dir(&target).map_err(|err| SystemError::io(&target, err))?;
    inherit_owner(&parent, &target)?;
    Ok(rel)
}

/// Give a fresh entry the owner of the directory it was created in.
///
/// `paneld` runs as root, so without this a folder or file created on the file
/// page belongs to `root` and the site user (`web_user`, usually `www-data`)
/// cannot write into it afterwards — the same trap [`crate::ownership`]
/// describes for deploys, only one entry at a time. Inheriting the parent beats
/// resolving `web_user` here: this module holds no `Config`, and a release that
/// already belongs to another account keeps its owner.
fn inherit_owner(parent: &Path, target: &Path) -> Result<()> {
    let meta = std::fs::metadata(parent).map_err(|err| SystemError::io(parent, err))?;
    chown_owner(target, meta.uid(), Some(meta.gid())).map_err(|err| SystemError::io(target, err))
}

/// Create or replace one text file below the docroot.
///
/// Refused: a target that is a symlink (writing through it would change a file
/// outside the release), a directory, and more than [`MAX_WRITE_BYTES`].
pub fn write_text(layout: &Layout, slug: &Slug, rel: &str, text: &str) -> Result<String> {
    let rel = normalize(rel)?;
    let (parent_rel, name) = split(&rel);
    check_name(name)?;
    if text.len() > MAX_WRITE_BYTES {
        return Err(SystemError::Invalid(format!(
            "Die Datei ist größer als {} KiB; bitte lokal ändern und neu deployen.",
            MAX_WRITE_BYTES / 1024
        )));
    }

    let root = active_root(layout, slug)?;
    let parent = parent_dir(&root, parent_rel)?;
    let target = parent.join(name);

    let existed = match std::fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SystemError::Invalid(format!(
                    "`{rel}` ist eine Verknüpfung; die wird nicht überschrieben."
                )));
            }
            if !meta.is_file() {
                return Err(SystemError::Invalid(format!(
                    "`{rel}` ist keine reguläre Datei."
                )));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(SystemError::io(&target, err)),
    };

    std::fs::write(&target, text.as_bytes()).map_err(|err| SystemError::io(&target, err))?;
    // Only a new file inherits: an entry that was already in the release may
    // belong to another account on purpose.
    if !existed {
        inherit_owner(&parent, &target)?;
    }
    Ok(rel)
}

/// Rename or move one entry inside the release.
///
/// The target must not exist (no silent overwrite) and both paths stay in the
/// same release, so this never becomes a move between sites.
pub fn rename(layout: &Layout, slug: &Slug, from: &str, to: &str) -> Result<String> {
    let from = normalize(from)?;
    let to = normalize(to)?;
    if from.is_empty() || to.is_empty() {
        return Err(SystemError::Invalid(
            "Das Wurzelverzeichnis des Releases lässt sich nicht umbenennen.".to_string(),
        ));
    }
    let (_, from_name) = split(&from);
    check_name(from_name)?;
    let (to_parent_rel, to_name) = split(&to);
    check_name(to_name)?;

    let root = active_root(layout, slug)?;
    let source = walk(&root, &from)?;
    let target_parent = parent_dir(&root, to_parent_rel)?;
    let target = target_parent.join(to_name);

    if std::fs::symlink_metadata(&target).is_ok() {
        return Err(SystemError::Invalid(format!("`{to}` gibt es schon.")));
    }

    std::fs::rename(&source, &target).map_err(|err| SystemError::io(&source, err))?;
    Ok(to)
}

/// Directory inside `<site_root>` that keeps deletions: next to `releases/`,
/// outside the docroot, so nginx never serves it and a deploy never touches it.
pub const TRASH_DIR: &str = ".trash";

/// Days a deleted entry stays restorable.
///
/// Long enough to survive a weekend and a mistake found on Monday, short enough
/// that a forgotten folder does not fill the disk.
pub const TRASH_KEEP_DAYS: i64 = 14;

/// One entry in the trash: enough to list it and to put it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashEntry {
    /// `<day>/<seq>` — opaque to the caller and what [`restore`] takes back.
    pub id: String,
    /// Day the entry was deleted (`2026-12-06`, host time).
    pub day: String,
    /// Path the entry had inside the release.
    pub path: String,
    pub kind: Kind,
    /// Bytes of a file; `0` for a directory.
    pub size: u64,
}

/// Move one file, link or *empty* directory into the trash of the site.
///
/// The entry leaves the docroot, so the website stops serving it — but it stays
/// on disk for [`TRASH_KEEP_DAYS`] days and [`restore`] puts it back.
///
/// Not recursive on purpose: `rm -r` on a release is one keystroke away from
/// deleting the site, and an operator who really wants that deploys a new
/// release or deletes the site. A non-empty directory is therefore refused,
/// checked before *and* after the move (a deploy can write into it in between).
///
/// Layout: `<site_root>/.trash/<day>/<seq>/<rel>`, plus `<day>/<seq>.path`
/// holding the original path. The record is needed because the tree in the
/// trash only carries the entry's name — without it a restore of
/// `a/b/c.html` could not tell where it came from.
pub fn trash(layout: &Layout, slug: &Slug, rel: &str) -> Result<String> {
    let rel = normalize(rel)?;
    if rel.is_empty() {
        return Err(SystemError::Invalid(
            "Das Wurzelverzeichnis des Releases wird nicht gelöscht.".to_string(),
        ));
    }
    let (parent_rel, name) = split(&rel);
    check_name(name)?;

    let root = active_root(layout, slug)?;
    let parent = parent_dir(&root, parent_rel)?;
    let target = parent.join(name);
    let meta = std::fs::symlink_metadata(&target).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SystemError::Invalid(format!("`{rel}` gibt es nicht."))
        } else {
            SystemError::io(&target, err)
        }
    })?;

    if meta.is_dir() {
        empty_dir(&target, &rel)?;
    }

    let site_root = std::fs::canonicalize(layout.site_root(slug))
        .map_err(|err| SystemError::io(layout.site_root(slug), err))?;
    let now = now_unix();
    let day = clock::day_stamp(now);
    let day_dir = site_root.join(TRASH_DIR).join(&day);
    std::fs::create_dir_all(&day_dir).map_err(|err| SystemError::io(&day_dir, err))?;

    let seq = next_seq(&day_dir, now)?;
    let entry_dir = day_dir.join(&seq);
    let marker = day_dir.join(format!("{seq}.path"));
    let entry_parent = if parent_rel.is_empty() {
        entry_dir.clone()
    } else {
        entry_dir.join(parent_rel)
    };
    std::fs::create_dir_all(&entry_parent).map_err(|err| SystemError::io(&entry_parent, err))?;
    let trashed = entry_parent.join(name);

    std::fs::rename(&target, &trashed).map_err(|err| SystemError::io(&target, err))?;
    // The record is written *after* the move: an entry without one is invisible
    // to [`trash_entries`] and removed by [`prune_trash`], so a crash between
    // the two steps can never restore something to the wrong path.
    std::fs::write(&marker, rel.as_bytes()).map_err(|err| SystemError::io(&marker, err))?;

    if meta.is_dir() {
        // Re-check after the move: a deploy that wrote into the directory in
        // between must not disappear into the trash unnoticed.
        if !is_empty(&trashed).unwrap_or(false) {
            let _ = std::fs::rename(&trashed, &target);
            let _ = std::fs::remove_dir_all(&entry_dir);
            let _ = std::fs::remove_file(&marker);
            return Err(SystemError::Invalid(format!(
                "`{rel}` hat sich beim Löschen gefüllt — bitte erneut versuchen."
            )));
        }
    }

    // Best effort: an entry that cannot be pruned is no reason to fail a delete
    // the operator asked for.
    let _ = prune_trash(layout, slug, now);
    Ok(rel)
}

/// Refuse a directory that still holds something.
fn empty_dir(path: &Path, rel: &str) -> Result<()> {
    match is_empty(path) {
        Ok(true) => Ok(()),
        Ok(false) => Err(SystemError::Invalid(format!(
            "`{rel}` ist nicht leer — bitte zuerst den Inhalt löschen."
        ))),
        Err(err) => Err(SystemError::io(path, err)),
    }
}

fn is_empty(path: &Path) -> std::io::Result<bool> {
    Ok(std::fs::read_dir(path)?.next().is_none())
}

/// Seconds since the epoch; `0` when the clock is set before it.
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or(0)
}

/// A name for one deletion inside `<day>`, unique even for two in one second.
fn next_seq(day_dir: &Path, now: i64) -> Result<String> {
    for n in 0..1_000u32 {
        // Zero-padded, so `…-009` sorts before `…-010` and the newest entry is
        // always first (a plain string compare would put `-9` after `-10`).
        let candidate = if n == 0 {
            now.to_string()
        } else {
            format!("{now}-{n:03}")
        };
        let taken =
            day_dir.join(&candidate).exists() || day_dir.join(format!("{candidate}.path")).exists();
        if !taken {
            return Ok(candidate);
        }
    }
    Err(SystemError::Other(
        "Im Papierkorb liegen zu viele Einträge derselben Sekunde.".to_string(),
    ))
}

/// The trash of one site, newest first.
///
/// A site that never deleted anything answers with an empty list — that is a
/// state, not an error. Entries without their `.path` record are skipped: they
/// cannot be restored, and [`prune_trash`] removes them.
pub fn trash_entries(layout: &Layout, slug: &Slug) -> Result<Vec<TrashEntry>> {
    let Ok(site_root) = std::fs::canonicalize(layout.site_root(slug)) else {
        return Ok(Vec::new());
    };
    let Ok(days) = std::fs::read_dir(site_root.join(TRASH_DIR)) else {
        return Ok(Vec::new());
    };

    let mut entries = Vec::new();
    for day in days.flatten() {
        let day_name = day.file_name().to_string_lossy().to_string();
        if !day.path().is_dir() || day_name.starts_with('.') {
            continue;
        }
        let Ok(items) = std::fs::read_dir(day.path()) else {
            continue;
        };
        for item in items.flatten() {
            if !item.path().is_dir() {
                continue;
            }
            let seq = item.file_name().to_string_lossy().to_string();
            let Ok(record) = std::fs::read_to_string(day.path().join(format!("{seq}.path"))) else {
                continue;
            };
            let Ok(rel) = normalize(&record) else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }
            let Ok(trashed) = entry_below(&item.path(), &rel) else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(&trashed) else {
                continue;
            };
            let kind = Kind::of(&meta);
            entries.push(TrashEntry {
                id: format!("{day_name}/{seq}"),
                day: day_name.clone(),
                path: rel,
                kind,
                size: if kind == Kind::Dir { 0 } else { meta.len() },
            });
        }
    }
    entries.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(entries)
}

/// Resolve a recorded path below one trash entry, refusing a symlink on the
/// way: a hand-made trash directory must not turn a restore into a write
/// outside the site. The last component may be a link — that is what a deleted
/// link is.
fn entry_below(root: &Path, rel: &str) -> Result<PathBuf> {
    let (parent_rel, name) = split(rel);
    let parent = if parent_rel.is_empty() {
        root.to_path_buf()
    } else {
        walk(root, parent_rel)?
    };
    let target = parent.join(name);
    std::fs::symlink_metadata(&target).map_err(|err| SystemError::io(&target, err))?;
    Ok(target)
}

/// Put one trashed entry back into the active release.
///
/// `id` is `<day>/<seq>` from [`TrashEntry::id`]. The path comes from the
/// trash's own record, never from the form: a hand-written request can pick an
/// entry, not an arbitrary file. Refused when the original path is occupied
/// again or its directory is gone — the operator then decides what happens,
/// instead of the panel overwriting a newer file.
pub fn restore(layout: &Layout, slug: &Slug, id: &str) -> Result<String> {
    let Some((day, seq)) = id.split_once('/') else {
        return Err(SystemError::Invalid(
            "Der Papierkorb-Eintrag ist unvollständig.".to_string(),
        ));
    };
    if day.is_empty()
        || seq.is_empty()
        || day == "."
        || day == ".."
        || seq == "."
        || seq == ".."
        || seq.contains('/')
        || day.chars().chain(seq.chars()).any(char::is_control)
    {
        return Err(SystemError::Invalid(
            "Der Papierkorb-Eintrag ist unvollständig.".to_string(),
        ));
    }

    let site_root = std::fs::canonicalize(layout.site_root(slug))
        .map_err(|err| SystemError::io(layout.site_root(slug), err))?;
    let trash_day = site_root.join(TRASH_DIR).join(day);
    let entry_dir = trash_day.join(seq);
    let marker = trash_day.join(format!("{seq}.path"));
    let record = std::fs::read_to_string(&marker).map_err(|_| {
        SystemError::Invalid("Dieser Eintrag ist nicht mehr im Papierkorb.".to_string())
    })?;
    let rel = normalize(&record)?;
    if rel.is_empty() {
        return Err(SystemError::Invalid(
            "Der Papierkorb-Eintrag nennt keinen Pfad.".to_string(),
        ));
    }
    let source = entry_below(&entry_dir, &rel)?;

    let root = active_root(layout, slug)?;
    let (parent_rel, name) = split(&rel);
    check_name(name)?;
    let parent = parent_dir(&root, parent_rel)?;
    let target = parent.join(name);
    if std::fs::symlink_metadata(&target).is_ok() {
        return Err(SystemError::Invalid(format!(
            "`{rel}` gibt es wieder — bitte zuerst umbenennen oder löschen."
        )));
    }

    std::fs::rename(&source, &target).map_err(|err| SystemError::io(&source, err))?;
    let _ = std::fs::remove_file(&marker);
    // After the move the entry holds only the empty directories of its path.
    let _ = std::fs::remove_dir_all(&entry_dir);
    let _ = std::fs::remove_dir(&trash_day);
    Ok(rel)
}

/// Remove entries older than [`TRASH_KEEP_DAYS`] and everything that lost its
/// record, then the day directories that become empty.
///
/// `now` is a parameter so the test can age an entry without waiting two weeks.
/// The result is the number of removed entries, for a log line.
pub fn prune_trash(layout: &Layout, slug: &Slug, now: i64) -> Result<usize> {
    let Ok(site_root) = std::fs::canonicalize(layout.site_root(slug)) else {
        return Ok(0);
    };
    let Ok(days) = std::fs::read_dir(site_root.join(TRASH_DIR)) else {
        return Ok(0);
    };
    let cutoff = now - TRASH_KEEP_DAYS * 86_400;
    let mut removed = 0usize;

    for day in days.flatten() {
        if !day.path().is_dir() {
            continue;
        }
        let Ok(items) = std::fs::read_dir(day.path()) else {
            continue;
        };
        for item in items.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            let Some(seq) = name.strip_suffix(".path") else {
                // A tree without a record can never be restored.
                if item.path().is_dir() && !day.path().join(format!("{name}.path")).exists() {
                    let _ = std::fs::remove_dir_all(item.path());
                    removed += 1;
                }
                continue;
            };
            if seq_epoch(seq).is_some_and(|secs| secs < cutoff) {
                let _ = std::fs::remove_file(item.path());
                let _ = std::fs::remove_dir_all(day.path().join(seq));
                removed += 1;
            }
        }
        // Only succeeds when nothing is left in it.
        let _ = std::fs::remove_dir(day.path());
    }
    Ok(removed)
}

/// The timestamp a trash `seq` starts with (`1759…` or `1759…-2`).
fn seq_epoch(seq: &str) -> Option<i64> {
    seq.split('-').next()?.parse().ok()
}

/// Highest mode the panel sets. `setuid`/`setgid`/`sticky` stay out: a `4755`
/// file in a docroot is a privilege escalation, not a permission fix.
pub const MAX_MODE: u32 = 0o777;

/// Set the permission bits of one file or directory below the docroot.
///
/// The same jail as every other file operation. A symlink is refused rather
/// than followed — `chmod` on a link would change the mode of `/etc/shadow` if
/// the link pointed there. The mode is checked before the file is touched, so a
/// `4755` is a validation error and not a half-applied change.
pub fn set_mode(layout: &Layout, slug: &Slug, rel: &str, mode: u32) -> Result<String> {
    if mode > MAX_MODE {
        return Err(SystemError::Invalid(format!(
            "Rechte 0{mode:o} sind nicht erlaubt — höchstens 0{MAX_MODE:o} (kein setuid/setgid)."
        )));
    }

    let rel = normalize(rel)?;
    if rel.is_empty() {
        return Err(SystemError::Invalid(
            "Die Rechte des Release-Wurzelverzeichnisses ändert das Panel nicht.".to_string(),
        ));
    }
    let (parent_rel, name) = split(&rel);
    check_name(name)?;

    let root = active_root(layout, slug)?;
    let parent = parent_dir(&root, parent_rel)?;
    let target = parent.join(name);
    let meta = std::fs::symlink_metadata(&target).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SystemError::Invalid(format!("`{rel}` gibt es nicht."))
        } else {
            SystemError::io(&target, err)
        }
    })?;

    if meta.file_type().is_symlink() {
        return Err(SystemError::Invalid(format!(
            "`{rel}` ist ein Symlink; seine Rechte gehören dem Ziel."
        )));
    }

    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))
        .map_err(|err| SystemError::io(&target, err))?;
    Ok(rel)
}

/// Largest file an upload may carry (64 MiB).
///
/// The same number as `panel_ipc::MAX_UPLOAD_BYTES` and nginx'
/// `client_max_body_size 64m`, so the limit a browser hits is the one the
/// daemon enforces — not a third, drifting value.
pub const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Where an upload will land.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadTarget {
    /// Normalised path relative to the docroot.
    pub rel: String,
    /// Absolute path inside the active release.
    pub target: PathBuf,
}

/// Result of [`publish_upload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// Path relative to the docroot.
    pub path: String,
    /// Number of bytes written.
    pub bytes: u64,
}

/// Check that `rel` may be created below the active release and return the
/// absolute path an upload would be moved to.
///
/// Deliberately strict: an existing name is refused instead of replaced. The
/// editor writes what the operator sees in the textarea, but an upload shows
/// nothing of the file it overwrites — a second upload must therefore be a
/// decision (delete first, then upload), not an accident.
pub fn upload_target(layout: &Layout, slug: &Slug, rel: &str) -> Result<UploadTarget> {
    let rel = normalize(rel)?;
    if rel.is_empty() {
        return Err(SystemError::Invalid(
            "Bitte einen Dateinamen angeben.".to_string(),
        ));
    }
    let (parent_rel, name) = split(&rel);
    check_name(name)?;

    let root = active_root(layout, slug)?;
    let parent = parent_dir(&root, parent_rel)?;
    let target = parent.join(name);

    match std::fs::symlink_metadata(&target) {
        Ok(_) => {
            return Err(SystemError::Invalid(format!(
                "`{rel}` gibt es schon — bitte zuerst löschen oder umbenennen."
            )))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(SystemError::io(&target, err)),
    }

    Ok(UploadTarget { rel, target })
}

/// Move a staged upload into the active release.
///
/// The staged file lives in the daemon's private `uploads/` directory, which
/// `panelweb` and nginx cannot read. It is copied to a scratch name *inside the
/// destination directory* and then hard-linked to the final name: the link
/// either creates the file or fails with `AlreadyExists`, so a race between two
/// uploads cannot replace a file that appeared in the meantime. `rename` would
/// replace it silently.
pub fn publish_upload(
    layout: &Layout,
    slug: &Slug,
    rel: &str,
    staging: &Path,
) -> Result<Published> {
    publish_upload_max(layout, slug, rel, staging, MAX_UPLOAD_BYTES)
}

fn publish_upload_max(
    layout: &Layout,
    slug: &Slug,
    rel: &str,
    staging: &Path,
    max_bytes: u64,
) -> Result<Published> {
    let meta = std::fs::metadata(staging).map_err(|err| SystemError::io(staging, err))?;
    if !meta.is_file() {
        return Err(SystemError::Other(format!(
            "`{}` ist keine reguläre Datei.",
            staging.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(SystemError::Invalid(format!(
            "Die Datei ist größer als {} MiB.",
            max_bytes / (1024 * 1024)
        )));
    }

    let target = upload_target(layout, slug, rel)?;
    let parent = target
        .target
        .parent()
        .ok_or_else(|| SystemError::Other("upload target has no parent".to_string()))?;
    let scratch = scratch_path(parent, target.rel.rsplit('/').next().unwrap_or_default());

    match copy_into_place(staging, &scratch, &target.target, parent) {
        Ok(bytes) => Ok(Published {
            path: target.rel,
            bytes,
        }),
        Err(err) => {
            remove_scratch(&scratch);
            Err(err)
        }
    }
}

/// Copy `staging` to `scratch`, give it the docroot's mode and the parent's
/// owner, and publish it under `target` without ever replacing an existing file.
fn copy_into_place(staging: &Path, scratch: &Path, target: &Path, parent: &Path) -> Result<u64> {
    let mut source = std::fs::File::open(staging).map_err(|err| SystemError::io(staging, err))?;
    let mut destination = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(scratch)
        .map_err(|err| SystemError::io(scratch, err))?;

    let bytes = std::io::copy(&mut source, &mut destination)
        .map_err(|err| SystemError::io(scratch, err))?;
    // Flush before the file becomes visible under its real name: a crash must
    // not leave a published file with a size but without content.
    destination
        .sync_all()
        .map_err(|err| SystemError::io(scratch, err))?;
    drop(destination);

    std::fs::set_permissions(scratch, std::fs::Permissions::from_mode(0o644))
        .map_err(|err| SystemError::io(scratch, err))?;
    inherit_owner(parent, scratch)?;

    match std::fs::hard_link(scratch, target) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(SystemError::Invalid(
                "Der Dateiname wurde gerade belegt — bitte die Seite neu laden.".to_string(),
            ))
        }
        Err(err) => return Err(SystemError::io(target, err)),
    }
    remove_scratch(scratch);

    Ok(bytes)
}

/// A scratch name next to the destination, so `hard_link` stays on one
/// filesystem and inside the release.
///
/// The counter keeps two parallel uploads of the same name from sharing a
/// scratch file; the process id keeps a leftover from a previous run distinct.
fn scratch_path(parent: &Path, name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".{name}.kodimans-{}-{serial}.tmp",
        std::process::id()
    ))
}

/// Removing the scratch file is best effort: a leftover dotfile is ugly, not a
/// security problem, and failing the upload over it would be worse.
fn remove_scratch(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "cannot remove a scratch file")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileKind;

    /// A sandbox with one active release `0000000001-000000000`.
    fn sandbox() -> (tempfile::TempDir, Layout, Slug) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();

        let slug = Slug::parse("demo").unwrap();
        let release = layout.releases(&slug).join("0000000001-000000000");
        std::fs::create_dir_all(release.join("assets")).unwrap();
        std::fs::write(release.join("index.html"), "<h1>hallo</h1>").unwrap();
        std::fs::write(release.join("assets/app.css"), "body{}").unwrap();
        std::os::unix::fs::symlink("/etc", release.join("escape")).unwrap();
        std::os::unix::fs::symlink(&release, layout.current_link(&slug)).unwrap();

        (dir, layout, slug)
    }

    #[test]
    fn a_mode_is_applied_and_a_setuid_bit_is_refused() {
        let (_dir, layout, slug) = sandbox();

        assert_eq!(
            set_mode(&layout, &slug, "index.html", 0o640).unwrap(),
            "index.html"
        );
        let mode = std::fs::metadata(layout.docroot(&slug).join("index.html"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640);

        // setuid/setgid/sticky are not a permission fix.
        let err = set_mode(&layout, &slug, "index.html", 0o4755).unwrap_err();
        assert!(err.to_string().contains("nicht erlaubt"), "{err}");
        let mode = std::fs::metadata(layout.docroot(&slug).join("index.html"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "a refused mode changes nothing");

        // A directory can be changed as well.
        assert_eq!(set_mode(&layout, &slug, "assets", 0o750).unwrap(), "assets");
    }

    #[test]
    fn a_symlink_and_a_missing_file_are_not_chmodded() {
        let (_dir, layout, slug) = sandbox();

        // The link points at /etc — following it would chmod the host.
        let err = set_mode(&layout, &slug, "escape", 0o600).unwrap_err();
        assert!(err.to_string().contains("Symlink"), "{err}");

        let err = set_mode(&layout, &slug, "fehlt.txt", 0o600).unwrap_err();
        assert!(err.to_string().contains("gibt es nicht"), "{err}");

        // The release root is not the operator's to chmod.
        let err = set_mode(&layout, &slug, "", 0o700).unwrap_err();
        assert!(err.to_string().contains("Wurzelverzeichnis"), "{err}");

        // `..` never leaves the jail.
        assert!(set_mode(&layout, &slug, "../index.html", 0o600).is_err());
    }

    #[test]
    fn lists_the_active_release_with_directories_first() {
        let (_dir, layout, slug) = sandbox();

        let root_listing = listing(&layout, &slug, "").unwrap();

        assert!(!root_listing.missing);
        assert_eq!(root_listing.path, "");
        assert!(root_listing
            .absolute
            .ends_with("releases/0000000001-000000000"));
        let names: Vec<&str> = root_listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, vec!["assets", "escape", "index.html"]);
        assert_eq!(root_listing.entries[0].kind, Kind::Dir);
        assert_eq!(root_listing.entries[1].kind, Kind::Link);
        assert_eq!(root_listing.entries[1].target.as_deref(), Some("/etc"));
        assert_eq!(root_listing.entries[2].kind, Kind::File);
        assert_eq!(root_listing.entries[2].size, 14);
        assert!(root_listing.entries[2].modified.is_some());

        let nested = listing(&layout, &slug, "/assets/").unwrap();
        let names: Vec<&str> = nested
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(names, vec!["app.css"]);
    }

    #[test]
    fn refuses_paths_that_climb_out_of_the_docroot() {
        let (_dir, layout, slug) = sandbox();

        for bad in [
            "..",
            "../etc/passwd",
            "assets/../../etc/passwd",
            "a/../../b",
        ] {
            let err = listing(&layout, &slug, bad).unwrap_err().to_string();
            assert!(err.contains("nicht erlaubt"), "{bad}: {err}");
        }

        assert_eq!(normalize("./assets//app.css").unwrap(), "assets/app.css");
        assert_eq!(normalize("").unwrap(), "");
        // A control character in a file name would end up in the page.
        assert!(normalize("a\nb").is_err());
    }

    #[test]
    fn refuses_a_current_link_that_points_out_of_the_site() {
        let (_dir, layout, slug) = sandbox();

        // A tampered `current`: the jail has to refuse it instead of turning
        // `/etc` into the browser's root.
        std::fs::remove_file(layout.current_link(&slug)).unwrap();
        std::os::unix::fs::symlink("/etc", layout.current_link(&slug)).unwrap();

        let err = listing(&layout, &slug, "").unwrap_err().to_string();
        assert!(err.contains("aus dem Site-Verzeichnis heraus"), "{err}");
    }

    #[test]
    fn preview_refuses_directories() {
        let (_dir, layout, slug) = sandbox();
        let err = preview(&layout, &slug, "assets").unwrap_err().to_string();
        assert!(err.contains("ist ein Verzeichnis"), "{err}");
    }

    #[test]
    fn a_site_without_a_release_is_missing_not_broken() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();
        let slug = Slug::parse("frisch").unwrap();
        std::fs::create_dir_all(layout.site_root(&slug)).unwrap();

        let listing = listing(&layout, &slug, "").unwrap();
        assert!(listing.missing);
        assert!(listing.entries.is_empty());
        assert_eq!(listing.path, "");

        let err = preview(&layout, &slug, "index.html")
            .unwrap_err()
            .to_string();
        assert!(err.contains("kein aktives Release"), "{err}");
    }

    #[test]
    fn never_follows_a_symlink() {
        let (_dir, layout, slug) = sandbox();

        let err = listing(&layout, &slug, "escape").unwrap_err().to_string();
        assert!(err.contains("folgt keinen Verknüpfungen"), "{err}");

        let err = preview(&layout, &slug, "escape/passwd")
            .unwrap_err()
            .to_string();
        assert!(err.contains("folgt keinen Verknüpfungen"), "{err}");

        let err = chunk(&layout, &slug, "escape/passwd", 0, 16)
            .unwrap_err()
            .to_string();
        assert!(err.contains("folgt keinen Verknüpfungen"), "{err}");
    }

    #[test]
    fn preview_keeps_text_readable_and_binary_opaque() {
        let (_dir, layout, slug) = sandbox();

        let text = preview(&layout, &slug, "index.html").unwrap();
        assert_eq!(text.content, Content::Text("<h1>hallo</h1>".into()));
        assert!(!text.truncated);
        assert_eq!(text.size, 14);
        assert_eq!(text.path, "index.html");

        // A NUL byte means "not text", even if the bytes are valid UTF-8.
        std::fs::write(
            layout.docroot(&slug).join("logo.png"),
            [0x89, b'P', 0x00, 0xff],
        )
        .unwrap();
        let binary = preview(&layout, &slug, "logo.png").unwrap();
        assert_eq!(
            binary.content,
            Content::Binary(vec![0x89, 0x50, 0x00, 0xff])
        );
    }

    #[test]
    fn preview_stops_at_the_size_limit_and_says_so() {
        let (_dir, layout, slug) = sandbox();
        let big = vec![b'a'; (MAX_PREVIEW_BYTES + 10) as usize];
        std::fs::write(layout.docroot(&slug).join("big.log"), &big).unwrap();

        let preview = preview(&layout, &slug, "big.log").unwrap();
        assert!(preview.truncated);
        assert_eq!(preview.size, big.len() as u64);
        match preview.content {
            Content::Text(text) => assert_eq!(text.len(), MAX_PREVIEW_BYTES as usize),
            other => panic!("expected text, got {other:?}"),
        }
    }

    #[test]
    fn chunks_walk_the_file_and_report_the_end() {
        let (_dir, layout, slug) = sandbox();
        std::fs::write(layout.docroot(&slug).join("data.bin"), b"0123456789").unwrap();

        let first = chunk(&layout, &slug, "data.bin", 0, 4).unwrap();
        assert_eq!(first.bytes, b"0123");
        assert!(!first.eof);
        assert_eq!(first.size, 10);

        let last = chunk(&layout, &slug, "data.bin", 8, 4).unwrap();
        assert_eq!(last.bytes, b"89");
        assert!(last.eof);

        // Reading past the end is not an error: that is how a download loop
        // terminates when the file shrank between two calls.
        let beyond = chunk(&layout, &slug, "data.bin", 99, 4).unwrap();
        assert!(beyond.bytes.is_empty());
        assert!(beyond.eof);
    }

    #[test]
    fn a_directory_with_more_entries_than_the_cap_is_truncated() {
        let (_dir, layout, slug) = sandbox();
        let release = layout.docroot(&slug);

        for index in 0..(MAX_ENTRIES + 5) {
            std::fs::write(release.join(format!("f{index:05}")), "x").unwrap();
        }

        let listing = listing(&layout, &slug, "").unwrap();
        assert!(listing.truncated);
        assert_eq!(listing.entries.len(), MAX_ENTRIES);
    }

    // ------------------------------------------------------ writing files --

    #[test]
    fn creates_a_directory_and_a_text_file() {
        let (_dir, layout, slug) = sandbox();

        assert_eq!(mkdir(&layout, &slug, "notizen").unwrap(), "notizen");
        assert_eq!(
            write_text(&layout, &slug, "notizen/hallo.txt", "servus").unwrap(),
            "notizen/hallo.txt"
        );

        let preview = preview(&layout, &slug, "notizen/hallo.txt").unwrap();
        assert_eq!(preview.content, Content::Text("servus".into()));
        // The new directory is in the listing, like any other.
        let names: Vec<String> = listing(&layout, &slug, "")
            .unwrap()
            .entries
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(names.contains(&"notizen".to_string()));
    }

    #[test]
    fn a_new_entry_belongs_to_the_owner_of_its_directory() {
        let (_dir, layout, slug) = sandbox();
        let parent = layout.releases(&slug).join("0000000001-000000000/assets");

        mkdir(&layout, &slug, "assets/neu").unwrap();
        write_text(&layout, &slug, "assets/neu/notiz.txt", "hallo").unwrap();

        // The daemon runs as root; the site user has to keep working in what it
        // created, so a fresh entry inherits the directory it was made in.
        let want = std::fs::metadata(&parent).unwrap();
        for path in [parent.join("neu"), parent.join("neu/notiz.txt")] {
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.uid(), want.uid(), "{}", path.display());
            assert_eq!(meta.gid(), want.gid(), "{}", path.display());
        }
    }

    #[test]
    fn an_existing_file_is_replaced_not_duplicated() {
        let (_dir, layout, slug) = sandbox();
        write_text(&layout, &slug, "index.html", "<h1>neu</h1>").unwrap();
        assert_eq!(
            preview(&layout, &slug, "index.html").unwrap().content,
            Content::Text("<h1>neu</h1>".into())
        );
    }

    #[test]
    fn writing_refuses_a_link_and_a_way_out() {
        let (_dir, layout, slug) = sandbox();

        // `escape` is a link to /etc: writing through it would change the host.
        let err = write_text(&layout, &slug, "escape/passwd", "x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("folgt keinen Verknüpfungen"), "{err}");

        // A top-level link as the target is refused as well.
        let err = write_text(&layout, &slug, "escape", "x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Verknüpfung"), "{err}");

        let err = write_text(&layout, &slug, "../aussen.txt", "x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("nicht erlaubt"), "{err}");
    }

    #[test]
    fn writing_refuses_a_directory_as_target() {
        let (_dir, layout, slug) = sandbox();
        let err = write_text(&layout, &slug, "assets", "x")
            .unwrap_err()
            .to_string();
        assert!(err.contains("keine reguläre Datei"), "{err}");
    }

    #[test]
    fn the_editor_limit_is_enforced() {
        let (_dir, layout, slug) = sandbox();
        let big = "a".repeat(MAX_WRITE_BYTES + 1);
        let err = write_text(&layout, &slug, "big.txt", &big)
            .unwrap_err()
            .to_string();
        assert!(err.contains("größer als"), "{err}");
        assert!(!layout.docroot(&slug).join("big.txt").exists());
    }

    #[test]
    fn mkdir_refuses_an_existing_name_and_a_missing_parent() {
        let (_dir, layout, slug) = sandbox();
        let err = mkdir(&layout, &slug, "assets").unwrap_err().to_string();
        assert!(err.contains("gibt es schon"), "{err}");

        let err = mkdir(&layout, &slug, "fehlt/tief").unwrap_err().to_string();
        assert!(err.contains("gibt es nicht"), "{err}");
    }

    #[test]
    fn renaming_moves_the_file_and_refuses_an_existing_target() {
        let (_dir, layout, slug) = sandbox();

        assert_eq!(
            rename(&layout, &slug, "index.html", "start.html").unwrap(),
            "start.html"
        );
        assert_eq!(
            preview(&layout, &slug, "start.html").unwrap().content,
            Content::Text("<h1>hallo</h1>".into())
        );
        assert!(!layout.docroot(&slug).join("index.html").exists());

        std::fs::write(layout.docroot(&slug).join("belegt.txt"), "x").unwrap();
        let err = rename(&layout, &slug, "start.html", "belegt.txt")
            .unwrap_err()
            .to_string();
        assert!(err.contains("gibt es schon"), "{err}");

        let err = rename(&layout, &slug, "start.html", "../weg.html")
            .unwrap_err()
            .to_string();
        assert!(err.contains("nicht erlaubt"), "{err}");
    }

    #[test]
    fn deleting_moves_files_links_and_empty_directories_into_the_trash() {
        let (_dir, layout, slug) = sandbox();
        let root = layout.docroot(&slug);

        assert_eq!(trash(&layout, &slug, "index.html").unwrap(), "index.html");
        assert!(!root.join("index.html").exists());

        // A link is trashed as a link; /etc stays untouched.
        assert_eq!(trash(&layout, &slug, "escape").unwrap(), "escape");
        assert!(!root.join("escape").exists());
        assert!(std::path::Path::new("/etc").exists());

        // `assets` holds `app.css`, so it is not empty.
        let err = trash(&layout, &slug, "assets").unwrap_err().to_string();
        assert!(err.contains("nicht leer"), "{err}");

        trash(&layout, &slug, "assets/app.css").unwrap();
        assert_eq!(trash(&layout, &slug, "assets").unwrap(), "assets");
        assert!(!root.join("assets").exists());

        let entries = trash_entries(&layout, &slug).unwrap();
        let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
        assert_eq!(paths, ["assets", "assets/app.css", "escape", "index.html"]);
        assert!(entries.iter().all(|entry| entry.id.contains('/')));
        assert!(entries.iter().all(|entry| entry.day.len() == 10));
        // The deleted link is still a link, not its target.
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.path == "escape")
                .unwrap()
                .kind,
            Kind::Link
        );
    }

    #[test]
    fn a_restore_puts_the_entry_back_and_refuses_an_occupied_path() {
        let (_dir, layout, slug) = sandbox();
        let root = layout.docroot(&slug);

        trash(&layout, &slug, "index.html").unwrap();
        let entry = trash_entries(&layout, &slug)
            .unwrap()
            .into_iter()
            .find(|entry| entry.path == "index.html")
            .expect("the deleted file is listed");

        assert_eq!(restore(&layout, &slug, &entry.id).unwrap(), "index.html");
        assert_eq!(
            std::fs::read_to_string(root.join("index.html")).unwrap(),
            "<h1>hallo</h1>"
        );
        assert!(trash_entries(&layout, &slug).unwrap().is_empty());

        // A newer file at the same path is not overwritten.
        trash(&layout, &slug, "index.html").unwrap();
        std::fs::write(root.join("index.html"), "neu").unwrap();
        let entry = trash_entries(&layout, &slug).unwrap().remove(0);
        let err = restore(&layout, &slug, &entry.id).unwrap_err().to_string();
        assert!(err.contains("gibt es wieder"), "{err}");
        assert_eq!(
            std::fs::read_to_string(root.join("index.html")).unwrap(),
            "neu"
        );
    }

    #[test]
    fn a_restore_of_a_missing_or_malformed_entry_is_refused() {
        let (_dir, layout, slug) = sandbox();
        for id in [
            "",
            "x",
            "2026-12-06",
            "../x",
            "2026-12-06/..",
            "2026-12-06/x",
        ] {
            assert!(restore(&layout, &slug, id).is_err(), "{id:?} was accepted");
        }
    }

    #[test]
    fn the_pruner_drops_old_entries_and_keeps_young_ones() {
        let (_dir, layout, slug) = sandbox();
        trash(&layout, &slug, "index.html").unwrap();

        let young = now_unix();
        assert_eq!(prune_trash(&layout, &slug, young).unwrap(), 0);
        assert_eq!(trash_entries(&layout, &slug).unwrap().len(), 1);

        let late = young + (TRASH_KEEP_DAYS + 1) * 86_400;
        assert_eq!(prune_trash(&layout, &slug, late).unwrap(), 1);
        assert!(trash_entries(&layout, &slug).unwrap().is_empty());
        assert!(!layout
            .site_root(&slug)
            .join(TRASH_DIR)
            .join(clock::day_stamp(young))
            .exists());
    }

    #[test]
    fn a_second_deletion_in_the_same_second_gets_its_own_entry() {
        let (_dir, layout, slug) = sandbox();
        let root = layout.docroot(&slug);

        for name in ["a.txt", "b.txt"] {
            std::fs::write(root.join(name), "x").unwrap();
            trash(&layout, &slug, name).unwrap();
        }
        let entries = trash_entries(&layout, &slug).unwrap();
        assert_eq!(entries.len(), 2);
        assert_ne!(entries[0].id, entries[1].id);
    }

    #[test]
    fn the_release_root_is_never_deleted_or_renamed() {
        let (_dir, layout, slug) = sandbox();
        assert!(trash(&layout, &slug, "").is_err());
        assert!(rename(&layout, &slug, "", "x").is_err());
        assert!(trash(&layout, &slug, "gibtsnicht")
            .unwrap_err()
            .to_string()
            .contains("gibt es nicht"));
    }

    // ---------------------------------------------------- uploading files --

    #[test]
    fn an_upload_lands_with_mode_and_owner_and_leaves_no_scratch() {
        let (_dir, layout, slug) = sandbox();
        let staging = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(staging.path(), [0x89, b'P', b'N', b'G', 0]).unwrap();

        let published = publish_upload(&layout, &slug, "assets/logo.png", staging.path()).unwrap();
        assert_eq!(published.path, "assets/logo.png");
        assert_eq!(published.bytes, 5);

        let target = layout.docroot(&slug).join("assets/logo.png");
        assert_eq!(
            std::fs::read(&target).unwrap(),
            vec![0x89, b'P', b'N', b'G', 0]
        );

        // Same rules as a deployed file: readable by nginx, owned by the site
        // user, so the next upload into the directory still works.
        let meta = std::fs::metadata(&target).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        let parent = std::fs::metadata(layout.docroot(&slug).join("assets")).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (parent.uid(), parent.gid()));

        // The scratch copy is an implementation detail, not a file in the
        // docroot the operator has to clean up.
        let mut names: Vec<String> = std::fs::read_dir(layout.docroot(&slug).join("assets"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        assert_eq!(names, vec!["app.css", "logo.png"]);
    }

    #[test]
    fn an_upload_never_replaces_and_never_climbs() {
        let (_dir, layout, slug) = sandbox();
        let staging = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(staging.path(), "neu").unwrap();

        let err = publish_upload(&layout, &slug, "index.html", staging.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("gibt es schon"), "{err}");
        assert_eq!(
            std::fs::read_to_string(layout.docroot(&slug).join("index.html")).unwrap(),
            "<h1>hallo</h1>"
        );

        // A link counts as taken: publishing through it would write to /etc.
        let err = publish_upload(&layout, &slug, "escape", staging.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("gibt es schon"), "{err}");

        let err = publish_upload(&layout, &slug, "../aussen.bin", staging.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("nicht erlaubt"), "{err}");

        let err = publish_upload(&layout, &slug, "fehlt/tief.bin", staging.path())
            .unwrap_err()
            .to_string();
        assert!(err.contains("gibt es nicht"), "{err}");

        assert!(!layout.site_root(&slug).join("aussen.bin").exists());
    }

    #[test]
    fn an_upload_above_the_limit_is_refused_and_stays_invisible() {
        let (_dir, layout, slug) = sandbox();
        let staging = tempfile::NamedTempFile::new().unwrap();

        // Exactly at the limit is allowed; one byte more is not.
        std::fs::write(staging.path(), b"12345678").unwrap();
        let published =
            publish_upload_max(&layout, &slug, "assets/passend.bin", staging.path(), 8).unwrap();
        assert_eq!(published.bytes, 8);

        std::fs::write(staging.path(), b"123456789").unwrap();
        let err = publish_upload_max(&layout, &slug, "assets/zu-gross.bin", staging.path(), 8)
            .unwrap_err()
            .to_string();
        assert!(err.contains("größer als"), "{err}");
        assert!(!layout.docroot(&slug).join("assets/zu-gross.bin").exists());
    }
}
