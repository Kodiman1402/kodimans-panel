//! Directory protection: HTTP Basic auth in front of one site.
//!
//! Two files, both below `www/<slug>/protect/` and therefore outside the
//! docroot:
//! * `htpasswd` — `user:$2y$…` lines for nginx' `auth_basic_user_file`.
//! * `auth.conf` — the two directives the vhost includes. Its existence is what
//!   switches protection on, so turning it off deletes one file and keeps the
//!   users; turning it back on is one click.
//!
//! Invariants:
//! * `auth_basic` is only ever written with at least one user behind it. An
//!   empty `htpasswd` locks out everybody, including the operator.
//! * nginx reads an included file only while loading its configuration, so
//!   every change reloads and a rejected configuration restores both files byte
//!   for byte.
//! * The ACME location in the vhost carries `auth_basic off`, so a certificate
//!   can still be issued and renewed for a protected site.

use std::path::{Path, PathBuf};

use panel_core::Slug;

use crate::config::{Config, ProfileKind};
use crate::error::{Result, SystemError};
use crate::layout::Layout;
use crate::nginx::{conf_path, write_atomic, NginxInstaller};

/// bcrypt has no room beyond 72 bytes; a longer password would be silently
/// truncated by the verifier, so it is refused instead.
pub const MAX_PASSWORD_BYTES: usize = 72;
pub const MIN_PASSWORD_CHARS: usize = 8;
pub const MAX_USER_CHARS: usize = 32;
pub const MAX_USERS: usize = 32;
pub const MAX_REALM_CHARS: usize = 64;
pub const DEFAULT_REALM: &str = "Geschützter Bereich";

/// bcrypt cost: ~250 ms per hash on current hardware. Slow enough to make a
/// stolen `htpasswd` expensive, fast enough for a login form.
const BCRYPT_COST: u32 = 12;

/// What the page shows: is protection on, which realm, which users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectState {
    pub enabled: bool,
    /// `auth_basic` text; the default while protection is off.
    pub realm: String,
    /// User names only — the hashes never leave the host.
    pub users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectReport {
    pub state: ProtectState,
    /// `false` in a sandbox profile, where nothing reloads nginx.
    pub reloaded: bool,
}

/// Both files of one site in memory, so a failed reload can put them back.
#[derive(Debug, Clone, Default)]
struct Snapshot {
    htpasswd: Option<String>,
    include: Option<String>,
}

pub struct Protector {
    config: Config,
    layout: Layout,
}

impl Protector {
    pub fn new(config: Config) -> Self {
        let layout = config.layout();
        Self { config, layout }
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// Current state; never fails because a file is missing.
    pub fn status(&self, slug: &Slug) -> Result<ProtectState> {
        Ok(self.snapshot(slug)?.state())
    }

    /// Switch protection on, or change the realm of an active protection.
    ///
    /// Fails when no user exists: an `auth_basic` without a `htpasswd` entry
    /// denies everyone, which looks like a broken site and not like security.
    pub fn enable(&self, slug: &Slug, realm: &str) -> Result<ProtectReport> {
        let realm = validate_realm(realm)?;
        let before = self.snapshot(slug)?;

        if parse_htpasswd(before.htpasswd.as_deref().unwrap_or_default()).is_empty() {
            return Err(SystemError::Invalid(
                "Verzeichnisschutz braucht mindestens einen Benutzer — lege zuerst einen an."
                    .to_string(),
            ));
        }

        let include = render_include(&realm, &self.layout.protect_htpasswd(slug))?;
        let after = Snapshot {
            htpasswd: before.htpasswd.clone(),
            include: Some(include),
        };

        let reloaded = self.commit(slug, &before, &after)?;
        Ok(ProtectReport {
            state: self.status(slug)?,
            reloaded,
        })
    }

    /// Switch protection off and keep the users.
    pub fn disable(&self, slug: &Slug) -> Result<ProtectReport> {
        let before = self.snapshot(slug)?;
        let after = Snapshot {
            htpasswd: before.htpasswd.clone(),
            include: None,
        };

        let reloaded = self.commit(slug, &before, &after)?;
        Ok(ProtectReport {
            state: self.status(slug)?,
            reloaded,
        })
    }

    /// Add `name`, or reset its password when the user already exists.
    ///
    /// An active protection stays active: only the line for `name` changes.
    pub fn add_user(&self, slug: &Slug, name: &str, password: &str) -> Result<ProtectReport> {
        let name = validate_user(name)?;
        validate_password(password)?;

        let before = self.snapshot(slug)?;
        let mut entries = parse_htpasswd(before.htpasswd.as_deref().unwrap_or_default());
        let hash = hash_password(password)?;

        match entries.iter_mut().find(|(user, _)| *user == name) {
            Some(slot) => slot.1 = hash,
            None => {
                if entries.len() >= MAX_USERS {
                    return Err(SystemError::Invalid(format!(
                        "Mehr als {MAX_USERS} Benutzer pro Seite sind nicht vorgesehen."
                    )));
                }
                entries.push((name, hash));
            }
        }

        let after = Snapshot {
            htpasswd: Some(render_htpasswd(&entries)),
            include: before.include.clone(),
        };

        let reloaded = self.commit(slug, &before, &after)?;
        Ok(ProtectReport {
            state: self.status(slug)?,
            reloaded,
        })
    }

    /// Remove `name`. The last user also switches protection off, otherwise the
    /// site would be locked for everybody.
    pub fn remove_user(&self, slug: &Slug, name: &str) -> Result<ProtectReport> {
        let name = name.trim();
        let before = self.snapshot(slug)?;
        let mut entries = parse_htpasswd(before.htpasswd.as_deref().unwrap_or_default());

        let before_len = entries.len();
        entries.retain(|(user, _)| user != name);
        if entries.len() == before_len {
            return Err(SystemError::Invalid(format!(
                "`{name}` ist für diese Seite kein Benutzer."
            )));
        }

        let (htpasswd, include) = if entries.is_empty() {
            (None, None)
        } else {
            (Some(render_htpasswd(&entries)), before.include.clone())
        };

        let after = Snapshot { htpasswd, include };
        let reloaded = self.commit(slug, &before, &after)?;
        Ok(ProtectReport {
            state: self.status(slug)?,
            reloaded,
        })
    }

    /// Delete users and protection. Called when the site is deleted.
    pub fn clear(&self, slug: &Slug) -> Result<Vec<PathBuf>> {
        let mut removed = Vec::new();
        for path in [
            self.layout.protect_include(slug),
            self.layout.protect_htpasswd(slug),
        ] {
            match std::fs::remove_file(&path) {
                Ok(()) => removed.push(path),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(SystemError::io(&path, err)),
            }
        }
        Ok(removed)
    }

    /// Write `after`; on a rejected reload put `before` back.
    fn commit(&self, slug: &Slug, before: &Snapshot, after: &Snapshot) -> Result<bool> {
        self.write_snapshot(slug, after)?;

        match self.reload() {
            Ok(reloaded) => Ok(reloaded),
            Err(err) => {
                if let Err(restore) = self.write_snapshot(slug, before) {
                    tracing::error!(
                        slug = %slug,
                        error = %restore,
                        "could not restore the previous directory protection"
                    );
                }
                Err(err)
            }
        }
    }

    fn write_snapshot(&self, slug: &Slug, snapshot: &Snapshot) -> Result<()> {
        let dir = self.layout.protect_dir(slug);
        std::fs::create_dir_all(&dir).map_err(|e| SystemError::io(&dir, e))?;

        self.write_one(
            &self.layout.protect_htpasswd(slug),
            snapshot.htpasswd.as_deref(),
        )?;
        self.write_one(
            &self.layout.protect_include(slug),
            snapshot.include.as_deref(),
        )
    }

    fn write_one(&self, path: &Path, body: Option<&str>) -> Result<()> {
        let Some(body) = body else {
            return match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(SystemError::io(path, err)),
            };
        };

        write_atomic(path, body)?;

        // `write_atomic` is world-readable (`0644`) because the other config
        // files are. `htpasswd` is not: the nginx worker needs it, nobody else.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640))
            .map_err(|e| SystemError::io(path, e))?;
        self.share_with_web_group(path);
        Ok(())
    }

    /// Hand `path` to the worker's group, best effort.
    ///
    /// A failed `chown` is logged, not fatal: the file is already correct for
    /// root and for a host where the panel itself runs as the web user.
    fn share_with_web_group(&self, path: &Path) {
        let Some(group) = self.config.web_user.as_deref() else {
            return;
        };
        let result = crate::users::resolve_gid(group).and_then(|gid| {
            crate::users::chown_group(path, gid).map_err(|e| SystemError::io(path, e))
        });
        if let Err(err) = result {
            tracing::warn!(
                path = %path.display(),
                group,
                error = %err,
                "could not hand the file to the web group"
            );
        }
    }

    fn snapshot(&self, slug: &Slug) -> Result<Snapshot> {
        Ok(Snapshot {
            htpasswd: read_optional(&self.layout.protect_htpasswd(slug))?,
            include: read_optional(&self.layout.protect_include(slug))?,
        })
    }

    fn reload(&self) -> Result<bool> {
        if self.config.profile != ProfileKind::Production {
            tracing::debug!("sandbox profile: directory protection written without reload");
            return Ok(false);
        }

        let nginx = NginxInstaller::new(self.config.clone());
        nginx.test()?;
        nginx.reload()?;
        Ok(true)
    }
}

impl Snapshot {
    fn state(&self) -> ProtectState {
        let users = parse_htpasswd(self.htpasswd.as_deref().unwrap_or_default())
            .into_iter()
            .map(|(user, _)| user)
            .collect();

        match self.include.as_deref().map(parse_realm) {
            Some(realm) => ProtectState {
                enabled: true,
                realm,
                users,
            },
            None => ProtectState {
                enabled: false,
                realm: DEFAULT_REALM.to_string(),
                users,
            },
        }
    }
}

/// `user:hash` per line. Blank lines, comments and lines without a hash are
/// skipped: a half-written file must not turn into a "user" nobody can log in as.
fn parse_htpasswd(body: &str) -> Vec<(String, String)> {
    body.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (user, hash) = line.split_once(':')?;
            let user = user.trim();
            let hash = hash.trim();
            if user.is_empty() || hash.is_empty() {
                return None;
            }
            Some((user.to_string(), hash.to_string()))
        })
        .collect()
}

fn render_htpasswd(entries: &[(String, String)]) -> String {
    let mut out = String::from("# managed by kodimans-server-panel - do not edit\n");
    for (user, hash) in entries {
        out.push_str(user);
        out.push(':');
        out.push_str(hash);
        out.push('\n');
    }
    out
}

/// The two lines the vhost includes.
fn render_include(realm: &str, htpasswd: &Path) -> Result<String> {
    let htpasswd = conf_path(htpasswd)?;
    Ok(format!(
        "# managed by kodimans-server-panel - do not edit, changes are overwritten\n\
         auth_basic \"{realm}\";\n\
         auth_basic_user_file \"{htpasswd}\";\n"
    ))
}

/// Read the realm out of an `auth.conf`; the default when the file is odd.
fn parse_realm(body: &str) -> String {
    for line in body.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("auth_basic ") else {
            continue;
        };
        let value = rest.trim().trim_end_matches(';').trim().trim_matches('"');
        if !value.is_empty() && value != "off" {
            return value.to_string();
        }
    }
    DEFAULT_REALM.to_string()
}

/// `$2y$` and not the crate's default `$2b$`: nginx delegates to `crypt(3)`,
/// which is what Apache's `htpasswd` writes and what `$2y$` marks.
pub fn hash_password(password: &str) -> Result<String> {
    bcrypt::hash_with_result(password, BCRYPT_COST)
        .map(|parts| parts.format_for_version(bcrypt::Version::TwoY))
        .map_err(|err| SystemError::Other(format!("could not hash the password: {err}")))
}

fn validate_realm(realm: &str) -> Result<String> {
    let realm = realm.trim();
    if realm.is_empty() {
        return Err(SystemError::Invalid(
            "Der Bereichsname darf nicht leer sein.".to_string(),
        ));
    }
    if realm.chars().count() > MAX_REALM_CHARS {
        return Err(SystemError::Invalid(format!(
            "Der Bereichsname darf höchstens {MAX_REALM_CHARS} Zeichen haben."
        )));
    }
    // `"` would end the nginx string early, `$` would start a variable and a
    // line break would end the directive: all three are injection vectors.
    if let Some(bad) = realm
        .chars()
        .find(|c| matches!(c, '"' | '\\' | '$' | '\n' | '\r'))
    {
        return Err(SystemError::Invalid(format!(
            "Der Bereichsname darf `{bad}` nicht enthalten."
        )));
    }
    Ok(realm.to_string())
}

fn validate_user(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(SystemError::Invalid(
            "Der Benutzername darf nicht leer sein.".to_string(),
        ));
    }
    if name.chars().count() > MAX_USER_CHARS {
        return Err(SystemError::Invalid(format!(
            "Der Benutzername darf höchstens {MAX_USER_CHARS} Zeichen haben."
        )));
    }
    // `:` separates user and hash in htpasswd.
    if let Some(bad) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    {
        return Err(SystemError::Invalid(format!(
            "Im Benutzernamen sind nur Buchstaben, Ziffern, `.`, `_` und `-` erlaubt (nicht `{bad}`)."
        )));
    }
    Ok(name.to_string())
}

fn validate_password(password: &str) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(SystemError::Invalid(format!(
            "Das Passwort braucht mindestens {MIN_PASSWORD_CHARS} Zeichen."
        )));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(SystemError::Invalid(format!(
            "Das Passwort darf höchstens {MAX_PASSWORD_BYTES} Bytes lang sein — \
             alles darüber ignoriert bcrypt."
        )));
    }
    if password.chars().any(char::is_control) {
        return Err(SystemError::Invalid(
            "Das Passwort darf keine Steuerzeichen enthalten.".to_string(),
        ));
    }
    Ok(())
}

fn read_optional(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(body) => Ok(Some(body)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(SystemError::io(path, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protector(root: &Path) -> Protector {
        let mut config = Config::for_profile(ProfileKind::Dev).unwrap();
        config.root = root.to_path_buf();
        Protector::new(config)
    }

    fn demo() -> Slug {
        Slug::parse("demo").unwrap()
    }

    #[test]
    fn a_site_starts_without_protection_and_without_users() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());

        let state = protector.status(&demo()).unwrap();
        assert!(!state.enabled);
        assert_eq!(state.realm, DEFAULT_REALM);
        assert!(state.users.is_empty());
        assert!(!protector.layout().protect_dir(&demo()).exists());
    }

    #[test]
    fn enabling_without_users_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());

        let err = protector.enable(&demo(), "Intern").unwrap_err().to_string();
        assert!(err.contains("mindestens einen Benutzer"), "{err}");
        // Nothing was written, so nginx cannot lock the site out by accident.
        assert!(!protector.layout().protect_include(&demo()).exists());
    }

    #[test]
    fn a_user_is_stored_as_a_bcrypt_hash_for_nginx() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());

        let report = protector.add_user(&demo(), "alice", "geheim-1234").unwrap();
        assert!(!report.reloaded);
        assert_eq!(report.state.users, vec!["alice".to_string()]);
        // Adding a user does not switch the protection on by itself.
        assert!(!report.state.enabled);

        let body = std::fs::read_to_string(protector.layout().protect_htpasswd(&demo())).unwrap();
        let hash = body
            .lines()
            .find_map(|line| line.strip_prefix("alice:"))
            .expect("a line for alice");
        // `$2y$` is what `crypt(3)` behind nginx expects.
        assert!(hash.starts_with("$2y$12$"), "{hash}");
        // The password itself never reaches the disk.
        assert!(!body.contains("geheim-1234"));
        assert!(bcrypt::verify("geheim-1234", hash).unwrap());

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(protector.layout().protect_htpasswd(&demo()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o640, "the hashes are not world-readable");
    }

    #[test]
    fn enable_renders_the_include_the_vhost_reads() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());
        protector.add_user(&demo(), "alice", "geheim-1234").unwrap();

        let report = protector.enable(&demo(), "Intern").unwrap();
        assert!(report.state.enabled);
        assert_eq!(report.state.realm, "Intern");

        let include = std::fs::read_to_string(protector.layout().protect_include(&demo())).unwrap();
        assert!(include.starts_with("# managed by kodimans-server-panel"));
        assert!(include.contains("auth_basic \"Intern\";\n"));
        assert!(include.contains(&format!(
            "auth_basic_user_file \"{}/www/demo/protect/htpasswd\";\n",
            dir.path().display()
        )));
    }

    #[test]
    fn disable_keeps_the_users_for_the_next_click() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());
        protector.add_user(&demo(), "alice", "geheim-1234").unwrap();
        protector.enable(&demo(), "Intern").unwrap();

        let report = protector.disable(&demo()).unwrap();
        assert!(!report.state.enabled);
        assert_eq!(report.state.users, vec!["alice".to_string()]);
        assert!(!protector.layout().protect_include(&demo()).exists());
        assert!(protector.layout().protect_htpasswd(&demo()).is_file());
    }

    #[test]
    fn a_second_password_replaces_the_hash_instead_of_the_user() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());
        protector.add_user(&demo(), "alice", "geheim-1234").unwrap();
        let first = std::fs::read_to_string(protector.layout().protect_htpasswd(&demo())).unwrap();

        protector
            .add_user(&demo(), "alice", "noch-geheimer")
            .unwrap();

        let second = std::fs::read_to_string(protector.layout().protect_htpasswd(&demo())).unwrap();
        assert_ne!(first, second, "a new salt must produce a new hash");
        assert_eq!(
            second.lines().filter(|l| l.starts_with("alice:")).count(),
            1
        );
        let hash = second
            .lines()
            .find_map(|line| line.strip_prefix("alice:"))
            .unwrap();
        assert!(bcrypt::verify("noch-geheimer", hash).unwrap());
        assert!(!bcrypt::verify("geheim-1234", hash).unwrap());
    }

    #[test]
    fn removing_the_last_user_switches_the_protection_off() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());
        protector.add_user(&demo(), "alice", "geheim-1234").unwrap();
        protector.add_user(&demo(), "bob", "geheim-5678").unwrap();
        protector.enable(&demo(), "Intern").unwrap();

        let report = protector.remove_user(&demo(), "alice").unwrap();
        assert!(report.state.enabled, "bob is still there");
        assert_eq!(report.state.users, vec!["bob".to_string()]);

        let report = protector.remove_user(&demo(), "bob").unwrap();
        assert!(!report.state.enabled, "nobody left to log in");
        assert!(report.state.users.is_empty());
        assert!(!protector.layout().protect_include(&demo()).exists());
        assert!(!protector.layout().protect_htpasswd(&demo()).exists());

        let err = protector
            .remove_user(&demo(), "bob")
            .unwrap_err()
            .to_string();
        assert!(err.contains("kein Benutzer"), "{err}");
    }

    #[test]
    fn clear_removes_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());
        protector.add_user(&demo(), "alice", "geheim-1234").unwrap();
        protector.enable(&demo(), "Intern").unwrap();

        let removed = protector.clear(&demo()).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!protector.status(&demo()).unwrap().enabled);
        // Idempotent: a second delete finds nothing and stays quiet.
        assert!(protector.clear(&demo()).unwrap().is_empty());
    }

    #[test]
    fn values_that_would_break_nginx_or_htpasswd_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());

        let err = protector
            .add_user(&demo(), "al ice", "geheim-1234")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Benutzernamen"), "{err}");

        let err = protector
            .add_user(&demo(), "alice", "kurz")
            .unwrap_err()
            .to_string();
        assert!(err.contains("mindestens"), "{err}");

        let long = "x".repeat(MAX_PASSWORD_BYTES + 1);
        let err = protector
            .add_user(&demo(), "alice", &long)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ignoriert bcrypt"), "{err}");

        protector.add_user(&demo(), "alice", "geheim-1234").unwrap();
        for realm in ["", "a\"b", "a$host", "a\nb"] {
            let err = protector.enable(&demo(), realm).unwrap_err().to_string();
            assert!(err.contains("Bereichsname"), "`{realm}`: {err}");
        }

        // A rejected value leaves the files untouched.
        assert!(!protector.layout().protect_include(&demo()).exists());
        assert_eq!(
            protector.status(&demo()).unwrap().users,
            vec!["alice".to_string()]
        );
    }

    #[test]
    fn a_hand_written_htpasswd_is_read_leniently() {
        let dir = tempfile::tempdir().unwrap();
        let protector = protector(dir.path());
        let path = protector.layout().protect_htpasswd(&demo());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "\n\
             # a comment\n\
             alice:$2y$12$abcdefghijklmnopqrstuv\n\
             kaputt\n\
             :ohne-benutzer\n\
             bob:$2y$12$zyxwvutsrqponmlkjihgfedc\n",
        )
        .unwrap();

        let state = protector.status(&demo()).unwrap();
        assert_eq!(state.users, vec!["alice".to_string(), "bob".to_string()]);

        // Rewriting keeps the existing hashes instead of asking for passwords.
        protector.add_user(&demo(), "carol", "geheim-1234").unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("alice:$2y$12$abcdefghijklmnopqrstuv\n"));
        assert!(body.contains("bob:$2y$12$zyxwvutsrqponmlkjihgfedc\n"));
        assert!(body.contains("carol:$2y$12$"));
    }
}
