//! Private container registries: `docker login` and `docker logout`.
//!
//! The panel stores **no** registry password. The secret lives exactly where
//! docker needs it — `$DOCKER_CONFIG/config.json` (or `~/.docker/config.json`,
//! mode `0600`, written by docker itself) — and nowhere else. That is the whole
//! point of this module: a second copy would be a new secret with its own
//! rotation, and this page has nothing to rotate.
//!
//! Reading is a state, not an error: a host that never logged in has no file,
//! and that is `configured: false` with an empty list. What the module never
//! does is print the `auth` field — it holds `base64(user:password)`. The page
//! shows which server has credentials, not which password.
//!
//! Two rules of the house shape the rest:
//! * The password goes to `docker login` on **stdin** (`--password-stdin`), so
//!   it never appears in a process list or in the journal.
//! * Server and user are validated here (no leading dash, no whitespace), so a
//!   crafted form cannot smuggle another `docker` argument.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Result, SystemError};

/// Longest server or user name the panel accepts.
pub const MAX_FIELD: usize = 200;

/// Longest password the panel forwards. Not a policy, just a sanity bound.
pub const MAX_PASSWORD: usize = 4096;

/// What `/docker/registries` shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Absolute path of the file that was read.
    pub path: PathBuf,
    /// The file exists (a host that never logged in has none).
    pub configured: bool,
    /// One entry per registry docker holds credentials for.
    pub entries: Vec<Entry>,
    /// `credsStore` / `credHelpers` — docker keeps the passwords somewhere else
    /// then, and the list below cannot show them.
    pub helper: Option<String>,
}

/// One registry in [`Status`], without the secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `registry.example.com`, `registry.example.com:5000`,
    /// `https://index.docker.io/v1/`.
    pub server: String,
    /// An `auth`, `identitytoken` or `registrytoken` field is present.
    pub has_credentials: bool,
}

/// Runs `docker login` / `docker logout`. The trait keeps the tests off the
/// real binary and off the operator's config file.
pub trait Runner: Send + Sync {
    /// `docker login <server> --username <user> --password-stdin`.
    fn login(&self, server: &str, user: &str, password: &str) -> Result<()>;
    /// `docker logout <server>`.
    fn logout(&self, server: &str) -> Result<()>;
}

/// The real thing: `docker` from `panel.toml` or the `PATH`.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    bin: PathBuf,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }
}

impl Runner for CommandRunner {
    fn login(&self, server: &str, user: &str, password: &str) -> Result<()> {
        // `--password-stdin` is not decoration: without it the password would
        // be an argument of a root process, visible in `/proc` for its runtime.
        let mut child = Command::new(&self.bin)
            .args(["login", server, "--username", user, "--password-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("LANG", "C")
            .spawn()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SystemError::Other(format!(
                        "`{}` ist nicht installiert oder nicht im PATH.",
                        self.bin.display()
                    ))
                } else {
                    SystemError::io(&self.bin, err)
                }
            })?;

        {
            use std::io::Write;
            let mut stdin = child.stdin.take().ok_or_else(|| {
                SystemError::Other("`docker login` nahm keine Eingabe an.".into())
            })?;
            stdin
                .write_all(password.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .map_err(|err| SystemError::io(&self.bin, err))?;
            // Dropping stdin closes the pipe, which is what ends the prompt.
        }

        let output = child
            .wait_with_output()
            .map_err(|err| SystemError::io(&self.bin, err))?;
        finish(&self.bin, &["login", server], &output)
    }

    fn logout(&self, server: &str) -> Result<()> {
        let output = Command::new(&self.bin)
            .args(["logout", server])
            .stdin(Stdio::null())
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SystemError::Other(format!(
                        "`{}` ist nicht installiert oder nicht im PATH.",
                        self.bin.display()
                    ))
                } else {
                    SystemError::io(&self.bin, err)
                }
            })?;
        finish(&self.bin, &["logout", server], &output)
    }
}

/// Turn a finished child into `Ok` or a sentence with docker's own complaint.
fn finish(bin: &Path, args: &[&str], output: &std::process::Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Err(SystemError::Command {
        cmd: format!("{} {}", bin.display(), args.join(" ")),
        stderr: if stderr.is_empty() { stdout } else { stderr },
    })
}

/// Where docker keeps its client config: `$DOCKER_CONFIG`, else `~/.docker`.
///
/// `paneld` runs as root, so this is `/root/.docker` on a normal host. When the
/// unit does not set `HOME`, `/root` is the fallback — resolving `~` through
/// the passwd entry would be a libc lookup for a path that is known anyway.
pub fn config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("DOCKER_CONFIG").map(PathBuf::from) {
        if !dir.as_os_str().is_empty() {
            return dir;
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| !home.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("/root"));
    home.join(".docker")
}

/// Read the registries docker is logged in to, from `dir/config.json`.
///
/// A missing file is a state (`configured: false`); a file that is not valid
/// JSON is an error, because then the panel cannot say what is configured and
/// must not pretend nothing is.
pub fn read(dir: &Path) -> Result<Status> {
    let path = dir.join("config.json");
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Status {
                path,
                ..Status::default()
            })
        }
        Err(err) => return Err(SystemError::io(&path, err)),
    };

    let document: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        SystemError::Invalid(format!(
            "`{}` ist kein gültiges JSON: {err}. Auch `docker login` würde diese Datei \
             nicht mehr lesen.",
            path.display()
        ))
    })?;

    let mut entries = Vec::new();
    if let Some(auths) = document.get("auths").and_then(|value| value.as_object()) {
        for (server, value) in auths {
            let has_credentials = value
                .get("auth")
                .or_else(|| value.get("identitytoken"))
                .or_else(|| value.get("registrytoken"))
                .is_some_and(|token| !token.as_str().unwrap_or_default().is_empty());
            entries.push(Entry {
                server: server.clone(),
                has_credentials,
            });
        }
    }
    // Stable order: `auths` is a map, and a map has no order the operator could
    // rely on across docker versions.
    entries.sort_by(|left, right| left.server.cmp(&right.server));

    let helper = document
        .get("credsStore")
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(|value| format!("credsStore: {value}"))
        .or_else(|| {
            document
                .get("credHelpers")
                .and_then(|value| value.as_object())
                .filter(|helpers| !helpers.is_empty())
                .map(|helpers| {
                    let mut names: Vec<&str> = helpers.keys().map(String::as_str).collect();
                    names.sort_unstable();
                    format!("credHelpers: {}", names.join(", "))
                })
        });

    Ok(Status {
        path,
        configured: true,
        entries,
        helper,
    })
}

/// `docker login` — the password is forwarded, never stored.
pub fn login(runner: &dyn Runner, server: &str, user: &str, password: &str) -> Result<()> {
    let server = validate_server(server)?;
    let user = validate_user(user)?;
    validate_password(password)?;
    runner.login(&server, &user, password)
}

/// `docker logout` — removes the entry from docker's own config file.
pub fn logout(runner: &dyn Runner, server: &str) -> Result<()> {
    let server = validate_server(server)?;
    runner.logout(&server)
}

/// Whether `raw` may be handed to `docker login` as a server.
pub fn valid_server(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_FIELD
        && !raw.starts_with('-')
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
}

/// Whether `raw` may be handed to `docker login` as a user name.
pub fn valid_user(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_FIELD
        && !raw.starts_with('-')
        && !raw.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn validate_server(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if valid_server(raw) {
        return Ok(raw.to_string());
    }
    Err(SystemError::Invalid(format!(
        "`{raw}` ist keine Registry-Adresse — erlaubt sind Buchstaben, Ziffern, `.`, `-`, \
         `:` und `/`, zum Beispiel registry.example.com oder registry.example.com:5000."
    )))
}

fn validate_user(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if valid_user(raw) {
        return Ok(raw.to_string());
    }
    Err(SystemError::Invalid(
        "Bitte einen Benutzernamen ohne Leerzeichen angeben.".into(),
    ))
}

/// `docker login --password-stdin` reads one line: a newline inside the
/// password would cut it off, and the login would fail with a wrong password.
fn validate_password(raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(SystemError::Invalid(
            "Bitte das Passwort (oder den Token) der Registry angeben.".into(),
        ));
    }
    if raw.len() > MAX_PASSWORD {
        return Err(SystemError::Invalid(format!(
            "Das Passwort ist länger als {MAX_PASSWORD} Zeichen — das ist kein Token, \
             sondern ein Versehen."
        )));
    }
    if raw.contains('\n') || raw.contains('\r') {
        return Err(SystemError::Invalid(
            "Das Passwort darf keinen Zeilenumbruch enthalten — `docker login` liest nur \
             eine Zeile von der Eingabe."
                .into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Records what would have been sent to `docker`, including the password,
    /// so a test can prove the value arrives where it is expected.
    #[derive(Default)]
    struct FakeDocker {
        calls: Mutex<Vec<String>>,
        failure: Option<String>,
    }

    impl FakeDocker {
        fn failing(message: &str) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                failure: Some(message.to_string()),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Runner for FakeDocker {
        fn login(&self, server: &str, user: &str, password: &str) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("login {server} {user} <{password}>"));
            match &self.failure {
                Some(message) => Err(SystemError::Command {
                    cmd: format!("docker login {server}"),
                    stderr: message.clone(),
                }),
                None => Ok(()),
            }
        }

        fn logout(&self, server: &str) -> Result<()> {
            self.calls.lock().unwrap().push(format!("logout {server}"));
            match &self.failure {
                Some(message) => Err(SystemError::Command {
                    cmd: format!("docker logout {server}"),
                    stderr: message.clone(),
                }),
                None => Ok(()),
            }
        }
    }

    fn write_config(dir: &Path, content: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("config.json"), content).unwrap();
    }

    #[test]
    fn a_host_without_a_config_file_is_a_state() {
        let dir = tempfile::tempdir().unwrap();
        let status = read(dir.path()).unwrap();

        assert!(!status.configured);
        assert!(status.entries.is_empty());
        assert!(status.helper.is_none());
        assert!(status.path.ends_with("config.json"));
    }

    #[test]
    fn the_servers_are_listed_without_their_secrets() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"{
              "auths": {
                "registry.example.com:5000": { "auth": "dXNlcjpwYXNz" },
                "https://index.docker.io/v1/": { "auth": "" }
              },
              "HttpHeaders": { "User-Agent": "Docker-Client/27.3.1 (linux)" }
            }"#,
        );

        let status = read(dir.path()).unwrap();
        assert!(status.configured);
        assert_eq!(status.entries.len(), 2);
        // Sorted, so the page does not jump between docker versions.
        assert_eq!(status.entries[0].server, "https://index.docker.io/v1/");
        assert!(
            !status.entries[0].has_credentials,
            "ein leerer auth-Eintrag ist keine Anmeldung"
        );
        assert_eq!(status.entries[1].server, "registry.example.com:5000");
        assert!(status.entries[1].has_credentials);
        assert!(status.helper.is_none());
    }

    /// Docker may keep the passwords in a credential helper; then the file has
    /// no `auth` fields and the page must say why the list looks empty.
    #[test]
    fn a_credential_helper_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), r#"{ "credsStore": "pass", "auths": {} }"#);
        let status = read(dir.path()).unwrap();
        assert_eq!(status.helper.as_deref(), Some("credsStore: pass"));
        assert!(status.entries.is_empty());

        write_config(
            dir.path(),
            r#"{ "credHelpers": { "registry.example.com": "secretservice" } }"#,
        );
        let status = read(dir.path()).unwrap();
        assert_eq!(
            status.helper.as_deref(),
            Some("credHelpers: registry.example.com")
        );
    }

    #[test]
    fn a_broken_config_file_is_an_error_not_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "{ not json");
        let err = read(dir.path()).unwrap_err();
        assert!(err.to_string().contains("kein gültiges JSON"), "got: {err}");
    }

    #[test]
    fn login_forwards_the_password_and_stores_nothing() {
        let docker = FakeDocker::default();
        login(&docker, "registry.example.com", "deploy", "s3cret").unwrap();

        assert_eq!(
            docker.calls(),
            vec!["login registry.example.com deploy <s3cret>"]
        );
    }

    #[test]
    fn logout_removes_the_server_from_the_config() {
        let docker = FakeDocker::default();
        logout(&docker, "registry.example.com:5000").unwrap();
        assert_eq!(docker.calls(), vec!["logout registry.example.com:5000"]);
    }

    #[test]
    fn a_refused_login_keeps_dockers_sentence() {
        let docker = FakeDocker::failing("Error response from daemon: Get https://…: 401");
        let err = login(&docker, "registry.example.com", "deploy", "wrong").unwrap_err();
        assert!(err.to_string().contains("401"), "got: {err}");
    }

    /// A crafted form must not add an argument to the command line, and a
    /// password with a newline would lose everything after it.
    #[test]
    fn server_user_and_password_are_validated() {
        let docker = FakeDocker::default();

        assert!(login(&docker, "--debug", "deploy", "pw").is_err());
        assert!(login(&docker, "registry example.com", "deploy", "pw").is_err());
        assert!(login(&docker, "registry.example.com", "-user", "pw").is_err());
        assert!(login(&docker, "registry.example.com", "de ploy", "pw").is_err());
        assert!(login(&docker, "registry.example.com", "deploy", "").is_err());
        assert!(login(&docker, "registry.example.com", "deploy", "a\nb").is_err());
        assert!(logout(&docker, "registry example.com").is_err());

        assert!(docker.calls().is_empty(), "{:?}", docker.calls());

        assert!(valid_server("registry.example.com:5000"));
        assert!(valid_server("https://index.docker.io/v1/"));
        assert!(!valid_server(""));
        assert!(!valid_server("-v"));
        assert!(!valid_server("a b"));
        assert!(valid_user("deploy-bot"));
        assert!(!valid_user("deploy bot"));
    }

    #[test]
    fn the_config_dir_is_never_empty() {
        // `config_dir` reads the process environment, which the test harness
        // shares with everything else — so only the shape is asserted here,
        // not a variable another test could have set.
        assert!(!config_dir().as_os_str().is_empty());
    }
}
