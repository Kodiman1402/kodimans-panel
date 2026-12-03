//! `/etc/docker/daemon.json`: the few daemon settings worth a form.
//!
//! The file is host-wide — it decides how every container logs, which mirror
//! is used, whether iptables manages the firewall. Changing it means
//! restarting the daemon, so this module follows a maintenance-window pattern
//! instead of "write and hope":
//!
//! 1. read the current file (and keep the bytes),
//! 2. merge only the keys the panel models, keep every other key untouched,
//! 3. write `…json.tmp` and rename it,
//! 4. `systemctl restart docker`,
//! 5. ask the daemon (`docker version`) — if it does not answer, put the old
//!    file back, restart again and report the failure.
//!
//! That last step is the reason this exists at all: a typo in `daemon.json`
//! stops the daemon from starting, and without the rollback the operator would
//! need console access to fix it. What the module deliberately does **not**
//! model: pull-through caching, TLS keys, authorization plugins, default
//! ulimits — every one of them is a second decision with its own consequence.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::error::{Result, SystemError};

/// File name inside the docker config directory.
pub const FILE: &str = "daemon.json";

/// Most mirrors `dockerd` will use; more is a configuration mistake, not a
/// feature (docker tries them in order).
pub const MAX_MIRRORS: usize = 5;

/// Live state of the file, as the page shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub path: PathBuf,
    /// The file exists (a fresh host has none, and docker uses its defaults).
    pub configured: bool,
    pub registry_mirrors: Vec<String>,
    /// `json-file`, `local` or empty (docker's default).
    pub log_driver: String,
    pub log_max_size: String,
    pub log_max_file: String,
    /// `systemd`, `cgroupfs` or empty.
    pub cgroup_driver: String,
    pub iptables: Option<bool>,
    pub ipv6: Option<bool>,
    /// Keys the panel does not model; the page lists them so nobody believes
    /// they were dropped.
    pub other_keys: Vec<String>,
    /// `log-opts` members other than `max-size`/`max-file` (`labels`,
    /// `compress`, `tag`) — same reason as [`Settings::other_keys`]: the merge
    /// keeps them, so the page has to say so.
    pub other_log_opts: Vec<String>,
}

/// What the form sends, validated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Draft {
    pub registry_mirrors: Vec<String>,
    pub log_driver: String,
    pub log_max_size: String,
    pub log_max_file: String,
    pub cgroup_driver: String,
    pub iptables: Option<bool>,
    pub ipv6: Option<bool>,
}

/// The outcome of one save.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// Keys that really changed; empty when the file was already like that.
    pub changed: Vec<String>,
}

/// Restarts the daemon and checks that it is back. The trait keeps the tests
/// off systemd and off the host's docker.
pub trait Runner: Send + Sync {
    /// `systemctl restart docker`.
    fn restart(&self) -> Result<()>;
    /// `docker version` — answers only when the daemon is up again.
    fn ping(&self) -> Result<()>;
}

/// The real thing: `systemctl` and `docker`.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    docker: PathBuf,
}

impl CommandRunner {
    pub fn new(docker: impl Into<PathBuf>) -> Self {
        Self {
            docker: docker.into(),
        }
    }

    fn run(bin: &Path, args: &[&str]) -> Result<()> {
        let output = std::process::Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .env("LANG", "C")
            .output()
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    SystemError::Other(format!(
                        "`{}` ist nicht installiert oder nicht im PATH.",
                        bin.display()
                    ))
                } else {
                    SystemError::io(bin, err)
                }
            })?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("{} {}", bin.display(), args.join(" ")),
            stderr,
        })
    }
}

impl Runner for CommandRunner {
    fn restart(&self) -> Result<()> {
        Self::run(Path::new("systemctl"), &["restart", "docker"])
    }

    fn ping(&self) -> Result<()> {
        Self::run(
            &self.docker,
            &["version", "--format", "{{.Server.Version}}"],
        )
    }
}

/// Read `dir/daemon.json`.
///
/// A missing file is the normal case on a fresh host (`configured: false`); a
/// file that is not a JSON object is an error, because the panel cannot merge
/// into something it does not understand — and docker would refuse it too.
pub fn read(dir: &Path) -> Result<Settings> {
    let path = dir.join(FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => Some(raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(SystemError::io(&path, err)),
    };

    let Some(raw) = raw else {
        return Ok(Settings {
            path,
            ..Settings::default()
        });
    };

    let document = parse(&path, &raw)?;
    Ok(settings_from(&path, &document))
}

fn parse(path: &Path, raw: &str) -> Result<Map<String, Value>> {
    if raw.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(SystemError::Invalid(format!(
            "`{}` enthält kein JSON-Objekt — `dockerd` erwartet `{{ … }}`.",
            path.display()
        ))),
        Err(err) => Err(SystemError::Invalid(format!(
            "`{}` ist kein gültiges JSON: {err}. `dockerd` würde damit nicht starten.",
            path.display()
        ))),
    }
}

/// The keys the panel models, out of a parsed file.
fn settings_from(path: &Path, document: &Map<String, Value>) -> Settings {
    let string = |key: &str| {
        document
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let boolean = |key: &str| document.get(key).and_then(Value::as_bool);

    let log_opts = document.get("log-opts").and_then(Value::as_object);

    let registry_mirrors = document
        .get("registry-mirrors")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    // Everything else stays in the file; the page names it.
    let modelled = [
        "registry-mirrors",
        "log-driver",
        "log-opts",
        "cgroupdriver",
        "iptables",
        "ipv6",
    ];
    let mut other_keys: Vec<String> = document
        .keys()
        .filter(|key| !modelled.contains(&key.as_str()))
        .cloned()
        .collect();
    other_keys.sort();

    // `log-opts` holds keys the panel does not model (`tag`, `labels`,
    // `compress`); `merged` keeps them, so they are named next to the file's
    // other unmodelled keys instead of vanishing from the report.
    let mut other_log_opts: Vec<String> = log_opts
        .map(|opts| {
            opts.keys()
                .filter(|key| !matches!(key.as_str(), "max-size" | "max-file"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    other_log_opts.sort();

    Settings {
        path: path.to_path_buf(),
        configured: true,
        registry_mirrors,
        log_driver: string("log-driver"),
        log_max_size: log_opts
            .and_then(|opts| opts.get("max-size"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        log_max_file: log_opts
            .and_then(|opts| opts.get("max-file"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        cgroup_driver: string("cgroupdriver"),
        iptables: boolean("iptables"),
        ipv6: boolean("ipv6"),
        other_keys,
        other_log_opts,
    }
}

/// Parse the form fields into a [`Draft`], refusing anything `dockerd` would
/// not accept — the daemon restart makes a typo expensive.
#[allow(clippy::too_many_arguments)]
pub fn parse_form(
    mirrors: &str,
    log_driver: &str,
    log_max_size: &str,
    log_max_file: &str,
    cgroup_driver: &str,
    iptables: Option<bool>,
    ipv6: Option<bool>,
) -> Result<Draft> {
    let mut registry_mirrors = Vec::new();
    for line in mirrors.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !valid_mirror(line) {
            return Err(SystemError::Invalid(format!(
                "`{line}` ist keine Spiegel-URL — erwartet wird `https://mirror.example.com`, \
                 optional mit Port."
            )));
        }
        if registry_mirrors.iter().any(|known| known == line) {
            continue;
        }
        registry_mirrors.push(line.to_string());
    }
    if registry_mirrors.len() > MAX_MIRRORS {
        return Err(SystemError::Invalid(format!(
            "Mehr als {MAX_MIRRORS} Spiegel sind ein Konfigurationsfehler, kein Feature — \
             docker fragt sie der Reihe nach."
        )));
    }

    let log_driver = match log_driver.trim() {
        "" => String::new(),
        "json-file" | "local" => log_driver.trim().to_string(),
        other => {
            return Err(SystemError::Invalid(format!(
                "Log-Treiber `{other}` gehört nicht hierher: das Panel bietet `json-file` \
                 (mit Rotation) und `local` an. Andere Treiber brauchen eigene Optionen."
            )))
        }
    };

    let log_max_size = validate_size(log_max_size.trim())?;
    let log_max_file = validate_max_file(log_max_file.trim())?;
    if !log_max_size.is_empty() && log_driver.is_empty() {
        return Err(SystemError::Invalid(
            "Eine Größenbegrenzung braucht einen Log-Treiber — ohne `log-driver` schreibt \
             docker unbegrenzt in die Datei."
                .into(),
        ));
    }

    let cgroup_driver = match cgroup_driver.trim() {
        "" => String::new(),
        "systemd" | "cgroupfs" => cgroup_driver.trim().to_string(),
        other => {
            return Err(SystemError::Invalid(format!(
                "`{other}` ist kein cgroup-Treiber — erlaubt sind `systemd` und `cgroupfs`."
            )))
        }
    };

    Ok(Draft {
        registry_mirrors,
        log_driver,
        log_max_size,
        log_max_file,
        cgroup_driver,
        iptables,
        ipv6,
    })
}

/// `https://host[:port][/path]` — no credentials, no query, no fragment.
pub fn valid_mirror(raw: &str) -> bool {
    let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.len() > 255 || rest.chars().any(char::is_whitespace) {
        return false;
    }
    !host.contains('@')
}

/// `10m`, `100k`, `1g` — docker's own size syntax.
fn validate_size(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let (digits, unit) = raw.split_at(raw.len().saturating_sub(1));
    let unit = unit.to_ascii_lowercase();
    let ok = matches!(unit.as_str(), "b" | "k" | "m" | "g")
        && !digits.is_empty()
        && digits.chars().all(|c| c.is_ascii_digit())
        && digits
            .parse::<u32>()
            .map(|value| value > 0)
            .unwrap_or(false);
    if ok {
        return Ok(raw.to_ascii_lowercase());
    }
    Err(SystemError::Invalid(format!(
        "`{raw}` ist keine Größe — erwartet wird eine Zahl mit Einheit, zum Beispiel `10m` \
         oder `100k`."
    )))
}

/// 1–50 files per container; more is a log archive nobody reads.
fn validate_max_file(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    match raw.parse::<u8>() {
        Ok(value) if (1..=50).contains(&value) => Ok(value.to_string()),
        _ => Err(SystemError::Invalid(format!(
            "`{raw}` ist keine Anzahl Dateien — erlaubt sind 1 bis 50."
        ))),
    }
}

/// The file after applying `draft`, with every key the panel does not model
/// left exactly as it was.
pub fn merged(document: &Map<String, Value>, draft: &Draft) -> Map<String, Value> {
    let mut out = document.clone();

    if draft.registry_mirrors.is_empty() {
        out.remove("registry-mirrors");
    } else {
        out.insert(
            "registry-mirrors".into(),
            Value::Array(
                draft
                    .registry_mirrors
                    .iter()
                    .map(|mirror| Value::String(mirror.clone()))
                    .collect(),
            ),
        );
    }

    if draft.log_driver.is_empty() {
        out.remove("log-driver");
    } else {
        out.insert("log-driver".into(), Value::String(draft.log_driver.clone()));
    }

    // `log-opts` may hold keys the panel does not model (`labels`, `compress`);
    // they survive, only the two rotation values are touched.
    let mut log_opts = out
        .get("log-opts")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (key, value) in [
        ("max-size", draft.log_max_size.as_str()),
        ("max-file", draft.log_max_file.as_str()),
    ] {
        if value.is_empty() {
            log_opts.remove(key);
        } else {
            log_opts.insert(key.into(), Value::String(value.to_string()));
        }
    }
    if log_opts.is_empty() {
        out.remove("log-opts");
    } else {
        out.insert("log-opts".into(), Value::Object(log_opts));
    }

    if draft.cgroup_driver.is_empty() {
        out.remove("cgroupdriver");
    } else {
        out.insert(
            "cgroupdriver".into(),
            Value::String(draft.cgroup_driver.clone()),
        );
    }

    for (key, value) in [("iptables", draft.iptables), ("ipv6", draft.ipv6)] {
        match value {
            Some(value) => {
                out.insert(key.into(), Value::Bool(value));
            }
            None => {
                out.remove(key);
            }
        }
    }

    out
}

/// Which keys differ between two documents. Sorted, so the page and the audit
/// line read the same every time.
fn changed_keys(before: &Map<String, Value>, after: &Map<String, Value>) -> Vec<String> {
    let mut keys: Vec<String> = before
        .keys()
        .chain(after.keys())
        .filter(|key| before.get(*key) != after.get(*key))
        .cloned()
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Write `dir/daemon.json` and restart the daemon, with a rollback.
///
/// A save that changes nothing does not restart anything: a needless restart
/// stops every container on the host for no reason. If the daemon does not
/// answer after the restart, the previous file (or its absence) is restored and
/// the daemon is asked to start once more.
pub fn apply(runner: &dyn Runner, dir: &Path, draft: &Draft) -> Result<Applied> {
    let path = dir.join(FILE);
    let before_raw = match std::fs::read(&path) {
        Ok(raw) => Some(raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(SystemError::io(&path, err)),
    };

    let before = match &before_raw {
        Some(raw) => parse(&path, &String::from_utf8_lossy(raw))?,
        None => Map::new(),
    };
    let after = merged(&before, draft);
    let changed = changed_keys(&before, &after);
    if changed.is_empty() {
        return Ok(Applied { changed });
    }

    let body = serde_json::to_string_pretty(&Value::Object(after)).map_err(|err| {
        SystemError::Other(format!("daemon.json ließ sich nicht schreiben: {err}"))
    })?;
    write_atomic(dir, &path, format!("{body}\n").as_bytes())?;

    if let Err(err) = runner.restart().and_then(|()| runner.ping()) {
        restore(dir, &path, before_raw.as_deref());
        // The rollback is worthless if the daemon keeps the broken state: ask
        // systemd once more, and say nothing if that fails too — the error
        // below already reports the situation.
        let _ = runner.restart();
        return Err(SystemError::Other(format!(
            "Der Docker-Daemon ist nach dem Neustart nicht zurückgekommen ({err}). Die \
             vorherige `{FILE}` wurde wiederhergestellt und der Daemon erneut gestartet — \
             bitte den Zustand unten prüfen."
        )));
    }

    Ok(Applied { changed })
}

/// Write through a temporary file in the same directory, then rename: a reader
/// (`dockerd` at start, the panel at read) never sees half a file.
fn write_atomic(dir: &Path, path: &Path, body: &[u8]) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|err| SystemError::io(dir, err))?;
    let temporary = dir.join(format!(".{FILE}.tmp"));
    std::fs::write(&temporary, body).map_err(|err| SystemError::io(&temporary, err))?;
    std::fs::set_permissions(
        &temporary,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .map_err(|err| SystemError::io(&temporary, err))?;
    std::fs::rename(&temporary, path).map_err(|err| SystemError::io(path, err))
}

/// Put the previous content back (or delete the file when there was none).
/// Best effort: a failure here must not hide the restart error.
fn restore(dir: &Path, path: &Path, previous: Option<&[u8]>) {
    match previous {
        Some(raw) => {
            let _ = write_atomic(dir, path, raw);
        }
        None => {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// Counts restarts and can pretend the daemon never comes back.
    struct FakeSystemd {
        restarts: AtomicUsize,
        /// Every restart fails, so the rollback path is exercised.
        broken: bool,
        /// The daemon fails only after the first restart (rollback heals it).
        fail_once: Mutex<bool>,
    }

    impl FakeSystemd {
        fn new() -> Self {
            Self {
                restarts: AtomicUsize::new(0),
                broken: false,
                fail_once: Mutex::new(false),
            }
        }

        fn broken() -> Self {
            Self {
                broken: true,
                ..Self::new()
            }
        }

        fn restarts(&self) -> usize {
            self.restarts.load(Ordering::SeqCst)
        }
    }

    impl Runner for FakeSystemd {
        fn restart(&self) -> Result<()> {
            self.restarts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn ping(&self) -> Result<()> {
            let mut fail_once = self.fail_once.lock().unwrap();
            if self.broken || *fail_once {
                *fail_once = false;
                return Err(SystemError::Other("daemon did not start".into()));
            }
            Ok(())
        }
    }

    fn draft_with_log_rotation() -> Draft {
        Draft {
            log_driver: "json-file".into(),
            log_max_size: "10m".into(),
            log_max_file: "3".into(),
            ..Draft::default()
        }
    }

    fn config_file(dir: &Path) -> String {
        std::fs::read_to_string(dir.join(FILE)).unwrap()
    }

    #[test]
    fn a_missing_file_is_docker_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let settings = read(dir.path()).unwrap();

        assert!(!settings.configured);
        assert!(settings.registry_mirrors.is_empty());
        assert!(settings.log_driver.is_empty());
        assert!(settings.iptables.is_none());
        assert!(settings.other_keys.is_empty());
        assert!(settings.other_log_opts.is_empty());
    }

    #[test]
    fn the_modelled_keys_are_read_and_the_rest_is_named() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(FILE),
            r#"{
              "registry-mirrors": ["https://mirror.example.com"],
              "log-driver": "json-file",
              "log-opts": { "max-size": "10m", "max-file": "3", "compress": "true" },
              "cgroupdriver": "systemd",
              "iptables": false,
              "data-root": "/srv/docker"
            }"#,
        )
        .unwrap();

        let settings = read(dir.path()).unwrap();
        assert!(settings.configured);
        assert_eq!(
            settings.registry_mirrors,
            vec!["https://mirror.example.com"]
        );
        assert_eq!(settings.log_driver, "json-file");
        assert_eq!(settings.log_max_size, "10m");
        assert_eq!(settings.log_max_file, "3");
        assert_eq!(settings.cgroup_driver, "systemd");
        assert_eq!(settings.iptables, Some(false));
        assert_eq!(settings.ipv6, None);
        assert_eq!(
            settings.other_keys,
            vec!["data-root"],
            "fremde Schlüssel werden benannt, nicht verschwiegen"
        );
        assert_eq!(
            settings.other_log_opts,
            vec!["compress"],
            "auch fremde log-opts werden benannt"
        );
    }

    #[test]
    fn a_broken_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), "{ not json").unwrap();
        let err = read(dir.path()).unwrap_err();
        assert!(err.to_string().contains("kein gültiges JSON"), "got: {err}");

        std::fs::write(dir.path().join(FILE), "[]").unwrap();
        let err = read(dir.path()).unwrap_err();
        assert!(err.to_string().contains("kein JSON-Objekt"), "got: {err}");
    }

    /// The form refuses what `dockerd` would refuse, before anything is
    /// written — a restart makes every typo expensive.
    #[test]
    fn the_form_is_validated() {
        let ok = parse_form(
            "https://mirror.example.com\nhttps://mirror.example.com\nhttps://second.example:5000",
            "json-file",
            "10m",
            "3",
            "systemd",
            Some(true),
            Some(false),
        )
        .unwrap();
        assert_eq!(ok.registry_mirrors.len(), 2, "Dubletten fallen weg");
        assert_eq!(ok.log_max_size, "10m");
        assert_eq!(ok.iptables, Some(true));
        assert_eq!(ok.ipv6, Some(false));

        // Small caps are normalised, docker accepts both.
        let upper = parse_form("", "json-file", "10M", "", "", None, None).unwrap();
        assert_eq!(upper.log_max_size, "10m");

        assert!(parse_form("ftp://mirror.example.com", "", "", "", "", None, None).is_err());
        assert!(parse_form(
            "https://user:pw@mirror.example.com",
            "",
            "",
            "",
            "",
            None,
            None
        )
        .is_err());
        assert!(parse_form("https://mirror.example.com/a b", "", "", "", "", None, None).is_err());
        assert!(parse_form("", "syslog", "", "", "", None, None).is_err());
        assert!(parse_form("", "json-file", "zehn", "", "", None, None).is_err());
        assert!(parse_form("", "json-file", "0m", "", "", None, None).is_err());
        assert!(parse_form("", "json-file", "", "0", "", None, None).is_err());
        assert!(parse_form("", "json-file", "", "500", "", None, None).is_err());
        assert!(parse_form("", "", "10m", "", "", None, None).is_err());
        assert!(parse_form("", "", "", "", "runc", None, None).is_err());

        let many = (0..=MAX_MIRRORS)
            .map(|index| format!("https://mirror{index}.example.com"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(parse_form(&many, "", "", "", "", None, None).is_err());
    }

    /// A save rewrites only what changed and keeps foreign keys.
    #[test]
    fn a_save_merges_into_the_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(FILE),
            r#"{ "data-root": "/srv/docker", "log-opts": { "compress": "true" } }"#,
        )
        .unwrap();

        let systemd = FakeSystemd::new();
        let applied = apply(&systemd, dir.path(), &draft_with_log_rotation()).unwrap();

        assert_eq!(systemd.restarts(), 1);
        assert!(applied.changed.contains(&"log-driver".to_string()));
        assert!(applied.changed.contains(&"log-opts".to_string()));

        let document: Value = serde_json::from_str(&config_file(dir.path())).unwrap();
        assert_eq!(document["data-root"], "/srv/docker");
        assert_eq!(document["log-driver"], "json-file");
        assert_eq!(document["log-opts"]["max-size"], "10m");
        assert_eq!(document["log-opts"]["max-file"], "3");
        assert_eq!(
            document["log-opts"]["compress"], "true",
            "eine fremde Log-Option überlebt"
        );
        // The temporary file is gone after the rename.
        assert!(!dir.path().join(format!(".{FILE}.tmp")).exists());

        // Nothing changed: no restart, no rewrite.
        let applied = apply(&systemd, dir.path(), &draft_with_log_rotation()).unwrap();
        assert!(applied.changed.is_empty());
        assert_eq!(systemd.restarts(), 1, "ein leerer Save startet nichts neu");
    }

    /// The reason this module exists: a file that keeps the daemon from coming
    /// back is replaced by the previous one, and the error says so.
    #[test]
    fn a_daemon_that_does_not_return_rolls_the_file_back() {
        let dir = tempfile::tempdir().unwrap();
        let before = r#"{ "data-root": "/srv/docker" }"#;
        std::fs::write(dir.path().join(FILE), before).unwrap();

        let systemd = FakeSystemd::broken();
        let err = apply(&systemd, dir.path(), &draft_with_log_rotation()).unwrap_err();

        assert!(
            err.to_string().contains("nicht zurückgekommen"),
            "got: {err}"
        );
        assert_eq!(
            config_file(dir.path()),
            before,
            "die alte Datei steht wieder"
        );
        assert_eq!(
            systemd.restarts(),
            2,
            "ein zweiter Versuch nach dem Rollback"
        );
    }

    /// A file that did not exist before is removed again on rollback.
    #[test]
    fn a_rollback_without_a_previous_file_deletes_it() {
        let dir = tempfile::tempdir().unwrap();
        let systemd = FakeSystemd::broken();

        let err = apply(&systemd, dir.path(), &draft_with_log_rotation()).unwrap_err();
        assert!(
            err.to_string().contains("nicht zurückgekommen"),
            "got: {err}"
        );
        assert!(
            !dir.path().join(FILE).exists(),
            "ohne Vorgänger bleibt keine angebrochene Datei zurück"
        );

        // And the fresh host still reads as "docker defaults".
        assert!(!read(dir.path()).unwrap().configured);
    }

    /// Setting a key back to "not modelled" removes it instead of writing an
    /// empty value docker would reject.
    #[test]
    fn clearing_a_field_removes_the_key() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(FILE),
            r#"{ "iptables": false, "ipv6": true, "registry-mirrors": ["https://m.example.com"] }"#,
        )
        .unwrap();

        let systemd = FakeSystemd::new();
        apply(&systemd, dir.path(), &Draft::default()).unwrap();

        let document: Value = serde_json::from_str(&config_file(dir.path())).unwrap();
        assert!(document.get("iptables").is_none());
        assert!(document.get("ipv6").is_none());
        assert!(document.get("registry-mirrors").is_none());
        assert_eq!(document.as_object().map(Map::len), Some(0));
    }
}
