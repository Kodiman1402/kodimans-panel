//! Application projects: a Node, Python or Go program the panel runs as its
//! own hardened systemd unit behind the site's vhost.
//!
//! The struct is pure data plus one `validate`, for the same reason
//! [`crate::VhostOptions`] is: it travels as JSON into `sites.project`, crosses
//! the IPC boundary as one object and is checked twice — in the web form for a
//! German message and again in `paneld` before a single byte reaches
//! `/etc/systemd/system`.
//!
//! Everything that could turn into a second command or a second directive is
//! refused here: no newline, no `%` (systemd specifier), no control character,
//! no environment variable named `PORT` (the port has its own field) and no
//! port below 1024 (an application must not bind a privileged one).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;

/// Environment variables one project may set.
pub const MAX_ENV_VARS: usize = 32;
/// Longest `ExecStart` line the form accepts.
pub const MAX_COMMAND_LEN: usize = 512;
/// Longest environment value.
pub const MAX_ENV_VALUE_LEN: usize = 512;
/// Longest runtime version (`20`, `3.12`, `1.22`).
pub const MAX_VERSION_LEN: usize = 32;
/// Application ports start here: anything below is a privileged port, and a
/// project has no business binding one.
pub const MIN_PORT: u16 = 1024;
pub const MAX_PORT: u16 = u16::MAX;
/// Prefilled port of the form; a fixed default would collide with the previous
/// project on the same host, so the operator has to pick one.
pub const DEFAULT_PORT: u16 = 3000;

/// The language runtime of a project.
///
/// Go is listed although a Go program is a compiled binary: the unit still has
/// to know that no interpreter is involved, which is what the page and the
/// generated comment say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Runtime {
    Node,
    Python,
    Go,
}

impl Runtime {
    pub fn as_str(self) -> &'static str {
        match self {
            Runtime::Node => "node",
            Runtime::Python => "python",
            Runtime::Go => "go",
        }
    }

    /// German label for the select box.
    pub fn label(self) -> &'static str {
        match self {
            Runtime::Node => "Node.js",
            Runtime::Python => "Python",
            Runtime::Go => "Go (kompiliert)",
        }
    }

    /// The interpreter a start command usually begins with; `None` for Go,
    /// whose release contains a binary.
    pub fn interpreter(self) -> Option<&'static str> {
        match self {
            Runtime::Node => Some("node"),
            Runtime::Python => Some("python3"),
            Runtime::Go => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "node" | "nodejs" | "node.js" => Some(Runtime::Node),
            "python" | "python3" => Some(Runtime::Python),
            "go" | "golang" => Some(Runtime::Go),
            _ => None,
        }
    }
}

impl fmt::Display for Runtime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One `Environment=` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

impl EnvVar {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Everything the daemon needs to render one project unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppProject {
    pub runtime: Runtime,
    /// Version the code expects (`20`, `3.12`, `1.22`).
    ///
    /// Shown on the page and as a comment in the unit; the daemon does not
    /// resolve it to a binary, because the interpreter path belongs to the
    /// host's package layout (`/usr/bin/node`, `python3.12`, …) and a wrong
    /// guess would be worse than the operator's own command.
    #[serde(default)]
    pub version: String,
    /// Complete `ExecStart` line, run in the active release.
    pub command: String,
    /// Extra environment variables, rendered in the given order.
    #[serde(default)]
    pub env: Vec<EnvVar>,
    /// Port the application listens on; the vhost proxies to it.
    pub port: u16,
}

impl Default for AppProject {
    fn default() -> Self {
        Self {
            runtime: Runtime::Node,
            version: String::new(),
            command: String::new(),
            env: Vec::new(),
            port: DEFAULT_PORT,
        }
    }
}

impl AppProject {
    /// Build from raw form values.
    pub fn new(
        runtime: Runtime,
        version: &str,
        command: &str,
        port: u16,
        env: Vec<EnvVar>,
    ) -> Self {
        Self {
            runtime,
            version: version.trim().to_string(),
            command: command.trim().to_string(),
            env,
            port,
        }
    }

    /// Re-run every invariant. Called by the form and by the daemon.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.command.trim().is_empty() {
            return Err(ValidationError::Project(
                "start command must not be empty".into(),
            ));
        }
        if self.command.len() > MAX_COMMAND_LEN {
            return Err(ValidationError::Project(format!(
                "start command is longer than {MAX_COMMAND_LEN} characters"
            )));
        }
        if !self
            .command
            .chars()
            .all(|c| (' '..='~').contains(&c) && c != '%')
        {
            return Err(ValidationError::Project(
                "start command may only contain printable ASCII (no `%`, no tab, no newline)"
                    .into(),
            ));
        }

        if !(MIN_PORT..=MAX_PORT).contains(&self.port) {
            return Err(ValidationError::Project(format!(
                "port must be between {MIN_PORT} and {MAX_PORT}"
            )));
        }

        if self.version.len() > MAX_VERSION_LEN
            || !self
                .version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        {
            return Err(ValidationError::Project(format!(
                "runtime version must be at most {MAX_VERSION_LEN} characters of \
                 letters, digits, `.`, `-`, `+` or `_`"
            )));
        }

        if self.env.len() > MAX_ENV_VARS {
            return Err(ValidationError::Project(format!(
                "at most {MAX_ENV_VARS} environment variables"
            )));
        }

        for (index, var) in self.env.iter().enumerate() {
            if !valid_env_name(&var.name) {
                return Err(ValidationError::Project(format!(
                    "`{}` is not a valid environment variable name",
                    var.name
                )));
            }
            // `PORT` is generated from the port field; a second definition
            // would silently win or lose depending on the render order.
            if var.name.eq_ignore_ascii_case("PORT") {
                return Err(ValidationError::Project(
                    "`PORT` is set from the port field and must not be listed again".into(),
                ));
            }
            if !var.value.is_empty() && !var.value.chars().all(|c| (' '..='~').contains(&c)) {
                return Err(ValidationError::Project(format!(
                    "value of `{}` may only contain printable ASCII (no tab, no newline)",
                    var.name
                )));
            }
            if var.value.len() > MAX_ENV_VALUE_LEN {
                return Err(ValidationError::Project(format!(
                    "value of `{}` is longer than {MAX_ENV_VALUE_LEN} characters",
                    var.name
                )));
            }
            if self.env[..index].iter().any(|other| other.name == var.name) {
                return Err(ValidationError::Project(format!(
                    "environment variable `{}` is set twice",
                    var.name
                )));
            }
        }

        Ok(())
    }

    /// `127.0.0.1:<port>` — what the vhost proxies to.
    pub fn upstream(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Environment as `KEY=VALUE` lines, for the multi-line form field.
    pub fn env_lines(&self) -> String {
        self.env
            .iter()
            .map(|var| format!("{}={}", var.name, var.value))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Parse the multi-line field: one `KEY=VALUE` per line, blank lines and
    /// `#` comments ignored (the same shape systemd uses in its own units).
    pub fn parse_env(text: &str) -> Vec<EnvVar> {
        let mut env = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((name, value)) = line.split_once('=') else {
                // A line without `=` is carried through as a broken variable so
                // that `validate` reports it instead of dropping it silently.
                env.push(EnvVar::new(line, String::new()));
                continue;
            };
            env.push(EnvVar::new(name.trim(), value.trim().to_string()));
        }
        env
    }
}

/// `[A-Za-z_][A-Za-z0-9_]*` — what a shell and systemd both accept.
fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    name.len() <= 64 && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> AppProject {
        AppProject::new(
            Runtime::Node,
            "20",
            "node server.js",
            DEFAULT_PORT,
            vec![EnvVar::new("NODE_ENV", "production")],
        )
    }

    #[test]
    fn a_typical_project_is_valid() {
        let project = project();
        project.validate().unwrap();
        assert_eq!(project.upstream(), "127.0.0.1:3000");
        assert_eq!(project.env_lines(), "NODE_ENV=production");
    }

    #[test]
    fn runtimes_parse_and_label() {
        assert_eq!(Runtime::parse("NodeJS"), Some(Runtime::Node));
        assert_eq!(Runtime::parse("python3"), Some(Runtime::Python));
        assert_eq!(Runtime::parse(" go "), Some(Runtime::Go));
        assert_eq!(Runtime::parse("ruby"), None);
        assert_eq!(Runtime::Node.interpreter(), Some("node"));
        assert_eq!(Runtime::Go.interpreter(), None);
        assert_eq!(Runtime::Python.label(), "Python");
        assert_eq!(Runtime::Python.to_string(), "python");
    }

    #[test]
    fn the_command_must_be_plain_ascii() {
        for bad in [
            "",
            "   ",
            "node\nserver.js",
            "node server.js\r",
            "node\tserver.js",
            "node %h/server.js",
            "node sérver.js",
        ] {
            let mut project = project();
            project.command = bad.to_string();
            assert!(
                project.validate().is_err(),
                "command `{bad:?}` must be rejected"
            );
        }

        let mut long = project();
        long.command = "x".repeat(MAX_COMMAND_LEN + 1);
        assert!(long.validate().is_err());
        long.command = "x".repeat(MAX_COMMAND_LEN);
        long.validate().unwrap();
    }

    #[test]
    fn the_port_must_be_unprivileged_and_in_range() {
        for bad in [0, 80, 443, MIN_PORT - 1] {
            let mut project = project();
            project.port = bad;
            assert!(project.validate().is_err(), "port {bad} must be rejected");
        }
        let mut project = project();
        project.port = MIN_PORT;
        project.validate().unwrap();
        project.port = MAX_PORT;
        project.validate().unwrap();
    }

    #[test]
    fn the_version_is_a_label_not_a_path() {
        let mut project = project();
        project.version = "3.12".into();
        project.validate().unwrap();
        for bad in ["../../etc", "20; rm -rf /", "20 21", "x\ny"] {
            project.version = bad.into();
            assert!(
                project.validate().is_err(),
                "version `{bad:?}` must be rejected"
            );
        }
        project.version = "x".repeat(MAX_VERSION_LEN + 1);
        assert!(project.validate().is_err());
    }

    #[test]
    fn environment_names_and_values_are_bounded() {
        let mut project = project();
        project.env = vec![EnvVar::new("1BAD", "x")];
        assert!(project.validate().is_err());

        project.env = vec![EnvVar::new("OK_NAME", "line\nbreak")];
        assert!(project.validate().is_err());

        project.env = vec![EnvVar::new("OK_NAME", "x".repeat(MAX_ENV_VALUE_LEN + 1))];
        assert!(project.validate().is_err());

        project.env = vec![EnvVar::new("PORT", "8080")];
        assert!(
            project.validate().is_err(),
            "PORT comes from the port field"
        );

        project.env = vec![EnvVar::new("A", "1"), EnvVar::new("A", "2")];
        assert!(project.validate().is_err(), "duplicates are refused");

        let too_many: Vec<EnvVar> = (0..=MAX_ENV_VARS)
            .map(|i| EnvVar::new(format!("VAR_{i}"), "1"))
            .collect();
        project.env = too_many;
        assert!(project.validate().is_err());
    }

    #[test]
    fn the_env_field_is_parsed_like_a_unit_file() {
        let env =
            AppProject::parse_env("# comment\nNODE_ENV=production\n\n  PORT_HINT = 1 \nBROKEN\n");
        assert_eq!(env.len(), 3);
        assert_eq!(env[0], EnvVar::new("NODE_ENV", "production"));
        assert_eq!(env[1], EnvVar::new("PORT_HINT", "1"));
        // A line without `=` is kept so `validate` can name it.
        assert_eq!(env[2], EnvVar::new("BROKEN", ""));
        assert!(AppProject::parse_env("").is_empty());
    }

    #[test]
    fn the_project_survives_the_serde_roundtrip() {
        let project = project();
        let json = serde_json::to_string(&project).unwrap();
        assert!(json.contains("\"runtime\":\"node\""), "{json}");
        assert_eq!(serde_json::from_str::<AppProject>(&json).unwrap(), project);

        // A column written by an earlier version may lack `env`/`version`.
        let value: serde_json::Value = serde_json::json!({
            "runtime": "python",
            "command": "python3 app.py",
            "port": 8000
        });
        let project: AppProject = serde_json::from_value(value).unwrap();
        assert!(project.env.is_empty());
        assert!(project.version.is_empty());
        project.validate().unwrap();
    }
}
