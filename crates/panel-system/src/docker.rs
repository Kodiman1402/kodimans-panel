//! Docker containers: read them, read their log, start/stop a short allowlist
//! and remove what is stopped. Plus the images those containers come from and
//! the compose stacks `panel.toml` describes.
//!
//! On a webhosting panel this is a side feature, and the module is written that
//! way: `docker ps` answers everything the page shows, `docker logs` answers the
//! tail, and a container is only ever created from a configured template
//! (`docker run` with an argument vector, see [`Docker::create`]).
//!
//! Three rules keep the actions small:
//! * Only containers whose name starts with a prefix from
//!   `docker_allowed_prefixes` may be started, stopped, restarted or removed.
//!   Without a configured prefix the page is read-only.
//! * Only `start`, `stop`, `restart` and `rm` exist. No `exec`, no `run` from
//!   arbitrary input.
//! * `rm` is refused while the container runs: deleting a running container
//!   needs `--force`, and a panel that offers "force" is a panel that deletes
//!   the wrong thing on a double click. Stopping it first is one more click and
//!   visible in the log.
//!
//! Two things here are **slow and detached**: `docker pull` and
//! `docker compose up` can wait for a registry for minutes, and a page request
//! cannot wait that long — nor should it, because the browser would show a
//! broken request instead of progress. Both run in their own transient systemd
//! unit (`kodimans-docker-pull-…`, `kodimans-compose-…`), and the page reads
//! the unit's `ActiveState` plus its journal tail afterwards, exactly like
//! [`crate::update`] does for `apt-get`.
//!
//! Images are read (`docker images`), pulled and removed — removal only while
//! no container uses them, and never with `--force`.
//!
//! Compose stacks are **generated**, not accepted: the file is written from
//! `docker_stacks` in `panel.toml`, with every image, port, environment pair and
//! container path validated by the same functions a template goes through. A
//! YAML document from the browser would be a second, weaker gate in front of the
//! docker socket.
//!
//! A host without Docker is a state (`available: false` plus reason), not an
//! error: most panel hosts do not run a daemon at all.
//!
//! Three more reads complete the overview, all of them read-only:
//! `docker stats --no-stream` (one usage sample per running container),
//! `docker volume ls` and `docker network ls`. They are *not* allowed to break
//! the page — a docker too old for `stats`, a missing permission or a slow
//! daemon turns into a note, and the container list stays. `--no-stream` costs
//! one second because docker takes two samples; that is the price for a number
//! that is not the lifetime average.
//!
//! Deleting volumes, pruning images or editing the daemon configuration stays
//! on the shell: `docker volume prune` deletes data that no page can show
//! afterwards, and `daemon.json` decides how every container runs. A panel that
//! offers a button for it offers a way to lose data with one click.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use crate::config::{Config, DockerStack};
use crate::error::{Result, SystemError};

/// Lines a log request returns when the caller does not ask for a count.
pub const DEFAULT_LOG_LINES: u32 = 100;
/// Upper bound for [`Docker::logs`].
pub const MAX_LOG_LINES: u32 = 500;
/// Lines the page reads from a detached unit's journal.
pub const JOB_LOG_LINES: u32 = 20;
/// Volumes and networks the report carries; the rest is a note. A host with
/// 400 volumes must not turn one page into a wall of table rows.
pub const MAX_INVENTORY: usize = 50;

/// The unit prefix of a detached `docker pull`.
pub const PULL_UNIT_PREFIX: &str = "kodimans-docker-pull-";
/// The unit prefix of a detached `docker compose` run.
pub const STACK_UNIT_PREFIX: &str = "kodimans-compose-";

/// The file the panel writes for a stack and hands to `docker compose -f`.
pub const COMPOSE_FILE: &str = "docker-compose.yml";

/// The verbs the page offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
    /// `docker rm` — only for a container that is already stopped.
    Remove,
}

impl Action {
    /// The `docker` verb.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Remove => "rm",
        }
    }

    /// Parses the form value; `rm` is the docker verb, `remove` the form value
    /// (a form that says `rm` would read like a typo of `restart`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "start" => Some(Self::Start),
            "stop" => Some(Self::Stop),
            "restart" => Some(Self::Restart),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// One container as `docker ps` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    /// Short id (`docker ps` prints twelve hex characters).
    pub id: String,
    /// `myapp-web-1`, without the leading slash.
    pub name: String,
    pub image: String,
    /// `running`, `exited`, `paused`, …
    pub state: String,
    /// `Up 3 hours`, `Exited (0) 2 days ago` — docker's own sentence.
    pub status: String,
    /// Published ports, verbatim (`0.0.0.0:8080->80/tcp, …`).
    pub ports: String,
    /// `0.15%` from `docker stats --no-stream`; `None` while the container is
    /// stopped or the sample failed.
    pub cpu: Option<String>,
    /// `120.5MiB / 1.944GiB` — usage and limit, as docker prints it.
    pub mem: Option<String>,
}

impl Container {
    pub fn running(&self) -> bool {
        self.state == "running"
    }

    /// `docker rm` works without `--force`: the container is not running and
    /// not paused. `paused` is excluded on purpose — `rm` would fail, and the
    /// page must not offer a button that can only fail.
    pub fn removable(&self) -> bool {
        matches!(self.state.as_str(), "exited" | "created" | "dead")
    }
}

/// Live usage of one container, from `docker stats --no-stream`.
///
/// Keyed by container name — that is what `docker stats` labels a row with and
/// what [`parse_ps`] puts into [`Container::name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub name: String,
    /// `0.15%`.
    pub cpu: String,
    /// `120.5MiB / 1.944GiB`.
    pub mem: String,
}

/// One volume, from `docker volume ls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// `shop_html`, or a 64-character hash for an anonymous volume.
    pub name: String,
    /// `local`, or a plugin's driver.
    pub driver: String,
    /// Where the host keeps the data (`/var/lib/docker/volumes/<name>/_data`).
    pub mountpoint: String,
}

/// One network, from `docker network ls`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// `bridge`, `host`, `none` or a compose network (`shop_default`).
    pub name: String,
    /// `bridge`, `overlay`, `macvlan`, …
    pub driver: String,
    /// `local` or `swarm`.
    pub scope: String,
}

/// One row of `docker system df`.
///
/// Read from the human table (`TYPE TOTAL ACTIVE SIZE RECLAIMABLE`) on purpose:
/// `--format` only exists for `system df` since docker 25, while the table has
/// been printed the same way since 1.x. Sizes stay strings (`1.2GB`, `0B`) —
/// docker computes them, and turning them into bytes here would invent a
/// precision the command does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskUsage {
    /// `Images`, `Containers`, `Local Volumes`, `Build Cache`.
    pub kind: String,
    /// How many objects of that kind exist.
    pub total: u32,
    /// How many of them are in use.
    pub active: u32,
    /// `1.2GB` — docker's own size string.
    pub size: String,
    /// `800MB` — the part a `prune` could free.
    pub reclaimable: String,
    /// The share in percent (`66` from `800MB (66%)`); `None` when docker does
    /// not print one.
    pub percent: Option<u8>,
}

/// One image as `docker images` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Twelve hex characters, like `docker images` prints them.
    pub id: String,
    /// `nginx`, `ghcr.io/example/app` or `<none>` for an untagged layer.
    pub repository: String,
    /// `alpine`, `1.27` or `<none>`.
    pub tag: String,
    /// `142MB` — docker's own size string.
    pub size: String,
    /// `2 weeks ago`.
    pub created: String,
}

impl Image {
    /// Neither a name nor a tag: a layer no container can be started from, and
    /// the one kind of image `docker rmi` should be allowed to clean up.
    pub fn dangling(&self) -> bool {
        self.repository == "<none>"
    }

    /// `nginx:alpine` — what the page shows and what `docker rmi` takes.
    /// `None` for a dangling layer, which only an id can address.
    pub fn reference(&self) -> Option<String> {
        if self.dangling() {
            return None;
        }
        if self.tag == "<none>" {
            return Some(self.repository.clone());
        }
        Some(format!("{}:{}", self.repository, self.tag))
    }
}

/// State and journal tail of one detached unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Job {
    /// `kodimans-compose-shop`, `kodimans-docker-pull-nginx-alpine`.
    pub unit: String,
    /// What the unit was for (`nginx:alpine`, `shop`), for the page's heading.
    pub label: String,
    /// systemd's `ActiveState`; `unknown` when systemd cannot be asked.
    pub active_state: String,
    /// Oldest first, at most [`JOB_LOG_LINES`] lines.
    pub log: Vec<String>,
}

impl Job {
    /// `systemd-run` returns before the unit started; `activating` counts.
    pub fn running(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "activating" | "reloading" | "deactivating"
        )
    }
}

/// One compose stack from `docker_stacks`, as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stack {
    pub name: String,
    /// Services the stack has in `panel.toml`.
    pub services: usize,
    /// `docker compose -f` on this file.
    pub file: PathBuf,
    /// The file exists on disk with the content the daemon would write.
    pub written: bool,
    /// The file's content, or what the daemon would write if it is missing.
    pub yaml: String,
    /// Containers on the host whose name starts with `<stack>-`.
    pub containers: usize,
    /// How many of those are running.
    pub running: usize,
    /// State and log of the last `docker compose` run for this stack.
    pub job: Option<Job>,
}

/// The three verbs a stack has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackAction {
    /// `up -d`
    Up,
    /// `down` — containers and networks go, volumes stay.
    Down,
    /// `restart` — containers are restarted, not recreated.
    Restart,
}

impl StackAction {
    /// The `docker compose` verb.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
            Self::Restart => "restart",
        }
    }

    /// Parses the form value; anything else is refused.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "up" => Some(Self::Up),
            "down" => Some(Self::Down),
            "restart" => Some(Self::Restart),
            _ => None,
        }
    }
}

/// What `/docker` shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerReport {
    /// `docker` answered `version`.
    pub available: bool,
    /// Why it did not, or what else to know.
    pub note: Option<String>,
    /// Prefixes whose containers may be started or stopped.
    pub allowed_prefixes: Vec<String>,
    /// Templates the page may create a container from.
    pub templates: Vec<crate::config::DockerTemplate>,
    /// Apps the panel brings along (`catalog`), minus the ones `panel.toml`
    /// already defines — an operator's template wins over a shipped app with
    /// the same name, because it is the one they wrote down.
    pub catalog: Vec<crate::catalog::App>,
    pub containers: Vec<Container>,
    /// Installed images (`docker images`); empty when docker is unreachable.
    pub images: Vec<Image>,
    /// Stacks from `docker_stacks`, with the file and the last run.
    pub stacks: Vec<Stack>,
    /// `docker compose version` answered — without it the stack cards offer no
    /// buttons, because every one of them would fail.
    pub compose_available: bool,
    /// The compose version, or why compose cannot be used on this host.
    pub compose_note: Option<String>,
    /// The last `docker pull` this daemon started, until it is forgotten (a
    /// restart of `paneld` drops the card; the unit and its journal stay).
    pub pull: Option<Job>,
    /// Volumes of the host (`docker volume ls`), capped by [`MAX_INVENTORY`].
    pub volumes: Vec<Volume>,
    /// Networks of the host (`docker network ls`), capped by [`MAX_INVENTORY`].
    pub networks: Vec<Network>,
    /// `docker system df`: size per object type and what a prune could free.
    pub disk: Vec<DiskUsage>,
    /// Why the inventory is missing or shorter than the host: one sentence
    /// next to the list instead of a failed page.
    pub inventory_note: Option<String>,
}

/// Logs of panel-managed apps can contain keys or sign-in links.
/// The administrator chooses the prefix, so match the fixed suffix only.
pub fn admin_only_logs(name: &str) -> bool {
    [
        "ksp-dockhand",
        "ksp-dockhand-init",
        "ksp-hermes-gateway",
        "ksp-hermes-dashboard",
        "ksp-hermes-sandbox",
        "ksp-openclaw",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
}

impl DockerReport {
    /// Whether `name` may be started, stopped or restarted.
    pub fn may_act(&self, name: &str) -> bool {
        // The one-shot bootstrap must never run alongside Dockhand.
        !name.ends_with("ksp-dockhand-init")
            && self
                .allowed_prefixes
                .iter()
                .any(|prefix| name.starts_with(prefix.as_str()))
    }
}

/// Runs `docker`. The trait keeps the tests off the host's daemon.
pub trait Runner: Send + Sync {
    /// `docker version --format '{{.Server.Version}}'`
    fn version(&self) -> Result<String>;
    /// `docker ps -a` in the pipe-separated form [`parse_ps`] reads.
    fn ps(&self) -> Result<String>;
    /// `docker images` in the pipe-separated form [`parse_images`] reads.
    fn images(&self) -> Result<String>;
    /// `docker stats --no-stream` in the pipe-separated form [`parse_stats`]
    /// reads. One sample, not a stream: the page is a snapshot, not a monitor.
    fn stats(&self) -> Result<String>;
    /// `docker volume ls` in the pipe-separated form [`parse_volumes`] reads.
    fn volumes(&self) -> Result<String>;
    /// `docker network ls` in the pipe-separated form [`parse_networks`] reads.
    fn networks(&self) -> Result<String>;
    /// `docker system df` — the human table [`parse_disk_usage`] reads.
    fn disk_usage(&self) -> Result<String>;
    fn logs(&self, id: &str, lines: u32) -> Result<String>;
    fn act(&self, id: &str, action: Action) -> Result<()>;
    /// `docker run` from a [`RunSpec`] — the only place a container is created.
    fn create(&self, spec: &RunSpec) -> Result<()>;
    /// `docker rmi <reference>` — never with `--force`.
    fn remove_image(&self, reference: &str) -> Result<()>;
    /// Runs `argv` in its own transient systemd unit and returns as soon as the
    /// unit exists. Used for `docker pull` and `docker compose`, which may wait
    /// for a network far longer than a page request lives.
    fn detach(&self, unit: &str, description: &str, argv: &[String]) -> Result<()>;
    /// `systemctl show -p ActiveState`; `None` when systemd cannot be asked.
    fn unit_state(&self, unit: &str) -> Option<String>;
    /// Journal tail of one unit, oldest first. Empty when journald cannot be
    /// asked — a hint is not worth failing a page.
    fn journal(&self, unit: &str, lines: u32) -> Vec<String>;
    /// `docker compose -f <file> config --quiet`: parses the file and starts
    /// nothing. The last check before a generated file is handed to compose.
    fn compose_check(&self, file: &Path) -> Result<()>;
    /// `docker compose version --short` — a host whose docker ships no compose
    /// plugin gets no buttons on the stack cards.
    fn compose_version(&self) -> Result<String>;
}

/// The real thing: `docker` from `panel.toml` or the `PATH`, plus the three
/// systemd tools the detached runs need.
#[derive(Debug, Clone)]
pub struct CommandRunner {
    bin: PathBuf,
}

impl CommandRunner {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        self.run_with(&self.bin, args)
    }

    /// One program, one argument vector, no shell.
    fn run_with(&self, bin: &Path, args: &[&str]) -> Result<String> {
        let output = Command::new(bin)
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

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if output.status.success() {
            return Ok(stdout);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("{} {}", bin.display(), args.join(" ")),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }

    /// `None` when no unit ran yet or systemd is not on this host: the page
    /// shows the job as `unknown` instead of failing.
    fn tool_output(&self, tool: &str, args: &[&str]) -> Option<String> {
        self.run_with(&locate(tool), args).ok()
    }
}

// Docker forwards the container's stderr separately. Both descriptors must
// share a pipe so mixed output stays in order, even when stdout is empty.
fn log_output(mut command: Command) -> Result<String> {
    use std::collections::VecDeque;
    use std::io::{self, Read};

    // Leave room for JSON escaping in the 1 MiB IPC frame, even when one
    // log line is huge. Drain both streams before waiting for the CLI.
    const LIMIT: usize = 128 * 1024;
    let bin = PathBuf::from(command.get_program());
    let io_err = |err| SystemError::io(&bin, err);
    let (mut reader, writer) = io::pipe().map_err(io_err)?;
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(writer.try_clone().map_err(io_err)?)
        .stderr(writer)
        .spawn()
        .map_err(io_err)?;
    drop(command); // close the parent's writers before reading to EOF
    let mut tail = VecDeque::new();
    let mut chunk = [0; 8192];
    let mut truncated = false;
    let result = loop {
        match reader.read(&mut chunk) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                let excess = (tail.len() + n).saturating_sub(LIMIT);
                truncated |= excess > 0;
                tail.drain(..excess);
                tail.extend(&chunk[..n]);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => break Err(err),
        }
    };
    drop(reader);
    let status = child.wait().map_err(io_err)?;
    result.map_err(io_err)?;
    let text = String::from_utf8_lossy(tail.make_contiguous());
    if !status.success() {
        return Err(SystemError::Command {
            cmd: format!("{} logs", bin.display()),
            stderr: text.trim().to_owned(),
        });
    }
    Ok(if truncated {
        format!("… [Ausgabe gekürzt] {text}")
    } else {
        text.into_owned()
    })
}

impl Runner for CommandRunner {
    fn version(&self) -> Result<String> {
        self.run(&["version", "--format", "{{.Server.Version}}"])
    }

    fn ps(&self) -> Result<String> {
        self.run(&[
            "ps",
            "-a",
            "--no-trunc",
            "--format",
            // Pipe separated: a container name cannot contain `|`, and every
            // field is printed as one line.
            "{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}",
        ])
    }

    fn logs(&self, id: &str, lines: u32) -> Result<String> {
        let mut command = Command::new(&self.bin);
        command
            .args(["logs", "--tail", &lines.to_string(), id])
            .env("LANG", "C");
        log_output(command)
    }

    fn act(&self, id: &str, action: Action) -> Result<()> {
        self.run(&[action.as_str(), id]).map(|_| ())
    }

    fn create(&self, spec: &RunSpec) -> Result<()> {
        let args = spec.args();
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run(&refs).map(|_| ())
    }

    fn images(&self) -> Result<String> {
        self.run(&[
            "images",
            "--format",
            "{{.ID}}|{{.Repository}}|{{.Tag}}|{{.Size}}|{{.CreatedSince}}",
        ])
    }

    fn stats(&self) -> Result<String> {
        self.run(&[
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}",
        ])
    }

    fn volumes(&self) -> Result<String> {
        self.run(&[
            "volume",
            "ls",
            "--format",
            "{{.Name}}|{{.Driver}}|{{.Mountpoint}}",
        ])
    }

    fn networks(&self) -> Result<String> {
        self.run(&[
            "network",
            "ls",
            "--format",
            "{{.Name}}|{{.Driver}}|{{.Scope}}",
        ])
    }

    fn disk_usage(&self) -> Result<String> {
        // No `--format`: the flag arrived in docker 25, and the older builds a
        // Debian host may still run are exactly the case this card is for.
        self.run(&["system", "df"])
    }

    fn remove_image(&self, reference: &str) -> Result<()> {
        self.run(&["rmi", reference]).map(|_| ())
    }

    fn detach(&self, unit: &str, description: &str, argv: &[String]) -> Result<()> {
        // The docker binary by absolute path: a transient unit starts with
        // systemd's `PATH`, not with the one `paneld` was started with.
        let bin = self.bin.to_string_lossy().to_string();
        let mut args: Vec<&str> = vec![
            "--collect",
            "--unit",
            unit,
            "--description",
            description,
            "--",
            &bin,
        ];
        args.extend(argv.iter().map(String::as_str));
        self.run_with(&locate("systemd-run"), &args).map(|_| ())
    }

    fn unit_state(&self, unit: &str) -> Option<String> {
        let raw = self.tool_output("systemctl", &["show", "-p", "ActiveState", "--value", unit])?;
        first_line(&raw)
    }

    fn journal(&self, unit: &str, lines: u32) -> Vec<String> {
        let count = format!("{}", lines.clamp(1, MAX_LOG_LINES));
        let Some(raw) = self.tool_output(
            "journalctl",
            &["--no-pager", "-o", "cat", "-n", &count, "-u", unit],
        ) else {
            return Vec::new();
        };
        raw.lines()
            .map(str::trim_end)
            .filter(|line| !line.is_empty() && *line != "-- No entries --")
            // `--collect` removes the transient unit after the run, and systemd
            // keeps logging that it cannot find the file afterwards. That is
            // noise about a unit that is gone on purpose, not output of the job.
            .filter(|line| !line.contains(TRANSIENT_UNIT_NOISE))
            .map(str::to_string)
            .collect()
    }

    fn compose_check(&self, file: &Path) -> Result<()> {
        let path = file.to_string_lossy().to_string();
        self.run(&["compose", "-f", &path, "config", "--quiet"])
            .map(|_| ())
    }

    fn compose_version(&self) -> Result<String> {
        self.run(&["compose", "version", "--short"])
    }
}

/// `systemd`'s complaint after `--collect` removed the transient unit file;
/// the run itself is over at that point.
const TRANSIENT_UNIT_NOISE: &str = "Failed to open /run/systemd/transient/";

/// Where a tool lives when `PATH` is short (a transient unit's `PATH` is
/// minimal), or the bare name — then the lookup happens in `PATH` again.
fn locate(tool: &str) -> PathBuf {
    for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let candidate = Path::new(dir).join(tool);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(tool)
}

/// The first non-empty, trimmed line — `systemctl --value` prints exactly one.
fn first_line(raw: &str) -> Option<String> {
    raw.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

/// One line of `docker ps --format '{{.ID}}|…'`.
///
/// A line without six fields is skipped: a newer docker that adds a field must
/// not break the page, and a renamed template is easier to see than a panic.
pub fn parse_ps(output: &str) -> Vec<Container> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim_end().split('|');
            let id = short_id(parts.next()?);
            let name = parts.next()?.trim().trim_start_matches('/');
            if !valid_name(name) || !valid_id(&id) {
                return None;
            }
            let image = parts.next()?.trim().to_string();
            let state = parts.next()?.trim().to_string();
            let status = parts.next()?.trim().to_string();
            let ports = parts.next().unwrap_or_default().trim().to_string();
            Some(Container {
                id,
                name: name.to_string(),
                image,
                state,
                status,
                ports,
                // Filled by `Docker::report` from `docker stats`, never by `ps`.
                cpu: None,
                mem: None,
            })
        })
        .collect()
}

/// Twelve characters, like `docker ps` prints them.
fn short_id(id: &str) -> String {
    id.trim().chars().take(12).collect()
}

/// One line of `docker images --format '{{.ID}}|…'`.
///
/// Same rule as [`parse_ps`]: a line without five fields is skipped, so a newer
/// docker that adds a column degrades the page instead of breaking it.
pub fn parse_images(output: &str) -> Vec<Image> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim_end().split('|');
            let id = short_id(parts.next()?);
            let repository = parts.next()?.trim().to_string();
            let tag = parts.next()?.trim().to_string();
            let size = parts.next()?.trim().to_string();
            let created = parts.next()?.trim().to_string();
            if !valid_id(&id) {
                return None;
            }
            // A repository is either a name docker would accept or docker's own
            // `<none>`; anything else (a line that got mangled) is skipped.
            if repository != "<none>" && !valid_image(&repository) {
                return None;
            }
            if tag != "<none>" && !valid_tag(&tag) {
                return None;
            }
            Some(Image {
                id,
                repository,
                tag,
                size,
                created,
            })
        })
        .collect()
}

/// One line of `docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}'`.
///
/// Same rule as [`parse_ps`]: a line without the three fields is skipped. A
/// container that vanished between `docker ps` and `docker stats` simply has no
/// usage row — the container keeps `None` and the page shows nothing for it.
pub fn parse_stats(output: &str) -> Vec<Usage> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim_end().split('|');
            let name = parts.next()?.trim();
            if !valid_name(name) {
                return None;
            }
            let cpu = parts.next()?.trim().to_string();
            let mem = parts.next()?.trim().to_string();
            if cpu.is_empty() || mem.is_empty() {
                return None;
            }
            Some(Usage {
                name: name.to_string(),
                cpu,
                mem,
            })
        })
        .collect()
}

/// One line of `docker volume ls --format '{{.Name}}|{{.Driver}}|{{.Mountpoint}}'`.
///
/// Docker prints a leading `DRIVER    VOLUME NAME` header only without
/// `--format`, so there is no header to skip. A missing mountpoint is allowed:
/// a plugin volume may not have one on this host.
pub fn parse_volumes(output: &str) -> Vec<Volume> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim_end().split('|');
            let name = parts.next()?.trim();
            if !valid_name(name) {
                return None;
            }
            let driver = parts.next()?.trim().to_string();
            let mountpoint = parts.next().unwrap_or_default().trim().to_string();
            if driver.is_empty() {
                return None;
            }
            Some(Volume {
                name: name.to_string(),
                driver,
                mountpoint,
            })
        })
        .collect()
}

/// One line of `docker network ls --format '{{.Name}}|{{.Driver}}|{{.Scope}}'`.
pub fn parse_networks(output: &str) -> Vec<Network> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.trim_end().split('|');
            let name = parts.next()?.trim();
            if !valid_name(name) {
                return None;
            }
            let driver = parts.next()?.trim().to_string();
            let scope = parts.next()?.trim().to_string();
            if driver.is_empty() || scope.is_empty() {
                return None;
            }
            Some(Network {
                name: name.to_string(),
                driver,
                scope,
            })
        })
        .collect()
}

/// One line of `docker system df`.
///
/// The table is column aligned with at least two spaces between columns, while
/// `RECLAIMABLE` holds a value *and* a share separated by a single space
/// (`800MB (66%)`) — so the row is read from the right: the last four cells are
/// `TOTAL`, `ACTIVE`, `SIZE` and `RECLAIMABLE`, everything before them is the
/// type (`Local Volumes`, `Build Cache`).
///
/// Docker 25 moved the share into its own cell; both layouts are accepted. A
/// row whose counts are not numbers is skipped, which is how the header line
/// falls out without a special case.
pub fn parse_disk_usage(output: &str) -> Vec<DiskUsage> {
    output
        .lines()
        .filter_map(|line| {
            let mut cols = columns(line);
            if cols.len() < 5 {
                return None;
            }

            // Docker ≥ 25 prints the share in its own cell.
            let mut percent = None;
            if let Some(last) = cols.last() {
                if let Some(share) = parse_share(last) {
                    percent = Some(share);
                    cols.pop();
                }
            }
            if cols.len() < 5 {
                return None;
            }

            let split = cols.len() - 4;
            let total = cols[split].parse::<u32>().ok()?;
            let active = cols[split + 1].parse::<u32>().ok()?;
            let size = cols[split + 2].clone();
            let (reclaimable, inline) = split_share(&cols[split + 3]);
            let kind = cols[..split].join(" ");
            if kind.is_empty() {
                return None;
            }

            Some(DiskUsage {
                kind,
                total,
                active,
                size,
                reclaimable,
                percent: percent.or(inline),
            })
        })
        .collect()
}

/// `(66%)` → `Some(66)`. Only the bare parenthesis form counts, so a cell like
/// `800MB (66%)` is *not* a share cell.
fn parse_share(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    let inner = trimmed.strip_prefix('(')?.strip_suffix(')')?;
    inner.strip_suffix('%')?.trim().parse().ok()
}

/// `800MB (66%)` → `("800MB", Some(66))`; `0B` → `("0B", None)`.
fn split_share(raw: &str) -> (String, Option<u8>) {
    let trimmed = raw.trim();
    if let Some((value, share)) = trimmed.rsplit_once(" (") {
        if let Some(percent) = parse_share(&format!("({share}")) {
            return (value.trim().to_string(), Some(percent));
        }
    }
    (trimmed.to_string(), None)
}

/// Split a table row on runs of two or more spaces — single spaces belong to a
/// cell (`Local Volumes`, `800MB (66%)`).
fn columns(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut spaces = 0;

    for ch in line.trim_end().chars() {
        if ch == ' ' {
            spaces += 1;
            continue;
        }
        if spaces >= 2 && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        } else if spaces == 1 && !current.is_empty() {
            current.push(' ');
        }
        current.push(ch);
        spaces = 0;
    }
    if !current.is_empty() {
        out.push(current);
    }

    out
}

/// What the panel accepts as a name.
///
/// Stack names become the compose project, the directory below `<root>/compose`
/// and the container prefix, so they have no business carrying anything else.
/// Service names use the same rule — compose puts them into container names.
pub fn valid_slug(raw: &str, max: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max
        && raw.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

/// A reference `docker pull` accepts: `nginx`, `nginx:alpine`,
/// `ghcr.io/example/app:1.2`, `registry.example:5000/app`.
///
/// A bare id is **not** one of them: `docker pull` wants a name, and a handful
/// of hex characters is more likely a typo than an intent.
pub fn valid_reference(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 300 {
        return false;
    }
    // A tag is the part after the last colon, unless that colon belongs to a
    // registry port (`registry.example:5000/app` has no tag at all).
    match raw.rsplit_once(':') {
        Some((repository, tag)) if valid_image(repository) && valid_tag(tag) => true,
        _ => valid_image(raw),
    }
}

/// The middle of a unit name for a reference: `nginx:alpine` →
/// `nginx-alpine`, `registry.example:5000/app:1.2` → `registry-example-…`.
///
/// Unit names accept `[a-zA-Z0-9:_.-]`, but a colon in a unit name is asking for
/// trouble on the shell, so everything outside `[a-z0-9]` becomes `-`.
pub fn unit_slug(raw: &str) -> String {
    let mut slug: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '-'
            }
        })
        .collect();
    // No doubled and no trailing dashes: `nginx:1.27` → `nginx-1-27`.
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let trimmed = slug.trim_matches('-').to_string();
    trimmed.chars().take(60).collect()
}

/// Container names are `[a-zA-Z0-9][a-zA-Z0-9_.-]*`; anything else never
/// becomes a path or an argument.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// A container name docker accepts, built from a label the operator wrote.
///
/// `Mein nginx!` becomes `mein-nginx`: the derived name of a one-click install
/// has to survive [`valid_name`] no matter what the template is called. Umlauts
/// and spaces become a single `-`, and a name with nothing left in it falls
/// back to `app`, so `derived_name` always has something to count up from.
fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut dash = false;
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            out.push(character.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

/// A container id as docker prints it: hex, at most 64 characters.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// An image reference without a tag: `nginx`, `ghcr.io/example/app`,
/// `registry.example:5000/app`.
///
/// Lowercase only, because that is what docker accepts; a rejected reference
/// fails at `paneld` start instead of in the browser. A tag would become part
/// of `image:tag` and break it, so `nginx:1.27` is rejected — only a registry
/// port keeps its colon.
pub fn valid_image(image: &str) -> bool {
    !image.is_empty()
        && image.len() <= 255
        && image.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !image.contains("..")
        && !image.contains("//")
        && !image.ends_with('/')
        && image.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '/' | ':')
        })
        && image
            .split('/')
            .enumerate()
            .all(|(index, part)| match part.split_once(':') {
                Some((host, port)) => {
                    index == 0 && host.contains('.') && parse_port(port).is_some_and(|p| p != 0)
                }
                None => true,
            })
}

/// A tag as docker accepts it: `alpine`, `1.27`, `v1.2.3-rc.1`.
pub fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// A published port, and it has to bind to `127.0.0.1`.
///
/// Docker writes published ports into its own iptables chain — past `ufw`.
/// A template with `0.0.0.0` (or without a host address) would be a hole the
/// firewall page neither shows nor blocks, so it is rejected here.
pub fn valid_publish(spec: &str) -> bool {
    let parts: Vec<&str> = spec.split(':').collect();
    let [host_ip, host_port, rest] = parts.as_slice() else {
        return false;
    };
    if *host_ip != "127.0.0.1" {
        return false;
    }
    let (port, proto) = match rest.split_once('/') {
        Some((port, proto)) => (port, Some(proto)),
        None => (*rest, None),
    };
    let Some(host_port) = parse_port(host_port) else {
        return false;
    };
    let Some(port) = parse_port(port) else {
        return false;
    };
    let proto_ok = matches!(proto, None | Some("tcp") | Some("udp"));
    host_port != 0 && port != 0 && proto_ok
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

/// A path **inside** the container.
///
/// The host side is derived by the daemon (`<root>/docker/<name>/<n>`), so this
/// path never names a host location — a template cannot bind `/etc` no matter
/// what the operator writes.
pub fn valid_container_path(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 255
        && path.starts_with('/')
        && !path.split('/').any(|part| part == "..")
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'))
}

/// `KEY=value`, as `docker run -e` takes it.
pub fn valid_env(pair: &str) -> bool {
    let Some((key, value)) = pair.split_once('=') else {
        return false;
    };
    let key_ok = !key.is_empty()
        && key.len() <= 64
        && key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let value_ok = value.len() <= 1024
        && !value.contains(['\n', '\r', '\0'])
        && value.chars().all(|c| !c.is_control());
    key_ok && value_ok
}

/// Everything `docker run` gets for one new container.
///
/// Built by [`Docker::create`] from a template plus the two fields the page may
/// send; the arguments are passed as an array, never through a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSpec {
    /// Container name (`shop-web-2`).
    pub name: String,
    /// `image:tag`.
    pub image: String,
    /// `127.0.0.1:host:container[/proto]` strings.
    pub ports: Vec<String>,
    /// `KEY=value` strings.
    pub env: Vec<String>,
    /// `(host directory, container path)` pairs.
    pub volumes: Vec<(PathBuf, String)>,
}

impl RunSpec {
    /// The arguments after `docker`, `run` included.
    pub fn args(&self) -> Vec<String> {
        let mut args: Vec<String> = vec![
            "run".into(),
            "-d".into(),
            "--name".into(),
            self.name.clone(),
            // The panel starts nothing at boot; docker restarts what it was told
            // to restart, and that survives a panic in `paneld`.
            "--restart".into(),
            "unless-stopped".into(),
        ];
        for port in &self.ports {
            args.push("-p".into());
            args.push(port.clone());
        }
        for pair in &self.env {
            args.push("-e".into());
            args.push(pair.clone());
        }
        for (host, container) in &self.volumes {
            args.push("-v".into());
            args.push(format!("{}:{}", host.display(), container));
        }
        args.push(self.image.clone());
        args
    }
}

/// The container list of one host.
pub struct Docker {
    allowed_prefixes: Vec<String>,
    templates: Vec<crate::config::DockerTemplate>,
    stacks: Vec<DockerStack>,
    root: PathBuf,
    /// The last `docker pull` started from here. A daemon restart forgets the
    /// card — the unit and its journal do not, and the page names them.
    pull: Mutex<Option<String>>,
    runner: Box<dyn Runner>,
    bin: PathBuf,
}

impl Docker {
    pub fn new(config: &Config) -> Self {
        Self {
            allowed_prefixes: config.docker_allowed_prefixes.clone(),
            templates: config.docker_templates.clone(),
            stacks: config.docker_stacks.clone(),
            root: config.root.clone(),
            pull: Mutex::new(None),
            runner: Box::new(CommandRunner::new(config.docker_bin.clone())),
            bin: config.docker_bin.clone(),
        }
    }

    /// Replace the runner (tests).
    pub fn with_runner(mut self, runner: Box<dyn Runner>) -> Self {
        self.runner = runner;
        self
    }

    pub fn bin(&self) -> &std::path::Path {
        &self.bin
    }

    /// Read the containers. Never fails: no daemon is a note.
    pub fn report(&self) -> DockerReport {
        let mut report = DockerReport {
            allowed_prefixes: self.allowed_prefixes.clone(),
            templates: self.templates.clone(),
            catalog: crate::catalog::APPS
                .iter()
                .copied()
                .filter(|app| {
                    // A shipped app never shadows a configured template: the
                    // page would otherwise offer two cards with one label and
                    // the form would silently pick the configured one.
                    !self
                        .templates
                        .iter()
                        .any(|template| template.name.trim() == app.slug)
                })
                .collect(),
            ..DockerReport::default()
        };

        match self.runner.version() {
            Ok(version) => {
                report.available = true;
                if !version.trim().is_empty() {
                    report.note = Some(format!("Docker-Daemon {}", version.trim()));
                }
            }
            Err(err) => {
                // No prefix: the error already names the binary (`… ist nicht
                // installiert oder nicht im PATH`). Prefixing the path again
                // produced "`/usr/bin/docker` antwortet nicht: `/usr/bin/docker`
                // ist nicht installiert" on the page.
                report.note = Some(err.to_string());
                // The stacks are still listed: their files live below `<root>`,
                // and an operator whose daemon is down wants to know what the
                // panel would start.
                report.stacks = self.stack_reports(&[]);
                return report;
            }
        }

        match self.runner.ps() {
            Ok(output) => report.containers = parse_ps(&output),
            Err(err) => {
                report.available = false;
                report.note = Some(format!("`docker ps` schlug fehl: {err}"));
                report.stacks = self.stack_reports(&[]);
                return report;
            }
        }

        match self.runner.images() {
            Ok(output) => report.images = parse_images(&output),
            Err(err) => {
                // The container list is the point of the page: a failing
                // `docker images` is a note next to it, not a broken page.
                report.note = Some(format!(
                    "`docker images` schlug fehl: {err} {}",
                    report.note.clone().unwrap_or_default()
                ));
            }
        }

        report.pull = self.pull_job();
        report.stacks = self.stack_reports(&report.containers);

        // One usage sample per running container. `--no-stream` takes two
        // samples, so this is the slowest call of the page and the one most
        // likely to be refused (an old docker, a socket without the permission).
        // A missing number is a note; the container list is what the operator
        // came for.
        match self.runner.stats() {
            Ok(output) => {
                for usage in parse_stats(&output) {
                    if let Some(container) = report
                        .containers
                        .iter_mut()
                        .find(|container| container.name == usage.name)
                    {
                        container.cpu = Some(usage.cpu);
                        container.mem = Some(usage.mem);
                    }
                }
            }
            Err(err) => push_note(
                &mut report.inventory_note,
                format!("`docker stats` schlug fehl: {err}"),
            ),
        }

        match self.runner.volumes() {
            Ok(output) => {
                report.volumes = parse_volumes(&output);
                if let Some(note) = cap_inventory(&mut report.volumes, "Volumes") {
                    push_note(&mut report.inventory_note, note);
                }
            }
            Err(err) => push_note(
                &mut report.inventory_note,
                format!("`docker volume ls` schlug fehl: {err}"),
            ),
        }

        match self.runner.networks() {
            Ok(output) => {
                report.networks = parse_networks(&output);
                if let Some(note) = cap_inventory(&mut report.networks, "Netzwerke") {
                    push_note(&mut report.inventory_note, note);
                }
            }
            Err(err) => push_note(
                &mut report.inventory_note,
                format!("`docker network ls` schlug fehl: {err}"),
            ),
        }

        // The last read of the page and the one that walks the whole daemon
        // directory: on a host with many images it takes seconds. A host whose
        // docker has no `system df` (podman shim, very old client) gets a note.
        match self.runner.disk_usage() {
            Ok(output) => report.disk = parse_disk_usage(&output),
            Err(err) => push_note(
                &mut report.inventory_note,
                format!("`docker system df` schlug fehl: {err}"),
            ),
        }

        // Compose is a separate binary in most distributions (`docker-compose-v2`
        // / the `compose` plugin). Asking once per page keeps the stack cards
        // honest: no buttons where the command does not exist.
        if !report.stacks.is_empty() {
            match self.runner.compose_version() {
                Ok(version) => {
                    report.compose_available = true;
                    let version = version.trim().to_string();
                    if !version.is_empty() {
                        report.compose_note = Some(format!("Docker Compose {version}"));
                    }
                }
                Err(err) => {
                    // Docker answers a missing plugin with its whole usage block
                    // on stderr; the card gets the first line, not four screens
                    // of help text nobody reads.
                    let full = err.to_string();
                    let reason = full
                        .lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty())
                        .unwrap_or("keine Antwort");
                    report.compose_note = Some(format!(
                        "`docker compose` antwortet nicht: {reason} — auf Debian heißt das Paket \
                     `docker-compose-v2`."
                    ))
                }
            }
        }
        report
    }

    /// The tail of one container's log.
    pub fn logs(&self, id: &str, lines: u32) -> Result<Vec<String>> {
        if !valid_id(id) {
            return Err(SystemError::Invalid(format!(
                "`{id}` ist keine Container-ID."
            )));
        }
        let lines = lines.clamp(1, MAX_LOG_LINES);
        let output = self.runner.logs(id, lines)?;
        let mut entries: Vec<String> = output
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_string)
            .collect();
        if entries.len() > lines as usize {
            entries.drain(..entries.len() - lines as usize);
        }
        Ok(entries)
    }

    /// Start, stop, restart or remove one container.
    ///
    /// The name is checked against the allowlist and the container has to be in
    /// the current list — a stale page cannot address a container that is gone.
    /// `Remove` additionally requires the container to be stopped, so the panel
    /// never needs `--force`.
    pub fn act(&self, id: &str, action: Action) -> Result<DockerReport> {
        if !valid_id(id) {
            return Err(SystemError::Invalid(format!(
                "`{id}` ist keine Container-ID."
            )));
        }
        let report = self.report();
        if !report.available {
            return Err(SystemError::Invalid(
                report
                    .note
                    .clone()
                    .unwrap_or_else(|| "Docker ist nicht erreichbar.".into()),
            ));
        }
        // `docker ps` answers with the 12-character short id, and that is what
        // the page posts back. A full id copied out of `docker inspect` must not
        // be answered with "gibt es nicht (mehr)" — as long as it selects
        // exactly one container, the prefix is good enough. The runner gets the
        // id from the report, never the caller's string.
        let hits: Vec<&Container> = report
            .containers
            .iter()
            .filter(|container| container.id == id || id.starts_with(container.id.as_str()))
            .collect();
        let container = match hits.as_slice() {
            [only] => *only,
            [] => {
                return Err(SystemError::Invalid(format!(
                    "Container `{id}` gibt es nicht (mehr)."
                )))
            }
            _ => {
                return Err(SystemError::Invalid(format!(
                    "`{id}` ist keine eindeutige Kennung — nimm die aus `panelctl docker list`."
                )))
            }
        };
        if !report.may_act(&container.name) {
            return Err(SystemError::Invalid(format!(
                "`{}` steht nicht auf der Allowlist (`docker_allowed_prefixes`).",
                container.name
            )));
        }
        if action == Action::Remove && !container.removable() {
            return Err(SystemError::Invalid(format!(
                "`{}` läuft noch oder ist angehalten ({}). Bitte zuerst stoppen, dann löschen — \
                 das Panel löscht nichts mit `--force`.",
                container.name, container.state
            )));
        }

        self.runner.act(&container.id, action)?;
        Ok(self.report())
    }

    /// Create one container from a template or a shipped catalog app.
    ///
    /// The page may choose a source, a name and a tag — nothing else. Image,
    /// ports, environment and container paths come from `panel.toml` or from
    /// [`crate::catalog`], and the host side of every volume is derived from
    /// the container name below `<root>/docker`, so no browser input ever
    /// reaches a host path.
    ///
    /// An empty `name` is the one-click path: the daemon derives
    /// `<prefix><app>-<n>` from the allowlist and the template name, so a
    /// button needs no typed input.
    pub fn create(&self, template: &str, name: &str, tag: &str) -> Result<DockerReport> {
        let report = self.report();
        if !report.available {
            return Err(SystemError::Invalid(
                report
                    .note
                    .clone()
                    .unwrap_or_else(|| "Docker ist nicht erreichbar.".into()),
            ));
        }

        // Two sources, one path: a shipped catalog app is a template that
        // lives in the binary instead of in `panel.toml`. A configured
        // template wins over a catalog entry of the same name — the report
        // already dropped that duplicate.
        match report
            .templates
            .iter()
            .find(|candidate| candidate.name == template)
        {
            Some(found) => self.create_from(found, name, tag, &report),
            None => match crate::catalog::get(template) {
                Some(app) => self.create_from(&app.template(), name, tag, &report),
                None => Err(SystemError::Invalid(format!(
                    "Vorlage `{template}` gibt es nicht — weder in `docker_templates` \
                     (panel.toml) noch im Katalog des Panels."
                ))),
            },
        }
    }

    /// The half both sources share: name, tag, volumes, `docker run`.
    fn create_from(
        &self,
        template: &crate::config::DockerTemplate,
        name: &str,
        tag: &str,
        report: &DockerReport,
    ) -> Result<DockerReport> {
        if self.allowed_prefixes.is_empty() {
            return Err(SystemError::Invalid(
                "Ohne `docker_allowed_prefixes` legt das Panel keine Container an.".into(),
            ));
        }

        let name = match name.trim() {
            "" => self.derived_name(template.name.trim(), report)?,
            name if !valid_name(name) => {
                return Err(SystemError::Invalid(format!(
                "`{name}` ist kein gültiger Container-Name (Buchstaben, Ziffern, `_`, `.`, `-`)."
            )))
            }
            name if !report.may_act(name) => {
                return Err(SystemError::Invalid(format!(
                    "`{name}` beginnt mit keinem Präfix aus `docker_allowed_prefixes`."
                )))
            }
            name => name.to_string(),
        };
        if report.containers.iter().any(|c| c.name == name) {
            return Err(SystemError::Invalid(format!(
                "Container `{name}` gibt es schon."
            )));
        }

        let tag = match tag.trim() {
            "" => template.tag.clone().unwrap_or_else(|| "latest".to_string()),
            tag => tag.to_string(),
        };
        if !valid_tag(&tag) {
            return Err(SystemError::Invalid(format!(
                "`{tag}` ist kein gültiger Tag (Buchstaben, Ziffern, `_`, `.`, `-`)."
            )));
        }

        // The only host paths a template can produce: a fresh directory per
        // container, created here and never named by the browser.
        let mut volumes = Vec::new();
        if !template.volumes.is_empty() {
            let dir = self.root.join("docker").join(&name);
            std::fs::create_dir_all(&dir).map_err(|err| SystemError::io(&dir, err))?;
            for (index, container) in template.volumes.iter().enumerate() {
                let host = dir.join(format!("{}", index + 1));
                std::fs::create_dir_all(&host).map_err(|err| SystemError::io(&host, err))?;
                volumes.push((host, container.clone()));
            }
        }

        let spec = RunSpec {
            name: name.clone(),
            image: format!("{}:{tag}", template.image),
            ports: template.ports.clone(),
            env: template.env.clone(),
            volumes,
        };
        self.runner.create(&spec)?;
        Ok(self.report())
    }

    /// `<prefix><app>-<n>` for an empty name field: one click needs no typing.
    ///
    /// The first prefix from `docker_allowed_prefixes` is used, the template
    /// name becomes a slug, and `n` counts up until the name is free. Docker
    /// would refuse a duplicate too, but only after the volume directories were
    /// created — so the check happens here.
    fn derived_name(&self, template: &str, report: &DockerReport) -> Result<String> {
        let Some(prefix) = report.allowed_prefixes.first() else {
            return Err(SystemError::Invalid(
                "Ohne `docker_allowed_prefixes` legt das Panel keine Container an.".into(),
            ));
        };
        let slug = slugify(template);
        for index in 1..=99u32 {
            let candidate = format!("{prefix}{slug}-{index}");
            // The prefix comes from `panel.toml` and is validated there; this
            // is the belt to that suspender, kept because a generated name that
            // docker rejects would fail after the directories exist.
            if !valid_name(&candidate) || !report.may_act(&candidate) {
                continue;
            }
            if report.containers.iter().any(|c| c.name == candidate) {
                continue;
            }
            return Ok(candidate);
        }
        Err(SystemError::Invalid(format!(
            "Für `{template}` ist kein freier Name mehr übrig ({prefix}{slug}-1 bis -99) — \
             bitte einen Namen angeben."
        )))
    }

    /// The compose file of one stack below `<root>/compose/<name>`.
    fn stack_file(&self, stack: &DockerStack) -> PathBuf {
        self.root
            .join("compose")
            .join(stack.name.trim())
            .join(COMPOSE_FILE)
    }

    /// The YAML the daemon writes for a stack.
    ///
    /// Built here and nowhere else: images, ports, environment pairs and
    /// container paths were validated at `paneld` start, and every host path is
    /// a relative one (`./<service>/<n>`), so the file cannot name `/etc` even
    /// if someone edits `panel.toml` by hand — `Config::validate` would have
    /// refused that entry first.
    pub fn stack_yaml(&self, stack: &DockerStack) -> String {
        let mut out = String::from(
            "# Erzeugt von Kodimans Server Panel aus `docker_stacks` in panel.toml.\n\
             # Aenderungen an dieser Datei ueberschreibt der naechste Lauf.\n\
             services:\n",
        );
        for (index, service) in stack.services.iter().enumerate() {
            let name = service.name.trim();
            out.push_str(&format!("  {name}:\n"));
            out.push_str(&format!(
                "    image: \"{}\"\n",
                yaml_value(&DockerStack::image_ref(service))
            ));
            out.push_str("    restart: unless-stopped\n");
            if !service.ports.is_empty() {
                out.push_str("    ports:\n");
                for port in &service.ports {
                    out.push_str(&format!("      - \"{}\"\n", yaml_value(port)));
                }
            }
            if !service.env.is_empty() {
                out.push_str("    environment:\n");
                for pair in &service.env {
                    out.push_str(&format!("      - \"{}\"\n", yaml_value(pair)));
                }
            }
            if !service.volumes.is_empty() {
                out.push_str("    volumes:\n");
                for (position, path) in service.volumes.iter().enumerate() {
                    // The host side is relative to this file: compose resolves
                    // `./web/1` next to `docker-compose.yml`, i.e. below
                    // `<root>/compose/<stack>`.
                    out.push_str(&format!(
                        "      - \"./{}/{}:{}\"\n",
                        yaml_value(name),
                        position + 1,
                        yaml_value(path)
                    ));
                }
            }
            // The order in `panel.toml` is the start order: each service waits
            // for the one before it. No health checks — that would be a promise
            // the panel cannot keep for an arbitrary image.
            if index > 0 {
                out.push_str("    depends_on:\n");
                out.push_str(&format!(
                    "      - \"{}\"\n",
                    yaml_value(stack.services[index - 1].name.trim())
                ));
            }
        }
        out
    }

    /// Write the stack's file (and the directories its volumes need) and answer
    /// with the path `docker compose -f` gets.
    fn write_stack(&self, stack: &DockerStack) -> Result<PathBuf> {
        let dir = self.root.join("compose").join(stack.name.trim());
        std::fs::create_dir_all(&dir).map_err(|err| SystemError::io(&dir, err))?;
        for service in &stack.services {
            for position in 1..=service.volumes.len() {
                let host = dir.join(service.name.trim()).join(position.to_string());
                std::fs::create_dir_all(&host).map_err(|err| SystemError::io(&host, err))?;
            }
        }

        let file = dir.join(COMPOSE_FILE);
        let yaml = self.stack_yaml(stack);
        // Only touch the file when the content changed: an unchanged file keeps
        // its timestamp, and a `docker compose up` afterwards recreates nothing
        // because of a write that changed nothing.
        if std::fs::read_to_string(&file).ok().as_deref() != Some(yaml.as_str()) {
            std::fs::write(&file, yaml.as_bytes()).map_err(|err| SystemError::io(&file, err))?;
        }
        Ok(file)
    }

    /// The stacks as the page shows them: file, container counts, last run.
    fn stack_reports(&self, containers: &[Container]) -> Vec<Stack> {
        self.stacks
            .iter()
            .map(|stack| {
                let name = stack.name.trim().to_string();
                let file = self.stack_file(stack);
                let prefix = format!("{name}-");
                let own: Vec<&Container> = containers
                    .iter()
                    .filter(|container| container.name.starts_with(&prefix))
                    .collect();
                // The file on disk is the truth (an operator may have started it
                // by hand), but a missing one shows what the daemon would write
                // — that is the sentence the page needs.
                let written = std::fs::read_to_string(&file).ok();
                Stack {
                    job: Some(self.job(&format!("{STACK_UNIT_PREFIX}{name}"), &name)),
                    name,
                    services: stack.services.len(),
                    file,
                    written: written.is_some(),
                    yaml: written
                        .map(|raw| cap_text(raw, MAX_SHOWN_FILE_BYTES))
                        .unwrap_or_else(|| self.stack_yaml(stack)),
                    containers: own.len(),
                    running: own.iter().filter(|container| container.running()).count(),
                }
            })
            .collect()
    }

    /// State and journal tail of one unit.
    fn job(&self, unit: &str, label: &str) -> Job {
        let active_state = self
            .runner
            .unit_state(unit)
            .unwrap_or_else(|| "unknown".to_string());
        Job {
            unit: unit.to_string(),
            label: label.to_string(),
            active_state,
            log: self.runner.journal(unit, JOB_LOG_LINES),
        }
    }

    /// The card for the last `docker pull` this process started.
    fn pull_job(&self) -> Option<Job> {
        let reference = self.pull.lock().ok()?.clone()?;
        let unit = format!("{PULL_UNIT_PREFIX}{}", unit_slug(&reference));
        Some(self.job(&unit, &reference))
    }

    /// Pull one image in its own systemd unit.
    ///
    /// A pull waits for a registry, and a page request must not. The unit keeps
    /// the progress (`kodimans-docker-pull-<slug>`), the report shows its
    /// `ActiveState` and journal tail afterwards — the same shape `/update` uses
    /// for `apt-get`.
    pub fn pull(&self, reference: &str) -> Result<DockerReport> {
        let reference = reference.trim();
        if !valid_reference(reference) {
            return Err(SystemError::Invalid(format!(
                "`{reference}` ist keine Image-Referenz (`nginx:alpine`, `ghcr.io/x/y:1.2`)."
            )));
        }
        let report = self.report();
        if !report.available {
            return Err(unreachable(&report));
        }

        // The unit name is derived from the reference, so two pulls of the same
        // image cannot run side by side — and the page can name the unit.
        let unit = format!("{PULL_UNIT_PREFIX}{}", unit_slug(reference));
        if self
            .runner
            .unit_state(&unit)
            .is_some_and(|state| running(&state))
        {
            return Err(SystemError::Invalid(format!(
                "`{reference}` wird bereits gezogen ({unit}). Bitte den Lauf abwarten."
            )));
        }

        let argv = vec!["pull".to_string(), reference.to_string()];
        self.runner
            .detach(&unit, &format!("Kodimans Panel: Image {reference}"), &argv)?;

        if let Ok(mut slot) = self.pull.lock() {
            *slot = Some(reference.to_string());
        }
        let mut report = self.report();
        // `systemd-run` returns before the unit started; without this the page
        // would say "nichts passiert" for a pull that just began.
        if let Some(job) = report.pull.as_mut() {
            if !job.running() {
                job.active_state = "activating".to_string();
            }
        }
        Ok(report)
    }

    /// Remove one image (`docker rmi`, never `--force`).
    ///
    /// Refused while a container uses it: `docker rmi` would fail anyway, and a
    /// container whose image vanished is a page that lies about what it runs.
    pub fn remove_image(&self, reference: &str) -> Result<DockerReport> {
        let report = self.report();
        if !report.available {
            return Err(unreachable(&report));
        }

        let wanted = reference.trim();
        let as_id = valid_id(wanted) && wanted.len() >= 12;
        if !valid_reference(wanted) && !as_id {
            return Err(SystemError::Invalid(format!(
                "`{wanted}` ist keine Image-Referenz (`nginx:alpine`) und keine Image-ID."
            )));
        }

        // Resolve against the current list: a stale page cannot remove an image
        // that is gone, and the runner gets the canonical reference — never the
        // caller's string.
        let hits: Vec<&Image> = report
            .images
            .iter()
            .filter(|image| {
                image.id == wanted
                    || wanted.starts_with(image.id.as_str())
                    || image.reference().as_deref() == Some(wanted)
            })
            .collect();
        let image = match hits.as_slice() {
            [only] => *only,
            [] => {
                return Err(SystemError::Invalid(format!(
                    "Image `{wanted}` gibt es nicht (mehr) — die Liste ist vom letzten Aufruf."
                )))
            }
            _ => {
                return Err(SystemError::Invalid(format!(
                    "`{wanted}` ist keine eindeutige Kennung — nimm die ID aus der Liste."
                )))
            }
        };
        let canonical = image.reference().unwrap_or_else(|| image.id.clone());

        if let Some(container) = report
            .containers
            .iter()
            .find(|container| container.image == canonical || container.image == image.id)
        {
            return Err(SystemError::Invalid(format!(
                "`{canonical}` wird von Container `{}` benutzt. Erst den Container löschen \
                 (oder den Stapel herunterfahren), dann das Image — das Panel löscht nichts \
                 mit `--force`.",
                container.name
            )));
        }

        self.runner.remove_image(&canonical)?;
        Ok(self.report())
    }

    /// `up`, `down` or `restart` for one stack from `docker_stacks`.
    ///
    /// The file is written first, so what compose reads is what `panel.toml`
    /// says; the project name is the stack name, and neither comes from the
    /// request. The run is detached (`kodimans-compose-<stack>`): `up` may pull
    /// images, and a page request must not wait for that.
    pub fn stack_act(&self, name: &str, action: StackAction) -> Result<DockerReport> {
        let name = name.trim();
        let Some(stack) = self
            .stacks
            .iter()
            .find(|stack| stack.name.trim() == name)
            .cloned()
        else {
            return Err(SystemError::Invalid(format!(
                "Stapel `{name}` gibt es nicht (`docker_stacks` in `panel.toml`)."
            )));
        };
        let report = self.report();
        if !report.available {
            return Err(unreachable(&report));
        }
        if !report.compose_available {
            return Err(SystemError::Invalid(format!(
                "Docker Compose fehlt auf diesem Host. {}",
                report.compose_note.clone().unwrap_or_default()
            )));
        }

        let unit = format!("{STACK_UNIT_PREFIX}{name}");
        let job = self.job(&unit, name);
        if job.running() {
            return Err(SystemError::Invalid(format!(
                "Für `{name}` läuft gerade `{}` ({unit}). Bitte den Lauf abwarten.",
                job.label
            )));
        }

        let file = self.write_stack(&stack)?;
        if action == StackAction::Up {
            // Docker parses the generated file before anything starts: a
            // malformed line (a hand edit, a renamed volume) becomes a message
            // here instead of a container that half-started.
            self.runner.compose_check(&file)?;
        }

        let mut argv: Vec<String> = vec![
            "compose".to_string(),
            "-f".to_string(),
            file.to_string_lossy().to_string(),
            "-p".to_string(),
            name.to_string(),
            action.as_str().to_string(),
        ];
        if action == StackAction::Up {
            // `-d`: the containers run in the background, otherwise the unit
            // would never end.
            argv.push("-d".to_string());
        }
        self.runner
            .detach(&unit, &format!("Kodimans Panel: Stapel {name}"), &argv)?;

        let mut report = self.report();
        if let Some(stack) = report.stacks.iter_mut().find(|stack| stack.name == name) {
            if let Some(job) = stack.job.as_mut() {
                if !job.running() {
                    job.active_state = "activating".to_string();
                }
            }
        }
        Ok(report)
    }
}

/// How much of a stack file the report carries to the page.
const MAX_SHOWN_FILE_BYTES: usize = 32 * 1024;

/// A quoted YAML scalar. Every value here was validated (no control
/// characters), so the two characters YAML would read are the only ones to
/// escape.
fn yaml_value(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `true` for a systemd state that means "still going".
fn running(state: &str) -> bool {
    matches!(
        state,
        "active" | "activating" | "reloading" | "deactivating"
    )
}

/// The report's own sentence for "no docker here".
fn unreachable(report: &DockerReport) -> SystemError {
    SystemError::Invalid(
        report
            .note
            .clone()
            .unwrap_or_else(|| "Docker ist nicht erreichbar.".to_string()),
    )
}

/// Appends one sentence to an optional note; several failing reads share the
/// line instead of overwriting each other.
fn push_note(note: &mut Option<String>, text: String) {
    match note {
        Some(existing) => {
            existing.push(' ');
            existing.push_str(&text);
        }
        None => *note = Some(text),
    }
}

/// Keeps at most [`MAX_INVENTORY`] entries and reports what was dropped. The
/// list stays in docker's order — sorting would suggest a ranking the host does
/// not have.
fn cap_inventory<T>(items: &mut Vec<T>, what: &str) -> Option<String> {
    if items.len() <= MAX_INVENTORY {
        return None;
    }
    let rest = items.len() - MAX_INVENTORY;
    items.truncate(MAX_INVENTORY);
    Some(format!(
        "{rest} weitere {what} zeigt die Seite nicht (Grenze {MAX_INVENTORY}) — die vollständige \
         Liste steht in `docker {} ls`.",
        what.to_lowercase()
    ))
}

fn cap_text(raw: String, limit: usize) -> String {
    if raw.len() <= limit {
        return raw;
    }
    let mut cut = raw;
    while !cut.is_char_boundary(limit.min(cut.len())) {
        // Back off to a char boundary: the content comes from disk.
        cut.truncate(limit.min(cut.len()) - 1);
    }
    cut.truncate(limit);
    cut.push_str("\n# … gekürzt — die Datei ist größer als die Seite zeigt.\n");
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// `(unit, argv)` of every detached run the stub saw.
    type Detached = Arc<Mutex<Vec<(String, Vec<String>)>>>;

    struct Stub {
        ps: String,
        images: String,
        calls: Mutex<Vec<String>>,
        created: Arc<Mutex<Vec<RunSpec>>>,
        version_fails: bool,
        logs: String,
        /// `ActiveState` per unit; a unit that is not here reads `None`.
        unit_states: Mutex<Vec<(String, String)>>,
        /// Journal lines, for every unit the same — tests only use one.
        journal: String,
        /// `(unit, argv)` of every detached run.
        detached: Detached,
        /// `docker compose` answers.
        compose_fails: bool,
        /// `docker rmi` answers.
        remove_fails: bool,
        /// `docker stats` / `docker volume ls` / `docker network ls`. All three
        /// fail together, because a host that refuses one usually refuses all.
        stats: String,
        volumes: String,
        networks: String,
        disk: String,
        inventory_fails: bool,
    }

    impl Stub {
        fn new(ps: &str) -> Self {
            Self {
                ps: ps.to_string(),
                images: String::new(),
                calls: Mutex::new(Vec::new()),
                created: Arc::new(Mutex::new(Vec::new())),
                version_fails: false,
                logs: String::new(),
                unit_states: Mutex::new(Vec::new()),
                journal: String::new(),
                detached: Arc::new(Mutex::new(Vec::new())),
                compose_fails: false,
                remove_fails: false,
                stats: String::new(),
                volumes: String::new(),
                networks: String::new(),
                disk: String::new(),
                inventory_fails: false,
            }
        }

        fn with_images(self, images: &str) -> Self {
            Self {
                images: images.to_string(),
                ..self
            }
        }

        fn with_stats(self, stats: &str) -> Self {
            Self {
                stats: stats.to_string(),
                ..self
            }
        }

        fn with_inventory(self, volumes: &str, networks: &str) -> Self {
            Self {
                volumes: volumes.to_string(),
                networks: networks.to_string(),
                ..self
            }
        }

        fn with_disk(self, disk: &str) -> Self {
            Self {
                disk: disk.to_string(),
                ..self
            }
        }

        fn with_unit(self, unit: &str, state: &str) -> Self {
            self.unit_states
                .lock()
                .unwrap()
                .push((unit.to_string(), state.to_string()));
            self
        }

        fn with_journal(self, journal: &str) -> Self {
            Self {
                journal: journal.to_string(),
                ..self
            }
        }
    }

    impl Runner for Stub {
        fn version(&self) -> Result<String> {
            if self.version_fails {
                return Err(SystemError::Other(
                    "Cannot connect to the Docker daemon".into(),
                ));
            }
            Ok("27.3.1".into())
        }

        fn ps(&self) -> Result<String> {
            self.calls.lock().unwrap().push("ps".into());
            Ok(self.ps.clone())
        }

        fn images(&self) -> Result<String> {
            self.calls.lock().unwrap().push("images".into());
            Ok(self.images.clone())
        }

        fn logs(&self, id: &str, lines: u32) -> Result<String> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("logs {id} {lines}"));
            Ok(self.logs.clone())
        }

        fn act(&self, id: &str, action: Action) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{} {id}", action.as_str()));
            Ok(())
        }

        fn stats(&self) -> Result<String> {
            self.calls.lock().unwrap().push("stats".into());
            if self.inventory_fails {
                return Err(SystemError::Other("docker stats: not supported".into()));
            }
            Ok(self.stats.clone())
        }

        fn volumes(&self) -> Result<String> {
            self.calls.lock().unwrap().push("volumes".into());
            if self.inventory_fails {
                return Err(SystemError::Other("docker volume ls: refused".into()));
            }
            Ok(self.volumes.clone())
        }

        fn networks(&self) -> Result<String> {
            self.calls.lock().unwrap().push("networks".into());
            if self.inventory_fails {
                return Err(SystemError::Other("docker network ls: refused".into()));
            }
            Ok(self.networks.clone())
        }

        fn disk_usage(&self) -> Result<String> {
            self.calls.lock().unwrap().push("disk".into());
            if self.inventory_fails {
                return Err(SystemError::Other("docker system df: refused".into()));
            }
            Ok(self.disk.clone())
        }

        fn create(&self, spec: &RunSpec) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("run {}", spec.name));
            self.created.lock().unwrap().push(spec.clone());
            Ok(())
        }

        fn remove_image(&self, reference: &str) -> Result<()> {
            self.calls.lock().unwrap().push(format!("rmi {reference}"));
            if self.remove_fails {
                return Err(SystemError::Command {
                    cmd: format!("docker rmi {reference}"),
                    stderr: "image is being used by running container".into(),
                });
            }
            Ok(())
        }

        fn detach(&self, unit: &str, description: &str, argv: &[String]) -> Result<()> {
            self.calls.lock().unwrap().push(format!("detach {unit}"));
            self.detached
                .lock()
                .unwrap()
                .push((unit.to_string(), argv.to_vec()));
            assert!(!description.is_empty(), "a unit without a description");
            Ok(())
        }

        fn unit_state(&self, unit: &str) -> Option<String> {
            self.unit_states
                .lock()
                .unwrap()
                .iter()
                .find(|(name, _)| name == unit)
                .map(|(_, state)| state.clone())
        }

        fn journal(&self, _unit: &str, _lines: u32) -> Vec<String> {
            self.journal
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(str::to_string)
                .collect()
        }

        fn compose_check(&self, file: &Path) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("compose-check {}", file.display()));
            if self.compose_fails {
                return Err(SystemError::Command {
                    cmd: "docker compose config".into(),
                    stderr: "services.web.ports must be a string".into(),
                });
            }
            Ok(())
        }

        fn compose_version(&self) -> Result<String> {
            self.calls.lock().unwrap().push("compose-version".into());
            if self.compose_fails {
                return Err(SystemError::Command {
                    cmd: "docker compose version --short".into(),
                    // The real docker prints its whole usage block on stderr when
                    // the plugin is missing; the note must survive that.
                    stderr: "unknown flag: --short\n\nUsage:  docker [OPTIONS] COMMAND\n\n\
                             Run 'docker --help' for more information"
                        .into(),
                });
            }
            Ok("2.29.7".into())
        }
    }

    fn config(prefixes: &[&str]) -> Config {
        let mut config = Config::for_profile(crate::config::ProfileKind::LocalNginx).unwrap();
        config.docker_allowed_prefixes = prefixes.iter().map(|p| p.to_string()).collect();
        config
    }

    const PS: &str = "a1b2c3d4e5f6|shop-web-1|nginx:1.27|running|Up 3 hours|0.0.0.0:8080->80/tcp\n\
                      001122334455|shop-db-1|mariadb:11|exited|Exited (0) 2 days ago|\n\
                      99aabbccddee|fremd|alpine:3|running|Up 1 minute|\n";

    #[test]
    fn container_lines_are_parsed() {
        let containers = parse_ps(PS);
        assert_eq!(containers.len(), 3);
        assert_eq!(containers[0].id, "a1b2c3d4e5f6");
        assert_eq!(containers[0].name, "shop-web-1");
        assert_eq!(containers[0].state, "running");
        assert!(containers[0].running());
        assert_eq!(containers[0].ports, "0.0.0.0:8080->80/tcp");
        assert!(!containers[1].running());
        assert!(containers[1].ports.is_empty());
        assert!(
            containers[1].removable(),
            "ein gestoppter Container darf gelöscht werden"
        );
        assert!(!containers[0].removable(), "ein laufender nicht");
    }

    #[test]
    fn broken_lines_and_odd_names_are_skipped() {
        let output = "a1b2c3d4e5f6|../../etc|nginx|running|Up|\n\
                      kein-trenner\n\
                      xyz|name|image|running|Up|\n\
                      a1b2c3d4e5f6|-boese|nginx|running|Up|\n";
        assert!(parse_ps(output).is_empty(), "{:?}", parse_ps(output));
        assert!(!valid_name(""));
        assert!(!valid_name("-x"));
        assert!(!valid_name("a b"));
        assert!(!valid_name("a/b"));
        assert!(valid_name("shop-web-1"));
        assert!(valid_id("a1b2c3d4e5f6"));
        assert!(!valid_id("a1b2c3d4e5fg"));
        assert!(!valid_id(""));
    }

    #[test]
    fn managed_app_logs_are_private_but_only_bootstrap_is_inert() {
        let report = Docker::new(&config(&["shop-"]))
            .with_runner(Box::new(Stub::new(PS)))
            .report();
        for suffix in [
            "dockhand",
            "dockhand-init",
            "hermes-gateway",
            "hermes-dashboard",
            "hermes-sandbox",
            "openclaw",
        ] {
            let name = format!("shop-ksp-{suffix}");
            assert!(admin_only_logs(&name));
            assert_eq!(report.may_act(&name), suffix != "dockhand-init");
        }
        assert!(!admin_only_logs("shop-ksp-openclaw-demo"));
    }

    #[test]
    fn the_report_lists_containers_and_the_allowlist() {
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(Stub::new(PS)));
        let report = docker.report();
        assert!(report.available);
        assert_eq!(report.containers.len(), 3);
        assert!(report.may_act("shop-web-1"));
        assert!(!report.may_act("fremd"));
        assert_eq!(report.note.as_deref(), Some("Docker-Daemon 27.3.1"));

        // Without a prefix nothing may be started.
        let docker = Docker::new(&config(&[])).with_runner(Box::new(Stub::new(PS)));
        let report = docker.report();
        assert!(!report.may_act("shop-web-1"));
    }

    #[test]
    fn a_missing_daemon_is_a_note() {
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(Stub {
            version_fails: true,
            ..Stub::new(PS)
        }));
        let report = docker.report();
        assert!(!report.available);
        assert!(report.containers.is_empty());
        assert!(report.note.unwrap().contains("Docker daemon"));
    }

    /// The usage sample is joined by name: `docker stats` knows the container,
    /// `docker ps` knows its state, and a stopped container has no row.
    #[test]
    fn usage_is_merged_into_the_container_by_name() {
        let docker = Docker::new(&config(&["shop-"]))
            .with_runner(Box::new(Stub::new(PS).with_stats(
                "shop-web-1|0.15%|120.5MiB / 1.944GiB\nfremd|0.00%|1MiB / 1MiB\n",
            )));
        let report = docker.report();
        assert_eq!(report.containers[0].cpu.as_deref(), Some("0.15%"));
        assert_eq!(
            report.containers[0].mem.as_deref(),
            Some("120.5MiB / 1.944GiB")
        );
        assert_eq!(
            report.containers[1].cpu, None,
            "ein gestoppter Container hat keinen Messpunkt"
        );
        assert_eq!(report.containers[2].cpu.as_deref(), Some("0.00%"));
        assert!(report.inventory_note.is_none());
    }

    #[test]
    fn broken_stat_lines_are_skipped() {
        let output = "shop-web-1|0.15%|120.5MiB / 1.944GiB\n\
                      kein-trenner\n\
                      -boese|1%|1MiB / 1MiB\n\
                      leer||\n\
                      zu|wenig\n";
        let usage = parse_stats(output);
        assert_eq!(usage.len(), 1, "{usage:?}");
        assert_eq!(usage[0].name, "shop-web-1");
        assert_eq!(usage[0].mem, "120.5MiB / 1.944GiB");
    }

    #[test]
    fn volumes_and_networks_are_parsed() {
        let volumes = parse_volumes(
            "shop_html|local|/var/lib/docker/volumes/shop_html/_data\n\
             0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0|local|\n\
             kaputt\n",
        );
        assert_eq!(volumes.len(), 2, "{volumes:?}");
        assert_eq!(volumes[0].driver, "local");
        assert_eq!(
            volumes[0].mountpoint,
            "/var/lib/docker/volumes/shop_html/_data"
        );
        assert!(
            volumes[1].mountpoint.is_empty(),
            "ein Plugin-Volume darf ohne Mountpoint kommen"
        );

        let networks = parse_networks("bridge|bridge|local\nshop_default|bridge|local\nkaputt\n");
        assert_eq!(networks.len(), 2, "{networks:?}");
        assert_eq!(networks[1].name, "shop_default");
        assert_eq!(networks[1].scope, "local");

        // The report carries both lists, so the page never parses on its own.
        let docker =
            Docker::new(&config(&["shop-"])).with_runner(Box::new(Stub::new(PS).with_inventory(
                "shop_html|local|/var/lib/docker/volumes/shop_html/_data\n",
                "shop_default|bridge|local\n",
            )));
        let report = docker.report();
        assert_eq!(report.volumes.len(), 1);
        assert_eq!(report.networks.len(), 1);
        assert!(report.inventory_note.is_none());
    }

    /// The three formats as a real docker printed them: `docker` 29.1.3 on
    /// Ubuntu 24.04, one running `nginx:alpine` container, two anonymous
    /// volumes plus a named one, the three stock networks. Captured on the
    /// test VM, not invented — a format change shows up here before it shows
    /// up as an empty card.
    #[test]
    fn the_formats_match_a_real_docker() {
        let usage = parse_stats("fixtures-probe|0.00%|6.734MiB / 128MiB\n");
        assert_eq!(usage.len(), 1, "{usage:?}");
        assert_eq!(usage[0].cpu, "0.00%");
        assert_eq!(usage[0].mem, "6.734MiB / 128MiB");

        let volumes = parse_volumes(concat!(
            "813820fb61c33a39978866636dc194c24f4e80ab554fc59775f2b37189c41a4f|local|",
            "/var/lib/docker/volumes/813820fb61c33a39978866636dc194c24f4e80ab554fc59775f2b37189c41a4f/_data\n",
            "fixtures-probe-vol|local|/var/lib/docker/volumes/fixtures-probe-vol/_data\n",
        ));
        assert_eq!(volumes.len(), 2, "{volumes:?}");
        assert_eq!(volumes[0].driver, "local");
        assert!(
            volumes[1].mountpoint.ends_with("/fixtures-probe-vol/_data"),
            "{:?}",
            volumes[1]
        );

        let networks = parse_networks("bridge|bridge|local\nhost|host|local\nnone|null|local\n");
        assert_eq!(networks.len(), 3, "{networks:?}");
        assert_eq!(
            networks[2].driver, "null",
            "das Netz `none` hat den Treiber `null`"
        );
    }

    /// `docker system df` prints its table with one space inside `RECLAIMABLE`
    /// (`800MB (66%)`), so the row has to be read from the right. The fixture
    /// is the output of docker 24 on Debian 12.
    #[test]
    fn the_disk_table_is_read_from_the_right() {
        let output = "TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE\n\
                      Images          5         2         1.2GB     800MB (66%)\n\
                      Containers      3         1         12.3MB    12.3MB (100%)\n\
                      Local Volumes   2         1         500MB     0B (0%)\n\
                      Build Cache     10        0         0B        0B\n";

        let rows = parse_disk_usage(output);
        assert_eq!(rows.len(), 4, "{rows:?}");

        assert_eq!(rows[0].kind, "Images");
        assert_eq!(rows[0].total, 5);
        assert_eq!(rows[0].active, 2);
        assert_eq!(rows[0].size, "1.2GB");
        assert_eq!(rows[0].reclaimable, "800MB");
        assert_eq!(rows[0].percent, Some(66));

        // A type with a space in it must not lose that space.
        assert_eq!(rows[2].kind, "Local Volumes");
        assert_eq!(rows[2].reclaimable, "0B");
        assert_eq!(rows[2].percent, Some(0));

        // Build Cache carries no share at all.
        assert_eq!(rows[3].kind, "Build Cache");
        assert_eq!(rows[3].reclaimable, "0B");
        assert_eq!(rows[3].percent, None);
    }

    /// Docker ≥ 25 prints the share in its own cell; the row still parses, and
    /// the header line falls out because its counts are not numbers.
    #[test]
    fn a_separate_share_cell_is_accepted() {
        let output = "TYPE            TOTAL     ACTIVE    SIZE      RECLAIMABLE\n\
                      Images          8         3         2.4GB     1.1GB     (45%)\n\
                      Local Volumes   4         2         900MB     300MB     (33%)\n";

        let rows = parse_disk_usage(output);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].kind, "Images");
        assert_eq!(rows[0].size, "2.4GB");
        assert_eq!(rows[0].reclaimable, "1.1GB");
        assert_eq!(rows[0].percent, Some(45));
        assert_eq!(rows[1].kind, "Local Volumes");
        assert_eq!(rows[1].percent, Some(33));
    }

    /// Garbage rows are skipped instead of producing a phantom card row.
    #[test]
    fn broken_disk_rows_are_skipped() {
        let rows = parse_disk_usage(
            "TYPE  TOTAL  ACTIVE  SIZE  RECLAIMABLE\n\
             Images  x  2  1GB  1GB\n\
             \n\
             Images  5  2  1GB\n\
             \n",
        );
        assert!(rows.is_empty(), "{rows:?}");
    }

    #[test]
    fn the_report_carries_the_disk_table() {
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(
            Stub::new(PS).with_disk("Images  5  2  1.2GB  800MB (66%)\n"),
        ));
        let report = docker.report();
        assert_eq!(report.disk.len(), 1, "{:?}", report.disk);
        assert_eq!(report.disk[0].kind, "Images");
        assert!(report.inventory_note.is_none());

        // A docker that cannot answer `system df` (podman shim, old client)
        // leaves the card empty and puts the reason next to the inventory.
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(Stub {
            inventory_fails: true,
            ..Stub::new(PS)
        }));
        let report = docker.report();
        assert!(report.disk.is_empty());
        let note = report.inventory_note.unwrap_or_default();
        assert!(note.contains("docker system df"), "{note}");
    }

    /// A host with more volumes than the page carries gets a count, not a wall
    /// of rows — and the number is the one that was dropped, not the total.
    #[test]
    fn the_inventory_is_capped_with_a_note() {
        let mut volumes: Vec<Volume> = (0..MAX_INVENTORY + 3)
            .map(|index| Volume {
                name: format!("vol{index}"),
                driver: "local".into(),
                mountpoint: String::new(),
            })
            .collect();
        let note = cap_inventory(&mut volumes, "Volumes");
        assert_eq!(volumes.len(), MAX_INVENTORY);
        let note = note.expect("die Kürzung wird benannt");
        assert!(note.starts_with("3 weitere Volumes"), "{note}");
        assert!(note.contains("docker volumes ls"), "{note}");

        let mut few: Vec<Volume> = Vec::new();
        assert!(cap_inventory(&mut few, "Volumes").is_none());
    }

    /// `docker stats` and the inventory are extras: their failure is a sentence
    /// next to the list, never an empty page.
    #[test]
    fn a_failing_inventory_is_a_note_not_a_broken_page() {
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(Stub {
            inventory_fails: true,
            ..Stub::new(PS)
        }));
        let report = docker.report();
        assert!(report.available, "die Container-Liste bleibt");
        assert_eq!(report.containers.len(), 3);
        assert!(report.volumes.is_empty());
        let note = report.inventory_note.unwrap_or_default();
        assert!(note.contains("docker stats"), "{note}");
        assert!(note.contains("docker volume ls"), "{note}");
        assert!(note.contains("docker network ls"), "{note}");
    }

    /// A missing binary names itself once: the note is the error text, not the
    /// path wrapped around it again (that read like a stutter on `/docker`).
    #[test]
    fn a_missing_binary_names_itself_once() {
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(CommandRunner::new(
            "/nonexistent/docker-for-this-test",
        )));

        let report = docker.report();

        let note = report.note.unwrap();
        assert_eq!(
            note,
            "`/nonexistent/docker-for-this-test` ist nicht installiert oder nicht im PATH."
        );
        assert_eq!(note.matches("docker-for-this-test").count(), 1, "{note}");
    }

    #[test]
    fn acting_needs_a_listed_prefix_and_a_known_container() {
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(Stub::new(PS)));

        // Allowed: the shop container.
        let report = docker.act("a1b2c3d4e5f6", Action::Restart).unwrap();
        assert_eq!(report.containers.len(), 3);

        // Refused: a container outside the allowlist.
        let err = docker.act("99aabbccddee", Action::Stop).unwrap_err();
        assert!(err.to_string().contains("Allowlist"), "{err}");

        // Refused: an id that is not in the list.
        let err = docker.act("ffffffffffff", Action::Start).unwrap_err();
        assert!(err.to_string().contains("gibt es nicht"), "{err}");

        // Refused: a value that is not an id.
        let err = docker.act("../etc", Action::Start).unwrap_err();
        assert!(err.to_string().contains("Container-ID"), "{err}");
    }

    #[test]
    fn without_an_allowlist_acting_is_impossible() {
        let docker = Docker::new(&config(&[])).with_runner(Box::new(Stub::new(PS)));
        assert!(docker.act("a1b2c3d4e5f6", Action::Start).is_err());
    }

    #[test]
    #[ignore = "requires a disposable Docker container from the Linux CI job"]
    fn docker_cli_reads_real_container_logs() {
        let id = std::env::var("PANEL_TEST_LOG_CONTAINER").unwrap();
        assert!(valid_id(&id));
        let text = CommandRunner::new("docker").logs(&id, 100).unwrap();
        assert!(text.lines().any(|line| line == "panel-stdout"));
        assert!(text.lines().any(|line| line == "panel-stderr"));
    }

    #[test]
    fn container_logs_merge_streams_and_keep_the_tail() {
        let run = |script: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            log_output(command)
        };
        assert_eq!(run("echo only >&2").unwrap(), "only\n");
        assert_eq!(run("echo a; echo b >&2; echo c").unwrap(), "a\nb\nc\n");
        assert!(run("echo failure >&2; exit 1").is_err());
        let long = run("printf '%150000s' x; echo end >&2").unwrap();
        assert!(long.starts_with("… [Ausgabe gekürzt]"));
        assert!(long.ends_with("xend\n"));
    }

    #[test]
    fn the_log_is_clamped() {
        let stub = Stub {
            logs: (0..10)
                .map(|i| format!("line {i}"))
                .collect::<Vec<_>>()
                .join("\n"),
            ..Stub::new(PS)
        };
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(stub));

        let lines = docker.logs("a1b2c3d4e5f6", 3).unwrap();
        assert_eq!(lines, vec!["line 7", "line 8", "line 9"]);
        assert!(docker.logs("nicht-hex", 3).is_err());
    }

    #[test]
    fn actions_are_four_words_and_only_one_removes() {
        assert_eq!(Action::parse("start"), Some(Action::Start));
        assert_eq!(Action::parse("stop"), Some(Action::Stop));
        assert_eq!(Action::parse("restart"), Some(Action::Restart));
        assert_eq!(Action::parse("remove"), Some(Action::Remove));
        assert_eq!(Action::parse("rm"), None);
        assert_eq!(Action::Restart.as_str(), "restart");
    }

    fn nginx_template() -> crate::config::DockerTemplate {
        crate::config::DockerTemplate {
            name: "nginx".into(),
            image: "nginx".into(),
            tag: Some("alpine".into()),
            ports: vec!["127.0.0.1:8080:80".into()],
            volumes: vec!["/usr/share/nginx/html".into()],
            env: vec!["TZ=Europe/Berlin".into()],
        }
    }

    fn template_config(root: &std::path::Path, prefixes: &[&str]) -> Config {
        let mut config = config(prefixes);
        config.root = root.to_path_buf();
        config.docker_templates = vec![nginx_template()];
        config
    }

    /// The page sends template, name and tag. Everything else — image, ports,
    /// environment, the host side of the volume — comes from `panel.toml`.
    #[test]
    fn create_takes_everything_but_name_and_tag_from_the_template() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new(PS);
        let created = Arc::clone(&stub.created);
        let docker =
            Docker::new(&template_config(dir.path(), &["shop-"])).with_runner(Box::new(stub));

        let report = docker.create("nginx", "shop-web-2", "").unwrap();
        assert_eq!(report.containers.len(), 3);

        let specs = created.lock().unwrap();
        assert_eq!(specs.len(), 1, "{specs:?}");
        let spec = &specs[0];
        assert_eq!(spec.name, "shop-web-2");
        // An empty form field falls back to the template's tag.
        assert_eq!(spec.image, "nginx:alpine");
        assert_eq!(spec.ports, vec!["127.0.0.1:8080:80"]);
        assert_eq!(spec.env, vec!["TZ=Europe/Berlin"]);

        // The host directory is derived from the container name, never from the
        // template, and it exists before docker starts.
        let host = dir.path().join("docker").join("shop-web-2").join("1");
        assert_eq!(
            spec.volumes,
            vec![(host.clone(), "/usr/share/nginx/html".to_string())]
        );
        assert!(host.is_dir(), "{}", host.display());

        // One argument vector, no shell: the image is the last element.
        let argv = spec.args().join(" ");
        assert!(
            argv.starts_with("run -d --name shop-web-2 --restart unless-stopped"),
            "{argv}"
        );
        assert!(argv.contains("-p 127.0.0.1:8080:80"), "{argv}");
        assert!(argv.contains("-e TZ=Europe/Berlin"), "{argv}");
        assert!(
            argv.contains(&format!("-v {}:/usr/share/nginx/html", host.display())),
            "{argv}"
        );
        assert!(argv.ends_with("nginx:alpine"), "{argv}");
        drop(specs);

        // A tag from the form wins over the template's.
        docker.create("nginx", "shop-web-3", "1.27").unwrap();
        assert_eq!(created.lock().unwrap()[1].image, "nginx:1.27");
    }

    /// Every refusal names its reason; none of them starts a container.
    #[test]
    fn create_refuses_what_the_page_may_not_send() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new(PS);
        let created = Arc::clone(&stub.created);
        let docker =
            Docker::new(&template_config(dir.path(), &["shop-"])).with_runner(Box::new(stub));

        let err = docker.create("mysql", "shop-db-2", "").unwrap_err();
        assert!(err.to_string().contains("gibt es nicht"), "{err}");

        let err = docker.create("nginx", "fremd-web", "").unwrap_err();
        assert!(err.to_string().contains("Präfix"), "{err}");

        let err = docker.create("nginx", "../../etc", "").unwrap_err();
        assert!(
            err.to_string().contains("kein gültiger Container-Name"),
            "{err}"
        );

        let err = docker.create("nginx", "shop-web-1", "").unwrap_err();
        assert!(err.to_string().contains("gibt es schon"), "{err}");

        let err = docker
            .create("nginx", "shop-web-2", "1;rm -rf /")
            .unwrap_err();
        assert!(err.to_string().contains("kein gültiger Tag"), "{err}");

        assert!(created.lock().unwrap().is_empty());
        assert!(
            !dir.path().join("docker").exists(),
            "a refused request creates no directory"
        );

        // Without an allowlist there is nothing to create: the panel could not
        // start what it just made.
        let docker =
            Docker::new(&template_config(dir.path(), &[])).with_runner(Box::new(Stub::new(PS)));
        let err = docker.create("nginx", "shop-web-2", "").unwrap_err();
        assert!(err.to_string().contains("docker_allowed_prefixes"), "{err}");
    }

    /// The validators the config and the daemon share.
    #[test]
    fn the_validators_reject_what_docker_would() {
        // Ports are localhost-only: docker publishes past ufw.
        assert!(valid_publish("127.0.0.1:8080:80"));
        assert!(valid_publish("127.0.0.1:8080:80/udp"));
        assert!(!valid_publish("0.0.0.0:8080:80"));
        assert!(!valid_publish("8080:80"));
        assert!(!valid_publish("127.0.0.1:0:80"));
        assert!(!valid_publish("127.0.0.1:8080:80/sctp"));
        assert!(!valid_publish("127.0.0.1:70000:80"));
        assert!(!valid_publish("127.0.0.1:8080"));

        assert!(valid_image("nginx"));
        assert!(valid_image("ghcr.io/example/app"));
        assert!(valid_image("registry.example:5000/app"));
        assert!(!valid_image("Nginx"));
        // A tag belongs into its own field: `nginx:1.27:alpine` is invalid.
        assert!(!valid_image("nginx:1.27"));
        assert!(!valid_image("../etc"));
        assert!(!valid_image("-x"));
        assert!(!valid_image("a//b"));

        assert!(valid_tag("alpine"));
        assert!(valid_tag("v1.2.3-rc.1"));
        assert!(!valid_tag(""));
        assert!(!valid_tag("1;rm"));
        assert!(!valid_tag(".."));

        assert!(valid_container_path("/data"));
        assert!(valid_container_path("/usr/share/nginx/html"));
        assert!(!valid_container_path("/"));
        assert!(!valid_container_path("/../etc"));
        assert!(!valid_container_path("data"));
        assert!(!valid_container_path("/a b"));

        assert!(valid_env("TZ=Europe/Berlin"));
        assert!(valid_env("EMPTY="));
        assert!(!valid_env("KEIN_GLEICHHEITSZEICHEN"));
        assert!(!valid_env("1KEY=x"));
        assert!(!valid_env("KEY=a\nb"));
    }

    /// `rm` is only for a stopped container. A running one is refused before
    /// docker is called, so the panel never needs `--force`.
    #[test]
    fn removing_needs_a_stopped_container() {
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(Stub::new(PS)));

        // `shop-web-1` runs: refusing here is what keeps `--force` out of the
        // panel.
        let err = docker.act("a1b2c3d4e5f6", Action::Remove).unwrap_err();
        assert!(err.to_string().contains("läuft noch"), "{err}");
        assert!(err.to_string().contains("--force"), "{err}");

        // `shop-db-1` is stopped and inside the allowlist.
        let report = docker.act("001122334455", Action::Remove).unwrap();
        assert_eq!(report.containers.len(), 3);

        // Outside the allowlist nothing happens, stopped or not.
        let err = docker.act("99aabbccddee", Action::Remove).unwrap_err();
        assert!(err.to_string().contains("Allowlist"), "{err}");

        // A full id (from `docker inspect`, or a longer prefix) selects the same
        // container; refusing it would send the operator hunting for a phantom.
        let report = docker
            .act("00112233445566778899aabbccddeeff", Action::Remove)
            .unwrap();
        assert_eq!(report.containers.len(), 3);

        // Something that matches nothing stays "gibt es nicht (mehr)".
        let err = docker
            .act("ffffffffffffffffffffffffffffffff", Action::Remove)
            .unwrap_err();
        assert!(err.to_string().contains("gibt es nicht"), "{err}");

        // The form value and the docker verb are deliberately different: `rm`
        // in a form would read like a typo of `restart`.
        assert_eq!(Action::parse("remove"), Some(Action::Remove));
        assert_eq!(Action::parse("rm"), None);
        assert_eq!(Action::Remove.as_str(), "rm");
    }

    /// `docker images --format '{{.ID}}|{{.Repository}}|{{.Tag}}|{{.Size}}|…'`
    const IMAGES: &str = "aa11bb22cc33|nginx|1.27|142MB|2 weeks ago\n\
                          bb22cc33dd44|mariadb|11|404MB|3 weeks ago\n\
                          cc33dd44ee55|<none>|<none>|1.2GB|1 month ago\n";

    #[test]
    fn image_lines_are_parsed() {
        let images = parse_images(IMAGES);
        assert_eq!(images.len(), 3);
        assert_eq!(images[0].id, "aa11bb22cc33");
        assert_eq!(images[0].reference().as_deref(), Some("nginx:1.27"));
        assert_eq!(images[0].size, "142MB");
        assert!(!images[0].dangling());

        // A layer without a name is addressable by id only.
        assert!(images[2].dangling());
        assert_eq!(images[2].reference(), None);

        // A line that lost a field is skipped instead of shifting the rest.
        let broken = "aa11bb22cc33|nginx|1.27|142MB\n\
                      xyz|nginx|1.27|142MB|x\n\
                      aa11bb22cc33|Nginx|1.27|142MB|x\n";
        assert!(
            parse_images(broken).is_empty(),
            "{:?}",
            parse_images(broken)
        );
    }

    #[test]
    fn references_are_what_docker_pull_takes() {
        assert!(valid_reference("nginx"));
        assert!(valid_reference("nginx:alpine"));
        assert!(valid_reference("ghcr.io/example/app:1.2"));
        // A registry port is not a tag.
        assert!(valid_reference("registry.example:5000/app"));
        assert!(!valid_reference("Nginx"));
        assert!(!valid_reference("nginx:1;rm"));
        assert!(!valid_reference("../etc"));
        assert!(!valid_reference(""));
        // Twelve hex characters are also a valid repository name — docker would
        // pull `a1b2c3d4e5f6:latest`. The panel does not invent a warning for a
        // name docker accepts.
        assert!(valid_reference("a1b2c3d4e5f6"));

        // The unit name is derived and stays a plain slug.
        assert_eq!(unit_slug("nginx:alpine"), "nginx-alpine");
        assert_eq!(
            unit_slug("registry.example:5000/app:1.2"),
            "registry-example-5000-app-1-2"
        );
        assert_eq!(unit_slug("../../etc"), "etc");

        assert!(valid_slug("shop", 40));
        assert!(valid_slug("shop_1", 40));
        assert!(!valid_slug("Shop", 40));
        assert!(!valid_slug("-shop", 40));
        assert!(!valid_slug("shop-1", 3));
        assert!(!valid_slug("../../etc", 40));
    }

    #[test]
    fn a_pull_runs_in_its_own_unit() {
        let stub = Stub::new(PS)
            .with_images(IMAGES)
            .with_journal("Pulling from library/nginx\nStatus: Downloaded newer image");
        let detached = Arc::clone(&stub.detached);
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(stub));

        let report = docker.pull("nginx:1.27").unwrap();

        let runs = detached.lock().unwrap();
        assert_eq!(runs.len(), 1, "{runs:?}");
        assert_eq!(runs[0].0, "kodimans-docker-pull-nginx-1-27");
        assert_eq!(
            runs[0].1,
            vec!["pull".to_string(), "nginx:1.27".to_string()]
        );
        drop(runs);

        // The card names the reference and shows the journal, because
        // `systemd-run` answered before the unit did anything.
        let pull = report.pull.expect("a pull card");
        assert_eq!(pull.label, "nginx:1.27");
        assert_eq!(pull.active_state, "activating");
        assert!(pull.running());
        assert_eq!(pull.log.len(), 2);
        assert_eq!(report.images.len(), 3);

        // A reference docker would reject never becomes an argument.
        let err = docker.pull("1;rm -rf /").unwrap_err();
        assert!(err.to_string().contains("Image-Referenz"), "{err}");
        assert_eq!(detached.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_second_pull_of_the_same_image_waits() {
        let stub = Stub::new(PS)
            .with_images(IMAGES)
            .with_unit("kodimans-docker-pull-nginx-1-27", "active");
        let detached = Arc::clone(&stub.detached);
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(stub));

        let err = docker.pull("nginx:1.27").unwrap_err();
        assert!(err.to_string().contains("bereits gezogen"), "{err}");
        assert!(detached.lock().unwrap().is_empty());
    }

    #[test]
    fn an_image_a_container_uses_is_not_removed() {
        let stub = Stub::new(PS).with_images(IMAGES);
        let docker = Docker::new(&config(&["shop-"])).with_runner(Box::new(stub));

        // `shop-web-1` runs `nginx:1.27`.
        let err = docker.remove_image("nginx:1.27").unwrap_err();
        assert!(err.to_string().contains("benutzt"), "{err}");
        assert!(err.to_string().contains("shop-web-1"), "{err}");
        assert!(err.to_string().contains("--force"), "{err}");

        // The dangling layer is used by nobody and goes by id.
        let report = docker.remove_image("cc33dd44ee55").unwrap();
        assert_eq!(report.images.len(), 3);

        // An image that is gone stays gone: the list is the only truth.
        let err = docker.remove_image("alpine:3").unwrap_err();
        assert!(err.to_string().contains("gibt es nicht"), "{err}");

        let err = docker.remove_image("kein bild").unwrap_err();
        assert!(err.to_string().contains("Image-Referenz"), "{err}");
    }

    fn stack(name: &str) -> DockerStack {
        DockerStack {
            name: name.to_string(),
            services: vec![
                crate::config::DockerStackService {
                    name: "web".into(),
                    image: "nginx".into(),
                    tag: Some("alpine".into()),
                    ports: vec!["127.0.0.1:8080:80".into()],
                    volumes: vec!["/usr/share/nginx/html".into()],
                    env: vec!["TZ=Europe/Berlin".into()],
                },
                crate::config::DockerStackService {
                    name: "db".into(),
                    image: "mariadb".into(),
                    tag: Some("11".into()),
                    ports: Vec::new(),
                    volumes: vec!["/var/lib/mysql".into()],
                    env: vec!["MARIADB_DATABASE=shop".into()],
                },
            ],
        }
    }

    fn stack_config(root: &std::path::Path) -> Config {
        let mut config = config(&["shop-"]);
        config.root = root.to_path_buf();
        config.docker_stacks = vec![stack("shop")];
        config
    }

    /// The file is generated: images, ports, environment and the **relative**
    /// host side of every volume. A value docker would reject never gets this
    /// far — `Config::validate` refuses it at `paneld` start.
    #[test]
    fn the_compose_file_is_generated_from_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let docker = Docker::new(&stack_config(dir.path()))
            .with_runner(Box::new(Stub::new(PS).with_images(IMAGES)));

        let yaml = docker.stack_yaml(&stack("shop"));
        assert!(yaml.contains("services:\n"), "{yaml}");
        assert!(yaml.contains("  web:\n"), "{yaml}");
        assert!(yaml.contains("    image: \"nginx:alpine\"\n"), "{yaml}");
        assert!(yaml.contains("    restart: unless-stopped\n"), "{yaml}");
        assert!(yaml.contains("      - \"127.0.0.1:8080:80\"\n"), "{yaml}");
        assert!(yaml.contains("      - \"TZ=Europe/Berlin\"\n"), "{yaml}");
        // The host side is relative to the file, never an absolute path.
        assert!(
            yaml.contains("      - \"./web/1:/usr/share/nginx/html\"\n"),
            "{yaml}"
        );
        assert!(!yaml.contains("/etc"), "{yaml}");
        assert!(!yaml.contains("privileged"), "{yaml}");
        // The order in `panel.toml` is the start order.
        assert!(
            yaml.contains("    depends_on:\n      - \"web\"\n"),
            "{yaml}"
        );
        assert!(yaml.contains("    image: \"mariadb:11\"\n"), "{yaml}");
    }

    /// One card per stack: file, services, container counts, last run.
    #[test]
    fn the_report_lists_the_stacks_with_their_containers() {
        let dir = tempfile::tempdir().unwrap();
        let docker = Docker::new(&stack_config(dir.path()))
            .with_runner(Box::new(Stub::new(PS).with_images(IMAGES)));

        let report = docker.report();
        assert!(report.compose_available);
        assert_eq!(
            report.compose_note.as_deref(),
            Some("Docker Compose 2.29.7")
        );
        let shop = &report.stacks[0];
        assert_eq!(shop.name, "shop");
        assert_eq!(shop.services, 2);
        // `shop-web-1` and `shop-db-1` belong to the stack, `fremd` does not.
        assert_eq!(shop.containers, 2);
        assert_eq!(shop.running, 1);
        assert!(!shop.written, "the file is written on the first action");
        assert!(shop.yaml.contains("services:"), "{}", shop.yaml);
        assert!(shop
            .file
            .ends_with(std::path::Path::new("compose/shop/docker-compose.yml")));
    }

    #[test]
    fn starting_a_stack_writes_the_file_and_runs_detached() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new(PS)
            .with_images(IMAGES)
            .with_journal("Container shop-web-1  Started");
        let detached = Arc::clone(&stub.detached);
        let docker = Docker::new(&stack_config(dir.path())).with_runner(Box::new(stub));

        docker.stack_act("shop", StackAction::Up).unwrap();

        // The file and the volume directories exist before compose runs.
        let file = dir.path().join("compose/shop/docker-compose.yml");
        assert!(file.is_file(), "{}", file.display());
        assert!(
            dir.path().join("compose/shop/web/1").is_dir(),
            "the host side of the web volume"
        );
        assert!(dir.path().join("compose/shop/db/1").is_dir());

        let runs = detached.lock().unwrap();
        assert_eq!(runs.len(), 1, "{runs:?}");
        assert_eq!(runs[0].0, "kodimans-compose-shop");
        let argv = &runs[0].1;
        assert_eq!(argv[0], "compose");
        assert_eq!(argv[1], "-f");
        assert_eq!(argv[2], file.display().to_string());
        assert_eq!(argv[3], "-p");
        assert_eq!(argv[4], "shop");
        assert_eq!(argv[5], "up");
        assert_eq!(argv[6], "-d");
    }

    /// Everything a stack action must refuse: a second run while one is going
    /// and a name that is not configured.
    #[test]
    fn stack_actions_refuse_what_cannot_work() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new(PS)
            .with_images(IMAGES)
            .with_unit("kodimans-compose-shop", "active");
        let detached = Arc::clone(&stub.detached);
        let docker = Docker::new(&stack_config(dir.path())).with_runner(Box::new(stub));

        let err = docker.stack_act("shop", StackAction::Down).unwrap_err();
        assert!(err.to_string().contains("läuft gerade"), "{err}");

        let err = docker.stack_act("gibtsnicht", StackAction::Up).unwrap_err();
        assert!(err.to_string().contains("gibt es nicht"), "{err}");
        assert!(detached.lock().unwrap().is_empty());
    }

    #[test]
    fn a_host_without_compose_offers_no_stack_buttons() {
        let dir = tempfile::tempdir().unwrap();
        let docker = Docker::new(&stack_config(dir.path())).with_runner(Box::new(Stub {
            compose_fails: true,
            ..Stub::new(PS)
        }));

        let report = docker.report();
        assert!(!report.compose_available);
        let note = report.compose_note.unwrap();
        assert!(note.contains("docker-compose-v2"), "{note}");
        // One line: docker's usage text stays in the journal, not on the card.
        assert!(note.contains("unknown flag: --short"), "{note}");
        assert!(!note.contains("Usage:"), "{note}");
        assert!(!note.contains('\n'), "{note}");

        let err = docker.stack_act("shop", StackAction::Up).unwrap_err();
        assert!(err.to_string().contains("Docker Compose fehlt"), "{err}");
    }

    /// `down` keeps the volumes and takes no `-d`; the three verbs are closed.
    #[test]
    fn stack_verbs_are_three_and_down_takes_no_detach_flag() {
        assert_eq!(StackAction::parse("up"), Some(StackAction::Up));
        assert_eq!(StackAction::parse("down"), Some(StackAction::Down));
        assert_eq!(StackAction::parse("restart"), Some(StackAction::Restart));
        assert_eq!(StackAction::parse("rm"), None);

        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new(PS).with_images(IMAGES);
        let detached = Arc::clone(&stub.detached);
        let docker = Docker::new(&stack_config(dir.path())).with_runner(Box::new(stub));

        docker.stack_act("shop", StackAction::Down).unwrap();
        let runs = detached.lock().unwrap();
        assert_eq!(runs[0].1.last().unwrap(), "down", "{runs:?}");
        assert!(!runs[0].1.iter().any(|arg| arg == "-d"), "down takes no -d");
    }

    /// An empty name is the one-click path: the daemon derives
    /// `<prefix><template>-<n>` instead of refusing the form.
    #[test]
    fn an_empty_name_is_derived_from_the_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new(PS);
        let created = Arc::clone(&stub.created);
        let docker =
            Docker::new(&template_config(dir.path(), &["shop-"])).with_runner(Box::new(stub));

        docker.create("nginx", "   ", "").unwrap();

        let specs = created.lock().unwrap();
        assert_eq!(specs[0].name, "shop-nginx-1");
        assert_eq!(specs[0].image, "nginx:alpine");
        // The volume directory follows the derived name, not the template.
        assert!(
            specs[0].volumes[0].0.ends_with("docker/shop-nginx-1/1"),
            "{:?}",
            specs[0].volumes
        );
    }

    /// A name that already exists on the host is counted past — the check runs
    /// before the directories are created, not after `docker run` failed.
    #[test]
    fn a_derived_name_skips_what_the_host_already_has() {
        const TAKEN: &str = "a1b2c3d4e5f6|shop-nginx-1|nginx:1.27|running|Up 3 hours|\n";
        let dir = tempfile::tempdir().unwrap();
        let stub = Stub::new(TAKEN);
        let created = Arc::clone(&stub.created);
        let docker =
            Docker::new(&template_config(dir.path(), &["shop-"])).with_runner(Box::new(stub));

        docker.create("nginx", "", "").unwrap();

        assert_eq!(created.lock().unwrap()[0].name, "shop-nginx-2");
    }

    /// Without an allowlist there is no prefix to derive from and nothing the
    /// panel may start afterwards — the panel refuses before `docker run`.
    #[test]
    fn an_empty_name_needs_an_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let docker =
            Docker::new(&template_config(dir.path(), &[])).with_runner(Box::new(Stub::new(PS)));
        let err = docker.create("nginx", "", "").unwrap_err();
        assert!(err.to_string().contains("docker_allowed_prefixes"), "{err}");
    }

    /// A shipped app needs no `panel.toml` entry: it is a template that lives
    /// in the binary, and `create` takes the same path for both sources.
    #[test]
    fn create_takes_a_shipped_catalog_app() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(&["shop-"]);
        config.root = dir.path().to_path_buf();
        let stub = Stub::new(PS);
        let created = Arc::clone(&stub.created);
        let docker = Docker::new(&config).with_runner(Box::new(stub));

        let report = docker.create("redis", "", "").unwrap();

        assert!(
            report.templates.is_empty(),
            "no container has a template here"
        );
        assert!(report.catalog.iter().any(|app| app.slug == "redis"));
        let specs = created.lock().unwrap();
        assert_eq!(specs[0].name, "shop-redis-1");
        assert_eq!(specs[0].image, "redis:alpine");
        assert_eq!(specs[0].ports, vec!["127.0.0.1:6379:6379"]);
        assert_eq!(specs[0].volumes[0].1, "/data");
        assert!(
            specs[0].volumes[0].0.ends_with("docker/shop-redis-1/1"),
            "{:?}",
            specs[0].volumes
        );
    }

    /// The operator's own template wins over the shipped app of the same name:
    /// two cards with one label would silently pick one of them.
    #[test]
    fn a_configured_template_hides_the_shipped_app_with_the_same_name() {
        let dir = tempfile::tempdir().unwrap();
        let docker = Docker::new(&template_config(dir.path(), &["shop-"]))
            .with_runner(Box::new(Stub::new(PS)));

        let report = docker.report();
        assert!(report
            .templates
            .iter()
            .any(|template| template.name == "nginx"));
        assert!(!report.catalog.iter().any(|app| app.slug == "nginx"));
        assert!(report.catalog.iter().any(|app| app.slug == "redis"));
    }

    /// A template nobody knows is refused with both sources named — the reader
    /// otherwise edits the wrong file.
    #[test]
    fn an_unknown_template_names_both_sources() {
        let dir = tempfile::tempdir().unwrap();
        let docker = Docker::new(&template_config(dir.path(), &["shop-"]))
            .with_runner(Box::new(Stub::new(PS)));

        let err = docker.create("gibt-es-nicht", "shop-x-1", "").unwrap_err();
        assert!(err.to_string().contains("Katalog"), "{err}");
        assert!(err.to_string().contains("docker_templates"), "{err}");
    }

    /// The label of a template is not a container name: spaces, umlauts and
    /// punctuation have to survive the trip into `docker run --name`.
    #[test]
    fn a_label_becomes_a_container_name() {
        assert_eq!(slugify("Mein nginx!"), "mein-nginx");
        assert_eq!(slugify("redis"), "redis");
        assert_eq!(slugify("  a  b  "), "a-b");
        // Nothing usable left: the derived name still needs a start.
        assert_eq!(slugify("###"), "app");
        assert!(valid_name(&slugify("Mein nginx!")));
    }
}
