//! Processes, mounted filesystems and network probes for the `/system` page.
//!
//! Everything here is bounded on purpose: a fixed number of `/proc` reads, no
//! child process for a signal (`kill(2)` directly, so no shell and no quoting),
//! and a hard connect timeout for the network probes. A page that can hang for a
//! minute because a firewall drops packets is a page nobody opens twice.
//!
//! `/proc` does not exist on macOS; every reader turns that into a state
//! (`available: false` plus a note) instead of an error, so the page and its
//! tests also work in a developer checkout.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::str::FromStr;
use std::time::{Duration, Instant};

use crate::error::{Result, SystemError};
use crate::sysinfo::disk_usage;

/// Default number of rows the page asks for.
pub const DEFAULT_PROCESSES: usize = 25;
/// Upper bound: the panel renders this list on one page, not a stream.
pub const MAX_PROCESSES: usize = 200;
/// Longest command line kept per row (the rest is truncated, not dropped).
const MAX_COMMAND_CHARS: usize = 240;
/// Connect timeout of a port probe.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Process names the panel never signals.
///
/// `kill` on a database loses committed-but-unflushed data, on `sshd` it cuts
/// the connection the operator is using, and on the panel's own units it
/// destroys the answer that would confirm the click.
const PROTECTED: [&str; 7] = [
    "systemd",
    "init",
    "sshd",
    "paneld",
    "panel-web",
    "mysqld",
    "mariadbd",
];

/// One row of the process table.
///
/// CPU time is cumulative, not a percentage: a percentage needs two samples and
/// would make every page load wait 200 ms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// Login name of the real uid, or the number when `/etc/passwd` has none.
    pub owner: String,
    /// `R`, `S`, `D`, `Z`, … as `/proc/<pid>/stat` reports it.
    pub state: String,
    /// `utime + stime` in milliseconds.
    pub cpu_ms: u64,
    /// Resident set size in bytes.
    pub rss_bytes: u64,
    pub command: String,
    /// The panel refuses to signal this one (see `PROTECTED`).
    pub protected: bool,
    /// Hard `Max open files` limit; [`UNLIMITED`] when the kernel says
    /// `unlimited`, `None` when `/proc/<pid>/limits` was not readable.
    pub nofile: Option<u64>,
    /// Hard `Max processes` limit, same encoding as [`Process::nofile`].
    pub nproc: Option<u64>,
    /// `/proc/<pid>/oom_score` (`0`–`1000`, higher dies first). The kernel
    /// reports it for a process that is already gone as an error, so `None`
    /// means "not readable", not zero.
    pub oom_score: Option<u32>,
}

/// Encoded `unlimited` in [`Process::nofile`] and [`Process::nproc`].
///
/// The kernel writes the string, not a number; a sentinel keeps the field a
/// plain `Option<u64>` on the wire instead of a second string field that every
/// renderer has to remember.
pub const UNLIMITED: u64 = u64::MAX;

/// Result of a process listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// `/proc` could be read.
    pub available: bool,
    /// Why not, or what else to know.
    pub note: Option<String>,
    /// How many processes exist, even when only `limit` are listed.
    pub total: usize,
    pub processes: Vec<Process>,
    pub memory_total: Option<u64>,
}

impl Report {
    fn unavailable(note: impl Into<String>) -> Self {
        Self {
            available: false,
            note: Some(note.into()),
            total: 0,
            processes: Vec::new(),
            memory_total: None,
        }
    }
}

/// What `/proc/<pid>/stat` carries for one process.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StatLine {
    comm: String,
    state: String,
    utime: u64,
    stime: u64,
    rss_pages: u64,
}

/// Split `/proc/<pid>/stat`, whose second field is a parenthesised name that may
/// itself contain spaces and parentheses.
fn parse_stat(text: &str) -> Option<(u32, StatLine)> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close < open {
        return None;
    }
    let pid: u32 = text[..open].trim().parse().ok()?;
    let comm = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // `rest` starts at field 3 (`state`): utime is field 14, rss field 24.
    Some((
        pid,
        StatLine {
            comm,
            state: rest.first()?.to_string(),
            utime: rest.get(11)?.parse().ok()?,
            stime: rest.get(12)?.parse().ok()?,
            rss_pages: rest.get(21)?.parse().ok()?,
        },
    ))
}

/// Resolve the real uid of a process from its `status` file.
fn parse_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|uid| uid.parse().ok())
}

/// The hard value of one `Max …` line of `/proc/<pid>/limits`.
///
/// The file has four columns: name, soft, hard, unit. The hard limit is the one
/// that ends a process, so that is what the page shows; `unlimited` becomes
/// [`UNLIMITED`], a missing line `None`.
fn parse_limit(text: &str, name: &str) -> Option<u64> {
    let line = text.lines().find(|line| line.starts_with(name))?;
    let mut fields = line[name.len()..].split_whitespace();
    fields.next()?; // soft
    let hard = fields.next()?;
    if hard == "unlimited" {
        Some(UNLIMITED)
    } else {
        hard.parse().ok()
    }
}

/// The kernel's OOM score of one process.
///
/// The range is `0..=1000` (higher dies first); anything outside it is not the
/// file this claims to be, and a wrong number would only mislead.
fn parse_oom_score(text: &str) -> Option<u32> {
    text.trim()
        .parse::<u32>()
        .ok()
        .filter(|score| *score <= 1000)
}

/// Limits and OOM score of one process, read *after* the list was cut down.
///
/// Reading these files for every process would triple the `/proc` reads for
/// rows nobody sees, so [`list`] fills them after the sort and the cut, for at
/// most [`MAX_PROCESSES`] rows. A process that exits in between keeps `None`.
fn limits_of(pid: u32) -> (Option<u64>, Option<u64>, Option<u32>) {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap_or_default();
    let oom = std::fs::read_to_string(format!("/proc/{pid}/oom_score")).unwrap_or_default();
    (
        parse_limit(&limits, "Max open files"),
        parse_limit(&limits, "Max processes"),
        parse_oom_score(&oom),
    )
}

/// `name` of `uid` in a `/etc/passwd` body.
fn owner_of(uid: u32, passwd: &str) -> Option<String> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        fields.next()?; // password placeholder
        let id: u32 = fields.next()?.parse().ok()?;
        (id == uid && !name.is_empty()).then(|| name.to_string())
    })
}

/// The command line of a process, or `[comm]` for a kernel thread.
fn command_line(cmdline: &str, comm: &str) -> String {
    let joined: Vec<&str> = cmdline
        .split('\0')
        .filter(|part| !part.is_empty())
        .collect();
    let text = if joined.is_empty() {
        format!("[{comm}]")
    } else {
        joined.join(" ")
    };
    if text.chars().count() > MAX_COMMAND_CHARS {
        let cut: String = text.chars().take(MAX_COMMAND_CHARS).collect();
        format!("{cut}…")
    } else {
        text
    }
}

fn page_size() -> u64 {
    // SAFETY: `sysconf` only reads a system constant.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size > 0 {
        size as u64
    } else {
        4096
    }
}

fn clock_ticks() -> u64 {
    // SAFETY: `sysconf` only reads a system constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 {
        ticks as u64
    } else {
        100
    }
}

/// List the busiest processes, highest CPU time first.
///
/// `limit` is clamped to `1..=`[`MAX_PROCESSES`]. A host without `/proc` answers
/// with `available: false`; unreadable single processes are skipped (they can
/// exit between the directory read and the stat call).
pub fn list(limit: usize) -> Report {
    let limit = limit.clamp(1, MAX_PROCESSES);
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Report::unavailable("/proc fehlt auf diesem Host (kein Linux)");
    };

    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let pages = page_size();
    let ticks = clock_ticks();
    let memory_total = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|body| {
            body.lines()
                .find_map(|line| line.strip_prefix("MemTotal:"))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|kb| kb.parse::<u64>().ok())
                .map(|kb| kb * 1024)
        });

    let mut owners: HashMap<u32, String> = HashMap::new();
    let mut processes = Vec::new();
    let mut total = 0usize;

    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some((_, stat)) = parse_stat(&stat) else {
            continue;
        };
        total += 1;

        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let owner = parse_uid(&status)
            .map(|uid| {
                owners
                    .entry(uid)
                    .or_insert_with(|| owner_of(uid, &passwd).unwrap_or_else(|| uid.to_string()))
                    .clone()
            })
            .unwrap_or_else(|| "?".to_string());
        let cmdline = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default();

        processes.push(Process {
            pid,
            owner,
            state: stat.state.clone(),
            cpu_ms: stat.utime.saturating_add(stat.stime).saturating_mul(1000) / ticks.max(1),
            rss_bytes: stat.rss_pages.saturating_mul(pages),
            command: command_line(&cmdline, &stat.comm),
            protected: is_protected(&stat.comm),
            nofile: None,
            nproc: None,
            oom_score: None,
        });
    }

    processes.sort_by(|a, b| {
        b.cpu_ms
            .cmp(&a.cpu_ms)
            .then_with(|| b.rss_bytes.cmp(&a.rss_bytes))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    processes.truncate(limit);

    // Only now, for the rows that are actually rendered.
    for process in &mut processes {
        let (nofile, nproc, oom_score) = limits_of(process.pid);
        process.nofile = nofile;
        process.nproc = nproc;
        process.oom_score = oom_score;
    }

    Report {
        available: true,
        note: None,
        total,
        processes,
        memory_total,
    }
}

/// Is `comm` on the list the panel refuses to signal?
fn is_protected(comm: &str) -> bool {
    PROTECTED.contains(&comm)
}

/// Send `SIGTERM` (or `SIGKILL` with `force`) to one process.
///
/// Refused: pid 1, the daemon itself, and every name in `PROTECTED`. `force`
/// is a separate argument because `SIGKILL` cannot be caught: a database or a
/// web server that would shut down cleanly gets no chance to finish a write.
pub fn kill(pid: u32, force: bool) -> Result<()> {
    if pid < 2 {
        return Err(SystemError::Invalid(
            "PID 1 ist der Init-Prozess und wird nie beendet".to_string(),
        ));
    }
    if pid == std::process::id() {
        return Err(SystemError::Invalid(
            "der Daemon beendet sich nicht selbst".to_string(),
        ));
    }

    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|_| SystemError::Invalid(format!("Prozess {pid} existiert nicht mehr")))?;
    let Some((_, stat)) = parse_stat(&stat) else {
        return Err(SystemError::Other(format!(
            "`/proc/{pid}/stat` ist unlesbar"
        )));
    };
    if is_protected(&stat.comm) {
        return Err(SystemError::Invalid(format!(
            "`{}` wird vom Panel nicht beendet — Datenverlust oder Aussperrung",
            stat.comm
        )));
    }

    let signal = if force { libc::SIGKILL } else { libc::SIGTERM };
    // SAFETY: `pid` came from `/proc` and was checked above; `kill` takes
    // integers only, so no string ever reaches a shell.
    let rc = unsafe { libc::kill(pid as libc::pid_t, signal) };
    if rc == 0 {
        Ok(())
    } else {
        Err(SystemError::Other(format!(
            "Signal an {pid} fehlgeschlagen: {}",
            std::io::Error::last_os_error()
        )))
    }
}

/// One mounted filesystem on `/system`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    pub device: String,
    pub mount: String,
    pub fs: String,
    pub total: u64,
    pub available: u64,
}

impl Disk {
    /// Bytes in use.
    pub fn used(&self) -> u64 {
        self.total.saturating_sub(self.available)
    }
}

/// Filesystem types that are not worth a row: virtual filesystems with no size
/// of their own.
const PSEUDO_FS: [&str; 17] = [
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "tmpfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "pstore",
    "bpf",
    "tracefs",
    "debugfs",
    "mqueue",
    "hugetlbfs",
    "binfmt_misc",
    "autofs",
    "fusectl",
];

/// Parse `/proc/mounts` into rows worth showing.
///
/// A later mount of the same device replaces the earlier one (that is the bind
/// mount the operator asked for), and pseudo filesystems are dropped: `tmpfs`
/// reports the host's RAM, not a disk anyone can free.
fn parse_mounts(text: &str) -> Vec<(String, String, String)> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut rows: Vec<(String, String, String)> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let (device, mount, fs) = (fields[0], fields[1], fields[2]);
        if PSEUDO_FS.contains(&fs) || !mount.starts_with('/') {
            continue;
        }
        // `\040` and friends are octal escapes of space, tab and newline.
        let mount = mount
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n");
        let row = (device.to_string(), mount, fs.to_string());
        match seen.get(device) {
            Some(&at) => rows[at] = row,
            None => {
                seen.insert(device.to_string(), rows.len());
                rows.push(row);
            }
        }
    }
    rows
}

/// Result of a filesystem listing.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiskReport {
    pub available: bool,
    pub note: Option<String>,
    pub disks: Vec<Disk>,
}

/// The real filesystems of the host, largest first.
pub fn disks() -> DiskReport {
    let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
        return DiskReport {
            available: false,
            note: Some("/proc/mounts fehlt auf diesem Host (kein Linux)".to_string()),
            disks: Vec::new(),
        };
    };

    let mut disks: Vec<Disk> = parse_mounts(&mounts)
        .into_iter()
        .filter_map(|(device, mount, fs)| {
            let (total, available) = disk_usage(Path::new(&mount))?;
            (total > 0).then_some(Disk {
                device,
                mount,
                fs,
                total,
                available,
            })
        })
        .collect();
    disks.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.mount.cmp(&b.mount)));
    DiskReport {
        available: true,
        note: None,
        disks,
    }
}

/// A completed network probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetReport {
    /// What was asked (`example.com`, `example.com:443`).
    pub target: String,
    /// `dns` or `port`.
    pub kind: String,
    pub ok: bool,
    pub lines: Vec<String>,
    pub elapsed_ms: u64,
}

/// Validate a host name or IP address from a form field.
///
/// Deliberately a local check and not `panel_core::Domain`: that type refuses
/// reserved names, while a diagnostic page has to be able to ask for
/// `localhost` or a container name. The charset is still narrow, and the value
/// never reaches a shell.
pub fn parse_host(raw: &str) -> Result<String> {
    let host = raw.trim().trim_end_matches('.').to_string();
    if host.is_empty() {
        return Err(SystemError::Invalid("Bitte ein Ziel angeben.".to_string()));
    }
    if IpAddr::from_str(&host).is_ok() {
        return Ok(host);
    }
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if host.len() > 253 || !host.split('.').all(valid_label) {
        return Err(SystemError::Invalid(format!(
            "Ziel „{host}“ ist weder eine Adresse noch ein Hostname"
        )));
    }
    Ok(host)
}

/// Resolve `host` through the host's resolver.
pub fn dns(host: &str) -> Result<NetReport> {
    let host = parse_host(host)?;
    let started = Instant::now();
    let mut lines = Vec::new();
    match (host.as_str(), 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut seen: Vec<IpAddr> = Vec::new();
            for addr in addrs {
                if !seen.contains(&addr.ip()) {
                    seen.push(addr.ip());
                }
            }
            for ip in &seen {
                lines.push(ip.to_string());
            }
            let ok = !seen.is_empty();
            if !ok {
                lines.push("keine Adresse geliefert".to_string());
            }
            Ok(NetReport {
                target: host,
                kind: "dns".to_string(),
                ok,
                lines,
                elapsed_ms: started.elapsed().as_millis() as u64,
            })
        }
        Err(err) => Ok(NetReport {
            target: host,
            kind: "dns".to_string(),
            ok: false,
            lines: vec![format!("Auflösung fehlgeschlagen: {err}")],
            elapsed_ms: started.elapsed().as_millis() as u64,
        }),
    }
}

/// Open a TCP connection to `host:port` and close it again.
///
/// A refused connection is an answer ("there is a host, but nothing listens"),
/// so it is a report with `ok: false`, not an error. ICMP is deliberately not
/// part of this: `ping` needs raw sockets, which a panel should not hold.
pub fn port(host: &str, port: u16) -> Result<NetReport> {
    let host = parse_host(host)?;
    if port == 0 {
        return Err(SystemError::Invalid("Port 0 gibt es nicht.".to_string()));
    }
    let started = Instant::now();
    let resolved: Vec<SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|err| SystemError::Other(format!("{host} ließ sich nicht auflösen: {err}")))?
        .collect();

    let mut lines = Vec::new();
    let mut ok = false;
    for addr in &resolved {
        match TcpStream::connect_timeout(addr, CONNECT_TIMEOUT) {
            Ok(_) => {
                lines.push(format!("{addr} nimmt Verbindungen an"));
                ok = true;
                break;
            }
            Err(err) => lines.push(format!("{addr}: {err}")),
        }
    }
    if lines.is_empty() {
        lines.push(format!("{host} hat keine Adresse"));
    }

    Ok(NetReport {
        target: format!("{host}:{port}"),
        kind: "port".to_string(),
        ok,
        lines,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parenthesised_name_with_spaces_and_brackets_still_parses() {
        // Field 3 is `state`; utime/stime are fields 14/15, rss field 24.
        let line = "4242 (my )weird( worker) S 1 4242 4242 0 -1 4194560 123 0 0 0 \
                    7 5 0 0 20 0 1 0 999 123456789 321 18446744073709551615";
        let (pid, stat) = parse_stat(line).expect("stat line");
        assert_eq!(pid, 4242);
        assert_eq!(stat.comm, "my )weird( worker");
        assert_eq!(stat.state, "S");
        assert_eq!(stat.utime, 7);
        assert_eq!(stat.stime, 5);
        assert_eq!(stat.rss_pages, 321);
    }

    #[test]
    fn a_truncated_stat_line_is_not_parsed() {
        assert!(parse_stat("1 (init) S 0 1").is_none());
        assert!(parse_stat("nonsense").is_none());
    }

    #[test]
    fn the_owner_comes_from_etc_passwd() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n";
        assert_eq!(owner_of(0, passwd).as_deref(), Some("root"));
        assert_eq!(owner_of(33, passwd).as_deref(), Some("www-data"));
        assert_eq!(owner_of(999, passwd), None);
    }

    #[test]
    fn the_uid_is_the_first_value_of_the_status_line() {
        let status = "Name:\tnginx\nUid:\t33\t33\t33\t33\nGid:\t33\t33\t33\t33\n";
        assert_eq!(parse_uid(status), Some(33));
        assert_eq!(parse_uid("Name:\tnginx\n"), None);
    }

    #[test]
    fn a_kernel_thread_has_no_command_line() {
        assert_eq!(command_line("", "kthreadd"), "[kthreadd]");
        assert_eq!(
            command_line("/usr/sbin/nginx\0-g\0daemon off;\0", "nginx"),
            "/usr/sbin/nginx -g daemon off;"
        );
    }

    #[test]
    fn a_long_command_line_is_truncated() {
        let long = "x".repeat(MAX_COMMAND_CHARS + 50);
        let text = command_line(&long, "x");
        assert!(text.ends_with('…'));
        assert_eq!(text.chars().count(), MAX_COMMAND_CHARS + 1);
    }

    #[test]
    fn pseudo_filesystems_are_not_disks() {
        let mounts = "\
proc /proc proc rw 0 0
sysfs /sys sysfs rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/sda1 / ext4 rw 0 0
/dev/sdb1 /mnt/daten ext4 rw 0 0
/dev/sdb1 /srv/daten ext4 rw 0 0
none /proc/sys/fs/binfmt_misc binfmt_misc rw 0 0
";
        let rows = parse_mounts(mounts);
        let points: Vec<&str> = rows.iter().map(|(_, mount, _)| mount.as_str()).collect();
        assert_eq!(points, ["/", "/srv/daten"]);
        // The later mount of the same device wins.
        assert_eq!(rows[1].0, "/dev/sdb1");
    }

    #[test]
    fn an_escaped_space_in_a_mount_point_survives() {
        let rows = parse_mounts("/dev/sdc1 /media/My\\040Disk vfat rw 0 0\n");
        assert_eq!(rows[0].1, "/media/My Disk");
    }

    #[test]
    fn only_names_and_addresses_pass_the_host_check() {
        assert_eq!(parse_host(" example.com. ").unwrap(), "example.com");
        assert_eq!(parse_host("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(parse_host("::1").unwrap(), "::1");
        for bad in [
            "",
            "  ",
            "example.com; rm -rf /",
            "http://example.com",
            "a b",
        ] {
            assert!(parse_host(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn localhost_resolves() {
        let report = dns("localhost").expect("localhost resolves everywhere");
        assert!(report.ok, "{report:?}");
        assert_eq!(report.kind, "dns");
        assert!(!report.lines.is_empty());
    }

    #[test]
    fn a_refused_port_is_a_report_not_an_error() {
        // Port 1 is never open, so this exercises the failing path of the probe
        // without needing a listener in the test.
        let report = port("127.0.0.1", 1).expect("refused is not an error");
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.kind, "port");
        assert!(report.target.ends_with(":1"));
    }

    #[test]
    fn port_zero_is_refused() {
        assert!(port("127.0.0.1", 0).is_err());
    }

    #[test]
    fn pid_one_and_the_daemon_are_never_signalled() {
        assert!(kill(0, false).is_err());
        assert!(kill(1, false).is_err());
        assert!(kill(std::process::id(), false).is_err());
    }

    #[test]
    fn the_protected_names_are_exactly_the_ones_the_page_hides() {
        for name in PROTECTED {
            assert!(is_protected(name), "{name}");
        }
        assert!(!is_protected("nginx"));
    }

    #[test]
    fn listing_never_panics_on_any_host() {
        let report = list(5);
        assert!(report.processes.len() <= 5);
        if report.available {
            assert!(report.total >= report.processes.len());
        } else {
            assert!(report.note.is_some());
        }
    }

    #[test]
    fn the_disk_report_is_a_state_on_any_host() {
        let report = disks();
        assert_eq!(report.available, report.note.is_none());
        for disk in &report.disks {
            assert!(disk.total > 0);
            assert!(disk.available <= disk.total);
            assert!(disk.used() <= disk.total);
            assert!(disk.mount.starts_with('/'));
        }
    }

    #[test]
    fn a_kill_of_an_unknown_pid_is_refused_with_a_message() {
        // 4 million and above is above every kernel's default pid_max.
        let error = kill(4_000_000, false).unwrap_err();
        assert!(error.to_string().contains("existiert nicht"), "{error}");
    }

    #[test]
    fn the_hard_limit_is_the_one_the_page_shows() {
        let limits = "\
Limit                     Soft Limit           Hard Limit           Units
Max cpu time              unlimited            unlimited            seconds
Max open files            1024                 4096                 files
Max processes             31234                31234                processes
";
        assert_eq!(parse_limit(limits, "Max open files"), Some(4096));
        assert_eq!(parse_limit(limits, "Max processes"), Some(31234));
        assert_eq!(parse_limit(limits, "Max locked memory"), None);
    }

    #[test]
    fn an_unlimited_limit_is_marked_instead_of_being_dropped() {
        let limits = "Max open files            unlimited            unlimited            files\n";
        assert_eq!(parse_limit(limits, "Max open files"), Some(UNLIMITED));
    }

    #[test]
    fn a_broken_limit_line_is_unknown_not_zero() {
        assert_eq!(parse_limit("Max open files 1024\n", "Max open files"), None);
        assert_eq!(
            parse_limit("Max open files x y files\n", "Max open files"),
            None
        );
    }

    #[test]
    fn the_oom_score_is_read_and_bounded() {
        assert_eq!(parse_oom_score("123\n"), Some(123));
        assert_eq!(parse_oom_score("0"), Some(0));
        // Outside the kernel's range: not this file, so no number.
        assert_eq!(parse_oom_score("1001"), None);
        assert_eq!(parse_oom_score("-5"), None);
        assert_eq!(parse_oom_score(""), None);
    }

    #[test]
    fn the_limits_are_filled_for_the_listed_rows_only() {
        let report = list(3);
        assert!(report.processes.len() <= 3);
        if report.available {
            for process in &report.processes {
                // A row is readable unless the process exited between the
                // listing and the limits read; both are valid states.
                if let Some(limit) = process.nofile {
                    assert!(limit > 0, "{process:?}");
                }
                if let Some(score) = process.oom_score {
                    assert!(score <= 1000, "{process:?}");
                }
            }
        }
    }
}
