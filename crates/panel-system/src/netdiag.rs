//! Network diagnostics: `ping` and `traceroute` for one target.
//!
//! The panel does not open raw sockets. It runs the distribution's tools with a
//! **fixed** argument vector; the only variable part is the target, and that is
//! validated here (an address or a host name, never something that starts with
//! `-`, so a form field cannot add a flag).
//!
//! Both tools are optional: a host without `ping` is a state the page renders
//! (`available: false`), not an error. A probe that runs into its timeout is a
//! **result** — "the target does not answer" is exactly what the operator
//! wanted to know — so it comes back with `timed_out: true` instead of failing.
//!
//! The output is capped: `traceroute` through a broken path prints one `*` line
//! per hop, and the panel only shows an excerpt anyway.

use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use crate::error::{Result, SystemError};
use crate::exec::{self, ExecError};

/// Longest target the page accepts (RFC 1035 name length).
pub const MAX_TARGET_LEN: usize = 253;
/// Longest output the report keeps; everything beyond is dropped and flagged.
pub const MAX_OUTPUT_LEN: usize = 8_000;
/// `ping -c 4 -W 2` needs about eight seconds; the rest is headroom.
pub const PING_TIMEOUT: Duration = Duration::from_secs(20);
/// Twelve hops with two probes and two seconds each.
pub const TRACEROUTE_TIMEOUT: Duration = Duration::from_secs(60);

/// The two probes the page offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Ping,
    Traceroute,
}

impl Probe {
    pub fn as_str(&self) -> &'static str {
        match self {
            Probe::Ping => "ping",
            Probe::Traceroute => "traceroute",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Probe::Ping => "Ping",
            Probe::Traceroute => "Traceroute",
        }
    }

    /// The program this probe runs.
    pub fn program(&self) -> &'static str {
        match self {
            Probe::Ping => "ping",
            Probe::Traceroute => "traceroute",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ping" => Ok(Probe::Ping),
            "traceroute" | "trace" => Ok(Probe::Traceroute),
            other => Err(SystemError::Invalid(format!(
                "Unbekannte Netzprüfung `{other}` — erlaubt sind ping und traceroute."
            ))),
        }
    }
}

/// What one probe produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub probe: Probe,
    pub target: String,
    /// `false` when the tool is not installed on this host.
    pub available: bool,
    /// stdout and stderr together, capped at [`MAX_OUTPUT_LEN`].
    pub output: String,
    pub exit: Option<i32>,
    /// The tool did not finish in time and was killed with its group.
    pub timed_out: bool,
    /// The output was longer than [`MAX_OUTPUT_LEN`].
    pub truncated: bool,
}

/// The host behind the page. A trait so tests never send packets.
pub trait Host: Send + Sync {
    /// Run `probe` against `target` (already validated).
    fn run(
        &self,
        probe: Probe,
        target: &str,
    ) -> std::result::Result<std::process::Output, ExecError>;
    /// `false` when the tool cannot be executed at all.
    fn available(&self, probe: Probe) -> bool;
}

/// The real host: the distribution's `ping` and `traceroute`.
#[derive(Debug, Clone, Default)]
pub struct CommandHost;

impl CommandHost {
    pub fn new() -> Self {
        Self
    }
}

impl Host for CommandHost {
    fn run(
        &self,
        probe: Probe,
        target: &str,
    ) -> std::result::Result<std::process::Output, ExecError> {
        let mut command = Command::new(probe.program());
        command.args(args_for(probe, target));
        exec::run_with_timeout(&mut command, timeout_for(probe))
    }

    fn available(&self, probe: Probe) -> bool {
        // `-V` is answered by iputils-ping and by the traceroute packages the
        // distributions ship; a missing binary is a state, not an error.
        let mut command = Command::new(probe.program());
        command.arg("-V");
        exec::run_with_timeout(&mut command, Duration::from_secs(5))
            .map(|output| output.status.success() || !output.stdout.is_empty())
            .unwrap_or(false)
    }
}

/// The complete argument vector — nothing here comes from the form except the
/// last element, which [`target`] has already restricted to host names.
fn args_for(probe: Probe, target: &str) -> Vec<String> {
    match probe {
        // `-n`: no reverse DNS (a broken resolver must not turn a ping into a
        // timeout), `-c 4`: four probes, `-W 2`: two seconds each.
        Probe::Ping => {
            let mut args = ["-c", "4", "-W", "2", "-n"]
                .iter()
                .map(|arg| arg.to_string())
                .collect::<Vec<_>>();
            if target.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
                args.push("-6".to_string());
            }
            args.push(target.to_string());
            args
        }
        // `-n`: numeric, `-w 2`: wait per hop, `-q 2`: two probes, `-m 12`:
        // twelve hops is enough to see the own provider and the target.
        Probe::Traceroute => ["-n", "-w", "2", "-q", "2", "-m", "12", target]
            .iter()
            .map(|arg| arg.to_string())
            .collect(),
    }
}

fn timeout_for(probe: Probe) -> Duration {
    match probe {
        Probe::Ping => PING_TIMEOUT,
        Probe::Traceroute => TRACEROUTE_TIMEOUT,
    }
}

/// Validate a target: an address, or a host name the resolver may look up.
///
/// A leading `-` is refused explicitly: the target is the only free argument of
/// the command line, and `-f` would turn `ping` into a flood. The remaining
/// grammar is the DNS one, so `example.com`, `intern` and `2001:db8::1` pass and
/// `example.com; rm -rf /` does not.
pub fn target(raw: &str) -> Result<String> {
    let value = raw.trim();

    if value.is_empty() || value.len() > MAX_TARGET_LEN {
        return Err(SystemError::Invalid(
            "Bitte ein Ziel angeben (Adresse oder Hostname, höchstens 253 Zeichen).".into(),
        ));
    }
    if value.starts_with('-') {
        return Err(SystemError::Invalid(
            "Ein Ziel darf nicht mit `-` beginnen — das wäre eine Option für ping/traceroute."
                .into(),
        ));
    }
    if value.parse::<IpAddr>().is_ok() {
        return Ok(value.to_string());
    }

    for label in value.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !valid {
            return Err(SystemError::Invalid(format!(
                "`{raw}` ist keine Adresse und kein gültiger Hostname (erlaubt sind Buchstaben, \
                 Ziffern, `-` und `.` je Abschnitt)."
            )));
        }
    }

    Ok(value.to_string())
}

/// Run one probe and turn everything into a report the page can render.
pub fn run(host: &dyn Host, probe: Probe, raw_target: &str) -> Result<Report> {
    let target = target(raw_target)?;

    // `traceroute` for an IPv6 literal would need another binary; refusing is
    // honest, guessing would produce an error message nobody can act on.
    if probe == Probe::Traceroute {
        if let Ok(ip) = target.parse::<IpAddr>() {
            if ip.is_ipv6() {
                return Err(SystemError::Invalid(
                    "Traceroute über IPv6 braucht ein eigenes Werkzeug — bitte für IPv6 `ping` \
                     verwenden."
                        .into(),
                ));
            }
        }
    }

    if !host.available(probe) {
        return Ok(Report {
            probe,
            target,
            available: false,
            output: String::new(),
            exit: None,
            timed_out: false,
            truncated: false,
        });
    }

    let output = match host.run(probe, &target) {
        Ok(output) => output,
        // A probe that never returns is an answer in itself.
        Err(ExecError::Timeout) => {
            return Ok(Report {
                probe,
                target,
                available: true,
                output: String::new(),
                exit: None,
                timed_out: true,
                truncated: false,
            })
        }
        Err(ExecError::Spawn(err)) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Report {
                probe,
                target,
                available: false,
                output: String::new(),
                exit: None,
                timed_out: false,
                truncated: false,
            })
        }
        Err(ExecError::Spawn(err)) => {
            return Err(SystemError::Other(format!(
                "`{}` ließ sich nicht starten: {err}",
                probe.program()
            )))
        }
        Err(ExecError::Wait(err)) => {
            return Err(SystemError::Other(format!(
                "`{}` ließ sich nicht abwarten: {err}",
                probe.program()
            )))
        }
    };

    let exit = output.status.code();
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&stderr);
    }

    let (output, truncated) = truncate(text);

    Ok(Report {
        probe,
        target,
        available: true,
        output,
        exit,
        timed_out: false,
        truncated,
    })
}

/// Cap the text at [`MAX_OUTPUT_LEN`] characters, keeping the head.
fn truncate(text: String) -> (String, bool) {
    if text.chars().count() <= MAX_OUTPUT_LEN {
        return (text, false);
    }
    (text.chars().take(MAX_OUTPUT_LEN).collect(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Output;
    use std::sync::Mutex;

    /// Answers with canned output instead of sending packets.
    struct Fake {
        installed: bool,
        result: Mutex<Option<std::result::Result<Output, ExecError>>>,
        calls: Mutex<Vec<(Probe, String)>>,
    }

    impl Fake {
        fn answering(stdout: &str, stderr: &str, code: i32) -> Self {
            Self {
                installed: true,
                result: Mutex::new(Some(Ok(Output {
                    status: std::process::ExitStatus::from_raw(code << 8),
                    stdout: stdout.as_bytes().to_vec(),
                    stderr: stderr.as_bytes().to_vec(),
                }))),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn missing() -> Self {
            Self {
                installed: false,
                result: Mutex::new(None),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn timing_out() -> Self {
            Self {
                installed: true,
                result: Mutex::new(Some(Err(ExecError::Timeout))),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl Host for Fake {
        fn run(&self, probe: Probe, target: &str) -> std::result::Result<Output, ExecError> {
            self.calls.lock().unwrap().push((probe, target.to_string()));
            self.result
                .lock()
                .unwrap()
                .take()
                .expect("one call per test")
        }

        fn available(&self, _probe: Probe) -> bool {
            self.installed
        }
    }

    #[test]
    fn the_target_is_a_name_or_an_address_only() {
        for good in [
            "example.com",
            "intern",
            "www.example.co.uk",
            "203.0.113.7",
            "2001:db8::1",
        ] {
            assert_eq!(target(good).unwrap(), good, "`{good}` should pass");
        }

        for bad in [
            "",
            "   ",
            "-f",
            "--help",
            "example.com; rm -rf /",
            "exa mple.com",
            "example..com",
            ".example.com",
            "-example.com",
            "example-.com",
        ] {
            assert!(target(bad).is_err(), "`{bad}` should be refused");
        }

        assert!(target(&"a".repeat(MAX_TARGET_LEN + 1)).is_err());
    }

    #[test]
    fn the_argument_vector_is_fixed_except_the_target() {
        assert_eq!(
            args_for(Probe::Ping, "203.0.113.7"),
            vec!["-c", "4", "-W", "2", "-n", "203.0.113.7"]
        );
        // An IPv6 literal needs `-6`; without it ping would try IPv4.
        assert_eq!(
            args_for(Probe::Ping, "2001:db8::1"),
            vec!["-c", "4", "-W", "2", "-n", "-6", "2001:db8::1"]
        );
        assert_eq!(
            args_for(Probe::Traceroute, "example.com"),
            vec!["-n", "-w", "2", "-q", "2", "-m", "12", "example.com"]
        );
    }

    #[test]
    fn a_host_without_the_tool_says_so_instead_of_failing() {
        let host = Fake::missing();
        let report = run(&host, Probe::Ping, "example.com").unwrap();

        assert!(!report.available);
        assert_eq!(report.target, "example.com");
        assert!(report.output.is_empty());
        assert!(host.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn a_timeout_is_a_result_not_an_error() {
        let host = Fake::timing_out();
        let report = run(&host, Probe::Ping, "example.com").unwrap();

        assert!(report.available);
        assert!(report.timed_out);
        assert_eq!(report.exit, None);
        assert_eq!(host.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn stdout_and_stderr_are_both_shown_and_the_exit_code_is_kept() {
        let host = Fake::answering("64 bytes from 1.1.1.1\n", "warning: x\n", 0);
        let report = run(&host, Probe::Ping, "1.1.1.1").unwrap();

        assert_eq!(report.output, "64 bytes from 1.1.1.1\nwarning: x\n");
        assert_eq!(report.exit, Some(0));
        assert!(!report.truncated);
        assert!(!report.timed_out);
    }

    #[test]
    fn a_flood_of_output_is_capped_and_flagged() {
        let host = Fake::answering(&"* * *\n".repeat(5_000), "", 0);
        let report = run(&host, Probe::Traceroute, "example.com").unwrap();

        assert!(report.truncated);
        assert_eq!(report.output.chars().count(), MAX_OUTPUT_LEN);
    }

    #[test]
    fn traceroute_refuses_an_ipv6_literal() {
        let host = Fake::answering("", "", 0);
        let err = run(&host, Probe::Traceroute, "2001:db8::1").unwrap_err();

        assert!(err.to_string().contains("IPv6"), "{err}");
        assert!(host.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn an_invalid_target_never_reaches_the_host() {
        let host = Fake::answering("", "", 0);
        let err = run(&host, Probe::Ping, "-f").unwrap_err();

        assert!(err.to_string().contains("`-`"), "{err}");
        assert!(host.calls.lock().unwrap().is_empty());
    }
}
