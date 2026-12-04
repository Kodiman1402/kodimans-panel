//! Running an external command with a hard timeout.
//!
//! Two callers need this: `git` ([`crate::git`]) and wp-cli
//! ([`crate::wordpress`]). Both start binaries that write an unknown amount of
//! output and can hang, so the rules are the same and live here once:
//!
//! * Both pipes are drained in their own threads while the child runs. Reading
//!   them only after `wait` deadlocks as soon as the child fills the pipe
//!   buffer (64 KiB on Linux): the child waits for a reader that waits for the
//!   child, and the call ends in a bogus timeout with the output lost.
//! * The child gets its own process group and a timeout kills the **group**.
//!   `git` starts `git-remote-https`/`ssh`, `wp` starts `php`; a helper that
//!   outlives the direct child keeps the pipe open, so whoever joins the drain
//!   threads waits for it — and a normal exit of the direct child would hang
//!   the call long after its own timeout. Killing the group ends the helpers
//!   with the child.
//!
//! Standard input is `/dev/null` for the same reason: a child that wants to
//! ask a question must get an end-of-file, not the daemon's terminal.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// How often the child is polled while it runs.
const POLL: Duration = Duration::from_millis(50);

/// Why [`run_with_timeout`] gave up.
#[derive(Debug)]
pub enum ExecError {
    /// The binary could not be started (missing, not executable, …).
    Spawn(std::io::Error),
    /// The child did not finish in time; its process group was killed.
    Timeout,
    /// Waiting for the child failed.
    Wait(std::io::Error),
}

/// Run `command`, collecting both pipes, and kill it after `timeout`.
///
/// The child runs in its own process group; on a timeout every process of that
/// group is killed, so helpers it started cannot keep the pipes open.
pub fn run_with_timeout(command: &mut Command, timeout: Duration) -> Result<Output, ExecError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own group: the timeout has to reach grandchildren as well.
        .process_group(0);

    let mut child = command.spawn().map_err(ExecError::Spawn)?;
    let stdout = child.stdout.take().map(drain);
    let stderr = child.stderr.take().map(drain);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(err) => {
                kill_tree(&mut child);
                return Err(ExecError::Wait(err));
            }
        }

        if Instant::now() >= deadline {
            // The drain threads are not joined here: the group kill closes the
            // pipes, so they end on their own within one read.
            kill_tree(&mut child);
            return Err(ExecError::Timeout);
        }

        std::thread::sleep(POLL);
    };

    Ok(Output {
        status,
        stdout: stdout.map(join).unwrap_or_default(),
        stderr: stderr.map(join).unwrap_or_default(),
    })
}

/// Kill the child's process group and, as a fallback, the child itself.
///
/// The second part matters: if the group was never created (or the child
/// changed groups on its own), `kill(-pid)` would find nothing and `wait` would
/// block forever — the exact hang the timeout is there to prevent.
fn kill_tree(child: &mut std::process::Child) {
    let pid = child.id();
    if let Ok(pid) = libc::pid_t::try_from(pid) {
        // SAFETY: `kill` only reads its two integer arguments. `pid` belongs to
        // an unreaped child, so the number cannot have been reused by another
        // process yet; `-pid` addresses the group the child leads.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = pipe.read_to_end(&mut buffer);
        buffer
    })
}

fn join(handle: std::thread::JoinHandle<Vec<u8>>) -> Vec<u8> {
    handle.join().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn passes_output_and_status_through() {
        let output = run_with_timeout(
            &mut sh("printf hello; printf oops >&2; exit 3"),
            Duration::from_secs(10),
        )
        .expect("sh runs");

        assert_eq!(output.stdout, b"hello");
        assert_eq!(output.stderr, b"oops");
        assert_eq!(output.status.code(), Some(3));
    }

    /// 64 KiB is the pipe buffer: a child that writes more blocks until
    /// somebody reads. Draining only after `wait` would deadlock here.
    #[test]
    fn drains_more_than_the_pipe_buffer() {
        let output = run_with_timeout(
            &mut sh("head -c 1048576 /dev/zero"),
            Duration::from_secs(30),
        )
        .expect("sh runs");

        assert_eq!(output.stdout.len(), 1_048_576);
    }

    /// `sh` starts a background `sleep` that inherits the pipe and would
    /// outlive a plain `kill` of `sh`. Only the group kill reaches it; without
    /// it every timeout would leave the helper and its drain threads behind.
    #[test]
    fn the_timeout_kills_the_whole_group() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pidfile = dir.path().join("grandchild.pid");

        let mut command = Command::new("sh");
        command.args(["-c", "sleep 60 & echo $! > \"$0\"; sleep 60"]);
        command.arg(&pidfile);

        let err = run_with_timeout(&mut command, Duration::from_secs(1))
            .expect_err("the script outlives the timeout");
        assert!(matches!(err, ExecError::Timeout), "{err:?}");

        let pid: libc::pid_t = std::fs::read_to_string(&pidfile)
            .expect("the background child wrote its pid")
            .trim()
            .parse()
            .expect("the pid is a number");

        // `kill(pid, 0)` also reports a zombie that was killed but not reaped
        // yet, so the test polls for a moment instead of checking once. A
        // helper that was *not* killed keeps running for its full minute and
        // still fails, just later.
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut alive = true;
        while alive && Instant::now() < deadline {
            // SAFETY: signal 0 neither reads nor writes anything; it only asks
            // the kernel whether the process exists.
            alive = unsafe { libc::kill(pid, 0) } == 0;
            if alive {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        if alive {
            // Safety net for a failing run: do not leave a `sleep 60` behind.
            // SAFETY: same call as above, now with a signal that ends only the
            // process this test started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        assert!(!alive, "the background child {pid} survived the timeout");
    }

    #[test]
    fn a_missing_binary_is_a_spawn_error() {
        let mut command = Command::new("/nonexistent/kodimans-not-here");
        let err = run_with_timeout(&mut command, Duration::from_secs(1))
            .expect_err("the binary does not exist");

        assert!(matches!(err, ExecError::Spawn(_)), "{err:?}");
    }

    /// A child that is already gone must not be reported as a timeout, even
    /// with a very short limit — `try_wait` is asked before the clock.
    #[test]
    fn a_fast_child_is_not_a_timeout() {
        let output = run_with_timeout(&mut sh("exit 0"), Duration::from_millis(1))
            .expect("a child that is already gone is not a timeout");

        assert!(output.status.success());
    }
}
