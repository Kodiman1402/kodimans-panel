//! `/system`: processes, filesystems and network probes.
//!
//! The daemon owns the privileged part (`kill(2)`, `/proc`); this module maps
//! the reports onto the wire format and turns a refusal into a `validation`
//! error the page can show next to the button.

use panel_ipc::{
    DiskEntry, DiskReport, NetReport, ProcessEntry, ProcessReport, Response, RpcError,
};
use panel_system::processes;

fn error(err: &panel_system::SystemError) -> RpcError {
    let code = match err {
        panel_system::SystemError::Invalid(_) => "validation",
        _ => "system",
    };
    RpcError::new(code, err.to_string())
}

fn process_report(limit: usize) -> ProcessReport {
    let report = processes::list(limit);
    ProcessReport {
        available: report.available,
        note: report.note,
        total: report.total,
        memory_total: report.memory_total,
        processes: report
            .processes
            .into_iter()
            .map(|process| ProcessEntry {
                pid: process.pid,
                owner: process.owner,
                state: process.state,
                cpu_ms: process.cpu_ms,
                rss_bytes: process.rss_bytes,
                command: process.command,
                protected: process.protected,
                nofile: process.nofile,
                nproc: process.nproc,
                oom_score: process.oom_score,
            })
            .collect(),
    }
}

/// `Request::ProcessList`
pub fn list(limit: u32) -> Response {
    Response::Processes(process_report(limit as usize))
}

/// `Request::ProcessKill`
///
/// The answer is the fresh list, so the table cannot keep showing the row the
/// operator just signalled.
pub fn kill(pid: u32, force: bool) -> Response {
    match processes::kill(pid, force) {
        Ok(()) => Response::Processes(process_report(panel_ipc::DEFAULT_PROCESSES as usize)),
        Err(err) => Response::Error(error(&err)),
    }
}

/// `Request::DiskList`
pub fn disks() -> Response {
    let report = processes::disks();
    Response::Disks(DiskReport {
        available: report.available,
        note: report.note,
        disks: report
            .disks
            .into_iter()
            .map(|disk| DiskEntry {
                device: disk.device,
                mount: disk.mount,
                fs: disk.fs,
                total: disk.total,
                available: disk.available,
            })
            .collect(),
    })
}

/// `Request::NetProbe`
///
/// A refused connection is a report, not an error: "there is a host, nothing
/// listens" is the answer the operator asked for.
pub fn net(target: &str, port: Option<u16>) -> Response {
    let result = match port {
        Some(port) => processes::port(target, port),
        None => processes::dns(target),
    };
    match result {
        Ok(report) => Response::Net(NetReport {
            target: report.target,
            kind: report.kind,
            ok: report.ok,
            lines: report.lines,
            elapsed_ms: report.elapsed_ms,
        }),
        Err(err) => Response::Error(error(&err)),
    }
}
