//! `Request::NetProbe`: `ping` and `traceroute` for the `/net` page.
//!
//! Both values are re-validated here: the probe kind against two names, the
//! target against the DNS grammar (no leading `-`), so a crafted client cannot
//! turn the request into `ping -f <anything>`. A timeout is a result, not an
//! error — see [`panel_system::netdiag::run`].

use panel_ipc::{NetProbeReport, Response, RpcError};
use panel_system::netdiag::{self, Host, Probe};

/// Run one probe and answer with its output.
pub fn probe(host: &dyn Host, raw_kind: &str, raw_target: &str) -> Response {
    let kind = match Probe::parse(raw_kind) {
        Ok(kind) => kind,
        Err(err) => {
            return Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
        }
    };

    match netdiag::run(host, kind, raw_target) {
        Ok(report) => {
            tracing::info!(
                probe = report.probe.as_str(),
                target = report.target.as_str(),
                timed_out = report.timed_out,
                exit = report.exit,
                "network probe"
            );
            Response::NetDiagnose(NetProbeReport {
                kind: report.probe.as_str().to_string(),
                target: report.target,
                available: report.available,
                output: report.output,
                exit: report.exit,
                timed_out: report.timed_out,
                truncated: report.truncated,
            })
        }
        Err(err) => Response::Error(RpcError::new(crate::error_code(&err), err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Output;

    /// A host without the tools: `available()` is asked before anything runs,
    /// so the happy path reaches the report without sending a packet.
    struct Offline;

    impl Host for Offline {
        fn run(
            &self,
            _probe: Probe,
            _target: &str,
        ) -> std::result::Result<Output, panel_system::exec::ExecError> {
            unreachable!("an offline host is never run")
        }

        fn available(&self, _probe: Probe) -> bool {
            false
        }
    }

    fn report_of(response: Response) -> NetProbeReport {
        match response {
            Response::NetDiagnose(report) => report,
            other => panic!("expected a probe report, got {other:?}"),
        }
    }

    #[test]
    fn a_probe_answers_the_wire_report() {
        let report = report_of(probe(&Offline, "ping", "example.com"));

        assert_eq!(report.kind, "ping");
        assert_eq!(report.target, "example.com");
        assert!(!report.available);
        assert!(!report.timed_out);
        assert!(!report.truncated);
        assert_eq!(report.exit, None);
    }

    #[test]
    fn an_unknown_probe_is_a_validation_error() {
        let Response::Error(error) = probe(&Offline, "nmap", "example.com") else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
        assert!(error.message.contains("nmap"), "{}", error.message);
    }

    #[test]
    fn a_crafted_target_never_reaches_a_process() {
        for bad in ["-f", "example.com; reboot", "exa mple.com"] {
            let Response::Error(error) = probe(&Offline, "ping", bad) else {
                panic!("expected a validation error for `{bad}`");
            };
            assert_eq!(error.code, "validation");
        }
    }

    #[test]
    fn traceroute_over_ipv6_is_refused_with_a_reason() {
        let Response::Error(error) = probe(&Offline, "traceroute", "2001:db8::1") else {
            panic!("expected a validation error");
        };
        assert!(error.message.contains("IPv6"), "{}", error.message);
    }
}
