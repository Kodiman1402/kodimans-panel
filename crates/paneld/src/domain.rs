//! `Request::DomainCheck`: the DNS preflight of a site's domains.
//!
//! Two callers, one implementation: the `/sites/<slug>/check` page asks for the
//! whole picture, and every ACME order asks only whether anything forbids it.
//! The daemon owns both because the question travels over DNS, and `panel-web`
//! is not supposed to open sockets of its own.

use panel_core::Domain;
use panel_ipc::{DomainCheckReport, DomainStatusReport, Response, RpcError};
use panel_system::domaincheck::{
    self, Context, DomainReport, Lookup, UdpLookup, LETS_ENCRYPT_IDENTITY,
};

/// Answer `Request::DomainCheck` with the resolver of this host.
///
/// A host without `/etc/resolv.conf` entries is a state the page explains
/// (`available: false`) instead of a column of red lights: the domains are not
/// broken, the check is.
pub fn check_system(raw_domains: &[String]) -> Response {
    let lookup = UdpLookup::system();
    let note = lookup
        .servers()
        .is_empty()
        .then(|| "Dieser Host nennt keinen Nameserver (/etc/resolv.conf) — es konnte nichts geprüft werden.".to_string());
    check(&lookup, raw_domains, LETS_ENCRYPT_IDENTITY, note)
}

/// The same answer for an explicit resolver (tests, and the preflight).
pub fn check(
    lookup: &dyn Lookup,
    raw_domains: &[String],
    caa_identity: &str,
    resolver_note: Option<String>,
) -> Response {
    if raw_domains.is_empty() {
        return Response::Error(RpcError::new(
            "validation",
            "Bitte mindestens eine Domain angeben.".to_string(),
        ));
    }
    if raw_domains.len() > domaincheck::MAX_DOMAINS {
        return Response::Error(RpcError::new(
            "validation",
            format!("Höchstens {} Domains je Prüfung.", domaincheck::MAX_DOMAINS),
        ));
    }

    let ctx = Context::new(caa_identity).with_host_addrs(domaincheck::route_addrs());
    let mut reports = Vec::with_capacity(raw_domains.len());
    for raw in raw_domains {
        match domaincheck::check(lookup, raw, &ctx) {
            Ok(report) => reports.push(status(&report)),
            // A name the panel refuses is a form error, not a DNS answer.
            Err(err) => {
                return Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
            }
        }
    }

    tracing::info!(
        domains = %raw_domains.join(","),
        blocked = reports.iter().filter(|report| report.light == "blocked").count(),
        "domain preflight"
    );

    Response::DomainCheck(DomainCheckReport {
        caa_identity: caa_identity.to_string(),
        available: resolver_note.is_none(),
        note: resolver_note,
        domains: reports,
    })
}

/// Turn one report into the wire format.
fn status(report: &DomainReport) -> DomainStatusReport {
    let mut mx: Vec<String> = report
        .mx
        .iter()
        .map(|mx| format!("{} {}", mx.preference, mx.exchange))
        .collect();
    mx.sort_by_key(|line| {
        line.split(' ')
            .next()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(u16::MAX)
    });

    DomainStatusReport {
        domain: report.domain.clone(),
        light: report.light.as_str().to_string(),
        reason: report.reason.clone(),
        a: report.a.iter().map(|ip| ip.to_string()).collect(),
        aaaa: report.aaaa.iter().map(|ip| ip.to_string()).collect(),
        caa: report.caa.iter().map(|caa| caa.as_line()).collect(),
        caa_zone: report.caa_zone.clone(),
        mx,
        notes: report.notes.clone(),
    }
}

/// The reason an ACME order must not start, or `None`.
///
/// Called before every order: a blocked report means the CA would refuse, and
/// two failed validations count against the rate limit of the domain. A yellow
/// report does not stop anything — see [`domaincheck::blocking`].
pub fn preflight(lookup: &dyn Lookup, domains: &[String]) -> Option<String> {
    let ctx = Context::new(LETS_ENCRYPT_IDENTITY).with_host_addrs(domaincheck::route_addrs());
    for raw in domains {
        match domaincheck::check(lookup, raw, &ctx) {
            Ok(report) => {
                if let Some(reason) = domaincheck::blocking(&report) {
                    return Some(reason);
                }
            }
            // A name the panel cannot even phrase is refused by the caller
            // anyway; here it only means "no blocking fact found".
            Err(err) => tracing::warn!(
                domain = %raw,
                error = %err,
                "cannot check a domain before the order"
            ),
        }
    }
    None
}

/// [`preflight`] with the resolver of this host.
pub fn preflight_system(domains: &[Domain]) -> Option<String> {
    let names: Vec<String> = domains
        .iter()
        .map(|domain| domain.as_str().to_string())
        .collect();
    preflight(&UdpLookup::system(), &names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::domaincheck::{Answer, Caa, Rcode, Record, RecordType};

    /// Answers from a table instead of the network. An unregistered name is
    /// `NOERROR` without records (NODATA), the way a zone without that type
    /// answers.
    struct Fake {
        answers: Vec<((String, RecordType), Answer)>,
        failures: Vec<(String, RecordType)>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                answers: Vec::new(),
                failures: Vec::new(),
            }
        }

        fn with(mut self, name: &str, kind: RecordType, answer: Answer) -> Self {
            self.answers.push(((name.to_string(), kind), answer));
            self
        }

        fn failing(mut self, name: &str, kind: RecordType) -> Self {
            self.failures.push((name.to_string(), kind));
            self
        }
    }

    impl Lookup for Fake {
        fn query(&self, name: &str, kind: RecordType) -> panel_system::Result<Answer> {
            if self
                .failures
                .iter()
                .any(|(failed, failed_kind)| failed == name && *failed_kind == kind)
            {
                return Err(panel_system::SystemError::Other("kein Resolver".into()));
            }
            Ok(self
                .answers
                .iter()
                .find(|((asked, asked_kind), _)| asked == name && *asked_kind == kind)
                .map(|(_, answer)| answer.clone())
                .unwrap_or_else(|| Answer::new(name, Rcode::NoError)))
        }
    }

    fn a(name: &str, addr: &str) -> Answer {
        let mut answer = Answer::new(name, Rcode::NoError);
        answer.records.push(Record::A(addr.parse().unwrap()));
        answer
    }

    fn caa(name: &str, tag: &str, value: &str) -> Answer {
        let mut answer = Answer::new(name, Rcode::NoError);
        answer.records.push(Record::Caa(Caa {
            flags: 0,
            tag: tag.to_string(),
            value: value.to_string(),
        }));
        answer
    }

    fn report_of(response: Response) -> DomainCheckReport {
        match response {
            Response::DomainCheck(report) => report,
            other => panic!("expected a domain check, got {other:?}"),
        }
    }

    #[test]
    fn a_green_report_lists_addresses_and_the_caa_zone() {
        let lookup = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", "203.0.113.7"),
            )
            .with(
                "example.com",
                RecordType::Caa,
                caa("example.com", "issue", "letsencrypt.org"),
            );

        let report = report_of(check(
            &lookup,
            &["example.com".to_string()],
            LETS_ENCRYPT_IDENTITY,
            None,
        ));

        assert!(report.available);
        assert_eq!(report.caa_identity, "letsencrypt.org");
        assert_eq!(report.domains.len(), 1);
        let domain = &report.domains[0];
        assert_eq!(domain.light, "ok");
        assert_eq!(domain.a, vec!["203.0.113.7"]);
        assert_eq!(domain.caa_zone.as_deref(), Some("example.com"));
        assert_eq!(domain.caa, vec!["0 issue \"letsencrypt.org\""]);
        assert_eq!(domain.reason, None);
    }

    #[test]
    fn a_missing_resolver_is_reported_as_unavailable_not_as_red() {
        let lookup = Fake::new().with(
            "example.com",
            RecordType::A,
            a("example.com", "203.0.113.7"),
        );

        let report = report_of(check(
            &lookup,
            &["example.com".to_string()],
            LETS_ENCRYPT_IDENTITY,
            Some("kein Nameserver".to_string()),
        ));

        assert!(!report.available);
        assert_eq!(report.note.as_deref(), Some("kein Nameserver"));
        // The single domain still carries its own light.
        assert_eq!(report.domains[0].light, "ok");
    }

    #[test]
    fn an_empty_or_oversized_list_is_refused_before_any_query() {
        let lookup = Fake::new();

        let Response::Error(error) = check(&lookup, &[], LETS_ENCRYPT_IDENTITY, None) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");

        let names: Vec<String> = (0..=domaincheck::MAX_DOMAINS)
            .map(|index| format!("s{index}.example.com"))
            .collect();
        let Response::Error(error) = check(&lookup, &names, LETS_ENCRYPT_IDENTITY, None) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
    }

    #[test]
    fn a_name_the_panel_refuses_is_a_form_error() {
        let lookup = Fake::new();

        let Response::Error(error) = check(
            &lookup,
            &["exa mple.com".to_string()],
            LETS_ENCRYPT_IDENTITY,
            None,
        ) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation");
    }

    #[test]
    fn the_preflight_stops_a_blocked_domain_and_lets_a_yellow_one_through() {
        let blocked = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", "203.0.113.7"),
            )
            .with(
                "example.com",
                RecordType::Caa,
                caa("example.com", "issue", "pki.goog"),
            );
        let reason = preflight(&blocked, &["example.com".to_string()])
            .expect("a forbidden CAA record must stop the order");
        assert!(reason.contains("pki.goog"), "{reason}");

        // A resolver that cannot answer proves nothing: the order may start.
        let unreachable = Fake::new()
            .failing("example.com", RecordType::A)
            .failing("example.com", RecordType::Aaaa);
        assert_eq!(preflight(&unreachable, &["example.com".to_string()]), None);

        let green = Fake::new().with(
            "example.com",
            RecordType::A,
            a("example.com", "203.0.113.7"),
        );
        assert_eq!(preflight(&green, &["example.com".to_string()]), None);
    }

    #[test]
    fn the_preflight_checks_every_name_but_reports_the_first_blocker() {
        let lookup = Fake::new()
            .with(
                "a.example.com",
                RecordType::A,
                a("a.example.com", "203.0.113.7"),
            )
            .with(
                "b.example.com",
                RecordType::A,
                a("b.example.com", "203.0.113.7"),
            )
            .with(
                "b.example.com",
                RecordType::Caa,
                caa("b.example.com", "issue", ";"),
            );

        let reason = preflight(
            &lookup,
            &["a.example.com".to_string(), "b.example.com".to_string()],
        )
        .expect("the second name is blocked");
        assert!(reason.contains("jede Ausstellung"), "{reason}");
    }
}
