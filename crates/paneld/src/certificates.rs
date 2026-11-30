//! `Request::CertificateStatus` / `CertificateList`: certificate facts for the UI.
//!
//! `<ssl>/<slug>` is mode 0700 and belongs to root, so `panel-web` can neither
//! read the chain nor list the directory. The daemon inspects `fullchain.pem`
//! with `openssl` and sends only the facts — subject, issuer, validity, SANs.
//! Key material and file contents never cross the socket.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use panel_core::Slug;
use panel_ipc::{CertState, CertificateListReport, CertificateReport, Response, RpcError};
use panel_system::{certs, Layout, EXPIRY_WARNING_SECS};

/// File nginx serves as the certificate chain.
const CHAIN_FILE: &str = "fullchain.pem";
/// Written next to an ACME certificate; its presence marks automatic renewal.
const ACME_META: &str = "acme.json";
/// Binary the inspection shells out to.
const OPENSSL: &str = "openssl";

/// Inspect the certificate of one site.
///
/// The slug is re-parsed even though the web layer validated it: the daemon
/// builds a path from it, and a path is exactly what must not be built from
/// unvalidated input.
pub fn status(layout: &Layout, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    Response::Certificate(report(layout, &slug, now()))
}

/// Inspect every certificate below `<ssl>`, the most urgent first.
///
/// Only directories with a valid slug name and an existing chain are listed:
/// anything else is not a site certificate nginx could serve. A handful of
/// SANs per site keeps the frame far below `MAX_FRAME_LEN` even for hundreds
/// of sites, so unlike the log report there is nothing to truncate here.
pub fn list(layout: &Layout) -> Response {
    let now = now();
    let mut reports = Vec::new();

    if let Ok(entries) = std::fs::read_dir(&layout.ssl) {
        for entry in entries.flatten() {
            // `file_type()` of a `DirEntry` does not follow symlinks, so a
            // symlinked directory is not treated as a certificate directory.
            if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            let Ok(slug) = Slug::parse(&entry.file_name().to_string_lossy()) else {
                continue;
            };
            if !has_chain(&layout.cert_dir(&slug)) {
                continue;
            }
            reports.push(report(layout, &slug, now));
        }
    }

    sort_by_urgency(&mut reports);
    Response::Certificates(CertificateListReport { certs: reports })
}

/// `true` when `dir/fullchain.pem` exists, whatever kind of entry it is.
///
/// A symlink counts so that the report can name it as unreadable instead of
/// silently hiding a broken certificate from the overview.
fn has_chain(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(CHAIN_FILE)).is_ok()
}

/// Collect the facts of one certificate directory.
///
/// Every failure mode becomes a state, not an error: the list must not break
/// because one site's certificate is missing, and an operator needs to see
/// *that* it is missing. `now` is a parameter so tests can age a certificate
/// without waiting 90 days.
fn report(layout: &Layout, slug: &Slug, now: i64) -> CertificateReport {
    let dir = layout.cert_dir(slug);
    let fullchain = dir.join(CHAIN_FILE);

    let mut report = CertificateReport {
        slug: slug.to_string(),
        dir: dir.display().to_string(),
        fullchain: fullchain.display().to_string(),
        state: CertState::Missing,
        not_before: None,
        not_after: None,
        days_left: None,
        names: Vec::new(),
        subject: None,
        issuer: None,
        self_signed: false,
        managed: dir.join(ACME_META).is_file(),
        error: None,
    };

    match std::fs::symlink_metadata(&fullchain) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return report,
        Err(err) => {
            report.state = CertState::Unreadable;
            report.error = Some(format!("{}: {err}", fullchain.display()));
            return report;
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            report.state = CertState::Unreadable;
            report.error = Some(format!(
                "{} ist ein symbolischer Link; erwartet wird eine reguläre Datei",
                fullchain.display()
            ));
            return report;
        }
        Ok(meta) if !meta.is_file() => {
            report.state = CertState::Unreadable;
            report.error = Some(format!("{} ist keine reguläre Datei", fullchain.display()));
            return report;
        }
        Ok(_) => {}
    }

    match certs::inspect(Path::new(OPENSSL), &fullchain) {
        Ok(facts) => {
            report.not_before = facts.not_before;
            report.not_after = facts.not_after;
            report.names = facts.names;
            report.subject = facts.subject;
            report.issuer = facts.issuer;
            report.self_signed = facts.self_signed;
            match facts.not_after {
                Some(not_after) => {
                    report.days_left = Some(certs::days_left(not_after, now));
                    report.state = state_for(not_after, now);
                }
                // openssl accepted the file but printed no `notAfter`: not
                // enough to call the certificate healthy.
                None => {
                    report.state = CertState::Unreadable;
                    report.error = Some("das Zertifikat hat kein notAfter".to_string());
                }
            }
        }
        Err(err) => {
            report.state = CertState::Unreadable;
            report.error = Some(err.to_string());
        }
    }

    report
}

/// Expired beats expiring beats valid; a missing `notAfter` is unreadable.
fn state_for(not_after: i64, now: i64) -> CertState {
    if not_after <= now {
        CertState::Expired
    } else if certs::days_left(not_after, now) < (EXPIRY_WARNING_SECS / 86_400) as i64 {
        CertState::Expiring
    } else {
        CertState::Valid
    }
}

/// Order the overview by urgency, then by remaining lifetime, then by slug.
fn sort_by_urgency(reports: &mut [CertificateReport]) {
    reports.sort_by(|a, b| {
        urgency(a.state)
            .cmp(&urgency(b.state))
            .then(a.days_left.cmp(&b.days_left))
            .then_with(|| a.slug.cmp(&b.slug))
    });
}

/// Rank of a state for the overview: the smaller, the more attention it needs.
fn urgency(state: CertState) -> u8 {
    match state {
        CertState::Expired => 0,
        CertState::Expiring => 1,
        CertState::Unreadable => 2,
        CertState::Missing => 3,
        CertState::Valid => 4,
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_core::Domain;
    use panel_system::{CertIssuer, OpenSslCertIssuer, ProfileKind};

    fn layout() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);
        layout.ensure_dirs().unwrap();
        (dir, layout)
    }

    fn slug(raw: &str) -> Slug {
        Slug::parse(raw).unwrap()
    }

    /// Issue a real 90-day pair below `<ssl>/<slug>`; `false` without openssl.
    fn self_signed(layout: &Layout, raw: &str) -> bool {
        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return false;
        }
        let domains = vec![
            Domain::parse("example.com").unwrap(),
            Domain::parse("www.example.com").unwrap(),
        ];
        issuer
            .issue_self_signed(&domains, &layout.cert_dir(&slug(raw)))
            .unwrap();
        true
    }

    #[test]
    fn a_site_without_a_certificate_is_missing_not_an_error() {
        let (_dir, layout) = layout();

        let Response::Certificate(report) = status(&layout, "demo") else {
            panic!("expected a certificate report");
        };

        assert_eq!(report.slug, "demo");
        assert_eq!(report.state, CertState::Missing);
        assert!(report.fullchain.ends_with("demo/fullchain.pem"));
        assert_eq!(report.days_left, None);
        assert!(report.names.is_empty());
        assert!(!report.managed);
        assert_eq!(report.error, None);
    }

    #[test]
    fn a_self_signed_pair_reports_its_facts() {
        let (_dir, layout) = layout();
        if !self_signed(&layout, "demo") {
            return;
        }

        let Response::Certificate(report) = status(&layout, "demo") else {
            panic!("expected a certificate report");
        };

        assert_eq!(report.state, CertState::Valid);
        assert_eq!(report.names, ["example.com", "www.example.com"]);
        assert_eq!(report.subject.as_deref(), Some("CN=example.com"));
        assert!(report.self_signed);
        assert!(!report.managed, "no acme.json means no automatic renewal");
        let days = report.days_left.expect("days_left");
        assert!((88..=90).contains(&days), "got {days} days");
        assert_eq!(report.error, None);
    }

    /// `acme.json` is written by the ACME flow; its presence is what tells the
    /// operator that `paneld` will renew the certificate on its own.
    #[test]
    fn acme_metadata_marks_the_certificate_as_managed() {
        let (_dir, layout) = layout();
        let dir = layout.cert_dir(&slug("demo"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ACME_META), "{}").unwrap();

        let Response::Certificate(report) = status(&layout, "demo") else {
            panic!("expected a certificate report");
        };

        assert!(report.managed);
        // The metadata alone is not a certificate.
        assert_eq!(report.state, CertState::Missing);
    }

    #[test]
    fn an_invalid_slug_is_rejected_before_building_a_path() {
        let (_dir, layout) = layout();

        let Response::Error(error) = status(&layout, "../etc/passwd") else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation", "{error:?}");
    }

    /// openssl follows symlinks; the daemon must not, so a chain that points
    /// elsewhere is refused instead of inspected.
    #[test]
    fn a_symlinked_chain_is_refused() {
        let (dir, layout) = layout();
        if !self_signed(&layout, "source") {
            return;
        }

        let target = layout.cert_dir(&slug("source")).join(CHAIN_FILE);
        let link_dir = layout.cert_dir(&slug("demo"));
        std::fs::create_dir_all(&link_dir).unwrap();
        std::os::unix::fs::symlink(&target, link_dir.join(CHAIN_FILE)).unwrap();
        // A second link that escapes the layout entirely.
        let outside = dir.path().join("outside.pem");
        std::fs::write(&outside, "irrelevant").unwrap();
        std::os::unix::fs::symlink(&outside, link_dir.join("privkey.pem")).unwrap();

        let Response::Certificate(report) = status(&layout, "demo") else {
            panic!("expected a certificate report");
        };

        assert_eq!(report.state, CertState::Unreadable);
        let error = report.error.expect("error message");
        assert!(error.contains("symbolischer Link"), "got: {error}");
        // Facts stay empty: nothing was parsed.
        assert_eq!(report.days_left, None);
        assert!(report.names.is_empty());
    }

    #[test]
    fn a_broken_chain_is_unreadable_and_says_why() {
        let (_dir, layout) = layout();
        let dir = layout.cert_dir(&slug("demo"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(CHAIN_FILE), "not a certificate").unwrap();

        let Response::Certificate(report) = status(&layout, "demo") else {
            panic!("expected a certificate report");
        };

        assert_eq!(report.state, CertState::Unreadable);
        let error = report.error.expect("error message");
        assert!(!error.contains("symbolischer Link"), "got: {error}");
        assert_eq!(report.days_left, None);
    }

    /// The 30-day threshold is the renewal window; both sides of it are tested
    /// by moving `now` instead of waiting for a certificate to age.
    #[test]
    fn the_threshold_separates_valid_from_expiring() {
        let (_dir, layout) = layout();
        if !self_signed(&layout, "demo") {
            return;
        }
        let certificate = report(&layout, &slug("demo"), 0);
        let not_after = certificate.not_after.expect("notAfter");
        let day = 86_400;

        // 31 days left: still healthy.
        let valid = report(&layout, &slug("demo"), not_after - 31 * day);
        assert_eq!(valid.state, CertState::Valid);
        assert_eq!(valid.days_left, Some(31));

        // Exactly 30 days left is the boundary the renewer keeps.
        let boundary = report(&layout, &slug("demo"), not_after - 30 * day);
        assert_eq!(boundary.state, CertState::Valid);
        assert_eq!(boundary.days_left, Some(30));

        // 29 days left: due, the renewer would order a new certificate.
        let expiring = report(&layout, &slug("demo"), not_after - 29 * day);
        assert_eq!(expiring.state, CertState::Expiring);
        assert_eq!(expiring.days_left, Some(29));

        // One second past notAfter is expired, not "0 days left".
        let expired = report(&layout, &slug("demo"), not_after + 1);
        assert_eq!(expired.state, CertState::Expired);
        assert_eq!(expired.days_left, Some(-1));

        let long_gone = report(&layout, &slug("demo"), not_after + 10 * day);
        assert_eq!(long_gone.state, CertState::Expired);
        assert_eq!(long_gone.days_left, Some(-10));
    }

    #[test]
    fn list_reports_only_site_directories_with_a_chain() {
        let (_dir, layout) = layout();
        if !self_signed(&layout, "demo") {
            return;
        }

        // A directory without a chain, a name that is not a slug, and a plain
        // file in the certificate root: none of them is a site certificate.
        std::fs::create_dir_all(layout.ssl.join("empty")).unwrap();
        let bad = layout.ssl.join("Bad Slug");
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(bad.join(CHAIN_FILE), "irrelevant").unwrap();
        std::fs::write(layout.ssl.join("acme-account.json"), "{}").unwrap();

        let Response::Certificates(list) = self::list(&layout) else {
            panic!("expected a certificate list");
        };

        assert_eq!(list.certs.len(), 1, "got: {:?}", list.certs);
        assert_eq!(list.certs[0].slug, "demo");
        assert_eq!(list.certs[0].state, CertState::Valid);
    }

    #[test]
    fn a_missing_certificate_root_is_an_empty_list() {
        let (_dir, layout) = layout();
        std::fs::remove_dir_all(&layout.ssl).unwrap();

        let Response::Certificates(list) = self::list(&layout) else {
            panic!("expected a certificate list");
        };
        assert!(list.certs.is_empty());
    }

    #[test]
    fn the_overview_shows_the_most_urgent_certificate_first() {
        let make = |slug: &str, state: CertState, days_left: Option<i64>| CertificateReport {
            slug: slug.to_string(),
            dir: String::new(),
            fullchain: String::new(),
            state,
            not_before: None,
            not_after: None,
            days_left,
            names: Vec::new(),
            subject: None,
            issuer: None,
            self_signed: false,
            managed: false,
            error: None,
        };

        let mut reports = vec![
            make("zeta", CertState::Valid, Some(80)),
            make("alpha", CertState::Valid, Some(80)),
            make("due-late", CertState::Expiring, Some(3)),
            make("due-soon", CertState::Expiring, Some(1)),
            make("gone", CertState::Expired, Some(-12)),
            make("broken", CertState::Unreadable, None),
            make("absent", CertState::Missing, None),
        ];

        sort_by_urgency(&mut reports);

        let order: Vec<&str> = reports.iter().map(|report| report.slug.as_str()).collect();
        assert_eq!(
            order,
            ["gone", "due-soon", "due-late", "broken", "absent", "alpha", "zeta"]
        );
    }
}
