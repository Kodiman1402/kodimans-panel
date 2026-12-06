//! `Request::CertificateStatus` / `CertificateList`: certificate facts for the UI.
//!
//! `<ssl>/<slug>` is mode 0700 and belongs to root, so `panel-web` can neither
//! read the chain nor list the directory. The daemon inspects `fullchain.pem`
//! with `openssl` and sends only the facts — subject, issuer, validity, SANs.
//! Key material and file contents never cross the socket.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use panel_core::Slug;
use panel_ipc::{
    CertState, CertificateListReport, CertificateReport, CtDomain, CtReport, CtState, DnsTxtRecord,
    Response, RpcError,
};
use panel_system::{certs, ct, AcmeIssuer, Layout, EXPIRY_WARNING_SECS};

use crate::DaemonState;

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
///
/// `acme` is the issuer as configured right now. It adds two facts the files
/// cannot tell: whether the pair was obtained over dns-01 (so nobody will renew
/// it in the background) and whether a dns-01 order is still waiting for its
/// TXT records.
pub fn status(layout: &Layout, acme: Option<&AcmeIssuer>, raw_slug: &str) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    Response::Certificate(report(layout, acme, &slug, now()))
}

/// Inspect every certificate below `<ssl>`, the most urgent first.
///
/// Only directories with a valid slug name and an existing chain are listed:
/// anything else is not a site certificate nginx could serve. A handful of
/// SANs per site keeps the frame far below `MAX_FRAME_LEN` even for hundreds
/// of sites, so unlike the log report there is nothing to truncate here.
///
/// `ct_enabled` is `panel.toml`'s `ct_monitor`: with it off the page shows no
/// Certificate-Transparency card at all, so the cached report is not sent.
pub fn list(layout: &Layout, acme: Option<&AcmeIssuer>, ct_enabled: bool) -> Response {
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
            reports.push(report(layout, acme, &slug, now));
        }
    }

    sort_by_urgency(&mut reports);
    Response::Certificates(CertificateListReport {
        certs: reports,
        ct: if ct_enabled {
            Some(ct_report(layout, now))
        } else {
            None
        },
    })
}

/// The last Certificate-Transparency round for the page.
///
/// A host that never ran one gets `at: None` and an empty list — the card then
/// says "not checked yet" instead of pretending a clean result, which is the
/// difference between "the mirror has nothing" and "nobody asked".
fn ct_report(layout: &Layout, now: i64) -> CtReport {
    let report = ct::read_state(&layout.root);
    CtReport {
        at: report.as_ref().map(|stored| stored.at),
        stale: report
            .as_ref()
            .map(|stored| stored.stale(now))
            .unwrap_or(false),
        stale_secs: ct::STALE_SECS,
        interval_secs: ct::INTERVAL_SECS,
        domains: report
            .as_ref()
            .map(|stored| {
                stored
                    .domains
                    .iter()
                    .map(|check| CtDomain {
                        domain: check.domain.clone(),
                        slugs: check.slugs.clone(),
                        state: ct_state(check.state),
                        entries: check.entries,
                        issuers: check.issuers.clone(),
                        newest: check.newest.clone(),
                        foreign: check.foreign.clone(),
                        detail: check.detail.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        error: report.and_then(|stored| stored.error),
    }
}

fn ct_state(state: ct::CheckState) -> CtState {
    match state {
        ct::CheckState::Ok => CtState::Ok,
        ct::CheckState::Foreign => CtState::Foreign,
        ct::CheckState::Error => CtState::Error,
    }
}

/// `true` when `dir/fullchain.pem` exists, whatever kind of entry it is.
///
/// A symlink counts so that the report can name it as unreadable instead of
/// silently hiding a broken certificate from the overview.
fn has_chain(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(CHAIN_FILE)).is_ok()
}

/// Install an uploaded chain/key pair for one site.
///
/// The verification happens in [`certs::import_pair`]: staging directory, PEM
/// check, `openssl` parse, key/certificate match, expiry. Nothing is replaced
/// until all of that passed, so a rejected upload leaves the site serving the
/// pair it had. The answer is the same report the status page renders, so the
/// caller does not need a second round trip to show the new facts.
pub fn import(
    layout: &Layout,
    acme: Option<&AcmeIssuer>,
    bin: &Path,
    raw_slug: &str,
    fullchain: &str,
    privkey: &str,
) -> Response {
    let slug = match Slug::parse(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(RpcError::from_validation(&err)),
    };

    match certs::import_pair(&layout.cert_dir(&slug), fullchain, privkey, bin, now()) {
        Ok((_paths, facts)) => {
            tracing::info!(
                slug = slug.as_str(),
                subject = ?facts.subject,
                not_after = ?facts.not_after,
                "certificate pair imported"
            );
            // An uploaded pair is not an ACME order. `acme.json` next to the
            // chain is exactly what `pending_renewals` looks for, so leaving it
            // behind would let a later renewal pass replace the purchased pair
            // with a Let's Encrypt one — weeks later, silently. The pair is
            // already installed at this point, so a failure to remove the file
            // is reported, never turned into a rejection.
            drop_acme_state(&layout.cert_dir(&slug));
            // An imported pair replaces any open dns-01 order: its records
            // belong to a certificate nobody wants any more.
            if let Some(acme) = acme {
                acme.discard_dns_order(&layout.cert_dir(&slug));
            }
            Response::Certificate(report(layout, acme, &slug, now()))
        }
        Err(err) => Response::Error(RpcError::new("certificate_import", err.to_string())),
    }
}

/// Delete `<dir>/acme.json` once a pair was imported over it.
///
/// A missing file is the normal case (a site that never had an ACME order);
/// anything else is logged as an error, because the next renewal pass would
/// otherwise overwrite the pair the operator just uploaded.
fn drop_acme_state(dir: &Path) {
    let meta = dir.join(ACME_META);
    match std::fs::remove_file(&meta) {
        Ok(()) => tracing::info!(
            path = %meta.display(),
            "dropped ACME state, an imported pair is not renewed"
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => tracing::error!(
            path = %meta.display(),
            error = %err,
            "cannot drop ACME state; the next renewal would replace the imported pair"
        ),
    }
}

/// Collect the facts of one certificate directory.
///
/// Every failure mode becomes a state, not an error: the list must not break
/// because one site's certificate is missing, and an operator needs to see
/// *that* it is missing. `now` is a parameter so tests can age a certificate
/// without waiting 90 days.
fn report(layout: &Layout, acme: Option<&AcmeIssuer>, slug: &Slug, now: i64) -> CertificateReport {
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
        // Only a dns-01 pair is left alone by the renewer; `acme.json` says so,
        // and the issuer is the only place that reads it.
        dns01: acme
            .and_then(|acme| acme.challenge_of(&dir))
            .is_some_and(|kind| kind.needs_human()),
        pending_dns: acme
            .and_then(|acme| acme.pending_dns(&dir))
            .map(|records| {
                records
                    .into_iter()
                    .map(|record| DnsTxtRecord {
                        name: record.name,
                        value: record.value,
                    })
                    .collect()
            })
            .unwrap_or_default(),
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

/// How often the loop asks whether a CT round is due. Cheap: one small file.
const CT_TICK: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Let the host settle after a restart before the first round reads every
/// chain and talks to a third party.
const CT_FIRST_DELAY: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// Start the Certificate-Transparency monitor.
///
/// A fixed `sleep` of a day would push the next round further out with every
/// restart; this loop compares the clock with the stored report (like the
/// restore probe), so the schedule survives restarts and a host that was off
/// simply checks after boot. With `ct_monitor = false` nothing is started at
/// all — no thread, no query.
pub fn spawn(state: std::sync::Arc<DaemonState>) {
    if !state.config.ct_monitor {
        tracing::debug!("ct monitor is switched off in panel.toml");
        return;
    }

    tokio::spawn(async move {
        tokio::time::sleep(CT_FIRST_DELAY).await;
        loop {
            if ct::due(&state.layout.root, now()) {
                let inner = std::sync::Arc::clone(&state);
                match tokio::task::spawn_blocking(move || ct_pass(&inner)).await {
                    Ok(report) if report.error.is_none() => tracing::info!(
                        domains = report.domains.len(),
                        foreign = report.foreign(),
                        "ct round finished"
                    ),
                    Ok(report) => tracing::warn!(
                        error = ?report.error,
                        "ct round could not reach the mirror"
                    ),
                    Err(err) => tracing::error!(error = %err, "ct task failed"),
                }
            }
            tokio::time::sleep(CT_TICK).await;
        }
    });
}

/// One round against the real mirror, with the notifications it implies.
fn ct_pass(state: &DaemonState) -> ct::Report {
    let api = match ct::CrtshApi::new() {
        Ok(api) => api,
        Err(err) => {
            tracing::warn!(error = %err, "cannot build the crt.sh client");
            return ct::Report {
                at: now(),
                domains: Vec::new(),
                error: Some(err.to_string()),
            };
        }
    };

    let report = ct_round(&state.layout, &api, now());

    for check in &report.domains {
        let topic = format!("ct:{}", check.domain);
        if check.state != ct::CheckState::Foreign {
            // The condition is gone (or never existed): the next confirmation
            // is worth a "done" message, and a query error is not a reason to
            // keep an old warning alive.
            crate::alerts::clear_event(state, &topic);
            continue;
        }
        crate::alerts::record_event(
            state,
            panel_system::Notice::new(
                panel_system::NotifyLevel::Warning,
                topic,
                format!(
                    "Certificate Transparency kennt für `{}` Zertifikate mit Namen, die das \
                     Panel nicht bedient: {}. Prüfen, ob die Ausstellung erwartet war.",
                    check.domain,
                    check.foreign.join(", ")
                ),
            ),
        );
    }

    report
}

/// One round: read the SANs, ask the source, store the report.
///
/// `now` is a parameter and the source is a trait, so a test can run a round
/// against a fixed answer without a network or a clock.
fn ct_round(layout: &Layout, source: &dyn ct::CtSource, now: i64) -> ct::Report {
    let targets = ct_targets(layout);
    let report = ct::round(source, &targets, now);
    if let Err(err) = ct::write_state(&layout.root, &report) {
        tracing::warn!(error = %err, "cannot store the ct report");
    }
    report
}

/// The SANs of every readable chain below `<ssl>`.
///
/// A certificate the daemon cannot read is skipped: it cannot say which names
/// it serves, and guessing from the slug would ask the mirror about a name
/// that may belong to someone else.
fn ct_targets(layout: &Layout) -> Vec<ct::Target> {
    let mut targets = Vec::new();
    let Ok(entries) = std::fs::read_dir(&layout.ssl) else {
        return targets;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let Ok(slug) = Slug::parse(&entry.file_name().to_string_lossy()) else {
            continue;
        };
        let fullchain = layout.cert_dir(&slug).join(CHAIN_FILE);
        // `inspect` follows symlinks; refuse them here for the same reason the
        // status page does.
        let regular = std::fs::symlink_metadata(&fullchain)
            .map(|meta| meta.is_file())
            .unwrap_or(false);
        if !regular {
            continue;
        }
        match certs::inspect(Path::new(OPENSSL), &fullchain) {
            Ok(facts) if !facts.names.is_empty() => targets.push(ct::Target {
                slug: slug.to_string(),
                names: facts.names,
            }),
            Ok(_) => tracing::debug!(slug = %slug, "certificate names no SAN, ct skips it"),
            Err(err) => tracing::debug!(slug = %slug, error = %err, "cannot read the chain"),
        }
    }
    targets.sort_by(|a, b| a.slug.cmp(&b.slug));
    targets
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_core::Domain;
    use panel_system::{AcmeConfig, CertIssuer, OpenSslCertIssuer, ProfileKind};

    fn layout() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);
        layout.ensure_dirs().unwrap();
        (dir, layout)
    }

    fn slug(raw: &str) -> Slug {
        Slug::parse(raw).unwrap()
    }

    fn acme() -> AcmeIssuer {
        AcmeIssuer::new(AcmeConfig::production("ops@example.com"))
    }

    /// The two dns-01 facts come from `acme.json` and `acme-pending.json`, not
    /// from the chain — the chain cannot say how it was validated.
    #[test]
    fn a_dns_01_order_is_visible_in_the_report() {
        let (_dir, layout) = layout();
        let cert_dir = layout.cert_dir(&slug("demo"));
        std::fs::create_dir_all(&cert_dir).unwrap();
        let acme = acme();

        // A site that never ordered anything makes no claim.
        let Response::Certificate(report) = status(&layout, Some(&acme), "demo") else {
            panic!("expected a certificate report");
        };
        assert!(!report.dns01);
        assert!(report.pending_dns.is_empty());

        // An http-01 pair stays automatic.
        std::fs::write(
            cert_dir.join(ACME_META),
            r#"{"domains":["example.com"],"directory":"https://acme-v02.api.letsencrypt.org/directory","challenge":"http-01"}"#,
        )
        .unwrap();

        // Now a dns-01 order with its open records on top.
        std::fs::write(
            cert_dir.join(ACME_META),
            r#"{"domains":["*.example.com"],"directory":"https://acme-v02.api.letsencrypt.org/directory","challenge":"dns-01"}"#,
        )
        .unwrap();
        std::fs::write(
            cert_dir.join("acme-pending.json"),
            r#"{"order":"https://acme.example/order/1","domains":["*.example.com"],"records":[{"name":"_acme-challenge.example.com","value":"abc-_123"}]}"#,
        )
        .unwrap();

        let Response::Certificate(report) = status(&layout, Some(&acme), "demo") else {
            panic!("expected a certificate report");
        };
        assert!(
            report.dns01,
            "a dns-01 pair is never renewed in the background"
        );
        assert_eq!(
            report.pending_dns,
            vec![DnsTxtRecord {
                name: "_acme-challenge.example.com".to_string(),
                value: "abc-_123".to_string(),
            }]
        );

        // ACME switched off: the files are still there, but the daemon has no
        // issuer to read them with, so it reports nothing it cannot prove.
        let Response::Certificate(report) = status(&layout, None, "demo") else {
            panic!("expected a certificate report");
        };
        assert!(!report.dns01);
        assert!(report.pending_dns.is_empty());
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

    /// Read a real pair out of `layout` and import it for another site.
    #[test]
    fn an_imported_pair_is_reported_as_valid() {
        let (_dir, layout) = layout();
        if !self_signed(&layout, "source") {
            return;
        }
        let source = layout.cert_dir(&slug("source"));
        let chain = std::fs::read_to_string(source.join("fullchain.pem")).unwrap();
        let key = std::fs::read_to_string(source.join("privkey.pem")).unwrap();

        let response = import(&layout, None, Path::new("openssl"), "demo", &chain, &key);
        let Response::Certificate(report) = response else {
            panic!("expected a certificate report, got {response:?}");
        };
        assert_eq!(report.slug, "demo");
        assert_eq!(report.state, CertState::Valid);
        assert_eq!(report.subject.as_deref(), Some("CN=example.com"));
        assert!(!report.managed, "an imported pair is not renewed by paneld");
        assert!(layout
            .cert_dir(&slug("demo"))
            .join("fullchain.pem")
            .is_file());
    }

    #[test]
    fn an_import_with_a_foreign_key_is_refused_and_writes_nothing() {
        let (_dir, layout) = layout();
        if !self_signed(&layout, "source") {
            return;
        }
        let source = layout.cert_dir(&slug("source"));
        let chain = std::fs::read_to_string(source.join("fullchain.pem")).unwrap();
        // A second pair whose key does not match the first chain.
        if !self_signed(&layout, "other") {
            return;
        }
        let other_key =
            std::fs::read_to_string(layout.cert_dir(&slug("other")).join("privkey.pem")).unwrap();

        // The site was ACME-managed: the metadata must survive a refusal.
        let dir = layout.cert_dir(&slug("demo"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ACME_META), "{}").unwrap();

        let response = import(
            &layout,
            None,
            Path::new("openssl"),
            "demo",
            &chain,
            &other_key,
        );
        let Response::Error(error) = response else {
            panic!("expected an error, got {response:?}");
        };
        assert_eq!(error.code, "certificate_import");
        assert!(error.message.contains("does not belong"));
        assert!(
            !layout
                .cert_dir(&slug("demo"))
                .join("fullchain.pem")
                .exists(),
            "a refused import must not leave a pair behind"
        );
        assert!(
            dir.join(ACME_META).is_file(),
            "a refused import must not drop the ACME state"
        );
    }

    /// `acme.json` is what `pending_renewals` scans for, so an imported pair
    /// has to take it out of that loop — otherwise a later renewal pass would
    /// replace the purchased chain with a Let's Encrypt one.
    #[test]
    fn an_import_drops_the_acme_state_of_the_site() {
        let (_dir, layout) = layout();
        if !self_signed(&layout, "source") {
            return;
        }
        let source = layout.cert_dir(&slug("source"));
        let chain = std::fs::read_to_string(source.join("fullchain.pem")).unwrap();
        let key = std::fs::read_to_string(source.join("privkey.pem")).unwrap();

        let dir = layout.cert_dir(&slug("demo"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ACME_META), "{\"domains\":[\"example.com\"]}").unwrap();

        let Response::Certificate(report) =
            import(&layout, None, Path::new("openssl"), "demo", &chain, &key)
        else {
            panic!("expected a certificate report");
        };
        assert!(!report.managed, "an imported pair is not renewed by paneld");
        assert!(
            !dir.join(ACME_META).exists(),
            "acme.json must be gone after an import"
        );
    }

    #[test]
    fn an_import_with_an_invalid_slug_is_rejected_before_any_path_is_built() {
        let (_dir, layout) = layout();
        let response = import(
            &layout,
            None,
            Path::new("openssl"),
            "../etc",
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----",
        );
        let Response::Error(error) = response else {
            panic!("expected a validation error, got {response:?}");
        };
        assert_ne!(error.code, "certificate_import");
    }

    #[test]
    fn a_site_without_a_certificate_is_missing_not_an_error() {
        let (_dir, layout) = layout();

        let Response::Certificate(report) = status(&layout, None, "demo") else {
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

        let Response::Certificate(report) = status(&layout, None, "demo") else {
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

        let Response::Certificate(report) = status(&layout, None, "demo") else {
            panic!("expected a certificate report");
        };

        assert!(report.managed);
        // The metadata alone is not a certificate.
        assert_eq!(report.state, CertState::Missing);
    }

    #[test]
    fn an_invalid_slug_is_rejected_before_building_a_path() {
        let (_dir, layout) = layout();

        let Response::Error(error) = status(&layout, None, "../etc/passwd") else {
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

        let Response::Certificate(report) = status(&layout, None, "demo") else {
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

        let Response::Certificate(report) = status(&layout, None, "demo") else {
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
        let certificate = report(&layout, None, &slug("demo"), 0);
        let not_after = certificate.not_after.expect("notAfter");
        let day = 86_400;

        // 31 days left: still healthy.
        let valid = report(&layout, None, &slug("demo"), not_after - 31 * day);
        assert_eq!(valid.state, CertState::Valid);
        assert_eq!(valid.days_left, Some(31));

        // Exactly 30 days left is the boundary the renewer keeps.
        let boundary = report(&layout, None, &slug("demo"), not_after - 30 * day);
        assert_eq!(boundary.state, CertState::Valid);
        assert_eq!(boundary.days_left, Some(30));

        // 29 days left: due, the renewer would order a new certificate.
        let expiring = report(&layout, None, &slug("demo"), not_after - 29 * day);
        assert_eq!(expiring.state, CertState::Expiring);
        assert_eq!(expiring.days_left, Some(29));

        // One second past notAfter is expired, not "0 days left".
        let expired = report(&layout, None, &slug("demo"), not_after + 1);
        assert_eq!(expired.state, CertState::Expired);
        assert_eq!(expired.days_left, Some(-1));

        let long_gone = report(&layout, None, &slug("demo"), not_after + 10 * day);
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

        let Response::Certificates(list) = self::list(&layout, None, false) else {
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

        let Response::Certificates(list) = self::list(&layout, None, false) else {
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
            dns01: false,
            pending_dns: Vec::new(),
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

    /// A mirror that answers from a table — no network in a test.
    struct Fixed(Vec<ct::Entry>, std::sync::Mutex<Vec<String>>);

    impl ct::CtSource for Fixed {
        fn query(&self, domain: &str) -> panel_system::Result<Vec<ct::Entry>> {
            self.1.lock().unwrap().push(domain.to_string());
            Ok(self.0.clone())
        }
    }

    /// The round asks about the names the chains really serve, and stores the
    /// report where the page reads it.
    #[test]
    fn a_ct_round_asks_about_the_san_names_and_stores_the_report() {
        let (_dir, layout) = layout();
        if !self_signed(&layout, "source") {
            return;
        }

        let source = Fixed(
            vec![ct::Entry {
                id: 1,
                issuer: "CA".into(),
                not_before: "2026-01-01T00:00:00".into(),
                not_after: "2026-04-01T00:00:00".into(),
                names: vec!["example.com".into(), "mail.example.com".into()],
            }],
            std::sync::Mutex::new(Vec::new()),
        );

        let report = ct_round(&layout, &source, 1_800_000_000);

        assert_eq!(
            *source.1.lock().unwrap(),
            vec!["example.com".to_string()],
            "`www.` is folded into the apex, one query per name"
        );
        assert_eq!(report.domains.len(), 1);
        assert_eq!(report.domains[0].domain, "example.com");
        assert_eq!(report.domains[0].slugs, vec!["source".to_string()]);
        // The pair serves `example.com` and `www.example.com`, not `mail.…`.
        assert_eq!(
            report.domains[0].foreign,
            vec!["mail.example.com".to_string()]
        );

        // The page gets this from `<root>/ct.json`.
        let stored = ct::read_state(&layout.root).expect("stored report");
        assert_eq!(stored, report);
        assert!(!ct::due(&layout.root, 1_800_000_000 + 60));
    }

    /// `list` only sends a CT report while the monitor is switched on.
    #[test]
    fn the_overview_sends_no_ct_report_when_the_monitor_is_off() {
        let (_dir, layout) = layout();

        let Response::Certificates(off) = list(&layout, None, false) else {
            panic!("expected a certificate list");
        };
        assert!(off.ct.is_none(), "ct_monitor = false means no card");

        let Response::Certificates(on) = list(&layout, None, true) else {
            panic!("expected a certificate list");
        };
        let ct = on.ct.expect("the card is sent");
        assert_eq!(ct.at, None, "the monitor never ran on this host");
        assert!(ct.domains.is_empty());
        assert_eq!(ct.stale_secs, ct::STALE_SECS);
        assert_eq!(ct.interval_secs, ct::INTERVAL_SECS);
    }
}
