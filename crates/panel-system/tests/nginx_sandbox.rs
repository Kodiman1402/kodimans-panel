//! End-to-end test against a real nginx binary in a throw-away prefix.
//!
//! The test is skipped (not failed) when no nginx is installed, so `cargo test`
//! stays green on machines without nginx while a machine with nginx gets the
//! full coverage.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use panel_core::{RewritePreset, SiteKind, SiteSpec, Slug, TlsState, Upstream};
use panel_system::{
    CertIssuer, Config, NginxInstaller, OpenSslCertIssuer, ProfileKind, ReleaseManager,
};

/// Stops nginx when the test ends, even on panic.
struct NginxGuard {
    bin: PathBuf,
    prefix: PathBuf,
    conf: PathBuf,
}

impl Drop for NginxGuard {
    fn drop(&mut self) {
        // Graceful shutdown via signal file, then a hard kill by PID as backup
        // (the prefix might already be partially removed).
        let _ = Command::new(&self.bin)
            .arg("-p")
            .arg(&self.prefix)
            .arg("-c")
            .arg(&self.conf)
            .arg("-s")
            .arg("stop")
            .output();

        if let Ok(pid) = std::fs::read_to_string(self.prefix.join("logs/nginx.pid")) {
            if let Ok(pid) = pid.trim().parse::<u32>() {
                // `output()` instead of `status()`: nginx is usually gone by now
                // and kill's "No such process" is only noise in the test output.
                let _ = Command::new("kill")
                    .arg("-QUIT")
                    .arg(pid.to_string())
                    .output();
            }
        }
    }
}

fn nginx_bin() -> Option<PathBuf> {
    [
        "/opt/homebrew/bin/nginx",
        "/usr/local/bin/nginx",
        "/usr/sbin/nginx",
        "/usr/bin/nginx",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|candidate| candidate.exists())
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn http_get(port: u16, host: &str, path: &str) -> String {
    // `wait_until` predicates run this while nginx is still binding its port, so
    // a transient ECONNREFUSED must not panic: returning it as text lets the
    // predicate stay false and the retry loop do its job.
    let mut stream = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(stream) => stream,
        Err(err) => return format!("connect failed: {err}"),
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");

    write!(
        stream,
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .expect("send request");

    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

fn wait_until<F: Fn() -> bool>(what: &str, predicate: F) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {what}");
}

struct Harness {
    // Declared first so nginx is stopped before the temp dir disappears.
    _guard: NginxGuard,
    _dir: tempfile::TempDir,
    installer: NginxInstaller,
    http_port: u16,
    root: PathBuf,
}

fn harness() -> Option<Harness> {
    let bin = nginx_bin()?;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();

    let http_port = free_port();
    let https_port = free_port();

    let mut config = Config::for_profile(ProfileKind::LocalNginx).expect("config");
    config.root = root.clone();
    config.nginx_bin = bin.clone();
    config.http_port = http_port;
    config.https_port = https_port;

    let installer = NginxInstaller::new(config);
    installer.bootstrap().expect("bootstrap");

    let guard = NginxGuard {
        bin,
        prefix: installer.layout().nginx_prefix.clone(),
        conf: installer.layout().nginx_conf(),
    };

    Some(Harness {
        _dir: dir,
        installer,
        _guard: guard,
        http_port,
        root,
    })
}

fn static_site(installer: &NginxInstaller) -> SiteSpec {
    let slug = Slug::parse("demo").unwrap();
    let releases = ReleaseManager::new(installer.layout().clone());
    let release = releases.prepare(&slug).unwrap();
    std::fs::write(
        release.join("index.html"),
        "<h1>Hallo Kodimans Server Panel</h1>",
    )
    .unwrap();
    releases.publish(&slug, &release).unwrap();

    SiteSpec::new(
        "demo",
        "demo.example.com",
        vec!["www.demo.example.com".to_string()],
        SiteKind::Static,
        RewritePreset::None,
    )
    .unwrap()
}

#[test]
fn serves_a_real_site_and_survives_a_reload() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let spec = static_site(&h.installer);
    let report = h.installer.apply(&spec).expect("apply");
    assert!(report.reloaded);
    assert!(report.config_path.is_file());
    assert!(h.installer.layout().enabled_link(&spec.slug).is_symlink());

    wait_until("nginx to answer", || {
        http_get(h.http_port, "demo.example.com", "/").contains("200")
    });

    let body = http_get(h.http_port, "demo.example.com", "/");
    assert!(body.contains("Hallo Kodimans Server Panel"), "got: {body}");

    // Alias works as well.
    let alias = http_get(h.http_port, "www.demo.example.com", "/");
    assert!(
        alias.contains("Hallo Kodimans Server Panel"),
        "got: {alias}"
    );

    // dotfiles are never served
    std::fs::write(h.root.join("www/demo/current/.env"), "SECRET=1").unwrap();
    let dotfile = http_get(h.http_port, "demo.example.com", "/.env");
    assert!(
        dotfile.contains("403") || dotfile.contains("404"),
        "got: {dotfile}"
    );

    // Re-applying is idempotent.
    let again = h.installer.apply(&spec).expect("re-apply");
    assert!(again.config_path.is_file());

    // nginx -t passes for a reverse proxy site as well.
    let proxy = SiteSpec::new(
        "app",
        "app.example.com",
        Vec::new(),
        SiteKind::ReverseProxy {
            upstream: Upstream::parse("127.0.0.1:3999").unwrap(),
        },
        RewritePreset::None,
    )
    .unwrap();
    h.installer.apply(&proxy).expect("apply proxy");

    h.installer.remove(&proxy.slug).expect("remove proxy");
    assert!(!h.installer.layout().site_config(&proxy.slug).exists());
}

#[test]
fn acme_bootstrap_answers_challenges_and_can_be_restored() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let spec = static_site(&h.installer);

    // Phase 1: no vhost at all, only the bootstrap is active.
    h.installer
        .apply_acme_bootstrap(&spec)
        .expect("apply bootstrap");

    let token_dir = h.root.join("www/demo/.well-known/acme-challenge");
    std::fs::create_dir_all(&token_dir).expect("challenge dir");
    std::fs::write(token_dir.join("test-token"), "token.key-authorization").expect("token file");

    wait_until("bootstrap to answer", || {
        http_get(
            h.http_port,
            "demo.example.com",
            "/.well-known/acme-challenge/test-token",
        )
        .contains("200")
    });
    let challenge = http_get(
        h.http_port,
        "demo.example.com",
        "/.well-known/acme-challenge/test-token",
    );
    assert!(
        challenge.contains("token.key-authorization"),
        "got: {challenge}"
    );

    // Everything but the challenge directory stays closed during bootstrap.
    let root = http_get(h.http_port, "demo.example.com", "/");
    assert!(root.contains("404"), "got: {root}");

    h.installer
        .restore(&spec.slug, None)
        .expect("restore empty");
    assert!(!h.installer.layout().site_config(&spec.slug).exists());
    assert!(!h.installer.layout().enabled_link(&spec.slug).exists());

    // Phase 2: an existing vhost is replaced by the bootstrap and restored
    // byte for byte when issuance fails.
    let report = h.installer.apply(&spec).expect("apply real vhost");
    let previous = std::fs::read_to_string(&report.config_path).expect("previous config");

    h.installer
        .apply_acme_bootstrap(&spec)
        .expect("apply bootstrap again");
    let bootstrapped = std::fs::read_to_string(&report.config_path).expect("bootstrap config");
    assert!(bootstrapped.contains("temporary order bootstrap"));
    assert!(!bootstrapped.contains("ssl_certificate"));

    h.installer
        .restore(&spec.slug, Some(&previous))
        .expect("restore previous");
    let restored = std::fs::read_to_string(&report.config_path).expect("restored config");
    assert_eq!(restored, previous);

    // nginx swaps workers asynchronously, so poll until the old (bootstrap)
    // worker is gone.
    wait_until("the restored vhost to answer", || {
        http_get(h.http_port, "demo.example.com", "/").contains("Hallo Kodimans Server Panel")
    });
}

#[test]
fn issues_and_serves_a_self_signed_tls_site() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let issuer = OpenSslCertIssuer::new();
    if !issuer.is_available() {
        eprintln!("openssl not installed, skipping TLS test");
        return;
    }

    let spec = static_site(&h.installer).with_tls(TlsState::SelfSigned);
    let cert_dir = h.installer.layout().cert_dir(&spec.slug);
    let domains: Vec<_> = spec.all_domains().cloned().collect();
    issuer
        .issue_self_signed(&domains, &cert_dir)
        .expect("issue certificate");

    h.installer.apply(&spec).expect("apply tls site");

    let config = std::fs::read_to_string(h.installer.layout().site_config(&spec.slug)).unwrap();
    assert!(config.contains("ssl_certificate"));

    // Plain HTTP is redirected to HTTPS.
    wait_until("redirect to answer", || {
        http_get(h.http_port, "demo.example.com", "/").contains("301")
    });
    let redirect = http_get(h.http_port, "demo.example.com", "/");
    assert!(
        redirect.contains("https://demo.example.com/"),
        "got: {redirect}"
    );
}
