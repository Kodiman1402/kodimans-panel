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

use panel_core::{
    Redirect, RewritePreset, SiteKind, SiteSpec, Slug, TlsState, Upstream, VhostOptions,
};
use panel_system::{
    CertIssuer, Config, NginxInstaller, OpenSslCertIssuer, ProfileKind, ReleaseManager,
};

/// Stops nginx when the test ends, even on panic.
struct NginxGuard {
    bin: PathBuf,
    prefix: PathBuf,
    conf: PathBuf,
}

impl NginxGuard {
    /// The master PID nginx wrote, if it is still there.
    fn pid(&self) -> Option<u32> {
        let text = std::fs::read_to_string(self.prefix.join("logs/nginx.pid")).ok()?;
        text.trim().parse().ok()
    }

    /// True when `pid` still is an nginx started for *this* sandbox.
    ///
    /// The PID alone is not enough: a stopped master is gone within
    /// milliseconds and the number can belong to a different process by the
    /// time this runs — under `cargo test --workspace` several hundred
    /// processes are started and stopped in parallel. Killing such a PID would
    /// sabotage an unrelated test (or a service on the host). Every nginx here
    /// is started with `-p <prefix>`, so the command line names the sandbox.
    fn owns(&self, pid: u32) -> bool {
        let output = match Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "command="])
            .output()
        {
            Ok(output) => output,
            Err(_) => return false,
        };
        if !output.status.success() {
            return false;
        }
        let command = String::from_utf8_lossy(&output.stdout);
        command.contains(&self.prefix.display().to_string())
    }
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

        let Some(pid) = self.pid() else {
            return;
        };
        if !self.owns(pid) {
            return;
        }
        // `output()` instead of `status()`: nginx is usually gone by now
        // and kill's "No such process" is only noise in the test output.
        let _ = Command::new("kill")
            .arg("-QUIT")
            .arg(pid.to_string())
            .output();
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
    http_get_with_referer(port, host, path, None)
}

/// Like [`http_get`], with an optional `Referer` header.
fn http_get_with_referer(port: u16, host: &str, path: &str, referer: Option<&str>) -> String {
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

    let referer = referer
        .map(|value| format!("Referer: {value}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "GET {path} HTTP/1.0\r\nHost: {host}\r\n{referer}Connection: close\r\n\r\n"
    )
    .expect("send request");

    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

#[test]
fn a_wildcard_server_name_is_served_by_nginx() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let slug = Slug::parse("wildcard").unwrap();
    let releases = ReleaseManager::new(h.installer.layout().clone());
    let release = releases.prepare(&slug).unwrap();
    std::fs::write(release.join("index.html"), "<h1>Wildcard-Shop</h1>").unwrap();
    releases.publish(&slug, &release).unwrap();

    // `*.` is a leading label and nothing else, which is what nginx accepts as
    // a `server_name` too. The parent name is listed on its own: a wildcard
    // certificate and a wildcard `server_name` both cover exactly one level.
    let spec = SiteSpec::new(
        "Wildcard",
        "*.wild.example.com",
        vec!["wild.example.com".to_string()],
        SiteKind::Static,
        RewritePreset::None,
    )
    .unwrap();
    let report = h
        .installer
        .apply(&spec)
        .expect("nginx accepts the wildcard");
    assert!(report.reloaded);
    assert!(std::fs::read_to_string(&report.config_path)
        .unwrap()
        .contains("server_name *.wild.example.com wild.example.com;"));

    // One label below the parent is the wildcard's job …
    wait_until(&h, "nginx to answer the wildcard", || {
        http_get(h.http_port, "shop.wild.example.com", "/").contains("200")
    });
    let body = http_get(h.http_port, "shop.wild.example.com", "/");
    assert!(body.contains("Wildcard-Shop"), "got: {body}");

    // … and the parent itself is served because it is listed separately.
    let parent = http_get(h.http_port, "wild.example.com", "/");
    assert!(parent.contains("Wildcard-Shop"), "got: {parent}");
}

fn wait_until<F: Fn() -> bool>(h: &Harness, what: &str, predicate: F) {
    // Ten seconds used to be tight: `cargo test --workspace` starts several
    // hundred processes at once, and nginx has to bind, fork workers and swap
    // them on reload first. Thirty seconds cost nothing when the host is idle
    // and keep a loaded host honest.
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if predicate() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // The error log is the answer to almost every such timeout (port in use,
    // permission denied, certificate missing); without it a failure under load
    // is a bare "timed out" and costs an afternoon.
    panic!(
        "timed out after 30s waiting for {what}\n--- nginx error log ---\n{}",
        h.error_log()
    );
}

/// Polls `request` until `accept` holds and returns the response that passed.
///
/// `wait_until` throws the answer away, which is enough to wait for a
/// behaviour but not to judge it. A reload is asynchronous and replaces every
/// worker: the first request that sees the *new* config (a hotlink `403`) can
/// be answered by a new worker while the next connection still lands on an old
/// one that serves the previous config — a `200` without `Cache-Control:
/// immutable`. Polling every request on its own removes that race without
/// weakening the assertion.
fn poll_response<F, A>(h: &Harness, what: &str, request: F, accept: A) -> String
where
    F: Fn() -> String,
    A: Fn(&str) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last = String::new();
    while Instant::now() < deadline {
        last = request();
        if accept(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "timed out after 30s waiting for {what}; last response:\n{last}\n--- nginx error log ---\n{}",
        h.error_log()
    );
}

struct Harness {
    // Declared first so nginx is stopped before the temp dir disappears.
    _guard: NginxGuard,
    _dir: tempfile::TempDir,
    installer: NginxInstaller,
    http_port: u16,
    /// Port of the TLS vhosts; only the tests that read the served certificate
    /// use it.
    https_port: u16,
    root: PathBuf,
}

impl Harness {
    /// The tail of this sandbox's nginx error log, for a failing assertion.
    ///
    /// `nginx.rs` writes the global log to `<logs>/error.log`, the same
    /// directory the guard's config uses for the PID.
    fn error_log(&self) -> String {
        let path = self.installer.layout().logs.join("error.log");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) => return format!("{} not readable: {err}", path.display()),
        };
        let lines: Vec<&str> = text.lines().collect();
        let skip = lines.len().saturating_sub(20);
        if skip == 0 {
            text
        } else {
            lines[skip..].join("\n")
        }
    }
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
        https_port,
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

    wait_until(&h, "nginx to answer", || {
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

    wait_until(&h, "bootstrap to answer", || {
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
    wait_until(&h, "the restored vhost to answer", || {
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
    wait_until(&h, "redirect to answer", || {
        http_get(h.http_port, "demo.example.com", "/").contains("301")
    });
    let redirect = http_get(h.http_port, "demo.example.com", "/");
    assert!(
        redirect.contains("https://demo.example.com/"),
        "got: {redirect}"
    );
}

/// An imported pair is what nginx serves — the part of the acceptance run
/// (`docs/ABNAHME-ZERTIFIKAT-IMPORT.md`) that needs no purchased chain:
/// `certs::import_pair` writes the files, `apply` renders the vhost, and
/// `openssl s_client` compares the certificate on the socket with the uploaded
/// leaf. What is left for the VM is the browser and a real CA chain.
#[test]
fn an_imported_pair_is_served_by_nginx() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let issuer = OpenSslCertIssuer::new();
    if !issuer.is_available() {
        eprintln!("openssl not installed, skipping TLS test");
        return;
    }

    let spec = static_site(&h.installer).with_tls(TlsState::Imported);
    let domains: Vec<_> = spec.all_domains().cloned().collect();

    // Stand-in for the pair an operator buys: the import path checks the PEM, the
    // key/certificate match and the expiry, not who signed the chain.
    let source = tempfile::tempdir().expect("tempdir");
    let uploaded = issuer
        .issue_self_signed(&domains, source.path())
        .expect("generate a pair to import");
    let chain = std::fs::read_to_string(&uploaded.fullchain).unwrap();
    let key = std::fs::read_to_string(&uploaded.privkey).unwrap();

    let cert_dir = h.installer.layout().cert_dir(&spec.slug);
    let (paths, facts) =
        panel_system::certs::import_pair(&cert_dir, &chain, &key, issuer.bin(), unix_now())
            .expect("import the pair");

    assert!(
        facts.names.iter().any(|name| name == "demo.example.com"),
        "the SANs come from the uploaded chain: {facts:?}"
    );
    assert!(
        facts.not_after.unwrap_or(0) > unix_now(),
        "an imported pair has to be valid now: {facts:?}"
    );

    // The modes the acceptance run checks by hand.
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&cert_dir), 0o700, "certificate directory");
    assert_eq!(mode(&paths.fullchain), 0o644, "chain");
    assert_eq!(mode(&paths.privkey), 0o600, "key");
    assert!(
        !cert_dir.join(".import").exists(),
        "the staging directory is removed on success"
    );

    h.installer.apply(&spec).expect("apply the imported pair");

    // Plain HTTP redirects, and the TLS socket presents exactly the leaf that was
    // imported — the byte comparison of the acceptance run, without the browser.
    wait_until(&h, "the redirect to answer", || {
        http_get(h.http_port, "demo.example.com", "/").contains("301")
    });

    let expected = fingerprint(&paths.fullchain);
    assert!(
        expected
            .to_ascii_lowercase()
            .contains("sha256 fingerprint="),
        "openssl printed no fingerprint: `{expected}`"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while served_fingerprint(h.https_port) != expected {
        assert!(
            Instant::now() < deadline,
            "nginx never presented the imported certificate ({expected})"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// SHA-256 fingerprint of the first certificate in `file`, as `openssl` prints it.
fn fingerprint(file: &std::path::Path) -> String {
    let output = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(file)
        .args(["-noout", "-fingerprint", "-sha256"])
        .output()
        .expect("openssl x509");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The same line for the certificate the TLS socket presents; empty while nginx
/// is still starting, which keeps the polling loop above honest.
fn served_fingerprint(port: u16) -> String {
    let script = format!(
        "echo | openssl s_client -connect 127.0.0.1:{port} -servername demo.example.com \
         2>/dev/null | openssl x509 -noout -fingerprint -sha256"
    );
    match Command::new("sh").arg("-c").arg(script).output() {
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_string(),
        Err(_) => String::new(),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

// --------------------------------------------------- redirect and hotlink --

#[test]
fn a_redirect_passes_nginx_t_and_keeps_the_acme_path() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let spec = static_site(&h.installer).with_vhost(VhostOptions {
        redirect: Some(
            Redirect::parse("https://neu.example.com$request_uri", true).expect("target"),
        ),
        ..VhostOptions::default()
    });
    // `apply` renders, runs `nginx -t` and reloads: a syntax error would fail
    // here with the test itself as the only message.
    let report = h.installer.apply(&spec).expect("apply redirect");
    assert!(report.reloaded);
    let config = std::fs::read_to_string(h.installer.layout().site_config(&spec.slug)).unwrap();
    assert!(
        config.contains("return 301 https://neu.example.com$request_uri;"),
        "{config}"
    );

    wait_until(&h, "the redirect to answer", || {
        http_get(h.http_port, "demo.example.com", "/seite?x=1").contains("301")
    });
    let answer = http_get(h.http_port, "demo.example.com", "/seite?x=1");
    assert!(answer.contains("301"), "got: {answer}");
    // `$request_uri` keeps the path and the query string.
    assert!(
        answer.contains("Location: https://neu.example.com/seite?x=1"),
        "got: {answer}"
    );

    // The challenge stays local, or the certificate could never be renewed
    // while the site redirects.
    let token_dir = h.root.join("www/demo/.well-known/acme-challenge");
    std::fs::create_dir_all(&token_dir).expect("challenge dir");
    std::fs::write(token_dir.join("redirect-token"), "token.key-authorization")
        .expect("token file");
    let challenge = http_get(
        h.http_port,
        "demo.example.com",
        "/.well-known/acme-challenge/redirect-token",
    );
    assert!(
        challenge.contains("token.key-authorization"),
        "got: {challenge}"
    );
}

#[test]
fn hotlink_protection_answers_403_for_a_foreign_referer() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    // Start from the plain site: the asset has to answer before the option is
    // switched on, otherwise a failure here would be about the file, not the
    // hotlink rule. The file is text on purpose — `http_get` decodes the
    // response as UTF-8, and a real PNG would fail to decode rather than fail
    // the rule.
    let plain = static_site(&h.installer);
    h.installer.apply(&plain).expect("apply plain site");
    std::fs::write(h.root.join("www/demo/current/app.css"), "body{margin:0}").expect("write asset");

    wait_until(&h, "the plain asset to answer", || {
        http_get(h.http_port, "demo.example.com", "/app.css").contains("200")
    });

    let spec = plain.with_vhost(VhostOptions {
        hotlink: true,
        assets_cache: true,
        ..VhostOptions::default()
    });
    h.installer.apply(&spec).expect("apply hotlink");

    // Wait for the *new* behaviour, not for a 200 that the old config already
    // answered — a reload is asynchronous and the plain site served the file.
    wait_until(&h, "hotlink protection to apply", || {
        http_get_with_referer(
            h.http_port,
            "demo.example.com",
            "/app.css",
            Some("https://fremde.example.org/klau"),
        )
        .contains("403")
    });

    // A direct hit (no referer) and the site's own page are allowed …
    let direct = poll_response(
        &h,
        "a direct hit to answer 200 with the cache header",
        || http_get(h.http_port, "demo.example.com", "/app.css"),
        |response| response.contains("200") && response.contains("immutable"),
    );
    assert!(direct.contains("200"), "got: {direct:?}");
    assert!(direct.contains("immutable"), "got: {direct:?}");
    let own = poll_response(
        &h,
        "the site's own page to be allowed",
        || {
            http_get_with_referer(
                h.http_port,
                "demo.example.com",
                "/app.css",
                Some("https://demo.example.com/galerie"),
            )
        },
        |response| response.contains("200"),
    );
    assert!(own.contains("200"), "got: {own:?}");

    // … a foreign page is not.
    let stolen = poll_response(
        &h,
        "a foreign referer to be denied",
        || {
            http_get_with_referer(
                h.http_port,
                "demo.example.com",
                "/app.css",
                Some("https://fremde.example.org/klau"),
            )
        },
        |response| response.contains("403"),
    );
    assert!(stolen.contains("403"), "got: {stolen:?}");
}

// ------------------------------------------------------------- rate limits --

/// A site with a rate limit passes `nginx -t` only when the zone is loaded
/// before the vhost — the whole point of the extra `conf.d` file.
#[test]
fn a_rate_limit_passes_nginx_t_and_cleans_up() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };
    let layout = h.installer.layout().clone();

    let spec = static_site(&h.installer).with_vhost(VhostOptions {
        rate_limit: Some(panel_core::RateLimit {
            rps: 5,
            burst: 10,
            conns: Some(4),
        }),
        // The throttle travels in the same server block; `nginx -t` is the
        // proof that `limit_rate <n>k` is spelled correctly.
        bandwidth_kbps: Some(2048),
        ..VhostOptions::default()
    });

    let report = h.installer.apply(&spec).expect("apply with a rate limit");
    assert!(report.reloaded);

    let zones = std::fs::read_to_string(layout.limit_zones_conf()).expect("conf.d file");
    assert!(
        zones.contains("zone=kodimans_demo_req:10m rate=5r/s;"),
        "{zones}"
    );
    assert!(zones.contains("zone=kodimans_demo_conn:10m;"), "{zones}");
    // The sandbox root config has to include `conf.d`, or the zone above would
    // never be loaded and this test would pass for the wrong reason.
    let root_conf = std::fs::read_to_string(layout.nginx_conf()).unwrap();
    assert!(root_conf.contains("conf.d/*.conf"), "{root_conf}");

    // The site answers; the limit is in the file, the zone in `conf.d`.
    wait_until(&h, "the site to answer", || {
        http_get(h.http_port, "demo.example.com", "/").contains("200")
    });
    let config = std::fs::read_to_string(layout.site_config(&spec.slug)).unwrap();
    assert!(
        config.contains("limit_req zone=kodimans_demo_req burst=10 nodelay;"),
        "{config}"
    );
    assert!(
        config.contains("limit_conn kodimans_demo_conn 4;"),
        "{config}"
    );
    assert!(config.contains("limit_rate 2048k;"), "{config}");

    // Switching the limit off must leave a configuration that still passes.
    let plain = static_site(&h.installer);
    h.installer.apply(&plain).expect("apply without a limit");
    assert!(!layout.limit_zones_conf().exists());
    assert!(!layout.limit_fragment(&plain.slug).exists());
}

// ------------------------------------------------------- content security --

/// The policy header has to survive `nginx -t` and arrive on a real response;
/// a site without the option must not get one.
#[test]
fn a_csp_header_is_served_with_the_vhost() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let plain = static_site(&h.installer);
    h.installer.apply(&plain).expect("apply plain site");
    wait_until(&h, "the plain site to answer", || {
        http_get(h.http_port, "demo.example.com", "/").contains("200")
    });
    let without = http_get(h.http_port, "demo.example.com", "/");
    assert!(
        !without.contains("Content-Security-Policy"),
        "got: {without}"
    );

    let spec = plain.clone().with_vhost(VhostOptions {
        csp: Some(panel_core::Csp {
            sources: vec!["https://cdn.example.com".to_string()],
            inline_styles: true,
            data_images: true,
            ..panel_core::Csp::default()
        }),
        ..VhostOptions::default()
    });
    let report = h.installer.apply(&spec).expect("apply policy");
    assert!(report.reloaded);

    let response = poll_response(
        &h,
        "the policy header to be served",
        || http_get(h.http_port, "demo.example.com", "/"),
        |response| response.contains("Content-Security-Policy"),
    );
    assert!(
        response.contains(
            "Content-Security-Policy: default-src 'self'; \
             script-src 'self' https://cdn.example.com; \
             style-src 'self' https://cdn.example.com 'unsafe-inline'; \
             img-src 'self' https://cdn.example.com data:; \
             font-src 'self' https://cdn.example.com; \
             connect-src 'self' https://cdn.example.com; \
             object-src 'none'; base-uri 'self'; form-action 'self'; \
             frame-ancestors 'none'"
        ),
        "got: {response}"
    );

    // Switching it off restores a response without a policy.
    h.installer.apply(&plain).expect("apply without a policy");
    let again = poll_response(
        &h,
        "the policy header to disappear",
        || http_get(h.http_port, "demo.example.com", "/"),
        |response| !response.contains("Content-Security-Policy"),
    );
    assert!(!again.contains("Content-Security-Policy"), "got: {again}");
}

// ------------------------------------------------------------ path rules --

/// Two path rules in front of the catch-all; nginx has to accept the file and
/// serve the site from the release.
#[test]
fn path_rules_pass_nginx_t_and_keep_the_catch_all() {
    let Some(h) = harness() else {
        eprintln!("nginx not installed, skipping integration test");
        return;
    };

    let mut spec = static_site(&h.installer);
    spec.kind = SiteKind::ReverseProxy {
        upstream: Upstream::parse("127.0.0.1:9").expect("upstream"),
    };
    spec.routes = vec![
        panel_core::ProxyRoute::parse("/api/", "127.0.0.1:9").expect("route"),
        panel_core::ProxyRoute::parse("/ws/", "127.0.0.1:9").expect("route"),
    ];

    h.installer.apply(&spec).expect("apply with path rules");

    let config = std::fs::read_to_string(h.installer.layout().site_config(&spec.slug)).unwrap();
    let api = config.find("location /api/ {").expect("api location");
    let ws = config.find("location /ws/ {").expect("ws location");
    let root = config.find("location / {").expect("catch-all");
    assert!(api < ws && ws < root, "{config}");

    // Nothing listens on port 9: a request below `/api/` is proxied (502, not
    // the release's index page), which is what proves the rule is in effect.
    wait_until(&h, "the proxy to answer", || {
        http_get(h.http_port, "demo.example.com", "/api/health").contains("502")
    });
}
