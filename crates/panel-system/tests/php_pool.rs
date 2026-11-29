//! The generated pool must be accepted by a real `php-fpm`.
//!
//! This is the PHP counterpart of the `nginx -t` check: a directive the parser
//! rejects would leave the site without a socket and nginx answering 502. The
//! test skips itself when no `php-fpm` binary is installed (a CI runner without
//! PHP), and runs with the sandbox profile so it never writes below `/etc`.

use std::path::{Path, PathBuf};
use std::process::Command;

use panel_core::{PhpVersion, RewritePreset, SiteKind, SiteSpec};
use panel_system::{Config, PhpInstaller, ProfileKind};

fn spec(version: &PhpVersion) -> SiteSpec {
    SiteSpec::new(
        "Demo",
        "example.com",
        vec!["www.example.com".to_string()],
        SiteKind::Static,
        RewritePreset::Wordpress,
    )
    .unwrap()
    .with_php(Some(version.clone()))
}

/// `php-fpm` from `PATH` or from the usual Homebrew `sbin` directory.
fn php_fpm() -> Option<PathBuf> {
    let candidates = [
        PathBuf::from("php-fpm"),
        PathBuf::from("/opt/homebrew/sbin/php-fpm"),
        PathBuf::from("/usr/local/sbin/php-fpm"),
        PathBuf::from("/usr/sbin/php-fpm"),
    ];

    candidates.into_iter().find(|candidate| {
        Command::new(candidate)
            .arg("-v")
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    })
}

fn write(path: &Path, body: &str) {
    std::fs::write(path, body).expect("write test file");
}

#[test]
fn generated_pool_is_accepted_by_php_fpm() {
    let Some(fpm) = php_fpm() else {
        eprintln!("skipping: no php-fpm binary on this host");
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::for_profile(ProfileKind::Dev).unwrap();
    config.root = dir.path().to_path_buf();
    config.php_etc = dir.path().join("php");

    let installer = PhpInstaller::new(config);
    let version = PhpVersion::parse("8.3").unwrap();
    std::fs::create_dir_all(installer.pool_dir(&version)).unwrap();

    let pool = installer.render_pool(&spec(&version), &version).unwrap();
    let pool_path = dir.path().join("demo.conf");
    write(&pool_path, &pool);

    // A master config that includes the rendered pool, the way Debian's and
    // Homebrew's php-fpm.conf include their pool directories.
    let master_path = dir.path().join("php-fpm.conf");
    write(
        &master_path,
        &format!(
            "[global]\npid = {pid}\nerror_log = {log}\ninclude = {pool}\n",
            pid = dir.path().join("php-fpm.pid").display(),
            log = dir.path().join("php-fpm.log").display(),
            pool = pool_path.display(),
        ),
    );

    let output = Command::new(&fpm)
        .arg("-t")
        .arg("-y")
        .arg(&master_path)
        .output()
        .expect("run php-fpm -t");

    assert!(
        output.status.success(),
        "php-fpm -t rejected the generated pool:\n{}\n{}\n--- pool ---\n{pool}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn every_installed_version_gets_its_own_pool_directory() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::for_profile(ProfileKind::Dev).unwrap();
    config.root = dir.path().to_path_buf();
    config.php_etc = dir.path().to_path_buf();
    let installer = PhpInstaller::new(config);

    // Debian layout and Homebrew layout side by side.
    std::fs::create_dir_all(dir.path().join("8.2/fpm/pool.d")).unwrap();
    std::fs::create_dir_all(dir.path().join("8.3/php-fpm.d")).unwrap();
    std::fs::create_dir_all(dir.path().join("8.4")).unwrap();

    let versions: Vec<String> = installer
        .installed_versions()
        .iter()
        .map(|version| version.to_string())
        .collect();
    assert_eq!(versions, vec!["8.2", "8.3"]);

    let debian = PhpVersion::parse("8.2").unwrap();
    assert!(installer.pool_dir(&debian).ends_with("8.2/fpm/pool.d"));

    let homebrew = PhpVersion::parse("8.3").unwrap();
    assert!(installer.pool_dir(&homebrew).ends_with("8.3/php-fpm.d"));
}
