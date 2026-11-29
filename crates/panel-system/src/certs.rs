//! Certificate issuance, files and renewal checks.
//!
//! Two issuers share one on-disk layout (`<ssl>/<slug>/{fullchain,privkey}.pem`):
//!
//! * [`OpenSslCertIssuer`] creates self-signed pairs with the `openssl` CLI
//!   (available on macOS via LibreSSL and on Ubuntu 24.04).
//! * [`crate::acme::AcmeIssuer`] obtains Let's Encrypt certificates over ACME
//!   http-01 and writes them through the same helpers.
//!
//! Everything in this module is synchronous and shell-out based, so it can be
//! called from the daemon's blocking IPC handler without an async runtime.

use std::path::{Path, PathBuf};
use std::process::Command;

use panel_core::Domain;

/// Reuse a self-signed pair while it is valid for at least two weeks.
pub const SELF_SIGNED_RENEWAL_WINDOW_SECS: u64 = 14 * 24 * 60 * 60;

/// ACME certificates are renewed once they are valid for less than 30 days.
/// Let's Encrypt issues 90-day certificates, so this leaves room for retries.
pub const ACME_RENEWAL_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

/// Files nginx needs for a TLS server block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPaths {
    pub fullchain: PathBuf,
    pub privkey: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("i/o error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("`{0}` is not executable; install openssl first")]
    OpenSslMissing(String),

    #[error("openssl failed: {0}")]
    OpenSsl(String),

    #[error("ACME: {0}")]
    Acme(String),

    #[error("{0}")]
    Other(String),
}

impl CertError {
    fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub trait CertIssuer {
    /// Create a certificate for `domains` inside `dir`, or reuse a valid one.
    fn issue_self_signed(&self, domains: &[Domain], dir: &Path) -> Result<CertPaths, CertError>;
}

/// Self-signed certificates via `openssl req -x509`.
pub struct OpenSslCertIssuer {
    bin: PathBuf,
}

impl Default for OpenSslCertIssuer {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenSslCertIssuer {
    pub fn new() -> Self {
        Self {
            bin: PathBuf::from("openssl"),
        }
    }

    pub fn with_bin(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    pub fn is_available(&self) -> bool {
        Command::new(&self.bin)
            .arg("version")
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }

    /// Reuse an existing pair when it stays valid for at least 14 days.
    pub fn is_valid(&self, dir: &Path) -> bool {
        certificate_valid_for(&self.bin, dir, SELF_SIGNED_RENEWAL_WINDOW_SECS)
    }

    fn render_config(domains: &[Domain]) -> String {
        let primary = domains.first().map(|d| d.as_str()).unwrap_or("localhost");

        let mut out = String::new();
        out.push_str("[req]\n");
        out.push_str("distinguished_name = dn\n");
        out.push_str("x509_extensions = v3_req\n");
        out.push_str("prompt = no\n");
        out.push_str("default_md = sha256\n\n");
        out.push_str("[dn]\n");
        out.push_str(&format!("CN = {primary}\n\n"));
        out.push_str("[v3_req]\n");
        out.push_str("basicConstraints = critical,CA:FALSE\n");
        out.push_str("keyUsage = critical,digitalSignature,keyEncipherment\n");
        out.push_str("extendedKeyUsage = serverAuth\n");
        out.push_str("subjectAltName = @alt_names\n\n");
        out.push_str("[alt_names]\n");

        for (index, domain) in domains.iter().enumerate() {
            out.push_str(&format!("DNS.{} = {}\n", index + 1, domain.as_str()));
        }

        out
    }
}

impl CertIssuer for OpenSslCertIssuer {
    fn issue_self_signed(&self, domains: &[Domain], dir: &Path) -> Result<CertPaths, CertError> {
        use std::os::unix::fs::PermissionsExt;

        if domains.is_empty() {
            return Err(CertError::Other("no domains given".into()));
        }

        let fullchain = dir.join("fullchain.pem");
        let privkey = dir.join("privkey.pem");

        if self.is_valid(dir) {
            return Ok(CertPaths { fullchain, privkey });
        }

        std::fs::create_dir_all(dir).map_err(|e| CertError::io(dir, e))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| CertError::io(dir, e))?;

        let config_path = dir.join("request.cnf");
        std::fs::write(&config_path, Self::render_config(domains))
            .map_err(|e| CertError::io(&config_path, e))?;

        let output = Command::new(&self.bin)
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "90", "-sha256",
            ])
            .arg("-keyout")
            .arg(&privkey)
            .arg("-out")
            .arg(&fullchain)
            .arg("-config")
            .arg(&config_path)
            .output();

        let result = output.map_err(|_| CertError::OpenSslMissing(self.bin.display().to_string()));
        let _ = std::fs::remove_file(&config_path);

        let output = result?;
        if !output.status.success() {
            return Err(CertError::OpenSsl(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }

        std::fs::set_permissions(&privkey, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| CertError::io(&privkey, e))?;
        std::fs::set_permissions(&fullchain, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| CertError::io(&fullchain, e))?;

        Ok(CertPaths { fullchain, privkey })
    }
}

/// `true` when `<dir>` holds a key pair whose certificate stays valid for at
/// least `min_seconds`. `openssl x509 -checkend` answers non-zero for missing,
/// malformed and expiring certificates alike.
pub fn certificate_valid_for(bin: &Path, dir: &Path, min_seconds: u64) -> bool {
    let fullchain = dir.join("fullchain.pem");
    let privkey = dir.join("privkey.pem");
    if !fullchain.is_file() || !privkey.is_file() {
        return false;
    }

    Command::new(bin)
        .args([
            "x509",
            "-checkend",
            &min_seconds.to_string(),
            "-noout",
            "-in",
        ])
        .arg(&fullchain)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// Write a PEM chain and its private key with the permissions the rest of the
/// system expects: 0700 for the directory, 0644 for the chain, 0600 for the key.
pub fn write_pair(dir: &Path, fullchain: &str, privkey: &str) -> Result<CertPaths, CertError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::create_dir_all(dir).map_err(|e| CertError::io(dir, e))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| CertError::io(dir, e))?;

    let paths = CertPaths {
        fullchain: dir.join("fullchain.pem"),
        privkey: dir.join("privkey.pem"),
    };

    write_with_mode(&paths.fullchain, fullchain, 0o644)?;
    write_with_mode(&paths.privkey, privkey, 0o600)?;
    Ok(paths)
}

/// Write a secret (the ACME account credentials) with 0600 permissions.
pub(crate) fn write_private_file(path: &Path, contents: &str) -> Result<(), CertError> {
    write_with_mode(path, contents, 0o600)
}

fn write_with_mode(path: &Path, contents: &str, mode: u32) -> Result<(), CertError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, contents).map_err(|e| CertError::io(path, e))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| CertError::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domains() -> Vec<Domain> {
        vec![
            Domain::parse("example.com").unwrap(),
            Domain::parse("www.example.com").unwrap(),
        ]
    }

    #[test]
    fn config_contains_all_sans() {
        let cfg = OpenSslCertIssuer::render_config(&domains());
        assert!(cfg.contains("CN = example.com"));
        assert!(cfg.contains("DNS.1 = example.com"));
        assert!(cfg.contains("DNS.2 = www.example.com"));
        assert!(cfg.contains("subjectAltName = @alt_names"));
    }

    #[test]
    fn issues_self_signed_certificate() {
        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        let paths = issuer.issue_self_signed(&domains(), &cert_dir).unwrap();

        assert!(paths.fullchain.is_file());
        assert!(paths.privkey.is_file());
        assert!(issuer.is_valid(&cert_dir));

        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&paths.privkey).unwrap().mode() & 0o777,
            0o600
        );

        let text = Command::new(&issuer.bin)
            .args(["x509", "-noout", "-text", "-in"])
            .arg(&paths.fullchain)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&text.stdout);
        assert!(text.contains("DNS:example.com"));
        assert!(text.contains("DNS:www.example.com"));

        // Second call reuses the existing pair.
        let again = issuer.issue_self_signed(&domains(), &cert_dir).unwrap();
        assert_eq!(again, paths);
    }

    #[test]
    fn write_pair_sets_permissions_and_overwrites() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");

        let paths = write_pair(&cert_dir, "chain-a", "key-a").unwrap();
        assert_eq!(
            std::fs::read_to_string(&paths.fullchain).unwrap(),
            "chain-a"
        );
        assert_eq!(
            std::fs::metadata(&paths.fullchain).unwrap().mode() & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::metadata(&paths.privkey).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::metadata(&cert_dir).unwrap().mode() & 0o777, 0o700);

        let again = write_pair(&cert_dir, "chain-b", "key-b").unwrap();
        assert_eq!(again, paths);
        assert_eq!(std::fs::read_to_string(&again.privkey).unwrap(), "key-b");
    }

    #[test]
    fn certificate_valid_for_rejects_missing_and_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        let openssl = Path::new("openssl");

        assert!(!certificate_valid_for(openssl, &cert_dir, 0));

        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("fullchain.pem"), "not a certificate").unwrap();
        std::fs::write(cert_dir.join("privkey.pem"), "not a key").unwrap();
        assert!(!certificate_valid_for(openssl, &cert_dir, 0));
    }

    #[test]
    fn certificate_valid_for_accepts_a_fresh_pair_only() {
        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        issuer.issue_self_signed(&domains(), &cert_dir).unwrap();

        let openssl = Path::new("openssl");
        assert!(certificate_valid_for(openssl, &cert_dir, 0));
        // A 90-day certificate is not valid for the next 100 years.
        assert!(!certificate_valid_for(openssl, &cert_dir, 3_153_600_000));
    }
}
