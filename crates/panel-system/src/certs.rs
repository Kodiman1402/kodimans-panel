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
use std::process::{Command, Stdio};

use panel_core::Domain;

/// Reuse a self-signed pair while it is valid for at least two weeks.
pub const SELF_SIGNED_RENEWAL_WINDOW_SECS: u64 = 14 * 24 * 60 * 60;

/// ACME certificates are renewed once they are valid for less than 30 days.
/// Let's Encrypt issues 90-day certificates, so this leaves room for retries.
pub const ACME_RENEWAL_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

/// Threshold of the certificate status view, in seconds.
///
/// It is deliberately the same window the renewer uses: a certificate must
/// never be shown as "ok" while `paneld` already considers it due, otherwise
/// the page would claim health for something that is being replaced right now.
pub const EXPIRY_WARNING_SECS: u64 = ACME_RENEWAL_WINDOW_SECS;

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

    /// Path of the openssl binary, so callers that shell out themselves (the
    /// certificate import) use the same one the issuer was built with.
    pub fn bin(&self) -> &Path {
        &self.bin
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

/// Facts about a certificate chain, as far as the status view needs them.
///
/// Every field is `Option`/empty when the certificate does not carry it: a
/// self-signed test certificate may have no SAN at all, and printing
/// "unknown" is better than inventing a value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertFacts {
    /// Subject in RFC 2253 form (`CN=example.com`).
    pub subject: Option<String>,
    /// Issuer in RFC 2253 form. Equal to `subject` for a self-signed pair.
    pub issuer: Option<String>,
    /// `notBefore` as Unix seconds.
    pub not_before: Option<i64>,
    /// `notAfter` as Unix seconds.
    pub not_after: Option<i64>,
    /// DNS names from the subject alternative name extension, in file order.
    pub names: Vec<String>,
    pub self_signed: bool,
}

/// Read subject, issuer, validity and SANs of `fullchain` with `openssl x509`.
///
/// `openssl` is already a hard requirement of this module (issuance and the
/// renewal check shell out to it), and it parses certificates more carefully
/// than a hand-written DER reader would. A file that `openssl` rejects is an
/// error — the caller reports it instead of claiming the certificate is fine.
///
/// The caller is responsible for refusing symlinks: `openssl` follows them.
pub fn inspect(bin: &Path, fullchain: &Path) -> Result<CertFacts, CertError> {
    let output = Command::new(bin)
        .args([
            "x509",
            "-noout",
            "-nameopt",
            "RFC2253",
            "-startdate",
            "-enddate",
            "-subject",
            "-issuer",
            "-ext",
            "subjectAltName",
            "-in",
        ])
        .arg(fullchain)
        .output()
        .map_err(|_| CertError::OpenSslMissing(bin.display().to_string()))?;

    if !output.status.success() {
        return Err(CertError::OpenSsl(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }

    Ok(parse_inspect(&String::from_utf8_lossy(&output.stdout)))
}

/// Split the output of `openssl x509 -noout -startdate -enddate -subject
/// -issuer -ext subjectAltName` into [`CertFacts`].
///
/// The output is a flat list of `key=value` lines plus an indented SAN list:
///
/// ```text
/// notBefore=Nov 29 16:52:10 2026 GMT
/// notAfter=Feb 27 16:52:10 2027 GMT
/// subject=CN=example.com
/// issuer=CN=example.com
/// X509v3 Subject Alternative Name:
///     DNS:example.com, DNS:www.example.com
/// ```
///
/// A certificate without extensions prints `No extensions in certificate`
/// instead, which simply leaves `names` empty.
fn parse_inspect(text: &str) -> CertFacts {
    let mut facts = CertFacts::default();
    let mut in_san = false;

    for line in text.lines() {
        let line = line.trim_end();

        if let Some(value) = line.strip_prefix("notBefore=") {
            facts.not_before = parse_openssl_time(value);
            in_san = false;
        } else if let Some(value) = line.strip_prefix("notAfter=") {
            facts.not_after = parse_openssl_time(value);
            in_san = false;
        } else if let Some(value) = line.strip_prefix("subject=") {
            facts.subject = non_empty(value);
            in_san = false;
        } else if let Some(value) = line.strip_prefix("issuer=") {
            facts.issuer = non_empty(value);
            in_san = false;
        } else if line.starts_with("X509v3 Subject Alternative Name") {
            in_san = true;
        } else if in_san && line.contains("DNS:") {
            // One SAN line can be folded over several output lines; every
            // `DNS:` occurrence belongs to the certificate.
            for part in line.split(',') {
                if let Some(name) = part.trim().strip_prefix("DNS:") {
                    let name = name.trim();
                    if !name.is_empty() && !facts.names.iter().any(|known| known == name) {
                        facts.names.push(name.to_string());
                    }
                }
            }
        }
    }

    facts.self_signed = match (&facts.subject, &facts.issuer) {
        (Some(subject), Some(issuer)) => subject == issuer,
        _ => false,
    };
    facts
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// Parse openssl's `Nov 29 16:52:10 2026 GMT` into Unix seconds.
///
/// openssl always prints GMT, so the trailing time zone needs no handling.
/// Anything unexpected yields `None` instead of a wrong timestamp.
fn parse_openssl_time(raw: &str) -> Option<i64> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }

    let month = match parts[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };

    let day: u32 = parts[1].parse().ok()?;
    let year: i64 = parts[3].parse().ok()?;
    if !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }

    let mut clock = parts[2].split(':');
    let hour: i64 = clock.next()?.parse().ok()?;
    let minute: i64 = clock.next()?.parse().ok()?;
    let second: i64 = clock.next()?.parse().ok()?;
    if clock.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Howard Hinnant's `days_from_civil`: (y, m, d) to days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400; // [0, 399]
    let shifted_month = if month > 2 { month - 3 } else { month + 9 } as i64;
    let day_of_year = (153 * shifted_month + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Whole days until `not_after`, rounded down.
///
/// A certificate that expires in 29 days and 23 hours has 29 days left, which
/// is what an operator reads as the remaining time; the status itself compares
/// the timestamps, so rounding never flips an expired certificate to valid.
pub fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(86_400)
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

/// Largest pair the panel accepts through the socket, chain and key together.
///
/// A normal chain is a few kilobytes. The limit keeps a broken client from
/// pushing an arbitrary amount of text through the IPC socket and onto disk.
pub const MAX_IMPORTED_PEM_BYTES: usize = 128 * 1024;

/// Validate an uploaded pair and install it for `dir`.
///
/// Everything is checked in a staging directory *below* `dir` first: the chain
/// must parse, the key must belong to the certificate and the certificate must
/// still be valid. Only then [`write_pair`] replaces the files nginx serves, so
/// a rejected upload can never leave a site without a working pair. The staging
/// directory is removed on both paths.
///
/// `now` is Unix seconds and passed in, so the expiry check is testable without
/// waiting for a certificate to die.
pub fn import_pair(
    dir: &Path,
    fullchain: &str,
    privkey: &str,
    bin: &Path,
    now: i64,
) -> Result<(CertPaths, CertFacts), CertError> {
    use std::os::unix::fs::PermissionsExt;

    let check = |what: &str, pem: &str| -> Result<(), CertError> {
        if pem.trim().is_empty() {
            return Err(CertError::Other(format!("the {what} is empty")));
        }
        if pem.len() > MAX_IMPORTED_PEM_BYTES {
            return Err(CertError::Other(format!(
                "the {what} is larger than {MAX_IMPORTED_PEM_BYTES} bytes"
            )));
        }
        if pem.contains('\0') {
            return Err(CertError::Other(format!("the {what} contains a NUL byte")));
        }
        Ok(())
    };

    check("certificate", fullchain)?;
    check("private key", privkey)?;

    if !fullchain.contains("-----BEGIN CERTIFICATE-----") {
        return Err(CertError::Other(
            "the certificate is not a PEM chain (no BEGIN CERTIFICATE block)".into(),
        ));
    }
    if !privkey.contains("PRIVATE KEY-----") {
        return Err(CertError::Other(
            "the private key is not a PEM block (no PRIVATE KEY block)".into(),
        ));
    }

    // A symlinked certificate directory would let an imported pair land outside
    // `<ssl>`; refuse it before writing anything.
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(CertError::Other(
                "the certificate directory is a symlink".into(),
            ));
        }
    }

    let staging = dir.join(".import");
    std::fs::create_dir_all(&staging).map_err(|e| CertError::io(&staging, e))?;
    // `create_dir_all` creates `dir` with the process umask when it is missing;
    // tighten it now rather than after a failed import.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| CertError::io(dir, e))?;

    let staged_chain = staging.join("fullchain.pem");
    let staged_key = staging.join("privkey.pem");

    let outcome = (|| -> Result<CertFacts, CertError> {
        write_with_mode(&staged_chain, fullchain, 0o600)?;
        write_with_mode(&staged_key, privkey, 0o600)?;

        let facts = inspect(bin, &staged_chain)?;

        match facts.not_after {
            Some(not_after) if not_after > now => {}
            Some(_) => {
                return Err(CertError::Other(
                    "the uploaded certificate has already expired".into(),
                ))
            }
            None => {
                return Err(CertError::Other(
                    "the uploaded certificate has no readable notAfter".into(),
                ))
            }
        }

        let from_cert = public_key_of_certificate(bin, &staged_chain)?;
        let from_key = public_key_of_key(bin, &staged_key)?;
        if from_cert != from_key {
            return Err(CertError::Other(
                "the private key does not belong to the certificate".into(),
            ));
        }

        Ok(facts)
    })();

    let _ = std::fs::remove_dir_all(&staging);
    let facts = outcome?;

    let paths = write_pair(dir, fullchain, privkey)?;
    Ok((paths, facts))
}

/// Public key of the first certificate in a chain, as PEM (`openssl x509`).
fn public_key_of_certificate(bin: &Path, cert: &Path) -> Result<String, CertError> {
    let output = Command::new(bin)
        .args(["x509", "-noout", "-pubkey", "-in"])
        .arg(cert)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| CertError::OpenSslMissing(bin.display().to_string()))?;

    if !output.status.success() {
        return Err(CertError::OpenSsl(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Public key of a private key, as PEM (`openssl pkey`).
///
/// `stdin` is `/dev/null` on purpose: an encrypted key would otherwise make
/// openssl wait for a passphrase, and nginx cannot use such a key either.
///
/// No `-noout`: OpenSSL 4 drops the encoded output when `-noout` is combined
/// with `-pubout`, OpenSSL 3 keeps it. Without `-noout` both print the SPKI,
/// and an empty answer is treated as an error instead of a mismatch.
fn public_key_of_key(bin: &Path, key: &Path) -> Result<String, CertError> {
    let output = Command::new(bin)
        .args(["pkey", "-pubout", "-in"])
        .arg(key)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| CertError::OpenSslMissing(bin.display().to_string()))?;

    if !output.status.success() {
        return Err(CertError::OpenSsl(
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ));
    }

    let pem = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if pem.is_empty() {
        return Err(CertError::OpenSsl(format!(
            "{} printed no public key for {}",
            bin.display(),
            key.display()
        )));
    }

    Ok(pem)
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

    /// openssl prints `Mar  1 12:00:00 2027 GMT` (two spaces for single-digit
    /// days); `split_whitespace` collapses that, and the year is the same
    /// anchor `date -u` uses.
    #[test]
    fn openssl_timestamps_become_unix_seconds() {
        assert_eq!(
            parse_openssl_time("Nov 29 16:52:10 2026 GMT"),
            Some(1_795_971_130)
        );
        assert_eq!(parse_openssl_time("Jan  1 00:00:00 1970 GMT"), Some(0));
        assert_eq!(
            parse_openssl_time("Feb 29 12:00:00 2024 GMT"),
            Some(19_782 * 86_400 + 12 * 3_600)
        );
        // The time zone is always GMT, but a missing one must not shift the
        // value: the first four fields decide.
        assert_eq!(
            parse_openssl_time("Nov 29 16:52:10 2026"),
            Some(1_795_971_130)
        );
    }

    #[test]
    fn broken_timestamps_are_rejected_not_guessed() {
        for bad in [
            "",
            "Nov",
            "Nov 29",
            "Foo 29 16:52:10 2026 GMT",
            "Nov 32 16:52:10 2026 GMT",
            "Nov 29 24:00:00 2026 GMT",
            "Nov 29 16:60:00 2026 GMT",
            "Nov 29 16:52 2026 GMT",
            "Nov 29 16:52:10:11 2026 GMT",
            "Nov 29 16:52:10 1969 GMT",
            "Nov x 16:52:10 2026 GMT",
        ] {
            assert_eq!(parse_openssl_time(bad), None, "`{bad}` must be rejected");
        }
    }

    #[test]
    fn civil_days_match_the_calendar() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        assert_eq!(days_from_civil(2026, 11, 29), 20_786);
    }

    #[test]
    fn inspect_output_is_split_into_its_facts() {
        let text = "notBefore=Nov 29 16:52:10 2026 GMT\n\
                    notAfter=Feb 27 16:52:10 2027 GMT\n\
                    subject=CN=example.com\n\
                    issuer=O=Kodimans,CN=Kodimans Self-Signed\n\
                    X509v3 Subject Alternative Name:\n\
                    \x20   DNS:example.com, DNS:www.example.com\n";

        let facts = parse_inspect(text);
        assert_eq!(facts.subject.as_deref(), Some("CN=example.com"));
        assert_eq!(
            facts.issuer.as_deref(),
            Some("O=Kodimans,CN=Kodimans Self-Signed")
        );
        assert_eq!(facts.not_before, Some(1_795_971_130));
        assert!(facts.not_after.is_some());
        assert_eq!(facts.names, ["example.com", "www.example.com"]);
        assert!(
            !facts.self_signed,
            "different issuer means a CA-signed cert"
        );
    }

    /// A certificate without extensions prints a sentence instead of a SAN
    /// list; the parser must not turn that into a name or an error.
    #[test]
    fn a_certificate_without_extensions_has_no_names() {
        let text = "notBefore=Nov 29 16:52:10 2026 GMT\n\
                    notAfter=Nov 30 16:52:10 2026 GMT\n\
                    subject=CN=plain.example\n\
                    issuer=CN=plain.example\n\
                    No extensions in certificate\n";

        let facts = parse_inspect(text);
        assert!(facts.names.is_empty());
        assert!(facts.self_signed);
    }

    /// Duplicate SANs are printed twice by some CAs; the list is for humans.
    #[test]
    fn duplicate_names_are_listed_once() {
        let text = "X509v3 Subject Alternative Name:\n\
                    \x20   DNS:example.com, DNS:example.com, DNS:example.com\n";
        assert_eq!(parse_inspect(text).names, ["example.com"]);
    }

    #[test]
    fn inspect_reads_a_real_certificate() {
        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let cert_dir = dir.path().join("demo");
        let paths = issuer.issue_self_signed(&domains(), &cert_dir).unwrap();

        let facts = inspect(Path::new("openssl"), &paths.fullchain).unwrap();
        assert_eq!(facts.subject.as_deref(), Some("CN=example.com"));
        assert_eq!(facts.issuer, facts.subject);
        assert!(facts.self_signed);
        assert_eq!(facts.names, ["example.com", "www.example.com"]);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let not_before = facts.not_before.expect("notBefore");
        let not_after = facts.not_after.expect("notAfter");
        assert!(
            not_before <= now + 60,
            "notBefore must not be in the future"
        );
        let days = days_left(not_after, now);
        assert!(
            (88..=90).contains(&days),
            "a 90-day certificate should have ~90 days left, got {days}"
        );
    }

    #[test]
    fn inspect_rejects_a_file_that_is_not_a_certificate() {
        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fullchain.pem");
        std::fs::write(&path, "not a certificate").unwrap();

        let err = inspect(Path::new("openssl"), &path).unwrap_err();
        assert!(
            matches!(err, CertError::OpenSsl(_)),
            "expected an openssl error, got {err:?}"
        );
    }

    /// `days_left` rounds down, so 29 days and 23 hours is 29 — never 30, which
    /// would hide a certificate from the warning threshold.
    #[test]
    fn days_left_rounds_down_and_counts_expired_negatively() {
        let day = 86_400;
        assert_eq!(days_left(100 * day, 0), 100);
        assert_eq!(days_left(30 * day, 0), 30);
        assert_eq!(days_left(30 * day - 1, 0), 29);
        assert_eq!(days_left(0, 0), 0);
        assert_eq!(days_left(0, 1), -1);
        assert_eq!(days_left(0, day + 1), -2);
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    /// A real PEM pair, read back from disk, for the import tests.
    fn self_signed_pair(dir: &Path) -> (String, String) {
        let issuer = OpenSslCertIssuer::new();
        let paths = issuer.issue_self_signed(&domains(), dir).unwrap();
        (
            std::fs::read_to_string(&paths.fullchain).unwrap(),
            std::fs::read_to_string(&paths.privkey).unwrap(),
        )
    }

    #[test]
    fn import_installs_a_valid_pair_with_tight_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let root = tempfile::tempdir().unwrap();
        let (chain, key) = self_signed_pair(&root.path().join("source"));
        let target = root.path().join("ssl/demo");

        let (paths, facts) =
            import_pair(&target, &chain, &key, Path::new("openssl"), unix_now()).unwrap();

        assert!(paths.fullchain.is_file());
        assert_eq!(std::fs::read_to_string(&paths.fullchain).unwrap(), chain);
        assert_eq!(std::fs::read_to_string(&paths.privkey).unwrap(), key);
        assert_eq!(facts.subject.as_deref(), Some("CN=example.com"));
        assert!(
            !target.join(".import").exists(),
            "the staging directory must be removed"
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&paths.privkey)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn import_refuses_a_key_that_does_not_belong_to_the_certificate() {
        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let root = tempfile::tempdir().unwrap();
        let (chain_a, _) = self_signed_pair(&root.path().join("a"));
        let (_, key_b) = self_signed_pair(&root.path().join("b"));
        let target = root.path().join("ssl/demo");

        let err = import_pair(&target, &chain_a, &key_b, Path::new("openssl"), unix_now())
            .expect_err("a foreign key must be refused");
        assert!(
            err.to_string().contains("does not belong"),
            "unexpected error: {err}"
        );
        assert!(
            !target.join("fullchain.pem").exists(),
            "a rejected import must not install anything"
        );
    }

    #[test]
    fn import_refuses_an_expired_certificate() {
        let issuer = OpenSslCertIssuer::new();
        if !issuer.is_available() {
            eprintln!("openssl not available, skipping");
            return;
        }

        let root = tempfile::tempdir().unwrap();
        let (chain, key) = self_signed_pair(&root.path().join("source"));
        let target = root.path().join("ssl/demo");

        // Year 2100: every self-signed test pair died long before.
        let err = import_pair(&target, &chain, &key, Path::new("openssl"), 4_102_444_800)
            .expect_err("an expired certificate must be refused");
        assert!(
            err.to_string().contains("expired"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn import_refuses_garbage_and_oversized_input() {
        let bin = Path::new("openssl");
        let now = unix_now();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ssl/demo");

        let err = import_pair(&target, "", "-----BEGIN PRIVATE KEY-----\n", bin, now).unwrap_err();
        assert!(err.to_string().contains("empty"), "unexpected error: {err}");

        let err = import_pair(&target, "nope", "nope", bin, now).unwrap_err();
        assert!(
            err.to_string().contains("not a PEM chain"),
            "unexpected error: {err}"
        );

        let big = "x".repeat(MAX_IMPORTED_PEM_BYTES + 1);
        let err = import_pair(&target, &big, "x", bin, now).unwrap_err();
        assert!(
            err.to_string().contains("larger than"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn import_refuses_a_symlinked_certificate_directory() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = root.path().join("ssl/demo");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let err = import_pair(
            &link,
            "-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN PRIVATE KEY-----\n",
            Path::new("openssl"),
            unix_now(),
        )
        .expect_err("a symlinked target must be refused");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err}"
        );
        assert!(std::fs::read_dir(&real).unwrap().next().is_none());
    }
}
