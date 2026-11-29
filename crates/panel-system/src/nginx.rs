//! nginx adapter: render a vhost, write it atomically, test the whole
//! configuration and reload — with rollback when the test fails.
//!
//! Invariants:
//! * A vhost is only activated after `nginx -t` succeeded.
//! * If `nginx -t` fails, the previous file is restored byte for byte.
//! * Files are written to a temp file in the same directory and renamed, so a
//!   crash never leaves a half written config behind.
//! * Interpolated values come from validated types (`Slug`, `Domain`) or from
//!   the layout; `conf_path` refuses paths with nginx metacharacters.

use std::path::{Path, PathBuf};
use std::process::Command;

use panel_core::{PhpVersion, RewritePreset, SiteKind, SiteSpec, Slug};

use crate::config::{Config, ProfileKind, ReloadStyle};
use crate::error::{Result, SystemError};
use crate::layout::Layout;

/// Result of a successful [`NginxInstaller::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyReport {
    pub config_path: PathBuf,
    pub docroot: PathBuf,
    pub reloaded: bool,
    pub nginx_output: String,
}

pub struct NginxInstaller {
    config: Config,
    layout: Layout,
    /// Group that may enter `run/`; passed through to `ensure_dirs_for` so a
    /// bootstrap never closes the directory the IPC socket lives in.
    group: Option<u32>,
}

impl NginxInstaller {
    pub fn new(config: Config) -> Self {
        let layout = config.layout();
        Self {
            config,
            layout,
            group: None,
        }
    }

    /// Keep `run/` readable for this group while bootstrapping.
    pub fn with_group(mut self, group: Option<u32>) -> Self {
        self.group = group;
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    /// `nginx -v` output or a hint that the binary is missing.
    pub fn nginx_version(&self) -> String {
        Command::new(&self.config.nginx_bin)
            .arg("-v")
            .output()
            .ok()
            .map(|out| {
                let mut text = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if text.is_empty() {
                    text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                }
                text
            })
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| "nginx not available".to_string())
    }

    /// Create the directory tree and the sandbox root config (idempotent).
    pub fn bootstrap(&self) -> Result<()> {
        self.layout
            .ensure_dirs_for(self.group)
            .map_err(|e| SystemError::io(&self.layout.root, e))?;

        let conf = self.layout.nginx_conf();

        if self.config.profile == ProfileKind::Production {
            return self.check_system_include(&conf);
        }

        if !conf.exists() {
            let mime = self.ensure_mime_types()?;
            let body = self.render_root_conf(&mime);
            write_atomic(&conf, &body)?;
            tracing::info!(path = %conf.display(), "wrote sandbox nginx.conf");
        }

        Ok(())
    }

    /// Production must not rewrite `/etc/nginx/nginx.conf`; instead we require
    /// that it includes our `sites-enabled` directory.
    fn check_system_include(&self, conf: &Path) -> Result<()> {
        let body = std::fs::read_to_string(conf).map_err(|e| SystemError::io(conf, e))?;
        let include = self.layout.sites_enabled.display().to_string();

        if body.contains(&include) || body.contains("sites-enabled") {
            Ok(())
        } else {
            Err(SystemError::Config(format!(
                "{} does not include `{include}/*.conf`; add that include inside the http block",
                conf.display()
            )))
        }
    }

    /// Prefer the distribution `mime.types` (Homebrew, Debian) and only write
    /// our own minimal copy when none exists.
    fn ensure_mime_types(&self) -> Result<PathBuf> {
        let candidates = [
            self.layout.conf.join("mime.types"),
            PathBuf::from("/opt/homebrew/etc/nginx/mime.types"),
            PathBuf::from("/usr/local/etc/nginx/mime.types"),
            PathBuf::from("/etc/nginx/mime.types"),
        ];

        for candidate in candidates {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }

        let path = self.layout.conf.join("mime.types");
        write_atomic(&path, EMBEDDED_MIME_TYPES)?;
        Ok(path)
    }

    fn render_root_conf(&self, mime: &Path) -> String {
        let logs = conf_path(&self.layout.logs).unwrap_or_else(|_| "logs".to_string());
        let tmp = conf_path(&self.layout.tmp).unwrap_or_else(|_| "tmp".to_string());
        let sites = conf_path(&self.layout.sites_enabled)
            .unwrap_or_else(|_| "conf/sites-enabled".to_string());
        let mime = conf_path(mime).unwrap_or_else(|_| "conf/mime.types".to_string());

        let mut out = String::new();
        out.push_str("# managed by kodimans-server-panel - generated file, do not edit\n");

        if let (Some(user), ProfileKind::Production) = (&self.config.web_user, self.config.profile)
        {
            out.push_str(&format!("user {user};\n"));
        }

        out.push_str(&format!(
            "worker_processes 1;\npid \"{logs}/nginx.pid\";\nerror_log \"{logs}/error.log\" warn;\n\n"
        ));
        out.push_str("events {\n    worker_connections 256;\n}\n\n");
        out.push_str("http {\n");
        out.push_str(&format!(
            "    include \"{mime}\";\n\
             \x20   default_type application/octet-stream;\n\
             \x20   server_tokens off;\n\
             \x20   sendfile on;\n\
             \x20   keepalive_timeout 65;\n\
             \x20   client_max_body_size 64m;\n\
             \x20   access_log \"{logs}/access.log\";\n\
             \x20   client_body_temp_path \"{tmp}/client_body\";\n\
             \x20   proxy_temp_path \"{tmp}/proxy\";\n\
             \x20   fastcgi_temp_path \"{tmp}/fastcgi\";\n\
             \x20   uwsgi_temp_path \"{tmp}/uwsgi\";\n\
             \x20   scgi_temp_path \"{tmp}/scgi\";\n\
             \x20   include \"{sites}/*.conf\";\n\
             }}\n"
        ));

        out
    }
}

/// Header every site sends, not only on error responses.
///
/// They are set here rather than in `nginx.conf` because the panel does not own
/// the `http` block in production. `add_header` in a `server` block replaces the
/// inherited set, so all of them are listed in one place. HSTS is added only
/// with TLS: sending it over plain HTTP does nothing, and it would pin a host
/// that has no certificate yet.
fn security_headers(spec: &SiteSpec) -> String {
    let mut out = String::from(
        "    add_header X-Content-Type-Options \"nosniff\" always;\n\
         add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
         add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n",
    );
    if spec.tls.is_enabled() {
        out.push_str("    add_header Strict-Transport-Security \"max-age=31536000\" always;\n");
    }
    out.push('\n');
    out
}

/// Reject path strings that could break out of a directive.
pub(crate) fn conf_path(path: &Path) -> Result<String> {
    let text = path.to_string_lossy().to_string();
    if text.is_empty()
        || text
            .chars()
            .any(|c| matches!(c, '"' | '\n' | '\r' | ';' | '{' | '}'))
    {
        return Err(SystemError::Other(format!(
            "refusing to render unsafe path `{text}`"
        )));
    }
    Ok(text)
}

/// Used only when the host has no `mime.types` at all.
const EMBEDDED_MIME_TYPES: &str = "\
types {
    text/html                             html htm shtml;
    text/css                              css;
    text/plain                            txt;
    application/javascript                js mjs;
    application/json                      json;
    application/xml                       xml;
    image/svg+xml                         svg svgz;
    image/png                             png;
    image/jpeg                            jpeg jpg;
    image/webp                            webp;
    image/x-icon                          ico;
    font/woff                             woff;
    font/woff2                            woff2;
    application/pdf                       pdf;
    application/wasm                      wasm;
    application/octet-stream              bin exe;
}
";

impl NginxInstaller {
    /// Render the vhost for `spec`. Pure function: no filesystem writes.
    pub fn render(&self, spec: &SiteSpec) -> Result<String> {
        spec.validate()?;

        let docroot = conf_path(&self.layout.docroot(&spec.slug))?;
        let acme_root = conf_path(&self.layout.site_root(&spec.slug))?;
        let access_log = conf_path(&self.layout.access_log(&spec.slug))?;
        let error_log = conf_path(&self.layout.error_log(&spec.slug))?;
        let server_names = spec.server_names();

        let mut out = String::new();
        out.push_str("# managed by kodimans-server-panel - do not edit, changes are overwritten\n");
        out.push_str(&format!("# site: {} ({})\n", spec.slug, spec.kind.as_str()));

        if spec.tls.is_enabled() {
            out.push_str(&format!(
                "server {{\n    listen {port};\n    server_name {names};\n\n\
                 \x20   location ^~ /.well-known/acme-challenge/ {{\n        root \"{acme_root}\";\n        default_type \"text/plain\";\n        try_files $uri =404;\n    }}\n\n\
                 \x20   location / {{\n        return 301 https://$host$request_uri;\n    }}\n}}\n\n",
                port = self.config.http_port,
                names = server_names,
            ));
        }

        out.push_str("server {\n");
        if spec.tls.is_enabled() {
            out.push_str(&format!("    listen {} ssl;\n", self.config.https_port));
        } else {
            out.push_str(&format!("    listen {};\n", self.config.http_port));
        }
        out.push_str(&format!("    server_name {server_names};\n\n"));
        out.push_str(&self.tls_directives(spec)?);
        out.push_str(&format!(
            "    access_log \"{access_log}\";\n    error_log \"{error_log}\" warn;\n\n"
        ));
        out.push_str(&security_headers(spec));
        out.push_str(&format!(
            "    # ACME http-01 challenges must stay reachable on plain HTTP\n\
             \x20   location ^~ /.well-known/acme-challenge/ {{\n        root \"{acme_root}\";\n        default_type \"text/plain\";\n        try_files $uri =404;\n    }}\n\n\
             \x20   # never expose dotfiles such as .git or .env\n\
             \x20   location ~ /\\.(?!well-known) {{\n        deny all;\n    }}\n\n"
        ));

        match &spec.kind {
            SiteKind::Static => {
                let index = if spec.php.is_some() {
                    "index index.html index.htm index.php;"
                } else {
                    "index index.html index.htm;"
                };
                out.push_str(&format!(
                    "    root \"{docroot}\";\n    {index}\n\n    location / {{\n        {}\n    }}\n\n",
                    try_files_for(spec.preset)
                ));
                match &spec.php {
                    Some(version) => out.push_str(&php_location(
                        version,
                        conf_path(&self.layout.php_socket(&spec.slug))?,
                    )),
                    None => out.push_str(
                        "    # PHP sources are never served as plain files\n\
                         \x20   location ~ \\.php$ {\n        return 404;\n    }\n",
                    ),
                }
            }
            SiteKind::ReverseProxy { upstream } => {
                out.push_str(&format!(
                    "    location / {{\n        proxy_pass http://{authority};\n        proxy_http_version 1.1;\n\
                     \x20       proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n\
                     \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                     \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                     \x20       proxy_set_header Upgrade $http_upgrade;\n\
                     \x20       proxy_set_header Connection \"upgrade\";\n        proxy_read_timeout 60s;\n    }}\n",
                    authority = upstream.authority()
                ));
            }
        }

        out.push_str("}\n");
        Ok(out)
    }

    /// TLS directives, or an empty string for plain HTTP sites.
    fn tls_directives(&self, spec: &SiteSpec) -> Result<String> {
        if !spec.tls.is_enabled() {
            return Ok(String::new());
        }

        let dir = self.layout.cert_dir(&spec.slug);
        let fullchain = dir.join("fullchain.pem");
        let privkey = dir.join("privkey.pem");

        if !fullchain.is_file() || !privkey.is_file() {
            return Err(SystemError::Other(format!(
                "certificate for `{}` is missing in {}; issue it before enabling TLS",
                spec.slug,
                dir.display()
            )));
        }

        let fullchain = conf_path(&fullchain)?;
        let privkey = conf_path(&privkey)?;

        Ok(format!(
            "    ssl_certificate \"{fullchain}\";\n    ssl_certificate_key \"{privkey}\";\n\
             \x20   ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_prefer_server_ciphers off;\n\
             \x20   ssl_session_cache shared:SSL:10m;\n    ssl_session_timeout 1d;\n\n"
        ))
    }

    /// HTTP-only vhost used while an ACME certificate is being issued.
    ///
    /// It serves the challenge directory from the site root and nothing else,
    /// so a half-configured site never exposes content without TLS. The
    /// certificate paths are deliberately absent: they do not exist yet.
    pub fn render_acme_bootstrap(&self, spec: &SiteSpec) -> Result<String> {
        let acme_root = conf_path(&self.layout.site_root(&spec.slug))?;
        let server_names = spec.server_names();

        Ok(format!(
            "# managed by kodimans-server-panel - temporary order bootstrap for {slug}\n\
             # active only while a certificate is issued\n\
             server {{\n    listen {port};\n    server_name {names};\n\n\
             \x20   location ^~ /.well-known/acme-challenge/ {{\n\
             \x20       root \"{acme_root}\";\n        default_type \"text/plain\";\n        try_files $uri =404;\n    }}\n\n\
             \x20   location / {{\n        return 404;\n    }}\n}}\n",
            slug = spec.slug,
            port = self.config.http_port,
            names = server_names,
        ))
    }
}

fn try_files_for(preset: RewritePreset) -> &'static str {
    match preset {
        RewritePreset::None => "try_files $uri $uri/ =404;",
        RewritePreset::Spa => "try_files $uri $uri/ /index.html;",
        RewritePreset::Wordpress | RewritePreset::Laravel => {
            "try_files $uri $uri/ /index.php?$query_string;"
        }
    }
}

/// The `location ~ \.php$` block for a site with its own FPM pool.
///
/// `fastcgi_params` is deliberately not included: Debian's copy lacks
/// `SCRIPT_FILENAME` (it lives in `fastcgi.conf`), Homebrew keeps it somewhere
/// else, and an include of a missing file fails `nginx -t`. Every value the
/// SAPI needs is therefore spelled out here.
fn php_location(version: &PhpVersion, socket: String) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "    # PHP {version} through this site's own FPM pool\n\
         \x20   # (open_basedir and disable_functions are set in the pool file)\n\
         \x20   location ~ \\.php$ {{\n\
         \x20       try_files $uri =404;\n\
         \x20       fastcgi_pass \"unix:{socket}\";\n\
         \x20       fastcgi_index index.php;\n"
    ));

    for param in FASTCGI_PARAMS {
        out.push_str("        ");
        out.push_str(param);
        out.push('\n');
    }

    out.push_str("    }\n");
    out
}

/// Minimum set of FastCGI variables, equivalent to Debian's `fastcgi.conf`.
const FASTCGI_PARAMS: &[&str] = &[
    "fastcgi_param  QUERY_STRING       $query_string;",
    "fastcgi_param  REQUEST_METHOD     $request_method;",
    "fastcgi_param  CONTENT_TYPE       $content_type;",
    "fastcgi_param  CONTENT_LENGTH     $content_length;",
    "fastcgi_param  SCRIPT_NAME        $fastcgi_script_name;",
    "fastcgi_param  REQUEST_URI        $request_uri;",
    "fastcgi_param  DOCUMENT_URI       $document_uri;",
    "fastcgi_param  DOCUMENT_ROOT      $document_root;",
    "fastcgi_param  SERVER_PROTOCOL    $server_protocol;",
    "fastcgi_param  REQUEST_SCHEME     $scheme;",
    "fastcgi_param  GATEWAY_INTERFACE  CGI/1.1;",
    "fastcgi_param  SERVER_SOFTWARE    nginx/$nginx_version;",
    "fastcgi_param  REMOTE_ADDR        $remote_addr;",
    "fastcgi_param  REMOTE_PORT        $remote_port;",
    "fastcgi_param  SERVER_ADDR        $server_addr;",
    "fastcgi_param  SERVER_PORT        $server_port;",
    "fastcgi_param  SERVER_NAME        $server_name;",
    "fastcgi_param  HTTPS              $https if_not_empty;",
    "fastcgi_param  REDIRECT_STATUS    200;",
    "fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;",
];

impl NginxInstaller {
    /// Render, activate, test and reload a vhost.
    ///
    /// This is the critical path of the whole panel: if `nginx -t` fails or the
    /// reload is rejected, the previous configuration is restored.
    pub fn apply(&self, spec: &SiteSpec) -> Result<ApplyReport> {
        spec.validate()?;
        let body = self.render(spec)?;
        self.activate(spec, body)
    }

    /// Activate a temporary HTTP-only vhost that only answers
    /// `/.well-known/acme-challenge/`, so a CA can validate `spec` before a
    /// certificate exists. Call [`Self::apply`] afterwards to switch to TLS.
    pub fn apply_acme_bootstrap(&self, spec: &SiteSpec) -> Result<ApplyReport> {
        spec.validate()?;
        let body = self.render_acme_bootstrap(spec)?;
        self.activate(spec, body)
    }

    fn activate(&self, spec: &SiteSpec, body: String) -> Result<ApplyReport> {
        self.bootstrap()?;

        let target = self.layout.site_config(&spec.slug);
        let link = self.layout.enabled_link(&spec.slug);
        let previous = std::fs::read_to_string(&target).ok();

        write_atomic(&target, &body)?;
        ensure_symlink(&link, &target)?;

        let nginx_output = match self.test() {
            Ok(output) => output,
            Err(err) => {
                tracing::error!(slug = %spec.slug, error = %err, "nginx -t failed, rolling back");
                if let Err(rollback) = self.rollback(&target, &link, previous) {
                    tracing::error!(error = %rollback, "rollback failed");
                }
                return Err(err);
            }
        };

        if let Err(err) = self.reload() {
            tracing::error!(slug = %spec.slug, error = %err, "reload failed, rolling back");
            if let Err(rollback) = self.rollback(&target, &link, previous) {
                tracing::error!(error = %rollback, "rollback failed");
            }
            return Err(err);
        }

        Ok(ApplyReport {
            config_path: target,
            docroot: self.layout.docroot(&spec.slug),
            reloaded: true,
            nginx_output,
        })
    }

    /// Put back what [`Self::apply_acme_bootstrap`] replaced.
    ///
    /// `previous` is the file content the caller captured before the bootstrap;
    /// `None` means the site had no vhost at all, so the bootstrap is deleted.
    pub fn restore(&self, slug: &Slug, previous: Option<&str>) -> Result<()> {
        let target = self.layout.site_config(slug);
        let link = self.layout.enabled_link(slug);

        match previous {
            Some(body) => {
                write_atomic(&target, body)?;
                ensure_symlink(&link, &target)?;
            }
            None => {
                remove_if_exists(&link)?;
                remove_if_exists(&target)?;
            }
        }

        self.test()?;
        self.reload()
    }

    /// Restore the previous file (or delete the new one) and verify again.
    fn rollback(&self, target: &Path, link: &Path, previous: Option<String>) -> Result<()> {
        match previous {
            Some(prev) => write_atomic(target, &prev)?,
            None => {
                remove_if_exists(link)?;
                remove_if_exists(target)?;
            }
        }

        self.test().map(|_| ()).map_err(|err| {
            SystemError::Other(format!(
                "rollback did not restore a valid configuration: {err}"
            ))
        })
    }

    /// Deactivate and delete a vhost.
    pub fn remove(&self, slug: &Slug) -> Result<()> {
        let link = self.layout.enabled_link(slug);
        let target = self.layout.site_config(slug);

        remove_if_exists(&link)?;
        remove_if_exists(&target)?;

        self.test()?;
        self.reload()?;
        Ok(())
    }

    /// `nginx -t` against the exact prefix and config file we manage.
    pub fn test(&self) -> Result<String> {
        match self.run_nginx(&["-t"]) {
            Ok(output) => Ok(output),
            Err(SystemError::Command { stderr, .. }) => Err(SystemError::NginxTest(stderr)),
            Err(other) => Err(other),
        }
    }

    /// Reload nginx — or start it when the sandbox master is not running yet.
    pub fn reload(&self) -> Result<()> {
        let outcome = match self.config.reload {
            ReloadStyle::Systemd => self.run_systemctl("reload"),
            ReloadStyle::NginxSignal => {
                if self.master_running() {
                    self.run_nginx(&["-s", "reload"]).map(|_| String::new())
                } else {
                    tracing::info!("nginx master not running, starting it");
                    self.run_nginx(&[]).map(|_| String::new())
                }
            }
        };

        match outcome {
            Ok(_) => Ok(()),
            Err(SystemError::Command { stderr, .. }) => Err(SystemError::NginxReload(stderr)),
            Err(other) => Err(other),
        }
    }

    fn run_systemctl(&self, action: &str) -> Result<String> {
        let output = Command::new("systemctl")
            .arg(action)
            .arg("nginx")
            .output()
            .map_err(|e| SystemError::Other(format!("systemctl is not available: {e}")))?;

        let mut text = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !stdout.is_empty() {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&stdout);
        }

        if !output.status.success() {
            return Err(SystemError::Command {
                cmd: format!("systemctl {action} nginx"),
                stderr: text,
            });
        }
        Ok(text)
    }

    fn master_running(&self) -> bool {
        let pid = match std::fs::read_to_string(self.layout.pid_file()) {
            Ok(text) => match text.trim().parse::<u32>() {
                Ok(pid) => pid,
                Err(_) => return false,
            },
            Err(_) => return false,
        };

        Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    fn run_nginx(&self, extra: &[&str]) -> Result<String> {
        let bin = self.config.nginx_bin.clone();
        let mut cmd = Command::new(&bin);
        cmd.arg("-p")
            .arg(&self.layout.nginx_prefix)
            .arg("-c")
            .arg(self.layout.nginx_conf());
        cmd.args(extra);

        let output = cmd
            .output()
            .map_err(|_| SystemError::NginxMissing(bin.display().to_string()))?;

        let mut text = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !stdout.is_empty() {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&stdout);
        }

        if !output.status.success() {
            return Err(SystemError::Command {
                cmd: format!("{} {}", bin.display(), extra.join(" ")),
                stderr: text,
            });
        }

        Ok(text)
    }
}

/// Write `content` to `path` via temp file + rename (atomic on POSIX).
pub(crate) fn write_atomic(path: &Path, content: &str) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt;

    let dir = path.parent().ok_or_else(|| {
        SystemError::Other(format!("`{}` has no parent directory", path.display()))
    })?;
    std::fs::create_dir_all(dir).map_err(|e| SystemError::io(dir, e))?;

    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "config".to_string());
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));

    {
        let mut file = std::fs::File::create(&tmp).map_err(|e| SystemError::io(&tmp, e))?;
        file.write_all(content.as_bytes())
            .map_err(|e| SystemError::io(&tmp, e))?;
        file.sync_all().map_err(|e| SystemError::io(&tmp, e))?;
    }

    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| SystemError::io(&tmp, e))?;

    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        SystemError::io(path, e)
    })?;

    Ok(())
}

fn ensure_symlink(link: &Path, target: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(link) {
        if meta.file_type().is_symlink() && std::fs::read_link(link).ok().as_deref() == Some(target)
        {
            return Ok(());
        }
        std::fs::remove_file(link).map_err(|e| SystemError::io(link, e))?;
    }

    std::os::unix::fs::symlink(target, link).map_err(|e| SystemError::io(link, e))
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SystemError::io(path, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_core::{TlsState, Upstream};

    fn installer_at(root: &Path) -> NginxInstaller {
        let mut config = Config::for_profile(ProfileKind::LocalNginx).unwrap();
        config.root = root.to_path_buf();
        config.nginx_bin = PathBuf::from("nginx");
        config.http_port = 18080;
        config.https_port = 18443;
        NginxInstaller::new(config)
    }

    #[test]
    fn bootstrap_keeps_the_run_directory_shared_with_a_group() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();

        // The gid of a directory we create is the process' own gid, so the
        // chown path runs without privileges.
        std::fs::create_dir_all(&layout.run).unwrap();
        let gid = std::fs::metadata(&layout.run).unwrap().gid();

        installer.with_group(Some(gid)).bootstrap().unwrap();

        let run = std::fs::metadata(&layout.run).unwrap();
        assert_eq!(run.mode() & 0o777, 0o750);
        assert_eq!(run.gid(), gid);
    }

    #[test]
    fn renders_php_site_with_fastcgi_and_keeps_the_404_otherwise() {
        use panel_core::PhpVersion;

        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());

        let spec = static_spec().with_php(Some(PhpVersion::parse("8.3").unwrap()));
        let out = installer.render(&spec).unwrap();

        assert!(out.contains("index index.html index.htm index.php;"));
        assert!(out.contains("location ~ \\.php$ {"));
        assert!(out.contains(&format!(
            "fastcgi_pass \"unix:{}/run/php/demo.sock\";",
            dir.path().display()
        )));
        // `try_files $uri =404` keeps a request for a missing script and any
        // PATH_INFO suffix from reaching the SAPI.
        assert!(out.contains("try_files $uri =404;"));
        assert!(
            out.contains("fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;")
        );
        // A PHP site must not carry the blanket 404 for `.php`.
        assert!(!out.contains("PHP sources are never served"));

        // The same site without PHP still gets the hard 404.
        let plain = installer.render(&static_spec()).unwrap();
        assert!(plain.contains("PHP sources are never served"));
        assert!(!plain.contains("fastcgi_pass"));
        assert!(!plain.contains("index.php"));
    }

    #[test]
    fn php_render_refuses_a_proxy_spec() {
        use panel_core::{PhpVersion, Upstream};

        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());

        let mut spec = static_spec();
        spec.kind = SiteKind::ReverseProxy {
            upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
        };
        spec.php = Some(PhpVersion::parse("8.3").unwrap());

        assert!(installer.render(&spec).is_err());
    }

    fn static_spec() -> SiteSpec {
        SiteSpec::new(
            "Demo",
            "example.com",
            vec!["www.example.com".to_string()],
            SiteKind::Static,
            RewritePreset::None,
        )
        .unwrap()
    }

    #[test]
    fn renders_static_site_with_safety_rules() {
        let dir = tempfile::tempdir().unwrap();
        let out = installer_at(dir.path()).render(&static_spec()).unwrap();

        assert!(out.contains("listen 18080;"));
        assert!(out.contains("server_name example.com www.example.com;"));
        assert!(out.contains(&format!(
            "root \"{}/www/demo/current\";",
            dir.path().display()
        )));
        assert!(out.contains("try_files $uri $uri/ =404;"));
        assert!(out.contains("location ~ \\.php$ {"));
        assert!(out.contains("deny all;"));
        assert!(out.contains("location ^~ /.well-known/acme-challenge/ {"));
        // Security headers for every site, HSTS only where TLS exists.
        assert!(out.contains("add_header X-Content-Type-Options \"nosniff\" always;"));
        assert!(out.contains("add_header X-Frame-Options \"SAMEORIGIN\" always;"));
        assert!(
            out.contains("add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;")
        );
        assert!(!out.contains("Strict-Transport-Security"));
        assert!(!out.contains("ssl_certificate"));
        assert!(!out.contains("proxy_pass"));
    }

    #[test]
    fn renders_spa_and_php_presets() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());

        let mut spa = static_spec();
        spa.preset = RewritePreset::Spa;
        assert!(installer
            .render(&spa)
            .unwrap()
            .contains("try_files $uri $uri/ /index.html;"));

        let mut wp = static_spec();
        wp.preset = RewritePreset::Wordpress;
        let out = installer.render(&wp).unwrap();
        assert!(out.contains("try_files $uri $uri/ /index.php?$query_string;"));
        // PHP must never be served as a static file.
        assert!(out.contains("location ~ \\.php$ {\n        return 404;\n    }"));
    }

    #[test]
    fn renders_reverse_proxy_without_root() {
        let dir = tempfile::tempdir().unwrap();
        let spec = SiteSpec::new(
            "App",
            "app.example.com",
            Vec::new(),
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap();

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(out.contains("proxy_pass http://127.0.0.1:3000;"));
        assert!(out.contains("proxy_set_header Host $host;"));
        assert!(!out.contains("index index.html"));
        assert!(!out.contains("/www/demo/current"));
    }

    #[test]
    fn tls_requires_certificates_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_tls(TlsState::SelfSigned);

        let err = installer_at(dir.path()).render(&spec).unwrap_err();
        assert!(err.to_string().contains("certificate"), "got: {err}");
    }

    #[test]
    fn tls_renders_redirect_and_https_server() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());

        let cert_dir = installer.layout().cert_dir(&static_spec().slug);
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("fullchain.pem"), "cert").unwrap();
        std::fs::write(cert_dir.join("privkey.pem"), "key").unwrap();

        let out = installer
            .render(&static_spec().with_tls(TlsState::SelfSigned))
            .unwrap();

        assert!(out.contains("listen 18443 ssl;"));
        assert!(out.contains("return 301 https://$host$request_uri;"));
        assert!(out.contains(&format!(
            "ssl_certificate \"{}/fullchain.pem\";",
            cert_dir.display()
        )));
        assert!(out.contains("ssl_protocols TLSv1.2 TLSv1.3;"));
    }

    #[test]
    fn refuses_paths_with_nginx_metacharacters() {
        let dir = tempfile::tempdir().unwrap();
        let evil = dir.path().join("bad;include /etc/passwd");
        std::fs::create_dir_all(&evil).unwrap();

        let err = installer_at(&evil).render(&static_spec()).unwrap_err();
        assert!(err.to_string().contains("unsafe path"), "got: {err}");
    }

    #[test]
    fn conf_path_rejects_control_characters() {
        for bad in ["a;b", "a\nb", "a\"b", "a{b"] {
            assert!(
                conf_path(Path::new(bad)).is_err(),
                "`{bad}` must be rejected"
            );
        }
        assert_eq!(
            conf_path(Path::new("/srv/www/demo")).unwrap(),
            "/srv/www/demo"
        );
    }

    #[test]
    fn bootstrap_writes_root_config_with_quoted_paths() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        installer.bootstrap().unwrap();

        let conf = std::fs::read_to_string(installer.layout().nginx_conf()).unwrap();
        assert!(conf.contains("# managed by kodimans-server-panel"));
        assert!(conf.contains(&format!(
            "include \"{}/sites-enabled/*.conf\";",
            installer.layout().conf.display()
        )));
        assert!(conf.contains("worker_processes 1;"));
        // Idempotent: a second call must not change the file.
        installer.bootstrap().unwrap();
    }

    #[test]
    fn write_atomic_replaces_content_and_cleans_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("sub/demo.conf");

        write_atomic(&target, "one").unwrap();
        write_atomic(&target, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "two");

        let leftovers: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left behind");
    }

    #[test]
    fn ensure_symlink_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("demo.conf");
        std::fs::write(&target, "x").unwrap();
        let link = dir.path().join("enabled.conf");

        ensure_symlink(&link, &target).unwrap();
        ensure_symlink(&link, &target).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), target);

        let other = dir.path().join("other.conf");
        std::fs::write(&other, "y").unwrap();
        ensure_symlink(&link, &other).unwrap();
        assert_eq!(std::fs::read_link(&link).unwrap(), other);
    }

    #[test]
    fn acme_bootstrap_only_serves_challenges() {
        let dir = tempfile::tempdir().unwrap();
        let out = installer_at(dir.path())
            .render_acme_bootstrap(&static_spec())
            .unwrap();

        assert!(out.contains("listen 18080;"));
        assert!(out.contains("server_name example.com www.example.com;"));
        assert!(out.contains("location ^~ /.well-known/acme-challenge/ {"));
        assert!(out.contains(&format!("root \"{}/www/demo\";", dir.path().display())));
        assert!(out.contains("return 404;"));
        // No TLS yet — the certificate does not exist at this point.
        assert!(!out.contains("ssl_certificate"));
        // And no site content is exposed: the bootstrap never points at `current`.
        assert!(!out.contains("current"));
        assert!(!out.contains("try_files $uri $uri/"));
    }
}
