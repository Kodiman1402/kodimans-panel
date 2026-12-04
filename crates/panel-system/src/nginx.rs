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

use panel_core::{PhpVersion, RateLimit, RewritePreset, SiteKind, SiteSpec, Slug, Upstream};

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
        } else {
            self.refresh_root_conf(&conf)?;
        }

        Ok(())
    }

    /// Bring a sandbox root config up to date with the renderer.
    ///
    /// Only files that carry our header are rewritten: a developer's own
    /// `nginx.conf` in the sandbox stays untouched. The one case this exists for
    /// is the `conf.d` include, which older sandboxes do not have — without it
    /// the rate-limit zones are never loaded.
    fn refresh_root_conf(&self, conf: &Path) -> Result<()> {
        let body = std::fs::read_to_string(conf).map_err(|err| SystemError::io(conf, err))?;
        if !body.contains("# managed by kodimans-server-panel") {
            return Ok(());
        }

        let conf_d = conf_path(&self.layout.conf_d)?;
        if body.contains(&format!("include \"{conf_d}/*.conf\"")) {
            return Ok(());
        }

        let mime = self.ensure_mime_types()?;
        let fresh = self.render_root_conf(&mime);
        write_atomic(conf, &fresh)?;
        tracing::info!(path = %conf.display(), "updated sandbox nginx.conf");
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
        let conf_d = conf_path(&self.layout.conf_d).unwrap_or_else(|_| "conf/conf.d".to_string());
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
             \x20   include \"{conf_d}/*.conf\";\n\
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
    // The policy is built by `panel-core` from validated parts, never taken
    // from a text field: it cannot contain the quote or the semicolon that
    // would end this line early. `SiteSpec::validate` has just re-checked it.
    if let Some(csp) = &spec.vhost.csp {
        out.push_str(&format!(
            "    add_header Content-Security-Policy \"{}\" always;\n",
            csp.policy()
        ));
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
                 \x20   location ^~ /.well-known/acme-challenge/ {{\n        root \"{acme_root}\";\n        default_type \"text/plain\";\n        try_files $uri =404;\n        auth_basic off;\n    }}\n\n\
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
        if let Some(mb) = spec.vhost.max_body_mb {
            out.push_str(&format!("    client_max_body_size {mb}m;\n\n"));
        }

        // A throttle for one connection, not a brake on requests: it sits with
        // the upload size rather than with the rate-limit zones, and it needs no
        // `http`-context definition. Every location that does not set its own
        // `limit_rate` inherits this one.
        if let Some(rate) = spec.vhost.bandwidth_value() {
            out.push_str(&format!("    limit_rate {rate};\n\n"));
        }

        if let Some(protection) = &spec.vhost.protection {
            out.push_str(&protection.server_directives(&spec.slug));
        }

        // The zones themselves live in `conf.d` (see `sync_limit_zones`): a
        // `limit_req_zone` is only valid inside the `http` block, and that
        // block belongs to the distribution. 429 instead of nginx's default 503
        // because a limited request is not a broken server.
        if let Some(limit) = &spec.vhost.rate_limit {
            let (req, conn) = RateLimit::zone_names(&spec.slug);
            out.push_str(&format!(
                "    # rate limit for this site (zones in conf.d/kodimans-limits.conf)\n\
                 \x20   limit_req zone={req} {};\n\
                 \x20   limit_req_status 429;\n",
                limit.burst_argument()
            ));
            if let Some(conns) = limit.conns {
                out.push_str(&format!(
                    "    limit_conn {conn} {conns};\n    limit_conn_status 429;\n"
                ));
            }
            out.push('\n');
        }

        // A redirect replaces the site's own handling. It stays a `location /`
        // and not a server-level `return`: the ACME challenge (`^~`) and the
        // dotfile rule (regex) are more specific and keep working, so a
        // redirect cannot break a certificate renewal.
        if let Some(redirect) = &spec.vhost.redirect {
            out.push_str(&format!(
                "    # every request is redirected (set in the panel)\n    location / {{\n        return {} {};\n    }}\n\n",
                redirect.code(),
                redirect.target
            ));
        }

        // Directory protection is a single `include`: the file either exists
        // (`auth_basic` on) or it does not (no protection). The glob names a
        // directory because nginx accepts a pattern that matches nothing — a
        // plain missing file would fail `nginx -t`.
        let protect = conf_path(&self.layout.protect_dir(&spec.slug).join("*.conf"))?;
        out.push_str(&format!(
            "    # directory protection, written by the panel (empty = off)\n\
             \x20   include \"{protect}\";\n\n"
        ));

        out.push_str(&format!(
            "    # ACME http-01 challenges must stay reachable on plain HTTP\n\
             \x20   location ^~ /.well-known/acme-challenge/ {{\n        root \"{acme_root}\";\n        default_type \"text/plain\";\n        try_files $uri =404;\n        auth_basic off;\n    }}\n\n\
             \x20   # never expose dotfiles such as .git or .env\n\
             \x20   location ~ /\\.(?!well-known) {{\n        deny all;\n    }}\n\n"
        ));

        // The redirect replaces only the site's own handling. The include for
        // directory protection and the ACME location above stay in place, so a
        // redirect neither breaks a renewal nor opens a protected directory.
        if spec.vhost.redirect.is_none() {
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
                    // Assets get a long cache only when the operator asks for it:
                    // a deployment that overwrites `app.css` in place would
                    // otherwise keep serving the old file from the browser cache.
                    // Hotlink protection rides in the same location: two regex
                    // locations for one file list would shadow each other, because
                    // nginx uses the first match.
                    if spec.vhost.assets_cache || spec.vhost.hotlink {
                        let mut block = String::from(
                        "    # assets: long cache and/or referer check\n\
                         \x20   location ~* \\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|mp4|webm|woff2?|ttf|map)$ {\n",
                    );
                        if spec.vhost.hotlink {
                            block.push_str(
                            "        valid_referers none blocked server_names;\n\
                             \x20       if ($invalid_referer) {\n            return 403;\n        }\n",
                        );
                        }
                        if spec.vhost.assets_cache {
                            block.push_str(
                                "        expires 7d;\n\
                             \x20       add_header Cache-Control \"public, immutable\";\n",
                            );
                        }
                        block.push_str("        try_files $uri =404;\n    }\n\n");
                        out.push_str(&block);
                    }
                    match &spec.php {
                        Some(version) => {
                            // The preset is the decision: a WordPress site with
                            // PHP gets xmlrpc/uploads guards and a login brake.
                            if spec.preset == RewritePreset::Wordpress {
                                out.push_str(&wordpress_hardening(
                                    version,
                                    conf_path(&self.layout.php_socket(&spec.slug))?,
                                    &spec.slug,
                                ));
                            }
                            out.push_str(&php_location(
                                version,
                                conf_path(&self.layout.php_socket(&spec.slug))?,
                            ));
                        }
                        None => out.push_str(
                            "    # PHP sources are never served as plain files\n\
                         \x20   location ~ \\.php$ {\n        return 404;\n    }\n",
                        ),
                    }
                }
                SiteKind::ReverseProxy { upstream } => {
                    // Path rules come first. nginx picks the longest matching
                    // prefix, so `/api/` wins against the catch-all `/`; the
                    // order in the file documents the intent, it does not
                    // decide the match.
                    for route in &spec.routes {
                        out.push_str(&proxy_location(spec, &route.upstream, Some(&route.path)));
                    }
                    out.push_str(&proxy_location(spec, upstream, None));
                }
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
/// One `location` that forwards to `upstream`.
///
/// `path` is the prefix of a path rule; `None` renders the site's catch-all
/// `location /`. HTTP/1.1 is required for two things: WebSocket upgrades and
/// keep-alive to the upstream. Without the upgrade headers nginx falls back to
/// HTTP/1.0 semantics for the connection.
///
/// `proxy_pass` carries no URI part, so nginx forwards the request path
/// unchanged: a rule for `/api/` reaches the upstream as `/api/…`, which is
/// what an application that knows its own base path expects.
fn proxy_location(spec: &SiteSpec, upstream: &Upstream, path: Option<&str>) -> String {
    let location = path.unwrap_or("/");
    let mut block = format!(
        "    # proxy{} -> {authority}\n    location {location} {{\n        proxy_pass http://{authority};\n        proxy_http_version 1.1;\n\
         \x20       proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n\
         \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
         \x20       proxy_set_header X-Forwarded-Proto $scheme;\n",
        if path.is_some() { " path rule" } else { "" },
        authority = upstream.authority(),
    );
    if spec.vhost.websocket {
        block.push_str(
            "        proxy_set_header Upgrade $http_upgrade;\n\
             \x20       proxy_set_header Connection \"upgrade\";\n",
        );
    } else {
        block.push_str(
            "        proxy_set_header Upgrade \"\";\n        proxy_set_header Connection \"\";\n",
        );
    }
    block.push_str(&format!(
        "        proxy_read_timeout {}s;\n        proxy_send_timeout {}s;\n    }}\n",
        spec.vhost.proxy_timeout(),
        spec.vhost.proxy_timeout(),
    ));
    block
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

/// Extra locations a WordPress site gets from its preset.
///
/// Not a switch on purpose: the preset *is* the decision. A site that runs
/// WordPress and picks the WordPress preset wants these rules; a site that wants
/// none picks another preset. Only a PHP site gets them — without PHP there is
/// no `wp-login.php` to brake, and the `\.php$` location already answers 404.
fn wordpress_hardening(version: &PhpVersion, socket: String, slug: &Slug) -> String {
    let mut out = String::from(
        "    # WordPress: XML-RPC is not needed (the REST API is)\n\
         \x20   location = /xmlrpc.php {\n        deny all;\n    }\n\
         \x20   # WordPress: configuration and readme are not content\n\
         \x20   location = /wp-config.php {\n        deny all;\n    }\n\
         \x20   location = /readme.html {\n        deny all;\n    }\n\
         \x20   location = /license.txt {\n        deny all;\n    }\n\
         \x20   # WordPress: uploads are media, never code\n\
         \x20   location ~* ^/wp-content/uploads/.*\\.php$ {\n        deny all;\n    }\n",
    );
    // The login form gets the brake. The block repeats the FastCGI part because
    // an exact match beats the generic `\.php$` location — a `limit_req` line in
    // the generic block would throttle every PHP request of the site.
    out.push_str(&format!(
        "    # WordPress: five login attempts per minute and client\n\
         \x20   location = /wp-login.php {{\n\
         \x20       limit_req zone={zone} burst=10 nodelay;\n\
         \x20       limit_req_status 429;\n\
         \x20       try_files $uri =404;\n\
         \x20       fastcgi_pass \"unix:{socket}\";\n\
         \x20       fastcgi_index index.php;\n",
        zone = panel_core::login_zone_name(slug),
    ));
    for param in FASTCGI_PARAMS {
        out.push_str("        ");
        out.push_str(param);
        out.push('\n');
    }
    out.push_str(&format!(
        "        fastcgi_param  SCRIPT_FILENAME  $document_root$fastcgi_script_name;\n\
         \x20   }}\n    # (PHP {version} through this site's own FPM pool)\n"
    ));
    out
}

/// Does this spec need the `wp-login.php` zone?
///
/// The vhost references the zone and the fragment defines it; asking the same
/// question in both places is what keeps `nginx -t` from failing on an unknown
/// variable.
fn needs_login_zone(spec: &SiteSpec) -> bool {
    matches!(spec.kind, SiteKind::Static)
        && spec.preset == RewritePreset::Wordpress
        && spec.php.is_some()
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

        // The zone file has to be in place before `nginx -t` runs: the vhost
        // references a zone by name.
        let zones = self.sync_limit_zones(spec)?;
        match self.activate(spec, body) {
            Ok(report) => Ok(report),
            Err(err) => {
                if let Err(restore) = self.restore_limit_zones(zones) {
                    tracing::error!(
                        error = %restore,
                        "cannot restore the rate-limit zone file after a failed apply"
                    );
                }
                Err(err)
            }
        }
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
        // The zone definition belongs to the site as well: an orphaned
        // `limit_req_zone` still occupies its shared memory and would collide
        // with the zone of a site created later under the same slug.
        remove_if_exists(&self.layout.limit_fragment(slug))?;
        self.rewrite_limit_zones()?;

        self.test()?;
        self.reload()?;
        Ok(())
    }

    /// Write or delete this site's zone fragment and regenerate the file
    /// `conf.d` loads.
    ///
    /// Returns the previous content of that file (`None` = it did not exist) so
    /// that [`Self::restore_limit_zones`] can undo the change when the vhost
    /// fails `nginx -t`.
    pub fn sync_limit_zones(&self, spec: &SiteSpec) -> Result<Option<String>> {
        let fragment = self.layout.limit_fragment(&spec.slug);

        let zones = spec
            .vhost
            .rate_limit
            .as_ref()
            .map(|limit| limit.zone_definitions(&spec.slug))
            .unwrap_or_default();
        // A `map` also lives in the `http` context, so the user-agent classes
        // travel in the same fragment: one file, one include, no second place a
        // vhost could reference something that is not loaded.
        let maps = spec
            .vhost
            .protection
            .as_ref()
            .filter(|protection| protection.block_scanners)
            .map(|protection| protection.map_definition(&spec.slug))
            .unwrap_or_default();
        // A WordPress site with PHP needs the `wp-login.php` zone; the vhost
        // references it by name, so it has to be defined in the same pass.
        let login = if needs_login_zone(spec) {
            panel_core::login_zone_definition(&spec.slug)
        } else {
            String::new()
        };

        if zones.is_empty() && maps.is_empty() && login.is_empty() {
            remove_if_exists(&fragment)?;
        } else {
            self.require_conf_d()?;
            let body = format!(
                "# managed by kodimans-server-panel - do not edit\n\
                 # rate limits, user-agent classes and the WordPress login brake of site `{slug}`\n\
                 {zones}{maps}{login}",
                slug = spec.slug,
            );
            write_atomic(&fragment, &body)?;
        }

        self.rewrite_limit_zones()
    }

    /// Put the zone file back after a failed apply.
    pub fn restore_limit_zones(&self, previous: Option<String>) -> Result<()> {
        let target = self.layout.limit_zones_conf();
        match previous {
            Some(body) => write_atomic(&target, &body),
            None => remove_if_exists(&target),
        }
    }

    /// Regenerate `<conf_d>/kodimans-limits.conf` from the fragments.
    ///
    /// The daemon only ever sees one site at a time, so the other zones come
    /// from the fragments on disk. Files are read in name order to keep the
    /// generated file stable; with no fragments left the file is removed, and
    /// `nginx -t` still passes because nothing references a zone.
    fn rewrite_limit_zones(&self) -> Result<Option<String>> {
        let target = self.layout.limit_zones_conf();
        let previous = std::fs::read_to_string(&target).ok();

        let mut fragments: Vec<PathBuf> = match std::fs::read_dir(&self.layout.limits) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
                .collect(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(SystemError::io(&self.layout.limits, err)),
        };
        fragments.sort();

        if fragments.is_empty() {
            remove_if_exists(&target)?;
            return Ok(previous);
        }

        let mut body = String::from(
            "# managed by kodimans-server-panel - generated from the rate limits and\n\
             # user-agent classes in the panel, do not edit\n",
        );
        for fragment in fragments {
            let text = std::fs::read_to_string(&fragment)
                .map_err(|err| SystemError::io(&fragment, err))?;
            body.push('\n');
            body.push_str(text.trim_end());
            body.push('\n');
        }

        // Only touch the file when it changes: `nginx -t` reads it and a
        // pointless rewrite would also touch its mtime on every apply.
        if previous.as_deref() != Some(body.as_str()) {
            write_atomic(&target, &body)?;
        }
        Ok(previous)
    }

    /// A zone is only valid inside the `http` block, so the installation's
    /// configuration has to include `conf.d`.
    ///
    /// A sandbox writes that config itself; production reads the distribution's
    /// `nginx.conf` and reports a path instead of rewriting a file that belongs
    /// to the package.
    fn require_conf_d(&self) -> Result<()> {
        if self.config.profile != ProfileKind::Production {
            return Ok(());
        }

        let conf = self.layout.nginx_conf();
        let body = std::fs::read_to_string(&conf).map_err(|err| SystemError::io(&conf, err))?;
        if body.contains("conf.d") {
            return Ok(());
        }

        Err(SystemError::Config(format!(
            "{} does not include `{}/ *.conf`, which is where the rate-limit zones have to be \
             defined; add that include inside the http block",
            conf.display(),
            self.layout.conf_d.display()
        )))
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
    use panel_core::{TlsState, Upstream, VhostOptions};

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

    /// nginx accepts a wildcard in `server_name`; the vhost must carry it
    /// unchanged, and the parent name is a separate entry, not implied.
    #[test]
    fn renders_a_wildcard_server_name_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let spec = SiteSpec::new(
            "Shop",
            "*.example.com",
            vec!["example.com".to_string()],
            SiteKind::Static,
            RewritePreset::None,
        )
        .unwrap();

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(
            out.contains("server_name *.example.com example.com;"),
            "{out}"
        );
        // The directory is named after the slug, not after the wildcard: a `*`
        // must never end up in a path.
        assert!(
            out.contains(&format!(
                "root \"{}/www/shop/current\";",
                dir.path().display()
            )),
            "{out}"
        );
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
    fn a_site_without_csp_sends_no_policy_header() {
        let dir = tempfile::tempdir().unwrap();
        let out = installer_at(dir.path()).render(&static_spec()).unwrap();

        // The header is opt-in: a site that never asked for one must not get a
        // policy that would suddenly block its inline scripts.
        assert!(!out.contains("Content-Security-Policy"), "{out}");
    }

    #[test]
    fn a_site_with_csp_sends_the_rendered_policy() {
        use panel_core::Csp;

        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let mut spec = static_spec();
        spec.vhost.csp = Some(Csp {
            sources: vec!["https://cdn.example.com".to_string()],
            inline_styles: true,
            data_images: true,
            ..Csp::default()
        });

        let out = installer.render(&spec).unwrap();
        assert!(
            out.contains(
                "add_header Content-Security-Policy \"default-src 'self'; \
                 script-src 'self' https://cdn.example.com; \
                 style-src 'self' https://cdn.example.com 'unsafe-inline'; \
                 img-src 'self' https://cdn.example.com data:; \
                 font-src 'self' https://cdn.example.com; \
                 connect-src 'self' https://cdn.example.com; \
                 object-src 'none'; base-uri 'self'; form-action 'self'; \
                 frame-ancestors 'none'\" always;"
            ),
            "{out}"
        );

        // A policy that only allows `'self'` is still a policy.
        let mut strict = static_spec();
        strict.vhost.csp = Some(Csp::default());
        let out = installer.render(&strict).unwrap();
        assert!(
            out.contains("add_header Content-Security-Policy \"default-src 'self';"),
            "{out}"
        );
    }

    #[test]
    fn a_crafted_csp_source_never_reaches_the_vhost() {
        use panel_core::Csp;

        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let mut spec = static_spec();
        // Straight past the form, as an IPC client could send it.
        spec.vhost.csp = Some(Csp {
            sources: vec!["https://cdn.example.com\"; script-src *".to_string()],
            ..Csp::default()
        });

        assert!(installer.render(&spec).is_err());
    }

    #[test]
    fn the_vhost_includes_the_protection_directory_and_exempts_acme() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());

        let out = installer.render(&static_spec()).unwrap();

        // A glob, not a fixed file: nginx accepts a pattern without a match,
        // which is what "protection off" looks like.
        assert!(
            out.contains(&format!(
                "include \"{}/www/demo/protect/*.conf\";",
                dir.path().display()
            )),
            "{out}"
        );
        // The challenge must stay reachable, or a protected site can never get
        // or renew a certificate.
        assert!(out.contains("try_files $uri =404;\n        auth_basic off;\n"));
        // Everything else inherits `auth_basic` from the include.
        assert!(!out.contains("auth_basic \""));
    }

    #[test]
    fn a_wordpress_site_gets_the_preset_hardening() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());

        let mut spec = static_spec();
        spec.preset = RewritePreset::Wordpress;
        spec.php = Some("8.3".parse().unwrap());

        let out = installer.render(&spec).unwrap();
        // XML-RPC off, configuration and readme never served.
        assert!(out.contains("location = /xmlrpc.php {"), "{out}");
        assert!(out.contains("location = /wp-config.php {"), "{out}");
        assert!(out.contains("location = /readme.html {"), "{out}");
        // Uploads never execute code.
        assert!(
            out.contains("location ~* ^/wp-content/uploads/.*\\.php$ {"),
            "{out}"
        );
        // The login form is throttled by its own zone.
        assert!(out.contains("location = /wp-login.php {"), "{out}");
        assert!(
            out.contains("limit_req zone=kodimans_demo_login burst=10 nodelay;"),
            "{out}"
        );
        // The exact match carries the FastCGI block itself.
        assert!(
            out.contains("fastcgi_param  SCRIPT_FILENAME  $document_root$fastcgi_script_name;"),
            "{out}"
        );
        // The WordPress preset still keeps the catch-all rewrite.
        assert!(
            out.contains("try_files $uri $uri/ /index.php?$query_string;"),
            "{out}"
        );
    }

    #[test]
    fn a_wordpress_preset_without_php_gets_no_login_zone() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());

        let mut spec = static_spec();
        spec.preset = RewritePreset::Wordpress;
        // No PHP: the `\.php$` location answers 404, nothing to brake.
        let out = installer.render(&spec).unwrap();
        assert!(!out.contains("wp-login.php"), "{out}");
        assert!(!out.contains("kodimans_demo_login"), "{out}");
        // sync_limit_zones must not write a fragment for it either.
        installer.sync_limit_zones(&spec).unwrap();
        assert!(!installer.layout().limit_fragment(&spec.slug).exists());
    }

    #[test]
    fn a_non_wordpress_site_gets_none_of_that() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = static_spec();
        spec.php = Some("8.3".parse().unwrap());
        // Preset stays `None`.
        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(!out.contains("xmlrpc"), "{out}");
        assert!(!out.contains("wp-login"), "{out}");
        assert!(!out.contains("kodimans_demo_login"), "{out}");
    }

    #[test]
    fn the_wordpress_login_zone_is_written_to_the_http_fragment() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();

        let mut spec = static_spec();
        spec.preset = RewritePreset::Wordpress;
        spec.php = Some("8.3".parse().unwrap());
        installer.sync_limit_zones(&spec).unwrap();

        let fragment = std::fs::read_to_string(layout.limit_fragment(&spec.slug)).unwrap();
        assert!(
            fragment.contains(
                "limit_req_zone $binary_remote_addr zone=kodimans_demo_login:10m rate=5r/m;"
            ),
            "{fragment}"
        );
        let loaded = std::fs::read_to_string(layout.limit_zones_conf()).unwrap();
        assert!(loaded.contains("kodimans_demo_login"), "{loaded}");

        // Switching the preset back removes the zone again.
        spec.preset = RewritePreset::None;
        installer.sync_limit_zones(&spec).unwrap();
        assert!(!layout.limit_fragment(&spec.slug).exists());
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

    /// An imported pair is an ordinary pair on disk: same paths, same
    /// directives, no `acme` locator. Only the renewal stops — that lives in
    /// the panel, not in the vhost.
    #[test]
    fn imported_tls_renders_like_a_pair_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let imported = static_spec().with_tls(TlsState::Imported);

        let err = installer.render(&imported).unwrap_err();
        assert!(err.to_string().contains("certificate"), "got: {err}");

        let cert_dir = installer.layout().cert_dir(&imported.slug);
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("fullchain.pem"), "cert").unwrap();
        std::fs::write(cert_dir.join("privkey.pem"), "key").unwrap();

        let out = installer.render(&imported).unwrap();
        assert!(out.contains("listen 18443 ssl;"));
        assert!(out.contains(&format!(
            "ssl_certificate \"{}/fullchain.pem\";",
            cert_dir.display()
        )));
        assert!(out.contains(&format!(
            "ssl_certificate_key \"{}/privkey.pem\";",
            cert_dir.display()
        )));
        // The pair is used as-is; renewal state lives in the panel (`acme.json`
        // next to the chain), so the vhost of an imported pair looks like a
        // self-signed one.
        assert!(out.contains("return 301 https://$host$request_uri;"));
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

    // ------------------------------------------------------- vhost options --

    #[test]
    fn a_static_site_gets_no_asset_cache_unless_asked() {
        let dir = tempfile::tempdir().unwrap();
        let out = installer_at(dir.path()).render(&static_spec()).unwrap();
        assert!(!out.contains("immutable"), "{out}");
        assert!(!out.contains("client_max_body_size"), "{out}");
    }

    #[test]
    fn assets_cache_and_upload_limit_reach_the_vhost() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            assets_cache: true,
            max_body_mb: Some(64),
            ..VhostOptions::default()
        });

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(out.contains("client_max_body_size 64m;"), "{out}");
        assert!(out.contains("expires 7d;"), "{out}");
        assert!(out.contains("Cache-Control \"public, immutable\""), "{out}");
        // The catch-all location still comes first, so `try_files` stays the
        // rule for everything that is not an asset.
        let root_at = out.find("location / {").expect("catch-all");
        let assets_at = out.find("location ~*").expect("asset rule");
        assert!(root_at < assets_at, "{out}");
    }

    #[test]
    fn websocket_headers_are_the_default_and_can_be_switched_off() {
        let dir = tempfile::tempdir().unwrap();
        let proxy = SiteSpec::new(
            "App",
            "app.example.com",
            Vec::new(),
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap();

        let out = installer_at(dir.path()).render(&proxy).unwrap();
        assert!(
            out.contains("proxy_set_header Upgrade $http_upgrade;"),
            "{out}"
        );
        assert!(
            out.contains("proxy_set_header Connection \"upgrade\";"),
            "{out}"
        );
        assert!(out.contains("proxy_read_timeout 60s;"), "{out}");

        let plain = proxy.clone().with_vhost(VhostOptions {
            websocket: false,
            timeout_secs: Some(120),
            ..VhostOptions::default()
        });
        let out = installer_at(dir.path()).render(&plain).unwrap();
        assert!(!out.contains("$http_upgrade"), "{out}");
        assert!(out.contains("proxy_set_header Connection \"\";"), "{out}");
        assert!(out.contains("proxy_read_timeout 120s;"), "{out}");
        assert!(out.contains("proxy_send_timeout 120s;"), "{out}");
    }

    #[test]
    fn a_redirect_replaces_the_site_but_keeps_the_acme_path() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            redirect: Some(
                panel_core::Redirect::parse("https://neu.example.com$request_uri", true).unwrap(),
            ),
            ..VhostOptions::default()
        });

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(
            out.contains("return 301 https://neu.example.com$request_uri;"),
            "{out}"
        );
        // The site itself is not served any more …
        assert!(!out.contains("try_files $uri $uri/"), "{out}");
        assert!(!out.contains("location ~ \\.php$"), "{out}");
        // … but the challenge stays local, or the certificate would expire.
        assert!(
            out.contains("location ^~ /.well-known/acme-challenge/ {"),
            "{out}"
        );
        assert!(out.contains("deny all;"), "{out}");
    }

    #[test]
    fn a_temporary_redirect_answers_302() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            redirect: Some(panel_core::Redirect::parse("http://alt.example.com", false).unwrap()),
            ..VhostOptions::default()
        });
        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(out.contains("return 302 http://alt.example.com;"), "{out}");
    }

    #[test]
    fn hotlink_protection_shares_the_asset_location_with_the_cache() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            assets_cache: true,
            hotlink: true,
            ..VhostOptions::default()
        });

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(
            out.contains("valid_referers none blocked server_names;"),
            "{out}"
        );
        assert!(out.contains("if ($invalid_referer) {"), "{out}");
        assert!(out.contains("return 403;"), "{out}");
        assert!(out.contains("expires 7d;"), "{out}");
        // One location only: two regex locations for the same list would shadow
        // each other.
        assert_eq!(out.matches("location ~*").count(), 1, "{out}");
        // The referer check comes before the cache header, inside the block.
        let referer_at = out.find("valid_referers").unwrap();
        let cache_at = out.find("expires 7d;").unwrap();
        assert!(referer_at < cache_at, "{out}");
    }

    #[test]
    fn hotlink_protection_alone_adds_no_cache_header() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            hotlink: true,
            ..VhostOptions::default()
        });
        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(out.contains("valid_referers"), "{out}");
        assert!(!out.contains("expires 7d;"), "{out}");
    }

    #[test]
    fn the_vhost_column_survives_a_serde_roundtrip() {
        let vhost = VhostOptions {
            websocket: false,
            assets_cache: true,
            max_body_mb: Some(512),
            timeout_secs: Some(30),
            ..VhostOptions::default()
        };
        let spec = static_spec().with_vhost(vhost.clone());
        let json = serde_json::to_string(&spec).unwrap();
        assert!(json.contains("\"vhost\""), "{json}");
        let back: SiteSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back.vhost, vhost);

        // A spec without the field keeps the historical behaviour (WebSocket on).
        let mut value = serde_json::to_value(&spec).unwrap();
        value.as_object_mut().unwrap().remove("vhost");
        let without: SiteSpec = serde_json::from_value(value).unwrap();
        assert_eq!(without.vhost, VhostOptions::default());
        assert!(without.vhost.websocket);
    }

    #[test]
    fn path_rules_render_before_the_catch_all() {
        use panel_core::ProxyRoute;

        let dir = tempfile::tempdir().unwrap();
        let mut spec = SiteSpec::new(
            "App",
            "app.example.com",
            Vec::new(),
            SiteKind::ReverseProxy {
                upstream: Upstream::parse("127.0.0.1:3000").unwrap(),
            },
            RewritePreset::None,
        )
        .unwrap();
        spec.routes = vec![
            ProxyRoute::parse("/api/", "127.0.0.1:9000").unwrap(),
            ProxyRoute::parse("/ws/", "127.0.0.1:9001").unwrap(),
        ];

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(
            out.contains("location /api/ {\n        proxy_pass http://127.0.0.1:9000;"),
            "{out}"
        );
        assert!(
            out.contains("location /ws/ {\n        proxy_pass http://127.0.0.1:9001;"),
            "{out}"
        );
        // `proxy_pass` without a URI part keeps the request path.
        assert!(!out.contains("proxy_pass http://127.0.0.1:9000/"), "{out}");
        // Every rule sits in front of the catch-all, like the file reads.
        let api = out.find("location /api/").unwrap();
        let ws = out.find("location /ws/").unwrap();
        let root = out.find("location / {").unwrap();
        assert!(api < ws && ws < root, "{out}");
        // A rule forwards WebSocket upgrades like the main target.
        assert!(
            out.matches("proxy_set_header Upgrade $http_upgrade;")
                .count()
                == 3
        );
    }

    #[test]
    fn a_proxy_without_path_rules_renders_one_catch_all() {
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
        assert_eq!(out.matches("location /").count(), 1, "{out}");
        assert!(!out.contains("path rule"), "{out}");
    }

    #[test]
    fn a_path_rule_on_a_static_site_is_refused() {
        use panel_core::ProxyRoute;

        let dir = tempfile::tempdir().unwrap();
        let mut spec = static_spec();
        spec.routes = vec![ProxyRoute::parse("/api/", "127.0.0.1:9000").unwrap()];

        let err = installer_at(dir.path()).render(&spec).unwrap_err();
        assert!(err.to_string().contains("reverse proxy"), "{err}");
    }

    #[test]
    fn a_rate_limit_reaches_the_vhost_as_429() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            rate_limit: Some(RateLimit {
                rps: 5,
                burst: 10,
                conns: Some(8),
            }),
            ..VhostOptions::default()
        });

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(
            out.contains("limit_req zone=kodimans_demo_req burst=10 nodelay;"),
            "{out}"
        );
        assert!(out.contains("limit_req_status 429;"), "{out}");
        assert!(out.contains("limit_conn kodimans_demo_conn 8;"), "{out}");
        assert!(out.contains("limit_conn_status 429;"), "{out}");
        // The zone itself belongs to the http context and never to the vhost.
        assert!(!out.contains("limit_req_zone"), "{out}");
        assert!(!out.contains("limit_conn_zone"), "{out}");
    }

    #[test]
    fn a_rate_limit_without_connections_leaves_limit_conn_out() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            rate_limit: Some(RateLimit {
                rps: 1,
                burst: 0,
                conns: None,
            }),
            ..VhostOptions::default()
        });

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(
            out.contains("limit_req zone=kodimans_demo_req burst=0 nodelay;"),
            "{out}"
        );
        assert!(!out.contains("limit_conn "), "{out}");
    }

    #[test]
    fn a_site_without_a_rate_limit_gets_no_limit_directives() {
        let dir = tempfile::tempdir().unwrap();
        let out = installer_at(dir.path()).render(&static_spec()).unwrap();
        assert!(!out.contains("limit_req"), "{out}");
        assert!(!out.contains("limit_conn"), "{out}");
        assert!(!out.contains("limit_rate"), "{out}");
    }

    #[test]
    fn a_bandwidth_limit_becomes_limit_rate() {
        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            bandwidth_kbps: Some(512),
            ..VhostOptions::default()
        });

        let out = installer_at(dir.path()).render(&spec).unwrap();
        // A bare number would be bytes per second; `k` is the KiB the form
        // promises.
        assert!(out.contains("limit_rate 512k;"), "{out}");
        // The throttle is one directive in the server block and needs no zone
        // in the `http` context, so it must not drag `limit_req` along.
        assert!(!out.contains("limit_req"), "{out}");
    }

    #[test]
    fn protection_switches_reach_the_vhost() {
        use panel_core::Protection;

        let dir = tempfile::tempdir().unwrap();
        let spec = static_spec().with_vhost(VhostOptions {
            protection: Some(Protection {
                methods: true,
                guard_paths: true,
                block_scanners: false,
            }),
            ..VhostOptions::default()
        });

        let out = installer_at(dir.path()).render(&spec).unwrap();
        assert!(
            out.contains("if ($request_method !~ ^(GET|HEAD|POST|OPTIONS)$) {"),
            "{out}"
        );
        assert!(out.contains("return 405;"), "{out}");
        // Configuration dumps and backup archives are refused before a file is
        // looked up; the dotfile rule keeps covering `.env` and `.git`.
        assert!(out.contains("wp-config\\.php"), "{out}");
        assert!(out.contains("deny all;"), "{out}");
        // No scanner map is referenced when the switch is off — a variable that
        // is not defined would fail `nginx -t`.
        assert!(!out.contains("kodimans_scanner_demo"), "{out}");
    }

    #[test]
    fn a_site_without_protection_gets_no_protection_directives() {
        let dir = tempfile::tempdir().unwrap();
        let out = installer_at(dir.path()).render(&static_spec()).unwrap();
        assert!(!out.contains("Website-Schutz"), "{out}");
        assert!(!out.contains("request_method"), "{out}");
        assert!(!out.contains("kodimans_scanner"), "{out}");
        assert!(!out.contains("wp-config"), "{out}");
    }

    #[test]
    fn the_scanner_map_is_written_to_the_http_fragment() {
        use panel_core::Protection;

        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();
        let spec = static_spec().with_vhost(VhostOptions {
            protection: Some(Protection {
                methods: false,
                guard_paths: false,
                block_scanners: true,
            }),
            ..VhostOptions::default()
        });

        installer.sync_limit_zones(&spec).unwrap();

        let fragment = std::fs::read_to_string(layout.limit_fragment(&spec.slug)).unwrap();
        assert!(
            fragment.contains("map $http_user_agent $kodimans_scanner_demo {"),
            "{fragment}"
        );
        // An empty `User-Agent` arrives as `-`, both spellings are refused.
        assert!(fragment.contains("\"\" 1;"), "{fragment}");
        assert!(fragment.contains("\"-\" 1;"), "{fragment}");
        for needle in Protection::SCANNERS {
            assert!(
                fragment.contains(&format!("~*{needle} 1;")),
                "{needle} missing in {fragment}"
            );
        }

        let loaded = std::fs::read_to_string(layout.limit_zones_conf()).unwrap();
        assert!(loaded.contains("kodimans_scanner_demo"), "{loaded}");

        // Turning the switch off removes the fragment and with it the map.
        let cleared = spec.clone().with_vhost(VhostOptions::default());
        installer.sync_limit_zones(&cleared).unwrap();
        assert!(!layout.limit_fragment(&spec.slug).exists());
        let loaded = std::fs::read_to_string(layout.limit_zones_conf()).unwrap_or_default();
        assert!(!loaded.contains("kodimans_scanner_demo"), "{loaded}");
    }

    fn limited(name: &str, domain: &str, rps: u32) -> SiteSpec {
        let spec = SiteSpec::new(
            name,
            domain,
            Vec::new(),
            SiteKind::Static,
            RewritePreset::None,
        )
        .unwrap();
        spec.with_vhost(VhostOptions {
            rate_limit: Some(RateLimit {
                rps,
                burst: 10,
                conns: Some(5),
            }),
            ..VhostOptions::default()
        })
    }

    #[test]
    fn sync_limit_zones_writes_the_fragment_and_the_loaded_file() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();

        let spec = limited("Demo", "example.com", 5);
        let previous = installer.sync_limit_zones(&spec).unwrap();
        assert_eq!(previous, None, "the file did not exist before");

        let fragment = std::fs::read_to_string(layout.limit_fragment(&spec.slug)).unwrap();
        assert!(
            fragment.contains("zone=kodimans_demo_req:10m rate=5r/s;"),
            "{fragment}"
        );
        assert!(
            fragment.contains("zone=kodimans_demo_conn:10m;"),
            "{fragment}"
        );

        let loaded = std::fs::read_to_string(layout.limit_zones_conf()).unwrap();
        assert!(
            loaded.contains("# managed by kodimans-server-panel"),
            "{loaded}"
        );
        assert!(
            loaded.contains("zone=kodimans_demo_req:10m rate=5r/s;"),
            "{loaded}"
        );
    }

    #[test]
    fn sync_limit_zones_collects_every_site() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();

        installer
            .sync_limit_zones(&limited("Demo", "example.com", 5))
            .unwrap();
        installer
            .sync_limit_zones(&limited("Shop", "shop.example", 20))
            .unwrap();

        let loaded = std::fs::read_to_string(layout.limit_zones_conf()).unwrap();
        assert!(
            loaded.contains("zone=kodimans_demo_req:10m rate=5r/s;"),
            "{loaded}"
        );
        assert!(
            loaded.contains("zone=kodimans_shop_req:10m rate=20r/s;"),
            "{loaded}"
        );
    }

    #[test]
    fn switching_the_limit_off_removes_fragment_and_file() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();

        let spec = limited("Demo", "example.com", 5);
        installer.sync_limit_zones(&spec).unwrap();
        assert!(layout.limit_zones_conf().is_file());

        // The same site, now unlimited: both the fragment and the generated
        // file go away, otherwise an orphaned zone would linger in `conf.d`.
        let plain = static_spec();
        installer.sync_limit_zones(&plain).unwrap();
        assert!(!layout.limit_fragment(&plain.slug).exists());
        assert!(!layout.limit_zones_conf().exists());

        // One site keeps its limit when another is switched off.
        installer
            .sync_limit_zones(&limited("Shop", "shop.example", 7))
            .unwrap();
        installer.sync_limit_zones(&plain).unwrap();
        let loaded = std::fs::read_to_string(layout.limit_zones_conf()).unwrap();
        assert!(loaded.contains("kodimans_shop_req"), "{loaded}");
        assert!(!loaded.contains("kodimans_demo_req"), "{loaded}");
    }

    #[test]
    fn restore_limit_zones_puts_the_previous_file_back() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();

        installer
            .sync_limit_zones(&limited("Demo", "example.com", 5))
            .unwrap();
        let before = std::fs::read_to_string(layout.limit_zones_conf()).unwrap();

        // A later change (another site) replaces the file; the saved copy is
        // what a failed apply has to restore.
        let saved = installer
            .sync_limit_zones(&limited("Shop", "shop.example", 9))
            .unwrap();
        assert_eq!(saved.as_deref(), Some(before.as_str()));

        installer.restore_limit_zones(saved).unwrap();
        assert_eq!(
            std::fs::read_to_string(layout.limit_zones_conf()).unwrap(),
            before
        );

        // With nothing before, the restore removes the file.
        installer.restore_limit_zones(None).unwrap();
        assert!(!layout.limit_zones_conf().exists());
    }

    #[test]
    fn bootstrap_writes_the_conf_d_include_and_refreshes_an_old_sandbox() {
        let dir = tempfile::tempdir().unwrap();
        let installer = installer_at(dir.path());
        let layout = installer.layout().clone();

        installer.bootstrap().unwrap();
        let conf = std::fs::read_to_string(layout.nginx_conf()).unwrap();
        assert!(
            conf.contains(&format!(
                "include \"{}/conf.d/*.conf\";",
                layout.conf.display()
            )),
            "{conf}"
        );

        // A root config written before the include existed is updated in place.
        let old = "# managed by kodimans-server-panel - generated file, do not edit\n\
                   http { include \"conf/sites-enabled/*.conf\"; }\n";
        std::fs::write(layout.nginx_conf(), old).unwrap();
        installer.bootstrap().unwrap();
        let conf = std::fs::read_to_string(layout.nginx_conf()).unwrap();
        assert!(conf.contains("conf.d/*.conf"), "{conf}");

        // A config that is not ours stays untouched.
        std::fs::write(layout.nginx_conf(), "events {}\nhttp {}\n").unwrap();
        installer.bootstrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(layout.nginx_conf()).unwrap(),
            "events {}\nhttp {}\n"
        );
    }
}
