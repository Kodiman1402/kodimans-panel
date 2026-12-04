//! `Request::SiteScan`: site directories that exist on disk but may be missing
//! from the panel's inventory.
//!
//! The scan is read-only and never touches `/var/www`: it lists the site
//! directories, reads the vhost `paneld` wrote itself and asks the certificate
//! module what sits in `<ssl>/<slug>`. Importing a hit is a database insert in
//! `panel-web` — the site is already serving, so nothing is rendered again.

use std::path::Path;

use panel_core::Slug;
use panel_ipc::{Response, ScannedSite};
use panel_system::Layout;

use crate::certificates;

/// Site directories below `<www>`, sorted by slug.
///
/// A directory counts as a site when it is a real directory with a valid slug
/// name and a `releases/` child — the layout every deploy produces. Stray
/// directories (a leftover `dist`, a hand-made directory without releases)
/// are ignored instead of guessed at.
pub fn scan(layout: &Layout) -> Vec<ScannedSite> {
    let mut sites = Vec::new();
    let entries = match std::fs::read_dir(&layout.www) {
        Ok(entries) => entries,
        // No `/var/www` yet: a fresh install has nothing to import.
        Err(_) => return sites,
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(slug) = Slug::parse(name) else {
            continue;
        };
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let releases_dir = layout.releases(&slug);
        if !releases_dir.is_dir() {
            continue;
        }

        let conf = std::fs::read_to_string(layout.site_config(&slug)).unwrap_or_default();
        let upstream = proxy_pass(&conf);
        let tls = if conf.contains("ssl_certificate") {
            // Both panel issuers write the same file pair; only the
            // certificate itself can tell a self-signed pair apart.
            // Only the pair itself is asked for here; the dns-01 facts are not
            // rendered on this page, so no issuer is passed.
            match certificates::status(layout, None, slug.as_str()) {
                Response::Certificate(report) if report.self_signed => "self_signed",
                _ => "acme",
            }
        } else {
            "plain"
        };

        sites.push(ScannedSite {
            slug: slug.to_string(),
            domains: server_names(&conf),
            kind: if upstream.is_some() {
                "reverse_proxy"
            } else {
                "static"
            }
            .to_string(),
            upstream,
            tls: tls.to_string(),
            php: php_version(&conf),
            releases: release_count(&releases_dir),
            active: active_release(&layout.current_link(&slug)),
        });
    }

    sites.sort_by(|a, b| a.slug.cmp(&b.slug));
    sites
}

/// Domains of the first `server_name` directive.
///
/// The panel renders one line per server block and both blocks carry the same
/// names, so the first hit is the whole answer. `_` is nginx's placeholder for
/// "no host matches" and is not a domain.
pub(crate) fn server_names(conf: &str) -> Vec<String> {
    for line in conf.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("server_name") else {
            continue;
        };
        return rest
            .trim()
            .trim_end_matches(';')
            .split_whitespace()
            .filter(|name| !name.is_empty() && *name != "_")
            .map(str::to_string)
            .collect();
    }
    Vec::new()
}

/// Target of a `proxy_pass` directive, if the vhost proxies.
fn proxy_pass(conf: &str) -> Option<String> {
    conf.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("proxy_pass")?.trim();
        let target = rest.trim_end_matches(';').trim();
        (!target.is_empty()).then(|| target.to_string())
    })
}

/// PHP version from the FPM socket path (`.../php8.3-fpm-<slug>.sock`).
///
/// A bare `php` or a path without the `-fpm` suffix is not a version: the
/// import must not invent a pool name that does not exist.
fn php_version(conf: &str) -> Option<String> {
    for line in conf.lines() {
        // One line can hold more than one `php` (`/run/php/php8.3-fpm-…`), so
        // every occurrence is a candidate, not just the first.
        for (index, _) in line.match_indices("php") {
            let rest = &line[index + "php".len()..];
            let version: String = rest
                .chars()
                .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
                .collect();
            if !version.is_empty() && rest[version.len()..].starts_with("-fpm") {
                return Some(version);
            }
        }
    }
    None
}

/// Number of release directories; files such as `.keep` do not count.
fn release_count(dir: &Path) -> u32 {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
                .count() as u32
        })
        .unwrap_or(0)
}

/// Name of the release `current` points at, if the link resolves.
fn active_release(link: &Path) -> Option<String> {
    std::fs::read_link(link).ok().and_then(|target| {
        target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::ProfileKind;

    fn layout() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();
        (dir, layout)
    }

    /// Create `<www>/<slug>/releases/<names>` plus a `current` link and a vhost.
    fn plant(layout: &Layout, slug: &str, conf: &str, releases: &[&str]) {
        let slug = Slug::parse(slug).unwrap();
        let root = layout.site_root(&slug);
        std::fs::create_dir_all(layout.releases(&slug)).unwrap();
        for release in releases {
            std::fs::create_dir_all(layout.releases(&slug).join(release)).unwrap();
        }
        if let Some(last) = releases.last() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(layout.releases(&slug).join(last), root.join("current"))
                .unwrap();
        }
        std::fs::write(layout.site_config(&slug), conf).unwrap();
    }

    const PHP_VHOST: &str = "\
server {
    listen 80;
    server_name example.com www.example.com;

    location ~ \\.php$ {
        fastcgi_pass unix:/run/php/php8.3-fpm-demo.sock;
    }
}
";

    #[test]
    fn scan_reads_domains_php_and_releases() {
        let (_dir, layout) = layout();
        plant(&layout, "demo", PHP_VHOST, &["2026-11-01", "2026-11-02"]);

        let sites = scan(&layout);
        assert_eq!(sites.len(), 1);
        let site = &sites[0];
        assert_eq!(site.slug, "demo");
        assert_eq!(site.domains, vec!["example.com", "www.example.com"]);
        assert_eq!(site.kind, "static");
        assert_eq!(site.upstream, None);
        assert_eq!(site.tls, "plain");
        assert_eq!(site.php.as_deref(), Some("8.3"));
        assert_eq!(site.releases, 2);
        assert_eq!(site.active.as_deref(), Some("2026-11-02"));
    }

    #[test]
    fn scan_skips_directories_that_are_not_sites() {
        let (_dir, layout) = layout();
        // No releases directory: a stray directory, not a deployed site.
        std::fs::create_dir_all(layout.www.join("stray")).unwrap();
        // Not a slug at all.
        std::fs::create_dir_all(layout.www.join(".staging")).unwrap();
        // A file instead of a directory.
        std::fs::write(layout.www.join("file"), "x").unwrap();

        assert!(scan(&layout).is_empty());
    }

    #[test]
    fn scan_reports_a_reverse_proxy() {
        let (_dir, layout) = layout();
        plant(
            &layout,
            "app",
            "server {\n    server_name app.example.com;\n    location / {\n        proxy_pass http://127.0.0.1:3000;\n    }\n}\n",
            &["2026-11-02"],
        );

        let site = &scan(&layout)[0];
        assert_eq!(site.kind, "reverse_proxy");
        assert_eq!(site.upstream.as_deref(), Some("http://127.0.0.1:3000"));
        assert_eq!(site.php, None);
    }

    #[test]
    fn scan_survives_a_missing_vhost() {
        let (_dir, layout) = layout();
        let slug = Slug::parse("orphan").unwrap();
        std::fs::create_dir_all(layout.releases(&slug).join("2026-11-01")).unwrap();

        let site = &scan(&layout)[0];
        assert_eq!(site.slug, "orphan");
        assert!(site.domains.is_empty());
        assert_eq!(site.tls, "plain");
        assert_eq!(site.active, None, "no current link was planted");
        assert_eq!(site.releases, 1);
    }

    #[test]
    fn server_names_skips_the_placeholder() {
        assert_eq!(server_names("server_name _;"), Vec::<String>::new());
        assert_eq!(
            server_names("  server_name a.example.com  b.example.com ;\n"),
            vec!["a.example.com", "b.example.com"]
        );
        assert!(server_names("proxy_pass http://x;").is_empty());
    }

    #[test]
    fn a_bare_php_path_is_not_a_version() {
        assert_eq!(php_version("root /var/www/php;"), None);
        assert_eq!(php_version("fastcgi_param PHP_VALUE x;"), None);
        assert_eq!(
            php_version("fastcgi_pass unix:/run/php/php8.3-fpm-demo.sock;").as_deref(),
            Some("8.3")
        );
    }
}
