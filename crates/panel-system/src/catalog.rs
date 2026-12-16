//! Apps the panel ships itself: the one-click half of `/docker`.
//!
//! `docker_templates` in `panel.toml` stays the place for an operator's own
//! containers. This catalog is the answer to "after the installation a button
//! should be enough": a handful of images that run without credentials, so a
//! fresh host can prove its docker daemon with one click.
//!
//! What needs a password (databases, anything with an admin login) does not
//! belong here: a plaintext secret in the panel's source is worse than a
//! missing button, and `panel.toml` is the file an operator already guards.
//!
//! Every entry goes through the same gates as a template from `panel.toml`
//! ([`crate::docker::valid_image`], [`crate::docker::valid_publish`],
//! [`crate::docker::valid_container_path`], [`crate::docker::valid_env`]) —
//! as a test, not as trust: `catalog_entries_pass_the_template_rules` walks the
//! whole list in `cargo test`.

use crate::config::DockerTemplate;

/// One app `/docker` can install with a single click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App {
    /// Identifier in the form, in the request and in the derived container
    /// name (`nginx`); must pass [`crate::docker::valid_name`].
    pub slug: &'static str,
    /// Heading of the card.
    pub title: &'static str,
    /// One sentence: what the container is for, and where its data lands.
    pub summary: &'static str,
    /// Image without a tag (`nginx`).
    pub image: &'static str,
    /// Tag the form uses when it leaves its field empty.
    pub tag: Option<&'static str>,
    /// Published ports, each bound to `127.0.0.1` — docker publishes past
    /// `ufw`, and the panel does not open a port it cannot show.
    pub ports: &'static [&'static str],
    /// Container paths that get a directory below `<root>/docker/<name>`.
    pub volumes: &'static [&'static str],
    /// `KEY=value` pairs — no secrets, see the module docs.
    pub env: &'static [&'static str],
}

impl App {
    /// `nginx:alpine`, as the card shows it.
    pub fn image_with_tag(&self) -> String {
        match self.tag {
            Some(tag) if !tag.is_empty() => format!("{}:{}", self.image, tag),
            _ => format!("{}:latest", self.image),
        }
    }

    /// The same shape a `[[docker_templates]]` entry has.
    ///
    /// [`crate::docker::Docker::create`] therefore takes one path for both
    /// sources: a catalog app is a template that happens to live in the binary
    /// instead of in `panel.toml`.
    pub fn template(&self) -> DockerTemplate {
        DockerTemplate {
            name: self.slug.to_string(),
            image: self.image.to_string(),
            tag: self.tag.map(str::to_string),
            ports: self.ports.iter().map(|port| port.to_string()).collect(),
            volumes: self.volumes.iter().map(|path| path.to_string()).collect(),
            env: self.env.iter().map(|pair| pair.to_string()).collect(),
        }
    }
}

/// The apps the panel brings along, in the order the page shows them.
///
/// Ports are deliberately the well-known ones: the card names them, and a
/// container the operator already runs on that port makes `docker run` say so
/// in the flash message. Nothing here restarts, mounts a host path or asks for
/// privileges — a catalog entry cannot become root, because the fields it has
/// are the fields a template has.
pub const APPS: &[App] = &[
    App {
        slug: "nginx",
        title: "nginx",
        summary: "Optionaler nginx-Webserver im Docker-Container. Das Panel nutzt \
                  bereits den auf dem Server installierten nginx und benötigt \
                  diesen Container nicht. Die Dateien der Startseite liegen im \
                  Datenverzeichnis des Panels unter docker/<name>/1.",
        image: "nginx",
        tag: Some("alpine"),
        ports: &["127.0.0.1:8080:80"],
        volumes: &["/usr/share/nginx/html"],
        env: &[],
    },
    App {
        slug: "redis",
        title: "Redis",
        summary: "Cache und Warteschlange; die Daten liegen im Datenverzeichnis \
                  des Panels unter `docker/<name>/1`.",
        image: "redis",
        tag: Some("alpine"),
        ports: &["127.0.0.1:6379:6379"],
        volumes: &["/data"],
        env: &[],
    },
    App {
        slug: "adminer",
        title: "Adminer",
        summary: "Weboberfläche für MySQL, MariaDB und PostgreSQL — der \
                  Datenbankserver wird im Login eingetragen.",
        image: "adminer",
        tag: None,
        ports: &["127.0.0.1:8081:8080"],
        volumes: &[],
        env: &[],
    },
    App {
        slug: "whoami",
        title: "whoami",
        summary: "Antwortet mit den Kopfzeilen der Anfrage — der kürzeste Weg \
                  zu prüfen, ob ein Proxy vorne ankommt.",
        image: "traefik/whoami",
        tag: None,
        ports: &["127.0.0.1:8082:80"],
        volumes: &[],
        env: &[],
    },
];

/// The app with this slug, if the panel ships one.
pub fn get(slug: &str) -> Option<&'static App> {
    APPS.iter().find(|app| app.slug == slug)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The catalog is code, not configuration: nothing validates it at
    /// `paneld` start, so `cargo test` has to. A typo here would be a button
    /// that always fails with a docker error nobody can act on.
    #[test]
    fn catalog_entries_pass_the_template_rules() {
        assert!(!APPS.is_empty());
        for app in APPS {
            assert!(crate::docker::valid_name(app.slug), "slug `{}`", app.slug);
            assert!(!app.title.trim().is_empty(), "title of `{}`", app.slug);
            assert!(!app.summary.trim().is_empty(), "summary of `{}`", app.slug);
            let template = app.template();
            assert_eq!(template.name, app.slug);
            if let Err(err) = template.validate() {
                panic!(
                    "catalog app `{}` would be refused in panel.toml: {err}",
                    app.slug
                );
            }
        }
    }

    /// Two apps with one slug would make `get` depend on the order, and the
    /// page would show two identical cards.
    #[test]
    fn slugs_are_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for app in APPS {
            assert!(
                seen.insert(app.slug),
                "`{}` is in the catalog twice",
                app.slug
            );
        }
    }

    /// The promise the card makes: a published port is reachable on localhost
    /// only. Docker writes its own iptables chain, so `0.0.0.0` would be an
    /// open port the firewall page cannot see.
    #[test]
    fn nothing_publishes_beyond_localhost() {
        for app in APPS {
            for port in app.ports {
                assert!(
                    port.starts_with("127.0.0.1:"),
                    "`{}` publishes `{port}` — only localhost is allowed",
                    app.slug
                );
            }
        }
    }

    #[test]
    fn get_finds_the_shipped_apps() {
        assert_eq!(get("nginx").map(|app| app.image), Some("nginx"));
        assert_eq!(
            get("nginx").map(|app| app.image_with_tag()).as_deref(),
            Some("nginx:alpine")
        );
        assert!(get("gibt-es-nicht").is_none());
    }
}
