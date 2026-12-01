use std::path::PathBuf;

use panel_core::Slug;

use crate::config::ProfileKind;

/// Every path the panel touches, derived from `root` + profile.
///
/// Keeping this in one place means the web layer, the daemon and the CLI can
/// never disagree about where a site lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub profile: ProfileKind,
    pub root: PathBuf,
    pub nginx_prefix: PathBuf,
    pub conf: PathBuf,
    pub sites_available: PathBuf,
    pub sites_enabled: PathBuf,
    pub logs: PathBuf,
    pub tmp: PathBuf,
    pub www: PathBuf,
    pub ssl: PathBuf,
    pub repos: PathBuf,
    pub run: PathBuf,
    /// Directory the FPM pools create their sockets in
    /// (`/run/php` in production, `<root>/run/php` in a sandbox).
    pub php_run: PathBuf,
    /// Staging directory for uploads (`root/uploads`, `0700`).
    pub uploads: PathBuf,
    /// Directory for the per-site cron files. Production uses `/etc/cron.d`
    /// (cron only reads that directory); a sandbox keeps them below `root` so
    /// that tests never touch the host's cron table.
    pub cron_dir: PathBuf,
    /// Directory for the cron output of each site. Kept apart from nginx's logs
    /// (`/var/log/kodimans` in production) because the jobs run as the site's
    /// user and nginx's log directory belongs to root:adm.
    pub cron_logs: PathBuf,
    pub db: PathBuf,
    /// Deploy keys and the pinned `known_hosts` for `ssh://` sources
    /// (`<root>/git`: `0711` so the UI can `stat` a key, keys themselves `0600`).
    /// Kept apart from the database so that a backup of one is not a backup of
    /// the other by accident.
    pub git: PathBuf,
}

impl Layout {
    pub fn new(root: PathBuf, profile: ProfileKind) -> Self {
        let (nginx_prefix, www, ssl, run) = match profile {
            ProfileKind::Production => (
                PathBuf::from("/etc/nginx"),
                PathBuf::from("/var/www"),
                PathBuf::from("/etc/paneld/ssl"),
                PathBuf::from("/run/paneld"),
            ),
            ProfileKind::Dev | ProfileKind::LocalNginx => (
                root.join("nginx"),
                root.join("www"),
                root.join("certs"),
                root.join("run"),
            ),
        };

        let conf = match profile {
            // /etc/nginx holds nginx.conf and the site directories directly.
            ProfileKind::Production => nginx_prefix.clone(),
            ProfileKind::Dev | ProfileKind::LocalNginx => nginx_prefix.join("conf"),
        };

        // nginx writes the vhost logs itself. In production they belong in
        // `/var/log/nginx`, where the distribution's logrotate config rotates
        // `*.log`; `<prefix>/logs` would create a directory below `/etc` and
        // leave the panel's logs unrotated.
        let logs = match profile {
            ProfileKind::Production => PathBuf::from("/var/log/nginx"),
            ProfileKind::Dev | ProfileKind::LocalNginx => nginx_prefix.join("logs"),
        };

        // The distribution's php-fpm unit owns `/run/php` (it creates the
        // directory with `RuntimeDirectory=php` and makes `www-data` the socket
        // owner); touching it here would fight systemd.
        let php_run = match profile {
            ProfileKind::Production => PathBuf::from("/run/php"),
            ProfileKind::Dev | ProfileKind::LocalNginx => run.join("php"),
        };

        // cron(8) only reads `/etc/cron.d`; a sandbox keeps its job files below
        // `root` so that a test or a developer run cannot schedule anything.
        let (cron_dir, cron_logs) = match profile {
            ProfileKind::Production => (
                PathBuf::from("/etc/cron.d"),
                PathBuf::from("/var/log/kodimans"),
            ),
            ProfileKind::Dev | ProfileKind::LocalNginx => {
                (root.join("cron.d"), nginx_prefix.join("logs"))
            }
        };

        Self {
            profile,
            db: root.join("panel.db"),
            git: root.join("git"),
            repos: root.join("repos"),
            uploads: root.join("uploads"),
            logs,
            tmp: nginx_prefix.join("tmp"),
            sites_available: conf.join("sites-available"),
            sites_enabled: conf.join("sites-enabled"),
            nginx_prefix,
            conf,
            www,
            ssl,
            run,
            php_run,
            cron_dir,
            cron_logs,
            root,
        }
    }

    /// Root nginx configuration file (only used by dev / local-nginx).
    pub fn nginx_conf(&self) -> PathBuf {
        self.conf.join("nginx.conf")
    }

    /// `sites-available/<slug>.conf`
    pub fn site_config(&self, slug: &Slug) -> PathBuf {
        self.sites_available.join(format!("{slug}.conf"))
    }

    /// `sites-enabled/<slug>.conf` (symlink)
    pub fn enabled_link(&self, slug: &Slug) -> PathBuf {
        self.sites_enabled.join(format!("{slug}.conf"))
    }

    /// `www/<slug>`
    pub fn site_root(&self, slug: &Slug) -> PathBuf {
        self.www.join(slug.as_str())
    }

    /// `<git>/keys/<slug>` — the site's private deploy key (`0600`).
    ///
    /// The public half is `known_hosts`-independent and lives next to it with
    /// the `.pub` suffix.
    pub fn git_key(&self, slug: &Slug) -> PathBuf {
        self.git.join("keys").join(slug.as_str())
    }

    /// `<git>/keys/<slug>.pub` — what the admin pastes into the forge.
    pub fn git_key_public(&self, slug: &Slug) -> PathBuf {
        self.git.join("keys").join(format!("{}.pub", slug.as_str()))
    }

    /// `<git>/known_hosts` — the only host keys `ssh` is allowed to use.
    pub fn git_known_hosts(&self) -> PathBuf {
        self.git.join("known_hosts")
    }

    /// `www/<slug>/releases`
    pub fn releases(&self, slug: &Slug) -> PathBuf {
        self.site_root(slug).join("releases")
    }

    /// `www/<slug>/current` (symlink to the active release)
    pub fn current_link(&self, slug: &Slug) -> PathBuf {
        self.site_root(slug).join("current")
    }

    /// Directory the vhost serves from.
    pub fn docroot(&self, slug: &Slug) -> PathBuf {
        self.current_link(slug)
    }

    /// `certs/<slug>`
    pub fn cert_dir(&self, slug: &Slug) -> PathBuf {
        self.ssl.join(slug.as_str())
    }

    /// `<logs>/<slug>.access.log` — written by the vhost nginx generates.
    pub fn access_log(&self, slug: &Slug) -> PathBuf {
        self.logs.join(format!("{}.access.log", slug.as_str()))
    }

    /// `<logs>/<slug>.error.log`
    pub fn error_log(&self, slug: &Slug) -> PathBuf {
        self.logs.join(format!("{}.error.log", slug.as_str()))
    }

    pub fn socket_path(&self) -> PathBuf {
        self.run.join("paneld.sock")
    }

    pub fn token_path(&self) -> PathBuf {
        self.run.join("ipc.token")
    }

    pub fn pid_file(&self) -> PathBuf {
        self.logs.join("nginx.pid")
    }

    /// `<php_run>/<slug>.sock` — the socket of the site's own FPM pool.
    pub fn php_socket(&self, slug: &Slug) -> PathBuf {
        self.php_run.join(format!("{}.sock", slug.as_str()))
    }

    /// `<logs>/<slug>.php-error.log` — FPM's own error log, separate from
    /// nginx's so that a broken script is visible in the site's log view.
    pub fn php_error_log(&self, slug: &Slug) -> PathBuf {
        self.logs.join(format!("{}.php-error.log", slug.as_str()))
    }

    /// `<cron_dir>/kodimans-<slug>` — the file cron(8) reads.
    ///
    /// The `kodimans-` prefix keeps the panel's jobs apart from the
    /// distribution's (`/etc/cron.d/e2scrub_all`, …) and lets a purge remove
    /// exactly what the panel wrote.
    pub fn cron_file(&self, slug: &Slug) -> PathBuf {
        self.cron_dir.join(format!("kodimans-{}", slug.as_str()))
    }

    /// `<cron_logs>/<slug>.cron.log` — stdout/stderr of the site's jobs.
    pub fn cron_log(&self, slug: &Slug) -> PathBuf {
        self.cron_logs.join(format!("{}.cron.log", slug.as_str()))
    }

    /// Create every directory the panel needs (idempotent).
    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        self.ensure_dirs_for(None)
    }

    /// Like [`Layout::ensure_dirs`], but with `group` allowed to traverse
    /// `run/` so that an unprivileged `panel-web` can read the socket and the
    /// IPC token. Certificates and staged uploads stay `0700`: the UI user has
    /// no business with private keys or half-received archives.
    pub fn ensure_dirs_for(&self, group: Option<u32>) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        for dir in [
            &self.root,
            &self.conf,
            &self.sites_available,
            &self.sites_enabled,
            &self.logs,
            &self.www,
            &self.repos,
            &self.run,
            &self.uploads,
        ] {
            std::fs::create_dir_all(dir)?;
        }

        // `/etc/cron.d` and `/var/log/kodimans` belong to the package: `postinst`
        // creates them and the unit lists them in `ReadWritePaths`, because
        // `ProtectSystem=strict` would otherwise turn a cron save into
        // "Read-only file system". Creating them here as well is idempotent,
        // keeps a dev run and a sandbox working, and turns a path the package
        // forgot into a startup error naming it — instead of a save that fails
        // on a page that still looks fine.
        std::fs::create_dir_all(&self.cron_dir)?;
        std::fs::create_dir_all(&self.cron_logs)?;

        for temp in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"] {
            std::fs::create_dir_all(self.tmp.join(temp))?;
        }

        // A sandbox has no php-fpm unit that could create the socket directory;
        // in production systemd's `RuntimeDirectory=php` owns `/run/php`.
        if self.profile != ProfileKind::Production {
            std::fs::create_dir_all(&self.php_run)?;
        }

        // Certificates, staged uploads and the IPC token are private.
        std::fs::create_dir_all(&self.ssl)?;
        std::fs::set_permissions(&self.ssl, std::fs::Permissions::from_mode(0o700))?;
        std::fs::set_permissions(&self.uploads, std::fs::Permissions::from_mode(0o700))?;

        let run_mode = match group {
            Some(gid) => {
                crate::users::chown_group(&self.run, gid)?;
                0o750
            }
            None => 0o700,
        };
        std::fs::set_permissions(&self.run, std::fs::Permissions::from_mode(run_mode))?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slug() -> Slug {
        Slug::parse("demo").unwrap()
    }

    #[test]
    fn local_profile_keeps_everything_under_root() {
        let root = PathBuf::from("/tmp/rp");
        let layout = Layout::new(root.clone(), ProfileKind::LocalNginx);

        assert_eq!(layout.nginx_prefix, root.join("nginx"));
        assert_eq!(
            layout.sites_available,
            root.join("nginx/conf/sites-available")
        );
        assert_eq!(layout.sites_enabled, root.join("nginx/conf/sites-enabled"));
        assert_eq!(layout.www, root.join("www"));
        assert_eq!(layout.root, root);
        assert_eq!(layout.socket_path(), root.join("run/paneld.sock"));
        assert_eq!(layout.php_run, root.join("run/php"));
        assert_eq!(layout.php_socket(&slug()), root.join("run/php/demo.sock"));
        assert_eq!(
            layout.php_error_log(&slug()),
            root.join("nginx/logs/demo.php-error.log")
        );
        assert_eq!(layout.db, root.join("panel.db"));
        assert_eq!(layout.uploads, root.join("uploads"));
        assert_eq!(layout.cron_dir, root.join("cron.d"));
        assert_eq!(layout.cron_file(&slug()), root.join("cron.d/kodimans-demo"));
        assert_eq!(
            layout.cron_log(&slug()),
            root.join("nginx/logs/demo.cron.log")
        );
        assert!(layout.socket_path().starts_with(&layout.root));
    }

    #[test]
    fn production_profile_uses_system_paths() {
        let layout = Layout::new(PathBuf::from("/var/lib/paneld"), ProfileKind::Production);

        assert_eq!(layout.nginx_prefix, PathBuf::from("/etc/nginx"));
        assert_eq!(
            layout.sites_available,
            PathBuf::from("/etc/nginx/sites-available")
        );
        assert_eq!(layout.www, PathBuf::from("/var/www"));
        assert_eq!(layout.ssl, PathBuf::from("/etc/paneld/ssl"));
        assert_eq!(layout.run, PathBuf::from("/run/paneld"));
        // Not `/etc/nginx/logs`: the distribution logrotate only rotates
        // `/var/log/nginx/*.log`, so vhost logs have to live there.
        assert_eq!(layout.logs, PathBuf::from("/var/log/nginx"));
        assert_eq!(layout.db, PathBuf::from("/var/lib/paneld/panel.db"));
        // `/run/php` belongs to the distribution's php-fpm unit, not to the
        // daemon's private, root-only `run/paneld`.
        assert_eq!(layout.php_run, PathBuf::from("/run/php"));
        assert_eq!(
            layout.php_socket(&slug()),
            PathBuf::from("/run/php/demo.sock")
        );
        assert_eq!(layout.cron_dir, PathBuf::from("/etc/cron.d"));
        assert_eq!(
            layout.cron_file(&slug()),
            PathBuf::from("/etc/cron.d/kodimans-demo")
        );
        assert_eq!(
            layout.cron_log(&slug()),
            PathBuf::from("/var/log/kodimans/demo.cron.log")
        );
    }

    #[test]
    fn site_paths_are_derived_from_the_slug() {
        let layout = Layout::new(PathBuf::from("/tmp/rp"), ProfileKind::LocalNginx);

        assert_eq!(layout.site_root(&slug()), PathBuf::from("/tmp/rp/www/demo"));
        assert_eq!(
            layout.docroot(&slug()),
            PathBuf::from("/tmp/rp/www/demo/current")
        );
        assert_eq!(
            layout.site_config(&slug()),
            PathBuf::from("/tmp/rp/nginx/conf/sites-available/demo.conf")
        );
        assert_eq!(
            layout.cert_dir(&slug()),
            PathBuf::from("/tmp/rp/certs/demo")
        );
    }

    #[test]
    fn ensure_dirs_is_idempotent_and_sets_permissions() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);

        layout.ensure_dirs().unwrap();
        layout.ensure_dirs().unwrap();

        assert!(layout.sites_available.is_dir());
        assert!(layout.sites_enabled.is_dir());
        assert!(layout.tmp.join("client_body").is_dir());
        // `ProtectSystem=strict` lets paneld write below these paths but not
        // create the directory itself, so a missing one is an `ENOENT` on the
        // first cron save. A sandbox keeps both below `root`.
        assert!(layout.cron_dir.is_dir());
        assert!(layout.cron_logs.is_dir());
        assert_eq!(
            std::fs::metadata(&layout.ssl).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&layout.run).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&layout.uploads).unwrap().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn ensure_dirs_for_a_group_opens_only_the_run_directory() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::LocalNginx);

        // The gid of a directory we just created is the process' own gid, so
        // the chown needs no privileges while the code path is still used.
        std::fs::create_dir_all(&layout.run).unwrap();
        let gid = std::fs::metadata(&layout.run).unwrap().gid();

        layout.ensure_dirs_for(Some(gid)).unwrap();

        let run = std::fs::metadata(&layout.run).unwrap();
        assert_eq!(run.mode() & 0o777, 0o750);
        assert_eq!(run.gid(), gid);
        // Secrets stay closed to the group.
        assert_eq!(
            std::fs::metadata(&layout.ssl).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&layout.uploads).unwrap().mode() & 0o777,
            0o700
        );

        // Switching back closes the directory again.
        layout.ensure_dirs().unwrap();
        assert_eq!(
            std::fs::metadata(&layout.run).unwrap().mode() & 0o777,
            0o700
        );
    }
}
