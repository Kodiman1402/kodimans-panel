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
    /// The `conf.d` directory the installation loads inside the `http` block.
    ///
    /// A `limit_req_zone` is only valid in that context, so the zone
    /// definitions have to live here. Production uses `/etc/nginx/conf.d`,
    /// which the distribution's `nginx.conf` includes; a sandbox keeps its own
    /// below `conf` and includes it from the root config it writes itself.
    pub conf_d: PathBuf,
    /// Per-site rate-limit zone fragments (`/etc/paneld/limits`).
    ///
    /// Deliberately *not* below [`Layout::conf_d`]: a fragment carries no
    /// `server` block, and nginx refuses a zone that is defined twice.
    pub limits: PathBuf,
    pub logs: PathBuf,
    /// Where the distribution keeps its own logs (`/var/log`).
    ///
    /// The log page reads `auth.log`, `syslog` and fail2ban from here. A
    /// sandbox points this below `root` on purpose: those files belong to the
    /// host, and a test that reads them passes or fails with the machine it
    /// runs on instead of with the code (Ubuntu 26.04's runner has an
    /// `auth.log`, 24.04's did not).
    pub host_logs: PathBuf,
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
    /// Directory for the per-job lock files (`<root>/cron-state`).
    ///
    /// Below `root` on every profile: a lock is the panel's own bookkeeping,
    /// not a system-wide convention like `/var/lock`. The wrapper holds it for
    /// the duration of a run (`flock -n`), which is what keeps a slow job from
    /// stacking up and what lets the page say "still running" without trusting
    /// a log line that a killed process never wrote.
    pub cron_state: PathBuf,
    pub db: PathBuf,
    /// Deploy keys and the pinned `known_hosts` for `ssh://` sources
    /// (`<root>/git`: `0711` so the UI can `stat` a key, keys themselves `0600`).
    /// Kept apart from the database so that a backup of one is not a backup of
    /// the other by accident.
    pub git: PathBuf,
    /// Where `mysqldump` jobs write their SQL files (`<root>/dumps`).
    ///
    /// Below `root` on every profile: a dump is a database copy, and a copy in
    /// `/var/backups` next to the tarballs would be rotated by a different
    /// retention rule than the one the operator set for it.
    pub dumps: PathBuf,
    /// Directory the generated project units live in.
    ///
    /// Production writes into `/etc/systemd/system` (systemd only reads that
    /// path); a sandbox keeps the files below `root` so that a test or a
    /// developer run never adds a unit to the host.
    pub units: PathBuf,
    /// `sshd_config.d` the SFTP accounts are declared in.
    ///
    /// Production uses `/etc/ssh/sshd_config.d` (Debian/Ubuntu include it);
    /// a sandbox keeps the files below `root`, where nothing reads them.
    pub sshd_dir: PathBuf,
    /// Per-site daily statistics (`/var/lib/paneld/stats`).
    ///
    /// One file per site, written by the daemon and read by nobody else: the
    /// numbers in it survive a log rotation, which is the whole point. Below
    /// `root` on every profile — it belongs to the panel, not to the web server.
    pub stats: PathBuf,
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

        // systemd reads units only from `/etc/systemd/system`; a sandbox keeps
        // them next to its cron files so nothing lands on the host.
        let units = match profile {
            ProfileKind::Production => PathBuf::from("/etc/systemd/system"),
            ProfileKind::Dev | ProfileKind::LocalNginx => root.join("units"),
        };

        // Debian and Ubuntu include `/etc/ssh/sshd_config.d/*.conf` from
        // `sshd_config`; a sandbox keeps the blocks below `root`.
        let sshd_dir = match profile {
            ProfileKind::Production => PathBuf::from("/etc/ssh/sshd_config.d"),
            ProfileKind::Dev | ProfileKind::LocalNginx => root.join("sshd"),
        };

        // `conf.d` is where a file lands inside the `http` block: the
        // distribution's `nginx.conf` includes `/etc/nginx/conf.d/*.conf`, and
        // the sandbox root config includes `<conf>/conf.d`.
        let conf_d = match profile {
            ProfileKind::Production => PathBuf::from("/etc/nginx/conf.d"),
            ProfileKind::Dev | ProfileKind::LocalNginx => conf.join("conf.d"),
        };

        // The zone fragments live next to the daemon's own state, not below
        // `conf.d`: each of them holds only `limit_*_zone` lines and would fail
        // `nginx -t` if it were loaded as a second definition.
        let limits = match profile {
            ProfileKind::Production => PathBuf::from("/etc/paneld/limits"),
            ProfileKind::Dev | ProfileKind::LocalNginx => root.join("limits"),
        };

        // The host's own logs are read, never written. A sandbox still needs a
        // directory of its own: `/var/log` decides by its content whether the
        // page says "missing", and that must not depend on the machine.
        let host_logs = match profile {
            ProfileKind::Production => PathBuf::from("/var/log"),
            ProfileKind::Dev | ProfileKind::LocalNginx => root.join("host-log"),
        };

        Self {
            profile,
            db: root.join("panel.db"),
            git: root.join("git"),
            dumps: root.join("dumps"),
            repos: root.join("repos"),
            uploads: root.join("uploads"),
            logs,
            host_logs,
            tmp: nginx_prefix.join("tmp"),
            sites_available: conf.join("sites-available"),
            sites_enabled: conf.join("sites-enabled"),
            conf_d,
            limits,
            nginx_prefix,
            conf,
            www,
            ssl,
            run,
            php_run,
            cron_dir,
            cron_logs,
            // The locks live next to the panel's state, not next to the logs:
            // `logrotate` rotates everything below `cron_logs`, and a rotated
            // (replaced) lock file is a lock nobody holds any more.
            cron_state: root.join("cron-state"),
            units,
            sshd_dir,
            // `root` is `/var/lib/paneld` in production, so the history lives
            // where the rest of the panel's state does: next to `panel.db`, not
            // below `/var/log` (logrotate must never touch it) and not below
            // `/etc` (nothing there is written at runtime).
            stats: root.join("stats"),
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

    /// `conf.d/kodimans-limits.conf` — the zone definitions the daemon
    /// generates from [`Layout::limit_fragment`]s.
    pub fn limit_zones_conf(&self) -> PathBuf {
        self.conf_d.join("kodimans-limits.conf")
    }

    /// `<limits>/<slug>.conf` — one site's `limit_req_zone`/`limit_conn_zone`.
    pub fn limit_fragment(&self, slug: &Slug) -> PathBuf {
        self.limits.join(format!("{slug}.conf"))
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
    /// The directory that holds the integrity manifests of `slug`.
    ///
    /// Outside the docroot on purpose: a manifest lists sizes and hashes of the
    /// release, which is exactly the map an attacker would like to have.
    pub fn manifests(&self, slug: &Slug) -> PathBuf {
        self.site_root(slug).join("manifests")
    }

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

    /// `<stats>/<slug>.log` — the stored per-day history of one site.
    ///
    /// Written by the daemon only (0600). The suffix `.log` on purpose: an
    /// operator who tars up `/var/lib/paneld` knows what the file is, and it
    /// never collides with `panel.db`.
    pub fn stats_log(&self, slug: &Slug) -> PathBuf {
        self.stats.join(format!("{}.log", slug.as_str()))
    }

    /// `<stats>/<slug>.quota` — the monthly traffic allowance, as the daemon
    /// reads it.
    ///
    /// The daemon writes the file when a site is applied (one number and a
    /// newline, `0600`) and removes it when the allowance is cleared. It sits
    /// next to the history on purpose: both are numbers about the same site,
    /// both survive a restart, and neither belongs to the web user. The
    /// database stays the source of truth — this is the copy that lets the
    /// alert scan work without opening `panel.db`, exactly like `/etc/cron.d`
    /// carries the jobs the database owns.
    pub fn quota_file(&self, slug: &Slug) -> PathBuf {
        self.stats.join(format!("{}.quota", slug.as_str()))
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

    /// `<cron_state>/<slug>/<name>.lock` — the lock one job holds while it runs.
    ///
    /// `name` is a [`crate::cron::validate_name`] result: lowercase letters,
    /// digits, `-` and `_`, never a path separator, so the join cannot escape
    /// the site's directory.
    pub fn cron_lock(&self, slug: &Slug, name: &str) -> PathBuf {
        self.cron_state
            .join(slug.as_str())
            .join(format!("{name}.lock"))
    }

    /// `www/<slug>/protect` — htpasswd and the file the vhost includes.
    ///
    /// Next to `releases/`, not inside `current/`: nothing below this directory
    /// is reachable over HTTP, so a mistyped `location` cannot serve the hashes.
    pub fn protect_dir(&self, slug: &Slug) -> PathBuf {
        self.site_root(slug).join("protect")
    }

    /// `<protect>/htpasswd` — `user:hash` lines for `auth_basic_user_file`.
    pub fn protect_htpasswd(&self, slug: &Slug) -> PathBuf {
        self.protect_dir(slug).join("htpasswd")
    }

    /// `<protect>/auth.conf` — the file the vhost includes.
    ///
    /// Existing means "protection on". Deleting it switches protection off
    /// without losing the users, so turning it back on is one click.
    pub fn protect_include(&self, slug: &Slug) -> PathBuf {
        self.protect_dir(slug).join("auth.conf")
    }

    /// `www/<slug>/sftp` — the SFTP chroot of the site.
    ///
    /// Root-owned on purpose: `sshd` refuses a `ChrootDirectory` that the
    /// account could write to, and the directory must never contain the
    /// release, the keys or the protection hashes.
    pub fn sftp_dir(&self, slug: &Slug) -> PathBuf {
        self.site_root(slug).join("sftp")
    }

    /// `<sshd_dir>/kodimans-sftp-<slug>.conf` — the `Match` blocks of the site.
    pub fn sftp_config(&self, slug: &Slug) -> PathBuf {
        self.sshd_dir
            .join(format!("kodimans-sftp-{}.conf", slug.as_str()))
    }

    /// `<sshd_dir>/kodimans-ssh.conf` — the global SSH settings of the host.
    ///
    /// One file for the whole host, not one per site: port, password login and
    /// root login are host-wide decisions. The SFTP blocks above stay in their
    /// own files, so switching a global setting cannot move a `Match` block.
    pub fn ssh_config(&self) -> PathBuf {
        self.sshd_dir.join(crate::ssh::FILE_NAME)
    }

    /// `authorized_keys` of root — read only, for the list on the SSH page.
    ///
    /// Production is `~root/.ssh/authorized_keys` (the daemon runs as root); a
    /// sandbox keeps its own file so a test never touches the operator's keys.
    pub fn ssh_authorized_keys(&self) -> PathBuf {
        match self.profile {
            ProfileKind::Production => PathBuf::from("/root/.ssh/authorized_keys"),
            ProfileKind::Dev | ProfileKind::LocalNginx => {
                self.root.join("root-ssh/authorized_keys")
            }
        }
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
            &self.conf_d,
            &self.limits,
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
        // The lock directory is the panel's own state and stays `0755`: the
        // jobs only ever *read* their lock file (cron hands it to them as
        // `root:<user>`, `0640`), so nothing below this directory has to be
        // writable for `www-data`.
        std::fs::create_dir_all(&self.cron_state)?;
        // In production `/etc/systemd/system` exists; creating it is idempotent
        // and keeps a sandbox working without a special case.
        std::fs::create_dir_all(&self.units)?;
        // The statistics history is the panel's own state; `0700` below.
        std::fs::create_dir_all(&self.stats)?;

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
        // The statistics history names sites and their traffic — not a file the
        // unprivileged web user has any reason to read.
        std::fs::set_permissions(&self.stats, std::fs::Permissions::from_mode(0o700))?;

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
        assert_eq!(layout.conf_d, root.join("nginx/conf/conf.d"));
        assert_eq!(
            layout.limit_zones_conf(),
            root.join("nginx/conf/conf.d/kodimans-limits.conf")
        );
        assert_eq!(
            layout.limit_fragment(&slug()),
            root.join("limits/demo.conf")
        );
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
        // `/var/log/auth.log` and friends belong to the host: a sandbox reads
        // its own directory so the page's "missing" answer is reproducible.
        assert_eq!(layout.host_logs, root.join("host-log"));
        assert_eq!(layout.cron_dir, root.join("cron.d"));
        assert_eq!(layout.cron_file(&slug()), root.join("cron.d/kodimans-demo"));
        assert_eq!(
            layout.cron_log(&slug()),
            root.join("nginx/logs/demo.cron.log")
        );
        // The stored history and the monthly allowance live next to each
        // other: numbers about the site, read by the daemon only.
        assert_eq!(layout.stats_log(&slug()), root.join("stats/demo.log"));
        assert_eq!(layout.quota_file(&slug()), root.join("stats/demo.quota"));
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
        // Zone definitions land where the distribution's `nginx.conf` includes
        // them; the fragments stay in the daemon's own tree.
        assert_eq!(layout.conf_d, PathBuf::from("/etc/nginx/conf.d"));
        assert_eq!(
            layout.limit_zones_conf(),
            PathBuf::from("/etc/nginx/conf.d/kodimans-limits.conf")
        );
        assert_eq!(
            layout.limit_fragment(&slug()),
            PathBuf::from("/etc/paneld/limits/demo.conf")
        );
        // Not `/etc/nginx/logs`: the distribution logrotate only rotates
        // `/var/log/nginx/*.log`, so vhost logs have to live there.
        assert_eq!(layout.logs, PathBuf::from("/var/log/nginx"));
        // The host's own logs (`auth.log`, `syslog`, fail2ban) live one level up.
        assert_eq!(layout.host_logs, PathBuf::from("/var/log"));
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
