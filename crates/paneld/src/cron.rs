//! `Request::CronList` / `CronSave` / `CronRemove`: the site's cron jobs.
//!
//! The crontab lives in `/etc/cron.d`, mode `0644 root`, which `panelweb` can
//! neither read nor write. The daemon therefore owns the file: it validates the
//! input again (the UI is not the only possible client), writes the whole file
//! atomically and reports what is there.
//!
//! A job is only accepted for a site that has a docroot: the command runs in
//! `www/<slug>/current`, and a cron entry for a site that does not exist would
//! fail every time it fires.

use panel_core::Slug;
use panel_ipc::{CronJobReport, CronListReport, Response, RpcError};
use panel_system::{cron, Layout};

/// Account whose jobs are written; `www-data` when the config names none.
pub fn job_user(web_user: Option<&str>) -> String {
    web_user.unwrap_or("www-data").to_string()
}

fn parse_slug(raw: &str) -> Result<Slug, RpcError> {
    Slug::parse(raw).map_err(|err| RpcError::from_validation(&err))
}

/// A site exists when the daemon created its directory. The web layer checks
/// its own table first; this check protects the daemon against a stale client.
fn site_exists(layout: &Layout, slug: &Slug) -> bool {
    layout.site_root(slug).is_dir()
}

/// Parse the slug and refuse a site the daemon never applied.
fn known_site(layout: &Layout, raw_slug: &str) -> Result<Slug, RpcError> {
    let slug = parse_slug(raw_slug)?;
    if !site_exists(layout, &slug) {
        return Err(RpcError::new(
            "not_found",
            format!("site `{slug}` does not exist"),
        ));
    }
    Ok(slug)
}

fn report(layout: &Layout, slug: &Slug, user: &str) -> Result<CronListReport, RpcError> {
    let jobs = cron::load(layout, slug)
        .map_err(|err| RpcError::new(crate::error_code(&err), err.to_string()))?;

    Ok(CronListReport {
        slug: slug.to_string(),
        path: layout.cron_file(slug).display().to_string(),
        log: layout.cron_log(slug).display().to_string(),
        user: user.to_string(),
        jobs: jobs
            .into_iter()
            .map(|job| CronJobReport {
                name: job.name,
                schedule: job.schedule,
                command: job.command,
            })
            .collect(),
    })
}

fn failure(err: &panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(err), err.to_string()))
}

/// List the jobs of one site.
pub fn list(layout: &Layout, user: &str, raw_slug: &str) -> Response {
    let slug = match known_site(layout, raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    match report(layout, &slug, user) {
        Ok(report) => Response::CronJobs(report),
        Err(err) => Response::Error(err),
    }
}

/// Add or replace one job.
///
/// The job is validated as a whole before the existing list is touched, so a
/// rejected schedule cannot leave a half-written file behind.
pub fn save(
    layout: &Layout,
    user: &str,
    raw_slug: &str,
    name: &str,
    schedule: &str,
    command: &str,
) -> Response {
    let slug = match known_site(layout, raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    let job = match cron::CronJob::new(name, schedule, command) {
        Ok(job) => job,
        Err(err) => return failure(&err),
    };

    let mut jobs = match cron::load(layout, &slug) {
        Ok(jobs) => jobs,
        Err(err) => return failure(&err),
    };
    if let Err(err) = cron::upsert(&mut jobs, job) {
        return failure(&err);
    }
    if let Err(err) = cron::store(layout, &slug, user, &jobs) {
        return failure(&err);
    }

    tracing::info!(slug = %slug, name, "cron job stored");
    Response::CronSaved {
        slug: slug.to_string(),
        name: name.trim().to_string(),
    }
}

/// Remove one job; removing an unknown name still succeeds (the desired state
/// is "no job with this name").
pub fn remove(layout: &Layout, user: &str, raw_slug: &str, name: &str) -> Response {
    let slug = match known_site(layout, raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    let name = match cron::validate_name(name) {
        Ok(name) => name,
        Err(err) => return failure(&err),
    };

    let mut jobs = match cron::load(layout, &slug) {
        Ok(jobs) => jobs,
        Err(err) => return failure(&err),
    };
    let removed = cron::remove(&mut jobs, &name);
    if !removed {
        // Nothing to write, nothing to break: report the same answer.
        return Response::CronRemoved {
            slug: slug.to_string(),
            name,
        };
    }
    if let Err(err) = cron::store(layout, &slug, user, &jobs) {
        return failure(&err);
    }

    tracing::info!(slug = %slug, name, "cron job removed");
    Response::CronRemoved {
        slug: slug.to_string(),
        name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_system::ProfileKind;

    fn site() -> (tempfile::TempDir, Layout) {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::new(dir.path().to_path_buf(), ProfileKind::Dev);
        layout.ensure_dirs().unwrap();
        // A site exists once its directory does, like after SiteApply.
        std::fs::create_dir_all(layout.site_root(&Slug::parse("demo").unwrap())).unwrap();
        (dir, layout)
    }

    fn jobs(report: CronListReport) -> Vec<(String, String, String)> {
        report
            .jobs
            .into_iter()
            .map(|job| (job.name, job.schedule, job.command))
            .collect()
    }

    #[test]
    fn a_fresh_site_has_no_jobs() {
        let (_dir, layout) = site();
        let Response::CronJobs(report) = list(&layout, "www-data", "demo") else {
            panic!("expected a job list");
        };

        assert_eq!(report.slug, "demo");
        assert!(report.jobs.is_empty());
        assert!(
            report.path.ends_with("/cron.d/kodimans-demo"),
            "{}",
            report.path
        );
        assert!(
            report.log.ends_with("/logs/demo.cron.log"),
            "{}",
            report.log
        );
        assert_eq!(report.user, "www-data");
    }

    #[test]
    fn save_list_and_remove_roundtrip() {
        let (_dir, layout) = site();

        let saved = save(
            &layout,
            "www-data",
            "demo",
            "nightly",
            "0 3 * * *",
            "php artisan schedule:run",
        );
        assert_eq!(
            saved,
            Response::CronSaved {
                slug: "demo".into(),
                name: "nightly".into(),
            }
        );

        let Response::CronJobs(report) = list(&layout, "www-data", "demo") else {
            panic!("expected a job list");
        };
        assert_eq!(
            jobs(report),
            [(
                "nightly".to_string(),
                "0 3 * * *".to_string(),
                "php artisan schedule:run".to_string()
            )]
        );

        // Saving the same name replaces instead of appending.
        save(
            &layout,
            "www-data",
            "demo",
            "nightly",
            "*/30 * * * *",
            "true",
        );
        let Response::CronJobs(report) = list(&layout, "www-data", "demo") else {
            panic!("expected a job list");
        };
        assert_eq!(report.jobs.len(), 1);
        assert_eq!(report.jobs[0].schedule, "*/30 * * * *");
        assert_eq!(report.jobs[0].command, "true");

        let removed = remove(&layout, "www-data", "demo", "nightly");
        assert_eq!(
            removed,
            Response::CronRemoved {
                slug: "demo".into(),
                name: "nightly".into(),
            }
        );
        assert!(!layout.cron_file(&Slug::parse("demo").unwrap()).exists());
    }

    #[test]
    fn an_invalid_schedule_writes_nothing() {
        let (_dir, layout) = site();

        let Response::Error(error) = save(&layout, "www-data", "demo", "bad", "61 * * * *", "true")
        else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation", "{error:?}");
        assert!(error.message.contains("Minute"), "{}", error.message);
        assert!(!layout.cron_file(&Slug::parse("demo").unwrap()).exists());
    }

    #[test]
    fn an_invalid_name_writes_nothing() {
        let (_dir, layout) = site();

        let Response::Error(error) =
            save(&layout, "www-data", "demo", "Bad Name", "0 0 * * *", "true")
        else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation", "{error:?}");
        assert!(!layout.cron_file(&Slug::parse("demo").unwrap()).exists());
    }

    #[test]
    fn removing_an_unknown_name_succeeds() {
        let (_dir, layout) = site();

        let response = remove(&layout, "www-data", "demo", "ghost");
        assert_eq!(
            response,
            Response::CronRemoved {
                slug: "demo".into(),
                name: "ghost".into(),
            }
        );
    }

    #[test]
    fn an_unknown_site_is_not_found() {
        let (_dir, layout) = site();

        let Response::Error(error) = list(&layout, "www-data", "ghost") else {
            panic!("expected an error");
        };
        assert_eq!(error.code, "not_found", "{error:?}");
    }

    #[test]
    fn a_path_in_the_slug_is_rejected() {
        let (_dir, layout) = site();

        let Response::Error(error) = list(&layout, "www-data", "../../etc") else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation", "{error:?}");
    }

    #[test]
    fn the_job_user_defaults_to_www_data() {
        assert_eq!(job_user(None), "www-data");
        assert_eq!(job_user(Some("www")), "www");
    }
}
