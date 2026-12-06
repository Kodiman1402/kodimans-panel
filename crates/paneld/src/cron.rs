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
use panel_ipc::{
    CronJobReport, CronJobStateReport, CronListReport, CronRunReport, Response, RpcError,
    SystemCronJobReport, SystemCronReport,
};
use panel_system::{cron, systemcron, Layout};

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
    // The verdict is computed here, not in the browser: "two failures in a
    // row" is a rule, and rules belong to the daemon.
    let now = unix_now();
    let states = cron::states(layout, slug, &jobs, now);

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
        states: states
            .into_iter()
            .map(|state| state_report(state, now))
            .collect(),
    })
}

/// Seconds since the epoch; a clock before 1970 counts as "now".
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

fn state_report(state: cron::JobState, now: i64) -> CronJobStateReport {
    let last_age_secs = state
        .last
        .as_ref()
        .and_then(|run| panel_system::cron::stamp_secs(&run.at))
        .map(|at| now.saturating_sub(at));

    CronJobStateReport {
        name: state.name,
        last: state.last.map(run_report),
        failures: state.failures,
        running_for_secs: state.open_for_secs,
        last_age_secs,
        aborted: state.aborted,
    }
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

/// The last recorded runs of one site's jobs, oldest first.
///
/// A missing log or a job written before the exit marker existed simply yields
/// an empty list — the page then says "noch keine Läufe".
pub fn runs(layout: &Layout, raw_slug: &str, limit: u32) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    let limit = limit.clamp(1, MAX_RUNS) as usize;
    let runs = cron::runs(layout, &slug, limit);
    Response::CronRuns(runs.into_iter().map(run_report).collect())
}

/// Upper bound of runs one answer carries; the page shows the newest.
pub const MAX_RUNS: u32 = 50;

fn run_report(run: panel_system::systemcron::Run) -> CronRunReport {
    CronRunReport {
        name: run.name,
        code: run.code,
        at: run.at,
        started: run.started,
        duration_secs: run.duration_secs,
    }
}

/// Build the wire report for the host-wide job file.
fn system_report(layout: &Layout) -> Result<SystemCronReport, RpcError> {
    let jobs = systemcron::load(layout)
        .map_err(|err| RpcError::new(crate::error_code(&err), err.to_string()))?;

    Ok(SystemCronReport {
        path: systemcron::path(layout).display().to_string(),
        log: systemcron::log_path(layout).display().to_string(),
        jobs: jobs
            .iter()
            .map(|job| SystemCronJobReport {
                name: job.name.clone(),
                schedule: job.schedule.clone(),
                kind: job.kind.as_str().to_string(),
                target: job.target.clone(),
                command: job.command(layout),
            })
            .collect(),
        runs: systemcron::runs(layout, MAX_RUNS as usize)
            .into_iter()
            .map(run_report)
            .collect(),
    })
}

/// List the host-wide jobs and their last runs.
pub fn system_list(layout: &Layout) -> Response {
    match system_report(layout) {
        Ok(report) => Response::SystemCron(report),
        Err(err) => Response::Error(err),
    }
}

/// Add or replace one host-wide job.
///
/// The job is validated before the file is touched: a rejected schedule or a
/// slug that is not a site cannot leave a half-written crontab behind.
pub fn system_save(layout: &Layout, report: &SystemCronJobReport) -> Response {
    let kind = match systemcron::Kind::parse(&report.kind) {
        Ok(kind) => kind,
        Err(err) => return failure(&err),
    };
    let job = match systemcron::Job::new(&report.name, &report.schedule, kind, &report.target) {
        Ok(job) => job,
        Err(err) => return failure(&err),
    };

    let mut jobs = match systemcron::load(layout) {
        Ok(jobs) => jobs,
        Err(err) => return failure(&err),
    };
    match jobs.iter_mut().find(|existing| existing.name == job.name) {
        Some(slot) => *slot = job,
        None => {
            if jobs.len() >= systemcron::MAX_JOBS {
                return failure(&panel_system::SystemError::Invalid(format!(
                    "Höchstens {} System-Jobs sind möglich.",
                    systemcron::MAX_JOBS
                )));
            }
            jobs.push(job);
        }
    }

    let name = jobs.last().map(|job| job.name.clone()).unwrap_or_default();
    if let Err(err) = systemcron::store(layout, &jobs) {
        return failure(&err);
    }

    tracing::info!(name, "system cron job stored");
    match system_report(layout) {
        Ok(report) => Response::SystemCron(report),
        Err(err) => Response::Error(err),
    }
}

/// Remove one host-wide job; an unknown name is not an error.
pub fn system_remove(layout: &Layout, name: &str) -> Response {
    let name = match cron::validate_name(name) {
        Ok(name) => name,
        Err(err) => return failure(&err),
    };

    let mut jobs = match systemcron::load(layout) {
        Ok(jobs) => jobs,
        Err(err) => return failure(&err),
    };
    let before = jobs.len();
    jobs.retain(|job| job.name != name);
    if jobs.len() != before {
        if let Err(err) = systemcron::store(layout, &jobs) {
            return failure(&err);
        }
        tracing::info!(name, "system cron job removed");
    }

    match system_report(layout) {
        Ok(report) => Response::SystemCron(report),
        Err(err) => Response::Error(err),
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

    fn system_job(name: &str, kind: &str, target: &str) -> SystemCronJobReport {
        SystemCronJobReport {
            name: name.into(),
            schedule: "0 3 * * *".into(),
            kind: kind.into(),
            target: target.into(),
            command: String::new(),
        }
    }

    #[test]
    fn a_fresh_host_has_no_system_jobs() {
        let (_dir, layout) = site();
        let Response::SystemCron(report) = system_list(&layout) else {
            panic!("expected a system cron report");
        };

        assert!(report.jobs.is_empty());
        assert!(report.runs.is_empty());
        assert!(
            report.path.ends_with("cron.d/kodimans-system"),
            "{}",
            report.path
        );
        assert!(report.log.ends_with("system.log"), "{}", report.log);
    }

    #[test]
    fn system_jobs_are_saved_replaced_and_removed() {
        let (_dir, layout) = site();

        let saved = system_save(&layout, &system_job("backup", "backup", ""));
        let Response::SystemCron(report) = saved else {
            panic!("expected a system cron report, got {saved:?}");
        };
        assert_eq!(report.jobs.len(), 1);
        assert_eq!(report.jobs[0].kind, "backup");
        assert!(
            report.jobs[0].command.contains("panel-backup.service"),
            "{}",
            report.jobs[0].command
        );

        // The same name replaces instead of appending.
        let Response::SystemCron(report) =
            system_save(&layout, &system_job("backup", "shell", "echo neu"))
        else {
            panic!("expected a system cron report");
        };
        assert_eq!(report.jobs.len(), 1);
        assert_eq!(report.jobs[0].kind, "shell");
        assert_eq!(report.jobs[0].target, "echo neu");

        let Response::SystemCron(report) = system_remove(&layout, "backup") else {
            panic!("expected a system cron report");
        };
        assert!(report.jobs.is_empty());
        assert!(!panel_system::systemcron::path(&layout).exists());
    }

    #[test]
    fn a_dump_job_needs_a_site_that_exists() {
        let (_dir, layout) = site();

        // The slug is valid, so the job is accepted; whether the site still
        // exists is what the dump itself will complain about.
        let response = system_save(&layout, &system_job("db", "dump", "demo"));
        let Response::SystemCron(report) = response else {
            panic!("expected a system cron report, got {response:?}");
        };
        assert_eq!(report.jobs[0].kind, "dump");
        assert!(report.jobs[0].command.contains("site_demo"));

        let Response::Error(error) = system_save(&layout, &system_job("db", "dump", "../etc"))
        else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation", "{error:?}");
    }

    #[test]
    fn an_unknown_kind_is_refused() {
        let (_dir, layout) = site();

        let Response::Error(error) = system_save(&layout, &system_job("x", "reboot", "")) else {
            panic!("expected a validation error");
        };
        assert_eq!(error.code, "validation", "{error:?}");
        assert!(!panel_system::systemcron::path(&layout).exists());
    }

    #[test]
    fn cron_runs_answer_with_the_recorded_exit_codes() {
        let (_dir, layout) = site();
        let slug = Slug::parse("demo").unwrap();
        std::fs::create_dir_all(&layout.cron_logs).unwrap();
        std::fs::write(
            layout.cron_log(&slug),
            "ausgabe\nkodimans-exit=0 2026-12-01T03:00:00Z nightly\n",
        )
        .unwrap();

        let Response::CronRuns(recorded) = runs(&layout, "demo", 10) else {
            panic!("expected runs");
        };
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].name, "nightly");
        assert_eq!(recorded[0].code, 0);

        let Response::CronRuns(recorded) = runs(&layout, "demo", 0) else {
            panic!("expected runs");
        };
        assert_eq!(
            recorded.len(),
            1,
            "a zero limit is clamped, not \"no runs\""
        );
    }

    #[test]
    fn the_job_list_carries_the_state_of_each_job() {
        let (_dir, layout) = site();
        let slug = Slug::parse("demo").unwrap();
        assert!(matches!(
            save(&layout, "www-data", "demo", "nightly", "0 3 * * *", "true"),
            Response::CronSaved { .. }
        ));

        std::fs::create_dir_all(&layout.cron_logs).unwrap();
        std::fs::write(
            layout.cron_log(&slug),
            "kodimans-start=2026-12-01T03:00:00Z nightly\n\
             kodimans-exit=1 2026-12-01T03:00:10Z nightly\n\
             kodimans-start=2026-12-02T03:00:00Z nightly\n\
             kodimans-exit=2 2026-12-02T03:00:30Z nightly\n",
        )
        .unwrap();

        let Response::CronJobs(report) = list(&layout, "www-data", "demo") else {
            panic!("expected a job list");
        };
        assert_eq!(report.jobs.len(), 1);
        assert_eq!(report.states.len(), 1);

        let state = &report.states[0];
        assert_eq!(state.name, "nightly");
        assert_eq!(state.failures, 2, "two non-zero exits in a row");
        assert_eq!(state.last.as_ref().map(|run| run.code), Some(2));
        assert_eq!(
            state.last.as_ref().and_then(|run| run.duration_secs),
            Some(30)
        );
        assert!(state.running_for_secs.is_none(), "nothing is running");
        assert!(!state.aborted);
    }
}
