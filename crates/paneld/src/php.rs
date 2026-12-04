//! `Request::PhpSettings` / `PhpSave`: the tunable values of a site's FPM pool.
//!
//! The daemon owns the pool file; this module only translates between the wire
//! struct and `panel_system::PhpSettings`. Validation stays in
//! [`PhpSettings::validate`], so the form, the daemon and the renderer cannot
//! drift apart.
//!
//! A site's PHP version is not stored in a pool file name the daemon could read
//! cheaply, so an empty `version` means "whichever installed version has a pool
//! for this site" — the same lookup `PhpInstaller::remove` does.

use panel_core::{PhpVersion, Slug};
use panel_ipc::{
    PhpExtensionsReport, PhpModuleReport, PhpReport, PhpSettingsReport, PhpVersionModulesReport,
    Response, RpcError,
};
use panel_system::{phpext, Layout, PhpInstaller, PhpSettings};

fn parse_slug(raw: &str) -> Result<Slug, RpcError> {
    Slug::parse(raw).map_err(|err| RpcError::from_validation(&err))
}

fn parse_version(raw: &str) -> Result<PhpVersion, RpcError> {
    raw.parse::<PhpVersion>().map_err(|err| {
        RpcError::new(
            "validation",
            format!("unbekannte PHP-Version `{raw}` ({err}); erwartet wird z. B. 8.3"),
        )
    })
}

fn wire(settings: PhpSettings) -> PhpSettingsReport {
    PhpSettingsReport {
        memory_mb: settings.memory_mb,
        upload_mb: settings.upload_mb,
        post_mb: settings.post_mb,
        max_execution_secs: settings.max_execution_secs,
        max_children: settings.max_children,
        display_errors: settings.display_errors,
    }
}

fn local(report: PhpSettingsReport) -> PhpSettings {
    PhpSettings {
        memory_mb: report.memory_mb,
        upload_mb: report.upload_mb,
        post_mb: report.post_mb,
        max_execution_secs: report.max_execution_secs,
        max_children: report.max_children,
        display_errors: report.display_errors,
    }
}

fn failed(err: panel_system::SystemError) -> Response {
    Response::Error(RpcError::new(crate::error_code(&err), err.to_string()))
}

/// The pool of `raw_slug`, read from disk.
///
/// Without a version every installed version is tried. When none has a pool the
/// answer is the default with `active: false` and no version — a site without a
/// pool is a site without PHP, not an error.
pub fn read(installer: &PhpInstaller, raw_slug: &str, raw_version: &str) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };

    let candidate = if raw_version.trim().is_empty() {
        installer
            .installed_versions()
            .into_iter()
            .find(|version| installer.pool_path(&slug, version).is_file())
    } else {
        match parse_version(raw_version) {
            Ok(version) => Some(version),
            Err(err) => return Response::Error(err),
        }
    };

    let Some(version) = candidate else {
        return Response::Php(PhpReport {
            slug: slug.to_string(),
            version: None,
            pool: None,
            settings: wire(PhpSettings::default()),
            active: false,
            reloaded: false,
        });
    };

    match installer.read_settings(&slug, &version) {
        Ok(settings) => Response::Php(PhpReport {
            slug: slug.to_string(),
            version: Some(version.to_string()),
            pool: Some(installer.pool_path(&slug, &version).display().to_string()),
            settings: wire(settings.unwrap_or_default()),
            active: settings.is_some(),
            reloaded: false,
        }),
        Err(err) => failed(err),
    }
}

/// The wire form of a module report.
fn wire_extensions(report: phpext::Report) -> PhpExtensionsReport {
    PhpExtensionsReport {
        available: report.available,
        versions: report
            .versions
            .into_iter()
            .map(|version| PhpVersionModulesReport {
                version: version.version.to_string(),
                modules: version
                    .modules
                    .into_iter()
                    .map(|module| PhpModuleReport {
                        name: module.name,
                        package: module.package,
                        installed: module.installed,
                    })
                    .collect(),
            })
            .collect(),
        installed_now: report.installed_now,
        reloaded: report.reloaded,
    }
}

/// Read the modules of every installed version.
///
/// The version list comes from the host (`<php_etc>`), not from the sites: a
/// version nobody uses yet still has modules to install, and the page must not
/// hide what is there.
pub fn extensions(installer: &PhpInstaller, host: &dyn phpext::Host) -> Response {
    match phpext::report(host, &installer.installed_versions()) {
        Ok(report) => Response::PhpExtensions(wire_extensions(report)),
        Err(err) => failed(err),
    }
}

/// Install one module and answer with the state of every version.
///
/// The module name is validated against the allowlist inside
/// [`phpext::install`], so a crafted IPC client cannot turn this into
/// `apt-get install <anything>`.
pub fn install_extension(
    installer: &PhpInstaller,
    host: &dyn phpext::Host,
    raw_version: &str,
    module: &str,
) -> Response {
    let version = match parse_version(raw_version) {
        Ok(version) => version,
        Err(err) => return Response::Error(err),
    };

    match phpext::install(host, &installer.installed_versions(), &version, module) {
        Ok(report) => {
            tracing::info!(
                version = version.as_str(),
                module,
                reloaded = report.reloaded,
                "php module installed"
            );
            Response::PhpExtensions(wire_extensions(report))
        }
        Err(err) => failed(err),
    }
}

/// Validate and write the pool; a rejected pool is rolled back in
/// [`PhpInstaller::save_settings`].
pub fn save(
    installer: &PhpInstaller,
    layout: &Layout,
    raw_slug: &str,
    raw_version: &str,
    settings: PhpSettingsReport,
) -> Response {
    let slug = match parse_slug(raw_slug) {
        Ok(slug) => slug,
        Err(err) => return Response::Error(err),
    };
    if !layout.site_root(&slug).is_dir() {
        return Response::Error(RpcError::new(
            "not_found",
            format!("site `{slug}` does not exist"),
        ));
    }
    let version = match parse_version(raw_version) {
        Ok(version) => version,
        Err(err) => return Response::Error(err),
    };

    let settings = local(settings);
    if let Err(err) = settings.validate() {
        return Response::Error(RpcError::new("validation", err.to_string()));
    }

    match installer.save_settings(&slug, &version, &settings) {
        Ok(report) => Response::Php(PhpReport {
            slug: slug.to_string(),
            version: Some(report.version.to_string()),
            pool: Some(report.pool_path.display().to_string()),
            settings: wire(settings),
            active: true,
            reloaded: report.reloaded,
        }),
        Err(err) => failed(err),
    }
}
