//! Site CRUD: the browser side of `Request::SiteApply` / `Request::SiteRemove`.
//!
//! Every mutation is a POST with a session-bound CSRF token. The daemon is the
//! only component that touches nginx; this module records the outcome in the
//! panel database so that the list can show failures the daemon reported.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Form;
use panel_core::{SiteKind, SiteSpec, Slug};
use panel_ipc::{
    LogKind, Request, Response as IpcResponse, DEFAULT_LOG_LINES, DEFAULT_SITE_HISTORY_DAYS,
    DEFAULT_SITE_STATS_DAYS, MAX_LOG_LINES, SITE_HISTORY_WINDOWS, SITE_STATS_WINDOWS,
};
use serde::Deserialize;

use crate::csv;
use crate::db::{unix_now, NewSite};
use crate::http::{attachment, forbidden, html, internal_error, not_found, redirect};
use crate::routes::{guard_write, page_for};
use crate::siteform::SiteDraft;
use crate::state::{self, AppState, DaemonError, SharedState};
use crate::view::{self, Flash, Nav};

#[derive(Debug, Default, Deserialize)]
pub struct FlashQuery {
    pub ok: Option<String>,
    pub err: Option<String>,
}

/// A POST that carries nothing but the CSRF token.
///
/// The two dns-01 buttons act on the site's stored row, so there is no field to
/// send besides the token — and therefore nothing that could disagree with the
/// database.
#[derive(Debug, Deserialize)]
pub struct CsrfForm {
    pub csrf: String,
}

/// The two PEM fields of the certificate import form.
///
/// Both are required: an import with only one half cannot be verified, and the
/// daemon refuses it anyway. They are never echoed back into the HTML — a
/// private key that appears in a response could end up in a log.
#[derive(Debug, Deserialize)]
pub struct CertificateImportForm {
    pub csrf: String,
    pub fullchain: String,
    pub privkey: String,
}

#[derive(Debug, Deserialize)]
pub struct SiteForm {
    pub csrf: String,
    pub name: String,
    pub primary_domain: String,
    #[serde(default)]
    pub aliases: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub upstream: String,
    #[serde(default)]
    pub preset: String,
    #[serde(default)]
    pub tls: String,
    /// `mariadb` (default) or `postgres`; the engine of the site's database.
    #[serde(default)]
    pub database_engine: String,
    #[serde(default)]
    pub php: String,
    /// Unchecked boxes arrive as nothing at all.
    #[serde(default)]
    pub websocket: Option<String>,
    #[serde(default)]
    pub assets_cache: Option<String>,
    #[serde(default)]
    pub max_body_mb: String,
    #[serde(default)]
    pub timeout_secs: String,
    /// Empty means no throttle; otherwise KiB per second per connection.
    #[serde(default)]
    pub bandwidth_kbps: String,
    /// Empty keeps the site served; otherwise every request is redirected.
    #[serde(default)]
    pub redirect_to: String,
    /// Unchecked boxes arrive as nothing at all; `None` therefore means 302.
    #[serde(default)]
    pub redirect_permanent: Option<String>,
    #[serde(default)]
    pub hotlink: Option<String>,
    /// Empty means no rate limit; otherwise requests per second per client.
    #[serde(default)]
    pub rate_rps: String,
    #[serde(default)]
    pub rate_burst: String,
    #[serde(default)]
    pub rate_conns: String,
    /// Path rules of a reverse proxy, one per line.
    #[serde(default)]
    pub proxy_routes: String,
    /// Monthly traffic allowance in GiB; empty means unlimited.
    #[serde(default)]
    pub quota_gib: String,
    /// Protection switches; unchecked boxes arrive as nothing at all.
    #[serde(default)]
    pub protection_methods: Option<String>,
    #[serde(default)]
    pub protection_paths: Option<String>,
    #[serde(default)]
    pub protection_scanners: Option<String>,
    /// `Content-Security-Policy`: one switch, one source list, three sub-switches.
    #[serde(default)]
    pub csp_enabled: Option<String>,
    #[serde(default)]
    pub csp_sources: String,
    #[serde(default)]
    pub csp_inline_scripts: Option<String>,
    #[serde(default)]
    pub csp_inline_styles: Option<String>,
    #[serde(default)]
    pub csp_data_images: Option<String>,
    #[serde(default)]
    pub csp_allow_frames: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CsrfOnly {
    pub csrf: String,
}

/// Checked boxes of the import page. Parsed as raw pairs because
/// `serde_urlencoded` cannot deserialize a `Vec` field: the form sends one
/// repeated `slug` parameter per checked site.
pub struct ImportForm {
    pub csrf: String,
    pub slug: Vec<String>,
}

impl ImportForm {
    fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        let mut form = ImportForm {
            csrf: String::new(),
            slug: Vec::new(),
        };
        for (key, value) in pairs {
            match key.as_str() {
                "csrf" => form.csrf = value,
                "slug" => form.slug.push(value),
                _ => {}
            }
        }
        form
    }
}

/// `?which=access|error&lines=100` of the log page.
#[derive(Debug, Default, Deserialize)]
pub struct LogsQuery {
    pub which: Option<String>,
    pub lines: Option<u32>,
}

/// `?days=1|7|30` of the statistics page.
#[derive(Debug, Default, Deserialize)]
pub struct StatsQuery {
    /// Raw value, parsed here on purpose: as `Option<u32>` serde would answer
    /// `days=abc` with a 400, and a typo in a hand-written URL should land on
    /// the default window instead of an error page.
    pub days: Option<String>,
    /// `format=csv` downloads the day table; anything else renders the page.
    /// Only that one value is honoured, so a typo cannot produce a half export.
    pub format: Option<String>,
}

/// Redirect feedback. Only fixed strings are rendered, never query input.
fn flash(query: &FlashQuery) -> Option<Flash<'static>> {
    match (query.ok.as_deref(), query.err.as_deref()) {
        (Some("created"), _) => Some(Flash {
            ok: true,
            text: "Site angelegt und der nginx-Vhost ist aktiv.",
        }),
        (Some("updated"), _) => Some(Flash {
            ok: true,
            text: "Site gespeichert und der nginx-Vhost neu geladen.",
        }),
        (Some("deleted"), _) => Some(Flash {
            ok: true,
            text: "Site entfernt und der nginx-Vhost gelöscht.",
        }),
        (Some("chowned"), _) => Some(Flash {
            ok: true,
            text: "Besitz des aktiven Releases an den Site-Benutzer übergeben.",
        }),
        (Some("imported"), _) => Some(Flash {
            ok: true,
            text: "Site-Verzeichnisse in die Übersicht übernommen.",
        }),
        (_, Some("scan")) => Some(Flash {
            ok: false,
            text: "Der Daemon konnte die Site-Verzeichnisse nicht lesen.",
        }),
        (_, Some("none")) => Some(Flash {
            ok: false,
            text: "Keine der gewählten Sites ist noch auf dem Server vorhanden.",
        }),
        (_, Some("chown")) => Some(Flash {
            ok: false,
            text: "Der Besitz ließ sich nicht vollständig reparieren — Details im \
                   Journal (`journalctl -u paneld`).",
        }),
        (_, Some("remove")) => Some(Flash {
            ok: false,
            text:
                "Der Daemon konnte die Site nicht entfernen. Der letzte Fehler steht in der Liste.",
        }),
        _ => None,
    }
}

async fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    detail: Option<&str>,
    ip: &str,
) {
    if let Err(err) = state
        .db
        .audit(actor, action, Some(target), detail, Some(ip))
        .await
    {
        tracing::warn!(error = %err, action = action, "cannot write audit entry");
    }
}

/// Re-render the form with a message. `target` keeps the form in edit mode, so
/// a rejected change cannot silently turn into a "new site" attempt.
fn form_error(
    state: &AppState,
    session: &state::Session,
    target: Option<&Slug>,
    draft: &SiteDraft,
    message: &str,
) -> Response {
    let csrf = session.csrf(state);
    let title = if target.is_some() {
        "Site bearbeiten"
    } else {
        "Neue Site"
    };
    let page = page_for(state, session, &csrf, title, Nav::Sites);
    html(
        StatusCode::UNPROCESSABLE_ENTITY,
        view::site_form(
            &page,
            &csrf,
            target.map(Slug::as_str),
            draft,
            Some(message),
            None,
        ),
    )
}

pub async fn list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };

    let sites = match state.db.list_sites().await {
        Ok(sites) => sites,
        Err(err) => return internal_error(&err),
    };
    // The daemon's view is optional: a stopped daemon must not break the page.
    let active = state::diagnose(&state)
        .await
        .ok()
        .map(|report| report.sites);
    // Same for the probe cache; without it the column simply shows no value.
    let uptime = state::uptime(&state).await.ok();

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Sites", Nav::Sites);
    html(
        StatusCode::OK,
        view::sites(
            &page,
            &sites,
            active.as_deref(),
            uptime.as_ref(),
            session.can_write(),
            flash(&query).as_ref(),
        ),
    )
}

/// `GET /sites/import`: site directories the daemon found but the panel's
/// inventory does not know — for example after a manual nginx setup.
///
/// The scan itself is read-only and lives in the daemon; this page only shows
/// the hits and offers to record them. A stopped daemon is not a 500: the page
/// explains that it cannot look right now.
pub async fn import_form(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let mut error = None;
    let mut hits = Vec::new();
    match state::call(&state, &Request::SiteScan).await {
        Ok(IpcResponse::SiteScan(scanned)) => {
            let known = match state.db.list_sites().await {
                Ok(sites) => sites.into_iter().map(|site| site.slug).collect::<Vec<_>>(),
                Err(err) => return internal_error(&err),
            };
            hits = scanned
                .into_iter()
                .filter(|hit| !known.contains(&hit.slug))
                .collect();
        }
        Ok(other) => error = Some(format!("Der Daemon hat unerwartet geantwortet: {other:?}")),
        Err(err) => error = Some(err.message()),
    }

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Sites übernehmen", Nav::Sites);
    html(
        StatusCode::OK,
        view::sites_import(
            &page,
            &hits,
            error.as_deref(),
            &csrf,
            flash(&query).as_ref(),
        ),
    )
}

/// `POST /sites/import`: record the checked hits in the inventory.
///
/// Nothing is rendered or deployed — the sites are already serving. The scan is
/// repeated so that a page left open cannot import a directory that has been
/// removed in the meantime, and only hits of *that* scan are written.
pub async fn import(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let form = ImportForm::from_pairs(fields);
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    let scanned = match state::call(&state, &Request::SiteScan).await {
        Ok(IpcResponse::SiteScan(sites)) => sites,
        _ => return redirect("/sites/import?err=scan"),
    };
    let chosen: Vec<_> = scanned
        .into_iter()
        .filter(|hit| form.slug.iter().any(|slug| slug == &hit.slug))
        .collect();
    if chosen.is_empty() {
        return redirect("/sites/import?err=none");
    }

    let existing = match state.db.list_sites().await {
        Ok(sites) => sites.into_iter().map(|site| site.slug).collect::<Vec<_>>(),
        Err(err) => return internal_error(&err),
    };

    let mut imported = Vec::new();
    for hit in chosen {
        // Two tabs, or a second click on a stale page: the row exists already.
        if existing.iter().any(|slug| slug == &hit.slug) {
            continue;
        }
        let Ok(slug) = Slug::parse(&hit.slug) else {
            continue;
        };
        let docroot = state.layout.docroot(&slug).display().to_string();
        // Two independent reasons for `error`: no release to serve, or no
        // vhost/domain so that nothing serves the row at all.
        let (status, last_error) = match (hit.active.as_deref(), hit.domains.is_empty()) {
            (Some(_), false) => ("active", None),
            (Some(_), true) => ("error", Some("kein Vhost/keine Domain gefunden")),
            (None, _) => ("error", Some("kein aktives Release (current fehlt)")),
        };

        let record = NewSite {
            slug: slug.as_str(),
            name: slug.as_str(),
            kind: &hit.kind,
            upstream: hit.upstream.as_deref(),
            // A vhost does not remember the preset that produced it; the form
            // can set it again without touching the running site.
            preset: "none",
            tls: &hit.tls,
            php: hit.php.as_deref(),
            status,
            docroot: &docroot,
            last_error,
            domains: &hit.domains,
            // Imported vhosts keep the defaults; the form can tune them.
            vhost: Default::default(),
            // A scanned directory has no path rules the panel could know.
            routes: &[],
            // An imported vhost carries no allowance the panel could know.
            quota_bytes: None,
            // A vhost does not know which engine once served it; MariaDB is
            // the panel's default and the safer assumption (the form changes it).
            database_engine: "mariadb",
        };
        if let Err(err) = state.db.save_site(&record, unix_now()).await {
            return internal_error(&err);
        }
        imported.push(hit.slug);
    }

    if imported.is_empty() {
        return redirect("/sites/import?err=none");
    }
    let detail = format!("übernommen: {}", imported.join(", "));
    // No single target: one request can import several sites, so the list goes
    // into the detail column.
    if let Err(err) = state
        .db
        .audit(
            &session.user.username,
            "site.import",
            None,
            Some(&detail),
            Some(&ip),
        )
        .await
    {
        tracing::warn!(error = %err, action = "site.import", "cannot write audit entry");
    }
    redirect("/sites?ok=imported")
}

/// `GET /sites/new`: the empty site form.
pub async fn new_form(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    if !session.can_write() {
        return forbidden();
    }

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Neue Site", Nav::Sites);
    html(
        StatusCode::OK,
        view::site_form(&page, &csrf, None, &SiteDraft::default(), None, None),
    )
}

/// Row values for the database; pointers borrow from the caller's values.
fn new_site<'a>(
    draft: &'a SiteDraft,
    spec: &'a SiteSpec,
    domains: &'a [String],
    docroot: &'a str,
    upstream: &'a Option<String>,
    status: &'a str,
    last_error: Option<&'a str>,
) -> NewSite<'a> {
    NewSite {
        slug: spec.slug.as_str(),
        name: draft.name.trim(),
        kind: spec.kind.as_str(),
        upstream: upstream.as_deref(),
        preset: spec.preset.as_str(),
        tls: spec.tls.as_str(),
        database_engine: spec.database_engine.as_str(),
        php: spec.php.as_ref().map(|version| version.as_str()),
        status,
        docroot,
        last_error,
        domains,
        vhost: spec.vhost.clone(),
        routes: &spec.routes,
        quota_bytes: spec.quota_bytes.and_then(|bytes| i64::try_from(bytes).ok()),
    }
}

/// The form fields become a draft; create and edit share every step after this.
impl From<SiteForm> for SiteDraft {
    fn from(form: SiteForm) -> Self {
        Self {
            name: form.name,
            primary_domain: form.primary_domain,
            aliases: form.aliases,
            kind: form.kind,
            upstream: form.upstream,
            preset: form.preset,
            tls: form.tls,
            database_engine: form.database_engine,
            php: form.php,
            websocket: form.websocket.is_some(),
            assets_cache: form.assets_cache.is_some(),
            max_body_mb: form.max_body_mb,
            timeout_secs: form.timeout_secs,
            bandwidth_kbps: form.bandwidth_kbps,
            redirect_to: form.redirect_to,
            redirect_permanent: form.redirect_permanent.is_some(),
            hotlink: form.hotlink.is_some(),
            rate_rps: form.rate_rps,
            rate_burst: form.rate_burst,
            rate_conns: form.rate_conns,
            proxy_routes: form.proxy_routes,
            quota_gib: form.quota_gib,
            protection_methods: form.protection_methods.is_some(),
            protection_paths: form.protection_paths.is_some(),
            protection_scanners: form.protection_scanners.is_some(),
            csp_enabled: form.csp_enabled.is_some(),
            csp_sources: form.csp_sources,
            csp_inline_scripts: form.csp_inline_scripts.is_some(),
            csp_inline_styles: form.csp_inline_styles.is_some(),
            csp_data_images: form.csp_data_images.is_some(),
            csp_allow_frames: form.csp_allow_frames.is_some(),
        }
    }
}

pub async fn create(
    State(state): State<SharedState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SiteForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };

    apply_site(&state, &session, &ip, form.into(), None, None).await
}

/// Shared apply path of "create" and "edit".
///
/// `target` names the existing site for an edit: its slug becomes the identity
/// (renaming must not create a second site) and its docroot is kept, because
/// the deployed files live there. `None` means a new site.
async fn apply_site(
    state: &AppState,
    session: &state::Session,
    ip: &str,
    draft: SiteDraft,
    target: Option<(&Slug, &str)>,
    success: Option<&str>,
) -> Response {
    apply_site_with(
        state,
        session,
        ip,
        draft,
        target,
        success,
        AfterApply {
            start_on_dns: true,
            reason: "site_update",
        },
    )
    .await
}

/// Die beiden Schalter, die „Anlegen“, „Bearbeiten“ und den Rückweg von einer
/// ACME-Order unterscheiden.
struct AfterApply {
    /// `false` on the way back from a finished provider order: the pair is on
    /// disk, so the daemon has no reason to refuse again — and if it does,
    /// starting *another* order from here would loop (per order a certificate
    /// request). The caller gets the rejection as a form error instead.
    start_on_dns: bool,
    /// Token für den Änderungsverlauf (`site_update`, `certificate`).
    reason: &'static str,
}

async fn apply_site_with(
    state: &AppState,
    session: &state::Session,
    ip: &str,
    draft: SiteDraft,
    target: Option<(&Slug, &str)>,
    success: Option<&str>,
    after: AfterApply,
) -> Response {
    let editing = target.is_some();
    let target_slug = target.map(|(slug, _)| slug);
    let spec = match target {
        Some((slug, _)) => draft.to_spec_for(slug),
        None => draft.to_spec(),
    };
    let spec = match spec {
        Ok(spec) => spec,
        Err(message) => return form_error(state, session, target_slug, &draft, &message),
    };

    let domains: Vec<String> = spec
        .all_domains()
        .map(|domain| domain.as_str().to_string())
        .collect();

    // A domain belongs to exactly one site; catch the conflict before the
    // daemon writes anything. The site's own row (e.g. left over from a
    // rejected attempt) must not count as a conflict.
    let existing = match state.db.site_by_slug(spec.slug.as_str()).await {
        Ok(site) => site,
        Err(err) => return internal_error(&err),
    };
    let existing_id = existing.as_ref().map(|site| site.id);
    match state.db.domains_taken(&domains, existing_id).await {
        Ok(taken) if !taken.is_empty() => {
            let message = format!(
                "Bereits einer anderen Site zugeordnet: {}. Bitte dort zuerst entfernen.",
                taken.join(", ")
            );
            return form_error(state, session, target_slug, &draft, &message);
        }
        Ok(_) => {}
        Err(err) => return internal_error(&err),
    }

    // An edit keeps the docroot of the row: the releases are already there.
    let docroot = match target {
        Some((_, stored)) if !stored.is_empty() => stored.to_string(),
        _ => state.layout.docroot(&spec.slug).display().to_string(),
    };
    let upstream = match &spec.kind {
        SiteKind::ReverseProxy { upstream } => Some(upstream.to_string()),
        SiteKind::Static => None,
    };

    // Den bisherigen Zustand festhalten, *bevor* geschrieben wird: der Verlauf
    // ist die Stelle, an der ein Fehlgriff im Formular rückholbar ist. Nach
    // allen Vorprüfungen, damit ein abgelehnter Versuch keinen Eintrag erzeugt.
    if let Some(previous) = &existing {
        if let Err(err) = state
            .db
            .snapshot_site(previous, after.reason, &session.user.username, unix_now())
            .await
        {
            return internal_error(&err);
        }
    }

    match state::call(state, &Request::SiteApply { spec: spec.clone() }).await {
        Ok(IpcResponse::SiteApplied(report)) => {
            let record = new_site(&draft, &spec, &domains, &docroot, &upstream, "active", None);
            if let Err(err) = state.db.save_site(&record, unix_now()).await {
                return internal_error(&err);
            }
            audit(
                state,
                &session.user.username,
                if editing { "site_update" } else { "site_apply" },
                spec.slug.as_str(),
                Some(&format!("domains: {}", domains.join(", "))),
                ip,
            )
            .await;
            tracing::info!(
                slug = spec.slug.as_str(),
                reloaded = report.reloaded,
                updated = editing,
                "site applied"
            );
            redirect(success.unwrap_or(if editing {
                "/sites?ok=updated"
            } else {
                "/sites?ok=created"
            }))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteApply response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // A wildcard ACME site cannot be applied before its pair exists:
            // the daemon refuses with this code instead of rendering a TLS
            // vhost that points at files nobody created. The row is stored as
            // `pending` and the order is started, so the certificate page can
            // show the TXT records.
            if error.code == "acme_dns01" {
                if !after.start_on_dns {
                    tracing::warn!(
                        slug = spec.slug.as_str(),
                        "vhost refused with acme_dns01 although a pair was just issued"
                    );
                    return form_error(
                        state,
                        session,
                        target_slug,
                        &draft,
                        &format!(
                            "Der Daemon hat den Vhost trotz vorhandenem Zertifikat abgelehnt: {}",
                            error.message
                        ),
                    );
                }
                return start_dns_order(state, session, ip, &draft, &spec, &domains, &docroot)
                    .await;
            }

            let detail = format!("{}: {}", error.code, error.message);
            let record = new_site(
                &draft,
                &spec,
                &domains,
                &docroot,
                &upstream,
                "error",
                Some(&detail),
            );
            if let Err(err) = state.db.save_site(&record, unix_now()).await {
                tracing::error!(error = %err, "cannot store the failed site");
            }
            audit(
                state,
                &session.user.username,
                if editing {
                    "site_update_failed"
                } else {
                    "site_apply_failed"
                },
                spec.slug.as_str(),
                Some(&detail),
                ip,
            )
            .await;
            form_error(
                state,
                session,
                target_slug,
                &draft,
                &format!("Der Daemon hat den Vhost abgelehnt: {detail}"),
            )
        }
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Prefilled form for an existing site.
pub async fn edit_form(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<FlashQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };
    if !session.can_write() {
        return forbidden();
    }

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Site bearbeiten", Nav::Sites);
    let draft = SiteDraft::from_site(&site);
    html(
        StatusCode::OK,
        view::site_form(
            &page,
            &csrf,
            Some(slug.as_str()),
            &draft,
            None,
            flash(&query).as_ref(),
        ),
    )
}

/// Read-only log view of one site.
///
/// The daemon reads the file: nginx's logs belong to root, so `panel-web` can
/// not open them, and the panel must not make them readable for the web user
/// just to show a tail. An unknown slug is a `404`; a site that never received a
/// request has no log yet, which the page explains instead of failing. Every
/// role may look — the list already shows docroot and domains, and the log is
/// the first place an operator looks when a site misbehaves.
pub async fn logs(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<LogsQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    // An unknown `which` falls back to access instead of failing the page.
    let which = query
        .which
        .as_deref()
        .and_then(LogKind::parse)
        .unwrap_or(LogKind::Access);
    let lines = query
        .lines
        .unwrap_or(DEFAULT_LOG_LINES)
        .clamp(1, MAX_LOG_LINES);

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Logs", Nav::Sites);

    let request = Request::SiteLogs {
        slug: slug.as_str().to_string(),
        which,
        lines,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Logs(report)) => html(
            StatusCode::OK,
            view::site_logs(&page, &site, &report, lines),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteLogs response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_logs_failed(&page, &site, which, lines, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Read-only access-log statistics of one site.
///
/// Counting happens in the daemon for the same reason as reading the log: the
/// file belongs to nginx. The day window arrives as `?days=`, is matched against
/// the three the page offers and otherwise falls back to 30 — a hand-written
/// `days=99999` must not turn a cheap query into a full-log scan.
pub async fn stats(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<StatsQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let days = match query
        .days
        .as_deref()
        .and_then(|raw| raw.parse::<u32>().ok())
    {
        Some(days) if SITE_STATS_WINDOWS.contains(&days) => days,
        _ => DEFAULT_SITE_STATS_DAYS,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Statistik", Nav::Sites);

    let request = Request::SiteStats {
        slug: slug.as_str().to_string(),
        days,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::SiteStats(report)) => {
            // The export carries exactly the numbers the page shows for the same
            // window, so nothing can drift between reading and downloading.
            if query.format.as_deref() == Some("csv") {
                let filename =
                    format!("{}-statistik-{}tage.csv", slug.as_str(), report.window_days);
                return attachment(csv::stats(&report), "text/csv; charset=utf-8", &filename);
            }
            html(StatusCode::OK, view::site_stats(&page, &site, &report))
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteStats response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_stats_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Stored day-by-day history of one site.
///
/// The statistics page counts the live log; this page reads what the daemon
/// keeps in `<root>/stats/<slug>.log`, so it still answers after logrotate has
/// emptied the file. `?days=` is matched against the three offered windows;
/// `format=csv` downloads exactly the rows the page shows.
pub async fn stats_history(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<StatsQuery>,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let days = match query
        .days
        .as_deref()
        .and_then(|raw| raw.parse::<u32>().ok())
    {
        Some(days) if SITE_HISTORY_WINDOWS.contains(&days) => days,
        _ => DEFAULT_SITE_HISTORY_DAYS,
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Statistik", Nav::Sites);

    let request = Request::SiteStatsHistory {
        slug: slug.as_str().to_string(),
        days,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::SiteStatsHistory(report)) => {
            if query.format.as_deref() == Some("csv") {
                let filename = format!("{}-verlauf-{}tage.csv", slug.as_str(), report.window_days);
                return attachment(csv::history(&report), "text/csv; charset=utf-8", &filename);
            }
            html(
                StatusCode::OK,
                view::site_stats_history(&page, &site, &report),
            )
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteStatsHistory response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_stats_history_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Read-only certificate view of one site.
///
/// The chain below `<ssl>/<slug>` is root-only, so the daemon reads it and
/// sends subject, issuer, validity and SANs. The state (`missing`, `expired`,
/// `expiring`, `unreadable`, `valid`) is decided by the daemon with the same
/// 30-day window the renewer uses, so this page cannot disagree with what
/// `paneld` is doing.
pub async fn certificate(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Zertifikat", Nav::Sites);

    let request = Request::CertificateStatus {
        slug: slug.as_str().to_string(),
    };

    let writable = session.can_write();

    match state::call(&state, &request).await {
        Ok(IpcResponse::Certificate(report)) => html(
            StatusCode::OK,
            view::site_certificate(&page, &site, &report, writable, None),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected CertificateStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_certificate_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Installs an uploaded certificate pair and switches the site to it.
///
/// Two steps that must stay in this order: the daemon verifies and writes the
/// pair first, only then the row is saved with `tls = imported` and the vhost
/// re-rendered. A rejected pair therefore never shows up as "imported" in the
/// list, and the site keeps serving what it had.
pub async fn certificate_import(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CertificateImportForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Zertifikat", Nav::Sites);
    let writable = session.can_write();

    if form.fullchain.trim().is_empty() || form.privkey.trim().is_empty() {
        return html(
            StatusCode::OK,
            view::site_certificate_failed(
                &page,
                &site,
                "Bitte Zertifikatskette und privaten Schlüssel einfügen.",
            ),
        );
    }

    let request = Request::CertificateImport {
        slug: slug.as_str().to_string(),
        fullchain: form.fullchain,
        privkey: form.privkey,
    };

    match state::call(&state, &request).await {
        Ok(IpcResponse::Certificate(_report)) => {
            audit(
                &state,
                &session.user.username,
                "certificate_import",
                slug.as_str(),
                Some("eigenes Zertifikat"),
                &ip,
            )
            .await;

            // The pair is on disk and verified; now let the daemon render the
            // vhost with it and record the new TLS mode.
            let mut draft = SiteDraft::from_site(&site);
            draft.tls = "imported".to_string();
            apply_site(
                &state,
                &session,
                &ip,
                draft,
                Some((&slug, site.docroot.as_str())),
                Some(&format!("/sites/{slug}/certificate")),
            )
            .await
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected CertificateImport response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // Show the reason next to the fields, with the facts the site still
            // has; a second read is cheap and only happens on failure.
            let request = Request::CertificateStatus {
                slug: slug.as_str().to_string(),
            };
            match state::call(&state, &request).await {
                Ok(IpcResponse::Certificate(report)) => html(
                    StatusCode::OK,
                    view::site_certificate(&page, &site, &report, writable, Some(&error.message)),
                ),
                _ => html(
                    StatusCode::OK,
                    view::site_certificate_failed(&page, &site, &error.message),
                ),
            }
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Store the site as `pending` and open a dns-01 order for it.
///
/// The order comes before the vhost: without the pair nginx has nothing to
/// serve over TLS, so the daemon refuses the apply and this path keeps the row
/// (the certificate page needs it) and shows the TXT records instead.
async fn start_dns_order(
    state: &AppState,
    session: &state::Session,
    ip: &str,
    draft: &SiteDraft,
    spec: &SiteSpec,
    domains: &[String],
    docroot: &str,
) -> Response {
    let upstream = match &spec.kind {
        SiteKind::ReverseProxy { upstream } => Some(upstream.to_string()),
        SiteKind::Static => None,
    };
    let record = new_site(
        draft,
        spec,
        domains,
        docroot,
        &upstream,
        "pending",
        Some("DNS-Challenge offen"),
    );
    if let Err(err) = state.db.save_site(&record, unix_now()).await {
        return internal_error(&err);
    }

    let request = Request::AcmeDnsStart {
        slug: spec.slug.to_string(),
        domains: domains.to_vec(),
    };
    let detail = format!("domains: {}", domains.join(", "));

    match state::call(state, &request).await {
        Ok(IpcResponse::AcmeDnsChallenge { .. }) => {
            audit(
                state,
                &session.user.username,
                "certificate_dns_start",
                spec.slug.as_str(),
                Some(&detail),
                ip,
            )
            .await;
            redirect(&format!("/sites/{}/certificate", spec.slug))
        }
        // Ein Anbieter in `panel.toml` hat die Records selbst gesetzt und die
        // Order abgeschlossen; es gibt keinen zweiten Schritt. Der Vhost fehlt
        // aber noch (ohne Paar hat der Daemon ihn abgelehnt) — derselbe Weg wie
        // nach `dns_finish`: das Paar ist da, jetzt rendern.
        Ok(IpcResponse::Certificate(_)) => {
            audit(
                state,
                &session.user.username,
                "certificate_dns_issued",
                spec.slug.as_str(),
                Some(&detail),
                ip,
            )
            .await;

            // `Box::pin`/`start_on_dns = false`: der Rückweg über `apply_site`
            // darf keine zweite Order starten (siehe `apply_site_with`).
            Box::pin(apply_site_with(
                state,
                session,
                ip,
                draft.clone(),
                Some((&spec.slug, docroot)),
                Some(&format!("/sites/{}/certificate", spec.slug)),
                AfterApply {
                    start_on_dns: false,
                    reason: "certificate",
                },
            ))
            .await
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected AcmeDnsStart response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // The row stays `pending`: the certificate page offers the start
            // button again, and the message says why it did not work.
            audit(
                state,
                &session.user.username,
                "certificate_dns_start_failed",
                spec.slug.as_str(),
                Some(&error.message),
                ip,
            )
            .await;
            form_error(
                state,
                session,
                Some(&spec.slug),
                draft,
                &format!("DNS-Auftrag fehlgeschlagen: {}", error.message),
            )
        }
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Start a dns-01 order for an existing site (the button on the certificate
/// page, used for wildcards and for their manual renewal).
pub async fn dns_start(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let draft = SiteDraft::from_site(&site);
    let spec = match draft.to_spec_for(&slug) {
        Ok(spec) => spec,
        // The row no longer builds a valid spec (an old version wrote it):
        // say so instead of starting an order for half a site.
        Err(message) => {
            return certificate_page(&state, &session, &slug, Some(&message)).await;
        }
    };
    let domains: Vec<String> = spec
        .all_domains()
        .map(|domain| domain.as_str().to_string())
        .collect();

    let request = Request::AcmeDnsStart {
        slug: slug.to_string(),
        domains,
    };
    match state::call(&state, &request).await {
        Ok(IpcResponse::AcmeDnsChallenge { records, .. }) => {
            audit(
                &state,
                &session.user.username,
                "certificate_dns_start",
                slug.as_str(),
                Some(&format!("{} Record(s)", records.len())),
                &ip,
            )
            .await;
            redirect(&format!("/sites/{slug}/certificate"))
        }
        // Ein Anbieter in `panel.toml` hat die Records selbst gesetzt und die
        // Order abgeschlossen; es gibt keinen zweiten Schritt. Der Vhost fehlt
        // aber noch (die Site steht als `pending`), also wie nach `dns_finish`
        // jetzt rendern.
        Ok(IpcResponse::Certificate(_)) => {
            audit(
                &state,
                &session.user.username,
                "certificate_dns_issued",
                slug.as_str(),
                Some("DNS-Challenge über den Anbieter bestätigt"),
                &ip,
            )
            .await;

            let draft = SiteDraft::from_site(&site);
            apply_site_with(
                &state,
                &session,
                &ip,
                draft,
                Some((&slug, site.docroot.as_str())),
                Some(&format!("/sites/{slug}/certificate")),
                AfterApply {
                    start_on_dns: false,
                    reason: "certificate",
                },
            )
            .await
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected AcmeDnsStart response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            audit(
                &state,
                &session.user.username,
                "certificate_dns_start_failed",
                slug.as_str(),
                Some(&error.message),
                &ip,
            )
            .await;
            certificate_page(
                &state,
                &session,
                &slug,
                Some(&format!("DNS-Auftrag fehlgeschlagen: {}", error.message)),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Finish the open dns-01 order and render the vhost with the new pair.
///
/// Same order as the import path: the daemon validates and installs first, only
/// then the site is applied (which also flips the row back to `active`). A
/// failed validation leaves the order open and the records on the page.
pub async fn dns_finish(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let request = Request::AcmeDnsFinish {
        slug: slug.to_string(),
    };
    match state::call(&state, &request).await {
        Ok(IpcResponse::Certificate(_report)) => {
            audit(
                &state,
                &session.user.username,
                "certificate_dns_finish",
                slug.as_str(),
                Some("DNS-Challenge bestätigt"),
                &ip,
            )
            .await;

            // `start_on_dns = false`: the pair is on disk, a refusal here must
            // not start a second order (see `apply_site_with`).
            let draft = SiteDraft::from_site(&site);
            apply_site_with(
                &state,
                &session,
                &ip,
                draft,
                Some((&slug, site.docroot.as_str())),
                Some(&format!("/sites/{slug}/certificate")),
                AfterApply {
                    start_on_dns: false,
                    reason: "certificate",
                },
            )
            .await
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected AcmeDnsFinish response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            // The order stays open on purpose: usually the zone has not
            // propagated yet, and pressing the button again is the fix.
            audit(
                &state,
                &session.user.username,
                "certificate_dns_finish_failed",
                slug.as_str(),
                Some(&error.message),
                &ip,
            )
            .await;
            certificate_page(
                &state,
                &session,
                &slug,
                Some(&format!(
                    "Die Zertifizierungsstelle hat den Auftrag nicht bestätigt: {}",
                    error.message
                )),
            )
            .await
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// The certificate page, rendered from a fresh report.
///
/// Used after a failed start/finish: the operator stays on the page with the
/// records and the reason, instead of being sent to a form that would lose it.
async fn certificate_page(
    state: &AppState,
    session: &state::Session,
    slug: &Slug,
    message: Option<&str>,
) -> Response {
    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    let csrf = session.csrf(state);
    let page = page_for(state, session, &csrf, "Zertifikat", Nav::Sites);
    let writable = session.can_write();
    let request = Request::CertificateStatus {
        slug: slug.as_str().to_string(),
    };

    match state::call(state, &request).await {
        Ok(IpcResponse::Certificate(report)) => html(
            StatusCode::OK,
            view::site_certificate(&page, &site, &report, writable, message),
        ),
        Ok(other) => {
            tracing::error!(?other, "unexpected CertificateStatus response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => html(
            StatusCode::OK,
            view::site_certificate_failed(&page, &site, &error.message),
        ),
        Err(error) if error.is_unavailable() => super::daemon_down(state, session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

/// Rewrites an existing site. An unknown slug is a `404`, never an insert.
pub async fn update(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<SiteForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    apply_site(
        &state,
        &session,
        &ip,
        form.into(),
        Some((&slug, site.docroot.as_str())),
        None,
    )
    .await
}

pub async fn delete_confirm(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = state::session(&state, &headers).await else {
        return redirect("/login");
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let site = match state.db.site_by_slug(slug.as_str()).await {
        Ok(Some(site)) => site,
        Ok(None) => return not_found(),
        Err(err) => return internal_error(&err),
    };

    if !session.can_write() {
        return forbidden();
    }

    let csrf = session.csrf(&state);
    let page = page_for(&state, &session, &csrf, "Site löschen", Nav::Sites);
    html(StatusCode::OK, view::site_delete(&page, &site, &csrf))
}

pub async fn destroy(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnly>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    let request = Request::SiteRemove {
        slug: slug.as_str().to_string(),
    };

    match state::call(&state, &request).await {
        Ok(_) => {
            match state.db.delete_site(slug.as_str()).await {
                Ok(true) => {}
                Ok(false) => tracing::warn!(
                    slug = slug.as_str(),
                    "daemon removed a site the panel did not know"
                ),
                Err(err) => return internal_error(&err),
            }
            audit(
                &state,
                &session.user.username,
                "site_remove",
                slug.as_str(),
                None,
                &ip,
            )
            .await;
            redirect("/sites?ok=deleted")
        }
        Err(DaemonError::Remote(error)) => {
            let detail = format!("{}: {}", error.code, error.message);
            if let Err(err) = state
                .db
                .set_site_status(slug.as_str(), "error", Some(&detail), unix_now())
                .await
            {
                tracing::warn!(error = %err, "cannot store the remove error");
            }
            audit(
                &state,
                &session.user.username,
                "site_remove_failed",
                slug.as_str(),
                Some(&detail),
                &ip,
            )
            .await;
            redirect("/sites?err=remove")
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}

#[derive(Debug, Deserialize)]
pub struct FixOwnershipForm {
    pub csrf: String,
}

/// Give the active release back to the site user.
///
/// Uploads, git deploys and restores unpack as root, and refusals (no
/// `web_user`, no release yet) come back as a 422 on the form, next to the
/// button that caused them. The operation is idempotent, so the redirect is
/// safe to reload.
pub async fn fix_ownership(
    State(state): State<SharedState>,
    Path(slug): Path<String>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Form(form): Form<FixOwnershipForm>,
) -> Response {
    let (session, ip) = match guard_write(&state, &headers, peer.as_ref(), &form.csrf).await {
        Ok(guard) => (guard.session, guard.ip),
        Err(response) => return *response,
    };
    let Ok(slug) = Slug::parse(&slug) else {
        return not_found();
    };

    match state::call(
        &state,
        &Request::SiteChown {
            slug: slug.as_str().to_string(),
        },
    )
    .await
    {
        Ok(IpcResponse::SiteChowned(report)) => {
            let detail = format!(
                "{} Einträge, {} Fehler",
                report.entries,
                report.failures.len()
            );
            audit(
                &state,
                &session.user.username,
                "site_chown",
                slug.as_str(),
                Some(&detail),
                &ip,
            )
            .await;

            if report.failures.is_empty() {
                redirect(&format!("/sites/{slug}?ok=chowned"))
            } else {
                tracing::warn!(
                    slug = %slug,
                    failures = ?report.failures,
                    "ownership repair left files behind"
                );
                redirect(&format!("/sites/{slug}?err=chown"))
            }
        }
        Ok(other) => {
            tracing::error!(?other, "unexpected SiteChown response");
            internal_error(&anyhow::anyhow!("unerwartete Antwort vom Daemon"))
        }
        Err(DaemonError::Remote(error)) => {
            let site = match state.db.site_by_slug(slug.as_str()).await {
                Ok(Some(site)) => site,
                Ok(None) => return not_found(),
                Err(err) => return internal_error(&err),
            };
            let draft = SiteDraft::from_site(&site);
            form_error(&state, &session, Some(&slug), &draft, &error.message)
        }
        Err(error) if error.is_unavailable() => super::daemon_down(&state, &session, &error),
        Err(error) => internal_error(&anyhow::anyhow!(error.message())),
    }
}
