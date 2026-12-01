//! Server-side HTML rendering. German UI, no template engine, no JavaScript.
//!
//! Every value that comes from the filesystem, the daemon or user input goes
//! through [`esc`] — the panel must never emit unescaped foreign strings.

use panel_ipc::{
    BackupEntry, BackupKind, BackupListReport, CertState, CertificateListReport, CertificateReport,
    CronListReport, DatabaseStatusReport, DiagnoseReport, FirewallReport, LogKind, NotifyReport,
    ScannedSite, SiteLogsReport, SystemStatsReport, MAX_UPLOAD_BYTES,
};
use panel_system::local_stamp;

use crate::db::{
    AuditRow, DeployRow, SessionRow, Site, SiteDatabase, User, UserRow, AUDIT_EXPORT_MAX,
};
use crate::siteform::SiteDraft;

/// Entry of the main navigation a page belongs to.
///
/// The bar is rendered from `Nav::ENTRIES`, so a page cannot forget its link —
/// and the same variant decides which entry is highlighted, instead of the view
/// guessing from a title or a path prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Nav {
    Status,
    Sites,
    Certificates,
    Firewall,
    Backups,
    Databases,
    Audit,
    Users,
    Account,
    /// Login, setup and error pages: no entry is current.
    None,
}

impl Nav {
    /// Visible entries in display order: variant, href, label.
    const ENTRIES: [(Nav, &'static str, &'static str); 9] = [
        (Nav::Status, "/", "Status"),
        (Nav::Sites, "/sites", "Sites"),
        (Nav::Certificates, "/certificates", "Zertifikate"),
        (Nav::Firewall, "/firewall", "Firewall"),
        (Nav::Backups, "/backups", "Backups"),
        (Nav::Databases, "/databases", "Datenbanken"),
        (Nav::Audit, "/audit", "Audit"),
        (Nav::Users, "/users", "Benutzer"),
        (Nav::Account, "/account", "Konto"),
    ];

    /// Whether `role` may see the entry: the database page shows generated
    /// passwords and the audit log is a security record, so both are for
    /// writers; account management is for admins.
    fn visible_to(self, role: Option<&str>) -> bool {
        match self {
            Nav::Databases | Nav::Audit => matches!(role, Some("admin" | "operator")),
            Nav::Users => role == Some("admin"),
            Nav::None => false,
            _ => true,
        }
    }
}

/// Shared page chrome: which page, who is logged in, which CSRF token to use.
pub struct Page<'a> {
    pub title: &'a str,
    pub profile: &'a str,
    pub user: Option<&'a str>,
    /// Role of `user`; decides whether the account-management link is shown.
    pub role: Option<&'a str>,
    pub csrf: Option<&'a str>,
    /// The entry of the menu bar that is coloured as current.
    pub nav: Nav,
}

impl Page<'_> {
    fn nav(&self) -> String {
        match (self.user, self.csrf) {
            (Some(user), Some(csrf)) => {
                let mut links = String::new();
                for (entry, href, label) in Nav::ENTRIES {
                    if !entry.visible_to(self.role) {
                        continue;
                    }
                    if entry == self.nav {
                        // The class colours the entry, `aria-current` is what a
                        // screen reader announces.
                        links.push_str(&format!(
                            r#"<a class="active" aria-current="page" href="{href}">{label}</a>"#
                        ));
                    } else {
                        links.push_str(&format!(r#"<a href="{href}">{label}</a>"#));
                    }
                }

                format!(
                    r#"<nav class="links">{links}</nav>
<nav class="who"><span>{user}</span>
<form method="post" action="/logout">
<input type="hidden" name="csrf" value="{csrf}">
<button class="link" type="submit">Abmelden</button>
</form></nav>"#,
                    user = esc(user),
                    csrf = esc(csrf),
                )
            }
            _ => String::new(),
        }
    }
}

const CSS: &str = r#"
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; padding: 2rem 1rem;
         background: #0f1115; color: #e6e8eb; }
  main { max-width: 60rem; margin: 0 auto; }
  header { display: flex; align-items: baseline; gap: .75rem; flex-wrap: wrap; }
  h1 { font-size: 1.5rem; margin: 0; }
  .badge { font-size: .75rem; padding: .15rem .5rem; border-radius: 999px;
           background: #1f6feb; color: #fff; text-transform: uppercase; letter-spacing: .04em; }
  .who { margin-left: auto; display: flex; align-items: baseline; gap: .75rem;
         font-size: .85rem; color: #8b949e; }
  .who form { margin: 0; }
  nav.links { display: flex; gap: .9rem; font-size: .85rem; flex-wrap: wrap; }
  nav.links a { color: #8b949e; text-decoration: none; }
  nav.links a:hover { color: #e6e8eb; }
  /* The current page: a filled chip in the accent colour, so it is visible
     without hovering. Padding keeps the text baseline aligned with the h1. */
  nav.links a.active { color: #fff; font-weight: 600; background: #1f6feb;
    border-radius: .3rem; padding: .12rem .45rem; }
  .grid { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr));
          margin: 1.5rem 0; }
  .card { background: #171a21; border: 1px solid #242832; border-radius: .6rem; padding: 1rem; }
  .card h2 { font-size: .8rem; text-transform: uppercase; letter-spacing: .06em;
             color: #8b949e; margin: 0 0 .5rem; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85em; }
  .muted { color: #8b949e; margin: 0; }
  table { width: 100%; border-collapse: collapse; font-size: .9rem; }
  th { text-align: left; color: #8b949e; font-weight: 500; padding: .35rem .5rem;
       border-bottom: 1px solid #242832; }
  td { padding: .35rem .5rem; border-bottom: 1px solid #1c2028; }
  td.ok { color: #3fb950; }
  td.warn { color: #d29922; }
  td.bad { color: #f85149; }
  ul.sites, ul.warnings { margin: 0; padding-left: 1.2rem; }
  ul.warnings li { color: #d29922; }
  form.stacked { display: grid; gap: .85rem; max-width: 26rem; margin-top: 1rem; }
  label { display: grid; gap: .3rem; font-size: .85rem; color: #b6bec8; }
  input[type=text], input[type=password] { padding: .55rem .6rem; border-radius: .4rem;
    border: 1px solid #2a3040; background: #0f1115; color: inherit; font-size: .95rem; }
  select, textarea { padding: .55rem .6rem; border-radius: .4rem; border: 1px solid #2a3040;
    background: #0f1115; color: inherit; font-size: .95rem; font-family: inherit; }
  input[type=file] { padding: .5rem .6rem; border-radius: .4rem; border: 1px dashed #2a3040;
    background: #0f1115; color: inherit; font-size: .9rem; }
  textarea { min-height: 4.5rem; resize: vertical; }
  input:focus { outline: 2px solid #1f6feb; outline-offset: 1px; }
  button[type=submit] { padding: .6rem .9rem; border-radius: .4rem; border: 1px solid #2a3040;
    background: #1f6feb; color: #fff; font-size: .9rem; cursor: pointer; justify-self: start; }
  button.link { background: transparent; border: 0; color: #8b949e; padding: 0;
    font-size: .8rem; cursor: pointer; text-decoration: underline; }
  .alert { border: 1px solid #f85149; background: #1f1417; border-radius: .5rem;
           padding: .7rem .9rem; font-size: .9rem; max-width: 26rem; }
  .flash { border-radius: .5rem; padding: .6rem .9rem; font-size: .9rem;
           margin: 1rem 0; max-width: 44rem; }
  .flash.ok { border: 1px solid #238636; background: #0f1f14; color: #3fb950; }
  .flash.bad { border: 1px solid #f85149; background: #1f1417; color: #f0a9a5; }
  td code { overflow-wrap: anywhere; }
  .row-actions form { margin: 0; }
  form.inline { display: flex; gap: .4rem; align-items: center; margin: 0; }
  form.inline select { padding: .3rem .4rem; font-size: .85rem; }
  .badge.you { background: #238636; }
  a.danger { color: #f85149; text-decoration: none; font-size: .85rem; }
  a.danger:hover { text-decoration: underline; }
  a.plain { color: #1f6feb; text-decoration: none; }
  a.plain:hover { text-decoration: underline; }
  .pager { display: flex; gap: 1rem; font-size: .85rem; margin: .75rem 0; }
  .pager:empty { display: none; }
  .tabs { display: flex; gap: 1rem; font-size: .9rem; margin: .75rem 0 0; }
  .tabs strong { color: #e6e8eb; }
  pre.logs { background: #0b0d11; border: 1px solid #242832; border-radius: .5rem; padding: .8rem;
             overflow: auto; max-height: 32rem; margin: 1rem 0; font-size: .78rem; line-height: 1.45;
             font-family: ui-monospace, SFMono-Regular, Menlo, monospace; white-space: pre; }
  .hint { color: #8b949e; font-size: .8rem; max-width: 26rem; }
  footer { margin-top: 2rem; color: #8b949e; font-size: .8rem; }
  footer a { color: #58a6ff; text-decoration: none; }
  footer a:hover { text-decoration: underline; }
"#;

fn shell(page: &Page<'_>, body: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kodimans Server Panel — {title}</title>
<style>{CSS}</style>
</head>
<body>
<main>
<header>
  <h1>Kodimans Server Panel</h1>
  <span class="badge">{profile}</span>
  {nav}
</header>
{body}
<footer>Kodimans Server Panel {version} · Profil {profile}<br>
Ersteller: <strong>Kodiman_Himself</strong> ·
Ko-fi: <a href="https://ko-fi.com/kodimanhimself" rel="noopener">ko-fi.com/kodimanhimself</a> ·
Telegram: <a href="https://t.me/Kodiman" rel="noopener">@Kodiman</a></footer>
</main>
</body>
</html>
"#,
        title = esc(page.title),
        profile = esc(page.profile),
        nav = page.nav(),
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// Minimal HTML escaping; the panel never trusts filesystem or config strings.
pub fn esc(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn sites_block(report: &DiagnoseReport) -> String {
    if report.sites.is_empty() {
        return "".to_string();
    }

    let mut list = String::from("<ul class=\"sites\">");
    for slug in &report.sites {
        list.push_str(&format!("<li><code>{}</code></li>", esc(slug)));
    }
    list.push_str("</ul>");
    list
}

fn acme_block(report: &DiagnoseReport) -> String {
    match &report.acme {
        Some(directory) => format!("<p><code>{}</code></p>", esc(directory)),
        None => "<p class=\"muted\">nicht konfiguriert</p>".to_string(),
    }
}

fn warnings_block(report: &DiagnoseReport, extra: &[String]) -> String {
    if report.warnings.is_empty() && extra.is_empty() {
        return "<p class=\"muted\">Keine Warnungen.</p>".to_string();
    }

    let mut list = String::from("<ul class=\"warnings\">");
    for warning in report.warnings.iter().chain(extra.iter()) {
        list.push_str(&format!("<li>{}</li>", esc(warning)));
    }
    list.push_str("</ul>");
    list
}

/// The notification card: configured channels, open topics, test button.
///
/// `None` means the daemon did not answer, so the card is left out. A disabled
/// notifier explains the two config keys instead of looking broken: "off" is a
/// legitimate state.
fn notifications_block(report: Option<&NotifyReport>, page: &Page<'_>) -> String {
    let Some(report) = report else {
        return String::new();
    };

    if !report.enabled {
        return r#"<section class="card" style="margin-top:1rem"><h2>Benachrichtigungen</h2>
<p class="muted">Aus. Setze <code>notify_mail</code> (Adresse) oder <code>notify_webhook</code> (URL) in <code>panel.toml</code> und starte <code>paneld</code> neu — dann melden sich ablaufende Zertifikate, fehlende Backups, voller Speicherplatz und fehlgeschlagene Erneuerungen einmalig selbst.</p></section>"#
            .to_string();
    }

    let mut channels = Vec::new();
    if let Some(mail) = &report.mail {
        channels.push(format!("Mail an <code>{}</code>", esc(mail)));
    }
    if let Some(webhook) = &report.webhook {
        channels.push(format!("Webhook <code>{}</code>", esc(webhook)));
    }
    let channels = if channels.is_empty() {
        "kein Kanal".to_string()
    } else {
        channels.join(" · ")
    };

    let error = match &report.error {
        Some(error) => format!(
            "<p class=\"flash bad\">Letzte Zustellung fehlgeschlagen: {}</p>",
            esc(error)
        ),
        None => String::new(),
    };

    let mut open = String::new();
    for topic in &report.open {
        open.push_str(&format!(
            "<li><strong>{}</strong> <code>{}</code> — {}</li>",
            notify_level_label(&topic.level),
            esc(&topic.topic),
            esc(&topic.text)
        ));
    }
    let open = if open.is_empty() {
        "<p class=\"muted\">Keine offenen Themen — alles ruhig.</p>".to_string()
    } else {
        format!("<ul class=\"warnings\">{open}</ul>")
    };

    // A test message leaves the host; only an admin configures the channels and
    // only an admin may trigger the test.
    let test = match (page.role, page.csrf) {
        (Some("admin"), Some(csrf)) => format!(
            r#"<form method="post" action="/notify/test">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit">Testnachricht senden</button>
</form>"#,
            csrf = esc(csrf)
        ),
        _ => String::new(),
    };

    format!(
        r#"<section class="card" style="margin-top:1rem"><h2>Benachrichtigungen</h2>
<p class="muted">{channels} · ab Stufe <code>{min_level}</code></p>
{error}{open}{test}</section>"#,
        min_level = esc(&report.min_level),
    )
}

fn notify_level_label(level: &str) -> &'static str {
    match level {
        "critical" => "Störung",
        "info" => "Hinweis",
        _ => "Warnung",
    }
}

/// Load, CPU, memory and disk as a row of cards.
///
/// Every value is optional: a host without `/proc` (macOS) shows "—" and the
/// page still works. Percentages are clamped so a bogus reading cannot draw a
/// bar outside its box.
fn resources_block(stats: Option<&SystemStatsReport>) -> String {
    let Some(stats) = stats else {
        return String::new();
    };

    let load = match (
        stats.load1_hundredths,
        stats.load5_hundredths,
        stats.load15_hundredths,
    ) {
        (Some(one), Some(five), Some(fifteen)) => format!(
            "{:.2} · {:.2} · {:.2}",
            one as f64 / 100.0,
            five as f64 / 100.0,
            fifteen as f64 / 100.0
        ),
        _ => "—".to_string(),
    };
    let cores = stats
        .cores
        .map(|cores| format!("{cores} Kerne"))
        .unwrap_or_else(|| "Kerne unbekannt".to_string());

    let cpu = match stats.cpu_percent {
        Some(percent) => format!(
            "<progress value=\"{percent}\" max=\"100\">{percent} %</progress>\
             <p class=\"muted\">{percent} % seit dem letzten Aufruf</p>"
        ),
        None => "<p class=\"muted\">noch kein Messintervall (erster Aufruf)</p>".to_string(),
    };

    let memory = match (stats.memory_total, stats.memory_available) {
        (Some(total), Some(available)) if total > 0 => {
            let used = total.saturating_sub(available);
            let percent = (used as f64 * 100.0 / total as f64).round() as u8;
            format!(
                "<progress value=\"{percent}\" max=\"100\">{percent} %</progress>\
                 <p class=\"muted\">{} von {} belegt</p>",
                human_bytes(used),
                human_bytes(total)
            )
        }
        _ => "<p class=\"muted\">—</p>".to_string(),
    };

    let disk = match (stats.disk_total, stats.disk_available) {
        (Some(total), Some(available)) if total > 0 => {
            let used = total.saturating_sub(available);
            let percent = (used as f64 * 100.0 / total as f64).round() as u8;
            format!(
                "<progress value=\"{percent}\" max=\"100\">{percent} %</progress>\
                 <p class=\"muted\">{} frei von {} auf <code>{}</code></p>",
                human_bytes(available),
                human_bytes(total),
                esc(&stats.disk_path)
            )
        }
        _ => "<p class=\"muted\">—</p>".to_string(),
    };

    let uptime = stats
        .uptime_secs
        .map(human_uptime)
        .unwrap_or_else(|| "—".to_string());

    format!(
        r#"<section class="grid">
  <div class="card"><h2>Load</h2><p>{load}</p><p class="muted">{cores}</p></div>
  <div class="card"><h2>CPU</h2>{cpu}</div>
  <div class="card"><h2>Arbeitsspeicher</h2>{memory}</div>
  <div class="card"><h2>Speicher</h2>{disk}</div>
  <div class="card"><h2>Laufzeit</h2><p>{uptime}</p><p class="muted">seit dem letzten Boot</p></div>
</section>

"#
    )
}

/// `93600` → `1 Tag 2 Stunden`; days and hours, minutes below an hour.
fn human_uptime(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;

    match (days, hours, minutes) {
        (0, 0, 0) => "weniger als 1 Minute".to_string(),
        (0, 0, 1) => "1 Minute".to_string(),
        (0, 0, minutes) => format!("{minutes} Minuten"),
        (0, 1, _) => "1 Stunde".to_string(),
        (0, hours, _) => format!("{hours} Stunden"),
        (1, 0, _) => "1 Tag".to_string(),
        (1, 1, _) => "1 Tag 1 Stunde".to_string(),
        (1, hours, _) => format!("1 Tag {hours} Stunden"),
        (days, 0, _) => format!("{days} Tage"),
        (days, 1, _) => format!("{days} Tage 1 Stunde"),
        (days, hours, _) => format!("{days} Tage {hours} Stunden"),
    }
}

fn paths_block(report: &DiagnoseReport) -> String {
    let mut table =
        String::from("<table><thead><tr><th>Pfad</th><th>Status</th></tr></thead><tbody>");

    for check in &report.paths {
        let (label, class) = match (check.exists, check.writable) {
            (true, true) => ("ok", "ok"),
            (true, false) => ("nicht schreibbar", "warn"),
            (false, _) => ("fehlt", "bad"),
        };
        table.push_str(&format!(
            "<tr><td><code>{}</code></td><td class=\"{}\">{}</td></tr>",
            esc(&check.path),
            class,
            label
        ));
    }

    table.push_str("</tbody></table>");
    table
}

/// Extra data for the dashboard that does not come from `Diagnose`.
///
/// Both parts are best effort: a stopped daemon or a host without `/proc`
/// renders "nicht verfügbar" instead of an error page.
#[derive(Debug, Default)]
pub struct DashboardExtra<'a> {
    pub stats: Option<&'a SystemStatsReport>,
    /// One-line warnings from other reports (certificate expiry, stale backup).
    pub warnings: Vec<String>,
    /// Channels and open topics from `Request::NotifyStatus`; `None` when the
    /// daemon did not answer, in which case the card is left out.
    pub notify: Option<&'a NotifyReport>,
    /// Feedback after a redirect (`?ok=notify_sent`).
    pub flash: Option<Flash<'static>>,
}

pub fn dashboard(
    report: &DiagnoseReport,
    page: &Page<'_>,
    listen: &str,
    audit_entries: i64,
    extra: &DashboardExtra<'_>,
) -> String {
    let sites = match sites_block(report) {
        block if block.is_empty() => "<p class=\"muted\">Noch keine Sites aktiv.</p>".to_string(),
        block => block,
    };

    // Only roles that may open the audit page get the link.
    let audit_link = if matches!(page.role, Some("admin" | "operator")) {
        r#" · <a class="plain" href="/audit">ansehen</a>"#
    } else {
        ""
    };

    let body = format!(
        r#"{flash}<p class="muted">Statusansicht — UI auf <code>{listen}</code>, Audit-Einträge: {audit_entries}{audit_link}</p>

{resources}

<section class="grid">
  <div class="card"><h2>nginx</h2><p><code>{nginx_version}</code></p>
    <p class="muted">Reload: {reload}</p></div>
  <div class="card"><h2>Daemon</h2><p><code>{socket}</code></p>
    <p class="muted">paneld {version}</p></div>
  <div class="card"><h2>Wurzel</h2><p><code>{root}</code></p></div>
  <div class="card"><h2>ACME</h2>{acme}</div>
  <div class="card"><h2>Aktive Sites</h2>{sites}
    <p class="muted"><a class="plain" href="/sites">Sites verwalten →</a></p></div>
</section>

<section class="card"><h2>Warnungen</h2>{warnings}</section>

{notifications}

<section class="card" style="margin-top:1rem"><h2>Pfade</h2>{paths}</section>
"#,
        flash = flash_block(extra.flash.as_ref()),
        listen = esc(listen),
        audit_entries = audit_entries,
        audit_link = audit_link,
        nginx_version = esc(&report.nginx_version),
        reload = esc(&report.reload_style),
        socket = esc(&report.socket),
        version = esc(&report.version),
        root = esc(&report.root),
        acme = acme_block(report),
        sites = sites,
        warnings = warnings_block(report, &extra.warnings),
        notifications = notifications_block(extra.notify, page),
        resources = resources_block(extra.stats),
        paths = paths_block(report),
    );

    shell(page, &body)
}

/// Shown when the daemon cannot be reached, even though the session is valid.
pub fn daemon_down(page: &Page<'_>, socket: &str, error: &str) -> String {
    let body = format!(
        r#"<section class="card" style="margin-top:1.5rem"><h2>Daemon nicht erreichbar</h2>
<div class="alert"><p>{error}</p></div>
<p>Socket: <code>{socket}</code></p>
<p class="hint">Starte den Daemon mit <code>paneld</code> und lade diese Seite neu.
Die Anmeldung bleibt bestehen.</p></section>
"#,
        error = esc(error),
        socket = esc(socket),
    );

    shell(page, &body)
}

/// Login form. `error` is shown after a failed attempt.
pub fn login(page: &Page<'_>, csrf: &str, username: &str, error: Option<&str>) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Anmelden</h2>
{alert}
<form class="stacked" method="post" action="/login">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Benutzername
    <input type="text" name="username" value="{username}" autocomplete="username"
           autocapitalize="none" spellcheck="false" required autofocus>
  </label>
  <label>Passwort
    <input type="password" name="password" autocomplete="current-password" required>
  </label>
  <button type="submit">Anmelden</button>
</form>
<p class="hint">Sitzungen laufen nach 12 Stunden ab. Nach fünf Fehlversuchen wird
das Konto kurzzeitig gesperrt.</p>
"#,
        alert = alert,
        csrf = esc(csrf),
        username = esc(username),
    );

    shell(page, &body)
}

/// Second login step: the six-digit code (or a recovery code).
pub fn login_2fa(page: &Page<'_>, csrf: &str, error: Option<&str>) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Bestätigung</h2>
{alert}
<form class="stacked" method="post" action="/login/2fa">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Code aus der Authenticator-App
    <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code"
           pattern="[0-9 ]*" spellcheck="false" required autofocus
           placeholder="123456">
  </label>
  <button type="submit">Anmelden</button>
</form>
<p class="hint">Das Passwort war korrekt. Gib jetzt den sechsstelligen Code aus der
App ein. Kein Telefon zur Hand? Ein Wiederherstellungscode aus der Einrichtung
funktioniert im selben Feld.</p>
"#,
        alert = alert,
        csrf = esc(csrf),
    );

    shell(page, &body)
}
pub fn setup(page: &Page<'_>, csrf: &str, username: &str, error: Option<&str>) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Erste Einrichtung</h2>
<p class="muted">Lege das Administratorkonto für dieses Panel an. Der Vorgang ist nur
einmal möglich, solange noch kein Benutzer existiert.</p>
{alert}
<form class="stacked" method="post" action="/setup">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Benutzername
    <input type="text" name="username" value="{username}" autocomplete="username"
           autocapitalize="none" spellcheck="false" required autofocus>
  </label>
  <label>Passwort
    <input type="password" name="password" autocomplete="new-password" required>
  </label>
  <label>Passwort wiederholen
    <input type="password" name="password_confirm" autocomplete="new-password" required>
  </label>
  <button type="submit">Konto anlegen</button>
</form>
<p class="hint">Mindestens 12 Zeichen, kein Benutzername im Passwort, keine
Standardpasswörter. Gespeichert wird nur ein Argon2id-Hash.</p>
"#,
        alert = alert,
        csrf = esc(csrf),
        username = esc(username),
    );

    shell(page, &body)
}

/// Generic small page for redirects-with-message situations.
pub fn notice(
    title: &str,
    heading: &str,
    message: &str,
    link_href: &str,
    link_text: &str,
) -> String {
    let page = Page {
        title,
        profile: "panel",
        user: None,
        role: None,
        csrf: None,
        nav: Nav::None,
    };

    let body = format!(
        r#"<section class="card" style="margin-top:1.5rem"><h2>{heading}</h2>
<p>{message}</p>
<p><a href="{href}">{text}</a></p></section>
"#,
        heading = esc(heading),
        message = esc(message),
        href = esc(link_href),
        text = esc(link_text),
    );

    shell(&page, &body)
}

/// Feedback after a redirect (`?ok=created`, `?err=remove`).
#[derive(Debug)]
pub struct Flash<'a> {
    pub ok: bool,
    pub text: &'a str,
}

fn flash_block(flash: Option<&Flash<'_>>) -> String {
    match flash {
        Some(flash) => format!(
            "<div class=\"flash {}\"><p>{}</p></div>",
            if flash.ok { "ok" } else { "bad" },
            esc(flash.text)
        ),
        None => String::new(),
    }
}

fn kind_label(code: &str) -> &str {
    match code {
        "static" => "Statisch",
        "reverse_proxy" => "Reverse-Proxy",
        other => other,
    }
}

fn tls_label(code: &str) -> &str {
    match code {
        "plain" => "HTTP",
        "self_signed" => "Selbstsigniert",
        "acme" => "Let's Encrypt",
        other => other,
    }
}

fn preset_label(code: &str) -> &str {
    match code {
        "none" => "Keins",
        "wordpress" => "WordPress",
        "laravel" => "Laravel",
        "spa" => "Single Page App",
        other => other,
    }
}

/// Label of one entry of the PHP dropdown; `none` is the explicit "no PHP".
fn php_label(code: &str) -> String {
    if code == "none" {
        "kein PHP (nur statische Dateien)".to_string()
    } else {
        format!("PHP {code}")
    }
}

fn status_badge(code: &str) -> String {
    let (label, class) = match code {
        "active" => ("aktiv", "ok"),
        "pending" => ("ausstehend", "warn"),
        "error" => ("Fehler", "bad"),
        "disabled" => ("deaktiviert", "warn"),
        other => (other, "muted"),
    };
    format!("<td class=\"{class}\">{}</td>", esc(label))
}

fn option(value: &str, label: &str, current: &str) -> String {
    format!(
        "<option value=\"{}\"{}>{}</option>",
        esc(value),
        if value == current { " selected" } else { "" },
        esc(label)
    )
}

fn domains_cell(domains: &[String]) -> String {
    if domains.is_empty() {
        return "<span class=\"muted\">—</span>".to_string();
    }
    domains
        .iter()
        .map(|domain| format!("<code>{}</code>", esc(domain)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The site list. `active` is the daemon's view (`None` = daemon unreachable).
pub fn sites(
    page: &Page<'_>,
    sites: &[Site],
    active: Option<&[String]>,
    can_write: bool,
    flash: Option<&Flash<'_>>,
) -> String {
    let mut rows = String::new();
    for site in sites {
        let nginx_cell = match active {
            None => "<td class=\"muted\">unbekannt</td>".to_string(),
            Some(slugs) if slugs.iter().any(|slug| slug == &site.slug) => {
                "<td class=\"ok\">geladen</td>".to_string()
            }
            Some(_) => "<td class=\"warn\">nicht geladen</td>".to_string(),
        };

        let upstream = match site.upstream.as_deref() {
            Some(upstream) => format!(" → <code>{}</code>", esc(upstream)),
            None => String::new(),
        };
        let error = match (
            site.last_error.as_deref().filter(|err| !err.is_empty()),
            can_write,
        ) {
            (Some(err), _) => format!("<div class=\"hint\">Letzter Fehler: {}</div>", esc(err)),
            (None, _) => String::new(),
        };
        let action = {
            let mut links = vec![format!(
                "<a class=\"plain\" href=\"/sites/{}/deploy\">Deploy</a>",
                esc(&site.slug)
            )];
            // Logs and the certificate are read-only, so every role that may
            // see the list sees them.
            links.push(format!(
                "<a class=\"plain\" href=\"/sites/{}/logs\">Logs</a>",
                esc(&site.slug)
            ));
            links.push(format!(
                "<a class=\"plain\" href=\"/sites/{}/certificate\">Zertifikat</a>",
                esc(&site.slug)
            ));
            links.push(format!(
                "<a class=\"plain\" href=\"/sites/{}/cron\">Cron</a>",
                esc(&site.slug)
            ));
            if can_write {
                links.push(format!(
                    "<a class=\"plain\" href=\"/sites/{}\">Bearbeiten</a>",
                    esc(&site.slug)
                ));
                links.push(format!(
                    "<a class=\"danger\" href=\"/sites/{}/delete\">Löschen</a>",
                    esc(&site.slug)
                ));
            }
            links.join("<br>")
        };

        rows.push_str(&format!(
            "<tr><td><strong>{name}</strong><div class=\"hint\"><code>{slug}</code>{upstream}</div></td>\
             <td>{domains}</td><td>{kind}</td><td>{tls}</td>{status}{nginx}\
             <td><code>{docroot}</code>{error}</td><td class=\"row-actions\">{action}</td></tr>",
            name = esc(&site.name),
            slug = esc(&site.slug),
            upstream = upstream,
            domains = domains_cell(&site.domains),
            kind = match &site.php {
                Some(version) => format!(
                    "{}<div class=\"hint\">PHP {}</div>",
                    esc(kind_label(&site.kind)),
                    esc(version)
                ),
                None => esc(kind_label(&site.kind)),
            },
            tls = esc(tls_label(&site.tls)),
            status = status_badge(&site.status),
            nginx = nginx_cell,
            docroot = esc(&site.docroot),
            error = error,
            action = action,
        ));
    }

    let heading = if can_write {
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Sites
  <a class="plain" href="/sites/new" style="font-size:.85rem;font-weight:400">+ neue Site</a> ·
  <a class="plain" href="/sites/import" style="font-size:.85rem;font-weight:400">Sites übernehmen</a></h2>"#
    } else {
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Sites</h2>"#
    };

    let body = if sites.is_empty() {
        format!(
            r#"{heading}
{flash}
<p class="muted">Noch keine Sites angelegt. <a class="plain" href="/sites/new">Erste Site anlegen</a>.</p>
<p class="hint">Sites werden vom Daemon als nginx-Vhost eingerichtet; die Dateien liegen im Docroot der Site.</p>
"#,
            heading = heading,
            flash = flash_block(flash),
        )
    } else {
        format!(
            r#"{heading}
{flash}
<table>
<thead><tr><th>Name</th><th>Domains</th><th>Typ</th><th>TLS</th><th>Status</th><th>nginx</th><th>Docroot</th><th></th></tr></thead>
<tbody>{rows}</tbody>
</table>
<p class="hint">„Status“ stammt aus der Panel-Datenbank, „nginx“ aus dem laufenden Daemon.
<b>Bearbeiten</b> schreibt dieselbe Site neu — Slug, Docroot, Deploys und Webhook
bleiben erhalten. Ein erneutes Anlegen mit demselben Namen wirkt genauso.</p>
"#,
            heading = heading,
            flash = flash_block(flash),
            rows = rows,
        )
    };

    shell(page, &body)
}
/// `GET /sites/import`: what the daemon found on disk but the inventory lacks.
///
/// Every hit is pre-selected: the usual reason to open the page is a server
/// whose sites predate the panel. The text is explicit that importing writes a
/// database row and nothing else — no vhost is rendered, no file is touched.
pub fn sites_import(
    page: &Page<'_>,
    hits: &[ScannedSite],
    error: Option<&str>,
    csrf: &str,
    flash: Option<&Flash<'_>>,
) -> String {
    let complain = match error {
        Some(text) => format!("<div class=\"flash bad\"><p>{}</p></div>", esc(text)),
        None => String::new(),
    };
    let explanation = "<p class=\"hint\">Der Daemon liest <code>&lt;web-root&gt;/&lt;slug&gt;/releases</code>, \
den Vhost in <code>sites-available</code> und das Zertifikatsverzeichnis. „Übernehmen“ legt nur die \
Zeile in der Übersicht an: nginx, Dateien, Releases und Zertifikate bleiben unangetastet, weil die \
Site bereits läuft. Rewrite-Preset und Anzeigename setzt danach das Bearbeiten-Formular.</p>";

    let body = if hits.is_empty() {
        format!(
            r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Sites übernehmen</h2>
{flash}{complain}
<p class="muted">Nichts zu übernehmen: jedes Site-Verzeichnis unter dem Web-Root steht bereits in der Übersicht.</p>
{explanation}
"#,
            flash = flash_block(flash),
            complain = complain,
            explanation = explanation,
        )
    } else {
        let mut rows = String::new();
        for hit in hits {
            let upstream = match hit.upstream.as_deref() {
                Some(target) => format!(" <code>{}</code>", esc(target)),
                None => String::new(),
            };
            let kind = match hit.php.as_deref() {
                Some(version) => format!(
                    "{} <span class=\"hint\">PHP {}</span>",
                    esc(kind_label(&hit.kind)),
                    esc(version)
                ),
                None => esc(kind_label(&hit.kind)),
            };
            let active = match hit.active.as_deref() {
                Some(release) => format!("<code>{}</code>", esc(release)),
                None => "<span class=\"warn\">kein Release</span>".to_string(),
            };
            // A directory without a vhost has no domains; importing it would
            // create a row that cannot serve anything until the form is saved.
            let domains = if hit.domains.is_empty() {
                "<span class=\"warn\">kein Vhost</span>".to_string()
            } else {
                domains_cell(&hit.domains)
            };
            rows.push_str(&format!(
                "<tr><td><input type=\"checkbox\" name=\"slug\" value=\"{slug}\" checked></td>\
                 <td><strong>{slug}</strong>{upstream}</td><td>{domains}</td><td>{kind}</td>\
                 <td>{tls}</td><td>{releases}</td><td>{active}</td></tr>",
                slug = esc(&hit.slug),
                upstream = upstream,
                domains = domains,
                kind = kind,
                tls = esc(tls_label(&hit.tls)),
                releases = hit.releases,
                active = active,
            ));
        }
        format!(
            r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Sites übernehmen</h2>
{flash}{complain}
{explanation}
<form method="post" action="/sites/import">
<input type="hidden" name="csrf" value="{csrf}">
<table>
<thead><tr><th></th><th>Slug</th><th>Domains</th><th>Typ</th><th>TLS</th><th>Releases</th><th>aktiv</th></tr></thead>
<tbody>{rows}</tbody>
</table>
<p><button type="submit">Auswahl übernehmen</button></p>
</form>
"#,
            flash = flash_block(flash),
            complain = complain,
            explanation = explanation,
            csrf = esc(csrf),
            rows = rows,
        )
    };

    shell(page, &body)
}

/// The site form. `target` is `Some(slug)` when an existing site is rewritten;
/// its slug then stays fixed even if the display name changes.
pub fn site_form(
    page: &Page<'_>,
    csrf: &str,
    target: Option<&str>,
    draft: &SiteDraft,
    error: Option<&str>,
    flash: Option<&Flash<'_>>,
) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let kind = if draft.kind.trim().is_empty() {
        "static"
    } else {
        draft.kind.trim()
    };
    let preset = if draft.preset.trim().is_empty() {
        "none"
    } else {
        draft.preset.trim()
    };
    let tls = if draft.tls.trim().is_empty() {
        "plain"
    } else {
        draft.tls.trim()
    };
    let php = if draft.php.trim().is_empty() {
        "none".to_string()
    } else {
        draft.php.trim().to_string()
    };

    let kind_options: String = ["static", "reverse_proxy"]
        .iter()
        .map(|code| option(code, kind_label(code), kind))
        .collect();
    let preset_options: String = ["none", "wordpress", "laravel", "spa"]
        .iter()
        .map(|code| option(code, preset_label(code), preset))
        .collect();
    let tls_options: String = ["plain", "self_signed", "acme"]
        .iter()
        .map(|code| option(code, tls_label(code), tls))
        .collect();

    // The versions below are the ones Debian 24.04 and the current PPA ship.
    // A version that is not installed on the host is rejected by the daemon
    // with an actionable message ("install php8.4-fpm first"), which is better
    // than a dropdown that silently lies about what the host has.
    let mut php_options: String = ["none", "8.3", "8.4", "8.2", "8.1"]
        .iter()
        .map(|code| option(code, &php_label(code), &php))
        .collect();
    if !["none", "8.3", "8.4", "8.2", "8.1"].contains(&php.as_str()) {
        // Keep an already stored (or custom) version selectable on edit.
        php_options.push_str(&option(&php, &php_label(&php), &php));
    }

    // Create and edit share the fields; only heading, target, button label and
    // the slug hint differ.
    let (heading, action, submit, slug_hint) = match target {
        Some(slug) => (
            "Site bearbeiten",
            format!("/sites/{}", esc(slug)),
            "Speichern",
            format!(
                "<p class=\"hint\">Der Slug <code>{}</code>, der Docroot, die Deploys und der \
                 Webhook-Token bleiben erhalten; der Name ist nur die Anzeige.</p>",
                esc(slug)
            ),
        ),
        None => (
            "Neue Site",
            "/sites".to_string(),
            "Site anlegen",
            String::new(),
        ),
    };

    // A second form, outside the main one: repairing ownership is a separate
    // action with its own CSRF token, and nested forms are invalid HTML.
    let ownership = match target {
        Some(slug) => format!(
            r#"<section class="card" style="margin-top:1rem"><h2>Besitzrechte</h2>
<p class="muted">Uploads, Git-Deploys und Rücksicherungen entpacken als <code>root</code>;
PHP läuft als <code>www-data</code> und kann dann nicht in Verzeichnisse wie
<code>wp-content</code> schreiben. Dieser Knopf gibt das aktive Release rekursiv an
den Site-Benutzer. Die Rechte (Dateimodus) bleiben unverändert.</p>
<form method="post" action="/sites/{}/fix-ownership">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit">Berechtigungen reparieren</button>
</form></section>"#,
            esc(slug),
            csrf = esc(csrf)
        ),
        None => String::new(),
    };

    let body = format!(
        r#"{flash}<h2 style="margin-top:1.5rem;font-size:1.1rem">{heading}</h2>
<p class="muted">Der Daemon rendert den Vhost, prüft ihn mit <code>nginx -t</code> und lädt nginx neu.
Schlägt ein Schritt fehl, bleibt die vorherige Konfiguration aktiv.</p>
{alert}
{slug_hint}
<form class="stacked" method="post" action="{action}">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Name
    <input type="text" name="name" value="{name}" required autofocus
           autocapitalize="none" spellcheck="false">
  </label>
  <label>Primäre Domain
    <input type="text" name="primary_domain" value="{primary}" required
           autocapitalize="none" spellcheck="false" placeholder="example.com">
  </label>
  <label>Weitere Domains (optional)
    <textarea name="aliases" spellcheck="false"
              placeholder="www.example.com, cdn.example.com">{aliases}</textarea>
  </label>
  <label>Typ
    <select name="kind">{kind_options}</select>
  </label>
  <label>Upstream (nur Reverse-Proxy)
    <input type="text" name="upstream" value="{upstream}"
           autocapitalize="none" spellcheck="false" placeholder="127.0.0.1:3000">
  </label>
  <label>Preset (nur statische Sites)
    <select name="preset">{preset_options}</select>
  </label>
  <label>TLS
    <select name="tls">{tls_options}</select>
  </label>
  <label>PHP (nur statische Sites)
    <select name="php">{php_options}</select>
  </label>
  <p class="muted">„Let's Encrypt“ benötigt eine öffentlich erreichbare Domain auf Port 80
  und ein im Daemon konfiguriertes <code>acme_email</code>. Selbstsignierte Zertifikate
  zeigen im Browser eine Warnung. PHP läuft in einem eigenen FPM-Pool der Site
  (eigener Socket, <code>open_basedir</code> auf das Site-Verzeichnis); die Version
  muss auf dem Server installiert sein.</p>
  <button type="submit">{submit}</button>
</form>
{ownership}
<p><a class="plain" href="/sites">Abbrechen</a>{logs}</p>
"#,
        flash = flash_block(flash),
        heading = heading,
        alert = alert,
        ownership = ownership,
        slug_hint = slug_hint,
        action = action,
        csrf = esc(csrf),
        name = esc(draft.name.trim()),
        primary = esc(draft.primary_domain.trim()),
        aliases = esc(&draft.aliases),
        kind_options = kind_options,
        upstream = esc(draft.upstream.trim()),
        preset_options = preset_options,
        tls_options = tls_options,
        php_options = php_options,
        submit = submit,
        logs = match target {
            Some(slug) => format!(
                " · <a class=\"plain\" href=\"/sites/{}/logs\">Logs ansehen</a> \
                  · <a class=\"plain\" href=\"/sites/{}/certificate\">Zertifikat ansehen</a> \
                  · <a class=\"plain\" href=\"/sites/{}/cron\">Cron-Jobs</a>",
                esc(slug),
                esc(slug),
                esc(slug)
            ),
            None => String::new(),
        },
    );

    shell(page, &body)
}

/// Second step of a delete: the actual removal is a POST.
pub fn site_delete(page: &Page<'_>, site: &Site, csrf: &str) -> String {
    let domains = if site.domains.is_empty() {
        "keine Domains".to_string()
    } else {
        domains_cell(&site.domains)
    };

    let body = format!(
        r#"<section class="card" style="margin-top:1.5rem"><h2>Site löschen</h2>
<p>Die Site <strong>{name}</strong> (<code>{slug}</code>) mit den Domains {domains} wird
deaktiviert und der nginx-Vhost entfernt. Die Dateien unter <code>{docroot}</code> bleiben
erhalten.</p>
<form class="stacked" method="post" action="/sites/{slug}/delete">
  <input type="hidden" name="csrf" value="{csrf}">
  <button type="submit">Endgültig löschen</button>
</form>
<p><a class="plain" href="/sites">Abbrechen</a></p></section>
"#,
        name = esc(&site.name),
        slug = esc(&site.slug),
        domains = domains,
        docroot = esc(&site.docroot),
        csrf = esc(csrf),
    );

    shell(page, &body)
}

fn log_label(kind: LogKind) -> &'static str {
    match kind {
        LogKind::Access => "Access-Log",
        LogKind::Error => "Fehler-Log",
    }
}

/// Links that switch between the two logs and the number of lines.
///
/// The current value is plain text, so the page stays a list of plain links
/// without JavaScript.
fn log_switch(slug: &str, which: LogKind, lines: u32) -> String {
    let slug = esc(slug);
    let tab = |kind: LogKind| {
        if kind == which {
            format!("<strong>{}</strong>", log_label(kind))
        } else {
            format!(
                "<a class=\"plain\" href=\"/sites/{slug}/logs?which={}&amp;lines={lines}\">{}</a>",
                kind.as_str(),
                log_label(kind)
            )
        }
    };
    let count = |value: u32| {
        if value == lines {
            format!("<strong>{value}</strong>")
        } else {
            format!(
                "<a class=\"plain\" href=\"/sites/{slug}/logs?which={}&amp;lines={value}\">{value}</a>",
                which.as_str()
            )
        }
    };

    format!(
        r#"<nav class="tabs">{access}{error}</nav>
<p class="hint">Zeilen: {hundred} {two_hundred} {five_hundred}</p>"#,
        access = tab(LogKind::Access),
        error = tab(LogKind::Error),
        hundred = count(100),
        two_hundred = count(200),
        five_hundred = count(500),
    )
}

/// The log page of one site.
///
/// `requested` is the line count the user picked (the daemon clamps it), so the
/// switch links keep the current choice. Nothing here is live: a plain link
/// reloads, which is all the panel offers without JavaScript.
pub fn site_logs(page: &Page<'_>, site: &Site, report: &SiteLogsReport, requested: u32) -> String {
    let slug = esc(&site.slug);
    let note = if report.missing {
        "<p class=\"hint\">nginx hat dieses Log noch nicht geschrieben. Die Datei entsteht mit \
         dem ersten Request auf die Site.</p>"
            .to_string()
    } else if report.lines.is_empty() {
        "<p class=\"hint\">Das Log ist vorhanden, aber leer.</p>".to_string()
    } else if report.truncated {
        format!(
            "<p class=\"hint\">Es werden nur die letzten {} Zeilen gezeigt; ältere Einträge \
             bleiben in der Datei.</p>",
            report.lines.len()
        )
    } else {
        String::new()
    };

    let lines = report
        .lines
        .iter()
        .map(|line| esc(line))
        .collect::<Vec<_>>()
        .join("\n");

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Logs — {name}</h2>
<p class="muted"><code>{slug}</code> · <a class="plain" href="/sites/{slug}">bearbeiten</a>
 · <a class="plain" href="/sites/{slug}/deploy">deployen</a></p>
{switch}
<p class="muted">Datei <code>{path}</code> · {size}{more}</p>
{note}
<pre class="logs">{lines}</pre>
<p><a class="plain" href="/sites/{slug}/logs?which={which}&amp;lines={requested}">Neu laden</a>
 · <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        switch = log_switch(&site.slug, report.which, requested),
        path = esc(&report.path),
        size = bytes_label(report.bytes),
        more = if report.truncated { " (gekürzt)" } else { "" },
        note = note,
        lines = lines,
        which = report.which.as_str(),
        requested = requested,
    );

    shell(page, &body)
}

/// The log page when the daemon refused to read the file.
pub fn site_logs_failed(
    page: &Page<'_>,
    site: &Site,
    which: LogKind,
    requested: u32,
    message: &str,
) -> String {
    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Logs — {name}</h2>
{switch}
<div class="alert"><p>Der Daemon konnte das {label} nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/logs?which={which}&amp;lines={requested}">Erneut versuchen</a>
 · <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        switch = log_switch(&site.slug, which, requested),
        label = log_label(which),
        message = esc(message),
        slug = esc(&site.slug),
        which = which.as_str(),
        requested = requested,
    );

    shell(page, &body)
}

/// Form values of the cron form, echoed back after a rejected save.
#[derive(Debug, Default, Clone)]
pub struct CronDraft {
    pub name: String,
    pub schedule: String,
    pub command: String,
}

/// One row of the job table; the remove control is a POST, never a link.
fn cron_row(job: &panel_ipc::CronJobReport, slug: &str, csrf: &str, can_write: bool) -> String {
    let action = if can_write {
        format!(
            r#"<form method="post" action="/sites/{slug}/cron/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="name" value="{name}">
<button class="link" type="submit">Entfernen</button>
</form>"#,
            slug = esc(slug),
            csrf = csrf,
            name = esc(&job.name),
        )
    } else {
        String::new()
    };

    format!(
        "<tr><td><code>{name}</code></td><td><code>{schedule}</code></td>\
         <td><code>{command}</code></td><td class=\"row-actions\">{action}</td></tr>",
        name = esc(&job.name),
        schedule = esc(&job.schedule),
        command = esc(&job.command),
        action = action,
    )
}

/// Cron jobs of one site.
///
/// The whole list is rendered from the daemon's answer, not from the panel
/// database: `/etc/cron.d` is the truth, and a job added on the shell must show
/// up here. `draft` and `error` carry a rejected save back into the form.
pub fn site_cron(
    page: &Page<'_>,
    site: &Site,
    report: &CronListReport,
    can_write: bool,
    draft: &CronDraft,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let mut rows = String::new();
    for job in &report.jobs {
        rows.push_str(&cron_row(job, &site.slug, &csrf, can_write));
    }
    let table = if report.jobs.is_empty() {
        "<p class=\"hint\">Diese Site hat noch keine Cron-Jobs.</p>".to_string()
    } else {
        format!(
            "<table>\n<thead><tr><th>Name</th><th>Zeitplan</th><th>Befehl</th><th></th></tr></thead>\n\
             <tbody>{rows}</tbody>\n</table>"
        )
    };

    // The form stays visible after a rejected save; on success the list above
    // already shows the new job.
    let form = if can_write {
        format!(
            r#"<h3 style="font-size:1rem">Job hinzufügen oder ersetzen</h3>
<form class="stacked" method="post" action="/sites/{slug}/cron">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Name
    <input type="text" name="name" value="{name}" required placeholder="nightly"
           autocapitalize="none" spellcheck="false">
  </label>
  <label>Zeitplan (Minute Stunde Tag Monat Wochentag)
    <input type="text" name="schedule" value="{schedule}" required placeholder="0 3 * * *"
           autocapitalize="none" spellcheck="false">
  </label>
  <label>Befehl
    <input type="text" name="command" value="{command}" required
           placeholder="php artisan schedule:run" spellcheck="false">
  </label>
  <button type="submit">Job speichern</button>
</form>
<p class="hint">Der Befehl läuft als <code>{user}</code> im Verzeichnis <code>current</code> der
Site. Ein vorhandener Name wird ersetzt. Ausgaben landen im Log <code>{log}</code>.
Prozentzeichen, Zeilenumbrüche, <code>@daily</code> und Namen wie <code>mon</code> werden
abgelehnt — die Datei ist eine <code>cron.d</code>-Datei, kein Crontab-Eintrag.</p>"#,
            slug = slug,
            csrf = csrf,
            name = esc(draft.name.trim()),
            schedule = esc(draft.schedule.trim()),
            command = esc(draft.command.trim()),
            user = esc(&report.user),
            log = esc(&report.log),
        )
    } else {
        "<p class=\"hint\">Cron-Jobs ändern nur Admin und Operator.</p>".to_string()
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Cron — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/deploy">deployen</a> ·
 <a class="plain" href="/sites/{slug}/logs">Logs</a> ·
 <a class="plain" href="/sites/{slug}/certificate">Zertifikat</a></p>
{flash}
{alert}
<p class="muted">Datei <code>{path}</code> · Benutzer <code>{user}</code> · Log <code>{log}</code></p>
{table}
{form}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        flash = flash_block(flash),
        alert = alert,
        path = esc(&report.path),
        user = esc(&report.user),
        log = esc(&report.log),
        table = table,
        form = form,
    );

    shell(page, &body)
}

/// The cron page when the daemon refused to report the jobs.
pub fn site_cron_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Cron — {name}</h2>
<div class="alert"><p>Der Daemon konnte die Cron-Jobs nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/cron">Erneut versuchen</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

/// What the add form keeps after a rejected save.
#[derive(Debug, Default, Clone)]
pub struct FirewallDraft {
    pub action: String,
    pub port: String,
    pub proto: String,
    /// Empty means "Anywhere".
    pub from: String,
}

fn firewall_action_label(code: &str) -> &'static str {
    match code {
        "allow" => "erlauben",
        "deny" => "blockieren",
        "limit" => "limitieren",
        _ => "?",
    }
}

fn firewall_target_text(port: u16, proto: &str) -> String {
    if proto == "any" {
        port.to_string()
    } else {
        format!("{port}/{proto}")
    }
}

/// One row of the managed table; the remove control is a POST, never a link.
fn firewall_rule_row(rule: &panel_ipc::FirewallRuleReport, csrf: &str, can_write: bool) -> String {
    let action = if can_write {
        format!(
            r#"<form method="post" action="/firewall/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="action" value="{rule_action}">
<input type="hidden" name="port" value="{port}">
<input type="hidden" name="proto" value="{proto}">
<input type="hidden" name="from" value="{from}">
<button class="link" type="submit">Entfernen</button>
</form>"#,
            csrf = csrf,
            rule_action = esc(&rule.action),
            port = rule.port,
            proto = esc(&rule.proto),
            from = esc(rule.from.as_deref().unwrap_or_default()),
        )
    } else {
        String::new()
    };

    let source = match &rule.from {
        Some(address) => format!("<code>{}</code>", esc(address)),
        None => "Anywhere".to_string(),
    };
    let ipv6 = if rule.ipv6 {
        r#" <span class="muted">(v6)</span>"#
    } else {
        ""
    };

    format!(
        "<tr><td><code>{target}</code>{ipv6}</td><td>{action}</td><td>{source}</td>\n\
         <td class=\"row-actions\">{control}</td></tr>",
        target = esc(&firewall_target_text(rule.port, &rule.proto)),
        action = firewall_action_label(&rule.action),
        source = source,
        ipv6 = ipv6,
        control = action,
    )
}

fn firewall_unmanaged_row(rule: &panel_ipc::FirewallUnmanagedReport) -> String {
    format!(
        "<tr><td><code>{target}</code></td><td>{action}</td><td><code>{from}</code></td></tr>",
        target = esc(&rule.target),
        action = esc(&rule.action),
        from = esc(&rule.from),
    )
}

/// The host firewall: live state, the managed rules and the add form.
///
/// Everything is rendered from the daemon's report, never from a cached copy:
/// a rule added on the shell must show up here, and a rule the panel added must
/// be gone after `ufw delete` on the console.
pub fn firewall(
    page: &Page<'_>,
    can_write: bool,
    report: &FirewallReport,
    draft: &FirewallDraft,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let state_text = if !report.available {
        "<p class=\"muted\"><code>ufw</code> ist auf diesem Server nicht installiert. Nach \
         <code>apt install ufw</code> und einem Neustart von <code>paneld</code> erscheinen \
         Status und Regeln hier.</p>"
            .to_string()
    } else if report.enabled {
        "<p><strong>aktiv</strong> — eingehende Verbindungen sind ohne Regel blockiert.</p>"
            .to_string()
    } else {
        "<p><strong>inaktiv</strong> — der Server filtert nichts, solange die Firewall aus ist.</p>"
            .to_string()
    };

    let defaults = if report.available {
        format!(
            "<p class=\"muted\">Standard: eingehend <code>{incoming}</code>, \
             ausgehend <code>{outgoing}</code> · SSH-Port <code>{ssh}</code></p>",
            incoming = esc(&report.default_incoming),
            outgoing = esc(&report.default_outgoing),
            ssh = report.ssh_port,
        )
    } else {
        String::new()
    };

    let toggle = if can_write && report.available {
        let (target, label) = if report.enabled {
            ("disable", "Firewall deaktivieren")
        } else {
            ("enable", "Firewall aktivieren")
        };
        format!(
            r#"<form class="inline" method="post" action="/firewall/toggle">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="target" value="{target}">
<button type="submit">{label}</button>
</form>"#,
            csrf = csrf,
            target = target,
            label = label,
        )
    } else {
        String::new()
    };

    let mut rows = String::new();
    for rule in &report.rules {
        rows.push_str(&firewall_rule_row(rule, &csrf, can_write));
    }
    let table = if report.rules.is_empty() {
        "<p class=\"hint\">Keine Regel, die das Panel verwaltet.</p>".to_string()
    } else {
        format!(
            "<table>\n<thead><tr><th>Ziel</th><th>Aktion</th><th>Quelle</th><th></th></tr></thead>\n\
             <tbody>{rows}</tbody>\n</table>"
        )
    };

    let unmanaged = if report.unmanaged.is_empty() {
        String::new()
    } else {
        let mut rows = String::new();
        for rule in &report.unmanaged {
            rows.push_str(&firewall_unmanaged_row(rule));
        }
        format!(
            r#"<h3 style="font-size:1rem">Nicht verwaltete Regeln</h3>
<p class="hint">Anwendungsprofile, Portlisten und Weiterleitungen werden hier nur gezeigt.
Sie lassen sich nur mit <code>ufw</code> auf der Konsole ändern.</p>
<table>
<thead><tr><th>Ziel</th><th>Aktion</th><th>Quelle</th></tr></thead>
<tbody>{rows}</tbody>
</table>"#
        )
    };

    let form = if can_write && report.available {
        let actions = [
            option("allow", "erlauben", draft_action(draft)),
            option("deny", "blockieren", draft_action(draft)),
            option(
                "limit",
                "limitieren (Brute-Force-Bremse)",
                draft_action(draft),
            ),
        ]
        .concat();
        let protos = [
            option("tcp", "TCP", draft_proto(draft)),
            option("udp", "UDP", draft_proto(draft)),
            option("any", "beide", draft_proto(draft)),
        ]
        .concat();

        format!(
            r#"<h3 style="font-size:1rem">Regel hinzufügen</h3>
<form class="stacked" method="post" action="/firewall/add">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Aktion
    <select name="action">{actions}</select>
  </label>
  <label>Port
    <input type="text" name="port" value="{port}" required placeholder="443"
           inputmode="numeric" autocomplete="off">
  </label>
  <label>Protokoll
    <select name="proto">{protos}</select>
  </label>
  <label>Quelle (leer = überall)
    <input type="text" name="from" value="{from}" placeholder="203.0.113.0/24"
           autocapitalize="none" spellcheck="false" autocomplete="off">
  </label>
  <button type="submit">Regel hinzufügen</button>
</form>
<p class="hint">Der Daemon prüft Port und Quelle erneut und ruft <code>ufw</code> auf.
Eine IPv6-Regel legt <code>ufw</code> selbst an; sie erscheint als <code>(v6)</code>.
Die Firewall lässt sich nur aktivieren, solange eine Regel SSH-Port
<code>{ssh}</code> von überall erlaubt — sonst wäre der Server nach dem Klick
nicht mehr erreichbar.</p>"#,
            csrf = csrf,
            actions = actions,
            protos = protos,
            port = esc(draft.port.trim()),
            from = esc(draft.from.trim()),
            ssh = report.ssh_port,
        )
    } else {
        "<p class=\"hint\">Firewall-Regeln ändern nur Admins.</p>".to_string()
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Firewall</h2>
{flash}
{alert}
<section class="card" style="margin-top:1rem">
<h2>Status</h2>
{state_text}
{defaults}
{toggle}
</section>
<h3 style="font-size:1rem">Vom Panel verwaltete Regeln</h3>
{table}
{unmanaged}
{form}
"#,
        flash = flash_block(flash),
        alert = alert,
        state_text = state_text,
        defaults = defaults,
        toggle = toggle,
        table = table,
        unmanaged = unmanaged,
        form = form,
    );

    shell(page, &body)
}

fn draft_action(draft: &FirewallDraft) -> &str {
    match draft.action.trim() {
        "" => "allow",
        other => other,
    }
}

fn draft_proto(draft: &FirewallDraft) -> &str {
    match draft.proto.trim() {
        "" => "tcp",
        other => other,
    }
}

/// The firewall page when the daemon could not read `ufw`.
pub fn firewall_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Firewall</h2>
<div class="alert"><p>Der Daemon konnte die Firewall nicht lesen: {message}</p></div>
<p><a class="plain" href="/firewall">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

fn cert_state_label(state: CertState) -> &'static str {
    match state {
        CertState::Valid => "gültig",
        CertState::Expiring => "läuft bald ab",
        CertState::Expired => "abgelaufen",
        CertState::Unreadable => "unlesbar",
        CertState::Missing => "fehlt",
    }
}

fn cert_state_class(state: CertState) -> &'static str {
    match state {
        CertState::Valid => "ok",
        CertState::Expiring => "warn",
        CertState::Expired | CertState::Unreadable | CertState::Missing => "bad",
    }
}

fn cert_state_cell(state: CertState) -> String {
    format!(
        "<td class=\"{}\">{}</td>",
        cert_state_class(state),
        cert_state_label(state)
    )
}

/// Remaining lifetime as a sentence: "noch 12 Tage", "seit 3 Tagen abgelaufen".
///
/// `days_left` is rounded down by the daemon, so `0` means "less than a day
/// left" and only negative values are past `notAfter`.
fn cert_days_text(days: Option<i64>) -> String {
    match days {
        None => "—".to_string(),
        Some(0) => "weniger als 1 Tag".to_string(),
        Some(1) => "noch 1 Tag".to_string(),
        Some(days) if days > 1 => format!("noch {days} Tage"),
        Some(-1) => "seit 1 Tag abgelaufen".to_string(),
        Some(days) => format!("seit {} Tagen abgelaufen", -days),
    }
}

/// Who replaces this certificate, and when.
fn cert_renewal_text(report: &CertificateReport) -> &'static str {
    if report.managed {
        "automatisch durch paneld (Let's Encrypt, ab 30 Tagen Restlaufzeit)"
    } else if report.self_signed {
        "manuell — beim nächsten Speichern der Site"
    } else {
        "manuell — paneld erneuert dieses Zertifikat nicht"
    }
}

fn cert_names_cell(names: &[String]) -> String {
    if names.is_empty() {
        return "<span class=\"muted\">keine SANs</span>".to_string();
    }
    names
        .iter()
        .map(|name| format!("<code>{}</code>", esc(name)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `Some` value or a muted dash, without HTML markup in the value.
fn stamp_of_optional(value: &Option<String>) -> String {
    match value {
        Some(value) => format!("<code>{}</code>", esc(value)),
        None => "<span class=\"muted\">—</span>".to_string(),
    }
}

/// Overview of every certificate below the daemon's certificate root.
///
/// `sites` comes from the panel database: the daemon knows slugs only, and an
/// operator looks for names. A certificate without a database row is shown as
/// well — it exists on disk and may belong to a site that was removed.
pub fn certificates(page: &Page<'_>, report: &CertificateListReport, sites: &[Site]) -> String {
    let urgent = report
        .certs
        .iter()
        .filter(|cert| !matches!(cert.state, CertState::Valid))
        .count();

    let mut rows = String::new();
    for cert in &report.certs {
        let (name, slug) = match sites.iter().find(|site| site.slug == cert.slug) {
            Some(site) => (
                format!("<strong>{}</strong>", esc(&site.name)),
                format!("<div class=\"hint\"><code>{}</code></div>", esc(&cert.slug)),
            ),
            None => (
                format!("<code>{}</code>", esc(&cert.slug)),
                "<div class=\"hint\">keine Site im Panel</div>".to_string(),
            ),
        };

        rows.push_str(&format!(
            "<tr><td>{name}{slug}</td>{state}<td>{not_after}</td><td>{days}</td>\
             <td>{names}</td><td>{renewal}</td>\
             <td><a class=\"plain\" href=\"/sites/{link}/certificate\">Details</a></td></tr>",
            name = name,
            slug = slug,
            state = cert_state_cell(cert.state),
            not_after = stamp_or_dash(cert.not_after),
            days = esc(&cert_days_text(cert.days_left)),
            names = cert_names_cell(&cert.names),
            renewal = cert_renewal_text(cert),
            link = esc(&cert.slug),
        ));
    }

    let body = if report.certs.is_empty() {
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zertifikate</h2>
<p class="muted">Es liegt noch kein Zertifikat. Es entsteht, sobald eine Site mit TLS angelegt
oder gespeichert wird.</p>
<p class="hint">Selbstsignierte Zertifikate erzeugt paneld beim Speichern der Site; Let's Encrypt
benötigt eine öffentlich erreichbare Domain auf Port 80 und ein <code>acme_email</code> in
<code>panel.toml</code>.</p>"#
            .to_string()
    } else {
        let summary = if urgent == 0 {
            "<p class=\"muted\">Alle Zertifikate sind gültig.</p>".to_string()
        } else {
            format!(
                "<p class=\"hint\">{urgent} von {total} Zertifikaten brauchen Aufmerksamkeit: \
                 abgelaufen, weniger als 30 Tage Restlaufzeit oder nicht lesbar.</p>",
                total = report.certs.len()
            )
        };
        format!(
            r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zertifikate</h2>
<p class="muted">Vom Daemon aus dem Zertifikatsverzeichnis gelesen, sortiert nach Dringlichkeit.</p>
{summary}
<table>
<thead><tr><th>Site</th><th>Status</th><th>Gültig bis</th><th>Restlaufzeit</th><th>Namen</th><th>Erneuerung</th><th></th></tr></thead>
<tbody>{rows}</tbody>
</table>
<p class="hint">Die Restlaufzeit ist der Abstand bis <code>notAfter</code>. Let's-Encrypt-Zertifikate
werden ab 30 Tagen Restlaufzeit automatisch erneuert; selbstsignierte Paare erst beim nächsten
Speichern der Site.</p>"#,
            summary = summary,
            rows = rows,
        )
    };

    shell(page, &body)
}

/// Detail page of one certificate.
pub fn site_certificate(page: &Page<'_>, site: &Site, report: &CertificateReport) -> String {
    let slug = esc(&site.slug);
    let alert = match report.error.as_deref() {
        Some(error) => format!("<div class=\"alert\"><p>{}</p></div>", esc(error)),
        None => String::new(),
    };

    let note = match report.state {
        CertState::Missing if site.tls == "plain" => {
            "Diese Site nutzt kein TLS (Modus „ohne“); es ist kein Zertifikat hinterlegt."
        }
        CertState::Missing => {
            "Es liegt kein Zertifikat. Beim nächsten Speichern der Site stellt paneld eines aus."
        }
        CertState::Expired if report.managed => {
            "Abgelaufen, obwohl paneld erneuert: die automatische Erneuerung ist gescheitert. Der \
             Grund steht im Daemon-Log (<code>journalctl -u paneld</code>); der nächste Versuch \
             läuft in wenigen Stunden."
        }
        CertState::Expired => {
            "Abgelaufen. Selbstsignierte Paare ersetzt nur das Speichern der Site; für Let's \
             Encrypt muss Port 80 der Domain öffentlich erreichbar sein."
        }
        CertState::Expiring if report.managed => {
            "Weniger als 30 Tage Restlaufzeit: paneld erneuert im Hintergrund. Diese Seite zeigt \
             den Stand des letzten erfolgreichen Abrufs."
        }
        CertState::Expiring => {
            "Weniger als 30 Tage Restlaufzeit. Selbstsignierte Zertifikate ersetzt das nächste \
             Speichern der Site."
        }
        CertState::Unreadable => {
            "Die Datei ist vorhanden, aber nicht als Zertifikat lesbar. nginx wird den Vhost \
             ablehnen, bis das Paar neu ausgestellt ist."
        }
        CertState::Valid => "",
    };
    let note = if note.is_empty() {
        String::new()
    } else {
        format!("<p class=\"hint\">{note}</p>")
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zertifikat — {name}</h2>
<p class="muted"><code>{slug}</code> · TLS-Modus {tls} ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/logs">Logs</a> ·
 <a class="plain" href="/sites/{slug}/deploy">deployen</a></p>
{alert}
<table>
<tbody>
<tr><th>Status</th>{state}</tr>
<tr><th>Gültig von</th><td>{not_before}</td></tr>
<tr><th>Gültig bis</th><td>{not_after}</td></tr>
<tr><th>Restlaufzeit</th><td>{days}</td></tr>
<tr><th>Aussteller</th><td>{issuer}</td></tr>
<tr><th>Subject</th><td>{subject}</td></tr>
<tr><th>Namen (SAN)</th><td>{names}</td></tr>
<tr><th>Erneuerung</th><td>{renewal}</td></tr>
<tr><th>Datei</th><td><code>{fullchain}</code></td></tr>
<tr><th>Verzeichnis</th><td><code>{dir}</code></td></tr>
</tbody>
</table>
{note}
<p><a class="plain" href="/sites/{slug}/certificate">Neu laden</a> ·
 <a class="plain" href="/certificates">Alle Zertifikate</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        slug = slug,
        tls = esc(tls_label(&site.tls)),
        alert = alert,
        state = cert_state_cell(report.state),
        not_before = stamp_or_dash(report.not_before),
        not_after = stamp_or_dash(report.not_after),
        days = esc(&cert_days_text(report.days_left)),
        issuer = stamp_of_optional(&report.issuer),
        subject = stamp_of_optional(&report.subject),
        names = cert_names_cell(&report.names),
        renewal = cert_renewal_text(report),
        fullchain = esc(&report.fullchain),
        dir = esc(&report.dir),
        note = note,
    );

    shell(page, &body)
}

/// Detail page when the daemon refused to inspect the certificate.
pub fn site_certificate_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zertifikat — {name}</h2>
<div class="alert"><p>Der Daemon konnte das Zertifikat nicht prüfen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/certificate">Erneut versuchen</a> ·
 <a class="plain" href="/certificates">Alle Zertifikate</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
        slug = esc(&site.slug),
    );

    shell(page, &body)
}
fn backup_kind_label(kind: BackupKind) -> &'static str {
    match kind {
        BackupKind::Database => "Datenbank",
        BackupKind::PaneldEtc => "/etc/paneld, /etc/kodimans",
        BackupKind::NginxSites => "nginx-Sites",
        BackupKind::Www => "/var/www",
        BackupKind::Other => "unbekannt",
    }
}

/// `512 B`, `1.4 MiB`, `2.0 GiB`: one decimal above KiB keeps the column narrow
/// without a formatting crate.
fn human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let value = bytes as f64;
    for (factor, unit) in [(KIB * KIB * KIB, "GiB"), (KIB * KIB, "MiB"), (KIB, "KiB")] {
        if value >= factor {
            return format!("{:.1} {unit}", value / factor);
        }
    }
    format!("{bytes} B")
}

/// How long ago a backup was written, in words.
fn backup_age(modified: i64, now: i64) -> String {
    let seconds = now - modified;
    match seconds {
        // A clock that jumped backwards must not read as "vor -3 Tagen".
        ..=0 => "gerade eben".to_string(),
        seconds if seconds < 60 => "vor weniger als 1 Minute".to_string(),
        seconds if seconds < 3_600 => match seconds / 60 {
            1 => "vor 1 Minute".to_string(),
            minutes => format!("vor {minutes} Minuten"),
        },
        seconds if seconds < 86_400 => match seconds / 3_600 {
            1 => "vor 1 Stunde".to_string(),
            hours => format!("vor {hours} Stunden"),
        },
        86_400 => "vor 1 Tag".to_string(),
        seconds => format!("vor {} Tagen", seconds / 86_400),
    }
}

/// Overview of the backup directory.
///
/// The files come from the daemon: `/var/backups/kodimans-panel` is `0700 root`
/// and holds the session table and the password hashes, so the UI only shows
/// facts about them. `now` is a parameter, so the age column and the staleness
/// warning can be tested without waiting.
pub fn backups(
    page: &Page<'_>,
    report: &BackupListReport,
    sites: &[Site],
    can_write: bool,
    flash: Option<&Flash<'_>>,
    now: i64,
) -> String {
    let total: u64 = report.entries.iter().map(|entry| entry.bytes).sum();
    let newest = report.entries.iter().map(|entry| entry.modified).max();

    // The timer fires nightly; two days without a copy means it does not run.
    let stale = newest
        .filter(|modified| now - modified > 48 * 3_600)
        .map(|modified| {
            format!(
                "<div class=\"alert\"><p>Die jüngste Sicherung ist {}. Läuft \
                 <code>panel-backup.timer</code>?</p></div>",
                backup_age(modified, now)
            )
        })
        .unwrap_or_default();

    let mut rows = String::new();
    for entry in &report.entries {
        let date = match &entry.date {
            Some(date) => format!("<code>{}</code>", esc(date)),
            None => "<span class=\"muted\">—</span>".to_string(),
        };

        // Only a website archive can bring a site back; the database and the
        // config archives are restored by hand, as root.
        let restore = if can_write && matches!(entry.kind, BackupKind::Www) {
            if sites.is_empty() {
                "<span class=\"hint\">keine Site</span>".to_string()
            } else {
                let options: String = sites
                    .iter()
                    .map(|site| option(&site.slug, &format!("{} ({})", site.name, site.slug), ""))
                    .collect();
                format!(
                    "<form method=\"post\" action=\"/backups/restore\">\
                     <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                     <input type=\"hidden\" name=\"file\" value=\"{file}\">\
                     <select name=\"slug\" aria-label=\"Site\">{options}</select>\
                     <button type=\"submit\">Wiederherstellen</button></form>",
                    csrf = esc(page.csrf.unwrap_or_default()),
                    file = esc(&entry.file),
                )
            }
        } else {
            String::new()
        };

        // Deleting is permanent, so the link leads to a confirmation page; the
        // POST behind it carries the name and the CSRF token.
        let actions = if can_write {
            format!(
                "{restore}\n<a class=\"danger\" href=\"/backups/delete?file={target}\">Löschen</a>",
                target = url_component(&entry.file)
            )
        } else {
            restore
        };

        // Two clocks for the same instant: the host's own zone — what the admin
        // compares against, and the zone the backup helper writes into the file
        // name (`date +%Y-%m-%d` follows /etc/localtime too) — and UTC, which the
        // daemon log, the audit log and the CSV export use.
        let local = local_stamp(entry.modified);
        let modified = match &local {
            Some(stamp) => esc(stamp),
            None => esc(&utc_stamp(entry.modified)),
        };
        let age = esc(&backup_age(entry.modified, now));
        let hint = match &local {
            // "UTC" twice in one cell is noise.
            Some(stamp) if stamp.ends_with("UTC") => age,
            Some(_) => format!("{age} · {}", esc(&utc_stamp(entry.modified))),
            None => age,
        };

        rows.push_str(&format!(
            "<tr><td>{date}</td><td>{kind}</td><td>{size}</td>\
             <td>{modified}<div class=\"hint\">{hint}</div></td>\
             <td><code>{file}</code></td><td class=\"row-actions\">{actions}</td></tr>",
            kind = backup_kind_label(entry.kind),
            size = human_bytes(entry.bytes),
            file = esc(&entry.file),
        ));
    }

    let list = if report.entries.is_empty() {
        let why = if report.missing {
            "Das Verzeichnis existiert noch nicht; der Helfer legt es beim ersten Lauf an."
        } else {
            "Im Verzeichnis liegt noch keine Sicherung."
        };
        format!("<p class=\"muted\">Noch kein Backup. {why}</p>")
    } else {
        format!(
            "<table>\n\
             <thead><tr><th>Stand</th><th>Teil</th><th>Größe</th><th>Geändert</th>\
             <th>Datei</th><th></th></tr></thead>\n\
             <tbody>{rows}</tbody>\n\
             </table>"
        )
    };

    let start = if can_write {
        format!(
            r#"<form method="post" action="/backups/start">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit">Backup jetzt starten</button>
</form>
<p class="hint">Startet <code>panel-backup.service</code> — dieselbe Unit, die auch der Timer
nutzt, mit derselben Sandbox. Der Lauf schreibt zuerst die Datenbank, danach die drei Archive;
diese Seite zeigt den neuen Stand, sobald er fertig ist. Liegt für heute schon eine Kopie, trägt
die neue die Uhrzeit im Namen — die Kopie der Nacht bleibt unangetastet.</p>"#,
            csrf = esc(page.csrf.unwrap_or_default()),
        )
    } else {
        "<p class=\"hint\">Ein Backup kann nur ein Administrator oder Operator starten.</p>"
            .to_string()
    };

    let restore_hint = if can_write {
        r#"<p class="hint">„Wiederherstellen“ liest das Website-Archiv (<code>www-*.tgz</code>) und
legt den darin aktiven Release als <strong>neues</strong> Release an; erst danach wandert
<code>current</code> dorthin. Die bisherige Version bleibt in der Release-Historie und lässt sich
per Rollback zurückholen. Symlinks im Archiv werden übersprungen, Rechte kommen vom Panel.</p>"#
    } else {
        ""
    };

    let delete_hint = if can_write {
        r#"<p class="hint">„Löschen“ entfernt genau eine Datei nach einer Rückfrage. Ein neuer Lauf
legt sie nicht wieder an, sondern schreibt den aktuellen Stand; die Aufbewahrung hätte sie
später ohnehin weggeräumt. Der Vorgang steht als <code>backup_remove</code> im Audit-Log.</p>"#
    } else {
        ""
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Backups</h2>
<p class="muted">Vom Daemon aus <code>{dir}</code> gelesen · Aufbewahrung {keep_days} Tage ·
{count} Dateien, {total} gesamt</p>
{flash}
{stale}
{list}
{start}
{restore_hint}
{delete_hint}
<p class="hint">Ein Lauf kopiert die Datenbank als konsistenten SQLite-Snapshot, dazu
<code>/etc/paneld</code> (Zertifikate) und <code>/etc/kodimans</code> (Konfiguration) in einem
Archiv, die nginx-Sites und <code>/var/www</code> samt Releases. Kopien, die älter
als {keep_days} Tage sind, löscht der Helfer. Die Dateien gehören root und sind nur für root
lesbar — sie enthalten die Sitzungstabelle und die Passwort-Hashes.</p>
<p class="hint"><strong>Stand</strong> ist das Datum im Dateinamen, <strong>Geändert</strong> der
Schreibzeitpunkt: oben die Ortszeit des Servers (<code>timedatectl</code>), darunter UTC. Beides
richtet sich nach der Zeitzone der VM — auf UTC gestellt (Ubuntu-Default) ist die Spalte
gleichbedeutend mit UTC.</p>
<p><a class="plain" href="/backups">Neu laden</a></p>"#,
        dir = esc(&report.dir),
        keep_days = report.keep_days,
        count = report.entries.len(),
        total = human_bytes(total),
        flash = flash_block(flash),
        stale = stale,
        list = list,
        start = start,
        restore_hint = restore_hint,
        delete_hint = delete_hint,
    );

    shell(page, &body)
}

/// Confirmation page before one backup file is deleted.
///
/// Same shape as the other two delete pages (site, release): what will be gone,
/// what it does not affect, then the POST with the name and the CSRF token.
pub fn backup_delete(page: &Page<'_>, entry: &BackupEntry, now: i64, csrf: &str) -> String {
    let modified = local_stamp(entry.modified).unwrap_or_else(|| utc_stamp(entry.modified));

    let body = format!(
        r#"<section class="card" style="margin-top:1.5rem"><h2>Backup löschen</h2>
<p>Die Datei <code>{file}</code> ({kind}, {size}, geändert {modified} · {age}) wird endgültig
gelöscht.</p>
<p>Ein Restore aus dieser Kopie ist danach nicht mehr möglich. Der nächste Lauf von
<code>panel-backup</code> schreibt den <em>aktuellen</em> Stand — der gelöschte Stand kommt nicht
zurück. Die laufenden Sites, ihre Releases und die Zertifikate bleiben unverändert.</p>
<form class="stacked" method="post" action="/backups/delete">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="file" value="{file}">
  <button type="submit">Endgültig löschen</button>
</form>
<p><a class="plain" href="/backups">Abbrechen</a></p></section>
"#,
        file = esc(&entry.file),
        kind = backup_kind_label(entry.kind),
        size = human_bytes(entry.bytes),
        modified = esc(&modified),
        age = esc(&backup_age(entry.modified, now)),
        csrf = esc(csrf),
    );

    shell(page, &body)
}

fn role_label(code: &str) -> &str {
    match code {
        "admin" => "Administrator",
        "operator" => "Operator",
        "viewer" => "Nur Lesen",
        other => other,
    }
}

/// `2026-11-28 14:03 UTC` from Unix seconds, without pulling in a date crate.
fn utc_stamp(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rem / 3_600,
        (rem % 3_600) / 60
    )
}

/// The same instant as ISO-8601 in UTC, e.g. `2026-11-29T17:32:57Z` — what the
/// CSV export writes, because it sorts as text and needs no locale.
pub(crate) fn utc_iso(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 to (y, m, d).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

fn stamp_or_dash(secs: Option<i64>) -> String {
    match secs {
        Some(secs) => esc(&utc_stamp(secs)),
        None => "<span class=\"muted\">—</span>".to_string(),
    }
}

/// Short, non-usable display form of a session id (hash of the cookie value).
fn short_id(id: &str) -> String {
    id.chars().take(10).collect()
}

fn user_agent_cell(agent: Option<&str>) -> String {
    match agent.map(str::trim).filter(|agent| !agent.is_empty()) {
        Some(agent) => {
            let short: String = agent.chars().take(72).collect();
            format!(
                "<span class=\"hint\">{}{}</span>",
                esc(&short),
                if short.len() < agent.len() { "…" } else { "" }
            )
        }
        None => "<span class=\"muted\">unbekannt</span>".to_string(),
    }
}

/// State of the account's second factor, for the card on `/account`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccountTwoFactor {
    pub enabled: bool,
    pub pending: bool,
    pub recovery_left: i64,
}

/// `/account/2fa`: set up, confirm or disable the second factor.
pub struct TwoFactorView<'a> {
    pub enabled: bool,
    pub pending: bool,
    pub recovery_left: i64,
    /// Secret and `otpauth://` URI while a setup waits for its first code.
    pub secret: Option<&'a str>,
    pub uri: Option<&'a str>,
    pub error: Option<&'a str>,
    pub flash: Option<&'a Flash<'a>>,
}

pub fn two_factor(page: &Page<'_>, csrf: &str, view: &TwoFactorView<'_>) -> String {
    let alert = match view.error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };
    let flash = flash_block(view.flash);

    let body = if let (Some(secret), Some(uri)) = (view.secret, view.uri) {
        format!(
            r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zwei-Faktor-Authentifizierung einrichten</h2>
{alert}
<section class="card" style="margin-top:1rem"><h2>1. Secret in die App übernehmen</h2>
<p class="muted">Authenticator-App öffnen und entweder den Link importieren oder das
Secret von Hand eintragen. Die App muss TOTP mit SHA-1, 6 Stellen und 30 Sekunden
verwenden — das ist bei Google Authenticator, Aegis, 1Password und Bitwarden die
Voreinstellung.</p>
<p>Secret: <code>{secret}</code></p>
<p class="muted">Link: <code style="word-break:break-all">{uri}</code></p></section>

<section class="card" style="margin-top:1rem"><h2>2. Code bestätigen</h2>
<p class="muted">Erst wenn ein Code aus der App stimmt, wird die Anmeldung
tatsächlich geschützt. Bricht dieser Schritt ab, bleibt 2FA aus.</p>
<form class="stacked" method="post" action="/account/2fa/confirm">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Code aus der App
    <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code"
           spellcheck="false" required autofocus placeholder="123456">
  </label>
  <button type="submit">Aktivieren</button>
</form>
<p class="hint"><a class="plain" href="/account/2fa">Abbrechen</a> — das unbestätigte
Secret wird erst ersetzt, wenn ein neues erzeugt wird.</p></section>
"#,
            alert = alert,
            csrf = esc(csrf),
            secret = esc(&crate::totp::group(secret)),
            uri = esc(uri),
        )
    } else if view.enabled {
        format!(
            r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zwei-Faktor-Authentifizierung</h2>
{flash}{alert}
<section class="card" style="margin-top:1rem"><h2>Aktiv</h2>
<p>Die Anmeldung verlangt nach dem Passwort einen Code aus der Authenticator-App.</p>
<p class="muted">Noch {recovery_left} von 8 Wiederherstellungscodes übrig. Sie ersetzen
den Code, wenn das Telefon fehlt; jeder Code gilt genau einmal.</p></section>

<section class="card" style="margin-top:1rem"><h2>Deaktivieren</h2>
<p class="muted">Zum Abschalten sind Passwort <em>und</em> ein gültiger Code nötig.
Eine gestohlene Sitzung allein kann 2FA also nicht entfernen.</p>
<form class="stacked" method="post" action="/account/2fa/disable">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Passwort
    <input type="password" name="password" autocomplete="current-password" required>
  </label>
  <label>Code aus der App (oder ein Wiederherstellungscode)
    <input type="text" name="code" autocomplete="one-time-code" spellcheck="false" required>
  </label>
  <button type="submit">Zwei-Faktor-Authentifizierung deaktivieren</button>
</form></section>
"#,
            flash = flash,
            alert = alert,
            csrf = esc(csrf),
            recovery_left = view.recovery_left,
        )
    } else {
        let pending = if view.pending {
            "<p class=\"hint\">Eine Einrichtung wurde begonnen, aber nie bestätigt. Ein neues Secret ersetzt sie.</p>"
        } else {
            ""
        };
        format!(
            r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zwei-Faktor-Authentifizierung</h2>
{flash}{alert}
<section class="card" style="margin-top:1rem"><h2>Aus</h2>
<p>Ein zweiter Faktor schützt die Anmeldung, wenn das Passwort bekannt wird: Nach
dem Passwort fragt das Panel nach einem sechsstelligen Code aus einer
Authenticator-App.</p>
{pending}
<form method="post" action="/account/2fa/start">
  <input type="hidden" name="csrf" value="{csrf}">
  <button type="submit">Einrichten</button>
</form>
<p class="hint">Das Secret wird erst aktiv, wenn ein Code daraus bestätigt wurde.
Wiederherstellungscodes bekommst du im selben Schritt.</p></section>
"#,
            flash = flash,
            alert = alert,
            csrf = esc(csrf),
            pending = pending,
        )
    };

    shell(page, &body)
}

/// One-time display of the recovery codes after the first valid code.
pub fn recovery_codes(page: &Page<'_>, codes: &[String]) -> String {
    let mut list = String::new();
    for code in codes {
        list.push_str(&format!("<li><code>{}</code></li>", esc(code)));
    }

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Zwei-Faktor-Authentifizierung aktiv</h2>
<section class="card" style="margin-top:1rem"><h2>Wiederherstellungscodes</h2>
<p><strong>Jetzt notieren oder ausdrucken.</strong> Diese Codes werden nur dieses
eine Mal angezeigt; gespeichert wird nur ihr Hash.</p>
<ul class="codes">{list}</ul>
<p class="muted">Jeder Code gilt genau einmal und ersetzt den sechsstelligen Code,
wenn das Telefon fehlt. Wer einen Code benutzt, sollte danach die
Zwei-Faktor-Authentifizierung neu einrichten, damit wieder acht Codes existieren.</p>
<p><a class="plain" href="/account">Weiter zum Konto</a></p></section>
"#,
        list = list,
    );

    shell(page, &body)
}

/// Own account: password change, the second factor and the live sessions.
pub struct AccountView<'a> {
    pub user: &'a User,
    pub sessions: &'a [SessionRow],
    pub current_id: &'a str,
    pub flash: Option<&'a Flash<'a>>,
    pub error: Option<&'a str>,
    pub two_factor: &'a AccountTwoFactor,
}

pub fn account(page: &Page<'_>, csrf: &str, view: &AccountView<'_>) -> String {
    let AccountView {
        user,
        sessions,
        current_id,
        flash,
        error,
        two_factor,
    } = *view;
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let mut rows = String::new();
    let mut others = 0;
    for session in sessions {
        let current = session.id == current_id;
        let action = if current {
            "<td class=\"ok\">diese Sitzung</td>".to_string()
        } else {
            others += 1;
            format!(
                r#"<td class="row-actions"><form method="post" action="/account/sessions/revoke">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="scope" value="one">
<input type="hidden" name="session" value="{id}">
<button class="link" type="submit">Abmelden</button>
</form></td>"#,
                csrf = esc(csrf),
                id = esc(&session.id),
            )
        };

        rows.push_str(&format!(
            "<tr><td><code>{id}</code>{current_mark}</td><td>{created}</td><td>{expires}</td>\
             <td>{ip}</td><td>{agent}</td>{action}</tr>",
            id = esc(&short_id(&session.id)),
            current_mark = if current {
                " <span class=\"badge you\">jetzt</span>"
            } else {
                ""
            },
            created = stamp_or_dash(Some(session.created_at)),
            expires = stamp_or_dash(Some(session.expires_at)),
            ip = match session.ip.as_deref() {
                Some(ip) => format!("<code>{}</code>", esc(ip)),
                None => "<span class=\"muted\">—</span>".to_string(),
            },
            agent = user_agent_cell(session.user_agent.as_deref()),
            action = action,
        ));
    }

    let revoke_all = if others > 0 {
        format!(
            r#"<form method="post" action="/account/sessions/revoke" style="margin-top:.8rem">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="scope" value="others">
<button type="submit">Alle anderen Sitzungen abmelden</button>
</form>"#,
            csrf = esc(csrf),
        )
    } else {
        String::new()
    };

    let (factor_status, factor_link) = if two_factor.enabled {
        (
            format!(
                "Aktiv — noch {} von 8 Wiederherstellungscodes.",
                two_factor.recovery_left
            ),
            "Verwalten",
        )
    } else if two_factor.pending {
        (
            "Einrichtung begonnen, aber nicht bestätigt — 2FA ist noch aus.".to_string(),
            "Fortsetzen",
        )
    } else {
        ("Aus.".to_string(), "Einrichten")
    };
    let factor_card = format!(
        r#"<section class="card" style="margin-top:1rem"><h2>Zwei-Faktor-Authentifizierung</h2>
<p class="muted">{status}</p>
<p><a class="plain" href="/account/2fa">{link} →</a></p></section>"#,
        status = esc(&factor_status),
        link = factor_link,
    );

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Konto</h2>
<p class="muted">Angemeldet als <strong>{username}</strong> — Rolle: {role}.</p>
{flash}

<section class="card" style="margin-top:1rem"><h2>Passwort ändern</h2>
{alert}
<form class="stacked" method="post" action="/account/password">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Aktuelles Passwort
    <input type="password" name="current_password" autocomplete="current-password" required>
  </label>
  <label>Neues Passwort
    <input type="password" name="new_password" autocomplete="new-password" required>
  </label>
  <label>Neues Passwort wiederholen
    <input type="password" name="new_password_confirm" autocomplete="new-password" required>
  </label>
  <button type="submit">Passwort speichern</button>
</form>
<p class="hint">Mindestens 12 Zeichen, kein Benutzername im Passwort. Nach dem Ändern
werden alle anderen Sitzungen dieses Kontos abgemeldet.</p></section>

{factor_card}

<section class="card" style="margin-top:1rem"><h2>Sitzungen</h2>
<table>
<thead><tr><th>ID</th><th>Angelegt</th><th>Läuft ab</th><th>IP</th><th>Gerät</th><th></th></tr></thead>
<tbody>{rows}</tbody>
</table>
{revoke_all}
<p class="hint">Die ID ist der SHA-256 des Cookies, nicht das Cookie selbst — sie lässt
sich nicht zur Anmeldung verwenden. Sitzungen laufen nach 12 Stunden ab.</p></section>
"#,
        username = esc(&user.username),
        role = esc(role_label(&user.role)),
        flash = flash_block(flash),
        alert = alert,
        csrf = esc(csrf),
        rows = rows,
        revoke_all = revoke_all,
        factor_card = factor_card,
    );

    shell(page, &body)
}

/// Roles accepted by the user forms; order matters for the select boxes.
pub const ROLES: [&str; 3] = ["admin", "operator", "viewer"];

fn role_options(current: &str) -> String {
    ROLES
        .iter()
        .map(|code| option(code, role_label(code), current))
        .collect()
}

/// Values kept in the "create user" form after a rejected attempt.
pub struct UserDraft<'a> {
    pub username: &'a str,
    pub role: &'a str,
}

/// Account management (admins only): list, role change, delete and create.
pub fn users(
    page: &Page<'_>,
    csrf: &str,
    users: &[UserRow],
    current_username: &str,
    draft: &UserDraft<'_>,
    error: Option<&str>,
    flash: Option<&Flash<'_>>,
) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let mut rows = String::new();
    for user in users {
        let is_self = user.username == current_username;
        let name = if is_self {
            format!(
                "<strong>{}</strong> <span class=\"badge you\">du</span>",
                esc(&user.username)
            )
        } else {
            format!("<strong>{}</strong>", esc(&user.username))
        };

        let role_cell = if is_self {
            format!(
                "{}<div class=\"hint\">Die eigene Rolle ändert ein anderer Administrator.</div>",
                esc(role_label(&user.role))
            )
        } else {
            format!(
                r#"<form class="inline" method="post" action="/users/{id}/role">
<input type="hidden" name="csrf" value="{csrf}">
<select name="role">{options}</select>
<button class="link" type="submit">Speichern</button>
</form>"#,
                id = user.id,
                csrf = esc(csrf),
                options = role_options(&user.role),
            )
        };

        let action = if is_self {
            "<span class=\"muted\">—</span>".to_string()
        } else {
            format!(
                "<a class=\"danger\" href=\"/users/{}/delete\">Löschen</a>",
                user.id
            )
        };

        rows.push_str(&format!(
            "<tr><td>{name}</td><td><code>{username}</code></td><td>{role}</td>\
             <td>{created}</td><td>{login}</td><td class=\"row-actions\">{action}</td></tr>",
            name = name,
            username = esc(&user.username),
            role = role_cell,
            created = stamp_or_dash(Some(user.created_at)),
            login = stamp_or_dash(user.last_login_at),
            action = action,
        ));
    }

    let role = if draft.role.trim().is_empty() {
        "viewer"
    } else {
        draft.role.trim()
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Benutzer</h2>
<p class="muted">Administratoren verwalten Konten und Rollen. Operatoren dürfen Sites
anlegen und löschen, Konten mit „Nur Lesen“ sehen nur zu.</p>
{flash}
<table>
<thead><tr><th>Name</th><th>Benutzername</th><th>Rolle</th><th>Angelegt</th><th>Letzter Login</th><th></th></tr></thead>
<tbody>{rows}</tbody>
</table>

<section class="card" style="margin-top:1.5rem"><h2>Benutzer anlegen</h2>
{alert}
<form class="stacked" method="post" action="/users">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Benutzername
    <input type="text" name="username" value="{username}" required
           autocapitalize="none" spellcheck="false">
  </label>
  <label>Rolle
    <select name="role">{options}</select>
  </label>
  <label>Passwort
    <input type="password" name="password" autocomplete="new-password" required>
  </label>
  <label>Passwort wiederholen
    <input type="password" name="password_confirm" autocomplete="new-password" required>
  </label>
  <button type="submit">Benutzer anlegen</button>
</form>
<p class="hint">Der Benutzer kann sein Passwort anschließend unter „Konto“ selbst ändern.
Das Konto erhält kein Standardpasswort, das Passwort wird hier einmalig gesetzt.</p></section>
"#,
        flash = flash_block(flash),
        alert = alert,
        csrf = esc(csrf),
        rows = rows,
        username = esc(draft.username),
        options = role_options(role),
    );

    shell(page, &body)
}

/// Confirmation step before deleting an account (`POST` does the work).
pub fn user_delete(page: &Page<'_>, csrf: &str, user: &UserRow) -> String {
    let body = format!(
        r#"<section class="card" style="margin-top:1.5rem"><h2>Benutzer löschen</h2>
<p>Das Konto <strong>{username}</strong> ({role}, angelegt {created}) wird gelöscht.
Alle laufenden Sitzungen dieses Kontos enden sofort; Audit-Einträge bleiben erhalten.</p>
<p class="hint">Der letzte Administrator kann nicht gelöscht werden.</p>
<form class="stacked" method="post" action="/users/{id}/delete">
  <input type="hidden" name="csrf" value="{csrf}">
  <button type="submit">Endgültig löschen</button>
</form>
<p><a class="plain" href="/users">Abbrechen</a></p></section>
"#,
        username = esc(&user.username),
        role = esc(role_label(&user.role)),
        created = stamp_or_dash(Some(user.created_at)),
        id = user.id,
        csrf = esc(csrf),
    );

    shell(page, &body)
}

/// Bytes in the unit that keeps the number readable (`4.2 MiB`, `812 KiB`).
fn bytes_label(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let value = bytes as f64;
    if value >= KIB * KIB {
        format!("{:.1} MiB", value / (KIB * KIB))
    } else if value >= KIB {
        format!("{:.0} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn size_cell(size: Option<i64>) -> String {
    match size {
        Some(size) if size >= 0 => esc(&bytes_label(size as u64)),
        _ => "<span class=\"muted\">unbekannt</span>".to_string(),
    }
}

/// Release that is currently active: the row activated last.
///
/// A rollback moves `activated_at` without touching `created_at`, so the
/// newest row in the history is not necessarily the active release.
fn active_deploy(deploys: &[DeployRow]) -> Option<&DeployRow> {
    deploys
        .iter()
        .filter(|row| row.activated_at.is_some())
        .max_by_key(|row| row.activated_at)
}

/// Percent-encode a value so it can be used as one URL path segment or as one
/// query-string value (`&`, `=` and `+` are encoded as well).
///
/// Release names written by `paneld` are `[0-9-]` and stay readable; the
/// encoding only matters for rows the panel did not create itself.
fn url_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Confirmation page before a release directory is deleted.
pub fn release_delete(
    page: &Page<'_>,
    site: &Site,
    release: &str,
    row: Option<&DeployRow>,
    csrf: &str,
) -> String {
    let details = match row {
        Some(row) => format!(
            r#"<p class="muted">Quelle {source} · {size} · angelegt {created} · aktiviert {activated}</p>"#,
            source = esc(&row.source),
            size = size_cell(row.size_bytes),
            created = esc(&utc_stamp(row.created_at)),
            activated = stamp_or_dash(row.activated_at),
        ),
        None => r#"<p class="muted">Dieses Release steht nicht in der Historie des Panels.</p>"#
            .to_string(),
    };

    let body = format!(
        r#"<section class="card" style="margin-top:1.5rem"><h2>Release löschen</h2>
<p>Das Release <code>{release}</code> von <strong>{name}</strong> (<code>{slug}</code>) wird
samt seinen Dateien endgültig gelöscht.</p>
{details}
<p>Danach ist ein Rollback auf dieses Release nicht mehr möglich. Das aktive Release lässt
sich nicht löschen — es dient gerade als Docroot der Site.</p>
<form class="stacked" method="post" action="/sites/{slug}/deploy/remove/{target}">
  <input type="hidden" name="csrf" value="{csrf}">
  <button type="submit">Endgültig löschen</button>
</form>
<p><a class="plain" href="/sites/{slug}/deploy">Abbrechen</a></p></section>
"#,
        release = esc(release),
        name = esc(&site.name),
        slug = esc(&site.slug),
        target = url_component(release),
        details = details,
        csrf = esc(csrf),
    );

    shell(page, &body)
}

/// Seven-digit commit in a table cell (git's conventional short form).
fn commit_cell(commit: Option<&str>) -> String {
    match commit {
        Some(commit) if !commit.is_empty() => {
            let short: String = commit.chars().take(7).collect();
            format!("<code>{}</code>", esc(&short))
        }
        _ => dash().to_string(),
    }
}

/// Git source card of the deploy page: repository form, webhook URL, rotation.
///
/// Only rendered for accounts that may deploy, because the webhook token is a
/// credential: whoever knows it can trigger a deploy.
fn git_card(site: &Site, csrf: &str) -> String {
    let url = site.git_url.as_deref().unwrap_or_default();
    let branch = site.git_branch.as_deref().unwrap_or("main");
    let secret = site.hook_secret.as_deref().unwrap_or_default();

    // The token itself is never rendered: the page only reports whether one is
    // stored, and the field below starts empty. A browser that received it
    // again would hand it to any injected script.
    let token_state = match site.git_token.as_deref() {
        Some(_) => match site.git_token_user.as_deref() {
            Some(user) => format!("gespeichert (Benutzer <code>{}</code>)", esc(user)),
            None => "gespeichert".to_string(),
        },
        None => "nicht gespeichert".to_string(),
    };
    let drop_button = if site.git_token.is_some() {
        r#"<button type="submit" name="action" value="drop_token">Token löschen</button>"#
    } else {
        ""
    };

    let webhook = match site.hook_token.as_deref() {
        Some(token) if site.git_url.is_some() => format!(
            r#"<div class="stacked">
  <p class="hint">Webhook für GitHub/GitLab/Gitea: <strong>POST</strong>. Deployt werden nur Push-Events
  auf den Branch — Pings, Tags und fremde Branches werden bestätigt und ignoriert, höchstens ein Deploy
  pro Site alle {interval} Sekunden.</p>
  <p><code>/hooks/git/{slug}/{token}</code></p>
  <p class="hint">Die Adresse ist ein Geheimnis — wer sie kennt, kann Deploys auslösen. Für die Forge die
  Domain des Panels voranstellen (z.&nbsp;B. <code>https://panel.example.com/hooks/git/{slug}/{token}</code>).
  Ein neues Token macht die alte Adresse sofort ungültig.</p>
  <form method="post" action="/sites/{slug}/deploy/git/token">
    <input type="hidden" name="csrf" value="{csrf}">
    <button class="link" type="submit">Token erneuern</button>
  </form>
  <form class="stacked" method="post" action="/sites/{slug}/deploy/git/secret">
    <input type="hidden" name="csrf" value="{csrf}">
    <label>Webhook-Secret (optional)
      <input type="text" name="secret" value="{secret}" maxlength="128" autocomplete="off"
             placeholder="leer = die Adresse allein genügt">
    </label>
    <p class="hint">Mit Secret prüft das Panel <code>X-Hub-Signature-256</code> (GitHub),
    <code>X-Gitea-Signature</code> (Gitea) oder <code>X-Gitlab-Token</code> (GitLab) und weist unsignierte
    Aufrufe mit 401 ab. Dasselbe Secret in der Forge eintragen; ein leeres Feld hebt die Prüfung auf.</p>
    <div><button type="submit">Secret speichern</button></div>
  </form>
</div>"#,
            slug = esc(&site.slug),
            token = esc(token),
            secret = esc(secret),
            csrf = esc(csrf),
            interval = crate::hook::MIN_INTERVAL.as_secs(),
        ),
        _ => String::new(),
    };

    format!(
        r#"<div class="card"><h2>Git-Quelle</h2>
<p class="muted">Der Daemon klont nur den Kopf des Branches (<code>--depth 1</code>), entfernt <code>.git</code>
und legt daraus ein neues Release an. Erlaubt sind <code>https://</code> und <code>file://</code>.</p>
<form class="stacked" method="post" action="/sites/{slug}/deploy/git">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Repository-URL
    <input type="text" name="url" value="{url}" placeholder="https://github.com/owner/repo.git" maxlength="512">
  </label>
  <label>Branch
    <input type="text" name="branch" value="{branch}" placeholder="main" maxlength="128">
  </label>
  <label>Zugangstoken <span class="muted">({token_state})</span>
    <input type="password" name="token" value="" maxlength="512" autocomplete="new-password"
           placeholder="leer = gespeichertes Token behalten">
  </label>
  <label>Token-Benutzer
    <input type="text" name="token_user" value="{token_user}" maxlength="64" autocomplete="off"
           placeholder="x-access-token">
  </label>
  <div>
    <button type="submit" name="action" value="save">Speichern</button>
    <button type="submit" name="action" value="pull">Speichern und ziehen</button>
    {drop_button}
  </div>
  <p class="hint">Nur für private Repositories: das Token wird gespeichert und beim Klonen als
  HTTP-Header an den Host der URL geschickt — nie in der URL und nie auf der Kommandozeile.
  GitHub erwartet <code>x-access-token</code>, GitLab <code>oauth2</code>, Gitea den Benutzernamen.
  Fehlt das Token im Feld, bleibt das gespeicherte bestehen.</p>
  <p class="hint">Eine leere URL schaltet Git-Deploys ab; der Webhook-Token bleibt dabei erhalten.</p>
</form>
{webhook}</div>"#,
        slug = esc(&site.slug),
        csrf = esc(csrf),
        url = esc(url),
        branch = esc(branch),
        token_state = token_state,
        token_user = esc(site.git_token_user.as_deref().unwrap_or_default()),
        drop_button = drop_button,
        webhook = webhook,
    )
}

/// Deploy page of one site: active release, history, ZIP upload and Git source.
pub fn deploy(
    page: &Page<'_>,
    site: &Site,
    deploys: &[DeployRow],
    csrf: &str,
    can_write: bool,
    flash: Option<&Flash<'_>>,
) -> String {
    let active = active_deploy(deploys);
    let current = match active {
        Some(row) => format!(
            r#"<div class="card"><h2>Aktives Release</h2>
<p><code>{release}</code></p>
<p class="muted">Quelle {source} · {size} · angelegt {created} · aktiv seit {activated}</p></div>"#,
            release = esc(&row.release),
            source = esc(&row.source),
            size = size_cell(row.size_bytes),
            created = esc(&utc_stamp(row.created_at)),
            activated = stamp_or_dash(row.activated_at),
        ),
        None => r#"<div class="card"><h2>Aktives Release</h2>
<p class="muted">Noch kein Deploy über das Panel — der Docroot enthält den Platzhalter aus dem Anlegen.</p></div>"#
            .to_string(),
    };

    // Rollback and delete only make sense where the panel serves the files.
    let manage = can_write && site.kind == "static";
    let mut rows = String::new();
    for row in deploys {
        let is_active = active.is_some_and(|active| active.release == row.release);
        let action = if is_active {
            r#"<span class="badge you">aktiv</span>"#.to_string()
        } else if manage {
            format!(
                r#"<form class="inline" method="post" action="/sites/{slug}/deploy/activate">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="release" value="{release}">
<button class="link" type="submit">Aktivieren</button>
</form>
<a class="plain" href="/sites/{slug}/deploy/remove/{target}">Löschen</a>"#,
                slug = esc(&site.slug),
                csrf = esc(csrf),
                release = esc(&row.release),
                target = url_component(&row.release),
            )
        } else {
            String::new()
        };

        rows.push_str(&format!(
            "<tr><td><code>{release}</code></td><td>{source}</td><td>{commit}</td><td>{size}</td>\
             <td>{created}</td><td>{activated}</td><td class=\"row-actions\">{action}</td></tr>",
            release = esc(&row.release),
            source = esc(&row.source),
            commit = commit_cell(row.commit_sha.as_deref()),
            size = size_cell(row.size_bytes),
            created = esc(&utc_stamp(row.created_at)),
            activated = stamp_or_dash(row.activated_at),
            action = action,
        ));
    }
    let history = if rows.is_empty() {
        r#"<p class="muted">Noch keine Releases in der Historie.</p>"#.to_string()
    } else {
        format!(
            r#"<table>
<thead><tr><th>Release</th><th>Quelle</th><th>Commit</th><th>Größe</th><th>Angelegt</th><th>Aktiviert</th><th></th></tr></thead>
<tbody>{rows}</tbody>
</table>"#,
            rows = rows,
        )
    };

    let form = if !can_write {
        r#"<p class="hint">Dieses Konto darf keine Deploys auslösen.</p>"#.to_string()
    } else if site.kind != "static" {
        format!(
            r#"<p class="hint">Deploys sind nur für statische Sites vorgesehen. Diese Site ist ein {kind} und liefert ihre Inhalte aus dem Upstream.</p>"#,
            kind = esc(kind_label(&site.kind)),
        )
    } else {
        format!(
            r#"<form class="stacked" method="post" action="/sites/{slug}/deploy" enctype="multipart/form-data">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>ZIP-Archiv (max. {limit})
    <input type="file" name="file" accept=".zip,application/zip,application/x-zip-compressed" required>
  </label>
  <button type="submit">Hochladen und aktivieren</button>
</form>"#,
            slug = esc(&site.slug),
            csrf = esc(csrf),
            limit = bytes_label(MAX_UPLOAD_BYTES),
        )
    };

    // The webhook token is a credential, so the card is for deployers only.
    let git = if can_write && site.kind == "static" {
        git_card(site, csrf)
    } else {
        String::new()
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Deploy · {name}</h2>
<p class="hint">Docroot <code>{docroot}</code> — jedes Archiv wird in ein neues Release unter
<code>releases/</code> entpackt; <code>current</code> zeigt erst nach erfolgreicher Prüfung darauf.</p>
{flash}
<div class="grid">{current}</div>
<h2 style="margin-top:1.5rem;font-size:1.1rem">Letzte Releases</h2>
{history}
{form}
{git}
<p><a class="plain" href="/sites">Zurück zu den Sites</a></p>
"#,
        name = esc(&site.name),
        docroot = esc(&site.docroot),
        flash = flash_block(flash),
        current = current,
        history = history,
        form = form,
        git = git,
    );

    shell(page, &body)
}

/// German label of an audit action; unknown codes stay as they are.
fn audit_label(code: &str) -> &str {
    match code {
        "setup" => "Einrichtung",
        "login" => "Anmeldung",
        "login_failed" => "Anmeldung fehlgeschlagen",
        "logout" => "Abmeldung",
        "password_change" => "Passwort geändert",
        "password_change_failed" => "Passwortwechsel fehlgeschlagen",
        "sessions_revoked" => "Andere Sitzungen beendet",
        "session_revoked" => "Sitzung beendet",
        "site_apply" => "Site gespeichert",
        "site_apply_failed" => "Site abgelehnt",
        "site_remove" => "Site gelöscht",
        "site_remove_failed" => "Site-Löschung fehlgeschlagen",
        "site_deploy" => "Deploy",
        "site_release_activate" => "Release aktiviert",
        "site_release_remove" => "Release gelöscht",
        "site_git_save" => "Git-Quelle gespeichert",
        "site_git_pull" => "Git-Deploy",
        "site_git_pull_failed" => "Git-Deploy fehlgeschlagen",
        "site_git_token" => "Webhook-Token erneuert",
        "site_git_hook" => "Webhook-Deploy",
        "site_git_hook_denied" => "Webhook abgelehnt",
        "backup_start" => "Backup gestartet",
        "backup_start_failed" => "Backup-Start fehlgeschlagen",
        "backup_remove" => "Backup gelöscht",
        "backup_remove_failed" => "Backup-Löschung fehlgeschlagen",
        "audit_export" => "Audit-Log exportiert",
        "audit_prune" => "Audit-Log gekürzt",
        "user_create" => "Benutzer angelegt",
        "user_role" => "Rolle geändert",
        "user_delete" => "Benutzer gelöscht",
        other => other,
    }
}

/// Current selection of the audit filter, as picked in the form or the URL.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditFilterState<'a> {
    pub actor: Option<&'a str>,
    pub action: Option<&'a str>,
    pub query: Option<&'a str>,
}

/// Everything the audit page shows; built by the route.
pub struct AuditView<'a> {
    pub rows: &'a [AuditRow],
    pub actions: &'a [String],
    pub actors: &'a [String],
    pub filter: AuditFilterState<'a>,
    pub total: i64,
    /// 1-based number of the current page.
    pub page: i64,
    pub pages: i64,
    /// `audit_keep_days` from the config; `None` means the log stays forever.
    pub keep_days: Option<u32>,
}

/// `<option>` list of a filter select; `all` is the empty first entry.
fn filter_options(values: &[String], current: Option<&str>, all: &str) -> String {
    let mut out = format!("<option value=\"\">{}</option>", esc(all));
    for value in values {
        out.push_str(&option(value, value, current.unwrap_or_default()));
    }
    out
}

/// Link to one audit page that keeps the active filter.
fn audit_href(filter: &AuditFilterState<'_>, page: i64) -> String {
    let mut params: Vec<String> = Vec::new();
    if let Some(actor) = filter.actor {
        params.push(format!("actor={}", url_component(actor)));
    }
    if let Some(action) = filter.action {
        params.push(format!("action={}", url_component(action)));
    }
    if let Some(query) = filter.query {
        params.push(format!("q={}", url_component(query)));
    }
    if page > 1 {
        params.push(format!("page={page}"));
    }
    if params.is_empty() {
        "/audit".to_string()
    } else {
        format!("/audit?{}", params.join("&"))
    }
}

/// Link to the CSV export with the active filter — no `page`, the export has
/// no pager.
fn audit_export_href(filter: &AuditFilterState<'_>) -> String {
    let mut params: Vec<String> = Vec::new();
    if let Some(actor) = filter.actor {
        params.push(format!("actor={}", url_component(actor)));
    }
    if let Some(action) = filter.action {
        params.push(format!("action={}", url_component(action)));
    }
    if let Some(query) = filter.query {
        params.push(format!("q={}", url_component(query)));
    }
    if params.is_empty() {
        "/audit.csv".to_string()
    } else {
        format!("/audit.csv?{}", params.join("&"))
    }
}

/// German thousands grouping for the counts in hints: `50000` → `50 000`.
fn grouped(value: i64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, ch) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(ch);
    }
    out
}

fn dash() -> &'static str {
    r#"<span class="muted">—</span>"#
}

fn audit_cell_code(value: Option<&str>) -> String {
    match value {
        Some(value) if !value.is_empty() => format!("<code>{}</code>", esc(value)),
        _ => dash().to_string(),
    }
}

fn audit_cell_text(value: Option<&str>) -> String {
    match value {
        Some(value) if !value.is_empty() => esc(value),
        _ => dash().to_string(),
    }
}

fn audit_table_row(row: &AuditRow) -> String {
    let label = audit_label(&row.action);
    // Keep the raw code visible: it is what operators grep for in the database.
    let action = if label == row.action {
        format!("<code>{}</code>", esc(&row.action))
    } else {
        format!(
            "{label}<div class=\"hint\"><code>{code}</code></div>",
            label = esc(label),
            code = esc(&row.action),
        )
    };

    format!(
        "<tr><td>{at}</td><td>{actor}</td><td>{action}</td><td>{target}</td>\
         <td>{detail}</td><td>{ip}</td></tr>",
        at = esc(&utc_stamp(row.at)),
        actor = esc(&row.actor),
        action = action,
        target = audit_cell_code(row.target.as_deref()),
        detail = audit_cell_text(row.detail.as_deref()),
        ip = audit_cell_code(row.ip.as_deref()),
    )
}

/// Audit log: read-only table with actor/action/search filters and a pager.
pub fn audit(page: &Page<'_>, view: &AuditView<'_>) -> String {
    let filter = &view.filter;
    let table = if view.rows.is_empty() {
        r#"<p class="muted">Keine Einträge für diesen Filter.</p>"#.to_string()
    } else {
        let rows: String = view.rows.iter().map(audit_table_row).collect();
        format!(
            r#"<table>
<thead><tr><th>Zeit</th><th>Benutzer</th><th>Aktion</th><th>Ziel</th><th>Detail</th><th>IP</th></tr></thead>
<tbody>{rows}</tbody>
</table>"#
        )
    };

    let mut pager = String::new();
    if view.page > 1 {
        pager.push_str(&format!(
            "<a class=\"plain\" href=\"{}\">← Neuere</a>",
            esc(&audit_href(filter, view.page - 1))
        ));
    }
    if view.page < view.pages {
        pager.push_str(&format!(
            "<a class=\"plain\" href=\"{}\">Ältere →</a>",
            esc(&audit_href(filter, view.page + 1))
        ));
    }

    let entries = if view.total == 1 {
        "1 Eintrag".to_string()
    } else {
        format!("{} Einträge", view.total)
    };

    // The export follows the filter, so an operator who narrowed the log gets
    // exactly those rows. If the table is larger than one export, say so here
    // instead of letting the file end without a word.
    let export = audit_export_href(filter);
    let export_note = if view.total > AUDIT_EXPORT_MAX {
        format!(
            " Die Datei enthält die neuesten {} Einträge; für ältere \
             den Filter einschränken.",
            grouped(AUDIT_EXPORT_MAX)
        )
    } else {
        String::new()
    };

    // Retention is a deliberate exception to the append-only rule, so the page
    // states it next to the promise instead of leaving it to the manual.
    let retention = match view.keep_days {
        Some(days) => format!(
            "Aufbewahrung: {} Tage — ältere Einträge löscht panel-web einmal täglich und \
             protokolliert das als <code>audit_prune</code> (Akteur <code>system</code>).",
            grouped(i64::from(days))
        ),
        None => {
            "Aufbewahrung: unbegrenzt (<code>audit_keep_days</code> nicht gesetzt).".to_string()
        }
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Audit-Log</h2>
<p class="muted">{entries} · Seite {page} von {pages} · neueste zuerst</p>

<section class="card" style="margin:1rem 0"><h2>Filter</h2>
<form class="inline" method="get" action="/audit">
  <select name="actor" aria-label="Benutzer">{actor_options}</select>
  <select name="action" aria-label="Aktion">{action_options}</select>
  <input type="text" name="q" value="{query}" placeholder="Ziel oder Detail" aria-label="Suche">
  <button type="submit">Filtern</button>
  <a class="plain" href="/audit">Zurücksetzen</a>
  <a class="plain" href="{export}">Als CSV herunterladen</a>
</form>
<p class="hint">Der Download übernimmt den Filter, enthält aber alle passenden Zeilen
(kein Seitenumbruch).{export_note}</p></section>

{table}
<p class="pager">{pager}</p>
<p class="hint">Einträge werden nie nachträglich geändert. Gelöschte Sites und Benutzer
bleiben im Log sichtbar, damit Vorfälle auch später nachvollziehbar sind.
{retention}</p>
"#,
        entries = entries,
        page = view.page,
        pages = view.pages,
        actor_options = filter_options(view.actors, filter.actor, "Alle Benutzer"),
        action_options = filter_options(view.actions, filter.action, "Alle Aktionen"),
        query = esc(filter.query.unwrap_or_default()),
        export = esc(&export),
        export_note = export_note,
        retention = retention,
        table = table,
        pager = pager,
    );

    shell(page, &body)
}

/// `/databases`: one MariaDB database per site, with credentials.
pub fn databases(
    page: &Page<'_>,
    csrf: &str,
    status: Option<&DatabaseStatusReport>,
    databases: &[SiteDatabase],
    sites: &[Site],
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };
    let (availability, disabled) = match status {
        Some(report) if report.available => (String::new(), ""),
        Some(report) => (
            format!(
                "<div class=\"alert\"><p>Der MariaDB-Client <code>{}</code> ist nicht \
                 verfügbar. Installiere <code>mariadb-client</code> und starte \
                 <code>paneld</code> neu.</p></div>",
                esc(&report.client)
            ),
            " disabled",
        ),
        None => (
            "<div class=\"alert\"><p>Der Daemon antwortet nicht — Datenbanken lassen \
             sich gerade nicht verwalten.</p></div>"
                .to_string(),
            " disabled",
        ),
    };

    let options: String = sites
        .iter()
        .map(|site| {
            format!(
                "<option value=\"{slug}\">{label}</option>",
                slug = esc(&site.slug),
                label = esc(&format!("{} ({})", site.name, site.slug)),
            )
        })
        .collect();

    let mut rows = String::new();
    for database in databases {
        rows.push_str(&format!(
            r#"<tr>
<td><a class="plain" href="/sites/{slug}">{site}</a><div class="hint"><code>{slug}</code></div></td>
<td><code>{name}</code></td>
<td><code>{user}</code></td>
<td><code>{password}</code></td>
<td>{created}</td>
<td class="row-actions">
<form class="inline" method="post" action="/databases/rotate">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="site" value="{slug}">
<button class="link" type="submit">Neues Passwort</button>
</form>
<a class="danger" href="/databases/delete?site={slug}">Löschen</a>
</td></tr>"#,
            site = esc(&database.site_name),
            slug = esc(&database.site_slug),
            name = esc(&database.name),
            user = esc(&database.db_user),
            password = esc(&database.password),
            created = stamp_or_dash(Some(database.created_at)),
            csrf = esc(csrf),
        ));
    }
    let table = if rows.is_empty() {
        "<p class=\"muted\">Noch keine Datenbank angelegt.</p>".to_string()
    } else {
        format!(
            "<table><thead><tr><th>Site</th><th>Datenbank</th><th>Benutzer</th>\
             <th>Passwort</th><th>Angelegt</th><th></th></tr></thead>\
             <tbody>{rows}</tbody></table>"
        )
    };

    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Datenbanken</h2>
<p class="muted">Eine MariaDB-Datenbank und ein eigener Benutzer pro Site. Name und
Benutzer werden aus dem Slug abgeleitet, das Passwort erzeugt der Daemon und
zeigt es hier — es steht nirgends sonst.</p>
{flash}{alert}{availability}
<section class="card" style="margin-top:1rem"><h2>Datenbank anlegen</h2>
<form class="inline" method="post" action="/databases/create">
  <input type="hidden" name="csrf" value="{csrf}">
  <select name="site" required>{options}</select>
  <button type="submit"{disabled}>Anlegen</button>
</form>
<p class="hint">Ein zweiter Aufruf repariert dieselbe Datenbank (idempotent) und
setzt ein neues Passwort. Verbindung: <code>mysql -u &lt;Benutzer&gt; -p &lt;Datenbank&gt;</code>
auf <code>localhost</code>.</p></section>

<section class="card" style="margin-top:1rem"><h2>Angelegte Datenbanken</h2>
{table}</section>
"#,
        flash = flash_block(flash),
        alert = alert,
        availability = availability,
        csrf = esc(csrf),
        options = options,
        disabled = disabled,
        table = table,
    );

    shell(page, &body)
}

/// Confirmation before a `DROP DATABASE`.
pub fn database_delete(
    page: &Page<'_>,
    csrf: &str,
    site: &Site,
    database: &SiteDatabase,
) -> String {
    let body = format!(
        r#"<h2 style="margin-top:1.5rem;font-size:1.1rem">Datenbank löschen</h2>
<section class="card" style="margin-top:1rem"><h2>{name}</h2>
<p>Die Datenbank <code>{name}</code> und der Benutzer <code>{user}</code> werden
gelöscht — mit allen Daten der Site <strong>{site}</strong>. Das lässt sich nicht
rückgängig machen.</p>
<p class="muted">Vorher ein Backup anlegen: <a class="plain" href="/backups">Backups</a>.</p>
<form class="stacked" method="post" action="/databases/drop">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="site" value="{slug}">
  <button type="submit">Endgültig löschen</button>
</form>
<p><a class="plain" href="/databases">Abbrechen</a></p></section>
"#,
        name = esc(&database.name),
        user = esc(&database.db_user),
        site = esc(&site.name),
        csrf = esc(csrf),
        slug = esc(&site.slug),
    );

    shell(page, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_ipc::PathCheck;

    fn page() -> Page<'static> {
        Page {
            title: "Status",
            profile: "local-nginx",
            user: Some("admin"),
            role: Some("admin"),
            csrf: Some("csrf-token"),
            nav: Nav::Status,
        }
    }

    fn report(sites: Vec<&str>, warnings: Vec<&str>) -> DiagnoseReport {
        DiagnoseReport {
            version: "0.1.0".into(),
            profile: "local-nginx".into(),
            root: "/tmp/rp".into(),
            nginx_bin: "nginx".into(),
            nginx_version: "nginx version: nginx/1.31.10".into(),
            reload_style: "nginx-signal".into(),
            socket: "/tmp/rp/run/paneld.sock".into(),
            acme: None,
            paths: vec![PathCheck {
                path: "/tmp/rp/www".into(),
                exists: true,
                writable: true,
            }],
            warnings: warnings.into_iter().map(str::to_string).collect(),
            sites: sites.into_iter().map(str::to_string).collect(),
        }
    }

    #[test]
    fn byte_sizes_are_formatted_for_humans() {
        assert_eq!(bytes_label(0), "0 B");
        assert_eq!(bytes_label(1023), "1023 B");
        assert_eq!(bytes_label(1024), "1 KiB");
        assert_eq!(bytes_label(512 * 1024), "512 KiB");
        assert_eq!(bytes_label(64 * 1024 * 1024), "64.0 MiB");
    }

    #[test]
    fn unknown_sizes_are_spelled_out() {
        assert_eq!(size_cell(None), "<span class=\"muted\">unbekannt</span>");
        assert_eq!(
            size_cell(Some(-1)),
            "<span class=\"muted\">unbekannt</span>"
        );
        assert_eq!(size_cell(Some(2048)), "2 KiB");
    }

    #[test]
    fn deploy_page_marks_the_release_that_is_active() {
        // The older release was activated last, so it is the active one.
        let rows = [
            deploy_row("0000000003-000000000", 300, Some(300)),
            deploy_row("0000000001-000000000", 100, Some(400)),
        ];
        let html = deploy(&page(), &static_site(), &rows, "tok", true, None);

        assert!(html.contains("<h2>Aktives Release</h2>"));
        // The card shows the rollback target, not the newest row.
        assert!(html.contains("<p><code>0000000001-000000000</code></p>"));
        assert!(html.contains("<span class=\"badge you\">aktiv</span>"));
        // The other release can be activated again — and deleted.
        assert!(html.contains("action=\"/sites/demo/deploy/activate\""));
        assert!(html.contains("name=\"release\" value=\"0000000003-000000000\""));
        assert!(html.contains("name=\"csrf\" value=\"tok\""));
        assert!(
            html.contains("href=\"/sites/demo/deploy/remove/0000000003-000000000\">Löschen</a>")
        );
        // The active release offers no delete link, only the badge.
        assert_eq!(html.matches("/deploy/remove/").count(), 1);
        // Only one row is active, so exactly one badge exists.
        assert_eq!(html.matches("badge you\">aktiv").count(), 1);
    }

    #[test]
    fn deploy_page_hides_the_rollback_without_write_access() {
        let rows = [deploy_row("0000000001-000000000", 100, Some(100))];
        let read_only = deploy(&page(), &static_site(), &rows, "tok", false, None);
        assert!(!read_only.contains("/deploy/activate"));
        assert!(!read_only.contains("Aktivieren"));
        assert!(read_only.contains("darf keine Deploys auslösen"));

        // A reverse proxy serves its own files, so there is nothing to switch.
        let proxy = deploy(&page(), &site(), &rows, "tok", true, None);
        assert!(!proxy.contains("/deploy/activate"));
        assert!(!proxy.contains("Aktivieren"));
        assert!(proxy.contains("nur für statische Sites"));
    }

    #[test]
    fn deploy_page_reports_an_empty_history() {
        let html = deploy(&page(), &static_site(), &[], "tok", true, None);
        assert!(html.contains("Noch kein Deploy über das Panel"));
        assert!(html.contains("Noch keine Releases in der Historie."));
        assert!(html.contains("enctype=\"multipart/form-data\""));
    }

    #[test]
    fn deploy_page_offers_the_git_source_and_hides_the_token_from_viewers() {
        let mut site = static_site();
        site.git_url = Some("https://example.com/repo.git?token=a&b".into());
        site.git_branch = Some("release/2024-01".into());
        site.hook_token = Some("hook-token".into());

        let mut row = deploy_row("0000000003-000000000", 300, Some(300));
        row.source = "git".into();
        row.commit_sha = Some("0123456789abcdef0123456789abcdef01234567".into());

        let html = deploy(
            &page(),
            &site,
            std::slice::from_ref(&row),
            "tok",
            true,
            None,
        );
        assert!(html.contains("<h2>Git-Quelle</h2>"));
        assert!(html.contains("action=\"/sites/demo/deploy/git\""));
        assert!(html.contains("value=\"release/2024-01\""));
        // The URL is escaped, the webhook path is complete, the commit short.
        assert!(html.contains("repo.git?token=a&amp;b"));
        assert!(html.contains("/hooks/git/demo/hook-token"));
        assert!(html.contains("<th>Commit</th>"));
        assert!(html.contains("<code>0123456</code>"));

        // Read-only accounts see neither the form nor the credential.
        let read_only = deploy(
            &page(),
            &site,
            std::slice::from_ref(&row),
            "tok",
            false,
            None,
        );
        assert!(!read_only.contains("Git-Quelle"));
        assert!(!read_only.contains("hook-token"));
    }

    #[test]
    fn deploy_page_without_a_git_source_has_no_webhook() {
        let html = deploy(&page(), &static_site(), &[], "tok", true, None);
        assert!(html.contains("Git-Quelle"));
        assert!(html.contains("Speichern und ziehen"));
        assert!(!html.contains("/hooks/git/"));
        assert!(!html.contains("Token erneuern"));
    }

    #[test]
    fn audit_labels_translate_the_git_actions() {
        assert_eq!(audit_label("site_git_pull"), "Git-Deploy");
        assert_eq!(audit_label("site_git_hook"), "Webhook-Deploy");
        assert_eq!(audit_label("site_git_hook_denied"), "Webhook abgelehnt");
        assert_eq!(audit_label("unbekannt"), "unbekannt");
    }

    #[test]
    fn the_delete_page_shows_the_release_and_a_confirm_form() {
        let row = deploy_row("0000000001-000000000", 100, Some(100));
        let html = release_delete(&page(), &static_site(), &row.release, Some(&row), "tok");

        assert!(html.contains("<h2>Release löschen</h2>"));
        assert!(html.contains("<code>0000000001-000000000</code>"));
        assert!(html.contains("angelegt"));
        assert!(html.contains("Rollback auf dieses Release nicht mehr möglich"));
        assert!(html.contains("action=\"/sites/demo/deploy/remove/0000000001-000000000\""));
        assert!(html.contains("name=\"csrf\" value=\"tok\""));
        assert!(html.contains("Endgültig löschen"));
        assert!(html.contains("href=\"/sites/demo/deploy\">Abbrechen</a>"));
    }

    #[test]
    fn the_delete_page_copes_with_releases_outside_the_history() {
        // Names the panel did not create are percent-encoded, not trusted.
        let html = release_delete(&page(), &static_site(), "a/b c", None, "tok");
        assert!(html.contains("/deploy/remove/a%2Fb%20c\""));
        assert!(html.contains("steht nicht in der Historie"));
    }

    #[test]
    fn url_components_stay_readable_for_release_names() {
        assert_eq!(
            url_component("0000000001-000000000"),
            "0000000001-000000000"
        );
        assert_eq!(url_component("a.b_c~d"), "a.b_c~d");
        assert_eq!(url_component("../etc"), "..%2Fetc");
        assert_eq!(url_component("a b"), "a%20b");
    }

    fn deploy_row(release: &str, created_at: i64, activated_at: Option<i64>) -> DeployRow {
        DeployRow {
            release: release.into(),
            source: "zip".into(),
            commit_sha: None,
            size_bytes: Some(2048),
            created_at,
            activated_at,
        }
    }

    fn static_site() -> Site {
        let mut site = site();
        site.kind = "static".into();
        site.upstream = None;
        site
    }

    #[test]
    fn escapes_html_metacharacters() {
        assert_eq!(
            esc("<script>\"x\"&'"),
            "&lt;script&gt;&quot;x&quot;&amp;&#39;"
        );
        assert_eq!(esc("demo"), "demo");
    }

    #[test]
    fn dashboard_shows_status_user_and_logout() {
        let html = dashboard(
            &report(vec!["demo"], vec!["openssl fehlt"]),
            &page(),
            "127.0.0.1:8444",
            7,
            &DashboardExtra::default(),
        );

        assert!(html.contains("<title>Kodimans Server Panel — Status</title>"));
        assert!(html.contains("<code>demo</code>"));
        assert!(html.contains("openssl fehlt"));
        assert!(html.contains("nginx/1.31.10"));
        assert!(html.contains("127.0.0.1:8444"));
        assert!(html.contains("Audit-Einträge: 7"));
        assert!(html.contains("<h2>ACME</h2>"));
        assert!(html.contains("nicht konfiguriert"));
        // nav: logged in user plus logout form carrying the CSRF token
        assert!(html.contains("<span>admin</span>"));
        assert!(html.contains("action=\"/logout\""));
        assert!(html.contains("value=\"csrf-token\""));
    }

    #[test]
    fn dashboard_shows_the_acme_directory() {
        let mut report = report(Vec::new(), Vec::new());
        report.acme = Some("https://acme-staging-v02.api.letsencrypt.org/directory".into());

        let html = dashboard(
            &report,
            &page(),
            "127.0.0.1:8444",
            0,
            &DashboardExtra::default(),
        );
        assert!(html.contains("<h2>ACME</h2>"));
        assert!(
            html.contains("<code>https://acme-staging-v02.api.letsencrypt.org/directory</code>")
        );
    }

    #[test]
    fn dashboard_escapes_untrusted_values() {
        let html = dashboard(
            &report(vec!["<script>alert(1)</script>"], Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &DashboardExtra::default(),
        );

        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn dashboard_reports_empty_states() {
        let html = dashboard(
            &report(Vec::new(), Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &DashboardExtra::default(),
        );
        assert!(html.contains("Noch keine Sites aktiv"));
        assert!(html.contains("Keine Warnungen."));
    }

    #[test]
    fn dashboard_shows_host_metrics_and_extra_warnings() {
        let stats = SystemStatsReport {
            load1_hundredths: Some(52),
            load5_hundredths: Some(58),
            load15_hundredths: Some(59),
            cores: Some(4),
            cpu_percent: Some(12),
            memory_total: Some(8 * 1024 * 1024 * 1024),
            memory_available: Some(6 * 1024 * 1024 * 1024),
            uptime_secs: Some(93_600),
            disk_path: "/var/lib/paneld".into(),
            disk_total: Some(500 * 1024 * 1024 * 1024),
            disk_available: Some(250 * 1024 * 1024 * 1024),
        };
        let extra = DashboardExtra {
            stats: Some(&stats),
            warnings: vec!["Zertifikat für `demo` läuft in 5 Tagen ab.".into()],
            ..DashboardExtra::default()
        };

        let html = dashboard(
            &report(Vec::new(), Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &extra,
        );

        assert!(html.contains("0.52 · 0.58 · 0.59"), "{html}");
        assert!(html.contains("4 Kerne"));
        assert!(html.contains("12 % seit dem letzten Aufruf"));
        assert!(html.contains("2.0 GiB von 8.0 GiB belegt"));
        assert!(html.contains("250.0 GiB frei von 500.0 GiB"));
        assert!(html.contains("<code>/var/lib/paneld</code>"));
        assert!(html.contains("1 Tag 2 Stunden"));
        assert!(html.contains("läuft in 5 Tagen ab"));
    }

    #[test]
    fn dashboard_without_proc_shows_placeholders_instead_of_zeroes() {
        let stats = SystemStatsReport {
            disk_path: "/var/lib/paneld".into(),
            ..SystemStatsReport::default()
        };
        let extra = DashboardExtra {
            stats: Some(&stats),
            warnings: Vec::new(),
            ..DashboardExtra::default()
        };

        let html = dashboard(
            &report(Vec::new(), Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &extra,
        );
        assert!(html.contains("<h2>Load</h2><p>—</p>"), "{html}");
        assert!(html.contains("noch kein Messintervall"));
        assert!(html.contains("Kerne unbekannt"));
        assert!(!html.contains("\"100\">0 %"));
    }

    #[test]
    fn human_uptime_reads_naturally() {
        assert_eq!(human_uptime(30), "weniger als 1 Minute");
        assert_eq!(human_uptime(90), "1 Minute");
        assert_eq!(human_uptime(3 * 3_600), "3 Stunden");
        assert_eq!(human_uptime(86_400), "1 Tag");
        assert_eq!(human_uptime(93_600), "1 Tag 2 Stunden");
        assert_eq!(human_uptime(3 * 86_400), "3 Tage");
    }

    #[test]
    fn login_form_carries_csrf_and_shows_errors() {
        let anonymous = Page {
            title: "Anmelden",
            profile: "local-nginx",
            user: None,
            role: None,
            csrf: None,
            nav: Nav::None,
        };

        let html = view_login(&anonymous, "tok", "admin", Some("Passwort falsch"));
        assert!(html.contains("action=\"/login\""));
        assert!(html.contains("name=\"csrf\" value=\"tok\""));
        assert!(html.contains("value=\"admin\""));
        assert!(html.contains("Passwort falsch"));
        assert!(!html.contains("action=\"/logout\""));
    }

    #[test]
    fn setup_form_explains_the_policy() {
        let anonymous = Page {
            title: "Einrichtung",
            profile: "local-nginx",
            user: None,
            role: None,
            csrf: None,
            nav: Nav::None,
        };

        let html = view_setup(&anonymous, "tok", "", None);
        assert!(html.contains("action=\"/setup\""));
        assert!(html.contains("name=\"password_confirm\""));
        assert!(html.contains("Argon2id"));
    }

    #[test]
    fn notice_escapes_its_content() {
        let html = notice(
            "Hinweis",
            "Abgemeldet",
            "Sitzung <beendet>",
            "/login",
            "Zur Anmeldung",
        );
        assert!(html.contains("&lt;beendet&gt;"));
        assert!(html.contains("href=\"/login\""));
    }

    #[test]
    fn daemon_down_page_keeps_the_session() {
        let html = daemon_down(&page(), "/tmp/rp/run/paneld.sock", "connection refused");
        assert!(html.contains("connection refused"));
        assert!(html.contains("paneld.sock"));
        // still logged in, so the logout form must be present
        assert!(html.contains("action=\"/logout\""));
    }

    // The public names `login`/`setup` shadow nothing, but the tests read
    // better with an explicit prefix.
    fn view_login(page: &Page<'_>, csrf: &str, username: &str, error: Option<&str>) -> String {
        login(page, csrf, username, error)
    }

    fn view_setup(page: &Page<'_>, csrf: &str, username: &str, error: Option<&str>) -> String {
        setup(page, csrf, username, error)
    }

    fn site() -> Site {
        Site {
            id: 1,
            slug: "demo".into(),
            name: "Demo".into(),
            kind: "reverse_proxy".into(),
            upstream: Some("127.0.0.1:3000".into()),
            preset: "none".into(),
            tls: "self_signed".into(),
            php: None,
            status: "active".into(),
            docroot: "/tmp/rp/www/demo/current".into(),
            last_error: None,
            domains: vec!["example.com".into(), "www.example.com".into()],
            git_url: None,
            git_branch: None,
            hook_token: None,
            hook_secret: None,
            git_token: None,
            git_token_user: None,
        }
    }

    #[test]
    fn site_list_shows_sites_and_escapes_names() {
        let mut bad = site();
        bad.name = "<script>alert(1)</script>".into();

        let html = sites(
            &page(),
            &[site(), bad],
            Some(&["demo".to_string()]),
            true,
            Some(&Flash {
                ok: true,
                text: "Site angelegt.",
            }),
        );

        assert!(html.contains("<code>example.com</code>"));
        assert!(html.contains("Reverse-Proxy"));
        assert!(html.contains("Selbstsigniert"));
        assert!(html.contains("geladen"));
        assert!(html.contains("flash ok"));
        assert!(html.contains("Site angelegt."));
        assert!(html.contains("href=\"/sites/demo/delete\""));
        assert!(html.contains("href=\"/sites/demo\">Bearbeiten"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn site_list_handles_an_empty_state_and_a_dead_daemon() {
        let empty = sites(&page(), &[], None, false, None);
        assert!(empty.contains("Noch keine Sites angelegt"));
        assert!(!empty.contains("/sites/demo/delete"));

        let unknown = sites(&page(), &[site()], None, false, None);
        assert!(unknown.contains("unbekannt"));
        // read-only accounts get neither edit nor delete links
        assert!(!unknown.contains("/sites/demo/delete"));
        assert!(!unknown.contains("href=\"/sites/demo\">Bearbeiten"));
    }

    #[test]
    fn site_form_carries_csrf_and_offers_acme() {
        let html = site_form(&page(), "tok", None, &SiteDraft::default(), None, None);
        assert!(html.contains("action=\"/sites\""));
        assert!(html.contains("name=\"csrf\" value=\"tok\""));
        assert!(html.contains("name=\"primary_domain\""));
        assert!(html.contains("<option value=\"acme\">"));
        assert!(html.contains("acme_email"));
        assert!(html.contains("<option value=\"static\" selected>"));
        assert!(html.contains(">Site anlegen<"));
        assert!(!html.contains("Site bearbeiten"));
    }

    #[test]
    fn edit_form_posts_to_the_existing_slug() {
        let draft = SiteDraft {
            name: "Demo".into(),
            primary_domain: "example.com".into(),
            kind: "static".into(),
            tls: "plain".into(),
            ..SiteDraft::default()
        };

        let html = site_form(
            &page(),
            "tok",
            Some("demo"),
            &draft,
            Some("Domain fehlt"),
            None,
        );
        assert!(html.contains("action=\"/sites/demo\""));
        assert!(html.contains("Site bearbeiten"));
        assert!(html.contains("Der Slug <code>demo</code>"));
        assert!(html.contains(">Speichern<"));
        assert!(html.contains("Domain fehlt"));
        assert!(!html.contains("action=\"/sites\""));
    }

    #[test]
    fn site_form_keeps_and_escapes_the_draft() {
        let draft = SiteDraft {
            name: "<b>Shop</b>".into(),
            primary_domain: "example.com".into(),
            aliases: "www.example.com".into(),
            kind: "reverse_proxy".into(),
            upstream: "127.0.0.1:3000".into(),
            preset: "spa".into(),
            tls: "self_signed".into(),
            php: "8.3".into(),
        };

        let html = site_form(&page(), "tok", None, &draft, Some("Upstream fehlt"), None);
        assert!(html.contains("value=\"&lt;b&gt;Shop&lt;/b&gt;\""));
        assert!(html.contains("<option value=\"reverse_proxy\" selected>"));
        assert!(html.contains("<option value=\"spa\" selected>"));
        assert!(html.contains("<option value=\"self_signed\" selected>"));
        assert!(html.contains("<option value=\"8.3\" selected>PHP 8.3</option>"));
        assert!(html.contains("Upstream fehlt"));
    }

    #[test]
    fn site_form_lists_php_options_and_keeps_an_unknown_version() {
        let mut draft = SiteDraft {
            name: "Shop".into(),
            primary_domain: "example.com".into(),
            ..SiteDraft::default()
        };
        draft.php = "7.4".into();

        let html = site_form(&page(), "tok", None, &draft, None, None);
        assert!(html.contains("<option value=\"none\" selected>"), "{html}");
        assert!(html.contains("<option value=\"8.3\""));
        // An older version that is already stored stays selectable instead of
        // being silently reset to "none".
        assert!(html.contains("<option value=\"7.4\" selected>PHP 7.4</option>"));
    }

    #[test]
    fn delete_page_asks_for_confirmation_over_post() {
        let html = site_delete(&page(), &site(), "tok");
        assert!(html.contains("action=\"/sites/demo/delete\""));
        assert!(html.contains("method=\"post\""));
        assert!(html.contains("name=\"csrf\" value=\"tok\""));
        assert!(html.contains("example.com"));
        assert!(html.contains("bleiben"));
    }

    fn log_report(lines: &[&str]) -> SiteLogsReport {
        SiteLogsReport {
            slug: "demo".into(),
            which: LogKind::Access,
            path: "/var/log/nginx/demo.access.log".into(),
            lines: lines.iter().map(|line| line.to_string()).collect(),
            bytes: if lines.is_empty() { 0 } else { 2048 },
            truncated: false,
            missing: false,
        }
    }

    #[test]
    fn the_log_page_names_the_file_and_escapes_every_line() {
        let report = log_report(&["10.0.0.1 \"GET /\"", "<img onerror=alert(1)>"]);

        let html = site_logs(&page(), &site(), &report, 100);

        assert!(html.contains("<pre class=\"logs\">"));
        assert!(html.contains("/var/log/nginx/demo.access.log"));
        assert!(html.contains("· 2 KiB"), "{html}");
        assert!(html.contains("&lt;img onerror=alert(1)&gt;"));
        assert!(!html.contains("<img onerror"));
        // The switch keeps the chosen line count and offers both logs.
        assert!(html.contains("/sites/demo/logs?which=error&amp;lines=100"));
        assert!(html.contains("<strong>Access-Log</strong>"));
    }

    #[test]
    fn the_log_page_explains_missing_empty_and_truncated_logs() {
        let mut report = log_report(&[]);
        report.missing = true;
        let html = site_logs(&page(), &site(), &report, 100);
        assert!(html.contains("noch nicht geschrieben"), "{html}");

        let html = site_logs(&page(), &site(), &log_report(&[]), 100);
        assert!(html.contains("vorhanden, aber leer"), "{html}");

        let mut report = log_report(&["eine Zeile"]);
        report.truncated = true;
        let html = site_logs(&page(), &site(), &report, 100);
        assert!(html.contains("nur die letzten 1 Zeilen"), "{html}");
        assert!(html.contains("(gekürzt)"), "{html}");
    }

    #[test]
    fn the_log_page_offers_the_other_log_and_marks_the_current_one() {
        let mut report = log_report(&["x"]);
        report.which = LogKind::Error;

        let html = site_logs(&page(), &site(), &report, 200);

        assert!(html.contains("<strong>Fehler-Log</strong>"));
        assert!(html.contains("/sites/demo/logs?which=access&amp;lines=200"));
        // 200 is the current count, so it must not be a link back to itself.
        assert!(html.contains("<strong>200</strong>"));
        assert!(!html.contains("which=error&amp;lines=200\">200<"));
    }

    #[test]
    fn the_failed_log_page_names_the_log_and_offers_a_retry() {
        let html = site_logs_failed(&page(), &site(), LogKind::Error, 200, "kein Zugriff");

        assert!(html.contains("konnte das Fehler-Log nicht lesen"));
        assert!(html.contains("kein Zugriff"));
        assert!(html.contains("/sites/demo/logs?which=error&amp;lines=200"));
        assert!(html.contains("<a class=\"plain\" href=\"/sites\">Zurück zur Liste</a>"));
    }

    #[test]
    fn timestamps_are_rendered_as_utc() {
        assert_eq!(utc_stamp(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_stamp(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(utc_stamp(1_767_225_599), "2025-12-31 23:59 UTC");
        assert!(stamp_or_dash(None).contains("—"));
    }

    fn session(id: &str) -> SessionRow {
        SessionRow {
            id: id.into(),
            created_at: 1_700_000_000,
            expires_at: 1_700_043_200,
            ip: Some("127.0.0.1".into()),
            user_agent: Some("Mozilla/5.0 Test".into()),
        }
    }

    fn account_user() -> User {
        User {
            id: 7,
            username: "admin".into(),
            role: "admin".into(),
            password_hash: "$argon2id$hash".into(),
            totp_secret: None,
            totp_confirmed_at: None,
            totp_last_step: None,
        }
    }

    #[test]
    fn account_page_lists_sessions_and_marks_the_current_one() {
        let html = account(
            &page(),
            "tok",
            &AccountView {
                user: &account_user(),
                sessions: &[
                    session("a".repeat(64).as_str()),
                    session("b".repeat(64).as_str()),
                ],
                current_id: &"a".repeat(64),
                flash: Some(&Flash {
                    ok: true,
                    text: "Passwort geändert.",
                }),
                error: None,
                two_factor: &AccountTwoFactor::default(),
            },
        );

        assert!(html.contains("action=\"/account/password\""));
        assert!(html.contains("name=\"current_password\""));
        assert!(html.contains("action=\"/account/sessions/revoke\""));
        assert!(html.contains(&"a".repeat(10)));
        assert!(html.contains("diese Sitzung"));
        assert!(html.contains("jetzt"));
        assert!(html.contains("name=\"scope\""));
        assert!(html.contains("value=\"others\""));
        assert!(html.contains("Passwort geändert."));
        assert!(html.contains("Administrator"));
        // only the short id is displayed; the full id is just posted back
        assert!(html.contains("<code>bbbbbbbbbb</code>"));
        assert_eq!(html.matches(&"b".repeat(64)).count(), 1);
    }

    #[test]
    fn account_page_shows_errors_and_hides_revoke_all_without_other_sessions() {
        let html = account(
            &page(),
            "tok",
            &AccountView {
                user: &account_user(),
                sessions: &[session(&"a".repeat(64))],
                current_id: &"a".repeat(64),
                flash: None,
                error: Some("Das aktuelle Passwort ist falsch."),
                two_factor: &AccountTwoFactor::default(),
            },
        );

        assert!(html.contains("Das aktuelle Passwort ist falsch."));
        assert!(!html.contains("Alle anderen Sitzungen abmelden"));
        assert!(!html.contains("name=\"scope\""));
    }

    fn user_row(id: i64, name: &str, role: &str) -> UserRow {
        UserRow {
            id,
            username: name.into(),
            role: role.into(),
            created_at: 1_700_000_000,
            last_login_at: None,
        }
    }

    #[test]
    fn user_list_marks_myself_and_offers_role_changes() {
        let html = users(
            &page(),
            "tok",
            &[
                user_row(1, "admin", "admin"),
                user_row(2, "<b>ops</b>", "operator"),
            ],
            "admin",
            &UserDraft {
                username: "neu",
                role: "operator",
            },
            None,
            None,
        );

        assert!(html.contains("action=\"/users\""));
        assert!(html.contains("action=\"/users/2/role\""));
        assert!(html.contains("<option value=\"operator\" selected>"));
        assert!(!html.contains("action=\"/users/1/role\""));
        assert!(html.contains("Die eigene Rolle ändert ein anderer Administrator."));
        assert!(html.contains("href=\"/users/2/delete\""));
        assert!(!html.contains("href=\"/users/1/delete\""));
        assert!(html.contains("value=\"neu\""));
        assert!(!html.contains("<b>ops</b>"));
        assert!(html.contains("&lt;b&gt;ops&lt;/b&gt;"));
    }

    #[test]
    fn account_nav_appears_only_for_admins() {
        assert!(page().nav().contains("href=\"/users\""));
        // Admins and operators may read the audit log, viewers may not.
        assert!(page().nav().contains("href=\"/audit\""));

        let operator = Page {
            title: "Status",
            profile: "local-nginx",
            user: Some("ops"),
            role: Some("operator"),
            csrf: Some("tok"),
            nav: Nav::Status,
        };
        assert!(!operator.nav().contains("href=\"/users\""));
        assert!(operator.nav().contains("href=\"/audit\""));
        assert!(operator.nav().contains("href=\"/account\""));

        let viewer = Page {
            title: "Status",
            profile: "local-nginx",
            user: Some("leser"),
            role: Some("viewer"),
            csrf: Some("tok"),
            nav: Nav::Status,
        };
        assert!(!viewer.nav().contains("href=\"/audit\""));
    }

    #[test]
    fn exactly_one_menu_entry_is_current() {
        for (entry, href, label) in Nav::ENTRIES {
            let page = Page {
                nav: entry,
                ..page()
            };
            let bar = page.nav();
            assert_eq!(
                bar.matches("class=\"active\"").count(),
                1,
                "{label} must be the only current entry: {bar}"
            );
            assert!(
                bar.contains(&format!(
                    r#"<a class="active" aria-current="page" href="{href}">{label}</a>"#
                )),
                "{label} is not marked current: {bar}"
            );
        }
    }

    #[test]
    fn pages_without_an_entry_and_hidden_entries_stay_uncoloured() {
        // The daemon error page replaces whatever the user asked for.
        let error = Page {
            title: "Daemon nicht erreichbar",
            nav: Nav::None,
            ..page()
        };
        assert!(!error.nav().contains("class=\"active\""));

        // A viewer never sees the audit link, so it cannot be current either.
        let viewer = Page {
            user: Some("leser"),
            role: Some("viewer"),
            nav: Nav::Audit,
            ..page()
        };
        assert!(!viewer.nav().contains("href=\"/audit\""));
        assert!(!viewer.nav().contains("class=\"active\""));

        let anonymous = Page {
            title: "Anmelden",
            profile: "local-nginx",
            user: None,
            role: None,
            csrf: None,
            nav: Nav::None,
        };
        assert!(anonymous.nav().is_empty());
    }

    #[test]
    fn user_delete_page_asks_for_confirmation_over_post() {
        let html = user_delete(&page(), "tok", &user_row(3, "ops", "viewer"));
        assert!(html.contains("action=\"/users/3/delete\""));
        assert!(html.contains("method=\"post\""));
        assert!(html.contains("Nur Lesen"));
        assert!(html.contains("letzte Administrator"));
    }

    fn audit_row(id: i64, action: &str, target: Option<&str>, detail: Option<&str>) -> AuditRow {
        AuditRow {
            id,
            at: 1_700_000_000,
            actor: "ops".into(),
            action: action.into(),
            target: target.map(str::to_string),
            detail: detail.map(str::to_string),
            ip: Some("10.0.0.2".into()),
        }
    }

    /// The chrome of the audit page; only the title differs from `page()`.
    fn audit_page() -> Page<'static> {
        Page {
            title: "Audit-Log",
            ..page()
        }
    }

    #[test]
    fn audit_page_renders_labels_rows_and_filter() {
        let rows = [
            audit_row(2, "site_deploy", Some("demo"), Some("<b>4 KiB</b>")),
            audit_row(1, "custom_action", None, None),
        ];
        let actions = vec!["custom_action".to_string(), "site_deploy".to_string()];
        let actors = vec!["admin".to_string(), "ops".to_string()];
        let html = audit(
            &audit_page(),
            &AuditView {
                rows: &rows,
                actions: &actions,
                actors: &actors,
                filter: AuditFilterState {
                    actor: Some("ops"),
                    action: Some("site_deploy"),
                    query: Some("de m"),
                },
                total: 2,
                page: 1,
                pages: 1,
                keep_days: None,
            },
        );

        assert!(html.contains("<title>Kodimans Server Panel — Audit-Log</title>"));
        assert!(html.contains("2 Einträge · Seite 1 von 1 · neueste zuerst"));
        // German label plus the raw code, which is what the database contains.
        assert!(html.contains("Deploy<div class=\"hint\"><code>site_deploy</code></div>"));
        // Unknown actions keep their code, stored details and input are escaped.
        assert!(html.contains("<code>custom_action</code>"));
        assert!(html.contains("&lt;b&gt;4 KiB&lt;/b&gt;"));
        assert!(!html.contains("<b>4 KiB</b>"));
        assert!(html.contains("value=\"de m\""));
        assert!(html.contains("<option value=\"ops\" selected>"));
        assert!(html.contains("<option value=\"site_deploy\" selected>"));
        assert!(html.contains("<option value=\"\">Alle Aktionen</option>"));
        assert!(html.contains("action=\"/audit\""));
        assert!(!html.contains("Ältere"));
        assert!(!html.contains("Neuere"));
    }

    #[test]
    fn audit_pager_keeps_the_filter_and_encodes_values() {
        let rows = [audit_row(3, "login", None, Some("ok"))];
        let actions = vec!["login".to_string()];
        let actors = vec!["ops".to_string()];
        let html = audit(
            &audit_page(),
            &AuditView {
                rows: &rows,
                actions: &actions,
                actors: &actors,
                filter: AuditFilterState {
                    actor: Some("ops"),
                    action: None,
                    query: Some("a&b"),
                },
                total: 120,
                page: 2,
                pages: 3,
                keep_days: None,
            },
        );

        assert!(html.contains("120 Einträge · Seite 2 von 3"));
        // Page 1 is the default, so the "newer" link omits `page`; values are
        // percent-encoded and the whole href is HTML-escaped.
        assert!(html.contains("href=\"/audit?actor=ops&amp;q=a%26b\">← Neuere</a>"));
        assert!(html.contains("href=\"/audit?actor=ops&amp;q=a%26b&amp;page=3\">Ältere →</a>"));
    }

    #[test]
    fn audit_page_without_matches_says_so() {
        let actions: Vec<String> = Vec::new();
        let actors: Vec<String> = Vec::new();
        let html = audit(
            &audit_page(),
            &AuditView {
                rows: &[],
                actions: &actions,
                actors: &actors,
                filter: AuditFilterState::default(),
                total: 0,
                page: 1,
                pages: 1,
                keep_days: None,
            },
        );

        assert!(html.contains("Keine Einträge für diesen Filter."));
        assert!(html.contains("0 Einträge · Seite 1 von 1"));
        assert!(html.contains("<option value=\"\">Alle Benutzer</option>"));
        assert!(!html.contains("Ältere"));
    }

    #[test]
    fn backup_sizes_stay_readable() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(40_960), "40.0 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }

    #[test]
    fn backup_age_counts_minutes_hours_and_days() {
        let now = 1_800_000_000;
        assert_eq!(backup_age(now, now), "gerade eben");
        // A clock that jumped backwards must not read as a negative age.
        assert_eq!(backup_age(now + 600, now), "gerade eben");
        assert_eq!(backup_age(now - 59, now), "vor weniger als 1 Minute");
        assert_eq!(backup_age(now - 60, now), "vor 1 Minute");
        assert_eq!(backup_age(now - 600, now), "vor 10 Minuten");
        assert_eq!(backup_age(now - 3_600, now), "vor 1 Stunde");
        assert_eq!(backup_age(now - 7_200, now), "vor 2 Stunden");
        assert_eq!(backup_age(now - 86_400, now), "vor 1 Tag");
        assert_eq!(backup_age(now - 3 * 86_400, now), "vor 3 Tagen");
    }

    #[test]
    fn the_export_link_carries_the_active_filter() {
        // No filter: the plain endpoint.
        assert_eq!(
            audit_export_href(&AuditFilterState::default()),
            "/audit.csv"
        );
        // Values are percent-encoded exactly like the pager does it.
        assert_eq!(
            audit_export_href(&AuditFilterState {
                actor: Some("ops"),
                action: Some("site_apply"),
                query: Some("100% sicher"),
            }),
            "/audit.csv?actor=ops&action=site_apply&q=100%25%20sicher"
        );
    }

    #[test]
    fn the_export_hint_only_appears_above_the_limit() {
        let page = page();
        let rows = [AuditRow {
            id: 1,
            at: 1_800_000_000,
            actor: "admin".into(),
            action: "login".into(),
            target: None,
            detail: None,
            ip: None,
        }];
        let render = |total: i64| {
            audit(
                &page,
                &AuditView {
                    rows: &rows,
                    actions: &[],
                    actors: &[],
                    filter: AuditFilterState::default(),
                    total,
                    page: 1,
                    pages: 1,
                    keep_days: None,
                },
            )
        };

        let small = render(1);
        assert!(small.contains("href=\"/audit.csv\""), "{small}");
        assert!(!small.contains("neuesten"), "{small}");
        // No `audit_keep_days` in the config: the page says so.
        assert!(small.contains("Aufbewahrung: unbegrenzt"), "{small}");

        let large = render(AUDIT_EXPORT_MAX + 1);
        assert!(large.contains("die neuesten 50 000 Einträge"), "{large}");
    }

    #[test]
    fn thousands_are_grouped_for_german_hints() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1 000");
        assert_eq!(grouped(50_000), "50 000");
        assert_eq!(grouped(1_234_567), "1 234 567");
    }

    #[test]
    fn a_configured_retention_announces_itself_on_the_page() {
        let rows = [
            audit_row(2, "audit_prune", None, Some("3 Einträge älter als 90 Tage")),
            audit_row(1, "login", None, Some("ok")),
        ];
        let html = audit(
            &audit_page(),
            &AuditView {
                rows: &rows,
                actions: &[],
                actors: &[],
                filter: AuditFilterState::default(),
                total: 2,
                page: 1,
                pages: 1,
                keep_days: Some(90),
            },
        );

        assert!(html.contains("Aufbewahrung: 90 Tage"), "{html}");
        assert!(html.contains("<code>audit_prune</code>"), "{html}");
        // The prune row gets a German label and keeps the raw code visible.
        assert!(html.contains("Audit-Log gekürzt"), "{html}");
        assert!(html.contains("3 Einträge älter als 90 Tage"), "{html}");
    }

    #[test]
    fn the_footer_names_the_creator_and_the_support_links() {
        let html = dashboard(
            &report(vec![], vec![]),
            &page(),
            "127.0.0.1:8444",
            0,
            &DashboardExtra::default(),
        );

        assert!(
            html.contains("Ersteller: <strong>Kodiman_Himself</strong>"),
            "{html}"
        );
        assert!(
            html.contains(
                r#"<a href="https://ko-fi.com/kodimanhimself" rel="noopener">ko-fi.com/kodimanhimself</a>"#
            ),
            "{html}"
        );
        assert!(
            html.contains(r#"<a href="https://t.me/Kodiman" rel="noopener">@Kodiman</a>"#),
            "{html}"
        );
    }

    /// The confirmation page names file, part, size and age and posts the name
    /// plus the token — never a path.
    #[test]
    fn the_backup_delete_page_asks_before_it_unlinks() {
        let entry = BackupEntry {
            file: "www-2026-11-29.tgz".into(),
            kind: BackupKind::Www,
            date: Some("2026-11-29".into()),
            bytes: 1536,
            modified: 1_796_000_000,
        };
        let html = backup_delete(&page(), &entry, 1_796_000_600, "csrf-token");

        assert!(html.contains("<code>www-2026-11-29.tgz</code>"), "{html}");
        assert!(html.contains("1.5 KiB"), "{html}");
        assert!(html.contains("vor 10 Minuten"), "{html}");
        assert!(
            html.contains(r#"<form class="stacked" method="post" action="/backups/delete">"#),
            "{html}"
        );
        assert!(
            html.contains(r#"name="file" value="www-2026-11-29.tgz""#),
            "{html}"
        );
        assert!(html.contains(r#"name="csrf" value="csrf-token""#), "{html}");
        assert!(html.contains("Endgültig löschen"), "{html}");
    }

    #[test]
    fn dashboard_shows_channels_open_topics_and_the_test_button() {
        let notify = NotifyReport {
            enabled: true,
            mail: Some("admin@example.com".into()),
            webhook: Some("https://hooks.example.com/…".into()),
            min_level: "warning".into(),
            open: vec![panel_ipc::NotifyTopicReport {
                level: "critical".into(),
                topic: "disk".into(),
                text: "Nur 2 GiB frei.".into(),
            }],
            error: Some("webhook: curl: (7) refused".into()),
        };
        let extra = DashboardExtra {
            notify: Some(&notify),
            ..DashboardExtra::default()
        };

        let html = dashboard(
            &report(Vec::new(), Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &extra,
        );

        assert!(html.contains("<h2>Benachrichtigungen</h2>"), "{html}");
        assert!(
            html.contains("Mail an <code>admin@example.com</code>"),
            "{html}"
        );
        assert!(
            html.contains("Webhook <code>https://hooks.example.com/…</code>"),
            "{html}"
        );
        assert!(html.contains("ab Stufe <code>warning</code>"), "{html}");
        assert!(
            html.contains("<strong>Störung</strong> <code>disk</code> — Nur 2 GiB frei."),
            "{html}"
        );
        assert!(html.contains("Letzte Zustellung fehlgeschlagen"), "{html}");
        assert!(html.contains("action=\"/notify/test\""), "{html}");
    }

    /// "Off" is a legitimate state: the card explains the keys instead of the
    /// page looking broken, and a viewer gets no test button.
    #[test]
    fn dashboard_explains_disabled_notifications_without_a_button() {
        let notify = NotifyReport {
            enabled: false,
            mail: None,
            webhook: None,
            min_level: "warning".into(),
            open: Vec::new(),
            error: None,
        };
        let extra = DashboardExtra {
            notify: Some(&notify),
            ..DashboardExtra::default()
        };
        let viewer = Page {
            title: "Status",
            profile: "local-nginx",
            user: Some("viewer"),
            role: Some("viewer"),
            csrf: Some("csrf-token"),
            nav: Nav::Status,
        };

        let html = dashboard(
            &report(Vec::new(), Vec::new()),
            &viewer,
            "127.0.0.1:8444",
            0,
            &extra,
        );

        assert!(html.contains("notify_mail"), "{html}");
        assert!(html.contains("notify_webhook"), "{html}");
        assert!(!html.contains("/notify/test"), "{html}");
        // Nothing configured at all: the card is left out entirely.
        let empty = DashboardExtra::default();
        let html = dashboard(
            &report(Vec::new(), Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &empty,
        );
        assert!(!html.contains("<h2>Benachrichtigungen</h2>"), "{html}");
    }

    #[test]
    fn dashboard_renders_a_redirect_flash() {
        let extra = DashboardExtra {
            flash: Some(Flash {
                ok: true,
                text: "Testnachricht an alle konfigurierten Kanäle übergeben.",
            }),
            ..DashboardExtra::default()
        };

        let html = dashboard(
            &report(Vec::new(), Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &extra,
        );
        assert!(
            html.contains("Testnachricht an alle konfigurierten Kanäle übergeben."),
            "{html}"
        );
        assert!(html.contains("flash ok"), "{html}");
    }

    #[test]
    fn the_edit_form_offers_the_ownership_repair() {
        let html = site_form(
            &page(),
            "tok",
            Some("demo"),
            &SiteDraft::default(),
            None,
            None,
        );
        assert!(
            html.contains("action=\"/sites/demo/fix-ownership\""),
            "{html}"
        );
        assert!(html.contains("Berechtigungen reparieren"), "{html}");
        assert!(html.contains("Besitzrechte"), "{html}");

        // A new site has no release yet, so there is nothing to repair.
        let html = site_form(&page(), "tok", None, &SiteDraft::default(), None, None);
        assert!(!html.contains("fix-ownership"), "{html}");
    }

    #[test]
    fn the_edit_form_renders_a_chown_flash() {
        let flash = Flash {
            ok: true,
            text: "Besitz des aktiven Releases an den Site-Benutzer übergeben.",
        };
        let html = site_form(
            &page(),
            "tok",
            Some("demo"),
            &SiteDraft::default(),
            None,
            Some(&flash),
        );
        assert!(
            html.contains("Besitz des aktiven Releases an den Site-Benutzer übergeben."),
            "{html}"
        );
    }
}
