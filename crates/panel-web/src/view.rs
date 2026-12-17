//! Server-side HTML rendering. German UI, no template engine, no JavaScript.
//!
//! Every value that comes from the filesystem, the daemon or user input goes
//! through [`esc`] — the panel must never emit unescaped foreign strings.

pub mod apps;

use panel_ipc::{
    BackupEntry, BackupKind, BackupListReport, BackupProbeReport, BackupProbeStatus, CertState,
    CertificateListReport, CertificateReport, CronListReport, CronRunReport, CtReport, CtState,
    DatabaseQueryReport, DatabaseStatusReport, DiagnoseReport, DiskReport, DockerContainerReport,
    DockerDiskReport, DockerJobReport, DockerReport, DockerStackReport, DockerTemplateReport,
    DomainCheckReport, FileEntryReport, FileListingReport, FilePreviewReport, FileTrashReport,
    FirewallReport, HostLogReport, HostLogSource, IntegrityReport, JailReport, JailStatusReport,
    LogKind, MetricsReport, NetProbeReport, NetReport, NotifyReport, PhpExtensionsReport,
    PhpReport, PhpSettingsReport, PostgresActivityReport, PostgresReport, PostgresTablesReport,
    ProcessEntry, ProcessReport, ProjectReport, ProtectReport, RemoteBackupFileReport,
    RemoteBackupReport, ScannedSite, SecurityCheck, SecurityLevel, SecurityReport, ServiceAction,
    ServiceListReport, ServiceUnitReport, SftpAccountReport, SftpReport, SiteLogsReport,
    SiteStatsHistoryReport, SiteStatsReport, SshReport, SystemCronReport, SystemStatsReport,
    UpdatePackageReport, UpdateReport, UptimeReport, UptimeState, WordPressReport,
    MAX_UPLOAD_BYTES, SITE_HISTORY_WINDOWS, SITE_STATS_WINDOWS,
};
use panel_system::local_stamp;

use crate::db::{
    ApiToken, AuditRow, DeployRow, PgDatabase, SessionRow, Site, SiteDatabase, SiteHistoryEntry,
    User, UserRow, AUDIT_EXPORT_MAX,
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
    Monitoring,
    Sites,
    /// Upload page across sites: pick a site, then pick files.
    Files,
    Certificates,
    Php,
    Security,
    Firewall,
    Fail2ban,
    Backups,
    Databases,
    Services,
    System,
    Net,
    Update,
    Docker,
    Cron,
    Logs,
    Audit,
    Users,
    Settings,
    Notifications,
    Account,
    /// Login, setup and error pages: no entry is current.
    None,
}

impl Nav {
    /// Visible entries in display order: variant, href, label.
    ///
    /// The order also decides the groups of the sidebar, so the entries of one
    /// group have to stay adjacent.
    const ENTRIES: [(Nav, &'static str, &'static str); 23] = [
        (Nav::Status, "/", "Status"),
        (Nav::Monitoring, "/monitoring", "Monitoring"),
        (Nav::Sites, "/sites", "Sites"),
        (Nav::Files, "/files", "Dateien"),
        (Nav::Certificates, "/certificates", "Zertifikate"),
        (Nav::Php, "/php", "PHP"),
        (Nav::Databases, "/databases", "Datenbanken"),
        (Nav::Backups, "/backups", "Backups"),
        (Nav::Security, "/security", "Sicherheit"),
        (Nav::Firewall, "/firewall", "Firewall"),
        (Nav::Fail2ban, "/fail2ban", "Fail2ban"),
        (Nav::Audit, "/audit", "Audit"),
        (Nav::Services, "/services", "Dienste"),
        (Nav::System, "/system", "System"),
        (Nav::Net, "/net", "Netz"),
        (Nav::Update, "/update", "Updates"),
        (Nav::Docker, "/docker", "Container"),
        (Nav::Cron, "/cron", "Cron"),
        (Nav::Logs, "/logs", "Logs"),
        (Nav::Notifications, "/notifications", "Meldungen"),
        (Nav::Settings, "/settings", "Einstellungen"),
        (Nav::Users, "/users", "Benutzer"),
        (Nav::Account, "/account", "Konto"),
    ];

    /// Caption of the sidebar group the entry belongs to. Because entries of a
    /// group are adjacent, the menu can be rendered in one pass.
    fn group(self) -> &'static str {
        match self {
            Nav::Status | Nav::Monitoring => "Übersicht",
            Nav::Sites | Nav::Files | Nav::Certificates | Nav::Php => "Websites",
            Nav::Databases | Nav::Backups => "Daten",
            Nav::Security | Nav::Firewall | Nav::Fail2ban | Nav::Audit => "Sicherheit",
            Nav::Services
            | Nav::System
            | Nav::Net
            | Nav::Update
            | Nav::Docker
            | Nav::Cron
            | Nav::Logs
            | Nav::Notifications
            | Nav::Settings
            | Nav::Users
            | Nav::Account => "System",
            Nav::None => "",
        }
    }

    /// Whether `role` may see the entry: the database page shows generated
    /// passwords and the audit log is a security record, so both are for
    /// writers; account management is for admins.
    fn visible_to(self, role: Option<&str>) -> bool {
        match self {
            Nav::Databases | Nav::Audit => matches!(role, Some("admin" | "operator")),
            // The upload page is the file browser by another name: a release can
            // hold `.env` and keys, so a viewer gets neither.
            Nav::Files => matches!(role, Some("admin" | "operator")),
            Nav::Users | Nav::Cron | Nav::Settings | Nav::Notifications => role == Some("admin"),
            Nav::None => false,
            _ => true,
        }
    }
}

/// Line icon per menu entry. Inline SVG keeps the panel free of static assets
/// and of an icon font; `currentColor` lets the active entry tint its icon.
const ICONS: [(Nav, &str); 23] = [
    (
        Nav::Status,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.5"/></svg>"#,
    ),
    (
        Nav::Monitoring,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 17l4.5-5 3.5 3 4-6 6 8"/><path d="M3 21h18"/></svg>"#,
    ),
    (
        Nav::Sites,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.6 2.7 2.6 15.3 0 18"/><path d="M12 3c-2.6 2.7-2.6 15.3 0 18"/></svg>"#,
    ),
    (
        // An arrow rising out of a tray: the upload glyph.
        Nav::Files,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 16V4"/><path d="M7.5 8.5L12 4l4.5 4.5"/><path d="M4 15v3.5a1.5 1.5 0 001.5 1.5h13A1.5 1.5 0 0020 18.5V15"/></svg>"#,
    ),
    (
        Nav::Certificates,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 3v5.5c0 4.4-2.9 7.6-7 9.5-4.1-1.9-7-5.1-7-9.5V6z"/><path d="M9 12l2 2 4-4"/></svg>"#,
    ),
    (
        // A module slot: a chip with a bracket, the usual "plugin" glyph.
        Nav::Php,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 10.5l-2 2.5 2 2.5"/><path d="M15 10.5l2 2.5-2 2.5"/><path d="M12 4V2"/><path d="M12 22v-2"/></svg>"#,
    ),
    (
        Nav::Databases,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="6" rx="7.5" ry="3"/><path d="M4.5 6v12c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V6"/><path d="M4.5 12c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3"/></svg>"#,
    ),
    (
        Nav::Backups,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="4.5" rx="1"/><path d="M4.8 8.5V19a1 1 0 001 1h12.4a1 1 0 001-1V8.5"/><path d="M9.8 12.5h4.4"/></svg>"#,
    ),
    (
        Nav::Security,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="9.5" rx="2"/><path d="M8 10.5V7.8a4 4 0 018 0v2.7"/><path d="M12 14.2v2.2"/></svg>"#,
    ),
    (
        Nav::Firewall,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="1.5"/><path d="M3 10h18"/><path d="M3 14.5h18"/><path d="M9 5v5"/><path d="M15 10v4.5"/><path d="M9 14.5V19"/></svg>"#,
    ),
    (
        Nav::Fail2ban,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M5.6 18.4l12.8-12.8"/><path d="M9 9.6h.01"/><path d="M15 14.4h.01"/></svg>"#,
    ),
    (
        Nav::Audit,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M8 6.5h12"/><path d="M8 12h12"/><path d="M8 17.5h12"/><path d="M4 6.5h.01"/><path d="M4 12h.01"/><path d="M4 17.5h.01"/></svg>"#,
    ),
    (
        Nav::Services,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 3v3"/><path d="M12 18v3"/><path d="M3 12h3"/><path d="M18 12h3"/><path d="M5.6 5.6l2.1 2.1"/><path d="M16.3 16.3l2.1 2.1"/><path d="M18.4 5.6l-2.1 2.1"/><path d="M7.7 16.3l-2.1 2.1"/></svg>"#,
    ),
    (
        Nav::System,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="8.5" y="8.5" width="7" height="7" rx="1"/><path d="M9 2.5V4"/><path d="M15 2.5V4"/><path d="M9 20v1.5"/><path d="M15 20v1.5"/><path d="M2.5 9H4"/><path d="M2.5 15H4"/><path d="M20 9h1.5"/><path d="M20 15h1.5"/></svg>"#,
    ),
    (
        // A signal path between two nodes: the shape of a traceroute.
        Nav::Net,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="5" cy="12" r="2.5"/><circle cx="19" cy="12" r="2.5"/><path d="M7.5 12h9"/><path d="M11 8.5l2 3.5-2 3.5"/></svg>"#,
    ),
    (
        Nav::Docker,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="10" width="4" height="4"/><rect x="8" y="10" width="4" height="4"/><rect x="13" y="10" width="4" height="4"/><rect x="8" y="5.5" width="4" height="4"/><path d="M3 14c0 3 2.5 5.5 6 5.5h5c3.5 0 6.5-2 7.5-5.5"/><path d="M19 9.5c1 0 2 .5 2 2"/></svg>"#,
    ),
    (
        Nav::Update,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20V6"/><path d="M7 11l5-5 5 5"/><path d="M4 21h16"/></svg>"#,
    ),
    (
        Nav::Cron,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/><path d="M12 3v1.5"/><path d="M12 19.5V21"/><path d="M3 12h1.5"/><path d="M19.5 12H21"/></svg>"#,
    ),
    (
        Nav::Logs,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3.5h9l4 4V20a.5.5 0 01-.5.5h-12A.5.5 0 016 20z"/><path d="M14.5 3.5V8H19"/><path d="M9 12h6"/><path d="M9 15.5h6"/></svg>"#,
    ),
    (
        Nav::Notifications,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6.5 9a5.5 5.5 0 0111 0c0 4 1.5 5.5 1.5 5.5H5S6.5 13 6.5 9z"/><path d="M10 18a2 2 0 004 0"/></svg>"#,
    ),
    (
        Nav::Settings,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 2.8l1.4 1.6 2-.6.6 2 2 .9-.9 1.9 1.4 1.6-1.4 1.6.9 1.9-2 .9-.6 2-2-.6L12 21.2l-1.4-1.6-2 .6-.6-2-2-.9.9-1.9L5.5 14l1.4-1.6-.9-1.9 2-.9.6-2 2 .6z"/></svg>"#,
    ),
    (
        Nav::Users,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="9" cy="8.5" r="3.2"/><path d="M3.5 19.5c0-3 2.5-5.5 5.5-5.5s5.5 2.5 5.5 5.5"/><path d="M16.2 6.1a3.2 3.2 0 010 5.6"/><path d="M17.8 19.5c0-2.2-.8-4.2-2.1-5.7"/></svg>"#,
    ),
    (
        Nav::Account,
        r#"<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8.5" r="3.5"/><path d="M5 20c0-3.9 3.1-7 7-7s7 3.1 7 7"/></svg>"#,
    ),
];

fn nav_icon(entry: Nav) -> &'static str {
    ICONS
        .iter()
        .find(|(candidate, _)| *candidate == entry)
        .map(|(_, svg)| *svg)
        .unwrap_or("")
}

/// Shared page chrome: which page, who is logged in, which CSRF token to use.
pub struct Page<'a> {
    pub title: &'a str,
    pub profile: &'a str,
    pub user: Option<&'a str>,
    /// Role of `user`; decides whether the account-management link is shown.
    pub role: Option<&'a str>,
    pub csrf: Option<&'a str>,
    /// The entry of the sidebar that is coloured as current.
    pub nav: Nav,
}

impl Page<'_> {
    fn nav(&self) -> String {
        match (self.user, self.csrf) {
            (Some(user), Some(csrf)) => {
                let mut items = String::new();
                let mut group = "";
                for (entry, href, label) in Nav::ENTRIES {
                    if !entry.visible_to(self.role) {
                        continue;
                    }
                    if entry.group() != group {
                        group = entry.group();
                        items.push_str(&format!(r#"<div class="nav-group">{group}</div>"#));
                    }
                    let icon = nav_icon(entry);
                    if entry == self.nav {
                        // The class colours the entry, `aria-current` is what a
                        // screen reader announces.
                        items.push_str(&format!(
                            r#"<a class="active" aria-current="page" href="{href}">{icon}<span>{label}</span></a>"#
                        ));
                    } else {
                        items.push_str(&format!(
                            r#"<a href="{href}">{icon}<span>{label}</span></a>"#
                        ));
                    }
                }

                let role = match self.role {
                    Some(role) => format!(r#"<span class="role">{}</span>"#, esc(role_label(role))),
                    None => String::new(),
                };

                format!(
                    r#"<nav class="sidenav">{items}</nav>
<div class="side-foot"><span class="user">{user}</span>{role}
<form method="post" action="/logout">
<input type="hidden" name="csrf" value="{csrf}">
<button class="link" type="submit">Abmelden</button>
</form></div>"#,
                    user = esc(user),
                    role = role,
                    csrf = esc(csrf),
                )
            }
            _ => String::new(),
        }
    }
}

const CSS: &str = r#"
  /* Dark-Theme im Stil von aaPanel: dunkle Sidebar links mit Icon-Navigation,
     ruhige Kartenflächen, grüne Primäraktion. Alle Farben stehen als Token in
     `:root` — ein späterer Hell-Modus muss nur diesen Block überschreiben. */
  :root {
    color-scheme: dark;
    --bg: #0d1117;
    --surface: #151b24;
    --side: #171d27;
    --side-hover: #1f2734;
    --line: #232b37;
    --line-soft: #1b222c;
    --text: #dde3ea;
    --head: #9aa5b4;
    --muted: #8b95a3;
    --accent: #20a53a;
    --accent-dark: #1b8c31;
    --link: #4c9aff;
    --ok: #3fb950;
    --warn: #d8a13a;
    --bad: #f85149;
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text);
         font: 14px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
  ::-webkit-scrollbar { width: 10px; height: 10px; }
  ::-webkit-scrollbar-thumb { background: #2b3442; border-radius: 6px; }
  ::-webkit-scrollbar-track { background: transparent; }

  /* ---------- Rahmen: Sidebar links, Inhalt rechts ---------- */
  .app { display: grid; grid-template-columns: 15rem minmax(0, 1fr); min-height: 100vh; }
  .sidebar { display: flex; flex-direction: column; background: var(--side);
             border-right: 1px solid var(--line); position: sticky; top: 0; height: 100vh; }
  .brand { display: grid; justify-items: center; gap: .5rem; text-align: center;
           padding: .9rem .9rem .8rem; border-bottom: 1px solid var(--line-soft); }
  .brand-text { font-size: .875rem; font-weight: 600; line-height: 1.2; }
  .brand-text small { display: block; font-size: .65rem; font-weight: 500; color: var(--muted);
                      text-transform: uppercase; letter-spacing: .07em; margin-top: .15rem; }
  /* Das Maskottchen steht unter dem Namen: ein Bild ohne Kanten, an denen es
     sich ausrichten könnte, also zentriert. Feste Höhe, freie Breite — 147 ×
     192 im Original, damit bleibt nichts verzerrt. */
  .brand-logo { display: block; height: 4.5rem; width: auto;
                filter: drop-shadow(0 .3rem .55rem rgba(0, 0, 0, .5)); }
  .brand-links { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr));
                 width: min(100%, 13rem); gap: .375rem; }
  .brand-kofi, .brand-handbuch { grid-column: 1 / -1; }
  .brand-kofi { background: #bd3548; }
  .brand-webseite { background: #087560; }
  .brand-telegram { background: #096fae; }
  .brand-handbuch { background: #7042b4; }
  .brand-links a { display: flex; align-items: center; justify-content: center; gap: .35rem;
                   min-height: 2rem; padding: .35rem .25rem; border-radius: .5rem;
                   font-size: .75rem; line-height: 1.25; font-weight: 700;
                   color: #fff; text-decoration: none; }
  .brand-links svg { width: 1.125rem; height: 1.125rem; flex: none; fill: none;
                     stroke: currentColor; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
  .brand-links a:hover { filter: brightness(1.1); }
  .brand-links a:focus-visible { outline: 2px solid #fff; outline-offset: 2px; }
  .sidenav { flex: 1; overflow-y: auto; padding: .4rem .55rem .8rem; }
  .nav-group { font-size: .65rem; text-transform: uppercase; letter-spacing: .09em;
               color: #6f7987; padding: .85rem .55rem .3rem; }
  .sidenav a { display: flex; align-items: center; gap: .6rem; padding: .45rem .55rem;
               border-radius: 6px; border-left: 2px solid transparent;
               color: #c3cbd6; text-decoration: none; font-size: .875rem; }
  .sidenav a:hover { background: var(--side-hover); color: #fff; }
  /* The current page: accent bar on the left plus a tint, like aaPanel. */
  .sidenav a.active { background: linear-gradient(90deg, rgba(32,165,58,.20), rgba(32,165,58,.03));
                      border-left-color: var(--accent); color: #fff; font-weight: 600; }
  .ico { width: 1rem; height: 1rem; flex: 0 0 1rem; fill: none; stroke: currentColor;
         stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; opacity: .85; }
  .side-foot { border-top: 1px solid var(--line-soft); padding: .7rem .9rem;
               display: grid; gap: .3rem; font-size: .8rem; color: var(--muted); }
  .side-foot .user { color: var(--text); font-weight: 600; }
  .side-foot .role { font-size: .7rem; text-transform: uppercase; letter-spacing: .06em; }
  .side-foot form { margin: 0; }

  .content { padding: 0 1.5rem 1.5rem; min-width: 0; }
  .topbar { display: flex; align-items: center; gap: .75rem; padding: .95rem 0;
            border-bottom: 1px solid var(--line); margin-bottom: 1.25rem; }
  .topbar h1 { font-size: 1.05rem; font-weight: 600; margin: 0; }
  .topbar .badge { margin-left: auto; }
  main { max-width: 82rem; }
  /* Überschrift einer Seite, die keine Karte ist (Karten bringen ihre eigene
     Kopfzeile mit). Der Abstand nach oben trennt sie von der Topbar bzw. vom
     vorigen Block. */
  h2 { font-size: 1.1rem; font-weight: 600; margin: 0 0 .75rem; color: #e8edf3; }
  main > .card, main > section.card { margin-top: 1.25rem; }
  .badge { font-size: .7rem; padding: .12rem .5rem; border-radius: 999px;
           background: var(--accent); color: #fff; text-transform: uppercase;
           letter-spacing: .05em; font-weight: 600; }
  .who { display: flex; align-items: baseline; gap: .6rem; font-size: .8rem; color: var(--muted); }
  .who form { margin: 0; }

  /* ---------- Anmeldung: keine Sidebar, zentrierte Karte ---------- */
  .auth { display: grid; place-items: center; padding: 2.5rem 1rem; }
  .auth-main { width: 100%; max-width: 24rem; }
  .auth-main .brand { border: 0; padding: 0 0 1.3rem; background: none; }
  .auth-main h2 { font-size: 1.05rem; margin: 0 0 .75rem; }
  .auth-main footer { border: 0; padding-top: 1.4rem; }
  .grid { display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr));
          margin: 1.25rem 0; }
  .docker-guides { grid-template-columns: repeat(auto-fit, minmax(min(100%, 19rem), 1fr));
                   align-items: start; overflow-wrap: anywhere; }
  .docker-guides form { display: flex; flex-wrap: wrap; align-items: center;
                        justify-content: space-between; gap: .4rem; margin-top: .6rem; }
  .docker-guides form p { margin: 0; }
  /* Card like aaPanel: header strip with a hairline, body inside. The negative
     margins make the heading span the full card width. */
  .card { background: var(--surface); border: 1px solid var(--line); border-radius: 8px;
          padding: .9rem; }
  .card h2 { font-size: .875rem; font-weight: 600; letter-spacing: .01em;
             color: #c2cbd7; margin: -.9rem -.9rem .8rem; padding: .62rem .9rem;
             border-bottom: 1px solid var(--line-soft); background: rgba(255,255,255,.015); }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85em;
         color: #c9d4e2; }
  .muted { color: var(--muted); margin: .4rem 0; }
  table { width: 100%; border-collapse: collapse; font-size: .85rem; }
  th { text-align: left; color: var(--head); font-weight: 600; font-size: .72rem;
       text-transform: uppercase; letter-spacing: .05em; padding: .5rem .6rem;
       background: rgba(255,255,255,.02); border-bottom: 1px solid var(--line); }
  td { padding: .5rem .6rem; border-bottom: 1px solid var(--line-soft); vertical-align: top; }
  tbody tr:hover { background: rgba(255,255,255,.025); }
  /* Listentabellen stehen ohne eigene Karte im Inhalt; der Rahmen hier macht
     sie zur Karte im aaPanel-Stil, ohne dass jede Seite Markup mitbringt. */
  main > table { border-collapse: separate; border-spacing: 0; background: var(--surface);
                 border: 1px solid var(--line); border-radius: 8px; margin-bottom: 1rem; }
  main > table th:first-child { border-top-left-radius: 8px; padding-left: .9rem; }
  main > table th:last-child { border-top-right-radius: 8px; padding-right: .9rem; }
  main > table td:first-child { padding-left: .9rem; }
  main > table td:last-child { padding-right: .9rem; }
  main > table tr:last-child td { border-bottom: 0; }
  main > table tr:last-child td:first-child { border-bottom-left-radius: 8px; }
  main > table tr:last-child td:last-child { border-bottom-right-radius: 8px; }
  td.ok, .tone-ok { color: var(--ok); }
  td.warn, .tone-warn { color: var(--warn); }
  td.bad, .tone-bad { color: var(--bad); }
  /* Ein Punkt statt eines ganzen Worts, wo die Spalte eng ist. Die Farbe kommt
     aus derselben Klasse wie die Textzellen; der Text daneben bleibt lesbar,
     auch wenn jemand die Farben nicht unterscheidet. */
  span.dot { display: inline-block; width: .5rem; height: .5rem; border-radius: 50%;
             background: currentColor; margin-right: .35rem; vertical-align: middle; }
  span.dot.muted { color: var(--muted); }
  ul.sites, ul.warnings { margin: 0; padding-left: 1.2rem; }
  ul.warnings li { color: var(--warn); }
  form.stacked { display: grid; gap: .85rem; max-width: 26rem; margin-top: 1rem; }
  label { display: grid; gap: .3rem; font-size: .8rem; color: #b6bec8; }
  input[type=text], input[type=password], .app-settings input[type=number], select, textarea {
    padding: .5rem .6rem; border-radius: 6px; border: 1px solid var(--line);
    background: #0f141c; color: inherit; font-size: .875rem; font-family: inherit; }
  input[type=file] { padding: .45rem .6rem; border-radius: 6px; border: 1px dashed var(--line);
    background: #0f141c; color: inherit; font-size: .85rem; }
  textarea { min-height: 4.5rem; resize: vertical; }
  input:focus, select:focus, textarea:focus { outline: 0; border-color: var(--accent);
    box-shadow: 0 0 0 3px rgba(32,165,58,.16); }
  .app-setup { display: inline-block; text-decoration: none; }
  .app-settings input { min-width: 0; }
  .app-settings label { min-width: 0; }
  .app-settings label.check { display: flex; align-items: flex-start; }
  .app-settings code { overflow-wrap: anywhere; }
  .app-setup, button[type=submit] { padding: .5rem .95rem; border-radius: 6px; border: 1px solid var(--accent-dark);
    background: var(--accent); color: #fff; font-size: .85rem; font-weight: 600;
    cursor: pointer; justify-self: start; }
  .app-setup:hover, button[type=submit]:hover { background: var(--accent-dark); }
  button.link { background: transparent; border: 0; color: var(--muted); padding: 0;
    font-size: .8rem; cursor: pointer; text-decoration: underline; }
  button.link:hover { color: var(--text); }
  .alert { border: 1px solid var(--bad); background: #1f1417; border-radius: 6px;
           padding: .7rem .9rem; font-size: .875rem; max-width: 26rem; }
  .alert p { margin: 0; }
  .flash { border-radius: 6px; padding: .6rem .9rem; font-size: .875rem;
           margin: 1rem 0; max-width: 44rem; }
  .flash.ok { border: 1px solid #238636; background: #0f1f14; color: var(--ok); }
  .flash.bad { border: 1px solid var(--bad); background: #1f1417; color: #f0a9a5; }
  td code { overflow-wrap: anywhere; }
  .row-actions form { margin: 0; }
  form.inline { display: flex; gap: .4rem; align-items: center; margin: 0; }
  form.inline select { padding: .3rem .4rem; font-size: .8rem; }
  /* Several verbs per row: keep the buttons on one line instead of stacking. */
  td.actions { white-space: nowrap; vertical-align: top; }
  td.actions form.inline { display: inline-flex; margin: 0 .3rem .3rem 0; }
  .badge.you { background: #238636; }
  a.danger { color: var(--bad); text-decoration: none; font-size: .8rem; }
  a.danger:hover { text-decoration: underline; }
  a.plain { color: var(--link); text-decoration: none; }
  a.plain:hover { text-decoration: underline; }
  .container-actions { display: flex; flex-wrap: wrap; gap: .35rem; }
  .log-button { display: inline-flex; align-items: center; padding: .4rem .85rem;
                font-weight: 600; border: 1px solid var(--link); color: var(--link);
                border-radius: 6px; text-decoration: none; }
  .log-button:hover, .log-button:focus-visible { background: var(--link); color: var(--bg); }
  #container-log { scroll-margin-top: 1rem; min-width: 0; overflow-wrap: anywhere; }
  .pager { display: flex; gap: 1rem; font-size: .8rem; margin: .75rem 0; }
  .pager:empty { display: none; }
  .tabs { display: flex; gap: 1rem; font-size: .85rem; margin: .75rem 0 0; }
  .tabs strong { color: var(--text); }
  pre.logs { background: #0b0f15; border: 1px solid var(--line); border-radius: 6px; padding: .8rem;
             overflow: auto; max-height: 32rem; margin: 1rem 0; font-size: .78rem; line-height: 1.45;
             font-family: ui-monospace, SFMono-Regular, Menlo, monospace; white-space: pre; }
  .hint { color: var(--muted); font-size: .78rem; max-width: 26rem; }
  /* ---------- Monitoring: Kennzahlen und Diagramme ---------- */
  /* Four KPIs above the charts; they wrap before they squeeze. */
  .kpi { display: grid; gap: .75rem; margin: 1.25rem 0;
         grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr)); }
  .kpi .card { padding: .8rem .9rem; }
  .kpi .card h2 { font-size: .7rem; text-transform: uppercase; letter-spacing: .06em; }
  .kpi .value { font-size: 1.35rem; font-weight: 600; margin: 0; line-height: 1.2; }
  .kpi .value.warn { color: var(--warn); }
  .kpi .value.bad { color: var(--bad); }
  .kpi .value.muted { color: var(--muted); font-weight: 500; }
  .kpi .card .muted { font-size: .75rem; margin: .2rem 0 0; }
  /* A chart is one card; the SVG scales with its container (no JS). */
  .chart svg { display: block; width: 100%; height: auto; }
  .chart .line { fill: none; stroke: var(--accent); stroke-width: 2;
                 stroke-linejoin: round; stroke-linecap: round; }
  .chart .line.warn { stroke: var(--warn); }
  .chart .limit { stroke: var(--bad); stroke-width: 1; stroke-dasharray: 5 4; opacity: .7; }
  .chart .axis { stroke: var(--line); stroke-width: 1; }
  .chart .legend { display: flex; gap: 1rem; flex-wrap: wrap; font-size: .72rem;
                   color: var(--muted); margin: .5rem 0 0; }
  .chart .empty { color: var(--muted); font-size: .8rem; margin: .6rem 0 0; }
  /* The window switcher: plain links, the current one is bold. */
  .ranges { display: flex; gap: .9rem; font-size: .85rem; margin: 0 0 .5rem; }
  /* ---------- Site-Statistik: Balken ohne JavaScript ---------- */
  /* Numbers line up in columns, so two rows can be compared at a glance. */
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  /* A day's bar: the width is the share of the busiest day in the window. */
  .meter { background: rgba(255,255,255,.06); border-radius: 4px; height: .55rem;
           min-width: 4rem; overflow: hidden; }
  .meter span { display: block; height: 100%; border-radius: 4px; background: var(--accent); }
  .meter span.warn { background: var(--warn); }
  .meter span.bad { background: var(--bad); }
  footer { margin-top: 2rem; padding-top: .9rem; border-top: 1px solid var(--line-soft);
           color: var(--muted); font-size: .78rem; }
  footer a { color: var(--link); text-decoration: none; }
  footer a:hover { text-decoration: underline; }

  /* ---------- Schmale Fenster: Sidebar wird zur Kopfzeile (kein JS) ---------- */
  @media (max-width: 56rem) {
    .app { grid-template-columns: minmax(0, 1fr); }
    .sidebar { position: static; height: auto; border-right: 0;
               border-bottom: 1px solid var(--line); }
    .sidenav { display: flex; flex-wrap: wrap; gap: .15rem; }
    .nav-group { display: none; }
    .brand { display: flex; flex-wrap: wrap; justify-content: center;
             align-items: center; gap: .6rem; text-align: left;
             padding: .55rem .9rem; }
    .brand-logo { height: 2.4rem; }
    .content { padding: 0 .9rem .9rem; }
  }
"#;

fn shell(page: &Page<'_>, body: &str) -> String {
    let title = esc(page.title);
    let profile = esc(page.profile);
    // Gemeinsamer Kopf für Seitenleiste, Login und Ersteinrichtung.
    let brand = format!(
        r##"<span class="brand-text">Kodimans Server Panel<small>Profil {profile}</small></span>
<img class="brand-logo" src="/brand/icon.png" alt="Kodiman, das Maskottchen des Panels" width="147" height="192">
<div class="brand-links">
<a class="brand-kofi" href="https://ko-fi.com/kodimanhimself" target="_blank" rel="noopener noreferrer">
<svg aria-hidden="true" viewBox="8 8 32 32"><path d="M12 16h19v10a8 8 0 0 1-8 8h-3a8 8 0 0 1-8-8zM31 18h2a5 5 0 0 1 0 10h-2"/> <path fill="#fff" stroke="none" d="M21.5 30 16.8 25.3C13.3 21.6 18.4 17.6 21.5 21.2 24.6 17.6 29.7 21.6 26.2 25.3Z"/></svg>Auf Ko-fi unterstützen</a>
<a class="brand-webseite" href="https://website.kodiman.uk/" target="_blank" rel="noopener noreferrer">
<svg aria-hidden="true" viewBox="8 8 32 32"><circle cx="23" cy="24" r="11"/> <ellipse cx="23" cy="24" rx="5" ry="11"/> <path d="M12 24h22"/></svg>Webseite</a>
<a class="brand-telegram" href="https://t.me/Kodiman" target="_blank" rel="noopener noreferrer">
<svg aria-hidden="true" viewBox="8 8 32 32"><path fill="#fff" stroke="none" d="M11 23.6 33.4 14c1.6-.7 2.4.3 2.1 2L32 33.2c-.3 1.6-1.3 2-2.6 1.1l-9-6.6 10-9c.6-.6.1-.9-.6-.5L17 26.3l-5.8-1.7c-.8-.2-.9-.7-.2-1Z"/></svg>Telegram</a>
<a class="brand-handbuch" href="https://github.com/Kodiman1402/kodimans-panel/tree/main/docs/handbuch" target="_blank" rel="noopener noreferrer">
<svg aria-hidden="true" viewBox="8 8 32 32"><path d="M23 17Q18 14 12 15v17q6-1 11 2 5-3 11-2V15q-6-1-11 2v17"/></svg>Handbuch</a>
</div>"##
    );
    let footer = format!(
        r#"<footer>Kodimans Server Panel {version} · Profil {profile}<br>
Ersteller: <strong>Kodiman_Himself</strong> ·
Ko-fi: <a href="https://ko-fi.com/kodimanhimself" rel="noopener">ko-fi.com/kodimanhimself</a> ·
Telegram: <a href="https://t.me/Kodiman" rel="noopener">@Kodiman</a></footer>"#,
        version = env!("CARGO_PKG_VERSION"),
    );

    // Signed in: the aaPanel-like frame with sidebar and top bar. Login, setup
    // and notices have no session, so they get the centred card instead. Only
    // the anonymous layout needs a body class; the frame styles `.app` itself.
    let (body_class, layout) = match (page.user, page.csrf) {
        (Some(_), Some(_)) => (
            "",
            format!(
                r#"<div class="app">
<aside class="sidebar">
<div class="brand">{brand}</div>
{nav}
</aside>
<div class="content">
<header class="topbar"><h1>{title}</h1><span class="badge">{profile}</span></header>
<main>{body}</main>
{footer}
</div>
</div>"#,
                nav = page.nav(),
            ),
        ),
        _ => (
            r#" class="auth""#,
            format!(
                r#"<main class="auth-main">
<div class="brand">{brand}</div>
{body}
{footer}
</main>"#
            ),
        ),
    };

    format!(
        r#"<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kodimans Server Panel — {title}</title>
<link rel="icon" type="image/png" href="/brand/icon.png">
<style>{CSS}</style>
</head>
<body{body_class}>
{layout}
</body>
</html>
"#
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
        return r#"<section class="card"><h2>Benachrichtigungen</h2>
<p class="muted">Aus. Setze <code>notify_mail</code> (Adresse) oder <code>notify_webhook</code> (URL) in <code>panel.toml</code> und starte <code>paneld</code> neu — dann melden sich ablaufende Zertifikate, fehlende Backups, voller Speicherplatz und fehlgeschlagene Erneuerungen einmalig selbst.</p></section>"#
            .to_string();
    }

    let mut channels = Vec::new();
    if let Some(mail) = &report.mail {
        // Which program leaves the host is part of the configuration: `msmtp -a
        // <account>` means the credentials live in `msmtprc`, not in
        // `panel.toml`.
        let via = match &report.mail_via {
            Some(via) => format!(
                " <span class=\"hint\">über <code>{}</code></span>",
                esc(via)
            ),
            None => String::new(),
        };
        channels.push(format!("Mail an <code>{}</code>{via}", esc(mail)));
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
        r#"<section class="card"><h2>Benachrichtigungen</h2>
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
    /// Verdicts of the hardening check; `None` when the daemon did not answer.
    pub security: Option<&'a SecurityReport>,
    /// Feedback after a redirect (`?ok=notify_sent`).
    pub flash: Option<Flash<'static>>,
}

/// Dashboard card: the counter of the hardening check.
///
/// One line, no list — the page behind the link explains each finding. A
/// missing report is said out loud instead of showing a green zero.
fn security_card(report: Option<&SecurityReport>) -> String {
    let Some(report) = report else {
        return r#"<div class="card"><h2>Sicherheit</h2>
<p class="muted">Kein Bericht — der Daemon hat nicht geantwortet.</p>
<p class="muted"><a class="plain" href="/security">Härtungs-Check →</a></p></div>"#
            .to_string();
    };

    let critical = report.count(SecurityLevel::Critical);
    let warn = report.count(SecurityLevel::Warn);
    let total = report.checks.len();
    let (tone, text) = if critical > 0 {
        (
            security_tone(SecurityLevel::Critical),
            format!("{critical} kritisch, {warn} Warnung(en)"),
        )
    } else if warn > 0 {
        (
            security_tone(SecurityLevel::Warn),
            format!("{warn} Warnung(en) von {total} Prüfungen"),
        )
    } else {
        (
            security_tone(SecurityLevel::Ok),
            format!("alle {total} Prüfungen bestanden"),
        )
    };

    format!(
        r#"<div class="card"><h2>Sicherheit</h2><p class="{tone}"><strong>{text}</strong></p>
<p class="muted"><a class="plain" href="/security">Härtungs-Check →</a></p></div>"#
    )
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

    // The upload page also gets a card on the landing page: whoever wants to put
    // a file somewhere should not have to find the right site first. Same gate
    // as the page itself — a viewer would only get a 403.
    let upload_card = if matches!(page.role, Some("admin" | "operator")) {
        r#"<div class="card"><h2>Dateien</h2>
    <p class="muted">Dateien in das aktive Release einer Site hochladen.</p>
    <p><a class="plain" href="/files">hochladen →</a></p></div>"#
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
  {upload_card}
  {security_card}
</section>

<section class="card"><h2>Warnungen</h2>{warnings}</section>

{notifications}

<section class="card"><h2>Pfade</h2>{paths}</section>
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
        upload_card = upload_card,
        security_card = security_card(extra.security),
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
        r#"<section class="card"><h2>Daemon nicht erreichbar</h2>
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
        r#"<h2>Anmelden</h2>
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
        r#"<h2>Bestätigung</h2>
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
        r#"<h2>Erste Einrichtung</h2>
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
        r#"<section class="card"><h2>{heading}</h2>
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
        "imported" => "Eigenes Zertifikat",
        other => other,
    }
}

/// Name der Datenbank-Engine für die Anzeige.
fn engine_label(code: &str) -> &str {
    match code {
        "mariadb" => "MariaDB",
        "postgres" => "PostgreSQL",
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

/// The site list. `active` is the daemon's view (`None` = daemon unreachable),
/// `uptime` the last probe round (`None` = no probe state available).
pub fn sites(
    page: &Page<'_>,
    sites: &[Site],
    active: Option<&[String]>,
    uptime: Option<&UptimeReport>,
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

        // Reachability is a separate question from the vhost state: nginx can
        // have the site loaded while the app behind it answers with 502.
        let reach_cell = match uptime.and_then(|report| report.site(&site.slug)) {
            None => "<td class=\"muted\">—</td>".to_string(),
            Some(entry) => {
                let state = entry.state();
                let latency = match (state, entry.last_ms) {
                    (UptimeState::Up, Some(millis)) => {
                        format!(" <span class=\"muted\">{millis} ms</span>")
                    }
                    _ => String::new(),
                };
                format!(
                    "<td class=\"{css}\"><span class=\"dot\"></span>{label}{latency}</td>",
                    css = state.css(),
                    label = state.label()
                )
            }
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
                "<a class=\"plain\" href=\"{}\">Statistik</a>",
                stats_href(&site.slug)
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
                // The file browser holds the release, so it is behind the same
                // gate as the edit form — and without this link the page was
                // reachable only by typing its URL.
                links.push(format!(
                    "<a class=\"plain\" href=\"/sites/{}/files\">Dateien</a>",
                    esc(&site.slug)
                ));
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
             <td>{domains}</td><td>{kind}</td><td>{tls}</td>{status}{nginx}{reach}\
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
            reach = reach_cell,
            docroot = esc(&site.docroot),
            error = error,
            action = action,
        ));
    }

    let heading = if can_write {
        r#"<h2>Sites
  <a class="plain" href="/sites/new" style="font-size:.85rem;font-weight:400">+ neue Site</a> ·
  <a class="plain" href="/sites/import" style="font-size:.85rem;font-weight:400">Sites übernehmen</a></h2>"#
    } else {
        r#"<h2>Sites</h2>"#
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
<thead><tr><th>Name</th><th>Domains</th><th>Typ</th><th>TLS</th><th>Status</th><th>nginx</th><th>Erreichbarkeit</th><th>Docroot</th><th></th></tr></thead>
<tbody>{rows}</tbody>
</table>
<p class="hint">„Status“ stammt aus der Panel-Datenbank, „nginx“ aus dem laufenden Daemon,
„Erreichbarkeit“ aus der letzten Prüfrunde des Daemons (eine Anfrage pro Minute an
<code>127.0.0.1</code>, drei Fehlschläge in Folge gelten als Ausfall).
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
            r#"<h2>Sites übernehmen</h2>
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
            r#"<h2>Sites übernehmen</h2>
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
    let engine = if draft.database_engine.trim().is_empty() {
        "mariadb"
    } else {
        draft.database_engine.trim()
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
    let tls_options: String = ["plain", "self_signed", "acme", "imported"]
        .iter()
        .map(|code| option(code, tls_label(code), tls))
        .collect();
    // Only the two engines the panel can create a database in: a third one
    // would be a dropdown that promises a button that does not exist.
    let engine_options: String = ["mariadb", "postgres"]
        .iter()
        .map(|code| option(code, engine_label(code), engine))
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
            r#"<section class="card"><h2>Besitzrechte</h2>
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
        r#"{flash}<h2>{heading}</h2>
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
  <label>Pfadregeln (nur Reverse-Proxy, optional)
    <textarea name="proxy_routes" spellcheck="false" rows="3"
              placeholder="/api/ 127.0.0.1:9000">{proxy_routes}</textarea>
    <span class="hint">Eine Regel pro Zeile: <code>/pfad/ host:port</code>. Pfad mit
      <code>/</code> beginnen und enden; der Pfad bleibt beim Upstream erhalten.
      Höchstens {routes_max} Regeln, keine doppelten Pfade.</span>
  </label>
  <label>Preset (nur statische Sites)
    <select name="preset">{preset_options}</select>
  </label>
  <label>TLS
    <select name="tls">{tls_options}</select>
  </label>
  <label>Datenbank-Engine
    <select name="database_engine">{engine_options}</select>
    <span class="hint">Entscheidet, in welcher Engine „Datenbank anlegen“ auf
      <a href="/databases">Datenbanken</a> die Datenbank dieser Site baut: MariaDB
      (eigener Benutzer, Name <code>site_&lt;stamm&gt;</code>) oder PostgreSQL (eigene
      Rolle, gleiche Namen). Ein Wechsel verschiebt <strong>keine</strong> Daten — die
      alte Datenbank bleibt stehen, bis sie nach einem Dump gelöscht wird; der Weg
      hinüber ist ein Dump und ein Restore. Am Vhost ändert die Wahl nichts.</span>
  </label>
  <label>PHP (nur statische Sites)
    <select name="php">{php_options}</select>
  </label>
  <fieldset>
    <legend>Vhost-Optionen</legend>
    <label class="tick"><input type="checkbox" name="websocket" value="on"{ws_checked}>
      WebSocket-Upgrade an den Upstream weiterreichen (Reverse-Proxy)</label>
    <label class="tick"><input type="checkbox" name="assets_cache" value="on"{cache_checked}>
      Statische Assets 7 Tage cachen (nur wenn Dateinamen versioniert sind)</label>
    <label>Weiterleitung (optional)
      <input type="text" name="redirect_to" value="{redirect_to}"
             autocapitalize="none" spellcheck="false"
             placeholder="https://neue-domain.example$request_uri">
      <span class="hint">Leer heißt: die Site wird ausgeliefert. Ein Ziel leitet jede Anfrage um;
        <code>$request_uri</code> hängt den angefragten Pfad an.</span>
    </label>
    <label class="tick"><input type="checkbox" name="redirect_permanent" value="on"{redirect_permanent_checked}>
      Dauerhaft umleiten (301 statt 302)</label>
    <label class="tick"><input type="checkbox" name="hotlink" value="on"{hotlink_checked}>
      Hotlink-Schutz: Bilder und Medien nur mit eigenem Referer (nur statische Sites)</label>
    <label>Maximale Upload-Größe (MiB)
      <input type="number" name="max_body_mb" value="{max_body}" min="1" max="{max_body_max}"
             placeholder="nginx-Vorgabe (1)">
      <span class="hint">Gilt für Anfragen an diese Site; leer lässt nginx bei 1 MiB.</span>
    </label>
    <label>Proxy-Timeout (Sekunden)
      <input type="number" name="timeout_secs" value="{timeout}" min="{timeout_min}" max="{timeout_max}"
             placeholder="60">
      <span class="hint"> Nur für Reverse-Proxy; leer heißt 60 Sekunden.</span>
    </label>
    <label>Bandbreite je Verbindung (KiB/s)
      <input type="number" name="bandwidth_kbps" value="{bandwidth}" min="{bandwidth_min}"
             max="{bandwidth_max}" placeholder="leer = unbegrenzt">
      <span class="hint">Gilt je Verbindung, nicht je Site: eine große Datei oder ein Video lädt
        höchstens mit dieser Rate (<code>limit_rate</code>). Das Rate-Limit darunter begrenzt
        dagegen die Anfragen. Leer heißt unbegrenzt.</span>
    </label>
    <label>Traffic-Kontingent pro Monat (GiB)
      <input type="text" name="quota_gib" value="{quota}" inputmode="decimal"
             placeholder="leer = unbegrenzt">
      <span class="hint">Summe der Antwortkörper im laufenden Kalendermonat, gezählt vom
        Daemon aus dem Access-Log. Bei 80 % und 100 % meldet sich die Benachrichtigung
        (<code>quota:</code>-Thema); die Auslieferung läuft weiter. Komma oder Punkt,
        leer heißt unbegrenzt.</span>
    </label>
    <label>Rate-Limit: Anfragen pro Sekunde
      <input type="number" name="rate_rps" value="{rate_rps}" min="{rate_min}" max="{rate_max}"
             placeholder="leer = kein Limit">
      <span class="hint">Pro Client-Adresse. nginx antwortet oberhalb der Grenze mit 429.
        Zonen legt das Panel in <code>conf.d/kodimans-limits.conf</code> an.</span>
    </label>
    <label>Rate-Limit: Burst
      <input type="number" name="rate_burst" value="{rate_burst}" min="0" max="{burst_max}"
             placeholder="{burst_default}">
      <span class="hint">Kurzzeitige Spitzen über der Grenze; leer heißt {burst_default}.</span>
    </label>
    <label>Rate-Limit: gleichzeitige Verbindungen
      <input type="number" name="rate_conns" value="{rate_conns}" min="1" max="{conns_max}"
             placeholder="leer = unbegrenzt">
      <span class="hint">Verbindungen pro Client-Adresse; leer lässt <code>limit_conn</code> weg.</span>
    </label>
  </fieldset>
  <fieldset>
    <legend>Website-Schutz</legend>
    <label class="tick"><input type="checkbox" name="protection_methods" value="on"{methods_checked}>
      Nur GET, HEAD, POST und OPTIONS erlauben (alles andere: 405)</label>
    <label class="tick"><input type="checkbox" name="protection_paths" value="on"{paths_checked}>
      Konfigurations- und Sicherungsdateien nie ausliefern (wp-config.php, *.sql, *.bak, *.zip)</label>
    <label class="tick"><input type="checkbox" name="protection_scanners" value="on"{scanners_checked}>
      Leere User-Agents und bekannte Scan-Werkzeuge abweisen (sqlmap, nikto, nmap, …)</label>
    <p class="hint">Die Regeln stehen im Vhost und in <code>conf.d/kodimans-limits.conf</code>
    und sind damit mit <code>nginx -t</code> prüfbar. Jede Ablehnung ist deutlich (403/405),
    keine stumme Verbindung — sonst wäre ein Fehlalarm nicht zu finden. Die Liste der
    Scan-Werkzeuge steckt im Binary (kein Nachladen aus dem Netz).</p>
  </fieldset>
  <fieldset>
    <legend>Content-Security-Policy</legend>
    <label class="tick"><input type="checkbox" name="csp_enabled" value="on"{csp_checked}>
      Policy senden (ohne Haken geht kein <code>Content-Security-Policy</code>-Header heraus)</label>
    <label>Zusätzliche Quellen (optional)
      <input type="text" name="csp_sources" value="{csp_sources}"
             autocapitalize="none" spellcheck="false"
             placeholder="https://cdn.example.com, https://*.example.net">
      <span class="hint">Durch Komma oder Leerzeichen getrennt, höchstens {csp_max} Stück.
        Nur <code>https://</code>-Origins, optional mit Port und Pfad; <code>*.example.com</code>
        gilt für eine Ebene. <code>'self'</code> ist immer erlaubt.</span>
    </label>
    <label class="tick"><input type="checkbox" name="csp_inline_scripts" value="on"{csp_scripts_checked}>
      Inline-Skripte erlauben (<code>'unsafe-inline'</code> für <code>script-src</code>)</label>
    <label class="tick"><input type="checkbox" name="csp_inline_styles" value="on"{csp_styles_checked}>
      Inline-Styles erlauben (<code>style</code>-Attribute und <code>&lt;style&gt;</code>)</label>
    <label class="tick"><input type="checkbox" name="csp_data_images" value="on"{csp_data_checked}>
      <code>data:</code>-Bilder erlauben (Icons, Inline-SVG)</label>
    <label class="tick"><input type="checkbox" name="csp_allow_frames" value="on"{csp_frames_checked}>
      Eigene Einbettung erlauben (<code>frame-ancestors 'self'</code> statt <code>'none'</code>)</label>
    <p class="hint">Das Panel baut die Policy aus diesen Angaben: <code>object-src 'none'</code>,
    <code>base-uri 'self'</code> und <code>form-action 'self'</code> stehen immer drin.
    Ein Textfeld für den ganzen Header gibt es bewusst nicht — eine Direktive zwischen zwei
    Semikolons würde sonst jede Antwort der Site mitreisen, ohne dass sie jemand geprüft hat.
    Vor dem Aktivieren die Browser-Konsole beobachten: eine zu strenge Policy bricht
    Skripte, die vorher liefen.</p>
  </fieldset>
  <p class="muted">„Let's Encrypt“ benötigt eine öffentlich erreichbare Domain auf Port 80
  und ein im Daemon konfiguriertes <code>acme_email</code>. Eine Wildcard-Domain
  (<code>*.example.com</code>) bestätigt die Zertifizierungsstelle immer über DNS: nach dem
  Speichern zeigt die Seite „Zertifikat“ die TXT-Records, die in die Zone gehören; ohne sie
  entsteht kein Vhost. Solche Zertifikate erneuert paneld nicht automatisch. Selbstsignierte
  Zertifikate zeigen im Browser eine Warnung. PHP läuft in einem eigenen FPM-Pool der Site
  (eigener Socket, <code>open_basedir</code> auf das Site-Verzeichnis); die Version
  muss auf dem Server installiert sein.</p>
  <button type="submit">{submit}</button>
</form>
{ownership}
<p><a class="plain" href="/sites">Abbrechen</a>{tools}</p>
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
        proxy_routes = esc(&draft.proxy_routes),
        routes_max = panel_core::ProxyRoute::MAX_ROUTES,
        preset_options = preset_options,
        tls_options = tls_options,
        engine_options = engine_options,
        php_options = php_options,
        ws_checked = if draft.websocket { " checked" } else { "" },
        cache_checked = if draft.assets_cache { " checked" } else { "" },
        redirect_to = esc(draft.redirect_to.trim()),
        redirect_permanent_checked = if draft.redirect_permanent {
            " checked"
        } else {
            ""
        },
        hotlink_checked = if draft.hotlink { " checked" } else { "" },
        methods_checked = if draft.protection_methods {
            " checked"
        } else {
            ""
        },
        paths_checked = if draft.protection_paths {
            " checked"
        } else {
            ""
        },
        scanners_checked = if draft.protection_scanners {
            " checked"
        } else {
            ""
        },
        csp_checked = if draft.csp_enabled { " checked" } else { "" },
        csp_sources = esc(&draft.csp_sources),
        csp_max = panel_core::Csp::MAX_SOURCES,
        csp_scripts_checked = if draft.csp_inline_scripts {
            " checked"
        } else {
            ""
        },
        csp_styles_checked = if draft.csp_inline_styles {
            " checked"
        } else {
            ""
        },
        csp_data_checked = if draft.csp_data_images {
            " checked"
        } else {
            ""
        },
        csp_frames_checked = if draft.csp_allow_frames {
            " checked"
        } else {
            ""
        },
        rate_rps = esc(&draft.rate_rps),
        rate_burst = esc(&draft.rate_burst),
        rate_conns = esc(&draft.rate_conns),
        bandwidth = esc(&draft.bandwidth_kbps),
        quota = esc(&draft.quota_gib),
        bandwidth_min = panel_core::VhostOptions::MIN_BANDWIDTH_KBPS,
        bandwidth_max = panel_core::VhostOptions::MAX_BANDWIDTH_KBPS,
        rate_min = panel_core::RateLimit::MIN_RPS,
        rate_max = panel_core::RateLimit::MAX_RPS,
        burst_max = panel_core::RateLimit::MAX_BURST,
        burst_default = panel_core::RateLimit::DEFAULT_BURST,
        conns_max = panel_core::RateLimit::MAX_CONNS,
        max_body = esc(&draft.max_body_mb),
        max_body_max = panel_core::VhostOptions::MAX_BODY_MB,
        timeout = esc(&draft.timeout_secs),
        timeout_min = panel_core::VhostOptions::MIN_TIMEOUT_SECS,
        timeout_max = panel_core::VhostOptions::MAX_TIMEOUT_SECS,
        submit = submit,
        // The tool row under the form. "Dateien" is first: it is the page an
        // operator needs most often, and it was the one page of a site without
        // a link anywhere in the panel.
        tools = match target {
            Some(slug) => format!(
                " · <a class=\"plain\" href=\"/sites/{}/files\">Dateien</a> \
                  · <a class=\"plain\" href=\"/sites/{}/logs\">Logs ansehen</a> \
                  · <a class=\"plain\" href=\"/sites/{}/check\">Domain prüfen</a> \
                  · <a class=\"plain\" href=\"/sites/{}/changes\">Änderungen</a> \
                  · <a class=\"plain\" href=\"/sites/{}/certificate\">Zertifikat ansehen</a> \
                  · <a class=\"plain\" href=\"/sites/{}/cron\">Cron-Jobs</a> \
                  · <a class=\"plain\" href=\"/sites/{}/php\">PHP</a> \
                  · <a class=\"plain\" href=\"/sites/{}/project\">Projekt</a> \
                  · <a class=\"plain\" href=\"/sites/{}/wordpress\">WordPress</a> \
                  · <a class=\"plain\" href=\"/sites/{}/sftp\">SFTP</a>",
                esc(slug),
                esc(slug),
                esc(slug),
                esc(slug),
                esc(slug),
                esc(slug),
                esc(slug),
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
        r#"<section class="card"><h2>Site löschen</h2>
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
        r#"<h2>Logs — {name}</h2>
<p class="muted"><code>{slug}</code> · <a class="plain" href="/sites/{slug}">bearbeiten</a>
 · <a class="plain" href="/sites/{slug}/deploy">deployen</a>
 · <a class="plain" href="{stats}">Statistik</a></p>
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
        stats = stats_href(&site.slug),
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
        r#"<h2>Logs — {name}</h2>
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

/// Statistics page of one site.
///
/// Every number comes from the access log nginx wrote — the panel keeps no
/// counter of its own, so this page can never disagree with what is in the file.
/// `truncated` and `missing` are shown as they are: a half-read log must not
/// look like a complete one.
pub fn site_stats(page: &Page<'_>, site: &Site, report: &SiteStatsReport) -> String {
    let slug = esc(&site.slug);
    let errors = report.client_errors + report.server_errors;
    let ratio = if report.requests == 0 {
        0.0
    } else {
        errors as f64 * 100.0 / report.requests as f64
    };
    let ratio_class = if ratio >= 5.0 {
        "bad"
    } else if ratio >= 1.0 {
        "warn"
    } else {
        ""
    };
    let per_request = match report.bytes.checked_div(report.requests) {
        Some(average) => human_bytes(average),
        None => "—".to_string(),
    };
    // The day list holds only the days that had entries, so the average is per
    // *active* day. Dividing by the window would turn "5 requests on 2 busy
    // days" into "0 per day" over a quiet month.
    let active_days = u64::try_from(report.days.len()).unwrap_or(1).max(1);
    let per_day = report.requests / active_days;

    let kpis = format!(
        r#"<section class="kpi">
<div class="card"><h2>Requests</h2><p class="value">{requests}</p>
<p class="muted">{per_day} pro aktivem Tag</p></div>
<div class="card"><h2>Fehlerquote</h2><p class="value {ratio_class}">{ratio:.1} %</p>
<p class="muted">{errors} von {requests} Antworten</p></div>
<div class="card"><h2>4xx</h2><p class="value">{client}</p>
<p class="muted">vom Client verursacht</p></div>
<div class="card"><h2>5xx</h2><p class="value">{server}</p>
<p class="muted">vom Site-Code verursacht</p></div>
<div class="card"><h2>Übertragen</h2><p class="value">{bytes}</p>
<p class="muted">{per_request} pro Request</p></div>
<div class="card"><h2>Crawler</h2><p class="value">{crawler} %</p>
<p class="muted">der Requests von Suchmaschinen</p></div>
</section>"#,
        requests = report.requests,
        per_day = per_day,
        ratio = ratio,
        ratio_class = ratio_class,
        errors = errors,
        client = report.client_errors,
        server = report.server_errors,
        bytes = human_bytes(report.bytes),
        per_request = per_request,
        crawler = report.crawler_share,
    );

    let note = if report.missing {
        "<p class=\"hint\">nginx hat für diese Site noch kein Access-Log geschrieben. \
         Die Datei entsteht mit dem ersten Request.</p>"
            .to_string()
    } else if report.requests == 0 {
        format!(
            "<p class=\"hint\">Keine auswertbaren Requests in den letzten {} Tagen.</p>",
            report.window_days
        )
    } else if report.truncated {
        format!(
            "<p class=\"hint\">Die Zahlen decken die letzten {} Tage ab; ältere Einträge \
             sind nicht enthalten.</p>",
            report.window_days
        )
    } else {
        format!(
            "<p class=\"hint\">Alle Einträge der Datei liegen in den letzten {} Tagen.</p>",
            report.window_days
        )
    };

    let skipped = if report.skipped > 0 {
        format!(
            "<p class=\"hint\">{} Zeilen entsprachen nicht dem kombinierten Log-Format und \
             wurden übersprungen.</p>",
            report.skipped
        )
    } else {
        String::new()
    };

    // The live window cannot answer "how much of the month is used" — that
    // number only exists in the stored history. A set allowance is worth the
    // one line that says where it lives.
    let quota = match site.quota_bytes {
        Some(bytes) => format!(
            "<p class=\"hint\">Monatliches Traffic-Kontingent: {}. Der Verbrauch im laufenden \
             Monat steht im <a class=\"plain\" href=\"/sites/{slug}/stats/history\">Verlauf</a> — \
             dieses Fenster reicht nicht bis zum Monatsanfang.</p>",
            human_bytes(bytes),
            slug = slug
        ),
        None => String::new(),
    };

    let body = format!(
        r#"<h2>Statistik — {name}</h2>
<p class="muted"><code>{slug}</code> · <a class="plain" href="/sites/{slug}">bearbeiten</a>
 · <a class="plain" href="/sites/{slug}/logs">Log ansehen</a>
 · <a class="plain" href="/sites/{slug}/stats/history">Verlauf</a>
 · <a class="plain" href="/sites/{slug}/stats?days={window}">Neu laden</a>
 · <a class="plain" href="/sites/{slug}/stats?days={window}&amp;format=csv">CSV</a></p>
{switch}
{note}
{quota}
{kpis}
{days_table}
{status_table}
{referrers_table}
{agents_table}
{not_found_table}
{paths_table}
{skipped}
<p class="muted">Datei <code>{path}</code> · {size}</p>
<p class="hint">Gezählt wird nur das Access-Log; das Panel führt keine eigenen Zähler.
Fehlerquote = 4xx und 5xx geteilt durch alle Antworten im Zeitfenster.</p>
<p class="hint">Besucher zählt das Panel je Tag als verschiedene Hashes: gebildet aus
Client-Adresse, Tag und Site und sofort wieder verworfen. Übertragen wird nur die
Anzahl je Tag, nie eine Adresse — ein Tag ohne Zählung bleibt leer.</p>
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        slug = slug,
        window = report.window_days,
        switch = stats_switch(&site.slug, report.window_days),
        note = note,
        quota = quota,
        kpis = kpis,
        days_table = stats_days_table(report),
        status_table = stats_status_table(report),
        referrers_table = stats_referrers_table(report),
        agents_table = stats_agents_table(report),
        not_found_table = stats_not_found_table(report),
        paths_table = stats_paths_table(report),
        skipped = skipped,
        path = esc(&report.path),
        size = human_bytes(report.file_bytes),
    );

    shell(page, &body)
}

/// The statistics page when the daemon could not count the log.
pub fn site_stats_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let body = format!(
        r#"<h2>Statistik — {name}</h2>
<div class="alert"><p>Der Daemon konnte das Access-Log nicht auswerten: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/stats">Erneut versuchen</a>
 · <a class="plain" href="/sites/{slug}/logs">Log ansehen</a>
 · <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
        slug = esc(&site.slug),
    );

    shell(page, &body)
}

/// The stored history of a site: one row per day that had traffic.
///
/// This page answers after logrotate has emptied the log, which is exactly the
/// question the live statistics cannot: "how did last month look?" Every number
/// is a count the daemon wrote; `missing` and an empty window are shown as they
/// are instead of as zeros.
pub fn site_stats_history(page: &Page<'_>, site: &Site, report: &SiteStatsHistoryReport) -> String {
    let slug = esc(&site.slug);
    let requests: u64 = report.days.iter().map(|day| day.requests).sum();
    let visitors: u64 = report.days.iter().map(|day| day.visitors).sum();
    let crawlers: u64 = report.days.iter().map(|day| day.crawler_hits).sum();
    let errors: u64 = report
        .days
        .iter()
        .map(|day| day.client_errors + day.server_errors)
        .sum();
    let bytes: u64 = report.days.iter().map(|day| day.bytes).sum();

    let active_days = u64::try_from(report.days.len()).unwrap_or(1).max(1);
    let per_day = requests / active_days;
    let ratio = if requests == 0 {
        0.0
    } else {
        errors as f64 * 100.0 / requests as f64
    };
    let ratio_class = if ratio >= 5.0 {
        "bad"
    } else if ratio >= 1.0 {
        "warn"
    } else {
        ""
    };
    let crawler_share = crawlers
        .saturating_mul(100)
        .checked_div(requests)
        .unwrap_or(0);

    let kpis = format!(
        r#"<section class="kpi">
<div class="card"><h2>Requests</h2><p class="value">{requests}</p>
<p class="muted">{active} aktive Tage im Fenster</p></div>
<div class="card"><h2>Ø pro aktivem Tag</h2><p class="value">{per_day}</p>
<p class="muted">Tage ohne Traffic zählen nicht mit</p></div>
<div class="card"><h2>Besucher</h2><p class="value">{visitors}</p>
<p class="muted">Summe der Tageswerte, keine Adressen</p></div>
<div class="card"><h2>Fehlerquote</h2><p class="value {ratio_class}">{ratio:.1} %</p>
<p class="muted">{errors} von {requests} Antworten</p></div>
<div class="card"><h2>Crawler</h2><p class="value">{share} %</p>
<p class="muted">{crawlers} Zugriffe von Suchmaschinen</p></div>
<div class="card"><h2>Übertragen</h2><p class="value">{bytes}</p>
<p class="muted">Antwortkörper im Fenster</p></div>
{busiest}
{quota}
</section>"#,
        requests = requests,
        active = active_days,
        per_day = per_day,
        visitors = visitors,
        ratio = ratio,
        ratio_class = ratio_class,
        errors = errors,
        share = crawler_share,
        crawlers = crawlers,
        bytes = human_bytes(bytes),
        busiest = history_busiest_card(report),
        quota = history_quota_card(site, report),
    );

    let note = if report.missing {
        format!(
            "<p class=\"hint\">Für diese Site hat der Daemon noch keine Tageswerte gespeichert. \
             Er zählt das Access-Log alle {} Minuten und legt den ersten Tag mit dem ersten \
             Request an.</p>",
            report.interval_secs / 60
        )
    } else if report.days.is_empty() {
        format!(
            "<p class=\"hint\">Im Fenster von {} liegen keine gespeicherten Tage. Gespeichert \
             sind {} Tage insgesamt.</p>",
            stats_label(report.window_days),
            report.stored_days
        )
    } else {
        format!(
            "<p class=\"hint\">Gespeichert sind {} Tage; dieses Fenster zeigt die letzten {} \
             Kalendertage ab dem neuesten gespeicherten Tag. Der Daemon rechnet alle {} Minuten \
             nach und ersetzt einen Tag, statt ihn doppelt zu zählen.</p>",
            report.stored_days,
            stats_label(report.window_days),
            report.interval_secs / 60
        )
    };

    let body = format!(
        r#"<h2>Verlauf — {name}</h2>
<p class="muted"><code>{slug}</code> · <a class="plain" href="/sites/{slug}">bearbeiten</a>
 · <a class="plain" href="/sites/{slug}/stats">Live-Statistik</a>
 · <a class="plain" href="/sites/{slug}/stats/history?days={window}">Neu laden</a>
 · <a class="plain" href="/sites/{slug}/stats/history?days={window}&amp;format=csv">CSV</a></p>
{switch}
{note}
{kpis}
{quota_note}
{table}
<p class="muted">Datei <code>{path}</code> · Aufbewahrung {retention} Tage</p>
<p class="hint">Der Verlauf entsteht aus demselben Access-Log wie die Live-Statistik, wird aber
gespeichert: logrotate kann die Datei leeren, ohne dass die Zahlen verschwinden. Gespeichert
werden ausschließlich Zähler — Requests, Bytes, Fehler, Crawler-Zugriffe und die Anzahl
verschiedener Besucher je Tag, nie eine Adresse und nie ein Hash.</p>
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        slug = slug,
        window = report.window_days,
        switch = history_switch(&site.slug, report.window_days),
        note = note,
        kpis = kpis,
        quota_note = history_quota_drift(site, report),
        table = history_days_table(report),
        path = esc(&report.path),
        retention = report.retention_days,
    );

    shell(page, &body)
}

/// The monthly allowance as a KPI card, or nothing when none is set.
///
/// The month is summed by the daemon (`report.month_bytes`), the limit comes
/// from the daemon's own copy or — when that copy is missing — from the
/// database row. More than 100 % stays visible: a site that overshot by 40 %
/// is a different conversation than one at 101 %.
fn history_quota_card(site: &Site, report: &SiteStatsHistoryReport) -> String {
    let Some(quota) = report.quota_bytes.or(site.quota_bytes) else {
        return String::new();
    };

    let share = report
        .month_bytes
        .saturating_mul(100)
        .checked_div(quota)
        .unwrap_or(0);
    let class = if share >= 100 {
        "bad"
    } else if share >= 80 {
        "warn"
    } else {
        ""
    };
    let month = if report.month.is_empty() {
        "—".to_string()
    } else {
        report.month.clone()
    };
    let days = match report.month_days {
        1 => "1 gespeicherter Tag".to_string(),
        days => format!("{days} gespeicherte Tage"),
    };

    format!(
        r#"<div class="card"><h2>Kontingent {month}</h2><p class="value {class}">{share} %</p>
<p class="muted">{used} von {quota} · {days}</p></div>"#,
        month = esc(&month),
        share = share,
        used = human_bytes(report.month_bytes),
        quota = human_bytes(quota),
    )
}

/// A hint when the stored limit and the daemon's copy do not match.
///
/// Two copies exist on purpose (the daemon never opens `panel.db`), and they
/// only drift when the last save never reached the daemon. Showing the
/// difference is the point; silently preferring one of them would hide a site
/// whose alarm is watching another number than the form shows.
fn history_quota_drift(site: &Site, report: &SiteStatsHistoryReport) -> String {
    match (site.quota_bytes, report.quota_bytes) {
        (Some(stored), Some(daemon)) if stored == daemon => String::new(),
        (None, None) => String::new(),
        (stored, daemon) => {
            let show = |value: Option<u64>| match value {
                Some(bytes) => human_bytes(bytes),
                None => "unbegrenzt".to_string(),
            };
            format!(
                "<p class=\"hint\">Im Formular steht {stored}, der Daemon kennt {daemon}. \
                 Ein Speichern der Site bringt beide auf denselben Stand; bis dahin \
                 rechnet die Benachrichtigung mit der Zahl des Daemons.</p>",
                stored = show(stored),
                daemon = show(daemon),
            )
        }
    }
}

/// The day with the most requests, as a seventh KPI card.
fn history_busiest_card(report: &SiteStatsHistoryReport) -> String {
    match report.days.iter().max_by_key(|day| day.requests) {
        Some(day) => format!(
            r#"<div class="card"><h2>Bester Tag</h2><p class="value">{hits}</p>
<p class="muted"><code>{day}</code></p></div>"#,
            hits = day.requests,
            day = esc(&day.day),
        ),
        None => String::new(),
    }
}

/// The history page when the daemon could not read the stored file.
pub fn site_stats_history_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let body = format!(
        r#"<h2>Verlauf — {name}</h2>
<div class="alert"><p>Der Daemon konnte den gespeicherten Verlauf nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/stats/history">Erneut versuchen</a>
 · <a class="plain" href="/sites/{slug}/stats">Live-Statistik</a>
 · <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
        slug = esc(&site.slug),
    );

    shell(page, &body)
}

/// Switcher for the history window; the current one is plain text.
fn history_switch(slug: &str, window: u32) -> String {
    let slug = esc(slug);
    let links: Vec<String> = SITE_HISTORY_WINDOWS
        .iter()
        .map(|days| {
            let label = stats_label(*days);
            if *days == window {
                format!("<strong>{label}</strong>")
            } else {
                format!(
                    "<a class=\"plain\" href=\"/sites/{slug}/stats/history?days={days}\">{label}</a>"
                )
            }
        })
        .collect();

    format!("<p class=\"ranges\">{}</p>", links.join(""))
}

/// One row per stored day, oldest first, with a bar relative to the busiest day.
fn history_days_table(report: &SiteStatsHistoryReport) -> String {
    if report.days.is_empty() {
        return String::new();
    }

    let busiest = report
        .days
        .iter()
        .map(|day| day.requests)
        .max()
        .unwrap_or(0);
    let rows: String = report
        .days
        .iter()
        .map(|day| {
            // A day whose site answered with a server error is the one to look
            // at; its bar turns amber, the numbers stay readable either way.
            let class = if day.server_errors > 0 { "warn" } else { "" };
            let crawler_share = day
                .crawler_hits
                .saturating_mul(100)
                .checked_div(day.requests)
                .unwrap_or(0);
            format!(
                r#"<tr><td><code>{day}</code></td>
<td class="num">{requests}</td>
<td class="num">{visitors}</td>
<td class="num">{client}</td>
<td class="num">{server}</td>
<td class="num">{crawler} %</td>
<td class="num">{bytes}</td>
<td>{meter}</td></tr>"#,
                day = esc(&day.day),
                requests = day.requests,
                visitors = day.visitors,
                client = day.client_errors,
                server = day.server_errors,
                crawler = crawler_share,
                bytes = human_bytes(day.bytes),
                meter = meter(day.requests, busiest, class),
            )
        })
        .collect();

    format!(
        r#"<table><thead><tr><th>Tag</th><th class="num">Requests</th>
<th class="num">Besucher</th><th class="num">4xx</th><th class="num">5xx</th>
<th class="num">Crawler</th><th class="num">Bytes</th><th>Verlauf</th></tr></thead>
<tbody>{rows}</tbody></table>"#
    )
}

/// Link to the statistics page of a site, kept free of markup.
pub(crate) fn stats_href(slug: &str) -> String {
    format!("/sites/{slug}/stats")
}

/// Label of a day window: "1 Tag", "7 Tage", "30 Tage".
fn stats_label(days: u32) -> String {
    if days == 1 {
        "1 Tag".to_string()
    } else {
        format!("{days} Tage")
    }
}

/// Switcher for the day window; the current one is plain text.
fn stats_switch(slug: &str, window: u32) -> String {
    let slug = esc(slug);
    let links: Vec<String> = SITE_STATS_WINDOWS
        .iter()
        .map(|days| {
            let label = stats_label(*days);
            if *days == window {
                format!("<strong>{label}</strong>")
            } else {
                format!("<a class=\"plain\" href=\"/sites/{slug}/stats?days={days}\">{label}</a>")
            }
        })
        .collect();

    format!("<p class=\"ranges\">{}</p>", links.join(""))
}

/// Share of a value of the maximum, for the width of a bar.
///
/// A non-zero value always gets at least two percent: a single request on a
/// quiet day must stay visible instead of collapsing into a one-pixel line.
fn bar_width(value: u64, max: u64) -> u32 {
    if max == 0 || value == 0 {
        return 0;
    }
    let percent = (value.saturating_mul(100) / max).clamp(2, 100);
    u32::try_from(percent).unwrap_or(100)
}

/// A bar relative to the busiest row, in a table cell.
fn meter(value: u64, max: u64, class: &str) -> String {
    format!(
        r#"<div class="meter"><span class="{class}" style="width:{width}%"></span></div>"#,
        class = class,
        width = bar_width(value, max),
    )
}

/// Visitors of one day, if the daemon counted any.
fn day_visitors(report: &SiteStatsReport, day: &str) -> Option<u64> {
    report
        .unique_visitors
        .iter()
        .find(|entry| entry.day == day)
        .map(|entry| entry.visitors)
}

/// Requests per day: numbers plus a bar relative to the busiest day.
fn stats_days_table(report: &SiteStatsReport) -> String {
    if report.days.is_empty() {
        return String::new();
    }

    let busiest = report
        .days
        .iter()
        .map(|day| day.requests)
        .max()
        .unwrap_or(0);
    let rows: String = report
        .days
        .iter()
        .map(|day| {
            // A day with 5xx is the one an operator has to look at, so its bar
            // turns amber; the numbers themselves are always visible.
            let class = if day.server_errors > 0 { "warn" } else { "" };
            // A day whose visitors were not counted (`None`) stays empty instead
            // of claiming zero: the column is a count of hashes, and "no data"
            // is a different statement.
            let visitors = match day_visitors(report, &day.day) {
                Some(visitors) => visitors.to_string(),
                None => "—".to_string(),
            };
            format!(
                r#"<tr><td><code>{day}</code></td>
<td class="num">{requests}</td>
<td class="num">{visitors}</td>
<td class="num">{client}</td>
<td class="num">{server}</td>
<td class="num">{bytes}</td>
<td>{meter}</td></tr>"#,
                day = esc(&day.day),
                requests = day.requests,
                visitors = visitors,
                client = day.client_errors,
                server = day.server_errors,
                bytes = human_bytes(day.bytes),
                meter = meter(day.requests, busiest, class),
            )
        })
        .collect();

    format!(
        r#"<table><thead><tr><th>Tag</th><th class="num">Requests</th>
<th class="num">Besucher</th><th class="num">4xx</th><th class="num">5xx</th>
<th class="num">Bytes</th><th>Verlauf</th></tr></thead>
<tbody>{rows}</tbody></table>"#
    )
}

/// The most requested URLs of the window.
fn stats_paths_table(report: &SiteStatsReport) -> String {
    if report.top_paths.is_empty() {
        return String::new();
    }

    let rows: String = report
        .top_paths
        .iter()
        .map(|entry| {
            format!(
                "<tr><td><code>{path}</code></td><td class=\"num\">{hits}</td></tr>",
                path = esc(&entry.path),
                hits = entry.hits,
            )
        })
        .collect();

    format!(
        r#"<h3 style="font-size:1rem">Top-Pfade</h3>
<table><thead><tr><th>Pfad</th><th class="num">Treffer</th></tr></thead>
<tbody>{rows}</tbody></table>"#
    )
}

/// Requests per status class, with the share as a bar.
fn stats_status_table(report: &SiteStatsReport) -> String {
    if report.requests == 0 {
        return String::new();
    }

    let labels = ["1xx", "2xx", "3xx", "4xx", "5xx"];
    let busiest = report.status_classes.iter().copied().max().unwrap_or(0);
    let mut rows = String::new();
    for (index, label) in labels.iter().enumerate() {
        let count = report.status_classes[index];
        // 4xx and 5xx are the rows somebody opened this page for.
        let class = match index {
            3 => "warn",
            4 => "bad",
            _ => "",
        };
        let share = count
            .saturating_mul(100)
            .checked_div(report.requests)
            .unwrap_or(0);
        rows.push_str(&format!(
            r#"<tr><td><code>{label}</code></td>
<td class="num">{count}</td>
<td class="num">{share} %</td>
<td>{meter}</td></tr>"#,
            label = label,
            count = count,
            share = share,
            meter = meter(count, busiest, class),
        ));
    }

    format!(
        r#"<h3 style="font-size:1rem">Statusklassen</h3>
<table><thead><tr><th>Klasse</th><th class="num">Antworten</th>
<th class="num">Anteil</th><th>Verlauf</th></tr></thead>
<tbody>{rows}</tbody></table>"#
    )
}

/// Where the requests came from, by referrer host.
fn stats_referrers_table(report: &SiteStatsReport) -> String {
    if report.top_referrers.is_empty() {
        return String::new();
    }

    let busiest = report
        .top_referrers
        .iter()
        .map(|entry| entry.hits)
        .max()
        .unwrap_or(0);
    let rows: String = report
        .top_referrers
        .iter()
        .map(|entry| {
            format!(
                r#"<tr><td>{source}</td><td class="num">{hits}</td>
<td>{meter}</td></tr>"#,
                source = esc(&entry.source),
                hits = entry.hits,
                meter = meter(entry.hits, busiest, ""),
            )
        })
        .collect();

    format!(
        r#"<h3 style="font-size:1rem">Herkunft</h3>
<table><thead><tr><th>Referrer</th><th class="num">Requests</th>
<th>Verlauf</th></tr></thead><tbody>{rows}</tbody></table>"#
    )
}

/// Which clients made the requests, and how much of the traffic crawled.
fn stats_agents_table(report: &SiteStatsReport) -> String {
    if report.top_agents.is_empty() {
        return String::new();
    }

    let busiest = report
        .top_agents
        .iter()
        .map(|agent| agent.hits)
        .max()
        .unwrap_or(0);
    let rows: String = report
        .top_agents
        .iter()
        .map(|agent| {
            let badge = if agent.crawler {
                " <span class=\"badge\">Crawler</span>"
            } else {
                ""
            };
            format!(
                r#"<tr><td>{label}{badge}</td><td class="num">{hits}</td>
<td>{meter}</td></tr>"#,
                label = esc(&agent.label),
                badge = badge,
                hits = agent.hits,
                meter = meter(agent.hits, busiest, ""),
            )
        })
        .collect();

    format!(
        r#"<h3 style="font-size:1rem">Clients <span class="muted">· {share} % der Requests von Crawlern</span></h3>
<table><thead><tr><th>Client</th><th class="num">Requests</th>
<th>Verlauf</th></tr></thead><tbody>{rows}</tbody></table>"#,
        share = report.crawler_share,
    )
}

/// The URLs that answered 404 — the list a broken link shows up in.
fn stats_not_found_table(report: &SiteStatsReport) -> String {
    if report.top_not_found.is_empty() {
        return String::new();
    }

    let rows: String = report
        .top_not_found
        .iter()
        .map(|entry| {
            format!(
                "<tr><td><code>{path}</code></td><td class=\"num\">{hits}</td></tr>",
                path = esc(&entry.path),
                hits = entry.hits,
            )
        })
        .collect();

    format!(
        r#"<h3 style="font-size:1rem">Nicht gefunden</h3>
<table><thead><tr><th>Pfad</th><th class="num">404</th></tr></thead>
<tbody>{rows}</tbody></table>"#
    )
}

/// Form values of the cron form, echoed back after a rejected save.
#[derive(Debug, Default, Clone)]
pub struct CronDraft {
    pub name: String,
    pub schedule: String,
    pub command: String,
}

/// One row of the job table; the remove control is a POST, never a link.
fn cron_row(
    job: &panel_ipc::CronJobReport,
    state: Option<&panel_ipc::CronJobStateReport>,
    slug: &str,
    csrf: &str,
    can_write: bool,
) -> String {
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
         <td>{verdict}</td><td><code>{command}</code></td><td class=\"row-actions\">{action}</td></tr>",
        name = esc(&job.name),
        schedule = esc(&job.schedule),
        verdict = cron_verdict(state),
        command = esc(&job.command),
        action = action,
    )
}

/// What the last run of one job did, as one short phrase.
///
/// The colour is always accompanied by the word: "ok", "Exit 1", "läuft",
/// "abgebrochen". `None` means the daemon sent no state for this job (an old
/// daemon, a page rendered from a partial answer) — the row then stays silent
/// instead of guessing.
fn cron_verdict(state: Option<&panel_ipc::CronJobStateReport>) -> String {
    let Some(state) = state else {
        return "<span class=\"muted\">—</span>".to_string();
    };

    if let Some(secs) = state.running_for_secs {
        return format!(
            "<span class=\"tone-warn\">läuft</span> seit {}",
            human_uptime(secs.max(0) as u64)
        );
    }
    if state.aborted {
        return "<span class=\"tone-bad\">abgebrochen</span> ohne Endmeldung".to_string();
    }
    let Some(run) = &state.last else {
        return "<span class=\"muted\">noch kein Lauf</span>".to_string();
    };

    let (class, label) = if run.code == 0 {
        ("tone-ok", "ok".to_string())
    } else {
        ("tone-bad", format!("Exit {}", run.code))
    };
    let age = state
        .last_age_secs
        .map(|secs| format!(" · vor {}", human_uptime(secs.max(0) as u64)))
        .unwrap_or_default();

    format!("<span class=\"{class}\">{label}</span>{age}")
}

/// The last recorded runs, newest at the bottom.
///
/// Cron itself only mails output; the rendered line appends one
/// `kodimans-exit=…` line per run, and this table is that line, reversed. An
/// empty list means "nothing recorded yet" — not "nothing ran".
fn cron_runs_table(runs: &[CronRunReport]) -> String {
    if runs.is_empty() {
        return "<p class=\"hint\">Noch keine Läufe protokolliert — die Zeile schreibt ihr \
                Ergebnis erst ab dem nächsten Lauf.</p>"
            .to_string();
    }

    let mut rows = String::new();
    for run in runs {
        let (class, label) = if run.code == 0 {
            ("ok", "ok".to_string())
        } else {
            ("bad", format!("Exit {}", run.code))
        };
        let duration = run
            .duration_secs
            .map(|secs| human_uptime(secs.max(0) as u64))
            .unwrap_or_else(|| "—".to_string());
        rows.push_str(&format!(
            "<tr><td>{at}</td><td><code>{name}</code></td><td class=\"{class}\">{label}</td>\
             <td>{duration}</td></tr>\n",
            at = if run.at.is_empty() {
                "<span class=\"muted\">—</span>".to_string()
            } else {
                esc(&run.at)
            },
            name = esc(&run.name),
            class = class,
            label = esc(&label),
            duration = duration,
        ));
    }

    format!(
        "<table>\n<thead><tr><th>Zeit (UTC)</th><th>Job</th><th>Ergebnis</th><th>Dauer</th></tr></thead>\n\
         <tbody>{rows}</tbody>\n</table>"
    )
}

/// Everything around the job table that is not the job list itself.
///
/// Bundled so that `site_cron` keeps a readable signature: the runs come from a
/// second daemon call, `draft` carries a rejected save back into the form.
pub struct CronExtra<'a> {
    pub runs: &'a [CronRunReport],
    pub flash: Option<&'a Flash<'a>>,
    pub error: Option<&'a str>,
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
    extra: CronExtra<'_>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match extra.error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let mut rows = String::new();
    for job in &report.jobs {
        let state = report.states.iter().find(|state| state.name == job.name);
        rows.push_str(&cron_row(job, state, &site.slug, &csrf, can_write));
    }
    let table = if report.jobs.is_empty() {
        "<p class=\"hint\">Diese Site hat noch keine Cron-Jobs.</p>".to_string()
    } else {
        format!(
            "<table>\n<thead><tr><th>Name</th><th>Zeitplan</th><th>Letzter Lauf</th>\
             <th>Befehl</th><th></th></tr></thead>\n<tbody>{rows}</tbody>\n</table>"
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
        r#"{hint}<h2>Cron — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/deploy">deployen</a> ·
 <a class="plain" href="/sites/{slug}/logs">Logs</a> ·
 <a class="plain" href="/sites/{slug}/certificate">Zertifikat</a></p>
{flash}
{alert}
<p class="muted">Datei <code>{path}</code> · Benutzer <code>{user}</code> · Log <code>{log}</code></p>
{table}
<p class="hint"><b>Letzter Lauf</b> kommt aus dem Log, nicht aus der Datei: Vor jedem Lauf
schreibt der Wrapper <code>kodimans-start=…</code>, danach <code>kodimans-exit=…</code>.
„läuft“ heißt, dass die Sperre des Jobs noch gehalten wird; ein Lauf, der länger dauert als
sein Zeitplan, wird deshalb nicht doppelt gestartet. „abgebrochen“ heißt: ein Start ohne Ende
und ohne Sperre — der Prozess wurde beendet.</p>
<h3 style="font-size:1rem">Letzte Läufe</h3>
{runs}
{form}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        hint = cron_failure_hint(report),
        name = esc(&site.name),
        flash = flash_block(extra.flash),
        alert = alert,
        path = esc(&report.path),
        user = esc(&report.user),
        log = esc(&report.log),
        table = table,
        runs = cron_runs_table(extra.runs),
        form = form,
    );

    shell(page, &body)
}

/// The same threshold the daemon's notification uses: one failure can be a
/// deploy in the middle, two in a row is a broken job.
const CRON_ALERT_FAILURES: u32 = 2;

/// One line above the table for every job that failed twice in a row.
///
/// The page says it without a notification channel configured, and the daemon
/// says it without anyone opening the page; both read the same log lines.
fn cron_failure_hint(report: &CronListReport) -> String {
    let failed: Vec<String> = report
        .states
        .iter()
        .filter(|state| state.failures >= CRON_ALERT_FAILURES)
        .map(|state| {
            format!(
                "<code>{}</code> ({} mal in Folge)",
                esc(&state.name),
                state.failures
            )
        })
        .collect();

    if failed.is_empty() {
        return String::new();
    }

    format!(
        "<div class=\"alert\"><p>Diese Jobs scheitern in Folge: {}. Die Ausgabe steht im Log \
         oben; zwei Fehlschläge in Folge lösen zusätzlich eine Benachrichtigung aus.</p></div>\n",
        failed.join(", ")
    )
}

/// Draft of the system-cron form, so a rejected save keeps its values.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SystemCronDraft {
    pub name: String,
    pub schedule: String,
    pub kind: String,
    pub target: String,
}

/// `/cron`: the host-wide job file, run as root.
pub fn system_cron(
    page: &Page<'_>,
    report: &SystemCronReport,
    can_write: bool,
    draft: &SystemCronDraft,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let mut rows = String::new();
    for job in &report.jobs {
        let remove = if can_write {
            format!(
                r#"<form class="inline" method="post" action="/cron/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="name" value="{name}">
<button type="submit">Entfernen</button>
</form>"#,
                name = esc(&job.name),
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td><code>{name}</code></td><td>{schedule}</td><td>{kind}</td>\
             <td><code>{command}</code></td><td class=\"actions\">{remove}</td></tr>\n",
            name = esc(&job.name),
            schedule = esc(&job.schedule),
            kind = esc(system_kind_label(&job.kind)),
            command = esc(&job.command),
        ));
    }

    let table = if report.jobs.is_empty() {
        "<p class=\"hint\">Keine System-Jobs. Backup- und Dump-Jobs brauchen root und gehören \
         deshalb hierher, nicht in die Cron-Datei einer Site.</p>"
            .to_string()
    } else {
        format!(
            "<table>\n<thead><tr><th>Name</th><th>Zeitplan</th><th>Typ</th><th>Befehl</th>\
             <th></th></tr></thead>\n<tbody>{rows}</tbody>\n</table>"
        )
    };

    let form = if can_write {
        let kinds = [
            option("shell", "Shell-Befehl", draft_kind(draft)),
            option("dump", "Datenbank-Dump", draft_kind(draft)),
            option("backup", "Backup-Lauf", draft_kind(draft)),
        ]
        .concat();

        format!(
            r#"<h3 style="font-size:1rem">Job hinzufügen oder ersetzen</h3>
<form class="stacked" method="post" action="/cron/save">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Name
    <input type="text" name="name" value="{name}" required placeholder="db-nightly"
           autocapitalize="none" spellcheck="false">
  </label>
  <label>Zeitplan (Minute Stunde Tag Monat Wochentag)
    <input type="text" name="schedule" value="{schedule}" required placeholder="0 3 * * *"
           autocapitalize="none" spellcheck="false">
  </label>
  <label>Typ
    <select name="kind">{kinds}</select>
  </label>
  <label>Ziel (Shell: Befehl · Dump: Site-Slug · Backup: leer)
    <input type="text" name="target" value="{target}"
           placeholder="demo" spellcheck="false" autocapitalize="none">
  </label>
  <button type="submit">Job speichern</button>
</form>
<p class="hint">Die Jobs laufen als <code>root</code>, deshalb dürfen sie nur Admins ändern.
Ein Dump schreibt <code>mysqldump</code> nach <code>{dumps}</code>, ein Backup startet
<code>panel-backup.service</code>. Ein vorhandener Name wird ersetzt. Nach jedem Lauf steht
eine Zeile mit dem Exit-Code im Log <code>{log}</code>.</p>"#,
            csrf = csrf,
            name = esc(draft.name.trim()),
            schedule = esc(draft.schedule.trim()),
            kinds = kinds,
            target = esc(&draft.target),
            dumps = esc(&report.path.replace("kodimans-system", "…/dumps")),
            log = esc(&report.log),
        )
    } else {
        "<p class=\"hint\">System-Jobs ändern nur Admins.</p>".to_string()
    };

    let body = format!(
        r#"<h2>Cron (System)</h2>
{flash}
{alert}
<p class="muted">Datei <code>{path}</code> · Log <code>{log}</code> · Benutzer <code>root</code></p>
{table}
<h3 style="font-size:1rem">Letzte Läufe</h3>
{runs}
{form}
"#,
        flash = flash_block(flash),
        alert = alert,
        path = esc(&report.path),
        log = esc(&report.log),
        table = table,
        runs = cron_runs_table(&report.runs),
        form = form,
    );

    shell(page, &body)
}

fn draft_kind(draft: &SystemCronDraft) -> &str {
    match draft.kind.trim() {
        "" => "shell",
        other => other,
    }
}

/// German label of a job kind; an unknown value is shown as it came.
fn system_kind_label(kind: &str) -> &str {
    match kind {
        "shell" => "Shell",
        "dump" => "Dump",
        "backup" => "Backup",
        other => other,
    }
}

/// The system-cron page when the daemon could not answer.
pub fn system_cron_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Cron (System)</h2>
<div class="alert"><p>Der Daemon konnte die Cron-Jobs nicht lesen: {message}</p></div>
<p><a class="plain" href="/cron">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// The cron page when the daemon refused to report the jobs.
pub fn site_cron_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>Cron — {name}</h2>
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
    /// The forwarding form: public port, protocol, target and target port.
    pub forward_port: String,
    pub forward_proto: String,
    pub forward_to: String,
    pub forward_to_port: String,
    pub forward_iface: String,
    /// `MASQUERADE` is on unless the operator switches it off, because the
    /// common case is a target behind this server.
    pub forward_masquerade: bool,
}

impl FirewallDraft {
    /// A draft whose forwarding form starts with the useful defaults.
    pub fn new() -> Self {
        Self {
            forward_proto: "tcp".to_string(),
            forward_masquerade: true,
            ..Self::default()
        }
    }
}

fn firewall_action_label(code: &str) -> &'static str {
    match code {
        "allow" => "erlauben",
        "deny" => "blockieren",
        "limit" => "limitieren",
        _ => "?",
    }
}

fn firewall_target_text(port: Option<u16>, proto: &str) -> String {
    match port {
        // A portless rule covers every port of one source; the table says it
        // instead of printing an empty cell.
        None => "alle Ports".to_string(),
        Some(port) if proto == "any" => port.to_string(),
        Some(port) => format!("{port}/{proto}"),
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
            port = rule.port.map(|port| port.to_string()).unwrap_or_default(),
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
    <input type="text" name="port" value="{port}" placeholder="443"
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
Bleibt der Port leer, gilt die Regel für <em>alle</em> Ports dieser Quelle
(<code>ufw deny from 203.0.113.7</code>) — das braucht zwingend eine Quelle, und das
Protokoll ist dann TCP+UDP. Eine solche Regel sperrt eine Adresse überall, auch SSH.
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
        r#"<h2>Firewall</h2>
{flash}
{alert}
<section class="card">
<h2>Status</h2>
{state_text}
{defaults}
{toggle}
</section>
{ping}
<h3 style="font-size:1rem">Vom Panel verwaltete Regeln</h3>
{table}
{unmanaged}
{forward}
{form}
"#,
        flash = flash_block(flash),
        alert = alert,
        state_text = state_text,
        defaults = defaults,
        toggle = toggle,
        ping = firewall_ping_card(report, &csrf, can_write),
        table = table,
        unmanaged = unmanaged,
        forward = firewall_forward_card(report, &csrf, can_write, draft),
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

fn draft_forward_proto(draft: &FirewallDraft) -> &str {
    match draft.forward_proto.trim() {
        "" => "tcp",
        other => other,
    }
}

/// Der Ping-Schalter.
///
/// Steht nicht in `ufw status`: der Daemon schreibt ihn in einen verwalteten
/// Block in `/etc/ufw/before.rules`, weil `ufw` für ICMP-Politik keine wirksame
/// Regel kennt — sein ACCEPT für `echo-request` steht in `ufw-before-input`,
/// also vor der Kette, in die `ufw deny icmp` schreibt.
fn firewall_ping_card(report: &FirewallReport, csrf: &str, can_write: bool) -> String {
    if !report.available {
        return String::new();
    }

    let state = if !report.before_rules {
        "<p class=\"hint\"><code>/etc/ufw/before.rules</code> fehlt auf diesem Server. \
         Ohne die Datei lassen sich weder Ping noch Weiterleitung schalten.</p>"
            .to_string()
    } else if report.icmp_echo_request {
        "<p><strong>antwortet auf Ping</strong> — <code>ufw</code>'s Standard.</p>".to_string()
    } else {
        "<p><strong>verwirft Ping</strong> — eingehende <code>echo-request</code> werden \
         verworfen; <code>destination-unreachable</code>, <code>time-exceeded</code>, \
         <code>parameter-problem</code> und <code>echo-reply</code> bleiben erlaubt, sonst \
         bricht die Pfad-MTU-Erkennung.</p>"
            .to_string()
    };

    let form = if can_write && report.before_rules {
        let (target, label) = if report.icmp_echo_request {
            ("off", "Ping abschalten")
        } else {
            ("on", "Ping erlauben")
        };
        format!(
            r#"<form class="inline" method="post" action="/firewall/icmp">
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

    format!(
        "<section class=\"card\">\n<h2>Ping</h2>\n{state}\n{form}\n</section>",
        state = state,
        form = form
    )
}

/// Die Weiterleitungen: Tabelle, Entfernen-Knöpfe und das Formular.
fn firewall_forward_card(
    report: &FirewallReport,
    csrf: &str,
    can_write: bool,
    draft: &FirewallDraft,
) -> String {
    if !report.available {
        return String::new();
    }

    let mut rows = String::new();
    for rule in &report.forwards {
        let masquerade = if rule.masquerade {
            "ja"
        } else {
            "<span class=\"muted\">nein</span>"
        };
        let iface = match &rule.iface {
            Some(iface) => format!("<code>{}</code>", esc(iface)),
            None => "<span class=\"muted\">alle</span>".to_string(),
        };
        let control = if can_write {
            format!(
                r#"<form method="post" action="/firewall/forward/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="proto" value="{proto}">
<input type="hidden" name="port" value="{port}">
<input type="hidden" name="to_port" value="{to_port}">
<button class="link" type="submit">Entfernen</button>
</form>"#,
                csrf = csrf,
                proto = esc(&rule.proto),
                port = rule.port,
                to_port = rule.to_port,
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td><code>{port}/{proto}</code></td><td><code>{to}:{to_port}</code></td>\n\
             <td>{masquerade}</td><td>{iface}</td><td class=\"row-actions\">{control}</td></tr>",
            port = rule.port,
            proto = esc(&rule.proto),
            to = esc(&rule.to),
            to_port = rule.to_port,
            masquerade = masquerade,
            iface = iface,
            control = control,
        ));
    }

    let table = if report.forwards.is_empty() {
        "<p class=\"hint\">Keine Weiterleitung.</p>".to_string()
    } else {
        format!(
            "<table>\n<thead><tr><th>Port</th><th>Ziel</th><th>MASQUERADE</th>\
             <th>Schnittstelle</th><th></th></tr></thead>\n<tbody>{rows}</tbody>\n</table>"
        )
    };

    let form = if can_write && report.before_rules {
        let protos = [
            option("tcp", "TCP", draft_forward_proto(draft)),
            option("udp", "UDP", draft_forward_proto(draft)),
        ]
        .concat();
        let checked = if draft.forward_masquerade {
            " checked"
        } else {
            ""
        };
        format!(
            r#"<h3 style="font-size:1rem">Port weiterleiten</h3>
<form class="stacked" method="post" action="/firewall/forward/add">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Öffentlicher Port
    <input type="text" name="port" value="{port}" placeholder="8080"
           inputmode="numeric" autocomplete="off">
  </label>
  <label>Protokoll
    <select name="proto">{protos}</select>
  </label>
  <label>Ziel-Adresse (intern)
    <input type="text" name="to" value="{to}" placeholder="10.0.0.5"
           autocapitalize="none" spellcheck="false" autocomplete="off">
  </label>
  <label>Ziel-Port
    <input type="text" name="to_port" value="{to_port}" placeholder="80"
           inputmode="numeric" autocomplete="off">
  </label>
  <label>Eingangsschnittstelle (leer = alle)
    <input type="text" name="iface" value="{iface}" placeholder="eth0"
           autocapitalize="none" spellcheck="false" autocomplete="off">
  </label>
  <label class="check">
    <input type="checkbox" name="masquerade" value="1"{checked}>
    Quell-Adresse umschreiben (MASQUERADE)
  </label>
  <button type="submit">Weiterleitung speichern</button>
</form>
<p class="hint">Der Daemon lehnt Loopback, Multicast und Link-Local als Ziel ab — die
Metadaten-Schnittstelle <code>169.254.169.254</code> wäre sonst aus dem Internet
erreichbar. MASQUERADE braucht es, wenn das Ziel den Client nicht selbst erreicht;
im selben Netz schaltet man es besser aus. Für die Weiterleitung setzt das Panel
<code>net/ipv4/ip_forward=1</code> in <code>/etc/ufw/sysctl.conf</code>.</p>"#,
            csrf = csrf,
            protos = protos,
            port = esc(draft.forward_port.trim()),
            to = esc(draft.forward_to.trim()),
            to_port = esc(draft.forward_to_port.trim()),
            iface = esc(draft.forward_iface.trim()),
            checked = checked,
        )
    } else {
        String::new()
    };

    format!(
        r#"<section class="card">
<h2>Port-Weiterleitung</h2>
<p class="hint">Das Panel schreibt die Regeln in einen verwalteten Block in
<code>/etc/ufw/before.rules</code> und lädt <code>ufw</code> neu. Von Hand ändern
sollte man diesen Block nicht — die Seite liest ihn bei jedem Aufruf zurück.</p>
{table}
{form}
</section>"#,
        table = table,
        form = form,
    )
}

/// The firewall page when the daemon could not read `ufw`.
pub fn firewall_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Firewall</h2>
<div class="alert"><p>Der Daemon konnte die Firewall nicht lesen: {message}</p></div>
<p><a class="plain" href="/firewall">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// CSS class of a level, shared by the table and the dashboard card.
fn security_tone(level: SecurityLevel) -> &'static str {
    match level {
        SecurityLevel::Critical => "tone-bad",
        SecurityLevel::Warn => "tone-warn",
        SecurityLevel::Ok => "tone-ok",
    }
}

/// One row: verdict, check, finding, next step.
fn security_row(check: &SecurityCheck) -> String {
    format!(
        r#"<tr><td class="{tone}">{label}</td><td><strong>{title}</strong><br><code>{id}</code></td><td>{finding}</td><td>{action}</td></tr>"#,
        tone = security_tone(check.level),
        label = check.level.label(),
        title = esc(&check.title),
        id = esc(&check.id),
        finding = esc(&check.finding),
        action = esc(&check.action),
    )
}

/// Overall verdict, the three counters and the table — worst first.
/// Raw SSH form values, exactly as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshDraft {
    pub port: String,
    pub max_auth_tries: String,
    pub password_auth: bool,
    pub root_login: bool,
}

impl SshDraft {
    /// Prefill from the report: what the panel wrote, else what sshd applies,
    /// else the recommendations.
    pub fn from_report(report: &SshReport) -> Self {
        let settings = report.settings.or(report.effective);
        Self {
            port: settings
                .map(|settings| settings.port.to_string())
                .unwrap_or_else(|| "22".to_string()),
            max_auth_tries: settings
                .map(|settings| settings.max_auth_tries.to_string())
                .unwrap_or_else(|| "3".to_string()),
            password_auth: settings.is_some_and(|settings| settings.password_auth),
            root_login: settings.is_some_and(|settings| settings.root_login),
        }
    }

    /// The two numbers, with a sentence per typo.
    pub fn parse(&self) -> Result<(u16, u8), String> {
        let port: u16 =
            self.port.trim().parse().map_err(|_| {
                format!("Port „{}“ ist keine Zahl zwischen 1 und 65535.", self.port)
            })?;
        let tries: u8 = self.max_auth_tries.trim().parse().map_err(|_| {
            format!(
                "MaxAuthTries „{}“ ist keine Zahl zwischen 1 und 10.",
                self.max_auth_tries
            )
        })?;
        Ok((port, tries))
    }
}

/// SSH page: what the panel wrote, what sshd applies, the form, root's keys.
///
/// `writable` is false for a viewer: the values are shown, the form is not
/// rendered, and no POST target exists that a viewer could use.
pub fn ssh(
    page: &Page<'_>,
    report: &SshReport,
    draft: &SshDraft,
    error: Option<&str>,
    flash: Option<Flash<'_>>,
    writable: bool,
) -> String {
    let port_value = esc(draft.port.trim());
    let tries_value = esc(draft.max_auth_tries.trim());
    let password_checked = if draft.password_auth { " checked" } else { "" };
    let root_checked = if draft.root_login { " checked" } else { "" };
    // Without sshd there is nothing to test or reload: the switches stay
    // disabled instead of writing a file nothing reads.
    let login_disabled = if report.available { "" } else { " disabled" };

    let alert = error.map_or_else(String::new, |message| {
        format!(
            "<div class=\"alert\"><p>Nicht gespeichert: {}</p></div>",
            esc(message)
        )
    });
    let note = report.note.as_deref().map_or_else(String::new, |note| {
        format!("<p class=\"hint\">{}</p>", esc(note))
    });

    let form = if writable {
        format!(
            r#"<form method="post" action="/security/ssh">
<input type="hidden" name="csrf" value="{csrf}">
<fieldset>
  <legend>Host-Einstellungen</legend>
  <label>SSH-Port
    <input type="number" name="port" value="{port}" min="1" max="65535" required{disabled}>
    <span class="hint">80 und 443 gehören dem Webserver und werden abgelehnt. Ein Portwechsel
      öffnet <strong>keine</strong> Firewall-Regel — die muss vorher gesetzt sein.</span>
  </label>
  <label>MaxAuthTries
    <input type="number" name="max_auth_tries" value="{tries}" min="1" max="10" required{disabled}>
    <span class="hint">Anmeldeversuche je Verbindung, 1–10.</span>
  </label>
  <label class="tick"><input type="checkbox" name="password_auth" value="on"{password}{disabled}>
    Passwort-Anmeldung erlauben (ohne sie gilt nur der Schlüssel)</label>
  <label class="tick"><input type="checkbox" name="root_login" value="on"{root}{disabled}>
    Root-Anmeldung per Passwort erlauben (aus = <code>prohibit-password</code>)</label>
  <button type="submit">Speichern</button>
</fieldset>
</form>"#,
            csrf = esc(page.csrf.unwrap_or_default()),
            port = port_value,
            tries = tries_value,
            disabled = login_disabled,
            password = password_checked,
            root = root_checked,
        )
    } else {
        "<p class=\"muted\">Nur Lesen: diese Rolle darf Host-Einstellungen nicht ändern.</p>"
            .to_string()
    };

    let table = settings_table(report);
    let keys = keys_table(report);

    let body = format!(
        r#"<h2>SSH</h2>
<p class="muted">Die Einstellungen liegen im Fragment <code>{fragment}</code>; das Panel
schreibt nie in <code>sshd_config</code> selbst. Vor jedem Reload läuft <code>sshd -t</code> —
lehnt sshd die Datei ab, wird die vorherige zurückgeschrieben.</p>
{flash}
{alert}
{note}
{table}
{form}
{keys}
<p class="hint">Ein Terminal gibt es hier bewusst nicht: Administrator-Arbeit läuft über
<code>panelctl</code> oder eine SSH-Sitzung. Schlüssel werden hier nur gelesen (Typ und
Kommentar, nie der Schlüsselkörper) — sie anzulegen oder zu löschen bleibt eine Entscheidung
für die Shell. Die letzten Anmeldungen stehen im Auth-Log unter
<a class="plain" href="/logs">Host-Logs</a>.</p>
<p><a class="plain" href="/security">Zurück zum Härtungs-Check</a></p>
"#,
        fragment = esc(&report.fragment),
        flash = flash_block(flash.as_ref()),
        alert = alert,
        note = note,
        table = table,
        form = form,
        keys = keys,
    );

    shell(page, &body)
}

/// The SSH page when the daemon could not read the settings.
pub fn ssh_failed(page: &Page<'_>, message: &str, flash: Option<Flash<'_>>) -> String {
    let body = format!(
        r#"<h2>SSH</h2>
{flash}
<div class="alert"><p>Der Daemon konnte die SSH-Einstellungen nicht lesen: {message}</p></div>
<p><a class="plain" href="/security/ssh">Erneut versuchen</a>
 · <a class="plain" href="/security">Zum Härtungs-Check</a></p>
"#,
        flash = flash_block(flash.as_ref()),
        message = esc(message),
    );

    shell(page, &body)
}

/// "Was das Panel schrieb" next to "was sshd anwendet".
fn settings_table(report: &SshReport) -> String {
    let row = |label: &str, from_panel: String, from_sshd: String| {
        format!(
            "<tr><td>{label}</td><td>{from_panel}</td><td>{from_sshd}</td></tr>",
            label = esc(label),
        )
    };
    let on_off = |value: bool| if value { "an" } else { "aus" }.to_string();
    let dash = || "—".to_string();

    let rows = match (report.settings, report.effective) {
        (None, None) => {
            "<tr><td colspan=\"3\" class=\"muted\">Noch keine Einstellungen — weder vom Panel \
             geschrieben noch von sshd gemeldet.</td></tr>"
                .to_string()
        }
        (panel, effective) => {
            let mut out = String::new();
            out.push_str(&row(
                "Port",
                panel.map(|s| s.port.to_string()).unwrap_or_else(dash),
                effective.map(|s| s.port.to_string()).unwrap_or_else(dash),
            ));
            out.push_str(&row(
                "Passwort-Anmeldung",
                panel.map(|s| on_off(s.password_auth)).unwrap_or_else(dash),
                effective
                    .map(|s| on_off(s.password_auth))
                    .unwrap_or_else(dash),
            ));
            out.push_str(&row(
                "Root-Anmeldung",
                panel.map(|s| on_off(s.root_login)).unwrap_or_else(dash),
                effective.map(|s| on_off(s.root_login)).unwrap_or_else(dash),
            ));
            out.push_str(&row(
                "MaxAuthTries",
                panel
                    .map(|s| s.max_auth_tries.to_string())
                    .unwrap_or_else(dash),
                effective
                    .map(|s| s.max_auth_tries.to_string())
                    .unwrap_or_else(dash),
            ));
            out
        }
    };

    // Two sources that disagree are the interesting case: a later drop-in wins,
    // and the operator has to see which value is actually in force.
    let hint = if report.settings.is_some()
        && report.effective.is_some()
        && report.settings != report.effective
    {
        "<p class=\"hint\">Die beiden Spalten unterscheiden sich: eine andere Datei in \
         <code>sshd_config.d</code> oder in <code>sshd_config</code> setzt den Wert später und \
         gewinnt. Prüfen mit <code>sshd -T</code>.</p>"
    } else {
        ""
    };

    format!(
        r#"<table>
<thead><tr><th>Einstellung</th><th>Panel-Datei</th><th>sshd -T</th></tr></thead>
<tbody>{rows}</tbody>
</table>
{hint}"#
    )
}

/// Root's keys as type and comment; the body stays on the host.
fn keys_table(report: &SshReport) -> String {
    if report.keys.is_empty() {
        return "<h3 style=\"font-size:1rem\">Schlüssel von root</h3>\n<p class=\"muted\">Keine \
                autorisierten Schlüssel gefunden.</p>"
            .to_string();
    }

    let rows: String = report
        .keys
        .iter()
        .map(|key| {
            let comment = if key.comment.is_empty() {
                "—".to_string()
            } else {
                esc(&key.comment)
            };
            format!(
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                esc(&key.key_type),
                comment
            )
        })
        .collect();

    format!(
        r#"<h3 style="font-size:1rem">Schlüssel von root</h3>
<table><thead><tr><th>Typ</th><th>Kommentar</th></tr></thead>
<tbody>{rows}</tbody></table>"#
    )
}

pub fn security(page: &Page<'_>, report: &SecurityReport) -> String {
    let critical = report.count(SecurityLevel::Critical);
    let warn = report.count(SecurityLevel::Warn);
    let ok = report.count(SecurityLevel::Ok);

    // The page is a list of decisions, not a repair tool: the sentence above
    // the table says what the numbers mean, the table says what to do.
    let verdict = if critical > 0 {
        format!(
            r#"<div class="alert"><p><strong>Handlungsbedarf:</strong> {critical} kritische Prüfung(en). Eine Site ohne gültiges Zertifikat ist für Besucher nicht erreichbar.</p></div>"#
        )
    } else if warn > 0 {
        format!(
            r#"<p class="muted">Kein kritischer Befund. {warn} Warnung(en) — jede Zeile nennt den nächsten Schritt.</p>"#
        )
    } else {
        r#"<p class="muted">Alle Prüfungen bestanden. Der Bericht wird beim Aufruf der Seite neu erstellt, spätestens eine Minute nach der letzten Messung.</p>"#
            .to_string()
    };

    let rows: String = report
        .checks
        .iter()
        .map(security_row)
        .collect::<Vec<_>>()
        .join("\n");

    let body = format!(
        r#"<p class="muted">Prüft nur, ändert nichts: sshd, Bindeadresse, Dateirechte, Zertifikate,
Firewall, fail2ban, Updates, Backups, Konten und PHP. Lesen darf jede Rolle.</p>
<p class="muted">Die SSH-Einstellungen des Hosts lassen sich unter
<a class="plain" href="/security/ssh">SSH</a> ändern (Port, Passwort- und Root-Anmeldung,
MaxAuthTries) — mit <code>sshd -t</code> und Rollback.</p>

{verdict}

<section class="grid">
  <div class="card"><h2>Kritisch</h2><p><strong>{critical}</strong></p>
    <p class="muted">sofort handeln — eine Site ist betroffen</p></div>
  <div class="card"><h2>Warnungen</h2><p><strong>{warn}</strong></p>
    <p class="muted">Fristen und Entscheidungen</p></div>
  <div class="card"><h2>In Ordnung</h2><p><strong>{ok}</strong></p>
    <p class="muted">von {total} Prüfungen</p></div>
</section>

<table>
<thead><tr><th>Status</th><th>Prüfung</th><th>Befund</th><th>Handlung</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
"#,
        verdict = verdict,
        critical = critical,
        warn = warn,
        ok = ok,
        total = report.checks.len(),
        rows = rows,
    );

    shell(page, &body)
}

/// The daemon refused the audit — the page says why instead of pretending.
pub fn security_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Sicherheit</h2>
<div class="alert"><p>Der Daemon konnte den Härtungs-Check nicht beenden: {message}</p></div>
<p><a class="plain" href="/security">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// One `systemctl` button. Every action is its own form, so a stale page cannot
/// submit the verb of a different button.
fn service_button(unit: &str, action: ServiceAction, csrf: &str) -> String {
    format!(
        r#"<form class="inline" method="post" action="/services/action">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="unit" value="{unit}">
<input type="hidden" name="action" value="{verb}">
<button type="submit">{label}</button>
</form>"#,
        csrf = csrf,
        unit = esc(unit),
        verb = action.as_str(),
        label = action.label(),
    )
}

/// True for units whose master can re-read its configuration without a restart.
fn service_reloadable(unit: &ServiceUnitReport) -> bool {
    let short = unit.short_name();
    short == "nginx" || short.starts_with("php") || short == "cron"
}

fn service_state_cell(unit: &ServiceUnitReport) -> String {
    let (class, label) = if unit.failed() {
        ("bad", "fehlerhaft")
    } else if unit.running() {
        ("ok", "aktiv")
    } else {
        ("muted", "gestoppt")
    };
    let sub = if unit.sub_state.is_empty() || unit.sub_state == label {
        String::new()
    } else {
        format!(" <span class=\"muted\">({})</span>", esc(&unit.sub_state))
    };
    if class == "muted" {
        format!("<td class=\"muted\">{label}{sub}</td>")
    } else {
        format!("<td class=\"{class}\">{label}{sub}</td>")
    }
}

fn service_row(unit: &ServiceUnitReport, csrf: &str, can_write: bool) -> String {
    let pid = match unit.main_pid {
        Some(pid) => format!("<td>{pid}</td>"),
        None => "<td class=\"muted\">—</td>".to_string(),
    };
    let memory = match unit.memory_bytes {
        Some(bytes) => format!("<td>{}</td>", human_bytes(bytes)),
        None => "<td class=\"muted\">—</td>".to_string(),
    };
    let since = match &unit.since {
        Some(stamp) => format!("<td class=\"muted\">{}</td>", esc(stamp)),
        None => "<td class=\"muted\">—</td>".to_string(),
    };
    let restarts = match unit.restarts {
        Some(count) if count > 0 => {
            format!("<td class=\"warn\">Neustarts: {count}</td>")
        }
        _ => "<td class=\"muted\">—</td>".to_string(),
    };

    let actions = if !can_write {
        String::new()
    } else if !unit.controllable {
        "<td class=\"muted\">nur über SSH</td>".to_string()
    } else {
        let mut buttons = String::new();
        if unit.running() {
            buttons.push_str(&service_button(
                unit.short_name(),
                ServiceAction::Restart,
                csrf,
            ));
            if service_reloadable(unit) {
                buttons.push_str(&service_button(
                    unit.short_name(),
                    ServiceAction::Reload,
                    csrf,
                ));
            }
            buttons.push_str(&service_button(
                unit.short_name(),
                ServiceAction::Stop,
                csrf,
            ));
        } else {
            buttons.push_str(&service_button(
                unit.short_name(),
                ServiceAction::Start,
                csrf,
            ));
        }
        format!("<td class=\"actions\">{buttons}</td>")
    };

    format!(
        "<tr><td><code>{unit}</code><br><span class=\"muted\">{description}</span></td>\
         {state}{pid}{memory}{since}{restarts}{actions}</tr>\n",
        unit = esc(unit.short_name()),
        description = esc(&unit.description),
        state = service_state_cell(unit),
        pid = pid,
        memory = memory,
        since = since,
        restarts = restarts,
        actions = actions,
    )
}

/// `/services`: the systemd units the panel tracks, with start/stop buttons.
pub fn services(
    page: &Page<'_>,
    can_write: bool,
    report: &ServiceListReport,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let mut rows = String::new();
    for unit in &report.units {
        rows.push_str(&service_row(unit, &csrf, can_write));
    }

    let table = if report.units.is_empty() {
        "<p class=\"hint\">Das Panel hat keine Dienste gefunden. Läuft dieser Host unter \
         systemd?</p>"
            .to_string()
    } else {
        format!(
            "<table>\n<thead><tr><th>Dienst</th><th>Status</th><th>PID</th><th>Speicher</th>\
             <th>Seit</th><th>Neustarts</th><th></th></tr></thead>\n<tbody>{rows}</tbody>\n</table>"
        )
    };

    let hint = if can_write {
        "<p class=\"hint\">Die Befehle laufen als <code>systemctl start|stop|restart|reload</code> \
         auf dem Server und stehen im Audit-Log. <code>Neu laden</code> liest nur die \
         Konfiguration neu — laufende Verbindungen bleiben bestehen; <code>Neu starten</code> \
         trennt sie für einen Moment.</p>"
    } else {
        "<p class=\"hint\">Dienste starten und stoppen dürfen nur Admins.</p>"
    };

    let body = format!(
        r#"<h2>Dienste</h2>
{flash}
{alert}
{table}
{hint}
<p class="hint"><code>paneld</code> und <code>panel-web</code> erscheinen hier nur zur Kontrolle:
ein Stopp würde die Antwort verschlucken, die den Klick bestätigt. Beide Dienste lassen sich
nur über SSH steuern.</p>
"#,
        flash = flash_block(flash),
        alert = alert,
        table = table,
        hint = hint,
    );

    shell(page, &body)
}

/// One row of the `/system` process table.
fn process_row(process: &ProcessEntry, csrf: &str, can_write: bool) -> String {
    let action = if process.protected {
        "<span class=\"muted\">geschützt</span>".to_string()
    } else if !can_write {
        "<span class=\"muted\">nur Admin</span>".to_string()
    } else {
        format!(
            "<form class=\"inline\" method=\"post\" action=\"/system/kill\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <input type=\"hidden\" name=\"pid\" value=\"{pid}\">\
             <button type=\"submit\" name=\"signal\" value=\"term\">Beenden</button>\
             <button type=\"submit\" name=\"signal\" value=\"kill\">Sofort</button>\
             </form>",
            pid = process.pid,
        )
    };

    let cpu = format!("{:.1} s", process.cpu_ms as f64 / 1000.0);
    // `u64::MAX` is the kernel's `unlimited`; a dash is "not readable", which is
    // what a row shows when the process exited between listing and limits read.
    let limit = |value: Option<u64>| match value {
        Some(panel_system::processes::UNLIMITED) => "unbegrenzt".to_string(),
        Some(value) => value.to_string(),
        None => "—".to_string(),
    };
    let limits = format!("{} / {}", limit(process.nofile), limit(process.nproc));
    let oom = process
        .oom_score
        .map(|score| score.to_string())
        .unwrap_or_else(|| "—".to_string());
    format!(
        "<tr><td>{pid}</td><td>{owner}</td><td>{state}</td><td>{cpu}</td><td>{rss}</td>\
         <td>{limits}</td><td>{oom}</td><td><code>{command}</code></td>\
         <td class=\"actions\">{action}</td></tr>",
        pid = process.pid,
        owner = esc(&process.owner),
        state = esc(&process.state),
        rss = human_bytes(process.rss_bytes),
        command = esc(&process.command),
        action = action,
    )
}

/// One row of the `/system` filesystem table.
fn disk_row(disk: &panel_ipc::DiskEntry) -> String {
    format!(
        "<tr><td><code>{mount}</code></td><td>{device}</td><td>{fs}</td><td>{total}</td>\
         <td>{used}</td><td>{free}</td><td>{percent} %</td></tr>",
        mount = esc(&disk.mount),
        device = esc(&disk.device),
        fs = esc(&disk.fs),
        total = human_bytes(disk.total),
        used = human_bytes(disk.used()),
        free = human_bytes(disk.available),
        percent = disk.used_percent(),
    )
}

/// `/system`: process table, filesystems and the diagnosis form.
///
/// The page renders what the daemon answered and adds no interpretation: a
/// missing `/proc` becomes its note, a refused probe its own lines.
#[allow(clippy::too_many_arguments)] // one section per argument, like every page
pub fn system_page(
    page: &Page<'_>,
    can_write: bool,
    processes: &ProcessReport,
    disks: &DiskReport,
    net: Option<&NetReport>,
    target: &str,
    port: &str,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let (process_table, process_count) = if !processes.available {
        (
            format!(
                "<p class=\"hint\">{}</p>",
                esc(processes
                    .note
                    .as_deref()
                    .unwrap_or("Die Prozessliste ist auf diesem Host nicht lesbar."))
            ),
            String::new(),
        )
    } else if processes.processes.is_empty() {
        (
            "<p class=\"hint\">Der Daemon hat keinen Prozess gefunden.</p>".to_string(),
            String::new(),
        )
    } else {
        let mut rows = String::new();
        for process in &processes.processes {
            rows.push_str(&process_row(process, &csrf, can_write));
        }
        (
            format!(
                "<table>\n<thead><tr><th>PID</th><th>Benutzer</th><th>Status</th>\
                 <th>CPU-Zeit</th><th>Speicher</th><th>Limits</th><th>OOM</th>\
                 <th>Befehl</th><th></th></tr></thead>\n\
                 <tbody>{rows}</tbody>\n</table>"
            ),
            format!(
                "<p class=\"hint\">{} von {} Prozessen, sortiert nach verbrauchter CPU-Zeit.\
                 Die Spalte zeigt die Summe seit dem Start des Prozesses, nicht die Last der \
                 letzten Sekunde — dafür müsste die Seite zweimal messen.</p>\
                 <p class=\"hint\"><code>Limits</code> ist das harte Limit für offene Dateien \
                 und Prozesse (<code>Max open files</code> / <code>Max processes</code>), \
                 <code>OOM</code> der <code>oom_score</code>: je höher, desto eher beendet der \
                 Kernel den Prozess bei Speichermangel. <code>—</code> heißt nicht lesbar \
                 (der Prozess ist inzwischen weg), <code>unbegrenzt</code> heißt kein Limit.</p>",
                processes.processes.len(),
                processes.total
            ),
        )
    };

    let process_hint = if can_write {
        "<p class=\"hint\"><code>Beenden</code> schickt <code>SIGTERM</code> (der Prozess räumt \
         auf), <code>Sofort</code> schickt <code>SIGKILL</code> (kein Aufräumen). Jede Aktion \
         steht im Audit-Log. <code>init</code>, <code>sshd</code>, Datenbanken und die Dienste \
         des Panels lehnt der Daemon ab.</p>"
    } else {
        "<p class=\"hint\">Prozesse beenden dürfen nur Admins.</p>"
    };

    let disk_table = if !disks.available {
        format!(
            "<p class=\"hint\">{}</p>",
            esc(disks
                .note
                .as_deref()
                .unwrap_or("Die Datenträger sind auf diesem Host nicht lesbar."))
        )
    } else if disks.disks.is_empty() {
        "<p class=\"hint\">Kein eingehängtes Dateisystem gefunden.</p>".to_string()
    } else {
        let mut rows = String::new();
        for disk in &disks.disks {
            rows.push_str(&disk_row(disk));
        }
        format!(
            "<table>\n<thead><tr><th>Einhängepunkt</th><th>Gerät</th><th>Typ</th>\
             <th>Größe</th><th>Belegt</th><th>Frei</th><th>Auslastung</th></tr></thead>\n\
             <tbody>{rows}</tbody>\n</table>"
        )
    };

    let net_result = match net {
        Some(report) => {
            let class = if report.ok { "ok" } else { "bad" };
            let mut lines = String::new();
            for line in &report.lines {
                lines.push_str(&format!("<p><code>{}</code></p>", esc(line)));
            }
            format!(
                "<div class=\"flash {class}\"><p><strong>{kind} {target}</strong> — {verdict} \
                 in {ms} ms</p>{lines}</div>",
                kind = if report.kind == "port" { "Port" } else { "DNS" },
                target = esc(&report.target),
                verdict = if report.ok {
                    "erreicht"
                } else {
                    "nicht erreichbar"
                },
                ms = report.elapsed_ms,
            )
        }
        None => String::new(),
    };

    let body = format!(
        r#"<h2>System</h2>
{alert}
<h3>Prozesse</h3>
{process_table}
{process_count}
{process_hint}
<h3>Datenträger</h3>
{disk_table}
<h3>Netz-Diagnose</h3>
<form class="inline" method="get" action="/system">
  <label>Ziel
    <input type="text" name="target" value="{target}" autocapitalize="none" spellcheck="false"
           placeholder="example.com oder 203.0.113.7">
  </label>
  <label>Port (optional)
    <input type="number" name="port" value="{port}" min="1" max="65535" placeholder="443">
  </label>
  <button type="submit">Prüfen</button>
</form>
{net_result}
<p class="hint">Ohne Port löst der Daemon den Namen auf; mit Port öffnet er eine \
TCP-Verbindung und schließt sie wieder. Ein abgelehnter Port ist eine Antwort, kein Fehler. \
ICMP (<code>ping</code>) gehört bewusst nicht dazu: dafür bräuchte das Panel rohe Sockets.</p>
"#,
        alert = alert,
        process_table = process_table,
        process_count = process_count,
        process_hint = process_hint,
        disk_table = disk_table,
        target = esc(target.trim()),
        port = esc(port.trim()),
        net_result = net_result,
    );

    shell(page, &body)
}

/// The services page when systemd could not be asked.
pub fn services_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Dienste</h2>
<div class="alert"><p>Der Daemon konnte systemd nicht abfragen: {message}</p></div>
<p><a class="plain" href="/services">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// One row of the update table: versions, state and the button.
fn update_row(package: &UpdatePackageReport, csrf: &str, can_write: bool) -> String {
    let status_class = if !package.known() {
        "muted"
    } else if package.upgradable() {
        "warn"
    } else {
        "ok"
    };

    let service = match &package.service {
        Some(state) => format!(
            "<br><span class=\"muted\">Dienst <code>docker</code>: {}</span>",
            esc(state)
        ),
        None => String::new(),
    };

    let action = if !can_write {
        "<span class=\"muted\">nur Admin</span>".to_string()
    } else if !package.known() {
        "<span class=\"muted\">kein Paket im Repository</span>".to_string()
    } else if package.upgradable() {
        let label = if package.installed_now() {
            "Aktualisieren"
        } else {
            "Installieren"
        };
        format!(
            r#"<form class="inline" method="post" action="/update/start">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="target" value="{id}">
<button type="submit">{label}</button>
</form>"#,
            id = esc(&package.id),
        )
    } else {
        "<span class=\"muted\">aktuell</span>".to_string()
    };

    format!(
        "<tr><td>{label}<br><code>{package}</code>{service}</td>\
         <td>{installed}</td><td>{candidate}</td>\
         <td class=\"{status_class}\">{status}</td><td>{action}</td></tr>",
        label = esc(&package.label),
        package = esc(&package.package),
        installed = version_cell(&package.installed),
        candidate = version_cell(&package.candidate),
        status = package.status_text(),
    )
}

/// A version in `<code>`, or a dash when apt has none.
fn version_cell(version: &Option<String>) -> String {
    match version {
        Some(value) => format!("<code>{}</code>", esc(value)),
        None => "<span class=\"muted\">–</span>".to_string(),
    }
}

/// `/update`: what apt offers for the panel and for docker, and the button that
/// starts the detached run.
///
/// The page never shows a button where the daemon would refuse: an unknown
/// package, an up-to-date one and a read-only account get a sentence instead.
pub fn update_page(
    page: &Page<'_>,
    can_write: bool,
    report: &UpdateReport,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let table = if !report.available {
        format!(
            "<p class=\"hint\">{}</p>",
            esc(report
                .note
                .as_deref()
                .unwrap_or("`apt-get` ist auf diesem Host nicht verfügbar."))
        )
    } else if report.packages.is_empty() {
        "<p class=\"hint\">apt hat kein Paket gemeldet.</p>".to_string()
    } else {
        let mut rows = String::new();
        for package in &report.packages {
            rows.push_str(&update_row(package, &csrf, can_write));
        }
        format!(
            "<table>\n<thead><tr><th>Ziel</th><th>Installiert</th><th>Verfügbar</th>\
             <th>Status</th><th></th></tr></thead>\n<tbody>{rows}</tbody>\n</table>"
        )
    };

    let note = match &report.note {
        Some(note) if report.available => format!("<p class=\"muted\">{}</p>", esc(note)),
        _ => String::new(),
    };

    // The versions come from the index `apt-get update` wrote last. Without a
    // way to refresh it, a host whose lists are old shows no button at all.
    let index = if !report.available {
        String::new()
    } else {
        let button = if can_write {
            format!(
                r#"<form class="inline" method="post" action="/update/refresh">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit">Index aktualisieren</button>
</form>"#
            )
        } else {
            String::new()
        };
        format!(
            "<p class=\"muted\">Die Spalte „Verfügbar“ kommt aus dem Paketindex, den \
             <code>apt-get update</code> zuletzt geschrieben hat. Jeder Update-Lauf frischt ihn \
             selbst auf; hier lässt er sich ohne Installation auffrischen.</p>{button}"
        )
    };

    let mut jobs = String::new();
    for job in &report.jobs {
        if job.empty() {
            continue;
        }
        let log = if job.log.is_empty() {
            "<p class=\"muted\">Noch keine Ausgabe — der Lauf startet gerade.</p>".to_string()
        } else {
            format!("<pre class=\"logs\">{}</pre>", esc(&job.log.join("\n")))
        };
        jobs.push_str(&format!(
            "<section class=\"card\"><h2>Letzter Lauf <code>{unit}</code></h2>\
             <p class=\"muted\">systemd: <code>{state}</code></p>{log}</section>",
            unit = esc(&job.unit),
            state = esc(&job.active_state),
        ));
    }

    let busy = if report.busy() {
        "<p class=\"hint\">Ein Update läuft gerade. Diese Seite zeigt den Stand beim Aufruf — \
         bitte neu laden, um den Fortschritt zu sehen.</p>"
    } else {
        ""
    };

    let hint = if !can_write {
        "<p class=\"hint\">Updates starten nur Admins: der Lauf braucht root und kann Dienste \
         neu starten.</p>"
    } else {
        "<p class=\"hint\">Der Lauf startet als eigene systemd-Unit \
         (<code>kodimans-update-…</code>) und überlebt einen Neustart von <code>paneld</code> — \
         deshalb aktualisiert sich das Panel, ohne dass die Anfrage abbricht. Die Ausgabe steht \
         im Journal (<code>journalctl -u 'kodimans-update-*'</code>) und unten auf dieser Seite. \
         Ein Docker-Update startet den Docker-Dienst neu; Container mit \
         <code>--restart unless-stopped</code> kommen zurück.</p>"
    };

    let body = format!(
        r#"<h2>Updates</h2>
{flash}
{alert}
{busy}
<section class="card"><h2>Pakete</h2>{table}{note}{index}</section>
{jobs}
{hint}
"#,
        flash = flash_block(flash),
        alert = alert,
        busy = busy,
        table = table,
        note = note,
        index = index,
        jobs = jobs,
        hint = hint,
    );

    shell(page, &body)
}

/// The update page when the daemon could not be asked at all.
pub fn update_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Updates</h2>
<div class="alert"><p>Der Daemon konnte apt nicht abfragen: {message}</p></div>
<p><a class="plain" href="/update">Erneut versuchen</a> ·
 <a class="plain" href="/services">Dienste</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// `/fail2ban`: one card per jail with counters, banned addresses and actions.
///
/// The page never guesses: every counter comes from `fail2ban-client`, and a
/// jail the host only has in its configuration is shown as "aus" with a switch
/// to turn it back on.
pub fn fail2ban(
    page: &Page<'_>,
    can_write: bool,
    report: &JailReport,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let notice = if report.available {
        String::new()
    } else {
        match &report.note {
            Some(note) => format!("<p class=\"muted\">{}</p>", esc(note)),
            None => "<p class=\"muted\">`fail2ban-client` ist nicht verfügbar.</p>".to_string(),
        }
    };

    let summary = if report.available {
        let active = report.jails.iter().filter(|jail| jail.on).count();
        let banned: u64 = report.jails.iter().map(|jail| jail.currently_banned).sum();
        format!(
            "<p>Aktive Jails: <strong>{active}</strong> von {total} · gesperrte Adressen: \
             <strong>{banned}</strong></p>",
            total = report.jails.len(),
        )
    } else {
        String::new()
    };

    let mut cards = String::new();
    for jail in &report.jails {
        cards.push_str(&jail_card(jail, &csrf, can_write));
    }

    let empty = if report.available && report.jails.is_empty() {
        "<p class=\"hint\">Dieser Host hat kein aktives Jail. Jails werden in \
         <code>/etc/fail2ban/jail.local</code> eingeschaltet; das Panel liest die Datei, \
         ändert sie aber nicht.</p>"
    } else {
        ""
    };

    let hint = if can_write {
        "<p class=\"hint\">Sperren laufen über <code>fail2ban-client set &lt;jail&gt; \
         banip|unbanip</code>, der Schalter über <code>fail2ban-client start|stop \
         &lt;jail&gt;</code>. Ein ausgeschaltetes Jail bleibt bis zum nächsten Neustart von \
         fail2ban aus — die Konfiguration wird dabei nicht verändert. Jeder Klick steht im \
         Audit-Log.</p>"
    } else {
        "<p class=\"hint\">Sperren aufheben und Jails schalten dürfen nur Admins.</p>"
    };

    let body = format!(
        r#"<h2>Fail2ban</h2>
{flash}
{alert}
{notice}
{summary}
{cards}
{empty}
{hint}
"#,
        flash = flash_block(flash),
        alert = alert,
        notice = notice,
        summary = summary,
        cards = cards,
        empty = empty,
        hint = hint,
    );

    shell(page, &body)
}

/// The `/net` page: two probes and, after a POST, their output.
///
/// The form is a plain POST, so the result survives a reload only as often as
/// the browser resends it — a probe is cheap, and a page that silently repeats
/// a traceroute every refresh would be worse.
pub fn net_page(
    page: &Page<'_>,
    report: Option<&NetProbeReport>,
    draft_target: &str,
    can_write: bool,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let result = match report {
        Some(report) => net_result(report),
        None => String::new(),
    };

    let forms = if can_write {
        // A rejected request keeps the target the operator typed; a result
        // keeps the one that was probed.
        let target = report
            .map(|report| report.target.as_str())
            .filter(|target| !target.is_empty())
            .unwrap_or(draft_target);
        format!(
            r#"<section class="card">
<h3 style="font-size:1rem">Ping</h3>
<p class="muted">Vier Pakete, zwei Sekunden Wartezeit, keine Namensauflösung — der
Gegencheck zu „die Site ist down“.</p>
<form class="row-actions" method="post" action="/net/probe">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="kind" value="ping">
<input type="text" name="target" value="{target}" required
       autocapitalize="none" spellcheck="false" autocomplete="off"
       placeholder="example.com oder 203.0.113.7">
<button type="submit">Ping starten</button>
</form>
</section>
<section class="card">
<h3 style="font-size:1rem">Traceroute</h3>
<p class="muted">Zwölf Hops, numerisch, zwei Sonden je Hop. Zeigt, wo ein Paket
hängen bleibt.</p>
<form class="row-actions" method="post" action="/net/probe">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="kind" value="traceroute">
<input type="text" name="target" value="{target}" required
       autocapitalize="none" spellcheck="false" autocomplete="off"
       placeholder="example.com oder 203.0.113.7">
<button type="submit">Traceroute starten</button>
</form>
</section>"#,
            target = esc(target),
        )
    } else {
        "<p class=\"hint\">Ping und Traceroute lösen ausgehenden Verkehr aus und sind deshalb \
         Schreibrecht vorbehalten.</p>"
            .to_string()
    };

    let body = format!(
        r#"<h2>Netz-Diagnose</h2>
{alert}
{result}
{forms}
<p class="hint">Das Panel öffnet keine rohen Sockets: es ruft <code>ping</code> und
<code>traceroute</code> des Systems mit festen Optionen auf. Das Ziel ist eine Adresse oder ein
Hostname; ein Wert, der mit <code>-</code> beginnt, wird abgelehnt, damit aus dem Feld keine
Option wird. Fehlt ein Werkzeug, sagt die Seite das — installierbar über
<code>iputils-ping</code> bzw. <code>traceroute</code>. Ausgaben sind auf 8 KiB gekürzt,
Laufzeiten auf 20 Sekunden (Ping) bzw. 60 Sekunden (Traceroute) begrenzt.</p>
"#,
        alert = alert,
        result = result,
        forms = forms,
    );

    shell(page, &body)
}

/// One probe result: verdict, exit code and the escaped output.
fn net_result(report: &NetProbeReport) -> String {
    let title = format!(
        "{} gegen <code>{}</code>",
        esc(&report.kind),
        esc(&report.target)
    );

    let verdict = if !report.available {
        "<div class=\"alert\"><p>Das Werkzeug ist auf diesem Host nicht installiert.</p></div>"
            .to_string()
    } else if report.timed_out {
        "<p class=\"muted\"><strong>Keine Antwort</strong> innerhalb des Zeitlimits — das Ziel \
         antwortet nicht oder der Weg dorthin ist zu langsam.</p>"
            .to_string()
    } else if report.exit == Some(0) {
        "<p style=\"color:var(--ok)\"><strong>Antwort erhalten</strong></p>".to_string()
    } else {
        format!(
            "<p class=\"muted\"><strong>Beendet mit Code {}</strong></p>",
            report
                .exit
                .map(|code| code.to_string())
                .unwrap_or_else(|| "?".into())
        )
    };

    let output = if report.output.trim().is_empty() {
        String::new()
    } else {
        format!("<pre class=\"log\">{}</pre>", esc(&report.output))
    };

    let truncated = if report.truncated {
        "<p class=\"hint\">Die Ausgabe war länger als 8 KiB und ist hier gekürzt.</p>"
    } else {
        ""
    };

    format!(
        r#"<section class="card">
<h3 style="font-size:1rem">{title}</h3>
{verdict}
{output}
{truncated}
</section>
"#
    )
}

/// One jail: state, counters, banned addresses and the two actions.
fn jail_card(jail: &JailStatusReport, csrf: &str, can_write: bool) -> String {
    let state = if jail.on {
        "<p style=\"color:var(--ok)\"><strong>aktiv</strong></p>".to_string()
    } else {
        "<p class=\"muted\"><strong>aus</strong></p>".to_string()
    };
    let configured = if jail.configured {
        String::new()
    } else {
        " <span class=\"muted\">(läuft ohne Eintrag in der Konfiguration)</span>".to_string()
    };
    let note = match &jail.note {
        Some(note) => format!("<p class=\"muted\">{}</p>", esc(note)),
        None => String::new(),
    };

    let counters = format!(
        "<p class=\"muted\">Fehlversuche: {} aktuell, {} gesamt · Sperren: {} aktuell, \
         {} gesamt</p>",
        jail.currently_failed, jail.total_failed, jail.currently_banned, jail.total_banned
    );

    let toggle = if can_write {
        let (target, label) = if jail.on {
            ("off", "Jail ausschalten")
        } else {
            ("on", "Jail einschalten")
        };
        format!(
            r#"<form class="inline" method="post" action="/fail2ban/toggle">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="jail" value="{jail}">
<input type="hidden" name="target" value="{target}">
<button type="submit">{label}</button>
</form>"#,
            jail = esc(&jail.name),
        )
    } else {
        String::new()
    };

    let banned = if jail.banned_ips.is_empty() {
        "<p class=\"muted\">Keine Adresse gesperrt.</p>".to_string()
    } else {
        let mut items = String::new();
        for ip in &jail.banned_ips {
            let unban = if can_write {
                format!(
                    r#"<form class="inline" method="post" action="/fail2ban/unban">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="jail" value="{jail}">
<input type="hidden" name="ip" value="{ip}">
<button type="submit">Sperre aufheben</button>
</form>"#,
                    jail = esc(&jail.name),
                    ip = esc(ip),
                )
            } else {
                String::new()
            };
            items.push_str(&format!("<li><code>{}</code> {}</li>\n", esc(ip), unban));
        }
        format!("<ul class=\"row-actions\">\n{items}</ul>")
    };

    let truncated = if jail.banned_truncated {
        format!(
            "<p class=\"hint\">Es sind mehr Adressen gesperrt als die {} gezeigten — die Zahl \
             oben ist vollständig. <code>fail2ban-client status {}</code> zeigt alle.</p>",
            jail.banned_ips.len(),
            esc(&jail.name),
        )
    } else {
        String::new()
    };

    let ban_form = if can_write {
        format!(
            r#"<form class="row-actions" method="post" action="/fail2ban/ban">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="jail" value="{jail}">
<input type="text" name="ip" placeholder="203.0.113.7" required
       autocapitalize="none" spellcheck="false" autocomplete="off">
<button type="submit">Adresse sperren</button>
</form>"#,
            jail = esc(&jail.name),
        )
    } else {
        String::new()
    };

    format!(
        r#"<section class="card">
<h3 style="font-size:1rem"><code>{name}</code>{configured}</h3>
{state}
{counters}
{note}
{toggle}
{banned}
{truncated}
{ban_form}
</section>
"#,
        name = esc(&jail.name),
        configured = configured,
        state = state,
        counters = counters,
        note = note,
        toggle = toggle,
        banned = banned,
        truncated = truncated,
        ban_form = ban_form,
    )
}

/// The `/php` page: one card per installed PHP version, with its modules.
///
/// The page answers from the daemon's report, so a module that apt refused can
/// never look installed. Installing is admin-only; the hint says what the
/// button runs, because a package manager call from a web form deserves a
/// sentence about its scope.
pub fn php_extensions(
    page: &Page<'_>,
    report: &PhpExtensionsReport,
    can_write: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let notice = if report.available {
        String::new()
    } else {
        "<div class=\"alert\"><p>Dieser Host hat weder <code>apt-get</code> noch \
         <code>dpkg-query</code> — Erweiterungen lassen sich hier weder lesen noch \
         installieren.</p></div>"
            .to_string()
    };

    let mut cards = String::new();
    for version in &report.versions {
        cards.push_str(&php_version_card(version, &csrf, can_write));
    }

    let empty = if report.available && report.versions.is_empty() {
        "<p class=\"hint\">Auf diesem Host ist keine PHP-Version installiert. Sobald \
         <code>php</code>-FPM vorhanden ist, erscheinen hier seine Erweiterungen.</p>"
    } else {
        ""
    };

    let hint = if can_write {
        "<p class=\"hint\">Installieren läuft über <code>apt-get install -y \
         --no-install-recommends php&lt;version&gt;-&lt;modul&gt;</code> mit anschließendem \
         <code>systemctl reload php&lt;version&gt;-fpm</code>; ohne den Reload sehen die \
         laufenden Worker die Erweiterung nicht. Die Auswahl ist eine Liste im Binary, ein \
         Paketname aus dem Formular kommt nicht vor. PECL-Erweiterungen (z. B. <code>redis</code>) \
         heißen anders und sind nicht Teil der Liste. Jede Installation steht im Audit-Log.</p>"
    } else {
        "<p class=\"hint\">Erweiterungen installieren dürfen nur Admins — ein Paketvorgang \
         betrifft jede Site, die diese PHP-Version nutzt.</p>"
    };

    let body = format!(
        r#"<h2>PHP-Erweiterungen</h2>
{flash}
{alert}
{notice}
{cards}
{empty}
{hint}
"#,
        flash = flash_block(flash),
        alert = alert,
        notice = notice,
        cards = cards,
        empty = empty,
        hint = hint,
    );

    shell(page, &body)
}

/// One version: the whole module table and the install form.
fn php_version_card(
    version: &panel_ipc::PhpVersionModulesReport,
    csrf: &str,
    can_write: bool,
) -> String {
    let total = version.modules.len();
    let installed = version
        .modules
        .iter()
        .filter(|module| module.installed)
        .count();

    let mut rows = String::new();
    for module in &version.modules {
        let status = if module.installed {
            "<span style=\"color:var(--ok)\">installiert</span>"
        } else {
            "<span class=\"muted\">fehlt</span>"
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td class=\"muted\"><code>{}</code></td>\
             <td>{status}</td></tr>\n",
            esc(&module.name),
            esc(&module.package),
        ));
    }

    let form = if can_write {
        let mut options = String::new();
        for module in version.modules.iter().filter(|module| !module.installed) {
            options.push_str(&format!(
                "<option value=\"{}\">{}</option>\n",
                esc(&module.name),
                esc(&module.name)
            ));
        }

        if options.is_empty() {
            "<p class=\"muted\">Alle Erweiterungen der Liste sind installiert.</p>".to_string()
        } else {
            format!(
                r#"<form class="row-actions" method="post" action="/php/extensions">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="version" value="{version}">
<select name="module">{options}</select>
<button type="submit">Erweiterung installieren</button>
</form>"#,
                version = esc(&version.version),
            )
        }
    } else {
        String::new()
    };

    format!(
        r#"<section class="card">
<h3 style="font-size:1rem">PHP {version} <span class="muted">· {installed} von {total} Erweiterungen</span></h3>
<table>
<thead><tr><th>Modul</th><th>Paket</th><th>Status</th></tr></thead>
<tbody>
{rows}</tbody>
</table>
{form}
</section>
"#,
        version = esc(&version.version),
    )
}

/// The `/php` page when the daemon could not be asked at all.
pub fn php_extensions_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>PHP-Erweiterungen</h2>
<div class="alert"><p>Der Daemon konnte die Paketliste nicht lesen: {message}</p></div>
<p><a class="plain" href="/php">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// The fail2ban page when the daemon could not be asked at all.
pub fn fail2ban_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Fail2ban</h2>
<div class="alert"><p>Der Daemon konnte fail2ban nicht abfragen: {message}</p></div>
<p><a class="plain" href="/fail2ban">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// Switcher for the host log page: one link per source the daemon offers.
///
/// A source the host does not have stays a link (the daemon answers `missing`
/// with an explanation) — hiding it would make the menu change with the state
/// of the host, which is worse than a page that says "nothing here yet".
fn host_log_switch(current: &str, lines: u32, sources: &[HostLogSource]) -> String {
    let mut out = String::from("<nav class=\"tabs\">");
    for source in sources {
        let label = esc(&source.label);
        if source.id == current {
            out.push_str(&format!("<strong>{label}</strong>"));
        } else {
            out.push_str(&format!(
                "<a class=\"plain\" href=\"/logs?source={}&amp;lines={lines}\">{label}</a>",
                esc(&source.id)
            ));
        }
    }
    out.push_str("</nav>\n<p class=\"hint\">Zeilen:");
    for value in [100u32, 200, 500, 1000] {
        if value == lines {
            out.push_str(&format!(" <strong>{value}</strong>"));
        } else {
            out.push_str(&format!(
                " <a class=\"plain\" href=\"/logs?source={}&amp;lines={value}\">{value}</a>",
                esc(current)
            ));
        }
    }
    out.push_str("</p>");
    out
}

/// The host log page (journald and `/var/log` sources).
pub fn logs(page: &Page<'_>, report: &HostLogReport) -> String {
    let lines = report.lines_applied.max(1);

    let note = if report.missing {
        format!(
            "<p class=\"hint\">Für diese Quelle gibt es noch nichts zu lesen \
             (<code>{}</code>). Das ist kein Fehler: eine frische Installation hat keine \
             Einträge und ein Container ohne systemd kein Journal.</p>",
            esc(&report.origin)
        )
    } else if report.truncated {
        format!(
            "<p class=\"hint\">Es werden die letzten {} Zeilen gezeigt; ältere Einträge \
             bleiben in der Quelle.</p>",
            report.lines.len()
        )
    } else {
        String::new()
    };

    let body_text = report
        .lines
        .iter()
        .map(|line| esc(line))
        .collect::<Vec<_>>()
        .join("\n");

    let body = format!(
        r#"<h2>Logs</h2>
{switch}
<p class="muted">{label} · Quelle <code>{origin}</code> · {count} Zeilen{more}</p>
{note}
<pre class="logs">{text}</pre>
<p><a class="plain" href="/logs?source={source}&amp;lines={lines}">Neu laden</a></p>
<p class="hint">Die Seite liest nur: <code>journalctl</code> für die Units des Panels, sonst die
letzten Zeilen der Logdatei. Mehr als 256 KiB werden nie gelesen, damit ein großes Log das
Panel nicht ausbremst.</p>
"#,
        switch = host_log_switch(&report.source, lines, &report.sources),
        label = esc(&report.label),
        origin = esc(&report.origin),
        count = report.lines.len(),
        more = if report.truncated { " (gekürzt)" } else { "" },
        note = note,
        text = body_text,
        source = esc(&report.source),
        lines = lines,
    );

    shell(page, &body)
}

/// The log page when the daemon refused the request (unknown source).
pub fn logs_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Logs</h2>
<div class="alert"><p>Der Daemon konnte das Log nicht lesen: {message}</p></div>
<p><a class="plain" href="/logs">Zur ersten Quelle</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// Width and height of every chart in user units; the SVG scales freely.
const CHART_WIDTH: f64 = 720.0;
const CHART_HEIGHT: f64 = 150.0;

/// A line chart as inline SVG.
///
/// `points` are `(Unix seconds, value)`, `max` is the top of the y axis and
/// `limit` draws the alarm threshold as a dashed line. Values outside the
/// window or the axis are clamped instead of being dropped: a spike above the
/// scale must not shorten the line. Fewer than two points cannot form a line,
/// so the card says so instead of drawing a dot.
fn chart(
    points: &[(i64, f64)],
    since: i64,
    until: i64,
    max: f64,
    limit: Option<f64>,
    active: bool,
) -> String {
    if points.len() < 2 {
        return "<p class=\"empty\">Noch keine Messwerte in diesem Zeitraum.</p>".to_string();
    }

    let span = (until - since).max(1) as f64;
    let max = if max > 0.0 { max } else { 1.0 };
    let x = |at: i64| ((at - since) as f64 / span * CHART_WIDTH).clamp(0.0, CHART_WIDTH);
    let y = |value: f64| CHART_HEIGHT - (value / max).clamp(0.0, 1.0) * CHART_HEIGHT;

    let mut path = String::with_capacity(points.len() * 12);
    for (at, value) in points {
        if !path.is_empty() {
            path.push(' ');
        }
        path.push_str(&format!("{:.1},{:.1}", x(*at), y(*value)));
    }

    let limit_line = match limit {
        // A threshold above the axis cannot be drawn; the card names it in the
        // legend instead.
        Some(limit) if limit <= max => format!(
            r#"<line class="limit" x1="0" y1="{y:.1}" x2="{width}" y2="{y:.1}"/>"#,
            y = y(limit),
            width = CHART_WIDTH,
        ),
        _ => String::new(),
    };

    format!(
        r#"<svg viewBox="0 0 {width} {height}" role="img" preserveAspectRatio="none">
{limit_line}<line class="axis" x1="0" y1="{height}" x2="{width}" y2="{height}"/>
<polyline class="line{active}" points="{path}"/></svg>"#,
        width = CHART_WIDTH,
        height = CHART_HEIGHT,
        active = if active { " warn" } else { "" },
    )
}

/// `Mehrfaches` of a value, so a load graph keeps its headroom.
fn scale_max(values: impl Iterator<Item = f64>, floor: f64) -> f64 {
    values.fold(floor, f64::max)
}

/// One KPI card: label, big value, one line of context. `alarm` colours the
/// value, `None` renders the dash for "nicht verfügbar".
fn kpi(label: &str, value: Option<String>, context: &str, alarm: bool) -> String {
    let (class, text) = match value {
        Some(text) if alarm => ("value warn", text),
        Some(text) => ("value", text),
        None => ("value muted", "—".to_string()),
    };
    format!(
        r#"<div class="card"><h2>{label}</h2><p class="{class}">{text}</p><p class="muted">{context}</p></div>"#,
        label = esc(label),
        context = esc(context),
    )
}

/// `/monitoring`: the recorded history as four charts, four KPI cards and the
/// last half hour as a table.
///
/// Read-only for every role: load, memory and disk of the host are not secrets,
/// and a viewer who cannot act on them should still be able to report them.
pub fn monitoring(
    page: &Page<'_>,
    report: &MetricsReport,
    uptime: Option<&UptimeReport>,
) -> String {
    let windows = [
        (1u32, "1 Stunde"),
        (24, "24 Stunden"),
        (168, "7 Tage"),
        (720, "30 Tage"),
    ];
    let mut ranges = String::new();
    for (hours, label) in windows {
        if ranges.is_empty() {
            // the first entry needs no separator
        } else {
            ranges.push_str(" · ");
        }
        if hours == report.hours {
            ranges.push_str(&format!("<strong>{label}</strong>"));
        } else {
            ranges.push_str(&format!(
                r#"<a class="plain" href="/monitoring?hours={hours}">{label}</a>"#
            ));
        }
    }

    // A fresh install has no samples yet: say why the charts are empty instead
    // of showing four "keine Messwerte" cards without explanation.
    let empty = if report.samples == 0 {
        "<p class=\"hint\">Noch keine Messung im gewählten Zeitraum. <code>paneld</code> \
         schreibt fünf Sekunden nach dem Start die erste Zeile und danach jede Minute nach \
         <code>metrics.log</code> im Panel-Root.</p>"
            .to_string()
    } else {
        String::new()
    };

    let load_threshold = format!(
        "{:.2}",
        f64::from(report.thresholds.load_per_core_hundredths) / 100.0
    );

    let body = format!(
        r#"<h2>Monitoring</h2>
<p class="muted">Verlauf der letzten {hours} Stunden · {samples} Messungen · einen Messpunkt pro Minute, aufbewahrt für {retention} Tage</p>
<p class="ranges">{ranges}</p>
{empty}
{kpis}
{reachability}
{charts}
{table}
<p class="hint">Grenzwerte: CPU ab {cpu} %, Arbeitsspeicher ab {memory} %, Last ab {load} pro Kern.
Ein Alarm braucht drei Minuten in Folge und fällt erst fünf Prozentpunkte unter die Grenze zurück.
Änderbar in <code>panel.toml</code> über <code>monitor_cpu_percent</code>,
<code>monitor_memory_percent</code> und <code>monitor_load_per_core_hundredths</code>; gemeldet wird
er über <code>notify_mail</code> oder <code>notify_webhook</code>.</p>
<p class="hint">Zeiten in UTC. Der Speicherplatz bezieht sich auf das Dateisystem des Panel-Roots;
die Disk-Warnung greift zusätzlich ab 85 % Belegung (15 % frei).</p>
"#,
        hours = report.hours,
        samples = report.samples,
        retention = report.retention_days,
        ranges = ranges,
        empty = empty,
        kpis = monitoring_kpis(report),
        reachability = monitoring_reachability(uptime),
        charts = monitoring_charts(report),
        table = monitoring_table(report),
        cpu = report.thresholds.cpu_percent,
        memory = report.thresholds.memory_percent,
        load = load_threshold,
    );

    shell(page, &body)
}

/// The monitoring page when the daemon could not answer.
/// Current reachability beside the history: the charts answer "what happened",
/// this card answers "is it up right now". It reads the daemon's probe cache,
/// so the page never waits for a site to time out.
fn monitoring_reachability(uptime: Option<&UptimeReport>) -> String {
    let Some(uptime) = uptime else {
        return "<h2>Erreichbarkeit</h2>\n<p class=\"hint\">Der Daemon konnte den Prüfstatus \
                nicht liefern — der Verlauf oben bleibt davon unberührt.</p>"
            .to_string();
    };

    let rounds = match uptime.checked_at {
        Some(at) => format!(
            "Letzte Runde {} · eine Prüfung pro Minute, drei Fehlschläge in Folge gelten als Ausfall.",
            utc_stamp(at)
        ),
        None => "Die erste Prüfrunde läuft noch.".to_string(),
    };

    let mut rows = String::new();
    for site in &uptime.sites {
        let state = site.state();
        // A site without a vhost has no domain to show and was never probed.
        let name = if site.domain.is_empty() {
            format!("<code>{}</code>", esc(&site.slug))
        } else {
            format!(
                "<a class=\"plain\" href=\"{}\">{}</a>",
                stats_href(&site.slug),
                esc(&site.domain)
            )
        };
        let latency = match (state, site.last_ms) {
            (UptimeState::Up, Some(millis)) => format!("{millis} ms"),
            _ => "—".to_string(),
        };
        let last_ok = match site.last_ok {
            Some(at) => utc_stamp(at),
            None => "—".to_string(),
        };
        // A single missed round is noise; the number only matters once it
        // approaches the threshold, so it stays quiet at zero.
        let failures = if site.failures == 0 {
            "<span class=\"muted\">—</span>".to_string()
        } else {
            site.failures.to_string()
        };
        rows.push_str(&format!(
            "<tr><td>{name}</td><td class=\"{css}\">{label}</td><td>{latency}</td>\
             <td>{failures}</td><td class=\"muted\">{last_ok}</td></tr>\n",
            css = state.css(),
            label = state.label(),
        ));
    }

    let sites = if rows.is_empty() {
        String::new()
    } else {
        format!(
            r#"<table>
<thead><tr><th>Site</th><th>Zustand</th><th>Antwortzeit</th><th>Fehlschläge</th><th>Zuletzt erreichbar</th></tr></thead>
<tbody>{rows}</tbody>
</table>"#
        )
    };

    let failed: Vec<String> = uptime
        .failed_units()
        .map(|unit| {
            format!(
                "<li><code>{}</code> <span class=\"muted\">{}</span></li>",
                esc(&unit.unit),
                esc(&unit.description)
            )
        })
        .collect();
    let units = if uptime.units.is_empty() {
        String::new()
    } else if failed.is_empty() {
        format!(
            "<p class=\"ok\">Alle {} geprüften Dienste laufen.</p>",
            uptime.units.len()
        )
    } else {
        format!(
            "<p class=\"warn\">{} von {} Diensten fehlgeschlagen:</p>\n<ul>{}</ul>",
            failed.len(),
            uptime.units.len(),
            failed.join("")
        )
    };

    let empty = if rows.is_empty() && uptime.units.is_empty() {
        "<p class=\"hint\">Noch keine Site angelegt — <a class=\"plain\" href=\"/sites/new\">\
         Site erstellen</a>.</p>"
    } else {
        ""
    };

    format!(
        "<h2>Erreichbarkeit</h2>\n<p class=\"muted\">{}</p>\n{empty}{sites}\n{units}",
        esc(&rounds)
    )
}

pub fn monitoring_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Monitoring</h2>
<div class="alert"><p>Der Daemon konnte die Messreihe nicht liefern: {message}</p></div>
<p><a class="plain" href="/monitoring">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// The four charts. Each card draws its own line and the threshold, so a peak
/// can be compared with the limit without reading the legend.
fn monitoring_charts(report: &MetricsReport) -> String {
    let since = report.now - i64::from(report.hours) * 3_600;
    let until = report.now;
    let active = |topic: &str| report.active.iter().any(|entry| entry == topic);

    let cpu: Vec<(i64, f64)> = report
        .buckets
        .iter()
        .filter_map(|bucket| Some((bucket.at, f64::from(bucket.cpu_percent?))))
        .collect();
    let memory: Vec<(i64, f64)> = report
        .buckets
        .iter()
        .filter_map(|bucket| Some((bucket.at, f64::from(bucket.memory_percent?))))
        .collect();
    let disk: Vec<(i64, f64)> = report
        .buckets
        .iter()
        .filter_map(|bucket| Some((bucket.at, f64::from(bucket.disk_percent?))))
        .collect();
    let load: Vec<(i64, f64)> = report
        .buckets
        .iter()
        .filter_map(|bucket| Some((bucket.at, f64::from(bucket.load1_hundredths?) / 100.0)))
        .collect();

    let load_limit = f64::from(report.thresholds.load_per_core_hundredths) / 100.0;
    // Headroom above the limit: a spike to five times the load should still be
    // visible as a slope, not as a flat line at the top.
    let load_max = scale_max(load.iter().map(|(_, value)| value * 1.2), load_limit * 2.0);

    let card = |title: &str, svg: String, legend: String| {
        format!(
            r#"<div class="card chart"><h2>{title}</h2>{svg}<p class="legend">{legend}</p></div>"#,
            title = title,
        )
    };

    format!(
        r#"<section class="grid">
{cpu}
{memory}
{disk}
{load}
</section>"#,
        cpu = card(
            "CPU-Auslastung",
            chart(
                &cpu,
                since,
                until,
                100.0,
                Some(f64::from(report.thresholds.cpu_percent)),
                active("cpu-high")
            ),
            format!("0 – 100 % · Grenze {} %", report.thresholds.cpu_percent),
        ),
        memory = card(
            "Arbeitsspeicher",
            chart(
                &memory,
                since,
                until,
                100.0,
                Some(f64::from(report.thresholds.memory_percent)),
                active("memory-high")
            ),
            format!("0 – 100 % · Grenze {} %", report.thresholds.memory_percent),
        ),
        disk = card(
            "Speicherplatz",
            // The alert scan warns below 15 % free space, i.e. above 85 % used.
            chart(&disk, since, until, 100.0, Some(85.0), false),
            "0 – 100 % belegt · Warnung ab 85 %".to_string(),
        ),
        load = card(
            "Last (1 Minute)",
            chart(
                &load,
                since,
                until,
                load_max,
                Some(load_limit),
                active("load-high")
            ),
            format!("0 – {:.2} · Grenze {:.2} pro Kern", load_max, load_limit),
        ),
    )
}

/// The last [`panel_ipc::RECENT_POINTS`] minutes as a table. Empty when nothing was
/// recorded yet — an empty table with headers is noise.
fn monitoring_table(report: &MetricsReport) -> String {
    if report.recent.is_empty() {
        return String::new();
    }

    let mut rows = String::new();
    for point in &report.recent {
        let percent = |value: Option<u8>| match value {
            Some(value) => format!("{value} %"),
            None => "—".to_string(),
        };
        let load = match point.load1_hundredths {
            Some(hundredths) => format!("{:.2}", f64::from(hundredths) / 100.0),
            None => "—".to_string(),
        };
        let memory = match (point.memory_used, point.memory_total) {
            (Some(used), Some(total)) => {
                format!("{} / {}", human_bytes(used), human_bytes(total))
            }
            _ => "—".to_string(),
        };
        rows.push_str(&format!(
            "<tr><td class=\"muted\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            esc(&utc_stamp(point.at)),
            percent(point.cpu_percent),
            load,
            percent(point.memory_percent),
            memory,
        ));
    }

    format!(
        r#"<h2>Letzte Messungen</h2>
<table>
<thead><tr><th>Zeit (UTC)</th><th>CPU</th><th>Load (1 m)</th><th>RAM</th><th>RAM belegt</th></tr></thead>
<tbody>{rows}</tbody>
</table>"#
    )
}

/// The four KPI cards: current value, and the alarm state of its topic.
fn monitoring_kpis(report: &MetricsReport) -> String {
    let active = |topic: &str| report.active.iter().any(|entry| entry == topic);
    let latest = report.latest.as_ref();

    let cpu = latest
        .and_then(|point| point.cpu_percent)
        .map(|percent| format!("{percent} %"));
    let load = latest
        .and_then(|point| point.load1_hundredths)
        .map(|hundredths| format!("{:.2}", f64::from(hundredths) / 100.0));
    let memory = latest
        .and_then(|point| {
            Some((
                point.memory_percent?,
                point.memory_used?,
                point.memory_total?,
            ))
        })
        .map(|(percent, used, total)| {
            (
                format!("{percent} %"),
                format!("{} von {} belegt", human_bytes(used), human_bytes(total)),
            )
        });
    let disk = latest
        .and_then(|point| Some((point.disk_percent?, point.disk_used?, point.disk_total?)))
        .map(|(percent, used, total)| {
            (
                format!("{percent} %"),
                format!("{} von {} belegt", human_bytes(used), human_bytes(total)),
            )
        });

    let cores = match report.cores {
        Some(cores) => format!(
            "{cores} Kerne · Grenze {:.2} pro Kern",
            f64::from(report.thresholds.load_per_core_hundredths) / 100.0
        ),
        None => "Kerne unbekannt · Grenze pro Kern".to_string(),
    };
    let (memory_value, memory_context) = match memory {
        Some((value, context)) => (Some(value), context),
        None => (None, "kein Messwert".to_string()),
    };
    let (disk_value, disk_context) = match disk {
        Some((value, context)) => (Some(value), context),
        None => (None, "kein Messwert".to_string()),
    };

    format!(
        r#"<section class="kpi">{cpu}{load}{memory}{disk}</section>"#,
        cpu = kpi(
            "CPU",
            cpu,
            &format!("Grenze {} %", report.thresholds.cpu_percent),
            active("cpu-high"),
        ),
        load = kpi("Load (1 m)", load, &cores, active("load-high")),
        memory = kpi(
            "Arbeitsspeicher",
            memory_value,
            &format!(
                "{memory_context} · Grenze {} %",
                report.thresholds.memory_percent
            ),
            active("memory-high"),
        ),
        disk = kpi(
            "Speicher",
            disk_value,
            &format!("{disk_context} · Warnung ab 85 %"),
            false,
        ),
    )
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
    if report.dns01 {
        "manuell — über DNS bestätigt, paneld erneuert es nicht"
    } else if report.managed {
        "automatisch durch paneld (Let's Encrypt, ab 30 Tagen Restlaufzeit)"
    } else if report.self_signed {
        "manuell — beim nächsten Speichern der Site"
    } else {
        "manuell — paneld erneuert dieses Zertifikat nicht"
    }
}

/// The open dns-01 order: the TXT records, one row each.
///
/// A value is long and case-sensitive, so it sits in a `<code>` of its own and
/// is never wrapped by markup; the operator copies it with the zone editor's
/// clipboard, not with a "copy" button (there is no JavaScript here).
fn cert_dns_records(report: &CertificateReport) -> String {
    if report.pending_dns.is_empty() {
        return String::new();
    }

    let rows = report
        .pending_dns
        .iter()
        .map(|record| {
            format!(
                "<tr><th>Name</th><td><code>{name}</code></td></tr>\
                 <tr><th>Typ</th><td>TXT</td></tr>\
                 <tr><th>Wert</th><td><code>{value}</code></td></tr>",
                name = esc(&record.name),
                value = esc(&record.value),
            )
        })
        .collect::<Vec<_>>()
        .join("<tr><th colspan=\"2\">—</th></tr>");

    format!("<table>\n<tbody>\n{rows}\n</tbody>\n</table>")
}

/// Explain why a wildcard site has no certificate yet, in one sentence.
fn cert_dns_pending_note(report: &CertificateReport) -> &'static str {
    if report.pending_dns.is_empty() {
        "Der Auftrag ist beim CA offen, verlangt aber keinen neuen Record: die Domain wurde \
         bereits bestätigt. „Prüfen und ausstellen“ schließt ihn ab."
    } else {
        "Der Auftrag ist bei der Zertifizierungsstelle offen. Die Records unten in der DNS-Zone \
         eintragen (TXT, mehrere Werte am selben Namen bleiben nebeneinander bestehen), dann \
         „Prüfen und ausstellen“ drücken. Die Werte gelten nur für diesen Auftrag."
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

pub fn certificate_contact(
    csrf: &str,
    saved: &str,
    draft: Option<&str>,
    flash: Option<&Flash<'_>>,
) -> String {
    let csrf = esc(csrf);
    let account = if saved.is_empty() {
        String::new()
    } else {
        format!(
            r#"<form method="post" action="/settings/acme-account">
<input type="hidden" name="csrf" value="{csrf}">
<p class="hint">Bestehendes ACME-Konto bei der Zertifizierungsstelle mit den gespeicherten Adressen aktualisieren (<strong>{}</strong>).</p>
<button type="submit">Konto aktualisieren</button>
</form>"#,
            esc(saved)
        )
    };
    format!(
        r#"<fieldset>
<legend>Kontakt für Let’s Encrypt (ACME)</legend>
{feedback}
<form method="post" action="/certificates/contact">
<input type="hidden" name="csrf" value="{csrf}">
<label>E-Mail-Adressen
<input type="email" multiple required name="acme_email" value="{value}" placeholder="admin@example.com, ops@example.org" spellcheck="false">
<span class="hint">Mehrere Adressen mit Kommas trennen. Sie gelten für alle Zertifikate dieses ACME-Kontos. Beim ersten Antrag registriert das Panel die gespeicherten Adressen automatisch.</span>
</label>
<button type="submit">Adressen speichern</button>
</form>
{account}
</fieldset>"#,
        feedback = flash_block(flash),
        value = esc(draft.unwrap_or(saved))
    )
}

/// Overview of every certificate below the daemon's certificate root.
///
/// `sites` comes from the panel database: the daemon knows slugs only, and an
/// operator looks for names. A certificate without a database row is shown as
/// well — it exists on disk and may belong to a site that was removed.
pub fn certificates(
    page: &Page<'_>,
    report: &CertificateListReport,
    sites: &[Site],
    contact: &str,
) -> String {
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
             <td><a class=\"plain\" href=\"/sites/{link}/certificate\">Details</a>\
 · <a class=\"plain\" href=\"/sites/{link}/check\">DNS</a></td></tr>",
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
        r#"<p class="muted">Es liegt noch kein Zertifikat. Es entsteht, sobald eine Site mit TLS angelegt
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
            r#"<p class="muted">Vom Daemon aus dem Zertifikatsverzeichnis gelesen, sortiert nach Dringlichkeit.</p>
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

    let body = format!(
        "<h2>Zertifikate</h2>{contact}{body}\n{ct}",
        ct = ct_card(report.ct.as_ref())
    );

    shell(page, &body)
}

/// The Certificate-Transparency card: what `crt.sh` knows about these names.
///
/// Deliberately quiet. The panel asked a third party a question it cannot
/// answer itself, so the card names what came back and stops there: no colour
/// for "clean", no alarm for "foreign" — the tables above carry the colour. A
/// host without a network keeps its last answer and shows how old it is;
/// "never checked" and "checked, nothing there" are two different sentences.
fn ct_card(report: Option<&CtReport>) -> String {
    let Some(ct) = report else {
        return String::new();
    };

    let intro = "Certificate Transparency ist das öffentliche Protokoll jeder ausgestellten \
                 Zertifizierungsstelle. Ein Name darin, den niemand hier bestellt hat, ist der \
                 früheste Hinweis auf eine falsch delegierte Domain.";

    let body = match ct.at {
        None => {
            let hint = match &ct.error {
                Some(err) => format!(
                    "Die letzte Prüfung ist gescheitert: {}. Der Daemon versucht es beim nächsten \
                     Lauf erneut.",
                    esc(err)
                ),
                None => "Noch nicht geprüft. <code>paneld</code> fragt <code>crt.sh</code> \
                        einmal pro Tag und legt das Ergebnis neben der Datenbank ab; der erste \
                        Lauf startet zehn Minuten nach dem Start des Daemons."
                    .to_string(),
            };
            format!("<p class=\"muted\">{hint}</p>")
        }
        Some(at) => {
            let checked = format!(
                "<p class=\"muted\">Zuletzt geprüft: {stamp} · nächste Prüfung nach etwa \
                 {hours} h.</p>",
                stamp = esc(&utc_stamp(at)),
                hours = (ct.interval_secs / 3600).max(1)
            );
            let stale = if ct.stale {
                format!(
                    "<p class=\"hint\">Die letzte Prüfung ist älter als {days} Tage. Ein Host \
                     ohne ausgehende Verbindung zeigt hier seinen letzten Stand.</p>",
                    days = (ct.stale_secs / 86_400).max(1)
                )
            } else {
                String::new()
            };
            let failed = match &ct.error {
                Some(err) => format!(
                    "<p class=\"hint\">Keine Domain konnte abgefragt werden: {}.</p>",
                    esc(err)
                ),
                None => String::new(),
            };
            format!("{checked}{stale}{failed}{}", ct_table(ct))
        }
    };

    format!("<h2>Certificate Transparency</h2>\n<p class=\"hint\">{intro}</p>\n{body}")
}

/// One row per queried domain.
fn ct_table(ct: &CtReport) -> String {
    if ct.domains.is_empty() {
        return "<p class=\"muted\">Kein Zertifikat mit Namen — es gibt nichts zu fragen.</p>"
            .to_string();
    }

    let rows: String = ct
        .domains
        .iter()
        .map(|check| {
            format!(
                "<tr><td><code>{domain}</code>{slugs}</td><td>{state}</td>\
                 <td>{entries}</td><td>{issuers}</td><td>{detail}</td></tr>",
                domain = esc(&check.domain),
                slugs = ct_slugs(&check.slugs),
                state = ct_state_cell(check.state),
                entries = check.entries,
                issuers = ct_issuers(&check.issuers),
                detail = esc(&check.detail),
            )
        })
        .collect();

    format!(
        "<table>\n<thead><tr><th>Domain</th><th>Status</th><th>Einträge</th>\
         <th>Aussteller</th><th>Befund</th></tr></thead>\n<tbody>{rows}</tbody>\n</table>"
    )
}

/// One badge per state, worded for the card.
fn ct_state_cell(state: CtState) -> String {
    match state {
        CtState::Ok => "<span class=\"tone-ok\">nur eigene Namen</span>".to_string(),
        CtState::Foreign => "<span class=\"tone-warn\">fremde Namen</span>".to_string(),
        CtState::Error => "<span class=\"muted\">nicht abgefragt</span>".to_string(),
    }
}

fn ct_slugs(slugs: &[String]) -> String {
    if slugs.is_empty() {
        return String::new();
    }
    format!(
        "<div class=\"hint\">{}</div>",
        slugs
            .iter()
            .map(|slug| format!("<code>{}</code>", esc(slug)))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn ct_issuers(issuers: &[String]) -> String {
    if issuers.is_empty() {
        return "<span class=\"muted\">—</span>".to_string();
    }
    issuers
        .iter()
        .map(|issuer| esc(issuer))
        .collect::<Vec<_>>()
        .join("<br>")
}

/// The change log of one site.
///
/// `entries` arrives newest first. The page builds a chain from it — present
/// state, then entry 1, 2, … — so the difference between two neighbours is
/// exactly one change: what the entry's own save did.
pub fn site_change_history(
    page: &Page<'_>,
    site: &Site,
    entries: &[SiteHistoryEntry],
    writable: bool,
    csrf: &str,
    flash: Option<&Flash<'_>>,
) -> String {
    let slug = esc(&site.slug);
    let mut states = Vec::with_capacity(entries.len() + 1);
    states.push(site.clone());
    states.extend(entries.iter().map(|entry| entry.to_site(site)));

    let mut cards = String::new();
    for (index, entry) in entries.iter().enumerate() {
        let changes = site_changes(&states[index + 1], &states[index]);
        let list = if changes.is_empty() {
            "<p class=\"muted\">Ohne sichtbare Änderung — der Zustand blieb gleich \
             (etwa nach einem abgelehnten Speichern).</p>"
                .to_string()
        } else {
            let items: String = changes
                .iter()
                .map(|line| format!("<li>{}</li>", esc(line)))
                .collect();
            format!("<ul>{items}</ul>")
        };
        let restore = if writable {
            format!(
                r#"<form method="post" action="/sites/{slug}/changes/restore">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="id" value="{id}">
  <button type="submit">Diesen Stand wiederherstellen</button>
</form>"#,
                slug = slug,
                csrf = esc(csrf),
                id = entry.id,
            )
        } else {
            String::new()
        };
        cards.push_str(&format!(
            r#"<section class="card">
<h3>{reason}</h3>
<p class="muted">{when} · von {user}</p>
{list}
{restore}
</section>
"#,
            reason = esc(change_label(&entry.reason)),
            when = esc(&utc_stamp(entry.created_at)),
            user = esc(&entry.username),
            list = list,
            restore = restore,
        ));
    }
    if cards.is_empty() {
        cards.push_str(
            "<p class=\"hint\">Noch keine Änderung gespeichert. Der erste Eintrag \
             entsteht mit dem nächsten Speichern.</p>",
        );
    }

    let body = format!(
        r#"<h2>Änderungen — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/certificate">Zertifikat</a> ·
 <a class="plain" href="/sites/{slug}/stats">Statistik</a></p>
{flash}
<p class="hint">Jeder Eintrag zeigt den Zustand <strong>vor</strong> dem Speichern und
 darunter, was das Speichern geändert hat. „Diesen Stand wiederherstellen“ schreibt die
 damaligen Werte zurück und lässt den Daemon den Vhost neu rendern — dieselbe Strecke
 wie ein Speichern im Formular, nur ohne Tippen.</p>
<p class="hint">Nicht im Verlauf: PHP-Poolwerte, Cron-Jobs und Release-Dateien. Dafür
 gibt es <code>/sites/{slug}/php</code>, <code>/sites/{slug}/cron</code> und
 <code>/sites/{slug}/deploy</code>; die Dateien selbst sichert das Backup.
 Aufbewahrt werden die letzten {keep} Änderungen je Site.</p>
{cards}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        slug = slug,
        flash = flash_block(flash),
        keep = crate::db::Db::SITE_HISTORY_KEEP,
        cards = cards,
    );

    shell(page, &body)
}

/// Was ein Snapshot ausgelöst hat, in Worten.
///
/// An unknown token is shown as it is stored: a newer panel version may write a
/// reason this one does not know, and inventing a label would hide that.
fn change_label(reason: &str) -> &str {
    match reason {
        "site_update" => "Formular gespeichert",
        "site_revert" => "Stand zurückgeholt",
        "project_save" => "Projekt gespeichert",
        "project_remove" => "Projekt entfernt",
        "certificate" => "Zertifikat hinzugefügt",
        other => other,
    }
}

/// Was sich zwischen zwei Zuständen geändert hat, in Menschensprache.
///
/// Field by field instead of a text diff: the page has to say *what* changed
/// („WebSocket: an → aus“, „Domains: + neu.example“), and a diff over a JSON
/// blob would show commas nobody can use.
fn site_changes(from: &Site, to: &Site) -> Vec<String> {
    let mut out = Vec::new();

    if from.name != to.name {
        out.push(format!("Name: {} → {}", from.name, to.name));
    }
    if history_kind_label(from) != history_kind_label(to) {
        out.push(format!(
            "Typ: {} → {}",
            history_kind_label(from),
            history_kind_label(to)
        ));
    }

    let added: Vec<&String> = to
        .domains
        .iter()
        .filter(|new| !from.domains.iter().any(|old| old == *new))
        .collect();
    let removed: Vec<&String> = from
        .domains
        .iter()
        .filter(|old| !to.domains.iter().any(|new| new == *old))
        .collect();
    if !added.is_empty() || !removed.is_empty() {
        let mut parts = Vec::new();
        if !added.is_empty() {
            parts.push(format!("+ {}", join(&added)));
        }
        if !removed.is_empty() {
            parts.push(format!("− {}", join(&removed)));
        }
        out.push(format!("Domains: {}", parts.join(", ")));
    }

    if from.preset != to.preset {
        out.push(format!("Vorlage: {} → {}", from.preset, to.preset));
    }
    if from.tls != to.tls {
        out.push(format!(
            "TLS: {} → {}",
            tls_label(&from.tls),
            tls_label(&to.tls)
        ));
    }
    if from.database_engine != to.database_engine {
        out.push(format!(
            "Datenbank-Engine: {} → {}",
            engine_label(&from.database_engine),
            engine_label(&to.database_engine)
        ));
    }
    if from.php != to.php {
        out.push(format!(
            "PHP: {} → {}",
            history_php_label(from.php.as_deref()),
            history_php_label(to.php.as_deref())
        ));
    }
    if from.quota_bytes != to.quota_bytes {
        out.push(format!(
            "Traffic-Kontingent: {} → {}",
            history_quota_label(from.quota_bytes),
            history_quota_label(to.quota_bytes)
        ));
    }

    let (a, b) = (&from.vhost, &to.vhost);
    if a.redirect != b.redirect {
        out.push(format!(
            "Weiterleitung: {} → {}",
            redirect_label(&a.redirect),
            redirect_label(&b.redirect)
        ));
    }
    if a.hotlink != b.hotlink {
        out.push(format!("Hotlink-Schutz: {}", flip(a.hotlink, b.hotlink)));
    }
    if a.websocket != b.websocket {
        out.push(format!("WebSocket: {}", flip(a.websocket, b.websocket)));
    }
    if a.assets_cache != b.assets_cache {
        out.push(format!(
            "Asset-Cache: {}",
            flip(a.assets_cache, b.assets_cache)
        ));
    }
    if a.max_body_mb != b.max_body_mb {
        out.push(format!(
            "Upload-Limit: {} → {}",
            body_limit(a.max_body_mb),
            body_limit(b.max_body_mb)
        ));
    }
    if a.timeout_secs != b.timeout_secs {
        out.push(format!(
            "Proxy-Timeout: {} → {}",
            timeout(a.timeout_secs),
            timeout(b.timeout_secs)
        ));
    }
    if a.bandwidth_kbps != b.bandwidth_kbps {
        out.push(format!(
            "Bandbreite: {} → {}",
            bandwidth(a.bandwidth_kbps),
            bandwidth(b.bandwidth_kbps)
        ));
    }
    if a.rate_limit != b.rate_limit {
        out.push(format!(
            "Rate-Limit: {} → {}",
            rate_label(a.rate_limit.as_ref()),
            rate_label(b.rate_limit.as_ref())
        ));
    }
    if a.protection != b.protection {
        out.push(format!(
            "Schutzregeln: {} → {}",
            protection_label(a.protection.as_ref()),
            protection_label(b.protection.as_ref())
        ));
    }
    if a.csp != b.csp {
        out.push(format!(
            "CSP: {} → {}",
            csp_label(a.csp.as_ref()),
            csp_label(b.csp.as_ref())
        ));
    }

    if from.routes != to.routes {
        out.push(format!(
            "Proxy-Regeln: {} → {}",
            routes_label(&from.routes),
            routes_label(&to.routes)
        ));
    }
    if from.project != to.project {
        out.push(format!(
            "Projekt: {} → {}",
            project_label(from.project.as_ref()),
            project_label(to.project.as_ref())
        ));
    }

    out
}

fn join(values: &[&String]) -> String {
    values
        .iter()
        .map(|value| value.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn flip(before: bool, after: bool) -> String {
    format!("{} → {}", on_off(before), on_off(after))
}

fn on_off(value: bool) -> &'static str {
    if value {
        "an"
    } else {
        "aus"
    }
}

fn history_kind_label(site: &Site) -> String {
    match (site.kind.as_str(), site.upstream.as_deref()) {
        ("static", _) => "statisch".to_string(),
        ("reverse_proxy", Some(upstream)) => format!("Proxy {upstream}"),
        ("reverse_proxy", None) => "Proxy".to_string(),
        (other, _) => other.to_string(),
    }
}

fn history_php_label(version: Option<&str>) -> &str {
    version.unwrap_or("keine")
}

/// `None` reads as "unbegrenzt" in the change log, not as an empty cell.
fn history_quota_label(quota: Option<u64>) -> String {
    match quota {
        Some(bytes) => format!("{} pro Monat", human_bytes(bytes)),
        None => "unbegrenzt".to_string(),
    }
}

fn redirect_label(redirect: &Option<panel_core::Redirect>) -> String {
    match redirect {
        Some(redirect) => format!(
            "{} ({})",
            redirect.target,
            if redirect.permanent { "301" } else { "302" }
        ),
        None => "keine".to_string(),
    }
}

fn body_limit(mb: Option<u32>) -> String {
    match mb {
        Some(mb) => format!("{mb} MiB"),
        None => "Standard (1 MiB)".to_string(),
    }
}

fn timeout(secs: Option<u16>) -> String {
    match secs {
        Some(secs) => format!("{secs} s"),
        None => "Standard (60 s)".to_string(),
    }
}

fn bandwidth(kbps: Option<u32>) -> String {
    match kbps {
        Some(kbps) => format!("{kbps} KiB/s"),
        None => "ohne".to_string(),
    }
}

fn rate_label(limit: Option<&panel_core::RateLimit>) -> String {
    match limit {
        Some(limit) => {
            let conns = match limit.conns {
                Some(conns) => format!(", {conns} Verbindungen"),
                None => String::new(),
            };
            format!("{} Requests/s, Burst {}{conns}", limit.rps, limit.burst)
        }
        None => "aus".to_string(),
    }
}

fn protection_label(protection: Option<&panel_core::Protection>) -> String {
    match protection {
        Some(protection) if protection.is_active() => {
            let mut parts = Vec::new();
            if protection.methods {
                parts.push("Methoden");
            }
            if protection.guard_paths {
                parts.push("Config-Sperre");
            }
            if protection.block_scanners {
                parts.push("Scanner");
            }
            parts.join(", ")
        }
        _ => "aus".to_string(),
    }
}

fn csp_label(csp: Option<&panel_core::Csp>) -> String {
    match csp {
        Some(csp) if csp.sources.is_empty() => "an, nur eigene Quellen".to_string(),
        Some(csp) => format!("an, {} zusätzliche Quellen", csp.sources.len()),
        None => "aus".to_string(),
    }
}

fn routes_label(routes: &[panel_core::ProxyRoute]) -> String {
    if routes.is_empty() {
        return "keine".to_string();
    }
    let paths: Vec<&str> = routes.iter().map(|route| route.path.as_str()).collect();
    format!("{} ({})", routes.len(), paths.join(", "))
}

fn project_label(project: Option<&panel_core::AppProject>) -> String {
    match project {
        Some(project) => {
            let version = if project.version.is_empty() {
                String::new()
            } else {
                format!(" {}", project.version)
            };
            format!(
                "{}{version}, Port {}, `{}`",
                project.runtime.label(),
                project.port,
                project.command
            )
        }
        None => "keins".to_string(),
    }
}

/// Detail page of one certificate.
///
/// `writable` is false for a viewer: the page then shows the facts without the
/// import form. `message` carries the reason a previous import failed; it is
/// rendered above the form so the operator sees it next to the fields.
pub fn site_certificate(
    page: &Page<'_>,
    site: &Site,
    report: &CertificateReport,
    writable: bool,
    message: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    // A wildcard name can only be validated over DNS, so this page is where an
    // operator starts and finishes that order.
    let wildcard = site.domains.iter().any(|domain| domain.starts_with("*."));
    let alert = match report.error.as_deref() {
        Some(error) => format!("<div class=\"alert\"><p>{}</p></div>", esc(error)),
        None => String::new(),
    };

    let note = match report.state {
        CertState::Missing if site.tls == "plain" => {
            "Diese Site nutzt kein TLS (Modus „ohne“); es ist kein Zertifikat hinterlegt."
        }
        CertState::Missing if wildcard => {
            "Es liegt kein Zertifikat. Wildcard-Domains prüft die Zertifizierungsstelle über DNS; \
             der Knopf unten startet den Auftrag."
        }
        CertState::Missing => {
            "Es liegt kein Zertifikat. Beim nächsten Speichern der Site stellt paneld eines aus."
        }
        CertState::Expired if report.dns01 => {
            "Abgelaufen. Dieses Zertifikat wurde über DNS bestätigt: paneld erneuert es nicht, der \
             Knopf unten startet einen neuen Auftrag."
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
        CertState::Expiring if report.dns01 => {
            "Weniger als 30 Tage Restlaufzeit. Dieses Zertifikat wurde über DNS bestätigt: paneld \
             erneuert es nicht, der Knopf unten startet einen neuen Auftrag."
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

    // The failure of the last attempt first, then the form. Rendered only for
    // a credential that may write; a viewer sees the same facts without a POST
    // target, because there is none.
    let mut extra = String::new();
    if let Some(message) = message {
        extra.push_str(&format!(
            "<div class=\"alert\"><p>{}</p></div>",
            esc(message)
        ));
    }
    // Both DNS forms are POSTs: a viewer must not see them even though the
    // page renders the facts.
    let csrf_form = if writable { page.csrf } else { None };
    if let Some(csrf) = csrf_form {
        // An open dns-01 order comes first: while it exists, the site has no
        // pair, and finishing it is the one action that helps.
        if !report.pending_dns.is_empty() {
            extra.push_str(&format!(
                r#"<h2>DNS-Challenge offen</h2>
<p class="muted">{note}</p>
{records}
<form method="post" action="/sites/{slug}/certificate/dns-finish">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit">Prüfen und ausstellen</button>
</form>
<p class="hint">Die Records können nach der Ausstellung wieder entfernt werden; sie gelten nur
für diesen Auftrag. Schlägt die Prüfung fehl, weil die Zone noch nicht überall verteilt ist,
einfach erneut drücken — dasselbe Zertifikat, dieselben Records.</p>"#,
                note = cert_dns_pending_note(report),
                records = cert_dns_records(report),
                slug = slug,
                csrf = esc(csrf),
            ));
        } else if wildcard && report.state != CertState::Valid {
            // The renewal of a wildcard certificate is manual by nature. This
            // button is what the notices point at.
            extra.push_str(&format!(
                r#"<h2>Zertifikat über DNS ausstellen</h2>
<p class="muted">Wildcard-Domains kann keine Zertifizierungsstelle über HTTP prüfen. paneld
erzeugt einen Auftrag und zeigt die TXT-Records, die in die DNS-Zone gehören; nach dem
Eintragen schließt derselbe Knopf den Auftrag ab. Steht in <code>panel.toml</code> unter
<code>[dns]</code> ein Anbieter, setzt das Panel die Records selbst und schließt den
Auftrag in einem Zug ab — dann ist bei Ablauf keine Handarbeit mehr nötig. Ohne Anbieter
wird das Ergebnis <strong>nicht</strong> automatisch erneuert.</p>
<form method="post" action="/sites/{slug}/certificate/dns-start">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit">Auftrag starten und Records anzeigen</button>
</form>"#,
                slug = slug,
                csrf = esc(csrf),
            ));
        }
    }
    if writable {
        if let Some(csrf) = page.csrf {
            extra.push_str(&format!(
                r#"<h2>Eigenes Zertifikat importieren</h2>
<p class="muted">Zertifikatskette und privaten Schlüssel als PEM einfügen. Der Daemon prüft
die Kette, den Schlüssel und die Restlaufzeit, bevor er das bisherige Paar ersetzt; die Site
wechselt dabei auf „Eigenes Zertifikat“ und der Vhost wird neu geladen. paneld erneuert ein
importiertes Paar nie von selbst.</p>
<form method="post" action="/sites/{slug}/certificate/import">
<input type="hidden" name="csrf" value="{csrf}">
<p><label for="fullchain">Zertifikatskette (PEM)</label>
<textarea id="fullchain" name="fullchain" rows="6" required spellcheck="false"
          placeholder="-----BEGIN CERTIFICATE-----"></textarea></p>
<p><label for="privkey">Privater Schlüssel (PEM)</label>
<textarea id="privkey" name="privkey" rows="6" required spellcheck="false"
          placeholder="-----BEGIN PRIVATE KEY-----"></textarea></p>
<button type="submit">Importieren und Vhost neu laden</button>
</form>
<p class="hint">Akzeptiert werden <code>BEGIN PRIVATE KEY</code>, <code>BEGIN RSA PRIVATE KEY</code>
und <code>BEGIN EC PRIVATE KEY</code>; verschlüsselte Schlüssel lehnt nginx ab und der Import
ebenfalls. Höchstens 128 KiB je Feld. Gültige Paare ersetzt nur ein neuer Import.</p>"#,
                slug = slug,
                csrf = esc(csrf),
            ));
        }
    }

    let body = format!(
        r#"<h2>Zertifikat — {name}</h2>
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
{extra}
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
        extra = extra,
    );

    shell(page, &body)
}

/// Detail page when the daemon refused to inspect the certificate.
pub fn site_certificate_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let body = format!(
        r#"<h2>Zertifikat — {name}</h2>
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

/// The same parts as words a reader recognizes, for the probe table.
///
/// The file list names the paths (`/etc/paneld, /etc/kodimans`) because it
/// answers "what is in this file?"; the probe answers "what was checked?", and
/// there the German label is the one the problem lines use.
fn probe_kind_label(kind: BackupKind) -> &'static str {
    match kind {
        BackupKind::Database => "Datenbank",
        BackupKind::PaneldEtc => "Einstellungen und Zertifikate",
        BackupKind::NginxSites => "nginx-Sites",
        BackupKind::Www => "Web-Verzeichnisse",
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
    probe: &BackupProbeReport,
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
        r#"<h2>Backups</h2>
<p class="muted">Vom Daemon aus <code>{dir}</code> gelesen · Aufbewahrung {keep_days} Tage ·
{count} Dateien, {total} gesamt ·
<a class="plain" href="/backups/remote">Remote-Kopien</a></p>
{flash}
{stale}
{probe}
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
        probe = backup_probe(probe, can_write, page.csrf.unwrap_or_default(), now),
        list = list,
        start = start,
        restore_hint = restore_hint,
        delete_hint = delete_hint,
    );

    shell(page, &body)
}

/// The restore probe: verdict, parts, and the button that starts one.
///
/// Three states the page has to keep apart — never ran, running, and a report —
/// because "no report" and "failed run" would otherwise look the same. The
/// numbers are the ones the daemon wrote; the page adds no interpretation
/// except the age.
fn backup_probe(probe: &BackupProbeReport, can_write: bool, csrf: &str, now: i64) -> String {
    let mut body = String::new();

    if probe.running {
        body.push_str(
            "<p class=\"warn\">Eine Probe läuft gerade. Sie liest die Archive vollständig durch; \
             das Ergebnis erscheint nach dem Lauf auf dieser Seite.</p>",
        );
    } else {
        match probe.at {
            None => body.push_str(
                "<p class=\"muted\">Noch keine Restore-Probe gelaufen. Der Daemon prüft \
                 wöchentlich, ob sich das jüngste Backup zurückspielen lässt — ein Backup, das \
                 sich nicht zurückspielen lässt, ist keines.</p>",
            ),
            Some(at) => {
                let age = esc(&backup_age(at, now));
                let stale = now.saturating_sub(at) > probe.stale_secs;
                let (class, verdict) = if !probe.ok {
                    ("tone-bad", "fehlgeschlagen")
                } else if stale {
                    ("tone-warn", "veraltet")
                } else {
                    ("tone-ok", "bestanden")
                };
                body.push_str(&format!(
                    "<p class=\"value {class}\">{verdict}</p>\n\
                     <p class=\"muted\">Letzter Lauf {age} · {sites} Site(s) im Archiv, \
                     {releases} mit Manifest · {files} Dateien, {bytes} geprüft</p>",
                    sites = probe.sites,
                    releases = probe.releases,
                    files = probe.files,
                    bytes = human_bytes(probe.bytes),
                ));
                if probe.skipped > 0 {
                    body.push_str(&format!(
                        "<p class=\"hint\">{} Site(s) ohne Manifest — für sie gibt es keine \
                         Prüfsummen, sie zählen nicht als geprüft.</p>",
                        probe.skipped
                    ));
                }
                if stale {
                    body.push_str(
                        "<p class=\"hint\">Die Probe läuft wöchentlich; ein Stand über acht Tagen \
                         sagt nichts mehr über das heutige Backup.</p>",
                    );
                }
            }
        }
    }

    if !probe.problems.is_empty() {
        body.push_str("<h3>Befunde</h3><ul class=\"warnings\">");
        for problem in &probe.problems {
            body.push_str(&format!("<li>{}</li>", esc(problem)));
        }
        body.push_str("</ul>");
    }

    if !probe.parts.is_empty() {
        body.push_str(
            "<table><thead><tr><th>Teil</th><th>Ergebnis</th><th>Gelesen</th></tr></thead><tbody>",
        );
        for part in &probe.parts {
            let (class, verdict) = match part.status {
                BackupProbeStatus::Ok => ("ok", "ok"),
                BackupProbeStatus::Failed => ("bad", "fehlgeschlagen"),
                BackupProbeStatus::Missing => ("warn", "fehlt"),
            };
            let file = match &part.file {
                Some(file) => format!("<code>{}</code>", esc(file)),
                None => "<span class=\"muted\">—</span>".to_string(),
            };
            body.push_str(&format!(
                "<tr><td>{kind}</td><td class=\"{class}\">{verdict}</td>\
                 <td>{file}<div class=\"hint\">{detail}</div></td></tr>",
                kind = probe_kind_label(part.kind),
                detail = esc(&part.detail),
            ));
        }
        body.push_str("</tbody></table>");
    }

    // The button belongs to the card; a viewer sees the verdict without it.
    if can_write {
        let disabled = if probe.running { " disabled" } else { "" };
        body.push_str(&format!(
            r#"<form method="post" action="/backups/probe">
<input type="hidden" name="csrf" value="{csrf}">
<button type="submit"{disabled}>Restore-Probe jetzt starten</button>
</form>"#,
            csrf = esc(csrf),
            disabled = disabled,
        ));
    }

    format!(
        r#"<section class="card"><h2>Restore-Probe</h2>
{body}
<p class="hint">Die Probe entpackt nichts: sie liest jedes Archiv bis zum Ende durch, prüft den
SQLite-Kopf der Datenbank-Kopie und vergleicht die Dateien des <strong>aktiven</strong> Releases
jeder Site mit dem Manifest, das der Deploy geschrieben hat. Damit belegt sie, dass die Bytes
vollständig und unverändert sind — nicht, dass nginx die Konfiguration akzeptiert oder ein Paket
installiert ist. Das Ergebnis steht in <code>&lt;root&gt;/backup-probe.json</code> (<code>0600</code>);
ein fehlgeschlagener Lauf oder ein Stand über acht Tagen meldet sich als
<code>backup-probe</code>.</p></section>"#,
        body = body,
    )
}

/// Confirmation page before one backup file is deleted.
///
/// Same shape as the other two delete pages (site, release): what will be gone,
/// what it does not affect, then the POST with the name and the CSRF token.
pub fn backup_delete(page: &Page<'_>, entry: &BackupEntry, now: i64, csrf: &str) -> String {
    let modified = local_stamp(entry.modified).unwrap_or_else(|| utc_stamp(entry.modified));

    let body = format!(
        r#"<section class="card"><h2>Backup löschen</h2>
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
    /// `require_2fa_for_admins` and this account is an admin: until the factor
    /// is confirmed, every other page sends the session back here.
    pub required: bool,
}

/// `/account/2fa`: set up, confirm or disable the second factor.
pub struct TwoFactorView<'a> {
    pub enabled: bool,
    pub pending: bool,
    pub recovery_left: i64,
    /// Turning it off is refused while the installation requires it.
    pub required: bool,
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
            r#"<h2>Zwei-Faktor-Authentifizierung einrichten</h2>
{alert}
<section class="card"><h2>1. Secret in die App übernehmen</h2>
<p class="muted">Authenticator-App öffnen und entweder den Link importieren oder das
Secret von Hand eintragen. Die App muss TOTP mit SHA-1, 6 Stellen und 30 Sekunden
verwenden — das ist bei Google Authenticator, Aegis, 1Password und Bitwarden die
Voreinstellung.</p>
<p>Secret: <code>{secret}</code></p>
<p class="muted">Link: <code style="word-break:break-all">{uri}</code></p></section>

<section class="card"><h2>2. Code bestätigen</h2>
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
        // While the installation requires the factor, the card cannot offer a
        // button that removes it: one POST from the session it protects would
        // void the operator's own setting. The way out is the config file,
        // which is also the documented recovery when a device is lost.
        let disable = if view.required {
            "<p class=\"hint\">Deaktivieren ist gesperrt: <code>require_2fa_for_admins</code> \
             in <code>panel.toml</code> macht den zweiten Faktor für Admin-Konten zur Pflicht. \
             Wer ihn abbestellen will, ändert die Datei und startet <code>panel-web</code> neu — \
             derselbe Weg führt zurück, wenn das Gerät verloren geht.</p>"
                .to_string()
        } else {
            format!(
                r#"<p class="muted">Zum Abschalten sind Passwort <em>und</em> ein gültiger Code nötig.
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
</form>"#,
                csrf = esc(csrf),
            )
        };
        format!(
            r#"<h2>Zwei-Faktor-Authentifizierung</h2>
{flash}{alert}
<section class="card"><h2>Aktiv</h2>
<p>Die Anmeldung verlangt nach dem Passwort einen Code aus der Authenticator-App.</p>
<p class="muted">Noch {recovery_left} von 8 Wiederherstellungscodes übrig. Sie ersetzen
den Code, wenn das Telefon fehlt; jeder Code gilt genau einmal.</p></section>

<section class="card"><h2>Deaktivieren</h2>
{disable}</section>
"#,
            flash = flash,
            alert = alert,
            recovery_left = view.recovery_left,
            disable = disable,
        )
    } else {
        let pending = if view.pending {
            "<p class=\"hint\">Eine Einrichtung wurde begonnen, aber nie bestätigt. Ein neues Secret ersetzt sie.</p>"
        } else {
            ""
        };
        // The requirement is the reason this page is the only reachable one.
        let requirement = if view.required {
            "<p class=\"hint\">Diese Installation verlangt für Admin-Konten einen zweiten \
             Faktor (<code>require_2fa_for_admins</code>). Bis zur Bestätigung führt jede \
             andere Seite zurück auf <code>/account</code>.</p>"
        } else {
            ""
        };
        format!(
            r#"<h2>Zwei-Faktor-Authentifizierung</h2>
{flash}{alert}
{requirement}
<section class="card"><h2>Aus</h2>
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
            requirement = requirement,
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
        r#"<h2>Zwei-Faktor-Authentifizierung aktiv</h2>
<section class="card"><h2>Wiederherstellungscodes</h2>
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
        r#"<section class="card"><h2>Zwei-Faktor-Authentifizierung</h2>
<p class="muted">{status}</p>
<p><a class="plain" href="/account/2fa">{link} →</a></p></section>"#,
        status = esc(&factor_status),
        link = factor_link,
    );

    // The banner is the only explanation for why nothing else opens, so it
    // stands before every card.
    let requirement = if two_factor.required && !two_factor.enabled {
        "<div class=\"alert\"><p><strong>Der zweite Faktor ist Pflicht.</strong> Diese \
         Installation verlangt für Admin-Konten einen bestätigten zweiten Faktor \
         (<code>require_2fa_for_admins</code> in <code>panel.toml</code>). Bis dahin führt \
         jede andere Seite zurück hierher. <a class=\"plain\" href=\"/account/2fa\">Jetzt \
         einrichten →</a></p></div>"
    } else {
        ""
    };
    let body = format!(
        r#"<h2>Konto</h2>
<p class="muted">Angemeldet als <strong>{username}</strong> — Rolle: {role}.</p>
{flash}
{requirement}

<section class="card"><h2>Passwort ändern</h2>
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

<section class="card"><h2>Sitzungen</h2>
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
        requirement = requirement,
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
        r#"<h2>Benutzer</h2>
<p class="muted">Administratoren verwalten Konten und Rollen. Operatoren dürfen Sites
anlegen und löschen, Konten mit „Nur Lesen“ sehen nur zu.</p>
{flash}
<table>
<thead><tr><th>Name</th><th>Benutzername</th><th>Rolle</th><th>Angelegt</th><th>Letzter Login</th><th></th></tr></thead>
<tbody>{rows}</tbody>
</table>

<section class="card"><h2>Benutzer anlegen</h2>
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
        r#"<section class="card"><h2>Benutzer löschen</h2>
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
pub(crate) fn url_component(value: &str) -> String {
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
        r#"<section class="card"><h2>Release löschen</h2>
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
        r#"<h2>Deploy · {name}</h2>
<p class="hint">Docroot <code>{docroot}</code> — jedes Archiv wird in ein neues Release unter
<code>releases/</code> entpackt; <code>current</code> zeigt erst nach erfolgreicher Prüfung darauf.</p>
{flash}
<div class="grid">{current}</div>
<h2>Letzte Releases</h2>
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
        r#"<h2>Audit-Log</h2>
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
/// Die Datenbankseite: MariaDB (verwaltet) und der PostgreSQL-Zustand.
#[allow(clippy::too_many_arguments)]
pub fn databases(
    page: &Page<'_>,
    csrf: &str,
    status: Option<&DatabaseStatusReport>,
    postgres: Option<&PostgresReport>,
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
                label = esc(&format!(
                    "{} ({}) · {}",
                    site.name,
                    site.slug,
                    engine_label(&site.database_engine)
                )),
            )
        })
        .collect();

    // Welche Sites an PostgreSQL gebunden sind, steht hier, weil „Anlegen“ für
    // sie woanders landet — eine Zeile, die das verschweigt, wäre eine Falle.
    let pg_sites: Vec<String> = sites
        .iter()
        .filter(|site| site.database_engine == "postgres")
        .map(|site| format!("{} ({})", site.name, site.slug))
        .collect();
    let pg_note = if pg_sites.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"hint\">An PostgreSQL gebunden: {}. „Anlegen“ legt dort \
             <code>site_&lt;stamm&gt;</code> samt Rolle an und führt zur \
             <a href=\"/databases/postgres\">PostgreSQL-Seite</a>, wo das Passwort steht.</p>",
            esc(&pg_sites.join(", "))
        )
    };

    let mut rows = String::new();
    for database in databases {
        rows.push_str(&format!(
            r#"<tr>
<td><a class="plain" href="/sites/{slug}">{site}</a><div class="hint"><code>{slug}</code></div></td>
<td><a class="plain" href="/databases/{slug}"><code>{name}</code></a><div class="hint">Tabellen und Verbindungen</div></td>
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
        r#"<h2>Datenbanken</h2>
<p class="muted">Eine Datenbank und ein eigener Benutzer pro Site. Name und
Benutzer werden aus dem Slug abgeleitet, das Passwort erzeugt der Daemon und
zeigt es hier — es steht nirgends sonst. Welche Engine eine Site benutzt,
entscheidet das Feld „Datenbank-Engine“ im Site-Formular: MariaDB legt hier an,
PostgreSQL auf der eigenen Seite.</p>
<p class="muted"><a class="plain" href="/databases/slow">Langsame Abfragen des Servers</a>
 <span class="hint">Slow-Query-Log ein- und ausschalten, Zeitgrenze setzen, letzte Einträge lesen.</span></p>
{flash}{alert}{availability}
<section class="card"><h2>Datenbank anlegen</h2>
<form class="inline" method="post" action="/databases/create">
  <input type="hidden" name="csrf" value="{csrf}">
  <select name="site" required>{options}</select>
  <button type="submit"{disabled}>Anlegen</button>
</form>
<p class="hint">Ein zweiter Aufruf repariert dieselbe Datenbank (idempotent) und
setzt ein neues Passwort. Verbindung: <code>mysql -u &lt;Benutzer&gt; -p &lt;Datenbank&gt;</code>
auf <code>localhost</code>.</p>
{pg_note}</section>

<section class="card"><h2>Angelegte Datenbanken</h2>
{table}</section>
{postgres}
"#,
        flash = flash_block(flash),
        alert = alert,
        availability = availability,
        csrf = esc(csrf),
        options = options,
        disabled = disabled,
        pg_note = pg_note,
        table = table,
        postgres = postgres_card(postgres),
    );

    shell(page, &body)
}

/// Der PostgreSQL-Zustand, gelesen, nicht verwaltet.
///
/// Das Panel führt MariaDB; PostgreSQL steht hier, damit ein Betreiber nicht
/// raten muss, ob der Cluster läuft und was darauf liegt. Deshalb gibt es hier
/// auch keinen einzigen Schreibknopf: Alles, was diese Karte zeigt, kommt aus
/// einem `SELECT`, und was fehlt, ist ein Zustand mit Begründung.
fn postgres_card(report: Option<&PostgresReport>) -> String {
    let body = match report {
        None => "<p class=\"hint\">Der Daemon antwortet nicht — der PostgreSQL-Zustand ist \
                 gerade unbekannt.</p>"
            .to_string(),
        Some(report) if !report.available => format!(
            "<p class=\"hint\"><code>psql</code> ist auf diesem Server nicht installiert. Das \
             Panel liest PostgreSQL über den Client; nach \
             <code>apt install postgresql-client</code> erscheint der Zustand hier.</p>\
             <p class=\"muted\">{note}</p>",
            note = esc(report.note.as_deref().unwrap_or_default()),
        ),
        Some(report) if !report.reachable => format!(
            "<p><strong>nicht erreichbar</strong> — der Client ist da, der Server antwortet \
             nicht.</p><p class=\"muted\">{note}</p>",
            note = esc(report.note.as_deref().unwrap_or_default()),
        ),
        Some(report) => {
            let version = report.version.as_deref().unwrap_or("unbekannt");
            let mut rows = String::new();
            for database in &report.databases {
                rows.push_str(&format!(
                    "<tr><td><code>{name}</code></td><td><code>{owner}</code></td>\
                     <td>{bytes}</td></tr>",
                    name = esc(&database.name),
                    owner = esc(&database.owner),
                    bytes = human_bytes(database.bytes),
                ));
            }
            let table = if rows.is_empty() {
                "<p class=\"muted\">Keine Datenbank auf dem Cluster.</p>".to_string()
            } else {
                format!(
                    "<table><thead><tr><th>Datenbank</th><th>Eigentümer</th><th>Größe</th>\
                     </tr></thead><tbody>{rows}</tbody></table>"
                )
            };
            format!(
                "<p><strong>erreichbar</strong> — Version <code>{version}</code>, \
                 {count} Datenbank(en).</p>{table}",
                version = esc(version),
                count = report.databases.len(),
                table = table,
            )
        }
    };

    format!(
        "<section class=\"card\"><h2>PostgreSQL</h2>\n\
         <p class=\"hint\">Eigene Datenbanken legst du unter \
         <a href=\"/databases/postgres\">PostgreSQL verwalten</a> an. Diese Karte zeigt den \
         ganzen Cluster — auch, was nicht dem Panel gehört.</p>\n\
         {body}</section>"
    )
}

/// `/databases/postgres`: die PostgreSQL-Datenbanken, die **das Panel** angelegt
/// hat.
///
/// Anders als [`postgres_card`] auf der Datenbankseite geht es hier nicht um
/// den Cluster, sondern um die eigenen Datenbanken: anlegen, Passwort erneuern,
/// Tabellen ansehen, sichern, löschen. Was nicht in `pg_databases` steht, ist
/// auf dieser Seite unsichtbar — auch `postgres` selbst.
pub fn postgres(
    page: &Page<'_>,
    csrf: &str,
    status: Option<&PostgresReport>,
    databases: &[PgDatabase],
    activity: Option<&PostgresActivityReport>,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };
    let (availability, disabled) = match status {
        Some(report) if report.available && report.reachable => (String::new(), ""),
        Some(report) if !report.available => (
            "<div class=\"alert\"><p><code>psql</code> ist auf diesem Server nicht \
             installiert. Nach <code>apt install postgresql-client</code> und einem Neustart \
             von <code>paneld</code> lassen sich Datenbanken anlegen.</p></div>"
                .to_string(),
            " disabled",
        ),
        Some(report) => (
            format!(
                "<div class=\"alert\"><p>Der PostgreSQL-Server antwortet nicht. {note}</p></div>",
                note = esc(report.note.as_deref().unwrap_or_default()),
            ),
            " disabled",
        ),
        None => (
            "<div class=\"alert\"><p>Der Daemon antwortet nicht — PostgreSQL lässt sich gerade \
             nicht verwalten.</p></div>"
                .to_string(),
            " disabled",
        ),
    };
    let version = status
        .and_then(|report| report.version.as_deref())
        .unwrap_or("unbekannt");

    let mut rows = String::new();
    for database in databases {
        let owner = match (&database.site_slug, &database.site_name) {
            (Some(slug), Some(name)) => format!(
                "<a class=\"plain\" href=\"/sites/{slug}\">{name}</a>",
                slug = esc(slug),
                name = esc(name)
            ),
            _ => "<span class=\"muted\">—</span>".to_string(),
        };
        rows.push_str(&format!(
            r#"<tr>
<td><a class="plain" href="/databases/postgres/detail?database={name}"><code>{name}</code></a><div class="hint">Tabellen und Größen</div></td>
<td>{owner}</td>
<td><code>{role}</code></td>
<td><code>{password}</code></td>
<td>{created}</td>
<td class="row-actions">
<form class="inline" method="post" action="/databases/postgres/rotate">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="database" value="{name}">
<button class="link" type="submit">Neues Passwort</button>
</form>
<a href="/databases/postgres/dump?database={name}">Dump</a>
<a class="danger" href="/databases/postgres/delete?database={name}">Löschen</a>
</td></tr>"#,
            name = esc(&database.name),
            owner = owner,
            role = esc(&database.db_role),
            password = esc(&database.password),
            created = stamp_or_dash(Some(database.created_at)),
            csrf = esc(csrf),
        ));
    }
    let table = if rows.is_empty() {
        "<p class=\"muted\">Noch keine PostgreSQL-Datenbank angelegt.</p>".to_string()
    } else {
        format!(
            "<table><thead><tr><th>Datenbank</th><th>Site</th><th>Rolle</th><th>Passwort</th>\
             <th>Angelegt</th><th></th></tr></thead><tbody>{rows}</tbody></table>"
        )
    };

    let body = format!(
        r#"<h2>PostgreSQL</h2>
<p class="muted">Datenbanken, die das Panel auf dem lokalen Cluster anlegt: eigene Rolle,
eigenes Passwort, eigener Eintrag. Name und Rolle werden aus dem Namen abgeleitet
(<code>site_&lt;name&gt;</code> und <code>s_&lt;name&gt;</code>), damit das Panel seine
Datenbanken von <code>postgres</code> und allem anderen unterscheiden kann.
Verbindung: <code>psql -h localhost -U &lt;Rolle&gt; -d &lt;Datenbank&gt;</code>.</p>
<p class="muted">Eine Site mit der Engine <code>postgres</code> bekommt ihre Datenbank über
„Anlegen“ auf <a class="plain" href="/databases">Datenbanken</a>; sie steht dann hier mit
ihrem Namen in der Spalte „Site“. Ohne Site bleibt eine Datenbank panel-eigen und lässt
sich wie jede andere verwalten.</p>
<p class="muted"><a class="plain" href="/databases">← Zurück zu den Datenbanken</a>
 <span class="hint">Cluster-Version <code>{version}</code></span></p>
{flash}{alert}{availability}
<section class="card"><h2>Datenbank anlegen</h2>
<form class="inline" method="post" action="/databases/postgres/create">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="text" name="name" required maxlength="40" placeholder="z. B. shop"
         aria-label="Kurzname der Datenbank">
  <button type="submit"{disabled}>Anlegen</button>
</form>
<p class="hint">Aus <code>shop</code> werden <code>site_shop</code> und die Rolle
<code>s_shop</code>. Ein zweiter Aufruf repariert dasselbe Paar (idempotent) und
setzt ein neues Passwort — Rolle und Datenbank entstehen nur, wenn sie fehlen;
ein neuer Name legt eine zweite Datenbank an.</p></section>

<section class="card"><h2>Angelegte Datenbanken</h2>
{table}</section>
{activity}"#,
        flash = flash_block(flash),
        alert = alert,
        availability = availability,
        csrf = esc(csrf),
        disabled = disabled,
        version = esc(version),
        table = table,
        activity = postgres_activity(activity),
    );

    shell(page, &body)
}

/// Die Verbindungen des Clusters — gelesen, ohne Knopf.
///
/// Sterben darf hier nichts: Ein `pg_terminate_backend` auf der falschen PID
/// beendet die Sitzung eines Menschen. Wer das braucht, sieht die PID und
/// benutzt `psql`.
fn postgres_activity(activity: Option<&PostgresActivityReport>) -> String {
    let Some(activity) = activity else {
        return String::new();
    };
    let mut rows = String::new();
    for process in &activity.processes {
        rows.push_str(&format!(
            "<tr><td><code>{pid}</code></td><td><code>{user}</code></td>\
             <td><code>{database}</code></td><td>{state}</td><td>{client}</td>\
             <td>{seconds}</td><td><code class=\"wrap\">{query}</code></td></tr>",
            pid = process.pid,
            user = esc(&process.user),
            database = esc(&process.database),
            state = esc(&process.state),
            client = if process.client.is_empty() {
                "lokal".to_string()
            } else {
                esc(&process.client)
            },
            seconds = process.seconds,
            query = esc(&process.query),
        ));
    }
    let table = if rows.is_empty() {
        "<p class=\"muted\">Keine Verbindung.</p>".to_string()
    } else {
        format!(
            "<table><thead><tr><th>PID</th><th>Rolle</th><th>Datenbank</th><th>Zustand</th>\
             <th>Client</th><th>Sekunden</th><th>Abfrage</th></tr></thead>\
             <tbody>{rows}</tbody></table>"
        )
    };
    format!(
        "<section class=\"card\"><h2>Verbindungen</h2>\
         <p class=\"hint\">Alle Sitzungen des Clusters, auch die von Anwendungen außerhalb \
         des Panels.</p>{table}</section>"
    )
}

/// `/databases/postgres/detail`: Tabellen und Größen einer Panel-Datenbank.
/// Detailseite einer Panel-Datenbank: Tabellen, Dump-Download und der Weg
/// zurück aus einem Dump.
///
/// Das Formular ist das Gegenstück zum Download: `pg_dump` schreibt eine Datei,
/// und diese Datei ist der einzige Weg, einen Stand wiederherzustellen. Der
/// Daemon sichert vorher selbst — der Hinweis im Formular sagt das, weil ein
/// Restore der Moment ist, in dem man es wissen will.
pub fn postgres_detail(
    page: &Page<'_>,
    csrf: &str,
    database: &PgDatabase,
    tables: Option<&PostgresTablesReport>,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };
    let flash = flash_block(flash);
    // Eine site-gebundene Datenbank sagt auf der Detailseite, wem sie gehört:
    // der Name allein verrät es nicht, und „welche Anwendung schreibt hier?“
    // ist die Frage, mit der man diese Seite öffnet.
    let owner = match (&database.site_slug, &database.site_name) {
        (Some(slug), Some(name)) => format!(
            " Gehört zur Site <a class=\"plain\" href=\"/sites/{slug}\">{name}</a>.",
            slug = esc(slug),
            name = esc(name)
        ),
        _ => " Panel-eigen, ohne Site.".to_string(),
    };
    let body = match tables {
        Some(report) if report.tables.is_empty() => {
            "<p class=\"muted\">Keine Tabelle — die Datenbank ist leer oder noch nicht \
             migriert.</p>"
                .to_string()
        }
        Some(report) => {
            let mut rows = String::new();
            for table in &report.tables {
                rows.push_str(&format!(
                    "<tr><td><code>{name}</code></td><td>{rows}</td><td>{bytes}</td></tr>",
                    name = esc(&table.name),
                    rows = table.rows,
                    bytes = human_bytes(table.bytes),
                ));
            }
            format!(
                "<table><thead><tr><th>Tabelle</th><th>Zeilen (geschätzt)</th>\
                 <th>Größe</th></tr></thead><tbody>{rows}</tbody></table>\
                 <p class=\"hint\">Zeilen sind der Stand der letzten <code>ANALYZE</code>; ein \
                 <code>count(*)</code> über alle Tabellen würde die Seite blockieren, die man \
                 öffnet, um zu sehen, warum etwas langsam ist.</p>"
            )
        }
        None => "<p class=\"muted\">Die Tabelle ließ sich nicht lesen — Details im Journal \
                 (<code>journalctl -u paneld</code>).</p>"
            .to_string(),
    };

    let body = format!(
        r#"{alert}{flash}
<h2>PostgreSQL · <code>{name}</code></h2>
<p class="muted">Rolle <code>{role}</code>. Angelegt {created}.{owner}</p>
<p class="muted"><a class="plain" href="/databases/postgres">← Zurück zur Übersicht</a>
· <a class="plain" href="/databases/postgres/dump?database={name}">Dump herunterladen</a></p>
<section class="card"><h2>Tabellen</h2>{body}</section>
<section class="card"><h2>Dump einspielen</h2>
<p>Eine Datei aus <code>pg_dump</code> (Textformat) ersetzt den Inhalt dieser Datenbank.
<code>pg_dump --no-owner --no-acl</code> ist der Weg, der zu einer frischen Datenbank passt —
die Rollen von damals gibt es hier vielleicht nicht mehr.</p>
<p class="hint">Vor dem Einspielen sichert der Daemon den aktuellen Stand als Dump. Scheitert
schon diese Sicherung, wird nichts eingespielt. Ein abgebrochener Import hinterlässt den
halb eingespielten Stand — die Sicherung ist dann der Weg zurück.</p>
<form method="post" action="/databases/postgres/restore?database={name}" enctype="multipart/form-data">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Ablage <input type="file" name="file" required></label>
  <button type="submit">Einspielen</button>
</form>
<p class="muted">Bis 64 MiB. Größere Dumps gehören auf die Shell:
<code>runuser -u postgres -- psql -d {name} -f datei.sql</code>.</p>
</section>"#,
        alert = alert,
        flash = flash,
        name = esc(&database.name),
        role = esc(&database.db_role),
        created = stamp_or_dash(Some(database.created_at)),
        owner = owner,
        body = body,
        csrf = esc(csrf),
    );

    shell(page, &body)
}

/// Bestätigung vor dem `DROP DATABASE`.
pub fn postgres_delete(page: &Page<'_>, csrf: &str, database: &PgDatabase) -> String {
    let body = format!(
        r#"<h2>PostgreSQL-Datenbank löschen</h2>
<section class="card"><h2>{name}</h2>
<p>Gelöscht werden die Datenbank <code>{name}</code> und die Rolle <code>{role}</code> —
mit allen Tabellen, Daten und Rechten. Offene Verbindungen werden dabei getrennt. Das
lässt sich nicht rückgängig machen; ein Dump vorher ist der übliche Weg.</p>
<p class="hint">Die Zeile im Panel verschwindet mit. Andere Datenbanken auf dem Cluster
bleiben unberührt.</p>
<form method="post" action="/databases/postgres/drop">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="database" value="{name}">
  <button class="danger" type="submit">Endgültig löschen</button>
  <a class="link" href="/databases/postgres">Abbrechen</a>
</form></section>"#,
        name = esc(&database.name),
        role = esc(&database.db_role),
        csrf = esc(csrf),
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
        r#"<h2>Datenbank löschen</h2>
<section class="card"><h2>{name}</h2>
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

// ---------------------------------------------------------------------------
// File browser of one site
// ---------------------------------------------------------------------------

/// Breadcrumb of the file browser: one link per parent directory.
///
/// The path segments come from the daemon, which already refused `..` and
/// control characters; they are percent-encoded again so a file name with
/// spaces or `&` still produces a working link.
fn file_crumbs(slug: &str, path: &str) -> String {
    let mut crumbs = vec![format!(
        "<a class=\"plain\" href=\"/sites/{slug}/files\">Dateien</a>",
        slug = esc(slug)
    )];
    let mut prefix = String::new();
    for segment in path.split('/').filter(|part| !part.is_empty()) {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(segment);
        crumbs.push(format!(
            "<a class=\"plain\" href=\"/sites/{slug}/files?path={query}\">{label}</a>",
            slug = esc(slug),
            query = url_component(&prefix),
            label = esc(segment),
        ));
    }
    crumbs.join(" / ")
}

/// Directory of `path`; `""` for a file in the root.
fn parent_path(path: &str) -> String {
    match path.rfind('/') {
        Some(index) => path[..index].to_string(),
        None => String::new(),
    }
}

/// One row of the file table.
///
/// A directory links into itself, a file into the preview; the download is its
/// own link, so a click on a name never starts a transfer by accident. A
/// symlink is shown with its stored target and never followed — following it
/// would leave the jail of the release.
fn file_row(slug: &str, dir: &str, entry: &FileEntryReport, csrf: &str) -> String {
    let path = if dir.is_empty() {
        entry.name.clone()
    } else {
        format!("{dir}/{}", entry.name)
    };
    let query = url_component(&path);
    let label = esc(&entry.name);

    let (kind, name_cell, size, action) = match entry.kind.as_str() {
        "dir" => (
            "Verzeichnis",
            format!("<a class=\"plain\" href=\"/sites/{slug}/files?path={query}\">{label}/</a>"),
            "—".to_string(),
            String::new(),
        ),
        "file" => (
            "Datei",
            format!(
                "<a class=\"plain\" href=\"/sites/{slug}/files/preview?path={query}\">{label}</a>"
            ),
            human_bytes(entry.size),
            format!(
                "<a class=\"plain\" href=\"/sites/{slug}/files/download?path={query}\">Laden</a>"
            ),
        ),
        "link" => (
            "Link",
            format!("<code>{label}</code>"),
            "—".to_string(),
            String::new(),
        ),
        _ => (
            "Spezialdatei",
            format!("<code>{label}</code>"),
            "—".to_string(),
            String::new(),
        ),
    };

    let target = match entry.target.as_deref() {
        Some(target) => format!("<div class=\"hint\">→ <code>{}</code></div>", esc(target)),
        None => String::new(),
    };

    // Rename and delete are POSTs, so neither action travels in a link a
    // crawler or a prefetch could follow. The visible name is the value the
    // form starts with, not a hidden copy of it.
    let mut actions = action;
    if !actions.is_empty() {
        actions.push_str(" · ");
    }
    actions.push_str(&format!(
        "<form class=\"inline\" method=\"post\" action=\"/sites/{slug}/files/rename\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <input type=\"hidden\" name=\"path\" value=\"{path_attr}\">\
         <input type=\"text\" name=\"name\" value=\"{label}\" size=\"14\" spellcheck=\"false\" \
                aria-label=\"Neuer Name für {label}\">\
         <button type=\"submit\" class=\"link\">Umbenennen</button></form> \
         <form class=\"inline\" method=\"post\" action=\"/sites/{slug}/files/delete\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <input type=\"hidden\" name=\"path\" value=\"{path_attr}\">\
         <button type=\"submit\" class=\"link\">Löschen</button></form>",
        path_attr = esc(&path),
    ));

    format!(
        "<tr><td>{name_cell}{target}</td><td>{kind}</td><td>{size}</td>\
         <td>{modified}</td><td class=\"row-actions\">{action}</td></tr>",
        name_cell = name_cell,
        kind = kind,
        size = size,
        modified = stamp_or_dash(entry.modified),
        action = actions,
    )
}

/// How many files one upload may carry.
///
/// The body limit of the route would also bound it, but only in bytes: a few
/// thousand empty file fields would each open a staged upload in the daemon.
/// The number is shown in the form, so the route checks the same constant.
pub const MAX_UPLOAD_FILES: usize = 20;

/// Body limit of the upload route: four times one file.
///
/// A single file is bounded by the daemon (`MAX_UPLOAD_BYTES`, 64 MiB), so the
/// route only has to leave room for a batch. Four times the per-file limit
/// covers a whole theme or a photo set without holding a gigabyte of connection
/// open for a selection that was a mistake; everything above that needs a
/// second submission, and the form says so.
pub const MAX_UPLOAD_BODY_BYTES: usize = 4 * 64 * 1024 * 1024;

/// The hint under an upload form.
///
/// The numbers come from the same constants the route checks and the daemon
/// enforces, so a limit change cannot leave the text behind.
fn upload_hint() -> String {
    format!(
        "Bis zu {files} Dateien in einem Vorgang, je Datei höchstens {limit} MiB und \
         zusammen höchstens {total} MiB — darüber bricht die Übertragung ab, ohne eine halbe \
         Datei zu hinterlassen. Der Name kommt aus der gewählten Datei; ein bereits vorhandener \
         Name wird <em>nicht</em> überschrieben — vorher löschen oder umbenennen. Jede Datei \
         landet mit <code>0644</code> im aktiven Release und gehört dem Benutzer des \
         Verzeichnisses.",
        files = MAX_UPLOAD_FILES,
        total = MAX_UPLOAD_BODY_BYTES / (1024 * 1024),
        limit = panel_system::files::MAX_UPLOAD_BYTES / (1024 * 1024),
    )
}

/// The panel's own upload page: pick a site, then pick files.
///
/// The per-site file page carries the same form, but reaching it needed the
/// site's URL — and that page was the only place the form existed. This page
/// sits in the menu and works in two steps without JavaScript: the site is a
/// `GET` form that writes `?site=<slug>` into the address, the second step
/// renders the file input for that site. The upload itself posts to the site's
/// route, so limits, audit and redirect are the same code path.
///
/// `unknown` is a slug from a stale bookmark: the page says so instead of
/// silently showing the first site.
pub fn upload_page(
    page: &Page<'_>,
    sites: &[Site],
    selected: Option<&Site>,
    unknown: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match unknown {
        Some(slug) => format!(
            "<div class=\"alert\"><p>Die Site <code>{}</code> gibt es nicht (mehr) — bitte unten \
             eine auswählen.</p></div>",
            esc(slug)
        ),
        None => String::new(),
    };

    if sites.is_empty() {
        return shell(
            page,
            &format!(
                r#"{alert}<h2>Dateien hochladen</h2>
<p class="hint">Es gibt noch keine Site. Ein Upload landet im aktiven Release einer Site —
 <a class="plain" href="/sites/new">zuerst eine Site anlegen</a> und deployen.</p>
<p><a class="plain" href="/sites">Zur Site-Liste</a></p>
"#
            ),
        );
    }

    let mut options = String::new();
    for site in sites {
        let chosen = if matches!(selected, Some(current) if current.slug == site.slug) {
            " selected"
        } else {
            ""
        };
        options.push_str(&format!(
            // Text only: `<option>` holds no markup that a browser would render.
            "<option value=\"{slug}\"{chosen}>{name} ({slug})</option>",
            slug = esc(&site.slug),
            name = esc(&site.name),
        ));
    }

    let form = match selected {
        Some(site) => format!(
            r#"<fieldset>
  <legend>Dateien hochladen</legend>
  <form method="post" action="/sites/{slug}/files/upload" enctype="multipart/form-data">
    <input type="hidden" name="csrf" value="{csrf}">
    <label>Zielverzeichnis (optional)
      <input type="text" name="dir" spellcheck="false" autocapitalize="none"
             placeholder="z. B. assets/img — leer heißt Wurzel">
    </label>
    <input type="file" name="file" multiple required aria-label="Dateien">
    <button type="submit">Hochladen</button>
  </form>
  <p class="hint">{hint}</p>
  <p class="hint">Das Zielverzeichnis muss es schon geben — der Daemon legt keins an. Danach
  zeigt <a class="plain" href="/sites/{slug}/files">der Dateimanager</a> von
  <em>{name}</em>, was angekommen ist.</p>
</fieldset>
"#,
            slug = esc(&site.slug),
            csrf = csrf,
            hint = upload_hint(),
            name = esc(&site.name),
        ),
        None => String::new(),
    };

    let body = format!(
        r#"{alert}<h2>Dateien hochladen</h2>
<p class="muted">Ein Upload landet im aktiven Release einer Site. Zuerst die Site wählen,
 danach erscheint die Dateiauswahl.</p>
<fieldset>
  <legend>Site</legend>
  <form class="inline" method="get" action="/files">
    <select name="site" aria-label="Site">{options}</select>
    <button type="submit">Anzeigen</button>
  </form>
  <p class="hint">Die Auswahl steht in der Adresse (<code>?site=…</code>) — dieser Schritt
  braucht kein JavaScript und kein Sitzungsgedächtnis.</p>
</fieldset>
{form}
<p><a class="plain" href="/sites">Zur Site-Liste</a></p>
"#,
        alert = alert,
        options = options,
        form = form,
    );

    shell(page, &body)
}

/// The file browser of one site: listing, writing operations and the upload
/// form.
///
/// Everything the table says comes from the daemon, which is also the only
/// process that may read `/var/www`; the panel never touches the release
/// itself. `flash` carries the outcome of the last upload — the count comes
/// from the redirect, never from the request body.
pub fn site_files(
    page: &Page<'_>,
    site: &Site,
    listing: &FileListingReport,
    flash: Option<&Flash<'_>>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());
    let feedback = flash_block(flash);

    // The up-link is only offered when there is something above: the root has
    // no parent, and an empty `?path=` would be the same page again.
    let up = if listing.path.is_empty() {
        String::new()
    } else {
        let above = parent_path(&listing.path);
        if above.is_empty() {
            format!(
                "<p><a class=\"plain\" href=\"/sites/{slug}/files\">\
                 Übergeordnetes Verzeichnis</a></p>"
            )
        } else {
            format!(
                "<p><a class=\"plain\" href=\"/sites/{slug}/files?path={query}\">\
                 Übergeordnetes Verzeichnis</a></p>",
                query = url_component(&above)
            )
        }
    };

    let content = if listing.missing {
        "<p class=\"hint\">Diese Site hat noch kein aktives Release. Nach dem ersten \
         Deploy erscheint hier der Inhalt von <code>current</code>.</p>"
            .to_string()
    } else if listing.entries.is_empty() {
        "<p class=\"hint\">Dieses Verzeichnis ist leer.</p>".to_string()
    } else {
        let mut rows = String::new();
        for entry in &listing.entries {
            rows.push_str(&file_row(&site.slug, &listing.path, entry, &csrf));
        }
        let more = if listing.truncated {
            "<p class=\"hint\">Die Liste ist gekürzt — das Verzeichnis enthält mehr Einträge, \
             als eine Antwort tragen kann.</p>"
        } else {
            ""
        };
        format!(
            "<table>\n<thead><tr><th>Name</th><th>Typ</th><th>Größe</th><th>Geändert</th>\
             <th></th></tr></thead>\n<tbody>{rows}</tbody>\n</table>\n{more}",
            rows = rows,
            more = more,
        )
    };

    let body = format!(
        r#"{feedback}<h2>Dateien — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/php">PHP</a> ·
 <a class="plain" href="/sites/{slug}/protect">Schutz</a> ·
 <a class="plain" href="/sites/{slug}/integrity">Integrität</a> ·
 <a class="plain" href="/sites/{slug}/deploy">deployen</a> ·
 <a class="plain" href="/sites/{slug}/files/trash">Papierkorb</a></p>
<p class="muted">{crumbs}</p>
<p class="muted">Verzeichnis auf dem Server: <code>{absolute}</code></p>
{up}
<fieldset>
  <legend>Neu anlegen</legend>
  <form class="inline" method="post" action="/sites/{slug}/files/new">
    <input type="hidden" name="csrf" value="{csrf}">
    <input type="hidden" name="path" value="{dir}">
    <input type="text" name="name" placeholder="notiz.txt oder ordner" spellcheck="false"
           autocapitalize="none" aria-label="Name">
    <button type="submit" name="kind" value="file">Datei anlegen</button>
    <button type="submit" name="kind" value="dir">Ordner anlegen</button>
  </form>
  <p class="hint">Eine Ebene pro Schritt. Neue Einträge erben den Eigentümer des Verzeichnisses,
  in dem sie entstehen.</p>
</fieldset>
<fieldset>
  <legend>Dateien hochladen</legend>
  <form method="post" action="/sites/{slug}/files/upload" enctype="multipart/form-data">
    <input type="hidden" name="csrf" value="{csrf}">
    <input type="hidden" name="dir" value="{dir}">
    <input type="file" name="file" multiple aria-label="Dateien" required>
    <button type="submit">Hochladen</button>
  </form>
  <p class="hint">{hint}</p>
</fieldset>
<fieldset>
  <legend>Rechte ändern</legend>
  <form class="inline" method="post" action="/sites/{slug}/files/mode">
    <input type="hidden" name="csrf" value="{csrf}">
    <input type="hidden" name="dir" value="{dir}">
    <input type="text" name="name" placeholder="index.html" spellcheck="false"
           autocapitalize="none" aria-label="Datei in diesem Verzeichnis" required>
    <input type="text" name="mode" placeholder="644" inputmode="numeric" size="4"
           aria-label="Rechte in Oktal" required>
    <button type="submit">Rechte setzen</button>
  </form>
  <p class="hint">Oktal, z. B. <code>644</code> für Dateien und <code>755</code> für
  Verzeichnisse. <code>setuid</code>, <code>setgid</code> und <code>sticky</code> lehnt der
  Daemon ab, ebenso Symlinks (deren Rechte gehören dem Ziel) und das
  Release-Wurzelverzeichnis.</p>
</fieldset>
{content}
<p class="hint">Diese Seite schreibt in das <em>aktive</em> Release
(<code>releases/…</code>). Ein neuer Deploy ersetzt es — Änderungen, die bleiben sollen,
gehören in die Quelle. Löschen legt eine Datei oder ein <em>leeres</em> Verzeichnis in den
Papierkorb (14 Tage, siehe oben) und löscht nie rekursiv. Symlinks werden angezeigt, aber
nie verfolgt.</p>
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        crumbs = file_crumbs(&site.slug, &listing.path),
        absolute = esc(&listing.absolute),
        dir = esc(&listing.path),
        csrf = csrf,
        up = up,
        content = content,
        feedback = feedback,
        hint = upload_hint(),
    );

    shell(page, &body)
}

/// The trash of one site: what was deleted, when, and the way back.
pub fn site_files_trash(
    page: &Page<'_>,
    site: &Site,
    report: &FileTrashReport,
    flash: Option<&Flash<'_>>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());
    let feedback = flash_block(flash);

    let content = if report.entries.is_empty() {
        "<p class=\"hint\">Der Papierkorb ist leer.</p>".to_string()
    } else {
        let mut rows = String::new();
        for entry in &report.entries {
            let kind = match entry.kind.as_str() {
                "dir" => "Verzeichnis",
                "link" => "Link",
                "file" => "Datei",
                _ => "Spezialdatei",
            };
            let size = if entry.kind == "dir" {
                "—".to_string()
            } else {
                human_bytes(entry.size)
            };
            rows.push_str(&format!(
                r#"<tr><td><code>{path}</code></td><td>{kind}</td><td>{size}</td><td>{day}</td>
<td class="actions"><form class="inline" method="post"
 action="/sites/{slug}/files/trash/restore">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="id" value="{id}">
<button type="submit">Wiederherstellen</button></form></td></tr>"#,
                path = esc(&entry.path),
                id = esc(&entry.id),
                day = esc(&entry.day),
            ));
        }
        format!(
            "<table>\n<thead><tr><th>Pfad</th><th>Typ</th><th>Größe</th><th>Gelöscht</th>\
             <th></th></tr></thead>\n<tbody>{rows}</tbody>\n</table>"
        )
    };

    let body = format!(
        r#"{feedback}<h2>Papierkorb — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}/files">Dateibrowser</a> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a></p>
<p class="hint">Gelöschte Dateien und leere Verzeichnisse bleiben {days} Tage hier. Ein
Eintrag kehrt an seinen alten Pfad zurück; ist der inzwischen wieder belegt, lehnt der
Daemon ab, statt die neue Datei zu überschreiben. Der Papierkorb liegt unter
<code>.trash/</code> neben <code>releases/</code>, wird nie ausgeliefert und beim nächsten
Löschen von der Aufbewahrung mit aufgeräumt.</p>
{content}
<p><a class="plain" href="/sites/{slug}/files">Zurück zum Dateibrowser</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        days = report.keep_days,
        content = content,
    );

    shell(page, &body)
}

/// The beginning of one file, plus a download link for the whole thing.
pub fn site_file_preview(page: &Page<'_>, site: &Site, preview: &FilePreviewReport) -> String {
    let slug = esc(&site.slug);
    let query = url_component(&preview.path);

    let content = match (&preview.text, &preview.data) {
        (Some(text), _) => format!("<pre class=\"log\">{}</pre>", esc(text)),
        (None, Some(data)) => format!(
            "<p class=\"hint\">Binärdatei — die Vorschau zeigt den Anfang als Base64.</p>\n\
             <pre class=\"log\">{}</pre>",
            esc(data)
        ),
        (None, None) => "<p class=\"hint\">Die Datei ist leer.</p>".to_string(),
    };

    let truncated = if preview.truncated {
        "<p class=\"hint\">Nur der Anfang der Datei wird angezeigt — der Rest steht im \
         Download.</p>"
    } else {
        ""
    };

    // Editing is offered only for a complete text file: a truncated preview
    // would save half the file back and silently cut the rest.
    let editor = match (&preview.text, preview.truncated) {
        (Some(text), false) => format!(
            r#"<form method="post" action="/sites/{slug}/files/save">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="path" value="{path_attr}">
  <label>Inhalt (höchstens {limit} KiB)
    <textarea name="text" rows="18" spellcheck="false">{text}</textarea>
  </label>
  <button type="submit">Speichern</button>
</form>
<p class="hint">Gespeichert wird direkt im aktiven Release; der nächste Deploy überschreibt
die Datei.</p>"#,
            csrf = esc(page.csrf.unwrap_or_default()),
            path_attr = esc(&preview.path),
            limit = panel_system::files::MAX_WRITE_BYTES / 1024,
            text = esc(text),
        ),
        _ => "<p class=\"hint\">Diese Datei lässt sich hier nicht bearbeiten (binär, zu groß \
              oder gekürzt) — bitte herunterladen, lokal ändern und neu deployen.</p>"
            .to_string(),
    };

    let body = format!(
        r#"<h2>Datei — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}/files?path={parent}">zurück zum Verzeichnis</a> ·
 <a class="plain" href="/sites/{slug}/files/download?path={query}">herunterladen</a></p>
<p class="muted">Datei: <code>{path}</code> · {size}</p>
{truncated}
{content}
{editor}
<p><a class="plain" href="/sites/{slug}/files">Zurück zum Dateibrowser</a></p>
"#,
        name = esc(&site.name),
        path = esc(&preview.path),
        size = human_bytes(preview.size),
        parent = url_component(&parent_path(&preview.path)),
        query = query,
        truncated = truncated,
        content = content,
        editor = editor,
    );

    shell(page, &body)
}

/// The file browser when the daemon refused to read the directory.
pub fn site_files_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>Dateien — {name}</h2>
<div class="alert"><p>Der Daemon konnte das Verzeichnis nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/files">Erneut versuchen</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

/// The download was cut off because the file is larger than the panel buffers.
pub fn site_files_too_large(page: &Page<'_>, site: &Site, path: &str, limit: u64) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>Download zu groß — {name}</h2>
<div class="alert"><p><code>{path}</code> ist größer als {limit}. Das Panel sammelt einen
Download im Speicher und bricht deshalb hier ab — die Datei bleibt auf dem Server
unverändert.</p></div>
<p><a class="plain" href="/sites/{slug}/files?path={parent}">Zurück zum Verzeichnis</a> ·
 <a class="plain" href="/sites/{slug}/files">Zum Dateibrowser</a></p>
"#,
        name = esc(&site.name),
        path = esc(path),
        limit = human_bytes(limit),
        parent = url_component(&parent_path(path)),
    );

    shell(page, &body)
}
// ---------------------------------------------------------------------------
// Integrity of a release
// ---------------------------------------------------------------------------

/// One of the three deviation lists, or nothing when it is empty.
fn integrity_table(title: &str, paths: &[String], total: usize) -> String {
    if paths.is_empty() {
        return String::new();
    }

    let mut rows = String::new();
    for path in paths {
        rows.push_str(&format!("<tr><td><code>{}</code></td></tr>", esc(path)));
    }

    format!(
        "<h3>{title} <span class=\"muted\">({total})</span></h3>\n\
         <table>\n<thead><tr><th>Pfad</th></tr></thead>\n<tbody>{rows}</tbody>\n</table>\n"
    )
}

/// The button that accepts the current release as the new reference.
///
/// Only rendered for admins: the handler refuses everyone else anyway, and a
/// button that always fails is worse than none.
fn integrity_accept_form(slug: &str, csrf: &str) -> String {
    format!(
        r#"<fieldset>
  <legend>Manifest neu aufnehmen</legend>
  <form class="inline" method="post" action="/sites/{slug}/integrity">
    <input type="hidden" name="csrf" value="{csrf}">
    <button type="submit">Aktuellen Stand akzeptieren</button>
  </form>
  <p class="hint">Schreibt die Prüfsummen des <em>aktiven</em> Releases neu. Danach ist der
  Vergleich leer — jede Änderung, die davor passiert ist, gilt als gewollt.</p>
</fieldset>
"#
    )
}

/// The integrity page: manifest facts, deviations and the accept button.
pub fn site_integrity(
    page: &Page<'_>,
    site: &Site,
    report: &IntegrityReport,
    admin: bool,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());

    let facts = if report.available {
        format!(
            "<p class=\"muted\">Release <code>{release}</code> · Manifest vom {created} · \
             {files} Dateien · {bytes}</p>",
            release = esc(&report.release),
            created = stamp_or_dash(report.manifest_created),
            files = report.manifest_files,
            bytes = human_bytes(report.manifest_bytes),
        )
    } else {
        String::new()
    };

    let verdict = if !report.available {
        format!(
            "<div class=\"alert\"><p>{}</p></div>",
            esc(report
                .reason
                .as_deref()
                .unwrap_or("Kein Vergleich möglich."))
        )
    } else if report.added_count + report.modified_count + report.missing_count == 0 {
        "<div class=\"flash ok\"><p>Unverändert: der Release stimmt mit seinem Manifest \
         überein.</p></div>"
            .to_string()
    } else {
        format!(
            "<div class=\"alert\"><p>{} Datei(en) neu, {} geändert, {} fehlt — \
             der Release weicht vom Manifest ab.</p></div>",
            report.added_count, report.modified_count, report.missing_count
        )
    };

    let mut tables = String::new();
    if report.available {
        tables.push_str(&integrity_table(
            "Neu",
            &report.added,
            report.added_count as usize,
        ));
        tables.push_str(&integrity_table(
            "Geändert",
            &report.modified,
            report.modified_count as usize,
        ));
        tables.push_str(&integrity_table(
            "Fehlt",
            &report.missing,
            report.missing_count as usize,
        ));
        if report.truncated {
            tables.push_str(&format!(
                "<p class=\"hint\">Die Tabellen zeigen höchstens {} Einträge je Liste; \
                 die Zähler nennen die vollständige Zahl.</p>",
                panel_system::integrity::MAX_REPORT_ROWS
            ));
        }
    }

    let accept = if admin {
        integrity_accept_form(&site.slug, &csrf)
    } else {
        String::new()
    };

    let body = format!(
        r#"<h2>Integrität — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}/files">Dateien</a> ·
 <a class="plain" href="/sites/{slug}/deploy">deployen</a> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a></p>
{facts}
{verdict}
{tables}
{accept}
<p class="hint">Der Daemon schreibt nach jedem Deploy ein SHA-256-Manifest
(<code>&lt;site&gt;/manifests/&lt;release&gt;.json</code>) außerhalb des Docroots und vergleicht
beim Aufruf dieser Seite über denselben Jail wie der Dateibrowser. Verknüpfungen werden weder
angezeigt noch verfolgt; ein Manifest ist eine Diagnose, keine Signatur — wer den Release
schreiben darf, darf auch das Manifest schreiben.</p>
<p><a class="plain" href="/sites/{slug}">Zurück zur Site</a></p>
"#,
        name = esc(&site.name),
        facts = facts,
        verdict = verdict,
        tables = tables,
        accept = accept,
    );

    shell(page, &body)
}

/// The integrity page when the daemon refused to hash the release.
pub fn site_integrity_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>Integrität — {name}</h2>
<div class="alert"><p>Der Daemon konnte den Release nicht prüfen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/integrity">Erneut versuchen</a> ·
 <a class="plain" href="/sites/{slug}/files">Zum Dateibrowser</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

// ---------------------------------------------------------------------------
// PHP settings of one site
// ---------------------------------------------------------------------------

/// What the PHP form keeps after a rejected save.
///
/// Strings, not numbers: a field the operator cleared must come back cleared
/// with the error, not silently replaced by a default.
#[derive(Debug, Default, Clone)]
pub struct PhpDraft {
    pub memory_mb: String,
    pub upload_mb: String,
    pub post_mb: String,
    pub max_execution_secs: String,
    pub max_children: String,
    pub display_errors: bool,
}

impl PhpDraft {
    /// The values currently written in the pool.
    pub fn new(settings: &PhpSettingsReport) -> Self {
        Self {
            memory_mb: settings.memory_mb.to_string(),
            upload_mb: settings.upload_mb.to_string(),
            post_mb: settings.post_mb.to_string(),
            max_execution_secs: settings.max_execution_secs.to_string(),
            max_children: settings.max_children.to_string(),
            display_errors: settings.display_errors,
        }
    }
}

/// Input bounds of the form, taken from the renderer so the two cannot drift.
struct PhpBounds;

impl PhpBounds {
    const MEMORY_MIN: u32 = panel_system::PhpSettings::MEMORY_MIN_MB;
    const MEMORY_MAX: u32 = panel_system::PhpSettings::MEMORY_MAX_MB;
    const UPLOAD_MIN: u32 = panel_system::PhpSettings::UPLOAD_MIN_MB;
    const UPLOAD_MAX: u32 = panel_system::PhpSettings::UPLOAD_MAX_MB;
    const EXEC_MIN: u32 = panel_system::PhpSettings::EXECUTION_MIN_SECS;
    const EXEC_MAX: u32 = panel_system::PhpSettings::EXECUTION_MAX_SECS;
    const CHILDREN_MIN: u32 = panel_system::PhpSettings::CHILDREN_MIN;
    const CHILDREN_MAX: u32 = panel_system::PhpSettings::CHILDREN_MAX;
}

/// The PHP pool of one site.
///
/// Only the tunable values have fields. `open_basedir`, `disable_functions` and
/// the socket are isolation and stay generated — the page says so, so nobody
/// wonders where they went.
pub fn site_php(
    page: &Page<'_>,
    site: &Site,
    report: &PhpReport,
    draft: &PhpDraft,
    can_write: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let state = match (&report.version, report.active) {
        (Some(version), true) => format!(
            "<p class=\"muted\">PHP <strong>{version}</strong> · Pool \
             <code>{pool}</code>{reloaded}</p>",
            version = esc(version),
            pool = esc(report.pool.as_deref().unwrap_or_default()),
            reloaded = if report.reloaded {
                " · php-fpm neu geladen"
            } else {
                ""
            },
        ),
        (Some(version), false) => format!(
            "<p class=\"muted\">PHP <strong>{version}</strong> · noch kein Pool geschrieben; \
             die Felder zeigen die Vorgaben.</p>",
            version = esc(version),
        ),
        (None, _) => "<p class=\"hint\">Für diese Site ist kein PHP aktiv — <code>.php</code> \
                      wird mit 404 beantwortet. Die Laufzeit lässt sich auf der \
                      Bearbeiten-Seite zuweisen.</p>"
            .to_string(),
    };

    let form = if can_write {
        php_form(
            &slug,
            &csrf,
            draft,
            report.version.as_deref().unwrap_or_default(),
        )
    } else {
        "<p class=\"hint\">PHP-Einstellungen ändern nur Admin und Operator.</p>".to_string()
    };

    let body = format!(
        r#"<h2>PHP — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/files">Dateien</a> ·
 <a class="plain" href="/sites/{slug}/protect">Schutz</a> ·
 <a class="plain" href="/sites/{slug}/logs">Logs</a></p>
{flash}
{alert}
{state}
{form}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        flash = flash_block(flash),
        alert = alert,
        state = state,
        form = form,
    );

    shell(page, &body)
}

/// The pool form. `version` is carried as a hidden field so a site with two
/// installed runtimes edits the one the page showed.
fn php_form(slug: &str, csrf: &str, draft: &PhpDraft, version: &str) -> String {
    format!(
        r#"<form class="stacked" method="post" action="/sites/{slug}/php">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="version" value="{version}">
  <label>memory_limit (MiB)
    <input type="number" name="memory_mb" value="{memory}" min="{memory_min}" max="{memory_max}" required>
  </label>
  <label>upload_max_filesize (MiB)
    <input type="number" name="upload_mb" value="{upload}" min="{upload_min}" max="{upload_max}" required>
  </label>
  <label>post_max_size (MiB)
    <input type="number" name="post_mb" value="{post}" min="{upload_min}" max="{upload_max}" required>
  </label>
  <label>max_execution_time (Sekunden)
    <input type="number" name="max_execution_secs" value="{exec}" min="{exec_min}" max="{exec_max}" required>
  </label>
  <label>pm.max_children (gleichzeitige Anfragen)
    <input type="number" name="max_children" value="{children}" min="{children_min}" max="{children_max}" required>
  </label>
  <label class="check"><input type="checkbox" name="display_errors" value="1"{checked}>
    display_errors — Fehlermeldungen im Browser anzeigen (nur zum Debuggen)</label>
  <button type="submit">Pool speichern</button>
</form>
<p class="hint">Der Daemon schreibt den Pool und lädt php-fpm neu; lehnt php-fpm die Datei ab,
wird der alte Stand wiederhergestellt. <code>post_max_size</code> muss mindestens so groß wie
<code>upload_max_filesize</code> sein. <code>open_basedir</code>, <code>disable_functions</code>
und der Socket bleiben fest — sie sind die Isolation der Site, keine Einstellung.</p>"#,
        slug = esc(slug),
        csrf = csrf,
        version = esc(version),
        memory = esc(draft.memory_mb.trim()),
        memory_min = PhpBounds::MEMORY_MIN,
        memory_max = PhpBounds::MEMORY_MAX,
        upload = esc(draft.upload_mb.trim()),
        upload_min = PhpBounds::UPLOAD_MIN,
        upload_max = PhpBounds::UPLOAD_MAX,
        post = esc(draft.post_mb.trim()),
        exec = esc(draft.max_execution_secs.trim()),
        exec_min = PhpBounds::EXEC_MIN,
        exec_max = PhpBounds::EXEC_MAX,
        children = esc(draft.max_children.trim()),
        children_min = PhpBounds::CHILDREN_MIN,
        children_max = PhpBounds::CHILDREN_MAX,
        checked = if draft.display_errors { " checked" } else { "" },
    )
}

/// The PHP page when the daemon could not read the pool.
pub fn site_php_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>PHP — {name}</h2>
<div class="alert"><p>Der Daemon konnte den Pool nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/php">Erneut versuchen</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

// ---------------------------------------------------------------------------
// Directory protection of one site
// ---------------------------------------------------------------------------

/// One user of the `htpasswd` file, with the form that removes it.
fn protect_user_row(slug: &str, name: &str, csrf: &str, can_write: bool, last: bool) -> String {
    let name_html = esc(name);
    if !can_write {
        return format!("<tr><td><code>{name_html}</code></td><td></td></tr>");
    }

    // The last user cannot be deleted on its own: without a user the realm is a
    // door nobody can open. `ProtectDisable` is the honest way out.
    let action = if last {
        "<span class=\"hint\">letzter Benutzer — Schutz zuerst abschalten</span>".to_string()
    } else {
        format!(
            r#"<form method="post" action="/sites/{slug}/protect/remove">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="name" value="{name_attr}">
  <button type="submit" class="danger">Entfernen</button>
</form>"#,
            slug = esc(slug),
            csrf = esc(csrf),
            name_attr = esc(name),
        )
    };

    format!(
        "<tr><td><code>{name_html}</code></td><td class=\"row-actions\">{action}</td></tr>",
        action = action,
    )
}

/// Directory protection of one site: realm, switch and the `htpasswd` users.
///
/// The page never shows a hash — `ProtectReport` carries names only, because
/// the daemon uses the same answer for the panel and for itself.
pub fn site_protect(
    page: &Page<'_>,
    site: &Site,
    report: &ProtectReport,
    can_write: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());
    let realm = esc(&report.realm);

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let state_line = if report.enabled {
        format!(
            "<p class=\"muted\">Status: <strong>aktiv</strong> · Realm <code>{realm}</code> · \
             {count} Benutzer{reloaded}</p>",
            count = report.users.len(),
            reloaded = if report.reloaded {
                " · nginx neu geladen"
            } else {
                ""
            },
        )
    } else {
        format!(
            "<p class=\"muted\">Status: <strong>aus</strong> · Realm <code>{realm}</code> \
             {hint}</p>",
            hint = if report.users.is_empty() {
                "· noch keine Benutzer"
            } else {
                "· Benutzer bleiben für das nächste Aktivieren gespeichert"
            },
        )
    };

    let users = if report.users.is_empty() {
        "<p class=\"hint\">Keine Benutzer angelegt.</p>".to_string()
    } else {
        let mut rows = String::new();
        let last = report.users.len() == 1;
        for name in &report.users {
            rows.push_str(&protect_user_row(&site.slug, name, &csrf, can_write, last));
        }
        format!(
            "<table>\n<thead><tr><th>Benutzer</th><th></th></tr></thead>\n\
             <tbody>{rows}</tbody>\n</table>",
            rows = rows,
        )
    };

    let controls = if can_write {
        format!(
            r#"<div class="grid">
<section class="card"><h3>{switch_title}</h3>
<form class="stacked" method="post" action="/sites/{slug}/protect/enable">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Realm (Text im Anmeldedialog)
    <input type="text" name="realm" value="{realm_attr}" maxlength="120" required>
  </label>
  <button type="submit">{switch_button}</button>
</form>
<p class="hint">Ein Reich ohne Benutzer lässt sich nicht einschalten — der Daemon lehnt es ab,
damit niemand eine Site sperrt, die er selbst nicht mehr öffnen kann.</p>
</section>
<section class="card"><h3>Benutzer</h3>
<form class="stacked" method="post" action="/sites/{slug}/protect/user">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Name
    <input type="text" name="name" maxlength="64" required autocomplete="off">
  </label>
  <label>Passwort
    <input type="password" name="password" minlength="8" maxlength="128" required autocomplete="new-password">
  </label>
  <button type="submit">Anlegen / Passwort setzen</button>
</form>
<p class="hint">Der Daemon speichert nur den bcrypt-Hash. Ein vorhandener Name bekommt das neue
Passwort — das ist der Weg, ein vergessenes zu ersetzen.</p>
{off}</section>
</div>"#,
            switch_title = if report.enabled {
                "Realm ändern"
            } else {
                "Schutz einschalten"
            },
            switch_button = if report.enabled {
                "Realm speichern"
            } else {
                "Einschalten"
            },
            slug = slug,
            csrf = csrf,
            realm_attr = esc(&report.realm),
            off = if report.enabled {
                format!(
                    r#"<form method="post" action="/sites/{slug}/protect/disable" class="inline">
  <input type="hidden" name="csrf" value="{csrf}">
  <button type="submit" class="danger">Schutz abschalten</button>
</form>"#,
                    slug = slug,
                    csrf = csrf,
                )
            } else {
                String::new()
            },
        )
    } else {
        "<p class=\"hint\">Verzeichnisschutz ändern nur Admin und Operator.</p>".to_string()
    };

    let body = format!(
        r#"<h2>Schutz — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/files">Dateien</a> ·
 <a class="plain" href="/sites/{slug}/php">PHP</a> ·
 <a class="plain" href="/sites/{slug}/logs">Logs</a></p>
{flash}
{alert}
{state_line}
{users}
{controls}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        flash = flash_block(flash),
        alert = alert,
        state_line = state_line,
        users = users,
        controls = controls,
    );

    shell(page, &body)
}

/// The protection page when the daemon could not read the files.
pub fn site_protect_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>Schutz — {name}</h2>
<div class="alert"><p>Der Daemon konnte den Verzeichnisschutz nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/protect">Erneut versuchen</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

/// `/settings`: the panel's own knobs.
///
/// Every field carries the sentence that says when it takes effect. That is the
/// one thing the page must not leave open: `listen` needs a restart, a session
/// lifetime does not, and an operator who changes a port and then reloads the
/// browser would otherwise think the save was lost.
pub fn settings_page(
    page: &Page<'_>,
    settings: &panel_system::settings::Settings,
    config_path: Option<&std::path::Path>,
    profile: &str,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };
    let flash = flash_block(flash);

    let Some(path) = config_path else {
        let body = format!(
            r#"<h2>Einstellungen</h2>
{flash}
<div class="alert"><p>panel-web läuft ohne Konfigurationsdatei — es wurde weder
<code>PANEL_CONFIG</code> gesetzt noch <code>panel.toml</code> im Arbeitsverzeichnis
oder unter <code>/etc/kodimans/panel.toml</code> gefunden. Die Werte unten stammen aus
den Profil-Vorgaben und lassen sich hier nicht speichern.</p></div>
<dl class="facts">
  <dt>Adresse</dt><dd><code>{listen}</code></dd>
  <dt>Sitzungsdauer</dt><dd>{session} Stunden</dd>
  <dt>Passwort</dt><dd>mindestens {password} Zeichen</dd>
  <dt>Adressfilter</dt><dd>{networks}</dd>
  <dt>Audit-Log</dt><dd>{audit}</dd>
  <dt>Zeitzone</dt><dd>{zone}</dd>
  <dt>ACME</dt><dd>{acme}</dd>
</dl>"#,
            listen = esc(&settings.listen),
            session = settings.session_hours,
            password = settings.password_min_len,
            networks = if settings.allowed_networks.is_empty() {
                "alle Adressen".to_string()
            } else {
                esc(&settings.allowed_networks.join(", "))
            },
            audit = settings
                .audit_keep_days
                .map(|days| format!("{days} Tage"))
                .unwrap_or_else(|| "unbegrenzt".to_string()),
            zone = if settings.timezone.trim().is_empty() {
                "Host (/etc/localtime)".to_string()
            } else {
                esc(&settings.timezone)
            },
            acme = if settings.acme_email.trim().is_empty() {
                "aus (keine Kontaktadresse)".to_string()
            } else {
                format!(
                    "{} über {}",
                    esc(settings.acme_email.trim()),
                    esc(if settings.acme_directory.trim().is_empty() {
                        panel_system::acme::LETS_ENCRYPT_PRODUCTION
                    } else {
                        settings.acme_directory.trim()
                    })
                )
            },
        );
        return shell(page, &body);
    };

    let networks = esc(&settings.allowed_networks.join("\n"));
    let audit = settings
        .audit_keep_days
        .map(|days| days.to_string())
        .unwrap_or_default();

    let body = format!(
        r#"<h2>Einstellungen</h2>
<p class="muted">Datei <code>{path}</code> · Profil <strong>{profile}</strong>.
Kommentare und alle Schlüssel, die diese Seite nicht kennt, bleiben beim Speichern erhalten.</p>
{flash}
{alert}
<form class="stacked" method="post" action="/settings/save">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Adresse der Oberfläche
    <input type="text" name="listen" value="{listen}" required
           placeholder="127.0.0.1:8444" spellcheck="false">
    <span class="hint">ADRESSE:PORT. <strong>Nach Neustart</strong> von panel-web wirksam.</span>
  </label>
  <label>Sitzungsdauer (Stunden)
    <input type="number" name="session_hours" value="{session}" min="{session_min}" max="{session_max}" required>
    <span class="hint">Gilt sofort für <em>neue</em> Anmeldungen; laufende Sitzungen behalten ihre Laufzeit.</span>
  </label>
  <label>Mindestlänge Passwort (Zeichen)
    <input type="number" name="password_min_len" value="{password}" min="{password_min}" max="{password_max}" required>
    <span class="hint">Gilt sofort für neue Passwörter. Darunter bleiben die Regeln aus
      <code>panel-core</code> in Kraft.</span>
  </label>
  <label>Adressfilter (eine Adresse oder ein Bereich pro Zeile)
    <textarea name="allowed_networks" rows="3" spellcheck="false"
              placeholder="203.0.113.0/24">{networks}</textarea>
    <span class="hint">Leer = jede Adresse. Gilt sofort; die eigene Adresse mit eintragen,
      sonst sperrt die nächste Anfrage aus.</span>
  </label>
  <label>Audit-Log aufbewahren (Tage)
    <input type="number" name="audit_keep_days" value="{audit}" min="1" max="3650" placeholder="unbegrenzt">
    <span class="hint">Leer = für immer. Das Aufräumen läuft beim Start; <strong>nach Neustart</strong> wirksam.</span>
  </label>
  <label>Zeitzone
    <input type="text" name="timezone" value="{zone}" placeholder="Europe/Berlin" spellcheck="false">
    <span class="hint">IANA-Name. Leer = Zone des Hosts. <strong>Nach Neustart</strong> wirksam.</span>
  </label>
  <fieldset>
    <legend>Let's Encrypt (ACME)</legend>
    <label>Kontaktadressen (mit Kommas trennen)
      <input type="email" multiple name="acme_email" value="{acme_email}" placeholder="admin@example.com"
             spellcheck="false">
      <span class="hint">Leer schaltet ACME ab: eine Site mit <code>tls = "acme"</code> wird dann mit
        <code>acme_not_configured</code> abgelehnt. Gilt für die nächste Ausstellung sofort —
        ein bereits bei der CA registriertes Konto behält jedoch die Adresse, mit der es angelegt
        wurde (<code>&lt;ssl&gt;/acme-account.json</code>) — bis der Knopf
        „Konto aktualisieren“ unter dem Formular gedrückt wird.</span>
    </label>
    <label>CA-Directory (URL)
      <input type="text" name="acme_directory" value="{acme_directory}"
             placeholder="{acme_production}" spellcheck="false">
      <span class="hint">Leer = Let's Encrypt Produktion. Zum Testen
        <code>{acme_staging}</code> — staging-Zertifikate sind nicht vertrauenswürdig.
        External Account Binding (EAB) bleibt in <code>panel.toml</code>: der HMAC-Schlüssel
        ist ein Geheimnis und gehört nicht in ein Formular.</span>
    </label>
  </fieldset>
  <button type="submit">Speichern</button>
</form>
<h2>Konto bei der Zertifizierungsstelle</h2>
<p class="hint">Ein Konto gilt für alle Sites und entsteht bei der ersten Ausstellung.
Die Kontaktadresse oben wirkt sofort für <em>neue</em> Konten; ein bereits registriertes
behält die alte, bis sie hier geschickt wird. Der Aufruf geht an die CA und ist deshalb
nicht Teil des Speicherns: er lässt sich wiederholen, auch wenn die CA gerade nicht
antwortet.</p>
<form class="inline" method="post" action="/settings/acme-account">
  <input type="hidden" name="csrf" value="{csrf}">
  <button type="submit">Konto aktualisieren</button>
</form>
<p class="hint">Scheitert der Aufruf, steht die Begründung über dem Formular und beim Konto
bleibt alles, wie es war. Gehört das gespeicherte Konto zu einer <em>anderen</em> CA (etwa
staging statt Produktion), wird abgelehnt statt dort geändert: dafür muss
<code>&lt;ssl&gt;/acme-account.json</code> weg, dann legt die nächste Ausstellung ein Konto
bei der eingestellten CA an.</p>"#,
        path = esc(&path.display().to_string()),
        profile = esc(profile),
        flash = flash,
        alert = alert,
        csrf = csrf,
        listen = esc(&settings.listen),
        session = settings.session_hours,
        session_min = panel_system::settings::MIN_SESSION_HOURS,
        session_max = panel_system::settings::MAX_SESSION_HOURS,
        password = settings.password_min_len,
        password_min = panel_system::settings::MIN_PASSWORD_FLOOR,
        password_max = panel_system::settings::MAX_PASSWORD_FLOOR,
        networks = networks,
        audit = audit,
        zone = esc(&settings.timezone),
        acme_email = esc(&settings.acme_email),
        acme_directory = esc(&settings.acme_directory),
        acme_production = panel_system::acme::LETS_ENCRYPT_PRODUCTION,
        acme_staging = panel_system::acme::LETS_ENCRYPT_STAGING,
    );

    shell(page, &body)
}

/// `/notifications`: which channels exist, what they have announced, and the
/// subscription per event class.
///
/// Credentials are write-only in the sense that the page never *hides* them from
/// their owner: the panel keeps the token in `panel.toml` for the daemon, and
/// this page is admin-only, so showing it back is the same trade-off as the
/// webhook token. `report` is `None` when the daemon is not reachable; the form
/// still works, because the settings live in a file.
pub fn notifications_page(
    page: &Page<'_>,
    settings: &panel_system::settings::NotifySettings,
    report: Option<&NotifyReport>,
    config_path: Option<&std::path::Path>,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let channels = format!(
        "<ul class=\"facts\">{}<li><strong>Ereignisse</strong>: {}</li></ul>",
        [
            channel_row("E-Mail", &settings.mail),
            channel_row("Webhook", &settings.webhook),
            channel_row("Telegram", &settings.telegram_chat),
        ]
        .concat(),
        if settings.events.is_empty() {
            "alle Klassen".to_string()
        } else {
            esc(&settings.events.join(", "))
        },
    );

    let open = match report {
        Some(report) if !report.open.is_empty() => {
            let mut rows = String::new();
            for notice in &report.open {
                rows.push_str(&format!(
                    "<tr><td>{level}</td><td><code>{topic}</code></td><td>{text}</td></tr>",
                    level = esc(notify_level_label(&notice.level)),
                    topic = esc(&notice.topic),
                    text = esc(&notice.text),
                ));
            }
            format!("<table><thead><tr><th>Stufe</th><th>Thema</th><th>Meldung</th></tr></thead><tbody>{rows}</tbody></table>")
        }
        Some(_) => "<p class=\"hint\">Zurzeit ist nichts offen.</p>".to_string(),
        None => "<p class=\"hint\">Der Daemon ist nicht erreichbar; offene Meldungen lassen \
             sich gerade nicht lesen.</p>"
            .to_string(),
    };
    let delivery_error = report
        .and_then(|report| report.error.as_deref())
        .map(|message| {
            format!(
                "<div class=\"alert\"><p>Letzter Zustellfehler: {}</p></div>",
                esc(message)
            )
        })
        .unwrap_or_default();

    let Some(path) = config_path else {
        let body = format!(
            r#"<h2>Benachrichtigungen</h2>
{flash}
<div class="alert"><p>panel-web läuft ohne Konfigurationsdatei — die Kanäle lassen sich
hier nicht speichern. Setze <code>PANEL_CONFIG</code> oder lege <code>panel.toml</code> an.</p></div>
{channels}
<h2>Offene Meldungen</h2>
{open}"#,
            flash = flash_block(flash),
            channels = channels,
            open = open,
        );
        return shell(page, &body);
    };

    let body = notifications_form(&csrf, settings, &channels, &open, &delivery_error);
    let body = format!(
        r#"<h2>Benachrichtigungen</h2>
<p class="muted">Datei <code>{path}</code>. Ein laufendes paneld übernimmt die Änderung
sofort — nur der Notifier wird neu gebaut, der Rest des Daemons läuft weiter.</p>
{flash}
{alert}
{body}"#,
        path = esc(&path.display().to_string()),
        flash = flash_block(flash),
        alert = alert,
    );

    shell(page, &body)
}

/// One line of the channel summary: the value when set, "nicht eingerichtet"
/// otherwise.
fn channel_row(label: &str, value: &str) -> String {
    if value.trim().is_empty() {
        format!("<li><strong>{label}</strong>: nicht eingerichtet</li>")
    } else {
        format!("<li><strong>{label}</strong>: eingerichtet</li>")
    }
}

/// The form plus the open topics. Separated from [`notifications_page`] only to
/// keep both functions readable.
fn notifications_form(
    csrf: &str,
    settings: &panel_system::settings::NotifySettings,
    channels: &str,
    open: &str,
    delivery_error: &str,
) -> String {
    let level_option = |value: &str, label: &str| option(value, label, settings.min_level.as_str());
    let event_box = |name: &str, value: &str, label: &str| {
        let checked = if settings.events.iter().any(|event| event == value) {
            " checked"
        } else {
            ""
        };
        format!(
            r#"<label class="tick"><input type="checkbox" name="{name}" value="on"{checked}> {label}</label>"#
        )
    };
    let levels = [
        level_option("info", "Hinweis (alles)"),
        level_option("warning", "Warnung"),
        level_option("critical", "Störung"),
    ]
    .concat();

    format!(
        r#"{channels}
{delivery_error}
<form class="stacked" method="post" action="/notifications/save">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>E-Mail-Empfänger
    <input type="text" name="mail" value="{mail}" placeholder="admin@example.com" spellcheck="false">
    <span class="hint">Leer schaltet den Kanal ab. Versand über <code>sendmail</code>.</span>
  </label>
  <label>Absender
    <input type="text" name="from" value="{from}" placeholder="panel@host" spellcheck="false">
    <span class="hint">Leer = <code>panel@&lt;hostname&gt;</code>.</span>
  </label>
  <label>Webhook-URL
    <input type="text" name="webhook" value="{webhook}" placeholder="https://…" spellcheck="false">
    <span class="hint">Leer schaltet den Kanal ab. Die URL ist ein Zugangsmittel — diese Seite ist
      nur für Administratoren sichtbar.</span>
  </label>
  <label>Telegram Bot-Token
    <input type="text" name="telegram_token" value="{telegram_token}" placeholder="123456:ABC…" spellcheck="false">
  </label>
  <label>Telegram Chat-ID
    <input type="text" name="telegram_chat" value="{telegram_chat}" placeholder="-1001234567890" spellcheck="false">
    <span class="hint">Token und Chat-ID gelten nur zusammen; eines allein wird nicht gespeichert.</span>
  </label>
  <label>Niedrigste Stufe
    <select name="min_level">{levels}</select>
    <span class="hint">Alles darunter bleibt im Dashboard, verlässt aber den Host nicht.</span>
  </label>
  <fieldset>
    <legend>Ereignisse (nichts gewählt = alle)</legend>
    {cert}{backup}{monitor}{site}{access}
    <p class="hint">Nicht abonnierte Klassen werden nicht versendet; Meldungen ohne
      erkennbare Klasse gehen immer raus.</p>
  </fieldset>
  <button type="submit">Speichern</button>
</form>
<h2>Testnachricht</h2>
<form method="post" action="/notify/test">
  <input type="hidden" name="csrf" value="{csrf}">
  <p class="hint">Schickt eine Nachricht über alle eingerichteten Kanäle — der schnellste
    Weg, einen Tippfehler zu finden.</p>
  <button type="submit">Testnachricht senden</button>
</form>
<h2>Offene Meldungen</h2>
{open}"#,
        channels = channels,
        delivery_error = delivery_error,
        csrf = esc(csrf),
        mail = esc(&settings.mail),
        from = esc(&settings.from),
        webhook = esc(&settings.webhook),
        telegram_token = esc(&settings.telegram_token),
        telegram_chat = esc(&settings.telegram_chat),
        levels = levels,
        cert = event_box("event_certificate", "certificate", "Zertifikate"),
        backup = event_box("event_backup", "backup", "Backups"),
        monitor = event_box("event_monitor", "monitor", "Ressourcen-Alarme"),
        site = event_box("event_site", "site", "Sites und Deploys"),
        access = event_box("event_access", "access", "Anmeldungen und Sperren"),
        open = open,
    )
}

/// `/account/tokens`: the caller's tokens, plus every token for an admin.
pub struct TokensView<'a> {
    /// Tokens of the signed-in account.
    pub own: &'a [ApiToken],
    /// `Some` only for admins: the tokens of every *other* account.
    pub others: Option<&'a [ApiToken]>,
    /// "Now" for the expiry column, so an expired token is visible as such.
    pub now: i64,
    /// Longest expiry the form offers, in days.
    pub limit: u32,
}

pub fn tokens_page(
    page: &Page<'_>,
    csrf: &str,
    view: &TokensView<'_>,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(csrf);
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let own = token_table(view.own, view.now, true, &csrf);
    let others_section = match view.others {
        Some(tokens) => {
            let table = if tokens.is_empty() {
                "<p class=\"hint\">Keine Token anderer Konten.</p>".to_string()
            } else {
                token_table(tokens, view.now, false, &csrf)
            };
            format!("<h2>Token aller Konten</h2>{table}")
        }
        None => String::new(),
    };

    let body = format!(
        r#"<h2>API-Token</h2>
<p class="muted">Ein Token meldet ein Programm ohne Browser an. Er wird genau einmal
angezeigt; gespeichert ist nur sein SHA-256. Scopes lassen sich nie über die eigene Rolle
hinaus vergeben.</p>
{flash}
{alert}
<h2>Eigene Token</h2>
{own}
<form class="stacked" method="post" action="/account/tokens/create">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Name
    <input type="text" name="name" maxlength="40" required placeholder="cli-backup">
    <span class="hint">Wofür der Token gedacht ist; der Name erscheint in dieser Liste und im Audit-Log.</span>
  </label>
  <fieldset>
    <legend>Scopes</legend>
    <label class="tick"><input type="checkbox" checked disabled> Lesen (immer enthalten)</label>
    <label class="tick"><input type="checkbox" name="scope_write" value="on"> Schreiben (Sites, Cron, Deploys)</label>
    <label class="tick"><input type="checkbox" name="scope_admin" value="on"> Administration (Konten, Einstellungen)</label>
    <p class="hint">Was über die eigene Rolle hinausgeht, wird beim Anlegen verworfen.</p>
  </fieldset>
  <label>Laufzeit in Tagen
    <input type="number" name="expires_days" min="0" max="{limit}" placeholder="unbegrenzt">
    <span class="hint">Leer oder 0 = kein Ablaufdatum.</span>
  </label>
  <button type="submit">Token erzeugen</button>
</form>
{others_section}
<p><a class="plain" href="/account">Zurück zum Konto</a></p>"#,
        flash = flash_block(flash),
        alert = alert,
        own = own,
        csrf = csrf,
        limit = view.limit,
        others_section = others_section,
    );

    shell(page, &body)
}

/// One table of tokens. `own` decides whether the owner column is shown.
fn token_table(tokens: &[ApiToken], now: i64, own: bool, csrf: &str) -> String {
    if tokens.is_empty() {
        return "<p class=\"hint\">Noch kein Token angelegt.</p>".to_string();
    }

    let mut rows = String::new();
    for token in tokens {
        let scopes = token
            .scopes
            .iter()
            .map(|scope| format!("<code>{}</code>", esc(scope)))
            .collect::<Vec<_>>()
            .join(" ");
        let expiry = match token.expires_at {
            Some(at) if at <= now => {
                format!("<span class=\"bad\">abgelaufen {}</span>", utc_stamp(at))
            }
            Some(at) => utc_stamp(at),
            None => "unbegrenzt".to_string(),
        };
        let owner_cell = if own {
            String::new()
        } else {
            format!("<td>{}</td>", esc(&token.username))
        };
        rows.push_str(&format!(
            r#"<tr>{owner}<td>{name}</td><td>{scopes}</td><td>{created}</td><td>{used}</td><td>{expiry}</td>
<td><form method="post" action="/account/tokens/revoke" class="inline">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="id" value="{id}">
<button type="submit" class="danger">Widerrufen</button></form></td></tr>"#,
            owner = owner_cell,
            name = esc(&token.name),
            scopes = scopes,
            created = utc_stamp(token.created_at),
            used = token
                .last_used_at
                .map(utc_stamp)
                .unwrap_or_else(|| "nie".to_string()),
            expiry = expiry,
            csrf = esc(csrf),
            id = token.id,
        ));
    }

    let owner_head = if own { "" } else { "<th>Konto</th>" };
    format!(
        "<table><thead><tr>{owner_head}<th>Name</th><th>Scopes</th><th>Erstellt</th>\
         <th>Zuletzt benutzt</th><th>Läuft ab</th><th></th></tr></thead><tbody>{rows}</tbody></table>"
    )
}

/// The one-time answer after creating a token.
pub fn token_created(
    page: &Page<'_>,
    name: &str,
    secret: &str,
    scopes: &[String],
    ip: &str,
) -> String {
    let scopes = scopes
        .iter()
        .map(|scope| format!("<code>{}</code>", esc(scope)))
        .collect::<Vec<_>>()
        .join(" ");
    let body = format!(
        r#"<h2>API-Token erzeugt</h2>
<div class="alert"><p><strong>Jetzt kopieren.</strong> Der Token wird kein zweites Mal
angezeigt — gespeichert ist nur sein Hash. Wer ihn verliert, erzeugt einen neuen und
widerruft diesen.</p></div>
<dl class="facts">
  <dt>Name</dt><dd>{name}</dd>
  <dt>Scopes</dt><dd>{scopes}</dd>
  <dt>Herkunft</dt><dd>{ip}</dd>
</dl>
<pre class="logs">{secret}</pre>
<p class="hint">Verwendung:
<code>curl -H "Authorization: Bearer &lt;token&gt;" https://&lt;panel&gt;/sites</code></p>
<p><a class="plain" href="/account/tokens">Zur Token-Liste</a></p>"#,
        name = esc(name),
        scopes = scopes,
        ip = esc(ip),
        secret = esc(secret),
    );

    shell(page, &body)
}

/// `/databases/{slug}`: tables and sizes of one database, plus the server's
/// connections.
///
/// `tables` and `processes` are `None` when the daemon could not answer; the
/// page then shows the reason instead of an empty table, because "0 Tabellen"
/// and "MariaDB antwortet nicht" are very different situations.
pub fn database_detail(
    page: &Page<'_>,
    site: &Site,
    row: &SiteDatabase,
    tables: Option<&panel_ipc::DatabaseTablesReport>,
    processes: Option<&panel_ipc::DatabaseProcessesReport>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let tables_table = match tables {
        Some(report) if report.tables.is_empty() => {
            "<p class=\"hint\">Die Datenbank ist leer.</p>".to_string()
        }
        Some(report) => {
            let mut rows = String::new();
            for table in &report.tables {
                rows.push_str(&format!(
                    "<tr><td><code>{name}</code></td><td class=\"num\">{rows}</td>\
                     <td class=\"num\">{data}</td><td class=\"num\">{index}</td>\
                     <td class=\"num\">{total}</td></tr>",
                    name = esc(&table.name),
                    rows = table.rows,
                    data = human_bytes(table.data_bytes),
                    index = human_bytes(table.index_bytes),
                    total = human_bytes(table.data_bytes + table.index_bytes),
                ));
            }
            format!(
                "<table><thead><tr><th>Tabelle</th><th class=\"num\">Zeilen (geschätzt)</th>\
                 <th class=\"num\">Daten</th><th class=\"num\">Index</th>\
                 <th class=\"num\">Gesamt</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        }
        None => "<p class=\"hint\">Die Tabellenliste ist gerade nicht lesbar.</p>".to_string(),
    };

    let process_table = match processes {
        Some(report) if report.processes.is_empty() => {
            "<p class=\"hint\">Keine offenen Verbindungen.</p>".to_string()
        }
        Some(report) => {
            let mut rows = String::new();
            for process in &report.processes {
                // The button only appears for a connection the daemon marked as
                // a panel database: `mysql` and `information_schema` are not the
                // panel's to end, and a page that offered them would be wrong.
                let action = if process.panel_database {
                    format!(
                        "<a class=\"plain\" href=\"/databases/{slug}/kill?id={id}\">Beenden</a>",
                        slug = slug,
                        id = process.id,
                    )
                } else {
                    dash_string()
                };
                rows.push_str(&format!(
                    "<tr><td class=\"num\">{id}</td><td>{user}</td><td><code>{host}</code></td>\
                     <td>{db}</td><td>{command}</td><td class=\"num\">{time}s</td><td>{state}</td>\
                     <td>{action}</td></tr>",
                    id = process.id,
                    user = esc(&process.user),
                    host = esc(&process.host),
                    db = process
                        .db
                        .as_deref()
                        .map(|db| format!("<code>{}</code>", esc(db)))
                        .unwrap_or_else(dash_string),
                    command = esc(&process.command),
                    time = process.time,
                    state = process
                        .state
                        .as_deref()
                        .map(esc)
                        .unwrap_or_else(dash_string),
                    action = action,
                ));
            }
            format!(
                "<table><thead><tr><th class=\"num\">ID</th><th>Benutzer</th><th>Host</th>\
                 <th>Datenbank</th><th>Befehl</th><th class=\"num\">Dauer</th>\
                 <th>Status</th><th>Aktion</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        }
        None => "<p class=\"hint\">Die Verbindungsliste ist gerade nicht lesbar.</p>".to_string(),
    };

    // The CSRF field comes before the file on purpose: the handler checks it
    // while the body is still being read and forwards nothing without it.
    let restore_form = format!(
        r#"<h2>Dump einspielen</h2>
<form class="stacked" method="post" action="/databases/{slug}/restore" enctype="multipart/form-data">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>SQL-Dump (max. 64 MiB)
    <input type="file" name="file" accept=".sql,.txt,text/plain,application/sql" required>
  </label>
  <button type="submit" class="danger">Einspielen</button>
</form>
<p class="hint">Das Skript läuft in die <em>vorhandene</em> Datenbank (<code>mysql {database}</code>),
 nicht in eine neue. Vorher sichert das Panel die aktuelle Fassung als
 <code>{database}-restore-&lt;Zeit&gt;.sql</code> ins Dump-Verzeichnis des Servers;
 scheitert diese Sicherung, wird nichts eingespielt. Ein Dump ohne <code>DROP TABLE</code> lässt alte
 Zeilen stehen — die Sicherung ist der einzige Weg zurück.</p>"#,
        slug = slug,
        csrf = esc(page.csrf.unwrap_or_default()),
        database = esc(&row.name),
    );

    let body = format!(
        r#"<h2>Datenbank — {name}</h2>
<p class="muted"><code>{slug}</code> · Datenbank <code>{database}</code> ·
 Benutzer <code>{user}</code> ·
 <a class="plain" href="/databases">zurück zur Liste</a></p>
{alert}
<p><a class="plain" href="/databases/{slug}/dump">Dump herunterladen (.sql)</a>
 <span class="hint">Ein <code>mysqldump</code> ohne Tabellensperren; ab 16 MiB verweigert das
 Panel den Download und nennt den Befehl für die Shell.</span></p>
<p><a class="plain" href="/databases/{slug}/grants">Rechte des Datenbank-Benutzers</a>
 <span class="hint">Was dieser Benutzer auf der Datenbank darf, gelesen aus
 <code>SHOW GRANTS</code>.</span></p>
<p><a class="plain" href="/databases/{slug}/sql">SQL-Konsole (nur lesend)</a>
 <span class="hint">Ein <code>SELECT</code>, <code>SHOW</code>, <code>DESCRIBE</code> oder
 <code>EXPLAIN</code> pro Abfrage, höchstens 200 Zeilen und zehn Sekunden.
 Schreibende Statements, Kommentare und ein zweites Statement lehnt der Daemon ab.</span></p>
{restore_form}
<h2>Tabellen</h2>
{tables_table}
<h2>Verbindungen des Servers</h2>
<p class="hint">Alle Verbindungen, nicht nur die dieser Datenbank: eine blockierte
 Abfrage wartet oft auf eine Sperre, die anderswo gehalten wird.</p>
{process_table}"#,
        name = esc(&site.name),
        slug = slug,
        database = esc(&row.name),
        user = esc(&row.db_user),
        alert = alert,
        restore_form = restore_form,
        tables_table = tables_table,
        process_table = process_table,
    );

    shell(page, &body)
}

/// German gloss for one privilege of the closed list.
///
/// The SQL name stays in the label: the operator sees the same word in
/// `SHOW GRANTS` and in the error the application prints when a statement is
/// `/databases/{slug}/sql` — the read-only console and its last result.
///
/// Every cell is escaped like any other foreign string: a database column is
/// exactly as untrusted as a form field. `error` carries the daemon's refusal
/// in its own words (German, actionable), so the page needs no mapping of its
/// own.
pub fn database_sql(
    page: &Page<'_>,
    site: &Site,
    row: &SiteDatabase,
    statement: &str,
    report: Option<&DatabaseQueryReport>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let result = match report {
        Some(report) => {
            let mut summary = format!(
                "{} Zeile(n) in {} ms",
                report.rows.len(),
                report.milliseconds
            );
            if report.truncated {
                summary.push_str(
                    " — gekürzt: es gibt mehr Zeilen (oder mehr Text), als die Seite zeigt",
                );
            }

            let head: String = report
                .columns
                .iter()
                .map(|column| format!("<th>{}</th>", esc(column)))
                .collect();
            let mut body = String::new();
            for row in &report.rows {
                body.push_str("<tr>");
                for cell in row {
                    // A NULL keeps its word: an empty cell would look like an
                    // empty string, which is a different value.
                    body.push_str(&format!("<td>{}</td>", esc(cell)));
                }
                body.push_str("</tr>");
            }

            let table = if report.rows.is_empty() {
                format!("<table><thead><tr>{head}</tr></thead><tbody></tbody></table>")
            } else {
                format!("<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
            };

            format!(
                "<h2>Ergebnis</h2>\n<p class=\"hint\">{summary}</p>\n{table}\n\
                 <p class=\"hint\">Abfrage: <code>{sql}</code></p>",
                summary = esc(&summary),
                sql = esc(&report.sql),
            )
        }
        None => String::new(),
    };

    let body = format!(
        r#"<h2>SQL-Konsole — {name}</h2>
<p class="muted"><code>{slug}</code> · Datenbank <code>{database}</code> ·
 <a class="plain" href="/databases/{slug}">zurück zur Datenbank</a></p>
{alert}
<form class="stacked" method="post" action="/databases/{slug}/sql">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Abfrage
    <textarea name="sql" rows="6" spellcheck="false" required
              placeholder="SELECT * FROM wp_options LIMIT 20">{statement}</textarea>
  </label>
  <button type="submit">Ausführen</button>
</form>
<p class="hint">Nur lesend: <code>SELECT</code>, <code>SHOW</code>, <code>DESCRIBE</code>,
 <code>EXPLAIN</code>, <code>TABLE</code> und <code>WITH … SELECT</code>.
 Genau ein Statement ohne <code>;</code>, keine Kommentare, kein Backslash — der
 <code>mysql</code>-Client würde <code>\!</code> als Shell-Befehl ausführen.
 Höchstens 200 Zeilen und zehn Sekunden; Schreibzugriffe gehören in die Anwendung.</p>
{result}"#,
        name = esc(&site.name),
        slug = slug,
        database = esc(&row.name),
        alert = alert,
        csrf = csrf,
        statement = esc(statement),
        result = result,
    );

    shell(page, &body)
}

/// refused.
fn privilege_label(key: &str) -> &str {
    match key {
        "select" => "Lesen (SELECT)",
        "insert" => "Einfügen (INSERT)",
        "update" => "Ändern (UPDATE)",
        "delete" => "Löschen (DELETE)",
        "create" => "Tabellen anlegen (CREATE)",
        "drop" => "Tabellen löschen (DROP)",
        "alter" => "Tabellen ändern (ALTER)",
        "index" => "Indizes pflegen (INDEX)",
        "lock_tables" => "Tabellen sperren (LOCK TABLES)",
        "references" => "Fremdschlüssel (REFERENCES)",
        other => other,
    }
}

/// `/databases/{slug}/grants`: the account's privileges, from `SHOW GRANTS`.
///
/// The boxes are the closed list of the daemon (`available`); `granted` only
/// decides which ones are ticked. Without an answer from MariaDB there is no
/// form at all — saving would guess at the current state.
pub fn database_grants(
    page: &Page<'_>,
    site: &Site,
    row: &SiteDatabase,
    report: Option<&panel_ipc::DatabaseGrantsReport>,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let notice = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => flash_block(flash),
    };

    let section = match report {
        None => "<p class=\"hint\">Die Rechte sind gerade nicht lesbar. Ohne Antwort von\n \
                 MariaDB zeigt die Seite kein Formular — ein Speichern würde raten.</p>"
            .to_string(),
        Some(report) => {
            let mut boxes = String::new();
            for key in &report.available {
                let checked = if report.granted.iter().any(|granted| granted == key) {
                    " checked"
                } else {
                    ""
                };
                boxes.push_str(&format!(
                    "<label class=\"tick\"><input type=\"checkbox\" name=\"privileges\" \
                     value=\"{value}\"{checked}> {label}</label>\n",
                    value = esc(key),
                    label = esc(privilege_label(key)),
                ));
            }
            let granted = if report.granted.is_empty() {
                "keine (nur <code>USAGE</code>)".to_string()
            } else {
                report
                    .granted
                    .iter()
                    .map(|key| format!("<code>{}</code>", esc(key)))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                r#"<form class="stacked" method="post" action="/databases/{slug}/grants">
  <input type="hidden" name="csrf" value="{csrf}">
  <fieldset>
    <legend>Rechte auf <code>{database}</code></legend>
{boxes}  </fieldset>
  <button type="submit">Rechte speichern</button>
</form>
<p class="hint">Gespeichert wird in einem Lauf: erst <code>REVOKE ALL PRIVILEGES</code> auf
 <code>{database}</code>.*, dann <code>GRANT</code> der angehakten Liste. Ein Recht auf
 <code>*.*</code> rührt das Panel nicht an, und mindestens ein Recht muss bleiben — ohne
 Recht kommt die Anwendung nicht mehr an ihre Daten. Eine neu angelegte Site behält
 <code>ALL PRIVILEGES</code>; nur dieses Formular nimmt Rechte weg.</p>
<p class="hint">Laut <code>SHOW GRANTS</code> derzeit: {granted}</p>"#,
                slug = slug,
                csrf = esc(page.csrf.unwrap_or_default()),
                database = esc(&report.database),
                boxes = boxes,
                granted = granted,
            )
        }
    };

    let body = format!(
        r#"<h2>Rechte — {user}</h2>
<p class="muted"><code>{slug}</code> · Datenbank <code>{database}</code> ·
 Benutzer <code>{user}</code> ·
 <a class="plain" href="/databases/{slug}">zur Datenbank</a> ·
 <a class="plain" href="/databases">zurück zur Liste</a></p>
{notice}
{section}"#,
        user = esc(&row.db_user),
        slug = slug,
        database = esc(&row.name),
        notice = notice,
        section = section,
    );

    shell(page, &body)
}

/// `–` as an owned string, for the table cells.
fn dash_string() -> String {
    "–".to_string()
}

/// How much of a running statement the kill page shows.
///
/// MariaDB itself cuts `PROCESSLIST.INFO` at 1024 characters, but a wall of SQL
/// is not what the page is for either: the operator has to *recognise* the
/// statement, and its first lines are what identifies it.
const KILL_QUERY_PREVIEW: usize = 1200;

/// Cut `text` at a character boundary and mark the cut.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// `/databases/{slug}/kill?id=…` — the confirmation before `KILL CONNECTION`.
///
/// A kill cannot be undone, so it takes two steps: this page shows the
/// statement, its age and its host — the three things that tell a runaway query
/// from a healthy one — and only its form sends the request. `target` is the
/// connection as the daemon listed it a moment ago; `None` means it is gone
/// (which is a good outcome: the query the operator wanted to stop has ended).
pub fn database_kill(
    page: &Page<'_>,
    site: &Site,
    row: &SiteDatabase,
    id: u64,
    target: Option<&panel_ipc::DatabaseProcessReport>,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let notice = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => flash_block(flash),
    };

    let section = match (error, target) {
        // A refusal or a stale id already said what happened; a form below it
        // would invite the same click again.
        (Some(_), _) => String::new(),
        // The daemon only marks the connections the panel may end, but a
        // hand-written URL can name any id. Show the truth without a button.
        (None, Some(process)) if !process.panel_database => format!(
            "<p class=\"hint\">Diese Verbindung gehört zu keiner Datenbank des Panels{}. \
             Sie wird hier nicht beendet.</p>",
            match process.db.as_deref() {
                Some(db) => format!(" (<code>{}</code>)", esc(db)),
                None => String::new(),
            }
        ),
        (None, Some(process)) => {
            let info = match process.info.as_deref() {
                Some(info) => format!(
                    "<pre class=\"logs\">{}</pre>",
                    esc(&clip(info, KILL_QUERY_PREVIEW))
                ),
                None => {
                    "<p class=\"hint\">Die Verbindung läuft gerade keine Abfrage.</p>".to_string()
                }
            };
            format!(
                r#"<table><thead><tr><th class="num">ID</th><th>Benutzer</th><th>Host</th>
<th>Datenbank</th><th class="num">Dauer</th><th>Status</th></tr></thead><tbody>
<tr><td class="num">{id}</td><td>{user}</td><td><code>{host}</code></td>
<td><code>{database}</code></td><td class="num">{time}s</td><td>{state}</td></tr>
</tbody></table>
<h2>Abfrage</h2>
{info}
<form class="stacked" method="post" action="/databases/{slug}/kill">
  <input type="hidden" name="csrf" value="{csrf}">
  <input type="hidden" name="id" value="{id}">
  <button type="submit" class="danger">Verbindung {id} beenden</button>
</form>
<p class="hint">Gesendet wird <code>KILL {id};</code> — die Verbindung wird sofort
 getrennt, nicht erst nach der Abfrage. Die Anwendung sieht dabei einen
 Verbindungsabbruch (MariaDB-Fehler 2013 oder 1927) und muss ihn behandeln; eine
 laufende Transaktion wird zurückgerollt. Vor dem Absenden liest das Panel die
 Verbindungsliste erneut: eine ID, die inzwischen einer anderen Sitzung gehört oder
 deren Datenbank dem Panel nicht gehört, wird nicht beendet.</p>"#,
                id = id,
                user = esc(&process.user),
                host = esc(&process.host),
                database = esc(&row.name),
                time = process.time,
                state = process
                    .state
                    .as_deref()
                    .map(esc)
                    .unwrap_or_else(dash_string),
                info = info,
                slug = slug,
                csrf = esc(page.csrf.unwrap_or_default()),
            )
        }
        (None, None) => format!(
            "<p class=\"hint\">Die Verbindung <code>{id}</code> ist nicht mehr offen —
             die Abfrage ist beendet, oder die Sitzung hat sich selbst getrennt. Es gibt
             nichts zu tun.</p>"
        ),
    };

    let body = format!(
        r#"<h2>Verbindung beenden</h2>
<p class="muted"><code>{slug}</code> · Datenbank <code>{database}</code> ·
 Benutzer <code>{user}</code> ·
 <a class="plain" href="/databases/{slug}">zur Datenbank</a> ·
 <a class="plain" href="/databases">zurück zur Liste</a></p>
{notice}
{section}"#,
        slug = slug,
        database = esc(&row.name),
        user = esc(&row.db_user),
        notice = notice,
        section = section,
    );

    shell(page, &body)
}

/// `/databases/slow` — the server's slow-query log.
///
/// Two things the page cannot do itself and therefore shows: the drop-in is
/// only read when `my.cnf` includes `conf.d`, and the file applies from the next
/// start while `SET GLOBAL` covers the time until then. Without a report there
/// is no form — a switch drawn from a guess would be a lie.
pub fn database_slow(
    page: &Page<'_>,
    report: Option<&panel_ipc::DatabaseSlowReport>,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let notice = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => flash_block(flash),
    };

    let section = match report {
        None => "<p class=\"hint\">Der Zustand des Slow-Query-Logs ist gerade nicht lesbar. Ohne \
                  Antwort von <code>paneld</code> zeigt die Seite kein Formular — ein Schalter aus \
                  einer Vermutung wäre schlimmer als keiner.</p>"
            .to_string(),
        Some(report) if !report.available => {
            let reason = report
                .reason
                .as_deref()
                .unwrap_or("MariaDB liest die Konfiguration des Panels nicht.");
            format!(
                "<h2>Slow-Query-Log</h2>\n<div class=\"alert\"><p>{}</p></div>\n{}",
                esc(reason),
                slow_paths(report)
            )
        }
        Some(report) => {
            let seconds = f64::from(report.long_query_time_hundredths) / 100.0;
            let checked = if report.enabled { " checked" } else { "" };
            format!(
                r#"<h2>Slow-Query-Log</h2>
<p class="muted">Zustand: <strong>{state}</strong> · Zeitgrenze:
 <strong>{seconds:.2} s</strong></p>
<form class="stacked" method="post" action="/databases/slow">
  <input type="hidden" name="csrf" value="{csrf}">
  <label class="tick"><input type="checkbox" name="enabled" value="1"{checked}>
    Slow-Query-Log einschalten</label>
  <label>Zeitgrenze in Sekunden (0,1 bis 60)
    <input type="number" name="long_query_time" min="0.1" max="60" step="0.01"
           value="{seconds:.2}" required>
  </label>
  <button type="submit">Speichern</button>
</form>
<p class="hint">Gespeichert wird zweifach: die Datei
 <code>conf.d/kodimans-slow.cnf</code> gilt ab dem nächsten Start, und
 <code>SET GLOBAL slow_query_log</code> und <code>long_query_time</code> setzen denselben
 Wert sofort (beim Einschalten zusätzlich <code>slow_query_log_file</code>) — ohne Reload,
 denn ein Reload würde jede Verbindung jeder Site trennen. Abfragen, die länger als die
 Zeitgrenze laufen, landen in der Logdatei; das Panel liest nur deren Ende.</p>
{paths}
<h2>Letzte langsame Abfragen</h2>
{entries}"#,
                state = if report.enabled { "an" } else { "aus" },
                seconds = seconds,
                checked = checked,
                csrf = esc(page.csrf.unwrap_or_default()),
                paths = slow_paths(report),
                entries = slow_entries(report),
            )
        }
    };

    let body = format!(
        r#"<h2>Langsame Abfragen</h2>
<p class="muted">Serverweit, nicht je Site ·
 <a class="plain" href="/databases">zurück zur Liste</a> ·
 Eine einzelne Abfrage beenden: auf der Datenbankseite die Verbindung wählen.</p>
{notice}
{section}"#,
        notice = notice,
        section = section,
    );

    shell(page, &body)
}

/// Where the drop-in, `my.cnf` and the log live — the three files that decide
/// whether the log works at all.
fn slow_paths(report: &panel_ipc::DatabaseSlowReport) -> String {
    let log = if report.log_present {
        "vorhanden; die letzten Einträge stehen unten"
    } else {
        "noch nicht angelegt — MariaDB schreibt sie beim ersten langsamen Query"
    };
    format!(
        r#"<h2>Dateien</h2>
<table><tbody>
<tr><td>Konfiguration des Panels</td><td><code>{config}</code></td></tr>
<tr><td><code>my.cnf</code></td><td><code>{my_cnf}</code></td></tr>
<tr><td>Erwarteter Eintrag</td><td><code>!includedir {conf_dir}</code></td></tr>
<tr><td>Logdatei</td><td><code>{log_file}</code> — {log}</td></tr>
</tbody></table>
<p class="hint">MariaDB liest die Datei des Panels nur, wenn <code>my.cnf</code> das
 Verzeichnis <code>{conf_dir}</code> einbindet. Das Panel legt <em>nur</em> seine eigene Datei
 an; alles andere in diesem Baum gehört der Distribution.</p>"#,
        config = esc(&report.config),
        my_cnf = esc(&report.my_cnf),
        conf_dir = esc(&report.conf_dir),
        log_file = esc(&report.log_file),
        log = esc(log),
    )
}

/// The entries table, newest last — the order MariaDB writes them in.
fn slow_entries(report: &panel_ipc::DatabaseSlowReport) -> String {
    if report.entries.is_empty() {
        return "<p class=\"hint\">Noch keine langsamen Abfragen protokolliert. Das ist ein gutes \
                Zeichen; es kann auch heißen, dass die Logdatei noch nicht existiert.</p>"
            .to_string();
    }
    let mut rows = String::new();
    for entry in &report.entries {
        rows.push_str(&format!(
            "<tr><td><code>{at}</code></td><td>{user}</td><td><code>{host}</code></td>\
             <td class=\"num\">{time:.2} s</td><td class=\"num\">{sent}</td>\
             <td class=\"num\">{examined}</td><td><code>{statement}</code></td></tr>",
            at = entry.at.as_deref().map(esc).unwrap_or_else(dash_string),
            user = entry.user.as_deref().map(esc).unwrap_or_else(dash_string),
            host = entry.host.as_deref().map(esc).unwrap_or_else(dash_string),
            time = f64::from(entry.query_time_hundredths) / 100.0,
            sent = entry.rows_sent,
            examined = entry.rows_examined,
            statement = esc(&entry.statement),
        ));
    }
    format!(
        "<table><thead><tr><th>Zeit</th><th>Benutzer</th><th>Host</th>\
         <th class=\"num\">Dauer</th><th class=\"num\">Zeilen gesendet</th>\
         <th class=\"num\">Zeilen geprüft</th><th>Abfrage</th></tr></thead>\
         <tbody>{rows}</tbody></table>"
    )
}

// ---------------------------------------------------------------------------
// Project of one site (Node, Python, Go)
// ---------------------------------------------------------------------------

/// What the project form keeps after a rejected save.
///
/// Strings, not numbers: a field the operator cleared must come back cleared
/// with the error, not silently replaced by a default.
#[derive(Debug, Clone)]
pub struct ProjectDraft {
    pub runtime: String,
    pub version: String,
    pub command: String,
    pub port: String,
    pub env: String,
}

impl ProjectDraft {
    /// The values currently stored for the site.
    pub fn new(project: &panel_core::AppProject) -> Self {
        Self {
            runtime: project.runtime.as_str().to_string(),
            version: project.version.clone(),
            command: project.command.clone(),
            port: project.port.to_string(),
            env: project.env_lines(),
        }
    }

    /// An empty form with the defaults a new project starts from.
    pub fn blank() -> Self {
        Self {
            runtime: panel_core::Runtime::Node.as_str().to_string(),
            version: String::new(),
            command: String::new(),
            port: panel_core::DEFAULT_PORT.to_string(),
            env: String::new(),
        }
    }
}

impl Default for ProjectDraft {
    fn default() -> Self {
        Self::blank()
    }
}

/// German label for the unit state.
fn project_state_label(state: &str) -> &'static str {
    match state {
        "active" => "läuft",
        "activating" => "startet",
        "reloading" => "lädt neu",
        "deactivating" => "stoppt",
        "inactive" => "gestoppt",
        "failed" => "fehlgeschlagen",
        "written" => "geschrieben (kein systemd)",
        "absent" => "kein Projekt",
        _ => "unbekannt",
    }
}

/// Flash and error above the unit card.
///
/// One struct instead of two arguments: `site_project` already takes the page,
/// the site, the report, the log, the draft and the role.
pub struct ProjectNotice<'a> {
    pub flash: Option<&'a Flash<'a>>,
    pub error: Option<&'a str>,
}

/// The project page: state card, log, form and the unit buttons.
pub fn site_project(
    page: &Page<'_>,
    site: &Site,
    report: &ProjectReport,
    logs: &[String],
    draft: &ProjectDraft,
    can_write: bool,
    notice: ProjectNotice<'_>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match notice.error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let state_class = if report.running() {
        "ok"
    } else if report.failed() {
        "bad"
    } else {
        "warn"
    };

    let state = format!(
        r#"<section class="card"><h2>Unit</h2>
<p class="muted"><span class="{state_class}"><strong>{label}</strong></span>
 · <code>{unit}</code></p>
<p class="muted">Port {port}{reachable} · PID {pid} · Neustarts {restarts} · seit {since}</p>
<p class="muted">Datei <code>{path}</code></p>
{buttons}
</section>"#,
        state_class = state_class,
        label = esc(project_state_label(&report.active_state)),
        unit = esc(&report.unit),
        port = esc(&report
            .port
            .map(|port| port.to_string())
            .unwrap_or_else(|| "—".to_string())),
        reachable = if report.reachable {
            " · erreichbar"
        } else if report.exists {
            " · antwortet nicht"
        } else {
            ""
        },
        pid = report
            .main_pid
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| "—".to_string()),
        restarts = report
            .restarts
            .map(|count| count.to_string())
            .unwrap_or_else(|| "—".to_string()),
        since = esc(report.since.as_deref().unwrap_or("—")),
        path = esc(&report.unit_path),
        buttons = project_buttons(&slug, &csrf, report, can_write),
    );

    let log_block = if logs.is_empty() {
        String::new()
    } else {
        format!(
            "<section class=\"card\"><h2>Journal</h2><pre class=\"logs\">{}</pre></section>",
            esc(&logs.join("\n"))
        )
    };

    let form = if can_write {
        project_form(&slug, &csrf, draft, report.exists)
    } else {
        "<p class=\"hint\">Projekt-Einstellungen ändern nur Admin und Operator.</p>".to_string()
    };

    let body = format!(
        r#"<h2>Projekt — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/deploy">Deploys</a> ·
 <a class="plain" href="/sites/{slug}/logs">Logs</a></p>
{flash}
{alert}
{state}
{log_block}
{form}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        flash = flash_block(notice.flash),
        alert = alert,
        state = state,
        log_block = log_block,
        form = form,
    );

    shell(page, &body)
}

/// Start/stop/restart and remove buttons of the unit card.
fn project_buttons(slug: &str, csrf: &str, report: &ProjectReport, can_write: bool) -> String {
    if !can_write || !report.exists {
        return String::new();
    }

    let button = |action: &str, label: &str| {
        format!(
            r#"<form class="inline" method="post" action="/sites/{slug}/project/action">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="action" value="{action}">
<button type="submit">{label}</button>
</form>"#
        )
    };

    let mut out = String::from("<div class=\"row-actions\">");
    out.push_str(&button("start", "Starten"));
    out.push_str(&button("stop", "Stoppen"));
    out.push_str(&button("restart", "Neu starten"));
    out.push_str(&format!(
        r#"<form class="inline" method="post" action="/sites/{slug}/project/remove">
<input type="hidden" name="csrf" value="{csrf}">
<button class="link" type="submit">Projekt entfernen</button>
</form>"#
    ));
    out.push_str("</div>");
    out
}

/// The project form.
///
/// `has_unit` only changes the label of the button: saving is the same call,
/// because a project is written and started in one step.
fn project_form(slug: &str, csrf: &str, draft: &ProjectDraft, has_unit: bool) -> String {
    let runtime_options = [
        panel_core::Runtime::Node,
        panel_core::Runtime::Python,
        panel_core::Runtime::Go,
    ]
    .into_iter()
    .map(|runtime| {
        format!(
            r#"<option value="{value}"{selected}>{label}</option>"#,
            value = runtime.as_str(),
            selected = if draft.runtime == runtime.as_str() {
                " selected"
            } else {
                ""
            },
            label = runtime.label(),
        )
    })
    .collect::<String>();

    format!(
        r#"<form class="stacked" method="post" action="/sites/{slug}/project">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Laufzeit
    <select name="runtime">{runtime_options}</select>
  </label>
  <label>Version (z. B. 20, 3.12, 1.22)
    <input type="text" name="version" value="{version}" maxlength="32" placeholder="optional">
  </label>
  <label>Startbefehl (läuft im aktiven Release)
    <input type="text" name="command" value="{command}" maxlength="512" required
           placeholder="node server.js">
  </label>
  <label>Port (1024–65535)
    <input type="text" name="port" value="{port}" required>
  </label>
  <label>Umgebung (eine <code>KEY=WERT</code>-Zeile je Eintrag, <code>#</code> ist Kommentar)
    <textarea name="env" rows="5" spellcheck="false" placeholder="NODE_ENV=production">{env}</textarea>
  </label>
  <button type="submit">{label}</button>
</form>
<p class="hint">Speichern schreibt <code>kodimans-{slug}.service</code>, lädt systemd neu, startet die
Unit und stellt den Vhost als Reverse-Proxy auf <code>127.0.0.1:&lt;Port&gt;</code>. Lehnt systemd die
Unit ab, wird der vorherige Stand wiederhergestellt. Jeder Deploy startet die Unit neu.
<code>PORT</code> setzt der Daemon aus dem Portfeld. Ohne <code>web_user</code> läuft die Unit unter
<code>DynamicUser</code>, sonst als Site-Benutzer mit <code>ProtectSystem=strict</code> und
<code>ReadWritePaths</code> auf das Site-Verzeichnis.</p>"#,
        label = if has_unit {
            "Projekt speichern und neu starten"
        } else {
            "Projekt speichern und starten"
        },
        version = esc(draft.version.trim()),
        command = esc(draft.command.trim()),
        port = esc(draft.port.trim()),
        env = esc(&draft.env),
    )
}

/// The project page when the daemon could not read the unit.
pub fn site_project_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>Projekt — {name}</h2>
<div class="alert"><p>Der Daemon konnte die Unit nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/project">Erneut versuchen</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

/// The WordPress page when the daemon could not read the installation.
pub fn site_wordpress_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>WordPress — {name}</h2>
<div class="alert"><p>Der Daemon konnte die Installation nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/wordpress">Erneut versuchen</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

/// The WordPress installation of one site.
///
/// Read-only page: version, login link, plugins, themes, pending updates and
/// the checksum check. A site without WordPress is a hint, not an error.
pub fn site_wordpress(
    page: &Page<'_>,
    site: &Site,
    report: &WordPressReport,
    login: Option<&str>,
) -> String {
    let slug = esc(&site.slug);

    if !report.installed {
        let body = format!(
            r#"<h2>WordPress — {name}</h2>
<section class="card"><h2>Keine Installation gefunden</h2>
<p class="muted">Im aktiven Release (<code>{root}</code>) liegt weder
<code>wp-includes/version.php</code> noch <code>wp-config.php</code>. Diese Seite ist für
Sites gedacht, die WordPress ausliefern.</p>
</section>
{notes}
<p><a class="plain" href="/sites/{slug}/deploy">Deploys</a> ·
 <a class="plain" href="/sites/{slug}/files">Dateien</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
            name = esc(&site.name),
            root = esc(&report.root),
            notes = wp_notes(&report.notes),
        );
        return shell(page, &body);
    }

    let login_block = match login {
        Some(url) => format!(
            r#" · <a class="plain" href="{url}" rel="noreferrer">Anmeldung</a>"#,
            url = esc(url)
        ),
        None => String::new(),
    };

    let config = if report.config_present {
        "vorhanden".to_string()
    } else {
        "fehlt — die Installation ist noch nicht eingerichtet".to_string()
    };

    let installation = format!(
        r#"<section class="card"><h2>Installation</h2>
<p class="muted">Version <strong>{version}</strong>{login} · <code>wp-config.php</code> {config}</p>
<p class="muted">Pfad <code>{root}</code></p>
<p class="muted">Plugins {plugins_total} · Themes {themes_total}</p>
</section>"#,
        version = esc(report.version.as_deref().unwrap_or("unbekannt")),
        login = login_block,
        config = esc(&config),
        root = esc(&report.root),
        plugins_total = report.plugins_total,
        themes_total = report.themes_total,
    );

    let updates = if !report.wp_cli {
        "<section class=\"card\"><h2>Updates</h2><p class=\"muted\">wp-cli ist nicht \
         konfiguriert (<code>wordpress_wp_bin</code> in <code>panel.toml</code>) — ohne \
         wp-cli lässt sich nicht feststellen, ob Updates bereitstehen.</p></section>"
            .to_string()
    } else if report.update_count() == 0 {
        "<section class=\"card\"><h2>Updates</h2><p class=\"muted\">Nichts offen: Kern, \
         Plugins und Themes sind aktuell.</p></section>"
            .to_string()
    } else {
        wp_updates(report)
    };

    let integrity = match report.checksums_ok {
        Some(true) => {
            "<p class=\"muted\"><span class=\"ok\"><strong>Kern unverändert</strong></span> — \
             <code>wp core verify-checksums</code> hat alle Dateien bestätigt.</p>"
                .to_string()
        }
        Some(false) => {
            "<p class=\"muted\"><span class=\"bad\"><strong>Kern verändert</strong></span> — \
             mindestens eine Datei weicht von den Prüfsummen ab. Nach einem Update auf den \
             Kern ist das normal; sonst lohnt ein Blick in die Dateien.</p>"
                .to_string()
        }
        None => "<p class=\"muted\">Nicht geprüft — dafür braucht es wp-cli.</p>".to_string(),
    };

    let inventory = format!(
        "<section class=\"card\"><h2>Plugins und Themes</h2>{}{}</section>",
        wp_list("Plugins", &report.plugins, report.plugins_total),
        wp_list("Themes", &report.themes, report.themes_total),
    );

    // The hardening is a property of the vhost (preset `wordpress`), so the page
    // can only describe it — and has to say when it is *not* on.
    let hardening = if site.preset == "wordpress" {
        r#"<section class="card"><h2>Härtung</h2>
<p class="muted">Das Preset <code>wordpress</code> ist gesetzt; der Vhost schützt die Site:</p>
<ul class="muted">
<li><code>xmlrpc.php</code> antwortet <code>403</code> (die REST-API bleibt erreichbar).</li>
<li><code>wp-config.php</code>, <code>readme.html</code> und <code>license.txt</code> werden nicht ausgeliefert.</li>
<li>In <code>wp-content/uploads/</code> wird kein PHP ausgeführt.</li>
<li><code>wp-login.php</code> ist auf 5 Anfragen pro Minute und Client begrenzt (<code>429</code>).</li>
</ul>
<p class="muted">Die Regeln stehen im Vhost und werden mit <code>nginx -t</code> geprüft;
ein Deploy ändert daran nichts, weil kein Plugin und keine Datei im Release dazugehört.</p>
</section>"#
            .to_string()
    } else {
        "<section class=\"card\"><h2>Härtung</h2><p class=\"muted\">Nicht aktiv: das Preset \
         <strong>WordPress</strong> ist nicht gesetzt. Unter <a class=\"plain\" \
         href=\"/sites/{slug}\">bearbeiten</a> lässt sich das Preset wählen — dann sperrt der \
         Vhost <code>xmlrpc.php</code>, liefert <code>wp-config.php</code> nicht aus, führt in \
         <code>uploads</code> kein PHP aus und bremst die Anmeldung.</p></section>"
            .replace("{slug}", &slug)
    };

    let body = format!(
        r#"<h2>WordPress — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/files">Dateien</a> ·
 <a class="plain" href="/sites/{slug}/deploy">Deploys</a></p>
{installation}
{updates}
<section class="card"><h2>Integrität</h2>{integrity}</section>
{hardening}
{inventory}
{notes}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        installation = installation,
        updates = updates,
        integrity = integrity,
        hardening = hardening,
        inventory = inventory,
        notes = wp_notes(&report.notes),
    );

    shell(page, &body)
}

/// One `ul` of plugin or theme names, with the truncation hint.
fn wp_list(label: &str, names: &[String], total: u32) -> String {
    if names.is_empty() {
        return format!("<p class=\"muted\">{}</p>", esc(label));
    }

    let items = names
        .iter()
        .map(|name| format!("<li><code>{}</code></li>", esc(name)))
        .collect::<String>();
    let tail = if names.len() < total as usize {
        format!(
            "<p class=\"hint\">… und {} weitere. Die Seite zeigt die ersten {}.</p>",
            total as usize - names.len(),
            names.len()
        )
    } else {
        String::new()
    };

    format!(
        "<p class=\"muted\">{label} ({total})</p><ul class=\"sites\">{items}</ul>{tail}",
        label = esc(label),
        total = total,
    )
}

/// The update table when there is something to install.
fn wp_updates(report: &WordPressReport) -> String {
    let mut rows = String::new();
    if let Some(version) = &report.core_update {
        rows.push_str(&format!(
            "<tr><td>Kern</td><td><code>wordpress</code></td><td>{}</td></tr>",
            esc(version)
        ));
    }
    for update in &report.updates {
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
            esc(&update.kind),
            esc(&update.name),
            esc(&update.version),
        ));
    }

    format!(
        r#"<section class="card"><h2>Updates</h2>
<p class="muted">{count} offen — Versionen stammen aus <code>wp core check-update</code>
und <code>wp plugin/theme list --update=available</code>. Installiert wird nicht über das
Panel: ein Update schreibt ins Release, und das gehört in einen Deploy.</p>
<table><thead><tr><th>Art</th><th>Name</th><th>Version</th></tr></thead>
<tbody>{rows}</tbody></table></section>"#,
        count = report.update_count(),
    )
}

/// Hinweise des Daemons as a card, or nothing.
fn wp_notes(notes: &[String]) -> String {
    if notes.is_empty() {
        return String::new();
    }
    let items = notes
        .iter()
        .map(|note| format!("<li>{}</li>", esc(note)))
        .collect::<String>();
    format!(
        "<section class=\"card\"><h2>Hinweise</h2><ul class=\"warnings\">{items}</ul></section>"
    )
}

/// Was das SFTP-Formular nach einer Ablehnung behält.
#[derive(Debug, Default, Clone)]
pub struct SftpDraft {
    pub name: String,
    pub key: String,
}

/// The SFTP page: chroot, accounts, keys and the two forms.
pub fn site_sftp(
    page: &Page<'_>,
    site: &Site,
    report: &SftpReport,
    draft: &SftpDraft,
    can_write: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let state = format!(
        r#"<section class="card"><h2>Zugang</h2>
<p class="muted">{status} · Chroot <code>{chroot}</code> · Blöcke <code>{config}</code></p>
<p class="muted">Konten {count} · nur öffentliche Schlüssel, keine Passwörter · die Anmeldung
lautet <code>sftp &lt;benutzer&gt;@{domain}</code></p>
</section>"#,
        status = if report.available {
            "sshd liest die Blöcke"
        } else {
            "nicht verfügbar"
        },
        chroot = esc(&report.chroot),
        config = esc(&report.config),
        count = report.accounts.len(),
        domain = esc(site.domains.first().map(String::as_str).unwrap_or("…")),
    );

    let note = match &report.note {
        Some(note) => format!("<div class=\"alert\"><p>{}</p></div>", esc(note)),
        None => String::new(),
    };

    let rows = if report.accounts.is_empty() {
        "<p class=\"muted\">Noch kein Konto für diese Site.</p>".to_string()
    } else {
        let mut out = String::from(
            "<table><thead><tr><th>Konto</th><th>Benutzer</th><th>Schlüssel</th>\
             <th>Aktionen</th></tr></thead><tbody>",
        );
        for account in &report.accounts {
            out.push_str(&sftp_account_row(&slug, &csrf, account, can_write));
        }
        out.push_str("</tbody></table>");
        out
    };

    let form = if can_write {
        sftp_form(&slug, &csrf, draft)
    } else {
        "<p class=\"hint\">SFTP-Konten verwalten nur Admin und Operator.</p>".to_string()
    };

    let body = format!(
        r#"<h2>SFTP — {name}</h2>
<p class="muted"><code>{slug}</code> ·
 <a class="plain" href="/sites/{slug}">bearbeiten</a> ·
 <a class="plain" href="/sites/{slug}/files">Dateien</a></p>
{flash}
{alert}
{note}
{state}
<section class="card"><h2>Konten</h2>{rows}</section>
{form}
<p><a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        flash = flash_block(flash),
        alert = alert,
        note = note,
        state = state,
        rows = rows,
        form = form,
    );

    shell(page, &body)
}

/// One account with its keys and the forms that touch it.
fn sftp_account_row(
    slug: &str,
    csrf: &str,
    account: &SftpAccountReport,
    can_write: bool,
) -> String {
    let keys = if account.keys.is_empty() {
        "<span class=\"muted\">keine</span>".to_string()
    } else {
        account
            .keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let key = esc(key);
                if !can_write {
                    return format!("<div><code>{key}</code></div>");
                }
                format!(
                    r#"<div><code>{key}</code>
<form class="inline" method="post" action="/sites/{slug}/sftp/key">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="name" value="{name}">
<input type="hidden" name="index" value="{position}">
<button class="link" type="submit">entfernen</button>
</form></div>"#,
                    name = esc(&account.name),
                    position = index + 1,
                )
            })
            .collect::<String>()
    };

    let actions = if !can_write {
        String::new()
    } else {
        format!(
            r#"<form class="inline" method="post" action="/sites/{slug}/sftp/key">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="name" value="{name}">
<input type="text" name="key" placeholder="ssh-ed25519 AAAA… laptop" required>
<button type="submit">Schlüssel hinzufügen</button>
</form>
<form class="inline" method="post" action="/sites/{slug}/sftp/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="name" value="{name}">
<button class="link" type="submit">Konto entfernen</button>
</form>"#,
            name = esc(&account.name),
        )
    };

    format!(
        "<tr><td><code>{name}</code></td><td><code>{user}</code></td><td>{keys}</td>\
         <td>{actions}</td></tr>",
        name = esc(&account.name),
        user = esc(&account.user),
        keys = keys,
        actions = actions,
    )
}

/// The "new account" form.
fn sftp_form(slug: &str, csrf: &str, draft: &SftpDraft) -> String {
    format!(
        r#"<form class="stacked" method="post" action="/sites/{slug}/sftp">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Kontoname (a–z, 0–9, <code>-</code>, <code>_</code>; höchstens 12 Zeichen)
    <input type="text" name="name" value="{name}" required maxlength="12"
           autocapitalize="none" spellcheck="false" placeholder="anna">
  </label>
  <label>Öffentlicher Schlüssel (<code>~/.ssh/id_ed25519.pub</code>)
    <textarea name="key" rows="3" spellcheck="false" required
              placeholder="ssh-ed25519 AAAAC3Nza… anna@laptop">{key}</textarea>
  </label>
  <button type="submit">Konto anlegen</button>
</form>
<p class="hint">Der Daemon legt einen Systembenutzer <code>kd_&lt;site&gt;_&lt;name&gt;</code> an,
ein Verzeichnis <code>&lt;site&gt;/sftp/&lt;name&gt;</code> und einen <code>Match</code>-Block
unter <code>sshd_config.d</code>, chrootet die Anmeldung dorthin und lädt <code>sshd</code> neu.
Nur <code>internal-sftp</code>: keine Shell, kein Port-Forwarding, keine Passwörter.
<code>authorized_keys</code> gehört root, damit ein Konto sich keinen Schlüssel nachlegen kann.
Beim Entfernen bleiben die Dateien im Verzeichnis liegen.</p>"#,
        name = esc(draft.name.trim()),
        key = esc(&draft.key),
    )
}

/// The page when the daemon could not read the accounts.
pub fn site_sftp_failed(page: &Page<'_>, site: &Site, message: &str) -> String {
    let slug = esc(&site.slug);
    let body = format!(
        r#"<h2>SFTP — {name}</h2>
<div class="alert"><p>Der Daemon konnte die Konten nicht lesen: {message}</p></div>
<p><a class="plain" href="/sites/{slug}/sftp">Erneut versuchen</a> ·
 <a class="plain" href="/sites">Zurück zur Liste</a></p>
"#,
        name = esc(&site.name),
        message = esc(message),
    );

    shell(page, &body)
}

/// The remote backup page: target, copies, upload and retention.
pub fn remote_backups(
    page: &Page<'_>,
    report: &RemoteBackupReport,
    can_write: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let state = if !report.configured {
        "<p class=\"hint\">Kein Ziel konfiguriert. <code>remote_backup_target</code> in \
         <code>panel.toml</code> setzen (z. B. <code>s3:mein-bucket/kodimans</code> oder \
         <code>sftp:backup-host:/srv/kopien</code>) und <code>paneld</code> neu starten. Die \
         Zugangsdaten stehen in <code>rclone.conf</code>, nicht in <code>panel.toml</code>.</p>"
            .to_string()
    } else {
        let target = esc(report.target.as_deref().unwrap_or_default());
        let status = if report.available {
            "rclone antwortet"
        } else {
            "rclone ist nicht nutzbar"
        };
        let note = match &report.note {
            Some(note) => format!("<div class=\"alert\"><p>{}</p></div>", esc(note)),
            None => String::new(),
        };
        // Whether the copies on the target are readable by whoever owns the
        // bucket is worth a sentence on the page that shows them — in both
        // directions.
        let encryption = match &report.encrypted {
            Some(recipient) => format!(
                "<p class=\"muted\">Jede hochgeladene Kopie wird mit <code>age</code> für \
                 <code style=\"word-break:break-all\">{}</code> verschlüsselt und liegt als \
                 <code>….age</code> auf dem Ziel. Der private Schlüssel bleibt beim Betreiber; \
                 herunterladen entschlüsselt nur mit <code>backup.age_identity</code>.</p>",
                esc(recipient)
            ),
            None => "<p class=\"muted\">Die Kopien liegen unverschlüsselt auf dem Ziel. \
                     <code>[backup] age_recipient</code> in <code>panel.toml</code> verschlüsselt \
                     sie mit <code>age</code> vor dem Upload.</p>"
                .to_string(),
        };
        format!(
            "<p class=\"muted\">Ziel <code>{target}</code> · Aufbewahrung {} Kopien · \
             {status} · {} auf dem Ziel, {} lokal noch nicht kopiert</p>{note}{encryption}",
            report.keep,
            report.files.len(),
            report.missing.len(),
        )
    };

    let rows = if report.files.is_empty() {
        "<p class=\"muted\">Noch keine Kopie auf dem Ziel.</p>".to_string()
    } else {
        let mut out = String::from(
            "<table><thead><tr><th>Datei</th><th class=\"num\">Größe</th><th>Geändert</th>\
             <th>Aktionen</th></tr></thead><tbody>",
        );
        for file in &report.files {
            out.push_str(&remote_file_row(&csrf, file, can_write));
        }
        out.push_str("</tbody></table>");
        out
    };

    let missing = if report.missing.is_empty() {
        String::new()
    } else {
        let items = report
            .missing
            .iter()
            .map(|name| format!("<li><code>{}</code></li>", esc(name)))
            .collect::<String>();
        format!(
            "<section class=\"card\"><h2>Lokal, aber nicht auf dem Ziel</h2>\
             <ul class=\"sites\">{items}</ul></section>"
        )
    };

    let actions = if can_write && report.configured {
        format!(
            r#"<section class="card"><h2>Aktionen</h2>
<div class="row-actions">
<form class="inline" method="post" action="/backups/remote/action">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="action" value="upload">
<button type="submit">Neueste Kopie hochladen</button>
</form>
<form class="inline" method="post" action="/backups/remote/action">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="action" value="prune">
<button class="link" type="submit">Aufbewahrung anwenden</button>
</form>
</div>
<p class="hint">Hochladen kopiert die neueste Datei aus dem lokalen Backup-Verzeichnis und
löscht danach alles jenseits der Aufbewahrung — aber nur Dateien, die das Panel selbst
geschrieben hat (<code>panel-…</code>, <code>www-…</code>, …). Ein
<code>Herunterladen</code> legt die Kopie in das lokale Verzeichnis; von dort greift der
normale Wiederherstellen-Weg. Verschlüsselte Kopien tragen auf dem Ziel den Zusatz
<code>.age</code>.</p>
</section>"#
        )
    } else {
        String::new()
    };

    let body = format!(
        r#"<h2>Remote-Backups</h2>
<p class="muted">Kopien des Backup-Verzeichnisses auf einem zweiten Host:
<a class="plain" href="/backups">lokal</a> · Remote ·
 <a class="plain" href="/settings">Einstellungen</a></p>
{flash}
{alert}
<section class="card"><h2>Ziel</h2>{state}</section>
<section class="card"><h2>Kopien auf dem Ziel</h2>{rows}</section>
{missing}
{actions}
"#,
        flash = flash_block(flash),
        alert = alert,
        state = state,
        rows = rows,
        missing = missing,
        actions = actions,
    );

    shell(page, &body)
}

/// One remote copy with its download/delete forms.
fn remote_file_row(csrf: &str, file: &RemoteBackupFileReport, can_write: bool) -> String {
    let name = esc(&file.name);
    let actions = if !can_write {
        String::new()
    } else {
        format!(
            r#"<form class="inline" method="post" action="/backups/remote/file">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="file" value="{name}">
<input type="hidden" name="action" value="download">
<button type="submit">Herunterladen</button>
</form>
<form class="inline" method="post" action="/backups/remote/file">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="file" value="{name}">
<input type="hidden" name="action" value="delete">
<button class="link" type="submit">Löschen</button>
</form>"#
        )
    };

    format!(
        "<tr><td><code>{name}</code></td><td class=\"num\">{bytes}</td><td>{modified}</td>\
         <td>{actions}</td></tr>",
        bytes = human_bytes(file.bytes),
        modified = esc(file.modified.as_deref().unwrap_or("—")),
        actions = actions,
    )
}

/// The page when the daemon could not answer.
pub fn remote_backups_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Remote-Backups</h2>
<div class="alert"><p>Der Daemon konnte den Zustand nicht lesen: {message}</p></div>
<p><a class="plain" href="/backups/remote">Erneut versuchen</a> ·
 <a class="plain" href="/backups">Zu den lokalen Backups</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// The container page: table, log view and the allowlisted actions.
///
/// `DOCKER_LOG_LINES` is the tail the page asks for; the daemon clamps it.
pub const DOCKER_LOG_LINES: u32 = 100;

pub struct DockerLog<'a> {
    pub id: &'a str,
    /// None means the request failed. An empty vector is a successful read.
    pub lines: Option<Vec<String>>,
}

/// What the create form shows after a failed submit.
///
/// Only the three values the browser may send; a rejected submit must not lose
/// the typing of the person in front of it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DockerDraft {
    pub template: String,
    pub name: String,
    pub tag: String,
}

#[allow(clippy::too_many_arguments)] // one section per argument, like every page
pub fn docker_page(
    page: &Page<'_>,
    report: &DockerReport,
    log: Option<DockerLog<'_>>,
    can_write: bool,
    is_admin: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
    draft: Option<&DockerDraft>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let state = if !report.available {
        format!(
            "<p class=\"hint\">Docker ist auf diesem Host nicht erreichbar. Sobald der Daemon \
             läuft (und <code>docker_bin</code> stimmt), erscheinen die Container hier — \
             installieren lässt er sich auf <a class=\"plain\" href=\"/update\">Updates</a>.</p>{}",
            match &report.note {
                Some(note) => format!("<p class=\"muted\">{}</p>", esc(note)),
                None => String::new(),
            }
        )
    } else if report.containers.is_empty() {
        "<p class=\"muted\">Keine Container auf diesem Host.</p>".to_string()
    } else {
        let mut rows = String::new();
        for container in &report.containers {
            rows.push_str(&docker_row(&csrf, container, can_write, is_admin));
        }
        format!(
            "<p class=\"muted\">{} Container{}</p><table><thead><tr><th>Name</th><th>Image</th>\
             <th>Zustand</th><th>Auslastung</th><th>Ports</th><th>Aktionen</th></tr></thead>\
             <tbody>{rows}</tbody></table>",
            report.containers.len(),
            match &report.note {
                Some(note) => format!(" · {}", esc(note)),
                None => String::new(),
            }
        )
    };

    let log_block = match log {
        Some(DockerLog { id, lines }) => {
            let name = report
                .containers
                .iter()
                .find(|c| c.id == id)
                .map_or(id, |c| c.name.as_str());
            let content = match lines.as_deref() {
                None => r#"<div class="alert" role="alert">Das Container-Log konnte nicht gelesen werden. Prüfe, ob der Container noch existiert und der Docker-Logging-Treiber das Lesen unterstützt.</div>"#.to_string(),
                Some([]) => r#"<p class="muted">Keine Logeinträge. Docker liefert für diesen Container aktuell keine Ausgabe auf stdout oder stderr.</p>"#.to_string(),
                Some(lines) => format!(r#"<pre class="logs">{}</pre>"#, esc(&lines.join("\n"))),
            };
            format!(
                r#"<section class="card" id="container-log" tabindex="-1"><h2>Log · <code>{}</code></h2>
<div class="row-actions"><form class="inline" method="get" action="/docker#container-log">
<input type="hidden" name="id" value="{}"><button type="submit">Aktualisieren</button></form>
<a class="plain" href="/docker">Schließen</a></div>
{content}</section>"#,
                esc(name),
                esc(id),
            )
        }
        None => String::new(),
    };

    let hint = if can_write {
        "<p class=\"hint\">Starten, Stoppen, Neustarten und Löschen gibt es nur für Container, \
         deren Name mit einem Präfix aus <code>docker_allowed_prefixes</code> beginnt. Gelöscht \
         wird nur, was gestoppt ist — das Panel ruft nie <code>docker rm --force</code>. Neu \
         anlegen geht aus einer Vorlage (<code>docker_templates</code>) oder aus dem Katalog des \
         Panels: Image, Ports und Verzeichnisse stehen dort, das Formular wählt Vorlage, Name \
         und Tag. <code>exec</code> und eigene Images bleiben der Shell.</p>"
    } else {
        "<p class=\"hint\">Container ändern nur Admin und Operator.</p>"
    };

    // The cards are offered to writers only, and they cover both sources. A
    // host without an allowlist still gets the cards — showing what would be
    // possible is the point — but no button, because the daemon would refuse.
    let create = if !can_write || !report.available {
        String::new()
    } else if report.templates.is_empty() && report.catalog.is_empty() {
        docker_missing_form() + &docker_guides(&csrf, is_admin)
    } else {
        docker_create(report, &csrf, draft, is_admin)
    };

    let prefixes = if report.allowed_prefixes.is_empty() {
        "<span class=\"muted\">keine — die Seite ist schreibgeschützt</span>".to_string()
    } else {
        report
            .allowed_prefixes
            .iter()
            .map(|prefix| format!("<code>{}</code>", esc(prefix)))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let images = docker_images(report, &csrf, is_admin);
    let pull = docker_job_card(report.pull.as_ref(), "Pull");
    let inventory = docker_inventory(report);
    let disk = docker_disk(report);
    let stacks = docker_stacks(report, &csrf, is_admin);

    let body = format!(
        r#"<h2>Container</h2>
<p class="muted">Erlaubte Präfixe: {prefixes} ·
 <a class="plain" href="/docker/registries">Registries</a> ·
 <a class="plain" href="/docker/daemon">Daemon</a> ·
 <a class="plain" href="/services">Dienste</a></p>
{flash}
{alert}
<section class="card"><h2>Container</h2>{state}</section>
{log_block}
{create}
{images}
{inventory}
{disk}
{pull}
{stacks}
{hint}
"#,
        prefixes = prefixes,
        flash = flash_block(flash),
        alert = alert,
        state = state,
        create = create,
        log_block = log_block,
        images = images,
        inventory = inventory,
        disk = disk,
        pull = pull,
        stacks = stacks,
        hint = hint,
    );

    shell(page, &body)
}

/// The images of the host plus the pull form.
///
/// Pull and `rmi` are admin-only: an image is shared by every account, and the
/// docker store has no allowlist. A reader sees the list and a sentence.
fn docker_images(report: &DockerReport, csrf: &str, is_admin: bool) -> String {
    if !report.available {
        return String::new();
    }

    let mut rows = String::new();
    for image in &report.images {
        let name = match image.reference() {
            Some(reference) => format!("<code>{}</code>", esc(&reference)),
            None => "<span class=\"muted\">ohne Namen (Zwischenschicht)</span>".to_string(),
        };
        // `rmi` takes the reference, or the id for a dangling layer — the id is
        // what the daemon resolves anyway.
        let target = image.reference().unwrap_or_else(|| image.id.clone());
        let button = if is_admin {
            format!(
                r#"<details class="danger"><summary>Löschen …</summary>
<form class="inline" method="post" action="/docker/image/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="reference" value="{target}">
<button type="submit">Endgültig löschen</button>
</form></details>"#,
                target = esc(&target),
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td>{name}</td><td><code>{id}</code></td><td>{size}</td>\
             <td class=\"muted\">{created}</td><td class=\"actions\">{button}</td></tr>",
            id = esc(&image.id),
            size = esc(&image.size),
            created = esc(&image.created),
        ));
    }

    let table = if report.images.is_empty() {
        "<p class=\"muted\">Keine Images auf diesem Host.</p>".to_string()
    } else {
        format!(
            "<p class=\"muted\">{} Image(s)</p><table><thead><tr><th>Image</th><th>ID</th>\
             <th>Größe</th><th>Erstellt</th><th>Aktionen</th></tr></thead><tbody>{rows}</tbody>\
             </table>",
            report.images.len()
        )
    };

    let pull = if is_admin {
        format!(
            r#"<form class="stacked" method="post" action="/docker/image/pull">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Image ziehen
    <input type="text" name="reference" placeholder="nginx:alpine" required
           autocapitalize="none" spellcheck="false">
    <span class="hint">Läuft als eigene systemd-Unit (<code>kodimans-docker-pull-…</code>),
      weil ein Pull Minuten dauern kann. Der Verlauf steht danach auf dieser Seite und in
      <code>journalctl -u 'kodimans-docker-pull-*'</code>.</span>
  </label>
  <button type="submit">Ziehen</button>
</form>"#
        )
    } else {
        "<p class=\"hint\">Images ziehen und löschen nur Admins: ein Image gehört dem Host, \
         nicht einer Site.</p>"
            .to_string()
    };

    format!(
        "<section class=\"card\" id=\"images\"><h2>Images</h2>{table}{pull}</section>",
        table = table,
        pull = pull,
    )
}

/// The compose stacks the daemon would start.
///
/// Every card shows the generated file: the page never accepts a YAML document,
/// so the operator has to see what `panel.toml` became.
fn docker_stacks(report: &DockerReport, csrf: &str, is_admin: bool) -> String {
    if report.stacks.is_empty() {
        return r#"<section class="card" id="stacks"><h2>Compose-Stapel</h2>
<p class="muted">Auf diesem Host ist kein Stapel eingerichtet. Ein Stapel ist eine Liste von
Diensten in <code>panel.toml</code>; die <code>docker-compose.yml</code> schreibt der Daemon
daraus (Bilder, Ports, Umgebung und Container-Pfade werden beim Start geprüft, Host-Pfade
entstehen unter <code>&lt;root&gt;/compose/&lt;name&gt;</code>).</p>
<pre class="logs">[[docker_stacks]]
name = "shop"

[[docker_stacks.services]]
name = "web"
image = "nginx"
tag = "alpine"
ports = ["127.0.0.1:8080:80"]
volumes = ["/usr/share/nginx/html"]</pre>
<p class="muted">Danach <code>paneld</code> neu starten; die Karte bietet Starten,
Herunterfahren und Neustart sowie den Verlauf aus dem Journal.</p></section>"#
            .to_string();
    }

    let mut cards = String::new();
    for stack in &report.stacks {
        cards.push_str(&docker_stack_card(
            stack,
            csrf,
            is_admin,
            report.available && report.compose_available,
            report,
        ));
    }

    let note = match &report.compose_note {
        Some(note) => format!("<p class=\"muted\">{}</p>", esc(note)),
        None => String::new(),
    };

    format!("<section class=\"card\" id=\"stacks\"><h2>Compose-Stapel</h2>{note}{cards}</section>",)
}

/// One stack card: counts, verbs, the generated file and the last run.
fn docker_stack_card(
    stack: &DockerStackReport,
    csrf: &str,
    is_admin: bool,
    can_act: bool,
    report: &DockerReport,
) -> String {
    let name = esc(&stack.name);

    let buttons = if is_admin && can_act {
        let verb = |action: &str, label: &str| {
            format!(
                r#"<form class="inline" method="post" action="/docker/stack/action">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="name" value="{name}">
<input type="hidden" name="action" value="{action}">
<button type="submit">{label}</button>
</form>"#,
                name = name,
            )
        };
        format!(
            "<div class=\"actions\">{}{}{}</div>",
            verb("up", "Starten"),
            verb("restart", "Neu starten"),
            verb("down", "Herunterfahren")
        )
    } else {
        String::new()
    };

    let file = if stack.written {
        format!("<code>{}</code>", esc(&stack.file))
    } else {
        format!(
            "<code>{}</code> <span class=\"muted\">(noch nicht geschrieben — passiert beim \
             ersten Start)</span>",
            esc(&stack.file)
        )
    };

    // A stack's containers only show buttons on the container table when a
    // prefix covers them; saying so here saves a hunt.
    let sample = format!("{}-web-1", stack.name);
    let covered = report
        .allowed_prefixes
        .iter()
        .any(|prefix| sample.starts_with(prefix.as_str()));
    let uncovered = if stack.containers > 0 && !covered {
        "<p class=\"hint\">Die Container dieses Stapels stehen nicht in \
         <code>docker_allowed_prefixes</code> — in der Container-Tabelle gibt es für sie \
         deshalb keine Starten/Stoppen-Knöpfe. Der Stapel selbst lässt sich hier schalten.</p>"
            .to_string()
    } else {
        String::new()
    };

    format!(
        r#"<div style="border-top:1px solid var(--line-soft);padding-top:.8rem;margin-top:.8rem">
<h3 style="font-size:1rem"><code>{name}</code></h3>
<p class="muted">{services} Dienst(e) · {running} von {containers} Container laufen · {file}</p>
{uncovered}{buttons}
{dossiers}
</div>"#,
        services = stack.services,
        running = stack.running,
        containers = stack.containers,
        file = file,
        uncovered = uncovered,
        buttons = buttons,
        dossiers = docker_stack_details(stack),
    )
}

/// The generated file and the journal of the last run, folded away.
fn docker_stack_details(stack: &DockerStackReport) -> String {
    let job = docker_job_card(stack.job.as_ref(), "Letzter Lauf");
    format!(
        r#"<details><summary>docker-compose.yml</summary><pre class="logs">{yaml}</pre></details>
{job}"#,
        yaml = esc(&stack.yaml),
    )
}

/// The card of one detached run (`docker pull`, `docker compose`).
fn docker_job_card(job: Option<&DockerJobReport>, title: &str) -> String {
    let Some(job) = job else {
        return String::new();
    };
    if job.empty() {
        return String::new();
    }
    let log = if job.log.is_empty() {
        "<p class=\"muted\">Noch keine Ausgabe — der Lauf startet gerade.</p>".to_string()
    } else {
        format!("<pre class=\"logs\">{}</pre>", esc(&job.log.join("\n")))
    };
    let state = if job.running() { "ok" } else { "muted" };
    format!(
        "<section class=\"card\"><h2>{title} <code>{label}</code></h2>\
         <p class=\"muted\">systemd: <code>{unit}</code> · <span class=\"{state}\">{state_text}</span></p>\
         {log}<p class=\"hint\">Diese Seite zeigt den Stand beim Aufruf — bitte neu laden, um \
         den Fortschritt zu sehen.</p></section>",
        title = esc(title),
        label = esc(&job.label),
        unit = esc(&job.unit),
        state = state,
        state_text = esc(&job.active_state),
        log = log,
    )
}

/// Why there are no cards at all: a reader must not hunt for a button that
/// cannot exist.
///
/// Reached only when neither `panel.toml` nor the catalog offers a template —
/// the catalog is part of the binary, so this is a daemon that answered without
/// one. A missing allowlist is **not** this case: the cards still show what
/// would be possible, only without a button.
fn docker_missing_form() -> String {
    r#"<section class="card"><h2>Container anlegen</h2>
<p class="muted">Kein Formular für diesen Host: weder <code>docker_templates</code> in
<code>panel.toml</code> noch der Katalog des Panels bieten eine Vorlage an. Image, Ports und
Verzeichnisse eines Containers stehen in der Datei, nicht im Browser.</p>
<pre class="logs">[[docker_templates]]
name = "nginx"
image = "nginx"
tag = "alpine"
ports = ["127.0.0.1:8080:80"]

docker_allowed_prefixes = ["web-"]</pre>
<p class="muted">Danach <code>paneld</code> neu starten; dann legt
<code>panelctl docker create --template nginx</code> denselben Container an wie das Formular.</p>
</section>"#
        .to_string()
}

/// The create cards: one per configured template, one per shipped app.
///
/// Each card posts its own template, so "install" is a single button: the name
/// field may stay empty, and the daemon then derives `<prefix><app>-<n>`.
/// Nothing on a card can name an image, a port or a host path — those come from
/// `panel.toml` or from the catalog in the binary.
fn docker_create(
    report: &DockerReport,
    csrf: &str,
    draft: Option<&DockerDraft>,
    is_admin: bool,
) -> String {
    let may_create = !report.allowed_prefixes.is_empty();
    let draft = draft.cloned().unwrap_or_default();
    let prefix = report.allowed_prefixes.first().cloned().unwrap_or_default();

    let cards = |entries: &[DockerTemplateReport]| {
        entries
            .iter()
            .map(|template| docker_card(template, csrf, &draft, &prefix, may_create))
            .collect::<Vec<_>>()
            .join("")
    };

    let configured = if report.templates.is_empty() {
        "<section class=\"card\"><h2>Eigene Vorlagen</h2>\
         <p class=\"muted\">Keine. <code>[[docker_templates]]</code> in \
         <code>panel.toml</code> ergänzt eigene Images — der Katalog unten braucht das \
         nicht.</p></section>"
            .to_string()
    } else {
        format!(
            "<section class=\"card\"><h2>Eigene Vorlagen</h2>\
             <p class=\"muted\">Aus <code>panel.toml</code>; dort stehen Image, Ports, \
             Umgebung und Container-Pfade.</p></section><div class=\"grid\">{}</div>",
            cards(&report.templates)
        )
    };

    let shipped = if report.catalog.is_empty() {
        docker_guides(csrf, is_admin)
    } else {
        format!(
            "<section class=\"card\"><h2>Katalog des Panels</h2>\
             <p class=\"muted\">„Installieren“ legt den Container an und startet ihn. \
             Weitere Anwendungen mit eigener Einrichtung findest du darunter.</p></section>\
             <div class=\"grid\">{}</div>{}",
            cards(&report.catalog),
            docker_guides(csrf, is_admin)
        )
    };

    let hint = if may_create {
        "<p class=\"hint\">Bleibt das Namensfeld leer, wählt der Daemon einen freien Namen \
         nach dem Muster Präfix + Vorlage + Nummer. Die Host-Verzeichnisse entstehen unter \
         <code>&lt;root&gt;/docker/&lt;name&gt;</code>, die Ports sind an \
         <code>127.0.0.1</code> gebunden. Löschen geht nur, was gestoppt ist.</p>"
    } else {
        "<p class=\"hint\">Ohne <code>docker_allowed_prefixes</code> legt das Panel keinen \
         Container an — die Karten zeigen nur, was möglich wäre.</p>"
    };

    format!(
        "<section class=\"card\"><h2>Container anlegen</h2>\
         <p class=\"muted\">Das Formular wählt nur Vorlage, Name und Tag. \
         <code>exec</code> und eigene Images bleiben der Shell.</p>{hint}</section>\
         {configured}{shipped}"
    )
}

/// These applications need onboarding, multiple services or a separate runtime.
/// Only ordinary images go through the existing admin-only pull endpoint.
fn docker_guides(csrf: &str, is_admin: bool) -> String {
    let image = |reference: &str| {
        let label = format!(r#"<code>{reference}</code>"#);
        if !is_admin {
            return format!("<p>{label}</p>");
        }
        format!(
            r#"<form method="post" action="/docker/image/pull">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="reference" value="{reference}">
<p>{label}</p><button type="submit" aria-label="{reference} laden">Image laden</button></form>"#
        )
    };
    let link = |url: &str, text: &str| {
        format!(
            r#"<a class="plain" href="{url}" target="_blank" rel="noopener noreferrer">{text}</a>"#
        )
    };
    let setup = |app: &str| {
        if is_admin {
            format!(
                r#"<a class="app-setup" href="/docker/apps?app={app}">Installieren &amp; einrichten</a>"#
            )
        } else {
            String::new()
        }
    };
    let pull_hint = if is_admin {
        "Die Einrichtung lädt die Images automatisch. Mit „Image laden“ kannst du sie auch einzeln vorbereiten."
    } else {
        "Nur Administratoren können Apps einrichten und Images laden."
    };
    format!(
        r##"<section class="card"><h2>Weitere Anwendungen im Katalog</h2>
<p class="muted">Linux auf AMD64 und ARM64 (Raspberry Pi mit 64-Bit-System). Docker wählt beim Laden die passende Architektur. {pull_hint}</p></section>
<div class="grid docker-guides">
<article class="card"><h2>Dockhand</h2>
<p>Verwalte Docker über eine eigene Weboberfläche. Du entscheidest, ob Dockhand Zugriff auf den lokalen Docker-Socket erhält.</p>
{dock_setup}
<p>{dockhub} · {dockdocs}</p>{dock}</article>
<article class="card"><h2>OpenClaw</h2>
<p>Lege Modell, Anbieter und Passwort für das Gateway fest.</p>
{claw_setup}
<p>{clawhub} · {clawdocs}</p>{claw}</article>
<article class="card"><h2>Hermes</h2>
<p>Richte Gateway, Dashboard und Sandbox zusammen ein. Optional kannst du Telegram verbinden.</p>
{hermes_setup}
<p>{hermeshub} · {hermesdocs} · {yaml}</p>{gateway}{dashboard}{sandbox}</article>
<article class="card"><h2>Docker Agent</h2>
<p>Sandbox-Kit für Docker Sandboxes. Prüfe zuerst, ob die Sandbox-Laufzeit auf deinem Host unterstützt wird. Die Image-Architektur allein genügt dafür nicht.</p>
<p><code>sbx/docker-agent:latest</code></p>
<p>{agent} · {sbx}</p></article>
<article class="card"><h2>Docker Compose</h2>
<p>Das Compose-Plugin verwaltet mehrere Dienste. Prüfe die Installation mit <code>docker compose version</code>. Das Panel erzeugt eigene Stapel aus <code>panel.toml</code>.</p>
<p><a class="plain" href="#stacks">Zu den Compose-Stapeln</a></p>
<p>{compose} · {plugin}</p></article></div>"##,
        dock_setup = setup("dockhand"),
        claw_setup = setup("openclaw"),
        hermes_setup = setup("hermes"),
        dockhub = link("https://hub.docker.com/r/fnsys/dockhand/tags", "Docker Hub"),
        dockdocs = link("https://dockhand.pro/manual/", "Einrichtung"),
        dock = image("fnsys/dockhand:latest"),
        clawhub = link(
            "https://hub.docker.com/r/openclaw/openclaw/tags",
            "Docker Hub"
        ),
        clawdocs = link("https://docs.openclaw.ai/install/docker", "Einrichtung"),
        claw = image("openclaw/openclaw:latest"),
        hermeshub = link(
            "https://hub.docker.com/r/mwaeckerlin/hermes/tags",
            "Docker Hub"
        ),
        hermesdocs = link(
            "https://github.com/mwaeckerlin/hermes#readme",
            "Einrichtung"
        ),
        yaml = link(
            "https://github.com/mwaeckerlin/hermes/blob/master/docker-compose.yml",
            "Compose-Datei"
        ),
        gateway = image("mwaeckerlin/hermes:gateway"),
        dashboard = image("mwaeckerlin/hermes:dashboard"),
        sandbox = image("mwaeckerlin/hermes:sandbox"),
        agent = link("https://hub.docker.com/r/sbx/docker-agent", "Sandbox-Kit"),
        sbx = link("https://docs.docker.com/ai/sandboxes/", "Docker Sandboxes"),
        compose = link("https://docs.docker.com/compose/", "Dokumentation"),
        plugin = link(
            "https://docs.docker.com/compose/install/linux/",
            "Linux-Installation"
        ),
    )
}

/// One template card with its own install form.
fn docker_card(
    template: &DockerTemplateReport,
    csrf: &str,
    draft: &DockerDraft,
    prefix: &str,
    may_create: bool,
) -> String {
    let list = |values: &[String]| {
        if values.is_empty() {
            "<span class=\"muted\">keine</span>".to_string()
        } else {
            values
                .iter()
                .map(|value| format!("<code>{}</code>", esc(value)))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };

    let origin = if template.from_catalog() {
        "<span class=\"badge\">Katalog</span>"
    } else {
        "<span class=\"muted\">panel.toml</span>"
    };
    let summary = if template.summary.trim().is_empty() {
        String::new()
    } else {
        format!("<p class=\"muted\">{}</p>", esc(template.summary.trim()))
    };
    // A refused form comes back with what the operator typed; every other card
    // stays empty.
    let same = draft.template == template.name;
    let name = if same {
        esc(&draft.name)
    } else {
        String::new()
    };
    let tag = if same { esc(&draft.tag) } else { String::new() };

    let form = if may_create {
        format!(
            "<form class=\"stacked\" method=\"post\" action=\"/docker/create\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
             <input type=\"hidden\" name=\"template\" value=\"{template}\">\
             <label>Name <span class=\"muted\">(leer = automatisch)</span>\
             <input type=\"text\" name=\"name\" value=\"{name}\" placeholder=\"{prefix}…-1\" \
             autocapitalize=\"none\" spellcheck=\"false\"></label>\
             <label>Tag <span class=\"muted\">(leer = Vorlagen-Tag)</span>\
             <input type=\"text\" name=\"tag\" value=\"{tag}\" placeholder=\"{default_tag}\" \
             autocapitalize=\"none\" spellcheck=\"false\"></label>\
             <button type=\"submit\">Installieren</button></form>",
            csrf = csrf,
            template = esc(&template.name),
            name = name,
            prefix = esc(prefix),
            tag = tag,
            default_tag = esc(&template.image_with_tag()),
        )
    } else {
        String::new()
    };

    format!(
        "<article class=\"card\"><h2>{} {}</h2>{}<p class=\"muted\"><code>{}</code></p>\
         <p class=\"muted\">Ports: {}</p><p class=\"muted\">Verzeichnisse: {}</p>\
         <p class=\"muted\">Umgebung: {}</p>{}</article>",
        esc(template.heading()),
        origin,
        summary,
        esc(&template.image_with_tag()),
        list(&template.ports),
        list(&template.volumes),
        list(&template.env),
        form,
    )
}

/// Volumes and networks of the host — read-only on purpose.
///
/// `docker volume prune` and `docker volume rm` delete data no page can show
/// afterwards, and the docker socket is the one place where a wrong click is
/// final. The card therefore says where the list comes from and leaves the
/// verbs to the shell.
fn docker_inventory(report: &DockerReport) -> String {
    if !report.available {
        return String::new();
    }

    let note = match &report.inventory_note {
        Some(note) => format!("<p class=\"muted\">{}</p>", esc(note)),
        None => String::new(),
    };

    let volumes = if report.volumes.is_empty() {
        "<p class=\"muted\">Keine Volumes.</p>".to_string()
    } else {
        let rows = report
            .volumes
            .iter()
            .map(|volume| {
                format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                    esc(&volume.name),
                    esc(&volume.driver),
                    esc(&volume.mountpoint)
                )
            })
            .collect::<String>();
        format!(
            "<p class=\"muted\">{} Volumes</p><table><thead><tr><th>Volume</th><th>Treiber</th>\
             <th>Pfad</th></tr></thead><tbody>{rows}</tbody></table>",
            report.volumes.len()
        )
    };

    let networks = if report.networks.is_empty() {
        "<p class=\"muted\">Keine Netzwerke.</p>".to_string()
    } else {
        let rows = report
            .networks
            .iter()
            .map(|network| {
                format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    esc(&network.name),
                    esc(&network.driver),
                    esc(&network.scope)
                )
            })
            .collect::<String>();
        format!(
            "<p class=\"muted\">{} Netzwerke</p><table><thead><tr><th>Netzwerk</th>\
             <th>Treiber</th><th>Geltungsbereich</th></tr></thead><tbody>{rows}</tbody></table>",
            report.networks.len()
        )
    };

    format!(
        "<section class=\"card\" id=\"volumes\"><h2>Volumes und Netzwerke</h2>{note}{volumes}\
         {networks}<p class=\"muted\">Nur gelesen: <code>docker volume rm</code> und \
         <code>docker volume prune</code> löschen Daten, die danach keine Seite mehr zeigen kann — \
         dafür bleibt die Shell zuständig.</p></section>"
    )
}

/// `docker system df` as a card: one row per object type.
///
/// The share is a CSS bar (`meter`), not a chart, and there is deliberately no
/// prune button next to it: `docker system prune` deletes every image no
/// container uses, which is a decision, not a cleanup click. The card says what
/// a prune *would* free and leaves the command to the shell.
fn docker_disk(report: &DockerReport) -> String {
    if !report.available || report.disk.is_empty() {
        return String::new();
    }

    let rows = report.disk.iter().map(docker_disk_row).collect::<String>();

    format!(
        "<section class=\"card\" id=\"disk\"><h2>Speicherbelegung</h2>\
         <p class=\"muted\">Aus <code>docker system df</code>: Größe je Objektart und der Anteil, \
         den ein Prune freigeben würde.</p>\
         <table><thead><tr><th>Art</th><th class=\"num\">Gesamt</th><th class=\"num\">Aktiv</th>\
         <th class=\"num\">Größe</th><th class=\"num\">Freigebbar</th><th>Anteil</th></tr></thead>\
         <tbody>{rows}</tbody></table>\
         <p class=\"muted\">Nur gelesen: <code>docker system prune</code> und \
         <code>docker image prune</code> löschen Images, die kein Container mehr benutzt — \
         dafür bleibt die Shell zuständig.</p></section>"
    )
}

/// One row of the disk card. The kind is a foreign string and goes through
/// [`esc`]; the counts are numbers docker printed.
fn docker_disk_row(row: &DockerDiskReport) -> String {
    let share = match row.percent {
        Some(percent) => format!("{} %{}", percent, meter(u64::from(percent), 100, "")),
        // Docker ≤ 24 prints no share for some rows (Build Cache).
        None => "<span class=\"muted\">—</span>".to_string(),
    };
    format!(
        "<tr><td>{kind}</td><td class=\"num\">{total}</td><td class=\"num\">{active}</td>\
         <td class=\"num\"><code>{size}</code></td>\
         <td class=\"num\"><code>{reclaimable}</code></td><td>{share}</td></tr>",
        kind = esc(&row.kind),
        total = row.total,
        active = row.active,
        size = esc(&row.size),
        reclaimable = esc(&row.reclaimable),
        share = share,
    )
}

/// `/docker/registries`: the servers docker holds credentials for, plus the
/// login form.
///
/// The page never shows a password and never shows the `auth` value docker
/// stores — it says which server has credentials. The login form is admin-only,
/// because a private image is shared by every account on the host.
pub fn docker_registries(
    page: &Page<'_>,
    report: &panel_ipc::DockerRegistryReport,
    can_write: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!(
            "<div class=\"alert\"><p>Die Anmeldung wurde abgelehnt: {}</p></div>",
            esc(message)
        ),
        None => String::new(),
    };

    let state_text = if !report.configured {
        format!(
            "<p class=\"muted\">Noch keine Anmeldung: <code>{}</code> gibt es auf diesem Host \
             nicht. Sobald sich jemand anmeldet, legt docker die Datei an (<code>0600</code>, \
             nur für root lesbar).</p>",
            esc(&report.path)
        )
    } else {
        format!(
            "<p class=\"muted\">Aus <code>{}</code>. Die Datei enthält die Zugangsdaten in \
             einer Form, die nur docker liest — das Panel zeigt sie nicht und speichert keine \
             eigene Kopie.</p>",
            esc(&report.path)
        )
    };

    let helper = match &report.helper {
        Some(helper) => format!(
            "<p class=\"hint\">Docker legt die Passwörter in einem Credential-Helper ab \
             (<code>{}</code>). Die Liste unten kann deshalb unvollständig sein — die \
             Anmeldungen selbst funktionieren.</p>",
            esc(helper)
        ),
        None => String::new(),
    };

    let table = if report.entries.is_empty() {
        "<p class=\"muted\">Keine Registry angemeldet.</p>".to_string()
    } else {
        let rows = report
            .entries
            .iter()
            .map(|entry| {
                let state = if entry.has_credentials {
                    "<span class=\"badge ok\">angemeldet</span>".to_string()
                } else {
                    "<span class=\"badge warn\">ohne Zugangsdaten</span>".to_string()
                };
                let control = if can_write {
                    format!(
                        r#"<form class="inline" method="post" action="/docker/registries/logout">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="server" value="{server}">
<button class="link" type="submit">Abmelden</button>
</form>"#,
                        csrf = csrf,
                        server = esc(&entry.server),
                    )
                } else {
                    String::new()
                };
                format!(
                    "<tr><td><code>{}</code></td><td>{state}</td>\
                     <td class=\"row-actions\">{control}</td></tr>",
                    esc(&entry.server),
                )
            })
            .collect::<String>();

        format!(
            "<table><thead><tr><th>Registry</th><th>Zustand</th><th></th></tr></thead>\
             <tbody>{rows}</tbody></table>"
        )
    };

    let form = if can_write {
        format!(
            r#"<h3 style="font-size:1rem">Registry anmelden</h3>
<form class="stacked" method="post" action="/docker/registries/login">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Registry
    <input type="text" name="server" placeholder="registry.example.com" required
           autocapitalize="none" spellcheck="false" autocomplete="off">
  </label>
  <label>Benutzer
    <input type="text" name="username" required
           autocapitalize="none" spellcheck="false" autocomplete="username">
  </label>
  <label>Passwort oder Token
    <input type="password" name="password" required autocomplete="current-password">
  </label>
  <button type="submit">Anmelden</button>
</form>
<p class="hint">Das Passwort geht einmal an <code>docker login --password-stdin</code> und
steht danach nur in dockers eigener Konfiguration — im Panel wird nichts gespeichert, und im
Audit-Log steht nur die Registry mit dem Benutzernamen. Ein <code>docker logout</code> über
diese Seite löscht den Eintrag wieder.</p>"#,
            csrf = csrf,
        )
    } else {
        "<p class=\"hint\">Registry-Anmeldungen ändern nur Admins.</p>".to_string()
    };

    let body = format!(
        r#"<h2>Registries</h2>
<p class="muted"><a class="plain" href="/docker">← Container</a></p>
{flash}
{alert}
<section class="card"><h2>Angemeldete Registries</h2>{state_text}{helper}{table}</section>
{form}
"#,
        flash = flash_block(flash),
        alert = alert,
        state_text = state_text,
        helper = helper,
        table = table,
        form = form,
    );

    shell(page, &body)
}

/// The registry page when the daemon could not read docker's config file.
pub fn docker_registries_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Registries</h2>
<div class="alert"><p>Der Daemon konnte dockers Konfiguration nicht lesen: {message}</p></div>
<p><a class="plain" href="/docker/registries">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// What the `daemon.json` form keeps after a rejected save.
#[derive(Debug, Default, Clone)]
pub struct DockerDaemonDraft {
    pub registry_mirrors: String,
    pub log_driver: String,
    pub log_max_size: String,
    pub log_max_file: String,
    pub cgroup_driver: String,
    pub iptables: String,
    pub ipv6: String,
}

/// The three answers a tri-state switch has.
fn docker_daemon_tri(current: Option<bool>) -> String {
    let option = |code: &str, label: &str, selected: bool| {
        format!(
            "<option value=\"{code}\"{selected}>{label}</option>",
            code = code,
            label = label,
            selected = if selected { " selected" } else { "" },
        )
    };
    [
        option("", "nicht gesetzt (Docker-Vorgabe)", current.is_none()),
        option("on", "ja", current == Some(true)),
        option("off", "nein", current == Some(false)),
    ]
    .concat()
}

/// The log drivers the panel offers (empty = docker's default).
fn log_driver_options(current: &str) -> String {
    [
        ("", "nicht gesetzt (json-file ohne Rotation)"),
        ("json-file", "json-file (Rotation möglich)"),
        ("local", "local (binär, Rotation möglich)"),
    ]
    .iter()
    .map(|(code, label)| {
        format!(
            "<option value=\"{code}\"{selected}>{label}</option>",
            code = code,
            label = label,
            selected = if *code == current { " selected" } else { "" },
        )
    })
    .collect()
}

/// `systemd` (the default on Debian/Ubuntu) or `cgroupfs`, or nothing.
fn cgroup_options(current: &str) -> String {
    [
        ("", "nicht gesetzt"),
        ("systemd", "systemd (empfohlen)"),
        ("cgroupfs", "cgroupfs"),
    ]
    .iter()
    .map(|(code, label)| {
        format!(
            "<option value=\"{code}\"{selected}>{label}</option>",
            code = code,
            label = label,
            selected = if *code == current { " selected" } else { "" },
        )
    })
    .collect()
}

/// The daemon page when the file cannot be read at all.
pub fn docker_daemon_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Docker-Daemon</h2>
<div class="alert"><p>Der Daemon konnte <code>daemon.json</code> nicht lesen: {message}</p></div>
<p><a class="plain" href="/docker/daemon">Erneut versuchen</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// `/docker/daemon`: the modelled keys of `daemon.json`, one form, one restart.
///
/// Everything the page does not model is listed by name — a save merges, it
/// never rewrites the file. The warning above the button is not decoration:
/// `systemctl restart docker` stops every container on the host.
pub fn docker_daemon(
    page: &Page<'_>,
    report: &panel_ipc::DockerDaemonReport,
    can_write: bool,
    flash: Option<&Flash<'_>>,
    error: Option<&str>,
    draft: Option<&DockerDaemonDraft>,
) -> String {
    let csrf = esc(page.csrf.unwrap_or_default());

    let alert = match error {
        Some(message) => format!(
            "<div class=\"alert\"><p>Nicht gespeichert: {}</p></div>",
            esc(message)
        ),
        None => String::new(),
    };

    // What the form shows: the draft after a rejection, otherwise the file.
    let mirrors = match draft {
        Some(draft) => esc(draft.registry_mirrors.trim()),
        None => esc(&report.registry_mirrors.join("\n")),
    };
    let log_driver = match draft {
        Some(draft) => esc(draft.log_driver.trim()),
        None => esc(&report.log_driver),
    };
    let log_max_size = match draft {
        Some(draft) => esc(draft.log_max_size.trim()),
        None => esc(&report.log_max_size),
    };
    let log_max_file = match draft {
        Some(draft) => esc(draft.log_max_file.trim()),
        None => esc(&report.log_max_file),
    };
    let cgroup_driver = match draft {
        Some(draft) => esc(draft.cgroup_driver.trim()),
        None => esc(&report.cgroup_driver),
    };

    // A tri-state switch: "not in the file" is a choice of its own.
    let tri = |raw: Option<&String>, current: Option<bool>| -> String {
        let value = match raw {
            Some(raw) => docker_daemon_bool(raw),
            None => current,
        };
        docker_daemon_tri(value)
    };
    let iptables = tri(draft.map(|draft| &draft.iptables), report.iptables);
    let ipv6 = tri(draft.map(|draft| &draft.ipv6), report.ipv6);

    let state_text = if !report.configured {
        format!(
            "<p class=\"muted\"><code>{}</code> gibt es auf diesem Host nicht — es gelten die \
             Vorgaben von <code>dockerd</code>. Die erste Speicherung legt die Datei an \
             (<code>0644</code>, nur root darf schreiben).</p>",
            esc(&report.path)
        )
    } else {
        format!(
            "<p class=\"muted\">Aus <code>{}</code>.</p>",
            esc(&report.path)
        )
    };

    let other_keys = if report.other_keys.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"hint\">Diese Schlüssel stehen zusätzlich in der Datei und bleiben \
             unangetastet: {}</p>",
            report
                .other_keys
                .iter()
                .map(|key| format!("<code>{}</code>", esc(key)))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    // `log-opts` is modelled only for rotation; a `tag`/`labels`/`compress`
    // next to it survives the merge and is therefore named separately.
    let other_log_opts = if report.other_log_opts.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"hint\">In <code>log-opts</code> bleiben zusätzlich stehen: {}</p>",
            report
                .other_log_opts
                .iter()
                .map(|key| format!("<code>{}</code>", esc(key)))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    let changed = if report.changed.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"hint\">Zuletzt geändert: {}</p>",
            report
                .changed
                .iter()
                .map(|key| format!("<code>{}</code>", esc(key)))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    let form = if can_write {
        docker_daemon_form(
            &csrf,
            &mirrors,
            &log_driver,
            &log_max_size,
            &log_max_file,
            &cgroup_driver,
            &iptables,
            &ipv6,
        )
    } else {
        "<p class=\"hint\">Die Daemon-Einstellungen ändern nur Admins.</p>".to_string()
    };

    let body = format!(
        r#"<h2>Docker-Daemon</h2>
<p class="muted"><a class="plain" href="/docker">← Container</a></p>
{flash}
{alert}
<section class="card"><h2>daemon.json</h2>{state_text}{other_keys}{other_log_opts}{changed}</section>
{form}
"#,
        flash = flash_block(flash),
        alert = alert,
        state_text = state_text,
        other_keys = other_keys,
        other_log_opts = other_log_opts,
        changed = changed,
        form = form,
    );

    shell(page, &body)
}

/// The form value as a tri-state: empty means "remove the key".
fn docker_daemon_bool(raw: &str) -> Option<bool> {
    match raw.trim() {
        "on" | "true" | "1" => Some(true),
        "off" | "false" | "0" => Some(false),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn docker_daemon_form(
    csrf: &str,
    mirrors: &str,
    log_driver: &str,
    log_max_size: &str,
    log_max_file: &str,
    cgroup_driver: &str,
    iptables: &str,
    ipv6: &str,
) -> String {
    format!(
        r#"<h3 style="font-size:1rem">Einstellungen</h3>
<div class="alert"><p><strong>Speichern startet den Docker-Daemon neu.</strong>
Alle Container auf diesem Host stoppen und starten wieder. Was eine
<code>restart</code>-Richtlinie hat, kommt zurück; <code>--rm</code>-Container sind danach
weg. Der Daemon prüft nach dem Neustart, ob <code>docker</code> antwortet — wenn nicht,
schreibt er die vorherige Datei zurück und startet erneut.</p></div>
<form class="stacked" method="post" action="/docker/daemon/save">
  <input type="hidden" name="csrf" value="{csrf}">
  <label>Registry-Spiegel (eine URL pro Zeile, leer = keiner)
    <textarea name="registry_mirrors" rows="2" spellcheck="false"
              placeholder="https://mirror.example.com">{mirrors}</textarea>
  </label>
  <label>Log-Treiber
    <select name="log_driver">{log_drivers}</select>
  </label>
  <label>Log-Größe je Datei
    <input type="text" name="log_max_size" value="{log_max_size}" placeholder="10m"
           autocapitalize="none" spellcheck="false" autocomplete="off">
  </label>
  <label>Log-Dateien je Container
    <input type="text" name="log_max_file" value="{log_max_file}" placeholder="3"
           inputmode="numeric" autocomplete="off">
  </label>
  <label>cgroup-Treiber
    <select name="cgroup_driver">{cgroup_drivers}</select>
  </label>
  <label>iptables-Verwaltung
    <select name="iptables">{iptables}</select>
  </label>
  <label>IPv6
    <select name="ipv6">{ipv6}</select>
  </label>
  <button type="submit">Speichern und Daemon neu starten</button>
</form>
<p class="hint">Gespeichert werden nur diese Schlüssel; alles andere in der Datei bleibt
stehen. Ohne Änderung passiert nichts — ein Neustart ohne Grund stoppt nur Container.</p>"#,
        csrf = csrf,
        mirrors = mirrors,
        log_drivers = log_driver_options(log_driver),
        log_max_size = log_max_size,
        log_max_file = log_max_file,
        cgroup_drivers = cgroup_options(cgroup_driver),
        iptables = iptables,
        ipv6 = ipv6,
    )
}

/// One container row with its buttons.
fn docker_row(
    csrf: &str,
    container: &DockerContainerReport,
    can_write: bool,
    is_admin: bool,
) -> String {
    let name = esc(&container.name);
    let log_button = if is_admin || !panel_system::docker::admin_only_logs(&container.name) {
        format!(
            r#"<a class="log-button" href="/docker?id={}#container-log">Log</a>"#,
            esc(&container.id)
        )
    } else {
        String::new()
    };
    let state_class = if container.running() { "ok" } else { "warn" };

    let buttons = if !can_write || !container.actionable {
        String::new()
    } else {
        let action = |verb: &str, label: &str| {
            format!(
                r#"<form class="inline" method="post" action="/docker/action">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="id" value="{id}">
<input type="hidden" name="action" value="{verb}">
<button type="submit">{label}</button>
</form>"#,
                id = esc(&container.id),
            )
        };
        format!(
            "{}{}{}",
            action("start", "Starten"),
            action("stop", "Stoppen"),
            action("restart", "Neustart"),
        )
    };

    // `docker stats` answers only for running containers, and only when the
    // host allows the sample. A dash is honest; `0%` would be a claim.
    let usage = match (&container.cpu, &container.mem) {
        (Some(cpu), Some(mem)) => format!(
            "<code>{}</code><br><span class=\"muted\">{}</span>",
            esc(cpu),
            esc(mem)
        ),
        _ => "<span class=\"muted\">—</span>".to_string(),
    };

    let remove = if can_write && container.actionable && container.removable() {
        format!(
            r#"<details class="danger"><summary>Löschen …</summary>
<form class="inline" method="post" action="/docker/remove">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="id" value="{id}">
<button type="submit">Endgültig löschen</button>
</form></details>"#,
            id = esc(&container.id),
        )
    } else {
        String::new()
    };

    format!(
        "<tr><td><code>{name}</code><br><span class=\"muted\"><code>{id}</code></span></td>\
         <td><code>{image}</code></td><td class=\"{state_class}\">{status}</td>\
         <td>{usage}</td><td><code>{ports}</code></td>\
         <td><div class=\"container-actions\">{log_button}{buttons}{remove}</div></td></tr>",
        id = esc(&container.id),
        image = esc(&container.image),
        status = esc(&container.status),
        ports = esc(&container.ports),
    )
}

/// The page when the daemon could not answer.
pub fn docker_failed(page: &Page<'_>, message: &str) -> String {
    let body = format!(
        r#"<h2>Container</h2>
<div class="alert"><p>Der Daemon konnte die Container nicht lesen: {message}</p></div>
<p><a class="plain" href="/docker">Erneut versuchen</a> ·
 <a class="plain" href="/">Zum Dashboard</a></p>
"#,
        message = esc(message),
    );

    shell(page, &body)
}

/// The DNS traffic light of one site.
///
/// One card per domain: the light with a word beside it (colour alone is not a
/// signal), the records it was built from, and the notes that explain a yellow
/// one. `report` is `None` while nothing was asked or the daemon refused the
/// request — then `error` says why.
pub fn site_domain_check(
    page: &Page<'_>,
    site: &Site,
    report: Option<&DomainCheckReport>,
    error: Option<&str>,
) -> String {
    let slug = esc(&site.slug);
    let alert = match error {
        Some(message) => format!("<div class=\"alert\"><p>{}</p></div>", esc(message)),
        None => String::new(),
    };

    let body = if site.domains.is_empty() {
        "<p class=\"muted\">Diese Site hat keine Domain — es gibt keinen Namen, dessen \
         DNS-Einträge sich prüfen ließen. Domains werden beim Bearbeiten der Site gesetzt.</p>"
            .to_string()
    } else {
        match report {
            None => "<p class=\"muted\">Keine Antwort vom Daemon.</p>".to_string(),
            Some(report) => {
                let unavailable = if report.available {
                    String::new()
                } else {
                    format!(
                        "<div class=\"alert\"><p>{}</p></div>",
                        esc(report
                            .note
                            .as_deref()
                            .unwrap_or("Es konnte nichts geprüft werden."))
                    )
                };
                let cards: String = report
                    .domains
                    .iter()
                    .map(|domain| domain_card(domain, &report.caa_identity))
                    .collect();
                format!("{unavailable}{cards}")
            }
        }
    };

    let body = format!(
        r#"<h2>Domain-Prüfung</h2>
<p class="muted">Was die DNS-Einträge von <strong>{name}</strong> sagen, bevor nginx oder
eine Zertifikatsbestellung sich darauf verlässt.</p>
<p class="row-actions"><a class="plain" href="/sites/{slug}/check">Neu prüfen</a>
· <a class="plain" href="/sites/{slug}/certificate">Zertifikat</a>
· <a class="plain" href="/sites/{slug}">Site bearbeiten</a></p>
{alert}
{body}
<p class="hint">Die Prüfung fragt den Resolver dieses Hosts: <code>A</code>, <code>AAAA</code>,
<code>CAA</code> und <code>MX</code>, höchstens vier Abfragen je Domain. <strong>Grün</strong>
heißt: die Domain löst auf und kein CAA-Record verbietet die Ausstellung. <strong>Gelb</strong>
heißt: etwas ließ sich nicht fragen — das ist kein Fehler der Domain. <strong>Rot</strong> heißt:
eine Bestellung würde scheitern. Dieselbe Prüfung läuft im Daemon vor jeder Bestellung und vor
jeder automatischen Erneuerung; ein rotes Ergebnis verhindert sie. Ein Adressvergleich ist nur
ein Hinweis: hinter NAT oder einem CDN zeigt eine Domain planmäßig auf andere Adressen.</p>"#,
        name = esc(&site.name),
        slug = slug,
        alert = alert,
        body = body,
    );

    shell(page, &body)
}

/// `a, b` — or an em dash when the list is empty.
fn list_or_dash(values: &[String]) -> String {
    if values.is_empty() {
        return "<span class=\"hint\">—</span>".to_string();
    }
    values
        .iter()
        .map(|value| esc(value))
        .collect::<Vec<_>>()
        .join("<br>")
}

/// One domain card: light, records, notes.
fn domain_card(domain: &panel_ipc::DomainStatusReport, caa_identity: &str) -> String {
    let tone = match domain.light.as_str() {
        "ok" => "tone-ok",
        "warn" => "tone-warn",
        _ => "tone-bad",
    };
    let word = match domain.light.as_str() {
        "ok" => "grün",
        "warn" => "gelb",
        _ => "rot",
    };

    let reason = match &domain.reason {
        Some(reason) => format!("<p class=\"tone-bad\">{}</p>", esc(reason)),
        None => String::new(),
    };

    let caa = if domain.caa.is_empty() {
        format!(
            "<span class=\"hint\">keine CAA-Records — jede CA darf ausstellen \
             (geprüft: <code>{}</code>)</span>",
            esc(caa_identity)
        )
    } else {
        let lines: String = domain
            .caa
            .iter()
            .map(|record| format!("<code>{}</code><br>", esc(record)))
            .collect();
        match &domain.caa_zone {
            Some(zone) => format!(
                "{lines}<span class=\"hint\">aus der Zone <code>{}</code> · geprüft für \
                 <code>{}</code></span>",
                esc(zone),
                esc(caa_identity)
            ),
            None => lines,
        }
    };

    let notes = if domain.notes.is_empty() {
        String::new()
    } else {
        let items: String = domain
            .notes
            .iter()
            .map(|note| format!("<li>{}</li>", esc(note)))
            .collect();
        format!("<ul class=\"notes\">{items}</ul>")
    };

    format!(
        r#"<section class="card">
<h3 style="font-size:1rem"><span class="dot {tone}"></span>{domain} — {word}</h3>
{reason}
<table>
<tbody>
<tr><th>A</th><td>{a}</td></tr>
<tr><th>AAAA</th><td>{aaaa}</td></tr>
<tr><th>CAA</th><td>{caa}</td></tr>
<tr><th>MX</th><td>{mx}</td></tr>
</tbody>
</table>
{notes}
</section>"#,
        tone = tone,
        domain = esc(&domain.domain),
        word = word,
        reason = reason,
        a = list_or_dash(&domain.a),
        aaaa = list_or_dash(&domain.aaaa),
        caa = caa,
        mx = list_or_dash(&domain.mx),
        notes = notes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use panel_ipc::{
        CronJobStateReport, DockerImageReport, DockerNetworkReport, DockerTemplateReport,
        DockerVolumeReport, PathCheck, SiteUptime, SystemCronJobReport, TemplateSource, UnitHealth,
    };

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

    fn assert_brand_links(html: &str) {
        let links = html
            .split_once(r#"<div class="brand-links">"#)
            .unwrap()
            .1
            .split_once("</div>")
            .unwrap()
            .0;
        assert_eq!(links.matches("<a ").count(), 4);
        for (name, url, label) in [
            (
                "kofi",
                "https://ko-fi.com/kodimanhimself",
                "Auf Ko-fi unterstützen",
            ),
            ("webseite", "https://website.kodiman.uk/", "Webseite"),
            ("telegram", "https://t.me/Kodiman", "Telegram"),
            (
                "handbuch",
                "https://github.com/Kodiman1402/kodimans-panel/tree/main/docs/handbuch",
                "Handbuch",
            ),
        ] {
            let start = format!(
                r#"<a class="brand-{name}" href="{url}" target="_blank" rel="noopener noreferrer">"#
            );
            let (_, rest) = links.split_once(&start).unwrap();
            let (button, _) = rest.split_once("</a>").unwrap();
            assert!(button.contains(r#"<svg aria-hidden="true""#));
            assert!(button.ends_with(&format!("</svg>{label}")));
        }
    }

    #[test]
    fn the_brand_shows_the_mascot_and_the_donation_link() {
        let html = dashboard(
            &report(vec!["demo"], vec![]),
            &page(),
            "127.0.0.1:8444",
            0,
            &DashboardExtra::default(),
        );

        // Name, then the picture, then the tip jar — the order in the sidebar.
        assert!(html.contains(
            r#"<img class="brand-logo" src="/brand/icon.png" alt="Kodiman, das Maskottchen des Panels""#
        ));
        assert_brand_links(&html);
        // The tab carries the same picture; the old letter box is gone.
        assert!(html.contains(r#"<link rel="icon" type="image/png" href="/brand/icon.png">"#));
        assert!(!html.contains(r#"class="logo""#));
    }

    /// The anonymous layout (login, setup, notices) uses the same header, so the
    /// picture must not depend on a session.
    #[test]
    fn the_anonymous_header_shows_the_mascot_too() {
        let page = Page {
            title: "Anmeldung",
            profile: "panel",
            user: None,
            role: None,
            csrf: None,
            nav: Nav::None,
        };
        let html = shell(&page, "");

        assert!(html.contains(r#"src="/brand/icon.png""#));
        assert!(html.contains("Kodimans Server Panel<small>Profil panel</small>"));
        assert_brand_links(&html);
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
        assert!(html.contains(r#"<span class="user">admin</span>"#));
        assert!(html.contains(r#"<span class="role">Administrator</span>"#));
        assert!(html.contains("action=\"/logout\""));
        assert!(html.contains("value=\"csrf-token\""));
    }

    #[test]
    fn the_dashboard_links_the_upload_page_for_writers_only() {
        let html = dashboard(
            &report(vec!["demo"], Vec::new()),
            &page(),
            "127.0.0.1:8444",
            0,
            &DashboardExtra::default(),
        );
        assert!(html.contains("<h2>Dateien</h2>"), "{html}");
        assert!(html.contains("href=\"/files\">hochladen →</a>"), "{html}");

        // A viewer cannot open the page, so neither the card nor the menu entry
        // may promise it.
        let viewer = Page {
            user: Some("leser"),
            role: Some("viewer"),
            ..page()
        };
        let html = dashboard(
            &report(vec!["demo"], Vec::new()),
            &viewer,
            "127.0.0.1:8444",
            0,
            &DashboardExtra::default(),
        );
        assert!(
            !html.contains("href=\"/files\""),
            "the upload card must stay hidden: {html}"
        );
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
            vhost: Default::default(),
            routes: Vec::new(),
            project: None,
            quota_bytes: None,
            database_engine: "mariadb".into(),
        }
    }

    /// A second site so the table has a row the probe cache knows is down.
    fn tot_site() -> Site {
        Site {
            id: 2,
            slug: "tot".into(),
            name: "Tot".into(),
            domains: vec!["tot.example.com".into()],
            ..site()
        }
    }

    /// A site the cache has no entry for — freshly created, not yet probed.
    fn unbekannt_site() -> Site {
        Site {
            id: 3,
            slug: "neu".into(),
            name: "Neu".into(),
            domains: vec!["neu.example.com".into()],
            ..site()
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
            None,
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
        // The file browser is a page of the site, so the row links it as well.
        assert!(html.contains("href=\"/sites/demo/files\">Dateien"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn site_list_handles_an_empty_state_and_a_dead_daemon() {
        let empty = sites(&page(), &[], None, None, false, None);
        assert!(empty.contains("Noch keine Sites angelegt"));
        assert!(!empty.contains("/sites/demo/delete"));

        let unknown = sites(&page(), &[site()], None, None, false, None);
        assert!(unknown.contains("unbekannt"));
        // read-only accounts get neither edit nor delete links
        assert!(!unknown.contains("/sites/demo/delete"));
        assert!(!unknown.contains("href=\"/sites/demo\">Bearbeiten"));
        // The release can hold `.env` and keys, so the file browser stays hidden
        // for a viewer as well — no link that only leads to a 403.
        assert!(!unknown.contains("/sites/demo/files"));
    }

    #[test]
    fn site_list_shows_reachability_from_the_probe_cache() {
        let uptime = UptimeReport {
            checked_at: Some(1_767_000_000),
            sites: vec![
                SiteUptime {
                    slug: "demo".into(),
                    domain: "example.com".into(),
                    failures: 0,
                    last_ok: Some(1_766_999_940),
                    last_ms: Some(7),
                    checked_at: Some(1_767_000_000),
                },
                SiteUptime {
                    slug: "tot".into(),
                    domain: "tot.example.com".into(),
                    failures: 3,
                    last_ok: None,
                    last_ms: None,
                    checked_at: Some(1_767_000_000),
                },
            ],
            units: Vec::new(),
            interval_secs: 60,
        };

        let html = sites(
            &page(),
            &[site(), tot_site(), unbekannt_site()],
            Some(&["demo".to_string()]),
            Some(&uptime),
            true,
            None,
        );
        assert!(html.contains("<th>Erreichbarkeit</th>"));
        // The dot carries the colour, the word the meaning.
        assert!(html.contains(
            "<td class=\"ok\"><span class=\"dot\"></span>erreichbar <span class=\"muted\">7 ms</span></td>"
        ));
        assert!(
            html.contains("<td class=\"warn\"><span class=\"dot\"></span>nicht erreichbar</td>")
        );
        // A site the cache does not know stays neutral instead of guessing.
        assert!(html.contains("<td class=\"muted\">—</td>"));
    }

    #[test]
    fn monitoring_reachability_names_sites_units_and_the_unknown_state() {
        let uptime = UptimeReport {
            checked_at: Some(1_767_000_000),
            sites: vec![
                SiteUptime {
                    slug: "demo".into(),
                    domain: "example.com".into(),
                    failures: 0,
                    last_ok: Some(1_766_999_940),
                    last_ms: Some(23),
                    checked_at: Some(1_767_000_000),
                },
                SiteUptime {
                    slug: "ohne-vhost".into(),
                    domain: String::new(),
                    failures: 0,
                    last_ok: None,
                    last_ms: None,
                    checked_at: None,
                },
            ],
            units: vec![
                UnitHealth {
                    unit: "nginx.service".into(),
                    description: "A high performance web server".into(),
                    failed: false,
                    critical: true,
                },
                UnitHealth {
                    unit: "docker.service".into(),
                    description: "Docker <b>".into(),
                    failed: true,
                    critical: false,
                },
            ],
            interval_secs: 60,
        };

        let html = monitoring_reachability(Some(&uptime));
        assert!(html.contains("<h2>Erreichbarkeit</h2>"));
        assert!(html.contains("href=\"/sites/demo/stats\">example.com</a>"));
        assert!(html.contains("<td class=\"ok\">erreichbar</td>"));
        assert!(html.contains("23 ms"));
        assert!(html.contains("<code>ohne-vhost</code>"));
        assert!(html.contains("<td class=\"muted\">noch nicht geprüft</td>"));
        // Only the failed unit is listed, and its description is escaped.
        assert!(html.contains("<code>docker.service</code>"));
        assert!(html.contains("Docker &lt;b&gt;"));
        assert!(!html.contains("<code>nginx.service</code>"));

        // Without the cache the card explains itself instead of showing zeros.
        let unknown = monitoring_reachability(None);
        assert!(unknown.contains("konnte den Prüfstatus nicht liefern"));
        assert!(!unknown.contains("<table>"));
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

    /// The change list names the engine, so a switch is visible as what it is.
    #[test]
    fn the_change_list_names_the_database_engine() {
        let before = site();
        let mut after = site();
        after.database_engine = "postgres".into();

        let changes = site_changes(&before, &after);
        assert!(
            changes.contains(&"Datenbank-Engine: MariaDB → PostgreSQL".to_string()),
            "{changes:?}"
        );
        assert!(site_changes(&after, &before)
            .contains(&"Datenbank-Engine: PostgreSQL → MariaDB".to_string()));
        assert!(site_changes(&before, &before).is_empty());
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
            database_engine: "mariadb".into(),
            php: "8.3".into(),
            websocket: true,
            assets_cache: false,
            max_body_mb: String::new(),
            timeout_secs: String::new(),
            bandwidth_kbps: "512".into(),
            quota_gib: "20".into(),
            redirect_to: String::new(),
            redirect_permanent: true,
            hotlink: false,
            rate_rps: String::new(),
            rate_burst: String::new(),
            rate_conns: String::new(),
            proxy_routes: String::new(),
            protection_methods: true,
            protection_paths: false,
            protection_scanners: false,
            csp_enabled: true,
            csp_sources: "https://cdn.example.com".into(),
            csp_inline_scripts: false,
            csp_inline_styles: true,
            csp_data_images: false,
            csp_allow_frames: false,
        };

        let html = site_form(&page(), "tok", None, &draft, Some("Upstream fehlt"), None);
        assert!(html.contains("value=\"&lt;b&gt;Shop&lt;/b&gt;\""));
        assert!(html.contains("<option value=\"reverse_proxy\" selected>"));
        assert!(html.contains("<option value=\"spa\" selected>"));
        assert!(html.contains("<option value=\"self_signed\" selected>"));
        assert!(html.contains("<option value=\"8.3\" selected>PHP 8.3</option>"));
        assert!(html.contains("Upstream fehlt"));
        // The ticked protection switch survives a failed POST.
        assert!(
            html.contains("name=\"protection_methods\" value=\"on\" checked"),
            "{html}"
        );
        assert!(
            !html.contains("name=\"protection_scanners\" value=\"on\" checked"),
            "{html}"
        );
        // The CSP block keeps its switch, its origin list and its sub-switch
        // across a failed POST.
        assert!(
            html.contains("name=\"csp_enabled\" value=\"on\" checked"),
            "{html}"
        );
        assert!(
            html.contains("name=\"csp_sources\" value=\"https://cdn.example.com\""),
            "{html}"
        );
        assert!(
            html.contains("name=\"csp_inline_styles\" value=\"on\" checked"),
            "{html}"
        );
        assert!(
            !html.contains("name=\"csp_data_images\" value=\"on\" checked"),
            "{html}"
        );
        // A bandwidth limit typed before the failed POST survives, with the
        // bounds the number field offers.
        assert!(
            html.contains("name=\"bandwidth_kbps\" value=\"512\""),
            "{html}"
        );
        assert!(html.contains("min=\"1\""), "{html}");
        assert!(html.contains("max=\"1000000\""), "{html}");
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
                    r#"<a class="active" aria-current="page" href="{href}">"#
                )),
                "{label} is not marked current: {bar}"
            );
            // The icon precedes the label, so the label is checked separately —
            // together with "exactly one active" that still pins entry and page.
            assert!(
                bar.contains(&format!("<span>{label}</span></a>")),
                "{label} lost its label: {bar}"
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
            mail_via: Some("/usr/bin/msmtp -a kodimans".into()),
            webhook: Some("https://hooks.example.com/…".into()),
            telegram: Some("bot123456:… chat -100".into()),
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
            mail_via: None,
            webhook: None,
            telegram: None,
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
    fn the_edit_form_links_the_file_browser() {
        // The tools row under the form is the only navigation a site has; it
        // has to carry the file browser, or the page is URL-only.
        let html = site_form(
            &page(),
            "tok",
            Some("demo"),
            &SiteDraft::default(),
            None,
            None,
        );
        assert!(
            html.contains("href=\"/sites/demo/files\">Dateien"),
            "{html}"
        );

        // A site that does not exist yet has no release and no tool pages. The
        // sidebar entry for `/files` stays: it is the panel's own page, not a
        // link into this site — so the anchor text, not the URL, is checked.
        let html = site_form(&page(), "tok", None, &SiteDraft::default(), None, None);
        assert!(!html.contains(">Dateien</a>"), "{html}");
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

    // -----------------------------------------------------------------------
    // File browser, PHP pool and directory protection
    // -----------------------------------------------------------------------

    fn listing(path: &str, entries: Vec<FileEntryReport>, missing: bool) -> FileListingReport {
        FileListingReport {
            slug: "demo".into(),
            path: path.into(),
            absolute: format!("/tmp/rp/www/demo/current/{path}"),
            entries,
            truncated: false,
            missing,
        }
    }

    fn entry(name: &str, kind: &str, target: Option<&str>) -> FileEntryReport {
        FileEntryReport {
            name: name.into(),
            kind: kind.into(),
            size: 2048,
            modified: Some(1_795_971_130),
            target: target.map(str::to_string),
        }
    }

    #[test]
    fn the_file_browser_writes_the_parent_link_from_the_path() {
        let html = site_files(
            &page(),
            &static_site(),
            &listing("assets/img", vec![entry("logo.png", "file", None)], false),
            None,
        );

        // The way up points at the parent, not at the same directory again.
        assert!(
            html.contains("href=\"/sites/demo/files?path=assets\""),
            "{html}"
        );
        // Every file gets a preview and a download, both carrying the path.
        assert!(
            html.contains("/files/preview?path=assets%2Fimg%2Flogo.png"),
            "{html}"
        );
        assert!(
            html.contains("/files/download?path=assets%2Fimg%2Flogo.png"),
            "{html}"
        );
        assert!(
            html.contains(
                "Verzeichnis auf dem Server: <code>/tmp/rp/www/demo/current/assets/img</code>"
            ),
            "{html}"
        );
    }

    #[test]
    fn the_file_browser_without_a_release_says_so() {
        let html = site_files(
            &page(),
            &static_site(),
            &listing("", Vec::new(), true),
            None,
        );
        assert!(html.contains("noch kein aktives Release"), "{html}");
        // Nothing above the root, so no up-link.
        assert!(!html.contains("Übergeordnetes Verzeichnis"), "{html}");
    }

    #[test]
    fn a_symlink_is_shown_but_not_linked() {
        let html = site_files(
            &page(),
            &static_site(),
            &listing("", vec![entry("conf", "link", Some("/etc/nginx"))], false),
            None,
        );
        assert!(html.contains("→ <code>/etc/nginx</code>"), "{html}");
        // No preview and no download link: following it would leave the jail.
        assert!(!html.contains("/files/preview"), "{html}");
        assert!(!html.contains("/files/download"), "{html}");
    }

    #[test]
    fn the_file_browser_offers_writing_forms_with_the_csrf_token() {
        let html = site_files(
            &page(),
            &static_site(),
            &listing("assets", vec![entry("app.css", "file", None)], false),
            None,
        );

        assert!(html.contains("action=\"/sites/demo/files/new\""), "{html}");
        assert!(html.contains("name=\"kind\" value=\"dir\""), "{html}");
        assert!(
            html.contains("action=\"/sites/demo/files/rename\""),
            "{html}"
        );
        assert!(
            html.contains("action=\"/sites/demo/files/delete\""),
            "{html}"
        );
        // Every form carries the token, or the write would be refused.
        assert!(
            html.contains("name=\"csrf\" value=\"csrf-token\""),
            "{html}"
        );
        // The "new" form knows which directory is shown.
        assert!(html.contains("name=\"path\" value=\"assets\""), "{html}");
    }

    #[test]
    fn the_rename_field_starts_with_the_escaped_name() {
        let html = site_files(
            &page(),
            &static_site(),
            &listing("", vec![entry("a\"b.txt", "file", None)], false),
            None,
        );
        assert!(html.contains("value=\"a&quot;b.txt\""), "{html}");
        assert!(!html.contains("value=\"a\"b.txt\""), "{html}");
    }

    #[test]
    fn the_upload_form_takes_several_files() {
        let html = site_files(
            &page(),
            &static_site(),
            &listing("assets", Vec::new(), false),
            None,
        );

        // `multiple` is what makes the browser send more than one `file` field.
        assert!(
            html.contains("<input type=\"file\" name=\"file\" multiple"),
            "{html}"
        );
        // The form says the same numbers the route enforces.
        assert!(html.contains("Bis zu 20 Dateien"), "{html}");
        assert!(
            html.contains(&format!(
                "je Datei höchstens {} MiB",
                panel_system::files::MAX_UPLOAD_BYTES / (1024 * 1024)
            )),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "zusammen höchstens {} MiB",
                MAX_UPLOAD_BODY_BYTES / (1024 * 1024)
            )),
            "{html}"
        );
    }

    #[test]
    fn the_upload_flash_names_the_number_of_files() {
        let flash = Flash {
            ok: true,
            text: "3 Dateien hochgeladen.",
        };
        let html = site_files(
            &page(),
            &static_site(),
            &listing("assets", Vec::new(), false),
            Some(&flash),
        );
        assert!(html.contains("<div class=\"flash ok\">"), "{html}");
        assert!(html.contains("3 Dateien hochgeladen."), "{html}");

        // Without a flash the page carries no empty box.
        let plain = site_files(
            &page(),
            &static_site(),
            &listing("assets", Vec::new(), false),
            None,
        );
        assert!(!plain.contains("class=\"flash"), "{plain}");
    }

    #[test]
    fn the_trash_page_lists_paths_days_and_a_restore_button() {
        let report = FileTrashReport {
            slug: "demo".into(),
            keep_days: 14,
            entries: vec![
                panel_ipc::FileTrashEntryReport {
                    id: "2026-12-06/1796500000".into(),
                    day: "2026-12-06".into(),
                    path: "alt/index.html".into(),
                    kind: "file".into(),
                    size: 2048,
                },
                panel_ipc::FileTrashEntryReport {
                    id: "2026-12-05/1796400000".into(),
                    day: "2026-12-05".into(),
                    path: "leer <b>".into(),
                    kind: "dir".into(),
                    size: 0,
                },
            ],
        };
        let html = site_files_trash(&page(), &site(), &report, None);
        assert!(html.contains("alt/index.html"), "{html}");
        assert!(html.contains("2026-12-06"), "{html}");
        assert!(html.contains("14 Tage"), "{html}");
        assert!(html.contains("/sites/demo/files/trash/restore"), "{html}");
        assert!(html.contains("value=\"2026-12-06/1796500000\""), "{html}");
        // A name from the filesystem is escaped, never markup.
        assert!(html.contains("leer &lt;b&gt;"), "{html}");
        assert!(html.contains("Verzeichnis"), "{html}");

        let empty = FileTrashReport {
            slug: "demo".into(),
            keep_days: 14,
            entries: Vec::new(),
        };
        let html = site_files_trash(&page(), &site(), &empty, None);
        assert!(html.contains("Der Papierkorb ist leer."), "{html}");
    }

    #[test]
    fn the_upload_page_asks_for_a_site_and_then_offers_the_picker() {
        // Step one: no site chosen, so there is nothing to post to yet.
        let start = upload_page(&page(), &[site(), tot_site()], None, None);
        assert!(
            start.contains("<form class=\"inline\" method=\"get\" action=\"/files\">"),
            "{start}"
        );
        assert!(
            start.contains("<option value=\"demo\">Demo (demo)</option>"),
            "{start}"
        );
        assert!(start.contains("<option value=\"tot\">"), "{start}");
        assert!(!start.contains("name=\"file\""), "{start}");

        // Step two: the same page with a chosen site carries the form.
        let chooser = upload_page(&page(), &[site(), tot_site()], Some(&site()), None);
        assert!(
            chooser.contains("<option value=\"demo\" selected>"),
            "{chooser}"
        );
        assert!(
            chooser.contains("action=\"/sites/demo/files/upload\""),
            "{chooser}"
        );
        assert!(
            chooser.contains("enctype=\"multipart/form-data\""),
            "{chooser}"
        );
        assert!(
            chooser.contains("<input type=\"file\" name=\"file\" multiple"),
            "{chooser}"
        );
        assert!(
            chooser.contains("name=\"csrf\" value=\"csrf-token\""),
            "{chooser}"
        );
        // The numbers are the ones the route and the daemon enforce.
        assert!(chooser.contains("Bis zu 20 Dateien"), "{chooser}");
        assert!(
            chooser.contains(&format!(
                "zusammen höchstens {} MiB",
                MAX_UPLOAD_BODY_BYTES / (1024 * 1024)
            )),
            "{chooser}"
        );
        // And it names where the result shows up.
        assert!(chooser.contains("href=\"/sites/demo/files\""), "{chooser}");
    }

    #[test]
    fn the_upload_page_explains_an_empty_and_a_stale_selection() {
        let empty = upload_page(&page(), &[], None, None);
        assert!(empty.contains("Es gibt noch keine Site"), "{empty}");
        assert!(empty.contains("href=\"/sites/new\""), "{empty}");
        // Without a site there must be no form that could post nowhere.
        assert!(!empty.contains("multipart/form-data"), "{empty}");

        // A stale bookmark is a sentence, not a 404 page, and it is escaped.
        let stale = upload_page(&page(), &[site()], None, Some("<b>weg</b>"));
        assert!(stale.contains("class=\"alert\""), "{stale}");
        assert!(stale.contains("&lt;b&gt;weg&lt;/b&gt;"), "{stale}");
        assert!(!stale.contains("<b>weg</b>"), "{stale}");
    }

    #[test]
    fn the_menu_links_the_upload_page_for_writers_only() {
        let admin = page().nav();
        assert!(
            admin.contains("href=\"/files\"><svg") && admin.contains("<span>Dateien</span>"),
            "{admin}"
        );

        // A viewer cannot open the page (it writes), so the entry stays hidden.
        let viewer = Page {
            user: Some("leser"),
            role: Some("viewer"),
            nav: Nav::Files,
            ..page()
        };
        assert!(
            !viewer.nav().contains("href=\"/files\""),
            "{}",
            viewer.nav()
        );
    }

    fn preview_of(
        path: &str,
        text: Option<&str>,
        data: Option<&str>,
        truncated: bool,
    ) -> FilePreviewReport {
        FilePreviewReport {
            slug: "demo".into(),
            path: path.into(),
            absolute: "/tmp/rp/www/demo/current".into(),
            size: 20,
            text: text.map(str::to_string),
            data: data.map(str::to_string),
            truncated,
        }
    }

    #[test]
    fn a_complete_text_file_gets_an_escaped_editor() {
        let html = site_file_preview(
            &page(),
            &static_site(),
            &preview_of("index.html", Some("<h1>hi</h1>"), None, false),
        );

        assert!(html.contains("action=\"/sites/demo/files/save\""), "{html}");
        assert!(html.contains("<textarea name=\"text\""), "{html}");
        // The content is text, not markup: the textarea shows the source.
        assert!(html.contains("&lt;h1&gt;hi&lt;/h1&gt;"), "{html}");
        assert!(!html.contains("<h1>hi</h1>"), "{html}");
    }

    #[test]
    fn a_binary_or_truncated_file_offers_no_editor() {
        let binary = site_file_preview(
            &page(),
            &static_site(),
            &preview_of("logo.png", None, Some("AAEC"), false),
        );
        assert!(!binary.contains("/files/save"), "{binary}");
        assert!(
            binary.contains("lässt sich hier nicht bearbeiten"),
            "{binary}"
        );

        // A truncated preview would save only the beginning and drop the rest.
        let cut = site_file_preview(
            &page(),
            &static_site(),
            &preview_of("big.log", Some("anfang"), None, true),
        );
        assert!(!cut.contains("/files/save"), "{cut}");
    }

    #[test]
    fn the_protection_page_keeps_the_last_user() {
        let mut report = ProtectReport {
            slug: "demo".into(),
            enabled: true,
            realm: "Intern".into(),
            users: vec!["anna".into()],
            reloaded: true,
        };
        let html = site_protect(&page(), &static_site(), &report, true, None, None);
        assert!(html.contains("letzter Benutzer"), "{html}");
        assert!(!html.contains("/protect/remove"), "{html}");

        // Two users: both can be removed.
        report.users.push("bert".into());
        let html = site_protect(&page(), &static_site(), &report, true, None, None);
        assert!(!html.contains("letzter Benutzer"), "{html}");
        assert_eq!(
            html.matches("/sites/demo/protect/remove").count(),
            2,
            "{html}"
        );
    }

    #[test]
    fn a_viewer_gets_no_forms_for_protection_or_php() {
        let report = ProtectReport {
            slug: "demo".into(),
            enabled: false,
            realm: "Intern".into(),
            users: vec!["anna".into(), "bert".into()],
            reloaded: false,
        };
        let html = site_protect(&page(), &static_site(), &report, false, None, None);
        assert!(!html.contains("/protect/enable"), "{html}");
        assert!(!html.contains("/protect/user"), "{html}");
        assert!(!html.contains("/protect/disable"), "{html}");
        assert!(html.contains("nur Admin und Operator"), "{html}");
        // Users stay visible, without the remove control.
        assert!(html.contains("<code>anna</code>"), "{html}");
    }

    #[test]
    fn the_php_page_shows_the_bounds_and_the_draft() {
        let report = PhpReport {
            slug: "demo".into(),
            version: Some("8.3".into()),
            pool: Some("/tmp/rp/php/8.3/fpm/pool.d/demo.conf".into()),
            settings: PhpSettingsReport::default(),
            active: true,
            reloaded: false,
        };
        let mut draft = PhpDraft::new(&report.settings);
        draft.memory_mb = "4".into();

        let html = site_php(&page(), &static_site(), &report, &draft, true, None, None);
        assert!(html.contains("value=\"4\""), "{html}");
        assert!(
            html.contains(&format!("min=\"{}\"", PhpBounds::MEMORY_MIN)),
            "{html}"
        );
        assert!(html.contains("name=\"version\" value=\"8.3\""), "{html}");
        // The generated isolation is named, not offered as a field.
        assert!(html.contains("disable_functions"), "{html}");
        assert!(!html.contains("name=\"open_basedir\""), "{html}");
    }

    #[test]
    fn the_php_page_without_php_points_at_the_edit_form() {
        let report = PhpReport {
            slug: "demo".into(),
            version: None,
            pool: None,
            settings: PhpSettingsReport::default(),
            active: false,
            reloaded: false,
        };
        let html = site_php(
            &page(),
            &static_site(),
            &report,
            &PhpDraft::new(&report.settings),
            true,
            None,
            None,
        );
        assert!(html.contains("kein PHP aktiv"), "{html}");
    }

    fn jail(name: &str, on: bool, ips: &[&str]) -> JailStatusReport {
        JailStatusReport {
            name: name.to_string(),
            on,
            configured: true,
            currently_failed: 0,
            total_failed: 4,
            currently_banned: ips.len() as u64,
            total_banned: 3,
            banned_ips: ips.iter().map(|ip| ip.to_string()).collect(),
            banned_truncated: false,
            note: None,
        }
    }

    #[test]
    fn the_fail2ban_card_shows_counters_and_the_switch() {
        let html = fail2ban(
            &page(),
            true,
            &JailReport {
                available: true,
                note: None,
                jails: vec![jail("sshd", true, &["203.0.113.7"])],
            },
            None,
            None,
        );

        assert!(html.contains("<code>sshd</code>"), "{html}");
        assert!(html.contains("aktiv"), "{html}");
        assert!(html.contains("Fehlversuche: 0 aktuell, 4 gesamt"), "{html}");
        assert!(html.contains("<code>203.0.113.7</code>"), "{html}");
        assert!(html.contains("Jail ausschalten"), "{html}");
        assert!(html.contains("Sperre aufheben"), "{html}");
        assert!(html.contains("action=\"/fail2ban/ban\""), "{html}");
        assert!(
            html.contains("name=\"csrf\" value=\"csrf-token\""),
            "{html}"
        );
    }

    #[test]
    fn a_stopped_jail_offers_the_switch_on() {
        let html = fail2ban(
            &page(),
            true,
            &JailReport {
                available: true,
                note: None,
                jails: vec![jail("recidive", false, &[])],
            },
            None,
            None,
        );

        assert!(html.contains("Jail einschalten"), "{html}");
        assert!(html.contains("Keine Adresse gesperrt."), "{html}");
        assert!(!html.contains("Sperre aufheben"), "{html}");
    }

    #[test]
    fn a_viewer_gets_no_forms_at_all() {
        let html = fail2ban(
            &page(),
            false,
            &JailReport {
                available: true,
                note: None,
                jails: vec![jail("sshd", true, &["203.0.113.7"])],
            },
            None,
            None,
        );

        assert!(html.contains("<code>203.0.113.7</code>"), "{html}");
        assert!(!html.contains("action=\"/fail2ban/ban\""), "{html}");
        assert!(!html.contains("action=\"/fail2ban/unban\""), "{html}");
        assert!(!html.contains("action=\"/fail2ban/toggle\""), "{html}");
        assert!(html.contains("nur Admins"), "{html}");
    }

    #[test]
    fn a_hostile_jail_name_is_escaped() {
        let mut hostile = jail("<script>alert(1)</script>", true, &["203.0.113.7"]);
        hostile.banned_truncated = true;
        let html = fail2ban(
            &page(),
            true,
            &JailReport {
                available: true,
                note: None,
                jails: vec![hostile],
            },
            None,
            Some("<b>kaputt</b>"),
        );

        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<b>kaputt</b>"), "{html}");
        assert!(html.contains("oben ist vollständig"), "{html}");
    }

    #[test]
    fn a_host_without_fail2ban_has_no_cards() {
        let html = fail2ban(
            &page(),
            true,
            &JailReport {
                available: false,
                note: Some("`fail2ban-client` ist nicht installiert.".to_string()),
                jails: Vec::new(),
            },
            None,
            None,
        );

        assert!(html.contains("nicht installiert"), "{html}");
        assert!(!html.contains("<section class=\"card\""), "{html}");
        assert!(!html.contains("Aktive Jails"), "{html}");
    }

    fn system_report(jobs: Vec<SystemCronJobReport>, runs: Vec<CronRunReport>) -> SystemCronReport {
        SystemCronReport {
            path: "/etc/cron.d/kodimans-system".into(),
            log: "/var/log/kodimans/system.log".into(),
            jobs,
            runs,
        }
    }

    fn system_job() -> SystemCronJobReport {
        SystemCronJobReport {
            name: "db-nightly".into(),
            schedule: "0 3 * * *".into(),
            kind: "dump".into(),
            target: "demo".into(),
            command: "mysqldump site_demo > /var/lib/paneld/dumps/site_demo-$(date +\\%F).sql"
                .into(),
        }
    }

    #[test]
    fn a_cron_job_speaks_in_words_next_to_the_colour() {
        let base = CronJobStateReport {
            name: "nightly".into(),
            last: Some(CronRunReport {
                name: "nightly".into(),
                code: 0,
                at: "2026-12-01T03:00:00Z".into(),
                started: Some("2026-12-01T02:59:48Z".into()),
                duration_secs: Some(12),
            }),
            failures: 0,
            running_for_secs: None,
            last_age_secs: Some(14_400),
            aborted: false,
        };

        let ok = cron_verdict(Some(&base));
        assert!(ok.contains("tone-ok"), "{ok}");
        assert!(ok.contains("ok"), "{ok}");
        assert!(ok.contains("vor 4 Stunden"), "{ok}");

        let running = CronJobStateReport {
            running_for_secs: Some(240),
            last_age_secs: None,
            ..base.clone()
        };
        let running = cron_verdict(Some(&running));
        assert!(running.contains("tone-warn"), "{running}");
        assert!(running.contains("läuft"), "{running}");
        assert!(running.contains("4 Minuten"), "{running}");

        let aborted = CronJobStateReport {
            last: None,
            aborted: true,
            last_age_secs: None,
            ..base.clone()
        };
        let aborted = cron_verdict(Some(&aborted));
        assert!(aborted.contains("tone-bad"), "{aborted}");
        assert!(aborted.contains("abgebrochen"), "{aborted}");

        let failed = CronJobStateReport {
            failures: 2,
            last: Some(CronRunReport {
                name: "nightly".into(),
                code: 2,
                at: "2026-12-01T03:00:00Z".into(),
                started: None,
                duration_secs: None,
            }),
            ..base.clone()
        };
        let failed = cron_verdict(Some(&failed));
        assert!(failed.contains("Exit 2"), "{failed}");

        let never = CronJobStateReport {
            last: None,
            last_age_secs: None,
            ..base.clone()
        };
        assert!(cron_verdict(Some(&never)).contains("noch kein Lauf"));
        // No state at all: silence, not a guess.
        assert!(cron_verdict(None).contains("—"));
    }

    #[test]
    fn the_system_cron_page_shows_the_resolved_command_and_the_form() {
        let report = system_report(
            vec![system_job()],
            vec![CronRunReport {
                name: "db-nightly".into(),
                code: 2,
                at: "2026-12-01T03:00:00Z".into(),
                started: None,
                duration_secs: None,
            }],
        );

        let html = system_cron(
            &page(),
            &report,
            true,
            &SystemCronDraft::default(),
            None,
            None,
        );

        assert!(html.contains("<code>db-nightly</code>"), "{html}");
        assert!(html.contains("mysqldump site_demo"), "{html}");
        assert!(html.contains("Dump"), "{html}");
        assert!(html.contains("action=\"/cron/save\""), "{html}");
        assert!(html.contains("action=\"/cron/remove\""), "{html}");
        assert!(html.contains("Exit 2"), "{html}");
        assert!(html.contains("2026-12-01T03:00:00Z"), "{html}");
        assert!(html.contains("panel-backup.service"), "{html}");
        assert!(
            html.contains("name=\"csrf\" value=\"csrf-token\""),
            "{html}"
        );
    }

    #[test]
    fn a_viewer_gets_no_system_cron_form() {
        let html = system_cron(
            &page(),
            &system_report(vec![system_job()], Vec::new()),
            false,
            &SystemCronDraft::default(),
            None,
            None,
        );

        assert!(html.contains("<code>db-nightly</code>"), "{html}");
        assert!(!html.contains("action=\"/cron/save\""), "{html}");
        assert!(!html.contains("action=\"/cron/remove\""), "{html}");
        assert!(html.contains("nur Admins"), "{html}");
    }

    #[test]
    fn an_empty_run_log_says_nothing_ran_yet() {
        let html = system_cron(
            &page(),
            &system_report(Vec::new(), Vec::new()),
            true,
            &SystemCronDraft::default(),
            None,
            None,
        );

        assert!(html.contains("Noch keine Läufe"), "{html}");
        assert!(html.contains("Keine System-Jobs"), "{html}");
    }

    #[test]
    fn a_hostile_system_job_is_escaped_and_the_draft_survives() {
        let mut job = system_job();
        job.name = "<script>alert(1)</script>".into();
        job.command = "echo </code><b>x</b>".into();
        let draft = SystemCronDraft {
            name: "kaputt".into(),
            schedule: "0 3 *".into(),
            kind: "shell".into(),
            target: "echo hi".into(),
        };

        let html = system_cron(
            &page(),
            &system_report(vec![job], Vec::new()),
            true,
            &draft,
            None,
            Some("<i>fünf Felder</i>"),
        );

        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<i>fünf Felder</i>"), "{html}");
        assert!(html.contains("fünf Felder"), "{html}");
        assert!(html.contains("value=\"kaputt\""), "{html}");
        assert!(html.contains("value=\"echo hi\""), "{html}");
        assert!(html.contains("<option value=\"shell\" selected>"), "{html}");
    }

    /// The container page lists containers, marks the allowlisted ones and
    /// hides the buttons from viewers.
    #[test]
    fn the_docker_page_shows_containers_and_log() {
        let report = DockerReport {
            available: true,
            note: Some("Docker-Daemon 27.3.1".into()),
            allowed_prefixes: vec!["shop-".into()],
            templates: vec![DockerTemplateReport {
                name: "nginx".into(),
                image: "nginx".into(),
                tag: Some("alpine".into()),
                ports: vec!["127.0.0.1:8080:80".into()],
                volumes: vec!["/usr/share/nginx/html".into()],
                env: vec!["TZ=Europe/Berlin".into()],
                ..DockerTemplateReport::default()
            }],
            containers: vec![
                DockerContainerReport {
                    id: "a1b2c3d4e5f6".into(),
                    name: "shop-web-1".into(),
                    image: "nginx:1.27".into(),
                    state: "running".into(),
                    status: "Up 3 hours".into(),
                    ports: "0.0.0.0:8080->80/tcp".into(),
                    actionable: true,
                    cpu: Some("0.15%".into()),
                    mem: Some("120.5MiB / 1.944GiB".into()),
                },
                DockerContainerReport {
                    id: "99aabbccddee".into(),
                    name: "fremd".into(),
                    image: "alpine:3".into(),
                    state: "exited".into(),
                    status: "Exited (0)".into(),
                    ports: String::new(),
                    actionable: false,
                    cpu: None,
                    mem: None,
                },
            ],
            images: Vec::new(),
            stacks: Vec::new(),
            compose_available: false,
            compose_note: None,
            pull: None,
            volumes: vec![DockerVolumeReport {
                name: "shop_html".into(),
                driver: "local".into(),
                mountpoint: "/var/lib/docker/volumes/shop_html/_data".into(),
            }],
            networks: vec![DockerNetworkReport {
                name: "<b>shop_default</b>".into(),
                driver: "bridge".into(),
                scope: "local".into(),
            }],
            // The disk card has to escape the kind and keep the share as a bar.
            disk: vec![DockerDiskReport {
                kind: "<b>Images</b>".into(),
                total: 5,
                active: 2,
                size: "1.2GB".into(),
                reclaimable: "800MB".into(),
                percent: Some(66),
            }],
            inventory_note: Some("`docker stats` schlug fehl: nicht unterstützt".into()),
            catalog: Vec::new(),
        };
        let lines = vec!["listening".to_string(), "<b>boese</b>".to_string()];

        let html = docker_page(
            &page(),
            &report,
            Some(DockerLog {
                id: "a1b2c3d4e5f6",
                lines: Some(lines),
            }),
            true,
            true,
            None,
            Some("<i>x</i>"),
            None,
        );
        assert!(html.contains("shop-web-1"), "{html}");
        assert!(html.contains("Erlaubte Präfixe"), "{html}");
        // Only the allowlisted container gets buttons (three verbs).
        assert_eq!(html.matches("action=\"/docker/action\"").count(), 3);
        assert!(html.contains("listening"), "{html}");
        assert!(!html.contains("<b>boese</b>"), "{html}");
        assert!(!html.contains("<i>x</i>"), "{html}");
        // The card offers the template, its fixed ports and the prefix, with
        // one button per template instead of a shared dropdown.
        assert!(html.contains("action=\"/docker/create\""), "{html}");
        assert!(
            html.contains("<input type=\"hidden\" name=\"template\" value=\"nginx\">"),
            "{html}"
        );
        assert!(html.contains("127.0.0.1:8080:80"), "{html}");
        assert!(html.contains("placeholder=\"shop-…-1\""), "{html}");
        assert!(html.contains(">Installieren</button>"), "{html}");
        assert!(!html.contains("name=\"image\""), "{html}");
        assert!(!html.contains("name=\"ports\""), "{html}");

        // The usage sample is shown for the running container; the inventory
        // card is escaped like everything else.
        assert!(html.contains("<code>0.15%</code>"), "{html}");
        assert!(html.contains("120.5MiB / 1.944GiB"), "{html}");
        assert!(html.contains("Volumes und Netzwerke"), "{html}");
        assert!(html.contains("shop_html"), "{html}");
        assert!(html.contains("docker volume prune"), "{html}");
        assert!(html.contains("nicht unterstützt"), "{html}");
        assert!(!html.contains("<b>shop_default</b>"), "{html}");

        // The disk card: escaped kind, the share as a CSS bar, and no prune
        // button — the command stays on the shell.
        assert!(html.contains("Speicherbelegung"), "{html}");
        assert!(!html.contains("<b>Images</b>"), "{html}");
        assert!(html.contains("&lt;b&gt;Images&lt;/b&gt;"), "{html}");
        assert!(html.contains("style=\"width:66%\""), "{html}");
        assert!(html.contains("docker image prune"), "{html}");
        assert!(!html.contains("action=\"/docker/prune\""), "{html}");

        // A viewer gets no buttons and no form at all.
        let html = docker_page(&page(), &report, None, false, false, None, None, None);
        assert!(!html.contains("action=\"/docker/action\""), "{html}");
        assert!(html.contains("nur Admin und Operator"), "{html}");
        assert!(!html.contains("action=\"/docker/create\""), "{html}");
        // …and no image buttons either.
        assert!(!html.contains("action=\"/docker/image/pull\""), "{html}");
        assert!(!html.contains("action=\"/docker/image/remove\""), "{html}");

        // A host without a daemon says so, without a table.
        let off = DockerReport {
            available: false,
            note: Some("daemon not running".into()),
            ..DockerReport::default()
        };
        let html = docker_page(&page(), &off, None, true, true, None, None, None);
        assert!(html.contains("nicht erreichbar"), "{html}");
        assert!(html.contains("daemon not running"), "{html}");
        assert!(!html.contains("<table>"), "{html}");
        assert!(!html.contains("action=\"/docker/create\""), "{html}");
        assert!(!html.contains("action=\"/docker/image/pull\""), "{html}");
    }

    /// The create form keeps a rejected draft and shows the template's fixed
    /// parts — a hostile value is escaped, not echoed as markup.
    #[test]
    fn the_create_form_keeps_a_draft_and_escapes_it() {
        let report = DockerReport {
            available: true,
            note: None,
            allowed_prefixes: vec!["shop-".into()],
            templates: vec![
                DockerTemplateReport {
                    name: "nginx".into(),
                    image: "nginx".into(),
                    tag: Some("alpine".into()),
                    ports: vec!["127.0.0.1:8080:80".into()],
                    volumes: Vec::new(),
                    env: Vec::new(),
                    ..DockerTemplateReport::default()
                },
                DockerTemplateReport {
                    name: "<b>boese</b>".into(),
                    image: "redis".into(),
                    tag: None,
                    ports: Vec::new(),
                    volumes: vec!["/data".into()],
                    env: Vec::new(),
                    ..DockerTemplateReport::default()
                },
            ],
            containers: Vec::new(),
            images: Vec::new(),
            stacks: Vec::new(),
            compose_available: false,
            compose_note: None,
            pull: None,
            ..DockerReport::default()
        };
        let draft = DockerDraft {
            template: "<b>boese</b>".into(),
            name: "fremd-\"><script>alert(1)</script>".into(),
            tag: "1.27".into(),
        };

        let html = docker_page(&page(), &report, None, true, true, None, None, Some(&draft));

        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        assert!(html.contains("&lt;script&gt;alert(1)"), "{html}");
        assert!(!html.contains("<b>boese</b>"), "{html}");
        assert!(html.contains("&lt;b&gt;boese&lt;/b&gt;"), "{html}");
        // The draft keeps the chosen template and the tag — on the card of
        // that template, and nowhere else.
        assert!(
            html.contains(
                "<input type=\"hidden\" name=\"template\" value=\"&lt;b&gt;boese&lt;/b&gt;\">"
            ),
            "{html}"
        );
        assert!(
            html.contains("value=\"fremd-&quot;&gt;&lt;script&gt;alert(1)"),
            "{html}"
        );
        assert!(html.contains("value=\"1.27\""), "{html}");
        // A template without its own tag promises `latest`.
        assert!(html.contains("redis:latest"), "{html}");
        // Nothing to create without a template: no form.
        let empty = DockerReport {
            available: true,
            allowed_prefixes: vec!["shop-".into()],
            ..DockerReport::default()
        };
        let html = docker_page(&page(), &empty, None, true, true, None, None, None);
        assert!(!html.contains("action=\"/docker/create\""), "{html}");
        // … and it names the reason instead of leaving the reader guessing.
        assert!(html.contains("docker_templates"), "{html}");
        assert!(html.contains("Kein Formular für diesen Host"), "{html}");
        assert!(html.contains("[[docker_templates]]"), "{html}");
        assert!(
            html.contains("panelctl docker create --template nginx"),
            "{html}"
        );

        // A host with templates but no allowlist still shows the cards — what
        // would be possible is the point — but offers no button, because the
        // daemon would refuse the container it just created.
        let no_prefix = DockerReport {
            available: true,
            templates: vec![DockerTemplateReport {
                name: "nginx".into(),
                image: "nginx".into(),
                tag: None,
                ports: Vec::new(),
                volumes: Vec::new(),
                env: Vec::new(),
                ..DockerTemplateReport::default()
            }],
            ..DockerReport::default()
        };
        let html = docker_page(&page(), &no_prefix, None, true, true, None, None, None);
        assert!(!html.contains("action=\"/docker/create\""), "{html}");
        assert!(html.contains("docker_allowed_prefixes"), "{html}");
        assert!(
            html.contains("legt das Panel keinen Container an"),
            "{html}"
        );
        assert!(html.contains("nginx:latest"), "{html}");

        // A viewer reads the plain hint, not the configuration lesson.
        let html = docker_page(&page(), &empty, None, false, false, None, None, None);
        assert!(!html.contains("Kein Formular für diesen Host"), "{html}");

        // Without a daemon the missing template is not the problem worth naming.
        let off = DockerReport {
            available: false,
            ..DockerReport::default()
        };
        let html = docker_page(&page(), &off, None, true, true, None, None, None);
        assert!(!html.contains("Kein Formular für diesen Host"), "{html}");
    }
    /// The catalog is what makes an install possible without touching
    /// `panel.toml`: its card carries the shipped title and summary, and its
    /// form is the one-click path — the name field may stay empty.
    #[test]
    fn the_catalog_cards_offer_one_click_installs() {
        let report = DockerReport {
            available: true,
            allowed_prefixes: vec!["shop-".into()],
            catalog: vec![DockerTemplateReport {
                name: "redis".into(),
                image: "redis".into(),
                tag: Some("alpine".into()),
                ports: vec!["127.0.0.1:6379:6379".into()],
                volumes: vec!["/data".into()],
                env: Vec::new(),
                source: TemplateSource::Catalog,
                title: "Redis".into(),
                summary: "Cache und Warteschlange.".into(),
            }],
            ..DockerReport::default()
        };

        let html = docker_page(&page(), &report, None, true, true, None, None, None);
        assert!(html.contains("Katalog des Panels"), "{html}");
        for reference in [
            "fnsys/dockhand:latest",
            "openclaw/openclaw:latest",
            "mwaeckerlin/hermes:gateway",
            "mwaeckerlin/hermes:dashboard",
            "mwaeckerlin/hermes:sandbox",
        ] {
            assert!(panel_system::docker::valid_reference(reference));
            assert!(html.contains(&format!(r#"name="reference" value="{reference}""#)));
        }
        assert!(html.contains("https://hub.docker.com/r/sbx/docker-agent"));
        assert!(html.contains("https://docs.docker.com/compose/"));
        assert!(!html.contains(r#"name="reference" value="sbx/"#));
        assert!(!html.contains("mwaeckerlin/hermes:latest"));
        let operator = docker_page(&page(), &report, None, true, false, None, None, None);
        assert!(operator.contains("fnsys/dockhand:latest"));
        assert!(!operator.contains(r#"action="/docker/image/pull""#));
        // The origin is visible: a shipped app is not a template the operator
        // wrote, and the card says which one it is.
        assert!(
            html.contains("<span class=\"badge\">Katalog</span>"),
            "{html}"
        );
        assert!(html.contains("Redis"), "{html}");
        assert!(html.contains("Cache und Warteschlange."), "{html}");
        assert!(html.contains("127.0.0.1:6379:6379"), "{html}");
        assert!(
            html.contains("<input type=\"hidden\" name=\"template\" value=\"redis\">"),
            "{html}"
        );
        // The one-click promise: an empty name is allowed and explained.
        assert!(html.contains("(leer = automatisch)"), "{html}");
        // Without a configured template the section still names the key, and
        // the catalog cards are there anyway.
        assert!(
            html.contains("Keine. <code>[[docker_templates]]</code>"),
            "{html}"
        );
        assert!(html.contains(">Installieren</button>"), "{html}");

        // A viewer sees neither card nor form: the catalog is not a way around
        // the write permission.
        let html = docker_page(&page(), &report, None, false, true, None, None, None);
        assert!(!html.contains("action=\"/docker/create\""), "{html}");
        assert!(!html.contains("Katalog des Panels"), "{html}");
    }

    /// The image table, the pull form and the stack cards: a dangling layer has
    /// no name, a running stack shows its journal, and a viewer gets no buttons.
    #[test]
    fn the_docker_page_shows_images_and_stacks() {
        let report = DockerReport {
            available: true,
            allowed_prefixes: vec!["shop-".into()],
            images: vec![
                DockerImageReport {
                    id: "aa11bb22cc33".into(),
                    repository: "nginx".into(),
                    tag: "alpine".into(),
                    size: "142MB".into(),
                    created: "2 weeks ago".into(),
                },
                DockerImageReport {
                    id: "cc33dd44ee55".into(),
                    repository: "<none>".into(),
                    tag: "<none>".into(),
                    size: "1.2GB".into(),
                    created: "1 month ago".into(),
                },
            ],
            stacks: vec![DockerStackReport {
                name: "shop".into(),
                services: 2,
                file: "/srv/panel/compose/shop/docker-compose.yml".into(),
                written: false,
                yaml: "services:\n  web:\n    image: \"nginx:alpine\"\n".into(),
                containers: 1,
                running: 1,
                job: Some(DockerJobReport {
                    unit: "kodimans-compose-shop".into(),
                    label: "shop".into(),
                    active_state: "active".into(),
                    log: vec!["Container shop-web-1  Started".into()],
                }),
            }],
            compose_available: true,
            compose_note: Some("Docker Compose 2.29.7".into()),
            pull: Some(DockerJobReport {
                unit: "kodimans-docker-pull-nginx-alpine".into(),
                label: "nginx:alpine".into(),
                active_state: "activating".into(),
                log: Vec::new(),
            }),
            ..DockerReport::default()
        };

        let html = docker_page(&page(), &report, None, true, true, None, None, None);
        assert!(html.contains(">Images<"), "{html}");
        assert!(html.contains("nginx:alpine"), "{html}");
        assert!(html.contains("ohne Namen (Zwischenschicht)"), "{html}");
        assert!(html.contains("action=\"/docker/image/pull\""), "{html}");
        assert!(html.contains("action=\"/docker/image/remove\""), "{html}");
        // A dangling layer is addressed by its id.
        assert!(
            html.contains("name=\"reference\" value=\"cc33dd44ee55\""),
            "{html}"
        );
        // The pull card names its unit and says to reload.
        assert!(html.contains("kodimans-docker-pull-nginx-alpine"), "{html}");
        assert!(html.contains("bitte neu laden"), "{html}");
        // The stack card: counts, the file, the generated YAML and the journal.
        assert!(
            html.contains("2 Dienst(e) · 1 von 1 Container laufen"),
            "{html}"
        );
        assert!(html.contains("noch nicht geschrieben"), "{html}");
        assert!(html.contains("action=\"/docker/stack/action\""), "{html}");
        assert!(html.contains("Container shop-web-1  Started"), "{html}");
        assert!(!html.contains("nicht in"), "covered by `shop-`");
        assert!(html.contains("Docker Compose 2.29.7"), "{html}");

        // A viewer reads the image list, but pulls and switches nothing.
        let html = docker_page(&page(), &report, None, false, false, None, None, None);
        assert!(!html.contains("action=\"/docker/image/pull\""), "{html}");
        assert!(!html.contains("action=\"/docker/image/remove\""), "{html}");
        assert!(!html.contains("action=\"/docker/stack/action\""), "{html}");
        assert!(
            html.contains("Images ziehen und löschen nur Admins"),
            "{html}"
        );
        assert!(html.contains("nginx:alpine"), "the list stays readable");

        // A host without the compose plugin names the package, no buttons.
        let no_compose = DockerReport {
            compose_available: false,
            compose_note: Some("auf Debian heißt das Paket docker-compose-v2".into()),
            ..report.clone()
        };
        let html = docker_page(&page(), &no_compose, None, true, true, None, None, None);
        assert!(html.contains("docker-compose-v2"), "{html}");
        assert!(!html.contains("action=\"/docker/stack/action\""), "{html}");

        // Containers outside the allowlist cannot be switched one by one.
        let uncovered = DockerReport {
            allowed_prefixes: Vec::new(),
            ..report.clone()
        };
        let html = docker_page(&page(), &uncovered, None, true, true, None, None, None);
        assert!(html.contains("docker_allowed_prefixes"), "{html}");

        // Without stacks the card explains `docker_stacks` instead.
        let empty = DockerReport {
            available: true,
            compose_available: true,
            ..DockerReport::default()
        };
        let html = docker_page(&page(), &empty, None, true, true, None, None, None);
        assert!(html.contains("[[docker_stacks]]"), "{html}");
        assert!(html.contains("kein Stapel eingerichtet"), "{html}");
    }

    /// The remote backup page shows the target, the copies and the foreign-file
    /// hint, and hides the forms from viewers.
    #[test]
    fn the_remote_backup_page_shows_target_and_copies() {
        let report = RemoteBackupReport {
            configured: true,
            available: true,
            target: Some("s3:bucket/<script>x</script>".into()),
            keep: 3,
            note: None,
            files: vec![RemoteBackupFileReport {
                name: "panel-2026-12-01.db".into(),
                bytes: 4096,
                modified: Some("2026-12-01T03:00:00Z".into()),
            }],
            missing: vec!["www-2026-11-30.tgz".into()],
            uploaded: None,
            downloaded: None,
            downloaded_encrypted: false,
            encrypted: None,
        };

        let html = remote_backups(&page(), &report, true, None, Some("<i>kaputt</i>"));
        assert!(html.contains("panel-2026-12-01.db"), "{html}");
        assert!(html.contains("3 Kopien"), "{html}");
        assert!(html.contains("www-2026-11-30.tgz"), "{html}");
        assert!(html.contains("action=\"/backups/remote/action\""), "{html}");
        assert!(html.contains("Herunterladen"), "{html}");
        assert!(!html.contains("<script>x</script>"), "{html}");
        assert!(html.contains("&lt;script&gt;x"), "{html}");
        assert!(!html.contains("<i>kaputt</i>"), "{html}");
        // Without a recipient the page says the copies are readable.
        assert!(html.contains("unverschlüsselt"), "{html}");
        assert!(html.contains("[backup] age_recipient"), "{html}");

        // A viewer gets no forms.
        let html = remote_backups(&page(), &report, false, None, None);
        assert!(
            !html.contains("action=\"/backups/remote/action\""),
            "{html}"
        );
        assert!(!html.contains("Herunterladen"), "{html}");

        // Without a target, the page explains the two settings.
        let off = RemoteBackupReport {
            note: Some("Kein Ziel konfiguriert.".into()),
            ..RemoteBackupReport::default()
        };
        let html = remote_backups(&page(), &off, true, None, None);
        assert!(html.contains("remote_backup_target"), "{html}");
        assert!(html.contains("rclone.conf"), "{html}");
        assert!(
            !html.contains("action=\"/backups/remote/action\""),
            "{html}"
        );
    }

    /// With a recipient the page names it, and the hint says what a download
    /// does and does not do.
    #[test]
    fn the_remote_page_names_the_encryption() {
        let report = RemoteBackupReport {
            configured: true,
            available: true,
            target: Some("s3:bucket/kodimans".into()),
            keep: 7,
            note: None,
            files: vec![RemoteBackupFileReport {
                name: "www-2026-12-05.tgz.age".into(),
                bytes: 4096,
                modified: None,
            }],
            missing: Vec::new(),
            uploaded: None,
            downloaded: None,
            downloaded_encrypted: false,
            encrypted: Some(
                "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into(),
            ),
        };

        let html = remote_backups(&page(), &report, true, None, None);
        assert!(html.contains("age1ql3z7hjy54pw3"), "{html}");
        assert!(html.contains("verschlüsselt"), "{html}");
        assert!(html.contains("backup.age_identity"), "{html}");
        assert!(html.contains("www-2026-12-05.tgz.age"), "{html}");
        assert!(!html.contains("unverschlüsselt"), "{html}");
    }

    /// The SFTP page lists accounts and keys, and hides the forms from viewers.
    #[test]
    fn the_sftp_page_shows_accounts_and_forms() {
        let site = site();
        let report = SftpReport {
            slug: "demo".into(),
            available: true,
            note: None,
            chroot: "/srv/www/demo/sftp".into(),
            config: "/etc/ssh/sshd_config.d/kodimans-sftp-demo.conf".into(),
            accounts: vec![SftpAccountReport {
                name: "anna".into(),
                user: "kd_demo_anna".into(),
                home: "/srv/www/demo/sftp/anna".into(),
                keys: vec!["ssh-ed25519 — <b>laptop</b>".into()],
            }],
        };
        let draft = SftpDraft {
            name: "bert".into(),
            key: "ssh-ed25519 AAAA bert".into(),
        };

        let html = site_sftp(
            &page(),
            &site,
            &report,
            &draft,
            true,
            None,
            Some("<i>x</i>"),
        );
        assert!(html.contains("kd_demo_anna"), "{html}");
        assert!(html.contains("/srv/www/demo/sftp"), "{html}");
        assert!(html.contains("value=\"bert\""), "{html}");
        assert!(html.contains("action=\"/sites/demo/sftp/key\""), "{html}");
        assert!(html.contains("Konto entfernen"), "{html}");
        assert!(!html.contains("<b>laptop</b>"), "{html}");
        assert!(!html.contains("<i>x</i>"), "{html}");
        assert!(html.contains("&lt;b&gt;laptop"), "{html}");

        // A viewer sees the list, no form, and the hint instead.
        let html = site_sftp(&page(), &site, &report, &draft, false, None, None);
        assert!(!html.contains("action=\"/sites/demo/sftp\""), "{html}");
        assert!(html.contains("nur Admin und Operator"), "{html}");

        // An unavailable host says why.
        let mut offline = report.clone();
        offline.available = false;
        offline.note = Some("Kein Include.".into());
        offline.accounts.clear();
        let html = site_sftp(&page(), &site, &offline, &draft, true, None, None);
        assert!(html.contains("nicht verfügbar"), "{html}");
        assert!(html.contains("Kein Include"), "{html}");
        assert!(html.contains("Noch kein Konto"), "{html}");
    }

    /// The integrity page: counters, all three lists, escaping, and the accept
    /// button only for an admin.
    #[test]
    fn the_integrity_page_shows_the_three_lists_and_only_admins_may_accept() {
        use panel_ipc::IntegrityReport;

        let site = site();
        let mut report = IntegrityReport {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
            available: true,
            manifest_files: 3,
            manifest_bytes: 4096,
            manifest_created: Some(1_796_000_000),
            ..IntegrityReport::default()
        };
        report.added = vec!["upload/<b>shell</b>.php".into()];
        report.added_count = 1;
        report.modified = vec!["index.html".into()];
        report.modified_count = 1;
        report.missing = vec!["assets/app.css".into()];
        report.missing_count = 1;

        let html = site_integrity(&page(), &site, &report, true);
        assert!(
            html.contains("1 Datei(en) neu, 1 geändert, 1 fehlt"),
            "{html}"
        );
        assert!(html.contains("<h3>Neu"), "{html}");
        assert!(html.contains("<h3>Geändert"), "{html}");
        assert!(html.contains("<h3>Fehlt"), "{html}");
        // A file name is foreign input and runs through `esc`.
        assert!(!html.contains("<b>shell</b>"), "{html}");
        assert!(html.contains("&lt;b&gt;shell&lt;/b&gt;"), "{html}");
        assert!(html.contains("Aktuellen Stand akzeptieren"), "{html}");
        assert!(html.contains("action=\"/sites/demo/integrity\""), "{html}");

        // An operator may look, but the button is not rendered for them.
        let html = site_integrity(&page(), &site, &report, false);
        assert!(!html.contains("Aktuellen Stand akzeptieren"), "{html}");
        assert!(!html.contains("action=\"/sites/demo/integrity\""), "{html}");
        // The explanation stays: the operator has to know where changes come from.
        assert!(html.contains("Manifest"), "{html}");
    }

    /// A site without a manifest says so instead of claiming a clean release.
    #[test]
    fn an_unavailable_integrity_report_explains_itself_without_tables() {
        use panel_ipc::IntegrityReport;

        let site = site();
        let report = IntegrityReport {
            slug: "demo".into(),
            release: "0000000001-000000000".into(),
            available: false,
            reason: Some("Für dieses Release gibt es kein Manifest.".into()),
            ..IntegrityReport::default()
        };

        let html = site_integrity(&page(), &site, &report, true);
        assert!(html.contains("kein Manifest"), "{html}");
        assert!(!html.contains("<h3>Neu"), "{html}");
        assert!(!html.contains("stimmt mit seinem Manifest"), "{html}");
        // The way out is still offered.
        assert!(html.contains("Aktuellen Stand akzeptieren"), "{html}");
    }

    /// The WordPress page reports the installation, escapes names and shows
    /// the update table and the integrity state.
    #[test]
    fn the_wordpress_page_shows_version_updates_and_integrity() {
        let site = site();
        let mut report = WordPressReport {
            slug: "demo".into(),
            root: "/srv/www/demo/releases/0001".into(),
            installed: true,
            version: Some("6.4.3".into()),
            config_present: true,
            plugins: vec!["akismet".into(), "<script>x</script>".into()],
            plugins_total: 2,
            themes: vec!["twentytwentyfour".into()],
            themes_total: 1,
            wp_cli: true,
            core_update: Some("6.5".into()),
            updates: vec![panel_ipc::WordPressUpdateReport {
                kind: "plugin".into(),
                name: "akismet".into(),
                version: "5.3".into(),
            }],
            checksums_ok: Some(false),
            notes: Vec::new(),
        };

        let html = site_wordpress(
            &page(),
            &site,
            &report,
            Some("https://example.com/wp-login.php"),
        );
        assert!(html.contains("6.4.3"), "{html}");
        assert!(html.contains("https://example.com/wp-login.php"), "{html}");
        assert!(html.contains("6.5"), "{html}");
        assert!(html.contains("5.3"), "{html}");
        assert!(html.contains("Kern verändert"), "{html}");
        assert!(html.contains("2 offen"), "{html}");
        assert!(html.contains("akismet"), "{html}");
        // Names from the filesystem are escaped.
        assert!(!html.contains("<script>x</script>"), "{html}");
        assert!(html.contains("&lt;script&gt;x"), "{html}");
        // Without the preset the page says the hardening is off, and why.
        assert!(html.contains("Nicht aktiv: das Preset"), "{html}");

        // With the preset the four rules are named; nothing is claimed that the
        // vhost does not do.
        let mut hardened = site.clone();
        hardened.preset = "wordpress".into();
        let html = site_wordpress(&page(), &hardened, &report, None);
        assert!(html.contains("Härtung"), "{html}");
        assert!(html.contains("xmlrpc.php"), "{html}");
        assert!(html.contains("wp-content/uploads"), "{html}");
        assert!(html.contains("5 Anfragen pro Minute"), "{html}");
        assert!(!html.contains("Nicht aktiv: das Preset"), "{html}");

        // Without wp-cli there is nothing to say about updates or checksums.
        report.wp_cli = false;
        report.core_update = None;
        report.updates.clear();
        report.checksums_ok = None;
        let html = site_wordpress(&page(), &site, &report, None);
        assert!(html.contains("wp-cli ist nicht konfiguriert"), "{html}");
        assert!(html.contains("Nicht geprüft"), "{html}");

        // A site without WordPress is a hint, not an error.
        report.installed = false;
        report.notes = vec!["Kein WordPress gefunden.".into()];
        let html = site_wordpress(&page(), &site, &report, None);
        assert!(html.contains("Keine Installation gefunden"), "{html}");
        assert!(html.contains("Kein WordPress gefunden"), "{html}");
    }

    /// The project page reflects the unit, escapes the journal and offers the
    /// buttons only where they belong.
    #[test]
    fn the_project_page_shows_state_log_and_form() {
        let site = site();
        let mut report = ProjectReport {
            slug: "demo".into(),
            unit: "kodimans-demo.service".into(),
            unit_path: "/etc/systemd/system/kodimans-demo.service".into(),
            exists: true,
            active_state: "active".into(),
            sub_state: "running".into(),
            main_pid: Some(4711),
            restarts: Some(2),
            since: Some("Mon 2026-01-12 10:00:00 UTC".into()),
            reachable: true,
            port: Some(3000),
        };
        let draft = ProjectDraft {
            runtime: "python".into(),
            version: "3.12".into(),
            command: "python3 app.py".into(),
            port: "8000".into(),
            env: "DEBUG=0".into(),
        };
        let logs = vec![
            "listening".to_string(),
            "<script>alert(1)</script>".to_string(),
        ];

        let html = site_project(
            &page(),
            &site,
            &report,
            &logs,
            &draft,
            true,
            ProjectNotice {
                flash: None,
                error: Some("<b>kaputt</b>"),
            },
        );

        assert!(html.contains("kodimans-demo.service"), "{html}");
        assert!(html.contains("läuft"), "{html}");
        assert!(html.contains("PID 4711"), "{html}");
        assert!(html.contains("value=\"python3 app.py\""), "{html}");
        assert!(html.contains("value=\"8000\""), "{html}");
        assert!(
            html.contains("<option value=\"python\" selected>"),
            "{html}"
        );
        assert!(html.contains("DEBUG=0"), "{html}");
        assert!(
            html.contains("action=\"/sites/demo/project/action\""),
            "{html}"
        );
        // Nothing foreign is emitted as markup.
        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        assert!(!html.contains("<b>kaputt</b>"), "{html}");
        assert!(html.contains("&lt;script&gt;"), "{html}");

        // A stopped unit shows its state, and a site without a unit gets no
        // buttons at all.
        report.active_state = "failed".into();
        report.exists = false;
        let html = site_project(
            &page(),
            &site,
            &report,
            &[],
            &draft,
            true,
            ProjectNotice {
                flash: None,
                error: None,
            },
        );
        assert!(html.contains("fehlgeschlagen"), "{html}");
        assert!(!html.contains("project/action"), "{html}");

        // A viewer gets the page without the form.
        report.exists = true;
        let html = site_project(
            &page(),
            &site,
            &report,
            &[],
            &draft,
            false,
            ProjectNotice {
                flash: None,
                error: None,
            },
        );
        assert!(!html.contains("action=\"/sites/demo/project\""), "{html}");
        assert!(html.contains("nur Admin und Operator"), "{html}");
    }

    // ------------------------------------------------------------- /system --

    fn process_entry(pid: u32, command: &str, protected: bool) -> ProcessEntry {
        ProcessEntry {
            pid,
            owner: "www-data".into(),
            state: "S".into(),
            cpu_ms: 1500,
            rss_bytes: 2 * 1024 * 1024,
            command: command.into(),
            protected,
            nofile: Some(4096),
            nproc: Some(31_234),
            oom_score: Some(17),
        }
    }

    fn process_report_fixture() -> ProcessReport {
        ProcessReport {
            available: true,
            note: None,
            total: 120,
            processes: vec![
                process_entry(4242, "nginx: worker <script>alert(1)</script>", false),
                process_entry(1, "/sbin/init", true),
            ],
            memory_total: Some(8 * 1024 * 1024 * 1024),
        }
    }

    fn system_disks() -> DiskReport {
        DiskReport {
            available: true,
            note: None,
            disks: vec![panel_ipc::DiskEntry {
                device: "/dev/sda1".into(),
                mount: "/".into(),
                fs: "ext4".into(),
                total: 100 * 1024 * 1024 * 1024,
                available: 25 * 1024 * 1024 * 1024,
            }],
        }
    }

    #[test]
    fn the_system_page_renders_processes_disks_and_escapes_the_command() {
        let html = system_page(
            &page(),
            true,
            &process_report_fixture(),
            &system_disks(),
            None,
            "",
            "",
            None,
        );

        assert!(html.contains("<h2>System</h2>"), "{html}");
        assert!(html.contains("<td>4242</td>"), "{html}");
        assert!(html.contains("www-data"), "{html}");
        // A command line is foreign text and must not become markup.
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<script>"), "{html}");
        // The shortened list says how many rows it is a part of.
        assert!(html.contains("von 120 Prozessen"), "{html}");
        // Filesystem row: 100 GiB total, 75 % used.
        assert!(html.contains("<code>/</code>"), "{html}");
        assert!(html.contains("75 %"), "{html}");
    }

    #[test]
    fn a_protected_process_gets_no_button() {
        let html = system_page(
            &page(),
            true,
            &process_report_fixture(),
            &system_disks(),
            None,
            "",
            "",
            None,
        );
        assert!(html.contains("geschützt"), "{html}");
        // One form only: the killable worker, not init.
        assert_eq!(html.matches("action=\"/system/kill\"").count(), 1, "{html}");
        assert!(html.contains("name=\"pid\" value=\"4242\""), "{html}");
    }

    #[test]
    fn a_read_only_account_sees_no_kill_forms() {
        let html = system_page(
            &page(),
            false,
            &process_report_fixture(),
            &system_disks(),
            None,
            "",
            "",
            None,
        );
        assert!(!html.contains("/system/kill"), "{html}");
        assert!(html.contains("nur Admin"), "{html}");
        assert!(
            html.contains("Prozesse beenden dürfen nur Admins."),
            "{html}"
        );
    }

    #[test]
    fn a_host_without_proc_says_why_the_table_is_empty() {
        let report = ProcessReport {
            available: false,
            note: Some("/proc fehlt auf diesem Host (kein Linux)".into()),
            ..ProcessReport::default()
        };
        let html = system_page(
            &page(),
            true,
            &report,
            &DiskReport::default(),
            None,
            "",
            "",
            None,
        );
        assert!(html.contains("/proc fehlt auf diesem Host"), "{html}");
        assert!(html.contains("nicht lesbar"), "{html}");
        assert!(!html.contains("<table>"), "{html}");
    }

    #[test]
    fn a_probe_result_shows_its_verdict_and_lines() {
        let net = NetReport {
            target: "example.com:443".into(),
            kind: "port".into(),
            ok: true,
            lines: vec!["93.184.216.34:443 nimmt Verbindungen an".into()],
            elapsed_ms: 12,
        };
        let html = system_page(
            &page(),
            true,
            &process_report_fixture(),
            &system_disks(),
            Some(&net),
            "example.com",
            "443",
            None,
        );
        assert!(html.contains("flash ok"), "{html}");
        assert!(html.contains("erreicht"), "{html}");
        assert!(html.contains("93.184.216.34:443"), "{html}");
        assert!(html.contains("value=\"example.com\""), "{html}");
    }

    #[test]
    fn a_failed_probe_is_marked_as_such() {
        let net = NetReport {
            target: "example.com:1".into(),
            kind: "port".into(),
            ok: false,
            lines: vec!["Connection refused".into()],
            elapsed_ms: 3,
        };
        let html = system_page(
            &page(),
            true,
            &process_report_fixture(),
            &system_disks(),
            Some(&net),
            "example.com",
            "1",
            None,
        );
        assert!(html.contains("flash bad"), "{html}");
        assert!(html.contains("nicht erreichbar"), "{html}");
    }

    #[test]
    fn the_error_wins_over_the_form_note() {
        let html = system_page(
            &page(),
            true,
            &process_report_fixture(),
            &system_disks(),
            None,
            "",
            "",
            Some("PID 1 ist der Init-Prozess"),
        );
        assert!(html.contains("PID 1 ist der Init-Prozess"), "{html}");
        assert!(html.contains("class=\"alert\""), "{html}");
    }

    // ------------------------------------------------------------ security --

    fn security_fixture() -> SecurityReport {
        let mut report = SecurityReport {
            checks: vec![
                SecurityCheck::new(
                    "php-eol",
                    SecurityLevel::Ok,
                    "PHP: Wartungsende",
                    "Innerhalb der Wartung: 8.3 bis 2027-12-31.",
                    "Nichts zu tun.",
                ),
                SecurityCheck::new(
                    "tls-every-site",
                    SecurityLevel::Critical,
                    "TLS: Zertifikate aller Sites",
                    "Ohne gültiges Zertifikat: demo.",
                    "Unter `/certificates` neu ausstellen.",
                ),
                SecurityCheck::new(
                    "panel-listen",
                    SecurityLevel::Warn,
                    "Panel: Bindeadresse",
                    "`listen = \"0.0.0.0:8080\"` — das Panel hört auf alle Adressen.",
                    "Auf 127.0.0.1 binden.",
                ),
            ],
        };
        report.sort();
        report
    }

    #[test]
    fn the_security_page_ranks_critical_first_and_counts() {
        let html = security(&page(), &security_fixture());

        // Worst first: the critical row is above the warning, which is above
        // the clean one. The class name is matched with its attribute, because
        // the stylesheet also mentions `.tone-bad`.
        let critical = html.find("class=\"tone-bad\"").expect("critical row");
        let warn = html.find("class=\"tone-warn\"").expect("warning row");
        let ok = html.find("class=\"tone-ok\"").expect("clean row");
        assert!(critical < warn && warn < ok, "{html}");

        // The counters name the three levels.
        assert!(html.contains("<strong>1</strong>"), "{html}");
        assert!(html.contains("kritisch"), "{html}");
        assert!(html.contains("von 3 Prüfungen"), "{html}");
        assert!(html.contains("Handlungsbedarf"), "{html}");

        // Every check names its next step; the table has four columns.
        assert!(html.contains("Handlung"), "{html}");
        assert!(html.contains("neu ausstellen"), "{html}");
        // The page has no control of its own.
        assert!(!html.contains("action=\"/security"), "{html}");
    }

    #[test]
    fn a_clean_report_says_so_instead_of_showing_an_alert() {
        let mut report = security_fixture();
        for check in &mut report.checks {
            check.level = SecurityLevel::Ok;
        }
        let html = security(&page(), &report);
        assert!(!html.contains("Handlungsbedarf"), "{html}");
        assert!(html.contains("Alle Prüfungen bestanden"), "{html}");
        assert!(!html.contains("class=\"tone-bad\""), "{html}");
    }

    #[test]
    fn the_dashboard_card_counts_the_findings() {
        let card = security_card(Some(&security_fixture()));
        assert!(card.contains("1 kritisch"), "{card}");
        assert!(card.contains("href=\"/security\""), "{card}");

        // No report: the card says that instead of a green zero.
        let missing = security_card(None);
        assert!(missing.contains("Kein Bericht"), "{missing}");
        assert!(!missing.contains("alle "), "{missing}");
    }

    fn history_report(month_bytes: u64, quota: Option<u64>) -> SiteStatsHistoryReport {
        SiteStatsHistoryReport {
            slug: "demo".into(),
            path: "/var/lib/paneld/stats/demo.log".into(),
            window_days: 30,
            retention_days: 90,
            interval_secs: 600,
            days: Vec::new(),
            stored_days: 5,
            missing: false,
            month_bytes,
            month: "2026-12".into(),
            month_days: 5,
            quota_bytes: quota,
        }
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn the_history_page_turns_the_month_into_a_quota_card() {
        let mut site = site();
        site.quota_bytes = Some(10 * GIB);

        // Half of the allowance: the number stands alone, without a colour.
        let half = history_report(5 * GIB, Some(10 * GIB));
        let html = site_stats_history(&page(), &site, &half);
        assert!(html.contains("Kontingent 2026-12"), "{html}");
        assert!(html.contains(">50 %<"), "{html}");
        assert!(html.contains("5.0 GiB von 10.0 GiB"), "{html}");
        assert!(html.contains("5 gespeicherte Tage"), "{html}");
        assert!(!html.contains("class=\"value warn\""), "{html}");
        assert!(!html.contains("Im Formular steht"), "kein Drift: {html}");

        // Above 80 % the value turns amber, above 100 % red — the share is
        // never capped, so an overshoot stays visible.
        let warn = history_report(9 * GIB, Some(10 * GIB));
        let html = site_stats_history(&page(), &site, &warn);
        assert!(html.contains("class=\"value warn\""), "{html}");
        assert!(html.contains(">90 %<"), "{html}");

        let over = history_report(12 * GIB, Some(10 * GIB));
        let html = site_stats_history(&page(), &site, &over);
        assert!(html.contains("class=\"value bad\""), "{html}");
        assert!(html.contains(">120 %<"), "{html}");

        // Without an allowance on either side there is no card at all.
        let free = history_report(5 * GIB, None);
        site.quota_bytes = None;
        let html = site_stats_history(&page(), &site, &free);
        assert!(!html.contains("Kontingent"), "{html}");
    }

    #[test]
    fn a_drifted_allowance_is_shown_instead_of_hidden() {
        let mut site = site();
        site.quota_bytes = Some(10 * GIB);

        // The form knows 10 GiB, the daemon still has the old 50 GiB: the page
        // says so, and it keeps the month (which the daemon summed) visible.
        let html = site_stats_history(&page(), &site, &history_report(5 * GIB, Some(50 * GIB)));
        assert!(html.contains("Im Formular steht 10.0 GiB"), "{html}");
        assert!(html.contains("der Daemon kennt 50.0 GiB"), "{html}");
        assert!(html.contains(">10 %<"), "{html}");

        // A daemon that has no file at all (a save that never applied) is the
        // same kind of difference, not "unlimited".
        let html = site_stats_history(&page(), &site, &history_report(0, None));
        assert!(html.contains("der Daemon kennt unbegrenzt"), "{html}");

        // The live page points at the history when an allowance is set, since
        // only the stored days reach back to the first of the month.
        let stats = SiteStatsReport {
            slug: "demo".into(),
            path: "/var/log/nginx/demo.access.log".into(),
            ..SiteStatsReport::default()
        };
        let html = site_stats(&page(), &site, &stats);
        assert!(
            html.contains("Monatliches Traffic-Kontingent: 10.0 GiB"),
            "{html}"
        );
        assert!(html.contains("/sites/demo/stats/history"), "{html}");

        site.quota_bytes = None;
        let html = site_stats(&page(), &site, &stats);
        assert!(!html.contains("Traffic-Kontingent"), "{html}");
    }

    #[test]
    fn the_menu_lists_every_entry_with_a_security_link() {
        assert_eq!(Nav::ENTRIES.len(), 23);
        assert_eq!(Nav::Security.group(), "Sicherheit");
        // The group has to stay adjacent: entries of one caption are rendered
        // in one pass, a stray entry would open a second "Sicherheit" header.
        let order: Vec<Nav> = Nav::ENTRIES.iter().map(|(nav, _, _)| *nav).collect();
        let security = order.iter().position(|nav| *nav == Nav::Security);
        let firewall = order.iter().position(|nav| *nav == Nav::Firewall);
        assert_eq!(security.map(|at| at + 1), firewall);

        // Every entry has an icon; a missing one would leave a gap in the bar.
        for (entry, _, label) in Nav::ENTRIES {
            assert!(!nav_icon(entry).is_empty(), "{label} has no icon");
        }
        assert!(page().nav().contains("href=\"/security\""));
    }
}
