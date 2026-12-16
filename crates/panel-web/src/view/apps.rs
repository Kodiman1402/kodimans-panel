//! App installation deliberately renders only the public portion of a saved configuration.
use super::{esc, shell, Page};
use panel_ipc::protocol::AppReport;

pub fn setup(page: &Page<'_>, app: &str, report: &AppReport, error: Option<&str>) -> String {
    let (name, default_port) = match app {
        "dockhand" => ("Dockhand", 3000),
        "hermes" => ("Hermes", 9119),
        _ => ("OpenClaw", 18789),
    };
    let port = if report.port == 0 {
        default_port
    } else {
        report.port
    };
    let app = esc(app);
    let csrf = esc(page.csrf.unwrap_or_default());
    let mut body = format!(
        r#"<h2>{name} einrichten</h2>
<p><a class="plain" href="/docker">Zur Containerübersicht</a></p>
<section class="card app-settings"><h2>Installationsstatus</h2>
<p role="status">{}</p><a class="plain" href="/docker/apps?app={app}">Status aktualisieren</a>"#,
        esc(&report.message),
    );
    if let Some(message) = error {
        body.push_str(&format!(
            r#"<p class="flash bad" role="alert">{}</p>"#,
            esc(message)
        ));
    }
    if report.configured {
        body.push_str(&format!(r#"<p>Für den Zugriff vom eigenen Rechner kannst du einen SSH-Tunnel öffnen. Ersetze BENUTZER und SERVER durch deine SSH-Daten.</p>
<pre class="logs">ssh -N -L {port}:127.0.0.1:{port} BENUTZER@SERVER</pre>
<p>Öffne anschließend <a class="plain" target="_blank" rel="noopener noreferrer" href="http://localhost:{port}/">http://localhost:{port}/</a>.</p>"#));
    }
    body.push_str("</section>");
    if report.busy {
        body.push_str("<p>Die Einrichtung läuft im Hintergrund. Aktualisiere den Status in wenigen Augenblicken.</p>");
        return shell(page, &body);
    }
    if app == "openclaw" && report.configured {
        let ids = report
            .pairing
            .iter()
            .map(|id| format!("<li><code>{}</code></li>", esc(id)))
            .collect::<String>();
        body.push_str(&format!(r#"<section class="card app-settings"><h2>Gerät koppeln</h2>
<p>Bestätige nur eine Anfrage, die du selbst ausgelöst hast. Vergleiche die ID mit der Anzeige in OpenClaw.</p>
<ul>{ids}</ul>
<form class="stacked" method="post" action="/docker/apps/approve">
<input type="hidden" name="csrf" value="{csrf}">
<label>Anfrage-ID aus OpenClaw<input type="text" name="request_id" autocomplete="off" required minlength="36" maxlength="36"></label>
<button type="submit">Gerät freigeben</button></form></section>"#));
    }
    let initial = !report.configured;
    let required = if initial { " required" } else { "" };
    let button = if initial {
        "Installieren und starten"
    } else {
        "Einstellungen übernehmen"
    };
    body.push_str(&format!(r#"<section class="card app-settings"><h2>Einrichtung</h2>
<p class="hint">Nutze für Zugangsdaten eine per HTTPS oder SSH geschützte Verbindung zum Panel.</p>
<form class="stacked" method="post" action="/docker/apps" autocomplete="off">
<input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="app" value="{app}">
<label>Port auf dem Server (1024 bis 65535)<input type="number" inputmode="numeric" name="port" value="{port}" min="1024" max="65535" required></label>"#));
    if app == "openclaw" {
        body.push_str(&format!(r#"<input type="hidden" name="bind" value="127.0.0.1">
<label>HTTPS-Adresse des Reverse Proxys (optional)<input type="text" name="origin" placeholder="https://chat.example.com" value="{}"></label>
<p class="hint">Das Gateway lauscht lokal. Trage hier nur eine bereits eingerichtete HTTPS-Adresse ohne Pfad ein.</p>"#, esc(&report.origin)));
    } else {
        let selected = if report.bind == "0.0.0.0" {
            " selected"
        } else {
            ""
        };
        body.push_str(&format!(r#"<label>Erreichbarkeit<select name="bind">
<option value="127.0.0.1">Nur lokal über SSH oder Reverse Proxy</option>
<option value="0.0.0.0"{selected}>Alle IPv4-Schnittstellen (HTTP)</option></select>
<span class="hint">Alle Schnittstellen können den Port auch im Internet freigeben. HTTP überträgt Zugangsdaten unverschlüsselt. Empfohlen ist lokaler Zugriff über SSH oder einen HTTPS-Proxy.</span></label>"#));
    }
    if app == "dockhand" {
        let checked = if report.socket { " checked" } else { "" };
        body.push_str(&format!(r#"<label class="check"><input type="checkbox" name="socket" value="true"{checked}>Ich erlaube Dockhand Zugriff auf den lokalen Docker-Socket. Damit erhält Dockhand praktisch Root-Rechte auf diesem Server.</label>"#));
    } else {
        let mut providers = String::new();
        for (id, label) in [
            ("openai", "OpenAI"),
            ("anthropic", "Anthropic"),
            ("openrouter", "OpenRouter"),
        ] {
            let selected = if report.provider == id {
                " selected"
            } else {
                ""
            };
            providers.push_str(&format!(
                r#"<option value="{id}"{selected}>{label}</option>"#
            ));
        }
        body.push_str(&format!(r#"<label>KI-Anbieter<select name="provider">{providers}</select></label>
<label>Modell-ID<input type="text" name="model" value="{}" maxlength="180" required spellcheck="false">
<span class="hint">Bei OpenRouter mit Anbieterpräfix, sonst nur die Modell-ID.</span></label>
<label>API-Schlüssel<input type="password" name="api_key" autocomplete="new-password"{required}></label>"#, esc(&report.model)));
        if !initial {
            body.push_str("<span class=\"hint\">Leer lassen, um den bisherigen Schlüssel zu behalten. Beim Wechsel des Anbieters brauchst du einen neuen Schlüssel.</span>");
        }
    }
    if app == "dockhand" && !initial {
        body.push_str("<p>Ändere das Passwort für admin direkt in Dockhand.</p>");
    } else {
        let login = if app == "openclaw" {
            "Gateway-Passwort"
        } else {
            "Passwort für admin"
        };
        let hint = if initial {
            "16 bis 128 Zeichen ohne Leerzeichen am Rand."
        } else {
            "Leer lassen zum Beibehalten, sonst 16 bis 128 Zeichen ohne Leerzeichen am Rand."
        };
        body.push_str(&format!(r#"<label>{login}<input type="password" name="password" minlength="16" maxlength="128" autocomplete="new-password"{required}><span class="hint">{hint}</span></label>"#));
    }
    if app == "hermes" {
        body.push_str(&format!(r#"<label>Telegram-Benutzer-ID (optional)<input type="text" name="telegram_user" inputmode="numeric" value="{}"></label>
<label>Telegram-Bot-Token<input type="password" name="telegram_token" autocomplete="new-password">
<span class="hint">Für eine neue Telegram-Verbindung beide Felder ausfüllen. Bei gleicher Benutzer-ID behält ein leeres Token-Feld den bisherigen Token. Leere beide Felder, um Telegram zu deaktivieren.</span></label>"#, esc(&report.telegram_user)));
    }
    body.push_str(&format!(
        r#"<button type="submit">{button}</button></form></section>"#
    ));
    shell(page, &body)
}
