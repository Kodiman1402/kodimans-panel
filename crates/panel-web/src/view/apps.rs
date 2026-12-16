//! App installation deliberately renders only the public portion of a saved configuration.
use super::{esc, shell, Page};
use panel_ipc::protocol::AppReport;

fn private_ip(value: &str) -> Option<std::net::Ipv4Addr> {
    value
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .filter(|ip| ip.is_private())
}

fn access(report: &AppReport, port: u16) -> String {
    let mut html = String::new();
    let mut button = "Öffnen";
    if !report.lan_ip.is_empty() {
        let ip = private_ip(&report.lan_ip)
            .filter(|_| report.lan_ips.contains(&report.lan_ip) && !report.fingerprint.is_empty());
        if let Some(ip) = ip {
            let url = format!("https://{ip}:{port}/");
            html.push_str(&format!(r#"<h3>Heimnetz</h3>
<p><a class="app-setup" target="_blank" rel="noopener noreferrer" href="{url}">Öffnen</a> <code>{url}</code></p>
<p>Das Zertifikat ist selbst signiert. Vergleiche vor der ersten Anmeldung den SHA-256-Fingerabdruck im Browser mit diesem Wert im sicher verbundenen Panel. Vertraue dem Zertifikat auf deinem Gerät nur bei Übereinstimmung.</p>
<p><code>{}</code></p>"#, esc(&report.fingerprint)));
        } else {
            html.push_str(r#"<p role="alert">Heimnetz-Adresse oder Zertifikat fehlt. Prüfe die IP-Auswahl und übernimm die Einstellungen erneut.</p>"#);
        }
        button = "Über SSH öffnen";
    }
    html.push_str(&format!(r#"<h3>SSH-Tunnel</h3>
<p>Starte den Tunnel auf deinem Rechner. Ersetze BENUTZER und SERVER durch deine SSH-Daten.</p>
<pre class="logs">ssh -N -L {port}:127.0.0.1:{port} BENUTZER@SERVER</pre>
<p><a class="app-setup" target="_blank" rel="noopener noreferrer" href="http://localhost:{port}/">{button}</a> <code>http://localhost:{port}/</code></p>"#));
    html
}

fn network(report: &AppReport) -> String {
    let mut html = String::from(
        r#"<label>Erreichbarkeit<select name="lan_ip" required>
<option value="local">Nur lokal über SSH oder Reverse Proxy</option>"#,
    );
    let mut found = false;
    for ip in report.lan_ips.iter().filter_map(|s| private_ip(s)) {
        let selected = if ip.to_string() == report.lan_ip {
            found = true;
            " selected"
        } else {
            ""
        };
        html.push_str(&format!(
            r#"<option value="{ip}"{selected}>Heimnetz über HTTPS · {ip} und SSH</option>"#
        ));
    }
    if !report.lan_ip.is_empty() && !found {
        html.push_str(
            r#"<option value="" selected disabled>IP nicht verfügbar – bitte neu wählen</option>"#,
        );
    }
    if report.configured && report.bind == "0.0.0.0" && report.lan_ip.is_empty() {
        html.push_str(r#"<option value="0.0.0.0" selected>Bisherige Freigabe auf allen Schnittstellen (unsicheres HTTP)</option>"#);
    }
    html.push_str(r#"</select><span class="hint">Wähle die Heimnetz-IP deines Servers für direkten HTTPS-Zugriff. Der SSH-Tunnel bleibt verfügbar. Wenn eine Firewall den Port blockiert, erlaube ihn nur für dein Heimnetz. Richte keine Portweiterleitung im Router ein.</span></label>"#);
    html
}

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
        body.push_str(&access(report, port));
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
    body.push_str(&network(report));
    if app == "openclaw" {
        body.push_str(&format!(r#"<label>HTTPS-Adresse eines weiteren Reverse Proxys (optional)<input type="text" name="origin" placeholder="https://chat.example.com" value="{}"></label>
<p class="hint">Für den Heimnetz-Zugriff kannst du dieses Feld leer lassen.</p>"#, esc(&report.origin)));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_current_private_address_can_be_opened_in_the_lan() {
        let mut report = AppReport {
            configured: true,
            fingerprint: "<script>".into(),
            lan_ip: "192.168.0.42".into(),
            lan_ips: vec!["192.168.0.42".into()],
            ..Default::default()
        };
        let html = access(&report, 3000);
        assert!(html.contains(r#"target="_blank" rel="noopener noreferrer" href="https://192.168.0.42:3000/">Öffnen</a>"#));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("ssh -N -L 3000:127.0.0.1:3000"));
        assert!(html.contains("http://localhost:3000/"));
        assert!(network(&report).contains(r#"value="192.168.0.42" selected"#));
        report.lan_ips.clear();
        assert!(!access(&report, 3000).contains("https://"));
        for invalid in [
            "8.8.8.8",
            "127.0.0.1",
            "192.168.1.1@evil",
            "10.0.0.1/<script>",
        ] {
            report.lan_ip = invalid.into();
            report.lan_ips = vec![invalid.into()];
            assert!(!access(&report, 3000).contains("https://"));
            assert!(!network(&report).contains(invalid));
        }
    }

    #[test]
    fn local_default_does_not_offer_wildcard_http() {
        let mut report = AppReport::default();
        assert!(!network(&report).contains("0.0.0.0"));
        assert!(access(&report, 9119).contains(r#"href="http://localhost:9119/">Öffnen</a>"#));
        report.configured = true;
        report.bind = "0.0.0.0".into();
        assert!(network(&report).contains(r#"value="0.0.0.0" selected"#));
    }
}
