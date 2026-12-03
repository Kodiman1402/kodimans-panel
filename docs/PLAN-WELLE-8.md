# Plan Welle 8 — Sicherheit und Betrieb

Verbindlich ab 3.12.2026. Grundlage ist der Vergleich mit aaPanel Pro vom
2.12.2026 (`docs/ROADMAP.md`; Wellen 1–7 sind gebaut). Dieses Dokument ist die
Arbeitsanweisung: Reihenfolge, Umfang, Grenzen und Abnahmekriterien. Was hier
nicht steht, wird in dieser Welle nicht gebaut.

Die vier Punkte schließen die Lücken, die aaPanel Pro ausmachen, ohne die Linie
des Projekts zu verlassen: kein JavaScript, keine nachgeladenen Fremdregelwerke
als root, jede Fähigkeit ist eine typisierte Operation in `panel-ipc`, Prüfungen
liegen im Daemon.

## Reihenfolge

| # | Punkt | Abhängigkeit |
|---|-------|--------------|
| 35 | Härtungs-Check (`/security`) | keine, nutzt nur vorhandene Quellen |
| 36 | Uptime und Service-Health in den Alarmen | baut auf der Alarm-Schleife auf |
| 37 | Analytics-Ausbau (`/sites/{slug}/stats`) | baut auf `sitestats.rs` auf |
| 38 | Integritätsmanifest je Release | baut auf `deploy.rs` und dem Jail aus `files.rs` auf |

35 und 36 sind zusammen eine Welle (klein, sofort spürbar). 37 folgt, 38
schließt ab. Kein Punkt beginnt, bevor der vorherige grün ist — sonst wandert
ein Fehler aus 35 in die Tests von 36.

## 35 — Härtungs-Check (`/security`)

Eine Seite, die nur bewertet, was ohnehin gemessen wird. **Kein Auto-Fix**, kein
Schreiben, keine Konten, keine `panel.toml`-Änderung.

* `Request::SecurityAudit` → `SecurityReport{checks}`, je Prüfung
  `Check{id, level, title, finding, action}` mit `level` ∈ `ok|warn|critical`.
* Der Daemon prüft (er ist root und sieht die Dateien), das Web rendert nur.
* Prüfkatalog V1 — jede Prüfung ist eine eigene Funktion mit eigenem Test:
  1. `ssh-password-auth` — `sshd -T`, `passwordauthentication yes` = Warnung.
  2. `ssh-root-login` — `permitrootlogin yes` = Warnung.
  3. `panel-listen` — `listen` in `panel.toml` nicht Loopback = Warnung
     (Panel ohne Proxy öffentlich).
  4. `panel-toml-perms` — Rechte ≤ `0640`, Eigentümer root.
  5. `panel-db-perms` — `panel.db` `0600`.
  6. `tls-every-site` — jede Site hat ein Zertifikat, Restlaufzeit > 14 Tage
     (Quelle: `certs::days_left`).
  7. `fail2ban-active` — Dienst läuft, `sshd`-Jail ist aktiv.
  8. `firewall-active` — ufw aktiv, und die Datenbank-Ports sind nicht von
     `0.0.0.0/0` erreichbar.
  9. `updates-pending` — `panel` hat keinen offenen Kandidaten (Quelle:
     `update.rs`).
  10. `backup-age` — jüngste Kopie < 7 Tage (Quelle: `backups.rs`).
  11. `admin-2fa` — jedes `admin`-Konto hat ein TOTP-Geheimnis.
  12. `php-eol` — installierte PHP-Version gegen eine **fest im Code stehende**
      EOL-Tabelle (Stand-Datum im Text; keine Netzabfrage).
* Seite `/security`: Gesamtstatus, je Befund Grund und Handlung als Text,
  Sortierung critical → warn → ok. Karte auf `/` mit Zähler. Neuer
  Navigationspunkt `Nav::Security` in der Gruppe „Sicherheit“ (Reihenfolge in
  `Nav::ENTRIES`, nicht in der Seite).
* Lesen dürfen alle Rollen; die Liste enthält keine Geheimnisse.
* Tests: ein Test je Prüfung (Fixture-Datei bzw. Stub-Ausgabe), Render-Test der
  Seite, Anpassung der `Nav::ENTRIES`-Tests (19 → 20 Einträge).

**Abnahme:** `/security` zeigt alle 12 Prüfungen mit Befund; keine Prüfung
schreibt etwas (Test mit `ro`-Fixture); `cargo test` grün; VM: Seite im Browser
erreichbar, Werte plausibel.

## 36 — Uptime und Service-Health in den Alarmen

Die Alarm-Schleife in `crates/paneld/src/alerts.rs` läuft bereits; sie bekommt
zwei Quellen mehr.

* **Site-Probe:** je Site (nur HTTP-Arten) eine Anfrage an
  `http://127.0.0.1:<port>/` mit `Host: <domain>`, Timeout 5 s, kein Folgen von
  Redirects über die Site hinaus. Ergebnis in `DaemonState.uptime`
  (`Mutex<HashMap<slug, Uptime{failures, last_ok, last_ms}>>`).
  Drei Fehlschläge in Folge → `Notice(Warning, "site-down:<slug>")`; der erste
  Erfolg danach → „erledigt“ wie bei den übrigen Themen.
* Die Probe läuft **nicht** im Request-Pfad und nicht im Hauptloop: eigener
  Thread mit 60 s Abstand, sequenziell je Site, höchstens 8 Sites je Lauf (der
  Rest im nächsten), damit ein hängender Upstream nichts blockiert.
* **Service-Health:** je Unit aus dem Dienst-Katalog `systemctl is-failed`.
  `nginx`, `paneld`, `mariadb`, `panel-web` → Critical, alles andere Warnung,
  Thema `unit-failed:<unit>`.
* Anzeige: Spalte „Erreichbarkeit“ auf `/monitoring` (letzter Erfolg,
  Antwortzeit in ms, Fehlschläge) und ein Punkt auf `/sites`. Kein Verlauf in
  V1 — `metrics.log` bleibt unverändert.
* Tests: `Probe`-Trait mit Stub (drei Fehlschläge → Alarm, Erfolg → erledigt),
  `unit-failed` aus einer `systemctl`-Stub-Ausgabe; kein Test öffnet einen
  echten Port.

**Abnahme:** im Sandbox-Profil `kill -STOP` auf nginx → nach drei Läufen steht
der Alarm an, `kill -CONT` → „erledigt“ für die **Site**-Probe; ein `SIGKILL`
auf dieselbe Unit (systemd setzt sie auf `failed`) → `unit-failed:<unit>` wird
gemeldet, `systemctl start` → erledigt. Zwei Signale, zwei Quellen: ein
eingefrorener Prozess bleibt für systemd `active`, das sieht nur die HTTP-Probe;
eine tote Unit sieht nur der `ActiveState`. Auf der VM fährt
`packaging/proxmox/uptime-drill.sh` den Unit-Teil reproduzierbar (kill, warten
auf `failed`, starten, warten auf `active`, inklusive Wiederherstellung per
`trap`); `verify-vm.sh` liest danach `panelctl uptime`. `cargo test` grün.

## 37 — Analytics-Ausbau (`/sites/{slug}/stats`)

Weiterhin nur das Access-Log, weiterhin 8 MiB / 200 000 Zeilen, weiterhin kein
JavaScript.

* `SiteStats` bekommt: `status_classes: [u64; 5]` (1xx–5xx),
  `top_referrers`, `top_agents` (+ `crawler_share` in Prozent),
  `top_not_found` und `unique_visitors: Vec<DayUv>`.
* **Unique Visitors ohne IP-Speicherung:** je Tag ein FNV-1a-Hash über
  `ip + slug + tag`; nur die Menge der Hashes wird gezählt, nichts davon
  verlässt den Prozess. Das steht als Kommentar an der Datenstruktur.
* Ausgabe: je Liste höchstens 10 Zeilen, `skipped` bleibt sichtbar, das
  Zeitfenster 1/7/30 Tage unverändert.
* CSV-Export `?format=csv` für die Tages-Tabelle, serverseitig gerendert,
  `Content-Disposition: attachment`, Felder escapt.
* Tests: Log-Fixture mit Referrern, User-Agents, 404-Pfaden und IPv6; kaputte
  Zeilen; CSV-Escaping (Semikolon, Anführungszeichen, Zeilenumbruch).

**Abnahme:** Seite zeigt die neuen Tabellen und Balken; dieselbe Logdatei
liefert dieselben Summen wie vorher (`requests`, `bytes`, `client_errors`,
`server_errors` unverändert); `cargo test` grün.

## 38 — Integritätsmanifest je Release

* Nach erfolgreichem `DeployCommit` schreibt der Daemon
  `<site_root>/manifests/<release>.json`: SHA-256 je regulärer Datei, sortiert,
  **außerhalb** des Docroots (wird nie ausgeliefert), `0644` root.
* Grenzen: höchstens 20 000 Dateien und 512 MiB; darüber `available: false` mit
  Grund („zu groß für ein Manifest“) statt minutenlanger IO.
* `SiteIntegrity{slug}` vergleicht den aktiven Release über **denselben Jail**
  wie der Dateimanager (`files.rs`): `neu`, `geändert`, `fehlt`. Symlinks werden
  nicht verfolgt.
* Seite `/sites/{slug}/integrity`: Zähler, Tabelle (max. 200 Zeilen), Knopf
  „Manifest neu aufnehmen“ — nur Admin, auditiert als `integrity_accept`. Ohne
  diesen Knopf wäre jede Änderung sofort „erlaubt“ und der Vergleich wertlos.
* Altes Release ohne Manifest → Hinweis „kein Manifest, bitte aufnehmen“.
* Alarm: `integrity:<slug>` bei Abweichung, wenn ein Manifest existiert.
* Tests: Datei ändern/hinzufügen/löschen, Symlink bleibt unverfolgt,
  Manifest-Roundtrip (`write` → `compare` = leer), Zählergrenze.

**Abnahme:** Deploy im Sandbox-Profil erzeugt ein Manifest; eine geänderte
Datei erscheint in der Tabelle; „neu aufnehmen“ leert sie und schreibt einen
Audit-Eintrag; `cargo test` grün.

## Regeln für jeden Punkt

* Oberfläche serverseitig gerendert, kein JavaScript, Icons als Inline-SVG.
* Neue Fähigkeit = typisierte IPC-Operation; `panel-web` schickt nie Kommandos.
* Schreibendes gehört nach `panel-system` (mit Tests), Anzeige nach `routes/`
  plus `view.rs` (Render-Test).
* Kein Panel-Konto, keine `panel.toml`, keine `panel.db` ohne ausdrückliche
  Freigabe (siehe die Betriebsanweisungen des Repositories).
* Doku je Punkt: `README.md`, `docs/ARCHITECTURE.md`, bei neuen Schlüsseln
  `panel.toml.example`, Status hier und in `docs/ROADMAP.md`.
* Abschluss je Punkt: `cargo fmt --check`, `clippy --workspace --all-targets
  -D warnings`, `cargo test --workspace`, CHANGELOG unter `[Unreleased]`,
  WORKLOG-Eintrag, VM-Nachweis.

## Nicht in dieser Welle

* ModSecurity/OWASP CRS oder ein anderes nachgeladenes Regelwerk als root.
* KI-Assistent, Web-Terminal, Mail-Server, Multi-WebServer, App-Store.
* Auto-Fix irgendeiner Härtungs-Prüfung.
* Externe Uptime-Dienste (die Probe bleibt auf Loopback).
* Speichern von IP-Adressen in Auswertungen.
* Unterkonten je Site (Punkt 5 der Empfehlung) — eigener Zuschnitt, erst wenn
  Mehrbenutzerbetrieb das Ziel ist.
* Native Bot-/Referrer-Sperren (Punkt 6) — nach Punkt 38 erneut bewerten.

