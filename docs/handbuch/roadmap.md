# Roadmap und offene Arbeiten

[← Handbuch](README.md) · [Installation](../../README.md)

Die Feature-Entwicklung läuft in Wellen. Was in welcher Welle steckt und **was
bewusst nicht gebaut wird**, steht mit Begründung in
[`docs/ROADMAP.md`](../ROADMAP.md) — Wellen 1 bis 17 sind umgesetzt, aus Welle 9
fehlen nur noch die bewusst zurückgestellten Punkte 44 und 45; 52 ist in Welle 12
nachgeholt (Code fertig, VM-Abnahme offen). Der Nachzügler 38 aus Welle 8 ist mit
Welle 10 fertig geworden. Was heute offen ist, steht als Abhakliste mit Aufwand,
Einstieg und Reihenfolge in [`docs/OFFEN.md`](../OFFEN.md). Mit **0.4.5** kommen die Buttons für Webseite und Telegram sowie der Hinweis
zum optionalen nginx-Container. Pakete gibt es für AMD64 und ARM64.

Davor **0.4.4**: ein reiner Doku-Schnitt ohne Codeänderung — er zieht die
mitgelieferte README auf den veröffentlichten Stand nach (die 0.4.3 nannte im
Paket noch 0.4.2 als aktuell) und schließt Checkliste und Betriebstagebuch ab.
Davor die 0.4.3, deren Maskottchen im Kopf der Seitenleiste steht — als
PNG-Konstante **im Binary** (`crates/panel-web/src/brand.rs`, `include_bytes!`),
ausgeliefert unter `/brand/icon.png` auch ohne Sitzung, darunter der
Spendenlink zu Ko-fi; ein fehlendes Bild kann es damit nicht geben. Davor die
0.4.2, die die Betriebsvorlagen für Vhost und fail2ban unter
`/usr/share/kodimans-panel/examples` gelegt hat — dort, wo auch Basisimages sie
sehen —, den alten Pfad `/usr/share/doc/kodimans-panel/examples` als relativen
Symlink nachzieht und die `paneld`-Unit fehlende `ReadWritePaths` vertragen
lässt, sodass ein Image ohne `/etc/mysql` nicht mehr mit `226/NAMESPACE`
scheitert. Davor die 0.4.1 mit der Ein-Befehl-Installation (`install.sh`), die
0.4.0 mit Welle 26 (Papierkorb für Dateien, Prozess-Limits) und die 0.3.8/0.3.9
mit den Wellen 24 und 25 sowie dem Fix an der Restore-Probe. Was sich geändert
hat, steht in [`CHANGELOG.md`](../../CHANGELOG.md):

| Welle | Inhalt | Stand |
|-------|--------|-------|
| 1 (0.1.17) | Dienste, Statistik je Site, Dateien (lesend), PHP je Site, Verzeichnisschutz, Host-Logs | fertig |
| 2 (0.1.18) | Monitoring, Fail2ban, Datenbanken, Cron, Proxy-Optionen, Meldungen, Einstellungen, API-Tokens | fertig |
| 3 (0.2.x) | Projekte (Node/Python/Go), WordPress light, Remote-Backups, SFTP-Konten, Container | fertig |
| 4 (0.2.x) | Dump einspielen, Rechte je Datenbank-Benutzer, Query-Kill, Slow-Query-Log, SMTP | Punkte 20–24 fertig |
| 5 (0.2.6) | Weiterleitung/Hotlink-Schutz, `/system`, schreibender Dateimanager | Punkte 25–28 fertig |
| 6 (0.2.7) | Docker-Images, Compose-Stapel | Punkte 29–31 fertig |
| 7 | Rate-Limits je Site, SQL-Konsole (lesend), Pfadregeln im Reverse-Proxy | Punkte 32–34 fertig |
| 8 | Härtungs-Check `/security`, Uptime und Service-Health, Analytics-Ausbau, Integritätsmanifest je Release | Punkte 35–38 fertig — Plan in [`docs/PLAN-WELLE-8.md`](../PLAN-WELLE-8.md) |
| 9 | Docker-Auslastung und Inventar, Speicherbelegung, Registry-Zugänge, Daemon-Einstellungen, IP-Regel ohne Port | Punkte 39–43 fertig; 44/45/52 zurückgestellt |
| 10 | Statistik-Verlauf, Advanced Website Protection, SSH, WordPress-Härtung, Datei-Upload und `chmod` | Punkte 47–51 fertig — Plan in [`docs/PLAN-WELLE-10.md`](../PLAN-WELLE-10.md) |
| 11 | Content-Security-Policy je Site, PHP-Erweiterungen, Netz-Diagnose `/net` | Punkte 53–55 fertig; Punkt 52 an Welle 12 weitergereicht |
| 12 | Ping-Schalter und Port-Weiterleitung (`/firewall`) | Punkt 52 fertig (Code), VM-Abnahme offen — [`docs/ABNAHME-ICMP-DNAT.md`](../ABNAHME-ICMP-DNAT.md) |
| 13 | PostgreSQL als zweite Engine (lesend, dann schreibend) | Teil 1 und 2 fertig; der Restore folgte mit Welle 23, die Engine-Wahl je Site mit Welle 24; MongoDB offen |
| 14 | Änderungsverlauf je Site, Host-Wiederaufbau aus dem Backup | fertig (Code); VM-Abnahme offen |
| 15 | Domain-Ampel und CAA-Präflight (`/sites/{slug}/check`) | fertig (Code); VM-Abnahme gegen echtes DNS offen |
| 16 | Cron-Gesundheit je Job (`flock`, Start-/Endmarker, Alarm) | fertig (Code); VM-Abnahme mit echtem cron offen |
| 17 | Traffic-Kontingent je Site (Monatssumme, Warnung bei 80 %/100 %) | fertig (Code); VM-Abnahme mit echtem Traffic offen |
| 18 | Restore-Probe (wöchentlich, Prüfsummen des aktiven Releases, Alarm) | fertig; auf der Test-VM abgenommen (`acceptance-wave18.sh`, `verify-waves.sh`) |
| 19 | Remote-Kopien verschlüsseln (`age`, `[backup] age_recipient`) | fertig (Code); VM-Abnahme mit echtem Ziel offen |
| 20 | Zweiter Faktor als Pflicht für Admins (`require_2fa_for_admins`) | fertig (Code); VM-Abnahme offen |
| 21 | Certificate-Transparency-Monitor (`crt.sh`, Karte auf `/certificates`) | fertig (Code); VM-Abnahme mit Netz offen |
| 22 | Schreibgeschützte JSON-API v1 (`/api/v1/{sites,monitoring,certificates}`) | fertig (Code); VM-Abnahme offen |
| 23 | PostgreSQL-Restore (Upload, Sicherung vorher, `psql` auf stdin) | fertig (Code); VM-Abnahme offen |
| 24 | Engine-Wahl je Site (Feld „Datenbank-Engine“, `sites.database_engine`, `/databases` entscheidet) | fertig (Code); VM-Abnahme offen |
| 25 | PostgreSQL-Anlegen ist wiederholbar (`WHERE NOT EXISTS` + `\gexec`, `ALTER ROLE` setzt das Passwort) | fertig; auf der Test-VM abgenommen (`acceptance-postgres-idempotent.sh`) |

Außerhalb der Wellen kam der **Import eines eigenen Zertifikats** dazu: ein
Formular auf `/sites/{slug}/certificate`, der Request `CertificateImport`, der
vierte TLS-Zustand `imported` und Migration 0013 (die Tabelle `sites` wird neu
gebaut, weil SQLite eine CHECK-Bedingung nicht ändern kann). Der Punkt stand in
[`docs/OFFEN.md`](../OFFEN.md) als Lücke; fertig ist er bis auf die Abnahme mit
einem echten Zertifikat auf der Test-VM — der Prüfplan steht in
[`docs/ABNAHME-ZERTIFIKAT-IMPORT.md`](../ABNAHME-ZERTIFIKAT-IMPORT.md).

Davor, als Historie:

1. **Phase 1** – `panel-web`: Wizard, Login, Sessions, SQLite-Migrationen,
   Site-CRUD inkl. Bearbeiten (`/sites/{slug}`), Logs je Site
   (`/sites/{slug}/logs`), Zertifikatsstatus (`/certificates`,
   `/sites/{slug}/certificate`) sowie Konten (Passwortwechsel,
   Sitzungsliste, Rollen und Benutzerverwaltung) sind fertig.
2. **Phase 2** – Let's Encrypt (ACME http-01) inkl. Konto-Verwaltung,
   Bootstrap-Vhost, Hintergrund-Erneuerung und External Account Binding
   (`acme_eab_kid`/`acme_eab_hmac` für ZeroSSL, Google Trust Services und
   interne CAs) sind fertig. Dazu seit 0.3.5: die Kontoadresse eines
   bestehenden Kontos ändern und Wildcards über **dns-01** (Panel zeigt die
   TXT-Records, ein Mensch trägt sie ein — solche Paare erneuert `paneld`
   bewusst nicht selbst). Offen sind eine feinere Retry-/Rate-Limit-Steuerung
   und eine Provider-Anbindung, die dns-01 automatisch erneuert.
3. **Phase 3** – ZIP-Upload inkl. Streaming zum Daemon, Zip-Slip-Schutz,
   Release-Aktivierung, Deploy-Historie, Rollback auf ein älteres Release per
   Klick, das Löschen einzelner Releases (aktives Release geschützt) und
   Git-Pull mit Webhook inkl. privater Repositories (Zugangstoken) und
   Submodules sind fertig; der Webhook-Body lässt sich per Secret signieren
   (`X-Hub-Signature-256`, `X-Gitea-Signature`, `X-Gitlab-Token`). Seit 0.1.14
   dazu `ssh://` über Deploy-Keys: Host-Allowlist, gepinnte `known_hosts`,
   `panelctl git key|trust`.
4. **Phase 4** – Audit-Log-UI (Filter nach Benutzer/Aktion/Freitext, Paging,
   Zugriff für `admin`/`operator`), Betrieb unter getrennten Benutzern (Gruppe
   für Socket/Token, eigene DB für die UI, `Secure`-Cookie hinter dem Proxy),
   `panelctl account password` als Weg zurück ohne Sitzung, die
   Ubuntu-24.04-Paketierung (Debian-Paket, zwei gehärtete systemd-Units,
   Smoke-Test, Installationsanleitung), die Backup-Übersicht mit
   Start-per-Klick (`/backups`), der CSV-Export des Audit-Logs (`/audit.csv`)
   und die optionale Audit-Retention (`audit_keep_days`) sind fertig. Dazu das
   signierte APT-Repository (`packaging/apt/`, inklusive Selbsttest in CI);
   offen ist dort nur das Veröffentlichen unter einer festen Host-Adresse — eine
   Betriebsaufgabe, kein Code.
5. **Phase 5 (0.1.8)** – die aaPanel-Lücken sind geschlossen:
   - **PHP-FPM je Site**: eigene Pool-Datei pro Site unter
     `/etc/php/<version>/fpm/pool.d/<slug>.conf` mit eigenem Socket
     (`/run/php/<slug>.sock`), `open_basedir` auf das Site-Verzeichnis,
     `disable_functions` für Shell-Aufrufe. Der Vhost bekommt eine
     `fastcgi_pass`-Location; ohne PHP bleibt es bei `return 404` für `.php`.
   - **Backup-Restore**: Zurückspielen in ein *neues* Release, `nginx -t`
     vorher, dann Symlink tauschen — nie in das laufende Release hinein.
   - **Monitoring**: CPU, RAM, Disk und Load aus `/proc` auf dem Dashboard,
     Warnkacheln aus vorhandenen Daten (Zertifikat läuft ab, letztes Backup
     alt, Sites im Status `error`) sowie Security-Header.

### Offen

Die Abhakliste mit Aufwand, Einstieg und Reihenfolge steht in
[`docs/OFFEN.md`](../OFFEN.md); hier die Kurzfassung. Diese Punkte sind
bewusst zurückgestellt — jeweils mit Begründung im „Nicht enthalten“-Satz der
Welle in [`docs/ROADMAP.md`](../ROADMAP.md):

* **Zertifikate**: dns-01 für Wildcards ist gebaut und abgenommen (TXT-Records
  von Hand), und seit dem 5.12.2026 setzt und räumt das Panel sie selbst, wenn
  `[dns]` in `panel.toml` einen Anbieter nennt — gebaut ist Cloudflare, weitere
  Anbieter (Route53, Hetzner, INWX …) brauchen je ein eigenes Modul und einen
  Lauf gegen die echte API. Offen ist außerdem eine feinere
  Retry-/Rate-Limit-Steuerung.
* **WordPress**: Installation und Updates aus dem Panel, Staging-Klon. Ein
  Update schreibt ins Release und gehört damit in einen Deploy.
* **Datenbanken**: PostgreSQL ist als panel-eigene Engine gebaut (anlegen,
  Passwort, löschen, Tabellen, Dump, Restore mit vorheriger Sicherung); seit
  Welle 24 trägt jede Site ihre Engine (`database_engine`, Feld im Site-Formular)
  und „Datenbank anlegen“ auf `/databases` geht den passenden Weg. Anlegen ist
  seit Welle 25 auf beiden Engines wiederholbar — Rolle und Datenbank entstehen
  nur, wenn sie fehlen, das Passwort gilt danach — ein zweiter Klick ist eine
  Reparatur. Offen ist MongoDB. Die SQL-Konsole je Datenbank ist gebaut — nur
  lesend.
* **System**: `ping` und `traceroute` sind mit der Netz-Diagnose (`/net`)
  gebaut, der `rlimit`/OOM-Blick auf einzelne Prozesse mit Welle 26: `/system`
  nennt je Zeile das harte Datei- und Prozess-Limit und den `oom_score`.
  Offen bleibt ein Eingriff dorthin (ein Limit setzen wäre ein `prlimit` als
  root über ein Formular).
* **Docker**: `exec` in einen Container, eigene Netzwerke **anlegen** und eine
  freie Compose-Datei aus dem Browser — heute wird sie aus `docker_stacks`
  **erzeugt**. Ein YAML-Dokument zu prüfen heißt, `privileged`, `network_mode:
  host`, `cap_add`, `devices` und jeden Bind-Mount zu kennen; ein vergessener
  Schlüssel wäre root über ein Formular. Wer das braucht, schreibt die Datei
  auf der Shell. Volumes und Netzwerke werden gelesen, nicht verwaltet:
  `docker volume rm` und `prune` sind der eine Klick, nach dem nichts mehr
  nachzuvollziehen ist, und `daemon.json` (Spiegel, Log-Rotation, cgroup-Treiber)
  gilt für jeden Container auf dem Host.
* **Betrieb**: Auswertung mit GoAccess. Das Integritätsmanifest pro Release ist
  mit Punkt 38 gebaut und auf `/sites/{slug}/integrity` sichtbar, die
  Restore-Probe mit Welle 18 auf `/backups`.


Bewusst nicht geplant: Mailserver, unverschlüsseltes FTP (SFTP-Konten je Site
gibt es), Web-Terminal, Code-Editor mit Vorschau, KI-Assistent, App-Store mit
Fremdinstallern, Multi-WebServer.
