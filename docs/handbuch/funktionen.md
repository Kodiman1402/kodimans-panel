# Funktionsübersicht

[← Handbuch](README.md) · [Installation](../../README.md)

Selbst gehostetes Webhosting-Control-Panel in Rust — Sites, nginx-Vhosts,
TLS-Zertifikate und Deploys über eine schlanke Web-Oberfläche. Inspiriert von
aaPanel, aber eine eigenständige Implementierung.

Die Crates heißen weiterhin `panel-*` (`paneld`, `panelctl`); „Kodimans Server Panel“
ist der Produktname in UI, Doku und Metadaten.

**Status: Meilensteine 0 (Fundament) bis 4 (Betrieb/Paketierung) abgeschlossen.**
Die Web-Oberfläche hat Setup-Wizard, Argon2id-Login, serverseitige Sessions in
SQLite, ein sessiongeschütztes Dashboard (nginx, Daemon, Pfade, aktive Sites),
Site-Verwaltung im Browser (anlegen, mit Bestätigungsseite löschen),
Konten-Verwaltung (Passwortwechsel, eigene Sitzungsliste mit Abmelden, Benutzer
anlegen/löschen und Rollen admin/operator/viewer), ZIP- und Git-Deploys pro
Site. TLS gibt es selbstsigniert und über Let's Encrypt (ACME http-01) inklusive
automatischer Erneuerung. Für Ubuntu 24.04 gibt es ein installierbares
Debian-Paket mit zwei gehärteten systemd-Units und getrennten Benutzern.

## Was heute funktioniert

Die Kurzfassung — **jede Route, jedes Limit und jeder Sonderfall steht in
[`docs/FUNKTIONEN.md`](../FUNKTIONEN.md)**, der ausführlichen Liste mit
Befehl und Grenzwert je Punkt. Stand 0.4.10:

* **Fundament:** `paneld` (privilegiert, nur Unix-Socket `0600` + Token, kein
  Netzwerk-Listener, typisierte Allowlist-Operationen, ausgehend nur HTTPS zur
  konfigurierten ACME-Directory) und `panel-web` (unprivilegierte Axum-SSR-UI,
  bindet nur Loopback, TLS gehört vor einen Reverse-Proxy). Drei Profile: `dev`,
  `local-nginx` (macOS), `production` (Ubuntu 24.04).
* **Zugang:** Setup-Wizard, Argon2id-Login, Zwei-Faktor-Anmeldung (TOTP) —
  auf Wunsch **Pflicht für Admins** (`require_2fa_for_admins`),
  Sitzungen in SQLite mit eigener Sitzungsliste, Rollen `admin`/`operator`/
  `viewer`, CSRF-Schutz, Lockout nach Fehlversuchen, API-Tokens
  (`/account/tokens`), Audit-Log mit CSV-Export.
* **Sites und nginx:** Site-CRUD inkl. Bearbeiten, Vhosts atomar schreiben mit
  `nginx -t` und automatischem Rollback, Presets (statisch, SPA, WordPress,
  Laravel), Reverse-Proxy mit Pfadregeln, PHP-FPM-Pool je Site, Weiterleitung,
  Asset-Cache, Rate-Limits, Hotlink-Schutz, `auth_basic`, Node/Python/Go als
  gehärtete systemd-Unit, SFTP-Konten je Site, WordPress-Seite.
* **Website-Schutz je Site:** Methodenfilter (`405`), Sperre für
  Konfigurations- und Sicherungsdateien (`403`), Abweisung von Scan-Werkzeugen
  über eine feste Liste im Binary, WordPress-Härtung im Vhost-Preset.
* **TLS:** selbstsigniert, Let's Encrypt über ACME http-01 mit Erneuerung alle
  sechs Stunden, Import eines eigenen Zertifikatspaars, Zertifikatsübersicht mit
  Restlaufzeit und Warnkachel ab 30 Tagen, **Domain-Ampel**
  (`/sites/{slug}/check`) mit CAA-Präflight vor jeder Bestellung,
  **Certificate-Transparency-Monitor** (`crt.sh`, einmal am Tag, Karte auf
  `/certificates`, Alarm bei fremden Namen).
* **Deploys:** ZIP (gestreamt, im Daemon entpackt) und Git (flach geklont, Token
  oder Deploy-Key, Webhook je Site), Releases mit atomarem `current`-Symlink,
  Rollback per Klick, Retention, Integritätsmanifest je Release, Cron je Site
  mit Exit-Code, Dauer, Überlappungsschutz und Warnung nach zwei Fehlschlägen.
* **Dateien:** Dateimanager je Site (ansehen, herunterladen, bearbeiten,
  `chmod`, umbenennen, löschen mit Papierkorb und Wiederherstellen, hochladen) und
  die eigene Seite `/files`, die den Upload ohne Umweg über die Site anbietet.
  Gelöschtes liegt 14 Tage unter `<site_root>/.trash/`, außerhalb des Docroots.
* **Datenbanken:** MariaDB (Datenbank und Benutzer je Site, Rechte, Dump,
  Restore mit vorheriger Sicherung, Slow-Query-Log, nur lesende SQL-Konsole) und
  PostgreSQL (Cluster-Karte, panel-eigene Datenbanken, Verbindungen, `pg_dump`,
  Restore mit vorheriger Sicherung).
* **Betrieb:** Dashboard mit Last/CPU/RAM/Disk und Warnkacheln, Monitoring mit
  Verlauf und Alarmen, Site-Statistik bis 90 Tage inkl. Unique Visitors und
  **monatlichem Traffic-Kontingent** je Site (Warnung bei 80 % und 100 %), Host-Logs,
  `/system` (Prozesse beenden, Dateisysteme), `/services`, `/update` (Panel und
  Docker per apt), Firewall und Fail2ban inkl. Ping-Schalter und
  Port-Weiterleitung, SSH-Einstellungen, Härtungs-Check mit zwölf Prüfungen,
  Backups lokal und remote (`rclone`, auf Wunsch mit `age` verschlüsselt) samt
  **wöchentlicher Restore-Probe** (Prüfsummen des aktiven Releases, Bericht auf
  `/backups`), Einstellungen und Meldungen (E-Mail/Webhook/Telegram).
* **Schnittstelle:** lesende JSON-API `/api/v1/sites`, `/api/v1/monitoring` und
  `/api/v1/certificates` — dieselben Zahlen wie die Seiten, `Bearer`-Token mit
  Scope `read`, `401`/`403` als `{"error": …}` statt als Loginseite. Für ein
  Dashboard oder einen Cron-Job, ohne HTML zu parsen; einen Schreibweg gibt es
  bewusst nicht.
* **Docker:** [Container-Logs und Katalog](container.md), Container (Start/Stopp/Löschen, Anlegen nur aus Vorlagen), Images,
  Volumes und Netzwerke, Registry-Zugänge, Daemon-Einstellungen, Compose-Stapel
  aus `panel.toml`.
* **`panelctl`:** `doctor`, `ping`, `uptime`, `config`, `render`, `nginx-test`,
  `site apply|remove`, `deploy zip|git`, `release list|activate|remove`,
  `account list|password`, `update status|start|refresh`, `docker …`,
  `service list|start|stop|restart|reload`, `integrity <slug>`,
  `restore-host` (ganzer Host aus dem Backup, drei Stufen),
  `backup-probe [--run]` (letzte Restore-Probe prüfen oder eine starten).
* **Paket:** `.deb` für Ubuntu 24.04 mit zwei gehärteten systemd-Units und
  getrennten Benutzern, signiertes APT-Repository mit älteren Versionen im Pool
  (Rollback per `apt-get install kodimans-panel=<version>`).
