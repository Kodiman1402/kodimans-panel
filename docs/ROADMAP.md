# Roadmap

Was seit 0.1.16 gebaut wurde, in der Reihenfolge, in der es gebaut wurde. Die
Liste ist der Abgleich mit aaPanel (Feature-Seite und
<https://docs.aapanel.com/>) vom 1.12.2026: links das, was dort fehlt oder
besser ist, rechts die Umsetzung in dieser Codebasis.

**Stand:** Welle 1, 2 und 3 sind umgesetzt (19 Punkte), Welle 4 ist vollständig:
Restore (Punkt 20), Rechte je Datenbank-Benutzer (Punkt 21), Query-Kill
(Punkt 22), Slow-Query-Log (Punkt 23) und SMTP als eigener Kanal (Punkt 24).
Welle 5 hat die Lücken aus dem Abgleich geschlossen (Punkte 25–28: Weiterleitung
und Hotlink-Schutz, `/system`, schreibender Dateimanager, Doku), Welle 6 die letzte
Docker-Lücke (Punkte 29–31: Images, Compose-Stapel, Doku). Welle 7 nimmt die drei
Reste, die ohne Architekturbruch gingen (Punkte 32–34: Rate-Limits je Site,
SQL-Konsole nur lesend, Pfadregeln im Reverse-Proxy). Welle 8 (35–38) schließt
Sicherheit und Betrieb, Welle 9 (39–43) den zweiten Docker-Abgleich, Welle 10
(47–51) den Betriebs-Zuschnitt aus Verlauf, Schutz und SSH.
Der Stand liegt als **0.4.1** vor (6.12.2026): die Ein-Befehl-Installation
liegt im Repository (Ein-Zeiler auf der Startseite des APT-Repos, bytegleich mit
dem Tag: Systemprüfung, Fingerprint-Vergleich, Vhost, TLS, ufw, Timer,
`/healthz`; ohne Terminal wird nichts geschrieben), und `panelctl account
password` fragt vor dem Reset nach. Davor **0.4.0**: der Dateibrowser hat einen
Papierkorb (14 Tage, Wiederherstellen), die Prozessliste auf `/system` zeigt
die `rlimit`s und den `oom_score`, und ein `apt purge` lässt die Zertifikate
stehen, die ein Vhost noch nennt, statt die Website zu brechen (Welle 26).
Davor **0.3.9** (6.12.2026): die Restore-Probe hält echte
`tar`-Backups nicht mehr für einen Angriff — sie verbot jeden
Verzeichniseintrag und damit **jedes** von `panel-backup` erzeugte Archiv —,
jeder Start der Probe steht im Journal (bisher nur der Wochen-Lauf), und
[`../packaging/proxmox/acceptance-wave18.sh`](../packaging/proxmox/acceptance-wave18.sh)
fährt die Abnahme der Welle 18 auf dem Host. Davor **0.3.8** (5.12.2026):
„Datenbank anlegen“ fragt jetzt
die Engine der Site statt der Seite (Welle 24 — die Wahl steht im Site-Formular,
reist als `SiteSpec::database_engine` zum Daemon und landet im
Änderungsverlauf), und PostgreSQL legt Rolle und Datenbank so an, dass ein
zweiter Klick **repariert** statt mit 422 zu scheitern (Welle 25) — samt der
fehlenden `CAP_SETUID`-Umgebungsfähigkeit, die bis 0.3.7 jede PostgreSQL-Seite
mit „runuser: cannot set user id“ beantwortete. Dazu der Nachschnitt an der
README im `.deb` (auch die Prosa-Form `docs/ARCHITECTURE.md` wird beim Stagen
gekürzt) und die zwei Befunde aus dem Abnahmelauf: `smoke-test.sh` hängt
`audit_keep_days` nicht mehr blind an, und der Testhelfer `start_daemon` räumt
einen liegen gebliebenen Socket weg.
Davor **0.3.7** (5.12.2026): das README im `.deb` verliert
seine toten `docs/`-Verweise (`build-deb.sh` schreibt sie beim Stagen zu
Code-Text um), ein `# target:` gehört wieder zu genau einer Cron-Aufgabe, und
die Upload-Register halten höchstens 32 offene Vorgänge.
Davor **0.3.6** (5.12.2026): Wellen 7 bis 10 in einem Schnitt,
dazu der Patch am SSH-Speichern (`/etc/ssh` fehlte in `ReadWritePaths`), der
CI-Nachlauf für den öffentlichen 0.3.1-Stand (Hotlink-Test gegen den Reload
gehärtet, `SC2015` in `acceptance-web.sh`), die Startseite des APT-Repositorys
aus einer Vorlage, der Nachschnitt, mit dem das `.deb` wieder seine eigene
Version mitbringt, der PHP-Erweiterungs-Lauf über `systemd-run` (Punkt 54),
weil der Daemon seine eigene Sandbox nicht verlassen kann, und zuletzt der
Upload: eine eigene Seite `/files` mit eigenem Menüpunkt, die bis zu 20 Dateien
je Vorgang annimmt (bis 0.3.5 trug das Formular unter
`/sites/<slug>/files` genau ein `file`-Feld, und verlinkt war es nirgends).
Davor **0.2.7**, die erste Version mit derselben Nummer in `Cargo.toml` und im
Paket (bis 0.2.6 liefen Paketnummer und `panelctl --version` auseinander), also
0.2.2 plus Paket-Updates, `panelctl` für Updates/Dienste/Container und Welle 5.
Auf der Test-VM ist 0.2.7 für `/update`, den Dienst-Katalog,
Container aus einer Vorlage sowie Wellen 5 und 6 durchgespielt (2.12.2026:
Assistent, `/system`, Dateimanager, vhost-Formular, Images und Compose-Stapel);
dabei fielen zwei Fehler auf, die in 0.2.7 behoben sind. Am 3.12.2026 kam der
zweite VM-Durchlauf dazu (`smoke-test.sh` grün — inklusive
Integritätsmanifest; `verify-vm.sh` 44 Prüfungen/0 Fehler mit echten
`docker inventory`- und `docker df`-Zeilen; `uptime-drill.sh`; anonyme
Routenprüfung der drei Docker-Seiten). Er fand einen Anzeigefehler — fremde
`log-opts` wurden beim Lesen von `daemon.json` nicht benannt —, der behoben und
auf der VM gegengeprüft ist (siehe das Betriebstagebuch im internen
Repository). Welle 10
(47–51) ist mit `cargo test` abgedeckt, aber noch nicht auf der VM
durchgespielt; das braucht Traffic, einen `sshd`-Reload und einen Browser.
Für die drei Abnahmewege, die nur eine angemeldete Sitzung brauchen, gibt es
seit dem 3.12.2026 `packaging/proxmox/acceptance-web.sh` (Registry-Login und
-Logout, Daemon-Einstellungen mit und ohne Änderung, Firewall-Regel ohne Port) —
ein Aufruf mit dem Passwort aus einer Datei statt Klicken. Der erste echte Lauf
auf der VM brachte fünf Fehlschläge, die alle im Prüfskript lagen (CSRF-Token aus
dem Cookie-Jar statt aus dem Formular, leerer `<select>`-Wert als „fehlt"
gelesen, `400` des CSRF-Wächters als inhaltliche Ablehnung gewertet); nach der
Korrektur ist der Lauf gegen einen Nachbau des Panels 20/0 grün, und ein
absichtlich kaputter Token erzeugt benannte Fehlschläge statt falscher `ok`s.
Der zweite VM-Lauf war 20/21 grün: Registry-Login/-Logout (`422` bzw. `303`),
Daemon-Einstellungen (ungültige Größe `422`, unverändertes Speichern
`ok=unchanged`, kein Neustart von `docker.service`) und die portlose
Firewall-Regel (angelegt, gelistet, entfernt) sind damit belegt. Der eine
Fehlschlag war erneut der Listencheck, nicht das Panel — `ufw status` war sauber;
die Prüfung hängt jetzt an der Regelzeile selbst statt an der Adresse.
Der dritte VM-Lauf ist **21/21 grün** (`/root/acceptance-2026-12-03-3.log`):
alle drei Abnahmewege bestanden, `docker` lief danach seit dem Vortag
(`ActiveEnterTimestamp` unverändert), `ufw` und `/etc/ufw/user.rules` ohne Rest
der Testregel. Die Web-Abnahme ist damit vollständig: sechs Läufe, der letzte mit
**68/68** (`/root/acceptance-2026-12-03-6.log`), nachdem `0.3.1` `/etc/ssh` in
`ReadWritePaths` der Unit nachgetragen hat.
Der Release-Stand **0.3.2** ist auf derselben VM gebaut und installiert
(Smoke-Test grün inklusive `integrity manifest` und `ssh wiring`, `verify-vm.sh`
45 Prüfungen/0 Fehler, `uptime-drill.sh` mit `active` → `failed` → `active`);
0.3.2 ändert am Paket nichts gegenüber 0.3.1, nur Test und Werkzeug.
Einzelheiten im Betriebstagebuch.
Was danach bewusst offen bleibt, steht unten unter „Offen — bewusst
zurückgestellt“, was gar nicht geplant ist, darunter.

Regeln für alle Punkte:

* Die Oberfläche bleibt serverseitig gerendert. Kein JavaScript, keine
  statischen Dateien, Icons als Inline-SVG.
* Jede neue Fähigkeit ist eine typisierte Operation in `panel-ipc`: `paneld`
  prüft Pfade, Namen und Grenzen selbst, `panel-web` schickt nie Kommandos.
* Was schreibt, gehört in `panel-system` (mit Tests), was anzeigt, in
  `routes/` plus `view.rs` (Rendering-Tests).
* Panel-Konten, `panel.toml` und `panel.db` werden nie ohne ausdrückliche
  Freigabe angefasst (siehe die Betriebsanweisungen des Repositories).

## Welle 1 — Alltag schließen (0.1.17) — **alle Punkte fertig**

| # | Feature | Umsetzung | Status |
|---|---------|-----------|--------|
| 1 | **Dienste** (`/services`) | `ServiceList`, `ServiceAction{unit,action}` mit fester Allowlist im Daemon (`nginx`, `paneld`, `panel-web`, `mariadb`, `fail2ban`, `cron`, installierte `php*-fpm`); eine `systemctl show`-Abfrage je Seitenaufbau, Status/letzter Start/RAM/Neustarts je Unit, Start/Stopp/Neustart/Reload nur für Admins | fertig |
| 2 | **Statistik je Site** (`/sites/{slug}/stats`) | `SiteStats{slug,days}`: `paneld` liest das Access-Log (letzte 8 MiB / 200 000 Zeilen) und zählt Requests/Tag, 4xx/5xx, Bytes und Top-Pfade; das Fenster 1/7/30 Tage ist eine Whitelist im Web, der Daemon klemmt nur. Anker ist der jüngste Tag im Log, nicht heute — eine stille Site zeigt so ihr letztes aktives Fenster statt einer Nulllinie. Tages- und Pfadtabelle plus KPI-Karten, Fehlerbalken als CSS-`width`, kein JavaScript | fertig |
| 3 | **Dateimanager lesen** (`/sites/{slug}/files`) | `SiteFiles{slug,path}`, `SiteFilePreview`, `SiteFileChunk`: Jail auf das Verzeichnis des aktiven Releases (`normalize` wirft `..` und absolute Pfade weg, der Docroot muss canonicalisiert im Site-Verzeichnis liegen, jede Komponente wird per `symlink_metadata` geprüft), Symlinks werden **angezeigt, aber nicht verfolgt**, Verzeichnisse auf 2000 Einträge gekürzt, Vorschau auf 256 KiB Text (Binärdateien werden erkannt) und Download über eine Chunk-Schleife (512 KiB) mit `eof` und `MAX_UPLOAD_BYTES`-Obergrenze. Nur Admin/Operator — ein Release enthält `.env` und Schlüssel. Kein Schreiben, kein Umbenennen, kein Löschen | fertig |
| 4 | **PHP je Site** (`/sites/{slug}/php`) | `PhpSettings{slug,version}`, `PhpSave{slug,version,settings}`: fünf Tunables (`memory_limit`, `upload_max_filesize`, `post_max_size`, `max_execution_time`, `pm.max_children`) plus `display_errors`; `open_basedir`, `disable_functions` und der Socket bleiben generierte Isolation und sind **kein** Feld. Grenzen prüft der Daemon (`PhpSettings::MEMORY_MIN_MB` …), das Web prüft nur „ist eine Zahl" und rendert eine Ablehnung mit den getippten Werten bei `422`. Version leer = die Version mit Pool | fertig |
| 5 | **Verzeichnisschutz** (`/sites/{slug}/protect`) | `ProtectStatus`, `ProtectEnable{slug,realm}`, `ProtectDisable`, `ProtectUser{slug,name,password}`, `ProtectRemoveUser`: `auth_basic` plus bcrypt-`htpasswd` (`0600`) je Site, Realm änderbar, letzter Benutzer nicht entfernbar. Jede Mutation antwortet mit dem vollen Zustand; das Panel auditiert Name und Realm, **nie** das Passwort. `Protector::clear` räumt Include und `htpasswd` beim Löschen der Site mit ab | fertig |
| 6 | **Logs** (`/logs`) | `HostLog{source,lines}` statt `SystemLogs{unit,lines}`: eine Quelle je Seite, `paneld`/`panel-web` über `journalctl`, dazu `nginx`, `auth`, `syslog`, `fail2ban` aus Dateien mit Kandidatenliste (Debian/RHEL). Ein unbekannter Quellenname ist ein Validierungsfehler, kein Rückfall; der Umschalter entsteht aus der Antwort des Daemons, damit eine fehlende Quelle gar nicht als Link erscheint | fertig |

## Welle 2 — Komfort und Betrieb (0.1.18 …) — **alle Punkte fertig**

| # | Feature | Skizze |
|---|---------|--------|
| 7 | **Monitoring mit Verlauf und Alarmen** (`/monitoring`) — **fertig** | `MetricsHistory{hours}`: `paneld` misst jede Minute Last/CPU/RAM/Disk (`monitor::collect`) und hängt eine Zeile an `<root>/metrics.log` (append-only, 30 Tage, stündliches Prunen per Rewrite — 43 200 Zeilen ≈ 2 MiB, ein linearer Scan schlägt hier jede Datenbank); die Antwort ist auf ≤ 360 Punkte je Graph aggregiert. Vier Inline-SVG-Graphen plus KPI-Karten und Messtabelle; Fenster 1 h/24 h/7 d/30 d als Whitelist. Alarme (`cpu-high`, `memory-high`, `load-high`) brauchen drei Messungen in Folge und fallen erst fünf Prozentpunkte unter die Grenze zurück; sie laufen als Topics in die bestehende `notify`-Pipeline, Schwellen über `monitor_*` in `panel.toml` |
| 8 | **Datenbank-Ausbau** — **fertig** (ohne Restore) | Detailseite `/databases/{slug}`: `DatabaseTables` liest `information_schema.TABLES` (`TABLE_ROWS` als Schätzung, `DATA_LENGTH`, `INDEX_LENGTH`) und zeigt Größen menschenlesbar; `DatabaseProcesses` liest **alle** Verbindungen des Servers (`information_schema.PROCESSLIST`), weil eine blockierte Abfrage oft auf eine Sperre anderswo wartet. `DatabaseDump` ruft `mysqldump --single-transaction --skip-lock-tables --no-tablespaces` über `database_dump_bin` und liefert das Skript als Download (`<db>.sql`), verweigert ab 16 MiB mit dem Shell-Befehl statt eines abgeschnittenen Files; jeder Download steht als `database_dump` im Audit. Lesen und Dump nur für Writer (die Seite zeigt ohnehin Zugangsdaten). Restore/Upload, Rechte je DB-Benutzer, Query-Kill und Slow-Query-Log folgten in Welle 4 (Punkte 20–23) | fertig |
| 9 | **Proxy-Ausbau** — **fertig** (ohne Pfad-Upstreams) | `panel_core::VhostOptions{websocket, assets_cache, max_body_mb, timeout_secs}` als ein Objekt: reist als JSON in `sites.vhost` (Migration 0009), geht als ein Feld über IPC, hat genau eine `validate` (`MAX_BODY_MB = 4096`, Timeout 5–3600 s). `websocket` ist **standardmäßig an** (Upgrade-Header sind für Upstreams ohne WS harmlos, ein vergessenes Häkchen bricht jede Live-Aktualisierung; entspricht dem bisherigen Verhalten). Rendering: `client_max_body_size`, `location ~* \.(css|js|…)$ { expires 7d; Cache-Control immutable }` nur auf Wunsch, `proxy_read_timeout`/`proxy_send_timeout`; ohne `websocket` werden `Upgrade`/`Connection` ausdrücklich geleert. Security-Header (nosniff, X-Frame-Options, Referrer-Policy, HSTS bei TLS) waren schon da. Formular mit Checkboxen und zwei Zahlenfeldern, Entwurf bleibt bei 422 erhalten. **Nicht enthalten**: mehrere Upstreams mit Pfadregeln, CSP | fertig |
| 10 | **Cron-Ausbau** — **fertig** | Zwei Dateien statt einer: der Site-Cron (`/sites/{slug}/cron`, läuft als `web_user` in `current`) und der **System-Cron** (`/cron`, `<cron_dir>/kodimans-system`, läuft als `root`, nur Admins). Job-Typen im System-Cron: `shell` (validierter Befehl), `dump` (`mysqldump --single-transaction` der aus dem Slug abgeleiteten Datenbank nach `<root>/dumps/<db>-<datum>.sql`) und `backup` (`systemctl start panel-backup.service`). **Letzte Läufe mit Exit-Code**: jede gerenderte Zeile hängt `; echo "kodimans-exit=$? <ISO> <name>" >> <log>` an, `CronRuns`/`SystemCronList` lesen das Log zurück (höchstens 50 Zeilen, UTC-Zeitstempel). Metadaten (`# job:`, `# kind:`, `# target:`) stehen als Kommentar in der Datei, die Cron-Zeile bleibt ausführbar; `parse(render(jobs)) == jobs` ist getestet | fertig |
| 11 | **Fail2ban** (`/fail2ban`) — **fertig** | `JailReport{available,note,jails}` mit `JailStatusReport{name,on,configured,zähler,banned_ips,banned_truncated,note}`: Jail-Namen kommen aus der Konfiguration (`jail.conf` → `jail.local` → `jail.d/*.conf`, spätere Datei gewinnt) **und** aus `fail2ban-client status`, damit ein ausgeschaltetes Jail wieder einschaltbar bleibt; Zähler und `Banned IP list` (gekürzt bei 200) aus `status <jail>`. Mutationen `JailBan`/`JailUnban`/`JailToggle` validieren Jail-Namen (`[A-Za-z0-9._-]`, kein führendes `-`) und Adresse (`IpAddr`, keine CIDR-Bereiche) und antworten mit dem frischen Bericht. Fehlender Client oder gestoppter Dienst = Zustand `available:false` + Grund, kein Fehler. Nur lesen für alle Konten, Sperren/Schalten nur Admin, im Audit als `jail_ban`/`jail_unban`/`jail_toggle` | fertig |
| 12 | **Ereignis-Benachrichtigungen** (`/notifications`) — **fertig** (Telegram/Webhook/E-Mail) | Dritter Kanal **Telegram** (`Transport::telegram` postet `chat_id` + `text@-` per `curl --data-urlencode` gegen die Bot-API; Token und Chat gelten nur zusammen, `label()` zeigt `bot<id>:… chat …`, Fehlertexte ersetzen den Token durch `<token>`). **Abos je Ereignisklasse**: `EventClass::{Certificate, Backup, Monitor, Site, Access, Other}` mit Präfix-Mapping (`cert:demo` → Certificate, `disk`/`cpu-high` → Monitor, `login-*` → Access); `notify_events` leer = alles, nicht abonnierte Klassen werden in `plan` verworfen, `Other` geht **immer** raus. Seite `/notifications` (nur Admin) zeigt Kanäle, offene Themen (`NotifyStatus`), Zustellfehler und das Testformular; `NotifySettings::write` schreibt `notify_*` in `panel.toml` (Kommentare bleiben) und `Request::NotifyReload` baut den Notifier im **laufenden** paneld neu — schlägt der Reload fehl, ist die Datei trotzdem geschrieben und die Seite sagt es. Audit `notify_save` (ohne Zugangsdaten, nur „gesetzt“). E-Mail geht über `sendmail` oder — seit Punkt 24 — über `msmtp -a <account> -t` | fertig |
| 13 | **Panel-Einstellungen** (`/settings`) — **fertig** | `panel_system::Settings` (toml_edit) schreibt `listen`, `session_hours`, `password_min_len`, `allowed_networks`, `audit_keep_days`, `timezone` **atomar** (`<file>.toml.tmp` + `rename`, 0640) und lässt Kommentare und fremde Schlüssel stehen; ein neues File bekommt den `profile`-Schlüssel mit. Werte mit sofortiger Wirkung liegen in `AppState.policy` (`RwLock<Policy>`): Sitzungsdauer (Cookie-`Max-Age` + `sessions.expires_at`), Passwort-Mindestlänge (`panel_core::validate_password_with`, Untergrenze 8 bleibt hart) und der **Adressfilter** als Middleware (`/healthz` ausgenommen; eine unbekannte Peer-Adresse wird abgelehnt, sobald ein Filter gesetzt ist). `listen`, `audit_keep_days` und `timezone` brauchen einen Neustart — die Seite schreibt das an jedes Feld (`TZ` + `tzset()` beim Start). Nur Admin, Audit `settings_save` | fertig |
| 14 | **API-Token** (`/account/tokens`) — **fertig** | Migration 0008 `api_tokens(id, user_id, name, hash, scopes, created_at, last_used_at, expires_at)`; gespeichert ist nur der **SHA-256**, der Token (`kp_` + 256 Bit) wird genau einmal angezeigt. Auth über `Authorization: Bearer`: `state::session` bevorzugt den Header, `Session.token: Option<TokenAuth>` trägt die Scopes, `can_write`/`is_admin` prüfen Scope **und** Rolle, `csrf_exempt` überspringt den Double-Submit, unbekannte/abgelaufene Tokens antworten Maschinen mit `401` statt eines Login-Redirects. Scopes `read`/`write`/`admin` werden beim Anlegen auf `Scope::ceiling(role)` geklemmt (`read` ist immer dabei), Laufzeit optional (max. 1825 Tage), `last_used_at` wird bei jedem Aufruf gestempelt. Admins sehen **alle** Tokens und widerrufen fremde; Audit `api_token_create`/`api_token_revoke` (nie der Token) | fertig |

## Welle 3 — eigene Meilensteine (0.2.x) — **alle Punkte fertig**

| # | Feature | Skizze |
|---|---------|--------|
| 15 | **Node/Python/Go-Projekte** (`/sites/{slug}/project`) — **fertig** | `panel_core::AppProject{runtime, version, command, env, port}` (JSON in `sites.project`, Migration 0010, genau eine `validate`: druckbares ASCII ohne `%`, Port 1024–65535, max. 32 Env-Variablen, `PORT` kommt aus dem Portfeld). `panel_system::project::ProjectInstaller` rendert `kodimans-<slug>.service` (WorkingDirectory = aktives Release, `User`/`Group` = `web_user` sonst `DynamicUser`, `ProtectSystem=strict` + `ReadWritePaths=<site_root>`, `CapabilityBoundingSet=`, `SystemCallFilter=@system-service`, **ohne** `MemoryDenyWriteExecute` — V8 braucht W+X), schreibt atomar, `daemon-reload` → `enable` → `restart` mit Rollback, Port-Probe im Status. Speichern verdrahtet den Vhost (`SiteKind::ReverseProxy` auf `127.0.0.1:<port>`) in der Reihenfolge Unit → Vhost; jeder Deploy startet die Unit neu, `SiteRemove` löscht sie mit. Seite mit Zustand/PID/Neustarts, Journal (`journalctl`), Start/Stopp/Neustart/Entfernen | fertig |
| 16 | **WordPress-Toolkit light** (`/sites/{slug}/wordpress`) — **fertig** | `panel_system::wordpress::WordPress::probe` liest im **kanonisierten aktiven Release** (dieselbe Jail wie der Dateibrowser): Version aus `wp-includes/version.php` (`$wp_version`), `wp-config.php` vorhanden, Plugin-/Theme-Verzeichnisse (Dateien wie `hello.php` zählen nicht, höchstens 50 Namen, Gesamtzahl bleibt). **wp-cli ist opt-in** (`wordpress_wp_bin` in `panel.toml`): es führt PHP aus dem Docroot als root aus, deshalb jeder Aufruf mit `--allow-root --skip-plugins --skip-themes --no-color`, `env_clear()`, 30-Sekunden-Limit mit `kill`, und ohne Eintrag bleibt es aus. Mit wp-cli: `core version`, `core check-update`, `plugin/theme list --update=available` (JSON), `core verify-checksums` (Exit-Code ist das Ergebnis, kein Fehler). Seite zeigt Version, Login-Link (`wp-login.php`, Schema aus dem TLS-Modus), Plugin-/Theme-Listen, Update-Tabelle und Integrität; „kein WordPress“ ist ein Hinweis, kein Fehler. Read-only, alle Rollen. **Nicht enthalten**: Installation/Updates aus dem Panel (ein Update schreibt ins Release — das gehört in einen Deploy), Staging-Klon | fertig |
| 17 | **Remote-Backups** (`/backups/remote`) — **fertig** | Transport ist **`rclone`** (S3, SFTP, WebDAV …), kein eigener S3-Client: die Zugangsdaten stehen in `rclone.conf`, `panel.toml` trägt nur `remote_backup_target` (`remote:pfad`), `remote_backup_keep` (1–365, Default 7) und `remote_backup_rclone_bin`. Ziel wird validiert (kein Leerzeichen, kein `..`, kein führendes `-`), jede Datei muss `[A-Za-z0-9._-]` sein und mit `panel-`/`www-`/`paneld-etc-`/`nginx-sites-` beginnen. `RemoteBackupUpload` nimmt die **neueste** lokale Kopie, prüft danach die Aufbewahrung (nur Dateien, die das Panel schrieb — ein geteiltes Prefix löscht nichts Fremdes), `RemoteBackupPrune` prunt allein, `RemoteBackupDownload` legt eine Kopie ins lokale Verzeichnis (von dort greift `SiteRestore`), `RemoteBackupDelete` entfernt eine. Seite mit Ziel, Kopien, „lokal, aber nicht auf dem Ziel“; Audit `backup_remote_upload`/`_prune`/`_download`/`_delete`. Fehlendes `rclone`/Ziel ist ein Zustand mit Grund | fertig |
| 18 | **SFTP-Konten je Site** (`/sites/{slug}/sftp`) — **fertig** | Ein Systembenutzer `kd_<slug>_<name>` je Konto (bei langen Slugs mit FNV-1a-Suffix, damit `LOGIN_NAME_MAX` = 32 hält), `--shell /usr/sbin/nologin --no-create-home`, Home `<site_root>/sftp/<name>` (gehört dem Konto, `0700`), Chroot `<site_root>/sftp` (root, `0755` — sshd verweigert ein beschreibbares Chroot und darf niemals das Release, die Keys oder `protect/htpasswd` sehen). **Nur öffentliche Schlüssel**: `authorized_keys` und `.ssh` gehören root (`0600`/`0700`), sonst könnte sich ein Konto nach dem Entfernen einen Schlüssel nachlegen; `options`-Felder (`command=`, `from=`) werden verworfen, Typ-Allowlist, max. 5 Schlüssel/Konto, max. 10 Konten/Site. Ein `Match`-Block je Konto in `<sshd_config.d>/kodimans-sftp-<slug>.conf` mit `ForceCommand internal-sftp`, `ChrootDirectory`, absolutem `AuthorizedKeysFile`, `PasswordAuthentication no`, `PermitTTY no`, kein Agent-/TCP-/X11-Forwarding; die Kontenliste kommt aus `getent passwd`, nicht aus dem Request, danach `systemctl reload ssh`. Fehlt das `Include` in `sshd_config` oder `useradd`, ist das ein Zustand (`available:false` + Grund). Entfernen stoppt den Login, lässt die Dateien liegen. Audit `sftp_add`/`sftp_remove`/`sftp_key_add`/`sftp_key_remove` | fertig |
| 19 | **Docker-Ansicht** (`/docker`) — **fertig** (lesen, vier Verben, Anlegen aus Vorlage) | `DockerStatus` liest `docker ps -a --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}|{{.Ports}}'` (Pipe-getrennt, kaputte Zeilen und Namen außerhalb `[A-Za-z0-9][A-Za-z0-9_.-]*` werden übersprungen, ID auf 12 Hex-Zeichen gekürzt); `DockerLogs{id,lines}` liest `docker logs --tail` (max. 500 Zeilen). `DockerAction{id,action}` kennt **start/stop/restart** (`reload` wird abgelehnt), `DockerRemove{id}` löscht einen **gestoppten** Container aus der Allowlist — `rm` ohne `--force`, ein laufender wird abgelehnt, bevor docker aufgerufen wird (Audit `docker_remove`); kein `exec`, kein `run`. Adressierbar ist nur, was in der aktuellen `ps`-Liste steht **und** dessen Name mit einem Präfix aus `docker_allowed_prefixes` beginnt; ohne Präfix ist die Seite schreibgeschützt. `DockerCreate{template,name,tag}` legt einen Container aus `docker_templates` in `panel.toml` an: Image, Ports, `KEY=value` und Container-Pfade kommen aus der Datei (Ports nur an `127.0.0.1`, Host-Seite der Verzeichnisse ist `<root>/docker/<name>/<n>`), der Browser sendet nur Vorlage, Name und Tag; Audit `docker_create`. Ein fehlender Daemon ist ein Zustand (`available:false` + Grund). Seite mit Zustand, Image, Ports, Log (`?id=`), Buttons und Anlege-Formular; Audit `docker_action`. **Images:** `docker images` (Pipe-Form, `<none>`-Schichten bleiben adressierbar), `DockerImagePull{reference}` läuft als eigene transiente Unit (`systemd-run --collect kodimans-docker-pull-<slug>`, Slug aus der Referenz, zweiter Pull derselben Referenz abgelehnt) — die Seite liest `ActiveState` + Journal-Tail wie `/update` für apt, weil ein Pull Minuten dauern darf; `DockerImageRemove{reference}` ruft `rmi` **ohne** `--force`, löst die Referenz gegen die aktuelle Liste auf (Seite darf veralten, der Runner bekommt nie die Eingabe) und lehnt jedes Image ab, das ein Container benutzt. Beide nur für Admins (ein Image gehört dem Host, keine Allowlist greift), Audit `docker_image_pull`/`docker_image_remove`. **Compose:** `docker_stacks` in `panel.toml` (Stapelname = Compose-Projekt = Verzeichnis = Container-Präfix, Dienste mit Image/Tag/Ports/Container-Pfaden/`KEY=value`); `paneld` **erzeugt** `<root>/compose/<name>/docker-compose.yml` — ein YAML-Dokument aus dem Browser gibt es nicht, weil `privileged`, `network_mode: host`, `cap_add`, `devices` und jeder Bind-Mount eigenen Code zum Prüfen bräuchten und ein vergessener Schlüssel root aus einem Formular macht. Werte laufen durch dieselben Prüfungen wie `docker_templates` (Ports nur `127.0.0.1`, Container-Pfade ohne `..`), Host-Seite ist relativ (`./<dienst>/<n>`) und entsteht vor dem Start, `depends_on` folgt der Reihenfolge in der Datei. `DockerStackAction{name,action}` mit `up`/`down`/`restart` (`StackVerb`, `reload`/`rm` gibt es nicht), jeder Lauf als `kodimans-compose-<name>` an `systemd-run`, vor `up` prüft `docker compose config --quiet` die erzeugte Datei; ohne Compose-Plugin (`docker-compose-v2` auf Debian) sagt die Karte das und bietet keine Knöpfe. Nur Admins, Audit `docker_stack_action`. Dieselben Aufrufe ohne Browser: `panelctl docker images|pull|rmi` und `panelctl docker compose list|up|down|restart` | fertig |

## Welle 4 — Datenbanken zu Ende bauen (fertig: Punkte 20-24)

| # | Feature | Skizze | Status |
|---|---------|--------|--------|
| 20 | **Restore/Upload** (`/databases/{slug}/restore`) — **fertig** | Der Upload benutzt **denselben** gestreamten Chunk-Mechanismus wie ein ZIP-Deploy (`DeployBegin`/`DeployChunk`, Staging `<id>.upload`, `0600`, Deckel `MAX_UPLOAD_BYTES` = 64 MiB); den Abschluss bildet eine einzige neue Nachricht `DatabaseRestore{site,upload}` — eigene Begin/Chunk/Commit-Nachrichten hätten den Deploy-Pfad verdoppelt, ohne etwas zu können. Das CSRF-Feld muss **vor** der Datei ankommen, sonst wird kein Byte weitergegeben. Vor dem Import schreibt der Daemon einen vollständigen `mysqldump` (`--single-transaction --skip-lock-tables --no-tablespaces`) **gestreamt** nach `<root>/dumps/<db>-restore-<unix>.sql` (`create_new`, `0600`) — nicht als `String` durch den Speicher wie der 16-MiB-Download: eine Produktionsdatenbank ist größer als eine Webseite, und `paneld` ist ein kleiner Root-Daemon. Scheitert die Sicherung, wird nichts eingespielt und die halbe Datei gelöscht; zwei Restores in derselben Sekunde bekommen `<…>-2.sql` statt eines Fehlers. Import mit `mysql <db>` über **stdin** — ein Dump enthält Zugangsdaten, und argv ist für jeden lokalen Benutzer in `ps` lesbar; MariaDB-Fehlerausgabe auf 2 KiB geklemmt. Nur Admin/Operator, Audit `database_restore`; die Fehlerseite nennt die Sicherung | fertig |
| 21 | **Rechte je Datenbank-Benutzer** (`/databases/{slug}/grants`) — **fertig** | `DatabaseGrants{site}` liest `SHOW GRANTS FOR '<account>'@'localhost'` und filtert auf Zeilen, deren `ON`-Klausel die Site-Datenbank deckt (`*.*` auch, fremde Schemata nicht); `USAGE` heißt „keine Rechte“, `ALL PRIVILEGES` hakt alles an, was das Panel kennt. Die Liste ist geschlossen (`select`, `insert`, `update`, `delete`, `create`, `drop`, `alter`, `index`, `lock_tables`, `references`) — `TRIGGER`, `EXECUTE` und `GRANT OPTION` kann das Formular nicht ausdrücken. `DatabaseGrantSave{site,privileges}` schickt ein Skript in **einem** Lauf: `GRANT USAGE` (legt die Datenbank-Zeile an, die `REVOKE` sonst nicht findet — MySQL ≥ 8.0.16 wäre ein Fehler), `REVOKE ALL PRIVILEGES ON db.*`, `GRANT <Liste> ON db.*`, `FLUSH PRIVILEGES`; ein Recht auf `*.*` bleibt unangetastet, und eine leere Liste wird abgelehnt statt still alles zu entziehen. Unbekannte Wörter (`grant_option`, `ALL PRIVILEGES`, `select; DROP …`) scheitern an `Privilege::parse`, bevor MariaDB sie sieht; Reihenfolge und Dubletten bereinigt `canonical`. `create_script` bleibt bei `ALL PRIVILEGES` — eine bestehende Site darf sich nicht durch ein Panel-Update ändern. Nur Admin/Operator, Audit `database_grants` | fertig |
| 22 | **Query-Kill** (auf `/databases/{slug}`) — **fertig** | `DatabaseProcesses` liest jetzt auch `INFO` (die laufende Abfrage; `--batch` maskiert Tabs und Zeilenumbrüche, also bleibt eine Verbindung eine Zeile) und setzt je Zeile `panel_database` — das Flag kommt aus `is_panel_database` im Daemon, nicht aus einem Filter der Seite. In der Verbindungstabelle steht „Beenden“ deshalb nur dort, wo eine Panel-Datenbank dahintersteht. `/databases/{slug}/kill?id=N` ist die Bestätigung mit Abfrage (`<pre>`, auf 1200 Zeichen geklemmt), Dauer, Host, Benutzer und Status; erst ihr Formular schickt `DatabaseKill{id}` — ein `KILL` ist nicht zurückzunehmen, also zwei Schritte. Der Daemon liest die Prozessliste **erneut**, bevor er killt (eine ID von vor zehn Sekunden kann einer anderen Sitzung gehören), lehnt `mysql`, `information_schema`, ein fremdes Schema und eine Verbindung ohne `db` mit `validation` ab (nichts geht an MariaDB) und eine verschwundene ID mit `not_found`. Danach genau ein `KILL <id>;` (`u64`, nichts zu quoten). Nur Admin/Operator, Audit `database_kill` mit ID, Datenbank und Dauer; eine ID, die keine Zahl ist, erklärt die Seite statt eines 400 aus dem Extractor | fertig |
| 23 | **Slow-Query-Log** (`/databases/slow`) — **fertig** | Neues Modul `panel_system::slowlog`: die Datei `conf.d/kodimans-slow.cnf` wird **gerendert** (kein `toml_edit`, eine Handvoll `key = value`), atomar geschrieben (`0644`, weil MariaDB sie als eigener Benutzer liest), wieder geparst und über `Paths{my_cnf,conf_dir,config,log_file}` verortet. `!includedir`/`!include` werden in `my.cnf` gesucht (Kommentare und relative Pfade zählen nicht) — fehlt der Eintrag, ist das ein **Zustand**: `available:false` plus Grund und die drei Pfade, **kein** Formular. `DatabaseSlowSave{enabled,long_query_time_hundredths}` prüft die Zeitgrenze (10–6000 Hundertstel = 0,1–60 s, `validation`), schreibt die Datei und setzt dieselben Werte mit **einem** `SET GLOBAL`-Skript (`slow_query_log`, `long_query_time`, beim Einschalten `slow_query_log_file`) — kein Reload, der jede Verbindung jeder Site trennen würde; scheitert `SET GLOBAL`, sagt die Meldung, dass die Datei trotzdem gilt (ab dem nächsten Start). `DatabaseSlow` liest den Zustand und die **letzten** Einträge: der Daemon liest nur die letzten 256 KiB der Logdatei, parst `# Time:`/`# User@Host:`/`# Query_time:` + Statement und kappt auf 20 Einträge (ein abgeschnittener erster Eintrag fällt weg, weil ihm der Kopf fehlt); die Seite zeigt Zeit, Benutzer, Host, Dauer, gesendete/geprüfte Zeilen und die Abfrage. Hinweis: die statische Route gewinnt gegen `/databases/{slug}` — ein Site-Slug `slow` ist über diese eine Seite nicht erreichbar. Nur Admin/Operator, Audit `database_slow` | fertig |
| 24 | **SMTP als eigener Kanal** (`/notifications`) — **fertig** | Über **`msmtp`** statt eines eigenen Clients — dieselbe Logik wie bei `rclone`: die Zugangsdaten stehen in `/etc/msmtprc` (`0600 root`), `panel.toml` trägt nur `notify_smtp_bin` und `notify_smtp_account`, und das Panel liest `msmtprc` nie. Die Nachricht bleibt dieselbe (`To:`/`Subject:`/`Content-Type` im Body, Pipe auf stdin); mit SMTP geht `msmtp -a <account> -t` raus, ohne die beiden Schlüssel weiter `sendmail -t` — eine bestehende Installation ändert sich nicht. Beide Schlüssel gelten nur zusammen (`validate`), der Kontoname wird geprüft (`[A-Za-z0-9._-]`, kein führendes `-` — `msmtp -a` liest ihn aus argv). `NotifyReport.mail_via` nennt den Weg, die Karte auf dem Dashboard zeigt ihn neben dem Empfänger, der Testknopf geht über denselben Transport. Audit `notify_save` unverändert | fertig |


## Welle 5 — Betrieb (fertig: Punkt 25)

| # | Feature | Skizze | Status |
|---|---------|--------|--------|
| 25 | **Paket-Updates** (`/update`) — **fertig** | `UpdateStatus` zeigt je Ziel (`panel`, `docker`) die installierte und die angebotene Version aus `apt-cache policy` und den Zustand des letzten Laufs. `docker-ce` gewinnt gegen `docker.io`, wenn es installiert ist — beide stellen `/usr/bin/docker` bereit, ein zweites Paket wäre ein Konflikt. `UpdateStart{target}` startet **abgekoppelt** über `systemd-run` (transiente Unit `kodimans-update-panel`/`-docker`, `--collect`), weil ein Panel-Upgrade `paneld` neu startet und ein synchroner Aufruf mit seiner eigenen Anfrage stürbe; der Befehl ist ein Argumentvektor ohne Shell, `apt-get install -y [-q] [-o DPkg::Lock::Timeout=120] [--only-upgrade] <paket>` — `--only-upgrade` für das Panel (kein verstecktes Installieren), `install` für Docker (Installation ist dort das Ziel), non-interaktiv (`DEBIAN_FRONTEND=noninteractive`, `NEEDRESTART_MODE=a`). Der Kandidat wird vor dem Start geprüft: ein aktuelles Ziel, ein unbekanntes Ziel und ein zweiter Start während eines Laufs werden mit `validation` abgelehnt, ohne dass `systemd-run` aufgerufen wird. Die Seite zeigt danach `ActiveState` und den Journal-Tail (`journalctl -u`), also dieselbe Quelle, die der Operator auf der Shell liest; ein Host ohne `apt-get` ist ein Zustand (`available:false` + Hinweis). Nur Admins, Audit `update_start`. `docker` steht zusätzlich im Dienst-Katalog, damit der Daemon nach der Installation startbar ist. Ohne Browsersitzung gehen dieselben Aufrufe über `panelctl update status|start`; für den Dienst-Katalog und die Container gibt es `panelctl service list|start|stop|restart|reload <unit>` und `panelctl docker list|remove <id>` — dieselben IPC-Anfragen, dieselben Prüfungen im Daemon. `UpdateRefresh` (transiente Unit `kodimans-update-index`, Knopf „Index aktualisieren“, `panelctl update refresh`) und ein `ExecStartPre=apt-get update` in jeder Update-Unit halten die Spalte „Verfügbar“ frisch, ohne dass der Betreiber auf der Shell nachhilft; Refresh und Upgrade lehnen einander ab, solange einer läuft. Auf der Test-VM durchgespielt: Panel-Upgrade über das lokale Repo, `apt-get update` im Journal von `kodimans-update-index`, und der Docker-**Installationspfad** (`docker.io` entfernt, `update start docker` installiert und startet den Dienst) | fertig |

## Welle 5 — die Lücken aus dem aaPanel-Abgleich (0.2.7 →) — **fertig**

| # | Feature | Umsetzung | Status |
|---|---------|-----------|--------|
| 25 | **Vhost-Ausbau: Weiterleitung und Hotlink-Schutz** (Punkt 9) | `VhostOptions` bekommt `redirect: Option<Redirect>` und `hotlink: bool`. `Redirect::parse` prüft Schema (`http://`/`https://`), Länge (512) und **jede Variable** gegen eine Whitelist (`request_uri`, `uri`, `host`, `args`, `is_args`, `scheme`) — ein Tippfehler wie `$requst_uri` würde sonst still zu einer leeren Zeichenkette. Gerendert wird `location / { return 301\|302 <ziel>; }` und **nicht** ein `return` auf Server-Ebene: die ACME-Challenge (`^~`) und die `.git`/`.env`-Sperre (Regex) bleiben damit wirksam, eine Weiterleitung kann die Zertifikatserneuerung nicht brechen. Hotlink-Schutz lebt in derselben `location` wie der Asset-Cache (`valid_referers none blocked server_names` + `$invalid_referer → 403`); zwei Regex-Locations für dieselbe Dateiliste würden sich gegenseitig verdecken. Nur für statische Sites (`SiteSpec::validate`) | fertig |
| 26 | **`/system`: Prozesse, Datenträger, Netz-Diagnose** | `ProcessList{limit}` liest `/proc/<pid>/stat` + `status` (Owner über `/etc/passwd`, `utime+stime` in ms, RSS aus `sysconf(_SC_PAGESIZE)`), sortiert nach CPU-Zeit und kürzt auf 200 Zeilen mit „x von y". `ProcessKill{pid,force}` ruft `kill(2)` **direkt** (kein `sh`, kein Quoting) und verweigert PID 1, sich selbst und eine feste Namensliste (`systemd`, `init`, `sshd`, `paneld`, `panel-web`, `mysqld`, `mariadbd`) — Admin-only, auditiert. `DiskList` filtert `/proc/mounts` gegen eine Liste virtueller Dateisysteme. `NetProbe{target,port}` löst über `ToSocketAddrs` auf oder öffnet eine TCP-Verbindung mit 3 s Timeout; ein abgelehnter Port ist ein **Bericht**, kein Fehler. Bewusst kein ICMP: rohe Sockets gehören nicht in ein Panel | fertig |
| 27 | **Dateimanager schreiben** (Punkt 3) | `SiteFileMkdir`, `SiteFileWrite{text}`, `SiteFileRename{from,to}`, `SiteFileDelete` (seit Welle 26 `SiteFileTrash`, siehe unten) plus `Response::FileChanged`. Alle vier laufen durch denselben Jail: `normalize` wirft `..`/Steuerzeichen weg, der Parent wird per `walk` **ohne** Symlink-Folgen aufgebaut, das Ziel darf keine Verknüpfung sein (Schreiben durch einen Link würde die Freigabe verlassen). Grenzen: 256 KiB Text (größer = „lokal ändern und deployen"), `mkdir` eine Ebene, Löschen **nicht** rekursiv (ein volles Verzeichnis ist eine Antwort, kein Zwangs-Rekursiv-Löschen), Umbenennen überschreibt nie. Jede Aktion auditiert, jede Ablehnung landet als `422` mit ihrem Grund auf der Seite | fertig |
| 28 | **Doku-Abgleich** | `README.md` listete unter „Offen" noch Query-Kill, Slow-Query-Log und SMTP, obwohl Welle 4 sie gebaut hat; 2FA fehlte in „Was heute funktioniert". Beides korrigiert, Welle 5 eingetragen | fertig |

## Welle 6 — Docker-Images und Compose (0.2.7 →) — **fertig**

| # | Feature | Umsetzung | Status |
|---|---------|-----------|--------|
| 29 | **Images listen, ziehen, löschen** (Punkt 19) | `docker images --format '{{.ID}}\|{{.Repository}}\|{{.Tag}}\|{{.Size}}\|{{.CreatedSince}}'`; Zeilen mit falscher Feldzahl, fremdem Repository oder Nicht-Hex-ID werden übersprungen, eine `<none>`-Schicht bleibt über ihre ID adressierbar. `DockerImagePull{reference}` prüft die Referenz (`valid_reference`: `repo[:tag]`, Registry-Port erlaubt, kein nackter Hex-String als „ID") und startet `docker pull` in einer eigenen transienten Unit (`kodimans-docker-pull-<slug>` aus der Referenz, `systemd-run --collect`) — ein Pull darf Minuten auf eine Registry warten, ein Seitenaufruf nicht. Ein zweiter Pull derselben Referenz wird abgelehnt, solange die Unit läuft (`ActiveState`). Die Antwort trägt den Job (`DockerJobReport`: Unit, Label, `ActiveState`, Journal-Tail ≤ 20 Zeilen), die Seite zeigt ihn mit „bitte neu laden". `DockerImageRemove{reference}` löst Referenz **oder** ID gegen die aktuelle `docker images`-Liste auf (mehrdeutig → Ablehnung, unbekannt → „gibt es nicht (mehr)"), verweigert jedes Image, das ein Container benutzt, und ruft `rmi` **ohne** `--force`. Beide Pfade sind Admin-only — ein Image gehört dem Host, keine Allowlist grenzt den Docker-Store ein — und auditiert (`docker_image_pull`, `docker_image_remove`). Der Command-Runner bekam dafür `images`, `remove_image`, `detach`, `unit_state`, `journal`; der Stub in den Tests zeichnet jeden abgekoppelten Aufruf mit seinem Argumentvektor auf | fertig |
| 30 | **Compose-Stapel** (Punkt 19) | `docker_stacks` in `panel.toml`: Name (Compose-Projekt, Verzeichnis unter `<root>/compose`, Container-Präfix, lowercase-Slug) und Dienste mit Image/Tag/Ports/Container-Pfaden/`KEY=value`. Die `docker-compose.yml` **erzeugt** `paneld` (`Docker::stack_yaml`) — ein YAML-Dokument aus dem Browser gibt es bewusst nicht: `privileged`, `network_mode: host`, `cap_add`, `devices` und jeder Bind-Mount wären eigene Prüfungen, und ein vergessener Schlüssel wäre root über ein Formular. Die Werte laufen durch dieselben Validatoren wie `docker_templates` (`Config::validate` beim Start: Ports nur `127.0.0.1`, Container-Pfade absolut ohne `..`, Bilder lowercase, doppelte Dienst- und Stapelnamen abgelehnt); jede Host-Seite eines Verzeichnisses ist relativ (`./<dienst>/<n>`) und wird vor dem Lauf angelegt, `depends_on` folgt der Reihenfolge in der Datei, `restart: unless-stopped` steht fest. `DockerStackAction{name,action}` kennt `up`/`down`/`restart` (`StackVerb`; `reload` und `rm` gibt es nicht), schreibt die Datei vorher neu (nur bei Änderung, damit `up` nichts unnötig neu erzeugt), prüft bei `up` mit `docker compose config --quiet` und startet dann `docker compose -f <datei> -p <name> <verb>` in der Unit `kodimans-compose-<name>`; `up` bekommt `-d`, `down` lässt Volumes stehen. Ein laufender Lauf wird abgelehnt, ein fehlendes Compose-Plugin (`docker-compose-v2`) macht die Karte zur Erklärung ohne Knöpfe (`compose_available`/`compose_note`). Nur Admins, Audit `docker_stack_action`. Die Seite zeigt je Stapel Dienste, laufende Container, Datei („noch nicht geschrieben"), die erzeugte YAML und den Journal-Tail, und weist darauf hin, wenn ein Präfix aus `docker_allowed_prefixes` die Container nicht abdeckt | fertig |
| 31 | **Doku-Abgleich Welle 6** | `README.md` (Images/Compose in „Was heute funktioniert", CLI-Liste, Beispiele, „Offen" von „Images/Compose" auf „freie Compose-Dateien und `exec`" umgestellt), `docs/ARCHITECTURE.md` (Abschnitt Container um Images und Compose erweitert, das alte „kein `compose`" ersetzt), `panel.toml.example` (`[[docker_stacks]]` mit Beispiel) | fertig |

## Welle 7 — Reste aus dem Abgleich (0.2.8 →) — **fertig**

| # | Feature | Umsetzung | Status |
|---|---------|-----------|--------|
| 32 | **Rate-Limits je Site** (aus „Offen“) | `VhostOptions::rate_limit` (`RateLimit{rps,burst,conns}`): `limit_req` je Client-Adresse mit `burst … nodelay` und `limit_req_status 429` (ein Limit ist kein kaputter Server, 503 wäre gelogen), optional `limit_conn`. Die **Zonen** gehören in den `http`-Block, den das Distributionspaket besitzt — deshalb schreibt `paneld` nie in `nginx.conf`, sondern je Site ein Fragment (`<paneld>/limits/<slug>.conf`, nur `limit_req_zone`/`limit_conn_zone`) und daraus die geladene Datei `conf.d/kodimans-limits.conf`; die Sandbox-Root-Conf bekommt dafür ein eigenes `include conf.d/*.conf`, eine bestehende wird beim Start aktualisiert (nur wenn sie unseren Header trägt). Fehlt bei einer Produktions-Installation der `conf.d`-Include, sagt der Fehler das mit Pfad statt still nichts zu begrenzen. Zonenname `kodimans_<slug>_req`/`_conn` (`-` → `_`), damit zwei Sites nicht eine Rate teilen; `SiteRemove` räumt das Fragment mit ab, ein fehlgeschlagenes `apply` stellt die Zonendatei byteweise zurück. Grenzen im Core (`rps` 1…10 000, `burst` ≤ 10 000, `conns` 1…10 000), Formular mit drei Zahlenfeldern, Default-Burst 20. **Nachtrag 4.12.2026:** dazu `VhostOptions::bandwidth_kbps` → `limit_rate <n>k` je Verbindung (1…1 000 000 KiB/s, Feld im selben Formular, `nginx -t` in der Sandbox) — aaPanels „Traffic Limit“ ist eine Übertragungsrate, keine Anfragen-Bremse | fertig |
| 33 | **SQL-Konsole, nur lesend** (aus „Offen“) | `DatabaseQuery{site,sql}` → `DatabaseQueryReport{columns,rows,truncated,milliseconds}`. Der Guard (`check_read_only_query`) ist die eigentliche Arbeit: genau ein Statement (kein `;`), keine Kommentare (`/*`, `--`, `#`), **kein Backslash** (der `mysql`-Client führt `\!` als Shell-Befehl **als root** aus), nur `SELECT`/`SHOW`/`DESCRIBE`/`EXPLAIN`/`TABLE`/`WITH … SELECT`, kein `OUTFILE`/`DUMPFILE`, kein `FOR UPDATE`. Tokens werden mit übersprungenen String-Literalen gebildet, damit `WHERE action = 'delete'` kein `DELETE` ist. Grenzen: 8 KiB Statement, 200 Zeilen, 128 KiB Ausgabe (an der letzten vollen Zeile gekürzt, `truncated` sagt es), 10 Sekunden Wanduhr über `timeout(1)` (Exit 124 → „nach 10 Sekunden abgebrochen“) — der Client bekommt das Statement über stdin, die Datenbank über `argv` (beides `SqlId`). Admin/Operator, Audit `database_query` mit gekürztem Statement (200 Zeichen), die Seite escapt jede Zelle und lässt `NULL` als `NULL` stehen. Kein `SET`, kein `KILL`, keine Transaktionen: was schreibt, gehört in die Anwendung | fertig |
| 34 | **Pfadregeln im Reverse-Proxy** (Punkt 9, Teil 1) | `SiteSpec::routes: Vec<ProxyRoute{path,upstream}>` — Regeln gehören zur Site, nicht zur Enum-Variante, damit ein Wechsel des Haupt-Upstreams sie nicht verliert. Persistenz in einer eigenen Spalte (`sites.proxy_routes`, Migration 0011, JSON, `NULL` = keine Regeln, kaputter Wert = keine Regeln), Formular als Textarea „`/api/ 127.0.0.1:9000` pro Zeile“. Pfad muss mit `/` beginnen **und** enden (sonst fängt `/api` auch `/apix`), kein `/`, kein `//`, kein `..`, nur `[A-Za-z0-9._~/-]`, ≤ 64 Zeichen, ≤ 8 Regeln, keine doppelten Pfade; eine statische Site lehnt Regeln ab (Core **und** Formular). Der Renderer schreibt je Regel ein `location <pfad>` **vor** den Catch-all, mit denselben Proxy-Headern, WebSocket-Upgrade und Timeouts wie der Haupt-Upstream; `proxy_pass` trägt keinen URI-Teil, der Pfad bleibt also erhalten. Ein `location`-Block ist der ganze Umfang: **kein** CSP-Feld, keine Header-Regeln je Pfad | fertig |


## Welle 8 — Sicherheit und Betrieb (0.2.9 →) — **alle Punkte fertig**

Der Vergleich mit aaPanel Pro vom 2.12.2026 hat vier Lücken übrig gelassen, die
zur Linie des Projekts passen (kein JavaScript, kein Fremdregelwerk als root,
Prüfungen im Daemon). Der verbindliche Plan mit Prüfkatalog, Grenzen und
Abnahmekriterien steht in [`docs/PLAN-WELLE-8.md`](PLAN-WELLE-8.md) — dort gilt
die Reihenfolge, hier nur der Überblick. Stand 3.12.2026: alle vier Punkte sind
gebaut; 36 ist lokal geprüft, der VM-Nachweis läuft über
`packaging/proxmox/uptime-drill.sh`. 38 hat als Nachzügler in Welle 10 das
Manifest und die Seite bekommen.

| # | Feature | Umsetzung | Status |
|---|---------|-----------|--------|
| 35 | **Härtungs-Check (`/security`)** | zwölf reine Lese-Prüfungen (SSH-Passwort-Login, Root-Login, `panel-listen`, Rechte von `panel.toml`/`panel.db`, TLS je Site, fail2ban, ufw inkl. Datenbank-Ports, offene Paket-Updates, Backup-Alter, 2FA aller Admins, PHP-EOL) als `Request::SecurityAudit` im Daemon, Seite mit Gesamtstatus und Handlung je Befund, Karte auf `/`. **Kein Auto-Fix**, nichts wird geschrieben | fertig |
| 36 | **Uptime und Service-Health** | Loopback-Probe je Site (`Host:`-Header, 5 s, eigener Thread, 60 s Abstand, max. 8 Sites je Lauf), drei Fehlschläge → `site-down:<slug>`, Erholung → erledigt; `systemctl is-failed` je Katalog-Unit als `unit-failed:<unit>`; Anzeige auf `/monitoring` und `/sites`; `panelctl uptime` (Exit 2 bei Ausfall) und `packaging/proxmox/uptime-drill.sh` für den VM-Nachweis. Der Sampler hält den Cache-Lock nur für `clone`/Swap, nie während einer Probe | fertig |
| 37 | **Analytics-Ausbau** | `SiteStats` um Statusklassen (1xx–5xx), Top-Referrer (Host, ohne `Referer` `(direkt)`), Top-User-Agents mit Crawler-Marke und `crawler_share`, Top-404 und Unique Visitors pro Tag erweitert; Besucher sind FNV-1a-Hashes über Site+Tag+Adresse, es wird nur die Anzahl je Tag übertragen (**keine** IP-Speicherung). Je Liste zehn Zeilen, `skipped` bleibt sichtbar, Fenster 1/7/30 unverändert; `?format=csv` exportiert die Tages-Tabelle als Datei. Weiterhin 8 MiB/200k Zeilen, kein JavaScript | fertig |
| 38 | **Integritätsmanifest je Release** | Nach jedem Deploy schreibt der Daemon `<site>/manifests/<release>.json` (SHA-256 je regulärer Datei, sortiert, `0644`, **außerhalb** des Docroots). `SiteIntegrity` vergleicht den aktiven Release über denselben Jail wie der Dateimanager (`files::root`): `neu`/`geändert`/`fehlt`, Zähler vollständig, Listen auf 200 gekürzt; Grenzen 20 000 Dateien/512 MiB (sonst `available: false` mit Grund statt minutenlanger IO). Seite `/sites/{slug}/integrity` mit Knopf „Manifest neu aufnehmen“ (nur Admin, Audit `integrity_accept`), `panelctl integrity <slug>` mit Exit 0/2, Alarm `integrity:<slug>` in der Notify-Pipeline (eigener 6-Stunden-Lauf, nur Sites mit Manifest) | fertig |

## Welle 9 — zweiter aaPanel-Abgleich: Docker und Security — **alle geplanten Punkte fertig**

Der Abgleich mit
[aaPanel › Docker](https://www.aapanel.com/docs/Function/Docker.html) und
[aaPanel › Security](https://www.aapanel.com/docs/Function/Security.html)
(Stand 3.12.2026). Die Frage ist nicht „wie viel davon bauen wir nach“, sondern
„was fehlt uns und passt zur Linie“: kein JavaScript, kein Fremdregelwerk als
root, jede Schreiboperation eine eigene, geprüfte IPC-Operation.

**Was schon da ist:** Container (lesen, vier Verben, Anlegen aus Vorlage),
Images (`pull`/`rmi` abgekoppelt), Compose-Stapel (erzeugt, nicht hochgeladen),
Container-Logs; Firewall mit Port- **und** Quell-Regeln (auch **ohne** Port,
siehe 43), `ufw`-Profile erscheinen als *nicht verwaltet*, fail2ban mit
Bans/Entbannen je Jail, Härtungs-Check, 2FA, Audit-Log, API-Token.

Stand 3.12.2026: 39–43 sind gebaut. `docker system df` (40) und `daemon.json`
(42) sind nur gelesen bzw. gemerged geschrieben, das Panel löscht weiterhin
nichts und `prune` bleibt der Shell; Registry-Anmeldungen (41) laufen über
`docker login`, ohne dass das Panel ein Passwort speichert. 43 ist der
portlose Teil; ICMP und DNAT stehen als 52 zurück.

| # | Feature | Umsetzung | Status |
|---|---------|-----------|--------|
| 39 | **Docker-Auslastung und Inventar** | `docker stats --no-stream` je laufendem Container (CPU %, RAM mit Grenze) als Spalte „Auslastung“; `docker volume ls` und `docker network ls` als Karte „Volumes und Netzwerke“ (Name, Treiber, Pfad/Geltungsbereich), gekappt auf 50 Zeilen je Liste mit Zahl im Text. Alle drei Aufrufe sind Lesevorgänge, ein Fehler wird zu `inventory_note` statt zu einer kaputten Seite; geschrieben wird nichts (`volume rm`/`prune`, `daemon.json` bleiben der Shell). Ohne Browser zeigt `panelctl docker inventory` dieselben Zeilen, `verify-vm.sh` liest sie als eigenen Schritt | fertig |
| 40 | **Docker-Überblick aus `docker system df`** | Karte „Speicherbelegung“ auf `/docker`: Container/Images/Volumes/Build-Cache mit Größe, freigebbaren Anteil und Prozentbalken (CSS, kein JavaScript). Gelesen wird die **Tabelle** (`TYPE TOTAL ACTIVE SIZE RECLAIMABLE`) und nicht `--format`: das Flag gibt es für `system df` erst ab Docker 25, die Tabelle seit 1.x — die Zeile wird von rechts gelesen, weil nur `TYPE` Leerzeichen enthält (`Local Volumes`), und beide Layouts der Prozent-Angabe (`800MB (66%)` und eigene Spalte) werden akzeptiert. Kein Prune-Knopf: `docker system prune` löscht Images, die kein Container mehr nutzt — eine Entscheidung, keine Aufräumgeste. `panelctl docker df` druckt dieselben Zeilen, `verify-vm.sh` liest sie als eigenen Schritt | fertig |
| 41 | **Docker-Registry-Zugänge** | `/docker/registries`: welche Registries docker kennt, aus `<docker config dir>/config.json` (nur Server und „hat Zugangsdaten“, **nie** das `auth`-Feld — es ist `base64(user:password)`), plus `credsStore`/`credHelpers` als Hinweis. Anmelden geht über `docker login --username … --password-stdin`, Abmelden über `docker logout <server>`; das Panel speichert **kein** Passwort, es gibt also nichts zu rotieren. Server und Benutzer werden validiert (kein führendes `-`, keine Leerzeichen), ein Passwort mit Zeilenumbruch wird abgelehnt (`--password-stdin` liest eine Zeile). Admin-only, Audit `docker_registry_login`/`_logout` mit Server und Benutzer | fertig |
| 42 | **Docker-Daemon-Einstellungen** | `/docker/daemon` für die Schlüssel, die sich gefahrlos modellieren lassen: `registry-mirrors` (max. 5, URL-geprüft), `log-driver` (`json-file`/`local`) mit `log-opts.max-size`/`max-file` (1–50), `cgroupdriver`, `iptables`, `ipv6` (jeweils drei Zustände: nicht gesetzt/ja/nein). Gespeichert wird **gemerged**: fremde Schlüssel und fremde `log-opts` bleiben stehen und werden benannt. Danach `systemctl restart docker` und `docker version` als Rückmeldung — antwortet der Daemon nicht, wird die vorherige Datei zurückgeschrieben und erneut gestartet; der Fehler sagt das. Ohne Änderung kein Neustart. `panelctl docker daemon` zeigt den Zustand (lesend, weil Speichern alle Container trifft) | fertig |
| 43 | **IP-Regel ohne Port** | Eine Regel darf jetzt ohne Port gelten und deckt dann **alle** Ports einer Quelle (`ufw deny from 203.0.113.7`) — der Weg, eine Adresse überall zu sperren, statt sie portweise zu wiederholen. `port` ist im Modell, im IPC und im Formular `Option<u16>`; ohne Port sind eine Quelle und „TCP+UDP“ Pflicht (sonst meint die Regel den ganzen Host), Port 0 bleibt ein Fehler. `ufw status` druckt solche Regeln mit `Anywhere` im Ziel — der Parser erkennt sie, die Tabelle zeigt „alle Ports“, und die Regel lässt sich wieder löschen. **Block ICMP und Port-Weiterleitung (DNAT)** bleiben zurückgestellt, siehe Punkt 52 | fertig (Teil 1) |
| 52 | **ICMP-Regeln und Port-Weiterleitung** | `ufw deny icmp` greift nicht (das ACCEPT steht in `ufw-before-input` vor der Nutzerkette), DNAT kennt `ufw` nicht — deshalb ein verwalteter Block in `/etc/ufw/before.rules` (`panel_system::ufwfiles`): Filter-Teil vor `# ok icmp codes for INPUT`, NAT-Teil in einem vorhandenen `*nat`-Abschnitt, beide zwischen Markern und idempotent. Ping-Schalter (die vier PMTU-Typen bleiben erlaubt), Weiterleitungen `tcp`/`udp` auf IPv4 mit `FORWARD`-ACCEPT und optionalem `MASQUERADE`; Ziele Loopback/`0.0.0.0`/Broadcast/Multicast/Link-Local gesperrt (Cloud-Metadaten!). Sichern → schreiben → `ufw reload`, bei Fehler Rückschreiben und erneut laden; leerer Zustand entfernt den Block restlos. Seite, IPC, Audit | fertig (Code) — **VM-Abnahme offen**, siehe [ABNAHME-ICMP-DNAT.md](ABNAHME-ICMP-DNAT.md) |
| 44 | **System-Hardening (`chattr`)** | Dateien/Verzeichnisse gegen Änderung sperren („read“/„append“), Crontab-, Benutzer- und Dienst-Schutz mit einem Hauptschalter. Zurückgestellt, weil es genau die Operationen blockiert, die dieses Panel ausführt (Deploy, PHP-Pool, Vhost, `apt`); aaPanel verlangt selbst „vor Installation/Update ausschalten“ — ein Schalter, den man vor jedem Deploy umlegen muss, ist eine Falle | zurückgestellt |
| 45 | **Scan-Erkennung** | Auswertung der nginx-Zugriffsprotokolle auf Port-Scans je IP mit Sperrliste. Zurückgestellt: das ist ein Auswertungsdienst mit eigener Datenhaltung (und ohne fail2ban ein zweites Sperrsystem daneben). Wer es braucht, fährt `fail2ban` mit einem `nginx-*`-Filter — das Panel zeigt dieses Jail schon | zurückgestellt |
| 46 | **Ein-Klick-Vorlagen und Katalog** | `/docker` zeigt jede Vorlage als Karte mit eigenem Formular; ein Klick legt an und startet. Ohne Namen leitet der Daemon `<präfix><vorlage>-<n>` ab (erste freie Nummer, Kollisionsprüfung vor dem Anlegen der Verzeichnisse). Dazu ein Katalog im Binary (`panel-system::catalog`: nginx, redis, adminer, whoami) ohne `panel.toml`-Eintrag — zustandslos, ohne Zugangsdaten, Ports nur auf `127.0.0.1`; eine konfigurierte Vorlage gewinnt gegen den Katalog-Eintrag desselben Namens, Datenbanken bleiben in `panel.toml` (Passwort = Secret). Katalog-Einträge laufen in `cargo test` durch dieselben Prüfungen wie eine Vorlage; `panelctl docker create --template …` nimmt ohne `--name` denselben Weg | fertig |

## Welle 10 — echter Betrieb: Verlauf, Schutz, SSH — **alle Punkte fertig**

Der dritte Abgleich mit aaPanel (Stand 3.12.2026), diesmal mit dem Ziel
„Betrieb statt Demo“: was fehlt, wenn eine Site ein Jahr läuft? Der Prüfkatalog
steht in [`PLAN-WELLE-10.md`](PLAN-WELLE-10.md); hier die Kurzfassung mit dem
jeweiligen Stand. Die Reihenfolge ist Absicht: erst der Verlauf, weil er ohne
neue Angriffsfläche auskommt, dann der Schutz der Site, dann der Zugang zum
Host, zuletzt die beiden kleinen Datei-Punkte.

Abnahme: `packaging/proxmox/acceptance-web.sh` ist im sechsten VM-Lauf **68/68
grün** (`web acceptance passed.`, 3.12.2026). Punkt 49 brauchte dafür eine
Korrektur am Paket, nicht am Daemon: `ProtectSystem=strict` der Unit machte
`/etc/ssh` read-only, weil der Pfad in `ReadWritePaths` fehlte — jedes Speichern
antwortete `422`. Der Weg dorthin steht im Betriebstagebuch.

| # | Punkt | Umfang | Stand |
|---|-------|--------|-------|
| 47 | **Statistik-Verlauf** (`/sites/{slug}/stats/history`) | `paneld` rechnet alle zehn Minuten die letzten acht Tage des Access-Logs nach und merged sie in `<root>/stats/<slug>.log` — **idempotent**: ein Tag wird ersetzt, nie doppelt gezählt, also ohne Offset-Buchhaltung und ohne Zustand nach einem Neustart. Je Zeile Requests, Bytes, 4xx, 5xx, Besucher und Crawler-Zugriffe; nur Tage mit Traffic, Aufbewahrung 90 Tage relativ zum neuesten Tag, `0600`, Rewrite über `…tmp` + `rename`. Fenster 7/30/90 auf der Seite, `?format=csv` exportiert dieselben Zeilen. Weiterhin **nur Zähler**, keine Adresse und kein Hash | fertig |
| 48 | **Advanced Website Protection** | Drei Schalter je Site, alle reines nginx und damit `nginx -t`-prüfbar: `methods` erlaubt nur `GET`/`HEAD`/`POST`/`OPTIONS` (`405` sonst), `guard_paths` liefert `wp-config.php` und `*.sql`/`*.bak`/`*.old`/`*.orig`/`*.swp`/`*.zip`/`*.tar.gz`/`*.tgz` nie aus, `block_scanners` weist leere User-Agents und zwölf fest im Binary stehende Scan-Werkzeuge (`sqlmap`, `nikto`, `nmap`, …) mit `403` ab. Die User-Agent-Klasse ist ein `map` im `http`-Kontext und reist im bestehenden Fragment `conf.d/kodimans-limits.conf` mit — eine Datei, ein Include, keine Variable ohne Definition. Keine Freitext-Regexe, kein ModSecurity, keine Referrer-Sperre (die deckt `hotlink` für Assets; global bräche sie mehr als sie schützt). Formular: eigenes Fieldset „Website-Schutz“, Entwurf bleibt bei `422` erhalten | fertig |
| 49 | **SSH-Verwaltung light** (`/security/ssh`) | Port, `PasswordAuthentication`, `PermitRootLogin` und `MaxAuthTries` als Fragment `<sshd_dir>/kodimans-ssh.conf`; `sshd -t` **vor** dem Reload mit byte-genauem Rollback. Die Seite zeigt zwei Spalten — Panel-Datei gegen `sshd -T` —, weil eine spätere Drop-in-Datei der Distribution gewinnt. Port 80/443 abgelehnt, Tries 1–10, Portwechsel öffnet keine Firewall-Regel (die Seite sagt es). Lesend: autorisierte Schlüssel von root als Typ und Kommentar (nie der Körper); die letzten Anmeldungen bleiben im Auth-Log. Kein Schlüssel-Schreiben, kein Terminal. Lesen jede Rolle, Schreiben Schreibrecht, Audit `ssh_save` | fertig |
| 50 | **WordPress-Härtung** | Das Preset `wordpress` **ist** die Entscheidung (kein zweites Häkchen, keine Migration): eine statische Site mit PHP bekommt `xmlrpc.php` → `403`, `wp-config.php`/`readme.html`/`license.txt` gesperrt, in `wp-content/uploads/` kein PHP und `wp-login.php` auf 5 Anfragen/Minute (`429`, `burst=10`) über die eigene Zone `kodimans_<slug>_login` im bestehenden `conf.d`-Fragment. Kein Plugin, keine Datei im Release — ein Deploy kann die Regeln nicht überschreiben. Die WordPress-Seite zeigt den Zustand je Regel. Ohne PHP bleibt es beim alten Verhalten | fertig |
| 51 | **Datei-Upload und `chmod`** | **`chmod`**: `SiteFileMode{slug,path,mode}` mit `0o000`–`0o777` (kein setuid/setgid/sticky, kein Symlink-Ziel, nicht das Release-Wurzelverzeichnis), Web parst Oktal (`644`/`0644`/`0o644`) und lehnt `4755` mit `422` ab, Audit `file_chmod` mit Pfad und Modus. **Upload**: `multipart/form-data` im Web, gestreamt in 512-KiB-`SiteFileUploadChunk`-Frames; der Daemon staged in `<root>/uploads` (root-only), prüft den Zielpfad durch denselben Jail wie der Dateimanager, lehnt einen belegten Namen ab (kein stilles Überschreiben), schreibt `0644` + Eigentümer des Verzeichnisses und veröffentlicht per `hard_link` (nie `rename` über ein vorhandenes Ziel). Limit 64 MiB (wie `client_max_body_size`), Abbruch bei Verbindungsende/Fehler räumt die Staging-Datei, `uploads/` wird beim Start geleert. Audit `file_upload` mit Pfad und Größe. **Nachtrag 5.12.2026: mehrere Dateien je Vorgang.** Ein Formular trägt bis zu 20 `file`-Felder (`view::MAX_UPLOAD_FILES`, im Hinweis genannt); das Web liest sie der Reihe nach, committet jede Datei und öffnet erst dann die nächste — es lebt nie mehr als eine Staging-Datei. Scheitert eine (belegter Name, kein Dateiname, Daemon-Ablehnung, Limit), bleibt das bereits Übernommene im Release und der `422` sagt es („Eine Datei ist bereits im Release (…)“); der Erfolgs-Redirect trägt `?ok=<n>`, der Flash nennt die Anzahl. Das Gesamtvolumen je Vorgang deckelt das Body-Limit der Route bei 256 MiB (`view::MAX_UPLOAD_BODY_BYTES`); ein einzelnes Feld über 64 MiB lehnt weiterhin der Daemon ab. **Link 5.12.2026:** Die Seite hängt jetzt an zwei Stellen im Panel — „Dateien“ in der Aktionsspalte der Site-Liste und als erster Eintrag der Werkzeugzeile unter dem Site-Formular, beide nur für `admin`/`operator` wie die Seite selbst. **Upload-Seite 5.12.2026:** zusätzlich gibt es einen eigenen Menüpunkt „Dateien“ (`GET /files`, Gruppe „Websites`) und eine Karte auf der Statusseite — erst die Site wählen (`?site=<slug>`, ohne JavaScript, bei genau einer Site entfällt der Schritt), dann die Dateien; das Formular postet auf die bestehende Upload-Route, also dieselben Grenzen, dasselbe Audit, derselbe `?ok=<n>`-Flash. Ein veralteter oder leerer `?site=`-Wert endet nicht im `404`, sondern in einer Erklärung bzw. im ersten Schritt; Menüpunkt, Karte und Seite hängen an derselben Rollenprüfung | fertig |

## Welle 11 — die zurückgestellten Reste — **teilweise fertig**

Der letzte Durchgang nimmt die Liste „Offen — bewusst zurückgestellt“ Punkt für
Punkt. Reihenfolge nach Risiko: was nur einen nginx-Header, ein `apt-get` mit
Allowlist oder ein unprivilegiertes Diagnosewerkzeug braucht, zuerst; was eigene
Protokolle, fremde Zugangsdaten, Infrastruktur oder eine Abnahme auf der
Test-VM verlangt, zuletzt.

**Fertig in dieser Welle:** CSP je Site (53), PHP-Erweiterungen (54),
Netz-Diagnose (55).

**Bewusst noch offen, mit Grund:**

* **ICMP-Regeln und Port-Weiterleitung (Punkt 52)** — **in Welle 12 nachgeholt**,
  nachdem der Weg klar war: nicht über die `ufw`-Kommandozeile, sondern über
  einen verwalteten Block in `/etc/ufw/before.rules`. Die Begründung von damals
  bleibt richtig — es braucht Schreibzugriff auf `/etc/ufw` und eine Abnahme auf
  der VM; beides steht jetzt in [Welle 12](#welle-12--icmp-und-dnat--fertig-code-abnahme-offen).
* **Freie Compose-Dateien und `exec` in Container** — `privileged`,
  `network_mode: host`, `cap_add`, `devices` und fremde Bind-Mounts sind root
  über ein Formular; ein `exec` mit freiem Befehl ist ein Web-Terminal im
  Container und damit genau das, was „Bewusst nicht geplant“ ausschließt.
* **Zweite Datenbank-Engines (PostgreSQL/MongoDB)** — PostgreSQL ist in
  [Welle 13](#welle-13--postgresql-als-zweite-engine--teil-2-fertig-schreibend)
  als panel-eigene Engine gebaut (anlegen, Passwort, löschen, Tabellen, Dump);
  Rückweg und Engine-Wahl je Site folgten mit
  [Welle 23](#welle-23--postgresql-der-rückweg-5122026--fertig) und
  [Welle 24](#welle-24--engine-wahl-je-site-5122026--fertig), wiederholbar wurde
  das Anlegen mit
  [Welle 25](#welle-25--postgresql-anlegen-als-reparatur-5122026--fertig). Offen
  ist dort nur MongoDB: eigener Client, eigener Dump-Pfad, eigene
  Rechteverwaltung — ein Umbau der Datenbank-Seiten, kein Zusatz.
* **Panel-eigenes TLS** — das Panel hört auf Loopback hinter einem Proxy; ein
  eigenes Zertifikat dort bringt nichts und ein Listener auf `0.0.0.0` wäre eine
  neue Angriffsfläche, die eine eigene Abnahme braucht.
* **Unterkonten je Site** — jede Site-Route müsste den Zugriff filtern; eine
  Lücke wäre ein Datenleck zwischen Kunden. Eigener Schnitt mit eigenem
  Berechtigungstest.
* **WordPress-Installation und -Updates** — ein `core update` schreibt ins
  Release **und** in die Datenbank (`update-db`); ein Release-Rollback macht die
  Schemaänderung nicht rückgängig. Das braucht ein Konzept (Kopie, Sicherung,
  Rückweg) und eine Test-Domain.
* **GoAccess, APT-Repository unter fester Adresse** — die DNS-Challenge selbst
  ist gebaut (manuell) und am 5.12.2026 auf der Test-VM abgenommen: die acht
  Nachweise aus [`ABNAHME-DNS01.md`](ABNAHME-DNS01.md) §9 stehen, die Fehlerzeile
  `certificate_dns_finish_failed` im Audit eingeschlossen. **Nachgeholt am
  selben Tag:** die Provider-Anbindung (`[dns]` in `panel.toml`, Cloudflare) —
  sie setzt die TXT-Records selbst, schließt die Order in einem Lauf ab und
  erneuert ein Wildcard-Paar ohne Menschen; offen sind dort nur der Lauf gegen
  die echte API und weitere Anbieter ([`OFFEN.md`](OFFEN.md), Abschnitt 2 und
  3). GoAccess verlangt ein zusätzliches Paket (die eigene Auswertung deckt
  Top-Pfade, Fehler und Besucher schon ab), und die feste Host-Adresse ist eine
  DNS-/TLS-Aufgabe außerhalb dieses Repositories.

| # | Punkt | Umfang | Stand |
|---|-------|--------|-------|
| 53 | **Content-Security-Policy je Site** (Rest von Punkt 9) | `panel_core::Csp{sources, inline_scripts, inline_styles, data_images, allow_frames}` in `VhostOptions::csp` (`Option`, `None` = kein Header). Der Header wird **gebaut**, nicht getippt: Quellen sind `https://host[:port][/pfad]` mit optionalem `*.`-Label (nur `https,` höchstens zwölf, Dedupe), `object-src 'none'`/`base-uri 'self'`/`form-action 'self'` sind immer dabei, `frame-ancestors` ist `'none'` außer bei `allow_frames`. Prüfung dreifach: Formular (`Csp::parse_sources`), Core (`VhostOptions::validate` → `Csp::validate`, also auch für IPC und Datenbank) und Renderer (`spec.validate()` vor dem Schreiben). Rendering: eine `add_header`-Zeile im bestehenden `security_headers`-Block, `nginx -t`-geprüft; der Sandkasten-Test sieht den Header auf einer echten Antwort und sein Verschwinden ohne Schalter. Ein Formularfehler, wenn Quellen oder Unter-Schalter ohne den Hauptschalter gesetzt sind, statt sie still zu verwerfen | fertig |
| 54 | **PHP-Erweiterungen nachinstallieren** | `panel_system::phpext` mit einer Liste im Binary (`MODULES`: 23 Module, nur `php<version>-<modul>`-Pakete — PECL-Namen wie `php-redis` sind bewusst nicht dabei, weil sie ein zweites Namensschema wären). Lesen über `dpkg-query -W 'php8.3-*'` (nur `install ok installed`), nicht über `php -m`: die Seite zeigt, was der Paketmanager hat. Installieren über `apt-get install -y --no-install-recommends <paket>` mit 300 s Timeout (DEBIAN_FRONTEND/NEEDRESTART/LANG gesetzt) und anschließendem `systemctl reload php<v>-fpm` — seit 0.3.5 in einer transienten systemd-Unit (`panel-php-ext-<paket>`, `--collect --pipe --wait`), weil `paneld` sandboxed läuft und `dpkg` dort nicht schreiben darf; ein fehlgeschlagener Reload wird gemeldet, nicht verschwiegen. Beide Aufrufe laufen über `panel_system::exec` (Pipe-Drain, Gruppen-Kill) — apt startet `dpkg` und `http`. Ein bereits installiertes Modul geht nicht erneut an apt (idempotent). Seite `/php` (Nav `Php`, Gruppe „Websites“): je Version eine Tabelle plus Formular, das nur die fehlenden Module anbietet; Installieren nur für Admins (`guard_admin`), Audit `php_module_install` mit Modul und Version. Fehlt apt, sagt die Seite das statt einer leeren Tabelle. Ein laufender Paketvorgang („Could not get lock“) wird erklärt | fertig |
| 55 | **Netz-Diagnose (`/net`)** | `panel_system::netdiag`: `ping -c 4 -W 2 -n` und `traceroute -n -w 2 -q 2 -m 12`, beides mit fester Argumentliste — das Ziel ist der einzige freie Wert und wird gegen die DNS-Grammatik geprüft (Adresse oder Hostname, kein führendes `-`, also keine Option aus dem Formular). Keine rohen Sockets im Panel. Timeouts 20 s / 60 s über `exec` (Gruppen-Kill); ein Timeout ist ein **Ergebnis** (`timed_out`), kein Fehler, ein fehlendes Werkzeug ebenso (`available: false`). Ausgabe (stdout+stderr) auf 8 KiB gekappt und geflaggt, im `<pre>` escaped. IPv6 nur mit `ping` (traceroute bräuchte ein eigenes Werkzeug — der Fehler sagt das). Neue IPC-Requests `NetDiagnose`/`Response::NetDiagnose` (bewusst nicht `NetProbe`, das schon DNS/TCP prüft), Seite `/net` (Nav `Net`, Gruppe „System“). Lesen alle Rollen, starten nur mit Schreibrecht | fertig |

## Welle 12 — ICMP und DNAT — **fertig (Code), Abnahme offen**

Punkt 52 war der letzte Rest, der in Welle 11 aus gutem Grund liegen blieb: Er
verlangt Schreibzugriff auf `/etc/ufw/before.rules`, und ein Fehler dort trennt
den Host vom Netz. Der Durchgang hat ihn trotzdem genommen, weil die Alternative
„für immer offen“ ist.

**Fertig in dieser Welle:** Punkt 52 (Ping-Schalter und Port-Weiterleitung).

Was die Abnahme auf der VM noch zeigen muss, steht Schritt für Schritt in
[ABNAHME-ICMP-DNAT.md](ABNAHME-ICMP-DNAT.md): dass ein gesperrter Ping wirklich
verworfen wird, dass die PMTU-Typen weiter durchkommen, dass eine Weiterleitung
auf einen zweiten Host trägt, und dass der Rückweg (`before.rules` aus der
Sicherung, `ufw reload`) den Ausgangszustand wiederherstellt. Die Unit-Tests
prüfen den erzeugten Text und den Rollback, nicht den Kernel — deshalb steht
„fertig (Code)“ und nicht „fertig“.

**Bewusst noch offen, mit Grund:**

* **IPv6-Weiterleitung.** DNAT läuft über `iptables`; für `ip6tables` bräuchte
  es eine zweite Tabelle mit eigener Abnahme. Das Formular lehnt ein IPv6-Ziel
  mit einem Satz ab, der das erklärt, statt es stillschweigend zu ignorieren.
* **Docker neben `ufw`.** Ein vorhandener `*nat`-Abschnitt wird weiterbenutzt
  (kein zweiter, der die Ketten neu deklariert), aber Docker setzt seine Ketten
  zur Laufzeit selbst neu. Das ist ein Betriebsthema, kein Formularfeld.

## Welle 13 — PostgreSQL als zweite Engine — **Teil 2 fertig (schreibend)**

MariaDB ist die Engine, die das Panel **verwaltet**: Anlegen, Passwort,
Rechte, Dump, Restore, Prozesse, SQL-Konsole — alles über Site-Slugs und
`site_<slug>`. PostgreSQL daneben zu stellen heißt nicht „ein zweiter Client“,
sondern jede dieser Flächen ein zweites Mal, mit eigenem Dialekt, eigenen
Fehlerbildern und einer Rollen-Semantik, die es in MariaDB nicht gibt (Rollen
sind clusterweit, `GRANT` gilt pro Datenbank, `DROP DATABASE` lässt die Rolle
zurück). Deshalb ist die Welle geteilt.

**Fertig in Teil 1:** `panel_system::pgsql` und die lesende Karte auf
`/databases` — Version, Datenbanken, Eigentümer, Größe.

**Fertig in Teil 2:** die schreibende Seite `/databases/postgres`. Anlegen
(Datenbank, Rolle und `GRANT` in einem Skript), Passwort wechseln, Löschen
(`pg_terminate_backend` vor `DROP DATABASE`, sonst bricht der Drop an einer
offenen Verbindung ab), Tabellen mit Größen, die Verbindungen des Clusters und
`pg_dump` als Download. Die Zeile in `pg_databases` (Migration 0012) merkt sich
Name, Rolle und Passwort; gelöscht wird sie erst, wenn der Daemon den Drop
bestätigt hat — ein fehlgeschlagener Drop versteckt die Datenbank nicht.

Vier Entscheidungen, die den Zugriff prägen:

* **`runuser -u postgres -- psql`.** Die Peer-Authentifizierung des
  Unix-Sockets prüft den Systembenutzer; als `root` bekäme das Panel „Peer
  authentication failed“, egal welches Passwort es mitgäbe.
* **SQL über stdin, nie `-c`.** Ein Skript mit einem erzeugten Passwort stünde
  sonst für jeden lokalen Benutzer in `ps`.
* **`PgId` lehnt ab, was PostgreSQL abschneiden würde.** 63 Byte, `[a-z0-9_]`,
  Sperrliste — ein stillschweigend gekürzter Name wäre eine andere Datenbank als
  die, die das Formular anzeigt. Zu lange Eingaben werden abgelehnt, nicht
  gekürzt.
* **Die Namensgrenze steht an einer Stelle.** `pgsql::pair(db, rolle)` prüft
  beide Namen zusammen: `site_<stamm>` gehört zu `s_<stamm>`, sonst nichts. Ein
  manipulierter Request kann damit höchstens die eigene Datenbank treffen — und
  nur, wenn das Panel eine Zeile für sie hat. `tables` und `dump` tragen nur den
  Datenbanknamen und leiten die Rolle daraus ab, prüfen das Paar aber genauso.

**Bewusst noch offen, mit Grund:**

* **Engine-Wahl je Site.** Eine PostgreSQL-Datenbank ist hier *panel-eigen*, keine
  Site-Ressource: `site_databases` hängt an einem Slug, `pg_databases` nicht.
  Eine Site an eine Engine zu binden hieße, `SiteSpec` zu erweitern, und jeder
  Deploy müsste die Wahl mitnehmen — ein eigener Entwurf, kein Häkchen dieser
  Welle. Die Verbindungsdaten für die Anwendung stehen auf der Seite. **Gebaut
  in [Welle 24](#welle-24--engine-wahl-je-site-5122026--fertig)** (5.12.2026),
  nachdem [Welle 23](#welle-23--postgresql-der-rückweg-5122026--fertig) den
  Rückweg geliefert hatte.
* **Restore eines PostgreSQL-Dumps.** `pg_dump` liefert
  `COPY`-Blöcke mit `\.`-Trennern; ein Restore über die bestehende
  Upload-Strecke müsste das erkennen, statt es als SQL zu behandeln — sonst
  importiert er Unsinn. Der Dump selbst ist fertig (`--no-owner --no-acl`, damit
  er in eine frische Datenbank ohne die alten Rollen passt).
* **Verbindungen beenden.** Die Aktivitätsseite ist bewusst lesend: ein
  `pg_terminate_backend` auf der falschen PID beendet die Sitzung eines
  Menschen. Wer das braucht, sieht die PID und benutzt `psql`. Der einzige
  Terminate im Code ist der im Drop-Skript, auf die eigene Datenbank begrenzt.
* **MongoDB.** Braucht einen eigenen Client, ein eigenes Rechte-Modell und hat
  mit MariaDB/PostgreSQL keine gemeinsame Fläche — ein eigenes Modul, kein
  dritter Zweig in diesem.

## Welle 14 — zwei Rückwege: Änderungsverlauf und Host-Wiederaufbau (5.12.2026) — **fertig**

Bis hierher gab es zwei Rückwege: das Release-Rollback (Punkt 7) und das
Zurückspielen einer Site aus ihrem `www-*.tgz`. Was dazwischen fehlte, war der
Rückweg für die **Konfiguration** — ein falsch gesetztes Häkchen ließ sich nur
durch Erinnern zurücknehmen — und der für den **Host**, wenn nicht eine Site,
sondern das Panel selbst kaputt ist. Beide fehlen bei aaPanel; dort hilft in
beiden Fällen nur ein Terminal und die Erinnerung.

**Punkt 53: Änderungsverlauf je Site („Änderungen“, `/sites/{slug}/changes`).**

Eine Zeile je Änderung, die den Zustand **davor** festhält
(`migrations/0014_site_history.sql`). Der Snapshot entsteht dort, wo geschrieben
wird — im Site-Formular, beim Speichern eines Projekts und auf dem Rückweg von
einer ACME-Order —, nicht per Trigger: `site_domains` wird bei jedem Speichern
gelöscht und neu geschrieben, ein Trigger auf `sites` sähe also schon die neuen
Domains und könnte den alten Zustand nicht mehr rekonstruieren. Deshalb liegt
die Domainliste als JSON in der Zeile.

Die Seite baut aus den Einträgen eine Kette (Gegenwart, Eintrag 1, 2, …) und
zeigt je Eintrag den Unterschied zum nächsten in Menschensprache („WebSocket:
an → aus“, „Domains: + neu.example“, „Projekt: Node.js 20, Port 3000, …“).
„Diesen Stand wiederherstellen“ ist derselbe Weg wie ein Speichern im Formular:
`SiteDraft::from_site` → `to_spec_for` → `Request::SiteApply`, danach
`save_site`. Ein Revert schreibt vorher selbst einen Snapshot (Audit
`site_revert`), sonst wäre der Weg zurück einseitig. Schlägt der Daemon ab,
bleibt die Zeile, wie sie war, und bekommt nur `last_error` — genau wie beim
Formular.

Was **nicht** im Snapshot steht und warum: `status`/`last_error` (Laufzeit),
`docroot` (dort liegen die Releases), die Git-Zugangsdaten (ein Konfigurations-
Rückweg darf den Deploy nicht abschalten) sowie PHP-Poolwerte, Cron-Jobs und
Release-Dateien — dafür gibt es `/sites/{slug}/php`, `/sites/{slug}/cron`, das
Release-Rollback und das Backup. Aufbewahrt werden 50 Zustände je Site; die
Zahl ist ein Notizzettel, kein Archiv.

**Punkt 54: `panelctl restore-host`.**

Drei Stufen: `plan` (nur lesen: neueste Datei je Art, SHA-256, Ziel), `--apply`
(schreiben) und `--yes` (bestätigen). Ohne `--apply` schreibt der Befehl nichts;
mit `--apply` ohne `--yes` bricht er ab. Vor dem ersten Schreibzugriff prüft er
**jede** Prüfsumme erneut — ein `panel-backup`-Lauf dazwischen, eine abgebrochene
Kopie oder eine volle Platte stoppt den Lauf, statt einen halben Host
hinterlassen.

Was er schreibt: die Datenbank als Dateikopie (mit `-wal`/`-shm` weg, sonst
spielt SQLite ein Log ab, das zur alten Datei gehört), `paneld-etc-*.tgz` nach
`/etc` (`paneld/`, `kodimans/`), `nginx-sites-*.tgz` nach `/etc`
(`nginx/sites-available/`) und mit `--with-www` das `www-*.tgz` nach `/var/www`.
Vorher wandern Datenbank, `/etc/paneld`, `/etc/kodimans` und die Site-Dateien in
ein `vor-restore-<unix>.tgz` im Backup-Verzeichnis; `/var/www` ist davon
ausgenommen (groß, und der alte Stand ist das vorherige Release jeder Site).

Zwei Grenzen sind Absicht: **nichts wird gelöscht** — Entpacken geht über den
Bestand, eine Datei, die nur auf dem Host existiert, überlebt; der Befehl stellt
den Stand des Backups wieder her, er verwandelt den Host nicht in das Backup.
Und **Symlinks** werden nur angelegt, wenn ihr Ziel relativ ist und den Baum
nicht mit `..` verlässt (das `current -> releases/<release>` der Sites bleibt,
ein `current -> /etc/shadow` nicht). Pakete, Konten und `panel.toml` fasst der
Befehl nicht an: die gehören zum Grundsystem, und sie aus einem Archiv zu raten
ist der Weg, auf dem ein Restore zur Neuinstallation wird.

## Welle 15 — Domain-Ampel und CAA-Präflight (5.12.2026) — **fertig**

Die Netz-Diagnose (Punkt 55) beantwortet „erreiche ich etwas?“; sie beantwortet
nicht „wird Let's Encrypt diese Domain ausstellen können?“. Genau diese Frage
kostet heute zwei Dinge: eine gescheiterte HTTP-01-Challenge, deren Meldung
(`unauthorized`) den Grund nicht nennt, und einen `CAA`-Record, der die CA
ausschließt und den die CA erst nach der Bestellung verrät. Beides ist vorher
bekannt — es steht im DNS.

**Punkt 56: DNS-Präflight (`/sites/{slug}/check`, `Request::DomainCheck`).**

`panel_system::domaincheck` ist ein kleiner DNS-Client im Binary: eine
UDP-Anfrage je Typ, `A` (1), `AAAA` (28), `CAA` (257), `MX` (15), Antwort-IDs
gegen fremde Pakete geprüft, Namenskompression mit Schleifenschutz, 32 Records
je Antwort, zwei Sekunden je Abfrage. Kein `dig`: das Werkzeug steckt in
`bind9-dnsutils` und fehlt auf minimalen Hosts; sein Textformat zu parsen wäre
der brüchigere Teil der Aufgabe. Kein externer Resolver: gefragt werden die
Nameserver aus `/etc/resolv.conf`, und wenn dort keiner steht, sagt die Seite
das — `8.8.8.8` hinter dem Rücken des Betreibers wäre ein Datenabfluss.

Die Ampel hat drei Zustände und eine Regel: **Rot** nur bei einer Tatsache, die
das Panel selbst gesehen hat — NXDOMAIN, keine Adresse, ein `CAA`-Satz, der die
CA nicht nennt, `issue ";"`, oder ein unbekanntes Feld mit Critical-Flag.
**Gelb** ist alles, was sich nicht fragen ließ (Timeout, SERVFAIL, kein
Resolver): ein kaputter Resolver ist kein kaputtes Zertifikat. Der CAA-Satz
wird nach RFC 8659 gesucht: vom FQDN aufwärts bis zur ersten Zone mit Records,
`issuewild` gilt für Wildcards (und nur dann), Parameter nach `;` schmälern das
Konto, nicht die CA.

**Präflight vor jeder Order.** Dieselbe Funktion läuft im Daemon an zwei
Stellen: im Formular-/Projekt-/API-Pfad vor `apply_acme_bootstrap` (Ablehnung
mit Code `dns`, also auf der Seite statt im Log) und in `renew_expiring` vor
der automatischen Erneuerung (Warnung über `notify` statt Order). Nur Rot
blockiert; Gelb lässt die Bestellung laufen, weil das Panel dann nichts weiß.
Damit ist jede fehlgeschlagene Bestellung erklärbar, und die Rate-Limits der CA
werden nicht mit Versuchen verbrannt, die nicht scheitern können.

Ein Adressvergleich („die Domain zeigt auf 203.0.113.7, dieser Host nutzt
192.0.2.5“) ist eine **Notiz**, keine Ampel: hinter NAT oder einem CDN ist das
der Normalfall, und die Adresse des Hosts ist über `connect` auf einen
UDP-Socket nur die, die die Routing-Tabelle wählt.

## Welle 16 — Cron-Gesundheit je Job (5.12.2026) — **fertig**

Ein Cron-Job ist die einzige Stelle im Panel, an der etwas regelmäßig läuft,
ohne dass jemand hinsieht. Genau deshalb war die Seite bisher falsch beruhigend:
`/sites/{slug}/cron` zeigte den Zeitplan und den Befehl, also die Absicht — nicht
das Ergebnis. Der Exit-Marker aus Welle 6 (`kodimans-exit=…`) war ein Anfang,
aber ein Job ohne Zeile sieht aus wie ein Job, der läuft, und ein Job, der seit
einem Jahr täglich scheitert, hat tausend Zeilen, von denen keine auffällt.

**Der Wrapper.** Aus der Zeile wird ein kleiner Rahmen:

```text
cd '<current>' && flock -n '<root>/cron-state/<slug>/<name>.lock' \
  /bin/sh -c '<payload>' >> '<log>' 2>&1
```

`flock -n` ist der Überlappungsschutz: ein `php artisan schedule:run`, das
länger dauert als sein Zeitplan, wird beim nächsten Tick **übersprungen**, nicht
ein zweites Mal gestartet. Der übersprungene Tick schreibt nichts — das ist die
ehrliche Antwort, denn ein Fehlschlag war er nicht. Der Payload schreibt vor dem
Befehl `kodimans-start=<stamp> <name>` und danach
`kodimans-exit=<code> <stamp> <name>`, beides über `printf`, weil die
Prozentzeichen im `date`-Format durch `\%` escapt werden müssen (cron macht
daraus wieder `%`) und `echo` dafür die falsche Wahl wäre.

**Die Sperre als Zustand.** `cron::store` legt die Sperrdatei je Job an
(`0640 root:<Gruppe des Job-Users>`, ohne auflösbare Gruppe `0644`) — der
Wrapper sperrt nur, er erzeugt nicht, denn er läuft als `www-data` in einem
Verzeichnis, das root gehört. Dieselbe Datei beantwortet die Frage „läuft
gerade?“: `cron::running` versucht ein exklusives `flock` per
`File::try_lock` und bekommt `WouldBlock`, solange der Job läuft. Damit
braucht die Seite keinen zweiten Kanal und keinen Heartbeat.

**Drei Zustände statt einer Zahl.** `cron::states` liest die letzten 256 KiB des
Logs, paart Start und Ende zu einem `Run` (die Dauer fällt aus den beiden
Stempeln) und zählt die Fehlschläge in Folge:

* **ok / Exit n** — der letzte Lauf ist beendet, der Code steht im Log;
* **läuft seit …** — ein Start ohne Ende *und* die Sperre wird gehalten;
* **abgebrochen** — ein Start ohne Ende und die Sperre ist frei: der Prozess
  wurde beendet (`SIGKILL`, OOM, Reboot). Ohne die Sperre stünde hier ewig
  „läuft seit drei Tagen“, und die Seite hätte gelernt zu lügen.

**Der Alarm.** `alerts.rs` schickt nach zwei Fehlschlägen in Folge eine Warnung
mit dem Topic `cron-failed:<slug>:<name>` und nennt Job, Anzahl, letzten
Exit-Code und Log-Pfad. Ein Topic je Job, damit die Erholung genau eine Meldung
aufhebt; die Schwelle ist zwei, weil ein einzelner Fehlschlag oft ein Deploy
ist, der gerade `current` umschaltet. Der Scan liest die Sites aus
`<cron_dir>` statt aus `panel.db` — ein auf der Shell angelegter Job hat auch
eine Datei.

**Die Migration ist der nächste Speichervorgang.** `parse` liest das alte
Format (`cd … && <command> >> <log> 2>&1; echo "kodimans-exit=$? …"`)
unverändert, ein Job aus einer früheren Version läuft also weiter, bis jemand
ihn speichert. Der System-Cron behält seinen einfachen Suffix: seine Jobs laufen
als root, ein `mysqldump` stapelt sich nicht in Sekunden, und ein Lock für
root-Jobs wäre eine eigene Entscheidung mit eigener Abnahme.

Hergeleitet ist das mit einem Wegwerf-Programm gegen die echte Shell: die
gerenderte Zeile wurde wie von cron behandelt (`\%` → `%`, fünf Felder und
Benutzer abgeschnitten) und ausgeführt; ein Befehl mit `'`, `$`, `;` und einer
Pipe lief unverändert, `kodimans-start`/`-exit` landeten im Log, und ein
fehlschlagender Befehl gab Exit 1 zurück und wurde als ein Fehlschlag gezählt.
Was der Wegwerf-Lauf **nicht** beweist, ist `flock` selbst — auf diesem Mac gibt
es das Werkzeug nicht; das gehört in die VM-Abnahme.

## Welle 17 — Traffic-Kontingent je Site (5.12.2026) — **fertig**

„Wie viel hat diese Site diesen Monat übertragen?“ war die eine Frage, die
`/sites/{slug}/stats` nicht beantworten konnte: die Live-Statistik zählt ein
Fenster von ein paar Tagen, der Verlauf speichert die Tage — aber die Summe
eines Kalendermonats musste man selbst addieren. Und eine Site, die ihr
Kontingent überschreitet, sagte es niemandem.

**Die Zahl.** `panel_system::stathistory::month` summiert die gespeicherten Tage
des Kalendermonats, in dem „heute“ liegt — bewusst nicht das Fenster, das am
neuesten Tag hängt: ein Monatskontingent beginnt am Ersten bei null, und ein
Site-Ruhezustand im November darf nicht als Dezember-Traffic erscheinen. Der
Report trägt den Monat (`month`, `month_bytes`, `month_days`), damit die Seite
nicht selbst über ein Fenster summiert, das sie frei wählen kann (`?days=7`
würde sonst eine Woche als Monat ausgeben).

**Zwei Kopien, ein Wert.** Die Wahrheit steht in `sites.quota_bytes`
(Migration `0015_site_quota.sql`, `NULL` = unbegrenzt), und der Verlauf hält sie
mit (`site_history.quota_bytes`) — sonst ließe ein Revert aus Welle 14 eine
Einstellung stehen, die zum festgehaltenen Zeitpunkt anders war. `paneld` öffnet
`panel.db` nicht, deshalb bekommt es die Zahl im `SiteSpec` (Grenzen 1 MiB … 1
PiB in `SiteSpec::validate`, auf beiden Seiten des Sockets geprüft) und legt
seine eigene Kopie in `<stats>/<slug>.quota` ab: eine Zeile, `0600`, atomar
geschrieben. Das ist dieselbe Bauform wie `/etc/cron.d` (die Datenbank besitzt
die Jobs, der Daemon liest die Datei), und deshalb steht auch hier eine
Abnahme in [`OFFEN.md`](OFFEN.md): zwei Kopien können auseinanderlaufen. Weicht
die Kopie von der Zeile ab, sagt die Verlaufsseite das, statt eine der beiden zu
verschweigen.

**Anzeige.** Die Verlaufsseite bekommt eine Karte „Kontingent <Monat>“ mit
Prozentwert (grau, bernstein ab 80 %, rot ab 100 % — nie gekappt), „x von y“ und
der Zahl der gespeicherten Tage; die Live-Statistik verlinkt bei gesetztem
Kontingent auf den Verlauf, weil ihr Fenster nicht bis zum Monatsanfang reicht.
Im Formular steht das Feld in **GiB** (Komma oder Punkt, leer = unbegrenzt);
gespeichert werden Bytes, und `gib_text` schreibt den Wert so zurück, wie er
getippt wurde. Der Änderungsverlauf nennt die Zeile „Traffic-Kontingent:
unbegrenzt → 20.0 GiB pro Monat“.

**Der Alarm.** `alerts.rs` liest je Site die Kopie und die gespeicherte Historie,
summiert den Monat und meldet `quota:<slug>`: Warnung ab 80 %, kritisch ab
100 % — ein Topic, damit die Erholung (der Monatsanfang) genau eine Meldung
aufhebt. Eine Site ohne Kontingent-Datei ist nicht auffällig, sondern
unbegrenzt; eine unlesbare Historie schweigt, denn das ist ein Problem der
Verlaufsseite und kein Alarm alle zehn Minuten.

**Nicht in dieser Welle: die Drosselung.** `bandwidth_kbps` im Vhost könnte sie
tragen, aber eine automatische Begrenzung, die der Daemon in einen Vhost
schreibt, den das Web gerendert hat, ist ein eigener Zuschnitt: wer schreibt
zurück, wie wird beim Monatswechsel wieder geöffnet, was passiert, wenn die Site
gerade deployt? Die Zahl und die Warnung sind die Grundlage; die Drosselung
bleibt in [`OFFEN.md`](OFFEN.md) stehen.



## Welle 18 — Restore-Probe (5.12.2026) — **fertig**

Ein Backup, das sich nicht zurückspielen lässt, ist keines — und bis zu dieser
Welle merkte man das erst an dem Tag, an dem man es brauchte. `panel-backup`
schreibt vier Teile, `panelctl restore-host` kann sie zurückspielen, und niemand
prüfte, ob das jüngste `www-*.tgz` überhaupt noch vollständig ist. Die Probe
liest die vier Teile des jüngsten Laufs und beantwortet je Teil eine Frage:
*würde ein Restore daraus funktionieren?*

**Lesen statt entpacken.** `panel_system::backupprobe` streamt jedes Archiv
durch `gzip`+`tar` und liest jeden Eintrag bis zum Ende. Ein abgeschnittenes
gzip und ein tar, das mitten in einer Datei endet, scheitern genau dort; ein
`..` im Pfad bricht die Prüfung ab (derselbe Riegel wie beim Restore). Geschrieben
wird nichts, also kann eine Probe den Host nicht füllen, den sie schützen soll.

**Die Datenbank-Kopie wird geöffnet, nicht geglaubt.** Ein `.db`-Snapshot ist
eine gewöhnliche SQLite-Datei: Kopf, Seitengröße und die Seitenzahl müssen zur
Dateigröße passen — das fängt die zwei Arten, wie eine Kopie in der Praxis
bricht (abgebrochener Schreibvorgang, „Datei ist keine Datenbank“). Liegt
`sqlite3` auf dem Host, fragt die Probe zusätzlich `PRAGMA integrity_check`;
fehlt es, schreibt der Bericht „nur Kopf geprüft“ statt „ok“.

**Das aktive Release, nicht der ganze Baum.** Alle Releases aller Sites
wöchentlich zu hashen kostete Gigabytes für eine Aussage, die niemand braucht.
Der erste Durchlauf sammelt nur die kleinen Fakten — das Ziel von
`<slug>/current` (ein Symlink im Archiv, der nie angelegt wird), die Manifeste
und die Release-Namen. Der zweite hasht die Dateien des **aktiven** Releases und
vergleicht sie mit dem Manifest, das der Deploy geschrieben hat. Eine Site ohne
Manifest zählt als übersprungen, nicht als geprüft: „ich kann es nicht besser
wissen“ ist ehrlicher als ein grüner Haken.

**Ein Bericht, eine Sperre, ein Alarm.** Das Ergebnis liegt in
`<root>/backup-probe.json` (`0600`, atomar) — `paneld` öffnet `panel.db` nicht,
dieselbe Bauform wie `<stats>/<slug>.quota`. Ein `flock` auf
`<root>/backup-probe.lock` verhindert zwei gleichzeitige Läufe; es wird **vor**
dem Start genommen, damit ein zweiter Klick `busy` bekommt statt einer zweiten
Runde über dieselben Dateien. Der Timer ist neustartfest: der Loop vergleicht
stündlich die Uhr mit `at` und startet, wenn der Lauf eine Woche her ist. Der
Alarm `backup-probe` ist kritisch bei Befunden und eine Warnung ab acht Tagen;
ein leeres Backup-Verzeichnis bleibt bei `backup-missing`, weil zwei Meldungen
für denselben Zustand nur beide ungelesen lassen.

**Was die Probe nicht beweist.** Daß nginx die Konfiguration gegen das
installierte nginx akzeptiert, daß ein Paket installiert ist, oder daß die
Datenbank in der Version öffnet, gegen die `panel-web` gebaut ist. Sie beweist,
dass die Bytes da, vollständig und seit dem Deploy unverändert sind — und genau
das ist die Frage, die ein Backup beantworten muss.

**Abnahme (6.12.2026).** Der VM-Lauf steht in `WORKLOG.md` — und
er hat den Entwurf korrigiert: die Probe wies **jedes** echte `tar`-Archiv ab,
weil `clean_name` jeden Verzeichniseintrag verbot (`./`, `paneld/`, …; `tar -C …`
`.`, Punkt am Zeilenanfang, schreibt sie). `clean_name` bekommt jetzt den
Eintragstyp, drei Tests decken den Fall, und gegen die Archive der VM meldet die
Probe vier Mal `Ok` — der Fix selbst ist 0.3.9 (Detail:
[`../CHANGELOG.md`](../CHANGELOG.md) `[0.3.9]` „Behoben“). Die acht Abnahmeschritte
((1) erster Lauf, (2) Journalzeile, (3) `busy` bei parallelen Läufen, (4)–(5)
Befunde, (6) Warnung ab acht Tagen, (7) Knopf während eines Laufs, (8)
`probe_busy` und `/audit`) sind am 6.12.2026 gefahren;
`packaging/proxmox/acceptance-wave18.sh` wiederholt sie.

## Welle 19 — Remote-Kopien verschlüsseln (`age`) (5.12.2026) — **fertig**

Die Welle 18 hat geprüft, ob die Kopien *vollständig* sind. Diese fragt, ob sie
*fremdgehen dürfen*: die vier Teile in `/var/backups/kodimans-panel` enthalten
die Sitzungstabelle, die Passwort-Hashes und die privaten Schlüssel unter
`/etc/paneld`. Wer sie mit `rclone` in einen Bucket schickt, schickt genau das
mit — in einen Speicher, den jemand anderes liest und dessen Zugriffsprotokoll
man nicht sieht. `rclone` verschlüsselt den Transport; was danach liegt, liegt
offen.

**Verschlüsseln vor dem Upload, nicht im Verzeichnis.** `panel_system::backupage`
ruft `age --encrypt --recipient <age1…>` auf und legt das Ergebnis in
`<backup>/.upload/<name>.age` ab; `rclone` lädt diese Datei hoch, danach wird sie
gelöscht. Die lokalen Kopien bleiben Klartext — Restore-Probe,
`panelctl restore-host` und der Download lesen sie, und `0700 root` auf dem Host
ist ein anderes Versprechen als ein Bucket. Eine Probe, die erst entschlüsseln
müsste, prüfte außerdem das falsche.

**Ein öffentlicher Schlüssel in `panel.toml`, der private beim Betreiber.**
`[backup] age_recipient` trägt einen `age1…`-Empfänger (62 Zeichen, bech32,
geprüft in `Config::validate` und noch einmal vor jedem Upload — ein fast
richtiger Schlüssel verschlüsselt in einen Schlüssel, den niemand hat, und das
fällt erst an dem Tag auf, an dem man die Kopie braucht). Das Staging liegt im
Backup-Verzeichnis und nicht in `/tmp`: ein `www-*.tgz` ist Gigabytes groß, `/tmp`
ist meist ein tmpfs, und `backup::list` listet nur reguläre Dateien — die
`.upload`-Unterebene erscheint also nie auf `/backups`.

**Ohne `age` wird nicht hochgeladen.** Ein Rückfall auf Klartext wäre der eine
Fehler, den niemand bemerkt; stattdessen steht der Grund in `note` neben dem
`rclone`-Zustand, weil beide Binaries kaputt sein können.

**Aufbewahrung und „fehlt noch“ kennen den Zusatz.** `is_backup_name` akzeptiert
`…age`, sonst bliebe jede ältere Kopie für immer im Ziel; die Liste „lokal, aber
nicht auf dem Ziel“ vergleicht denselben Namen mit und ohne Suffix.

**Herunterladen entschlüsselt nur mit Schlüssel.** `backup_age_identity` (Pfad
zur privaten Datei) macht aus `…age` wieder den Namen, den der Restore-Weg kennt,
und löscht das Chiffrat; ohne Identität bleibt die Kopie verschlüsselt, und der
Bericht sagt das (`downloaded_encrypted`, Flash `downloaded_locked`) statt einen
Restore zu versprechen. Der Schlüssel darf auf dem Host liegen — aber nicht unter
`/root`: `paneld` hat `ProtectHome=yes` und sieht `/root` nicht, `/etc/paneld`
mit `0600 root` eignet sich.

**Grenzen, ehrlich.** Nur native `age1…`-Empfänger; SSH-Public-Keys und
`age`-Plugins sind ein anderer Pfad in `age` und gehen über ein Wrapper-Skript in
`age_bin`. Und der Schlüssel schützt nur, was das Panel selbst hochlädt: wer die
Kopien per `scp` weiterschiebt, hat wieder Klartext.

## Welle 20 — der zweite Faktor als Pflicht (5.12.2026) — **fertig**

Die Welle 8 hat den zweiten Faktor gebaut: TOTP, Wiederherstellungscodes,
`/account/2fa`, Login in zwei Schritten, und der Härtungs-Check `admin_2fa`
nennt jedes Konto ohne bestätigten Faktor. Erzwungen war nichts — ein Admin
mit Passwort allein kam überall hin, und genau das ist der Fall, gegen den ein
zweiter Faktor schützt.

**Die Pflicht ist ein Schalter, keine Voreinstellung.**
`require_2fa_for_admins` in `panel.toml` (Default `false`) macht aus dem Hinweis
eine Bedingung. Der Default ist bewusst so herum: eine falsch gehende Uhr macht
jeden TOTP-Code ungültig, und ein Panel, das den einzigen Admin am Tag der
Installation aussperrt, wäre schlimmer als das Risiko, das es entfernt.

**Eine Middleware, nicht ein Guard.** Die Seiten, um die es geht, sind die
Leseseiten (`/sites`, `/monitoring`, `/backups`): sie fragen nur „ist da eine
Sitzung“, nicht „welche Rolle“. `two_factor_gate` sitzt deshalb in derselben
Kette wie der Adressfilter (`network_gate`), aber innen — erst die Adresse, dann
der Faktor. Offen bleibt nur, was aus dem Zustand herausführt: `/account*` (dort
steht die Einrichtung), `/login*`, `/logout`, `/setup` und `/healthz` (eine
Proxy-Probe darf nicht am fehlenden Faktor scheitern). Alles andere antwortet
mit `303 /account`; ein Bearer-Token, das kein Browser geschickt hat und keiner
Umleitung folgen kann, bekommt `403` mit einem Satz, der die Handlung nennt.

**Abschalten ist gesperrt, solange die Pflicht gilt.** Sonst wäre die
Einstellung ein POST davon entfernt, von derselben Sitzung aufgehoben zu werden,
die sie schützt. `two_factor_disable` antwortet mit `422`, schreibt
`totp_disable_failed` mit `required by configuration` ins Audit-Log, und
`/account/2fa` zeigt statt des Formulars den Weg: Zeile in `panel.toml`
entfernen, `panel-web` neu starten. Derselbe Weg ist die Rückkehr, wenn das
Gerät verloren geht — die einzige, die eine gestohlene Sitzung nicht nehmen kann.

**Sofort wirksam, ohne neue Anmeldung.** `user_by_id` liest
`totp_confirmed_at` bei jeder Anfrage neu; nach dem Bestätigen ist die Sperre im
selben Cookie weg. Nur die Änderung an `panel.toml` braucht einen Neustart, weil
`panel-web` die Datei beim Start liest (wie `trust_proxy`).

**Was die Pflicht nicht ist.** Sie bindet die Rolle `admin`; Operatoren und Leser
behalten ihre Seiten ohne zweiten Faktor, und der Härtungs-Check nennt sie
weiter. Sie ersetzt auch keine Passwortregel: ein Konto ohne bestätigten Faktor
kommt an die Einrichtung, weil es das Passwort schon hatte — genau wie beim
Login ohne Pflicht.

## Welle 21 — Certificate Transparency als Wächter über die eigenen Namen (5.12.2026) — **fertig**

Der Punkt stand in [`OFFEN.md`](OFFEN.md) §3 als letzte Vormerkung:
*Certificate-Transparency-Monitor*. Der Gedanke dahinter ist so einfach wie
nützlich — jedes öffentlich vertraute Zertifikat landet in einem CT-Log, also
steht dort, wer für einen Namen ein Zertifikat bekommen hat. Ein Name, den
niemand hier bestellt hat, ist der früheste Hinweis auf eine falsch delegierte
Domain, einen Hoster-Wechsel mit alten Einträgen oder eine Zertifizierungsstelle,
der jemand etwas glauben gemacht hat.

**Eine Abfrage, ein Tag, eine Datei.** `paneld` liest beim Lauf die SANs aus
`<ssl>/*/fullchain.pem` (dieselbe Prüfung wie `/certificates`, dieselbe
Symlink-Regel), fragt `crt.sh` je Domain einmal und schreibt den Bericht nach
`<root>/ct.json` (`0600`, atomar, wie `backup-probe.json`). Die Seite liest nur
diese Datei: kein Netzaufruf im Web-Request, keine Wartezeit auf einen fremden
Dienst. Der Loop vergleicht wie die Restore-Probe die Uhr mit dem Bericht, statt
zu schlafen — ein Neustart verschiebt nichts.

**Die Teilstring-Falle.** `crt.sh` sucht `q=` als Teilstring; `example.com`
liefert auch `notexample.com`. Jeder Eintrag wird deshalb lokal gegen den
gefragten Namen gefiltert (`covers`), und die „fremden Namen“ entstehen aus
derselben Regel: ein Host aus einem CT-Eintrag, den das eigene Zertifikat nicht
bedient. Ein Wildcard deckt dabei genau eine Ebene — `*.example.com` deckt
`shop.example.com`, nicht `example.com` und nicht ein zweites Wildcard. Das ist
die Regel, die ein Browser anwendet, und sie ist der Grund, warum ein fremdes
Wildcard auf der eigenen Domain hier auffällt.

**Was die Karte nicht behauptet.** Sie ist absichtlich ruhig: keine Farbe für
„sauber“, kein Alarm für „fremd“ in der Tabelle — die Zertifikatstabelle
darüber trägt die Farbe. Ein Befund ist ein Hinweis für einen Menschen
(`mail.example.com` kann ein Mailserver sein, den ein Kollege bestellt hat), und
ein Host ohne Netz zeigt seinen letzten Stand mit Datum statt einer roten Karte.
„Nicht geprüft“ und „geprüft, nichts da“ sind zwei verschiedene Sätze. Ist
`crt.sh` nicht erreichbar, bleibt der letzte Bericht stehen; erst wenn keine
einzige Domain antwortet, sagt der Bericht warum.

**Der Schalter `ct_monitor`** steht in `panel.toml` und ist **an**. Das ist die
Umkehrung von Welle 20, und der Grund ist derselbe Respekt vor dem Operator: die
Abfrage ist lesend, sie kostet nichts und sie schickt nichts außer dem
Domainnamen an einen Dienst, der diesen Namen ohnehin in seinen Logs hat. Wer
ausgehenden Verkehr prüft, schaltet sie mit einer Zeile ab — dann startet kein
Thread und es gibt keine Karte.

**Grenzen, ehrlich.** Erstens ist `crt.sh` ein Freiwilligen-Dienst ohne Zusage:
langsam, gelegentlich überlastet, und er zeigt nur Logs, die er selbst
eingesammelt hat. Zweitens ist CT nachträglich — ein Eintrag beweist nichts über
den aktuellen Zustand, nur über eine Ausstellung. Drittens ist die Liste der
Domains die Liste der *eigenen* Zertifikate: eine Site, deren Zertifikat der
Daemon nicht lesen kann, wird nicht gefragt. Viertens werden höchstens 20 Domains
je Lauf gefragt, damit ein Host mit vielen Sites den Dienst nicht flutet.


Die Abhakliste mit Aufwand, Einstieg und vorgeschlagener Reihenfolge steht in
[`OFFEN.md`](OFFEN.md); hier steht die Herleitung. Diese Reste gehören zu
bereits gebauten Punkten oder sind neu aus dem Abgleich vom 1.12.2026. Was hier
steht, ist der Vorrat nach Welle 13; die Begründung je Punkt steht oben in
[Welle 11](#welle-11--die-zurückgestellten-reste--teilweise-fertig),
[Welle 12](#welle-12--icmp-und-dnat--fertig-code-abnahme-offen) und
[Welle 13](#welle-13--postgresql-als-zweite-engine--teil-2-fertig-schreibend).
CSP je Site, PHP-Erweiterungen, die Netz-Diagnose, die Firewall-Regeln für
ICMP und DNAT sowie die schreibenden PostgreSQL-Flächen sind dort gebaut und
deshalb nicht mehr in dieser Liste. Die **Adresse eines bestehenden
ACME-Kontos** lässt sich seit dem 4.12.2026 über den Knopf **Konto
aktualisieren** auf `/settings` ändern (`AcmeIssuer::update_account`,
`Request::AcmeAccountUpdate`; der Daemon lehnt ab, wenn das gespeicherte Konto
zu einer anderen `acme_directory` gehört) — dort fehlt nur noch der VM-Nachweis
([`OFFEN.md`](OFFEN.md), Abschnitt 2).

* **Freie Compose-Dateien** (`privileged`, `network_mode: host`, `cap_add`,
  `devices`, fremde Bind-Mounts) und `exec` in einen Container: heute erzeugt
  `paneld` die `docker-compose.yml` aus `docker_stacks`. Ein YAML-Dokument aus
  dem Browser zu prüfen heißt, jede dieser Zeilen zu kennen — ein vergessener
  Schlüssel wäre root über ein Formular. Wer mehr braucht, schreibt die Datei
  auf der Shell.
* **Zweite Datenbank-Engines** (PostgreSQL/MongoDB): PostgreSQL ist als
  panel-eigene Engine gebaut (Welle 13), der Rückweg (Welle 23), die
  Engine-Wahl je Site (Welle 24) und ein wiederholbares Anlegen (Welle 25)
  ebenso; MongoDB bliebe ein eigenes Modul.
* **Panel-eigenes TLS und Unterkonten** für einzelne Sites: das Panel hört
  heute auf `127.0.0.1` hinter einem Proxy; ein eigenes Zertifikat und
  site-beschränkte Rollen sind ein eigener Zuschnitt, kein Häkchen.
* **WordPress** (Punkt 16): Installation und Updates aus dem Panel,
  Staging-Klon — ein Update schreibt ins Release und gehört in einen Deploy.
* **Ohne Zuordnung**: Auswertung mit GoAccess, Veröffentlichung des
  APT-Repositorys unter einer festen Host-Adresse (Erzeugung, Signatur und
  Selbsttest sind fertig), die Unterkonten je Site. Das Integritätsmanifest pro
  Release ist mit Punkt 38 gebaut, dns-01 mit Provider-Anbindung seit dem
  5.12.2026 (Cloudflare über `[dns]`; Abnahme und weitere Anbieter in
  [`OFFEN.md`](OFFEN.md), Abschnitt 2 und 3).

## Welle 22 — schreibgeschützte JSON-API v1 (5.12.2026) — **fertig**

Der letzte Punkt der Vormerkung in [`OFFEN.md`](OFFEN.md) §3 war der kleinste:
die Tokens mit `Scope::Read` lagen seit Welle 19 da und wurden nur von
`/api/diagnose` benutzt, während jede Seite ihre Zahlen selbst im Daemon holte.
Wer ein Dashboard an das Panel hängen wollte, musste HTML parsen.

**Ein Modul, drei Routen, eine Credential-Regel.** `routes/api.rs` prüft in
`allow_read` genau einmal, was ein Aufrufer darf: eine Sitzung oder ein
Bearer-Token mit `read`. `401` heißt „kein Nachweis“, `403` „dieser Nachweis darf
nicht lesen“ — für ein Skript ist das die Frage, ob ein zweiter Versuch sinnvoll
ist. `GET /api/v1/sites` setzt sich aus zwei Quellen zusammen: die Liste kommt
aus der Datenbank, `enabled` und `reachable` aus `Request::Diagnose` und dem
Probe-Cache. Beide Daemon-Antworten sind optional, damit ein gestoppter Daemon
die Liste nicht leert; `null` heißt dort „nicht bekannt“ und nicht „nein“.
`/api/v1/monitoring` und `/api/v1/certificates` reichen `MetricsReport` und
`CertificateListReport` unverändert durch — dieselben Felder, die die Seite
rendert, damit ein Dashboard keine zweite Wahrheit bekommt. Das `?hours=`-Fenster
teilt sich mit der Seite die Whitelist (`monitoring::window`), sodass dieselbe
URL nicht zwei verschiedene Fenster bedeutet.

**Kein Schreibweg, und das ist die Entscheidung.** Ein `POST /api/v1/sites`
bräuchte CSRF (oder eine begründete Ausnahme), Audit-Zeilen, den `write`-Scope
und eine Antwort auf „was ist, wenn der Daemon halb fertig ist“ — ein zweiter
Entwurf, nicht ein weiterer Handler. Lesen ist die Fläche, für die ein Token
gedacht war; wer schreiben will, nimmt die Seite oder `panelctl`.

**JSON statt HTML, auch beim Scheitern.** Zwei Middlewares liegen vor allen
Routen: der Adressfilter und die 2FA-Pflicht. Beide antworteten mit HTML bzw.
einem `303` auf `/account` — ein `curl`-Skript kann damit nichts anfangen. Auf
Pfaden unter `/api/` antworten sie jetzt mit `403` und `{"error": …}`, auf allen
anderen bleibt es beim Redirect, weil dort ein Browser sitzt. Ob es ein
API-Pfad ist, wird vor dem ersten `next.run()` gelesen — danach ist der Request
verschoben.

**Tests** (7, `crates/panel-web/src/tests.rs`): die Liste mit der Daemon-Sicht,
der CT-Befund im JSON, das Fenster im IPC-Aufruf (`?hours=168` kommt als 168 an,
`?hours=2` als 24), `403` ohne `read` (auch für `/api/diagnose`), die Liste ohne
Daemon (`enabled: null`, `503` für `/api/v1/certificates`), JSON statt Redirect
bei fehlendem zweitem Faktor und beim Adressfilter — samt `no-store` und
`nosniff`, weil dieselbe Adresse im Browser eine HTML-Seite bekommt.
`cargo test --workspace` steht damit bei 1862 Tests ohne Fehler.

**Was auf dem Entwicklungs-Mac nicht lief:** der Aufruf gegen ein
installiertes Paket. Die Abnahme steht in [`OFFEN.md`](OFFEN.md) §2 und ist ein
Befehl: `packaging/proxmox/verify-waves.sh --api http://127.0.0.1:8443
--token /root/.panel-token` prüft die drei Endpunkte, `401` ohne Token und die
Zustände der Wellen 14–21 in einem Lauf.

## Welle 23 — PostgreSQL: der Rückweg (5.12.2026) — **fertig**

[`OFFEN.md`](OFFEN.md) §5 stellte den Restore vor die Engine-Wahl, mit einem
Satz, der die Reihenfolge begründet: „erst der Rückweg, dann die Bindung; eine
Engine-Wahl ohne Restore wäre eine Einbahnstraße“. Für MariaDB gab es den
Rückweg seit Welle 8 — Dump hochladen, Daemon sichert, Daemon spielt ein. Für
PostgreSQL gab es nur den Download: wer eine Datenbank zerschoss, war auf die
Shell angewiesen.

**Ein Upload, der keiner Site gehört.** `DatabaseRestore` nimmt einen Staged
Upload, den `DeployBegin` für einen Slug geöffnet hat, und prüft, dass der Slug
zum Ziel passt. Eine PostgreSQL-Datenbank ist aber panel-eigen, keine
Site-Ressource (`pg_databases` hat keinen Slug) — es gibt nichts, wogegen man
prüfen könnte. Statt den Slug zu erfinden, bekam das Staging einen zweiten
Einstieg: `UploadBegin` öffnet eine Datei **ohne** Site (`Staged.slug` ist
jetzt `Option<Slug>`), `UploadChunk` füllt sie. Die beiden Richtungen schließen
sich gegenseitig aus: `DatabaseRestore` lehnt einen site-freien Upload ab,
`PostgresRestore` einen site-gebundenen, und `DeployCommit` weigert sich, einen
site-freien Upload auszupacken. Verzeichnis, 64-MiB-Grenze, `0600`, Purge und
Verdrängung sind dieselben — nur die Besitzprüfung fehlt, und sie fehlt
begründet.

**Sichern, dann einspielen — oder gar nicht.** `postgres::restore` kopiert die
Reihenfolge von `database::restore`: erst `pg_dump` nach
`<dumps>/site_<stamm>-sicherung-<unix>.sql` (`create_new` + `0600`, halbe Datei
wird bei Fehler gelöscht), und wenn **die** Sicherung scheitert, wird nichts
eingespielt („nichts geändert“ ist dann die Wahrheit). Danach `psql` mit dem
Skript auf stdin — nicht `-f`, nicht `-c`: `pg_dump` schreibt `COPY … FROM
stdin`, und die Datenzeilen müssen im selben Strom stehen. `ON_ERROR_STOP=1`
gilt ohnehin schon, sonst meldet `psql` nach einem Fehler mitten im Dump
trotzdem Erfolg. Der Name der Sicherung steht in der Fehlermeldung, im
Audit-Detail und im Journal — das ist der einzige Weg zurück, den der Operator
nach einem kaputten Import noch hat.

**Was ein Dump nicht darf.** `psql` führt Zeilen, die mit `\` beginnen,
**clientseitig** aus, als Systembenutzer `postgres`: `\!` startet ein Kommando,
`\copy`/`\i`/`\o` lesen und schreiben Dateien. `pgsql::check_script_file` liest
den Staging-File zeilenweise (nicht als `String` — 64 MiB gehören nicht in den
Speicher des Daemons) und lehnt `\!`, `\copy`, `\i`, `\ir`, `\include`, `\o`,
`\out`, `\w`, `\write`, `\e`, `\edit` ab. Erlaubt bleibt, was `pg_dump`
wirklich schreibt: SQL, `COPY … FROM stdin`, `\.` und die `\restrict`/
`\unrestrict`-Zeilen neuerer Versionen. `\echo` ist kein `\e` — verglichen wird
das erste Wort, nicht ein Präfix.

**Auf der Seite** steht das Formular auf `/databases/postgres/detail` (neben
dem Download-Knopf, den es schon gab): CSRF zuerst, dann die Datei, Grenze
64 MiB, größere Dumps mit dem Shell-Befehl daneben. Ein abgelehnter Import
landet auf derselben Seite mit den Tabellen, die noch da sind, und nennt die
Sicherung. Ein Erfolg leitet auf `?ok=restored` und schreibt
`postgres_restore` ins Audit — „wer hat den Stand überschrieben“ ist dieselbe
Frage wie beim Dump.

**Tests** (15 neu): 6 in `panel-system` (Ablehnungsliste inklusive `\echo`,
`\restrict`, `\.`; Datei-Prüfung vor dem ersten Byte; Sicherung in `0600`; eine
gescheiterte Sicherung hinterlässt keine Datei, die wie eine aussieht; der
Skript-Strom erreicht `psql` auf stdin; ein `\!` startet den Client gar nicht
erst — mit Wegwerf-Skripten statt `runuser`, weil der Mac kein util-linux hat),
6 in `paneld` (Reihenfolge dump→import, Sicherung scheitert → kein Import,
Fehlermeldung nennt die Sicherung, Upload mit Site wird abgelehnt, fehlender
Upload, fremder Name erreicht kein SQL), 3 Route-Tests in `panel-web` (Upload
über `UploadBegin`/`UploadChunk` statt `DeployBegin`/`DeployChunk`, Bytes
kommen an, Audit; abgelehnter Import auf der Detailseite; ohne Datei kein
Staging). `cargo test --workspace` steht damit bei 1877 Tests ohne Fehler.

**Nicht dabei:** die Engine-Wahl je Site (der nächste Punkt in §5) und ein
Restore in eine **andere** Datenbank („Dump nach `site_shop_neu` einspielen“) —
das braucht eine Zielauswahl im Formular und dieselbe Namensgrenze ein zweites
Mal.

## Welle 24 — Engine-Wahl je Site (5.12.2026) — **fertig**

[`OFFEN.md`](OFFEN.md) §5 hatte die Reihenfolge schon festgelegt: Restore,
dann Bindung. Welle 23 hat den Rückweg für PostgreSQL gebaut, damit ist die
Engine-Wahl keine Einbahnstraße mehr — und sie ist der Punkt, an dem aus „das
Panel verwaltet MariaDB und zeigt PostgreSQL“ eine Entscheidung je Site wird.

**Die Wahl ist eine Angabe über die Site.** `panel_core::DatabaseEngine` kennt
zwei Werte (`mariadb`, `postgres`), `mariadb` ist die Vorgabe, und
`SiteSpec::database_engine` trägt sie. Das ist der Satz aus Welle 13 („jeder
Deploy müsste die Wahl mitnehmen“), wörtlich genommen: Das Feld reist in jedem
`SiteApply` mit, weil der Spec die Grenze ist, die das Web ohne Vertrauen
überschreitet. Der Vhost-Renderer liest es nicht — nginx kennt keine Datenbanken,
und ein Wechsel darf eine laufende Site nicht anfassen.

**Die Migration** (`0016`) ist klein, weil sie auf bestehende Tabellen
aufsetzt: `sites.database_engine TEXT NOT NULL DEFAULT 'mariadb'` (der Zustand
jeder Site vor dieser Welle), `site_history.database_engine` mit demselben
Default (ein Snapshot ohne die Spalte ließe beim Zurückschreiben eine Wahl
stehen, die damals anders war — dieselbe Begründung wie bei `quota_bytes` in
0015) und `pg_databases.site_id INTEGER REFERENCES sites (id) ON DELETE SET
NULL`. `SET NULL` und nicht `CASCADE`: Die Zeile ist der einzige Beleg dafür,
dass es die Datenbank gibt. Verschwindet die Site, bleibt die Datenbank auf dem
Cluster — ihr Eintrag muss sichtbar und löschbar bleiben. SQLite kann Spalten
nur mit konstantem Default anhängen; alle drei erfüllen das.

**Der Knopf entscheidet, nicht der Operator.** „Datenbank anlegen“ auf
`/databases` liest die Engine der Site. MariaDB geht den alten Weg
(`DatabaseCreate`). PostgreSQL geht über das neue
`Request::PostgresCreateForSite { site }`: Der Daemon leitet
`site_<stamm>`/`s_<stamm>` mit `pgsql::names_for` aus dem Slug ab, prüft beide
Namen zusammen (`pair`) und verlangt ein Site-Verzeichnis (`site_exists`, das
Spiegelbild von `database::resolve`) — ein manipulierter Request kann damit
keine Datenbank *neben* der der Site anlegen. `MAX_SLUG_LEN` ist 40, der Platz
in PostgreSQL 58 Zeichen: hier wird nichts abgeschnitten. Die Web-Schicht legt
Name, Rolle und Passwort mit der Site-Id in `pg_databases` ab und leitet auf
`?ok=created` der PostgreSQL-Seite, wo das Passwort steht; das Audit schreibt
`postgres_site_create` (Ziel: Slug, Detail: Datenbankname).

**Die Zeile gehört jetzt jemandem.** `pg_databases.site_id` ist der Rückweg;
beide Abfragen lesen die Site über einen `LEFT JOIN`, `save_pg_database` nimmt
`Option<i64>` und hält eine bestehende Bindung per `COALESCE` fest — ein
späterer Anlegen-Aufruf auf der PostgreSQL-Seite (der seinen Namen selbst
vergibt) verwaist also keine Site-Datenbank. Die Übersicht hat eine Spalte
„Site“ (Link oder Strich), die Detailseite sagt, wem die Datenbank gehört, und
`/databases` nennt die Sites, für die „Anlegen“ woanders landet — eine Zeile,
die das verschweigt, wäre eine Falle.

**Ein Wechsel verschiebt keine Daten.** Die alte Datenbank bleibt samt Zeile
stehen; Passwort, Dump, Restore und Löschen auf der MariaDB-Seite funktionieren
weiter, weil die Wahl nur entscheidet, wo eine **neue** Datenbank entsteht. Der
Hinweis im Formular sagt das, und der Weg hinüber ist ein Dump und ein Restore —
seit Welle 23 für beide Richtungen vorhanden. Das ist auch der Unterschied zu
„der Deploy legt eine Datenbank an“: nichts legt von selbst etwas an.

**Tests** (9 neu): 1 in `panel-core` (Vorgabe, Draht ohne Feld, Parser-Aliase,
unbekannter Wert), 1 im Protokoll (Tag und fehlender Parameter), 2 in `paneld`
(Namen aus dem Slug, unbekannte Site und kaputter Slug ohne SQL), 1 in `db.rs`
(Vorgabespalte, Snapshot-Rundreise, `save_pg_database` mit und ohne Site,
`COALESCE`), 1 in `siteform.rs` (leer = MariaDB, unbekannt wird abgelehnt,
Vorbelegung), 2 Route-Tests (Anlegen für eine PostgreSQL-Site → Anfrage, Zeile
mit Site-Id, Audit, beide Seiten; Formular speichert die Wahl und zeigt sie) und
1 View-Test (der Änderungsverlauf nennt die Engine). `cargo test --workspace`
steht damit bei 1886 Tests ohne Fehler.

**Ehrlich offen:** Ein **zweiter** Klick auf „Anlegen“ für PostgreSQL scheiterte
bis Welle 25 (`CREATE ROLE` existiert, `ON_ERROR_STOP=1` macht daraus einen
Exit-Code) — [Welle 25](#welle-25--postgresql-anlegen-als-reparatur-5122026--fertig)
macht daraus eine Reparatur. Und eine Engine-Wahl ist keine Verbindung: die
Zugangsdaten stehen auf der Seite, das Panel schreibt keine `.env` in das
Release — das wäre ein eigener Entwurf, weil es den Deploy anfasst.

## Welle 25 — PostgreSQL: Anlegen als Reparatur (5.12.2026) — **fertig**

Welle 24 hat den zweiten Klick ausdrücklich offen gelassen: „Anlegen“ für
PostgreSQL scheiterte, wenn Rolle und Datenbank schon da waren. Der Fehler ist
nicht der zweite Klick — es ist der **halbe** Zustand dazwischen. Bricht ein Lauf
nach dem `CREATE ROLE` ab (Passwortregel, volles Dateisystem, `SIGTERM` während
der Migration), bleibt eine Rolle ohne Datenbank oder mit `NOLOGIN` stehen; mit
`ON_ERROR_STOP=1` macht jeder weitere Klick daraus wieder einen Fehler, und
auflösen ließe sich das nur über die Shell. MariaDB kann es besser
(`CREATE DATABASE IF NOT EXISTS` + `ALTER USER`), und `pg_databases` schrieb die
Zeile längst per `ON CONFLICT … DO UPDATE` — nur das Skript war nicht so weit.

**Warum kein `DO`-Block.** Für die Rolle wäre
`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles …) THEN EXECUTE … END IF; END $$`
der naheliegende Weg. Für die Datenbank geht er nicht: `CREATE DATABASE` darf
**nicht** in einer Transaktion laufen, und ein `DO`-Block ist eine. Deshalb
einheitlich der `psql`-Weg für beide: `SELECT format('CREATE ROLE %I LOGIN
PASSWORD %L', …) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = …)
\gexec`. Die Anweisung entsteht als **Text**, `\gexec` führt sie zeilenweise aus
— ohne Transaktion, ohne zweite SQL-Ebene im Rust-Code.

**Das Passwort gilt.** `ALTER ROLE … WITH LOGIN PASSWORD` folgt in jedem Fall,
nicht nur im `IF NOT EXISTS`-Zweig. Damit ist der zweite Aufruf eine Reparatur:
`NOLOGIN` verschwindet, und das Passwort, das die Seite anzeigt, ist das, das
zählt — sonst zeigte die Seite ein Geheimnis, das nach dem Reparaturlauf nicht
mehr stimmt. `%I`/`%L` zitieren Name und Passwort; das Geheimnis steht weiter nur
als Literal im Skript, das über **stdin** zu `psql` geht (Welle 13), nie in
`argv`.

**Was gleich bleibt.** Ein neuer Name legt weiter eine zweite Datenbank an —
Idempotenz heißt „derselbe Name repariert“, nicht „jeder Name landet in
derselben Datenbank“. Die Seite sagt das jetzt in einem Satz, und
`save_pg_database` schreibt die Zeile mit dem neuen Passwort fort. Die Grants
laufen unverändert in jedem Lauf: `GRANT` ist von sich aus wiederholbar,
`ALTER DEFAULT PRIVILEGES` ebenso.

**Tests** (4 neu, 2 angepasst): in `panel-system`
`the_create_script_asks_before_it_creates` (beide `WHERE NOT EXISTS`, genau zwei
`\gexec`, und **jede** Zeile mit `CREATE ROLE`/`CREATE DATABASE` beginnt mit
`SELECT format(` und endet auf `\gexec` — die Prüfung, die eine nackte
`CREATE`-Anweisung gar nicht erst durchlässt),
`the_create_script_sets_the_password_in_any_case` (Reihenfolge `CREATE` →
`ALTER`), `a_password_with_a_quote_survives_format` (`pa'ss%L` bleibt Text) und
das angepasste `the_create_script_grants_the_application_its_rights`; in
`paneld` `a_second_create_is_a_repair_and_not_an_error` (zwei Klicks, zwei
Skripte, neues Passwort) und das angepasste
`create_derives_the_names_and_runs_one_script`. `cargo test --workspace` steht
damit bei 1890 Tests ohne Fehler.

**Abgenommen am 5.12.2026 auf der Test-VM.** Der zweite Klick, der halbe Zustand
(`ALTER ROLE … NOLOGIN`) und das Passwort sind nicht mehr nur gegen den
Fake-Runner geprüft: `packaging/proxmox/acceptance-postgres-idempotent.sh` legt
einen temporären Admin an, meldet sich wie ein Browser an und klickt dreimal —
**23 Prüfungen, kein Fehlschlag** in drei Läufen (einer davon mit `--keep`): 303 statt
422, genau eine Datenbank, `rolcanlogin = t` nach der Reparatur, und das
Passwort aus `panel.db` trägt über TCP. Der Lauf fand zwei Fehler **außerhalb**
dieser Welle: `paneld.service` fehlte `AmbientCapabilities=CAP_SETUID CAP_SETGID`
— systemd nimmt einem Unit mit `User=`, `NoNewPrivileges=` und
`PrivateDevices=` den `cap_setuid` aus dem *permitted* Set, obwohl er im
Bounding Set steht, also antwortete jeder PostgreSQL-Klick mit 422 „runuser:
cannot set user id“ —, und `smoke-test.sh` konnte `panel-web` mit einem doppelten
`audit_keep_days` unstartbar machen. Beide sind behoben; der Smoke-Test liest die
effektive Fähigkeit aus `/proc/<paneld>/status` zurück, weil `systemctl show`
den Zustand nicht verrät. Protokoll und Einordnung in
[`OFFEN.md`](OFFEN.md) §2 und §6.

Und sie repariert nur, was das Panel selbst
anlegt: hat jemand das Passwort der Rolle von Hand geändert, bekommt sie beim
nächsten Klick das Passwort der Seite — gewollt, aber eine Änderung an einem
fremden Zustand.

## Welle 26 — Papierkorb, Prozess-Limits, Purge-Fix (6.12.2026) — **fertig**

Drei Nachträge, die aus dem Betrieb kommen, nicht aus dem Abgleich: zwei
Differenzierer, die [`OFFEN.md`](OFFEN.md) §3 als „mittel“ bzw. „klein“
führte, und ein Fehler, der beim Durchlesen des `postrm` auffiel.

**Der Purge bricht keine laufende Website mehr.** `packaging/debian/postrm`
löschte `/etc/paneld` samt `ssl/`, obwohl der Vhost, den es bewusst stehen
lässt, `ssl_certificate /etc/paneld/ssl/<slug>/fullchain.pem` nennt — nach dem
nächsten Reload stand die Site (`nginx -t`: „cannot load certificate“). Jetzt
prüft der `postrm` die Referenz: bleibt sie bestehen, überlebt genau `ssl/`,
der Rest geht, und stderr nennt Grund und Aufräumbefehl. Der Lifecycle-Test
baut den Fall mit einem selbstsignierten Zertifikat auf und prüft nach dem
Purge `nginx -t` (es lädt das Zertifikat), den Verbleib der Datei und die
Warnung im apt-Protokoll — vorher war dessen Test-Site `plain`, deshalb fiel
es nie auf.

**Der Dateibrowser hat einen Papierkorb.** `panel_system::files::trash` legt
eine Datei, einen Link oder ein *leeres* Verzeichnis unter
`<site_root>/.trash/<tag>/<seq>/<pfad>` ab (neben `releases/`, außerhalb des
Docroots) und merkt sich den Ursprungspfad in `<tag>/<seq>.path`, weil der
Baum im Papierkorb nur den Namen trägt. `restore` schiebt zurück und lehnt
einen wieder belegten Pfad ab; `prune_trash` räumt nach 14 Tagen auf, beim
nächsten Löschen. Die Löschregel selbst bleibt: nicht rekursiv, ein
nicht-leeres Verzeichnis ist ein Fehler — geprüft vor **und** nach dem
Verschieben, weil ein Deploy dazwischen hineinschreiben kann.

**Die Prozessliste zeigt Limits und OOM.** `/system` liest je gezeigter Zeile
`Max open files`, `Max processes` und `oom_score` — nach dem Sortieren und
Kürzen, nicht für jeden Prozess des Hosts. `unlimited` wird als solches
angezeigt, ein Strich heißt „Prozess inzwischen weg“. Die Zahlen kommen aus
derselben Quelle wie `top`, ohne neuen Daemon und ohne Timer.

**Abnahme (6.12.2026, Test-VM).** `push-and-test.sh --source` baute `0.4.0` im
Gast über `0.3.9` (Smoke-Test, `verify-vm.sh` 46 Checks, Uptime-Drill); das neue
`packaging/proxmox/acceptance-wave26.sh` spielte die sieben Schritte aus
[`OFFEN.md`](OFFEN.md) §2 dreimal durch (**41 Prüfungen, 0 Fehlschläge** —
Gastbau, nach dem Lifecycle, gegen das Release-Paket aus dem APT-Repository);
der Lifecycle `0.4.0 → 0.4.0+lifecycle.1` lief mit dem Zertifikatsteil grün
(„`/etc/paneld/ssl` survived the purge and nginx -t still loads it“). Der erste
Lauf des Abnahmeskripts war rot, weil es den Download-Endpunkt nach dem Löschen
auf `404` prüfte — der antwortet mit `200` und der gerenderten Fehlerseite;
„weg“ belegt seither der fehlende Inhalt.

*Nicht enthalten:* ein Limit **setzen** (`prlimit` als root über ein Formular)
und ein rekursives Löschen. Beides ist ein eigener Entwurf; der Papierkorb
nimmt heute genau das auf, was die alte Regel erlaubte.

## Bewusst nicht geplant

* **Web-Terminal.** Root-Shell im Browser ist die größte Angriffsfläche, die ein
  Panel haben kann, und braucht JavaScript und WebSockets.
* **App-Store, der Fremdinstaller als root nachlädt.** Genau das macht aaPanel;
  es ist ein Supply-Chain-Risiko. Wenn Software, dann gepinnt und signiert aus
  unserem eigenen APT-Repository.
* **Mail-Server.** Postfix/Dovecot zu betreiben heißt Blacklists, DMARC und
  Spam-Abwehr — ein eigener Beruf, nicht ein Menüpunkt.
* **FTP (unverschlüsselt).** Klartext-Passwort und ein zweiter Daemon neben
  `sshd`; die SFTP-Konten je Site (Punkt 18) decken denselben Bedarf ohne
  eigenes Protokoll.
* **Multi-WebServer** (nginx + Apache + OpenLiteSpeed). Verdreifacht die
  vhost-Logik für seltenen Nutzen.
* **Code-Editor im Browser.** Als Nur-Lese-Ansicht in Ordnung, als Editor eine
  XSS- und Fehlklick-Fläche.
