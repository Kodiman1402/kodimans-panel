# Offene Punkte

Stand **16.12.2026** · **0.4.5** enthält die Links zur Webseite und zu Telegram
sowie den Hinweis zum optionalen nginx-Container.

Rückblick vom **6.12.2026**: **0.4.4 ist veröffentlicht** — ein reiner Doku-Schnitt ohne
Codeänderung. Er holt nach, was bei 0.4.3 liegen blieb: die im Paket
mitgelieferte `README.md` nannte im ausgelieferten `.deb` weiter `0.4.2` als
aktuellen Stand, weil die Doku erst nach dem Paketbau nachgezogen wurde. Genau
davor warnt `docs/RELEASE.md` („Was tatsächlich ausgeliefert wurde, war dieses
Artefakt bisher nicht“); 0.4.4 belegt die Regel am Paket selbst. Zahlen, Hashes
und der Lifecycle-Lauf 0.4.3 → 0.4.4 stehen in Abschnitt 6.

Davor **0.4.3**: das Panel trägt sein Maskottchen im Kopf der Seitenleiste, als
PNG-Konstante im Binary (`include_bytes!`, `GET /brand/icon.png`), darunter der
Spendenlink zu Ko-fi (Tag-Lauf `47634813146`, 11 von 11 Jobs grün, `.deb`
11.699.852 Bytes `c4c09c67…`, `gh-pages` `beeb4c4` mit 26 Versionen,
`verify-vm.sh` **47 Prüfungen ohne Fehler**, `lifecycle-test.sh` 0.4.2 → 0.4.3
grün). Offen ist an 0.4.3 nur noch ein Erstlauf von `install.sh` gegen die echte
URL — als `--dry-run --yes` lief er dort mit Exit 0 durch.

Davor **0.4.2**: die Vorlagen liegen unter
`/usr/share/kodimans-panel/examples` (der alte Pfad ist ein relativer Symlink,
den `postinst` beim Upgrade nachzieht), und `paneld` startet auch dort, wo
`/etc/mysql`, `/etc/php` und `/var/log/mysql` fehlen (Tag-Lauf `47629692778`,
11 von 11 Jobs grün, `.deb` 11.643.750 Bytes `f735fed2…`, `gh-pages` `f41bd5a`
mit 25 Versionen, `verify-published.sh` grün, Release seit 08:56:01 UTC);
belegt auf der Test-VM (Upgrade 0.4.1 → 0.4.2, `smoke-test.sh`,
`verify-vm.sh`: 47 Prüfungen, 0 Fehler) und im `ubuntu-base`-Container
(Neuinstallation, `systemctl start paneld` ohne `226/NAMESPACE`, `install.sh`
bis Exit 0) — nach der Veröffentlichung in einem frischen Container noch einmal
gegen die **echte URL** (`install.sh` `31e7a86f…`, Exit 0, Paket `f735fed2…`,
`/healthz` 200); die Belege stehen in [`WORKLOG.md`](WORKLOG.md). Davor **0.4.1**,
veröffentlicht und auf dem
Testhost installiert — die Ein-Befehl-Installation (`packaging/install.sh`)
liegt jetzt im Repository
(`https://kodiman1402.github.io/kodimans-panel-apt/install.sh`,
bytegleich mit dem Tag) und `panelctl account password` fragt vor dem Reset
(Abschnitte 1 und 2; Tag-Lauf `47623505902`, 11 von 11 Jobs grün, `.deb`
11.642.456 Bytes `77a0e87b…`, `gh-pages` `bce8218` mit 24 Versionen,
`verify-published.sh` grün, `WORKLOG.md`). Geholt wurde es aus dem eigenen,
signierten APT-Repository (`apt-get install kodimans-panel`, SHA-256
`77a0e87b…` — derselbe wie im Release-Asset); die Einzelheiten stehen in
Abschnitt 6. Davor **0.4.0**: Welle 26 mit dem Papierkorb für Dateien, dem
`rlimit`/OOM-Blick auf der Prozessliste und dem Purge-Fix, der eine laufende
Website mit Panel-Zertifikat nicht mehr bricht (Abschnitte 1, 6). Davor
**0.3.9**: die Restore-Probe hält echte `tar`-Backups nicht
mehr für einen Angriff, jeder Start steht im Journal, und
[`../packaging/proxmox/acceptance-wave18.sh`](../packaging/proxmox/acceptance-wave18.sh)
fährt die Abnahme der Welle 18, deren Handarbeitsschritte (busy, Alter, Knopf,
`/audit`) am 6.12.2026 auf der VM gefahren sind
([`ROADMAP.md`](ROADMAP.md) Welle 18). Der Import eines
eigenen Zertifikats, die dns-01-Challenge für Wildcards und die
Installation einer PHP-Erweiterung sind dort am 5.12.2026 abgenommen —
[`ABNAHME-ZERTIFIKAT-IMPORT.md`](ABNAHME-ZERTIFIKAT-IMPORT.md) §7,
[`ABNAHME-DNS01.md`](ABNAHME-DNS01.md) §9. Diese Datei ist die Abhakliste:
was gebaut **und belegt** ist
(Abschnitt 1), was nur noch **abgenommen** werden muss (2), welche **Features
fehlen** (3), was **bewusst nicht** kommt (4), in welcher **Reihenfolge** es
weitergeht (5), was die aktuelle Installation ausmacht (6) und wie ein
geschlossener Punkt nachgetragen wird (7).

Die Herleitung steht in [`ROADMAP.md`](ROADMAP.md) (Wellen 1–26), die
Betriebsanweisungen in [`../README.md`](../README.md) und
[`ARCHITECTURE.md`](ARCHITECTURE.md). Diese Datei ersetzt die Roadmap nicht: die
Roadmap erzählt, *wie* etwas gebaut wurde, hier steht, *was heute fehlt*.

Aufwandsklassen: **klein** = ein Nachmittag ohne neuen IPC-Schnitt,
**mittel** = neuer IPC-Request plus Seite und Tests, **groß** = eigener Entwurf
(Daten- oder Berechtigungsmodell) mit Abnahme auf der Test-VM.

Regeln, die für jeden Punkt hier gelten (aus den Betriebsanweisungen): kein
JavaScript, jede Schreiboperation als typisierte Operation in `panel-ipc`,
Prüfungen im Daemon statt im Browser, Konten/`panel.toml`/`panel.db` nie ohne
ausdrückliche Freigabe anfassen.

## 1. Was über aaPanel hinausgeht — gebaut und belegt

Die acht Punkte aus dem Abgleich, dazu die Punkte aus den Wellen 14–26
(5.12.2026).
„Beleg“ ist die Stelle im Code, „Prüfung“ das, womit man es in einer Minute
nachzählt; die Zeilenangaben beziehen sich auf den Stand nach Welle 26.

| # | Merkmal | Beleg | Prüfung |
|---|---------|-------|---------|
| 1 | **Audit-Log** | Tabelle `audit_log` mit `at, actor, action, target, detail, ip` (`crates/panel-web/src/db.rs:336`, `:699`), Seite `/audit` (`crates/panel-web/src/routes/audit.rs`), Aufbewahrung über `audit_keep_days` — der **einzige** `DELETE` auf der Tabelle steht in `db.rs:806` und wird nur vom Pruner aufgerufen. Sichtbar nur für Admin/Operator (`crates/panel-web/src/view.rs:120`), weil das Protokoll eine Sicherheitsakte ist | `grep -rn 'audit(' crates/panel-web/src/routes/*.rs \| wc -l` → 103 Aufrufe in 33 Dateien |
| 2 | **API-Token mit Scopes** | `Scope::{Read,Write,Admin}` (`crates/panel-web/src/state.rs:120`), Tabelle `api_tokens` (`db.rs:1500`), gespeichert ist nur der SHA-256; `Scope::ceiling(role)` klemmt beim Anlegen auf die Rolle, `Authorization: Bearer` bevorzugt den Header, Maschinen bekommen `401` statt eines Login-Redirects (Roadmap Punkt 14) | `grep -n 'api_tokens' crates/panel-web/src/db.rs` |
| 3 | **Härtungs-Check, 12 Prüfungen** | `crates/paneld/src/security.rs`: `ssh_password_auth` (:293), `ssh_root_login` (:351), `panel_listen` (:396), `toml_perms` (:445), `db_perms` (:498), `tls_every_site` (:546), `fail2ban_active` (:640), `firewall_active` (:708), `updates_pending` (:795), `backup_age` (:855), `admin_2fa` (:895), `php_eol` (:946). Kein Auto-Fix — jeder Befund nennt die Handlung | `grep -c 'fn .*(.*) -> SecurityCheck' crates/paneld/src/security.rs` → 12 |
| 4 | **Uptime-Probes je Site** | `crates/paneld/src/uptime.rs`, Loopback-Probe mit `Host:`-Header alle 60 s (max. 8 Sites je Lauf), drei Fehlschläge → `site-down:<slug>`, `Request::Uptime` (`crates/paneld/src/main.rs:502`); ohne Browser `panelctl uptime` (Exit 2 bei Ausfall) und `packaging/proxmox/uptime-drill.sh` | `grep -n 'uptime::spawn' crates/paneld/src/main.rs` |
| 5 | **Integritätsmanifest je Release** | `crates/panel-system/src/integrity.rs` schreibt `<site_root>/manifests/<release>.json` (SHA-256 je Datei, **außerhalb** des Docroots, `:238`), `Request::SiteIntegrity` (`crates/panel-ipc/src/protocol.rs:180`), Seite `/sites/{slug}/integrity`, `panelctl integrity <slug>`, Alarm `integrity:<slug>` | `grep -n 'fn manifest_path' -A 3 crates/panel-system/src/integrity.rs` |
| 6 | **Compose wird erzeugt, nicht hochgeladen** | `Docker::stack_yaml` (`crates/panel-system/src/docker.rs:1545`) rendert die YAML aus `docker_stacks`; `Config::validate` prüft beim Start (Ports nur `127.0.0.1`, Container-Pfade absolut ohne `..`, doppelte Namen), `docker compose config --quiet` vor `up` (`docker.rs:2153`). Deshalb kann `privileged`, `cap_add` oder ein fremder Bind-Mount gar nicht erst im Formular stehen | `grep -n 'stack_yaml' crates/panel-system/src/docker.rs` |
| 7 | **Release-Rollback** | `Request::ReleaseActivate` (`crates/panel-ipc/src/protocol.rs:145`), `Release::activate` (`crates/panel-system/src/release.rs:123`) bewegt **nur** den `current`-Symlink, das alte Release bleibt liegen (`deploy.rs:585`); in der Oberfläche auf `/sites/{slug}/deploy` (`crates/panel-web/src/routes/deploy.rs`) | `grep -n 'fn activate' -A 3 crates/panel-system/src/release.rs` |
| 8 | **Kein JavaScript** | CSP `default-src 'none'; img-src 'self'` für die eigenen Seiten (`crates/panel-web/src/http.rs:55`), Icons als Inline-SVG, das eine Bild (Maskottchen) als PNG-Konstante im Binary (`crates/panel-web/src/brand.rs`), kein Template-Engine | `grep -c '<script' crates/panel-web/src/view.rs` → 19, **alle** in XSS-Tests (`assert!(!html.contains(...))`, ab `:11912`) |
| 9 | **Änderungsverlauf je Site mit Zurückholen** (Welle 14, 5.12.2026) | Tabelle `site_history` (Migration `migrations/0014_site_history.sql`); `Db::snapshot_site` schreibt den Zustand **vor** jeder Änderung (Formular, Projekt, Rückweg von einer ACME-Order), die letzten 50 je Site bleiben. `/sites/{slug}/changes` zeigt je Eintrag den Zustand davor und den Unterschied danach, `/sites/{slug}/changes/restore` baut daraus über `SiteDraft::from_site` + `SiteApply` denselben Weg wie das Formular (Audit `site_revert`, Fehlversuch `site_revert_failed`) | `cargo test -p panel-web change_log` → 1 Test, `restoring_` → 3 Tests, `-p panel-system` → keiner; `grep -n 'snapshot_site(' crates/panel-web/src/routes/*.rs` → 3 Aufrufe |
| 10 | **Host-Wiederaufbau aus dem Backup** (Welle 14, 5.12.2026) | `crates/panel-system/src/hostrestore.rs`: `plan` liest nur (neueste Datei je Art, SHA-256), `apply` prüft jede Prüfsumme erneut, sichert Datenbank, `/etc/paneld`, `/etc/kodimans` und die Site-Dateien nach `vor-restore-<unix>.tgz`, spielt dann ein; `panelctl restore-host` braucht `--apply --yes`. Nichts wird gelöscht, Symlinks aus dem Baum werden übersprungen | `cargo test -p panel-system hostrestore` → 10 Tests; `cargo run -p panel-cli -- restore-host --dir <dir>` zeigt den Plan ohne zu schreiben (Exit 2 bei unvollständigem Backup) |

Was damit praktisch abgedeckt ist, ohne dass aaPanel dafür ein Gegenstück hat:
jede Änderung ist nachvollziehbar (1), Zugriff ohne Browser und ohne geteiltes
Passwort (2), der Host prüft sich selbst (3, 4), ein manipuliertes Release
fällt auf (5), Docker bleibt ohne freies YAML root-sicher (6), ein Deploy lässt
sich zurücknehmen (7) und die Oberfläche hat keine Skript-Angriffsfläche (8).

| 11 | **Domain-Ampel und CAA-Präflight** (Welle 15, 5.12.2026) | `crates/panel-system/src/domaincheck.rs`: eigener UDP-DNS-Client (A/AAAA/CAA/MX, Antwort-ID geprüft, Kompression mit Schleifenschutz, 32 Records je Antwort, 2 s je Abfrage), Ampel je Domain (grün/gelb/rot) mit dem CAA-Aufstieg nach RFC 8659 (`issuewild` für Wildcards, Critical-Flag, `issue ";"`); `/sites/{slug}/check` zeigt Records und Zone, `Request::DomainCheck`. Der Präflight läuft in `apply_site` (Code `dns`) und in `renew_expiring` (Warnung statt Order); nur Rot blockiert | `cargo test -p panel-system domaincheck` → 31 Tests, `-p paneld domain::` → 6, `-p panel-web domain_check` → 3; `grep -n 'preflight_system' crates/paneld/src/main.rs` → 2 Aufrufe |
| 12 | **Cron-Gesundheit je Job** (Welle 16, 5.12.2026) | `panel_system::cron`: jede Site-Zeile ist ein Wrapper — `flock -n <cron-state>/<slug>/<name>.lock` um `sh -c '<payload>'`, der Payload schreibt `kodimans-start=…`, führt den Befehl aus und schreibt `kodimans-exit=<code> …` (cron-sicheres `\%`). `cron::history` paart Start und Ende (Dauer), `cron::states` liefert je Job Fehlschläge in Folge, `open_for_secs` (Sperre gehalten) und `aborted` (Start ohne Ende, Sperre frei); `cron::running` fragt dieselbe Sperre per `File::try_lock` ab. `CronListReport.states`, `CronRunReport.started/duration_secs`, Spalte „Letzter Lauf“ auf `/sites/{slug}/cron`, Alarm `cron-failed:<slug>:<name>` nach zwei Fehlschlägen. 256 KiB Log-Fenster, altes Zeilenformat wird weiter gelesen | `cargo test -p panel-system cron::` → 32 Tests, `-p paneld cron::` → 14, `-p paneld alerts::` → 11; `grep -n 'CRON_FAILURES' crates/paneld/src/alerts.rs`; `grep -c 'flock -n' crates/panel-system/src/cron.rs` → 1 (Renderer) |
| 13 | **Traffic-Kontingent je Site** (Welle 17, 5.12.2026) | `panel_system::stathistory::{month, Month}` summiert die gespeicherten Tage des **Kalendermonats** (nicht des Fensters), `read_quota`/`write_quota` lesen und schreiben `<stats>/<slug>.quota` (`0600`, atomar; `0` und Unsinn heißen unbegrenzt). Die Wahrheit steht in `sites.quota_bytes` (Migration `migrations/0015_site_quota.sql`, `NULL` = unbegrenzt) und im Snapshot (`site_history.quota_bytes`, damit ein Revert aus Welle 14 sie zurückbringt); `SiteSpec.quota_bytes` trägt sie zum Daemon (Grenzen 1 MiB … 1 PiB in `SiteSpec::validate`), der sie nach dem Vhost-Schreiben ablegt und beim Löschen der Site entfernt. `SiteStatsHistoryReport.month/month_bytes/month_days/quota_bytes`, Karte „Kontingent <Monat>“ auf `/sites/{slug}/stats/history` (grau / bernstein ab 80 % / rot ab 100 %, nie gekappt, Drift-Hinweis zwischen Zeile und Daemon-Kopie), Hinweis auf `/sites/{slug}/stats`, Feld **Traffic-Kontingent pro Monat (GiB)** im Formular (Komma oder Punkt, leer = unbegrenzt), Zeile im Änderungsverlauf, Alarm `quota:<slug>` (Warnung ab 80 %, kritisch ab 100 %). Die Drosselung ist bewusst **nicht** dabei | `cargo test -p panel-system --lib stathistory::` → 13 Tests, `-p paneld stathistory` → 6, `-p paneld alerts` → 14, `-p panel-web siteform::tests` → 43; `grep -n 'quota_bytes' crates/panel-core/src/site.rs` → `MIN_QUOTA_BYTES`/`MAX_QUOTA_BYTES`/`validate`; `ls migrations/0015_site_quota.sql` |
| 14 | **Restore-Probe** (Welle 18, 5.12.2026) | `panel_system::backupprobe` liest die vier Teile des jüngsten Laufs, **ohne** zu entpacken: jedes Archiv wird durch `gzip`+`tar` gestreamt und jeder Eintrag bis zum Ende gelesen (ein abgeschnittenes gzip/tar scheitert), Pfade mit `..` brechen ab (`clean_name`). Die Datenbank-Kopie wird über SQLite-Kopf, Seitengröße und Seitenzahl gegen die Dateigröße geprüft, mit `PRAGMA integrity_check`, wenn `sqlite3` installiert ist. Aus `www-*.tgz` werden `<slug>/current` und die Manifeste gelesen; der zweite Durchlauf hasht das **aktive** Release je Site und vergleicht es mit dem Manifest (Abweichung und fehlende Datei sind Befunde, fehlendes Manifest heißt „übersprungen“). Grenzen: 200 000 Einträge, 1 GiB gehasht, 8 MiB je Manifest. Bericht `<root>/backup-probe.json` (`0600`, atomar), Sperre `backup-probe.lock` (`flock`), wöchentlicher Loop, `Request::BackupProbe`/`BackupProbeRun`, Knopf auf `/backups`, `panelctl backup-probe [--run]`, Alarm `backup-probe`. **Seit 6.12.2026 (0.3.9)** nimmt `clean_name` den Eintragstyp: ein Verzeichniseintrag ist die Wurzel bzw. ein Ordner, kein Angriff — ohne das wies die Probe **jedes** echte `tar`-Backup ab; und `restore probe started` schreibt jeder Start (Knopf, CLI, Loop), nicht nur der Wochen-Loop | `cargo test -p panel-system --lib backupprobe` → 20 Tests, `-p paneld backups::` → 7, `-p paneld alerts` → 16, `-p panel-web probe` → 9, `-p panel-ipc probe` → 2; `grep -n 'PROBE_STATE_FILE' crates/panel-system/src/lib.rs`; `ls crates/panel-system/src/backupprobe.rs`; `packaging/proxmox/acceptance-wave18.sh` auf der Test-VM (am 6.12.2026 gefahren, `verify-vm.sh` 47 Checks) |
| 15 | **Verschlüsselte Remote-Kopien (`age`)** (Welle 19, 5.12.2026) | `panel_system::backupage` verschlüsselt **die Datei, die gerade hochgeht**: `age --encrypt --recipient <age1…>` schreibt nach `<backup>/.upload/<name>.age`, `rclone` lädt dieses Chiffrat, danach wird es gelöscht (Erfolg wie Fehler). Der Empfänger steht als `[backup] age_recipient` in `panel.toml` (nur native `age1…`, 62 Zeichen bech32; geprüft in `Config::validate` und vor jedem Upload), der private Schlüssel bleibt beim Betreiber. Ohne `age` wird **nicht** hochgeladen statt im Klartext (Grund in `note` neben dem `rclone`-Zustand). `is_backup_name` akzeptiert `…age`, damit die Aufbewahrung greift, und „lokal, aber nicht auf dem Ziel“ vergleicht mit und ohne Suffix. `backup_age_identity` entschlüsselt einen Download (`downloaded` trägt dann den Klartextnamen); ohne Identität bleibt er verschlüsselt (`downloaded_encrypted`, Flash `downloaded_locked`). Die lokalen Kopien bleiben Klartext — Probe und `restore-host` lesen sie | `cargo test -p panel-system --lib backupage` → 8 Tests, `-p panel-system --lib remote::` → 17, `-p panel-system --lib config::` → 37, `-p panel-web view::tests::the_remote_page` → 1, `-p panel-web tests::downloading_an_encrypted` → 1; `grep -n 'STAGING_DIR' crates/panel-system/src/remote.rs`; `ls crates/panel-system/src/backupage.rs` |
| 16 | **Zweiter Faktor als Pflicht für Admins** (Welle 20, 5.12.2026) | `Config::require_2fa_for_admins` (`panel.toml`, Default `false`) wird von `two_factor_gate` (`crates/panel-web/src/routes/mod.rs`) durchgesetzt — eine Middleware neben `network_gate`, weil die betroffenen Leseseiten (`/sites`, `/monitoring`, `/backups`) keinen Rollen-Guard haben. Ein `admin` ohne bestätigtes TOTP bekommt auf jeder anderen Seite `303 /account` (ein Bearer-Token `403` mit Text); offen bleiben `/account*`, `/login*`, `/logout`, `/setup` und `/healthz`. `/account` zeigt den Hinweis, `/account/2fa` die Einrichtung, und `two_factor_disable` antwortet mit `422` plus Audit `totp_disable_failed`/`required by configuration`, solange die Pflicht gilt. Operatoren und Leser sind nicht betroffen; `user_by_id` liest den Zustand je Anfrage, die Sperre endet also ohne neue Anmeldung | `cargo test -p panel-web -- second_factor requirement` → 7 Tests (5 neue), `cargo test -p panel-system --lib config::tests::the_second_factor` → 1; `grep -n 'two_factor_gate' crates/panel-web/src/routes/mod.rs` |
| 17 | **Certificate-Transparency-Monitor** (Welle 21, 5.12.2026) | `crates/panel-system/src/ct.rs` fragt `crt.sh` je Domain einmal am Tag (`?q=<domain>&output=json`, 30 s Zeitlimit, `user-agent kodimans-panel/…`) und schreibt den Bericht nach `<root>/ct.json` (`0600`, atomar) — gelesen wird er beim Rendern, nie im Web-Request. Die Domains kommen aus den SANs der Ketten unter `<ssl>` (`www.` und `*.` werden auf den Apex gefaltet, höchstens 20 je Lauf); die Antwort wird lokal gegen den gefragten Namen gefiltert, weil `crt.sh` `q=` als Teilstring sucht. „Fremd“ heißt: ein Host aus einem CT-Eintrag, den das eigene Zertifikat nicht bedient (Wildcard deckt genau eine Ebene, `*.example.com` ist nie durch `example.com` gedeckt). `CertificateListReport.ct` trägt den Stand, `ct_monitor` in `panel.toml` (Default `true`) schaltet den Loop ab; Alarm `ct:<domain>` bei fremden Namen, Karte „Certificate Transparency“ auf `/certificates` mit Datum, Ausstellern und Befund | `cargo test -p panel-system --lib ct::tests` → 12 Tests, `-p paneld certificates::tests` → 17 (2 neue), `-p panel-web certificate` → 12 (2 neue), `-p panel-system --lib config::tests::the_ct_monitor` → 1; `grep -n 'certificates::spawn' crates/paneld/src/main.rs`; `ls crates/panel-system/src/ct.rs` |
| 18 | **Schreibgeschützte JSON-API v1** (Welle 22, 5.12.2026) | `routes/api.rs`: `allow_read` prüft genau einmal (Sitzung **oder** Bearer-Token mit `Scope::Read`; `401` = kein Nachweis, `403` = falscher Scope) und wird von `GET /api/v1/{sites,monitoring,certificates}` **und** `api_diagnose` benutzt. Die Site-Liste kommt aus der Datenbank, `enabled`/`reachable` aus `Diagnose` und dem Probe-Cache und bleiben `null`, wenn der Daemon weg ist („nicht bekannt“ statt „nein“); Monitoring und Zertifikate reichen `MetricsReport`/`CertificateListReport` unverändert durch, `?hours=` teilt sich die Whitelist mit der Seite (`monitoring::window`). `json`/`api_error` setzen `application/json`, `no-store` und `nosniff`; `network_gate` und `two_factor_gate` antworten auf `/api/` mit `403`-JSON statt HTML bzw. `303`. Kein `POST` unter `/api/v1/` — ein Schreibweg braucht CSRF, Audit und `write`-Scope, also einen eigenen Entwurf | `cargo test -p panel-web --bin panel-web api_v1` → 7 Tests; `grep -n 'fn allow_read' -A6 crates/panel-web/src/routes/api.rs`; `grep -n 'api_error' crates/panel-web/src/http.rs` |
| 19 | **PostgreSQL-Restore** (Welle 23, 5.12.2026) | `paneld::postgres::restore`: sichert **zuerst** (`pg_dump` nach `<dumps>/site_<stamm>-sicherung-<unix>.sql`, `create_new` + `0600`, bei Fehler gelöscht) und spielt nur ein, wenn die Sicherung gelungen ist; der Import läuft über `psql` auf **stdin** (`COPY … FROM stdin` braucht den Strom), `ON_ERROR_STOP=1` macht aus dem ersten Fehler einen Exit-Code. `pgsql::check_script_file` liest den Staging-File zeilenweise und lehnt die clientseitigen `psql`-Befehle ab, die als `postgres` Dateien oder die Shell anfassen (`\!`, `\copy`, `\i`, `\o`, `\w`, `\e`, …); `\.`, `\restrict`, `\unrestrict` bleiben erlaubt. Der Dump gehört zu keiner Site: `UploadBegin`/`UploadChunk` öffnen eine Staging-Datei ohne Slug (`Staged.slug: Option<Slug>`), und `DeployCommit`/`DatabaseRestore` lehnen sie ab, `PostgresRestore` den site-gebundenen Fall. Formular auf `/databases/postgres/detail`, Audit `postgres_restore` mit Sicherungsnamen in der Fehlermeldung | `cargo test -p panel-system --lib pgsql::` → 29 (6 neue), `-p paneld postgres::` → 21 (6 neue), `-p panel-web --bin panel-web postgres` → 9 (3 neue); `grep -n 'fn check_script_file' crates/panel-system/src/pgsql.rs`; `grep -n 'begin_detached' crates/paneld/src/deploy.rs` |
| 20 | **Engine-Wahl je Site** (Welle 24, 5.12.2026) | `panel_core::DatabaseEngine` (`mariadb` als Vorgabe, `postgres`) hängt als `SiteSpec::database_engine` an jeder Site und reist in jedem `SiteApply` mit; gespeichert ist sie in `sites.database_engine` (Migration `migrations/0016_site_database_engine.sql`, `NOT NULL DEFAULT 'mariadb'`), der Verlauf hält sie in `site_history.database_engine` fest. „Datenbank anlegen“ auf `/databases` liest die Engine der Site: MariaDB geht über `DatabaseCreate` wie bisher, PostgreSQL über `Request::PostgresCreateForSite` (`paneld::postgres::create_for_site` leitet `site_<stamm>`/`s_<stamm>` mit `pgsql::names_for` aus dem Slug ab, `pgsql::pair` prüft beide Namen, `site_exists` verlangt ein Site-Verzeichnis). Die Zeile in `pg_databases` merkt sich die Site (`site_id`, `ON DELETE SET NULL`), Übersicht und Detailseite nennen sie, `save_pg_database` hält die Bindung per `COALESCE`, das Audit schreibt `postgres_site_create` (Ziel: Slug). Ein Wechsel verschiebt keine Daten; die JSON-API v1 nennt die Engine als Feld `database_engine` | `cargo test -p panel-core site::` → 36 (1 neu), `-p panel-ipc postgres_create_for_a_site` → 1, `-p paneld postgres::` → 23 (2 neu), `-p panel-web db::tests::the_database_engine` → 1, `-p panel-web --bin panel-web siteform::tests` → 44 (1 neu), `-p panel-web --bin panel-web a_postgres_site` bzw. `the_site_form_stores_the_engine` → 2; `grep -n 'pub enum DatabaseEngine' crates/panel-core/src/site.rs`; `ls migrations/0016_site_database_engine.sql` |
| 21 | **PostgreSQL-Anlegen ist wiederholbar** (Welle 25, 5.12.2026) | `pgsql::create_script` legt Rolle und Datenbank nur an, wenn `pg_roles`/`pg_database` den Namen nicht kennen — als `SELECT format(…) WHERE NOT EXISTS (…) \gexec`, weil `CREATE DATABASE` nicht in einem `DO`-Block (Transaktion) laufen darf — und setzt `LOGIN` samt Passwort per `ALTER ROLE` in jedem Fall; `%I`/`%L` zitieren Name und Passwort, das Geheimnis steht weiter nur im Skript auf stdin. Ein zweiter Klick ist damit eine Reparatur (halb angelegtes Paar, `NOLOGIN`) statt eines 422 aus `ON_ERROR_STOP=1`, dieselbe Zusage wie MariaDBs `IF NOT EXISTS` + `ALTER USER`; `pg_databases` schrieb die Zeile ohnehin schon per `ON CONFLICT … DO UPDATE`, nur das Skript war nicht so weit | `cargo test -p panel-system --lib pgsql` → 32 Tests, `-p paneld postgres` → 24, `-p panel-web postgres` → 10; `grep -c 'gexec' crates/panel-system/src/pgsql.rs` → 6 (2 im Skript, 2 im Doc-Kommentar, 2 in den Tests); auf der Test-VM mit
`acceptance-postgres-idempotent.sh` abgenommen (23 Prüfungen, 0 Fehlschläge
in drei Läufen, zweiter Klick 303 statt 422) |
| 22 | **Papierkorb für Dateien** (Welle 26, 6.12.2026) | `panel_system::files::trash` verschiebt eine Datei, einen Link oder ein *leeres* Verzeichnis nach `<site_root>/.trash/<tag>/<seq>/<pfad>` — neben `releases/`, also außerhalb des Docroots — und schreibt den Ursprungspfad in `<tag>/<seq>.path`; `restore` schiebt zurück und lehnt einen wieder belegten Pfad ab, statt ihn zu überschreiben; `prune_trash` räumt nach `TRASH_KEEP_DAYS = 14` Tagen auf und läuft beim nächsten Löschen mit. `Request::{SiteFileTrash,SiteFileTrashList,SiteFileRestore}`, Seite `/sites/{slug}/files/trash` mit Knopf je Zeile, Audit `file_trash`/`file_restore`. Rekursiv gelöscht wird weiterhin nichts | `cargo test -p panel-system --lib -- files::` (5 neue: `deleting_moves…`, `a_restore_puts…`, `a_restore_of_a_missing…`, `the_pruner…`, `a_second_deletion…`), `-p panel-web --bin panel-web -- trash` → 4; `grep -n 'TRASH_KEEP_DAYS' crates/panel-system/src/files.rs`; auf der Test-VM mit [`acceptance-wave26.sh`](../packaging/proxmox/acceptance-wave26.sh) **41 Prüfungen, 0 Fehlschläge** (6.12.2026, zweimal gegen den Gastbau und einmal gegen das installierte 0.4.0-Paket aus dem Repository) |
| 23 | **`rlimit`/OOM-Blick auf Prozesse** (Welle 26, 6.12.2026) | `panel_system::processes::Process` trägt `nofile` und `nproc` (hartes Limit aus `/proc/<pid>/limits`, `u64::MAX` = `unlimited`) sowie `oom_score` (`/proc/<pid>/oom_score`, `0–1000`). Gelesen wird **nach** dem Sortieren und Kürzen, also höchstens für die gezeigten Zeilen statt für jeden Prozess des Hosts; die Spalten `Limits` (`Dateien / Prozesse`) und `OOM` stehen auf `/system` | `cargo test -p panel-system --lib -- processes::` (5 neue: `the_hard_limit…`, `an_unlimited_limit…`, `a_broken_limit_line…`, `the_oom_score…`, `the_limits_are_filled…`); `grep -n 'fn limits_of' crates/panel-system/src/processes.rs`; Schritt 7 von `acceptance-wave26.sh` prüft die beiden Spalten und den Hinweis auf `/system` (6.12.2026, grün) |
| 24 | **Ein Purge bricht keine laufende Website** (0.4.0, 6.12.2026) | `packaging/debian/postrm` prüft vor dem Entfernen von `/etc/paneld`, ob ein Vhost unter `/etc/nginx` noch `/etc/paneld/ssl` nennt: dann bleibt **genau** dieses Verzeichnis stehen, der Rest geht, und stderr nennt Grund und Aufräumbefehl („`nginx -t` scheiterte sonst an `cannot load certificate`“). Ohne Zertifikat aus dem Panel bleibt es beim bisherigen `rm -rf /etc/paneld`. `packaging/lifecycle-test.sh` baut den Fall mit einem selbstsignierten Zertifikat auf und prüft nach dem Purge `nginx -t` (es lädt die Datei, die der Vhost nennt), den Verbleib des Zertifikats und die Warnung im apt-Protokoll; ohne `openssl` überspringt er ihn mit einem Hinweis | `shellcheck -x packaging/debian/postrm packaging/lifecycle-test.sh`; `grep -n 'paneld/ssl' packaging/debian/postrm`; auf der Test-VM lief `sudo ./packaging/lifecycle-test.sh --upgrade "dist/kodimans-panel_0.4.0+lifecycle.1_amd64.deb"` grün — „panel TLS in use“, „passes nginx -t“ und „`/etc/paneld/ssl` survived the purge and nginx -t still loads it“ (6.12.2026) |


## 2. Nachweis offen — Code fertig, Abnahme fehlt

| Punkt | Stand | Was fehlt |
|-------|-------|-----------|
| **ICMP-Schalter und Port-Weiterleitung** (Welle 12, Punkt 52) | **Abgenommen am 5.12.2026** auf der Test-VM: die sieben Schritte aus [`ABNAHME-ICMP-DNAT.md`](ABNAHME-ICMP-DNAT.md) §6a, mit einem Befund — nach dem Entfernen blieb die `DNAT`-Zeile im Kern, und eine neu angelegte Weiterleitung auf denselben Port wurde von der alten Fassung verdeckt (`ufw reload` hängt `*nat`-Zeilen nur an). Fix in `crates/panel-system/src/ufwfiles.rs`: `prune_nat` räumt vor dem Reload DNAT und MASQUERADE im Panel-Muster, Fremdregeln (Docker) bleiben; vier neue Tests, einer davon ohne Fix rot | Nur noch der Gegenlauf mit dem Paket, das den Fix trägt (0.3.8): Weiterleitung anlegen, ändern, entfernen, danach `iptables-save -t nat \| grep -c DNAT` → 0 und die geänderte Weiterleitung trägt auf ihr neues Ziel |
| **Ein-Befehl-Installation (`packaging/install.sh`)** | Code, `shellcheck`, CI-Trockenlauf **und ein echter Lauf auf der Test-VM am 6.12.2026** (Betriebstagebuch, `WORKLOG.md`): seit 0.4.1 liegt das Skript unter `https://kodiman1402.github.io/kodimans-panel-apt/install.sh` (bytegleich mit `packaging/install.sh` aus dem Tag), `--mode cert --replace-vhost --yes` tauschte den Vhost gegen die Vorlage (Sicherung angelegt, `nginx -t` ok, `/healthz` 200), danach wurde die NAS-Anpassung zurückgespielt; ohne `--replace-vhost` blieb sie stehen; `--acme --email` schrieb `acme_email` als einzige aktive Zeile in die Conffile (`panelctl doctor` nannte danach die Let's-Encrypt-Directory); `--dry-run` ließ ein Tar-Manifest von `/etc/kodimans`, `/etc/nginx/sites-*`, `/etc/letsencrypt/renewal-hooks`, `/etc/apt/sources.list.d`, `/usr/share/keyrings` samt ufw-Regeln, Zeitzone und Timer-Zustand unverändert | Ein Lauf fehlt, der zweite ist belegt. (1) **Let's Encrypt**: `--mode letsencrypt --domain … --email … --yes` auf einer Maschine, deren A-Record auf den Host zeigt und deren Port 80 von außen ankommt — erwartet: `certbot certonly` bestellt, `/etc/kodimans-panel/tls/{fullchain,privkey}.pem` liegen als `0600 root`, `/etc/letsencrypt/renewal-hooks/deploy/kodimans-panel-tls` existiert, `systemctl list-timers \| grep certbot` zeigt den Timer, `curl https://<domain>/healthz` → 200, und `certbot renew --dry-run` ruft den Hook auf (danach ist `openssl x509 -enddate` am selben Tag wie `/etc/letsencrypt/live/<domain>/fullchain.pem`). (2) **Erstlauf gegen die veröffentlichte URL — am 6.12.2026 belegt**: in einem **frischen** Container (`jrei/systemd-ubuntu:24.04`, systemd als PID 1, kein Arbeitsbaum, kein `/dist`) lief der Ein-Zeiler von `https://kodiman1402.github.io/kodimans-panel-apt/install.sh` (SHA-256 `31e7a86f…`, bytegleich zum Tag) mit `--yes --mode http --extras "" --timers "" --no-ufw` bis **Exit 0**: Schlüssel `84E59B6F…` geprüft, `kodimans-panel 0.4.2` installiert (`apt-get download` → `f735fed2…`, dieselbe Datei wie das Release-Asset), Vorlagen unter `/usr/share/kodimans-panel/examples`, der alte Pfad ein Symlink, `nginx -t` ok, Vhost **bytegleich** zur Vorlage, `paneld`, `panel-web` und `nginx` `active`, `panel-web` meldet `{"paneld":"0.4.2",…,"status":"ok"}`, `/healthz` 200 über den Proxy **und** direkt auf 8443. Offen bleibt daran nur die Gegenprobe auf einer echten VM statt eines Containers |
| **Welle 10 auf der VM** (Punkte 47–51) | `cargo test` deckt die Punkte ab | Ein Durchlauf mit echtem Traffic, einem `sshd`-Reload und einem Browser; die Roadmap sagt das selbst (Zeile 37–39) |
| **ACME-Kontoadresse eines bestehenden Kontos ändern** | Code, Tests und Doku stehen (`AcmeIssuer::update_account` mit Directory-Vergleich vor dem `POST`, `Request::AcmeAccountUpdate`, Knopf „Konto aktualisieren“ auf `/settings`, Audit-Aktion `acme_account_update`) | Ein Lauf gegen Let's Encrypt **staging**: Adresse in `/settings` ändern, speichern, Knopf drücken, im Konto bei der CA steht die neue Adresse (`journalctl -u paneld` → `updated the ACME account contacts`), `/audit` zeigt `acme_account_update`. Danach `acme_directory` auf Produktion stellen und erneut drücken: die Seite muss ablehnen und beide URLs nennen (das Konto liegt noch bei staging). Ohne `<ssl>/acme-account.json` meldet sie „gibt es noch kein Konto“, nicht einen Fehler |
| **ACME dns-01 über eine Provider-API (Cloudflare)** | Code, Tests und README stehen (5.12.2026): `panel_system::dns` mit `DnsProvider::present`/`cleanup`, `AcmeIssuer::issue_dns` (Order, Records, Validierung, Aufräumen in einem Lauf), `[dns]` in `panel.toml` (Token, optionale Zone), `acme.json` merkt sich `"provider"`, `pending_renewals` erneuert selbst, wenn derselbe Anbieter konfiguriert ist; 11 Tests gegen einen Fake-API-Client, 5 in `config`, zwei Route-Tests (`certificate_dns_issued`, Vhost im selben Lauf); `cargo check`, `clippy -D warnings` und die Tests grün | Ein Lauf gegen die echte **Cloudflare-API** auf der Test-VM: Zone mit `_acme-challenge`, `[dns]` mit `Zone:Read`+`DNS:Edit`, Wildcard-Site ausstellen. Erwartet: `journalctl -u paneld` → `requesting a certificate over the DNS provider` und `dns-01 order finished over the provider API`; der TXT-Record ist nach dem Lauf wieder weg (`dig TXT _acme-challenge…` oder Dashboard); `acme.json` trägt `"challenge": "dns-01"` **und** `"provider": "cloudflare"`; `/audit` zeigt `certificate_dns_issued`. Danach die **Erneuerung**: `fullchain.pem` aus `<ssl>/<slug>` weglegen (oder ein Paar mit kurzer Restlaufzeit), den 6-Stunden-Lauf abwarten — die Site erneuert ohne Menschen; ohne `[dns]` bleibt es bei `dns-01 certificate needs a manual renewal` |
| **Host-Wiederaufbau (`panelctl restore-host`)** | Code, 10 Tests und die Doku stehen (5.12.2026, Welle 14): `panel_system::hostrestore` (Plan mit SHA-256 je Teil, erneute Prüfung vor dem Schreiben, Sicherung nach `vor-restore-<unix>.tgz`, kein Löschen, Symlinks aus dem Baum werden übersprungen) und der Befehl in drei Stufen (Plan → `--apply` → `--yes`) | Ein Lauf auf der **Test-VM** mit einem echten Backup: `panel-backup` starten, eine Site anlegen (DB-Zeile) und eine Datei im Docroot ändern, dann `panelctl restore-host --dir /var/backups/kodimans-panel` — der Plan nennt vier Teile und endet mit Exit 0; danach `--apply --yes`: die angelegte Site ist aus der Datenbank verschwunden, `vor-restore-*.tgz` liegt im Backup-Verzeichnis, `systemctl restart panel-web paneld`, `panelctl doctor` ohne Befund. Gegenprobe: eine Datei aus dem Verzeichnis entfernen → Exit 2, und der Aufruf mit `--apply` ohne `--yes` bricht mit dem Hinweis ab, bevor er schreibt |

| **Domain-Ampel und CAA-Präflight** | Code, 40 Tests und die Doku stehen (5.12.2026, Welle 15): eigener DNS-Client in `panel_system::domaincheck`, Seite `/sites/{slug}/check`, `Request::DomainCheck`, Präflight in `apply_site` und `renew_expiring` | Ein Lauf auf der **Test-VM** gegen echtes DNS: (1) Site mit einer Domain, die auf den Host zeigt → „grün", A/AAAA mit den echten Adressen; (2) eine Domain, die es nicht gibt → „rot" mit NXDOMAIN, **und** das Speichern der Site mit `tls = acme` bricht mit der Meldung `Die DNS-Prüfung verhindert die Bestellung: …` ab, bevor eine Order beim staging-Verzeichnis ankommt (`journalctl -u paneld` zeigt keine `requesting certificate`-Zeile); (3) `CAA example.com issue "pki.goog"` setzen, warten bis der Resolver es sieht → „rot" mit Zone und Record, danach `issue "letsencrypt.org"` → „grün"; (4) die Erneuerung: mit rotem CAA `fullchain.pem` weglegen, 6-Stunden-Lauf abwarten → Warnung `Die Erneuerung für … ist durch die DNS-Prüfung blockiert`, keine Order; (5) Gegenprobe ohne Resolver (`/etc/resolv.conf` leeren) → „gelb" und die Erneuerung läuft weiter |

| **Cron-Gesundheit je Job** | Code, 32+14+11 Tests und die Doku stehen (5.12.2026, Welle 16): Wrapper mit `flock` und zwei Markern, Zustand je Job, Alarm nach zwei Fehlschlägen. Ein Wegwerf-Programm hat die gerenderte Zeile gegen die echte Shell laufen lassen (Quoting mit `'`, `$`, `;` und einer Pipe, Exit 1 bei Fehlschlag) — `flock` selbst gibt es auf dem Entwicklungs-Mac nicht | Ein Lauf auf der **Test-VM** mit echtem cron: (1) Job `*/2 * * * *` mit `php -r 'exit(0);'` speichern, zwei Minuten warten → die Spalte „Letzter Lauf“ zeigt „ok · vor 1 Minute“ mit Dauer, und `/var/log/kodimans/<slug>.cron.log` trägt Paare aus `kodimans-start`/`kodimans-exit`; (2) den Job auf `false` ändern → nach zwei Ticks „Exit 1“ plus der Hinweis „2 mal in Folge“, `notify` meldet `cron-failed:<slug>:<name>`; dann auf `sleep 180` ändern → „läuft seit 3 Minuten“, und ein Tick währenddessen schreibt **keine** Zeile (Sperre); (3) `pkill -9 -f 'sleep 180'` → „abgebrochen“, die Sperre ist wieder frei; (4) `ls -l /var/lib/paneld/cron-state/<slug>/` zeigt `0640 root:www-data`; (5) eine Zeile im alten Format von Hand in die Datei schreiben → sie läuft weiter, und nach dem Speichern im Panel steht die neue Form |
| **Traffic-Kontingent je Site** | Code, 13+6+14+43 Tests und die Doku stehen (5.12.2026, Welle 17): Monatssumme, Feld in Zeile und Snapshot, Kopie des Daemons in `<stats>/<slug>.quota`, Karte auf der Verlaufsseite, Alarm ab 80 % / 100 % | Ein Lauf auf der **Test-VM** mit echtem Traffic: (1) Site mit `quota_gib = 0,001` (≈ 1 MiB) speichern, `curl -s -o /dev/null -w '%{size_download}' https://<domain>/<datei>` ein paar Mal wiederholen, bis `stathistory` den Tag gezählt hat (bis zu 10 Minuten, oder `journalctl -u paneld` → kein Fehler im Rundenlauf) → `/sites/<slug>/stats/history` zeigt „Kontingent 2026-12“ mit Prozentwert, `/var/lib/paneld/stats/<slug>.quota` enthält die Zahl (`ls -l` → `-rw------- root root`); (2) `quota_gib` auf einen Wert unter dem verbrauchten setzen → die Karte wird bernstein (≥ 80 %) bzw. rot (≥ 100 %), und `notify` meldet `quota:<slug>` mit „im <Monat> x von y übertragen“; (3) die Site-Zeile in der Datenbank auf einen anderen Wert setzen (`sqlite3 /var/lib/paneld/panel.db 'UPDATE sites SET quota_bytes = …'`) → die Verlaufsseite zeigt den Drift-Hinweis, die Benachrichtigung rechnet weiter mit der Daemon-Kopie, und ein Speichern im Formular bringt beide zusammen; (4) Feld leeren → Datei verschwindet, die Karte auch, der Alarm erlischt; (5) `/sites/<slug>/changes` zeigt „Traffic-Kontingent: unbegrenzt → 1.0 MiB pro Monat“, und „Diesen Stand wiederherstellen“ nimmt es zurück (Formular und Datei) |


| **Verschlüsselte Remote-Kopien (`age`)** | Code, 8+17+37+1+1 Tests und die Doku stehen (5.12.2026, Welle 19): `backupage` verschlüsselt vor dem Upload (`age --encrypt --recipient`), Chiffrat in `<backup>/.upload/`, `rclone` lädt `…age`, danach wird es gelöscht; kein Rückfall auf Klartext, wenn `age` fehlt; Aufbewahrung und „fehlt noch“ kennen das Suffix; Download entschlüsselt nur mit `backup.age_identity`. Auf dem Entwicklungs-Mac lief `age` selbst **nicht** (nicht installiert): die Argumentfolge ist gegen ein Fake-Binary geprüft, das die Aufrufe protokolliert und die Quelle kopiert. `age` lädt hier also erst der VM-Lauf ein | Ein Lauf auf der **Test-VM** mit einem echten Ziel: (1) `sudo apt-get install age`, auf dem **Entwicklungsrechner** `age-keygen -o age-identity.txt` und den öffentlichen Schlüssel nach `panel.toml` (`[backup] age_recipient = "age1…"`), `systemctl restart paneld`; `/backups/remote` zeigt „Jede hochgeladene Kopie wird mit `age` für `age1…` verschlüsselt“; (2) „Neueste Kopie hochladen“ → auf dem Ziel liegt `…tgz.age`, lokal **kein** `…tgz.age` (das Staging ist gelöscht), `ls -la /var/backups/kodimans-panel/.upload` ist leer, `/audit` zeigt `backup_remote_upload` mit dem `.age`-Namen; (3) Gegenprobe Klartext: `printf 'kopf' | age -d age-identity.txt <datei>.age | head -c 4` → kein `kopf` (das Chiffrat ist wirklich Chiffre), `file <datei>.age` sagt „data“; (4) Gegenprobe ohne `age`: `age_bin` in `panel.toml` auf `/usr/bin/age-fehlt` setzen, `systemctl restart paneld`, hochladen → 422 mit „`/usr/bin/age-fehlt` ist nicht installiert“, auf dem Ziel **nichts Neues**, `note` auf der Seite nennt `age`; zurückstellen; (5) Download ohne Identität: eine Kopie aus dem Ziel herunterladen, während `age_identity` **nicht** gesetzt ist → Flash „Kopie liegt verschlüsselt“, im lokalen Verzeichnis steht `…age`, `panelctl restore-host` erkennt den Teil nicht; (6) Download mit `age_identity = "/etc/paneld/age-identity.txt"` (Datei `0600 root`, Schlüssel vom Entwicklungsrechner kopiert) → Flash wie gewohnt, im lokalen Verzeichnis liegt der Klartextname, `.age` ist weg, `panelctl restore-host` erkennt den Teil; (7) Aufbewahrung: `remote_backup_keep = 2`, drei Tage hochladen → die ältesten `.age`-Dateien verschwinden, fremde Dateien im Prefix bleiben |

| **Zweiter Faktor als Pflicht** (Welle 20) | Code, 5 Route-Tests, 1 Config-Test und die Doku stehen (5.12.2026): `require_2fa_for_admins` in `panel.toml`, `two_factor_gate` als Middleware vor jeder Seite, `422` beim Abschalten, Banner auf `/account`, Hinweis auf `/account/2fa`, `403` für Bearer-Tokens | Ein Lauf auf der **Test-VM**: (1) als Admin ohne 2FA einloggen, `require_2fa_for_admins = true` in `/etc/kodimans/panel.toml` setzen, `systemctl restart panel-web`, Seite neu laden → jede Seite landet auf `/account` mit dem Hinweis, `/account/2fa` lässt sich öffnen; (2) Faktor einrichten, bestätigen → im **selben** Browser ist `/sites` ohne neue Anmeldung wieder da; (3) Gegenprobe Abschalten: `/account/2fa` zeigt kein Formular, ein POST auf `/account/2fa/disable` mit Passwort und Code → `422`, `/audit` zeigt `totp_disable_failed` mit „required by configuration“, `sqlite3 /var/lib/kodimans-panel-web/panel.db "select totp_confirmed_at from users"` bleibt gefüllt; (4) Gegenprobe Token: `curl -H "Authorization: Bearer …" …/api/diagnose` → `403` mit `require_2fa_for_admins`, `/account` mit demselben Token → `200`; (5) Operator unter `/users` anlegen und dort einloggen → seine Seiten wie vorher; (6) Ausstieg: Zeile entfernen, `systemctl restart panel-web`, Deaktivieren funktioniert wieder; (7) vorher `timedatectl` prüfen — eine falsch gehende Uhr erzeugt Codes, die das Panel nicht annimmt |

| **Certificate-Transparency-Monitor** | Code, 12+17+12+1 Tests und die Doku stehen (5.12.2026, Welle 21): `panel_system::ct` fragt `crt.sh` je Domain, Bericht in `<root>/ct.json`, Loop wie bei der Restore-Probe, Karte auf `/certificates`, Alarm bei fremden Namen. Auf dem Entwicklungs-Mac lief kein Abruf gegen den echten Dienst — die Antwortverarbeitung ist gegen eine feste Tabelle geprüft (`parse_entries`, `round`, Filter und Wildcard-Regel) | Ein Lauf auf der **Test-VM** mit Netz: (1) `journalctl -u paneld` → zehn Minuten nach dem Start `ct round finished` mit `domains`/`foreign`; `ls -l /var/lib/paneld/ct.json` → `-rw------- root root`; (2) `/certificates` zeigt die Karte mit „Zuletzt geprüft: …“, je Domain eine Zeile, Einträge > 0 und den Aussteller (bei Let's Encrypt `CN=R3`/`CN=E5`); (3) Gegenprobe fremder Name: für eine Domain ein zweites Zertifikat über einen anderen Pfad bestellen (oder einen Host-Eintrag wie `mail.<domain>` im DNS auf den Host zeigen lassen und `certbot --standalone` bemühen) → der Name erscheint als „fremde Namen“ mit genau diesem Host, `/notifications` zeigt `ct:<domain>`, und nach dem Entfernen des Eintrags erlischt der Alarm beim nächsten Lauf; (4) Gegenprobe ohne Netz: `systemctl stop systemd-resolved` oder eine Firewall-Regel für ausgehend 443, `rm /var/lib/paneld/ct.json`, Lauf abwarten → die Karte sagt „Die letzte Prüfung ist gescheitert: …“ und bleibt ruhig, der nächste Lauf nach Rückkehr des Netzes füllt sie wieder; (5) Gegenprobe Schalter: `ct_monitor = false` in `/etc/kodimans/panel.toml`, `systemctl restart paneld` → `/certificates` zeigt **keine** CT-Karte, `journalctl` sagt `ct monitor is switched off`, und es wächst keine neue `ct.json`; (6) `crt.sh` im Browser mit derselben Domain vergleichen — die Zahl in der Zeile ist die Zahl der Treffer, nicht die Zahl aller Ausstellungen (Teilstring-Filter) |

| **Schreibgeschützte JSON-API v1** (Welle 22) | Code, 7 Route-Tests und die Doku stehen (5.12.2026): `routes/api.rs` mit `allow_read` (`Scope::Read`), `GET /api/v1/{sites,monitoring,certificates}`, JSON statt Redirect auf `/api/` für Adressfilter und 2FA-Pflicht, `json`/`api_error` mit `no-store` und `nosniff`; `api_diagnose` folgt derselben Regel | Ein Lauf auf der **Test-VM** gegen das installierte Paket: (1) `sudo ./packaging/proxmox/verify-waves.sh --api http://127.0.0.1:8443 --token /root/.panel-token` → die drei Endpunkte antworten `200` und tragen `"sites":[`, `"monitoring":{…"buckets":[`, `"certificates":{…"certs":[`, ohne Token kommt `401` mit `{"error": …}`; (2) `curl -s -D- -o /dev/null …/api/v1/sites` zeigt `content-type: application/json`, `cache-control: no-store`, `x-content-type-options: nosniff`; (3) Gegenprobe Scope: ein Token ohne `read` (von Hand in `api_tokens` gelegt) → `403` mit „read“ im Text, auch auf `/api/diagnose`; (4) Gegenprobe Adressfilter: eine Freigabeliste ohne die Client-Adresse → `403` als JSON statt HTML; (5) mit `require_2fa_for_admins = true` und einem Admin ohne Faktor → `403` mit `require_2fa_for_admins`; (6) `systemctl stop paneld` → `/api/v1/sites` antwortet weiter `200` mit `enabled: null`, `/api/v1/certificates` `503`; (7) dieselbe URL im Browser zeigt dieselben Zahlen wie `/monitoring?hours=168` bzw. `/certificates` |

| **PostgreSQL-Restore** (Welle 23) | Code, 6+6+3 Tests und die Doku stehen (5.12.2026): `postgres::restore` sichert vor dem Import (`pg_dump`, `create_new` + `0600`), spielt über `psql` auf stdin ein und lässt sich von `check_script_file` vorher die clientseitigen `psql`-Befehle verbieten; der Dump kommt über die site-freie Upload-Strecke (`UploadBegin`/`UploadChunk`). Auf dem Entwicklungs-Mac lief `psql` **nicht** — die Argumentfolge und der stdin-Weg sind gegen Wegwerf-Skripte geprüft (`/usr/bin/env` statt `runuser`), nicht gegen einen echten Cluster | Ein Lauf auf der **Test-VM**: (1) auf `/databases/postgres/detail` einen `pg_dump`-Textstand hochladen → 303 auf `?ok=restored`, die Tabelle zeigt die eingespielten Zeilen, `ls -l /var/backups/kodimans-panel` zeigt `site_…-sicherung-<unix>.sql` mit `-rw------- root root`, `journalctl -u paneld` sagt `postgres database restored`, `/audit` zeigt `postgres_restore` samt Sicherungsnamen; (2) Gegenprobe Sicherung: `pg_dump_bin` in `/etc/kodimans/panel.toml` auf `/usr/bin/pg_dump-fehlt`, `systemctl restart paneld`, erneut hochladen → 422 „Sicherung vor dem Einspielen fehlgeschlagen, nichts geändert", `psql -d site_… -c 'select count(*) …'` unverändert, **keine** neue Sicherungsdatei; zurückstellen; (3) Gegenprobe kaputter Dump: eine Datei mit `SELECT * FROM gibtsnicht;` → 400, die Meldung auf der Seite nennt `…-sicherung-….sql`, die Tabellen stehen weiter da, `/audit` bleibt leer; (4) Gegenprobe `\copy`: Datei mit `\copy t to '/tmp/als-postgres'` → 400 mit „`\copy`" im Text, `/tmp/als-postgres` existiert nicht (`ls` → „No such file"), `journalctl` zeigt **keinen** `psql`-Aufruf; (5) Gegenprobe Richtungen: ein ZIP über `/databases/postgres/restore` → 404 „Der Upload gehört zu einer Site …", ein Dump über `/databases/<slug>/restore` → 404 „Der Upload wurde ohne Site geöffnet …"; (6) `require_2fa_for_admins = true` und ein Admin ohne Faktor → die Seite leitet auf `/account`, der Upload kommt nicht durch; (7) Gegenprobe ohne `psql`: `psql_bin = "/usr/bin/psql-fehlt"`, `systemctl restart paneld` → `/databases/postgres` zeigt „`psql` ist nicht installiert", der Upload antwortet 422 mit derselben Begründung; zurückstellen |
| **Engine-Wahl je Site** (Welle 24) | Code, 9 Tests und die Doku stehen (5.12.2026): `DatabaseEngine` im Spec, Migration 0016, `/databases` entscheidet nach `sites.database_engine`, `pg_databases.site_id`. Auf dem Entwicklungs-Mac gibt es weder `mysql` noch `psql` (dieselbe Grenze wie bei Welle 23) — geprüft sind Formular, Protokollweg, Zeilen und Seiten gegen den Fake-Daemon | Ein Lauf auf der **Test-VM**: (1) `/sites/{slug}` öffnen, „Datenbank-Engine“ auf PostgreSQL, speichern → die Seite zeigt PostgreSQL vorbelegt, `sqlite3 /var/lib/panel/panel.db 'select database_engine from sites where slug=…'` → `postgres`, `/sites/{slug}/changes` nennt „Datenbank-Engine: MariaDB → PostgreSQL“; (2) auf `/databases` „Anlegen“ für diese Site → 303 auf `/databases/postgres?ok=created`, die Tabelle zeigt `site_<stamm>` in der Spalte „Site“ mit Link auf die Site, `runuser -u postgres -- psql -l` listet sie, `/audit` zeigt `postgres_site_create`, `mysql -e 'show databases'` zeigt **kein** `site_<stamm>` und `sqlite3 … 'select * from site_databases'` bleibt leer; (3) Gegenprobe MariaDB: dieselbe Site zurück auf MariaDB, „Anlegen“ → 303 auf `/databases?ok=created`, Zeile in `site_databases`, `pg_databases` unverändert (die PostgreSQL-Datenbank bleibt stehen und löschbar); (4) Gegenprobe Handarbeit: `insert into pg_databases (name, db_role, password, created_at) values ('site_demo','s_demo','x',1)` → Spalte „Site“ zeigt „—“; die Zeile ist weiter löschbar; (5) Gegenprobe gelöschte Site: eine Site mit `pg_databases`-Zeile über `/sites/{slug}/delete` löschen → `sqlite3 … 'select site_id from pg_databases'` → `NULL`, die Datenbank steht weiter auf dem Cluster und auf `/databases/postgres`; (6) `curl -H 'Authorization: Bearer …' /api/v1/sites` nennt `"database_engine"`; (7) Gegenprobe Formular: `database_engine=oracle` per `curl` → 422 mit „Unbekannte Datenbank-Engine“, die Zeile bleibt unverändert |
| **PostgreSQL-Anlegen ist wiederholbar** (Welle 25) | **Abgenommen am 5.12.2026** auf der Test-VM mit [`acceptance-postgres-idempotent.sh`](../packaging/proxmox/acceptance-postgres-idempotent.sh): 23 Prüfungen, kein Fehlschlag, dreimal gelaufen (erst ohne, dann mit `--keep`, dann wieder ohne — der dritte Lauf räumt den Bestand des `--keep`-Laufs mit ab). Code, 3+1+3 Tests: `create_script` fragt `pg_roles`/`pg_database` vor dem Anlegen (`SELECT format(…) WHERE NOT EXISTS (…) \gexec`), `ALTER ROLE … WITH LOGIN PASSWORD` setzt Login und Passwort in jedem Fall; der Lauf belegt 303 statt 422 beim zweiten Klick, genau eine Datenbank, `rolcanlogin = t` nach der `NOLOGIN`-Reparatur und ein Passwort aus `panel.db`, das über TCP trägt. Der Lauf fand **zwei Fehler außerhalb des Codes dieser Welle**: (a) `paneld.service` fehlte `AmbientCapabilities=CAP_SETUID CAP_SETGID` — systemd nimmt einem Unit mit `User=`, `NoNewPrivileges=` und `PrivateDevices=` den `cap_setuid` aus dem *permitted* Set, obwohl er im Bounding Set bleibt, also antwortete jeder Klick auf `/databases/postgres` mit 422 „runuser: cannot set user id“; Fix in der Unit, Prüfungen in `smoke-test.sh` („postgres wiring“) und im Pre-flight des Skripts. (b) `smoke-test.sh` hängte `audit_keep_days` blind an die Conffile, in der `/settings` ihn am selben Morgen schon gesetzt hatte → `duplicate key`, `panel-web` startete nicht; der Test entfernt eine vorhandene Zeile jetzt vorher | Nichts offen — der Gegenlauf steht (5.12.2026): `push-and-test.sh --source` meldete den neuen Schritt „postgres wiring: CAP_SETUID is effective“, Smoke-Test, `verify-vm.sh` und Uptime-Drill waren grün, und das Abnahme-Skript lief danach dreimal ohne Handarbeit (je 23 Prüfungen, 0 Fehlschläge; danach `db=0`, `role=0`, `row=0`, `user=0`). Mit dem **installierten 0.3.8-Paket** aus dem Gastbau lief die Abnahme ein viertes Mal: wieder 23 Prüfungen ohne Fehlschlag, Aufräumen erneut `db=0`, `role=0`, `row=0`, `user=0`. Einzige Handarbeit: `--web-base https://127.0.0.1 --insecure`, weil die VM inzwischen ein eigenes Zertifikat ausliefert und `/login` deshalb auf `https://` umleitet |


Alle brauchen keinen neuen Entwurf, sondern einen VM-Lauf mit Protokoll
in `WORKLOG.md`. Der **Import eines eigenen Zertifikats** ist am
5.12.2026 durchgelaufen und dort protokolliert
([`ABNAHME-ZERTIFIKAT-IMPORT.md`](ABNAHME-ZERTIFIKAT-IMPORT.md) §7); an ihm
fehlt nur noch ein **gekauftes** Paar, weil das Staging-Zertifikat im Browser
warnt, und der Punkt „Site speichern, Prüfsummen bleiben gleich“ (Unit-Test).

Wer einen dieser Läufe beginnt, muss nicht bei Null anfangen:
[`../packaging/proxmox/verify-waves.sh`](../packaging/proxmox/verify-waves.sh)
liest in einem Durchgang, was von den Wellen 14–24 auf der Maschine angekommen
ist — `require_2fa_for_admins` und die Admin-Konten ohne Faktor, `ct.json` samt
Rechten und Alter, `backup-probe.json`, `age_recipient` und der `age`-Befehl,
`*.quota`, `vor-restore-*.tgz`, `database_engine` und `pg_databases.site_id`
(die Migration 0016 muss auf jeder Installation angekommen sein) — und prüft mit
`--api`/`--token` die JSON-API aus der Zeile darüber. Es schreibt nichts und
startet nichts. Was es als `todo` ausgibt, ist die Handarbeit, die bleibt (ein
TOTP-Code, ein zweites Zertifikat, ein ACME-Staging-Lauf); alles andere ist
danach eine Zeile im Protokoll.

## 3. Was noch fehlt — mit Grund, Aufwand und Einstieg

Die Reihenfolge in der Tabelle ist die der Roadmap (Welle 9, dann 11–13), nicht
die Empfehlung; die steht in Abschnitt 5. Die Punktnummern sind die der Roadmap,
damit ein Eintrag hier ohne Suche dort zu finden ist.

| Punkt | Warum zurückgestellt | Aufwand | Womit anfangen |
|-------|----------------------|---------|----------------|
| **IPv6-Port-Weiterleitung** | DNAT läuft über `iptables`; `ip6tables` bräuchte eine zweite Tabelle mit eigener Abnahme (Welle 12) | **mittel** | `ufwfiles.rs` um eine zweite Tabelle erweitern; das Formular lehnt IPv6-Ziele heute bewusst ab |
| **Weitere DNS-Anbieter (Route53, Hetzner, INWX …)** | Das `DnsProvider`-Trait ist mit Cloudflare gebaut (5.12.2026, Abschnitt 2); jeder weitere Anbieter ist ein eigenes Modul mit eigener Anmeldung, Zonensuche und eigener API — und braucht einen eigenen Lauf gegen die echte API | **mittel** | Ein Modul nach dem Muster von `crates/panel-system/src/dns.rs`: `ApiClient` ist bereits ein Trait (die Tests laufen ohne Netz), `ProviderKind::parse` bekommt eine zweite Variante, an `panel.toml` ändert sich nichts — `provider = "route53"` plus Token, bei Bedarf `zone` |
| **ACME: feinere Retry- und Rate-Limit-Steuerung** | Heute gilt ein fester Erneuerungsvorlauf (30 Tage) und der ACME-Client wiederholt nach eigenem Muster (README „Offen“) | **klein–mittel** | Vorlauf und Wiederholungen als `panel.toml`-Schlüssel, Zustand je Site in `acme.json`, Anzeige auf `/certificates` |
| **Docker-Netzwerke anlegen und Volumes verwalten** | `docker network ls`/`volume ls` werden gelesen; `network create`, `volume rm` und `prune` nicht — ein `prune` ist der eine Klick, nach dem nichts mehr nachzuvollziehen ist | **mittel** | `network create` mit geprüftem Namen ist unkritisch; `volume rm` nur für ein Volume, das kein Container nutzt (wie `rmi` bei Punkt 29) |
| **PostgreSQL-Restore** | **Gebaut am 5.12.2026** (Welle 23): Upload auf der Detailseite, Sicherung vorher, `psql` mit stdin, Ablehnung von `\copy`/`\!`; steht in Abschnitt 1 und mit der VM-Abnahme in Abschnitt 2 | ~~mittel~~ | — |
| **Engine-Wahl je Site** (MariaDB oder PostgreSQL) | **Gebaut am 5.12.2026** (Welle 24): `SiteSpec::database_engine`, Migration 0016 (`sites.database_engine`, `site_history.database_engine`, `pg_databases.site_id`), `/databases` entscheidet nach der Engine, `Request::PostgresCreateForSite`; steht in Abschnitt 1 und mit der VM-Abnahme in Abschnitt 2 | ~~mittel~~ | — |
| **PostgreSQL: „Anlegen“ ist nicht idempotent** | **Gebaut am 5.12.2026** (Welle 25): `pgsql::create_script` fragt `pg_roles`/`pg_database` vor dem Anlegen (`SELECT format(…) WHERE NOT EXISTS (…) \gexec`) und setzt das Passwort per `ALTER ROLE … WITH LOGIN` in jedem Fall — der zweite Klick repariert, statt mit 422 zu scheitern; steht in Abschnitt 1 und mit der VM-Abnahme in Abschnitt 2 | ~~klein~~ | — |
| **Verbindungen in PostgreSQL beenden** | Bewusst lesend: ein `pg_terminate_backend` auf der falschen PID beendet die Sitzung eines Menschen | **klein**, aber riskant | Zwei-Schritt-Bestätigung wie beim MariaDB-`KILL` (Punkt 22) |
| **MongoDB** | Eigener Client, eigenes Rechte-Modell, keine gemeinsame Fläche mit MariaDB/PostgreSQL | **groß** | Eigenes Modul `panel_system::mongodb` nach dem Muster von `pgsql.rs` |
| **Unterkonten je Site** | Jede Site-Route müsste filtern; eine Lücke wäre ein Datenleck zwischen Kunden | **groß** | Berechtigungsmodell (Site-Zuordnung je Konto), `can_write` um eine Site-Menge erweitern, Test je Route |
| **WordPress-Installation, -Updates, Staging** | Ein `core update` schreibt ins Release **und** in die Datenbank; ein Release-Rollback macht die Schemaänderung nicht rückgängig | **groß** | Erst ein Konzept (Kopie, Sicherung, Rückweg), dann `wp-cli`-Aufrufe als eigene abgekoppelte Unit |
| **Freie Compose-Datei und `exec` in Container** | `privileged`, `network_mode: host`, `cap_add`, `devices`, fremde Bind-Mounts wären root über ein Formular; `exec` ist ein Web-Terminal | **groß**, nur mit Prüfkatalog | Bleibt bewusst offen (Abschnitt 4) — die erzeugte YAML deckt den Regelfall |
| **Java / .NET / Ruby als Projekt-Runtime** | `Runtime` kennt nur `Node`, `Python`, `Go` (`crates/panel-core/src/app.rs:44`) — Lücke aus dem Abgleich vom 3.12.2026 | **mittel** | Neuer `Runtime`-Zweig plus `ExecStart`-Vorlage in `panel_system::project`; der systemd-Weg ist derselbe |
| **Panel-eigenes TLS** | Das Panel hört auf `127.0.0.1` hinter einem Proxy; ein Listener auf `0.0.0.0` wäre eine neue Angriffsfläche | **klein** technisch, eigene Abnahme | Bleibt offen, solange ein Proxy davorsteht |
| **Auswertung mit GoAccess** | Zusätzliches Paket; die eigene Auswertung deckt Top-Pfade, Fehler und Besucher ab (Punkt 37) | **klein** | Bleibt offen, solange `/sites/{slug}/stats` reicht |
| **APT-Repository unter fester Adresse** | Erzeugung, Signatur und Selbsttest sind fertig; die feste Adresse ist eine DNS-/TLS-Aufgabe außerhalb des Repositories | **extern** | Zonen-Eintrag plus Zertifikat für die Repository-Domain |
| **WAF / Anti-DDoS** | Ein eigenes Regelwerk als root ist ein eigenes Produkt; fail2ban, Rate-Limits, Hotlink-Schutz und CSP decken die häufigen Fälle | **groß** | Nicht in dieser Linie |
| **System-Hardening mit `chattr`** (Punkt 44) | Es blockiert genau die Operationen, die das Panel selbst ausführt (Deploy, PHP-Pool, Vhost, `apt`); aaPanel verlangt selbst „vor Installation/Update ausschalten“ — ein Schalter, den man vor jedem Deploy umlegen muss, ist eine Falle | **groß**, eigener Entwurf mit Abnahme | Bleibt zurückgestellt; wer es braucht, sperrt einzelne Pfade auf der Shell |
| **Scan-Erkennung** (Punkt 45) | Ein Auswertungsdienst mit eigener Datenhaltung und ohne fail2ban ein zweites Sperrsystem daneben | **groß** | `fail2ban` mit einem `nginx-*`-Filter; das Jail zeigt `/fail2ban` bereits |
| **phpMyAdmin oder schreibende SQL-Konsole** | „Was schreibt, gehört in die Anwendung“ (Welle 7); Dump, Restore und Rechte je Benutzer sind gebaut | **bewusst nicht** | Wer schreiben muss, nutzt `mysql` auf der Shell |

### Vorgemerkt für danach (5.12.2026)

Diese Punkte standen in keiner Welle. Sie kamen beim Durchgang durch den Code
auf, hängen an Daten, die es schon gibt, und warteten auf einen Platz nach den
Abnahmen aus Abschnitt 2.

Der **Certificate-Transparency-Monitor** war der erste Punkt dieser Liste und ist
mit Welle 21 gebaut (5.12.2026); er steht deshalb in Abschnitt 1 und mit der
VM-Abnahme in Abschnitt 2. Was von ihm bleibt, ist die ehrliche Grenze: der
Abruf geht an einen fremden Dienst, also bleibt er lesend, gecacht und ohne
Zusage — und mit `ct_monitor = false` abschaltbar.

Die **schreibgeschützte JSON-API v1** war der zweite und letzte Punkt und ist
mit Welle 22 gebaut (5.12.2026): `GET /api/v1/sites`, `/api/v1/monitoring` und
`/api/v1/certificates` liefern dasselbe JSON, das die Seiten rendern, geprüft
über `Scope::Read`; ein Schreibweg bleibt ausdrücklich draußen. Die VM-Abnahme
steht in Abschnitt 2.

Damit ist die Vormerkung abgearbeitet — hier steht nichts mehr an. Neue Ideen
kommen in Abschnitt 3 mit Grund und Aufwand, nicht in eine Welle ohne Abnahme.


## 4. Bewusst nicht geplant

Diese Liste ist eine Entscheidung, keine Lücke. Wer sie angreift, ändert die
Linie des Projekts und braucht dafür einen eigenen Entwurf.

* **Web-Terminal.** Eine Root-Shell im Browser ist die größte Angriffsfläche,
  die ein Panel haben kann, und braucht JavaScript und WebSockets.
* **App-Store, der Fremdinstaller als root nachlädt.** Genau das macht aaPanel;
  es ist ein Supply-Chain-Risiko. Software kommt gepinnt und signiert aus dem
  eigenen APT-Repository.
* **Mailserver** (Postfix/Dovecot). Blacklists, DMARC, Spam-Abwehr — ein eigener
  Beruf, kein Menüpunkt.
* **Unverschlüsseltes FTP.** Klartext-Passwort und ein zweiter Daemon neben
  `sshd`; die SFTP-Konten je Site (Punkt 18) decken denselben Bedarf.
* **Multi-Webserver** (nginx + Apache + OpenLiteSpeed). Verdreifacht die
  vhost-Logik für seltenen Nutzen.
* **Code-Editor im Browser.** Als Nur-Lese-Ansicht in Ordnung (`/sites/{slug}/files`
  kann Text bis 256 KiB anzeigen und schreiben), als Editor mit Live-Vorschau
  eine XSS- und Fehlklick-Fläche.
* **Freies YAML/`exec` in Container und schreibende SQL-Konsole.** Siehe
  Abschnitt 3, jeweils mit Begründung.
* **Passkeys/WebAuthn.** Die Anmeldung ist bewusst ohne JavaScript gebaut; ein
  WebAuthn-Zeremoniell braucht es im Browser. TOTP und Wiederherstellungscodes
  decken denselben Zweck ohne Skript.

## 5. Vorschlag für die Reihenfolge

Nach Nutzen je Aufwand, nicht nach Wellen-Nummer:

1. **Abnahmen nachholen** (Abschnitt 2) — der Code ist fertig, es fehlt ein
   VM-Lauf mit Protokoll. Ohne diesen Nachweis bleibt „fertig“ eine Behauptung.
2. **Abnahme der Provider-Anbindung** (Abschnitt 2) — Cloudflare ist gebaut
   (5.12.2026): die manuelle DNS-Challenge kostet einen Menschen je Ausstellung
   *und* je Erneuerung, mit `[dns]` setzt und räumt das Panel den Record selbst.
   Bevor ein zweiter Anbieter dazukommt, muss dieser Weg einmal gegen die echte
   API gelaufen sein.
3. **Engine-Wahl je Site** — **gebaut mit Welle 24 (5.12.2026)**: `SiteSpec::database_engine`,
   Migration 0016, „Datenbank anlegen“ folgt der Engine der Site, und
   `pg_databases` kennt seine Site. Sie steht deshalb in Abschnitt 1 und mit der
   VM-Abnahme in Abschnitt 2.
4. **Unterkonten je Site** (groß) — der einzige Punkt, der ein neues
   Berechtigungsmodell braucht. Erst angehen, wenn mehrere Menschen dieselbe
   Installation verwalten.

Der Import eines eigenen Zertifikats stand hier bis zu diesem Stand an zweiter
Stelle; er ist gebaut und am 5.12.2026 abgenommen
([`ABNAHME-ZERTIFIKAT-IMPORT.md`](ABNAHME-ZERTIFIKAT-IMPORT.md) §7). Die
**ACME-Kontoadresse** ist an ihrer Stelle gebaut (4.12.2026): ein eigener Knopf
auf `/settings` schickt `mailto:<acme_email>` per RFC-8555-`POST` an das
bestehende Konto, lehnt aber ab, wenn das gespeicherte Konto zu einer anderen
Directory gehört. Sie steht jetzt in Abschnitt 2, weil der Nachweis einen echten
CA-Lauf braucht. Das **Bandbreiten-Limit je Site** ist ebenfalls gebaut
(4.12.2026): `VhostOptions::bandwidth_kbps` → `limit_rate <n>k` je Verbindung,
Feld im Vhost-Formular, Grenzen im Core (1–1 000 000 KiB/s), ein
Renderer-Test und ein `nginx -t`-Lauf in der Sandbox. Es braucht keine Abnahme,
weil es keine Systemgrenze anfasst — nur eine Zeile im Vhost. Die **DNS-01
Challenge** ist an der Stelle des früheren DNS-01-Punkts gebaut (4.12.2026) und
am 5.12.2026 auf der Test-VM abgenommen ([`ABNAHME-DNS01.md`](ABNAHME-DNS01.md)
§9, Fehlerzeile im Audit eingeschlossen): Wildcards sind möglich, der Preis ist
ein Mensch je Ausstellung und je Erneuerung. Der Provider-Teil ist gebaut
(5.12.2026, Cloudflare über `[dns]` in `panel.toml`) und steht deshalb in
Abschnitt 2; weitere Anbieter bleiben als eigener Punkt in Abschnitt 3.

Was dazwischen immer geht und keinen Entwurf braucht: `rlimit`/OOM in der
Prozessliste, Papierkorb, Java/.NET-Runtimes.

Nach den Abnahmen steht die **Restore-Probe** vorn — sie ist gebaut und
abgenommen (5.12.2026, Welle 18; Abnahme am 6.12.2026, siehe
[`ROADMAP.md`](ROADMAP.md) „Welle 18“ und `WORKLOG.md`):
`backupprobe` liest die vier Teile ohne zu entpacken, prüft SQLite-Kopf und die
Manifeste des aktiven Releases, schreibt `<root>/backup-probe.json` und meldet
`backup-probe`, wenn ein Lauf scheitert oder acht Tage alt ist. Der ursprüngliche
Vorschlag wollte zusätzlich eine Wegwerf-Datenbank importieren; das ist bewusst
nicht dabei, weil dieselbe Aussage („die Bytes sind vollständig und unverändert“)
ohne einen zweiten MariaDB-/SQLite-Import zu haben ist und die Probe damit nichts
schreiben muss. Das
**Traffic-Kontingent je Site** ist an dieser Stelle gebaut (5.12.2026, Welle 17)
und steht deshalb in Abschnitt 1 (gebaut) und Abschnitt 2 (VM-Abnahme mit
echtem Traffic): die Monatssumme kommt aus `stathistory`, die Warnung bei 80 %
und 100 % aus `alerts.rs`, und die Frage „wie viel hat diese Site diesen Monat
übertragen?“ hat jetzt eine Zahl. Die Drosselung bleibt offen (Abschnitt 3 nennt
den Grund). Die **Cron-Gesundheit je Job** ist ebenfalls gebaut (Welle 16) und
steht in Abschnitt 1 und 2; sie macht aus „der Job ist eingerichtet“ ein „der
Job lief zuletzt mit Exit 0 vor vier Minuten“. Die **Domain-Ampel mit
CAA-Präflight** ist ebenfalls gebaut (Welle 15) und steht in Abschnitt 1 und 2.
Die **Verschlüsselung der Remote-Kopien** ist mit Welle 19 dazugekommen
(5.12.2026) und steht deshalb in Abschnitt 1 und mit der VM-Abnahme in
Abschnitt 2: `panel_system::backupage` verschlüsselt jede Kopie vor dem Upload
(`age`), der öffentliche Schlüssel steht in `[backup] age_recipient`, und ein
paar Tage später zu merken, dass der Empfänger falsch war, ist zu spät. Danach
die übrigen Ideen in der Reihenfolge, in der sie stehen.

Der **zweite Faktor als Pflicht** ist der erste Punkt aus der Vormerkung, der
gebaut ist (5.12.2026, Welle 20), und steht deshalb in Abschnitt 1 und mit der
VM-Abnahme in Abschnitt 2. Er war der kleinste Eingriff der Liste: `AdminAccount::two_factor`
und der Härtungs-Check `admin_2fa` gab es seit Welle 8, es fehlte die
Durchsetzung. Der Schalter heißt `require_2fa_for_admins` und bleibt
standardmäßig aus (eine falsch gehende Uhr sperrt sonst den einzigen Admin aus);
die Vormerkung schlug eine Prüfung in `guard_with` vor, gebaut ist eine
Middleware davor, weil die betroffenen Leseseiten gar keinen Guard haben.

Der **Certificate-Transparency-Monitor** ist der zweite Punkt aus der Vormerkung,
der gebaut ist (5.12.2026, Welle 21), und steht deshalb in Abschnitt 1 und mit
der VM-Abnahme in Abschnitt 2. Er war als „klein, extern“ vorgemerkt, und genau
das ist er geworden: ein Modul (`panel_system::ct`), ein Feld am bestehenden
`CertificateListReport`, ein Loop neben der Restore-Probe und eine Karte. Der
Preis für „extern“ steht ehrlich in der Karte: ohne Netz bleibt der letzte Stand
mit Datum stehen, und `ct_monitor = false` schaltet die Abfrage ganz ab. Damit
ist die Vormerkung abgearbeitet; die **JSON-API v1** war der letzte Punkt und
folgte als Welle 22 am selben Tag.

Der **PostgreSQL-Restore** war der Punkt 3 dieser Reihenfolge und ist mit
Welle 23 gebaut (5.12.2026): `postgres::restore` sichert vor dem Einspielen
(`pg_dump`, `create_new` + `0600`, bei Fehler gelöscht), spielt über `psql` auf
stdin ein und verbietet vorher die `psql`-Befehle, die als `postgres` Dateien
oder die Shell anfassen. Der Dump reist über die site-freie Upload-Strecke
(`UploadBegin`/`UploadChunk`), weil eine PostgreSQL-Datenbank panel-eigen ist
und keinen Slug hat; `DeployCommit` und `DatabaseRestore` lehnen einen solchen
Upload ab, `PostgresRestore` den site-gebundenen. Er steht in Abschnitt 1 und
mit der VM-Abnahme in Abschnitt 2. Damit war die Reihe bei „Engine-Wahl je
Site“ angekommen.

Die **Engine-Wahl je Site** ist mit Welle 24 gebaut (5.12.2026): jede Site trägt
eine Engine (`mariadb` als Vorgabe, `postgres`), „Datenbank anlegen“ folgt ihr,
und eine PostgreSQL-Datenbank merkt sich ihre Site. Der Abschnitt, der das
vorher als „eigener Entwurf“ zurückstellte (Roadmap, Welle 13), nennt jetzt die
Welle, die es gebaut hat. Damit ist die Empfehlung aus Abschnitt 5 abgearbeitet,
soweit sie ohne neues Berechtigungsmodell geht: **Unterkonten je Site** bleiben
der nächste *große* Punkt, und dazwischen liegen die kleinen aus §3 —
`rlimit`/OOM in der Prozessliste, Papierkorb, Java/.NET-Runtimes — in dieser
Reihenfolge, weil jedes davon eine Seite und ein Testpaar ist und keines den
Entwurf eines anderen braucht.

## 6. Zustand der Installation (für den nächsten Lauf)

* **0.4.4 ist veröffentlicht** (6.12.2026): reine Doku. Die `README.md` im
  ausgelieferten 0.4.3-`.deb` nannte im Roadmap-Abschnitt noch `0.4.2` als
  aktuellen Stand, weil der README-Nachzug erst nach dem Paketbau in den Baum
  kam; 0.4.4 baut denselben Code mit korrigierter Doku und belegt damit die
  Regel „alle inhaltlichen Änderungen vor dem Paketbau committen“ am Artefakt
  selbst. Am Code ändert sich nichts: dieselben Binaries, dieselben Units, keine
  neue Route, keine Migration. Belegt: Tag-Lauf `47637755833` (11 von 11 Jobs
  grün), `.deb` 11.700.732 Bytes `ade1f697…` (bytegleich als CI-Artefakt,
  Release-Asset, APT-Pool und `dist/SHA256SUMS`), `gh-pages` `ff97294` mit
  **27 Versionen**, `verify-published.sh` grün, Lifecycle 0.4.3 → 0.4.4 auf der
  Test-VM, dort `verify-vm.sh` **47 Checks ohne Fehler**, `smoke-test.sh` grün,
  und die **Paket**-README sagt wieder „Stand 0.4.4“ — der Punkt, offen war.
* **0.4.3 ist veröffentlicht und auf der Test-VM installiert** (6.12.2026): Der
  Tag-Lauf `47634813146` ist mit **11 von 11 Jobs grün** durch; das `.deb` ist
  das CI-Artefakt des Jobs `deb package + smoke test` (11.699.852 Bytes,
  `c4c09c67…`) und liegt so im Pool (`gh-pages` `beeb4c4`, 26 Versionen,
  `InRelease` vom 6.12.2026 09:53:08 UTC); `verify-published.sh --version 0.4.3
  --deb …` meldet gegen die echte URL `OK: published APT repository verified`,
  das Release-Asset ist bytegleich. `install.sh` unter der echten URL ist
  bytegleich mit dem Tag (39.282 Bytes, `31e7a86f…`) und lief dort als
  `--dry-run --yes --mode http --no-ufw` mit Exit 0. Auf der VM: `apt-get install
  kodimans-panel` → `0.4.3` (`apt-cache policy`: installiert = Kandidat),
  `systemd-analyze verify` über alle acht Units ohne Befund, `dpkg --verify`
  sauber, `/brand/icon.png` 200 mit `image/png` und `private, max-age=86400`
  (50.916 Bytes, `6ea043ae…` = Baum), `smoke-test.sh` „smoke test passed“,
  `verify-vm.sh --require ufw,panel-backup.timer` **47 Prüfungen, 0 Fehler**,
  `lifecycle-test.sh --upgrade` mit dem Release-Asset von 0.4.2 auf 0.4.3
  (Vhost, Releases, `current`, `panel.db` und Conffile unverändert; der Purge
  ließ die Websites stehen, der Reinstall adoptierte sie zurück). Der Vhost ist
  weiter der angepasste NAS-Vhost. Der Roadmap-Satz in der **Paket**-README
  nannte noch 0.4.2 — der Baum war korrigiert, das `.deb` nicht neu gebaut; 0.4.4
  hat das nachgeholt.


* **0.4.2 ist veröffentlicht und auf der Test-VM installiert** (6.12.2026): Der
  Tag-Lauf `47629692778` ist mit **11 von 11 Jobs grün** durch; das `.deb` ist
  das CI-Artefakt des Jobs `deb package + smoke test` (11.643.750 Bytes,
  `f735fed2…`) und liegt so im Pool (`gh-pages` `f41bd5a`, 25 Versionen,
  `InRelease` vom 6.12.2026 08:53:19 UTC). Auf der VM kam es per
  `apt-get download` aus dem Repository (Hash gleich dem Release-Asset) und
  wurde mit `apt-get install --reinstall` gesetzt; `smoke-test.sh` endet mit
  `smoke test passed`, `verify-vm.sh --require ufw,panel-backup.timer` meldet
  **47 Prüfungen, 0 Fehler**. Der Vhost ist weiter der angepasste NAS-Vhost
  (`install.sh --dry-run` behält ihn). Die Vorlagen liegen unter
  `/usr/share/kodimans-panel/examples/`,
  `/usr/share/doc/kodimans-panel/examples` ist der Symlink
  `-> ../../kodimans-panel/examples`.

  Davor — als 0.4.2 gebaut, aber noch nicht veröffentlicht war — wurde der
  **Upgrade-Pfad** gemessen: `packaging/proxmox/push-and-test.sh --source
  --version 0.4.2` baute im Gast über 0.4.1 hinweg (`/var/log/dpkg.log`:
  `half-installed 0.4.1` → `installed 0.4.2`, `.deb` 11.643.592 Bytes), und
  zwar mit **gefülltem** `examples/`-Verzeichnis: der `postinst` räumte es weg
  und setzte den Symlink. Im Container `kp-base`
  (`jrei/systemd-ubuntu:24.04`, gestoppt, mit `docker start kp-base` wieder da)
  lief 0.4.2 frisch installiert, `paneld` wurde `active` (kein
  `226/NAMESPACE`), und `install.sh --yes --mode http` endete mit Exit 0.
* **0.4.1 ist veröffentlicht und auf der Test-VM installiert** (6.12.2026): Der
  Tag-Lauf `47623505902` ist mit **11 von 11 Jobs grün** durch — inklusive des
  neuen `installer`-Jobs und des `signed apt repository`-Jobs. Das `.deb` kam
  aus dem CI-Artefakt (11.642.456 Bytes, `77a0e87b…`), `build-repo.sh` signierte
  es mit dem Archivschlüssel (`InRelease` 07:39:27 UTC), `selftest.sh` auf der
  VM meldete `OK: signed APT repository verified`, der Pages-Build `bce8218`
  endete mit `built`, und `verify-published.sh --version 0.4.1 --deb …` bestätigt
  gegen die echte URL Signatur, Landing Page, Index und Pool (24 Versionen).
  `install.sh` liegt unter derselben Adresse (38.858 Bytes, `1307b646…`,
  bytegleich mit dem Tag). Auf der VM kam 0.4.1 per
  `apt-get install kodimans-panel` aus dem Repository (`dpkg-query`: `0.4.1`,
  Paket-SHA identisch mit dem Release-Asset), `verify-vm.sh` meldet **46 Checks,
  0 Fehler**, `verify-waves.sh` „all 11 measurement(s) passed“; ein `--dry-run`
  des Installers gegen die echte URL erkennt den vorhandenen, angepassten Vhost
  und lässt ihn stehen. **Lehre aus dem ersten Tag-Lauf** (`47623370241`, rot):
  `Cargo.toml` auf `0.4.1` ohne `Cargo.lock` — `cargo build --locked` bricht
  dann ab, und die drei bauenden Jobs fallen nach Sekunden. Der Fall steht in
  `docs/RELEASE.md` §4.
* **Davor: 0.4.0 auf der Test-VM** (6.12.2026): der
  Lauf `push-and-test.sh --source` baute im Gast und endete mit Smoke-Test,
  `verify-vm.sh` **46 Checks, 0 Fehler** und Uptime-Drill; `acceptance-wave26.sh`
  spielte die Abnahme dreimal (Gastbau, nach dem Lifecycle, gegen das
  Release-Paket) mit **41 Prüfungen und 0 Fehlschlägen**; der Lifecycle
  `0.4.0 → 0.4.0+lifecycle.1` lief inklusive Zertifikatsteil durch. Danach kam
  die UI-Datenbank aus `/var/backups/kodimans-panel/panel-2026-12-06.db` zurück
  (3 Konten, `demo` aktiv, `shop` disabled), die beiden Timer musste ich von Hand
  **starten**. **Zwei Lehren stehen jetzt in den Skripten:** das Abnahmeskript
  belegt „Datei weg“ über den fehlenden Inhalt (der Download antwortet mit 200
  und Fehlerseite, nicht 404), und das zweite Lifecycle-Paket heißt
  `0.4.0+lifecycle.1` — `PKG_VERSION=0.4.1` allein ändert nur die Metadaten, die
  Binaries melden weiter die Cargo-Version, und der Test vergleicht `/healthz`
  damit.
* **Auf dem Testhost läuft 0.4.0** aus dem eigenen Repository (`apt-get install
  --allow-downgrades --reinstall kodimans-panel=0.4.0`, weil der Lifecycle
  `0.4.0+lifecycle.1` hinterließ; SHA-256 `4d5abfed…`, `dpkg-query` und
  `apt-cache policy` stimmen überein; `verify-vm.sh` **46 Checks, 0 Fehler**,
  `verify-waves.sh` „all 11 measurement(s) passed“). Der Papierkorb von `demo`
  trägt die Einträge der Abnahme (`/var/www/demo/.trash/2026-12-06/`), `ct.json`
  vom 6.12.2026 06:53 nennt `domains: []` — die VM hat seit dem Purge am 5.12.
  **kein Site-Zertifikat** mehr (`/etc/paneld/ssl` ist leer, `shop` ist
  `disabled`), deshalb fragt der CT-Monitor nichts ab. Wer den Punkt
  „CT-Monitor“ aus §2 fahren will, braucht zuerst wieder ein Zertifikat auf
  einer Site.
* **Auf dem Testhost lief 0.3.9** aus dem eigenen Repository
  (`apt-get install --reinstall`, SHA-256 `71581a12…`, `dpkg-query` und
  `apt-cache policy` stimmen überein; `verify-vm.sh` **47 Checks, 0 Fehler**,
  `verify-waves.sh` „all 9 measurement(s) passed“). Die Einzelheiten stehen im
  Kopf dieser Datei und im Betriebstagebuch.
* **Version 0.3.8 war der Lauf davor und ist hier als Historie notiert** — erst
  als lokaler Bau aus dem Arbeitsbaum (Smoke-Test, `verify-vm.sh`, Drill grün,
  Protokoll `/tmp/w25-run-038.log`), seit dem Release dann **aus dem eigenen
  Repository**: `apt-get install --reinstall kodimans-panel=0.3.8`,
  `apt-cache policy` (Kandidat `0.3.8`) und `dpkg-query` (`0.3.8`) stimmen
  überein, und das Paket im apt-Cache trägt SHA-256 `4b6910fe…` — denselben wie
  das Release-Artefakt (CI-Lauf `47596876901`, 11.583.934 Bytes); der
  `gh-pages`-Stand ist `daede03` (21 Versionen im Pool). **Am Paket selbst
  geprüft:** `paneld.service` trägt `AmbientCapabilities=CAP_SETUID CAP_SETGID`,
  die README im Paket hat **0** Treffer für `](docs/` und keinen
  `docs/ARCHITECTURE.md`-Rest mehr (nur die zwei nackten `ARCHITECTURE.md`, wie
  gewollt); `verify-vm.sh` meldet danach **46 Checks, 0 Fehler**.
* **Die Test-VM hat am 5.12.2026 den Lifecycle-Test hinter sich**
  (`lifecycle-test.sh --upgrade dist/kodimans-panel_0.3.8_amd64.deb --force`,
  vorher zurück auf 0.3.7): das Upgrade behält Vhost, Releases, `current` und
  `panel.db` (4096 → 4096 Bytes), die Site liefert weiter ihr altes Release;
  der Purge lässt `/var/www` und `/etc/nginx` stehen, die Neuinstallation ist
  `enabled`+`active`, und `panelctl site apply` nimmt die Site samt Historie
  wieder auf — Ende: `lifecycle test passed: 0.3.7 -> 0.3.8, purge kept the
  websites, reinstall re-adopted them`. Danach `verify-vm.sh` **46 Checks,
  0 Fehler**; die beiden Timer (`panel-backup`, `kodimans-ddns`) musste ich von
  Hand starten — ein `systemctl stop` überlebt eine Neuinstallation, wie in
  `RELEASE.md` §3 notiert.
  **Drei Dinge, die der Lauf gekostet hat:** (a) die Purge-Probe scheiterte
  zuerst an drei `panel.toml.bak-*`, die ich selbst abgelegt hatte — `postrm`
  entfernt nur `panel.toml`, und `rmdir` scheitert an einem nicht leeren
  Verzeichnis; die Dateien liegen jetzt in `/root/kodimans-etcbak/`. (b) `shop`
  (ACME) verlor mit dem Purge sein Zertifikat — `/etc/paneld/ssl` wird
  entfernt, `/var/www` und `/etc/nginx` bleiben —, `nginx -t` scheiterte an der
  fehlenden Datei, der Vhost ist entfernt (der Docroot bleibt liegen) und die
  Zeile in `sites` steht auf `disabled`; `demo` (`plain`) lief weiter. **Der
  Fall ist mit Welle 26 behoben:** `postrm` lässt `/etc/paneld/ssl` stehen,
  solange ein Vhost es nennt, und der Lifecycle-Test prüft das jetzt mit einem
  selbstsignierten Zertifikat (Abschnitt 1, Punkt 24). Wer nach dem Entfernen
  des Zertifikats aus dem Vhost aufräumen will: `rm -rf /etc/paneld`.
  (c) Vor jedem Lauf muss die Datenbank
  der neueren Fassung weichen (siehe Downgrade-Punkt oben): `panel-web` baut
  eine frische mit 13 Migrationen, sobald die alte Datei weg ist — nicht als
  root mit `sqlite3` anlegen, sonst ist die Datei für `panelweb` schreibgeschützt
  („attempt to write a readonly database“).
* **Davor 0.3.7 in zwei Fassungen derselben Nummer:** zuerst **das
  veröffentlichte Paket** (`kodimans-panel_0.3.7_amd64.deb` aus dem
  CI-Artefakt des Tags, Lauf `47522809152`, 10.834.088 Bytes, `c80ac6f6…`),
  per `apt-get install --reinstall` aus dem Repository geholt (`apt-cache
  policy`: Kandidat `0.3.7`, `dpkg-query`: `0.3.7`), dort mit **46 Checks,
  0 Fehlern** in `verify-vm.sh`; am Abend dann derselbe Stand als lokaler Bau
  mit Welle 25 (`AmbientCapabilities` plus ARCHITECTURE-Prosa-Korrektur),
  eingespielt mit `apt-get install --allow-downgrades --reinstall …` — ohne
  diese beiden Optionen täte `apt` bei gleicher Nummer nichts. Beide Fassungen
  heißen in `dpkg-query` und `apt-cache policy` `0.3.7`; unterscheidbar ist nur
  der Inhalt (`systemctl show -p AmbientCapabilities`, `CapEff` in
  `/proc/<paneld>/status`), und genau daran hing der PostgreSQL-Befund.
* **Unverändert im Betrieb:** `paneld` und `panel-web` aktiv, `/healthz` meldet
  `"profile":"production"` und `"setup":true` (drei Konten), eine aktive Site
  (`demo`), **16 Migrationen** angewandt (`0016_site_database_engine.sql` als
  letzte). 0.3.8 ist das erste Paket seit dem Feld-0.3.7, das das **Schema**
  ändert: `site_history`, `site_quota` und `site_database_engine` kamen mit
  Wellen 24/25 dazu (13 → 16).
* **Ein Downgrade auf 0.3.7 geht nicht.** `dpkg` installiert die ältere Fassung
  zwar (`apt-get install --allow-downgrades kodimans-panel=0.3.7`), aber
  `panel-web` bricht danach beim Start ab: `migration 14 was previously applied
  but is missing in the resolved migrations`. Der Rückweg führt nur über die
  Datenbank — Sicherung zurückspielen, dann startet 0.3.7 wieder. Wer 0.3.8
  einspielt, kopiert `/var/lib/kodimans-panel-web/panel.db` vorher weg
  (auf der Test-VM liegt der Stand als `/root/panel.db-0.3.8-w25.sqlite`).
* **Das Upgrade ersetzt eine unveränderte Conffile.** 0.3.8 ergänzt Kommentare
  in `panel.toml` (2FA-Pflicht, dns-01, CT-Wächter, `age`); dpkg tauscht die
  Datei aus, wenn sie unverändert war, und lässt eine angepasste stehen
  (`CHANGELOG.md`, „Geändert“).
* **Behoben, wirksam ab dem nächsten Paket:** die README nennt die Architektur
  auch als **Code** statt als Link (Zeile 573: `docs/ARCHITECTURE.md`). Der
  Umbau in `build-deb.sh` schrieb nur Links um, deshalb trug das 0.3.7-Paket
  dort weiter `docs/ARCHITECTURE.md`, obwohl `ARCHITECTURE.md` flach daneben
  liegt — eine Seite vorher las derselbe Verweis als Link schon
  `ARCHITECTURE.md`. Ein zweiter Durchgang kürzt jetzt auch die Prosa-Form bei
  mitgelieferten Handbüchern; bleibt eine übrig, bricht der Bau ab. Belegt am
  gebauten Paket (Workflow-Lauf `47525239663`, `workflow_dispatch` auf `main`):
  `==> README: 17 links to docs/ rewritten, 1 prose reference shortened`,
  Zeile 573 liest `ARCHITECTURE.md`, `grep -c '](docs/'` bleibt bei 0, und
  `docs/FUNKTIONEN.md`, `docs/RELEASE.md`, `docs/ROADMAP.md` samt
  `PLAN-WELLE-*`/`ABNAHME-*` behalten ihr Präfix, weil diese Handbücher nicht
  mitkommen. Das nächste Paket bringt den Fix mit; das veröffentlichte 0.3.7
  bleibt, wie es ist.
* **Im Feld läuft 0.3.7 ohne `AmbientCapabilities`.** Die Zeile kam erst mit dem
  Befund vom 5.12.2026 (Abschnitt 2, Welle 25); das veröffentlichte Paket trug
  sie nicht, und deshalb antwortet dort **jede** PostgreSQL-Seite mit 422
  „runuser: cannot set user id: Operation not permitted“, obwohl `psql` von Hand
  als `postgres` läuft. Wer 0.3.7 mit PostgreSQL betreibt, trägt in
  `/lib/systemd/system/paneld.service` unter `CapabilityBoundingSet=` die Zeile
  `AmbientCapabilities=CAP_SETUID CAP_SETGID` nach, dann
  `systemctl daemon-reload && systemctl restart paneld`; das nächste Paket
  bringt sie mit, `smoke-test.sh` meldet den Zustand als Schritt „postgres
  wiring“ und der Pre-flight des Abnahme-Skripts bricht mit demselben Hinweis ab.
  **Nachgeprüft am Neubau vom 5.12.2026** (aus dem Arbeitsbaum, dieselbe Nummer):
  `systemctl show -p AmbientCapabilities paneld.service` → `cap_setgid cap_setuid`,
  `CapEff` im Prozess `00000000000014eb` (Bit 7 gesetzt), im Smoke-Log
  `==> postgres wiring` / `CAP_SETUID is effective, runuser -u postgres works`.
  **Der Sprung ist im Arbeitsbaum vollzogen und auf dem Testhost gebaut**
  (0.3.8, 5.12.2026), **ausgeliefert ist er noch nicht**: im Pool liegt 0.3.7
  ohne die Zeile, und `apt` hält bei gleicher Nummer das installierte Paket für
  aktuell — ein Prüfstück gleicher Nummer käme im Feld nie an. Deshalb lief der
  Bau vom 5.12.2026 über `push-and-test.sh --source` (Bau im Gast,
  `apt-get install --allow-downgrades --reinstall ./…deb`) und nicht über das
  Repository.
* **Der `apt-mark hold` ist aufgehoben.** 0.3.5 kam über ein echtes
  `apt-get install` aus dem Repository; gehalten war nur die lokal gebaute
  0.3.4. Wer den Stand einfriert, setzt `apt-mark hold kodimans-panel` erneut.
* **Die Inhaltsprüfung `grep -ac 'name="acme_email"'` ist entfallen.** Sie
  unterschied die lokal gebaute 0.3.4 vom Repo-Paket gleicher Nummer. Ab 0.3.5
  trägt das Paket die echte Version, `dpkg-query -W kodimans-panel` genügt.
* **Migration `0013_site_tls_imported.sql`** ist angewandt (2 Sites, 3 Domains
  unverändert). Sie baut `sites` neu, weil SQLite eine CHECK-Bedingung nicht
  ändern kann (neu: `tls = 'imported'`). Sie ist die **einzige** Migration mit
  `DROP TABLE` und läuft deshalb mit `-- no-transaction`,
  `PRAGMA foreign_keys = OFF` und explizitem `BEGIN`/`COMMIT` — sonst risse
  `ON DELETE CASCADE` Domains, Deploys und Datenbankzuordnungen mit. Vor jedem
  Update `panel.db` kopieren (`cp /var/lib/kodimans-panel-web/panel.db
  ~/panel-$(date +%F).db`); der Test
  `migration_0013_keeps_domains_deploys_and_databases` spielt den Weg 0012 →
  0013 mit gefüllten Kindtabellen durch.
* **PHP-Erweiterungen laufen (5.12.2026 geprüft).** `php8.3-gd` über `/php`
  installiert: Audit-Zeile 143 (`DeepSeek`, `php_module_install`, `gd`, `8.3`),
  im Log `reloaded=true`, `php -m` zeigt `gd`, `php8.3-fpm` blieb aktiv
  (`NRestarts=0`), keine `panel-php-ext-*`-Unit zurückgeblieben. Der Weg:
  `paneld` startet `apt-get` über `systemd-run --collect --pipe --wait`, weil
  die eigene Sandbox (`ProtectSystem=strict`, `NoNewPrivileges`) jedes Schreiben
  nach `/usr` verbietet; ohne `systemd-run` (oder bei Bus-Fehler) läuft der
  Vorgang im Prozess.
* **Testkonto `DeepSeek` (admin)** trägt seit dem 5.12.2026 ein neues Passwort
  für den Live-Test; es steht in `/root/panel-test-notes.txt` (0600) auf dem
  Host, **nicht** in diesem Repository. Ändern mit
  `printf '%s\n' 'NEUES' | panelctl account password DeepSeek --stdin --yes`
  (ohne `--yes` verweigert der Befehl, sobald kein Terminal da ist).
  `Kodiman` ist das Konto des Betreibers: sein Passwort wird **nicht** gesetzt,
  ohne dass er es selbst tut.
* **Kein `.git` auf dem Host.** Updates laufen aus dem APT-Repository;
  `./packaging/build-deb.sh` braucht kein Git, ein GitHub-Deploy-Key wäre der
  saubere Weg für eigene Builds.
* **Rollback** ist jetzt ein Paketwechsel:
  `apt-get install --allow-downgrades kodimans-panel=0.3.4` — der Pool behält
  jede Version. Zusätzlich liegt `/home/kodiman/panel-rollback-10cc681.tar.gz`:
  entpacken, `./packaging/build-deb.sh`, dann
  `dpkg --force-confold -i dist/kodimans-panel_0.3.4_amd64.deb`.
* **Installations-Fallstricke** (gekostet: ein abgebrochener `dpkg`-Lauf):
  `NEEDRESTART_SUSPEND=1`, `DEBIAN_FRONTEND=noninteractive`,
  `dpkg --force-confold`. Einen `dpkg`-Lauf **nie** abbrechen — ein
  abgeschnittenes `postinst` hinterlässt `panel.toml` als `root:root 0640` und
  `panel-web` in einer Neustartschleife.
* **ACME:** `acme_email` und `acme_directory` aus `/settings` wirken **ohne**
  Neustart (`paneld` tauscht den Issuer nach dem Schreiben, `main.rs:1053`); nur
  `listen`, `timezone` und `audit_keep_days` brauchen
  `systemctl restart panel-web`. Ein **bereits registriertes** Konto behält seine
  Adresse in `<ssl>/acme-account.json`, bis der Knopf **Konto aktualisieren**
  auf `/settings` gedrückt wird — er schickt die neue Adresse per
  RFC-8555-`POST` an die Konto-URL und lehnt ab, wenn das Konto zu einer anderen
  `acme_directory` gehört (siehe Abschnitt 2).

## 7. Pflege dieser Datei

Wer einen Punkt schließt:

1. Zeile aus Abschnitt 2 oder 3 entfernen (nicht kommentieren — die Historie
   steht in der Roadmap),
2. die Welle in [`ROADMAP.md`](ROADMAP.md) um den Punkt ergänzen,
3. den Abschnitt „Offen“ in [`../README.md`](../README.md) kürzen, falls der
   Punkt dort stand,
4. den VM-Nachweis in `WORKLOG.md` eintragen.

Ein Punkt gilt erst als geschlossen, wenn er auf der Test-VM gelaufen ist und
in `docs/WORKLOG.md` steht — dieselbe Regel wie in der Roadmap.

