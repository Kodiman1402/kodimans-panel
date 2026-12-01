# Kodimans Server Panel — Architektur

## Ziel

Kodimans Server Panel verwaltet Sites, ohne dem Web-Prozess Root-Rechte zu geben. Die
zentrale Idee ist eine harte Prozessgrenze: die UI darf nur über eine kleine,
typisierte Schnittstelle mit dem System sprechen.

## Prozessmodell

```
Browser ──HTTPS──▶ panel-web (unprivilegiert, Axum, SQLite)
                        │  Unix-Socket, JSON-Zeilen, Token (0600)
                        ▼
                    paneld (root/sudo-fähig, kein Netzwerk-Listener)
                        │
        ┌───────────────┼────────────────┬──────────────┬───────────────┐
        ▼               ▼                ▼              ▼               ▼
      nginx        Dateisystem        openssl        systemctl    Let's Encrypt
   (Vhosts, -t,    (www, releases,   (selbstsigniert) (production)  (ACME, HTTPS
    reload)         certs, conf)                                     ausgehend)
```

* **panel-web** (Phase 1) hält Sessions, rendert HTML, validiert Eingaben für
  schnelles Feedback. Es hat keine Rechte an `/etc/nginx` oder `/var/www`.
* **paneld** ist die einzige Komponente mit Privilegien. Es öffnet keinen
  TCP-Port, akzeptiert nur das `Request`-Enum aus `panel-ipc` und validiert
  jede Anfrage erneut. Ausgehend spricht es ausschließlich HTTPS mit der
  konfigurierten ACME-Directory-URL (Let's Encrypt oder Pebble/Staging).
* Warum kein `SO_PEERCRED`: unter Linux möglich, unter macOS nicht. Stattdessen
  Socket-Rechte plus Zufallstoken in `run/ipc.token`, zusätzlich
  konstantzeitiger Vergleich. Default ist `0600`/root-only; mit `group` in
  `panel.toml` werden Socket `0660` und Token `0640` (Gruppe `kodimans` im
  Paket), damit die unprivilegierte UI sie lesen darf. Weil beide Units
  `Type=simple` sind, liest `panel-web` den Token bei Bedarf nach und nicht nur
  beim Start: verliert die UI beim Kaltstart das Rennen gegen `paneld`, holt sie
  den Daemon-Zugriff beim nächsten Request nach.

## Crates

| Crate | Verantwortung | Abhängigkeiten |
| --- | --- | --- |
| `panel-core` | Domänenlogik: `Domain`, `Slug`, `Upstream`, `SiteSpec`, Pfad-Normalisierung, Zip-Slip-Schutz. Keine IO. | serde, thiserror |
| `panel-ipc` | Protokoll (newline-delimited JSON), Framing mit 1-MiB-Limit, Client mit Handshake, Server mit Token-Auth. | tokio, serde_json |
| `panel-system` | `Config`/`Layout`, nginx-Renderer + Apply/Rollback, Zertifikate (selbstsigniert und ACME), Releases, ZIP-/Git-Deploys. | panel-core, toml, instant-acme + rustls (`ring`, kein aws-lc/cmake), zip |
| `paneld` | Daemon: Allowlist-Handler, Diagnose, Token-Verwaltung. | panel-ipc, panel-system |
| `panel-cli` | `panelctl`: Betrieb und Debugging. | panel-ipc, panel-system |
| `panel-web` | UI: Setup-Wizard, Login (Argon2id), Sessions in SQLite, SSR-Dashboard, Site-CRUD, Konten/Rollen. | axum, sqlx, argon2, panel-core, panel-ipc, panel-system (nur `Config`/`Layout`, keine Operationen) |

`panel-web` importiert `panel-core` für Validierung und `panel-ipc` für den
Daemon-Client. Aus `panel-system` nutzt es ausschließlich `Config` und `Layout`,
damit UI und Daemon dieselben Pfade berechnen — Dateisystem- oder nginx-Zugriffe
bleiben im Daemon.

Innerhalb des Crates:

| Modul | Inhalt |
| --- | --- |
| `routes/` | Router-Tabelle, gemeinsame Guards (`guard_session`/`guard_write`/`guard_admin`), `account` (Wizard, Login, Logout, Passwort, Sitzungen), `status` (Dashboard, `/healthz`, `/api/diagnose`), `sites` (CRUD), `deploy` (ZIP, Rollback, Release löschen), `git` (Git-Quelle, Webhook), `audit`, `users` (Konten/Rollen) |
| `state.rs` | `AppState`, `Session` (inkl. `can_write`/`is_admin`), `client_ip` (Proxy-Adresse nur bei `trust_proxy` und Loopback-Peer, sonst der Peer), ein einziger IPC-Aufrufpfad (`call`/`diagnose`) mit `DaemonError` |
| `http.rs` | Antwort-Helfer: Security-Header, Cookies, CSRF-Prüfung, Fehlerseiten, Anhang-Downloads (`/audit.csv`) |
| `csv.rs` | RFC-4180-Ausgabe des Audit-Logs: Quoting, CRLF, Formel-Schutz (`'` vor `=`, `+`, `-`, `@`) |
| `siteform.rs` | Formular → `SiteSpec` inkl. deutscher Feldmeldungen; `tls` kennt `plain`, `self_signed` und `acme` |
| `db.rs` | SQLite-Zugriffe (Users, Sessions, Settings, Audit, Sites + Domains, Deploys, Rollen-/Sitzungsverwaltung) |
| `view.rs` | HTML-Rendering, `esc()` für alle Fremdstrings, UTC-Zeitstempel ohne Datums-Crate |
| `auth.rs` | Argon2id, Token, CSRF-Ableitung, Login-Throttle (Schlüssel pro Konto+Client und pro Client) |

## Site-CRUD (Browser)

1. `GET /sites` liest die Sites aus `panel.db` und fragt zusätzlich `Diagnose`
   beim Daemon ab (nur für die Spalte „nginx“). Ist der Daemon aus, bleibt die
   Liste sichtbar, die Spalte zeigt „unbekannt“.
2. `POST /sites` prüft Session, CSRF-Token und Rolle (`viewer` ⇒ 403), baut aus
   dem Formular einen `SiteSpec` und weist Domains ab, die schon einer anderen
   Site gehören (UNIQUE-Index in `site_domains` als zweite Schranke).
   `GET`/`POST /sites/{slug}` ist derselbe Weg für eine bestehende Site: das
   Formular kommt vorausgefüllt aus der Zeile, der Slug stammt aus dem Pfad
   (`SiteDraft::to_spec_for`) und der gespeicherte Docroot bleibt. Ein
   unbekannter Slug ist `404`; beide Handler teilen `apply_site`.
3. Der Daemon rendert, testet und reloadet; `SiteAppliedReport` oder
   `RpcError` kommen zurück. Erfolg ⇒ `sites.status = active`; Fehler ⇒
   `status = error` plus `last_error`, das Formular zeigt die Meldung erneut an
   (beim Bearbeiten mit `action="/sites/{slug}"`).
4. `POST /sites/{slug}/delete` (nach Bestätigungsseite `GET …/delete`) ruft
   `SiteRemove`; erst danach verschwindet die Zeile. Ein abgelehntes Entfernen
   markiert die Site als `error`, statt sie zu verstecken.

Die Datenbank ist die Sicht des Panels, der Daemon bleibt die Wahrheit für
nginx: Weicht beides ab, zeigt die Liste das in der Spalte „nginx“ an.
Audit-Einträge: `site_apply`, `site_apply_failed`, `site_update`,
`site_update_failed`, `site_remove`, `site_remove_failed`, `site_deploy`,
`site_release_activate`, `site_release_remove`, `site_git_save`,
`site_git_pull`, `site_git_pull_failed`, `site_git_token`, `site_git_hook`,
`site_git_hook_denied`.

## Konten, Rollen und Sitzungen

Alle mutierenden Handler beginnen mit einem Guard aus `routes/mod.rs`; er
prüft in dieser Reihenfolge Session → CSRF-Token → Rolle und liefert sonst
Redirect, 400 oder 403. Es gibt genau drei Stufen: `Need::Session` (eigenes
Konto), `Need::Write` (`admin`/`operator`, Sites) und `Need::Admin` (Konten).

1. `GET /account` listet die lebenden Sitzungen des Kontos aus `sessions`
   (Angelegt, Ablauf, IP, User-Agent) und markiert die aktuelle. Angezeigt wird
   nur der SHA-256 des Cookies, gekürzt; der vollständige Wert steht lediglich
   im Hidden-Feld des Abmelde-Formulars und ist als Cookie unbrauchbar.
2. `POST /account/password` verlangt das aktuelle Passwort, prüft die
   Passwortregel gegen den Benutzernamen und schreibt einen neuen Argon2id-Hash.
   Danach werden **alle anderen** Sitzungen gelöscht (`delete_other_sessions`),
   die ändernde Sitzung bleibt angemeldet — ein gestohlenes Cookie verliert so
   sofort seine Gültigkeit.
3. `POST /account/sessions/revoke` beendet entweder alle anderen Sitzungen
   (`scope=others`) oder genau eine eigene (`scope=one` + `session=<hash>`).
   Die aktuelle Sitzung lässt sich darüber nicht beenden, dafür gibt es
   `/logout`; fremde Sitzungs-IDs matcht das `WHERE user_id = ?` nicht.
4. `GET /users` (nur `admin`) zeigt Konten mit Rolle, Anlagedatum und letztem
   Login. `POST /users` legt ein Konto an (Benutzername + Passwort nach
   derselben Policy wie im Wizard), `POST /users/{id}/role` ändert die Rolle,
   `GET`/`POST /users/{id}/delete` löschen nach Bestätigungsseite.

Zwei Invarianten sichern die Statements selbst, nicht nur die Handler:

```sql
UPDATE users SET role = ?2 ... WHERE id = ?1
  AND (?2 = 'admin' OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND id <> ?1));
DELETE FROM users WHERE id = ?1
  AND (role <> 'admin' OR EXISTS (SELECT 1 FROM users WHERE role = 'admin' AND id <> ?1));
```

Damit kann auch ein paralleler Request den letzten Administrator nicht
entfernen. Zusätzlich sind Rollen- und Kontowechsel am eigenen Konto gesperrt
(`?err=self`), und eine Rollenänderung wirkt sofort, weil `session_user()` die
Rolle bei jeder Anfrage aus `users` liest. Sitzungen eines gelöschten Kontos
verschwinden per `ON DELETE CASCADE`.

Audit-Einträge: `password_change`, `password_change_failed`, `session_revoked`,
`sessions_revoked`, `user_create`, `user_role`, `user_delete`.

### Reset ohne Sitzung (`panelctl account password`)

Die Formulare brauchen eine Sitzung, ein vergessenes Passwort wäre also ein
Aussperren. `panelctl account password <user>` läuft als root und schreibt
direkt in `panel.db`:

1. Die Regeln sind **dieselben** wie im Formular, weil sie in
   `panel-core::password` liegen und von `panel-web` nur re-exportiert werden
   (`MIN_PASSWORD_LEN`, `MAX_PASSWORD_LEN`, Benutzername, schwache Fragmente).
2. Hash: Argon2id mit denselben Parametern wie `panel-web/src/auth.rs`. Der
   PHC-String trägt `m`/`t`/`p` selbst, die UI kann also auch einen auf der Shell
   erzeugten Hash prüfen, wenn sich ein Default ändert.
3. `UPDATE users … ` + `DELETE FROM sessions WHERE user_id = …`: **alle**
   Sitzungen des Kontos fallen weg. Eine Passwortänderung im Browser lässt die
   eigene Sitzung stehen (`delete_other_sessions`); hier wäre das falsch, denn
   der Anlass ist ein Verdacht.
4. Audit: `account_password_reset` mit `actor = 'panelctl'` und `ip = NULL`.
5. Die Datenbank läuft im WAL-Modus. Ein Schreibzugriff als root legt
   `panel.db-wal`/`-shm` an, die sonst root gehörten und `panelweb` aussperren
   würden; der Besitzer der Dateien wird vor dem Schreiben gemerkt und danach
   wiederhergestellt (Modus `0600`). Angelegt wird nie eine Datenbank
   (`create_if_missing(false)`), sonst hinterließe ein falscher `--config`-Pfad
   eine leere Datei, die die UI anschließend migriert.

## Zwei-Faktor-Anmeldung

TOTP nach RFC 6238, kompatibel mit den üblichen Apps: SHA-1, sechs Stellen,
30 Sekunden, ein Schritt Toleranz in jede Richtung (`panel-web/src/totp.rs`).
`ring` liefert den HMAC; Base32 und die dynamische Trunkierung sind die
einzigen selbst geschriebenen Teile und gegen die RFC-Vektoren getestet.

Der Zustand liegt auf `users`: `totp_secret` (Base32, 160 Bit) existiert seit
Migration 0001, `totp_confirmed_at` und `totp_last_step` kommen mit 0006 dazu.
**Ein Secret ist erst ein Faktor, wenn es bestätigt wurde** — ein abgebrochenes
Setup kann niemanden aussperren. `totp_last_step` ist der Replay-Schutz: ein
Code, der schon einmal akzeptiert wurde, gilt innerhalb seines Fensters nicht
erneut.

Der Login ist zweistufig, ohne die Sitzung vorzuziehen: `POST /login` prüft das
Passwort und beantwortet Erfolg mit einem **signierten Fünf-Minuten-Cookie**
(`rp_pending`, `<id>.<ablauf>.<hmac>` mit HMAC-SHA256 über das Server-Secret)
statt mit einer Sitzung. `POST /login/2fa` prüft Code oder Wiederherstellungscode
und erst dann entsteht die Sitzung; der Pending-Cookie wird gelöscht. Die
Fehlversuchsbremse ist dieselbe wie beim Passwort (Konto+Client, Client).

Acht Wiederherstellungscodes (`XXXXX-XXXXX`, 50 Bit, Alphabet ohne `0/O/1/I`)
werden beim Bestätigen genau einmal angezeigt und als Argon2-Hash gespeichert;
jeder Code gilt einmal. Abschalten verlangt Passwort **und** Code. Aktivierung,
Deaktivierung und Passwortwechsel rufen `delete_other_sessions` — eine Sitzung,
die den zweiten Faktor nie gesehen hat, überlebt die Änderung nicht.

## Audit-Log

`audit_log` (Migration 0001) ist append-only: `panel-web` schreibt, es gibt kein
`UPDATE` im Code und genau ein `DELETE` — die Retention weiter unten, die
selbst wieder im Log steht. Gespeichert werden `at` (Unix-Sekunden),
`actor` (Benutzername, bei fehlgeschlagenem Login der versuchte Name, bei der
Retention `system`), `action` (Code aus der Liste unten), `target` (Slug,
Username oder Sitzungs-Hash), `detail` (Freitext) und `ip`.

`GET /audit` — nur `admin` und `operator` — zeigt die Einträge seitenweise,
neueste zuerst, 50 pro Seite (`db::AUDIT_PAGE_SIZE`):

* **Filter** kommen als GET-Query: `actor` (exakt), `action` (exakt) und `q`
  (Teilstring in `target` oder `detail`). `q` geht als `LIKE … ESCAPE '\'`
  in die Query; `%`, `_` und `\` aus der Eingabe werden escaped und sind damit
  Literale, keine Wildcards.
* **Ein `WHERE` für alle Fälle**, identisch für Seite und `COUNT(*)`:
  `WHERE (?1 IS NULL OR actor = ?1) AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR target LIKE ?3 … OR detail LIKE ?3 …)`.
  Ein `NULL`-Bind schaltet den jeweiligen Filter ab — keine dynamisch
  zusammengebauten SQL-Strings.
* **Paging**: `?page=` wird serverseitig auf `1..=pages` geklemmt,
  nicht-numerische Werte fallen auf Seite 1 zurück (kein 500). Der Pager nimmt
  den aktiven Filter mit; die Werte werden prozentkodiert, `page=1` entfällt.
* **Rollen**: `viewer` erhalten 403, weil das Log IP-Adressen und
  fehlgeschlagene Logins anderer Konten enthält. Die Navigation und der Link im
  Dashboard erscheinen nur für `admin` und `operator`.

Aktionen: `setup`, `login`, `login_failed`, `logout`, `password_change`,
`password_change_failed`, `sessions_revoked`, `session_revoked`, `site_apply`,
`site_apply_failed`, `site_remove`, `site_remove_failed`, `site_deploy`,
`site_release_activate`, `site_release_remove`, `site_git_save`,
`site_git_pull`, `site_git_pull_failed`, `site_git_token`, `site_git_hook`,
`site_git_hook_denied`, `backup_start`, `backup_start_failed`,
`backup_remove`, `backup_remove_failed`, `audit_export`,
`user_create`, `user_role`, `user_delete`. Die Anzeige übersetzt die Codes ins
Deutsche und stellt den Rohcode klein darunter — so passen Bildschirm und
Datenbank zusammen. Unbekannte Codes werden unverändert ausgegeben.

`GET /audit.csv` exportiert dieselbe Auswahl als Datei — gleiche Rolle, gleiche
Filter (`actor`, `action`, `q`), aber **kein** `page`: ein Export, der still nur
die erste Seite enthielte, wäre schlimmer als keiner. Aufbau nach RFC 4180
(Komma, `"`-Quoting mit Verdopplung, CRLF), Kopfzeile `id,at,actor,action,
target,detail,ip` — englisch, weil das die Spalten von `audit_log` sind. `at`
steht als ISO-8601 in UTC (`2026-11-29T17:32:57Z`): als Text sortierbar und ohne
Locale. `target` und `detail` tragen Nutzereingaben, deshalb bekommt ein Feld,
das mit `=`, `+`, `-`, `@`, TAB oder CR beginnt, ein führendes `'` — sonst
führte Excel die Zelle beim Öffnen als Formel aus. Die Antwort ist ein Anhang
(`Content-Disposition`, `text/csv; charset=utf-8`, `no-store`, `nosniff`), der
Dateiname enthält nur das UTC-Datum. Ein Export ist selbst eine Aktion
(`audit_export` mit der Zeilenzahl im Detail), weil er IP-Adressen und
fehlgeschlagene Anmeldungen aus dem Panel herausträgt. Obergrenze sind
`AUDIT_EXPORT_MAX` = 50 000 Zeilen pro Datei; liegt die Auswahl darüber, sagt
die Seite es neben dem Link, statt die Datei stumm enden zu lassen — für ältere
Einträge den Filter einschränken.

**Retention.** `audit_keep_days` in `panel.toml` löscht Einträge, die älter als
die angegebene Zahl von Tagen sind; fehlt der Schlüssel, bleibt das Log
unbegrenzt (Default), und `0` wird von `Config::validate` abgelehnt, weil es
alles löschen würde. Gelöscht wird in `panel-web` selbst — beim Start und danach
im 15-Minuten-Housekeeping-Task, wenn seit dem letzten Lauf ein Tag vergangen
ist. Kein root, kein systemd-Timer, kein zweiter SQLite-Client: die UI ist die
einzige Schreiberin von `audit_log`, und ein Löschlauf über einen zweiten Pfad
hätte ein zweites Schema-Wissen. `Db::audit_prune` ist das einzige `DELETE` auf
der Tabelle; der Aufrufer schreibt direkt danach einen Eintrag `audit_prune`
(Akteur `system`, Detail „N Einträge älter als D Tage“, gebeugt: „1 Eintrag
älter als 1 Tag“). Dieser Eintrag ist
neuer als die Grenze und überlebt seinen eigenen Lauf — das Log bleibt der
Nachweis, dass ein Teil davon entfernt wurde, mit Zahl. Die Seite `/audit` nennt
die eingestellte Frist neben dem Append-only-Hinweis; `panelctl doctor` und
`panelctl config` zeigen sie ebenfalls. Ein Index auf `at`
(`idx_audit_at`, Migration 0001) macht das `DELETE … WHERE at < ?` zu einem
Range-Scan statt eines Full Scans.

## Vertrauensgrenzen

1. **Browser → panel-web**: nicht vertrauenswürdig. CSRF-Schutz (Double-Submit
   vor dem Login, danach ein aus Server-Secret und Session-ID abgeleitetes
   Token), SameSite=Strict + HttpOnly, Argon2id-Hashes, Lockout nach fünf
   Fehlversuchen — pro Konto *und*, hinter dem Proxy, pro Client, damit
   wechselnde Benutzernamen keine neue Quote eröffnen. Das Cookie trägt ein
   Zufallstoken; in der DB liegt nur dessen SHA-256. Schreibzugriffe prüfen
   zusätzlich die Rolle: `viewer` erhält 403, `admin` und `operator` dürfen
   Sites anlegen und löschen, Konten und Rollen verwaltet nur `admin` (auch das
   eigene Konto nicht).
2. **panel-web → paneld**: halbvertrauenswürdig. Auch wenn die UI validiert,
   prüft der Daemon erneut (`SiteSpec::validate`, `Slug::parse`, `ensure_within`).
3. **paneld → System**: Der Daemon führt nur fest verdrahtete Operationen aus.
   Es gibt kein `exec`, keine Shell-Strings, keinen dynamischen nginx-Include.

## Vhost-Pipeline (kritischer Pfad)

`NginxInstaller::apply`:

1. `spec.validate()` — Domains, Alias-Duplikate, Limits.
2. `bootstrap()` — Verzeichnisse, `nginx.conf` (nur dev/local), `mime.types`.
3. `render()` — Vhost-Text. Eingesetzte Werte: `Slug`, `Domain`, `Layout`-Pfade;
   `conf_path` weist `"`, `;`, `{`, `}`, `\n` zurück. Pfade werden gequotet, weil
   macOS-Pfade Leerzeichen enthalten (`Application Support`).
4. Schreiben nach `sites-available/<slug>.conf` via Tempfile + `fsync` + `rename`.
5. Symlink `sites-enabled/<slug>.conf` → `sites-available/...` (idempotent).
6. `nginx -p <prefix> -c <conf> -t`. Fehler ⇒ **Rollback**: vorherige Datei
   byte-genau zurückschreiben (oder Datei + Symlink löschen) und erneut testen.
7. `reload()`: `nginx -s reload` bzw. `systemctl reload nginx`; schlägt der
   Reload fehl, ebenfalls Rollback.
8. Nur bei Erfolg: `ApplyReport` zurückgeben.

Konsequenz: Ein fehlerhafter Vhost kann die laufende Konfiguration nicht
zerstören — nginx testet die *gesamte* Konfiguration, nicht nur die neue Datei.

## PHP-FPM-Pipeline

`PhpInstaller::apply` läuft in `paneld::apply_site` **vor** `NginxInstaller::apply`,
damit der Socket existiert, bevor der Vhost darauf zeigt:

1. `spec.validate()` — PHP nur bei `SiteKind::Static` (`PhpNeedsStaticSite`).
2. Ohne `php` in der Spec: `remove(slug)` löscht die Pool-Datei in **jeder**
   installierten Version und lädt die betroffene FPM neu; eine Site lässt sich
   damit von PHP auf „nur statisch“ zurückstellen.
3. Mit Version: `<php_etc>/<version>/fpm/pool.d` muss existieren, sonst
   `PHP 8.x is not installed` — kein Vhost auf einen toten Socket.
   Homebrew-Layout (`<version>/php-fpm.d`) wird erkannt.
4. `render_pool()` — Pool-Text. Der Name ist der `Slug`, der Socket
   `<php_run>/<slug>.sock`, `open_basedir` das Site-Verzeichnis plus `/tmp`
   (nicht `current`: `open_basedir` prüft den realpath, und der zeigt in
   `releases/<n>`). `disable_functions` sperrt die Shell-Helfer,
   `security.limit_extensions = .php` verhindert die Ausführung von Bildern.
5. Schreiben via `write_atomic` (Tempfile + `rename`), dann
   `systemctl reload php<version>-fpm` (nur Produktion; Sandbox schreibt ohne
   Reload). Fehler ⇒ vorherige Datei zurück, bzw. Löschen, wenn es keine gab.
6. `NginxInstaller::apply` rendert `location ~ \.php$` mit `try_files $uri =404`,
   `fastcgi_pass "unix:<socket>"` (gequotet, weil der Sandbox-Root ein
   Leerzeichen enthält) und den FastCGI-Parametern aus `FASTCGI_PARAMS`.
   `include fastcgi_params` fehlt bewusst: Debian legt `SCRIPT_FILENAME` in
   `fastcgi.conf`, Homebrew woanders.
7. `remove_site` löscht zuerst den Pool (best effort, geloggt) und dann den
   Vhost: Eine übrig gebliebene Pool-Datei wäre ein laufender FPM-Master für
   eine Site, die das Panel nicht mehr kennt.

Der Integrationstest `tests/php_pool.rs` prüft den generierten Pool mit
`php-fpm -t` gegen eine Master-Config mit `include=` — die Entsprechung zum
`nginx -t`-Test, weil eine abgelehnte Direktive sonst erst als 502 auffällt.

## Monitoring

`Request::SystemStats` ist read-only und beantwortet das Dashboard:

* `/proc/loadavg` → `load1/5/15` als Hundertstel-Integer (`52` = `0.52`); der
  Report bleibt damit `Eq`, was `Response` verlangt.
* `/proc/stat` → aggregierte `cpu`-Zeile plus Anzahl der `cpuN`-Zeilen. Der
  Prozentwert ist das **Delta** zum letzten Aufruf; `SystemStats` nimmt dafür
  den gespeicherten `CpuSample` aus dem `DaemonState` heraus und legt den neuen
  zurück. Der erste Aufruf nach einem Neustart liefert `None` — ehrlicher als
  ein Spike aus „seit Boot“.
* `/proc/meminfo` → `MemTotal`, `MemAvailable` (Fallback Free+Buffers+Cached,
  gedeckelt auf `MemTotal`).
* `/proc/uptime` → Sekunden seit dem Boot.
* `statvfs(root)` → Gesamt und frei; `unsafe` in genau einer Funktion, mit
  `CString` aus dem Layout-Pfad (keine Nutzereingabe) und `MaybeUninit`, das
  erst nach `rc == 0` gelesen wird.

Alle Felder sind `Option`: ein Host ohne `/proc` (macOS) liefert `None`, die
Seite rendert „—“ und keine Nullen. Die View rechnet Prozente aus Bytes, damit
kein `f64` über den IPC-Draht muss; `human_uptime` und `human_bytes` sind
unit-getestet.

Warnkacheln entstehen im Web-Layer aus drei Quellen: `warnings` der Diagnose
(Sites im Status `error`, fehlende Pfade), `CertificateList` (≤ 30 Tage, auch
abgelaufene) und `BackupList` (jüngste Kopie > 48 h alt, oder gar keine).
Jeder Call ist best effort — ein Fehler lässt die Kachel weg, statt die Seite
zu ersetzen.

`limit_req` steht bewusst **nicht** im Vhost: `limit_req_zone` gehört in den
`http`-Block, und den besitzt in Produktion `/etc/nginx/nginx.conf`, nicht das
Panel. Die Anleitung dort (`docs/INSTALL-UBUNTU.md`, Abschnitt 4.4) zeigt die
Bremse vor dem Login der UI; für Sites ist sie eine Host-Entscheidung.

## Benachrichtigungen

`panel_system::notify` ist die halbe Seite, die nicht die Oberfläche ist: Wer
nicht hinsieht, erfährt von einem vollen Speicher nichts. `paneld` scannt alle
zehn Minuten (`crates/paneld/src/alerts.rs`) Backup-Alter, Zertifikate,
Speicherplatz, Firewall-Zustand und ACME-Fehler und vergleicht das Ergebnis mit
dem Zustand in `<root>/notify.json`.

Die Buchhaltung ist pro **Thema**, nicht pro Lauf: ein neues Thema wird einmal
gemeldet (ab `notify_min_level`), ein verschwundenes einmal als erledigt. Ohne
diesen Vergleich ergäbe ein voller Speicher 144 Mails am Tag und würde nach
einer Woche gefiltert. Nach einer fehlgeschlagenen Zustellung wird das Thema
*nicht* als gemeldet vermerkt — der nächste Lauf versucht es erneut.

Zustellung ist ein Prozess, keine Bibliothek: `sendmail -t` (Header im Body)
beziehungsweise `curl --data-binary @-`. Beide Pfade sind konfigurierbar und in
Tests durch Stubs ersetzt; ein kaputter Kanal macht höchstens die Benachrichtigung
kaputt, nie den Daemon. Die Weboberfläche liest `notify.json` direkt (der
Daemon hält beim Senden keinen Lock, den die Statusseite braucht) und bietet
einen auditierten Testknopf.

## Besitzrechte

Jeder Deploy-Pfad entpackt als root: ein Upload-ZIP, ein Git-Checkout, ein
rückgesichertes Tarball. PHP-FPM läuft als `web_user` und kann in ein
root-eigenes `wp-content/` nicht schreiben — der klassische „permission
denied“-Fehler nach dem ersten Deploy. `paneld` ruft nach dem Commit deshalb
`chown_tree` auf (`panel_system::ownership`): rekursiv, `lchown` für Symlinks,
niemals einem Link folgend (ein Link auf `/etc/shadow` darf nicht dazu führen,
dass root die Datei an `www-data` übergibt). Ein Fehler wird geloggt und die
Site-Seite bietet „Berechtigungen reparieren“ (`Request::SiteChown`), das
dasselbe für das aktive Release wiederholt; der Dateimodus bleibt unverändert.

## Datenbanken

`panel_system::database` baut SQL für den `mysql`-Client; Namen entstehen aus
dem validierten Slug (`site_<slug>`, `s_<slug>`, bei langen Slugs mit
FNV-1a-Suffix, damit das 32-Zeichen-Limit von MariaDB-Konten hält). Der Daemon
prüft die Präfixe und führt `DROP`/`ALTER` nur über diese abgeleiteten Namen
aus — ein Request kann keine fremde Datenbank benennen. Passwörter erzeugt der
OS-CSPRNG (24 Zeichen, ohne `0/O/1/l/I`), die UI speichert sie, der Daemon nicht.
`/run/mysqld` steht in `ReadWritePaths`; Debian authentifiziert `root` über den
Socket, deshalb gibt es kein Datenbank-Passwort in `panel.toml`.

## TLS und ACME (Let's Encrypt)

Beide Aussteller schreiben dasselbe Paar `<ssl>/<slug>/{fullchain,privkey}.pem`
(Verzeichnis `0700`, Chain `0644`, Key `0600`). `CertIssuer` deckt den
selbstsignierten Weg ab, ACME liegt in `panel_system::acme`.

### Erstausstellung (http-01)

1. Der Daemon prüft `SiteSpec` und ob ACME konfiguriert ist (`acme_email` in
   `panel.toml`); ohne Kontaktadresse antwortet er `acme_not_configured`.
2. Neu bestellt wird, wenn kein Zertifikat existiert, die Restlaufzeit unter 30
   Tagen liegt, sich die Domain-Menge ändert oder eine andere CA konfiguriert
   ist. Domain-Menge und Directory-URL stehen in `<ssl>/<slug>/acme.json`.
3. `NginxInstaller::apply_acme_bootstrap` schreibt einen temporären Vhost, der
   **nur** `/.well-known/acme-challenge/` aus dem Site-Root beantwortet und
   alles andere mit 404 beendet. `nginx -t` + Reload gelten wie immer, inklusive
   Rollback.
4. `AcmeIssuer::issue` schreibt das Key-Authorization-File, setzt die Challenge
   auf `ready`, pollt die Order und schreibt Zertifikat + Key. Tokens werden
   immer gelöscht und müssen Base64url sein — CA-Eingaben werden nie zu Pfaden.
5. Nach Erfolg rendert `apply` den echten TLS-Vhost. Schlägt Schritt 3–4 fehl,
   stellt `NginxInstaller::restore` die vorherige Datei byte-genau wieder her
   (oder entfernt sie, wenn es noch keinen Vhost gab).

### Konto und Erneuerung

* Ein Konto pro CA und Panel: `<ssl>/acme-account.json` (`0600`) mit den
  `AccountCredentials` von `instant-acme`; Kontakt ist `mailto:<acme_email>`,
  die ToS werden akzeptiert.
* CAs mit External Account Binding bekommen `acme_eab_kid` und
  `acme_eab_hmac` (beide oder keine) aus `panel.toml`. Der HMAC wird als
  Base64url dekodiert (auch mit Padding oder umbrochen), Länge 16–64 Byte; die
  Prüfung passiert beim Start, damit ein halb gesetzter Schlüssel nicht erst
  beim ersten Zertifikat auffällt.
* `AcmeIssuer::pending_renewals` liest `<ssl>/*/acme.json`. Selbstsignierte
  Zertifikate haben keine Metadaten und werden nie angefasst.
* `paneld` startet beim Hochfahren und danach alle 6 Stunden einen
  `spawn_blocking`-Lauf. Erneuerung braucht **keinen** Bootstrap: jeder
  gerenderte TLS-Vhost beantwortet den Challenge-Pfad auf Port 80. Nach Erfolg
  ein `reload`, damit nginx die neuen Dateien liest.
* Nach einem Fehlversuch gilt pro Site ein Backoff (`paneld::backoff`):
  12 h, 24 h, 48 h, danach 72 h, in-memory und nur für diesen Prozess. Ein
  Neustart probiert sofort wieder; ein DNS- oder Port-80-Fehler wird so nicht
  im 6-Stunden-Takt gegen das Rate-Limit des CA gefahren. Ein Erfolg löscht
  den Eintrag.
* UI-Apply und Renewal teilen sich ein `Mutex`, damit nie zwei Orders für
  dieselbe Site parallel laufen. Rollen und Rechte spielen hier keine Rolle:
  das passiert im privilegierten Daemon, ohne Web-Request.

### Grenzen

* Nur http-01: keine Wildcard-Zertifikate, kein DNS-01; der Host muss auf
  Port 80 erreichbar sein.
* Fehlt `acme_email`, ist ACME aus: Dashboard-Warnung, `acme` bleibt `null` im
  Diagnose-Report, `tls = acme` wird abgelehnt.

### Manueller Durchlauf (Staging)

1. `acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"`
   und `acme_email` in `panel.toml` setzen, `paneld` neu starten.
2. Eine Site mit einer echten, auf Port 80 erreichbaren Domain anlegen
   (Browser oder `panelctl site apply … --tls acme`).
3. Das Log zeigt `requesting certificate` und `certificate issued`;
   `openssl x509 -in <ssl>/<slug>/fullchain.pem -noout -issuer` nennt dann
   „(STAGING) …“.
4. `acme_directory` wieder entfernen und die Site erneut anwenden: Weil sich die
   Directory-URL geändert hat, wird ein echtes Zertifikat bestellt.

Eine eigene Test-CA (Pebble) wird nicht unterstützt: der Daemon vertraut den
System-Roots, `Account::builder_with_root` ist nicht angebunden.

## Pfad-Layout

`Layout` leitet alle Pfade aus `root` + Profil ab, damit Web, Daemon und CLI nie
auseinanderlaufen.

| Zweck | dev / local-nginx | production |
| --- | --- | --- |
| nginx-Prefix | `<root>/nginx` | `/etc/nginx` |
| Vhosts | `<prefix>/conf/sites-available` | `/etc/nginx/sites-available` |
| aktiv | `<prefix>/conf/sites-enabled` | `/etc/nginx/sites-enabled` |
| Logs | `<prefix>/logs` | `/var/log/nginx` (über nginx) |
| Docroots | `<root>/www/<slug>/current` | `/var/www/<slug>/current` |
| Zertifikate | `<root>/certs/<slug>` (0700) | `/etc/paneld/ssl/<slug>` |
| Runtime | `<root>/run` (0700, mit `group` 0750) | `/run/paneld` |
| SSH-Deploy-Keys | `<root>/git` (0711, `keys/<slug>` 0600, `known_hosts` 0644) | `/var/lib/paneld/git` |
| DB | `<root>/panel.db` | `/var/lib/paneld/panel.db` (Paket: `db = …` → `/var/lib/kodimans-panel-web/panel.db`) |

`db` in `panel.toml` überschreibt den DB-Pfad für alle drei Binaries
(`Config::db_path()`); `Layout::db` bleibt der Default. Damit kann die DB dort
liegen, wo der UI-Benutzer schreiben darf, während `<root>` dem Daemon gehört.

## Releases und Deploys

```
www/<slug>/releases/<secs>-<nanos>/   # ein Verzeichnis pro Deploy
www/<slug>/current -> releases/...    # Symlink, atomar getauscht
<root>/uploads/<id>.zip               # Staging-Datei (0600) während des Uploads
```

`ReleaseManager::publish` prüft mit `ensure_within`, dass das Ziel innerhalb des
Site-Roots liegt, erzeugt einen temporären Symlink und ersetzt `current` per
`rename`. `prune` behält die neuesten N Releases und löscht **nie** das aktive.

### ZIP-Upload (Browser → panel-web → paneld)

1. `POST /sites/<slug>/deploy` ist ein `multipart/form-data`-Formular
   (CSRF-Feld zuerst, dann `file`). Axum liest den Body als Stream; die Route
   hebt `DefaultBodyLimit` auf `MAX_UPLOAD_BYTES + 256 KiB` an.
2. `panel-web` prüft Session, Rolle (`admin`/`operator`) und — sobald das
   CSRF-Feld gelesen ist — den Token, **bevor** ein Byte des Archivs
   weitergereicht wird. Nur statische Sites haben ein Upload-Formular.
3. Das erste Byte startet `DeployBegin`; der Daemon legt
   `<root>/uploads/<id>.zip` mit `0600` und `create_new` an. Danach wird der
   Stream in exakt `UPLOAD_CHUNK_BYTES` (512 KiB) große Stücke geschnitten,
   base64-kodiert und als `DeployChunk` geschickt (512 KiB ⇒ ~683 KiB Frame,
   klar unter `MAX_FRAME_LEN`). Mehr als 64 MiB brechen mit
   `upload_too_large` ab.
4. `DeployCommit` schließt die Datei, entpackt sie über
   `Deployer::deploy_zip` in ein neues Release, aktiviert es und räumt auf.
   `sanitize_zip_entry` lehnt absolute Pfade, `..`, Backslash-Traversal und
   NUL-Bytes ab; Symlinks, doppelte Einträge und Zip-Bomben (Eintragszahl,
   entpackte Gesamtgröße, Kompressionsverhältnis) scheitern mit `validation`,
   bevor `current` angefasst wird.
5. Jeder Fehlerpfad ruft `DeployAbort` und löscht die Staging-Datei. Beim Start
   räumt `Uploads::new` das Verzeichnis leer, zusätzlich verschwinden
   liegengebliebene Uploads nach einer Stunde (`STALE_UPLOAD_AGE`).
6. Nach Erfolg schreibt `panel-web` eine Zeile in `deploys` (Release, Quelle
   `zip`, entpackte Bytes, `activated_at`) und einen `site_deploy`-Audit-Eintrag;
   die Deploy-Seite zeigt das aktive Release und die letzten Releases.

### Git-Deploy und Webhook (`GitPull`)

```
www/<slug>/releases/<secs>-<nanos>/   # wie beim ZIP-Deploy
<root>/uploads/git-<id>/              # Staging-Checkout, wird immer gelöscht
```

1. Die Deploy-Seite speichert pro Site `git_url`, `git_branch` und optional das
   Zugangstoken (`git_token`, `git_token_user`, Migration 0004)
   (`POST /sites/<slug>/deploy/git`, Session + CSRF + `admin`/`operator` +
   `kind = static`). Beim ersten Speichern entsteht ein Webhook-Token
   (`auth::new_token()`, 64 Hex-Zeichen, UNIQUE-Index). Eine leere URL schaltet
   Git-Deploys ab, **behält** aber Webhook-Token und Git-Token — die Forge-Adresse
   bleibt gültig. Das Token-Feld ist write-only: die Seite rendert den Wert nie,
   sie meldet nur „gespeichert (Benutzer …)“; ein leeres Feld behält das
   gespeicherte Token, der Knopf „Token löschen“ (`action=drop_token`) ist der
   einzige Weg, es zu entfernen. User und Token werden gemeinsam geschrieben und
   gelöscht, ein leerer User wird zu `NULL` („Standard des Daemons“).
2. `panel-web` validiert das Formular mit `GitSource::with_credentials`
   (`https://`, `file://` und — nur mit freigegebenem Host und vorhandenem
   Deploy-Key — `ssh://`, druckbares ASCII, kein führendes `-`, Branch nach
   `git check-ref-format`-Regeln; ein Token verlangt `https://`, Userinfo in
   `https://`-URLs wird abgelehnt, `ssh://user:pass@…` ebenso). Der Daemon
   prüft erneut und baut den `SshKey` aus `git_ssh_allowed_hosts` plus
   `<root>/git/keys/<slug>`; der Key-Pfad geht **nie** über die IPC-Leitung.
3. `Request::GitPull { slug, url, branch, token, token_user }`: `token` und
   `token_user` sind optionale Felder (`#[serde(default)]`), damit alte Clients
   und öffentliche Repositories weiter funktionieren; ein Token aus reinem
   Whitespace gilt als „kein Token“. Der Daemon klont in
   `<root>/uploads/git-<id>` mit `git clone --depth 1 --single-branch --no-tags`,
   `env_clear()` (kein `GIT_DIR`, keine globale/System-Config,
   `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`), `protocol.allow=never`
   plus explizit `https`/`file` (`ext::` & Co. bleiben aus) und einem
   Wanduhr-Timeout von 120 s, das den Kindprozess killt. Mit Token kommt
   `GIT_CONFIG_COUNT=1`, `GIT_CONFIG_KEY_0=http.https://<host>/.extraHeader`,
   `GIT_CONFIG_VALUE_0=Authorization: Basic …` hinzu (Base64 selbst
   implementiert, keine neue Crate) plus `http.followRedirects=false` — das
   Token steht nie in der URL und nie in `argv`, und der Host-Scope verhindert,
   dass ein Submodul auf einem anderen Host es mitbekommt. `git rev-parse HEAD`
   liefert den Commit. Bei `ssh://` kommt statt des Headers `ssh`/`ssh`-Protokoll
   (`protocol.ssh.allow=always`, `GIT_ALLOW_PROTOCOL=https:file:ssh`) und
   `GIT_SSH_COMMAND` hinzu: `ssh -F /dev/null -i <key> -o StrictHostKeyChecking=yes
   -o UserKnownHostsFile=<root>/git/known_hosts -o GlobalKnownHostsFile=/dev/null
   -o BatchMode=yes -o IdentitiesOnly=yes -o PasswordAuthentication=no
   -o KbdInteractiveAuthentication=no`. `-F /dev/null` und
   `GlobalKnownHostsFile=/dev/null` sind der Kern: ohne sie könnte ein
   `ProxyCommand` in der `~/.ssh/config` von root (oder ein fremder Host-Key aus
   `/etc/ssh`) den Deploy umleiten — `ProtectHome=yes` in der Unit ist die zweite
   Schranke. Der Key der Site muss regulär und `0600` sein, sonst bricht der
   Deploy mit einem Hinweis auf `chmod 600` ab; ein Fallback auf Agent oder
   `~/.ssh` gibt es nicht. `panelctl git key <slug>` erzeugt den Key, `panelctl
   git trust <host>` pinnt den Host-Key nach Fingerprint-Bestätigung, `panelctl
   git show` zeigt Allowlist, gepinnte Hosts und Keys.
4. **Submodules** (rekursiv, Ebene für Ebene, `update_submodules`):
   `parse_gitmodules` liest `path`/`url`, erlaubt nur `https://`, `file://` und
   relative `./`/`../`-URLs (relativ zum Parent, Auflösung gegen die Parent-URL);
   `ssh://` nur, wenn der Deploy selbst einen Key nutzt und der Host auf dessen
   Allowlist steht (kein Passwort in der URL). Jede Ebene wird einzeln gelesen,
   validiert und mit `git -C <dir> submodule update --init` (ohne `--recursive`)
   ausgecheckt, `submodule.<name>.update=checkout` dabei pro Submodul erzwungen —
   ein `update = !command` aus irgendeiner `.gitmodules` läuft damit nie. Der
   Auth-Header wird nur auf dem Parent-Host weitergereicht. `MAX_SUBMODULE_DEPTH`
   (5) und `MAX_SUBMODULES` (64) begrenzen Arbeit und Selbstreferenzen. Danach
   entfernt `strip_git_metadata` `.git` und `.gitmodules` in jeder Ebene, damit
   weder URLs noch Historie im Docroot landen.
5. `Deployer::deploy_tree` kopiert den Worktree in ein frisches Release:
   `symlink_metadata` statt `follow` (Symlinks und Spezialdateien ⇒ Fehler),
   dieselben Limits wie beim Archiv (`max_entries`, `max_unpacked_bytes`),
   `0644`/`0755`, `.git` wird zusätzlich übersprungen. Publish und Prune sind
   identisch zum ZIP-Pfad, ein Fehler entfernt das halbe Release.
6. `panel-web` schreibt `source = 'git'` plus `commit_sha` in `deploys` und
   auditiert `site_git_save` (Detail: URL, Branch, „· mit Zugangstoken“ oder
   „· mit Deploy-Key“ — nie der Wert) / `site_git_pull`; die Historie zeigt den
   gekürzten Commit (7 Zeichen).
7. **Webhook** `POST /hooks/git/<slug>/<token>` ist die einzige Route ohne
   Session. Der Token im Pfad ist Pflicht, wird per `auth::const_eq` verglichen,
   und ein falscher Token antwortet wie eine unbekannte Site mit 404. Optional
   kommt ein pro Site gespeichertes Secret (`sites.hook_secret`) hinzu: ist es
   gesetzt, muss der Aufruf `X-Hub-Signature-256` (HMAC-SHA256 des Bodys,
   GitHub), `X-Gitea-Signature` (Gitea) oder `X-Gitlab-Token` (GitLab) gültig
   mitschicken — sonst 401. Danach filtert `hook::verdict` den Aufruf: Pings,
   fremde Events, Tags, gelöschte Branches und Pushes auf andere Branches
   antworten 200 ohne Clone. Erst dann belegt `hook::HookLimiter` den
   Deploy-Slot der Site (ein Deploy pro zehn Sekunden, sonst 429 mit
   `Retry-After`) — bewusst erst nach der Authentifizierung, damit ein Fremder
   den echten Deploy nicht blockieren kann. Erfolg ⇒ 202 mit Release und
   Commit; Clone-Fehler ⇒ 502, `paneld` nicht erreichbar ⇒ 503. Jeder Versuch
   landet im Audit-Log (`site_git_hook`, `site_git_hook_denied`,
   `site_git_pull_failed`), Aktor ist `webhook`; der Body ist auf 256 KiB
   begrenzt.
8. `POST /sites/<slug>/deploy/git/token` rotiert den Webhook-Token; die alte URL
   ist sofort ungültig. `POST /sites/<slug>/deploy/git/secret` setzt oder entfernt
   das Signatur-Secret (leer ⇒ aus, auditiert als `site_git_secret`). Token und
   Secret liegen im Klartext, weil die Seite sie erneut anzeigen muss — wie beim
   CSRF-Token gelten sie nur für eine Site und sind jederzeit ersetzbar. Das
   Git-Zugangstoken ist die Ausnahme: es wird nie wieder angezeigt (write-only),
   weil es von der Forge stammt und nicht vom Panel.

**Grenzen:** Rekursive Submodules sind auf fünf Ebenen und 64 Einträge begrenzt
(ein tieferer Baum wird abgelehnt, nicht halb ausgeliefert); `ssh://`-URLs
brauchen einen freigegebenen Host, einen Deploy-Key und einen gepinnten
Host-Key — ohne diese drei Dinge bleibt das Schema zu. IPv6-Literale in
`ssh://`-URLs (`ssh://[::1]/…`) werden abgelehnt, weil die Allowlist auf
`host`/`host:port` ausgelegt ist. Es gibt keinen Replay-Schutz (ein abgefangener,
signierter Body ist innerhalb des Cooldowns höchstens einen weiteren Deploy
wert). `file://` ist erlaubt, damit lokale Spiegel und Tests funktionieren; wer
es nutzt, kann wie beim ZIP-Upload beliebige lesbare Dateien veröffentlichen —
die Rechte sind also nicht größer als beim bestehenden Upload.

### Rollback (`ReleaseActivate`)

1. `POST /sites/<slug>/deploy/activate` (Formularfelder `csrf`, `release`)
   prüft Session, CSRF-Token, Rolle und `kind = static`; `viewer` bekommt 403.
2. Der Daemon bekommt `ReleaseActivate { slug, release }`. `release` ist der
   Verzeichnisname aus der Historie; `ReleaseManager::find` vergleicht ihn mit
   den **vorhandenen** Verzeichnissen (`list`), statt ihn an einen Pfad zu
   hängen — `..`, `/` oder absolute Pfade können also nichts adressieren.
   Danach tauscht `publish` den Symlink wie bei einem Deploy (Temp-Link +
   `rename`), inklusive `ensure_within`-Prüfung.
3. Unbekannter Name ⇒ `not_found` (Web-Schicht: 422, Seite mit Fehlermeldung),
   `current` bleibt unverändert. Dateien werden weder kopiert noch gelöscht, ein
   Rollback ist also beliebig oft und in beide Richtungen möglich.
4. `Db::mark_activated` setzt nur `activated_at`; `source`, `size_bytes` und
   `created_at` der Zeile bleiben erhalten (ein `ON CONFLICT DO UPDATE`, das
   ausschließlich diese Spalte schreibt). Gab es für das Release noch keine
   Zeile, entsteht eine `manual`-Zeile.
5. Weil ein Rollback `created_at` nicht anfasst, ist die **neueste Zeile nicht
   automatisch das aktive Release**: Die Deploy-Seite markiert die Zeile mit dem
   größten `activated_at` als „aktiv“ und bietet für alle anderen den
   Aktivieren-Knopf an. Audit-Eintrag: `site_release_activate`.

### Release löschen (`ReleaseRemove`)

1. Der **Löschen**-Link einer Zeile führt zu
   `GET /sites/<slug>/deploy/remove/<release>`, nicht direkt zu einem POST.
   Löschen ist endgültig, deshalb gibt es wie beim Site- und Konto-Löschen eine
   Bestätigungsseite (Session und Rolle: ein `viewer` bekommt 403). Der
   Release-Name ist ein Pfadsegment und wird im Link percent-kodiert; Namen aus
   `paneld` (`[0-9-]`) bleiben unverändert.
2. Das Formular postet nur `csrf`; der Name steckt im Pfad, damit es genau eine
   Quelle für das Ziel gibt.
3. `ReleaseManager::remove` löst den Namen über `list`/`find` auf (kein
   Pfad-Join, also kein Traversal) und löscht das Verzeichnis mit
   `remove_dir_all`. Zeigt `current` auf dieses Release, wird **nichts**
   gelöscht: der Daemon antwortet `release_active` (Web-Schicht: 422 mit
   Erklärung), weil der Docroot sonst ins Leere zeigen würde.
4. Nach Erfolg löscht `Db::delete_deploy` die Zeile (nur diese eine), Audit:
   `site_release_remove`, Redirect auf `?ok=removed`. Ein Fehlschlag beim
   Löschen der Zeile macht das Löschen der Dateien nicht rückgängig — er wird
   geloggt (`error!`), das Verzeichnis ist ja schon weg.
5. Ein gelöschtes Release ist kein Rollback-Ziel mehr; es gibt keinen Papierkorb.
   `prune` (Retention beim Deploy) arbeitet unabhängig davon weiter und lässt
   das aktive Release ebenfalls unangetastet.

### Releases auflisten (`ReleaseList`)

1. `panelctl release list <slug>` ist der einzige Weg außerhalb der Weboberfläche,
   die Releases einer Site zu sehen. Das Formular `GET /sites/<slug>/deploy`
   liest dafür die Historientabelle (`Db::deploys`), die CLI fragt den Daemon —
   beide beschreiben denselben Zustand, nur ist die Historie die reichere Quelle
   (`source`, `created_at`, `activated_at`).
2. Der Daemon listet `www/<slug>/releases` (`ReleaseManager::list`, sortiert) und
   dreht die Reihenfolge um: **neueste zuerst**. Release-Namen beginnen mit einem
   nullgepolsterten Zeitstempel, ein String-Sort reicht also für die
   chronologische Ordnung.
3. Übertragen werden **nur Verzeichnisnamen**, nie Pfade. `active` ist der Name,
   auf den `current` zeigt (`ReleaseManager::active_release`, über
   `file_name()` reduziert) — die CLI markiert diese Zeile mit `(active)`, ohne
   einen zweiten Aufruf.
4. Eine Site ohne Releases (nie deployt, oder Docroot von Hand entfernt) ist
   **kein Fehler**: `releases: []`, `active: null`. Die Web-Schicht nutzt das
   nicht, die CLI gibt `no releases for <slug>` aus.

### Logs ansehen (`SiteLogs`)

1. `GET /sites/<slug>/logs?which=access|error&lines=100` ist die einzige lesende
   Daemon-Anfrage der Oberfläche. `which` wird gegen `LogKind` geparst (unbekannt
   ⇒ `access`), `lines` auf `1..=MAX_LOG_LINES` geklemmt; der Daemon klemmt
   erneut, weil er das Protokoll nicht dem Client überlässt.
2. Die Dateien `/var/log/nginx/<slug>.{access,error}.log` schreibt nginx als
   `root`. `panel-web` (Benutzer `panelweb`) kann sie nicht öffnen, und ein
   `chmod` für die UI würde jedem Web-Prozess den Zugriff auf alle Logs geben.
   Deshalb liest `paneld` mit `panel_system::logs::tail` höchstens die letzten
   `MAX_TAIL_BYTES` (256 KiB), verwirft die am Fensterrand angeschnittene Zeile
   und schneidet auf die gewünschte Zeilenzahl zu.
3. `missing` ist kein Fehler: nginx legt ein Vhost-Log erst mit dem ersten
   Request an. Die Seite erklärt das, statt eine leere Tabelle zu zeigen.
   Symlinks und Verzeichnisse lehnt der Daemon ab — ein Log ist eine reguläre
   Datei, und ein Link an dieser Stelle wäre ein Weg zu beliebigen Dateien.
4. Die Antwort `SiteLogsReport { slug, which, path, lines, bytes, truncated,
   missing }` nennt den absoluten Pfad, damit man von der Seite aus per
   `tail -f` weitermachen kann. Jede Zeile wird im View escaped: der Inhalt
   stammt von Besuchern.
5. `MAX_TAIL_BYTES` begrenzt die *Rohdaten*; JSON-Escaping kann sie nahezu
   verdoppeln, und Steuerzeichen versechsfachen sie. Deshalb prüft `paneld` die
   serialisierte Antwort gegen `MAX_FRAME_LEN − 8 KiB` und verwirft die
   ältesten Zeilen (mit gesetztem `truncated`), statt einen Frame zu bauen, der
   das Limit überschreitet: der Client bekäme sonst gar keine Antwort.

### Zertifikate ansehen (`CertificateStatus`, `CertificateList`)

1. `GET /certificates` fragt einmal `CertificateList`, `GET /sites/<slug>/certificate`
   fragt `CertificateStatus { slug }`. Beide sind rein lesend und für jede Rolle
   offen; der Slug des Einzelaufrufs wird im Daemon **erneut** geparst, weil dort
   ein Pfad daraus gebaut wird.
2. `<ssl>/<slug>` ist `0700` und gehört `root`; `panel-web` kann die Kette nicht
   lesen. `paneld` ruft `openssl x509 -noout -nameopt RFC2253 -startdate
   -enddate -subject -issuer -ext subjectAltName` auf und schickt nur Fakten
   (`CertificateReport`): Subject, Aussteller, `notBefore`/`notAfter` als
   Unix-Sekunden, SAN-Namen, `self_signed`. Schlüsselmaterial und Dateiinhalte
   verlassen den Daemon nicht.
3. Der Zustand entsteht im Daemon: `missing`, `unreadable` (openssl-Fehler,
   Symlink, keine reguläre Datei, kein `notAfter`), `expired` (`notAfter <= now`),
   `expiring` (weniger als `EXPIRY_WARNING_SECS` = 30 Tage) und `valid`. Die
   Schwelle ist **dieselbe** wie die des Erneuerers
   (`ACME_RENEWAL_WINDOW_SECS`), damit die Seite nicht „gültig“ meldet, während
   im Hintergrund schon ein Auftrag läuft. `days_left` wird abgerundet
   (`div_euclid`), 29 Tage 23 Stunden sind also 29 — nicht 30.
4. `CertificateList` scannt `<ssl>/*` (nur echte Verzeichnisse mit gültigem
   Slug-Namen und vorhandener `fullchain.pem`) und sortiert nach Dringlichkeit:
   abgelaufen, läuft ab, unlesbar, fehlt, gültig — innerhalb einer Gruppe nach
   Restlaufzeit, dann Slug. Ein Zertifikat ohne Datenbankzeile erscheint
   trotzdem, markiert mit „keine Site im Panel“.
5. `acme.json` neben der Kette markiert automatische Erneuerung (`managed`);
   selbstsignierte Paare werden erst beim nächsten Speichern der Site ersetzt.
   Die Seite sagt das, statt „wird erneuert“ zu versprechen.
6. Die openssl-Zeitstempel (`Nov 29 16:52:10 2026 GMT`) werden ohne Datums-Crate
   über Howard Hinnants `days_from_civil` in Unix-Sekunden umgerechnet; Tests
   prüfen die Anker (1970-01-01, 2000-03-01, 2024-02-29) und dass kaputte
   Angaben `None` ergeben statt eines falschen Datums.

### Backups ansehen, starten und löschen (`BackupList`, `BackupRun`, `BackupRemove`)

1. `GET /backups` fragt `BackupList`; `POST /backups/start` (CSRF, `admin` oder
   `operator`) fragt `BackupRun`. Beide Anfragen tragen keine Parameter — es gibt
   genau ein Backup-Verzeichnis und genau eine Unit, also nichts, was ein Client
   wählen könnte.
2. `/var/backups/kodimans-panel` ist `0700` und gehört `root`; die Kopien
   enthalten die Sitzungstabelle und die Passwort-Hashes. `panel-web` kann und
   darf sie nicht lesen. `paneld` listet das Verzeichnis mit
   `panel_system::backup::list` und schickt nur Fakten: Name, Teil, Datum,
   Größe und mtime. Inhalte verlassen den Daemon nicht.
3. Der Teil ergibt sich aus dem Namen: `panel-<YYYY-MM-DD>[_HHMMSS].db`,
   `paneld-etc-<datum>[_HHMMSS].tgz`, `nginx-sites-<datum>[_HHMMSS].tgz`,
   `www-<datum>[_HHMMSS].tgz`. Der Zeitstempel erscheint nur, wenn an einem Tag
   schon eine Kopie liegt: der Timer läuft um 03:15, ein manueller Lauf am
   Mittag schreibt `_HHMMSS` statt die Nachtkopie zu überschreiben.
   `paneld-etc` trägt zwei Verzeichnisse: `/etc/paneld` (die Zertifikate) und
   `/etc/kodimans` (`panel.toml` — Profil, Pfade, Ports, `acme_email`). Ohne
   die Konfiguration käme ein Restore mit Datenbank und Sites zurück, aber
   nicht mit den Einstellungen, die sagen, wo sie liegen.
   Alles andere bleibt als `other` sichtbar (eine Handkopie verschwindet nicht
   aus der Übersicht), trägt aber kein Datum. Symlinks und Verzeichnisse zählen
   nicht: ein Backup ist eine reguläre Datei.
4. Ein fehlendes Verzeichnis ist kein Fehler (`missing: true`, leere Liste) —
   der Helfer legt es beim ersten Lauf an. Sortiert wird nach mtime, neueste
   zuerst, der Name entscheidet bei Gleichstand.
5. `BackupRun` startet `systemctl start --no-block panel-backup.service`. Der
   Daemon führt den Helfer **nicht** selbst aus: die Unit trägt die Sandbox
   (`ProtectSystem=strict`, `ReadWritePaths=/var/backups`, `UMask=0077`,
   `PrivateNetwork=yes`) und das Capability-Set (`CAP_DAC_OVERRIDE`,
   `CAP_DAC_READ_SEARCH`), das der Lauf braucht. Ein Direktaufruf hätte root
   ohne diese Grenzen. Der Unit-Name ist eine Konstante; `--no-block` hält den
   IPC-Aufruf kurz, denn `/var/www` kann groß sein.
6. `PANEL_BACKUP_DIR` und `PANEL_BACKUP_KEEP_DAYS` liest der Daemon aus seiner
   Umgebung, mit denselben Defaults wie das Skript
   (`/var/backups/kodimans-panel`, 14 Tage). Beide Prozesse müssen dieselbe
   `Environment=`-Zeile sehen, sonst zeigt die Seite ein anderes Verzeichnis an,
   als der Timer füllt.
7. Die Seite warnt, wenn die jüngste Kopie älter als 48 Stunden ist: der Timer
   läuft nächtlich, zwei ausgefallene Läufe sind ein Betriebsproblem. Start und
   Fehlschlag landen als `backup_start` / `backup_start_failed` im Audit-Log;
   die Fehlermeldung von systemd steht dort und im Daemon-Log, nicht auf der
   Seite.
8. `GET /backups/delete?file=…` ist die Rückfrage, `POST /backups/delete` löscht
   (`admin`/`operator`, CSRF). Die Rückfrage liest `BackupList` und sucht den
   Namen darin: ein Name, der nicht im Verzeichnis liegt, ist ein 404 statt eines
   Formulars für eine Datei, die es nicht gibt. `BackupRemove` trägt wieder nur
   einen **Namen**; `panel_system::backup::remove` prüft ihn (`valid_name`: kein
   `/`, kein `\`, nicht `.`/`..`), holt `symlink_metadata` und verweigert alles,
   was keine reguläre Datei ist — ein `remove_file` auf einen Symlink würde den
   Link löschen und das Ziel stehen lassen. Erfolg und Fehlschlag stehen als
   `backup_remove` / `backup_remove_failed` im Audit-Log (Ziel: Dateiname), die
   Meldung von der Platte nur im Daemon-Log; die Seite zeigt `?ok=deleted` bzw.
   `?err=delete`.
9. Zwei Uhren für denselben Zeitpunkt: `panel_system::local_stamp` formatiert die
   mtime über `localtime_r` in die Zone der VM (`2026-11-30 16:02 CET`), die
   Tabelle zeigt darunter `utc_stamp` (`15:02 UTC`) und das Alter. Die
   Rückfrage-Seite nutzt dieselbe Funktion. `None` (Wert außerhalb des
   `time_t`-Bereichs oder Zone ohne Kürzel) fällt auf UTC zurück, damit nie
   `1900-01-01` erscheint. Der Dateiname bleibt die zweite Quelle: sein Datum
   schreibt der Helfer mit `date +%Y-%m-%d`, also ebenfalls in der Zone der VM.

### Restore einer Site (`SiteRestore`)

1. `POST /backups/restore` (CSRF, `admin`/`operator`) schickt **Slug und
   Dateinamen**, keinen Pfad. `backups::valid_backup_name` akzeptiert nur
   `www-…tgz` aus `[A-Za-z0-9._-]`, ohne `..`; der Name wird an
   `backup::dir()` gehängt. Alles andere endet als `validation`-Fehler, bevor
   ein Dateisystem-Aufruf passiert.
2. Vor dem Restore läuft `nginx -t`: Ist die laufende Konfiguration schon
   kaputt, soll das nicht dem Restore angelastet werden.
3. `restore::extract_site` liest das Archiv zweimal (gzip): erst die
   Release-Namen und das Ziel von `<slug>/current`, dann genau diesen Release
   (Fallback: neuester Name, weil Release-Namen `<secs>-<nanos>` sind). Nur
   Einträge unter `<slug>/releases/<release>/…` werden geschrieben; `..`,
   absolute Pfade, fremde Sites, Symlinks, Hardlinks, Geräte und FIFOs werden
   verworfen. Rechte setzt das Panel (`0644`/`0755`), nicht das Archiv; Limits
   sind 200 000 Einträge und 4 GiB entpackt.
4. Das Ergebnis liegt in `<uploads>/restore-<hex>/` (ein `Drop`-Guard räumt es
   auch im Fehlerfall ab) und geht an `Deployer::deploy_tree`: neues Release,
   kopieren, `publish` (Symlink-Tausch), `prune`. Ein Fehler beim Entpacken
   oder Kopieren lässt die laufende Version unberührt; nach dem Tausch ist die
   alte Version weiterhin ein Release, also per Rollback erreichbar.
5. Erfolg und Fehlschlag stehen als `site_restore` / `site_restore_failed` im
   Audit-Log (Detail: Datei, neuer Release, Quell-Release, Dateizahl). Die
   Antwort enthält beide Release-Namen, damit die Seite sie zeigen kann.

### Deploys über `panelctl` (`DeployBegin`…`DeployAbort`, `GitPull`)

Die CLI ist ein zweiter Client desselben Protokolls, kein eigener Weg am Daemon
vorbei: `deploy zip` liest die Datei, schickt sie in 512-KiB-Chunks
(`UPLOAD_CHUNK_BYTES`, base64) und ruft `DeployCommit` — genau die Sequenz, die
`panel-web` für den Browser fährt. `deploy git` entspricht dem Formular
(`GitPull` mit `url`/`branch`), beide Enden validieren unabhängig
(`GitSource` im Daemon, `MAX_UPLOAD_BYTES` in beiden). Ein Token für private
Repositories nimmt die CLI nur über `--token-file <datei>` (plus
`--token-user`), nicht als Argument: was in `argv` steht, sieht jeder lokale
Nutzer in `ps`. Der Inhalt wird getrimmt, eine leere Datei bedeutet „kein
Token“, ausgegeben wird er nie.

Der Nutzen ist nicht Bequemlichkeit, sondern Prüfbarkeit:
`packaging/smoke-test.sh` fährt den kompletten Lebenszyklus (zwei ZIP-Releases,
Rollback, Schutz des aktiven Releases, Löschen des alten, ein Git-Release aus
einem lokalen `file://`-Repo) damit in CI — vorher deckten die Unit-Tests die
Logik ab, aber kein Lauf berührte Deploy und Rollback auf einer echten
Installation.

## Vhost-Inhalt (Sicherheitsentscheidungen)

* `location ~ /\.(?!well-known) { deny all; }` — `.git`, `.env`, `.htpasswd`
  sind nie erreichbar.
* `location ~ \.php$ { return 404; }` bei statischen Sites — verhindert das
  Ausliefern von PHP-Quellcode, solange kein PHP-FPM angebunden ist.
* ACME-Challenge bleibt auf Port 80 erreichbar (auch bei TLS-Sites), damit
  Erstausstellung und Renewal ohne Vhost-Umbau funktionieren.
* `server_tokens off`, `client_max_body_size 64m` im Root-Config.
* Kein `http2 on;` — nginx 1.24 (Ubuntu 24.04) kennt die Direktive nicht;
  HTTP/2 kommt mit explizitem `listen ... http2` je nach nginx-Version.

## Paketierung und systemd

`packaging/` baut ein Debian-Paket `kodimans-panel` (alle drei Binaries, die
Units, `sysusers.d`-Definition, Conffile `/etc/kodimans/panel.toml`, die Helfer
`panel-backup`, `panel-cert-check` und `kodimans-ddns` unter
`/usr/lib/kodimans-panel/`) mit `dpkg-deb` — ohne
`cargo-deb`, `dh` oder Netzwerk. Verdrahtung:

| Baustein | Wert |
| --- | --- |
| `paneld.service` | `User=root`, `RuntimeDirectory=paneld`, `StateDirectory=paneld`, `Environment=TMPDIR=/run/paneld` (ufw schreibt seine Regeldateien über `mkstemp` und braucht ein schreibbares Temp-Verzeichnis), `ProtectSystem=strict`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL CAP_NET_ADMIN`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (Netlink für `iptables`/`nft`), `ReadWritePaths` nur `/etc/nginx`, `/etc/paneld`, `/etc/php`, `/var/www`, `/var/lib/paneld`, `/var/lib/nginx`, `/var/log/nginx`, `/run/paneld`, `/etc/ufw`, `/etc/cron.d`, `/var/log/kodimans` und `-/var/backups/kodimans-panel`, `-/run/ufw.lock`, `-/run/mysqld` (ein führendes `-` hält die Unit startfähig, solange es den Pfad noch nicht gibt; `/etc/cron.d` und `/var/log/kodimans` legt `postinst` an, der Smoke-Test liest die Liste aus der laufenden Unit zurück) |
| `panel-web.service` | `User=panelweb`, `Group=kodimans`, `StateDirectory=kodimans-panel-web`, `CapabilityBoundingSet=` (leer), `PrivateTmp=yes`, `ReadOnlyPaths=-/run/paneld -/var/lib/paneld` |
| `panel-backup.service` / `.timer` | `Type=oneshot`, `ProtectSystem=strict` mit `ReadWritePaths=/var/backups`, `NoNewPrivileges`, `PrivateDevices`; Timer täglich 03:15, `Persistent=true`, `WakeSystem=false`, vom Paket **nicht** aktiviert |
| `panel-cert-check.service` / `.timer` | `Type=oneshot`, Härtung wie `panel-backup` inklusive `CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH`, schreibt nichts und braucht kein Netz; Timer täglich 06:17, `Persistent=true`, vom Paket **nicht** aktiviert. Prüft das UI-Zertifikat mit `openssl x509 -checkend` (Pfad `PANEL_CERT_FILE`, Schwelle `PANEL_CERT_WARN_DAYS`, Vorgabe 30 Tage) und endet sonst mit Exit 1 — der einzige Wächter für die Erneuerung, die allein der Cron-Eintrag von `acme.sh` macht |
| IPC-Rechte | `Layout::ensure_dirs_for(gid)` → `run/` `0750` (Gruppe), `Server::with_group(gid)` → Socket `0660`, `ensure_token(.., gid)` → Token `0640`; `ssl/` und `uploads/` bleiben `0700` |
| Konfiguration | `group`, `db`, `trust_proxy` (siehe README); `trust_proxy` setzt `Secure` auf Session- und CSRF-Cookie, wenn `X-Forwarded-Proto: https` ankommt |
| Verifikation | `packaging/smoke-test.sh` (Units, Rechte, Token, DB, Backup-Helfer mit Retention in einem temporären Ziel, Zertifikats-Check gegen ein 90- und ein 3-Tage-Zertifikat, `/healthz`, `panelctl`, Site-Lebenszyklus, zwei ZIP-Deploys mit Rollback, ein Git-Deploy aus `file://`) und in CI zusätzlich `systemd-analyze verify` |

Für Handarbeit auf einer echten Maschine gibt es `packaging/proxmox/`: eine
Cloud-Init-VM auf Proxmox VE (`create-vm.sh`), ein Testlauf, der entweder ein
passendes `.deb` kopiert oder es in der VM baut (`push-and-test.sh`,
`vm-bootstrap.sh`, gedacht für arm64-Workstations), `verify-vm.sh` für den
Zustandsbericht nach Installation und Reboot (nur lesend, Exit 1 bei Abweichung)
und `destroy-vm.sh` zum Aufräumen. Der Smoke-Test ist derselbe wie in CI;
zusätzlich lassen sich Upgrade, Purge und die UI über einen SSH-Tunnel
durchspielen.

`packaging/apt/` macht aus einem oder mehreren `.deb` ein signiertes Repository
für `deb https://…/apt stable main` — ebenfalls ohne Fremdwerkzeug: kein
`aptly`, kein `reprepro`, kein Repo-Server. `build-repo.sh` legt
`pool/main/<prefix>/<package>/` an (Debian-Namensschema), lässt
`dpkg-scanpackages --multiversion` die `Packages` je Architektur schreiben
(ältere Versionen bleiben im Index, damit ein Rollback per `=version` geht),
schreibt `Release` mit `SHA256`-Sektion über genau die Dateien, die apt holen
wird, und signiert mit `gpg`: `Release.gpg` (detached, alte Clients) plus
`InRelease` (clearsigned, was aktuelles apt bevorzugt). Direkt danach wird die
eigene Signatur verifiziert; schlägt sie fehl, bricht der Lauf ab, statt ein
Repository zu veröffentlichen, dem niemand vertrauen kann. Der private
Schlüssel lebt in einem eigenen `GNUPGHOME` (`new-key.sh`, `0700`, sign-only),
der öffentliche Teil wird als `kodimans-panel-archive.asc` daneben ausgeliefert
und am Client über `signed-by=` gebunden — kein `apt-key`, kein
`[trusted=yes]`.

`selftest.sh` prüft das Ergebnis mit apt selbst, unprivilegiert und mit eigenem
`Dir`/`Dir::State`/`Dir::Etc::trusted*` (die Systemlisten bleiben unberührt):
`apt-get update` muss das Repo akzeptieren, jede Version muss sich auflösen
lassen, ein manipuliertes `Packages.gz` muss am Hash scheitern und eine Signatur
mit fremdem Schlüssel an `signed-by` — der letzte Punkt ist der, der beweist,
dass apt die Signatur überhaupt prüft. Signiert wird dabei mit einem
Wegwerf-Schlüssel im temporären Home; in CI läuft derselbe Test zweimal (mit
Dummy-Paketen und mit dem echten `.deb`). `build-repo-test.sh` deckt ohne apt
und ohne `gpg` die Metadaten ab: Pool-Präfix, `all` in jedem Arch-Index,
Aufräumen eines Index ohne Pakete, `--fresh`, Dateinamen mit Leerzeichen und
abgelehnte Eingaben. Der CI-Job prüft außerdem `new-key.sh` (sign-only, kein
Encrypt-Subkey, zweiter Lauf verweigert).

`paneld` startet ohne Gruppe weiterhin mit `0600` — macOS und die
Sandbox-Profile bleiben unverändert.

## Profile

* `dev` — Fakes, keine Systemänderungen; gedacht für Tests der Web-Schicht.
* `local-nginx` — echtes nginx in einem Prefix, unprivilegierte Ports; macOS-
  Standard, weil dort kein Root-Daemon nötig ist.
* `production` — System-nginx, 80/443, `systemctl`. Der Daemon schreibt
  **nicht** in `/etc/nginx/nginx.conf`; er verlangt, dass die Distribution
  `sites-enabled/*.conf` bereits einbindet (Debian/Ubuntu tun das).

## Fehlermodi

| Fall | Verhalten |
| --- | --- |
| `nginx -t` schlägt fehl | Rollback auf vorherige Datei, Fehler mit nginx-stderr |
| `/etc/nginx/nginx.conf` ohne `sites-enabled` | `Config`-Fehler beim Start, Daemon startet nicht (Paket warnt im postinst) |
| `group` in `panel.toml` nicht vorhanden | Start bricht mit Hinweis auf `groupadd` ab, Socket/Token bleiben unangetastet |
| DB-Pfad nicht schreibbar | `panel-web` startet nicht und nennt das Verzeichnis (Paket: `StateDirectory=`) |
| Reload schlägt fehl | Rollback, `nginx_reload`-Fehler |
| Zertifikat fehlt bei TLS | `render` bricht mit klarer Meldung ab, keine Änderung |
| ACME ohne `acme_email` | `acme_not_configured`, keine Änderung |
| CA nicht erreichbar | Fehler `acme` mit Ursachenkette, Bootstrap-Vhost wird zurückgerollt |
| Renewal schlägt fehl | Warnung im Log, altes Zertifikat bleibt aktiv |
| Token falsch | Verbindung wird nach einer Fehlerantwort geschlossen |
| Frame > 1 MiB | `FrameError::TooLarge`, Verbindung wird beendet |
| Upload > 64 MiB | `upload_too_large`, Staging-Datei sofort gelöscht |
| Upload-ID unbekannt | `not_found` (idempotent, auch nach `DeployCommit`) |
| Rollback auf unbekanntes Release | `not_found`, `current` bleibt unverändert |
| Löschen des aktiven Releases | `release_active`, Verzeichnis bleibt, Web-Schicht zeigt 422 |
| Archiv mit `..`/Symlink/Doppeleintrag | `validation`, kein neues Release, `current` bleibt |
| Pfad mit `;`/`"`/`\n` | `unsafe path`-Fehler, kein Schreiben |
| Absturz beim Schreiben | Tempfile bleibt, Ziel bleibt unverändert |

## Betrieb auf macOS

* nginx läuft in einem eigenen Prefix (`-p`/`-c`), nicht über `brew services`;
  damit sind keine Root-Rechte und keine Systemänderungen nötig.
* Alles liegt unter `~/Library/Application Support/kodimans-server-panel`; Löschen des
  Verzeichnisses entfernt den kompletten Zustand (nginx vorher stoppen).
* Pfade mit Leerzeichen werden im nginx-Config gequotet — genau deshalb sind
  alle Pfad-Interpolationen in `render` in `"..."` gesetzt.

## Offene Entscheidungen (Phase 1+)

* **ACME**: http-01 über `instant-acme` (Feature `ring`, damit kein CMake nötig
  ist) ist umgesetzt, ebenso EAB (`acme_eab_kid`/`acme_eab_hmac`) und ein
  Rate-Limit-Backoff nach Fehlversuchen. Offen sind DNS-01 und Wildcards, die
  einen DNS-API-Zugang (siehe IONOS-Rotation im Betriebstagebuch) brauchen.
* **Dateibesitz**: Jedes neue Release geht nach dem Deploy an `web_user`
  (`chown_tree`, siehe „Besitzrechte“), Symlinks inklusive und ohne einem Link
  zu folgen. Dateien, die außerhalb eines Releases liegen, bleiben Handarbeit
  („Berechtigungen reparieren“ auf der Site-Seite).
* **Paketierung**: Debian-Paket, Units, sysusers, `build-deb.sh` und
  `smoke-test.sh` sind umgesetzt, `Maintainer:` und `repository` sind
  gesetzt. Das signierte Repository steht in `packaging/apt/` (Bau, Schlüssel,
  Selbsttest in CI), und der CI-Job `tarball` hängt bei jedem `v*`-Tag ein
  Quell-Tarball samt SHA-256 an die Release-Seite. Offen ist nur das
  Veröffentlichen unter einer festen Host-Adresse (siehe `docs/RELEASE.md`).
* **Git-Deploy**: HTTPS mit Token, `file://` und `ssh://` mit Deploy-Key sind
  umgesetzt — SSH nur mit `git_ssh_allowed_hosts`, einer gepinnten
  `<root>/git/known_hosts` und einem Key pro Site (`panelctl git key|trust|show`),
  also ohne TOFU und ohne Fallback auf den SSH-Agent. Submodule werden rekursiv
  Ebene für Ebene mit derselben URL-Prüfung ausgecheckt (Tiefe 5, 64 Einträge).
  Offen bleibt nur der Betrieb: Keys müssen bei der Forge hinterlegt werden.
* **PHP-FPM**: eigener Adapter, eigener Socket pro Site, Presets dann scharf.
* **Sessions**: serverseitig in `sessions` (nur SHA-256 des Cookies), absolute
  TTL 12 h, Rollenwechsel wirkt sofort; Passwortwechsel und „alle anderen
  abmelden“ löschen fremde Sitzungszeilen.
* **Audit-Log**: Schreiben (alle Aktionen), Lesen unter `/audit` mit Filtern und
  Paging, der CSV-Export (`/audit.csv`) und die optionale Retention
  (`audit_keep_days`, siehe oben) sind umgesetzt.
* **Site bearbeiten** (`GET`/`POST /sites/{slug}`): das Formular kommt
  vorausgefüllt aus der Datenbank. Der Slug ist die Identität und bleibt fest —
  ein neuer Anzeigename schreibt dieselbe Site neu, statt eine zweite
  anzulegen; Docroot, Deploys und Webhook-Token bleiben erhalten. Beide Wege
  (anlegen und bearbeiten) laufen durch denselben `SiteApply`-Pfad, inklusive
  Domain-Konfliktprüfung gegen fremde Sites und `422` mit dem Formular im
  Bearbeiten-Modus, wenn der Daemon ablehnt. Audit-Aktionen: `site_update` /
  `site_update_failed`. Ein unbekannter Slug ist ein `404`, nie ein Insert.
* **Git-Deploys**: Umgesetzt sind `https://`/`file://`/`ssh://` mit Validierung im
  Daemon, flachem Clone, Symlink-Ablehnung, Webhook-Token, einem optionalen
  Signatur-Secret (`X-Hub-Signature-256`, `X-Gitea-Signature`,
  `X-Gitlab-Token`; siehe oben), Zugangstoken für private Repositories
  (host-scoped HTTP-Header, nie in URL/`argv`, write-only in der UI), Deploy-Keys
  für `ssh://` (Allowlist, gepinnte Host-Keys, `0600` erzwungen) und rekursive
  Submodules (Protokoll-Allowlist je Ebene, `update=checkout` erzwungen, Auth nur
  auf dem Parent-Host).
* **Reload-Semantik**: `nginx -s reload` kehrt zurück, bevor alle Worker
  getauscht sind. Für sofortige Verifikation nach `apply` kurze Retry-Schleife
  im Client (der Integrationstest macht das bereits).

