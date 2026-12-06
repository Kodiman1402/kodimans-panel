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
  jede Anfrage erneut. Ausgehend spricht es ausschließlich HTTPS: mit der
  konfigurierten ACME-Directory-URL (Let's Encrypt oder Pebble/Staging), mit der
  API des DNS-Anbieters aus `[dns]` (nur wenn gesetzt) und — solange
  `ct_monitor` an ist — einmal am Tag mit `crt.sh`. Alle drei Wege laufen über
  denselben Stack (`hyper` + `rustls`, `ring`, System-Wurzelzertifikate) und
  haben ein eigenes Zeitlimit.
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
| `routes/` | Router-Tabelle, gemeinsame Guards (`guard_session`/`guard_write`/`guard_admin`), `account` (Wizard, Login, Logout, Passwort, Sitzungen), `status` (Dashboard, `/healthz`), `api` (JSON v1: `/api/v1/sites`, `/api/v1/monitoring`, `/api/v1/certificates` und das ältere `/api/diagnose` — lesend, `Scope::Read`, eine Prüfung in `allow_read`), `sites` (CRUD), `deploy` (ZIP, Rollback, Release löschen), `git` (Git-Quelle, Webhook), `audit`, `users` (Konten/Rollen) |
| `state.rs` | `AppState`, `Session` (inkl. `can_write`/`is_admin`), `client_ip` (Proxy-Adresse nur bei `trust_proxy` und Loopback-Peer, sonst der Peer), ein einziger IPC-Aufrufpfad (`call`/`diagnose`) mit `DaemonError` |
| `http.rs` | Antwort-Helfer: Security-Header (auch die CSP mit `img-src 'self'`), Cookies, CSRF-Prüfung, Fehlerseiten, JSON-Antworten (`json`, `api_error` — auch für `/api/`-Ablehnungen aus den Middlewares), Anhang-Downloads (`/audit.csv`), das eine Bild (`image`) |
| `csv.rs` | RFC-4180-Ausgabe des Audit-Logs: Quoting, CRLF, Formel-Schutz (`'` vor `=`, `+`, `-`, `@`) |
| `siteform.rs` | Formular → `SiteSpec` inkl. deutscher Feldmeldungen; `tls` kennt `plain`, `self_signed`, `acme` und `imported` |
| `db.rs` | SQLite-Zugriffe (Users, Sessions, Settings, Audit, Sites + Domains, Deploys, Rollen-/Sitzungsverwaltung) |
| `brand.rs` | Das Maskottchen der Seitenleiste als PNG-Konstante im Binary (`include_bytes!`), ausgeliefert unter `/brand/icon.png` — ohne Sitzung, ohne Zustand |
| `view.rs` | HTML-Rendering (auch der Kopf der Seitenleiste mit Maskottchen und Spendenlink), `esc()` für alle Fremdstrings, UTC-Zeitstempel ohne Datums-Crate |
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
`site_git_hook_denied`, `site_revert`, `site_revert_failed`.

## Änderungsverlauf einer Site (`site_history`)

Jede Änderung an einer Site hinterlässt den Zustand **davor**: eine Zeile in
`site_history` (Migration `0014`), geschrieben von `Db::snapshot_site`
unmittelbar vor dem Schreiben — im Formular (`apply_site_with`, nach allen
Vorprüfungen), beim Projekt (`remember`) und auf dem Rückweg von einer
ACME-Order. Kein Trigger: `site_domains` wird bei jedem Speichern gelöscht und
neu geschrieben, ein `AFTER UPDATE ON sites` sähe deshalb schon die neuen
Domains; die Domainliste liegt darum als JSON in der Zeile. Aufbewahrt werden
`Db::SITE_HISTORY_KEEP` = 50 Zustände je Site, getrimmt in derselben
Transaktion wie der Insert.

`GET /sites/{slug}/changes` baut aus den Einträgen (neueste zuerst) eine Kette —
Gegenwart, Eintrag 1, 2, … — und vergleicht benachbarte Glieder feldweise
(`view::site_changes`): Name, Typ/Upstream, Domains (+/−), Preset, TLS, PHP,
Weiterleitung, WebSocket, Asset-Cache, Upload-Limit, Timeout, Bandbreite,
Rate-Limit, Schutzregeln, CSP, Pfadregeln, Projekt. Ein Textdiff über den
JSON-Blob wäre billiger, aber unlesbar.

`POST /sites/{slug}/changes/restore` holt einen Eintrag über
`SiteHistoryEntry::to_site`: Snapshot-Felder, aber Id, `docroot`, `status`,
`last_error` und die Git-Zugangsdaten aus der aktuellen Zeile (ein
Konfigurations-Rückweg darf den Deploy nicht abschalten und zeigt nicht auf ein
Verzeichnis, in dem die Releases nicht liegen). Danach derselbe Weg wie das
Formular: `SiteDraft::from_site` → `to_spec_for` → `Request::SiteApply` →
`save_site`. Der Revert schreibt **vorher** einen eigenen Snapshot
(`reason = site_revert`), sonst wäre er einseitig. Domains, die inzwischen einer
anderen Site gehören, lehnen Route und UNIQUE-Index ab; ein abgelehnter Daemon
lässt die Zeile stehen und setzt nur `last_error`.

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
6. Vor dem Schreiben steht die Rückfrage: an einem Terminal `Type yes to
   continue`, in einem Skript `--yes`. Ohne beides verweigert der Befehl
   (`confirmation()` in `panel-cli/src/main.rs`), denn ein Reset sperrt aus, wer
   das alte Passwort kennt — er darf nicht als Nebenwirkung eines halb
   getippten Befehls passieren. Ein unbekannter Kontoname läuft in die
   Fehlermeldung von `set_password` („no account …“), nicht in die Rückfrage.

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

**Die Pflicht ist eine Middleware, kein Guard.** `require_2fa_for_admins` in
`panel.toml` (Default `false`) macht den Faktor für die Rolle `admin` zur
Bedingung. Durchgesetzt wird sie von `two_factor_gate` in
`panel-web/src/routes/mod.rs`, das *innen* neben `network_gate` liegt (erst die
Adresse, dann der Faktor) und deshalb auch die Seiten ohne Rollen-Guard erfasst —
`/sites`, `/monitoring`, `/backups` fragen nur „ist da eine Sitzung". Erlaubt
bleiben `/account*` (dort steht die Einrichtung), `/login*`, `/logout`, `/setup`,
`/healthz` und `/brand/` (das Maskottchen im Kopf genau dieser Seiten); alles
andere antwortet mit `303 /account`, ein Bearer-Token mit
`403`. Der Zustand wird nicht in der Sitzung zwischengespeichert: `user_by_id`
liest `totp_confirmed_at` bei jeder Anfrage, damit endet die Sperre ohne neue
Anmeldung. `two_factor_disable` verweigert mit `422` und
`totp_disable_failed`/`required by configuration`, solange die Pflicht gilt; der
Weg zurück ist die Zeile in `panel.toml` plus Neustart von `panel-web` — der
einzige, den eine gestohlene Sitzung nicht nehmen kann.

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

**Vhost-Optionen.** Was der Vhost außer Domains und TLS noch braucht, steht in
`panel_core::VhostOptions` — ein Objekt, das als JSON in `sites.vhost` liegt
(Migration 0009), als ein Feld über IPC geht und genau eine `validate` hat:
`websocket` (Upgrade-Header; **Vorgabe an**, weil die zwei Header für einen
Upstream ohne WebSocket harmlos sind und ein vergessenes Häkchen jede
Live-Aktualisierung bricht), `assets_cache` (`expires 7d` +
`Cache-Control: immutable` für Fingerprint-Assets; aus, weil ein Deploy, das
`app.css` an Ort und Stelle überschreibt, sonst die alte Datei aus dem
Browser-Cache zeigt), `max_body_mb` (`client_max_body_size`, 1–4096),
`timeout_secs` (`proxy_read_timeout`/`proxy_send_timeout`, 5–3600),
`bandwidth_kbps` (`limit_rate`, 1–1 000 000 KiB/s **je Verbindung** — eine
Drossel, keine Bremse: `RateLimit` zählt Anfragen, `limit_rate` begrenzt die
Übertragung genau einer Verbindung, deshalb steht es neben der Upload-Grenze
und braucht keine Zone im `http`-Block) und
`rate_limit` (`RateLimit{rps,burst,conns}`). Eine NULL-Spalte oder kaputtes JSON
fällt auf die Vorgaben zurück: eine Site muss auch nach einer misslungenen
Migration bearbeitbar bleiben.

**Rate-Limits und die `http`-Ebene.** `limit_req` gehört in den `server`-Block,
die **Zone** (`limit_req_zone`) aber in `http` — und den besitzt das
Distributionspaket. `paneld` schreibt deshalb nie in `nginx.conf`, sondern legt
je Site ein Fragment `<root>/limits/<slug>.conf` mit den beiden
`limit_*_zone`-Zeilen ab und generiert daraus `conf.d/kodimans-limits.conf`,
die dort geladen wird, wo das Paket `conf.d` schon einbindet
(`/etc/nginx/conf.d` in Produktion, `<conf>/conf.d` in der Sandbox; die
Sandbox-Root-Conf schreibt das Panel selbst und bekommt das `include` mit).
Zonen heißen `kodimans_<slug>_req`/`_conn`: eine Zone trägt genau eine Rate,
zwei Sites dürfen sie also nicht teilen. `SiteRemove` löscht das Fragment mit,
und weil `apply` die Datei **vor** `nginx -t` schreibt, merkt sich der Aufruf
den vorherigen Inhalt und stellt ihn bei einem Fehlschlag byteweise zurück.

**Pfadregeln.** `SiteSpec::routes` (eine eigene Spalte `sites.proxy_routes`,
Migration 0011) rendert je Regel ein `location <pfad>` **vor** dem Catch-all:
nginx wählt den längsten passenden Prefix, die Reihenfolge in der Datei
dokumentiert also nur die Absicht. `proxy_pass` trägt keinen URI-Teil, damit der
Pfad beim Upstream ankommt; Header, WebSocket-Upgrade und Timeouts sind
dieselben wie beim Hauptziel (`proxy_location`). Ein Path muss mit `/` beginnen
und enden — sonst würde `/api` auch `/apix` fangen.

**Website-Schutz (`Protection`).** Drei Kategorien, jede ein Schalter in
`VhostOptions.protection` (`Option`, damit „nichts an“ und „Feld fehlt“ derselbe
Vhost sind):

| Schalter | Rendering | Antwort |
| --- | --- | --- |
| `methods` | `if ($request_method !~ ^(GET\|HEAD\|POST\|OPTIONS)$)` | `405` |
| `guard_paths` | `location ~* /(?:wp-config\.php\|.*\.(?:sql\|bak\|old\|orig\|swp\|zip\|tar\.gz\|tgz))$` | `403` |
| `block_scanners` | `map $http_user_agent $kodimans_scanner_<slug>` + `if ($…)` | `403` |

`if` wird ausschließlich mit `return` benutzt (Rewrite-Phase, kein
Dateizugriff). Die `map`-Definition ist ein `http`-Kontext und reist deshalb im
bestehenden Fragment `<root>/limits/<slug>.conf` mit; `sync_limit_zones`
schreibt es, wenn `block_scanners` an ist, und löscht das Fragment, wenn weder
Limit noch Schutz übrig ist. Kein Freitext-Regex, keine externe Regelliste,
kein ModSecurity — und bewusst keine globale Referrer-Sperre (das leistet
`hotlink` für Assets). `444` wäre kürzer, hinterlässt aber keine Log-Zeile und
damit keinen Anhaltspunkt bei einem Fehlalarm.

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

### Verlauf (`Request::MetricsHistory`)

`SystemStats` ist ein Blitzlicht. Für den Verlauf schreibt `paneld` jede Minute
einen Messpunkt (`panel_system::monitor::collect`) und hält dreißig Tage in
`<root>/metrics.log`:

* **Datei statt Datenbank.** Eine Zeile je Minute ist 1 440 Zeilen am Tag und
  43 200 im Aufbewahrungsfenster — rund 2 MiB. Gelesen wird per Zeilenfilter;
  ein linearer Scan von 2 MiB ist billiger als der Socket-Rundlauf, durch den
  die Antwort ohnehin muss. SQLite hätte in `paneld` einen C-Build und ein
  Schema zu migrieren bedeutet, für eine Abfrage, die ein Filter ist.
* **Zeilenformat** `ts load cpu mem_used mem_total disk_used disk_total`, `-`
  für unbekannt. Kein Header, feste Feldzahl: ein Parser, der eine kaputte
  Zeile überspringt statt die ganze Seite scheitern zu lassen.
* **Prunen per Rewrite**: `<datei>.tmp` schreiben, dann `rename` — ein Leser
  sieht die alte oder die neue Datei, nie eine halbe. Läuft stündlich im
  Sampler, nicht bei jedem Aufruf.
* **Aggregation im Daemon**: `monitor::buckets` mittelt auf höchstens 360
  Punkte je Graph (bei 1 h bleibt es bei Minutenwerten, bei 30 Tagen sind es
  Zweistundenschnitte). Leere Eimer fehlen — ein Ausfall bleibt eine Lücke und
  wird nicht als Nullinie gezeichnet.
* **Alarme** sind reine Funktionen über die letzten drei Messungen:
  `open_notices` öffnet `cpu-high`/`memory-high`/`load-high`, `cleared_topics`
  schließt sie erst unterhalb der Grenze minus fünf Prozentpunkte (Hysterese;
  sonst flattert ein Host an der Grenze). Die Last wird pro Kern gemessen. Der
  Sampler legt die Topics in `DaemonState::events`, der bestehende
  Zehn-Minuten-Scan versendet sie über `notify` — ein Versandweg, ein Zustand.

Die Seite `/monitoring` ist serverseitig gerendert: vier `<polyline>`-Graphen
mit gestrichelter Grenzlinie, KPI-Karten und eine Tabelle der letzten 30
Minuten. Das Zeitfenster ist eine Whitelist (`1|24|168|720` Stunden).

Warnkacheln entstehen im Web-Layer aus drei Quellen: `warnings` der Diagnose
(Sites im Status `error`, fehlende Pfade), `CertificateList` (≤ 30 Tage, auch
abgelaufene) und `BackupList` (jüngste Kopie > 48 h alt, oder gar keine).
Jeder Call ist best effort — ein Fehler lässt die Kachel weg, statt die Seite
zu ersetzen.

`limit_req` steht bewusst **nicht** im Vhost: `limit_req_zone` gehört in den
`http`-Block, und den besitzt in Produktion `/etc/nginx/nginx.conf`, nicht das
Panel. Die Anleitung dort (`docs/INSTALL-UBUNTU.md`, Abschnitt 4.4) zeigt die
Bremse vor dem Login der UI; für Sites ist sie eine Host-Entscheidung.

**Erreichbarkeit ist ein Cache, kein Graph.** `crates/paneld/src/uptime.rs`
prüft in einem eigenen Thread (`spawn`, 20 s nach dem Start, dann alle 60 s)
je Site `http://127.0.0.1:<port>/` mit `Host: <domain>` und je Unit des
Dienst-Katalogs `systemctl is-failed`. Das Ergebnis liegt als
`Mutex<uptime::Health>` in `DaemonState`; `Request::Uptime` liest ihn nur aus.
Kein Request-Pfad öffnet je einen Socket zu einer Site — eine Seite, die auf
einen hängenden Upstream wartet, wäre der Fehler, den sie melden soll. Je Lauf
werden höchstens acht Sites geprüft (Round-Robin-Cursor), damit ein Timeout
nicht den ganzen Lauf verlängert. `UptimeState` ist dreiwertig (`up`, `pending`,
`down`): `pending` heißt „noch nicht geprüft“ und wird auf beiden Seiten als
solches beschriftet, nie als „erreichbar“. Erreichbarkeit ist bewusst
**orthogonal** zum nginx-Zustand:
„geladen“ sagt nichts darüber, ob die Site antwortet (ein 502 ist geladen).
Einen Verlauf gibt es in V1 nicht; `metrics.log` bleibt der einzige Zeitreihen-
Speicher, und der kennt Sites nicht.

## Benachrichtigungen

`panel_system::notify` ist die halbe Seite, die nicht die Oberfläche ist: Wer
nicht hinsieht, erfährt von einem vollen Speicher nichts. `paneld` scannt alle
zehn Minuten (`crates/paneld/src/alerts.rs`) Backup-Alter, Zertifikate,
Speicherplatz, Firewall-Zustand, ACME-Fehler, die Cron-Zustände je Job sowie den
Erreichbarkeits-Cache (`site-down:<slug>` ab drei Fehlschlägen,
`unit-failed:<unit>` aus `systemctl is-failed`) und vergleicht das Ergebnis mit
dem Zustand in `<root>/notify.json`. Seit Welle 17 kommt `quota:<slug>` dazu:
der Scan liest die Kontingent-Datei und die gespeicherte Historie, summiert den
Kalendermonat und warnt ab 80 %, kritisch ab 100 % — ein Thema je Site, damit
der Monatsanfang (die Summe fällt auf null) genau eine Meldung aufhebt.
Seit Welle 18 kommt `backup-probe` dazu: kritisch, wenn die wöchentliche
Restore-Probe Befunde hatte, Warnung, wenn der letzte Lauf älter als acht Tage
ist. Ein leeres Backup-Verzeichnis bleibt bei `backup-missing` — zwei Meldungen
für denselben Zustand würden nur beide ungelesen lassen.

Die Buchhaltung ist pro **Thema**, nicht pro Lauf: ein neues Thema wird einmal
gemeldet (ab `notify_min_level`), ein verschwundenes einmal als erledigt. Ohne
diesen Vergleich ergäbe ein voller Speicher 144 Mails am Tag und würde nach
einer Woche gefiltert. Nach einer fehlgeschlagenen Zustellung wird das Thema
*nicht* als gemeldet vermerkt — der nächste Lauf versucht es erneut.

Zustellung ist ein Prozess, keine Bibliothek: `sendmail -t` (Header im Body),
`curl --data-binary @-` für den Webhook und `curl --data-urlencode text@-` für
**Telegram** (`chat_id` + `text` als Formularfelder; der Bot-Token steckt in der
URL, deshalb ersetzt jede Fehlermeldung ihn durch `<token>`). Alle drei Pfade
sind konfigurierbar und in Tests durch Stubs ersetzt; ein kaputter Kanal macht
höchstens die Benachrichtigung kaputt, nie den Daemon. Die Weboberfläche liest
`notify.json` direkt (der Daemon hält beim Senden keinen Lock, den die
Statusseite braucht) und bietet einen auditierten Testknopf.

**SMTP ohne MTA.** Mit `notify_smtp_bin` + `notify_smtp_account` geht dieselbe
Nachricht über `msmtp -a <account> -t` statt über `sendmail`: dieselbe Kopfzeilen
(`To:`, `Subject:`, `Content-Type: text/plain`), dieselbe Pipe auf stdin, nur ein
anderes Binary. Der Grund ist die Credential-Frage — Host, Benutzer und Passwort
stehen in `/etc/msmtprc` (`0600 root`), `panel.toml` (für die UI lesbar) nennt
nur den Kontonamen, und das Panel liest die Datei nie. Die beiden Schlüssel
gelten nur zusammen (`validate` verweigert eine Hälfte), und der Kontoname wird
vor dem Start geprüft: `msmtp -a` liest ihn aus argv, ein führendes `-` wäre
eine Option. Ohne die beiden Schlüssel bleibt `sendmail` der Weg — eine
bestehende Installation ändert sich nicht, weil das Panel einen Kanal
dazugelernt hat.

**Abos je Ereignisklasse.** `EventClass::{Certificate, Backup, Monitor, Site,
Access, Other}` wird aus dem Thema abgeleitet (`cert:<slug>` → Certificate,
`backup-*` → Backup, `disk`/`cpu-high` → Monitor, `site-*`/`deploy-*` → Site,
`login-*`/`fail2ban-*` → Access, `unit-failed:<unit>` → Other).
`notify_events` leer heißt „alles“; eine
nicht abonnierte Klasse wird schon in `plan` verworfen, damit sie nicht als
gemeldet gilt und später nachgeliefert wird. `Other` geht **immer** raus: eine
Meldung, die das Panel nicht einordnen kann, darf nicht die sein, die
verschwindet.

**Ohne Neustart.** `/notifications` rendert die Schlüssel über
`panel_system::NotifySettings` in das `panel.toml`-Dokument (Kommentare bleiben),
schickt das Ergebnis als `Request::ConfigWrite` an den Daemon und danach
`Request::NotifyReload`; der Daemon baut nur den `Notifier` neu, nicht die
übrige `Config` — nginx-Pfade, Ports und Socket sind unter laufenden Anfragen
nicht tauschbar. Der Zustand in `notify.json` bleibt, ein Reload meldet ein
offenes Thema also nicht erneut. Ist der Daemon nicht erreichbar, bleibt die
Datei unverändert und die Seite sagt das, statt `stored` zu melden.

## Panel-Einstellungen

`/settings` ist die einzige Stelle, an der `panel.toml` aus der Oberfläche
geändert wird — geschrieben wird sie aber nicht von der UI. `panel-web` läuft als
`panelweb`, und `ProtectSystem=strict` macht `/etc` für diese Unit read-only;
`/etc/kodimans` in ihre `ReadWritePaths` aufzunehmen wäre der falsche Weg, weil
ein kompromittiertes Frontend dann `profile`, `root`, `sites_enabled` oder
`php_etc` umlenken könnte — Werte, die der Daemon beim nächsten Start als root
auflöst. Deshalb rendert `panel-web` das Dokument (`Settings::render`) und
schickt es als `Request::ConfigWrite` an `paneld`; nur `paneld.service` darf
`/etc/kodimans` schreiben. 0.2.x hatte es umgekehrt, und jeder Speichervorgang
auf einem echten Host endete mit „I/O error on
/etc/kodimans/panel.toml.tmp: Read-only file system (os error 30)“.

`panel_system::settings` bearbeitet `panel.toml` mit `toml_edit`: nur die
verwalteten Schlüssel werden gesetzt oder entfernt, Kommentare und fremde
Schlüssel bleiben stehen. Der Daemon prüft das zugesandte Dokument vor dem
Schreiben (`write_config` lehnt ab, was ohne `profile` auf `local-nginx`
zurückfiele) und schreibt atomar (`<datei>.toml.tmp` + `rename`, Modus `0640`).
Jeder Wert wird vor dem Schreiben *und* beim nächsten `Config::load` geprüft;
ein handgeschriebener Unsinn in der Datei wird damit nicht zur Laufzeit zum
Rätsel.

Drei Werte wirken sofort, weil sie in `AppState.policy` (`RwLock<Policy>`)
liegen: die Sitzungsdauer (Cookie-`Max-Age` und `sessions.expires_at`), die
Passwort-Mindestlänge (`panel_core::validate_password_with`; die harte
Untergrenze 8 und die Wortliste bleiben) und der Adressfilter. `listen`,
`audit_keep_days` und `timezone` brauchen einen Neustart — die Seite schreibt
das an jedes Feld, statt es zu verschweigen; `TZ` und `tzset()` werden beim
Start gesetzt.

Der **Adressfilter** ist eine Middleware, keine Prüfung in `guard_*`: auch
`/login` und jede Leseseite sind ohne Sitzung erreichbar. Eine leere Liste
erlaubt alles; ist eine gesetzt, wird eine unbekannte Peer-Adresse abgelehnt
(„konnte ich nicht lesen“ darf nicht „erlaubt“ heißen). `/healthz` bleibt offen,
weil ein Proxy auf demselben Host aus Loopback prüft — genau der Adresse, die
ein externer Filter ausschließt. `/brand/` (das Maskottchen) bleibt aus dem
umgekehrten Grund offen: die Hinweisseite des Filters trägt es im Kopf, und ein
abgewiesenes Bild würde dort nur als kaputtes Bild erscheinen; das Bild selbst
ist eine Konstante im Binary und sagt nichts, was die Seite nicht im Klartext
sagt (siehe [`SECURITY.md`](SECURITY.md), „Antwort-Header des Panels“).

## API-Tokens

Ein Token ist ein zweiter Weg, dieselben Rechte zu bekommen — ohne das
Panel-Passwort in ein Skript zu schreiben. Migration 0008 legt
`api_tokens` an; gespeichert ist nur der **SHA-256** des Geheimnisses, der Token
selbst (`kp_` + 256 Bit) erscheint genau einmal in der Antwort, die ihn erzeugt.
Ein verlorener Token wird ersetzt, nie wiederhergestellt.

`state::session` liest zuerst `Authorization: Bearer` und dann das Cookie; der
Header gewinnt, damit ein Client nicht versehentlich mit gemischten Rechten
läuft. Die Sitzung trägt `Option<TokenAuth>` mit ihren Scopes, und `can_write`
/`is_admin` prüfen Scope **und** Rolle — ein `admin`-Scope auf dem Token eines
`viewer`-Kontos bleibt ein `viewer`. Beim Anlegen klemmt `Scope::ceiling(role)`
die Auswahl (`read` ist immer dabei); die Laufzeit ist optional.

CSRF entfällt für Bearer-Aufrufe: ein Token wird explizit mitgeschickt, keine
fremde Seite kann es für einen Browser unterschieben. Unbekannte, abgelaufene
und widerrufene Tokens antworten einem Maschinen-Client mit `401` statt mit
einem Redirect auf eine HTML-Anmeldung, die er nicht befolgen kann.
`last_used_at` wird bei jedem Aufruf gestempelt, damit ein vergessener Token
auffällt; Admins sehen alle Tokens und können fremde widerrufen.

## Projekte (Node, Python, Go)

Eine Site kann eine Anwendung sein. `panel_core::AppProject` beschreibt sie —
Laufzeit, Version, Startbefehl, Umgebung, Port — und liegt als JSON in
`sites.project` (Migration 0010), aus demselben Grund wie `sites.vhost`: ein
Objekt, ein Formular, eine `validate`, die der Daemon erneut ausführt.

`panel_system::project::ProjectInstaller::apply` schreibt
`<units>/kodimans-<slug>.service` atomar, ruft `systemctl daemon-reload`,
`enable` und `restart` und stellt bei einem Fehler die vorherige Datei byte-genau
wieder her. `<units>` ist in Produktion `/etc/systemd/system` (nur dort liest
systemd) und in der Sandbox `<root>/units`; dort wird die Datei geschrieben und
der Bericht sagt `written`, statt einen Reload zu behaupten.

Was in der Unit steht, ist Absicht:

* `WorkingDirectory` ist das aktive Release, `ExecStart` der Befehl des
  Betreibers. `ExecStart` ist keine Shell — systemd zerlegt die Zeile selbst —,
  trotzdem lässt `AppProject::validate` nur druckbares ASCII ohne `%` zu, weil
  `%` ein systemd-Specifier ist und ein Zeilenumbruch eine zweite Direktive wäre.
* `User`/`Group` sind `web_user` (das Release gehört ihm), ohne `web_user` —
  das ist der Dev-Sandbox — `DynamicUser=yes`. Ein dynamischer Benutzer könnte
  ein Release, das nicht world-readable ist, nicht lesen.
* `ProtectSystem=strict` mit `ReadWritePaths=<site_root>`: das Site-Verzeichnis
  ist der einzige Ort, an den die Anwendung schreiben darf. Dazu
  `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectHome`,
  `ProtectKernel*`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`,
  `RestrictNamespaces`, `CapabilityBoundingSet=` (leer),
  `SystemCallFilter=@system-service`.
* `MemoryDenyWriteExecute` fehlt **bewusst**: V8 und PyPy legen ausführbaren
  Speicher an, die Direktive würde jedes Node-Projekt brechen.

`PORT` kommt aus dem Portfeld (1024–65535 — ein Projekt bindet keinen
privilegierten Port); eine zweite Definition über die Umgebung lehnt die
Validierung ab. Der Status (`Request::ProjectStatus`) liest den Port aus der
gerenderten Datei zurück und probiert ihn: „läuft“ und „antwortet“ sind zwei
verschiedene Aussagen.

**Verdrahtung.** Speichern macht zwei Schritte in dieser Reihenfolge: Unit
(`ProjectApply`), dann Vhost (`SiteApply` mit `SiteKind::ReverseProxy` auf
`127.0.0.1:<port>`). Andersherum stünde ein Vhost auf einen Port, an dem noch
nichts lauscht. Scheitert der zweite Schritt, bleibt das Projekt gespeichert,
die Site steht auf `error` und die Seite sagt, welche Hälfte fehlt. Jeder Deploy
(`DeployCommit`, `GitPull`, `SiteRestore`) startet die Unit neu, und `SiteRemove`
löscht sie mit — eine Unit, die ihre Site überlebt, würde ein Programm ohne
Release weiterstarten.

## Container (Docker)

`/docker` ist bewusst Beiwerk: auf einem Webhosting-Panel laufen die Sites in
nginx, nicht in Containern. Was die Seite kann, ist wenig und absichtlich so:

* **Lesen.** `docker ps -a` mit einer Pipe-getrennten `--format`-Zeile.
  Kaputte Zeilen, Namen außerhalb `[A-Za-z0-9][A-Za-z0-9_.-]*` und IDs, die
  nicht hexadezimal sind, werden übersprungen — ein Container-Name kommt aus
  einem Image und ist damit Fremdeingabe, auch wenn er kein Pfad wird.
* **Log.** `docker logs --tail <n>` für **einen** Container, geöffnet über
  `?id=`; der Daemon klemmt auf 500 Zeilen.
* **Vier Verben.** `start`, `stop`, `restart`, `rm`. Gelöscht wird nur, was
  gestoppt ist: `--force` gibt es nicht, damit ein Doppelklick nicht den
  laufenden Container trifft — der Daemon verweigert ihn, bevor docker
  überhaupt aufgerufen wird. Kein `exec`, kein `run` aus freier Eingabe.
  `reload` gibt es für einen Container nicht und wird abgelehnt.
* **Images.** `docker images` mit derselben Pipe-Form (ID, Repository, Tag,
  Größe, Alter), dazu `pull` und `rmi`. Beide sind Admin-Sache: ein Image
  gehört dem Host, und keine Allowlist grenzt den Docker-Store ein. `rmi` läuft
  **nie** mit `--force` und wird abgelehnt, solange ein Container das Image
  benutzt — ein Container, dessen Image verschwindet, ist eine Seite, die über
  ihren Inhalt lügt. Ein Pull kann Minuten auf eine Registry warten und läuft
  deshalb in einer eigenen transienten Unit (`kodimans-docker-pull-<slug>`,
  `systemd-run --collect`); die Seite liest danach `ActiveState` und den
  Journal-Tail, genau wie `/update` es für `apt-get` tut. Ohne systemd gibt es
  keinen Pull — der Knopf fehlt dann nicht, die Fehlermeldung nennt den Grund.
* **Compose-Stapel.** `docker_stacks` in `panel.toml` beschreibt einen Stapel
  als Liste von Diensten (Name, Image, Tag, Ports, Container-Pfade, `KEY=value`).
  Die `docker-compose.yml` **erzeugt** der Daemon daraus unter
  `<root>/compose/<stapel>/docker-compose.yml`; ein YAML-Dokument aus dem
  Browser gibt es nicht, weil jede Zeile davon (`privileged`,
  `network_mode: host`, `cap_add`, Bind-Mounts) ein Weg zu root ist. Die
  Werte laufen durch dieselben Prüfungen wie eine Vorlage, die Host-Seite
  eines Verzeichnisses ist relativ (`./<dienst>/<n>`) und entsteht vorher. Die
  drei Verben sind `up -d`, `down` (Volumes bleiben) und `restart`; jeder Lauf
  geht als `kodimans-compose-<stapel>` an `systemd-run`, weil `up` Images
  ziehen darf. Vor dem Start prüft `docker compose config --quiet` die
  erzeugte Datei — ein Handedit wird zur Meldung, nicht zu einem halb
  gestarteten Stapel. Fehlt das Compose-Plugin (auf Debian
  `docker-compose-v2`), sagt die Karte das und bietet keine Knöpfe.
* **Anlegen aus einer Vorlage.** Es gibt zwei Quellen, einen Weg: eine
  `[[docker_templates]]`-Zeile in `panel.toml` und den Katalog, den das Panel
  mitbringt (`panel-system::catalog`: nginx, redis, adminer, whoami). Beide
  beschreiben Image, Tag, Ports, Umgebung und Container-Pfade; das Formular
  sendet nur Vorlage, Name und Tag (`DockerCreate`). Kein Feld der Seite kann
  ein Image oder einen Host-Pfad setzen: Ports müssen an `127.0.0.1` binden, und
  die Host-Seite eines Verzeichnisses leitet `paneld` aus dem Containernamen ab
  (`<root>/docker/<name>/<n>`, angelegt vor `docker run`). Bleibt der Name leer,
  leitet der Daemon `<präfix><vorlage>-1` ab und zählt bis zur ersten freien
  Nummer — geprüft, bevor ein Verzeichnis entsteht. Eine konfigurierte Vorlage
  gewinnt gegen den Katalog-Eintrag desselben Namens; der Katalog enthält nur
  zustandslose Images ohne Zugangsdaten (Datenbanken brauchen ein Passwort und
  gehören in `panel.toml`). Die Vorlagen prüft `Config::validate` beim Start;
  der Katalog ist Code, also prüft ihn `cargo test` mit denselben Funktionen —
  eine Vorlage oder ein Katalog-Eintrag, den docker ablehnen würde, wäre ein
  Knopf, der immer scheitert.
* **Allowlist.** Adressierbar ist nur, was in der aktuellen `ps`-Liste steht
  **und** dessen Name mit einem Präfix aus `docker_allowed_prefixes` beginnt.
  Ohne Präfix ist die Seite schreibgeschützt — und ohne Präfix gibt es auch
  keine Vorlagen, weil das Panel den eben erzeugten Container nicht starten
  könnte. Ein veralteter Seitenaufruf kann keinen Container treffen, der nicht
  mehr existiert. Die Adresse ist die 12-stellige Kennung aus `docker ps`, aber
  jeder Präfix davon wird akzeptiert, solange er genau einen Container trifft
  (`panelctl docker remove` mit der 64-stelligen ID aus `docker inspect` ist
  derselbe Aufruf); mehrdeutige Eingaben werden abgelehnt statt geraten.

Ein fehlender Daemon (oder ein falscher `docker_bin`) ist ein Zustand:
`available: false` plus die Meldung von docker, keine Ausnahme. Die Seite zeigt
dann den Hinweis statt einer leeren Tabelle, und `/services` bleibt der Ort für
den Dienst selbst.

Das Panel **hängt nicht von Docker ab**: die `.deb` nennt es nicht, `postinst`
fasst es nicht an, und ohne Daemon zeigt `/docker` nur einen Hinweis. Wer den
Daemon will, kann ihn über `/update` installieren (`docker.io`, oder `docker-ce`
aus Dockers Repository, wenn es eingetragen ist) — das ist ein Knopf mit
Bestätigung, kein Automatismus beim Paket-Upgrade. Zwei Dinge, die dabei leicht
übersehen werden: `docker.sock` ist root-äquivalent (siehe `SECURITY.md`), und
veröffentlichte Ports schreibt Docker in die eigene iptables-Kette — an `ufw`
vorbei.

**Auslastung und Inventar sind Zugaben, keine Voraussetzung.** `report()` fragt
nach `ps` und `images` zusätzlich `docker stats --no-stream`, `docker volume ls`
und `docker network ls`. Jeder dieser drei Aufrufe darf scheitern, ohne dass die
Seite scheitert: der Fehler wird zu einem Satz in `inventory_note`, die
Container-Liste bleibt stehen. `--no-stream` ist der teuerste Aufruf
(ungefähr eine Sekunde, weil docker zwei Messpunkte braucht) und wird deshalb
nur für die Container-Tabelle verwendet; ein gestoppter Container hat keinen
Messpunkt und zeigt `—`. Volumes und Netzwerke sind auf `MAX_INVENTORY = 50`
gekappt — ein Host mit 400 Volumes bekommt eine Zahl, keine 400 Tabellenzeilen.

**Speicherbelegung (`docker system df`).** Die Karte liest die *Tabelle* des
Befehls, nicht `--format`: das Flag gibt es für `system df` erst ab Docker 25,
und die Tabelle druckt seit 1.x dieselben vier Zeilen. Gelesen wird von rechts
(`TOTAL`, `ACTIVE`, `SIZE`, `RECLAIMABLE`, davor der Typ), weil nur `TYPE`
Leerzeichen enthält (`Local Volumes`, `Build Cache`); die Prozent-Angabe wird in
beiden Formen akzeptiert (`800MB (66%)` und eine eigene Spalte). Größen bleiben
dockers Strings — sie in Bytes umzurechnen würde eine Genauigkeit erfinden, die
der Befehl nicht hat. Die Karte hat **keinen** Prune-Knopf: `docker system prune`
löscht jedes Image, das kein Container benutzt, und das ist eine Entscheidung,
keine Aufräumgeste. `panelctl docker df` und `verify-vm.sh` drucken dieselben
Zeilen.

**Registry-Anmeldungen (41).** Das Panel speichert kein Registry-Passwort. Die
Seite zeigt die Server aus `<docker config dir>/config.json` (nur den Namen und
„hat Zugangsdaten“ — das `auth`-Feld ist `base64(user:password)` und wird nie
gelesen) und schickt das Formular an `docker login --username … \
--password-stdin`; das Passwort reist über stdin, nicht über die Kommandozeile,
und landet ausschließlich in dockers eigener Datei (`0600`). Ein zweiter
Speicherort wäre ein neues Geheimnis mit eigener Rotation — genau das vermeidet
dieser Zuschnitt. `docker logout <server>` entfernt den Eintrag wieder. Nutzt
der Host einen `credsStore`/`credHelpers`, sagt die Seite das, weil die Liste
dann unvollständig aussieht, obwohl die Anmeldungen funktionieren.

**`daemon.json` (42) ist die eine Ausnahme mit Neustart.** Die Datei entscheidet
über jeden Container auf dem Host, also gilt ein Wartungsfenster-Muster statt
„schreiben und hoffen“: `panel_system::dockerdaemon` liest die Datei, merged nur
die modellierten Schlüssel (fremde Schlüssel und fremde `log-opts` bleiben, und
die Seite nennt sie), schreibt über `…tmp` + `rename`, startet
`systemctl restart docker` und fragt `docker version`. Antwortet der Daemon
nicht, wird die vorherige Datei zurückgeschrieben und erneut gestartet — ohne
diesen Schritt bräuchte ein Tippfehler Konsolenzugang, weil `dockerd` mit einer
kaputten Datei nicht mehr startet. Ohne Änderung passiert nichts: ein Neustart
ohne Grund stoppt nur Container. Der CLI-Befehl `panelctl docker daemon` liest
nur, weil Speichern alle Container trifft und die Warnung dazugehört.

Geschrieben wird in diesem Bereich sonst **nichts**: `docker volume rm`/`prune`
löscht Daten, die danach keine Seite mehr zeigen kann. Das bleibt der Shell.

## Paket-Updates (`/update`)

Zwei Dinge altern auf einem Panel-Host: das Panel selbst und — wenn es läuft —
Docker. `/update` zeigt für beide die installierte Version und den Kandidaten
von apt (`apt-cache policy`) und startet das Upgrade auf Knopfdruck. Drei
Entscheidungen prägen `panel_system::update`:

* **Der Lauf ist abgekoppelt.** `apt-get install kodimans-panel` startet
  `paneld` aus seinem Maintainer-Skript neu. Ein synchroner Aufruf würde von
  genau dem Upgrade beendet, das er angefordert hat, und die Seite zeigte einen
  abgebrochenen Request statt ein Ergebnis. `Updater::start` übergibt den Befehl
  deshalb an `systemd-run` (transiente Unit `kodimans-update-panel` bzw.
  `kodimans-update-docker`) und antwortet sofort; die Seite liest danach
  `ActiveState` der Unit und den Journal-Tail (`journalctl -u`). Die Unit landet
  in `system.slice`, nicht unter `paneld.service` — sonst risse der Neustart des
  Daemons sie mit, und `KillMode=mixed` würde genau den Lauf beenden, der den
  Neustart ausgelöst hat. Die Unit läuft mit `--collect`, damit keine
  Unit-Leichen bleiben — das Journal behält den Namen, also bleibt der letzte
  Lauf lesbar.
* **Nichts aus dem Browser erreicht apt.** `target` ist `panel` oder `docker`
  (geschlossene Liste, im Daemon erneut geprüft); Paketnamen, Flags und
  Unit-Namen sind Konstanten. `kodimans-panel` wird mit `--only-upgrade`
  aktualisiert (ein Update-Knopf darf kein verstecktes „installiere mich“ sein),
  Docker mit einem normalen `install -y` — dort *ist* die Installation das Ziel.
* **Der Index wird bewusst aufgefrischt.** `apt-cache policy` antwortet aus den
  Listen, die `apt-get update` zuletzt geschrieben hat. Listen von vor einer
  Woche heißen: die Seite zeigt eine Version, die es nicht mehr gibt, und
  verschweigt die, die es gibt. Deshalb läuft `apt-get update` als
  `ExecStartPre` in jeder Update-Unit — ein `--property=ExecStartPre=…` mit
  einem Argumentvektor, weiter ohne Shell — und `Updater::refresh`
  (`Request::UpdateRefresh`, Knopf „Index aktualisieren“, `panelctl update
  refresh`) tut nichts anderes: eine eigene transiente Unit
  `kodimans-update-index`, die keine Installation anstößt. Ohne diesen Weg
  bliebe der Fall „nichts wird angeboten, obwohl es etwas gibt“ eine Sackgasse,
  weil ohne Angebot auch kein Knopf erscheint. Läuft schon ein Lauf, lehnen
  Refresh und Upgrade einander ab, statt um den dpkg-Lock zu konkurrieren.

Docker ist der Sonderfall: ein Host mit Dockers eigenem Repository hat
`docker-ce`, alle anderen `docker.io`, und beide Pakete stellen
`/usr/bin/docker` bereit. `Target::state` nimmt deshalb das **installierte**
Paket und fällt nur dann auf „installierbar“ zurück, wenn keines installiert
ist — sonst legte das Panel das zweite Paket über das erste.

apt läuft non-interaktiv (`DEBIAN_FRONTEND=noninteractive`,
`NEEDRESTART_MODE=a`, `APT_LISTCHANGES_FRONTEND=none`) und wartet bis zu 120
Sekunden auf den dpkg-Lock, weil `unattended-upgrades` ihn morgens hält. Läuft
bereits eine Unit, wird ein zweiter Start abgelehnt; ist das Ziel aktuell, sagt
die Seite das, statt apt sinnlos zu starten. Ein Host ohne `apt-get` ist ein
Zustand (`available: false` plus Hinweis), kein Fehler.

Dieselben drei Anfragen (`UpdateStatus`, `UpdateStart`, `UpdateRefresh`) gehen
auch über die Konsole: `panelctl update status`, `panelctl update start
panel|docker`, `panelctl update refresh`. Das ist
kein zweiter Weg an der Prüfung vorbei — es sind dieselben IPC-Aufrufe, die die
Seite auslöst (Prüfungen, Ablehnungen und Unit-Anlage eingeschlossen), nur ohne
Browsersitzung. Der Nachweis auf der Test-VM läuft so, weil dort niemand ein
Passwort in ein Formular tippt und ein Passwort-Reset ein Konto anfassen würde.

## Remote-Backups

Ein Backup, das nur auf der Maschine liegt, die es schützt, ist keines.
`/backups/remote` kopiert das lokale Backup-Verzeichnis auf einen zweiten Host —
über **`rclone`**, nicht über einen eigenen S3-Client. `rclone` spricht S3,
SFTP, WebDAV und ein Dutzend weiterer Backends, wiederholt Fehlversuche selbst
und wird vom Betreiber in `rclone.conf` konfiguriert. `panel.toml` trägt nur das
Ziel (`remote_backup_target`, `remote:pfad`), die Aufbewahrung
(`remote_backup_keep`, 1–365, Vorgabe 7) und den Pfad zum Binary. Credentials
stehen nie in `panel.toml` und damit nie in einem Panel-Backup.

Was das Panel selbst besitzt, ist der Teil, der root und das lokale Verzeichnis
braucht:

* **Ziel validieren.** Kein Leerzeichen, kein Steuerzeichen, kein `..` als
  Pfadkomponente, kein führendes `-` (das wäre eine Option). Das Ziel wird als
  *ein* Argument übergeben; die Prüfung verhindert trotzdem, dass ein Tippfehler
  in `panel.toml` beim nächsten Lauf zum Rätsel wird.
* **Dateinamen sind keine Pfade.** Nur `[A-Za-z0-9._-]`, kein führender Punkt,
  höchstens 128 Zeichen — und für `download`/`delete` zusätzlich das Muster,
  das das Panel selbst vergibt (`panel-…`, `paneld-etc-…`, `nginx-sites-…`,
  `www-…`). Ein Name aus einem fremden Bucket kann so nicht zu einem Pfad
  werden.
* **Erst kopieren, dann prunen.** `RemoteBackupUpload` nimmt die neueste lokale
  Kopie, lädt sie hoch und wendet danach die Aufbewahrung an. Schlüge der Upload
  fehl, wäre nichts gelöscht.
* **Fremdes bleibt liegen.** Gepruned werden nur Dateien mit dem Panel-Muster;
  ein geteiltes Prefix (`s3:bucket/kodimans`) kann auch etwas anderes enthalten,
  und „alles im Prefix löschen“ wäre ein Unfall.
* **Download landet lokal.** `RemoteBackupDownload` legt die Kopie in das lokale
  Backup-Verzeichnis; von dort greift der bestehende `SiteRestore`-Weg. Das
  Panel baut keine zweite Wiederherstellung.

### Verschlüsselung vor dem Upload (`age`)

Die Kopien enthalten die Sitzungstabelle, die Passwort-Hashes und die privaten
Schlüssel unter `/etc/paneld`. `rclone` schützt den Transport; die Bytes, die im
Bucket liegen, schützt es nicht. `panel_system::backupage` verschlüsselt deshalb
**die Datei, die gerade hochgeht** — nicht das Verzeichnis:

```
<backup>/www-2026-12-05.tgz
   └─ age --encrypt --recipient age1… ──► <backup>/.upload/www-2026-12-05.tgz.age
                                            └─ rclone copyto ──► s3:bucket/…/www-2026-12-05.tgz.age
                                            └─ gelöscht (Erfolg wie Fehler)
```

* **Der Empfänger steht in `panel.toml`** (`[backup] age_recipient`), der private
  Schlüssel bleibt beim Betreiber. Geprüft wird in `Config::validate` **und** vor
  jedem Upload: ein fast richtiger Schlüssel verschlüsselt in einen Schlüssel,
  den niemand hat, und das fällt erst an dem Tag auf, an dem die Kopie gebraucht
  wird. Erlaubt sind nur native `age1…`-Empfänger (62 Zeichen, bech32) — ein
  SSH-Public-Key oder ein `age`-Plugin ist ein anderer Pfad *innerhalb* von `age`
  und geht über ein Wrapper-Skript in `age_bin`.
* **Das Staging liegt im Backup-Verzeichnis**, nicht in `/tmp`: `/tmp` ist meist
  ein tmpfs, und ein `www-*.tgz` ist Gigabytes groß. `backup::list` listet nur
  reguläre Dateien, die `.upload`-Unterebene erscheint also nie auf `/backups`;
  die Datei wird nach dem Upload gelöscht, im Fehlerfall ebenso — ein Chiffrat
  ist eine zweite Kopie derselben Geheimnisse.
* **Kein Rückfall auf Klartext.** Fehlt `age` oder scheitert der Aufruf, wird
  nichts hochgeladen; der Grund steht in `note` neben dem `rclone`-Zustand (beide
  Binaries können gleichzeitig kaputt sein). Ein stiller Klartext-Upload wäre der
  eine Fehler, den niemand bemerkt.
* **Aufbewahrung kennt den Zusatz.** `is_backup_name` akzeptiert `…age`, sonst
  bliebe jede ältere Kopie für immer im Ziel; „lokal, aber nicht auf dem Ziel“
  vergleicht denselben Namen mit und ohne Suffix.
* **Herunterladen entschlüsselt nur mit Schlüssel.** `backup_age_identity` macht
  aus `…age` wieder den Namen, den `SiteRestore` kennt, und löscht das Chiffrat;
  ohne Identität bleibt die Kopie verschlüsselt (`downloaded_encrypted`, Flash
  `downloaded_locked`) — die Seite verspricht dann keinen Restore. Liegt der
  private Schlüssel auf dem Host, gehört er **nicht** unter `/root`: `paneld` hat
  `ProtectHome=yes` und sieht `/root` nicht; `/etc/paneld` mit `0600 root` geht.
* **Lokal bleibt alles Klartext.** Restore-Probe (Welle 18), `restore-host` und
  der Download lesen die lokalen Kopien; eine Probe, die erst entschlüsseln
  müsste, prüfte außerdem das falsche. `0700 root` auf dem Host ist ein anderes
  Versprechen als ein fremder Bucket — deshalb zwei Zustände statt einem.

Der Bericht ist ein Zustand, kein Fehler: ohne Ziel (`configured: false`), ohne
`rclone` oder bei unlesbarem Ziel steht der Grund in `note`, und die Seite
erklärt, welche zwei Schlüssel das ändern. Jede Aktion steht im Audit
(`backup_remote_upload`, `_prune`, `_download`, `_delete`).

## Wiederaufbau des Hosts (`panelctl restore-host`)

`panel_system::hostrestore` beantwortet die Frage, die nach einem verlorenen
Host bleibt: Welche vier Dateien aus `/var/backups/kodimans-panel` gehören
wohin, und in welcher Reihenfolge? `plan` liest nur: pro Art (`panel-*.db`,
`paneld-etc-*.tgz`, `nginx-sites-*.tgz`, `www-*.tgz`) die neueste Datei,
SHA-256 und Ziel; ein fehlender Teil landet in `missing` und macht den Plan
unvollständig (Exit 2, damit ein Skript „kein Backup“ von „Backup kaputt“
unterscheiden kann). `apply` schreibt, und zwar erst, nachdem jede Prüfsumme ein
zweites Mal gestimmt hat — der Abstand zwischen Plan und Apply ist die Lücke, in
der ein `panel-backup`-Lauf die Datei ersetzen könnte.

Ziele kommen aus `Layout`: `config.db_path()` für die Datenbank,
`etc_base()` für die beiden `/etc`-Archive (`/etc/paneld/ssl` → `/etc` in
Production, `<root>` im Sandbox-Profil) und `layout.www`. Vor dem Schreiben
wandern Datenbank, `/etc/paneld`, `/etc/kodimans` und `layout.sites_available`
in ein `vor-restore-<unix>.tgz`; `/var/www` ist ausgenommen, weil es groß ist
und der alte Stand als vorheriges Release jeder Site ohnehin bleibt.

Die Datenbank wird **kopiert**, nicht entpackt (die Kopie ist ein konsistenter
SQLite-Snapshot), und `-wal`/`-shm` werden entfernt: ein altes WAL würde beim
nächsten Öffnen ein Log auf die neue Datei anwenden. Die Archive werden über den
Bestand entpackt — nichts wird gelöscht, eine Datei, die nur auf dem Host
existiert, überlebt. Bei `/etc` bleiben die Dateirechte erhalten (private
Schlüssel sind `0600`), bei `/var/www` nicht (ein Setuid-Bit hat in einem
Web-Root nichts zu suchen). Ein Eintrag mit `..` bricht ab, ein Symlink mit
absolutem Ziel oder `..` wird übersprungen und im Bericht gezählt — das
`current -> releases/<release>` der Sites bleibt also, ein `current ->
/etc/shadow` nicht.

Der Befehl fasst weder Pakete noch Konten noch `panel.toml` an: das ist
Grundsystem. Nach dem Lauf gehören `systemctl restart panel-web paneld` und
`panelctl doctor` dazu, weil der laufende Prozess sonst mit der alten Datenbank
weiterarbeitet.

## SFTP-Konten

`/sites/{slug}/sftp` gibt einer Site Dateizugriff ohne FTP-Daemon: `sshd` ist
schon da, ist auditiert, und sein `Match`-Block ist die einzige Konfiguration,
die ein Betreiber am nächsten Tag auf der Shell wiedererkennt.

Je Konto entsteht ein Systembenutzer `kd_<slug>_<name>` (lange Slugs bekommen
einen FNV-1a-Suffix, weil `LOGIN_NAME_MAX` 32 Zeichen ist), ein Home
`<site_root>/sftp/<name>` und ein `Match`-Block in
`<sshd_config.d>/kodimans-sftp-<slug>.conf`. Das Chroot ist
`<site_root>/sftp` — **nicht** das Release: dort liegen `.env`, Deploy-Keys und
`protect/htpasswd`, und ein SFTP-Konto hat darin nichts zu suchen. Das
Chroot-Verzeichnis gehört root und ist `0755`; sshd verweigert ein Verzeichnis,
in das der eingesperrte Benutzer schreiben kann.

Ein Block sieht so aus:

```
Match User kd_demo_anna
    ChrootDirectory "/var/www/demo/sftp"
    ForceCommand internal-sftp
    AuthorizedKeysFile "/var/www/demo/sftp/anna/.ssh/authorized_keys"
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PermitTTY no
    AllowAgentForwarding no
    AllowTcpForwarding no
    X11Forwarding no
```

**Nur öffentliche Schlüssel.** Ein Passwort müsste durch den IPC-Rahmen und in
`chpasswd`; ein Schlüssel ist eine Textzeile, die man löschen kann.
`authorized_keys` und `.ssh` gehören **root** (`0600`/`0700`) — gehörten sie dem
Konto, könnte es sich einen Schlüssel nachlegen und ein Entfernen überleben.
`PublicKey::parse` akzeptiert nur `TYPE BLOB [COMMENT]`: ein `options`-Feld
davor (`command="…"`) würde aus einem Key eine Remote-Shell machen und wird
verworfen. Höchstens fünf Schlüssel je Konto, zehn Konten je Site.

Die Kontenliste für das neu gerenderte `sshd`-File kommt aus `getent passwd`,
nicht aus dem Request — das System ist die Wahrheit, und eine Datei, die ein
Konto doppelt oder gar nicht nennt, wäre schlimmer als ein fehlgeschlagener
Reload. Danach `systemctl reload ssh` (Fallback `sshd`). Fehlt das `Include`
für `sshd_config.d` oder fehlt `useradd`, ist das ein Zustand:
`available: false` plus Grund, keine Ausnahme.

Entfernen löscht Benutzer, `Match`-Block und `.ssh`; die Dateien im Home bleiben
liegen. Daten zu löschen ist eine eigene Entscheidung, die die Seite dem
Betreiber nicht abnimmt.

## Host-SSH-Einstellungen (`/security/ssh`)

Vier globale Direktiven in `<sshd_dir>/kodimans-ssh.conf`: `Port`,
`PasswordAuthentication`, `PermitRootLogin`, `MaxAuthTries`. `sshd_config`
selbst bleibt unberührt — es gehört dem Paket, und ein Distributions-Update
würde eine Änderung dort überschreiben. Die `Match`-Blöcke der SFTP-Konten
liegen in eigenen Dateien, damit ein globaler Schalter sie nicht verschiebt.

Reihenfolge in [`panel_system::ssh::Ssh::save`]:

1. Werte prüfen (`Port` 1–65535 ohne 80/443, `MaxAuthTries` 1–10).
2. Vorherigen Inhalt lesen; sind die Werte schon gespeichert, endet der Aufruf
   ohne Schreiben, ohne `sshd -t` und ohne Reload.
3. Datei schreiben (`write_atomic`).
4. `sshd -t` über die **gesamte** Konfiguration. Fehler ⇒ alten Inhalt
   zurückschreiben (bzw. die Datei löschen, wenn es keine gab) und den
   sshd-Text als Fehler zurückgeben.
5. `systemctl reload ssh` (bzw. `sshd`); `Ok(false)` auf einem Host ohne Unit.

Die Antwort `SshReport` trägt beide Sichten: `settings` (was das Panel schrieb)
und `effective` (aus `sshd -T`). Sie dürfen sich unterscheiden — eine früher
alphabetisch sortierte Drop-in-Datei der Distribution gewinnt — und die Seite
sagt das. Autorisierten Schlüssel von root werden als Typ und Kommentar gelesen
(`<root>/root-ssh/authorized_keys` in der Sandbox,
`/root/.ssh/authorized_keys` in Produktion), nie als Körper; geschrieben wird
dort nichts. Ein Host ohne `sshd` (Dev, Container) antwortet
`available: false` mit `note`, schreibt die Datei aber trotzdem.

## WordPress light

`/sites/{slug}/wordpress` beantwortet drei Fragen: Läuft hier WordPress, welche
Version, und ist etwas veraltet? Die Antwort kommt aus dem **kanonisierten
aktiven Release** — dieselbe Jail wie der Dateibrowser
(`files::root`), damit ein `current`-Link, der aus dem Site-Verzeichnis zeigt,
verweigert statt verfolgt wird.

Ohne wp-cli ist die Seite ehrlich beschränkt: Version aus
`wp-includes/version.php` (`$wp_version`), `wp-config.php` vorhanden,
Plugin- und Theme-Verzeichnisse (Dateien wie `hello.php` sind keine Plugins,
Namen auf 50 gekürzt, Gesamtzahl vollständig). Über Updates sagt sie dann
nichts, statt „aktuell“ zu behaupten.

**wp-cli ist opt-in** (`wordpress_wp_bin`). Der Grund ist die Ausführung: `wp`
startet PHP aus dem Docroot der Site, als root. Deshalb gilt für jeden Aufruf
`--allow-root --skip-plugins --skip-themes --no-color` (kein Site-Code außer
dem Kern, der geprüft wird), `env_clear()` mit einem festen `PATH`, das
Arbeitsverzeichnis ist das Release, und nach 30 Sekunden wird der Prozess
gekillt. Vier Fragen: `core version`, `core check-update`,
`plugin/theme list --update=available` (JSON, `update_version` zählt — ein
Eintrag ohne Version ist kein Update) und `core verify-checksums`. Dessen
Exit-Code **ist** das Ergebnis: `false` heißt „Kern verändert“, nicht „Aufruf
gescheitert“. Fehlgeschlagene Aufrufe landen als Notiz auf der Seite, der Rest
bleibt sichtbar.

Installiert wird nichts: ein Update schreibt ins Release, und das gehört in
einen Deploy (`SiteRestore` oder ein neues ZIP), damit Rollback und
Besitzrechte denselben Weg gehen wie jede andere Änderung am Docroot.

**Härtung kommt aus dem Preset.** Eine statische Site mit PHP und dem Preset
`wordpress` bekommt beim Rendern vier Regeln (`nginx::wordpress_hardening`):

| Regel | Rendering | Antwort |
| --- | --- | --- |
| XML-RPC | `location = /xmlrpc.php` | `403` |
| Konfiguration | `location = /wp-config.php`, `/readme.html`, `/license.txt` | `403` |
| Uploads | `location ~* ^/wp-content/uploads/.*\.php$` | `403` |
| Login-Bremse | `location = /wp-login.php` + `limit_req zone=kodimans_<slug>_login burst=10 nodelay` | `429` |

Der exakte Match gewinnt gegen `location ~ \.php$` und bringt deshalb den
FastCGI-Block selbst mit (`FASTCGI_PARAMS`, dieselbe Konstante wie
`php_location`). Die Zone definiert `sync_limit_zones` im `http`-Kontext, unter
derselben Bedingung (`needs_login_zone`: statisch, Preset `wordpress`, PHP
gesetzt) — eine Referenz ohne Definition würde `nginx -t` scheitern lassen. Es
gibt **kein** zweites Flag: das Preset ist die Entscheidung, der Vhost die
einzige Quelle, und ein Deploy kann die Regeln nicht überschreiben, weil keine
Datei dazugehört. Ohne PHP bleibt es bei `\.php$` → `404`.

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

**Einblick.** `/databases/{slug}` zeigt zwei Dinge, die der Client beantwortet:
`information_schema.TABLES` (Name, geschätzte Zeilen, Daten- und Indexbytes) und
`information_schema.PROCESSLIST` — **alle** Verbindungen des Servers, nicht nur
die der Site, weil eine blockierte Abfrage meist auf eine Sperre wartet, die
anderswo gehalten wird. Beide Antworten sind auf das Nötige reduziert; der
Parser arbeitet auf dem `--batch`-TSV des Clients und überspringt Zeilen, die er
nicht versteht, statt an ihnen zu scheitern.

**Dump.** `Request::DatabaseDump` ruft `mysqldump --single-transaction
--skip-lock-tables --no-tablespaces` (ein laufender Shop darf nicht für die
Dauer des Dumps sperren) über `database_dump_bin` und gibt das Skript als
UTF-8 zurück; die Web-Schicht macht daraus einen Download (`<db>.sql`). Über
16 MiB antwortet der Daemon mit einer Meldung und dem Shell-Befehl, statt eine
abgeschnittene Datei zu liefern, die wie ein Backup aussieht. Jeder Download
steht als `database_dump` im Audit-Log: „wer hat eine Kopie der Daten gezogen“
ist die Frage, die ein Audit beantworten muss.

**Einspielen.** `Request::DatabaseRestore{site, upload}` setzt voraus, was ein
ZIP-Deploy schon hinterlässt: eine Datei unter `<root>/uploads`, die der Daemon
über `DeployBegin`/`DeployChunk` geschrieben hat. Das Web prüft deshalb das
CSRF-Feld **vor** der Datei — ohne gültiges Token wird kein Byte weitergegeben
— und schickt am Ende `DatabaseRestore` statt `DeployCommit`; der Staging-Pfad
heißt `<id>.upload`, weil ihn beide Wege teilen. Der Daemon importiert nicht
sofort, sondern sichert zuerst: `Runner::dump_to` streamt `mysqldump` in
`<root>/dumps/<db>-restore-<unix>.sql` (`create_new`, Modus `0600` im selben
`open`, damit die Datei nie lesbar ist, bevor sie es sein darf) und löscht die
Datei bei jedem Fehler wieder. Diese Sicherung ist keine Bequemlichkeit, sondern
die Bedingung: ohne Rückweg wird kein Datenbestand ersetzt. Sie läuft bewusst
**nicht** über den 16-MiB-Pfad des Downloads — eine Produktionsdatenbank ist
größer als eine Webseite, und `paneld` ist ein kleiner Root-Daemon, der keine
Gigabytes SQL im Speicher halten soll. Zwei Restores in derselben Sekunde
bekommen ein Suffix (`<…>-2.sql`), weil `create_new` die ältere Kopie nicht
überschreiben darf. Der Import selbst geht über stdin an `mysql <db>`
(Fehlerausgabe auf 2 KiB geklemmt); argv bleibt frei von Daten, weil es in `ps`
für jeden lokalen Benutzer lesbar ist.

**Rechte.** `Request::DatabaseGrants{site}` liest `SHOW GRANTS FOR
'<account>'@'localhost'` und wertet das Ergebnis aus, statt zu glauben, was das
Panel einmal vergeben hat — ein von Hand geändertes Konto ist genau der Fall, für
den die Seite da ist. Gezählt werden nur Zeilen, deren `ON`-Klausel die
Site-Datenbank deckt (`*.*` deckt sie auch, ein fremdes Schema nicht), `USAGE`
heißt „keine Rechte“, `ALL PRIVILEGES` hakt die ganze Liste an. Die Liste selbst
ist ein geschlossenes Enum in `panel_system::database::Privilege`: `TRIGGER`,
`EXECUTE`, `CREATE USER` und `GRANT OPTION` lassen sich damit nicht ausdrücken,
und `REVOKE … ON *.*` ist nicht Teil des Skripts. `DatabaseGrantSave` schreibt in
**einem** Lauf: `GRANT USAGE ON db.*` (legt die Datenbank-Zeile an, die das
folgende `REVOKE` sonst nicht findet), `REVOKE ALL PRIVILEGES ON db.*`,
`GRANT <Liste> ON db.*`, `FLUSH PRIVILEGES`. Ein Zwischenstand „keine Rechte“ kann
so nicht entstehen, eine leere Liste wird abgelehnt statt still alles zu
entziehen, und `create_script` bleibt bei `ALL PRIVILEGES` — eine bestehende Site
darf sich nicht ändern, weil das Panel ein Formular dazugelernt hat.

**Beenden.** `DatabaseProcesses` liefert zu jeder Verbindung auch `INFO` (die
laufende Abfrage; `--batch` maskiert Tabs und Zeilenumbrüche, also bleibt eine
Verbindung eine Zeile) und ein Flag `panel_database`. Das Flag setzt der Daemon
über [`is_panel_database`] — nicht die Seite: `mysql`, `information_schema` und
von Hand angelegte Schemata sind nicht Sache des Panels, und zwei Meinungen
darüber wären eine zu viel. `/databases/{slug}/kill?id=N` ist die Bestätigung
(Abfrage, Dauer, Host, Benutzer) und der **einzige** Weg zu
`Request::DatabaseKill{id}`; die Verbindung wird zweistufig beendet, weil ein
`KILL` nicht zurückzunehmen ist. Der Daemon liest die Prozessliste **erneut**,
bevor er killt: eine ID aus einer Seite von vor zehn Sekunden kann inzwischen
einer anderen Sitzung gehören, und ein `KILL` auf die falsche Verbindung wäre
schlimmer als keiner. Danach geht genau ein `KILL <id>;` an MariaDB — die ID ist
ein `u64` aus der Prozessliste, es gibt nichts zu quoten. Jeder Kill steht als
`database_kill` im Audit-Log.

**Langsame Abfragen.** `/databases/slow` ist die einzige Datenbankseite ohne
Site: eine langsame Abfrage gehört dem Server, und der Operator sucht meistens
die, die *alles* ausbremst. Das Panel besitzt genau **eine** Datei in MariaDBs
Konfigurationsbaum, `<mysql_etc>/conf.d/kodimans-slow.cnf`
(`panel_system::slowlog` rendert sie, `0644`, weil MariaDB sie als eigener
Benutzer liest); `my.cnf` wird nur gelesen, und zwar auf genau eine Frage hin:
Steht dort `!includedir <conf.d>` (oder `!include`)? Wenn nicht, ist das ein
Zustand — `available: false` mit Grund und den drei Pfaden, und die Seite zeigt
**kein** Formular. Ein Schalter, dessen Datei nie gelesen wird, wäre eine Lüge.

Gespeichert wird zweifach, und die Reihenfolge ist die Aussage: erst die Datei
(sie gilt ab dem nächsten Start), dann **ein** `SET GLOBAL`-Skript mit
`slow_query_log` und `long_query_time` (es gilt sofort) — beim Einschalten
zusätzlich `slow_query_log_file`, denn MariaDB öffnet den Pfad beim Setzen und
ein Host ohne Log-Verzeichnis soll das Ausschalten nicht verweigern.
Kein Reload: der würde jede Verbindung jeder Site trennen, und eine
Log-Einstellung ist das nicht wert. Scheitert `SET GLOBAL`, bleibt die Datei
stehen und die Meldung sagt es — der Wert greift dann beim nächsten Start.
`long_query_time` reist als Hundertstel durch die IPC (10–6000, also 0,1–60 s):
eine Fließkommazahl im JSON würde nur Rundungsfragen einladen.

Gelesen wird das **Ende** der Logdatei (letzte 256 KiB, höchstens 20 Einträge):
ein Slow-Log wächst, bis jemand es kürzt, und `paneld` soll nicht so viel
Speicher brauchen, wie eine Site langsam ist. Der Parser erwartet MariaDBs
Format (`# Time:`, `# User@Host:`, `# Query_time:` …, dann das Statement) und
verwirft einen Eintrag ohne Kopf — ein abgeschnittenes Ende der Datei ist der
Normalfall, kein Fehler.

**SQL-Konsole.** `/databases/{slug}/sql` ist die einzige Stelle, an der ein
Browser freien Text an `mysql` gibt, und `paneld` läuft als root — der Guard
(`check_read_only_query`) ist deshalb konservativ und die eigentliche Arbeit
dieses Features:

* genau ein Statement (kein `;` im Text), höchstens 8 KiB,
* keine Kommentare (`/*`, `--`, `#`): sie könnten den Anfang verschleiern, den
  dieser Check liest, während der Server weiterliest,
* **kein Backslash**: der Client interpretiert `\` am Zeilenanfang als
  Client-Kommando, und `\!` startet eine Shell,
* erlaubt sind `SELECT`, `SHOW`, `DESCRIBE`/`DESC`, `EXPLAIN`, `TABLE` und
  `WITH … SELECT` (ein `WITH … DELETE` wird abgelehnt),
* `OUTFILE`/`DUMPFILE` (ein `SELECT`, das Dateien schreibt) und `FOR UPDATE`
  (ein Lesen, das Schreibsperren nimmt) sind verboten.

Die Tokens entstehen mit übersprungenen String-Literalen, damit
`WHERE action = 'delete'` kein `DELETE` ist. Ausgeführt wird
`timeout 10s mysql --batch <db>`; das Statement geht über **stdin**, die
Datenbank über `argv` (ein `SqlId`), die Ausgabe wird bei 200 Zeilen und
128 KiB gekürzt (an der letzten vollen Zeile, `truncated` sagt es). Exit 124
bedeutet „Zeitlimit“, jeder andere Fehler kommt als Meldung des Clients. Die
Seite escapt jede Zelle und lässt `NULL` als `NULL` stehen; der Audit-Eintrag
`database_query` trägt die gekürzte Abfrage (200 Zeichen), nicht das Ergebnis.

## Firewall (`ufw`)

`panel_system::firewall` spricht ausschließlich mit `ufw`; `/etc/ufw/*` wird
weder gelesen noch geschrieben, und die Seite rendert immer, was
`ufw status verbose` gerade sagt — eine Regel von der Konsole erscheint also im
Panel, und eine im Panel hinzugefügte ist nach `ufw delete` wieder weg. Regeln,
die das Modell nicht abbilden kann (Anwendungsprofile, Portlisten,
Weiterleitungen), werden als *nicht verwaltet* gezeigt statt verschluckt.

Zwei Regeln schützen den Betreiber: die Firewall lässt sich nur aktivieren,
solange eine Regel den SSH-Port von überall erlaubt, und die letzte solche Regel
lässt sich nicht löschen, solange die Firewall aktiv ist. Beide Prüfungen lesen
den **Live**-Zustand; für eine ausgeschaltete Firewall, die in `ufw status`
keine Tabelle druckt, kommt `ufw show added` dazu — sonst ließe sich eine von
dieser Seite deaktivierte Firewall nie wieder einschalten.

**Portlos heißt „überall“ (Punkt 43).** `Rule::port` ist `Option<u16>`: ohne
Port gilt die Regel für alle Ports einer Quelle (`ufw deny from 203.0.113.7`),
was eine Adresse in einer Zeile sperrt statt portweise. Ohne Port sind eine
Quelle und „TCP+UDP“ Pflicht — `ufw deny` ohne beides sperrt den ganzen Host,
`ufw allow` ohne beides öffnet ihn; beides ist kein Knopf, den eine Seite
anbieten sollte. Port 0 bleibt ein Fehler. `ufw status` druckt solche Regeln mit
`Anywhere` im Ziel; der Parser erkennt das, die Tabelle schreibt „alle Ports“,
und `ufw delete deny from …` baut dieselbe Zeile wieder ab.

**Ping und Port-Weiterleitung (Punkt 52).** Beides kann `ufw` nicht: `ufw deny
icmp` schreibt in `ufw-user-input`, und diese Kette läuft **nach**
`ufw-before-input`, wo `ufw`'s eigenes ACCEPT für `echo-request` steht — das
Paket verlässt die Kette vorher, die Regel greift nie. DNAT kennt `ufw` gar
nicht. `panel_system::ufwfiles` pflegt deshalb zwei **verwaltete Blöcke** in
`/etc/ufw/before.rules`, zwischen eigenen Markern:

* Der Filter-Teil (ICMP-Politik, `FORWARD`-Erlaubnisse) wird **vor** dem
  Kommentar `# ok icmp codes for INPUT` eingefügt — also vor dem ACCEPT, das er
  überstimmen soll. Fehlt diese Marke, bricht `splice` ab; eine Regel an der
  falschen Stelle wäre schlimmer als keine.
* Der NAT-Teil (`PREROUTING`-DNAT, optional `POSTROUTING`-MASQUERADE) landet in
  einem `*nat`-Abschnitt. Existiert schon einer (Docker, Handarbeit), werden die
  Zeilen **dort** eingefügt; ein zweiter Abschnitt würde die Ketten neu
  deklarieren und fremde Regeln wegwerfen.

Ein leerer Zustand (`Ping erlaubt`, keine Weiterleitung) entfernt beide Blöcke
restlos — die Datei ist dann wieder `ufw`'s Original, was ein Test Zeile für
Zeile prüft. `splice` ist idempotent, `apply` sichert die alte Datei nach
`before.rules.kodimans.bak`, schreibt, ruft `ufw reload` und stellt bei einem
Fehler die alte Datei samt Reload wieder her. `ufw reload` ist der einzige Weg,
der die Datei wirklich benutzt; `ufw allow` würde sie ignorieren.

Bei gesperrtem Ping bleiben `destination-unreachable`, `time-exceeded`,
`parameter-problem` und `echo-reply` erlaubt (der Block wiederholt sie
ausdrücklich) — ohne sie bricht die Pfad-MTU-Erkennung. Weiterleitungen sind
nur `tcp`/`udp`, das Ziel ist eine IPv4-Adresse; Loopback, `0.0.0.0`,
Broadcast, Multicast und Link-Local werden abgelehnt. Letzteres ist kein
Purismus: `169.254.169.254` ist auf jedem Cloud-Server die
Metadaten-Schnittstelle mit Instanz-Rolle und Tokens, und „Port nach innen
weiterleiten“ ist genau der Weg, auf dem sie ins Internet gerät. Für die
Weiterleitung setzt das Panel `net/ipv4/ip_forward=1` in
`/etc/ufw/sysctl.conf` und nimmt es nie zurück (VPN und Docker brauchen es
ebenso; ohne DNAT-Regel leitet es nichts weiter, `DEFAULT_FORWARD_POLICY` bleibt
`DROP`).

## PostgreSQL (zweite Engine, panel-eigen)

`panel_system::pgsql` liest den lokalen PostgreSQL-Cluster **und** legt eigene
Datenbanken an. Die Karte auf `/databases` zeigt Version, Datenbanken,
Eigentümer und Größe des ganzen Clusters — auch, was nicht dem Panel gehört.
Verwaltet wird auf `/databases/postgres`: anlegen (Datenbank, Rolle, `GRANT` in
einem Skript), Passwort wechseln, löschen, Tabellen mit Größen, die Verbindungen
des Clusters und `pg_dump` als Download.

**Panel-eigen heißt: nicht zwingend Site-Ressource.** `site_databases` hängt an
einem Slug, `pg_databases` (Migration 0012) nicht. Eine PostgreSQL-Datenbank
gehört dem Panel, wenn es sie angelegt hat; die Zeile merkt sich Name
(`site_<stamm>`), Rolle (`s_<stamm>`) und das erzeugte Passwort, damit der
Operator es wieder nachlesen kann. Gelöscht wird die Zeile erst, wenn der Daemon
den Drop bestätigt hat — ein fehlgeschlagener Drop versteckt die Datenbank
nicht.

**Seit Welle 24 hat eine Site eine Engine.** `SiteSpec::database_engine`
(`mariadb` als Vorgabe, `postgres`) reist in jedem `SiteApply` mit — der Spec
ist die Grenze zwischen Web und Daemon — und wird in `sites.database_engine`
(Migration 0016) gespeichert; `site_history` hält sie im Snapshot fest, damit
ein Rückschritt die Wahl von damals wiederherstellt. Der Vhost-Renderer liest
das Feld nicht: nginx kennt keine Datenbanken, und ein Wechsel darf eine
laufende Site nicht anfassen. Die Folge steht auf `/databases`: „Datenbank
anlegen“ liest die Engine der Site und schickt entweder `DatabaseCreate`
(MariaDB) oder `PostgresCreateForSite` — dort leitet der Daemon
`site_<stamm>`/`s_<stamm>` aus dem Slug ab (`pgsql::names_for`, `pair`) und
verlangt ein Site-Verzeichnis (`site_exists`), genau wie `database::resolve`.
`pg_databases.site_id` (`REFERENCES sites (id) ON DELETE SET NULL`) ist die
Verbindung zurück: `LEFT JOIN` in beiden Abfragen, Spalte „Site“ auf der
Übersicht, Besitzer auf der Detailseite, und `save_pg_database` hält eine
vorhandene Bindung per `COALESCE` fest. `SET NULL` und nicht `CASCADE`, weil die
Zeile der einzige Beleg ist, dass es die Datenbank gibt — eine gelöschte Site
darf keine Datenbank verstecken, die noch auf dem Cluster liegt. Ein Wechsel der
Engine verschiebt keine Daten: die alte Datenbank bleibt samt Zeile bedienbar
(Passwort, Dump, Restore, Löschen), und der Weg hinüber ist ein Dump und ein
Restore.

Die Namensgrenze steht an **einer** Stelle: `pgsql::pair(database, rolle)`
prüft beide Namen zusammen, `site_<stamm>` gehört zu `s_<stamm>`, sonst nichts.
`tables` und `dump` tragen nur den Datenbanknamen und leiten die Rolle daraus ab,
prüfen das Paar aber genauso. Ein manipulierter Request trifft damit höchstens
die eigene Datenbank — und nur, wenn eine Zeile existiert.

Vier Dinge unterscheiden den Zugriff von dem auf MariaDB:

* **Peer-Authentifizierung.** `psql` verbindet sich über den Unix-Socket, und
  Peer-Auth prüft den **Systembenutzer**: als `root` bekäme das Panel „Peer
  authentication failed“, egal welches Passwort es mitgäbe. Jeder Aufruf läuft
  deshalb über `runuser -u postgres -- psql …` — ohne Shell und ohne Passwort,
  anders als `su`, das hier hängen würde.
* **Namen sind 63 Byte.** PostgreSQL **schneidet** längere Bezeichner ab, statt
  sie abzulehnen; ein `CREATE DATABASE` mit 70 Zeichen legt also eine andere
  Datenbank an, als das Formular anzeigt. `PgId` prüft die Länge, den Zeichensatz
  (`[a-z0-9_]`, Anfang ein Buchstabe) und eine Sperrliste (`postgres`,
  `template0/1`, `public`) — und quotet trotzdem jedes Vorkommen, weil ein
  gültiger Name ein Schlüsselwort sein kann (`user`, `order`). Überlange Eingaben
  werden abgelehnt (`pgsql::ids_for`), nicht stillschweigend gekürzt.
* **Kein `-c`.** SQL geht über **stdin** (`-f -`); ein Skript mit einem
  erzeugten Passwort in `argv` stünde für jeden lokalen Benutzer in `ps`.
  `-X` schaltet `~/.psqlrc` ab (die Datei gehört `postgres` und könnte die
  Ausgabe verändern), `-v ON_ERROR_STOP=1` macht aus dem ersten SQL-Fehler einen
  Exit-Code statt einer halb ausgeführten Datei.
* **`DROP DATABASE` braucht Ruhe.** Eine offene Verbindung lässt den Drop
  scheitern, deshalb beendet `drop_script` vorher die Backends **dieser**
  Datenbank (`pg_terminate_backend` über `pg_stat_activity`, `WITH (FORCE)` gibt
  es erst ab PostgreSQL 13). Danach: `DROP DATABASE`, `DROP OWNED BY` (wirkt nur
  in der Datenbank, in der es läuft), `DROP ROLE` — in dieser Reihenfolge, weil
  eine Rolle, die noch Objekte besitzt, nicht verschwindet.

**Anlegen ist wiederholbar (Welle 25).** PostgreSQL hat kein `CREATE … IF NOT
EXISTS`, und mit `ON_ERROR_STOP=1` wäre der zweite Klick ein 422 — ein halb
angelegter Zustand (Rolle ohne Datenbank, Rolle mit `NOLOGIN`) ließe sich dann
nur über die Shell auflösen. `create_script` fragt deshalb vorher: die Rolle
entsteht nur, wenn `pg_roles` sie nicht kennt, die Datenbank nur, wenn
`pg_database` sie nicht kennt. Beides läuft als `SELECT format(…) WHERE NOT
EXISTS (…) \gexec`: die Anweisung entsteht als **Text**, und `psql` führt die
Zeile aus — ein `DO`-Block ginge nicht, weil `CREATE DATABASE` nicht in einer
Transaktion laufen darf. Danach setzt `ALTER ROLE … WITH LOGIN PASSWORD` in
jedem Fall Login und Passwort; ein zweiter Aufruf ist damit eine Reparatur, und
das Passwort, das die Seite zeigt, gilt. `%I`/`%L` zitieren Name und Passwort,
`pg_databases` schreibt die Zeile ohnehin per `ON CONFLICT … DO UPDATE` —
vorher war nur das Skript nicht so weit.

Der Bericht hat **drei** Zustände, nicht zwei: `available` beschreibt den
Client (`psql`), `reachable` den Server. Ein Host ohne `psql` und ein Host,
dessen Cluster nicht antwortet, brauchen unterschiedliche Ratschläge, und beides
ist ein Zustand mit Begründung in `note` — kein Fehler, der die MariaDB-Seite
mitnehmen dürfte.

**Der Rückweg** (`Request::PostgresRestore`) ist der einzige Weg, auf dem ein
Dump zurückkommt, und er ist absichtlich unbequem: `restore` sichert zuerst
(`Runner::dump_to` → `<dumps>/site_<stamm>-sicherung-<unix>.sql`, `create_new`
mit `0600`, bei Fehler gelöscht — eine halbe Sicherung sieht aus wie eine und
ist keine) und spielt **nur** ein, wenn diese Sicherung gelungen ist. Der Import
läuft über `Runner::import`: `psql` mit dem Skript auf **stdin**, nicht `-f` —
`pg_dump` schreibt `COPY … FROM stdin`, die Datenzeilen gehören in denselben
Strom, und `-f` würde den Pfad für jeden lokalen Benutzer in `ps` zeigen.
`check_script_file` liest den Staging-File vorher zeilenweise und lehnt die
`psql`-Befehle ab, die clientseitig laufen und als Systembenutzer `postgres`
Dateien oder die Shell anfassen (`\!`, `\copy`, `\i`, `\ir`, `\include`, `\o`,
`\out`, `\w`, `\write`, `\e`, `\edit`); erlaubt bleibt, was `pg_dump` schreibt
(`\.`, `\restrict`, `\unrestrict`). Verglichen wird das **erste Wort**, weil
`\echo` harmlos und `\e` es nicht ist.

Ein Dump gehört zu **keiner** Site, deshalb kommt er über die site-freie
Upload-Strecke (`UploadBegin`/`UploadChunk`, `Staged.slug == None`) und nicht
über `DeployBegin`. Die Verbraucher schließen sich gegenseitig aus:
`DeployCommit` packt keinen site-freien Upload aus, `DatabaseRestore` nimmt
keinen an, `PostgresRestore` keinen site-gebundenen. Der Name der Sicherung
steht in der Fehlermeldung, im Audit-Detail (`postgres_restore`) und im
Journal — nach einem halb eingespielten Dump ist das der einzige Anhaltspunkt.

Die Aktivitätsseite ist **lesend**: `pg_terminate_backend` auf der falschen PID
beendet die Sitzung eines Menschen, deshalb gibt es dort keinen Knopf. Der
einzige Terminate im Code ist der im Drop-Skript, begrenzt auf die eigene
Datenbank. Tabellenzeilen sind die Schätzung aus `reltuples` (Stand der letzten
`ANALYZE`), kein `count(*)`: das würde die Seite blockieren, die man öffnet, um
zu sehen, warum etwas langsam ist. Der Dump läuft mit `--no-owner --no-acl`,
damit er in eine frische Datenbank ohne die Rollen von damals passt, und steht
als `postgres_dump` im Audit-Log („wer hat eine Kopie der Daten gezogen“).

## Fail2ban

`panel_system::fail2ban` spricht ausschließlich mit `fail2ban-client`; keine
Datei unter `/etc/fail2ban` wird geschrieben. Zwei Quellen ergeben die
Jail-Liste: die Konfiguration (`jail.conf`, dann `jail.local`, dann
`jail.d/*.conf` alphabetisch — spätere Dateien gewinnen, genau wie bei
fail2ban) und der laufende Dienst (`fail2ban-client status`). Dadurch bleibt
ein Jail sichtbar, das gerade ausgeschaltet ist, und ein von Hand gestartetes
Jail taucht trotz fehlender Konfigurationszeile auf. Nur `[name]`-Sektionen
zählen; `[DEFAULT]` und `[INCLUDES]` sind keine Jails, und ohne
`enabled = true` bleibt ein Jail aus (fail2bans eigener Default).

Zähler und Adressen kommen aus `fail2ban-client status <jail>`. Die
`Banned IP list` wird bei 200 Einträgen gekürzt (`MAX_BANNED_IPS`); der
Zähler daneben bleibt vollständig, und die Seite sagt, dass gekürzt wurde.
Scheitert der Detailaufruf, verschwand das Jail zwischen den beiden Aufrufen:
es gilt dann als aus, und die Seite zeigt den Grund statt einer Nullzeile.

Mutationen (`JailBan`, `JailUnban`, `JailToggle`) prüfen den Jail-Namen gegen
genau diese Liste (Zeichen `[A-Za-z0-9._-]`, kein führendes `-`, damit ein Name
nie als Option gelesen wird) und die Adresse per `IpAddr`-Parser — nur einzelne
IPv4/IPv6-Adressen, keine CIDR-Bereiche, weil `unbanip` einen Bereich nicht
trifft. Jede Antwort ist der frisch gelesene Bericht. `start`/`stop <jail>`
gilt nur bis zum nächsten Neustart von fail2ban; die Seite sagt das, statt zu
behaupten, sie habe die Konfiguration geändert. Fehlt der Client oder
antwortet der Dienst nicht, ist das ein Zustand (`available: false` plus
Grund), kein Fehler — `fail2ban` ist optional.

## Härtungs-Check (`/security`)

`Request::SecurityAudit` beantwortet zwölf Prüfungen, die alle nur lesen:
`sshd -T`, die geladene `panel.toml`, die Rechte von `panel.toml` und
`panel.db`, die Zertifikate der Sites aus `sites-enabled`, `ufw`,
`fail2ban-client`, den Update-Bericht, das Sicherungsverzeichnis, die
PHP-Verzeichnisse und die Admin-Konten. Jede Prüfung ist eine reine Funktion
über den Fakten, die sie braucht (`ssh_password_auth(Option<&str>)`,
`firewall_active(Option<&FirewallReport>)`, …), damit sie ohne Host getestet
werden kann; nur die Sammelfunktion im Daemon liest die Quellen.

Zwei Regeln machen den Bericht brauchbar: **eine Prüfung, die nicht laufen
konnte, ist eine Warnung** (nicht bestanden ist nicht dasselbe wie in Ordnung),
und **`critical` ist selten** — es steht für ein Zertifikat, das fehlt,
abgelaufen oder unlesbar ist, weil dann eine Site für Besucher nicht erreichbar
ist. Alles andere ist `warn` mit Frist oder Entscheidung.

Die Konten liegen in `panel.db`, die `paneld` nie öffnet: `panel-web` schickt
Name und bestätigten zweiten Faktor im Request mit, der Daemon bewertet nur.
Der Bericht enthält keine Geheimnisse — Rechte, Ports, Namen, Fristen.

Die elf Host-Prüfungen werden im Daemon eine Minute zwischengespeichert
(`security::CACHE_SECS`), damit die Zählerkarte auf `/` nicht bei jedem Aufruf
`sshd -T` und ein `openssl` je Site startet; die Kontenprüfung wird immer
frisch gerechnet. Die Seite ändert nichts — kein Formular, kein POST, kein
Auto-Fix.

## Cron

Zwei Dateien, zwei Rechte-Ebenen. Der **Site-Cron** gehört einer Site
(`/etc/cron.d/kodimans-<slug>`, `0644 root`, Jobs laufen als `web_user` in
`current`) und wird von `panel_system::cron` gerendert, geparst und validiert:
Name, fünf Felder (kein `@daily`, keine Monatsnamen) und Befehl ohne
Zeilenumbruch oder `%`. Der **System-Cron** ist eine einzige Datei
(`/etc/cron.d/kodimans-system`, Jobs als `root`) und lebt in
`panel_system::systemcron`; er ist die Heimat für Arbeit, die eine Site nicht
darf: ein `mysqldump` über MariaDBs Socket, das Starten von
`panel-backup.service`, oder ein Wartungsbefehl des Betreibers.

Ein System-Job ist ein **Typ** statt freier SQL: `shell` (validierter Befehl),
`dump` (Site-Slug; der Datenbankname kommt aus `database::names_for`, das Ziel
ist `<root>/dumps/<db>-$(date +\%F).sql`) oder `backup` (die Unit). Die
Metadaten stehen als Kommentar über der Zeile (`# job:`, `# kind:`,
`# target:`), die Zeile selbst bleibt eine ausführbare `cron.d`-Zeile;
`parse(render(jobs)) == jobs` ist ein Test, und eine Zeile ohne Metadaten
erscheint nicht als editierbarer Job.

**Was ein Lauf hinterlässt.** Cron mailt nur Ausgaben, es protokolliert keinen
Exit-Code — und „der Job ist eingerichtet“ sieht damit genauso aus wie „der Job
scheitert seit März“. Jede Site-Zeile ist deshalb ein kleiner Wrapper:

```text
cd '<current>' && flock -n '<root>/cron-state/<slug>/<name>.lock' \
  /bin/sh -c '<payload>' >> '<log>' 2>&1
```

Der Payload schreibt `kodimans-start=<stamp> <name>`, führt den Befehl aus und
schreibt `kodimans-exit=<code> <stamp> <name>` hinterher; `\%` ist in einer
`cron.d`-Datei ein escaptes Prozentzeichen, cron gibt `%` an die Shell zurück.
Der Befehl selbst wird mit einfachen Anführungszeichen gequotet, `$(…)`, `&&`
und Pipes behalten also ihre Bedeutung.

`flock -n` hält eine Sperre für die Dauer des Laufs. Ein Job, der länger läuft
als sein Zeitplan, wird nicht doppelt gestartet, und der übersprungene Tick
schreibt gar nichts — kein Fehlschlag, den es nicht gab. Die Sperrdatei legt
`cron::store` an (`0640 root:<Gruppe des Job-Users>`, ohne auflösbare Gruppe
`0644`), weil der Wrapper nur sperrt und nie erzeugt; ein gelöschter Job nimmt
seine Sperre mit. Dieselbe Sperre fragt `cron::running` mit `File::try_lock`
(also `flock(2)`) ab und beantwortet damit „läuft gerade“.

`cron::history` paart Start und Ende zu einem `Run` (die Dauer kommt aus den
beiden Stempeln), `cron::states` zählt die Fehlschläge in Folge und
unterscheidet drei Fälle: **ok/Exit n** (letzter Lauf beendet), **läuft seit …**
(Start ohne Ende *und* Sperre gehalten) und **abgebrochen** (Start ohne Ende,
Sperre frei — der Prozess wurde beendet, per `SIGKILL`, OOM oder Reboot).
Gelesen werden nur die letzten 256 KiB des Logs: ein Marker steht immer am Ende
eines Laufs, und ein Jahr Ausgabe bei jedem Aufruf zu lesen wäre teuer ohne
Erkenntnis. `cron::runs` liefert dieselben Läufe für die Tabelle „Letzte
Läufe“ (höchstens 50, älteste zuerst); ein Job aus einer älteren Panel-Version
hat dort einfach keine Startzeile, was „keine Dauer bekannt“ heißt und nicht
„nie gelaufen“. Dateien im alten Format liest `parse` weiter und schreibt der
nächste Speichervorgang um — das ist die ganze Migration.

Die Seite `/sites/{slug}/cron` zeigt den Zustand je Job in der Spalte „Letzter
Lauf“ (Farbe **und** Wort, nie Farbe allein) und `alerts.rs` schickt nach zwei
Fehlschlägen in Folge eine Warnung mit dem Topic
`cron-failed:<slug>:<name>` — ein Topic je Job, damit die Erholung genau eine
Meldung aufhebt.

Der **System-Cron** behält den einfachen Suffix `; echo "kodimans-exit=…"`:
seine Jobs laufen als `root`, ein `mysqldump` oder ein `systemctl start` stapelt
sich nicht in Sekunden, und ein Lock für root-Jobs wäre eine eigene Entscheidung
mit eigener Abnahme. `systemcron::runs` liest die Zeilen unverändert. Der
Schreibzugriff auf den System-Cron ist admin-only, weil die Jobs als `root`
laufen.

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
  die ToS werden akzeptiert. Ein bereits registriertes Konto behält die
  Adresse, mit der es angelegt wurde — `issue` ändert sie nicht.
* `AcmeIssuer::update_account` (Knopf **Konto aktualisieren** auf `/settings`,
  `Request::AcmeAccountUpdate`) schickt denselben Kontakt als
  RFC-8555-`POST` (§7.3.2) an die Konto-URL. Die Datei wird dafür zweimal
  gelesen: einmal als `StoredAccount` (nur `id` und `directory`), weil
  `AccountCredentials` diese Felder nicht herausgibt, und einmal als
  `AccountCredentials` für den Aufruf selbst. Weicht das gespeicherte
  `directory` von `acme_directory` ab, endet der Aufruf vor jeder
  Netzwerk-Anfrage: der `POST` würde sonst das Konto der **anderen** CA
  bearbeiten (staging statt Produktion). Fehlt die Datei, ist das Ergebnis
  `Ok(None)` → `registered = false`; die nächste Order registriert das Konto mit
  der aktuellen Adresse. Ein Konto-File ohne `directory` (ältere
  `instant-acme`-Versionen) wird nicht abgelehnt, sondern ohne Vergleich
  aktualisiert.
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
  ein `reload`, damit nginx die neuen Dateien liest. Der Lauf startet auch bei
  abgeschaltetem ACME und kehrt dann sofort zurück — die Adresse kann zur
  Laufzeit aus der UI kommen.
* Nach einem Fehlversuch gilt pro Site ein Backoff (`paneld::backoff`):
  12 h, 24 h, 48 h, danach 72 h, in-memory und nur für diesen Prozess. Ein
  Neustart probiert sofort wieder; ein DNS- oder Port-80-Fehler wird so nicht
  im 6-Stunden-Takt gegen das Rate-Limit des CA gefahren. Ein Erfolg löscht
  den Eintrag.
* UI-Apply und Renewal teilen sich ein `Mutex`, damit nie zwei Orders für
  dieselbe Site parallel laufen. Rollen und Rechte spielen hier keine Rolle:
  das passiert im privilegierten Daemon, ohne Web-Request.

### Kontaktadresse und CA aus der UI

`/settings` (nur `admin`) schreibt `acme_email` und `acme_directory` über
denselben Weg wie die übrigen Panelschlüssel: `panel-web` rendert die Datei
(`Settings::render`, `toml_edit`, Kommentare bleiben), `paneld` schreibt sie
atomar (`Request::ConfigWrite`). Direkt nach dem Schreiben lädt der Daemon die
Datei neu und tauscht seinen Issuer in einem
`RwLock<Option<Arc<AcmeIssuer>>>`; eine laufende Order hält ihre
`Arc`-Referenz, eine Änderung greift ab der nächsten Bestellung. Scheitert das
Neuladen, bleibt der alte Issuer aktiv und das Log bekommt eine Warnung — die
Datei ist dann geschrieben, aber nicht übernommen.

Der HMAC eines External Account Bindings (`acme_eab_hmac`) ist ein Geheimnis
und bleibt in `panel.toml`: er wird weder gerendert noch entgegengenommen, ein
Save über die Seite lässt ihn unangetastet (`open_document` liest die
vorhandene Datei).

Angezeigt wird die Datei, nicht der Startzustand aus `AppState::config`: Jede
Seite liest `panel.toml` (`Config::load`) und fällt nur dann auf die Startwerte
zurück, wenn die Datei fehlt oder nicht mehr lädt. Sonst sähe ein eben
gespeicherter Wert bis zum nächsten Neustart aus, als sei er nicht gespeichert —
falsch für eine Adresse, die der Daemon sofort benutzt.

### Provider für dns-01 (`[dns]`)

Steht `[dns]` in `panel.toml`, setzt das Panel die TXT-Records selbst und
schließt die Order im selben Lauf ab (`AcmeIssuer::issue_dns`):

1. Order anlegen und Records berechnen (`begin_dns_order`, gespeichert in
   `<ssl>/<slug>/acme-pending.json`),
2. `DnsProvider::present` je Record,
3. validieren und das Paar schreiben (`complete_dns_order`),
4. `DnsProvider::cleanup` je Record — **auch** wenn Schritt 3 scheitert, sonst
   blockiert der liegengebliebene Wert die nächste Order, und die CA erklärt
   den Fehler nicht.

`panel_system::dns` kennt heute einen Anbieter: `cloudflare` (API v4, Bearer-
Token mit `Zone:Read` und `DNS:Edit`, auf die Zonen begrenzt). Ohne `zone` sucht
das Panel die Zone vom Record-Namen abwärts (`_acme-challenge.www.example.com`
→ `www.example.com`, dann `example.com`); für eine delegierte
`_acme-challenge`-Subzone muss `zone` gesetzt sein. `Config::load` prüft die
Sektion beim Start: `token` ist Pflicht, `provider` kennt nur `cloudflare`,
`zone` muss ein Name mit mindestens zwei Teilen sein. Ein Fehler beim Aufbau des
Clients zur Laufzeit ist dagegen nur eine Warnung (`paneld::dns_now`) — ohne
Anbieter fällt der Daemon auf den manuellen Zwei-Schritt-Weg zurück.

Die API-Aufrufe laufen über `hyper` + `rustls` mit den Wurzeln des Hosts
(`rustls-native-certs`), Zeitlimit 20 s je Aufruf. `ApiClient` ist ein Trait,
damit die Tests ohne Netz laufen: Zonen-Kandidaten, Pfad und Body der Aufrufe,
die `success`-Hülle der Antwort und der Cleanup nach einer gescheiterten
Validierung. `acme.json` merkt sich `"provider": "cloudflare"`.
`AcmeIssuer::pending_renewals` setzt `needs_human` nur dann nicht, wenn genau
dieser Anbieter gerade konfiguriert ist; ein Paar, das ein Mensch ausgestellt
hat (kein `provider` in der Datei), bleibt Handarbeit.

Die Oberfläche schließt sich an: `Request::AcmeDnsStart` antwortet mit
`Certificate` statt `AcmeDnsChallenge`, und `panel-web` rendert den Vhost im
selben Aufruf (`apply_site_with(..., start_on_dns = false)`), weil der Daemon
ihn ohne Paar mit `acme_dns01` abgelehnt hatte. Der Schalter ist kein Beiwerk:
`apply_site` startet bei `acme_dns01` eine Order, und der Rückweg
`apply_site → start_dns_order → apply_site` wäre ohne ihn eine Schleife mit
einem Zertifikatswunsch je Runde. `/audit` unterscheidet `certificate_dns_issued`
(Anbieter) von `certificate_dns_start` + `certificate_dns_finish` (Handbetrieb);
`panelctl site dns-start` gibt bei einer fertigen Order das Paar aus und
verweist für den Vhost auf `site apply`.

### Grenzen

* http-01 braucht einen Host, der auf Port 80 erreichbar ist. Für Wildcards
  (`*.example.com`) gibt es dns-01: `start_dns_order` legt den Auftrag an und
  gibt die TXT-Records heraus, `finish_dns_order` setzt ihn fort und
  vergleicht die Werte mit den gezeigten (`<ssl>/<slug>/acme-pending.json`).
  Ohne `[dns]` hat das Panel **keine** DNS-Zugangsdaten; der Record kommt von
  Hand, und `acme.json` merkt sich `"challenge": "dns-01"`, damit die
  Erneuerungsschleife solche Paare überspringt statt einen Auftrag zu starten,
  den niemand abschließen kann. Mit `[dns]` fällt beides weg (siehe oben).
  Dateien ohne das Feld (alle vor 0.3.4) gelten als http-01.
* Fehlt `acme_email`, ist ACME aus: Dashboard-Warnung, `acme` bleibt `null` im
  Diagnose-Report, `tls = acme` wird abgelehnt. Die Adresse lässt sich auf
  `/settings` nachtragen; sie gilt dann für neue Bestellungen.

### Manueller Durchlauf (Staging)

1. `acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"`
   und `acme_email` setzen — auf `/settings` oder in `panel.toml`; bei der UI
   ist kein Neustart nötig, die Datei gilt ab dem Speichern.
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
| Host-Logs (`auth.log`, `syslog`, fail2ban) | `<root>/host-log` | `/var/log` (nur lesend) |
| Docroots | `<root>/www/<slug>/current` | `/var/www/<slug>/current` |
| Zertifikate | `<root>/certs/<slug>` (0700) | `/etc/paneld/ssl/<slug>` |
| Runtime | `<root>/run` (0700, mit `group` 0750) | `/run/paneld` |
| SSH-Deploy-Keys | `<root>/git` (0711, `keys/<slug>` 0600, `known_hosts` 0644) | `/var/lib/paneld/git` |
| Statistik-Verlauf | `<root>/stats/<slug>.log` (Verzeichnis 0700, Datei 0600) | `/var/lib/paneld/stats` |
| Traffic-Kontingent (Kopie des Daemons) | `<root>/stats/<slug>.quota` (Datei 0600, eine Zeile) | `/var/lib/paneld/stats` |
| Restore-Probe (Bericht + Sperre) | `<root>/backup-probe.json` und `backup-probe.lock` (0600) | `/var/lib/paneld` |
| Certificate Transparency (Bericht) | `<root>/ct.json` (0600, atomar) | `/var/lib/paneld` |
| Chiffrat beim Upload (`age`) | `<backup>/.upload/<name>.age`, nach dem Upload gelöscht | `/var/backups/kodimans-panel/.upload` |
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

**Derselbe Staging-Pool, zwei Arten von Besitz.** `Uploads` (in
`crates/paneld/src/deploy.rs`) hält mehr als ZIP-Deploys: ein SQL-Dump für
`DatabaseRestore` läuft durch dieselben Nachrichten, und ein PostgreSQL-Dump
braucht sie ohne Site. Deshalb ist `Staged.slug` ein `Option<Slug>`:

* `DeployBegin{slug}` → `Some(slug)`; nur `DeployCommit` nimmt den Upload, und
  nur ein `Some` wird ausgepackt.
* `UploadBegin` → `None`; `DatabaseRestore` und `PostgresRestore` nehmen ihn,
  `DeployCommit` und der jeweils andere Restore lehnen ihn ab — ein Upload, der
  für eine Site geöffnet wurde, lässt sich nicht als Datenbank-Dump einspielen,
  und umgekehrt.

Verzeichnis (`<root>/uploads`), `0600`, Deckel (`MAX_UPLOAD_BYTES`),
Verdrängung (`MAX_OPEN_UPLOADS`) und Purge sind für beide derselbe Code
(`Uploads::open`); nur die Besitzprüfung unterscheidet sie. Ein Dump gehört zu
keiner Site, weil `pg_databases` keinen Slug hat — einen zu erfinden wäre die
Alternative gewesen, und dann wäre ein Release über einen fremden Namen
erreichbar.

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

### Host-Logs (`HostLog`)

1. `GET /logs?source=…&lines=…` ist die zweite rein lesende Daemon-Anfrage. Die
   Quellen stehen in `panel_system::hostlog::Source`: `paneld` und `panel-web`
   über `journalctl`, dazu `nginx`, `auth`, `syslog` und `fail2ban` aus Dateien.
2. Ein unbekannter Quellenname ist **kein** Rückfall auf einen Standard: der
   Daemon antwortet mit `validation`, die Seite zeigt den Grund und einen Link
   auf die erste Quelle. Sonst würde ein Tippfehler in einem Lesezeichen
   irgendeine andere Datei öffnen.
3. Debian und RHEL benennen die Dateien unterschiedlich (`auth.log` vs
   `secure`, `syslog` vs `messages`). Jede Quelle trägt deshalb eine
   Kandidatenliste, der erste vorhandene Pfad gewinnt; fehlt keiner, ist das
   `missing` und kein Fehler — ein Host ohne fail2ban hat kein fail2ban-Log.
   Die Kandidaten entstehen aus `Layout::host_logs` (`/var/log` in Produktion,
   `<root>/host-log` im Sandkasten): ein Test, der fest auf `/var/log` zeigt,
   beantwortet die Frage „fehlt die Datei?“ mit der Maschine statt mit dem Code
   (Ubuntu 26.04 hat ein `auth.log`, 24.04 nicht).
4. `journalctl` läuft hinter dem Trait `Journal`, damit Tests nie das Journal
   des Hosts aufrufen. Ein fehlendes `journalctl` (macOS, Container) ist
   `Ok(None)` → `missing`; ein FehlerExit dagegen ein `Command`-Fehler mit
   stderr, den die Seite zitiert.
5. Gelesen wird mit demselben `logs::tail`-Fenster wie bei den Site-Logs
   (256 KiB, `MAX_HOST_LOG_LINES` = 2000 Zeilen, `0` heißt
   `DEFAULT_HOST_LOG_LINES`). Die Antwort `HostLogReport` enthält zusätzlich
   die Quellenliste, damit der Umschalter aus der Antwort des Daemons entsteht
   und nicht aus einer Konstante im Web — eine Quelle, die es auf diesem Host
   nicht gibt, wird so gar nicht erst als Link angeboten.

### Statistik je Site (`SiteStats`)

1. `GET /sites/<slug>/stats?days=1|7|30` zählt das Access-Log derselben Site.
   Das Panel führt **keinen eigenen Zähler**: was auf der Seite steht, steht
   auch im Log, und eine Rotation kann die Zahlen nicht von der Datei
   wegdriften lassen.
2. Gelesen wird über `logs::tail_window` (letzte 8 MiB, höchstens 200 000
   Zeilen) — dieselbe Begrenzung wie beim Log-Tail, damit ein 2-GB-Log den
   Daemon nicht blockiert. `skipped` zählt Zeilen, die nicht dem
   Combined-Format entsprechen (etwa die am Fensterrand angeschnittene); sie
   werden nicht geraten.
3. **Der Anker ist der jüngste Tag im Log, nicht `now`.** Eine Site, die seit
   zwei Wochen nichts mehr hatte, zeigt ihr letztes aktives 30-Tage-Fenster
   statt einer Nulllinie; `window_days` steht im Bericht, damit die Seite
   sagen kann, worauf sie sich bezieht. `truncated` ist gesetzt, wenn das
   Tail-Fenster oder der Tagesfilter Zeilen weggeworfen hat.
4. `days` ist im Web eine Whitelist (`SITE_STATS_WINDOWS`), alles andere fällt
   auf `DEFAULT_SITE_STATS_DAYS` = 30 zurück — auch ein nicht-numerischer Wert
   (`?days=abc`), damit ein Tippfehler im Lesezeichen keine Fehlerseite ergibt.
   Der Daemon klemmt zusätzlich auf `1..=3650`, ist aber nicht die Prüfinstanz:
   die Seite soll gar nicht erst nach einem Fenster fragen, das sie nicht
   anbietet.
5. Gezählt werden Requests, 4xx, 5xx, Bytes, Statusklassen
   (`status_classes`, Index 0 = 1xx … 4 = 5xx), die Top-Pfade (Query-String
   abgeschnitten, Länge begrenzt), die Top-Referrer, die Top-Clients und die
   Top-404. Jede Liste bleibt bei zehn Zeilen, sortiert nach Treffern, dann
   alphabetisch — zwei Läufe über dieselbe Datei ergeben dieselbe Reihenfolge.
   Ein `Referer` wird von `normalize_referrer` auf seinen Host gekürzt
   (`https://example.com/suche` und `http://example.com/` sind eine Quelle);
   ein Request ohne `Referer` heißt `(direkt)`. `agent_label` macht aus einem
   `User-Agent` einen Namen (`Chrome`, `curl`, `Googlebot`, …), das Flag
   `crawler` kommt aus derselben Tabelle, und `crawler_share` rechnet daraus den
   Anteil der Crawler an allen Requests.
6. **Unique Visitors ohne Adressspeicherung:** je Tag ein FNV-1a-Hash über
   `slug + Tag + Adresse` (`visitor_hash`). Gezählt wird nur die Mächtigkeit
   der Menge — weder die Adresse noch der Hash verlassen den Daemon, im Bericht
   steht eine Zahl je Tag. Der Slug salzt den Hash, damit dieselbe Adresse auf
   zwei Sites zwei Besucher sind.
7. Pfade, Referrer und Client-Namen sind fremde Eingabe (ein Besucher kann
   `<script>` in die URL schreiben). Sie werden im View escaped; der Balken je
   Zeile ist ein CSS-`width`, keine Grafik und kein JavaScript.
8. `?format=csv` gibt die Tages-Tabelle als Datei aus
   (`crates/panel-web/src/csv.rs`: RFC 4180, CRLF, Formel-Neutralisierung,
   `Content-Disposition: attachment`, `Cache-Control: no-store`). Der Export
   läuft durch denselben `Request::SiteStats` wie die Seite, damit die Zahlen
   nicht auseinanderlaufen; ein anderer `format`-Wert rendert die Seite.

### Statistik-Verlauf (`SiteStatsHistory`)

Die Live-Statistik zählt ein **Fenster** der Datei; nach einem `logrotate` ist
das Fenster leer. Der Verlauf ist der einzige Ort, an dem eine Zahl eine
Rotation überlebt — und der einzige Zähler, den das Panel selbst führt.

1. `paneld` startet neben dem Host-Sampler und der Uptime-Probe einen dritten:
   `crate::stathistory` rechnet alle `INTERVAL_SECS` = 600 Sekunden für jede
   Site die letzten `WINDOW_DAYS` = 8 Tage des Access-Logs nach
   (`sitestats::count_days_for`, dieselbe 8-MiB-Grenze wie die Seite) und
   **merged** das Ergebnis in `<root>/stats/<slug>.log`.
2. **Idempotent statt buchhalterisch.** Es gibt keinen gemerkten
   `(inode, offset)`: ein zweiter Lauf über dasselbe Log ersetzt dieselben Tage
   mit denselben Zahlen. Damit ist ein Neustart, ein abgebrochener Lauf oder
   ein `copytruncate` kein Sonderfall, und es kann keinen doppelten Tag geben.
   Geschrieben wird nur, wenn sich die Menge der Zeilen unterscheidet
   (`merge` vergleicht vor und nach dem Zusammenführen).
3. Eine Zeile je Tag, Tabulator-getrennt, mit `#`-Kopf:
   `Tag, Requests, Bytes, 4xx, 5xx, Besucher, Crawler-Zugriffe`. Nur Tage mit
   Requests werden gespeichert; die Aufbewahrung (`RETENTION_DAYS` = 90) wird
   vom **neuesten gespeicherten Tag** abgezogen, nicht von der Wanduhr — eine
   Site ohne Traffic behält ihre letzten neunzig aktiven Tage.
4. Die Datei gehört dem Daemon: `<root>/stats` ist `0700`, die Datei `0600`,
   ein Rewrite geht über `…tmp` + `rename`. Das Web liest sie nie; es fragt
   `Request::SiteStatsHistory { slug, days }`.
5. **Nur Zähler.** Die Besucherspalte ist die Mächtigkeit der Tages-Hash-Menge
   aus `sitestats`; weder Adresse noch Hash werden geschrieben. Ein Backup
   dieser Datei ist ein Betriebsdatum, kein personenbezogenes.
6. Das Fenster ist im Web eine Whitelist (`SITE_HISTORY_WINDOWS` = 7/30/90),
   alles andere fällt auf `DEFAULT_SITE_HISTORY_DAYS` = 30; der Daemon klemmt
   zusätzlich auf `1..=90`, damit ein handgeschriebenes `days=3650` nicht mehr
   verspricht, als die Datei halten kann.
7. Die Seite `/sites/<slug>/stats/history` zeigt sieben KPI-Karten (Requests, Ø
   pro aktivem Tag, Besucher als Summe der Tageswerte, Fehlerquote, Crawler,
   Bytes, bester Tag) und die Tages-Tabelle mit Balken; `missing`, ein leeres
   Fenster und ein Lesefehler sind drei verschiedene Aussagen. `?format=csv`
   exportiert exakt die Zeilen der Seite über `csv::history`.
8. **Monatssumme.** `stathistory::month(records, today)` summiert die
   gespeicherten Tage des Kalendermonats, in dem „heute“ liegt — bewusst nicht
   das Fenster, das am neuesten Tag hängt: ein Monatskontingent beginnt am
   Ersten bei null, und eine Site, die seit November still ist, darf nicht den
   November-Verbrauch als Dezember ausgeben. Der Report trägt ihn als
   `month`/`month_bytes`/`month_days`, damit das Web nicht über ein Fenster
   summieren muss, das der Nutzer mit `?days=7` selbst wählt.
9. **Kontingent.** Die Zeile `sites.quota_bytes` (Migration `0015`, `NULL` =
   unbegrenzt) ist die Wahrheit, `site_history.quota_bytes` hält sie im
   Snapshot fest. Weil `paneld` `panel.db` nie öffnet, reist der Wert im
   `SiteSpec` (Grenzen 1 MiB … 1 PiB, geprüft in `SiteSpec::validate`) und der
   Daemon legt seine Kopie in `<root>/stats/<slug>.quota` ab — eine Zeile,
   `0600`, atomar, entfernt beim Leeren und beim Löschen der Site. Dieselbe
   Bauform wie `/etc/cron.d`: die Datenbank besitzt den Wert, der Daemon liest
   eine Datei, und beide können auseinanderlaufen (die Verlaufsseite nennt den
   Unterschied). Die Karte „Kontingent <Monat>“ zeigt den Prozentwert (grau,
   bernstein ab 80 %, rot ab 100 %, nie gekappt); der Alarm `quota:<slug>` kommt
   aus demselben Vergleich (siehe [Benachrichtigungen](#benachrichtigungen)).


### Dateien einer Site (`SiteFiles`, `SiteFilePreview`, `SiteFileChunk`)

1. `GET /sites/<slug>/files?path=…` listet **ein** Verzeichnis des aktiven
   Releases. Der Pfad ist relativ zum Docroot; der Daemon prüft ihn in drei
   Stufen (`panel_system::files`): `normalize` wirft absolute Pfade, `..` und
   Leerkomponenten weg, `root` canonicalisiert Site-Root **und** Docroot und
   verlangt, dass der Docroot im Site-Verzeichnis liegt (ein `current`-Symlink
   auf `/etc` fliegt hier raus), `walk` prüft danach jede Komponente per
   `symlink_metadata`, bevor sie angehängt wird.
2. Symlinks werden mit ihrem Ziel gelistet, aber nicht verfolgt: weder Vorschau
   noch Download lösen sie auf. Ein Link auf `/etc` wäre sonst ein Leseloch,
   das die Jail-Prüfung umgeht. Dieselbe Entscheidung wie bei den Site-Logs.
3. `MAX_ENTRIES` = 2000 begrenzt die Liste, `MAX_PREVIEW_BYTES` = 256 KiB die
   Vorschau. Die Vorschau erkennt Binärdateien am ersten KiB (NUL-Byte) und
   liefert dann nur die Größe — ein `.png` soll nicht als Mojibake im Browser
   landen.
4. Ein Download ist eine Schleife: das Web fragt `SiteFileChunk { offset }`, die
   Antwort sagt `eof` und liefert einen Block bis `MAX_CHUNK_BYTES` = 512 KiB.
   Das Panel sammelt ihn im Speicher und bricht bei `MAX_DOWNLOAD_BYTES` (=
   `MAX_UPLOAD_BYTES`) ab, weil die Datei vor dem Senden vollständig vorliegen
   muss. Der Dateiname im `Content-Disposition` wird bereinigt, der Body ist
   immer `application/octet-stream` mit `Cache-Control: no-store`.
5. Die Seiten sind nur für `admin` und `operator` offen: ein Release enthält
   `.env`, Schlüssel und Backups. Geschrieben wird nur über die Operationen aus
   Punkt 6–8 — jede durch denselben Jail, jede im Audit; alles andere im Release
   hat ein Deploy erzeugt. Erreichbar sind die Seiten über drei Wege: „Dateien“
   in der Aktionsspalte der Site-Liste, als erster Eintrag der Werkzeugzeile
   unter dem Site-Formular und über die panel-eigene Seite `GET /files`
   (Menüpunkt „Dateien“, Karte auf der Statusseite). `/files` ist kein eigener
   Dateizugriff: es wählt mit `?site=<slug>` eine Site und rendert dasselbe
   Formular, das auf `/sites/<slug>/files/upload` postet — ein Schritt ohne
   JavaScript, ohne Sitzungszustand, und ohne zweite Implementierung der
   Grenzen. Alle drei hängen an derselben Rollenprüfung wie die Seiten selbst;
   vorher existierte die Route, aber kein Link dorthin.
6. Fünf Schreiboperationen gibt es trotzdem, jede über denselben Jail und jede
   im Audit: leere Datei (`SiteFileWrite`), ein Verzeichnis (`SiteFileMkdir`),
   Textdatei bis 256 KiB (`SiteFileWrite` mit `text`), umbenennen
   (`SiteFileRename`) und löschen (`SiteFileTrash`, nie rekursiv).
   **Gelöscht wird in den Papierkorb, nicht endgültig:** `files::trash`
   verschiebt den Eintrag nach `<site_root>/.trash/<tag>/<seq>/<pfad>` — neben
   `releases/`, also außerhalb des Docroots, wo nginx nichts ausliefert und ein
   Deploy nichts anfasst — und schreibt den Ursprungspfad nach
   `<tag>/<seq>.path`. Der Marker ist nötig, weil im Papierkorb nur der Name
   steht, nicht der Pfad (`a/b/c.html` und `x/c.html` sähen sonst gleich aus);
   die `<seq>`-Ebene hält zwei Löschvorgänge derselben Sekunde auseinander.
   `files::restore` schiebt zurück und lehnt einen wieder belegten Pfad ab,
   statt eine neuere Datei zu überschreiben; `files::prune_trash` entfernt
   Einträge, deren `<seq>` älter als `TRASH_KEEP_DAYS` (14) Tage ist, und läuft
   beim nächsten Löschen mit — kein zusätzlicher Timer. Die Regel „nur leere
   Verzeichnisse“ bleibt und wird **vor und nach** dem Verschieben geprüft: ein
   `rename` würde sonst einen Baum mitnehmen, in den ein Deploy gerade schreibt;
   schlägt die zweite Prüfung an, wandert der Eintrag zurück und der Aufruf
   scheitert. Ein Eintrag ohne `.path` ist für `trash_entries` unsichtbar und
   wird vom Pruner entfernt, damit ein Absturz zwischen Verschieben und
   Marker-Schreiben nichts an den falschen Pfad zurückbringt.
7. `SiteFileMode` setzt die Rechte einer Datei oder eines Verzeichnisses,
   `0o000`–`0o777`. Alles darüber (`setuid`/`setgid`/`sticky`) lehnt der Daemon
   ab, ein Symlink wird abgelehnt statt verfolgt (sein Ziel gehört jemand
   anderem) und das Release-Wurzelverzeichnis bleibt unberührt
   (`files::set_mode`, `files::MAX_MODE`). Das Web parst die Oktalzahl und
   schickt nur gültige Werte; der Daemon prüft dieselbe Grenze erneut.
8. Ein **Upload** ist die Umkehrung des Downloads, in vier Schritten
   (`SiteFileUploadBegin/Chunk/Commit/Abort`). Das Web streamt den
   `multipart/form-data`-Body in 512-KiB-Blöcke; `Begin` validiert das Ziel
   durch denselben Jail wie der Browser (`files::upload_target`) **bevor** ein
   Byte gestaged wird — ein belegter Name oder ein `..` kostet keine
   Übertragung. Der Daemon schreibt in eine private Staging-Datei unter
   `<root>/uploads` (root-only, beim Start geleert) und veröffentlicht beim
   Commit über eine Scratch-Datei im Zielverzeichnis: `0644`, Eigentümer des
   Verzeichnisses, danach `hard_link` unter den Zielnamen. `hard_link` legt die
   Datei an oder scheitert; `rename` würde ein in der Zwischenzeit entstandenes
   Ziel ersetzen, und ein Upload soll nichts überschreiben. Ein Fehler, ein
   Verbindungsabbruch und ein Limit-Treffer räumen die Staging-Datei über
   `Abort`; das Limit ist 64 MiB (`files::MAX_UPLOAD_BYTES` =
   `panel_ipc::MAX_UPLOAD_BYTES` = `client_max_body_size`). Der Dateiname kommt
   aus dem Multipart-Header und wird auf den Basisnamen reduziert; `check_name`
   prüft ihn erneut. Ein Formular darf **mehrere** Dateien tragen: das Web liest
   ein `file`-Feld nach dem anderen, committet es und öffnet erst dann das
   nächste (höchstens `view::MAX_UPLOAD_FILES` = 20), sodass nie zwei
   Staging-Dateien gleichzeitig leben. Das Body-Limit der Route liegt dafür bei
   `view::MAX_UPLOAD_BODY_BYTES` (256 MiB = viermal eine Datei); ein einzelnes
   größeres Feld lehnt weiterhin der Daemon ab. Scheitert eine Datei, nennt die
   Antwort die bereits übernommenen Pfade („Eine Datei ist bereits im Release
   (…)“), statt den Vorgang als „nichts passiert“ darzustellen; nach Erfolg sagt
   ein Flash die Anzahl (`?ok=2`), die allein aus dem Redirect stammt.
9. Die Seite `/sites/<slug>/integrity` vergleicht den aktiven Release mit dem
   Manifest, das der Deploy geschrieben hat (nächster Abschnitt).

### Integritätsmanifest je Release (`SiteIntegrity`, `IntegrityAccept`)

1. Jeder erfolgreiche Deploy (ZIP, Git, Restore — alles läuft durch
   `Deployer::deploy_from`/`deploy_tree` und damit durch `publish`) schreibt
   `<site_root>/manifests/<release>.json`: SHA-256, Größe und relativer Pfad
   jeder regulären Datei, sortiert, `0644`. Das Verzeichnis liegt **neben**
   `releases/`, nicht darin — ein Manifest ist eine Karte des Releases und darf
   nie ausgeliefert werden. Geschrieben wird über `…json.tmp` + `rename`, damit
   ein Absturz keine halbe Datei hinterlässt, die `load` für immer ablehnen
   würde. Wird ein Release gelöscht (einzeln oder über `prune`), verschwindet
   sein Manifest mit (`ReleaseManager::forget_manifest`) — eine Karte eines
   Verzeichnisses, das es nicht mehr gibt, hilft niemandem.
2. Die Aufnahme ist **best effort**: der Release ist zu diesem Zeitpunkt live,
   und eine Site, die ausliefert, ist mehr wert als ein Manifest. Ein Fehler
   (zu groß, Platte voll) landet im Journal; die Seite sagt dann „kein
   Manifest“.
3. Symlinks werden weder gehasht noch gelistet — `symlink_metadata` entscheidet
   pro Eintrag, und ein Link wird übersprungen, nicht verfolgt. Ein Deploy
   schreibt nie einen Link, also ist einer im Release schon ein Fund; er
   erscheint im Dateibrowser, nicht im Vergleich. Sockets und Geräte werden
   aus demselben Grund übersprungen.
4. `compare` läuft durch [`files::root`], also durch dieselbe Jail-Prüfung wie
   der Dateibrowser: ein manipuliertes `current`, das aus der Site zeigt, wird
   abgelehnt statt gehasht. Die Größe eines Eintrags stammt aus den gelesenen
   Bytes, nicht aus dem Metadatum — Hash und Größe passen damit auch dann
   zusammen, wenn eine Datei während des Lesens wächst.
5. Grenzen: 20 000 Dateien und 512 MiB. Darüber antwortet `compare` mit
   `available: false` und dem Grund, statt den Alarm-Lauf minutenlang zu
   blockieren. Die Listen der Abweichungen sind auf 200 Einträge gekürzt, die
   Zähler bleiben vollständig (`Report::{added,modified,missing}_count`).
6. „Manifest neu aufnehmen“ (`IntegrityAccept`) schreibt den aktiven Stand neu
   und ist der einzige Schreibvorgang dieses Features: `admin`-only und als
   `integrity_accept` im Audit. Ohne diesen Knopf wäre jede Änderung sofort
   „erlaubt“ und der Vergleich wertlos.
7. Der Alarm `integrity:<slug>` läuft in einem **eigenen** Lauf alle sechs
   Stunden (`alerts::INTEGRITY_INTERVAL`), nicht im Zehn-Minuten-Scan: Hashen
   ist die teuerste Prüfung im Panel. Geprüft werden nur Sites mit einem
   `manifests/`-Verzeichnis; ein Release ohne Manifest ist ein Zustand, kein
   Alarm. Ein Abweichungs-Topic pro Site, wie `site-down:<slug>` — eine
   Erholung schließt genau eine Nachricht.
8. `panelctl integrity <slug>` gibt dieselben Zeilen aus und endet mit `0`
   (unverändert oder kein Manifest) bzw. `2` (Abweichung), damit ein Timer den
   Exit-Code lesen kann.


### PHP-Pool einer Site (`PhpSettings`, `PhpSave`)

1. `GET /sites/<slug>/php` liest die Pool-Datei, `POST` schreibt sie. Sechs
   Werte sind einstellbar: `memory_limit`, `upload_max_filesize`,
   `post_max_size`, `max_execution_time`, `pm.max_children` und
   `display_errors`. `open_basedir`, `disable_functions` und der Socket bleiben
   generiert (siehe [`php.rs`](#php-fpm-pipeline)) — sie sind die Isolation der
   Site, kein Tunable.
2. Die Grenzen (`PhpSettings::MEMORY_MIN_MB` … `CHILDREN_MAX`) stehen als
   `pub const` in `panel-system` und werden von `view.rs` für `min`/`max` der
   Eingabefelder gelesen, damit HTML und Prüfung nicht auseinanderlaufen. Das
   Web prüft nur „ist eine ganze Zahl"; die Bereiche prüft der Daemon, der die
   Datei auch schreiben muss.
3. Eine unparsbare Zahl erreicht den Daemon **nicht**: die Seite kommt mit `422`
   und den getippten Werten zurück. Eine Ablehnung des Daemons (Bereich
   verletzt) wird genauso mit `422`, dem Entwurf und der Daemon-Meldung
   gerendert — ein Tippfehler soll nicht das ganze Formular kosten.
4. Erfolg ist ein `303` auf `?ok=saved` plus ein Audit-Eintrag `php_save` mit
   den geschriebenen Zahlen und der Angabe, ob `php-fpm` neu geladen wurde. Das
   Passwort-Äquivalent gibt es hier nicht: die Werte sind Betriebsdaten.

### PHP-Erweiterungen (`PhpExtensions`, `PhpExtensionInstall`)

1. `GET /php` fragt alle installierten Versionen ab (`PhpInstaller` liest
   `<php_etc>`); der Daemon antwortet mit einer Tabelle je Version
   (`PhpExtensionsReport`). Der Stand kommt aus `dpkg-query -W 'php8.3-*'`, nicht
   aus `php -m`: gefragt ist, was der Paketmanager hat, denn genau das würde
   `apt-get` installieren.
2. Die angebotenen Module stehen als `pub const MODULES` in
   `panel-system::phpext` (23 Namen). Ein Name aus dem Formular wird dagegen
   geprüft, bevor irgendein Prozess startet — es gibt keine Zeile, in der ein
   fremder Paketname in `apt-get` landet. PECL-Pakete (`php-redis`) fehlen
   bewusst: sie folgen einem zweiten Namensschema.
3. Installieren ist admin-only (`guard_admin`) und auditiert
   (`php_module_install` mit Modul und Version). Der Lauf geht durch
   `systemd-run` — transiente Unit `panel-php-ext-<paket>`, `--collect --pipe
   --wait`, 300 s —, weil `paneld` sandboxed läuft (`ProtectSystem=strict`,
   `NoNewPrivileges`): `dpkg` kann dort weder `/var/lib/dpkg` schreiben noch auf
   `_apt` wechseln. `--pipe` gibt apts Ausgabe **und** dessen Exit-Code zurück,
   `--wait` hält die Antwort synchron, `--setenv DEBIAN_FRONTEND=noninteractive
   NEEDRESTART_MODE=a` verhindert Rückfragen, `-o DPkg::Lock::Timeout=120` wartet
   auf einen fremden Paketvorgang. Danach `systemctl reload php<version>-fpm`.
   Der Reload ist Teil der Antwort (`reloaded`): ohne ihn laden die laufenden
   Worker das Modul nicht, und die Seite sagt das, statt Erfolg zu behaupten.
4. Ein bereits installiertes Modul geht nicht erneut an apt. Ein laufender
   Paketvorgang („Could not get lock“) wird als solcher erklärt, nicht als
   kaputter Host; eine stehengebliebene Unit `panel-php-ext-…` nennt den
   `systemctl`-Aufruf, der sie auflöst, und ein `Read-only file system` heißt
   „der Lauf kam nicht aus der Sandbox heraus“. Hosts ohne laufenden Manager
   (Container, Entwicklungsrechner — dort ist der Daemon nicht eingesperrt)
   fallen auf `apt-get` im Prozess zurück, über [`exec`](#prozesse-mit-timeout),
   also mit Pipe-Drain und Gruppen-Kill: apt startet `dpkg` und `http`, und ein
   Helfer, der einen Timeout überlebt, hielte die Pipe offen.

### DNS-Präflight (`DomainCheck`)

1. `GET /sites/<slug>/check` fragt den Daemon nach allen Domains der Site; der
   Daemon öffnet ein UDP-Paket je Typ an den ersten Nameserver aus
   `/etc/resolv.conf` (drei Einträge, glibc-Reihenfolge) und liest höchstens
   1500 Bytes. Ohne EDNS, ohne DNSSEC: die Frage ist „gibt es A/AAAA/CAA/MX“.
2. Der Parser prüft die Antwort-ID (ein fremdes oder verspätetes Paket wird
   verworfen, nicht geglaubt), folgt Namenskompression mit einem Zähler gegen
   Zeigerschleifen und überspringt unbekannte Typen anhand ihrer Länge — der
   einzige Weg, durch ein gekürztes Paket zu kommen, ohne zu raten. Jeder Fehler
   ist eine Meldung, nie ein Panik.
3. Die Ampel ist absichtlich konservativ: **rot** nur für eine beobachtete
   Tatsache (NXDOMAIN, keine Adresse, CAA verbietet die CA, `issue ";"`,
   unbekanntes Feld mit Critical-Flag), **gelb** für alles Ungefragte
   (Timeout, SERVFAIL, kein Resolver). Der Präflight blockiert eine Bestellung
   nur bei Rot — ein Host mit kaputtem Resolver soll keine Zertifikate
   verhindern, deren Ausstellung sonst klappen würde.
4. CAA nach RFC 8659: vom FQDN aufwärts bis zur ersten Zone mit Records
   (`www.example.com` → `example.com` → …), `issuewild` gilt für Wildcards und
   nur, wenn vorhanden; ein unbekanntes Feld mit Critical-Flag (`flags & 0x80`)
   verbietet, `iodef` nicht. Parameter nach `;` (`accounturi=…`) schmälern das
   Konto, nicht die CA.
5. Zwei Aufrufer, eine Funktion: die Seite (Antwort `DomainCheckReport` mit
   Records, Zone und Notizen) und `renew_expiring`/`apply_site` (nur die
   Blockade-Meldung, Code `dns`). Der Daemon fragt, weil `panel-web` keine
   Sockets öffnet — dieselbe Regel wie bei `NetProbe`.

### Netz-Diagnose (`NetDiagnose`)

1. `GET /net` zeigt zwei Formulare, `POST /net/probe` schickt `kind` und
   `target`. Beide Werte prüft der Daemon erneut: `kind` gegen zwei Namen,
   `target` gegen die DNS-Grammatik (Adresse oder Hostname, kein führendes `-`).
   Ohne diese Prüfung wäre das Feld eine Optionsliste für `ping` — `-f` ist ein
   Flood, `-I` eine andere Quelle.
2. Die Argumentliste ist fest: `ping -c 4 -W 2 -n` (plus `-6` bei einem
   IPv6-Literal), `traceroute -n -w 2 -q 2 -m 12`. Kein `sh -c`, kein Panel-eigener
   Socket — die Werkzeuge der Distribution machen die Arbeit.
3. Timeout und fehlendes Werkzeug sind **Ergebnisse**: `timed_out: true` heißt
   „das Ziel antwortet nicht“ (genau die Frage des Operators), `available: false`
   heißt „nicht installiert“. Beides rendert die Seite als Karte, nicht als
   Fehlerseite. Die Ausgabe (stdout+stderr) ist auf 8 KiB gekappt und geflaggt
   (`truncated`), damit ein wirrer Pfad die Seite nicht flutet.
4. IPv6 nur mit `ping`: `traceroute` bräuchte ein eigenes Werkzeug, und ein
   geratenes Kommando wäre eine Fehlermeldung, mit der niemand etwas anfängt.
   Starten braucht Schreibrecht (es ist ausgehender Verkehr), Lesen nicht.

### Verzeichnisschutz (`ProtectStatus`, `ProtectEnable`, `ProtectDisable`, `ProtectUser`, `ProtectRemoveUser`)

1. `GET /sites/<slug>/protect` zeigt Realm, Schalter und Benutzernamen.
   Geschrieben wird über vier getrennte POSTs; **jede** Antwort trägt den
   vollen Zustand (`ProtectReport`), damit die Seite zeigt, was in der Datei
   steht, statt zu raten, was ein Klick bewirkt hat.
2. Der Daemon hält `auth_basic`-Include und `htpasswd` (`0600`, bcrypt mit
   Kosten 12) je Site. Grenzen: 8–72 Zeichen Passwort, 32 Zeichen Name, 32
   Benutzer, 64 Zeichen Realm. Der letzte Benutzer lässt sich nicht entfernen —
   ein eingeschalteter Schutz ohne Benutzer wäre eine Aussperrung.
3. Passwörter gehen **einmal** über den Draht: sie werden weder auditiert noch
   geloggt noch zurückgerendert. Im Audit stehen nur Name und Realm
   (`protect_user`, `protect_remove_user`, `protect_enable`,
   `protect_disable`).
4. Eine Ablehnung wird nicht als Erfolg verbucht: der Helfer `mutated()` in
   `routes/protect.rs` rendert die Seite bei `DaemonError::Remote` mit `422` und
   der Meldung neu (Audit bleibt aus), statt auf `?ok=…` umzuleiten.
5. `Protector::clear` räumt Include und `htpasswd` beim Löschen der Site mit ab;
   `paneld` ruft es in `remove_site()` neben dem PHP-Pool-Aufräumen auf, best
   effort mit Warnung — eine übrig gebliebene Include-Datei würde einen
   Passwort-Dialog vor einen vhost hängen, den es nicht mehr gibt.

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
7. Seit Welle 21 trägt dieselbe Antwort einen zweiten Teil:
   `CertificateListReport.ct`. Der Bericht kommt aus `<root>/ct.json`, das der
   Loop in `paneld` (`certificates::spawn`) einmal am Tag schreibt — die Seite
   selbst fragt nie das Netz. `None` heißt „Monitor abgeschaltet“, `Some` mit
   `at: None` heißt „noch nicht gelaufen“; eine leere Tabelle wäre von einem
   sauberen Ergebnis nicht zu unterscheiden. Details unter
   [Certificate Transparency](#certificate-transparency-ctjson).

### Certificate Transparency (`ct.json`)

1. **Warum überhaupt.** Jedes öffentlich vertraute Zertifikat steht in einem
   CT-Log. Ein Name dort, den niemand hier bestellt hat, ist der früheste
   Hinweis auf eine falsch delegierte Domain. Der Monitor ist ein Leser dieser
   Logs über den Spiegel `crt.sh` — kein Schreibweg, keine Zertifikatsprüfung
   des Panels.
2. **Wer fragt.** `certificates::spawn` in `paneld` — derselbe Bauplan wie die
   Restore-Probe: erster Lauf zehn Minuten nach dem Start, danach stündlich die
   Frage „ist es due?“ (`ct::due`, `ct.json` älter als 24 h). Kein `sleep` über
   einen Tag, damit ein Neustart den Termin nicht verschiebt. Mit
   `ct_monitor = false` startet der Loop gar nicht.
3. **Welche Namen.** `ct_targets` liest `<ssl>/*/fullchain.pem` mit derselben
   Symlink-Regel wie `CertificateStatus` und nimmt die SANs; `www.` und `*.`
   werden auf den Apex gefaltet (`query_name`), sodass ein Zertifikat für
   `example.com` und `www.example.com` **eine** Abfrage auslöst. Höchstens 20
   Domains je Lauf, sortiert.
4. **Was gefiltert wird.** `crt.sh` sucht `q=` als Teilstring; `example.com`
   liefert auch `notexample.com`. `covers` behält nur Einträge, deren Name die
   gefragte Domain ist oder darunter liegt. „Fremd“ sind Namen aus diesen
   Einträgen, die das eigene Paar nicht bedient (`serves`: exakt oder über ein
   `*.`-Wildcard genau eine Ebene tiefer). Ein CT-Wildcard auf der eigenen
   Domain ist per Definition fremd — genau der Fall, für den der Monitor da ist.
5. **Was gespeichert wird.** `<root>/ct.json` (`0600`, `…tmp` + `rename`, wie
   `backup-probe.json`): Zeitpunkt, je Domain Trefferzahl, Aussteller (max. 3),
   jüngstes `notAfter`, bis zu fünf fremde Namen und ein Satz Befund. Schlägt
   **jede** Abfrage fehl, trägt der Bericht den Grund in `error`; schlägt nur
   eine fehl, ist das ein Zustand dieser Domain.
6. **Wie es auf die Seite kommt.** `certificates::list` hängt den Bericht an
   `CertificateListReport.ct`; `view::ct_card` rendert Datum, Tabelle und die
   Sätze für „gescheitert“, „noch nicht geprüft“ und „älter als zwei Tage“.
   Der Web-Prozess liest die Datei nie selbst.
7. **Was der Loop meldet.** Je Domain mit fremden Namen ein `Notice`
   (`ct:<domain>`, Warnung); verschwindet der Befund, räumt `clear_event` den
   Alarm ab. Ein Abfragefehler löscht keinen alten Alarm — er ist kein Beweis,
   dass der Name weg ist.
8. **Grenzen.** Fremder Dienst ohne Zusage (langsam, gelegentlich überlastet,
   nur selbst eingesammelte Logs), CT ist nachträglich, und eine Site, deren
   Kette der Daemon nicht lesen kann, wird nicht gefragt. Die Tests laufen
   deshalb gegen eine feste Antwort (`CtSource`), nie gegen das Netz.

1. `POST /sites/<slug>/certificate/import` (CSRF, `admin` oder `operator`)
   trägt genau zwei Felder, `fullchain` und `privkey`; `DefaultBodyLimit` liegt
   bei 512 KiB, damit zwei PEM-Felder bequem hineinpassen. Der Slug wird erst
   geparst und dann in `panel.db` gesucht — eine Site, die das Panel nicht kennt,
   bekommt kein Verzeichnis. Der Request heißt `CertificateImport`.
2. Die Reihenfolge ist die Sicherung: **erst** prüft und schreibt der Daemon
   (`certificates::import` → `certs::import_pair`), **dann** speichert
   `panel-web` die Zeile mit `tls = imported` und ruft `SiteApply`, das den
   Vhost neu rendert (`nginx -t`, Rollback wie bei jedem Speichern). Ein
   abgelehntes Paar erzeugt deshalb weder eine Zeile noch einen Vhost-Wechsel;
   die Seite wird mit `200` und der Meldung über dem Formular neu gerendert,
   `audit` schreibt nur im Erfolgsfall (`certificate_import`).
3. Geprüft wird in `<ssl>/<slug>/.import`, nicht am Zielort: leer, größer als
   `MAX_IMPORTED_PEM_BYTES` (128 KiB), NUL-Byte, fehlender
   `BEGIN CERTIFICATE`/`PRIVATE KEY`-Block, symlinktes Zertifikatsverzeichnis,
   `openssl x509`/`openssl pkey` (jeweils mit `stdin` auf `/dev/null`, damit ein
   verschlüsselter Schlüssel nicht auf eine Passphrase wartet), Vergleich der
   SPKI (`x509 -pubkey` gegen `pkey -pubout`) und `notAfter > now`. Erst danach
   ersetzt `write_pair` die Dateien, das Verzeichnis wird `0700`, die Dateien
   `0644`/`0600`; das Staging-Verzeichnis verschwindet in beiden Fällen.
4. `apply_site` in `paneld` tut für `TlsState::Imported` nichts — das Paar liegt
   schon da, und was der Daemon nicht ausgestellt hat, erneuert er auch nicht.
   Damit die Erneuerungsschleife die Site **wirklich** in Ruhe lässt, löscht
   `certificates::import` nach einem erfolgreichen Import
   `<ssl>/<slug>/acme.json` (`drop_acme_state`): `pending_renewals` erkennt
   ACME-Sites genau an dieser Datei, und ohne das Löschen hätte der nächste Lauf
   das gekaufte Paar still durch ein Let's-Encrypt-Zertifikat ersetzt, sobald es
   in die 30-Tage-Frist rutscht. Ein abgelehnter Import fasst die Datei nicht an
   (`an_import_with_a_foreign_key_is_refused_and_writes_nothing`), ein
   erfolgreicher entfernt sie (`an_import_drops_the_acme_state_of_the_site`) —
   erst dadurch meldet der Report `managed: false` und die Seite schreibt
   „manuell — paneld erneuert dieses Zertifikat nicht“.
5. `sites.tls` kannte drei Zustände (`CHECK (tls IN …)`), und SQLite kann eine
   CHECK-Bedingung nicht ändern. Migration **0013** baut die Tabelle deshalb neu
   (`sites_new` anlegen, mit **expliziter Spaltenliste** kopieren, `DROP TABLE
   sites`, umbenennen, Teilindex `idx_sites_hook_token` neu anlegen). Sie ist der
   einzige `DROP TABLE` im Schema: mit eingeschalteten Fremdschlüsseln würde
   `ON DELETE CASCADE` jede Zeile aus `site_domains`, `deploys` und
   `site_databases` mitnehmen. Weil sqlx jede Migration in eine Transaktion
   packt und `PRAGMA foreign_keys` darin ein No-op ist, trägt die Datei
   `-- no-transaction` und setzt `BEGIN`/`COMMIT` selbst; der Test
   `migration_0013_keeps_domains_deploys_and_databases` in `db.rs` spielt 0012
   ein, füllt alle Kindtabellen, wendet 0013 an und vergleicht danach Zeilen,
   Ids (`AUTOINCREMENT` läuft weiter), die `REFERENCES`-Klauseln der Kindtabellen
   und `PRAGMA foreign_key_check`.
6. Der private Schlüssel wird nie zurückgeschrieben: die Seite zeigt Fakten und
   das leere Formular, kein `<textarea>` mit Inhalt. Ein zweiter Import
   überschreibt das Paar; ihn zu verweigern wäre keine Sicherheit, denn der
   Operator hat den Schlüssel ja gerade hochgeladen.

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

### Restore-Probe (`BackupProbe`, `BackupProbeRun`)

Ein Backup, das sich nicht zurückspielen lässt, ist keines — und bis Welle 18
merkte man das erst an dem Tag, an dem man es brauchte. Die Probe liest die
vier Teile des jüngsten Laufs und beantwortet je Teil eine Frage: *würde ein
Restore daraus funktionieren?*

1. **Sie entpackt nichts.** `panel_system::backupprobe` streamt jedes Archiv
   durch `gzip`+`tar` und liest jeden Eintrag bis zum Ende — ein abgeschnittenes
   gzip und ein tar, das mitten in einer Datei endet, scheitern genau hier.
   Nichts wird geschrieben: eine Probe kann den Host nicht füllen, den sie
   schützen soll, und die Reihenfolge der Einträge im Archiv spielt keine Rolle.
   Ein Pfad mit `..`, absolut oder mit leerem Bestandteil bricht die Prüfung ab
   (`clean_name`, derselbe Riegel wie beim Restore). Ein **Verzeichnis**eintrag
   ist dagegen normal: `tar` schreibt für jedes Verzeichnis einen, sein Name
   endet auf `/` (die Archivwurzel ist `./`). Bis 0.3.9 verbot `clean_name`
   jeden solchen Namen und hielt damit jedes von `panel-backup` erzeugte Archiv
   für einen Pfadausbruch; der Eintragstyp entscheidet jetzt, ein abschließender
   `/` ist nur für eine Datei ungültig.
2. **Die Datenbank-Kopie wird geöffnet, nicht geglaubt.** Ein `.db`-Snapshot ist
   eine gewöhnliche SQLite-Datei: `SQLite format 3\0`, Seitengröße (512 … 65536,
   Zweierpotenz) und — wenn der Zähler in Byte 24…28 zu Byte 92…96 passt — die
   Seitenzahl im Kopf müssen zur Dateigröße passen. Das fängt die beiden Arten,
   wie eine Kopie in der Praxis bricht: ein abgebrochener Schreibvorgang (volle
   Platte) und eine Datei, die gar keine Datenbank ist. Wenn `sqlite3`
   installiert ist, fragt die Probe zusätzlich `PRAGMA integrity_check` — der
   Helfer benutzt dasselbe Werkzeug, ein Host, der ein Backup schreiben kann,
   kann also auch eines prüfen. Fehlt `sqlite3`, sagt der Bericht das, statt
   „ok“ zu behaupten.
3. **Die beiden Konfigurationsarchive** werden gelesen und auf ihren Inhalt
   geprüft: `paneld-etc-*.tgz` muss `paneld/` oder `kodimans/` enthalten,
   `nginx-sites-*.tgz` ein `nginx/sites-available/` — sonst käme ein Restore
   ohne Zertifikate bzw. ohne Vhosts zurück. Sondereinträge (Geräte, FIFOs)
   werden gezählt und übersprungen.
4. **Das Website-Archiv: das aktive Release, nicht der ganze Baum.** Alle
   Releases aller Sites zu hashen kostete wöchentlich Gigabytes für eine Aussage,
   die niemand braucht. Der erste Durchlauf sammelt nur die kleinen Fakten —
   das Ziel von `<slug>/current` (ein Symlink im Archiv, nie angelegt), die
   Manifeste `<slug>/manifests/<release>.json` und die Release-Namen. Der zweite
   Durchlauf hasht die Dateien des **aktiven** Releases (Fallback: neuester
   Name, wie `restore::extract_site`) und vergleicht sie mit dem Manifest, das
   der Deploy geschrieben hat. Eine Datei, die das Manifest nicht kennt, wird
   übergangen; eine, die es kennt und die fehlt oder anders ist, ist ein Befund.
   Eine Site ohne Manifest zählt als **übersprungen**, nicht als geprüft — das
   ehrliche „ich kann es nicht besser wissen“ statt eines grünen Hakens.
5. **Grenzen.** 200 000 Einträge je Archiv (`MAX_ENTRIES`, wie beim Restore),
   1 GiB dekomprimiert und gehasht (`MAX_BYTES`; ein Manifest deckt höchstens
   512 MiB je Site), 8 MiB je Manifest, 20 Befundzeilen. Ein erschöpftes Budget
   ist ein Befund, kein stilles Weiterlaufen: eine halbe Prüfung ist keine
   Zusage.
6. **Der Bericht ist eine Datei, keine Zeile.** `<root>/backup-probe.json`
   (`0600`, atomar über `.json.tmp` + `rename`) — `paneld` öffnet `panel.db`
   nicht, dieselbe Bauform wie `<stats>/<slug>.quota` und `notify.json`. Ein
   kaputter oder halb geschriebener Bericht liest sich als „noch nie gelaufen“;
   die nächste Probe überschreibt ihn. `Request::BackupProbe` schickt den
   Bericht plus das laufende Flag, `Request::BackupProbeRun` startet einen Lauf.
7. **Wöchentlich, neustartfest, nie doppelt.** Der Loop in
   `crate::backups::spawn` vergleicht stündlich die Uhr mit `at` im Bericht und
   startet, wenn der Lauf eine Woche her ist (oder nie lief); ein fester
   `sleep(7 Tage)` würde bei jedem Neustart weiter nach hinten rutschen. Die
   Sperre ist ein `flock` auf `<root>/backup-probe.lock` — `File::try_lock`,
   dasselbe Mittel wie beim Cron-Wrapper. Sie wird **vor** dem Start genommen,
   damit das „busy“ schon stimmt, wenn es gesendet wird; ein zweiter Klick
   bekommt `busy` statt einer zweiten Runde über dieselben Dateien. Der Knopf
   auf `/backups` ist dann `disabled`, solange eine Probe läuft.
8. **Der Alarm ist ein Vergleich.** `backup-probe` ist kritisch, wenn der letzte
   Lauf Befunde hatte, und eine Warnung, wenn der letzte Lauf älter als acht
   Tage ist (eine Woche plus ein Tag Luft für einen Host, der aus war). Ein
   Verzeichnis ohne jede Sicherung bleibt bei `backup-missing`: zwei Meldungen
   für dasselbe leere Verzeichnis bringen Menschen nur bei, beide zu ignorieren.
9. **Was die Probe nicht beweist:** dass nginx die Konfiguration gegen das
   installierte nginx akzeptiert, dass ein Paket installiert ist, oder dass die
   Datenbank in der Version öffnet, gegen die `panel-web` gebaut ist. Sie
   beweist, dass die Bytes da, vollständig und seit dem Deploy unverändert sind.
10. Ohne Browser: `panelctl backup-probe` druckt den letzten Bericht (Exit 2
    bei Befund, 1 wenn nie gelaufen), `--run` startet eine Probe und wartet auf
    den Bericht. Auf der Seite steht derselbe Bericht als Karte über der Liste,
    mit einer Zeile je Teil und den Befunden; der Start landet als
    `backup_probe` im Audit-Log, ein `busy` als `?err=probe_busy` ohne
    Audit-Zeile (es ist kein Schreibvorgang).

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
| `paneld.service` | `User=root`, `RuntimeDirectory=paneld`, `StateDirectory=paneld`, `Environment=TMPDIR=/run/paneld` (ufw schreibt seine Regeldateien über `mkstemp` und braucht ein schreibbares Temp-Verzeichnis), `ProtectSystem=strict`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL CAP_NET_ADMIN`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (Netlink für `iptables`/`nft`), `ReadWritePaths` nur `/etc/nginx`, `/etc/paneld`, `/etc/php`, `/var/www`, `/var/lib/paneld`, `/var/lib/nginx`, `/var/log/nginx`, `/run/paneld`, `/etc/ufw`, `/etc/cron.d`, `/var/log/kodimans`, `/etc/mysql`, `/var/log/mysql` und `-/var/backups/kodimans-panel`, `-/run/ufw.lock`, `-/run/mysqld` (ein führendes `-` hält die Unit startfähig, solange es den Pfad noch nicht gibt; `/etc/cron.d`, `/var/log/kodimans` und — sofern MariaDB installiert ist — `/var/log/mysql` legt `postinst` an, der Smoke-Test liest die Liste aus der laufenden Unit zurück; `/etc/mysql` und `/var/log/mysql` fehlten noch in 0.2.1, der erste Slow-Log-Speichervorgang scheiterte deshalb mit „Read-only file system") |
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
`[trusted=yes]`. Daneben schreibt der Lauf `index.html`, die Startseite der
veröffentlichten Wurzel, aus der Vorlage `packaging/apt/index.html`: mit
`.nojekyll` erzeugt GitHub Pages keine Verzeichnisliste, ohne diese Datei
antwortet die Wurzel der Repository-URL mit `404`, während `dists/…` und die
`.deb` erreichbar bleiben — apt merkt davon nichts, weil es nur unterhalb von
`dists/` lädt.

`selftest.sh` prüft das Ergebnis mit apt selbst, unprivilegiert und mit eigenem
`Dir`/`Dir::State`/`Dir::Etc::trusted*` (die Systemlisten bleiben unberührt):
`apt-get update` muss das Repo akzeptieren, jede Version muss sich auflösen
lassen, ein manipuliertes `Packages.gz` muss am Hash scheitern und eine Signatur
mit fremdem Schlüssel an `signed-by` — der letzte Punkt ist der, der beweist,
dass apt die Signatur überhaupt prüft. Signiert wird dabei mit einem
Wegwerf-Schlüssel im temporären Home; in CI läuft derselbe Test zweimal (mit
Dummy-Paketen und mit dem echten `.deb`).

Das alles sieht den lokalen Baum. Was der Webserver ausliefert, prüft
`verify-published.sh` — dieselbe Kette über HTTP und ohne apt: `InRelease` mit
`gpgv` gegen den Schlüssel, den die Seite selbst ausliefert (dearmoriert, nicht
importiert, damit keine Selbstsignatur mitentscheidet), der Fingerprint der
Startseite gegen `VALIDSIG`, `Packages(.gz)` gegen die `SHA256`-Zeilen in
`InRelease`, der Indexeintrag der gefragten Version und Größe/SHA256 der
Pool-Datei. Es läuft damit auch dort, wo es kein apt gibt (Workstation), und
`--version` ist Pflicht, weil ein zwischengespeicherter alter Index sonst
bestehen würde. `build-repo-test.sh` deckt ohne apt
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
  ist) ist umgesetzt, ebenso EAB (`acme_eab_kid`/`acme_eab_hmac`), ein
  Rate-Limit-Backoff nach Fehlversuchen und seit 0.3.4 dns-01 für Wildcards —
  ohne `[dns]` zweistufig und von Hand, weil das Panel dann keine
  DNS-Zugangsdaten hat. Seit dem 5.12.2026 gibt es die Provider-Anbindung
  (`DnsProvider`, Cloudflare über `[dns]`): sie setzt die Records selbst,
  schließt die Order in einem Lauf ab und erneuert ein Wildcard-Paar auch ohne
  Menschen. Offen ist an diesem Punkt nur noch der Lauf gegen die echte API
  (`OFFEN.md`, Abschnitt 2) und weitere Anbieter.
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

