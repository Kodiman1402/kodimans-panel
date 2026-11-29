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
| `http.rs` | Antwort-Helfer: Security-Header, Cookies, CSRF-Prüfung, Fehlerseiten |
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
3. Der Daemon rendert, testet und reloadet; `SiteAppliedReport` oder
   `RpcError` kommen zurück. Erfolg ⇒ `sites.status = active`; Fehler ⇒
   `status = error` plus `last_error`, das Formular zeigt die Meldung erneut an.
4. `POST /sites/{slug}/delete` (nach Bestätigungsseite `GET …/delete`) ruft
   `SiteRemove`; erst danach verschwindet die Zeile. Ein abgelehntes Entfernen
   markiert die Site als `error`, statt sie zu verstecken.

Die Datenbank ist die Sicht des Panels, der Daemon bleibt die Wahrheit für
nginx: Weicht beides ab, zeigt die Liste das in der Spalte „nginx“ an.
Audit-Einträge: `site_apply`, `site_apply_failed`, `site_remove`,
`site_remove_failed`, `site_deploy`, `site_release_activate`,
`site_release_remove`, `site_git_save`, `site_git_pull`,
`site_git_pull_failed`, `site_git_token`, `site_git_hook`,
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

## Audit-Log

`audit_log` (Migration 0001) ist append-only: `panel-web` schreibt, es gibt kein
`UPDATE` und kein `DELETE` im Code. Gespeichert werden `at` (Unix-Sekunden),
`actor` (Benutzername, bei fehlgeschlagenem Login der versuchte Name), `action`
(Code aus der Liste unten), `target` (Slug, Username oder Sitzungs-Hash),
`detail` (Freitext) und `ip`.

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
`site_release_activate`, `site_release_remove`, `user_create`, `user_role`,
`user_delete`. Die Anzeige übersetzt die Codes ins Deutsche und stellt den
Rohcode klein darunter — so passen Bildschirm und Datenbank zusammen. Unbekannte
Codes werden unverändert ausgegeben.

Eine Retention (Löschung alter Einträge) gibt es bewusst noch nicht; die
Tabelle wächst mit einer Zeile pro Aktion.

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
* `AcmeIssuer::pending_renewals` liest `<ssl>/*/acme.json`. Selbstsignierte
  Zertifikate haben keine Metadaten und werden nie angefasst.
* `paneld` startet beim Hochfahren und danach alle 6 Stunden einen
  `spawn_blocking`-Lauf. Erneuerung braucht **keinen** Bootstrap: jeder
  gerenderte TLS-Vhost beantwortet den Challenge-Pfad auf Port 80. Nach Erfolg
  ein `reload`, damit nginx die neuen Dateien liest.
* UI-Apply und Renewal teilen sich ein `Mutex`, damit nie zwei Orders für
  dieselbe Site parallel laufen. Rollen und Rechte spielen hier keine Rolle:
  das passiert im privilegierten Daemon, ohne Web-Request.

### Grenzen

* Nur http-01: keine Wildcard-Zertifikate, kein DNS-01; der Host muss auf
  Port 80 erreichbar sein.
* Kein EAB (ZeroSSL) und kein eigenes Rate-Limit-Backoff — Let's Encrypt
  drosselt selbst, Fehlversuche landen als Warnung im Log.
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

1. Die Deploy-Seite speichert pro Site `git_url` und `git_branch`
   (`POST /sites/<slug>/deploy/git`, Session + CSRF + `admin`/`operator` +
   `kind = static`). Beim ersten Speichern entsteht ein Webhook-Token
   (`auth::new_token()`, 64 Hex-Zeichen, UNIQUE-Index). Eine leere URL schaltet
   Git-Deploys ab, **behält** aber den Token — die Forge-Adresse bleibt gültig.
2. `panel-web` validiert das Formular mit `panel_system::git::GitSource::new`
   (nur `https://` und `file://`, druckbares ASCII, kein führendes `-`,
   Branch nach `git check-ref-format`-Regeln). Der Daemon prüft erneut.
3. `Request::GitPull { slug, url, branch }`: Der Daemon klont in
   `<root>/uploads/git-<id>` mit `git clone --depth 1 --single-branch --no-tags`,
   `env_clear()` (kein `GIT_DIR`, keine globale/System-Config,
   `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`), `protocol.allow=never`
   plus explizit `https`/`file` (`ext::` & Co. bleiben aus) und einem
   Wanduhr-Timeout von 120 s, das den Kindprozess killt. `git rev-parse HEAD`
   liefert den Commit; danach wird `.git` entfernt.
4. `Deployer::deploy_tree` kopiert den Worktree in ein frisches Release:
   `symlink_metadata` statt `follow` (Symlinks und Spezialdateien ⇒ Fehler),
   dieselben Limits wie beim Archiv (`max_entries`, `max_unpacked_bytes`),
   `0644`/`0755`, `.git` wird zusätzlich übersprungen. Publish und Prune sind
   identisch zum ZIP-Pfad, ein Fehler entfernt das halbe Release.
5. `panel-web` schreibt `source = 'git'` plus `commit_sha` in `deploys` und
   auditiert `site_git_save` / `site_git_pull`; die Historie zeigt den
   gekürzten Commit (7 Zeichen).
6. **Webhook** `POST /hooks/git/<slug>/<token>` ist die einzige Route ohne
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
7. `POST /sites/<slug>/deploy/git/token` rotiert den Token; die alte URL ist
   sofort ungültig. `POST /sites/<slug>/deploy/git/secret` setzt oder entfernt
   das Signatur-Secret (leer ⇒ aus, auditiert als `site_git_secret`). Token und
   Secret liegen im Klartext, weil die Seite sie erneut anzeigen muss — wie beim
   CSRF-Token gelten sie nur für eine Site und sind jederzeit ersetzbar.

**Grenzen:** kein Submodule-Update, keine Deploy-Keys/privaten Repositories
(kein `ssh://`), kein Replay-Schutz (ein abgefangener, signierter Body ist
innerhalb des Cooldowns höchstens einen weiteren Deploy wert). `file://` ist erlaubt,
damit lokale Spiegel und Tests funktionieren; wer es nutzt, kann wie beim
ZIP-Upload beliebige lesbare Dateien veröffentlichen — die Rechte sind also
nicht größer als beim bestehenden Upload.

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

### Deploys über `panelctl` (`DeployBegin`…`DeployAbort`, `GitPull`)

Die CLI ist ein zweiter Client desselben Protokolls, kein eigener Weg am Daemon
vorbei: `deploy zip` liest die Datei, schickt sie in 512-KiB-Chunks
(`UPLOAD_CHUNK_BYTES`, base64) und ruft `DeployCommit` — genau die Sequenz, die
`panel-web` für den Browser fährt. `deploy git` entspricht dem Formular
(`GitPull` mit `url`/`branch`), beide Enden validieren unabhängig
(`GitSource::new` im Daemon, `MAX_UPLOAD_BYTES` in beiden).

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
Units, `sysusers.d`-Definition, Conffile `/etc/kodimans/panel.toml`, den
Backup-Helfer unter `/usr/lib/kodimans-panel/`) mit `dpkg-deb` — ohne
`cargo-deb`, `dh` oder Netzwerk. Verdrahtung:

| Baustein | Wert |
| --- | --- |
| `paneld.service` | `User=root`, `RuntimeDirectory=paneld`, `StateDirectory=paneld`, `ProtectSystem=strict`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL`, `ReadWritePaths` nur `/etc/nginx`, `/etc/paneld`, `/var/www`, `/var/lib/paneld`, `/var/lib/nginx`, `/var/log/nginx`, `/run/paneld` |
| `panel-web.service` | `User=panelweb`, `Group=kodimans`, `StateDirectory=kodimans-panel-web`, `CapabilityBoundingSet=` (leer), `PrivateTmp=yes`, `ReadOnlyPaths=-/run/paneld -/var/lib/paneld` |
| `panel-backup.service` / `.timer` | `Type=oneshot`, `ProtectSystem=strict` mit `ReadWritePaths=/var/backups`, `NoNewPrivileges`, `PrivateDevices`; Timer täglich 03:15, `Persistent=true`, `WakeSystem=false`, vom Paket **nicht** aktiviert |
| IPC-Rechte | `Layout::ensure_dirs_for(gid)` → `run/` `0750` (Gruppe), `Server::with_group(gid)` → Socket `0660`, `ensure_token(.., gid)` → Token `0640`; `ssl/` und `uploads/` bleiben `0700` |
| Konfiguration | `group`, `db`, `trust_proxy` (siehe README); `trust_proxy` setzt `Secure` auf Session- und CSRF-Cookie, wenn `X-Forwarded-Proto: https` ankommt |
| Verifikation | `packaging/smoke-test.sh` (Units, Rechte, Token, DB, Backup-Helfer mit Retention in einem temporären Ziel, `/healthz`, `panelctl`, Site-Lebenszyklus, zwei ZIP-Deploys mit Rollback, ein Git-Deploy aus `file://`) und in CI zusätzlich `systemd-analyze verify` |

Für Handarbeit auf einer echten Maschine gibt es `packaging/proxmox/`: eine
Cloud-Init-VM auf Proxmox VE (`create-vm.sh`), ein Testlauf, der entweder ein
passendes `.deb` kopiert oder es in der VM baut (`push-and-test.sh`,
`vm-bootstrap.sh`, gedacht für arm64-Workstations), `verify-vm.sh` für den
Zustandsbericht nach Installation und Reboot (nur lesend, Exit 1 bei Abweichung)
und `destroy-vm.sh` zum Aufräumen. Der Smoke-Test ist derselbe wie in CI;
zusätzlich lassen sich Upgrade, Purge und die UI über einen SSH-Tunnel
durchspielen.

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
  ist) ist umgesetzt; offen sind DNS-01/Wildcards, EAB und ein eigenes
  Rate-Limit-Backoff.
* **Dateibesitz**: Sync von `www`-Dateien auf `web_user` (macOS `_www`,
  Ubuntu `www-data`) — bewusst noch nicht automatisiert.
* **Paketierung**: Debian-Paket, Units, sysusers, `build-deb.sh` und
  `smoke-test.sh` sind umgesetzt, `Maintainer:` und `repository` sind
  gesetzt. Offen sind ein signiertes Repository und ein Tarball-Release-Workflow
  pro Tag (siehe `docs/RELEASE.md`).
* **PHP-FPM**: eigener Adapter, eigener Socket pro Site, Presets dann scharf.
* **Sessions**: serverseitig in `sessions` (nur SHA-256 des Cookies), absolute
  TTL 12 h, Rollenwechsel wirkt sofort; Passwortwechsel und „alle anderen
  abmelden“ löschen fremde Sitzungszeilen.
* **Audit-Log**: Schreiben (alle Aktionen) und Lesen unter `/audit` mit
  Filtern und Paging sind umgesetzt (siehe oben); offen sind eine Retention für
  alte Einträge und ein CSV-Export für Prüfungen.
* **Site bearbeiten**: Derzeit schreibt „gleicher Name“ die Site neu
  (`POST /sites` mit existierendem Slug). Ein vorausgefülltes Formular unter
  `/sites/{slug}` ist noch nicht entschieden.
* **Git-Deploys**: Umgesetzt sind `https://`/`file://` mit Validierung im Daemon,
  flachem Clone, Symlink-Ablehnung und Webhook-Token (siehe oben). Offen sind
  private Repositories (Deploy-Key/`ssh://`), Submodules und die Prüfung von
  `X-Hub-Signature-256`; der Token im Pfad ist derzeit die einzige Absicherung.
* **Reload-Semantik**: `nginx -s reload` kehrt zurück, bevor alle Worker
  getauscht sind. Für sofortige Verifikation nach `apply` kurze Retry-Schleife
  im Client (der Integrationstest macht das bereits).

