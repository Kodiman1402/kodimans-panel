# Kodimans Server Panel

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

* `paneld` — privilegierter Daemon, nur Unix-Socket (`0600`) + Token, kein
  Netzwerk-Listener, typisierte Allowlist-Operationen. Ausgehend nur HTTPS zur
  konfigurierten ACME-Directory-URL.
* `panel-web` — unprivilegierte UI (Axum, SSR): Setup-Wizard für den ersten
  Admin, Login/Logout, Dashboard, Site-CRUD (`/sites`), Konten-Verwaltung
  (`/account`, `/users`), `/healthz`, `/api/diagnose`. Bindet nur Loopback, TLS
  gehört vor einen Reverse-Proxy.
* Site-Formulare validieren vor dem Daemon-Aufruf (Domains, Slugs, Upstreams)
  und zeigen Daemon-Fehler im Formular an; abgelehnte Vhosts bleiben mit
  Status `error` und `last_error` in der Liste sichtbar.
* Konten: Passwortwechsel mit Prüfung des aktuellen Passworts (meldet alle
  anderen Sitzungen ab), Sitzungsliste mit IP/Gerät und „alle anderen
  abmelden“, Benutzerverwaltung für Admins (anlegen, Rolle ändern, löschen).
  Der letzte Admin kann weder herabgestuft noch gelöscht werden, das eigene
  Konto ändert man nur über `/account`.
* Audit-Log (`/audit`, `admin` und `operator`): alle Anmelde-, Konto-, Site-
  und Deploy-Aktionen mit Zeit, Benutzer, Ziel, Detail und IP; filterbar nach
  Benutzer, Aktion und Freitext (Ziel/Detail), 50 Einträge pro Seite, neueste
  zuerst. Einträge werden nie nachträglich geändert.
* Auth: Argon2id (19 MiB, t=2), Session-Cookies `HttpOnly`/`SameSite=Strict`,
  in der DB liegt nur der SHA-256 des Tokens, CSRF-Schutz auf allen Formularen,
  Lockout nach fünf Fehlversuchen pro Konto und pro Client, Audit-Log in SQLite.
* `panelctl` — CLI: `doctor`, `ping`, `config`, `render`, `nginx-test`,
  `site apply`, `site remove`, `deploy zip`, `deploy git`,
  `release list|activate|remove`.
* nginx-Vhosts generieren, atomar schreiben, per `nginx -t` prüfen, reloaden —
  **mit automatischem Rollback**, wenn der Test fehlschlägt.
* Statische Sites (auch SPA/WordPress/Laravel-Presets) und Reverse-Proxys,
  ACME-Challenge-Pfad, `.git`/`.env`-Schutz, PHP-Quellcode-Schutz.
* Optional TLS: selbstsignierte Zertifikate (SAN für alle Domains) oder
  Let's Encrypt über ACME http-01 inkl. automatischer Erneuerung alle sechs
  Stunden, HTTP→HTTPS-Redirect.
* Release-Verzeichnisse mit atomarem `current`-Symlink und Retention.
* ZIP-Deploy pro statischer Site: Upload wird gestreamt (512-KiB-Chunks über den
  Socket, Limit 64 MiB), im Daemon zwischengelagert (`0600`), entpackt,
  aktiviert und in `deploys` protokolliert. Die Deploy-Seite listet die letzten
  Releases, schaltet sie per Klick wieder aktiv (Rollback) und löscht einzelne
  Releases nach einer Bestätigungsseite — das aktive bleibt geschützt.
* Git-Deploy pro statischer Site: Repository (`https://` oder `file://`) und
  Branch in der Deploy-Seite hinterlegen, per Knopf oder Webhook ziehen. Der
  Daemon klont flach (`--depth 1`), entfernt `.git`, lehnt Symlinks ab und legt
  ein normales Release an; der Commit steht in der Historie. Der Webhook
  (`POST /hooks/git/<slug>/<token>`) ist pro Site tokengeschützt und wird
  auditiert.
* Drei Profile: `dev`, `local-nginx` (macOS), `production` (Ubuntu 24.04).
* Debian-Paket für Ubuntu 24.04 (`packaging/`): `paneld`, `panel-web` und
  `panelctl`, zwei gehärtete systemd-Units (`ProtectSystem=strict`,
  `NoNewPrivileges`, eingeschränkte Capabilities), Systembenutzer `panelweb`
  und Gruppe `kodimans`. Die UI läuft unprivilegiert: Socket `0660`, IPC-Token
  `0640`, eigene SQLite-DB unter `/var/lib/kodimans-panel-web`, `Secure`-Cookie
  hinter dem Reverse Proxy. Dazu `build-deb.sh`, `smoke-test.sh` und eine
  Installationsanleitung.

## Schnellstart (macOS, arm64)

```bash
brew install nginx
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
cargo build --release

# Sandbox-Konfiguration (Ports 8080/8443, UI auf 8444, alles unter /tmp/rp)
cat > panel.toml <<'EOF'
profile = "local-nginx"
root = "/tmp/rp"
http_port = 8080
https_port = 8443
listen = "127.0.0.1:8444"
EOF

./target/release/paneld &            # legt Sandbox, Socket, Token und panel.db an
./target/release/panel-web &         # UI auf http://127.0.0.1:8444
open http://127.0.0.1:8444           # Setup-Wizard: Admin-Konto anlegen
./target/release/panelctl doctor     # zeigt Pfade, nginx-Version, Daemon-Status
curl -H 'Host: demo.example.com' http://127.0.0.1:8080/
```

Sites legst du im Browser unter **Sites → + neue Site** an (`/sites/new`) und
löschst sie über die Bestätigungsseite. Derselbe Weg über die CLI:

```bash
./target/release/panelctl site apply --name Demo --domain demo.example.com
```

Deploys und Rollbacks gehen denselben Weg über den Daemon — ohne Browser:

```bash
./target/release/panelctl deploy zip demo --file site.zip
./target/release/panelctl deploy git demo --repo https://github.com/owner/repo.git --branch main
./target/release/panelctl release list demo            # neueste zuerst, aktive mit "(active)"
./target/release/panelctl release activate demo 0000000001-000000000   # Rollback
./target/release/panelctl release remove demo 0000000001-000000000     # aktives Release: verweigert
```

`deploy zip` schickt das Archiv in 512-KiB-Chunks durch den Socket (Grenze 64 MiB,
identisch zur Web-UI), `deploy git` akzeptiert nur `https://` und `file://`.

Der Wizard erscheint nur, solange kein Benutzer existiert (`/setup` leitet sonst
auf `/login`). Passwortregel: mindestens 12 Zeichen, kein Benutzername im
Passwort, keine Standardpasswörter. Sessions laufen nach 12 Stunden ab.

Unter **Konto** (`/account`) änderst du dein Passwort und siehst alle aktiven
Sitzungen (IP, Gerät, Ablauf) — „Alle anderen Sitzungen abmelden“ beendet alle
anderen Browser. Admins legen unter **Benutzer** (`/users`) Konten an, ändern
Rollen (`admin`, `operator`, `viewer`) und löschen Konten; der letzte Admin
bleibt geschützt.

`demo.example.com` löst nicht öffentlich auf — der Test mit `-H Host:` zeigt,
dass der Vhost korrekt antwortet. Für einen echten Browser-Test einen Eintrag
in `/etc/hosts` auf `127.0.0.1 demo.example.com` setzen.

TLS, selbstsigniert (Browser zeigen eine Warnung):

```bash
./target/release/panelctl site apply --name "Shop" --domain shop.example.com --tls self_signed
curl -k -H 'Host: shop.example.com' https://127.0.0.1:8443/
```

Let's Encrypt (ACME http-01):

```toml
# panel.toml
acme_email = "admin@example.com"                 # schaltet ACME ein (Pflicht)
# acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"  # Staging
```

```bash
./target/release/panelctl site apply --name Shop --domain shop.example.com --tls acme
```

Voraussetzungen: Die Domain löst öffentlich auf Port 80 auf diesen Host auf, und
`paneld` darf ausgehend HTTPS zum CA sprechen. Der Daemon legt für die
Validierung kurz einen HTTP-Vhost an, der ausschließlich
`/.well-known/acme-challenge/` beantwortet; schlägt die Bestellung fehl, wird die
vorherige Konfiguration wiederhergestellt. Zertifikat, Key und die
Domain-Metadaten (`acme.json`) liegen unter `<root>/certs/<slug>/`, das
Panel-Konto unter `<root>/certs/acme-account.json` (`0600`).

`paneld` prüft beim Start und danach alle sechs Stunden, ob ein Zertifikat in
weniger als 30 Tagen abläuft, und erneuert es im Hintergrund. Erneuerung nutzt
den laufenden Vhost und unterbricht die Site nicht. Zum Ausprobieren ohne
Rate-Limit-Risiko `acme_directory` auf die Staging-URL setzen (Zertifikate sind
dort nicht vertrauenswürdig). Ohne `acme_email` ist ACME aus; das Dashboard
zeigt dann eine Warnung und `tls = acme` wird mit `acme_not_configured`
abgelehnt.

## Deploy (ZIP-Upload)

1. Site im Browser anlegen (Typ „statisch“); Domain zeigt auf den Server.
2. In der Site-Liste auf **Deploy** klicken oder direkt
   `/sites/<slug>/deploy` öffnen.
3. ZIP auswählen und hochladen. `index.html` muss im Archiv **auf der obersten
   Ebene** liegen — `<meinordner>/index.html` würde als
   `<slug>/current/meinordner/index.html` ausgeliefert.
4. Der Upload läuft als Stream zum Daemon (max. 64 MiB, Chunks à 512 KiB).
   Das neue Release wird entpackt und `current` atomar umgehängt — nginx liest
   die Dateien pro Request, ein Reload ist also nicht nötig. Die letzten fünf
   Releases bleiben liegen. Abgelehnte Archive (Zip-Slip, Symlinks,
   Zip-Bomben, Doppeleinträge) erzeugen **kein** neues Release und lassen
   `current` unangetastet.
5. Rollback: In der Historie steht neben jedem älteren Release ein
   **Aktivieren**-Knopf. Er hängt `current` auf dieses Release zurück
   (`ReleaseActivate`), ohne Dateien zu kopieren oder zu löschen — der Wechsel
   ist beliebig oft in beide Richtungen möglich. Nur `admin`/`operator`,
   CSRF-geschützt und nur bei statischen Sites; ein unbekannter Release-Name
   wird mit 422 abgelehnt und ändert nichts.
6. Aufräumen: Der **Löschen**-Link einer Zeile öffnet eine Bestätigungsseite
   und löscht danach das Release-Verzeichnis (`ReleaseRemove`), nicht nur die
   Zeile in der Historie. Das aktive Release ist ausgenommen — `current` würde
   sonst ins Leere zeigen; der Daemon antwortet mit `release_active` und die
   Seite erklärt es (422). Ein gelöschtes Release lässt sich nicht
   wiederherstellen, ist also auch kein Rollback-Ziel mehr.

Dieselben vier Schritte gehen auch ohne Browser über `panelctl` (siehe oben:
`deploy zip`, `deploy git`, `release list`, `release activate`, `release remove`).
Die Weboberfläche bleibt der bequemere Weg, weil sie die Historie mit Quelle,
Größe und Zeitstempeln zeigt; die CLI ist der Weg für Skripte, Cronjobs und
Abnahmeläufe — `packaging/smoke-test.sh` fährt genau diese Sequenz in CI.

Wichtig für den Proxy vor `panel-web`: `panel-web` selbst erlaubt 64 MiB plus
Formular-Overhead, der Proxy muss das ebenfalls durchlassen — bei nginx
`client_max_body_size 64m;` im Panel-Vhost, bei Caddy
`request_body { max_size 64MB }`. Sonst bricht der Upload mit 413 ab, bevor die
Anwendung ihn sieht.

## Deploy aus Git (Webhook)

1. Auf der Deploy-Seite einer **statischen** Site im Feld „Git-Quelle“ die
   Repository-URL (`https://…` oder `file:///pfad/zum/repo`) und den Branch
   eintragen (leer = `main`), dann **Speichern und ziehen**. Der erste Speicher-
   vorgang erzeugt den Webhook-Token; er bleibt auch beim Abschalten der URL
   erhalten.
2. Der Daemon klont nur den Branch-Kopf, liest `HEAD`, entfernt `.git` und
   kopiert den Worktree in ein neues Release — dieselben Regeln wie beim ZIP:
   Symlinks und Spezialdateien werden abgelehnt, Eintrags- und Größenlimits
   gelten, `current` wird erst nach vollständigem Kopieren getauscht. Die
   Historie zeigt Quelle `git` und den Commit (7 Zeichen).
3. **Webhook** für GitHub/GitLab: In der Forge einen Webhook auf
   `https://<panel-domain>/hooks/git/<slug>/<token>` (POST, Inhalt egal)
   eintragen — die Adresse steht auf der Deploy-Seite. Antworten: `202` mit
   Release und Commit, `409` wenn kein Repository hinterlegt ist (oder die Site
   ein Reverse-Proxy ist), `502` wenn der Klon scheitert, `503` wenn `paneld`
   nicht läuft. Ein falscher Token antwortet wie eine unbekannte Site mit `404`.
4. **Token erneuern** macht die alte Adresse sofort ungültig; Depot-Adresse in
   der Forge dann nachziehen. Jeder Webhook-Aufruf landet im Audit-Log
   (Aktor `webhook`), inklusive abgelehnter Versuche.
5. `panel-web` muss für die Forge erreichbar sein (Reverse-Proxy, TLS); es gibt
   keinen eigenen Netzwerk-Listener für `paneld`. `git` muss auf dem Server
   installiert sein — `panelctl doctor` bzw. das Dashboard warnt sonst.

Grenzen: keine privaten Repositories (kein `ssh://`, keine Deploy-Keys), keine
Submodules, keine Signaturprüfung des Webhook-Bodys. `file://` ist für lokale
Spiegel gedacht; die Rechte entsprechen einem ZIP-Upload durch denselben
Account.

## Installation auf Ubuntu 24.04

```bash
sudo apt-get install -y nginx git openssl
./packaging/build-deb.sh
sudo dpkg -i dist/kodimans-panel_<version>_<arch>.deb
sudo ./packaging/smoke-test.sh          # Units, Rechte, DB, /healthz, Site-Test
```

Das Paket legt `/etc/kodimans/panel.toml` an (Profil `production`, Gruppe
`kodimans`, DB unter `/var/lib/kodimans-panel-web`), aktiviert `paneld` und
`panel-web`, installiert `panelctl` unter `/usr/bin` und den Backup-Helfer unter
`/usr/lib/kodimans-panel/` (Timer liegt bei, bleibt aber aus). Die UI lauscht auf
`127.0.0.1:8443`; TLS und der öffentliche Name gehören in einen eigenen
Reverse-Proxy-Vhost (`client_max_body_size 64m`).

Vollständig inklusive Reverse-Proxy-Beispiel, Backup, Upgrade, Rollback und
Härtungs-Checks: [`docs/INSTALL-UBUNTU.md`](docs/INSTALL-UBUNTU.md).

Dass ein Upgrade den Zustand behält und ein `apt purge` Websites nicht anfasst,
prüft [`packaging/lifecycle-test.sh`](packaging/lifecycle-test.sh) gegen zwei
`.deb`s mit unterschiedlicher Version — es läuft in CI als eigener Job und ist
bewusst destruktiv (Datenbank und `/etc/kodimans` sind danach weg).

Ohne eigenen Server lässt sich das Paket auf einer Wegwerf-VM testen:
[`packaging/proxmox/`](packaging/proxmox/README.md) legt per `qm` und
cloud-init eine Ubuntu-24.04-VM an, installiert dort (optional in der VM
gebaut) das `.deb` und fährt denselben Smoke-Test — inklusive Snapshot und
Rollback.

## Konfiguration

`panel.toml` (siehe `panel.toml.example`, `/etc/kodimans/panel.toml` im Paket)
oder `PANEL_CONFIG=/pfad/panel.toml`. Unbekannte Schlüssel werden abgelehnt,
damit Tippfehler nicht still ignoriert werden.

| Profil | Root | nginx | Reload | Ports |
| --- | --- | --- | --- | --- |
| `dev` | `./.sandbox` | Fakes | – | – |
| `local-nginx` | `~/Library/Application Support/kodimans-server-panel` | Homebrew-nginx, eigenes Prefix | `nginx -s reload` | 8080/8443 |
| `production` | `/var/lib/paneld` | `/usr/sbin/nginx` | `systemctl reload nginx` | 80/443 |

Schlüssel für den Betrieb unter getrennten Benutzern (alle optional, Default
ist das bisherige Verhalten):

| Schlüssel | Bedeutung |
| --- | --- |
| `group` | Gruppe, die IPC-Socket (`0660`) und Token (`0640`) lesen darf; ohne Angabe bleiben beide root-only. Numerische gid wird akzeptiert. |
| `db` | SQLite-Datei der UI (absolut), Default `<root>/panel.db`. Im Paket `/var/lib/kodimans-panel-web/panel.db`. |
| `trust_proxy` | `X-Forwarded-Proto` glauben: Cookies bekommen `Secure`, sobald der Proxy HTTPS meldet. Nur setzen, wenn die UI ausschließlich über den Proxy erreichbar ist. |

## Sicherheitsmodell (Kurzfassung)

* Nur `paneld` läuft privilegiert und hat **keinen Netzwerk-Listener**;
  ausgehend spricht es nur HTTPS mit der konfigurierten ACME-Directory.
* Die UI erreicht den Daemon über einen Unix-Socket mit Zufallstoken; beides ist
  standardmäßig `0600`/root-only. Im Paket teilen sich `paneld` (root) und
  `panel-web` (User `panelweb`) die Gruppe `kodimans`: Socket `0660`, Token
  `0640`, Verzeichnis `/run/paneld` `0750`. Zertifikate und Staging-Uploads
  bleiben `0700` und damit für die UI unsichtbar.
* Jede Anfrage wird im Daemon erneut validiert (Defense in Depth), auch wenn
  die Web-Schicht schon geprüft hat.
* Domains, Slugs und Pfade sind typisierte Werte (`Domain`, `Slug`), keine
  freien Strings; Pfade werden zusätzlich gegen nginx-Metazeichen geprüft.
* Vhosts werden erst nach erfolgreichem `nginx -t` aktiv; bei Fehlern wird die
  vorherige Datei byte-genau wiederhergestellt.
* Deployments schreiben nie in das laufende Verzeichnis, sondern tauschen
  `current` atomar. Archive landen zuerst in `<root>/uploads` (`0600`), werden
  gegen Zip-Slip, Symlinks und Zip-Bomben geprüft und bei jedem Fehler wieder
  gelöscht; ein CSRF-Token wird geprüft, bevor das erste Archivbyte den Daemon
  erreicht.
* Git-Deploys laufen als `git`-Kindprozess mit geleertem Environment
  (`env_clear`, `GIT_CONFIG_NOSYSTEM`, `GIT_TERMINAL_PROMPT=0`), erlaubten
  Protokollen `https`/`file` (`ext::` ist gesperrt), 120-Sekunden-Timeout und
  flachem Clone. Der Worktree wird mit denselben Regeln wie ein Archiv in ein
  Release kopiert (Symlinks abgelehnt, Größenlimits, `.git` entfernt). Der
  Webhook ist tokengeschützt, vergleicht in konstanter Zeit und protokolliert
  jeden Versuch im Audit-Log.
* Die Web-Schicht hält keine privilegierten Rechte: sie spricht nur über den
  Socket mit `paneld`. Passwort-Hashes (Argon2id) und Sessions liegen in
  `panel.db` (`0600`); der Server-Secret für CSRF-Tokens steht in `settings`.
* Alle HTML-Antworten tragen `Cache-Control: no-store`, `Content-Security-Policy`
  (`default-src 'none'`), `X-Content-Type-Options` und `Referrer-Policy`.

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Tests

```bash
cargo test --workspace          # 298 Tests, inkl. echtem nginx-Integrationstest
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Der Integrationstest (`crates/panel-system/tests/nginx_sandbox.rs`) startet ein
echtes nginx in einem temporären Prefix, prüft HTTP 200, Alias-Antwort,
`.env`-Schutz, Proxy-Konfiguration, den TLS-Redirect und den ACME-Bootstrap
(Challenge-Datei wird ausgeliefert, alles andere ist 404, Restore stellt den
vorherigen Vhost byte-genau wieder her). Fehlt nginx, wird der Test
übersprungen statt zu scheitern.

Die ACME-Protokollschicht selbst braucht einen echten CA-Endpunkt; die
Entscheidungslogik (Erneuerungsfenster, Domain-/CA-Wechsel,
Challenge-Token-Prüfung, Konto-Datei, `pending_renewals`) ist ohne Netz
unit-getestet. Der Durchlauf gegen Let's Encrypt Staging ist in
`docs/ARCHITECTURE.md` beschrieben.

Die `panel-web`-Tests fahren den echten Router (`tower::oneshot`) gegen ein
Stub-`paneld` auf einem temporären Unix-Socket: Site anlegen/löschen,
CSRF- und Rollenprüfung, Daemon-Fehler und Domain-Konflikte sind damit ohne
root und ohne nginx abgedeckt. Dazu kommen Passwortwechsel (inkl.
Sitzungs-Invalidierung), Sitzungsliste, Benutzerverwaltung und die
Schutzregeln für den letzten bzw. den eigenen Admin-Account. Der ZIP-Upload
wird als echtes `multipart/form-data` durch den Router geschickt: geprüft
werden Chunking (512 KiB), die Reihenfolge `begin → chunk… → commit`, das
Byte-genaue Wiederzusammensetzen, `abort` auf jedem Fehlerpfad und der
Eintrag in der Deploy-Historie. Rollback und Release-Löschung laufen ebenfalls
durch den Router: `ReleaseActivate` bewegt nur `activated_at`, das Löschen
leert Dateiverzeichnis und Historiezeile, und das aktive Release wird mit 422
abgelehnt. Das Audit-Log wird auf DB- und HTTP-Ebene geprüft: Filter nach
Benutzer/Aktion, Suche in Ziel und Detail (`%` bleibt Literal), Sortierung,
Paging per `LIMIT/OFFSET`, das Klemmen kaputter `page`-Werte, die
Rollenprüfung (403 für `viewer`) und die Maskierung gespeicherter Details.

Git-Deploys werden auf allen Ebenen getestet: `panel-system` klont echte lokale
Repositories (`file://`) mit `git`, prüft Commit, fehlende Branches, belegte
Staging-Verzeichnisse und das Entfernen von `.git`; der Daemon-Test deckt
Staging-Aufräumen und Fehlercodes ab (`validation`, `not_found`, `git`).
`panel-web` schickt Formular und Webhook durch den Router: Speichern+Ziehen
inkl. Historie und Audit, ungültige URLs ohne Daemon-Aufruf, 403 für `viewer`,
422 für Reverse-Proxys, 404 für falsche/fehlende Tokens, 409 ohne Repository,
502 bei Clone-Fehlern sowie Token-Rotation. Fehlt `git`, überspringen diese
Tests sich selbst.

## Repository

```
crates/panel-core      reine Domänenlogik (Validierung, keine IO)
crates/panel-ipc       JSON-RPC über Unix-Socket (Framing, Client, Server)
crates/panel-system    nginx, Pfad-Layout, Zertifikate (openssl + ACME), Releases,
                       Benutzer-/Gruppen-Helfer
crates/panel-web       unprivilegierte UI (Axum, SSR)
crates/paneld          privilegierter Daemon (Binary)
crates/panel-cli       panelctl (Binary)
migrations/            SQLite-Schema für die Web-Schicht
packaging/             Debian-Paket, systemd-Units, sysusers, Smoke-Test,
                       Proxmox-Test-VM (qm + cloud-init)
docs/                  Architektur, Installation (Ubuntu), Sicherheit, Release
```

## Roadmap

1. **Phase 1** – `panel-web`: Wizard, Login, Sessions, SQLite-Migrationen,
   Site-CRUD sowie Konten (Passwortwechsel, Sitzungsliste, Rollen und
   Benutzerverwaltung) sind fertig. Offen bleibt die Entscheidung, ob Sites
   echtes Bearbeiten brauchen — derzeit schreibt „gleicher Name“ die Site neu.
2. **Phase 2** – Let's Encrypt (ACME http-01) inkl. Konto-Verwaltung,
   Bootstrap-Vhost und Hintergrund-Erneuerung ist fertig. Offen sind DNS-01
   (Wildcards), EAB und feinere Retry-/Rate-Limit-Steuerung.
3. **Phase 3** – ZIP-Upload inkl. Streaming zum Daemon, Zip-Slip-Schutz,
   Release-Aktivierung, Deploy-Historie, Rollback auf ein älteres Release per
   Klick, das Löschen einzelner Releases (aktives Release geschützt) und
   Git-Pull mit Webhook sind fertig. Offen sind private Repositories
   (Deploy-Key/`ssh://`), Submodules und eine Signaturprüfung des Webhook-Bodys.
4. **Phase 4** – Audit-Log-UI (Filter nach Benutzer/Aktion/Freitext, Paging,
   Zugriff für `admin`/`operator`), Betrieb unter getrennten Benutzern (Gruppe
   für Socket/Token, eigene DB für die UI, `Secure`-Cookie hinter dem Proxy) und
   die Ubuntu-24.04-Paketierung (Debian-Paket, zwei gehärtete systemd-Units,
   Smoke-Test, Installationsanleitung) sind fertig. Offen: signiertes
   Repository, private Git-Repositories (Deploy-Key/`ssh://`), Submodules,
   `X-Hub-Signature-256`, Audit-Retention und CSV-Export — siehe
   [`docs/RELEASE.md`](docs/RELEASE.md).

## Lizenz

MIT OR Apache-2.0 — siehe [`LICENSE-MIT`](LICENSE-MIT) und
[`LICENSE-APACHE`](LICENSE-APACHE).
