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
  Admin, Login/Logout, Dashboard, Site-CRUD inkl. Bearbeiten (`/sites`,
  `/sites/{slug}`), Logs je Site (`/sites/{slug}/logs`), Zertifikatsstatus
  (`/certificates`, `/sites/{slug}/certificate`), Backups (`/backups`),
  Konten-Verwaltung (`/account`, `/users`), `/healthz`,
  `/api/diagnose`. Bindet nur Loopback, TLS gehört vor einen Reverse-Proxy.
* Site-Formulare validieren vor dem Daemon-Aufruf (Domains, Slugs, Upstreams)
  und zeigen Daemon-Fehler im Formular an; abgelehnte Vhosts bleiben mit
  Status `error` und `last_error` in der Liste sichtbar. „Bearbeiten“ schreibt
  dieselbe Site neu — der Slug bleibt, ein neuer Name ändert nur die Anzeige.
* PHP-FPM je Site: ein Feld „PHP“ im Site-Formular (auch `panelctl site apply
  --php 8.3`) gibt der Site einen **eigenen** Pool unter
  `<php_etc>/<version>/fpm/pool.d/<slug>.conf` mit eigenem Socket
  (`/run/php/<slug>.sock`), `open_basedir` auf das Site-Verzeichnis und
  `disable_functions` für `exec`/`shell_exec`/… Der Vhost bekommt eine
  `fastcgi_pass`-Location mit `try_files $uri =404` und
  `security.limit_extensions = .php`; ohne PHP bleibt es bei `404` für jede
  `.php`-Datei. Die Version muss installiert sein (`php8.3-fpm`), sonst lehnt
  der Daemon ab, statt auf einen Socket zu zeigen, den es nie geben wird.
* Logs je Site: **Logs** in der Liste zeigt die letzten Zeilen von
  `<slug>.access.log` bzw. `<slug>.error.log`, umschaltbar zwischen beiden und
  zwischen 100/200/500 Zeilen. Gelesen wird im Daemon (die Dateien gehören
  `root`), höchstens die letzten 256 KiB; ein noch nicht angelegtes Log erklärt
  die Seite, statt einen Fehler zu zeigen.
* Zertifikatsstatus: **Zertifikate** in der Navigation (`/certificates`) listet
  jedes Zertifikat im Zertifikatsverzeichnis mit Ablaufdatum, Restlaufzeit,
  SANs und Erneuerungsweg, die dringendsten zuerst; **Zertifikat** in der
  Site-Zeile (`/sites/{slug}/certificate`) zeigt Subject, Aussteller und
  Dateipfad. Ab **30 Tagen Restlaufzeit** — derselben Grenze, ab der der Daemon
  neu bestellt — steht „läuft bald ab“, danach „abgelaufen“; fehlende oder
  unlesbare Dateien sind eigene Zustände. Den Inhalt liest `paneld` mit
  `openssl` (die Dateien gehören `root`); über den Socket gehen nur Fakten.
* Backups: **Backups** in der Navigation (`/backups`) zeigt die Kopien aus
  `/var/backups/kodimans-panel` mit Stand, Teil, Größe und Alter (Ortszeit des
  Servers, darunter UTC); fehlt eine
  Sicherung der letzten zwei Tage, warnt die Seite, dass
  `panel-backup.timer` nicht läuft. **Backup jetzt starten** ruft
  `systemctl start panel-backup.service` — dieselbe Unit mit derselben Sandbox
  wie der Nachtlauf. Der Daemon listet das `0700 root`-Verzeichnis und schickt
  nur Namen, Größen und mtimes; Inhalte bleiben auf dem Host. Ein Lauf legt vier
  Dateien ab: den SQLite-Schnappschuss der UI-Datenbank, ein Archiv mit
  `/etc/paneld` (Zertifikate) **und** `/etc/kodimans/panel.toml` (Konfiguration),
  die nginx-Sites und `/var/www` samt Releases. **Löschen** entfernt genau eine
  Kopie nach einer Bestätigungsseite (`/backups/delete`, `admin`/`operator`);
  der Daemon akzeptiert nur einen Dateinamen aus seiner Liste, keine Pfade, und
  nur reguläre Dateien. Starten und Löschen dürfen
  nur `admin`/`operator`, jeder Versuch steht im Audit-Log
  (`backup_start`/`backup_start_failed`, `backup_remove`/`backup_remove_failed`).
* **Restore aus dem Backup:** Bei jedem `www-*.tgz` steht ein Formular
  „Wiederherstellen“ mit Site-Auswahl (`/backups/restore`, `admin`/`operator`,
  auditiert als `site_restore`/`site_restore_failed`). Der Daemon akzeptiert
  nur den Dateinamen aus der Liste (kein Pfad), liest aus dem Archiv den
  Release, auf den `current` zeigte (sonst den neuesten), und entpackt ihn in
  ein Staging-Verzeichnis: nur relative Pfade unterhalb
  `<slug>/releases/<release>`, keine Symlinks/Hardlinks/Geräte, feste Rechte
  `0644`/`0755`, Limits für Einträge und Größe. `Deployer::deploy_tree` kopiert
  das Ergebnis in ein **neues** Release und tauscht erst dann `current` — die
  laufende Version wird nie überschrieben und bleibt per Rollback erreichbar.
* Monitoring: Das Dashboard (`/`) zeigt Load (1/5/15 Minuten), CPU-Auslastung
  seit dem letzten Aufruf, belegten Arbeitsspeicher, Laufzeit und den
  Dateisystem-Stand des Panel-Roots — gelesen vom Daemon aus `/proc` und per
  `statvfs`, ohne Shell. Fehlt `/proc` (macOS), steht „—“ statt einer erfundenen
  Null. Dazu Warnkacheln aus vorhandenen Daten: Sites im Status `error`
  (Diagnose), Zertifikate mit ≤ 30 Tagen Restlaufzeit (`CertificateList`) und
  eine Sicherung, die älter als zwei Tage ist (`BackupList`). Jeder Vhost
  sendet `X-Content-Type-Options`, `X-Frame-Options` und `Referrer-Policy`,
  mit TLS zusätzlich `Strict-Transport-Security`.
* Konten: Passwortwechsel mit Prüfung des aktuellen Passworts (meldet alle
  anderen Sitzungen ab), Sitzungsliste mit IP/Gerät und „alle anderen
  abmelden“, Benutzerverwaltung für Admins (anlegen, Rolle ändern, löschen).
  Der letzte Admin kann weder herabgestuft noch gelöscht werden, das eigene
  Konto ändert man nur über `/account`.
* Audit-Log (`/audit`, `admin` und `operator`): alle Anmelde-, Konto-, Site-
  und Deploy-Aktionen mit Zeit, Benutzer, Ziel, Detail und IP; filterbar nach
  Benutzer, Aktion und Freitext (Ziel/Detail), 50 Einträge pro Seite, neueste
  zuerst. Einträge werden nie nachträglich geändert. **Als CSV herunterladen**
  (`/audit.csv`) nimmt den aktiven Filter mit und liefert alle passenden Zeilen
  als Datei (RFC 4180, Zeitstempel in ISO-8601, Zellen mit führendem `=`, `+`,
  `-` oder `@` werden entschärft, damit die Tabellenkalkulation sie nicht
  ausführt); jeder Export steht selbst im Log (`audit_export`). Retention ist
  optional: `audit_keep_days = 90` in `panel.toml` löscht ältere Einträge
  einmal täglich, protokolliert als `audit_prune`; ohne die Zeile bleibt das
  Log unbegrenzt.
* Auth: Argon2id (19 MiB, t=2), Session-Cookies `HttpOnly`/`SameSite=Strict`,
  in der DB liegt nur der SHA-256 des Tokens, CSRF-Schutz auf allen Formularen,
  Lockout nach fünf Fehlversuchen pro Konto und pro Client, Audit-Log in SQLite.
* `panelctl` — CLI: `doctor`, `ping`, `config`, `render`, `nginx-test`,
  `site apply`, `site remove`, `deploy zip`, `deploy git`,
  `release list|activate|remove`, `account list`, `account password`
  (Passwort zurücksetzen ohne Login, hebt alle Sitzungen des Kontos auf).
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
* Git-Deploy pro statischer Site: Repository (`https://`, `file://` oder
  `ssh://`) und Branch in der Deploy-Seite hinterlegen, per Knopf oder Webhook
  ziehen. Der Daemon klont flach (`--depth 1`), entfernt `.git` und
  `.gitmodules`, lehnt Symlinks ab und legt ein normales Release an; der Commit
  steht in der Historie. Private Repositories über ein Zugangstoken
  (GitHub/GitLab/Gitea, host-scoped als HTTP-Header, write-only gespeichert) oder
  über einen Deploy-Key (`panelctl git key|trust`, Host-Allowlist, gepinnte
  `known_hosts`); Submodules werden rekursiv Ebene für Ebene geprüft. Der
  Webhook (`POST /hooks/git/<slug>/<token>`) ist pro Site tokengeschützt und
  wird auditiert.
* Drei Profile: `dev`, `local-nginx` (macOS), `production` (Ubuntu 24.04).
* Debian-Paket für Ubuntu 24.04 (`packaging/`): `paneld`, `panel-web` und
  `panelctl`, zwei gehärtete systemd-Units (`ProtectSystem=strict`,
  `NoNewPrivileges`, eingeschränkte Capabilities), Systembenutzer `panelweb`
  und Gruppe `kodimans`. Die UI läuft unprivilegiert: Socket `0660`, IPC-Token
  `0640`, eigene SQLite-DB unter `/var/lib/kodimans-panel-web`, `Secure`-Cookie
  hinter dem Reverse Proxy. Dazu `build-deb.sh`, `smoke-test.sh` und eine
  Installationsanleitung.
* Signiertes APT-Repository (`packaging/apt/`): erzeugt `Release`, `Release.gpg`
  und `InRelease` mit dem eigenen Archivschlüssel, hält ältere Versionen im Pool
  (Rollback per `apt-get install kodimans-panel=<version>`) und prüft die eigene
  Signatur mit `apt-get update`, bevor etwas veröffentlicht wird.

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

Sites legst du im Browser unter **Sites → + neue Site** an (`/sites/new`),
änderst sie über **Bearbeiten** (`/sites/{slug}`; der Slug bleibt, auch wenn du
den Namen änderst) und löschst sie über die Bestätigungsseite. **Logs** in
derselben Zeile zeigt die letzten Zeilen des Access- oder Fehler-Logs. Derselbe
Weg über die CLI:

```bash
./target/release/panelctl site apply --name Demo --domain demo.example.com
```

Deploys und Rollbacks gehen denselben Weg über den Daemon — ohne Browser:

```bash
./target/release/panelctl deploy zip demo --file site.zip
./target/release/panelctl deploy git demo --repo https://github.com/owner/repo.git --branch main
# privat: Token aus einer Datei, nie als Argument (steht sonst in `ps`)
./target/release/panelctl deploy git demo --repo https://github.com/owner/repo.git \
  --token-file /root/.git-token --token-user oauth2
./target/release/panelctl release list demo            # neueste zuerst, aktive mit "(active)"
./target/release/panelctl release activate demo 0000000001-000000000   # Rollback
./target/release/panelctl release remove demo 0000000001-000000000     # aktives Release: verweigert
```

`deploy zip` schickt das Archiv in 512-KiB-Chunks durch den Socket (Grenze 64 MiB,
identisch zur Web-UI), `deploy git` akzeptiert nur `https://` und `file://`.
`--token-file` ist der einzige Weg, ein Token mitzugeben; ein leeres File
bedeutet „kein Token“.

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
# CAs mit External Account Binding (ZeroSSL, Google Trust Services): beide
# Zeilen genau so, wie die CA sie ausgibt — oder keine von beiden.
# acme_eab_kid = "kid-von-der-ca"
# acme_eab_hmac = "base64url-schluessel-von-der-ca"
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
den laufenden Vhost und unterbricht die Site nicht. Ein Fehlversuch wird nicht
im nächsten Takt wiederholt, sondern nach 12 h, 24 h, 48 h und dann alle 72 h —
so läuft ein DNS- oder Port-80-Fehler nicht ins Rate-Limit des CA. Zum
Ausprobieren ohne Rate-Limit-Risiko `acme_directory` auf die Staging-URL setzen
(Zertifikate sind dort nicht vertrauenswürdig). Ohne `acme_email` ist ACME aus; das Dashboard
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
   erhalten. Für ein **privates** Repository zusätzlich das Zugangstoken
   einsetzen (GitHub: Fine-grained/classic Token, GitLab: `oauth2` als Benutzer,
   Gitea: Benutzername) — das Feld ist leer, die Karte sagt nur „Token
   gespeichert“; ein leeres Feld behält das gespeicherte Token, „Token löschen“
   entfernt es. Ein Token verlangt `https://`, weil `file://` keinen HTTP-Header
   transportiert.
2. Der Daemon klont nur den Branch-Kopf, liest `HEAD`, entfernt `.git` und
   `.gitmodules` (auch in Submodul-Verzeichnissen) und kopiert den Worktree in
   ein neues Release — dieselben Regeln wie beim ZIP: Symlinks und
   Spezialdateien werden abgelehnt, Eintrags- und Größenlimits gelten, `current`
   wird erst nach vollständigem Kopieren getauscht. Die Historie zeigt Quelle
   `git` und den Commit (7 Zeichen). Submodules werden **eine Ebene** tief
   mitgeklont: erlaubt sind `https://`, `file://` und relative `./`/`../`-URLs,
   `update` wird pro Submodul auf `checkout` gepinnt (ein `update = !command`
   aus einer fremden `.gitmodules` läuft nie), und ein verschachteltes
   `.gitmodules` lehnt der Daemon ab.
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

Grenzen: kein `ssh://`/keine Deploy-Keys (private Repositories laufen über
`https://` mit Token) und Submodules nur eine Ebene tief. `file://` ist für
lokale Spiegel gedacht; die Rechte entsprechen einem ZIP-Upload durch denselben
Account. Den Body des Webhooks sichert zusätzlich ein Secret ab, sobald eines
gesetzt ist (`X-Hub-Signature-256` von GitHub, `X-Gitea-Signature` von Gitea,
`X-Gitlab-Token` von GitLab); das Feld steht auf der Deploy-Seite, ein leerer
Wert schaltet die Prüfung ab.

## Installation auf Ubuntu 24.04

Wer ein veröffentlichtes Repository hat, installiert und aktualisiert mit apt.
Das offizielle liegt unter `https://kodiman1402.github.io/kodimans-panel-apt`:

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/kodimans-panel-archive.asc \
  | sudo tee /usr/share/keyrings/kodimans-panel-archive.asc >/dev/null
echo 'deb [signed-by=/usr/share/keyrings/kodimans-panel-archive.asc] https://kodiman1402.github.io/kodimans-panel-apt stable main' \
  | sudo tee /etc/apt/sources.list.d/kodimans-panel.list
sudo apt-get update && sudo apt-get install -y kodimans-panel
```

Sonst selbst bauen und mit `dpkg` einspielen. Die drei Wege (apt-Repository,
`.deb` von der Release-Seite, Quelltext) stehen ausführlich in
[`docs/INSTALL-UBUNTU.md`](docs/INSTALL-UBUNTU.md) — inklusive der Frage, was zu
tun ist, wenn das Panel nach der Installation nicht erreichbar ist:

```bash
sudo apt-get install -y nginx git openssl    # Rust-Toolchain ≥ 1.94 wird gebraucht
git clone https://github.com/Kodiman1402/kodimans-panel.git
cd kodimans-panel
./packaging/build-deb.sh                     # -> dist/kodimans-panel_<version>_<arch>.deb
sudo dpkg -i "$(ls -t dist/kodimans-panel_*.deb | head -1)"   # neuestes Paket
sudo ./packaging/smoke-test.sh               # Units, Rechte, DB, /healthz, Site-Test
```

Diese drei Befehle laufen auf dem Rechner, auf dem der Quelltext liegt — nicht in
der VM. Wer beides in einem Schritt will, startet von der Workstation aus
`./packaging/proxmox/push-and-test.sh --host benutzer@ip --source`: das kopiert
den Arbeitsbaum (auch unversionierte Änderungen), baut das `.deb` in der VM,
installiert es und lässt den Smoke-Test laufen.

Das Paket legt `/etc/kodimans/panel.toml` an (Profil `production`, Gruppe
`kodimans`, DB unter `/var/lib/kodimans-panel-web`), aktiviert `paneld` und
`panel-web`, installiert `panelctl` unter `/usr/bin` und die Helfer
`panel-backup`, `panel-cert-check` und `kodimans-ddns` unter
`/usr/lib/kodimans-panel/` (ihre Timer liegen bei, bleiben aber aus). Die UI
lauscht auf `127.0.0.1:8443`; TLS und der öffentliche Name gehören in einen
eigenen Reverse-Proxy-Vhost (`client_max_body_size 64m`).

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

Das Repository selbst bauen und signieren: `new-key.sh` (einmalig, eigener
`GNUPGHOME`), dann `build-repo.sh` je Release und `selftest.sh` vor dem
Hochladen — Details in [`packaging/README.md`](packaging/README.md#signiertes-apt-repository)
und [`docs/RELEASE.md`](docs/RELEASE.md).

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
| `php_etc` | Wurzel des PHP-Baums, Default `/etc/php`. Pools landen unter `<php_etc>/<version>/fpm/pool.d/` (Homebrew: `<version>/php-fpm.d/`); auf macOS z. B. `/opt/homebrew/etc/php`. |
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
  Protokollen `https`/`file` (und `ssh` nur mit Deploy-Key; `ext::` ist
  gesperrt), 120-Sekunden-Timeout und flachem Clone. Ein Zugangstoken geht als
  host-scoped `http.<host>/.extraHeader` über `GIT_CONFIG_*` in die Umgebung des
  Kindprozesses — nie in die URL, nie in `argv`, und mit
  `http.followRedirects=false` reicht es auch kein Redirect weiter. Bei `ssh://`
  ersetzt `GIT_SSH_COMMAND` die Umgebung von `git` vollständig: nur der Key der
  Site, nur die gepinnte `known_hosts`, `-F /dev/null` (keine
  `~/.ssh/config`), `StrictHostKeyChecking=yes`, kein Agent, keine Passphrase.
  Der Worktree wird mit denselben Regeln wie ein Archiv in ein Release kopiert
  (Symlinks abgelehnt, Größenlimits, `.git`/`.gitmodules` in jeder
  Submodul-Ebene entfernt). Der Webhook ist tokengeschützt, vergleicht in
  konstanter Zeit und protokolliert jeden Versuch im Audit-Log.
* Die Web-Schicht hält keine privilegierten Rechte: sie spricht nur über den
  Socket mit `paneld`. Passwort-Hashes (Argon2id) und Sessions liegen in
  `panel.db` (`0600`); der Server-Secret für CSRF-Tokens steht in `settings`.
* Alle HTML-Antworten tragen `Cache-Control: no-store`, `Content-Security-Policy`
  (`default-src 'none'`), `X-Content-Type-Options` und `Referrer-Policy`.

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Tests

```bash
cargo test --workspace          # 684 Tests, inkl. echtem nginx- und php-fpm-Integrationstest
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Secret-Scan (kein Rust-Test, deshalb separat):

```bash
./scripts/check-secrets.sh                            # alle Commits
./scripts/check-secrets.sh --range origin/main..HEAD  # nur was der Push bringt
./scripts/check-secrets.sh --worktree                 # nur die Dateien von HEAD
```

Vorinstalliert sein muss nichts: das Skript holt das `gitleaks`-Release-Binary,
prüft es gegen die `checksums.txt` derselben Version und cached es unter
`~/.cache/kodimans-panel-secrets`; ein `gitleaks` im `PATH` wird bevorzugt.
Exit 0 = sauber, 1 = Fund (redigiert, ohne den Wert), 2 = Aufruffehler.

Weil dieses Repository bewusst kein Beispiel-Secret enthält, steht der
Selbsttest mit einem synthetischen Token in
[`docs/SECURITY.md`](docs/SECURITY.md#secret-scanning) — zusammen mit den
Installationsvarianten (`brew`, `go install`), der Tabelle, was man an Version,
Cache, Regeln und Ausnahmen selbst einstellt, und dem Ablauf, wenn wirklich ein
Secret im Log steht.

Der Integrationstest (`crates/panel-system/tests/nginx_sandbox.rs`) startet ein
echtes nginx in einem temporären Prefix, prüft HTTP 200, Alias-Antwort,
`.env`-Schutz, Proxy-Konfiguration, den TLS-Redirect und den ACME-Bootstrap
(Challenge-Datei wird ausgeliefert, alles andere ist 404, Restore stellt den
vorherigen Vhost byte-genau wieder her). Fehlt nginx, wird der Test
übersprungen statt zu scheitern. `crates/panel-system/tests/php_pool.rs` prüft
den generierten FPM-Pool mit `php-fpm -t` (übersprungen, wenn kein `php-fpm`
installiert ist) und dass Debian- sowie Homebrew-Layout erkannt werden.

Die ACME-Protokollschicht selbst braucht einen echten CA-Endpunkt; die
Entscheidungslogik (Erneuerungsfenster, Domain-/CA-Wechsel,
Challenge-Token-Prüfung, Konto-Datei, `pending_renewals`) ist ohne Netz
unit-getestet. Der Durchlauf gegen Let's Encrypt Staging ist in
`docs/ARCHITECTURE.md` beschrieben.

Die `panel-web`-Tests fahren den echten Router (`tower::oneshot`) gegen ein
Stub-`paneld` auf einem temporären Unix-Socket: Site anlegen/bearbeiten/löschen,
CSRF- und Rollenprüfung, Daemon-Fehler und Domain-Konflikte sind damit ohne
root und ohne nginx abgedeckt. Beim Bearbeiten prüfen sie zusätzlich, dass ein
neuer Name keine zweite Site erzeugt, der Docroot bleibt und ein unbekannter
Slug `404` liefert. Dazu kommen Passwortwechsel (inkl.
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
Die Backup-Seite läuft durch denselben Router: Tabelle mit Größe und Alter,
leerer Zustand, Warnung ohne frische Kopie, Start mit Audit-Eintrag, Fehlschlag
ohne systemd-Text auf der Seite, 403 für `viewer` und 400 ohne CSRF-Token; die
Muster- und Sortierlogik des Verzeichnisses ist in `panel-system` getestet.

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
                       Backups (Verzeichnis + systemd-Unit), Benutzer-/Gruppen-Helfer
crates/panel-web       unprivilegierte UI (Axum, SSR)
crates/paneld          privilegierter Daemon (Binary)
crates/panel-cli       panelctl (Binary)
migrations/            SQLite-Schema für die Web-Schicht
scripts/               Entwicklungshilfen (check-secrets.sh)
packaging/             Debian-Paket, systemd-Units, sysusers, Smoke-Test,
                       signiertes APT-Repository (apt/), Proxmox-Test-VM
docs/                  Architektur, Installation (Ubuntu), Sicherheit, Release
```

## Roadmap

1. **Phase 1** – `panel-web`: Wizard, Login, Sessions, SQLite-Migrationen,
   Site-CRUD inkl. Bearbeiten (`/sites/{slug}`), Logs je Site
   (`/sites/{slug}/logs`), Zertifikatsstatus (`/certificates`,
   `/sites/{slug}/certificate`) sowie Konten (Passwortwechsel,
   Sitzungsliste, Rollen und Benutzerverwaltung) sind fertig.
2. **Phase 2** – Let's Encrypt (ACME http-01) inkl. Konto-Verwaltung,
   Bootstrap-Vhost und Hintergrund-Erneuerung ist fertig. Offen sind DNS-01
   (Wildcards), EAB und feinere Retry-/Rate-Limit-Steuerung.
3. **Phase 3** – ZIP-Upload inkl. Streaming zum Daemon, Zip-Slip-Schutz,
   Release-Aktivierung, Deploy-Historie, Rollback auf ein älteres Release per
   Klick, das Löschen einzelner Releases (aktives Release geschützt) und
   Git-Pull mit Webhook inkl. privater Repositories (Zugangstoken) und
   Submodules (eine Ebene) sind fertig; der Webhook-Body lässt sich per Secret
   signieren (`X-Hub-Signature-256`, `X-Gitea-Signature`, `X-Gitlab-Token`).
   Offen sind Deploy-Keys/`ssh://`.
4. **Phase 4** – Audit-Log-UI (Filter nach Benutzer/Aktion/Freitext, Paging,
   Zugriff für `admin`/`operator`), Betrieb unter getrennten Benutzern (Gruppe
   für Socket/Token, eigene DB für die UI, `Secure`-Cookie hinter dem Proxy),
   `panelctl account password` als Weg zurück ohne Sitzung, die
   Ubuntu-24.04-Paketierung (Debian-Paket, zwei gehärtete systemd-Units,
   Smoke-Test, Installationsanleitung), die Backup-Übersicht mit
   Start-per-Klick (`/backups`), der CSV-Export des Audit-Logs (`/audit.csv`)
   und die optionale Audit-Retention (`audit_keep_days`) sind fertig. Dazu das
   signierte APT-Repository (`packaging/apt/`, inklusive Selbsttest in CI) —
   offen ist dort nur noch das Veröffentlichen unter einer festen Host-Adresse.
   Nicht unterstützt bleiben Deploy-Keys (`ssh://`) für private Repositories —
   siehe [`docs/RELEASE.md`](docs/RELEASE.md).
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
     alt, Sites im Status `error`) sowie Security-Header. `limit_req` bleibt
     Host-Sache (der `http`-Block gehört dem Paket der Distribution).
   - Offen (0.2.x): Integritätsmanifest pro Release, Zeitpläne als feste
     Job-Typen (nie Shell), MariaDB-Verwaltung, Dateimanager (erst lesend),
     Node/Python-Runtimes, TOTP, GoAccess. Bewusst nicht geplant:
     Mailserver, FTP, Web-Terminal, Online-Editor, KI-Assistent.

## Autor und Unterstützung

Kodimans Server Panel wird von **Kodiman_Himself** entwickelt.

* Ko-fi: <https://ko-fi.com/kodimanhimself>
* Telegram: [@Kodiman](https://t.me/Kodiman) — <https://t.me/Kodiman>
* Fehler und Wünsche: <https://github.com/Kodiman1402/kodimans-panel/issues>

Beides steht auch im Panel selbst (Fußzeile jeder Seite), damit die Zuordnung
sichtbar bleibt, wenn jemand nur die Oberfläche sieht.

## Lizenz

MIT OR Apache-2.0 — siehe [`LICENSE-MIT`](LICENSE-MIT) und
[`LICENSE-APACHE`](LICENSE-APACHE).
