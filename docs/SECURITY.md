# Sicherheitsrichtlinie

## Unterstützte Versionen

Sicherheitsfixes gibt es für die jeweils letzte veröffentlichte Version. Vor
einem Upgrade: `CHANGELOG.md` lesen, Backup anlegen (siehe
[`INSTALL-UBUNTU.md`](INSTALL-UBUNTU.md#6-betrieb)).

## Sicherheitslücke melden

Bitte **nicht** als öffentliches Issue, wenn sich der Befund ausnutzen lässt:
das Issue beschreibt dann die halbe Anleitung. Es gibt zwei Wege zum
Maintainer:

* **GitHub Security Advisories** —
  <https://github.com/Kodiman1402/kodimans-panel/security/advisories/new>.
  Der Entwurf ist privat und sichtbar nur für den Maintainer und für dich;
  *Settings → Code security → Private vulnerability reporting* ist im
  Repository aktiv, der Link oben nimmt Meldungen an.
* **Ein Issue**, wenn der Befund unkritisch ist — Härtung, fehlende Kopfzeile,
  unklare Doku, nichts, was sich heute ausnutzen lässt.

`Maintainer:` im Debian-Paket ist `Kodiman Himself
<Kodiman1402@users.noreply.github.com>` — eine GitHub-Kennung, **kein
Postfach**: Post an diese Adresse kommt nicht an. Antworten laufen deshalb über
das Repository, damit Meldung und Fix zusammenbleiben.

Bitte keine echten Secrets, IPC-Token oder privaten Schlüssel mitschicken;
Logauszüge genügen.

Hilfreich für die Analyse:

* Version (`paneld --version`, `panelctl doctor`)
* betroffene Komponente (`paneld`, `panel-web`, `panelctl`, Paket/Units)
* Reproduktion ohne echte Secrets; Logauszüge aus
  `journalctl -u paneld -u panel-web`

Ziele: Eingangsbestätigung innerhalb von 72 Stunden, Fix oder
Einschätzung innerhalb von 14 Tagen. Kein Bug-Bounty-Programm.

## Umfang

Zum Panel gehören: die drei Binaries, die SQLite-Schemata unter `migrations/`,
die systemd-Units und Paketierungsskripte unter `packaging/`. Nicht zum Umfang
gehören nginx selbst, die Distribution, das ACME-Verhalten der CA und
Fehlkonfigurationen des Betreibers (z. B. `trust_proxy = true` bei direkt
erreichbarer UI).

## Was als Schwachstelle gilt (Beispiele)

* Umgehung der Rollen-/Sessionprüfung oder des CSRF-Schutzes
* Pfad- oder Kommando-Injection über Slugs, Domains, Upstreams, Release-Namen
* Zip-Slip, Symlink-Angriffe oder Ressourcen-Erschöpfung über Deploys
* Auslesen beliebiger Dateien über die Log-Ansicht (Slug- oder
  `which`-Manipulation, Symlink an der Logstelle)
* Umgehung der Git-Protokoll-Allowlist oder des Webhook-Tokens
* Rechteausweitung aus `panel-web` (User `panelweb`) heraus
* Fehler, die private Schlüssel, Passwort-Hashes oder IPC-Token preisgeben

## Secret-Scanning

Dieses Repository enthält **bewusst kein Beispiel-Token** und keine
Beispieldatei mit Zugangsdaten: ein „harmloses" Test-Secret im Baum ist ein
Secret, sobald jemand das Repo klont. Wer den Scanner zum ersten Mal benutzt,
prüft ihn deshalb mit einem selbst erzeugten Wert in einem temporären
Verzeichnis (siehe *Selbsttest* unten) — nicht mit einer Datei im Repository.

### Installieren

Zwei Wege; das Skript nimmt beide und bevorzugt ein Binary im `PATH`:

1. **Nichts installieren.** `scripts/check-secrets.sh` holt sich das
   `gitleaks`-Release selbst, prüft es gegen die `checksums.txt` derselben
   Version und legt es unter
   `${XDG_CACHE_HOME:-~/.cache}/kodimans-panel-secrets/gitleaks-<version>-<os>-<arch>/gitleaks`
   ab. Beim nächsten Lauf wird es von dort genommen, ohne Netz.
2. **Selbst installieren**, wenn eine Paketverwaltung das Binary ohnehin
   mitbringt:

   ```bash
   brew install gitleaks                      # macOS
   go install github.com/gitleaks/gitleaks/v8@latest   # mit Go, überall
   gitleaks version                           # muss >= 8.19 sein
   ```

   Ältere Versionen kennen die Unterbefehle `git` und `dir` nicht, die das
   Skript aufruft. `gitleaks` liegt nicht in den Ubuntu-Repos; dort ist Weg 1
   der kürzere.

Voraussetzungen für Weg 1: `curl` **oder** `wget`, `tar`, `shasum` (macOS)
bzw. `sha256sum` (Linux) und `git`. Geprüft auf macOS 15 (arm64) und
Ubuntu 24.04 (x64).

### Erster Lauf

```bash
./scripts/check-secrets.sh                            # alle Commits
./scripts/check-secrets.sh --range origin/main..HEAD  # nur was der Push bringt
./scripts/check-secrets.sh --worktree                 # nur die Dateien von HEAD
```

Exit 0 = nichts gefunden, Exit 1 = Fund, Exit 2 = Aufruffehler (z. B. falsche
Option, unbekannte Version). Ein Fund wird immer redigiert ausgegeben: im Log
steht die Datei und die Regel, nicht der Wert.

### Selbsttest ohne echtes Secret

Weil im Repository kein Secret liegt, muss man eines erzeugen, um zu sehen,
dass der Scanner überhaupt anschlägt. Alles bleibt in einem temporären
Verzeichnis und wird danach gelöscht; zusätzlich zu `git` braucht dieser Test
nur `openssl`:

```bash
bin=$(./scripts/check-secrets.sh --print-binary)   # Pfad, lädt bei Bedarf
d=$(mktemp -d)
printf 'const token = "ghp_%s";\n' \
  "$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c1-36)" >"$d/probe.js"
"$bin" dir "$d" --redact -v; echo "exit=$?"
rm -rf "$d"
```

Erwartet: `RuleID: github-pat`, `Secret: REDACTED`, `exit=1`. Der Wert ist
absichtlich **zufällig**: `gitleaks` filtert nach Entropie, ein ausgedachtes
`ghp_AAAAAAAA…` wird nicht gemeldet und der Test wäre grün, ohne etwas zu
beweisen. Das Token ist synthetisch, war nie bei GitHub registriert und wird
nicht committet.

### Was man selbst einstellen kann

| Einstellung | Standard | ändern, wenn |
| --- | --- | --- |
| `GITLEAKS_VERSION` bzw. `--version` | `8.30.1` | neue Regeln oder Fixes gebraucht werden; die Prüfsumme kommt aus demselben Release und schlägt bei einer Vertipper-Version sofort fehl |
| `XDG_CACHE_HOME` | `~/.cache` | der Cache woanders liegen soll (CI, anderes Volume) |
| `--max-megabytes <n>` | `5` | eine große Textdatei mitgescannt werden soll; Archive und `.deb`s bleiben außen vor |
| `--gitleaks <pfad>` | – | ein bestimmtes Binary erzwungen werden soll, z. B. das aus `apt` |
| `.gitleaks.toml` | Standardregeln + eine Ausnahme | eigene Token-Formate dazukommen oder ein Fehlalarm begründet wird |
| `.gitleaksignore` | nicht vorhanden | ein einzelner Treffer stummgestellt wird, ohne die ganze Datei auszunehmen |
| `fetch-depth` im CI-Checkout | `0` | nie auf `1` setzen: dann sieht der Scan nur den letzten Commit |

Eigene Regel für ein internes Format — hier ein IPC-Token, wie es das Panel
selbst erzeugt; die Regel greift nur, wenn das Präfix im Text steht:

```toml
[[rules]]
id = "panel-ipc-token"
description = "IPC-Token dieses Panels (64 Zeichen aus [A-Za-z0-9_-])"
regex = '''ipc_token\s*=\s*"[A-Za-z0-9_-]{64}"'''
```

Eine Ausnahme gehört nach `.gitleaks.toml` und **braucht** eine Begründung im
`description`-Feld, sonst wird die Datei zum Versteck. Aktuell steht dort genau
ein Eintrag: die drei RFC-4231-HMAC-Sollwerte aus
`crates/panel-web/src/hook.rs` (veröffentlichte Testvektoren, keine
Zugangsdaten). Wer prüfen will, dass die Ausnahme wirklich greift, hängt
temporär eine Regel für 64 Hex-Zeichen an und scannt mit und ohne
Allowlist — 3 Treffer gegen 0.

Für einen einzelnen Fehlalarm ist `.gitleaksignore` der feinere Weg: `-v`
druckt `Fingerprint: <pfad>:<regel>:<zeile>`, diese Zeile kommt in die Datei,
und nur diese Stelle ist still. Der Pfad darin ist relativ zum Scanpfad —
bei `dir .` also `config.js:github-pat:1`, bei absolutem Pfad entsprechend
länger. Wer den Eintrag mit dem falschen Präfix schreibt, merkt es daran, dass
der Fund bleibt.

### Im CI

Der Job `secrets` in `.github/workflows/ci.yml` fährt beide Modi. Was dort
eingetragen ist und warum:

* `fetch-depth: 0` beim Checkout — mit dem Standard von 1 sieht der
  Historien-Scan nur einen Commit.
* `shellcheck scripts/*.sh` — die Helfer liegen außerhalb von `packaging/` und
  werden vom Paket-Job deshalb nicht geprüft.
* `actions/cache` mit einem Key aus dem Hash des Skripts — eine
  Versionserhöhung ändert den Key automatisch.
* keine `gitleaks-action`: die verlangt für private Repositories ein
  `GITLEAKS_LICENSE`. Das Skript lädt das Release-Binary selbst und prüft es.

Damit ein Fund den Merge blockiert, muss der Job als Pflichtprüfung
eingetragen werden: *Settings → Branches → Branch protection rule → Require
status checks to pass* und dort `secret scan (gitleaks)` auswählen. Ohne
diesen Eintrag ist der Job nur eine Information.

Zusätzlich unter *Settings → Code security*: **Secret scanning** und **Push
protection** aktivieren. Das prüft GitHub beim Push selbst, unabhängig von
diesem Skript, und ist bei privaten Repositories kostenlos.

### Wenn ein Secret gefunden wird

1. **Rotieren, zuerst.** Ein Token in einem Commit ist veröffentlicht — auch
   in einem privaten Repo, denn jeder Klon und jedes CI-Artefakt enthält es.
   GitHub: *Settings → Developer settings → Personal access tokens*; GitLab:
   *Preferences → Access tokens*; IONOS: API-Key im Kundenkonto neu erzeugen.
2. **Entfernen** und normal committen; damit ist der aktuelle Stand sauber.
3. **Historie bereinigen**, wenn das Repo öffentlich wird oder fremde Klone
   existieren: `git filter-repo --path <datei> --invert-paths`, Force-Push,
   alle neu klonen lassen, CI-Artefakte und Forks löschen.

Bis Schritt 3 bleibt der Scan rot, und das ist beabsichtigt: er zeigt, dass der
alte Stand noch erreichbar ist. Erst nach dem Rewrite wird er grün.

## PHP-FPM: was ein Pool garantiert

PHP ist die erste Stelle, an der das Panel fremden Code ausführt. Deshalb läuft
jede Site in einem **eigenen** Pool, nicht im Distributions-Default:

| Einstellung | Wirkung |
| --- | --- |
| `listen = <php_run>/<slug>.sock` | eigener Socket je Site; ein Absturz oder `pm.max_children` einer Site betrifft keine andere |
| `user`/`group` = `web_user` | derselbe Benutzer wie nginx, kein root, kein Wechsel zwischen Sites |
| `open_basedir = <www>/<slug>:/tmp` | PHP kann keine Dateien anderer Sites oder aus `/etc` lesen; `<www>/<slug>` umfasst `releases/` und den `current`-Symlink, weil `open_basedir` auf den echten Pfad auflöst |
| `disable_functions = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec` | kein Shell-Zugriff aus einer kompromittierten Anwendung |
| `security.limit_extensions = .php` | eine hochgeladene `bild.jpg` mit `<?php` wird nicht ausgeführt |
| `display_errors = off`, `log_errors = on` | Fehler landen in `<logs>/<slug>.php-error.log`, nicht in der Antwort |
| `php_admin_*` | die Werte kann die Anwendung nicht per `ini_set` überschreiben |

Im Vhost steht `location ~ \.php$ { try_files $uri =404; fastcgi_pass …; }`,
also wird nur eine **existierende** Datei an PHP übergeben — der
PATH_INFO-Trick (`/bild.jpg/x.php`) läuft ins Leere. Ohne PHP bleibt die
`.php`-Location bei `return 404`; die Quellen werden nie ausgeliefert.

Der Pool wird nur geschrieben, wenn `<php_etc>/<version>` existiert. Fehlt die
Version, antwortet der Daemon mit „PHP 8.3 is not installed“ statt einen Vhost
auf einen Socket zu setzen, den nie jemand anlegt (502 ohne erkennbare Ursache).
Ein fehlgeschlagener `systemctl reload php<version>-fpm` stellt die vorherige
Pool-Datei byte-genau wieder her — wie beim nginx-Adapter.

Grenzen, die bewusst bleiben:

* **Kein Chroot, kein seccomp.** `open_basedir` ist eine PHP-Funktion, kein
  Kernel-Schutz; ein Bug in PHP oder einer Erweiterung kann sie umgehen. Wer
  echte Isolation braucht, betreibt Sites in Containern — das Panel tut das
  nicht.
* **Ein Systembenutzer für alle Sites** (`www-data`). Zwei Sites können sich
  also gegenseitig Dateien schreiben, wenn die Dateirechte es zulassen (was sie
  bei einem Deploy aus derselben Quelle tun). Getrennte Unix-Benutzer je Site
  stehen auf der Roadmap, sind aber nicht Teil von 0.1.8.
* **`/tmp` ist gemeinsam.** Sessions und Uploads liegen dort, wie in jeder
  Debian-Installation; PHP legt sie mit `0600` an.
* **Keine eigenen PHP-Erweiterungen** pro Site: `php.ini` und `conf.d` bleiben
  Sache des Hosts.

## Restore: was ein Backup nicht darf

Der Restore (`/backups`, `www-*.tgz`, `admin`/`operator`, auditiert) läuft im
Daemon, nicht in der UI: `panel-web` kann das Backup-Verzeichnis nicht lesen.
Der Client schickt nur einen Dateinamen; der Daemon prüft Präfix
(`www-`), Endung (`.tgz`), Zeichenvorrat und `..` und hängt den Namen an sein
eigenes Verzeichnis. Ein Pfad aus dem Formular erreicht nie das Dateisystem.

Beim Entpacken gilt dieselbe Haltung wie beim ZIP-Upload:

* nur Einträge unter `<slug>/releases/<release>/…`, relative Pfade, kein `..`,
  kein absoluter Pfad, keine fremde Site im selben Archiv;
* keine Symlinks (auch nicht `current` — den besitzt der Release-Manager),
  keine Hardlinks, Geräte oder FIFOs;
* Rechte `0644`/`0755` vom Panel, nie aus dem Archiv (kein Setuid, kein
  world-writable);
* 200 000 Einträge und 4 GiB entpackt als Obergrenze gegen Tar-Bomben.

Der Inhalt landet in einem Staging-Verzeichnis und wird als **neues** Release
veröffentlicht; `current` wandert erst danach. Ein Abbruch hinterlässt
höchstens ein Staging-Verzeichnis (wird per `Drop` entfernt), nie eine halb
überschriebene Site. Die alte Version bleibt in der Historie und ist per
Rollback erreichbar.

Nicht abgedeckt: der Restore der **Datenbank** und der **Panel-Konfiguration**.
Beides enthält Credentials (Sitzungen, Passwort-Hashes, ACME-Konto) und wird
bewusst nicht über die UI zurückgespielt — das bleibt ein Eingriff als root mit
gestoppten Diensten.

## Antwort-Header der Sites

Jeder generierte Vhost sendet `X-Content-Type-Options: nosniff`,
`X-Frame-Options: SAMEORIGIN` und `Referrer-Policy:
strict-origin-when-cross-origin` — mit `always`, also auch auf 404 und 500. Mit
TLS kommt `Strict-Transport-Security: max-age=31536000` dazu; über reines HTTP
wird HSTS nicht gesendet, weil es dort wirkungslos ist und einen Host ohne
Zertifikat festnageln würde.

Die Header stehen im `server`-Block, nicht in `nginx.conf`: In Produktion
gehört das `http`-Kontext-File dem Paket der Distribution, und das Panel
schreibt es nicht. Ein site-weites `limit_req` schreibt es seit Welle 7
dennoch — aber **nicht** dort: `paneld` legt die Zonen in eine eigene Datei
`conf.d/kodimans-limits.conf` (generiert aus `<paneld>/limits/<slug>.conf`) und
verweigert das Speichern mit Pfad im Fehler, wenn die Installation `conf.d`
nicht einbindet. Eine fremde Datei in `nginx.conf` wird nie angefasst.

## Antwort-Header des Panels

Jede HTML-Antwort geht durch `http::html` (`crates/panel-web/src/http.rs`) und
trägt deshalb immer dieselben vier Köpfe: `Cache-Control: no-store` (Seiten
zeigen Hostnamen, Pfade und Sitzungsdaten), `X-Content-Type-Options: nosniff`,
`Referrer-Policy: same-origin` und eine CSP:

```text
default-src 'none'; img-src 'self'; style-src 'unsafe-inline';
form-action 'self'; frame-ancestors 'none'; base-uri 'none'
```

`img-src 'self'` ist die einzige Bildquelle der Oberfläche: das Maskottchen im
Kopf der Seitenleiste unter `/brand/icon.png` (ein PNG als Konstante im Binary,
`crates/panel-web/src/brand.rs`). Ohne diese Quelle würde `default-src 'none'`
das Bild blockieren; `'self'` hält es bei der eigenen Herkunft — kein `data:`,
kein fremder Host. `style-src 'unsafe-inline'` bleibt nötig, weil das
Stylesheet inline im Dokument steht; Skripte gibt es keine (`default-src
'none'` lässt sie ohnehin nicht zu).

Die eine Ausnahme von `no-store` ist dieses Bild: `private, max-age=86400`,
weil die Bytes aus dem Binary kommen und sich nur mit einem neuen Build ändern.
`private` verhindert, dass ein gemeinsamer Proxy das Bild an einen Browser
ausliefert, der an diesem Panel nicht angemeldet ist. Aus demselben Grund liegt
`/brand/` außerhalb des Adressfilters und der 2FA-Pflicht: die Seiten, die dort
erreichbar bleiben (Anmeldung, `/setup`, die Hinweisseite des Filters, die
2FA-Erklärung), tragen das Bild im Kopf, und eine Umleitung würde dort nur ein
kaputtes Bild hinterlassen. Das Bild verrät nichts, was diese Seiten nicht
ohnehin im Klartext sagen.

## Bekannte, bewusste Einschränkungen

* Der Webhook-Token steht im Pfad; ein Body-Secret ist optional
  (`X-Hub-Signature-256`, `X-Gitea-Signature`, `X-Gitlab-Token`). Private
  Repositories laufen über ein Zugangstoken per `https://` (host-scoped
  HTTP-Header im Environment des `git`-Kindprozesses, nie in URL/`argv`);
  `ssh://`/Deploy-Keys und rekursive Submodules fehlen bewusst.
* Der Token liegt im Klartext in `/run/paneld/ipc.token` (bzw. `0600` ohne
  Gruppe), damit die UI ihn präsentieren kann; er ist rotierbar.
* Die `.deb`-Datei selbst trägt keine Signatur (Debian üblich). Wer aus einem
  eigenen Repository installiert, ist über `InRelease` abgesichert (Signatur des
  Index, SHA256 der Pakete); wer das `.deb` einzeln per `dpkg -i` einspielt,
  sollte die veröffentlichte `SHA256SUMS` prüfen — sonst schützt ihn nichts vor
  einer ersetzten Datei.
* Kein Rate-Limit pro IP auf der Webhook-Route; jeder Versuch wird auditiert.
* Die **SQL-Konsole** (`/databases/{slug}/sql`) ist bewusst nur lesend und nur
  für `admin`/`operator` — derselbe Kreis sieht auch die Zugangsdaten der
  Datenbank. Der Guard lehnt ein zweites Statement, Kommentare,
  `OUTFILE`/`DUMPFILE`, `FOR UPDATE` und **jeden Backslash** ab (der
  `mysql`-Client führt `\!` als Shell-Befehl aus, und `paneld` ist root),
  begrenzt auf 200 Zeilen, 128 KiB und zehn Sekunden und schreibt die gekürzte
  Abfrage ins Audit-Log. Wer schreiben will, schreibt in die Anwendung.
* Die **PostgreSQL-Flächen** (`/databases/postgres*`) sind für `admin`,
  `operator` (und API-Tokens mit Schreib-Scope) offen — die Liste zeigt
  Passwörter, die das Panel erzeugt hat, und wer eine Datenbank anlegen darf,
  darf auch eine löschen. `viewer` bekommt 403. Die Namensgrenze
  steht in `pgsql::pair`: `site_<stamm>` gehört zu `s_<stamm>`, und die Rolle
  kommt aus der Zeile in `pg_databases`, nie aus dem Formular — ein manipulierter
  Request trifft damit keine fremde Datenbank. Basis ist `postgres` mit
  Peer-Auth über `runuser -u postgres -- psql`, SQL geht über stdin (nie `-c`,
  sonst stünde das Passwort in `ps`), jeder Schreibvorgang und der Dump stehen
  als `postgres_create|rotate|drop|dump` im Audit-Log. Die Aktivitätsseite ist
  **lesend**: `pg_terminate_backend` auf der falschen PID beendet die Sitzung
  eines Menschen, deshalb gibt es dort keinen Knopf.
* Die **Einstellungen** (`/settings`) sind `admin` vorbehalten: die Seite
  entscheidet, wer die UI überhaupt erreicht (`listen`, Adressfilter), und sie
  schreibt `acme_email`/`acme_directory` in `panel.toml`. Gerendert wird in
  `panel-web`, geschrieben von `paneld` atomar. Die UI hat unter
  `/etc/kodimans` nur Leserechte (Gruppe `kodimans`, `0640`) — genau dieses
  Lesen zeigt dem Administrator, was gerade gilt; schreiben kann sie nicht.
  Jeder Save steht als `settings_save` im Audit-Log (Adresse, Sitzungsdauer,
  Filter; keine Passwörter). Der EAB-HMAC
  (`acme_eab_hmac`) ist bewusst **nicht** Teil des Formulars: er ist ein
  Geheimnis und bleibt eine Datei-Sache des Betreibers.
* Die Log-Ansicht (`/sites/{slug}/logs`) ist bewusst **lesend für jede Rolle**
  offen, `viewer` eingeschlossen: die Site-Liste zeigt Docroot, Domains und
  Upstream ohnehin, und ein Betreiber, der einen Fehler sucht, soll nicht erst
  Rechte wechseln. Die Zeilen enthalten Besucher-IPs und angefragte URLs;
  weitergegeben werden nur die letzten 500 Zeilen bzw. 256 KiB, nie ganze
  Dateien, und nur aus `<logs>/<slug>.{access,error}.log` (kein Symlink, kein
  Verzeichnis).
* Die Backup-Übersicht (`/backups`) ist ebenfalls **lesend für jede Rolle**
  offen, aber sie zeigt nur Metadaten (Name, Teil, Größe, mtime) aus
  `/var/backups/kodimans-panel`. Das Verzeichnis bleibt `0700 root`; die Kopien
  enthalten die Sitzungstabelle und die Passwort-Hashes und verlassen den Host
  nicht. Gestartet wird ein Lauf ausschließlich über
  `systemctl start panel-backup.service` (fester Unit-Name, `admin`/`operator`,
  auditiert) — der Daemon führt den Helfer nicht selbst aus, damit die Sandbox
  der Unit gilt.
* Der Audit-Export (`/audit.csv`) ist der einzige Weg, auf dem das Log das Panel
  als Datei verlässt — mit IP-Adressen und fehlgeschlagenen Anmeldungen. Er
  verlangt deshalb dieselbe Rolle wie das Log selbst (`admin`/`operator`,
  `viewer` bekommt 403), wird als `audit_export` protokolliert und ist auf
  50 000 Zeilen je Datei begrenzt. Die Datei selbst ist entschärft: Felder
  werden nach RFC 4180 gequotet, und ein führendes `=`, `+`, `-`, `@`, TAB oder
  CR bekommt ein `'` vorangestellt, damit Excel & Co. Nutzereingaben nicht als
  Formel ausführen. Ausgeliefert wird mit `no-store` und `nosniff`, der
  Dateiname besteht nur aus einem konstanten Präfix und dem UTC-Datum.
* Die Audit-Retention (`audit_keep_days`) löscht alte Einträge — die einzige
  Ausnahme von „append-only" und standardmäßig aus. Sie ist kein Werkzeug im
  Zugriff eines Angreifers: der Schwellwert kommt aus `panel.toml` (nur root
  schreibbar), nie aus einem Request, und es gibt weder Route noch IPC-Aufruf
  dafür. Gelöscht wird im UI-Prozess, protokolliert als `audit_prune` mit
  Anzahl und Akteur `system`; ein Eintrag dieses Laufs ist immer neuer als die
  Grenze und bleibt erhalten. Wer `audit_keep_days` setzt, verkürzt bewusst die
  Nachvollziehbarkeit — die Seite `/audit` zeigt die Frist deshalb an.
* **Docker ist root-äquivalent und kein Bestandteil des Pakets.** Die `.deb`
  hängt nicht davon ab, `postinst` fasst es nicht an, und ohne Daemon zeigt
  `/docker` nur einen Hinweis. Wer `docker.io` nachinstalliert, gibt jedem
  Prozess mit Zugriff auf `docker.sock` root — auch dem Panel: `paneld` läuft
  als root und spricht den Socket. Deshalb sind die Verben auf `start`, `stop`,
  `restart` und `rm` beschränkt, `exec` und `run` aus freier Eingabe gibt es
  nicht, gelöscht wird nur ein gestoppter Container (kein `--force`, der Daemon
  lehnt einen laufenden ab, bevor docker aufgerufen wird), und ohne
  `docker_allowed_prefixes` ist die Seite nur lesend. Jede Aktion läuft durch
  CSRF-Prüfung und Audit (`docker_action`, `docker_remove`). Veröffentlichte
  Ports (`-p 8080:80`) schreibt Docker in die eigene iptables-Kette und damit
  **an `ufw` vorbei**; die Firewall-Seite sieht und blockt sie nicht. Wer
  Container mit Ports betreibt, bindet sie an `127.0.0.1` oder regelt es mit
  `ufw-docker` — nicht über das Panel.
* **Anlegen nur aus einer Vorlage.** `docker_templates` und der mitgelieferte
  Katalog (`panel-system::catalog`) sind die einzigen Wege, einen Container zu
  erzeugen: das Formular sendet Vorlage, Name und Tag, alles andere (Image,
  Ports, Umgebung, Container-Pfade) steht in `panel.toml` — nur root schreibbar,
  beim Start von `paneld` geprüft — oder im Katalog, der im Binary liegt und in
  `cargo test` durch dieselben Prüfungen läuft. Damit gibt es kein Feld, in das
  ein Angreifer ein Image oder `-v /:/host` schreiben könnte; die Host-Seite der
  Verzeichnisse leitet der Daemon aus dem Containernamen ab
  (`<root>/docker/<name>/<n>`) und legt sie selbst an. Ports müssen an
  `127.0.0.1` binden, der Name muss mit einem Präfix aus
  `docker_allowed_prefixes` beginnen — sonst könnte das Panel den gerade
  erzeugten Container nicht mehr starten oder stoppen. Fehlt der Name, leitet
  der Daemon ihn aus Präfix und Vorlage ab; das ist derselbe geprüfte Weg, kein
  Sonderfall für den Knopf. Jede Anfrage läuft durch CSRF-Prüfung und Audit
  (`docker_create`, mit Name und Vorlage).
* **Images und Compose-Stapel sind Admin-Sache.** Ein Image gehört dem Host,
  nicht einem Konto, und der Docker-Store hat keine Allowlist: `pull` und `rmi`
  sind deshalb auf `admin` beschränkt (Audit `docker_image_pull`,
  `docker_image_remove`), `rmi` läuft nie mit `--force` und wird abgelehnt,
  solange ein Container das Image benutzt. Der Pull startet `docker pull` in
  einer transienten Unit; die Referenz wird vorher gegen `valid_reference`
  geprüft, ein Slug entsteht daraus, und der Unit-Name ist systemweit eindeutig
  — zwei Pulls derselben Referenz laufen nicht nebeneinander.
* **Compose führt keine Datei aus dem Browser aus.** `docker_stacks` in
  `panel.toml` (root-schreibbar, beim Start geprüft) ist die einzige Quelle;
  `paneld` erzeugt daraus `<root>/compose/<stapel>/docker-compose.yml`. Damit
  gibt es kein Feld für `privileged`, `network_mode: host`, `cap_add`,
  `devices` oder einen Bind-Mount auf `/` — die Klasse Fehler, die ein
  YAML-Editor in einem root-ähnlichen Panel eröffnet, existiert nicht. Ports
  müssen an `127.0.0.1` binden, Container-Pfade sind absolut ohne `..`, und die
  Host-Seite eines Verzeichnisses ist immer relativ zum Projektverzeichnis und
  wird vom Daemon angelegt. Die drei Verben (`up`, `down`, `restart`) sind
  Admin-only und auditiert (`docker_stack_action`); vor `up` prüft
  `docker compose config --quiet` die erzeugte Datei.
* **Selbst-Update über apt — abgekoppelt und ohne Browser-Eingabe.** `/update`
  startet `apt-get install -y [--only-upgrade] <paket>` in einer **eigenen**
  transienten systemd-Unit (`kodimans-update-panel` bzw. `-docker`). Der Grund
  ist nicht Bequemlichkeit: ein Panel-Upgrade startet `paneld` neu, ein
  synchroner Aufruf stürbe mit der Anfrage, die ihn ausgelöst hat. Der Befehl
  läuft als Argumentvektor (keine Shell), non-interaktiv
  (`DEBIAN_FRONTEND=noninteractive`, `NEEDRESTART_MODE=a`) und für das Panel mit
  `--only-upgrade`; das Formular sendet nur `panel` oder `docker`, die
  Paketnamen sind Konstanten im Daemon. Nur Admins (der Lauf braucht root und
  startet Dienste neu), CSRF-geschützt, Audit `update_start` mit Ziel. Ein
  zweiter Start während eines Laufs wird abgelehnt; der Fortschritt steht im
  Journal (`journalctl -u 'kodimans-update-*'`), also in derselben Quelle, die
  die Seite zeigt — kein zweiter Kanal, der etwas anderes behaupten könnte.
