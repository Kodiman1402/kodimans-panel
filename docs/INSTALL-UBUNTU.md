# Installation auf Ubuntu 24.04

Diese Anleitung beschreibt eine Installation aus dem mitgelieferten Debian-Paket
(oder ersatzweise aus dem Quellbaum) auf einem Ubuntu-24.04-Server mit systemd
und nginx. Zielbild:

```
Internet ──HTTPS──▶ nginx (Reverse Proxy, Port 443)
                        │  http://127.0.0.1:8443
                        ▼
                    panel-web        (User panelweb, Gruppe kodimans)
                        │  /run/paneld/paneld.sock (0660), Token (0640)
                        ▼
                    paneld           (root, kein Netzwerk-Listener)
                        │
              nginx-Vhosts, /var/www, /etc/paneld/ssl, ACME
```

Entwickelt wird Kodimans Server Panel von **Kodiman_Himself**. Rückmeldungen und
Fehlerberichte: <https://github.com/Kodiman1402/kodimans-panel/issues> ·
freiwillige Unterstützung: <https://ko-fi.com/kodimanhimself> · Telegram:
[@Kodiman](https://t.me/Kodiman). Dieselben Angaben stehen in der Fußzeile jeder
Panel-Seite.

## 0. Ein-Befehl-Installation (empfohlen)

Wer Ubuntu 24.04 frisch aufsetzt, braucht die folgenden Abschnitte nicht
einzeln: `packaging/install.sh` führt durch alle Entscheidungen und macht
danach die Schritte aus §1 bis §4 selbst.

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/install.sh | sudo bash
```

Die Datei liegt neben Schlüssel und Index im Repository: `build-repo.sh` kopiert
sie bei jedem Lauf in die Wurzel, damit der Ein-Zeiler von derselben Herkunft
kommt wie der Schlüssel, den er prüft. Seit 0.4.1 ist sie dort abrufbar
(38.858 Bytes, `1307b646…` — bytegleich mit `packaging/install.sh` aus dem Tag).

Dieselbe Datei liegt im geklonten Quellbaum — zum Lesen, und für den Fall, dass
etwas angepasst werden soll:

```bash
sudo ./packaging/install.sh                 # fragt jeden Punkt ab
sudo ./packaging/install.sh --dry-run       # zeigt alles, schreibt nichts
```

Der Lauf ist in sieben Schritte geteilt und bricht beim ersten Fehler mit
Exit-Code 3 ab; die Ausgabe nennt den Schritt:

1. **System prüfen** — root, systemd, Ubuntu ≥ 24.04, `amd64` oder `arm64`
   (z. B. Raspberry Pi 4 mit 64-Bit-Ubuntu), Terminal.
2. **Fragen** — Erreichbarkeit, Domain, Zusatzpakete, Firewall, Timer,
   Zeitzone; am Ende eine Zusammenfassung, die vor dem ersten Schreibzugriff
   bestätigt wird.
3. **Repository** — der Archivschlüssel wird geladen und sein Fingerprint mit
   `84E59B6FC4ABC13A66E6877638D2F1971AF657DF` verglichen; ein anderer bricht ab,
   bevor etwas eingetragen wird.
4. **Paket und Zusatzpakete** — `kodimans-panel` (`--force-confold`, damit eine
   angepasste `panel.toml` stehen bleibt) und was gewählt wurde.
5. **Vhost** — HTTP- oder TLS-Vorlage aus dem Paket, `nginx -t`, Reload. Ein
   **angepasster** Vhost (echte Client-IP hinter einem Proxy, eigene Pfade)
   wird gesichert und nur nach Rückfrage ersetzt.
6. **TLS** — Let's Encrypt per certbot (Standalone, mit Hooks) inklusive
   Erneuerungs-Hook nach `/etc/kodimans-panel/tls`, oder ein vorhandenes Paar
   aus `--cert`/`--key` (Zertifikat und Schlüssel werden auf Zusammengehörigkeit
   geprüft).
7. **Abschluss** — ufw-Regeln (OpenSSH zuerst), Timer, Zeitzone, dann `nginx`,
   `paneld`, `panel-web`, `/healthz` auf `127.0.0.1:8443` und über den Proxy.

Was der Lauf **nicht** tut: kein Konto anlegen, kein Passwort setzen, niemanden
in die Gruppe `kodimans` schreiben. Das erste Konto entsteht im Browser unter
`/setup`; `panelctl account password` wird nicht aufgerufen.

### Optionen

```bash
# unbeaufsichtigt auf einem frischen Server, HTTPS mit Let's Encrypt
sudo ./packaging/install.sh --mode letsencrypt --domain panel.example.com \
  --email admin@example.com --extras php,mariadb,fail2ban --yes

# Testkiste ohne Domain, nur HTTP auf Port 80
sudo ./packaging/install.sh --mode http --timers backup --no-ufw --yes

# Zertifikat liegt schon (certbot, gekauft, intern): nur einspielen
sudo ./packaging/install.sh --mode cert \
  --cert /root/fullchain.pem --key /root/privkey.pem --yes
```

| Option | Bedeutung |
| --- | --- |
| `--mode http\|letsencrypt\|cert` | Erreichbarkeit; ohne Angabe erkennt der Lauf, was schon läuft |
| `--domain NAME` | Domain der Oberfläche (Pflicht bei `letsencrypt`) |
| `--email ADRESSE` | Let's-Encrypt-Konto; mit `--acme` auch `acme_email` in `panel.toml` |
| `--cert PFAD` `--key PFAD` | vorhandenes Zertifikat für `--mode cert` |
| `--extras php,mariadb,docker,fail2ban` | Zusatzpakete (`""` = keine) |
| `--timers backup,cert` | `panel-backup.timer`, `panel-cert-check.timer` (`""` = keine) |
| `--timezone Europe/Berlin` | Zeitzone setzen (leer = unverändert) |
| `--acme` / `--no-acme` | `acme_email` in `/etc/kodimans/panel.toml` setzen oder nicht |
| `--replace-vhost` | einen angepassten UI-Vhost durch die Vorlage ersetzen (Sicherung wird angelegt) |
| `--no-ufw` | Firewall nicht anfassen |
| `--yes`, `-y` | keine Rückfragen; jeder offene Punkt nimmt seine Vorgabe |
| `--dry-run` | jeden Schritt zeigen, nichts schreiben |
| `--help`, `-h` | Hilfe |

Zwei Dinge sind Absicht und in der Praxis die häufigsten Stolpersteine:

* **Kein Terminal, kein Schreiben.** Kommt das Skript aus einer Pipe, holt es
  sich die Fragen von `/dev/tty`. Wer das nicht kann (CI, `cron`), muss `--yes`
  und die nötigen Angaben mitgeben — sonst endet der Lauf mit Exit-Code 2,
  bevor irgendetwas angefasst wurde. Dieselbe Regel gilt für
  `panelctl account password` (siehe `CHANGELOG.md`).
* **Alte Distributionen werden abgelehnt.** Das `.deb` ist gegen Ubuntu 24.04
  gebaut und verlangt `GLIBC_2.39` (im Binary als Symbol sichtbar); auf 22.04
  oder Debian 12 endet der Start mit „GLIBC_2.39 not found“. Der Installer sagt
  das vorher und verweist auf §2 „Selbst bauen“.

Ein zweiter Lauf ist unproblematisch und der normale Weg für Änderungen: was
schon da ist, bleibt (Conffile per `--force-confold`, angepasste Vhosts werden
behalten, Timer bleiben an), der Rest wird ergänzt.

## 1. Voraussetzungen

* Ubuntu 24.04 (x86_64 oder arm64), systemd, nginx ≥ 1.24
* Ein DNS-A-Eintrag für die Panel-Domain (z. B. `panel.example.com`) auf den
  Server — für das Panel selbst und für Let's Encrypt der Kundendomains
* Root-Zugang (oder `sudo`)

```bash
sudo apt-get update
sudo apt-get install -y nginx git openssl
```

`nginx.conf` der Distribution bindet `sites-enabled/*.conf` bereits ein; falls
das jemand entfernt hat, ergänzt `paneld` das **nicht** selbst, sondern
verweigert den Start mit einer klaren Meldung:

```nginx
# /etc/nginx/nginx.conf, im http-Block
include /etc/nginx/sites-enabled/*.conf;
```

## 2. Paket bauen und installieren

### Aus dem signierten Repository

Das veröffentlichte Repository liegt unter
`https://kodiman1402.github.io/kodimans-panel-apt`. Wer es eingetragen hat,
installiert und aktualisiert mit apt:

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/kodimans-panel-archive.asc \
  | sudo tee /usr/share/keyrings/kodimans-panel-archive.asc >/dev/null
echo 'deb [signed-by=/usr/share/keyrings/kodimans-panel-archive.asc] https://kodiman1402.github.io/kodimans-panel-apt stable main' \
  | sudo tee /etc/apt/sources.list.d/kodimans-panel.list
sudo apt-get update && sudo apt-get install -y kodimans-panel
```

Läuft das Repository unter einer eigenen Domain, zeigen die beiden URLs auf
diesen Host; der Pfadaufbau (`dists/`, `pool/`) bleibt gleich.

Zum Gegenprüfen vor dem ersten `apt-get update`: Der Archivschlüssel hat den
Fingerprint `84E59B6FC4ABC13A66E6877638D2F1971AF657DF` (`gpg --show-keys
--with-colons kodimans-panel-archive.asc`). Ein anderer Fingerprint heißt: nicht
dieses Repository. Der Hinweis steht hier, weil ein stiller Schlüsselwechsel
sonst nur daran auffällt, dass apt plötzlich `NO_PUBKEY` meldet.

Der Schlüssel wird über `signed-by=` an dieses eine Repository gebunden, nicht
systemweit über `apt-key` hinterlegt. Ein Rollback auf die vorherige Version ist
`apt-get install kodimans-panel=<version>` (`apt-cache policy kodimans-panel`
zeigt die verfügbaren). Wie das Repository gebaut und signiert wird, steht in
[`../packaging/README.md`](../packaging/README.md) und
[`RELEASE.md`](RELEASE.md).

Mit eingetragenem Repository lässt sich das Panel auch aus der Oberfläche
aktualisieren: `/update` (nur Admins) zeigt die installierte und die angebotene
Version und startet `apt-get install --only-upgrade kodimans-panel` in einer
eigenen systemd-Unit (`kodimans-update-panel`). Der Lauf überlebt den Neustart
von `paneld`, den das Upgrade auslöst; Fortschritt und Ergebnis stehen auf
derselben Seite und in `journalctl -u kodimans-update-panel`. Dieselbe Seite
installiert und aktualisiert Docker — `docker-ce`, wenn das Docker-Repository
eingetragen ist, sonst Ubuntus `docker.io`.

`/update` liest den Paketindex, den `apt-get update` zuletzt geschrieben hat.
Damit ein gerade veröffentlichtes Paket nicht erst nach einem `apt-get update`
auf der Shell auftaucht, hat die Seite einen Knopf **„Index aktualisieren“**
(`Request::UpdateRefresh`, `panelctl update refresh`): derselbe abgekoppelte Lauf
wie ein Upgrade, aber nur `apt-get update` in der Unit `kodimans-update-index`,
ohne Installation. Zusätzlich führt jeder Update-Lauf `apt-get update` als
`ExecStartPre` aus, damit eine Installation nie auf einer Woche alten Liste
entscheidet. Ein `dist-upgrade` und `autoremove` sind nicht Teil der Seite — sie
aktualisiert genau das Paket, das in der Tabelle steht.

Ohne Browsersitzung (Konsole, Skript, Rettungs-Shell) gehen dieselben Aufrufe
über `panelctl`:

```bash
sudo panelctl update status             # installiert -> angeboten, je Ziel
sudo panelctl update start panel        # abgekoppelt, überlebt den Neustart
sudo panelctl update refresh            # nur der Index
journalctl -u kodimans-update-panel -f  # mitlesen
```

### Container anlegen (`/docker`)

Die Seite sieht erst dann ein Anlege-Formular vor, wenn der Host sagen kann,
*was* entstehen soll. Zwei Schlüssel in `/etc/kodimans/panel.toml` gehören
zusammen:

```toml
docker_allowed_prefixes = ["web-"]     # welche Namen darf das Panel anfassen

[[docker_templates]]                    # woraus darf angelegt werden
name = "nginx"
image = "nginx"
tag = "alpine"
ports = ["127.0.0.1:8080:80"]
volumes = ["/usr/share/nginx/html"]
env = ["TZ=Europe/Berlin"]
```

Fehlt der Vorlagen-Block, ist Docker trotzdem benutzbar: das Panel bringt einen
Katalog mit (nginx, redis, adminer, whoami), der auf `/docker` als Karte steht
und mit einem Klick angelegt wird. Fehlt `docker_allowed_prefixes`, bleiben die
Karten sichtbar, aber ohne Knopf — und die Seite schreibt hin, welcher Schlüssel
fehlt, samt Beispiel. Das ist Absicht: Image, Ports und
Host-Pfade sind der Unterschied zwischen „Container“ und „root auf dem Host“,
deshalb stehen sie in der Datei (oder im Code des Panels) und nie im Browser.
Ports müssen an `127.0.0.1`
binden (Docker veröffentlicht an `ufw` vorbei), und die Host-Seite eines
Verzeichnisses leitet `paneld` aus dem Containernamen ab
(`<root>/docker/<name>/<n>`). Eine Vorlage wird beim Start von `paneld` geprüft;
ein Tippfehler verhindert den Start mit einer Meldung, die die Vorlage nennt —
statt später einen Knopf zu zeigen, der immer scheitert.

Nach dem Bearbeiten `sudo systemctl restart paneld` (die Vorlagen kommen über
`DockerStatus` vom Daemon, `panel-web` muss nicht neu starten). Derselbe Weg
ohne Browser:

```bash
sudo panelctl docker create --template nginx --name web-1
sudo panelctl docker list
sudo panelctl docker inventory            # Auslastung, Volumes, Netzwerke (liest nur)
sudo panelctl docker remove 3ce584024912  # Kurz-ID, nur gestoppt, nie --force
```

`inventory` zeigt ohne Browser, was die Seite als Spalte „Auslastung“ und als
Karte „Volumes und Netzwerke“ führt: `docker stats --no-stream` (CPU und RAM je
laufendem Container), `docker volume ls`, `docker network ls`. Es ändert nichts;
`volume rm`, `prune` und `daemon.json` bleiben der Shell.

`create` und `remove` adressieren einen Container über die ID aus `docker list`
(12 Zeichen genügen) — ein Name wird abgelehnt, bevor docker aufgerufen wird.
Das ist derselbe Weg wie das Formular auf `/docker`, nur ohne Sitzung.

`exec` und freie Compose-Dateien bleiben der Shell — dafür gibt es kein Feld
und keinen Unterbefehl.

### Images und Compose-Stapel (`/docker`)

Images lassen sich ohne Sitzung ansehen, ziehen und löschen:

```bash
sudo panelctl docker images               # ID, Referenz, Größe, Alter
sudo panelctl docker pull nginx:alpine    # eigener systemd-Lauf
sudo panelctl docker rmi nginx:1.26       # nur, wenn kein Container es nutzt
```

`pull` antwortet sofort und nennt die Unit (`kodimans-docker-pull-<slug>`); den
Fortschritt liest man mit `journalctl -u 'kodimans-docker-pull-*' -f` oder
indem man `/docker` neu lädt. `rmi` läuft nie mit `--force`, und ein Image, das
ein Container benutzt, wird abgelehnt. Beide Aufrufe sind Admin-Sache.

Ein Compose-Stapel wird in `/etc/kodimans/panel.toml` beschrieben; `paneld`
**erzeugt** die `docker-compose.yml` daraus (ein YAML-Feld im Browser gibt es
bewusst nicht — `privileged`, `network_mode: host` und Bind-Mounts wären sonst
ein Weg zu root):

```toml
[[docker_stacks]]
name = "shop"                            # Compose-Projekt, Verzeichnis, Präfix

[[docker_stacks.services]]
name = "web"
image = "nginx"
tag = "alpine"
ports = ["127.0.0.1:8080:80"]
volumes = ["/usr/share/nginx/html"]

[[docker_stacks.services]]
name = "db"
image = "mariadb"
tag = "11"
volumes = ["/var/lib/mysql"]
env = ["MARIADB_DATABASE=shop"]
```

Die Reihenfolge der Dienste ist die Startreihenfolge (`depends_on`), die
Host-Seite eines Verzeichnisses entsteht unter
`/var/lib/paneld/compose/<name>/<dienst>/<n>`, und jeder Wert wird beim Start
von `paneld` geprüft (`sudo systemctl restart paneld`). Danach:

```bash
sudo panelctl docker compose list         # Datei, Dienste, laufende Container
sudo panelctl docker compose up shop      # `docker compose up -d`, abgekoppelt
sudo panelctl docker compose down shop    # Volumes bleiben
```

Für Compose braucht der Host die Erweiterung — auf Ubuntu 24.04 heißt das Paket
`docker-compose-v2` (Ubuntus `docker.io` bringt sie **nicht** mit):

```bash
sudo apt-get install -y docker-compose-v2
docker compose version
```

Fehlt sie, sagt die Karte auf `/docker` das und bietet keine Knöpfe; `up`
scheitert nicht mit einer kryptischen Meldung aus einem halb gestarteten
Stapel.

### Selbst bauen

Auf einem Build-Rechner mit Rust-Toolchain (>= 1.94) und `dpkg-deb`:

```bash
git clone https://github.com/Kodiman1402/kodimans-panel.git kodimans-server-panel
cd kodimans-server-panel
./packaging/build-deb.sh          # -> dist/kodimans-panel_<version>_<arch>.deb
sudo dpkg -i "$(ls -t dist/kodimans-panel_*.deb | head -1)"
```

Die Version in `rust-version` (hier 1.94) ist eine Untergrenze, keine
Empfehlung: `Cargo.lock` steht auf Lockfile-Version 4, und das `cargo` 1.75 aus
Ubuntu 24.04 bricht schon beim Lesen ab (`lock file version 4 requires
-Znext-lockfile-bump`), bevor es kompiliert. Ein rustup-Toolchain in
`~/.cargo/bin` genügt; `build-deb.sh` nimmt das `cargo`, das im `PATH` liegt:

```bash
PATH="$HOME/.cargo/bin:$PATH" ./packaging/build-deb.sh
```

Die spitzen Klammern im Kommentar sind Platzhalter — in einem kopierten Befehl
liest die Shell `<` als Umleitung (`-bash: version: No such file or directory`).
Deshalb holt der `dpkg`-Aufruf den Dateinamen per `ls -t … | head -1` (das
neueste Paket in `dist/`); die Zeile bleibt unverändert kopierbar.

Alle Befehle dieses Abschnitts laufen auf dem **Build-Rechner**, auf dem der
Quelltext liegt. In der VM gibt es kein `packaging/` und kein `target/` — dort
steht nur das installierte Paket. Genau dafür gibt es
`./packaging/proxmox/push-and-test.sh --host benutzer@ip --source` (auf der
Workstation ausgeführt): es packt den Arbeitsbaum inklusive unversionierter
Dateien, kopiert ihn nach `/tmp` der VM, baut dort das `.deb`, installiert es
und startet den Smoke-Test.

Ohne `git` (etwa wenn nur das Archiv der öffentlichen Seite heruntergeladen
wurde) geht derselbe Weg mit dem Quelltext-Tarball:

```bash
curl -fL https://github.com/Kodiman1402/kodimans-panel/archive/refs/heads/main.tar.gz \
  | tar xz
cd kodimans-panel-main
./packaging/build-deb.sh
```

Fehlt auf dem Build-Rechner Rust, installiert `rustup` die Toolchain
(`build-deb.sh` bricht sonst mit einem Hinweis auf `rust-version` ab):

```bash
curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
rustc --version                  # >= 1.94
```

Wer auf der Ziel-VM selbst baut, braucht dort zusätzlich

```bash
sudo apt-get install -y build-essential pkg-config libsqlite3-dev
```

— `libsqlite3-sys` wird gegen die System-SQLite gelinkt und bringt keine eigene
mit (`pkg-config`-Feature, kein `bundled`). Ohne `libsqlite3-dev` bricht der
Build mit „The system library `sqlite3` required by crate `libsqlite3-sys` was
not found“ ab. Bequemer ist es, das
`.deb` auf der Workstation zu bauen und nur die Datei zu
kopieren (`scp dist/kodimans-panel_*.deb host:`). Auf arm64-Macs übernimmt das
`packaging/proxmox/push-and-test.sh --source` (siehe §9).

Ein per `dpkg -i` installiertes Paket steht danach in der dpkg-Datenbank: sobald
das Repository oben eingetragen ist, führt `apt-get install kodimans-panel` genau
dieses Paket weiter — nur der Weg dorthin war dann manuell.

Das Paket enthält `paneld`, `panel-web`, `panelctl`, beide systemd-Units, die
`sysusers.d`-Definition (User `panelweb`, Gruppe `kodimans`) und die
Konfigurationsdatei `/etc/kodimans/panel.toml`.

Ohne Paket, direkt aus dem Quellbaum (gleiches Ergebnis, aber ohne
Unit-/User-Setup):

```bash
cargo build --release --locked
sudo install -m 0755 target/release/{paneld,panel-web,panelctl} /usr/bin/
sudo install -m 0644 packaging/systemd/*.service /usr/lib/systemd/system/
sudo systemd-sysusers packaging/sysusers/kodimans-panel.conf
sudo install -d -m 0700 /etc/paneld
sudo install -d -m 0755 /var/www
sudo install -Dm 0640 packaging/etc/panel.toml /etc/kodimans/panel.toml
```

## 3. Konfiguration

`/etc/kodimans/panel.toml` (Conffile, wird bei Upgrades nicht überschrieben):

```toml
profile = "production"
root = "/var/lib/paneld"
group = "kodimans"                                # Socket/Token für panelweb
db = "/var/lib/kodimans-panel-web/panel.db"       # DB der UI
listen = "127.0.0.1:8443"
http_port = 80
https_port = 443
reload = "systemd"
web_user = "www-data"
php_etc = "/etc/php"                              # php8.3-fpm: /etc/php/8.3/fpm/pool.d
nginx_bin = "/usr/sbin/nginx"
trust_proxy = true                                # Cookie wird Secure
# acme_email = "admin@example.com"                # schaltet Let's Encrypt ein
#                                                 # (auch unter /settings im Panel)
# audit_keep_days = 90                            # Audit-Log-Retention, sonst unbegrenzt
# release_keep = 5                                # Releases pro Site (Rollback-Ziele)
# git_ssh_allowed_hosts = ["github.com"]          # ssh-Deploys (Deploy-Key)
# notify_mail = "admin@example.com"               # Mail bei Störungen (braucht MTA)
# notify_webhook = "https://hooks.example.com/x"  # JSON-POST je Ereignis
notify_min_level = "warning"                      # info | warning | critical
# notify_smtp_bin = "/usr/bin/msmtp"             # SMTP statt sendmail …
# notify_smtp_account = "kodimans"               # … Konto aus /etc/msmtprc (0600 root)
# database_bin = "/usr/bin/mysql"                 # MariaDB-Client
# database_socket = "/run/mysqld/mysqld.sock"
# database_etc = "/etc/mysql"                     # nur lesen (außer conf.d/kodimans-slow.cnf)
# database_slow_log = "/var/log/mysql/kodimans-slow.log"
```

Wichtig:

* `group` ist nur nötig, wenn UI und Daemon unter verschiedenen Benutzern
  laufen — genau das macht das Paket. Ohne `group` bleiben Socket und Token
  `0600`/root-only und `panel-web` kann den Daemon nicht erreichen.
* `db` muss in einem Verzeichnis liegen, das `panelweb` schreiben darf
  (im Paket `/var/lib/kodimans-panel-web`, per `StateDirectory=`).
* **Zeitzone der VM.** Gespeichert wird immer UTC; angezeigt wird in `/backups`
  beides — die Ortszeit aus `/etc/localtime` und darunter UTC. Dateinamen und
  Timer richten sich ebenfalls nach der VM: steht sie (wie bei Ubuntu üblich) auf
  UTC, während die Wanduhr in Berlin zwei Stunden weiter ist, zeigt die Seite den
  03:15-Lauf als `03:15 UTC` — richtig, aber nicht die Uhr am Schreibtisch. Wer
  überall dieselbe Zeit sehen will, stellt die Zone einmal um:
  ```bash
  sudo timedatectl set-timezone Europe/Berlin
  sudo systemctl restart paneld panel-web   # liest die Zone beim Start neu
  timedatectl | sed -n '1,3p'
  ```
* `trust_proxy = true` nur setzen, wenn die UI **ausschließlich** über den
  Reverse Proxy erreichbar ist. Dann bekommen Session- und CSRF-Cookie
  `Secure`, sobald der Proxy `X-Forwarded-Proto: https` meldet.
* `acme_email` ist die Kontaktadresse des Let's-Encrypt-Kontos. Sie gehört
  ausschließlich in **diese Datei auf dem Server**: nicht in ein `panel.toml` im
  Repo (per `.gitignore` ausgeschlossen), nicht in Commits, Issues oder
  Bug-Reports. `panelctl config` gibt sie im Klartext aus — Ausgabe nicht
  weitergeben, Screenshots und Logs entsprechend behandeln.
* `audit_keep_days` löscht Audit-Einträge, die älter sind, und ist standardmäßig
  **nicht gesetzt**: Das Log ist der einzige Nachweis, wer was getan hat, also
  ist das Wegräumen eine Betriebsentscheidung. `0` wird als Fehler abgelehnt
  (es würde alles löschen). `panel-web` räumt selbst auf — einmal beim Start und
  danach täglich — und schreibt einen Eintrag `audit_prune` mit der Anzahl der
  entfernten Zeilen (Akteur `system`); die Seite `/audit` nennt die eingestellte
  Frist. Die Änderung greift nach `systemctl restart panel-web`.
* **Benachrichtigungen** sind optional und standardmäßig aus. `notify_mail`
  braucht einen lokalen MTA (`sendmail`-kompatibel, z. B. `msmtp` oder
  `postfix`); `notify_webhook` schickt JSON per `curl`. Beide Wege werden
  einmal pro *Thema* benutzt: eine Störung meldet sich beim Auftreten, danach
  erst wieder als „erledigt“ (`{"event":"open"|"resolved"}` im Webhook). Geprüft
  werden Backup-Alter, Zertifikatsablauf, freier Speicherplatz, eine inaktive
  Firewall und fehlgeschlagene ACME-Erneuerungen. Der Knopf „Testnachricht
  senden“ auf der Statusseite prüft die Konfiguration sofort; Änderungen an den
  `notify_*`-Schlüsseln greifen nach `systemctl restart paneld`.
* **Datenbanken** (optional): `sudo apt install mariadb-server mariadb-client`.
  Der Daemon ruft `mysql` als root über den Unix-Socket auf; auf Debian
  authentifiziert MariaDB `root@localhost` per `unix_socket`, es gibt also kein
  Datenbank-Passwort in `panel.toml`. Die Unit braucht dafür
  `ReadWritePaths=/run/mysqld` (im Paket enthalten). Pro Site entstehen
  `site_<slug>` und der Benutzer `s_<slug>`; das Passwort erzeugt der Daemon
  (24 Zeichen) und zeigt es auf `/databases` — es steht nur in der UI-Datenbank.
  Ein zweites „Anlegen“ ist idempotent und setzt ein neues Passwort; „Löschen“
  fragt vorher nach und entfernt Datenbank **und** Benutzer.
  Für das Slow-Log (`/databases/slow`) schreibt der Daemon
  `/etc/mysql/conf.d/kodimans-slow.cnf`; die Unit erlaubt ihm dafür seit 0.2.2
  `/etc/mysql` und `/var/log/mysql` (bis 0.2.1 fehlten beide Einträge, der erste
  Speichervorgang endete mit „Read-only file system“). Das Log-Verzeichnis legt
  `postinst` an, sobald MariaDB installiert ist — es **muss** existieren, sonst
  kommt MariaDB mit aktiviertem Slow-Log nicht mehr hoch. Ein abweichender Pfad
  in `database_slow_log` braucht sein Verzeichnis in `ReadWritePaths`.
* **Zwei-Faktor-Authentifizierung** wird pro Konto unter `/account/2fa`
  eingerichtet (TOTP, SHA-1, 6 Stellen, 30 s — kompatibel mit Google
  Authenticator, Aegis, 1Password, Bitwarden). Das Secret wird erst aktiv, wenn
  ein Code daraus bestätigt wurde; acht Wiederherstellungscodes erscheinen
  genau einmal. Abschalten verlangt Passwort **und** Code. Bei Aktivierung,
  Deaktivierung und Passwortwechsel werden alle anderen Sitzungen des Kontos
  beendet.
  Mit `require_2fa_for_admins = true` in `/etc/kodimans/panel.toml` ist der
  zweite Faktor für `admin`-Konten **Pflicht**: Bis zur Bestätigung führt jede
  andere Seite zurück auf `/account` (API-Tokens antworten `403`), und
  Deaktivieren ist gesperrt (`422`). Die Änderung greift nach
  `systemctl restart panel-web`; derselbe Weg — Zeile entfernen, neu starten —
  ist die Rückkehr, wenn das Gerät verloren geht. Vorher `timedatectl` prüfen:
  eine falsch gehende Uhr erzeugt Codes, die das Panel nicht annimmt.
* **Certificate Transparency** ist **eingeschaltet**: `paneld` fragt
  einmal am Tag `crt.sh` für jede Domain der eigenen Zertifikate (höchstens 20
  je Lauf) und legt den Bericht als `/var/lib/paneld/ct.json` (`0600`) ab; die
  Karte „Certificate Transparency“ auf `/certificates` zeigt Datum, Treffer,
  Aussteller und fremde Namen. Der Ausgang ist HTTPS auf 443 zu `crt.sh` — auf
  einem Host ohne Internet bleibt der letzte Bericht mit Datum stehen (kein
  Fehler, keine rote Karte). Mit `ct_monitor = false` in
  `/etc/kodimans/panel.toml` plus `systemctl restart paneld` schaltet man die
  Abfrage vollständig ab; es gibt dann weder Loop noch Karte.
* `release_keep` bestimmt, wie viele Releases pro Site nach einem Deploy
  bleiben (Standard 5, inklusive des aktiven). `0` wird abgelehnt; ein höherer
  Wert kostet Speicher, ein niedrigerer weniger Rollback-Ziele.
* `git_ssh_allowed_hosts` schaltet `ssh://`-Deploys frei; leer heißt aus. Die
  Einträge sind `host` oder `host:port` (kein Schema, kein Pfad, kein Wildcard).
  Erst damit funktionieren `panelctl git key`/`trust`; die drei Schritte stehen
  in §6. Änderungen greifen nach `systemctl restart paneld panel-web` (beide
  lesen die Liste beim Start).
* **PHP (optional):** `sudo apt install php8.3-fpm` (oder eine andere Version).
  Danach im Site-Formular unter „PHP“ die passende Version wählen; der Daemon
  schreibt `/etc/php/8.3/fpm/pool.d/<slug>.conf` und lädt `php8.3-fpm` neu.
  Ohne installierte Version lehnt er die Site mit „PHP 8.3 is not installed“
  ab, statt auf einen Socket zu zeigen, den es nie gibt. Mehrere Versionen
  parallel sind möglich — jede Site wählt ihre eigene. Der Pool läuft als
  `www-data`, `open_basedir` erlaubt nur `<www>/<slug>` und `/tmp`, und
  `exec`/`shell_exec`/`system`/`proc_open` sind gesperrt; wer Composer oder
  WP-CLI *im Web-Kontext* braucht, muss diese Liste bewusst anpassen (nicht
  empfohlen) und `php8.3-fpm` danach neu laden.
* Nach Änderungen: `sudo systemctl restart paneld panel-web`.

Prüfen:

```bash
sudo panelctl doctor      # Pfade, nginx-Version, Rechte, Daemon
sudo panelctl ping        # pong von paneld
sudo panelctl uptime      # Erreichbarkeit je Site, Zustand der Dienste
systemctl status paneld panel-web --no-pager
```

`panelctl` liest die Konfiguration in dieser Reihenfolge: `PANEL_CONFIG`,
`./panel.toml`, `/etc/kodimans/panel.toml`, sonst Profil-Defaults. Die
Paket-Config ist `0640 root:kodimans` — als normaler Benutzer bricht `panelctl`
deshalb mit `cannot read /etc/kodimans/panel.toml` ab, statt still mit Defaults
zu arbeiten (dann stünde dort z. B. `/var/lib/paneld/panel.db` statt des
konfigurierten UI-Pfads). Also `sudo` benutzen oder den Admin in die Gruppe
`kodimans` aufnehmen.

## 4. Reverse Proxy für die UI

nginx bekommt einen eigenen Vhost für die Panel-Domain. `paneld` verwaltet nur
`/etc/nginx/sites-available/*.conf`; dieser Vhost liegt bewusst unter einem
eigenen Namen (`kodimans-panel-ui`), damit kein Panel-Deploy ihn anfasst.

Das Paket legt eine fertige Vorlage unter
`/usr/share/kodimans-panel/examples/kodimans-panel-ui.conf` ab — HTTP auf
Port 80 als `default_server`, gedacht für eine Kiste ohne eigene Domain. Sie
wird **nicht** automatisch aktiviert (bis 0.4.1 lag der Ordner unter
`/usr/share/doc/kodimans-panel/examples`; dorthin zeigt ein Symlink weiter,
damit ältere Verweise aufgehen — beim Upgrade von ≤ 0.4.1 setzt ihn
`postinst`, weil dpkg ihn dort nicht anlegen kann):

```bash
sudo install -m 0644 /usr/share/kodimans-panel/examples/kodimans-panel-ui.conf \
  /etc/nginx/sites-available/kodimans-panel-ui
sudo ln -sfn ../sites-available/kodimans-panel-ui /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default   # sonst gewinnt die Willkommensseite
sudo nginx -t && sudo systemctl reload nginx
curl -s http://<server>/healthz               # {"status":"ok", …}
```

Für HTTPS mit eigener Domain stattdessen die TLS-Vorlage aktivieren:
`kodimans-panel-ui-tls.conf` (liegt neben der HTTP-Fassung unter
`/usr/share/kodimans-panel/examples/`). Sie terminiert TLS auf 443, leitet
Port 80 dorthin um und erwartet die Zertifikate unter
`/etc/kodimans-panel/tls/{fullchain,privkey}.pem` — ein Pfad, der die CA
offenlässt (siehe 4.1). Solange dort nichts liegt, scheitert `nginx -t` mit
„cannot load certificate": der Vhost lässt sich nicht versehentlich ohne
Zertifikat scharf schalten.

```bash
sudo rm -f /etc/nginx/sites-enabled/default
sudo install -m 0644 /usr/share/kodimans-panel/examples/kodimans-panel-ui-tls.conf \
  /etc/nginx/sites-available/kodimans-panel-ui
sudo ln -sfn ../sites-available/kodimans-panel-ui /etc/nginx/sites-enabled/
sudo nginx -t                     # erst nach 4.1 erfolgreich
```

Beide Vorlagen drosseln den Login-POST und reichen `X-Real-IP` weiter; was
dahinter schützt und wie man es prüft, steht in 4.4.

Adressen und Ports in den Beispielen sind Platzhalter: `example.com` steht für
die eigene Domain, `203.0.113.120` für die Adresse der VM und `51234` für einen
vom Router vergebenen externen Port. Maßgeblich sind immer die Werte der eigenen
Installation.

### 4.1 Zertifikate per DNS-01 (IONOS-API)

DNS-01 braucht **keinen** offenen Port und keine öffentliche IP — die CA liest
einen TXT-Record, den der ACME-Client setzt und wieder entfernt. Das ist die
Variante für Anschlüsse mit dynamischer IPv4 oder ohne Portfreigabe. Sie
funktioniert auch für Wildcards (`*.example.com`), deckt also später
eigene Sites mit ab.

Client ist [`acme.sh`](https://github.com/acmesh-official/acme.sh) — ein
Shell-Skript ohne Laufzeitabhängigkeiten; für IONOS bringt es das Plugin
`dns_ionos` mit, es braucht also kein pip und kein Fremdpaket.

```bash
# 1. API-Key im IONOS-Kundenbereich anlegen (DNS-API, Prefix + Secret).
#    Den Key nicht in eine Datei im Repo schreiben, sondern hierher:
sudo install -d -m 0700 /etc/kodimans-panel/acme
sudo tee /etc/kodimans-panel/acme/ionos.env >/dev/null <<'EOF'
IONOS_PREFIX=hier-den-prefix
IONOS_SECRET=hier-das-secret
EOF
sudo chmod 600 /etc/kodimans-panel/acme/ionos.env

# 2. acme.sh installieren und das Konto bei Let's Encrypt registrieren.
#    read ohne Echo: die Adresse steht danach in der History von root und im
#    ACME-Konto unter /root/.acme.sh - im Repo nirgends.
read -rs -p 'ACME-Kontaktadresse: ' ACME_EMAIL; echo
curl -sSfL https://get.acme.sh | sudo sh
sudo /root/.acme.sh/acme.sh --register-account -m "$ACME_EMAIL" --server letsencrypt
unset ACME_EMAIL

# 3. Zertifikat per DNS-01 bestellen. Erst mit --staging testen (Let's Encrypt
#    begrenzt Fehlversuche pro Domain und Woche) - der echte Lauf braucht dann
#    --force, weil acme.sh das Staging-Zertifikat sonst als gültig ansieht.
sudo sh -c 'set -a; . /etc/kodimans-panel/acme/ionos.env; set +a; \
  /root/.acme.sh/acme.sh --issue --dns dns_ionos --server letsencrypt \
    -d example.com -d "*.example.com"'

# 4. In das Verzeichnis des Vhosts ausliefern und nginx neu laden lassen.
#    acme.sh erzeugt EC-Schlüssel (Verzeichnis *_ecc), deshalb --ecc - sonst
#    findet --install-cert das Zertifikat nicht.
sudo install -d -m 0700 /etc/kodimans-panel/tls
sudo /root/.acme.sh/acme.sh --install-cert -d example.com --ecc \
  --key-file       /etc/kodimans-panel/tls/privkey.pem \
  --fullchain-file /etc/kodimans-panel/tls/fullchain.pem \
  --reloadcmd      'systemctl reload nginx'
```

`--install-cert` schreibt die Dateien bei jeder Erneuerung neu und ruft
`--reloadcmd` auf; acme.sh legt dafür selbst einen Cron-Eintrag an
(`sudo crontab -l`, viermal täglich; von Hand: `acme.sh --cron`). Die
IONOS-Zugangsdaten merkt es sich beim Bestellen in
`/root/.acme.sh/account.conf` (`0600`, als `SAVED_IONOS_PREFIX` und
`SAVED_IONOS_SECRET`). **Der Cron-Lauf liest `ionos.env` nicht**, er nimmt die
gespeicherte Kopie: die Datei unter `/etc/kodimans-panel/acme/` ist die Quelle,
aus der man bestellt, nicht die, aus der acme.sh später erneuert. Beim Rotieren
müssen deshalb beide Stellen mit — siehe unten.

Prüfen — solange für die Domain noch kein A-Record gesetzt ist, zeigt `curl`
den Hostnamen per `--resolve` auf die eigene Maschine, damit die Kette trotzdem
gegen den echten Trust-Store geprüft wird:

```bash
curl -sS --resolve example.com:443:127.0.0.1 \
  https://example.com/healthz              # {"status":"ok", …}
curl -sI https://example.com/ | head -3    # 303 nach /login
openssl x509 -in /etc/kodimans-panel/tls/fullchain.pem -noout -subject -dates
openssl x509 -in /etc/kodimans-panel/tls/fullchain.pem -noout -ext subjectAltName
sudo journalctl -u nginx -n 20 --no-pager                     # nach dem Reload
```

Zwei Dinge, die DNS-01 **nicht** löst:

* **Auflösung und Wege dorthin.** Das Zertifikat ist auch ohne A-Record gültig,
  aber der Browser muss den Namen finden. Für ein Panel im LAN: Hosts-Datei,
  lokaler DNS oder ein A-Record auf die private Adresse. Von außen muss zusätzlich
  die Portfreigabe für 443 **bei dieser VM** landen — ist auf dem Router ein
  anderes Gerät eingetragen (NAS, Web-Station), antwortet dessen Zertifikat und
  der Name passt nicht.
* **`tls = acme` für eigene Sites.** Das Panel bestellt selbst per **http-01**
  (`acme_email`, siehe Abschnitt 3; die Adresse lässt sich auch nachträglich im
  Panel unter **Einstellungen** eintragen, ohne `paneld` neu zu starten) und
  braucht dafür Port 80 von außen. Die
  UI-Zertifikate aus 4.1 sind davon unabhängig — liegen 80/443 bei einem anderen
  Gerät, bekommen auch die Sites des Panels kein Zertifikat.

Wer 80/443 ohnehin von außen freigibt, kann die UI-Zertifikate auch mit certbot
und http-01 holen und die beiden Pfade im Vhost auf
`/etc/letsencrypt/live/<domain>/` zeigen lassen — DNS-01 ist nur der Weg ohne
Portfreigabe.

#### API-Key rotieren

`kodimans-ddns` und `acme.sh` benutzen denselben Key, gespeichert an zwei
Stellen:

| Datei | wer liest sie |
| --- | --- |
| `/etc/kodimans-panel/acme/ionos.env` (`0600`, Verzeichnis `0700`) | `kodimans-ddns` für den A-Record, und `acme.sh` beim Bestellen von Hand |
| `/root/.acme.sh/account.conf` (`SAVED_IONOS_PREFIX`, `SAVED_IONOS_SECRET`) | `acme.sh --cron`, also jede automatische Erneuerung |

`kodimans-ddns` sucht zuerst `/etc/kodimans-panel/ionos.env` (flach) und dann
`acme/ionos.env`; die ACME-Anleitung oben legt nur die zweite an. Wer beide
hat, muss beide pflegen.

Wer nur die erste ändert, sieht keinen Fehler: der A-Record wandert weiter, und
die Erneuerung scheitert erst Wochen später — dann aber ohne Zertifikat.

```bash
# 1. Neuen Key im IONOS-Kundenbereich anlegen; den alten noch nicht löschen.
sudoedit /etc/kodimans-panel/acme/ionos.env
sudo chmod 600 /etc/kodimans-panel/acme/ionos.env

# 2. DDNS zuerst - der billige Test, ob der Key überhaupt darf. Der Key kommt aus
#    ionos.env, DDNS_ZONE aus ddns.env (4.2); ohne beide bricht der Lauf schon mit
#    "DDNS_ZONE is not set" ab und hat den neuen Key nie angefasst.
sudo sh -c 'set -a; . /etc/kodimans-panel/acme/ionos.env; \
  . /etc/kodimans-panel/ddns.env; set +a; \
  /usr/lib/kodimans-panel/kodimans-ddns --dry-run'
sudo systemctl start kodimans-ddns.service
sudo journalctl -u kodimans-ddns.service -n 5 -o cat --no-pager

# 3. acme.sh die neue Kopie speichern lassen. Derselbe Lauf erneuert und belegt,
#    dass DNS-01 mit dem neuen Key durchläuft - und schreibt Zertifikat und
#    Schlüssel per --install-cert neu, inklusive nginx-Reload. -d nennt das
#    Apex: dort liegt das Verzeichnis <domain>_ecc, an dem auch das Wildcard
#    hängt (-d '*.example.com' findet es nicht).
sudo sh -c 'set -a; . /etc/kodimans-panel/acme/ionos.env; set +a; \
  /root/.acme.sh/acme.sh --renew -d example.com --ecc --force'

# 3b. Beide Ablagen vergleichen. Der Prefix ist die öffentliche Hälfte des Keys,
#     das Secret wird nie ausgegeben; die beiden Zeilen müssen gleich sein.
sudo grep -o "SAVED_IONOS_PREFIX='[^']*'" /root/.acme.sh/account.conf
sudo grep '^IONOS_PREFIX=' /etc/kodimans-panel/acme/ionos.env

# 4. Erst wenn 2, 3 und 3b sauber waren, den alten Key im Kundenbereich löschen.
openssl x509 -in /etc/kodimans-panel/tls/fullchain.pem -noout -dates
sudo /root/.acme.sh/acme.sh --list
```

Zeigt 3b zwei verschiedene Prefixe, hat der Lauf in 3 nichts bestellt — acme.sh
schreibt die Zugangsdaten erst, wenn es den TXT-Record setzt. Dann steht in
`account.conf` weiter der alte Key, und die Erneuerung im Januar scheitert still;
also den Abbruch in 3 suchen, nicht weiterrotieren. `--install-cert` aus 4.1
bleibt dabei unverändert: der erneuerte Schlüssel samt Kette landet an denselben
Pfaden, der `--reloadcmd` lädt nginx neu.

`--force` ist nötig, weil acme.sh ein laufendes Zertifikat sonst als gültig
ansieht und nichts bestellt; der Lauf zählt als eines der fünf Duplikate, die
Let's Encrypt pro Woche und Namenssatz erlaubt. `--list` zeigt danach ein neues
`Renew`-Datum. Wer die Erneuerung jetzt nicht auslösen will, muss mindestens die
beiden `SAVED_IONOS_*`-Zeilen in `account.conf` von Hand ersetzen — belegt ist
der neue Key dann aber erst beim nächsten fälligen Lauf.

#### Ablauf überwachen

Ein ausgefallener Cron-Lauf bleibt sonst unsichtbar: Let's Encrypt schreibt keine
Mail, der Standard-Eintrag von acme.sh schickt seine Ausgabe nach `/dev/null`,
und der Browser warnt erst, wenn das Zertifikat schon abgelaufen ist. Dafür
liegt `panel-cert-check` im Paket — ein `openssl x509 -checkend` mit einer
Meldung drumherum, das unter 30 Tagen Rest mit Exit-Code 1 endet. Der Timer
macht daraus einen roten Unit-Status:

```bash
sudo systemctl enable --now panel-cert-check.timer   # täglich 06:17 ± 30 min
systemctl list-timers panel-cert-check.timer
sudo /usr/lib/kodimans-panel/panel-cert-check        # von Hand, mit Ausgabe
systemctl --failed                                   # was der Timer gemeldet hat
```

| Restlaufzeit | Ausgabe | Exit |
| --- | --- | --- |
| mehr als 30 Tage | `valid until … (more than 30 days left)` | 0 |
| weniger als 30 Tage | `expires on …` plus Hinweis auf `acme.sh --list` | 1 |
| abgelaufen | `expired on …` | 1 |
| Datei fehlt (kein ACME im Einsatz) | `does not exist - nothing to check` | 0 |

Der Normalzustand liegt zwischen 30 und 90 Tagen: acme.sh erneuert 60 Tage nach
der Ausstellung, also gut vier Wochen vor Ablauf. Eine Meldung bei 30 Tagen
heißt deshalb nicht „das Zertifikat ist gleich weg“, sondern „der Lauf von vor
vier Wochen ist ausgefallen“ — Zeit genug, den Key zu prüfen (siehe oben) und
`--renew --force` nachzuholen. Früher gewarnt wird per Drop-in:

```bash
sudo systemctl edit panel-cert-check.service
# [Service]
# Environment=PANEL_CERT_WARN_DAYS=45
```

`PANEL_CERT_FILE` zeigt den Check auf einen anderen Pfad, wenn der Vhost sein
Zertifikat woanders herholt (certbot, gekauft). Die Zertifikate der eigenen
Sites (`tls = acme`) sind nicht sein Thema — die bestellt paneld beim nächsten
Apply neu, sobald sie ablaufen.

### 4.2 Von außen erreichbar: Portfreigabe und DNS

Ein gültiges Zertifikat allein bringt noch keinen Browser auf das Panel. Zwei
Dinge fehlen: eine Portfreigabe, die auf **diese** VM zeigt, und ein A-Record,
der dem Anschluss folgt.

**Portfreigabe.** Sind 80/443 am Router schon an ein anderes Gerät vergeben (NAS,
Router-Oberfläche), nimmt man einen freien Port und lässt ihn auf 443 der VM
zeigen — Beispiel `8443 → 203.0.113.120:443`. Die URL trägt den Port dann mit:
`https://example.com:8443`. `ufw` braucht dafür **keine** neue Regel:
der Router übersetzt auf 443, das die VM ohnehin anbietet.

Ist auch der gewünschte Port schon belegt — an einem Anschluss mit mehreren
Diensten schnell der Fall —, vergibt FRITZ!OS beim Anlegen einen freien Port und
trägt ihn in die Liste ein (im Beispiel `51234`). Maßgeblich ist immer
die Nummer in dieser Liste, nicht die im Beispiel; genau diese Nummer muss in der
URL stehen. Bei belegtem 8443 landet man sonst bei dem Dienst, der den Port hält
— im Zweifel erkennt man das am fremden Zertifikat.

Belegt ist dabei nur der **äußere** Port: 443 ist am Router genau einmal vergeben,
an das Gerät, das heute antwortet. Der *interne* Port gehört zum Zielgerät — 443
auf der VM kollidiert nicht mit 443 auf dem NAS. Viele Oberflächen bieten für
Freigaben aber nur Vorlagen an („HTTP-Server", „HTTPS-Server"), die äußeren *und*
inneren Port auf 443 setzen; dann meldet der Router „443 ist bereits belegt",
obwohl nur die Vorlage falsch gewählt ist. In der FRITZ!Box ist der freie Weg
*Internet → Freigaben → Portfreigaben → Gerät → „Andere Anwendung"*,
Protokoll TCP, extern 8443, intern 443 — für die 5690 Pro steht der Klickweg
mit Vorbereitung und Fehlerbildern in 4.3. Kann ein Router äußeren und inneren
Port gar nicht unterscheiden, lässt man nginx zusätzlich auf der Zielnummer
hören (`listen 8444 ssl;` im Vhost plus `sudo ufw allow 8444/tcp`), gibt
8443 → 8444 weiter und setzt die Weiterleitung aus dem 80er-Block auf
`return 301 https://$host:8443$request_uri;` — sonst schickt sie den Aufruf
weiter an 443 und damit an das andere Gerät.

Soll der Name dagegen **ohne** Port beim Panel landen, während 443 beim anderen
Gerät bleibt, ist das kein Freigabe-, sondern ein Proxy-Thema: dann schaltet das
Gerät vor (4.5).

**DNS.** Hängt der Anschluss an einer dynamischen IPv4, muss der A-Record
mitwandern. Das Paket bringt dafür `kodimans-ddns` mit — es liest die aktuelle
öffentliche Adresse und legt den A-Record über die IONOS-API an bzw. zieht ihn
nach. Der Timer ist bewusst **nicht** aktiviert: ob der Anschluss überhaupt von
außen erreichbar sein soll, entscheidet der Betreiber.

Dass eine NAS-Oberfläche wie DSM in ihrer Anbieterliste kein „IONOS“ führt, ist
kein Hindernis: der Dialog *Anbieter anpassen* setzt nur Variablen in eine
**Query-URL** (`__HOSTNAME__`, `__MYIP__`, `__USERNAME__`, `__PASSWORD__`), die
IONOS-DNS-API verlangt dagegen einen `X-API-Key`-Kopf und einen JSON-Body — das
kann er nicht. Genau dafür gibt es `kodimans-ddns`. Und ein Reverse Proxy auf
einem NAS braucht für das Panel **keine** eigene DDNS-Zeile: er ordnet nach
`Host`-Kopfzeile zu, nicht nach DNS (4.5). Zwei Updater stören sich nur, wenn sie
denselben Record meinen; verschiedene Namen dürfen verschiedene Schreiber haben.

```bash
# Einstellungen (der API-Key liegt in /etc/kodimans-panel/acme/ionos.env, siehe 4.1):
sudo install -m 0600 /dev/null /etc/kodimans-panel/ddns.env
sudo tee /etc/kodimans-panel/ddns.env >/dev/null <<'EOF'
DDNS_ZONE=example.com
# DDNS_RECORD=panel.example.com   # Unterdomain statt Apex
DDNS_TTL=60
EOF

# Erst ansehen, was passieren würde, dann scharf schalten. Der Timer liest die
# Datei selbst; von Hand muss sie in die Umgebung:
sudo sh -c 'set -a; . /etc/kodimans-panel/ddns.env; set +a; \
  /usr/lib/kodimans-panel/kodimans-ddns --dry-run'
sudo systemctl enable --now kodimans-ddns.timer
sudo systemctl start kodimans-ddns.service
```

Den Lauf prüfen:

```bash
sudo journalctl -u kodimans-ddns.service -n 5 -o cat --no-pager
sudo systemctl list-timers kodimans-ddns.timer --no-pager
dig +short A example.com
```

Die Meldung `already points at …` heißt: nichts zu tun. Geschrieben wird nur,
wenn sich die Adresse ändert — und dann steht es im Journal, auch mit `--quiet`.
`DDNS_TTL=60` ist Absicht: nach einem Reconnect soll der Name in einer Minute
wieder stimmen. Ein A-Record am Apex stört vorhandene MX-Einträge nicht, Mail und
Web hängen an verschiedenen Record-Typen.

Der Key ist derselbe wie für die Zertifikate aus 4.1, liegt aber in zwei Ablagen:
`kodimans-ddns` liest `ionos.env`, die automatische Erneuerung von acme.sh die
Kopie in `/root/.acme.sh/account.conf`. Beim Rotieren müssen beide mit — die
Reihenfolge steht in 4.1 unter „API-Key rotieren".

Firewall: nur 22/80/443 nach außen, `8443` bleibt auf Loopback (der
Panel-Prozess hört dort lokal; von außen kommt der Verkehr über 443 bzw. über
die Portfreigabe aus 4.2).

```bash
sudo ufw allow 'Nginx Full' && sudo ufw allow OpenSSH && sudo ufw enable
```

Dieselben Regeln zeigt und ändert die Seite **Firewall** im Panel: `paneld`
ruft `ufw status verbose` auf und schreibt Änderungen über `ufw allow|deny|limit`
und `ufw delete`. Die Unit bringt dafür mit, was die Sandbox sonst verbietet:
`AF_NETLINK` (Netlink, über den `iptables`/`nft` spricht), `CAP_NET_ADMIN`,
Schreibrechte auf `/etc/ufw` und ein eigenes `TMPDIR=/run/paneld`, weil `ufw`
seine Regeldateien über eine `mkstemp`-Datei schreibt. Die Seite liest live —
nach einem `ufw`-Aufruf auf der Kommandozeile genügt „Erneut versuchen“.

### 4.3 FRITZ!Box 5690 Pro: die Freigabe Schritt für Schritt

Die 5690 Pro läuft mit FRITZ!OS 8; die Menüs heißen dort wie hier beschrieben.
Die Vorbereitung ist wichtiger als der Klick selbst, weil eine Freigabe auf ein
Gerät ohne feste Adresse nach dem nächsten DHCP-Lauf ins Leere zeigt.

**Vorbereitung.** In der FRITZ!Box-Oberfläche (`http://fritz.box`):

1. *Heimnetz → Netzwerk → Netzwerkeinstellungen → Tab „IPv4-Adressen"*.
2. Zeile der VM (`panel-test`) suchen. Steht dort „IP-Adresse
   automatisch beziehen", Haken bei **„Diesem Netzwerkgerät immer die gleiche
   IPv4-Adresse zuweisen"** setzen und `203.0.113.120` eintragen — dieselbe
   Adresse, auf die die Freigabe zeigt.
3. In derselben Zeile: **„Selbstständige Portfreigaben für dieses Gerät
   erlauben"** muss **aus** sein. Sonst darf Software auf der VM per UPnP selbst
   Löcher in die Firewall bohren, und die Liste der Freigaben ist nicht mehr
   vollständig unter Kontrolle.
4. Prüfen, dass die VM unter `203.0.113.120` erreichbar ist
   (`ping 203.0.113.120`, `ssh <benutzer>@203.0.113.120`). Erst danach die
   Freigabe anlegen.

**Freigabe anlegen.** *Internet → Freigaben → Tab „Portfreigaben"*:

1. In der Liste der Geräte `panel-test` auswählen.
2. **„Neue Portfreigabe"** anklicken (in älteren FRITZ!OS „Freigabe
   hinzufügen"). Der Dialog hat zwei Bereiche — *IPv4* und *IPv6*. Nur IPv4 ist
   nötig, weil der A-Record auf IPv4 zeigt.
3. Feld **„Anwendung"**: **„Andere Anwendung"** wählen. Die Vorlagen
   „HTTP-Server" und „HTTPS-Server" setzen außen **443** und lösen deshalb die
   Meldung „Port 443 ist bereits durch eine andere Portfreigabe belegt" aus,
   obwohl die VM nichts damit zu tun hat (siehe 4.2).
4. **„Bezeichnung"**: `Panel-UI` — der Text erscheint später in der Liste.
5. **„Protokoll"**: `TCP`. Kein UDP, kein Portbereich.
6. **„Port an Gerät"**: `443`.
7. **„Port extern"**: `8443`. Ist der Port belegt, setzt die Box einen freien ein
   (siehe 4.2) — die Nummer, die am Ende in der Liste steht, gilt.
8. Bestätigen. In der Liste steht danach eine Zeile `Panel-UI`, z. B. 51234 → 443,
   Status aktiv. Diese Nummer notieren: sie gehört in die URL. Es darf **keine**
   zweite Zeile für dieselbe VM mit extern 443 existieren.

**Nach der Freigabe prüfen.** Der ehrlichste Test kommt vom Mobilfunknetz (WLAN
am Telefon aus, Browser oder `curl`) — mit dem externen Port **aus der Liste**:

```bash
PORT=51234   # Nummer aus der Freigabe eintragen
curl -sS -o /dev/null -w '%{http_code} verify=%{ssl_verify_result}\n' \
  "https://example.com:$PORT/healthz"
```

Erwartet: `200 verify=0` und in `/healthz` ein `"status":"ok"`. Aus dem LAN
funktioniert derselbe Aufruf meist auch, weil FRITZ!OS die Freigabe für eigene
Clients zurückspiegelt (NAT-Loopback) — ein Erfolg von innen beweist also noch
nicht, dass es von außen geht.

**Wenn es nicht geht**, sagt das Symptom meist schon, wo es hängt:

- **`000` oder Zeitüberschreitung** — die Regel fehlt, zeigt auf ein anderes
  Gerät, der Port in der URL ist nicht der aus der Liste, oder die VM hat
  inzwischen eine andere Adresse (Vorbereitung, Punkt 2).
- **Zertifikat eines anderen Geräts** (`CN=nas.example.net`, `CloudFlare
  Origin Certificate` o. ä.) — es antwortet ein fremder Dienst: falscher Port in
  der URL, oder die Freigabe zeigt auf das falsche Gerät. Soll der Name ganz
  ohne Port dort landen, ist der Weg ein vorgeschalteter Proxy (4.5).
- **`502 Bad Gateway`, Zertifikat in Ordnung** — Router und nginx sind in
  Ordnung, das Panel läuft aber nicht: `sudo systemctl status paneld panel-web`
  auf der VM.
- **`no alternative certificate subject name matches`** — der Name passt nicht
  zum Zertifikat: A-Record bzw. `DDNS_RECORD` prüfen.
- **`200`, aber `verify` ≠ 0** — das Zertifikat ist abgelaufen:
  `sudo /root/.acme.sh/acme.sh --list` und den Cron-Lauf im Journal ansehen.

**Zwei Dinge, die man an dieser Box nicht zusätzlich braucht:**

- *DynDNS der FRITZ!Box* (*Internet → Freigaben → DynDNS*) kann denselben
  A-Record ebenfalls pflegen. Nicht beides: entweder die Box oder
  `kodimans-ddns`. Zwei Schreiber auf demselben Record erzeugen nur Rauschen,
  und die Box kennt nur die Adresse, die sie selbst erfragt hat.
- *IPv6-Portfreigaben* (Pinholes) sind unnötig, solange der Name nur als
  A-Record existiert. Ein AAAA-Record würde Browser auf IPv6 umlenken, wo keine
  Freigabe liegt — der Aufruf liefe dann ins Timeout.

### 4.4 Brute-Force-Bremse vor dem Login

Sobald `/login` aus dem Internet erreichbar ist, wird es durchprobiert. Vier
Schichten halten das auf:

| Schicht | Wo | Verhalten |
|---|---|---|
| Konto-Sperre | `panel-web` | 5 Fehlversuche auf **ein** Konto von **einem** Client → 30 s, dann 60/120/240 s, Deckel 5 min |
| Client-Sperre | `panel-web` | 5 Fehlversuche von **einem** Client über **beliebig viele** Konten → dieselbe Staffel ab 5 |
| Anfrage-Drossel | nginx (`limit_req`) | 20 Login-POSTs pro Minute und Client, Spitze 5, danach 429 |
| Adress-Sperre | `fail2ban` | Beispiel: 6 Fehlversuche in 10 min → 1 h alle Ports gesperrt |

Die beiden `panel-web`-Schichten sind ohne Zutun aktiv. Die Client-Sperre —
und die richtige Adresse im Audit-Log — setzt `trust_proxy` voraus:

```bash
grep -n trust_proxy /etc/kodimans/panel.toml    # muss `true` sein
sudo systemctl restart panel-web                 # erst nach der Änderung
```

`panel-web` sieht hinter nginx nur `127.0.0.1`; ohne `trust_proxy` steht diese
Adresse bei jeder Anmeldung im Audit-Log, und die Client-Sperre bleibt aus —
dann lässt sich die Konto-Sperre mit wechselnden Benutzernamen umgehen. Der
Wert wird nur geglaubt, wenn die Anfrage wirklich von der Loopback-Adresse
kommt, und als Client-Adresse zählt `X-Real-IP` des Proxys bzw. der **letzte**
Eintrag von `X-Forwarded-For`: ein selbst mitgeschicktes `X-Forwarded-For`
verschiebt die Sperre also nicht auf eine fremde Adresse.

**Die Drossel im Proxy** steht in beiden nginx-Vorlagen (Abschnitt 4). Wer eine
eigene `location /`-Konfiguration benutzt, ergänzt beides von Hand — die
`map`/`limit_req_zone`-Zeilen gehören in den `http`-Kontext, also vor die
`server`-Blöcke:

```nginx
# Nur POSTs zählen: der Schlüssel ist für alle anderen Methoden leer, und ein
# leerer Schlüssel schaltet limit_req ab. Die Login-Seite (GET) bleibt frei.
map $request_method $panel_login_key {
    default "";
    POST    $binary_remote_addr;
}
limit_req_zone $panel_login_key zone=panel_login:10m rate=20r/m;

server {
    # ...
    location = /login {
        limit_req zone=panel_login burst=5 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;          # für Audit + Client-Sperre
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Danach prüfen. Die `422` stammen von `panel-web` (axum lehnt das unvollständige
Formular ab), die `429` vom Proxy — genau darum geht es:

```bash
BASE=https://panel.example.com
for i in $(seq 1 8); do curl -s -o /dev/null -w '%{http_code} ' "$BASE/login"; done; echo
# 200 200 200 200 200 200 200 200      (GET bleibt ungedrosselt)
for i in $(seq 1 8); do curl -s -o /dev/null -w '%{http_code} ' -X POST -d x=1 "$BASE/login"; done; echo
# 422 422 422 422 422 429 429 429      (Spitze 5, dann 429 vom Proxy)
```

Welcher Code von wem kommt — wichtig für die Fehlersuche:

| Code | von wem | heißt |
|---|---|---|
| `200` | `panel-web` | Login-Seite (GET, nie gedrosselt) |
| `422` | axum | Formular unvollständig, die Passwortprüfung läuft gar nicht erst |
| `400` | `panel-web` | `csrf`-Feld fehlt oder passt nicht zum Cookie |
| `401` | `panel-web` | Passwort falsch — **das** zählt als Fehlversuch |
| `429` | nginx / `panel-web` | gedrosselt bzw. nach fünf Fehlversuchen gesperrt |

`422` und `400` zählen bewusst weder in die Sperre noch in die fail2ban-Jail: sie
erreichen die Passwortprüfung nie. Wer ein Prüfskript schreibt, braucht deshalb
das CSRF-Paar (`rp_csrf`-Cookie plus `csrf`-Feld aus der Seite) — sonst sind
seine Versuche für jede Zählung unsichtbar.

**Adress-Sperre mit `fail2ban`** (optional, weil es Adressen sperrt — deshalb
liegt es nur als Beispiel bei):

```bash
sudo apt install fail2ban
sudo install -m 0644 \
  /usr/share/kodimans-panel/examples/fail2ban/kodimans-panel-login.conf \
  /etc/fail2ban/filter.d/
sudo install -m 0644 \
  /usr/share/kodimans-panel/examples/fail2ban/kodimans-panel-login.local \
  /etc/fail2ban/jail.d/
# Eigene öffentliche Adresse ergänzen, BEVOR scharf geschaltet wird
sudo sed -i "s#^ignoreip = \(.*\)#ignoreip = \1 $(curl -4 -s https://api.ipify.org)#" \
  /etc/fail2ban/jail.d/kodimans-panel-login.local
# Filter gegen das echte Log prüfen: erwartet werden Treffer, keine Fehler
sudo fail2ban-regex /var/log/nginx/access.log \
  /etc/fail2ban/filter.d/kodimans-panel-login.conf
sudo systemctl restart fail2ban
sudo fail2ban-client status kodimans-panel-login
```

Die letzte Ausgabe hat zwei Zeilen, an denen man nicht vorbeilesen sollte — beide
Fehler wären sonst still, also ohne Fehlermeldung und ohne Wirkung:

* Unter dem Filter muss **`File list: /var/log/nginx/access.log`** stehen. Steht
  dort `Journal matches:`, liest die Jail das Journal statt der Datei: Debian und
  Ubuntu setzen in `jail.d/defaults-debian.conf` `backend = systemd`, damit fällt
  `logpath` unter den Tisch. Das Beispiel-Jail setzt deshalb `backend = auto`.
* `fail2ban-regex` muss Zeilen **treffen** (`matched`, nicht `missed`). fail2ban
  schneidet den erkannten Zeitstempel vor dem Abgleich heraus, aus
  `[29/Nov/2026:12:01:49 +0000]` bleibt `[]` — deshalb steht im Filter
  `\[[^\]]*\]` und nicht `+`.

Sperre absichtlich auslösen (die eigene Adresse muss dafür aus `ignoreip` raus,
sonst passiert nichts — danach wieder eintragen und `unbanip`):

```bash
for i in 1 2 3 4 5 6 7; do
  curl -s -o /dev/null -w '%{http_code} ' -b /tmp/cj -c /tmp/cj \
    -d "csrf=$TOKEN" -d 'username=probe' -d "password=x$i" "$BASE/login"
done; echo
sudo fail2ban-client status kodimans-panel-login    # Probe-Adresse unter Banned
sudo fail2ban-client set kodimans-panel-login unbanip 203.0.113.7
```

Der Filter trifft `POST /login` mit `401` oder `429` und nimmt die Adresse aus
`$remote_addr`, also von nginx selbst. `ignoreip` enthält alle privaten Netze:
wer aus dem LAN kommt, ist kein Angreifer, und ein eigener Tippfehler soll die
eigene Adresse nicht sperren. Wer von außen arbeitet, trägt seine öffentliche
Adresse dort zusätzlich ein — sonst sperrt man sich selbst für eine Stunde aus.
Von Hand aufheben:

```bash
sudo fail2ban-client set kodimans-panel-login unbanip 203.0.113.7
```

Die Jail sperrt alle Ports der Adresse, weil das Panel hinter einer Freigabe auf
einem beliebigen externen Port laufen kann, in der VM aber immer 443 ankommt.
Für IPv6-Clients zusätzlich `banaction = ip6tables-allports` (oder
`nftables-allports`) setzen.

Eine Nebenwirkung, die man beim Installieren mitbekommt: `fail2ban` bringt die
Jail **`sshd`** aktiv mit, und deren `ignoreip` kennt nur Loopback. Ein paar
vertippte SSH-Logins aus dem LAN würden also den einzigen Zugang zur Maschine
sperren. Wer im Heimnetz arbeitet, ergänzt die privaten Bereiche einmal global:

```bash
sudo tee /etc/fail2ban/jail.local >/dev/null <<'EOF'
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
EOF
sudo systemctl restart fail2ban
sudo fail2ban-client get sshd ignoreip      # muss die LAN-Bereiche zeigen
```

Die Panel-Jail setzt `ignoreip` selbst und ist davon nicht betroffen — dort steht
die eigene öffentliche Adresse zusätzlich drin.

Die Sperren von `panel-web` liegen **im Speicher**: `sudo systemctl restart
panel-web` hebt sie sofort auf — der Notausgang, wenn man sich selbst
ausgesperrt hat und die Wartezeit nicht abwarten will.

### 4.5 Die Domain ohne Port, obwohl 443 ein anderes Gerät hält

Soll `https://example.com/` **ohne** Port das Panel zeigen, obwohl der Router 443
an ein anderes Gerät gibt (NAS, Router-Oberfläche), antwortet dort nicht die VM:
im Browser erscheint die Startseite dieses Geräts, und 4.3 hilft nur, einen
freien Port zu finden. Drei Wege führen trotzdem ans Ziel.

**a) Der Regelfall: 443 gehört der VM.** Dann ist dieser Abschnitt erledigt — die
TLS-Vorlage ist der direkte Weg, die VM terminiert TLS selbst, und
`$remote_addr` ist der echte Client. Genau so ist das Panel für eine eigene
Kiste gedacht; alles Folgende sind Krücken für Anschlüsse, an denen der Port
schon vergeben ist.

*Variante, wenn die Namen des anderen Geräts weiterleben sollen:* 443 gehört der
VM, und die VM reicht alles, was nicht ihr gehört, per SNI **unverändert** an das
Gerät durch. Dort endet TLS wie bisher, es braucht also kein zweites Zertifikat
und keine zweite Terminierung — nur `libnginx-mod-stream` und einen Block in
`/etc/nginx/nginx.conf` (Handarbeit, nicht Teil des Pakets):

```nginx
stream {
    map $ssl_preread_server_name $upstream {
        example.com          127.0.0.1:4443;   # TLS-Ende des Panels
        ~\.example\.com$     127.0.0.1:4443;
        default              203.0.113.5:443;  # das andere Gerät
    }
    server { listen 443; ssl_preread on; proxy_pass $upstream; }
}
```

Der Vhost des Panels hört dann auf `4443` statt `443` (lokale Kopie, `listen
4443 ssl;`), und `sudo ufw allow 443/tcp` ersetzt die Freigabe aus 4.3. Preis:
die VM wird zum Single Point of Failure für alle durchgereichten Namen.

**b) Das fremde Gerät schaltet vor.** Beispiel: ein NAS mit eigenem Reverse
Proxy (Synology DSM, QNAP, TrueNAS o. ä.). Klickweg bei DSM: *Systemsteuerung →
Anmeldeportal → Erweitert → Reverse Proxy → Erstellen*.

| Feld | Wert |
|---|---|
| Quelle | Protokoll **HTTPS**, Hostname `example.com`, Port **443** |
| Ziel | Protokoll **HTTPS**, Hostname `203.0.113.120`, Port **443** |

Das Ziel ist bewusst 443 und nicht 80: Port 80 der VM antwortet mit einer
Umleitung auf HTTPS, ein Ziel auf 80 liefe in eine Umleitungsschleife. Die
Portfreigabe bleibt unverändert, 80 und 443 bleiben beim NAS, und alle weiteren
Dienste dort laufen weiter.

**Und Port 80 antwortet dort falsch.** `http://example.com` liefert nicht die
Weiterleitung nach 443, sondern DSMs eigene Wechselseite: ein HTML mit
`location.replace("https://" + host + ":5001")`. Auf 5001 liegt DSMs eigenes
Zertifikat (`CN=nas.example.net` o. ä.) — der Browser meldet „Nicht sicher“,
obwohl 443 mit dem importierten Zertifikat sauber ist. Ohne Browser geprüft:

```bash
curl -sS -o /dev/null -w '%{http_code} -> %{redirect_url}\n' https://example.com/
curl -s  http://example.com/ | head -12      # DSMs JS-Seite mit :5001
echo | openssl s_client -connect example.com:443 -servername example.com \
  2>/dev/null | openssl x509 -noout -subject -fingerprint -sha256
```

Drei Antworten: den Namen immer mit `https://` aufrufen (Lesezeichen), einen
**zweiten** Reverse-Proxy-Eintrag nur für Quelle *HTTP 80* → Ziel
`https://203.0.113.120:443` anlegen — dann landet auch `http://` beim Panel —,
oder **HSTS** senden, damit der Browser den Namen selbst nie wieder über HTTP
anfasst. In DSM steht der Header im Reverse-Proxy-Eintrag unter
*Benutzerdefinierte Kopfzeile*:

```text
Strict-Transport-Security: max-age=15768000; includeSubdomains
```

Drei Dinge daran sind zu wissen. Erstens wirkt HSTS erst, **nachdem** der Browser
den Header einmal über HTTPS gesehen hat — der allererste `http://`-Aufruf springt
weiterhin auf `:5001`, erst danach schreibt der Browser selbst auf 443 um.
Zweitens gilt der Pin hostweit für **alle Ports**, und `includeSubdomains` nimmt
jede künftige Unterdomain mit: die muss dann ebenfalls gültiges TLS liefern, sonst
gibt es kein Durchklicken mehr. Drittens verfällt `max-age`, wenn der Header
ausbleibt — nach sechs Monaten fragt der Browser wieder HTTP. Das Token `preload`
ist wirkungslos, solange die Domain nicht in die Preload-Liste eingetragen ist
(und dafür wäre `max-age` zu klein). Auf der VM setzt die UI-Vorlage kein HSTS;
wer später auf Weg a umstellt, ergänzt es in der lokalen Kopie mit
`add_header Strict-Transport-Security "max-age=31536000" always;` — das Panel tut
das für eigene Sites, für die UI bewusst nicht.

**Zertifikat.** Hier scheitert DSM an einer eigenen Grenze: der Assistent
*Sicherheit → Zertifikat → Hinzufügen → Von Let's Encrypt beziehen* bietet nur
Namen an, die in der **DDNS-Liste** stehen (*Systemsteuerung → Externer Zugriff →
DDNS*) — auch dann, wenn Port 80 dort liegt und http-01 technisch ginge.
`example.com` lässt sich dort nicht eintragen: der Dialog *Anbieter anpassen*
kennt nur Query-URL-Variablen, die IONOS-API verlangt einen `X-API-Key`-Kopf
(4.2). Also **importieren** statt beantragen — das Zertifikat existiert auf der
VM bereits und deckt den Namen samt Wildcard ab:

*Sicherheit → Zertifikat → Hinzufügen → Zertifikat importieren*, privater
Schlüssel `privkey.pem`, Zertifikat `fullchain.pem` (die Zwischenzertifikate
stecken darin, das Feld „Zwischenzertifikat“ bleibt leer), Beschreibung
`example.com`. Danach unter *Einstellungen* den Dienst des Reverse-Proxy-Eintrags
wählen und diesem Zertifikat zuordnen — der Dienst erscheint erst, wenn der
Eintrag gespeichert ist. Die Dateien liegen `0600 root` bzw. `0644`, also von
der VM holen und danach löschen:

```bash
# auf dem Arbeitsrechner, im leeren Verzeichnis:
ssh <benutzer>@203.0.113.120 'sudo -n cat /etc/kodimans-panel/tls/fullchain.pem' > fullchain.pem
ssh <benutzer>@203.0.113.120 'sudo -n cat /etc/kodimans-panel/tls/privkey.pem'   > privkey.pem
```

Gegenprobe am Fingerabdruck: nach dem Import muss der Browser an `example.com`
genau den Wert zeigen, den die VM ausgibt —

```bash
sudo openssl x509 -in /etc/kodimans-panel/tls/fullchain.pem -noout -fingerprint -sha256
```

Die Vorgabe von acme.sh ist ECDSA (P-256); lehnt eine ältere DSM-Version den
Schlüssel beim Import ab, bleibt nur ein RSA-Paar oder einer der Wege a/c.

**Der Import altert.** Erneuert wird auf der VM: acme.sh mit eigenem Cron-Eintrag
etwa 30 Tage vor Ablauf, `panel-cert-check` (täglich) warnt nur, wenn das
ausbleibt. Die Kopie im NAS bleibt auf dem Stand des Importtages und läuft
irgendwann ab — nach jeder Erneuerung also erneut importieren, oder einen Aufbau
wählen, bei dem nur eine Stelle TLS hält (a oder c). Ohne Zertifikat warnt der
Browser an dieser Stelle mit dem Namen des anderen Geräts.

**Danach muss die VM die Kopfzeile glauben.** Vorgeschaltet ist `$remote_addr`
für jede Anfrage die Adresse des Proxys: Audit-Log, die Sperre pro Client in
`panel-web`, die Login-Bremse und `fail2ban` sehen dann eine einzige Adresse
statt der Clients. In die **lokale Kopie** des Vhosts, nicht in die Vorlage des
Pakets:

```nginx
set_real_ip_from 203.0.113.5;   # Adresse des vorschaltenden Geräts
real_ip_header X-Forwarded-For;
real_ip_recursive on;
```

Prüfen nach einem Aufruf von außen — die erste Spalte ist die Adresse, die nginx
für den Client hält:

```bash
sudo tail -1 /var/log/nginx/access.log
```

Steht dort der Proxy, greift `set_real_ip_from` nicht (falsche Adresse, oder der
Proxy schickt keine `X-Forwarded-For`). Niemals `set_real_ip_from 0.0.0.0/0`:
damit darf jeder Client seine Adresse selbst behaupten. Zwei Grenzen bleiben —
TLS wird zweimal terminiert, das Zertifikat liegt an zwei Stellen, und
`X-Forwarded-Proto` muss durchkommen, weil die Vorlage daran über `Secure` an den
Cookies entscheidet (4.4).

**Bevor 443 umzieht**, lohnt der Blick, was dort alles hängt: bei DSM
*Anmeldeportal → Erweitert → Reverse Proxy* — jeder Eintrag mit Quelle `:443`
verliert seine Erreichbarkeit von außen. Namen aus einer fremden DDNS-Zone
(`*.nas.example.net`) kann die VM nicht beerben, dafür gibt es dort kein
Zertifikat. Deshalb bleibt die Freigabe besser, wo sie ist (Weg b), statt sie auf
die VM zu legen.

**c) Tunnel statt Portfreigabe.** Wenn weder 80 noch 443 gehören und der Router
unangetastet bleiben soll, baut `cloudflared` auf der VM eine **ausgehende**
Verbindung; der Name zeigt danach per CNAME auf Cloudflares Edge statt auf den
Anschluss (die Zone muss dafür bei Cloudflare liegen). Ziel im Tunnel:
`https://127.0.0.1:443` — dann terminiert die VM TLS weiterhin selbst. Die
Client-Adresse kommt als `CF-Connecting-IP`:

```nginx
set_real_ip_from 127.0.0.1;
set_real_ip_from ::1;
real_ip_header CF-Connecting-IP;
```

Die Vorlagen unter `/usr/share/kodimans-panel/examples/` bleiben in allen
drei Fällen unverändert: `set_real_ip_from` gehört in die lokale Kopie, weil nur
der Betreiber weiß, wer davor steht.

## 5. Erster Start

1. `https://panel.example.com/setup` öffnen und den ersten Admin anlegen
   (mindestens 12 Zeichen, kein Benutzername im Passwort).
2. Unter **Sites → + neue Site** eine statische Site anlegen; die Domain muss
   auf den Server zeigen.
3. Unter **Deploy** entweder ein ZIP hochladen oder eine Git-Quelle
   (`https://…` + Branch) speichern und ziehen. Die Webhook-URL
   `https://panel.example.com/hooks/git/<slug>/<token>` in der Forge eintragen.
   Optional auf derselben Seite ein **Webhook-Secret** setzen: dann signiert die
   Forge den Body (`X-Hub-Signature-256` bei GitHub/Gitea, `X-Gitlab-Token` bei
   GitLab), und unsignierte Aufrufe werden mit 401 abgewiesen. Ohne Secret
   genügt wie bisher die Adresse; deployt wird nur ein Push auf den Branch,
   höchstens einmal pro Site alle zehn Sekunden.
4. `tls = acme` funktioniert erst, wenn `acme_email` gesetzt und `paneld` neu
   gestartet ist.

## 6. Betrieb

**Deploys und Rollback von der Kommandozeile** (derselbe Weg wie die UI, ohne
Browser — für Skripte und Cronjobs):

```bash
sudo panelctl deploy zip shop --file build/shop.zip
sudo panelctl deploy git shop --repo https://github.com/owner/shop.git --branch main
sudo panelctl release list shop       # neueste zuerst, das aktive Release mit "(active)"
sudo panelctl release activate shop <release>   # Rollback, nur der Symlink wandert
sudo panelctl release remove shop <release>     # aktives Release wird verweigert
```

Ein Deploy braucht eine vorhandene Site (`panelctl site apply` zuerst), und die
Archivgrenze ist dieselbe wie in der UI (64 MiB, übertragen in 512-KiB-Chunks
über den Socket). Release-Namen stammen aus `release list`; ein Rollback ist
beliebig oft in beide Richtungen möglich, weil dabei keine Dateien kopiert oder
gelöscht werden.

**Logs.** Die Vhost-Logs (`/<slug>.access.log` und `.error.log`) zeigt das
Panel unter **Sites → Logs** (Access/Fehler, 100–500 Zeilen; der Daemon liest
sie, `panelweb` hat keine Rechte auf `/var/log/nginx`). Am Terminal:

```bash
sudo tail -f /var/log/nginx/<slug>.error.log
```

**Logs der Panel-Dienste** (journald, nichts zu rotieren):

```bash
journalctl -u paneld -f
journalctl -u panel-web -f
journalctl -u paneld --since '1 hour ago' | grep -i acme
```

**Passwort zurücksetzen.** Kommt niemand mehr ins Panel (Passwort vergessen,
letzter Admin gesperrt), setzt root es auf der Shell neu — ohne Sitzung, mit
denselben Regeln wie das Formular:

```bash
sudo panelctl account list                          # welcher Kontoname?
sudo panelctl account password admin                # fragt nach, dann zweimal, ohne Echo
printf '%s\n' 'Neues-langes-Passwort' | sudo panelctl account password admin --stdin --yes
```

Der Befehl setzt niemandem nebenbei ein Passwort: am Terminal fragt er vorher
nach („Type `yes` to continue“), und ohne Terminal (Skript, Pipe) verweigert er
ohne `--yes`. Wer das Passwort eines anderen Kontos nicht kennt, fragt den
Inhaber — er ersetzt es nicht. Alle Sitzungen dieses Kontos werden danach
aufgehoben (ein offener Browser landet auf der Anmeldung), und der Vorgang steht
als `account_password_reset` im Audit-Log. Ein Neustart von `panel-web` ist
nicht nötig.

**Backup** — das Paket sichert nichts von selbst, bringt aber den Helfer mit:

```bash
sudo /usr/lib/kodimans-panel/panel-backup
ls -l /var/backups/kodimans-panel
```

Ein Lauf legt vier Dateien ab: die UI-Datenbank (konsistenter Schnappschuss über
`sqlite3 .backup`, ohne die CLI über `python3` — ein `cp` der laufenden Datei
wäre torn), `/etc/paneld` (Zertifikate) zusammen mit `/etc/kodimans/panel.toml`
(Konfiguration) in einem Archiv, die nginx-Site-Dateien und `/var/www` inklusive
`releases/` (ohne die alten Releases gäbe es nichts zum Zurückrollen).
Dateien, die älter als 14 Tage sind, löscht derselbe Lauf. `PANEL_BACKUP_DIR`,
`PANEL_BACKUP_KEEP_DAYS` und `PANEL_DB` überschreiben die Vorgaben.

Die Namen tragen den Tag (`www-2026-11-30.tgz`). Läuft der Helfer an einem Tag
ein zweites Mal — der Timer um 03:15, dann „Backup jetzt starten“ mittags —,
hängt er die Uhrzeit an (`www-2026-11-30_170020.tgz`), statt die Kopie der Nacht
zu überschreiben. Auf der Seite steht die Uhrzeit zusätzlich in der Spalte
„Geändert“; ein neuer Lauf ist damit sofort als neue Zeile erkennbar. Löscht man
eine Kopie und startet danach einen Lauf, entsteht eine **neue** Datei unter
neuem Namen — die gelöschte kommt nicht zurück.

Nächtlich laufen lassen — der mitgelieferte Timer ist absichtlich **nicht**
aktiviert, weil Ziel und Aufbewahrung Betriebsentscheidung sind:

```bash
sudo systemctl enable --now panel-backup.timer
systemctl list-timers panel-backup.timer
journalctl -u panel-backup
```

Im Panel zeigt **Backups** (`/backups`) dieselben Dateien mit Stand, Teil, Größe
und Alter; fehlt eine Kopie der letzten zwei Tage, warnt die Seite, dass der
Timer nicht läuft. **Backup jetzt starten** löst denselben Lauf aus
(`systemctl start panel-backup.service`), ohne Shell. **Löschen** entfernt genau
eine Kopie — mit Rückfrage, `admin` oder `operator`, auditiert als
`backup_remove` (Fehlschlag: `backup_remove_failed`). Der Daemon nimmt nur einen
Dateinamen aus seiner eigenen Liste an, keine Pfade, und nur reguläre Dateien;
ein Symlink oder ein Verzeichnis wird verweigert. Von Hand geht dasselbe:

```bash
sudo ls -l /var/backups/kodimans-panel
sudo rm -- /var/backups/kodimans-panel/www-2026-11-29.tgz
```

Gelesen wird im Daemon:
das Verzeichnis gehört `root` und ist `0700`, weil die Kopien die Sitzungen und
Passwort-Hashes enthalten. `PANEL_BACKUP_DIR` und `PANEL_BACKUP_KEEP_DAYS`
müssen deshalb in **beiden** Units stehen (`paneld.service` und
`panel-backup.service`), sonst zeigt die Seite ein anderes Verzeichnis an, als
der Timer füllt.

Steht in `paneld.service` ein **eigenes** `PANEL_BACKUP_DIR`, gehört derselbe Pfad
zusätzlich in dessen `ReadWritePaths` — `ProtectSystem=strict` macht sonst alles
außerhalb der Liste schreibgeschützt, und der Löschknopf endet mit `Read-only
file system (os error 30)` (im Daemon-Log; auf der Seite steht nur die allgemeine
Meldung). Die Vorgabe ist bereits eingetragen:

```ini
ReadWritePaths=… -/var/backups/kodimans-panel
```

Das führende `-` ist Absicht: systemd überspringt einen Pfad, den es noch nicht
gibt, statt die Unit zu verweigern — wichtig auf einer frischen Installation, in
der der Timer noch nie gelaufen ist. `packaging/proxmox/verify-vm.sh` prüft die
Liste gegen das Verzeichnis („paneld may delete backups in …“).

Die Spalte **Geändert** zeigt die Ortszeit der VM und darunter UTC (siehe §3);
**Stand** ist das Datum aus dem Dateinamen, ebenfalls in der Zone der VM.

**Zertifikat.** Dasselbe Muster für den Ablauf der UI-Zertifikate (Hintergrund
in 4.1): `panel-cert-check` endet rot, sobald weniger als 30 Tage Rest sind.
Auch dieser Timer ist per Paket aus.

```bash
sudo systemctl enable --now panel-cert-check.timer
systemctl list-timers panel-cert-check.timer
journalctl -u panel-cert-check
systemctl --failed          # hier steht der Lauf, wenn die Erneuerung hängt
```

Zurückspielen: Dateien an ihren Platz kopieren — `paneld-etc-*.tgz` entpackt nach
`/etc` (enthält `paneld/` mit den Zertifikaten und `kodimans/panel.toml`),
`nginx-sites-*.tgz` nach `/etc/nginx`, `www-*.tgz` nach `/var/www`, die
Datenbank nach `/var/lib/kodimans-panel-web/panel.db` (`panelweb:kodimans`,
`0600`, vorher `panel.db-wal`/`-shm` löschen — sonst überschreibt ein altes WAL
den frischen Stand) — danach `systemctl restart paneld panel-web`. Die
Archivpfade sind relativ zu ihrem `-C`-Verzeichnis, also mit
`tar -C /etc -xzf …` entpacken, nicht mit `-C /`. Die Kopien liegen auf
derselben Maschine; gegen einen Defekt der VM hilft nur eine zweite Kopie:

```bash
rsync -a --delete /var/backups/kodimans-panel/ ziel:/backup/kodimans-panel/
```

`/var/www/<slug>/releases` wächst mit jedem Deploy; die letzten fünf Releases
bleiben, ältere räumt der Daemon beim Deployen auf, einzelne Releases lassen
sich in der UI löschen (das aktive nicht).

### SSH-Deploys mit einem Deploy-Key

Ein Deploy-Key ersetzt das Zugangstoken, wenn die Forge ihn akzeptiert (GitHub,
Gitea, GitLab: „Deploy Key“, Lesen genügt). Drei Schritte, alle als root:

1. **Host freigeben.** In `/etc/kodimans/panel.toml`
   `git_ssh_allowed_hosts = ["github.com"]` eintragen (nur `host` oder
   `host:port`, kein Schema, kein Pfad), dann
   `sudo systemctl restart paneld panel-web`. Ohne diesen Eintrag wird jede
   `ssh://`-URL mit „ssh deploys are not enabled“ abgelehnt.
2. **Schlüssel erzeugen und hinterlegen.** `sudo panelctl git key demo` legt
   `/var/lib/paneld/git/keys/demo` an (ed25519, `0600`, ohne Passphrase — ein
   Webhook kann keine tippen) und gibt den Public Key aus. Diesen bei der Forge
   als Deploy-Key eintragen. Der private Teil verlässt den Server nie;
   `--force` ersetzt ihn (dann muss die Forge den neuen bekommen). Ohne `--force`
   bleibt ein vorhandener Key unangetastet und der Befehl bricht mit einem
   Hinweis ab; `sudo cat /var/lib/paneld/git/keys/demo.pub` zeigt den Public Key
   jederzeit erneut.
3. **Host-Key pinnen.** `sudo panelctl git trust github.com` scannt den Host,
   zeigt die SHA-256-Fingerprints und schreibt erst nach Bestätigung (oder
   `--yes`) nach `/var/lib/paneld/git/known_hosts`. Vergleiche die Werte mit
   denen, die die Forge veröffentlicht — der Prompt ist der einzige Punkt, an
   dem Vertrauen entsteht. GitHub listet die aktuellen unter
   <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints>;
   für `github.com` lautete der ED25519-Key am 1.12.2026
   `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`. Weicht der Scan davon
   ab, nicht bestätigen: Entweder hat die Forge rotiert (dann den neuen Wert aus
   ihrer Doku holen) oder es antwortet jemand anderes.

Danach auf der Deploy-Seite `ssh://git@github.com/owner/repo.git` eintragen.
`sudo panelctl git show` listet Allowlist, gepinnte Hosts und vorhandene Keys.
Der schnellste Probelauf ohne Browser ist derselbe Weg von der Kommandozeile:

```bash
sudo panelctl deploy git demo --repo ssh://git@github.com/owner/repo.git --branch main
```

Kommt `Permission denied (publickey)`, fehlt der Public Key bei der Forge; kommt
`Host key verification failed`, fehlt der Pin aus Schritt 3. Beides sind
Meldungen aus `git`, die der Daemon unverändert durchreicht — der Deploy selbst
scheitert dabei, ohne das aktive Release anzufassen.
Fehlt ein Schritt, steht das im Formular (bzw. im Webhook als `409`); es gibt
keinen stillen Fallback auf den SSH-Agent oder `/root/.ssh`: `-F /dev/null`,
`GlobalKnownHostsFile=/dev/null` und `StrictHostKeyChecking=yes` schließen
`~/.ssh/config` und `/etc/ssh` bewusst aus. Deshalb muss nach einem Wechsel des
Host-Keys (etwa nach einer Neuinstallation der Forge) erneut gepinnt werden —
`trust` ergänzt die neue Zeile und lässt die alte stehen, damit der Unterschied
sichtbar bleibt.

**Upgrade**:

```bash
sudo dpkg --force-confold -i kodimans-panel_<neu>.deb   # Units daemon-reload, Dienste neu gestartet
sudo panelctl doctor
```

`--force-confold` gehört dazu, wenn du das Upgrade aus einem Skript oder über
`ssh host 'sudo dpkg -i …'` fährst: ohne Terminal bleibt `dpkg` an der
Conffile-Frage zu `/etc/kodimans/panel.toml` stehen und wartet auf eine Antwort
auf stdin — der Prozess sieht dann aus, als würde er hängen. Die Option behält
deine Datei, was hier richtig ist: sie enthält ACME- und Site-Einstellungen,
und das Paket bringt nur neue Schlüssel (`release_keep`, `notify_*`,
`database_*`) mit. Diese nach dem Upgrade von Hand aus
`packaging/etc/panel.toml` übernehmen.

Der Postinst startet `paneld` und `panel-web` nach einem Upgrade neu
(`try-restart`) — ohne das lag das neue Binary auf der Platte, während der alte
Prozess weiterlief, und jeder Fix sah aus, als wäre er nie angekommen. Ein
Dienst, den du absichtlich gestoppt hast, bleibt gestoppt.

**Rollback eines Upgrades**: altes Paket installieren; `panel.db` bleibt
kompatibel, weil Migrationen additiv sind.

**Deinstallation**:

```bash
sudo dpkg -r kodimans-panel     # Dienste stoppen, Binaries/Units entfernen
sudo dpkg -P kodimans-panel     # zusätzlich DB, /var/lib/paneld, /etc/paneld
```

`/var/www` wird **nie** vom Paket gelöscht — dort liegen die Websites.

## 7. Härtung und Grenzen

Die Units sind gehärtet (`ProtectSystem=strict`, `NoNewPrivileges`,
`CapabilityBoundingSet`, `SystemCallFilter=@system-service`) und geben `paneld`
nur frei, was es braucht: `/etc/nginx`, `/etc/paneld`, `/etc/php`, `/var/www`,
`/var/lib/paneld`, `/var/lib/nginx`, `/var/log/nginx`, `/run/paneld`, `/etc/ufw`
(für die Firewall-Seite), `/etc/cron.d` und `/var/log/kodimans` (für die
Cron-Jobs je Site und deren Ausgabe) sowie `-/var/backups/kodimans-panel`. Dazu
kommen `CAP_NET_ADMIN`, `RestrictAddressFamilies=…AF_NETLINK` und
`TMPDIR=/run/paneld` — ohne diese drei scheitert `ufw` in der Sandbox, und zwar
so, dass es nicht nach einem Rechteproblem aussieht (siehe 4.2).

Prüfen:

```bash
systemd-analyze security paneld.service
systemd-analyze security panel-web.service
systemd-analyze verify /usr/lib/systemd/system/paneld.service
```

Bewusst offen:

* Das Paket ist **unsigniert**; für eine Weitergabe an Dritte fehlen ein
  signiertes Repository und ein eigener GPG-Schlüssel.
* `Maintainer:` in `packaging/debian/control.in` ist gesetzt
  (`Kodiman Himself <Kodiman1402@users.noreply.github.com>`); Meldewege stehen in
  [`SECURITY.md`](SECURITY.md).
* Der Nachtlauf sichert **lokal**: `panel-backup.timer` ist nicht voreingestellt
  aktiv (§6), und ein Upload auf ein Remote-Ziel ist eine Aktion auf
  `/backups/remote` (`rclone`, Zugangsdaten in `rclone.conf`, nicht in
  `panel.toml`) — der Timer lädt nicht von selbst hoch. Störungen melden
  `notify_mail`, `notify_webhook` und Telegram (§4), standardmäßig aus. Sollen
  die Kopien auf dem Ziel nicht lesbar sein, verschlüsselt `[backup]
  age_recipient` (Paket `age`) jede Datei **vor** dem Upload; ohne `age` wird
  dann nichts hochgeladen statt im Klartext.
* Private Git-Repositories laufen über ein Zugangstoken mit `https://` (Feld auf
  der Deploy-Seite, write-only) oder über `ssh://` mit einem Deploy-Key je Site
  (§6). Grenzen des SSH-Wegs: nur das URL-Schema `ssh://` (kein
  `host:pfad`-Kurzschema), keine Keys mit Passphrase (ein Webhook kann keine
  tippen), kein SSH-Agent und keine `~/.ssh/config` — der Host-Key wird bewusst
  einmal von Hand gepinnt. Submodules werden rekursiv ausgecheckt, aber auf fünf
  Ebenen und 64 Einträge begrenzt.

## 8. Smoke-Test

Nach der Installation (oder in CI) prüft ein Skript die komplette Verdrahtung —
Units, Rechte, Token, DB, `/healthz`, `panelctl`, den Backup-Helfer, den
Zertifikats-Check, einen Site-Lebenszyklus, zwei ZIP-Deploys mit Rollback und
einen Git-Deploy aus einem lokalen `file://`-Repo:

```bash
sudo ./packaging/smoke-test.sh
```

Upgrade und Deinstallation prüft `packaging/lifecycle-test.sh`. Es braucht
zusätzlich ein `.deb` mit **höherer** Version, vergleicht die Installation vor
und nach dem Upgrade (Vhost, Releases, `current`, `panel.db`, Conffile) und
stellt sicher, dass ein `apt-get purge` `/var/www` und `/etc/nginx` nicht
anfasst. Der Lauf ist destruktiv: er purged das Paket, DB und `/etc/kodimans`
sind danach weg, die Websites bleiben. Sind schon fremde Sites aktiv, bricht er
vor dem ersten Schreibzugriff ab — `--force` gehört nur auf eine Wegwerf-Maschine.

```bash
PKG_VERSION=0.1.3 ./packaging/build-deb.sh
sudo ./packaging/lifecycle-test.sh --upgrade dist/kodimans-panel_0.1.3_amd64.deb
```

Für die Frage „kommt nach einem Neustart alles von selbst wieder hoch?" gibt es
`packaging/proxmox/verify-vm.sh`. Es liest nur (keine Änderung am System) und
prüft Units, failed Units, Socket/Token/DB, `/healthz`, `nginx -t`, die UI über
Port 80, den Backup-Timer und die Firewall:

```bash
sudo ./packaging/proxmox/verify-vm.sh --require ufw,panel-backup.timer
```

Ohne `--require ufw,panel-backup.timer` sind Firewall und Timer nur Warnungen —
beide sind optional und werden vom Paket nicht aktiviert. Exit-Code 1 bei jedem
Fehlschlag, also auch in `ssh host 'sudo bash …'` hinter `&&` verwendbar.

Über `ssh` braucht `sudo` ein Terminal, also `ssh -t host 'cd … && sudo …'`;
ohne `-t` bricht der Lauf mit „a terminal is required to read the password" ab.

## 9. Test in einer VM (optional)

Wer die Installation vor dem Produktivsystem durchspielen will: `packaging/proxmox/`
legt auf einem Proxmox-VE-Host eine Ubuntu-24.04-Wegwerf-VM an, installiert dort
das Paket und fährt denselben Smoke-Test.

```bash
# auf dem Proxmox-Host
./packaging/proxmox/create-vm.sh --vmid 902 --storage local-lvm --snippets local

# auf der Workstation (arm64-Mac: --source baut das Paket in der VM)
./packaging/proxmox/push-and-test.sh --host ubuntu@<vm-ip> --source

# wenn fertig
./packaging/proxmox/destroy-vm.sh --vmid 902
```

Ablauf, Snapshot/Rollback, manuelle Zusatzprüfungen (Wizard, Deploys, TLS) und
Troubleshooting stehen in
[`../packaging/proxmox/README.md`](../packaging/proxmox/README.md).

## 10. Wenn das Panel nicht erreichbar ist

Erst messen, dann raten — die fünf Befehle beantworten fast jede Frage:

```bash
systemctl status paneld panel-web --no-pager   # beide "active (running)"?
journalctl -u paneld -n 50 --no-pager          # Startfehler stehen hier
ss -ltnp | grep 8443                           # lauscht panel-web auf 127.0.0.1:8443?
curl -s http://127.0.0.1:8443/healthz          # {"status":"ok",...}
sudo panelctl doctor                           # Pfade, Rechte, nginx -t, Daemon
```

Typische Befunde:

* **`cd: …/kodimans-panel: No such file or directory`, danach
  `./packaging/build-deb.sh: No such file or directory`** — die Befehle gehören
  auf den Build-Rechner, nicht in die VM (§2). Dort liegt nur das installierte
  Paket; `git pull` in der VM kann nichts holen, weil kein Baum existiert. Von
  der Workstation aus macht
  `./packaging/proxmox/push-and-test.sh --host benutzer@ip --source` Bau,
  Installation und Smoke-Test in einem Lauf. Wer den Quelltext wirklich in der VM
  braucht, klont ihn dort — aber **ohne** `sudo`, sonst gehören `target/` und
  `dist/` root und der nächste Bau scheitert.
* **`-bash: version: No such file or directory`** — spitze Klammern sind
  Platzhalter; `<version>` liest die Shell als Umleitung auf eine Datei namens
  `version`. Richtig:
  `sudo dpkg -i "$(ls -t dist/kodimans-panel_*.deb | head -1)"`.
* **`502 Bad Gateway` vom Reverse Proxy** — `panel-web` läuft nicht oder lauscht
  woanders. `listen` in `/etc/kodimans/panel.toml` und `proxy_pass` im Vhost
  müssen denselben Port nennen; nach einer Änderung `sudo systemctl restart
  panel-web`.
* **Login-Seite erscheint, danach „Daemon nicht erreichbar“** — Socket oder Token
  fehlen bzw. gehören der falschen Gruppe: `ls -l /run/paneld` muss
  `srw-rw---- root kodimans` zeigen, `id panelweb` die Gruppe `kodimans` führen,
  und `group = "kodimans"` in `panel.toml` stehen. `sudo systemctl restart
  paneld` legt beides neu an.
* **`paneld` startet nicht und meldet den fehlenden Include** — die Distribution
  hat `include /etc/nginx/sites-enabled/*.conf;` entfernt; Zeile im `http`-Block
  ergänzen (§1), dann `sudo nginx -t`.
* **`/setup` sagt „bereits eingerichtet“** — `sudo panelctl account list` zeigt
  die Konten; ein vergessenes Passwort setzt `sudo panelctl account password
  <name>` zurück (§6).
* **`apt-get update` meldet `NO_PUBKEY`** — falscher oder erneuerter Schlüssel:
  Fingerprint gegen §2 prüfen (`84E59B6FC4ABC13A66E6877638D2F1971AF657DF`).
* **Nach der Docker-Installation über `/update` startet `docker` nicht** — das
  Maintainer-Skript von `docker.io` startet den Dienst selbst; scheitert das mit
  „Unit docker.socket failed to load properly … Device or resource busy“ oder
  danach mit `service-start-limit-hit`, hält systemd noch die Socket-Unit einer
  früheren Installation (typisch nach `apt-get purge docker.io` und
  Neuinstallation in derselben Boot-Sitzung): `sudo systemctl daemon-reload`,
  `sudo systemctl reset-failed docker.socket`, dann `sudo systemctl start
  docker.socket docker` — oder einmal neu starten. Das Panel gibt den Fehler von
  `systemctl` weiter, statt Erfolg zu behaupten.
* **Backup-Seite bleibt leer** — der Timer ist per Paket aus:
  `systemctl list-timers panel-backup.timer`, `journalctl -u panel-backup -n 50`,
  und `PANEL_BACKUP_DIR` in **beiden** Units vergleichen (§6).
* **Uhrzeiten weichen ab** — die VM steht auf UTC; `timedatectl` zeigt die Zone,
  `sudo timedatectl set-timezone Europe/Berlin` ändert sie (§3). Kein Fehler des
  Panels: gespeichert wird UTC, angezeigt werden beide Zeiten.
* **Löschen endet mit `Read-only file system (os error 30)`** — steht im
  `journalctl -u paneld`, nicht auf der Seite (die zeigt nur „konnte nicht
  gelöscht werden“). `paneld` darf das Backup-Verzeichnis nicht schreiben:
  `systemctl show paneld -p ReadWritePaths` muss `/var/backups/kodimans-panel`
  führen — bei eigenem `PANEL_BACKUP_DIR` den Pfad ergänzen (§6), dann
  `sudo systemctl daemon-reload && sudo systemctl restart paneld`.
* **Löschen endet mit „does not exist“** — die Datei war zwischen Rückfrage und
  Klick schon weg (zweite Sitzung, Retention, `rm` auf der Shell). Die Übersicht
  lädt neu und zeigt, was noch da ist; angelegt wird nichts doppelt.
* **Restore endet mit `Permission denied`** — `paneld` liest als root, das
  passiert auf Ubuntu nur, wenn ein zusätzliches Sicherheitsmodul (SELinux,
  AppArmor) mitspielt: `sudo dmesg | tail -20` zeigt die Verweigerung samt Pfad.
  Nicht mit `chmod 777` reparieren — der Daemon setzt `0700 root` selbst.

Bleibt eine Frage offen, protokolliert `sudo ./packaging/smoke-test.sh` jede
Prüfung mit einer Zeile und endet beim ersten Fehlschlag mit Exit-Code 1 — der
Lauf ist schneller als jede Vermutung.
