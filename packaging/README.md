# Packaging

Alles, was für ein installierbares Paket gebraucht wird — ohne `cargo-deb`,
`dh_make` oder Netzwerkzugriff. Eine vollständige Installationsanleitung steht
in [`../docs/INSTALL-UBUNTU.md`](../docs/INSTALL-UBUNTU.md).

```
packaging/
├── install.sh                # Ein-Befehl-Installation: Abhängigkeiten, Repository,
│                             # Vhost, TLS, Firewall, Timer — führt durch die Fragen
├── build-deb.sh              # baut dist/kodimans-panel_<version>_<arch>.deb
├── smoke-test.sh             # prüft eine Installation (CI + echter Server)
├── lifecycle-test.sh         # prüft Upgrade und purge über einer Installation
├── apt/                      # signiertes APT-Repository
│   ├── new-key.sh            # Release-Schlüssel erzeugen (einmal, mit Backup)
│   ├── build-repo.sh         # dist/*.deb -> dist/apt, signiert (InRelease)
│   ├── index.html            # Startseite der veröffentlichten Wurzel (Vorlage)
│   ├── build-repo-test.sh    # Randfälle: Pool-Namen, Index-Aufräumen, --fresh, Startseite
│   ├── selftest.sh           # apt-get gegen das Repo, inkl. Negativtests
│   └── verify-published.sh   # die veröffentlichte URL prüfen, ohne apt
├── fixtures/                 # ZIP-Archive für den Deploy-Teil des Smoke-Tests
├── proxmox/                  # Test-VM auf Proxmox VE (qm + cloud-init)
│   ├── create-vm.sh          # Cloud-Image, VM, Snippet, Start, IP
│   ├── push-and-test.sh      # .deb oder Quell-Tarball in die VM, installieren, prüfen
│   ├── vm-bootstrap.sh       # läuft in der VM: Toolchain, Installation, Smoke-Test
│   ├── destroy-vm.sh         # VM, Disks und Snippet entfernen
│   └── cloud-init/           # user-data-Vorlage (User, SSH-Keys, Pakete)
├── etc/panel.toml            # Conffile /etc/kodimans/panel.toml
├── etc/nginx/                # Vorlagen für den Reverse Proxy (nur Beispiele:
│                             # kodimans-panel-ui.conf HTTP, -ui-tls.conf TLS;
│                             # beide mit limit_req auf dem Login-POST)
├── etc/fail2ban/             # Filter + Jail für das Login (nur Beispiele:
│                             # filter.d/kodimans-panel-login.conf,
│                             # jail.d/kodimans-panel-login.local)
├── bin/panel-backup          # /usr/lib/kodimans-panel/panel-backup (Timer bleibt aus)
├── bin/panel-cert-check      # warnt vor einem ablaufenden UI-Zertifikat (Timer bleibt aus)
├── bin/kodimans-ddns         # A-Record über die IONOS-API (Timer bleibt aus)
├── debian/
│   ├── control.in            # @VERSION@, @ARCH@, @SIZE@ werden ersetzt
│   ├── postinst              # sysusers, Verzeichnisse, Dienststart
│   ├── prerm                 # Dienste stoppen
│   └── postrm                # Units deaktivieren, State nur bei purge löschen
│                             # (Zertifikate bleiben, wenn ein Vhost sie nennt)
├── sysusers/kodimans-panel.conf  # User panelweb, Gruppe kodimans
└── systemd/
    ├── paneld.service        # root, gehärtet, RuntimeDirectory=paneld
    ├── panel-web.service     # panelweb:kodimans, StateDirectory=kodimans-panel-web
    ├── panel-backup.service  # oneshot, liest /etc + /var/lib + /var/www
    ├── panel-backup.timer    # nächtlich 03:15, wird nicht aktiviert
    ├── panel-cert-check.service # oneshot, liest nur das Zertifikat
    ├── panel-cert-check.timer   # täglich 06:17, wird nicht aktiviert
    ├── kodimans-ddns.service # oneshot, spricht mit der IONOS-DNS-API
    └── kodimans-ddns.timer   # alle 5 Minuten, wird nicht aktiviert
```

## Installation in einem Schritt

`install.sh` ist für den Betreiber gedacht, nicht für den Bau: es trägt das
Repository ein (mit Fingerprint-Vergleich gegen
`84E59B6FC4ABC13A66E6877638D2F1971AF657DF`), installiert Paket und gewählte
Zusatzpakete, legt den UI-Vhost an, holt auf Wunsch ein Let's-Encrypt-Zertifikat
(certbot, inklusive Erneuerungs-Hook) und prüft am Ende `panelctl doctor` und
`/healthz`. Anleitung, Optionen und die Grenzen: `docs/INSTALL-UBUNTU.md` §0.

```bash
sudo ./packaging/install.sh --dry-run          # jeden Schritt zeigen, nichts schreiben
sudo ./packaging/install.sh                    # führt durch die Fragen
sudo ./packaging/install.sh --mode http --yes  # unbeaufsichtigt, nur HTTP
```

Fünf Eigenschaften, die es von einem Wegwerf-Skript unterscheiden:

* **`--dry-run` schreibt wirklich nichts.** Ein Testlauf auf einer bestehenden
  Installation vergleicht ein Tar-Manifest von `/etc/kodimans`,
  `/etc/nginx/sites-*`, `/etc/letsencrypt/renewal-hooks`, `/etc/apt/sources.list.d`
  und `/usr/share/keyrings` samt ufw-Regeln, Zeitzone und Timer-Zustand vorher
  und nachher. Der erste Entwurf fiel dabei durch: der certbot-Hook wurde
  angelegt, obwohl `--dry-run` gesetzt war.
* **Kein Konto, kein Passwort.** Das erste Admin-Konto entsteht im Browser unter
  `/setup`; `panelctl account password` ruft das Skript nie auf.
* **Der Archivschlüssel wird bei jedem Lauf geladen und geprüft** — auch wenn
  schon einer unter `/usr/share/keyrings` liegt. Die erste Fassung übersprang
  den Download in diesem Fall und trug eine andere `PANEL_REPO_URL` mit dem
  alten, richtigen Schlüssel ein; ein Testlauf mit einem Wegwerf-Repository
  (`PANEL_REPO_URL=file:///tmp/fakerepo`) hat das gezeigt. Jetzt entscheidet
  der Vergleich, geschrieben wird erst danach: erst Schlüssel prüfen, dann
  Keyring und Sources-Datei — in dieser Reihenfolge, damit ein Tippfehler in
  der URL nichts hinterlässt.
* **Ein angepasster Vhost bleibt.** Weicht
  `/etc/nginx/sites-available/kodimans-panel-ui` von beiden Vorlagen ab (echte
  Client-IP hinter einem NAS-Proxy, zusätzliche Ports), wird gefragt; ohne
  Antwort bleibt er stehen, `--replace-vhost` ersetzt ihn und legt vorher eine
  Sicherung an. Scheitert danach `nginx -t`, wird die Sicherung automatisch
  zurückgespielt.
* **Ohne Terminal wird nicht geschrieben.** Kommt das Skript aus einer Pipe,
  liest es die Fragen von `/dev/tty`; geht auch das nicht, endet es mit
  Exit-Code 2, bevor der erste Schreibzugriff passiert — dieselbe Regel wie bei
  `panelctl account password`.

Veröffentlicht wird die Datei mit dem Repository: `build-repo.sh` kopiert
`install.sh` in die Wurzel des Baums, damit die Ein-Zeilen-Installation
(`curl … | sudo bash`) von derselben Herkunft kommt wie der Schlüssel, den sie
prüft. Der CI-Job `installer` läuft bei **jedem** Push (nicht erst beim Release)
und prüft, was ohne laufendes Panel prüfbar ist: `shellcheck`, `--help`, die
Exit-Codes 2 für Fehlbedienung und einen vollständigen `--dry-run` über alle
Schritte — inklusive der Gegenprobe, dass Keyring und Sources-Datei danach
nicht existieren.

## Bauen

```bash
./packaging/build-deb.sh
PKG_VERSION=0.1.0-rc1 ./packaging/build-deb.sh   # Version überschreiben
```

`VERSION=…` wird weiterhin akzeptiert, aber nur wenn der Wert wie eine Version
aussieht: Ubuntu belegt `VERSION` in `/etc/os-release` mit
`24.04.5 LTS (Noble Numbat)`, und ein Skript, das diese Datei einbindet, hat
daraus schon einmal ein Paket mit diesem „Versionsnamen“ gebaut. Der Build
bricht bei ungültigen Zeichen jetzt mit einer Meldung ab.

Passt der Upstream-Teil von `PKG_VERSION` nicht zur Version in `Cargo.toml`,
warnt der Build vor dem Kompilieren: die Binaries tragen ihre eigene Version
(`panelctl --version`, `/healthz`, `panelctl doctor`), das Paket trüge eine
andere, und `apt` hielte den Stand für neuer als den Code darin. Frei ist nur
die Debian-Revision hinter `-` oder `+`, etwa `0.1.0+lifecycle.1` für den
Lifecycle-Test.

Voraussetzungen: Rust >= 1.94 (Toolchain aus `rust-toolchain.toml`), `dpkg-deb`
(`dpkg-dev`) und **Linux** — auf jedem anderen System bricht das Skript mit
einer Erklärung ab. Der Grund ist belegt: `cargo build` erzeugt auf macOS
Mach-O-Binaries, `dpkg-deb` (dort per `brew install dpkg`) packt sie ohne
Warnung, und das Ergebnis lässt sich auf Ubuntu nicht installieren. Gebaut wird
in der Test-VM (`packaging/proxmox`), in CI oder auf einem Ubuntu-Host. Die
Architektur kommt aus `uname -m` (`x86_64` → `amd64`, `arm64/aarch64` →
`arm64`).

Auf Ubuntu 24.04 ist `cargo` aus der Distribution 1.75 und kann die committete
`Cargo.lock` (Format 4) nicht lesen. Der Build bricht dann mit

```
error: failed to parse lock file at: …/Cargo.lock
Caused by:
  lock file version 4 requires `-Znext-lockfile-bump`
```

ab — das klingt nach einem kaputten Lockfile, ist aber nur ein zu alter
Compiler, und `--locked` hilft nicht dagegen. `build-deb.sh` braucht eine
rustup-Toolchain im `PATH`. Unter `sudo` ist `PATH=~/.cargo/bin:…` der falsche
Weg, weil die rustup-Shims das Home des aufrufenden Kontos erwarten; deshalb den
Toolchain-Ordner direkt nennen (in der Test-VM liegt er unter
`/home/kodiman/.rustup/…`):

```bash
sudo env PATH=$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH \
  ./packaging/build-deb.sh
```

Das Skript baut `paneld`, `panel-web` und `panelctl` mit
`cargo build --release --locked`, legt einen Staging-Baum unter
`target/deb/<paket>_<version>_<arch>/` an und packt ihn mit
`dpkg-deb --root-owner-group`. Das Ergebnis liegt in `dist/`.

## Installieren und prüfen

```bash
sudo dpkg -i dist/kodimans-panel_*.deb
sudo ./packaging/smoke-test.sh
```

Der Smoke-Test erwartet laufende Units (`nginx`, `paneld`, `panel-web`), prüft
Socket-/Token-Rechte, `/healthz`, `panelctl doctor|ping` und legt eine
Wegwerf-Site an und wieder weg. Aus der Unit liest er zurück, was sonst erst im
Betrieb auffällt: `ReadWritePaths` (Firewall, Cron, SSH, Einstellungen) und — seit
dem PostgreSQL-Befund vom 5.12.2026 — ob `paneld` **effektiv** `CAP_SETUID` hat.
`AmbientCapabilities` fehlte bis einschließlich 0.3.7, und `systemctl show`
nannte die Fähigkeit
weiter ins Bounding Set, während jeder PostgreSQL-Klick mit „runuser: cannot set
user id“ antwortete; nur `/proc/<paneld>/status` unterscheidet die beiden
Zustände. Dazu kommen die beiden Zustände, die man ohne
Anmeldung prüfen kann: `/backups` und `/audit.csv` müssen ohne Sitzung nach
`/login` umleiten. Für die Audit-Retention setzt er einmalig
`audit_keep_days = 1`, schreibt eine 90 Tage alte Zeile in `audit_log`, startet
`panel-web` neu und verlangt, dass die Zeile weg und ein `audit_prune`-Eintrag
da ist — danach stellt der `EXIT`-Trap Conffile und Unit wieder her, auch wenn
eine Prüfung fehlschlägt. Eine bereits vorhandene `audit_keep_days`-Zeile
entfernt er vorher: `/settings` schreibt den Schlüssel in die Conffile, und zwei
Kopien sind ein `duplicate key`, an dem `panel-web` gar nicht mehr startet. Er
ist absichtlich idempotent und bricht beim ersten Fehler ab, damit CI das
Journal anhängen kann.

## Upgrade und Purge prüfen

`smoke-test.sh` beantwortet „funktioniert eine frische Installation?". Zwei
Fragen danach beantwortet `lifecycle-test.sh`: ob ein `apt-get install` einer
**neueren** Version den Zustand behält (Vhost, Releases, `current`, `panel.db`,
Socket, Conffile) und ob `apt-get purge` nur die eigenen Daten des Panels
entfernt — `/var/www` und `/etc/nginx` müssen unangetastet bleiben und nginx die
Website weiter ausliefern.

```bash
PKG_VERSION=0.1.9 ./packaging/build-deb.sh        # neuere Version bauen
sudo ./packaging/lifecycle-test.sh --upgrade dist/kodimans-panel_0.1.9_amd64.deb
```

Das Skript legt eine Wegwerf-Site mit zwei Releases an, rollt auf das ältere
zurück und vergleicht vor und nach dem Upgrade Release-Namen, `current`,
SHA-256 von Vhost und Conffile, Größe und Besitzer von `panel.db` sowie
`/healthz` (`sites`, `setup`, `paneld`-Version). Den Neustart des Daemons belegt
der Wechsel der `MainPID` — ein ausgetauschtes Binary bei laufendem Altprozess
fällt damit auf. Danach purged es das Paket, prüft das Überleben von `/var/www`
und `/etc/nginx`, installiert neu und nimmt die Site per `panelctl site apply`
wieder auf — mit identischer Historie.

Vor dem Purge baut es außerdem ein Panel-Zertifikat auf: ein selbstsigniertes
Paar unter `/etc/paneld/ssl/<slug>` und einen Loopback-`server`-Block mit
`ssl_certificate` im Vhost. Nach dem Purge muss `nginx -t` weiterlaufen (es lädt
das Zertifikat), `/etc/paneld/ssl` noch da sein und das apt-Protokoll den Grund
nennen, warum es liegen blieb (siehe `postrm`) — ohne die Dateien scheiterte
nginx an „cannot load certificate“. Fehlt `openssl`, überspringt der Test diesen
Teil mit einem Hinweis; danach stellt er den Vhost wieder her und räumt das
Zertifikat weg. Eine echte TLS-Anfrage prüft er bewusst nicht: der zweite
Listener auf einem freien Port war im CI nicht erreichbar, und `nginx -t` ist
der Schritt, der ohne die Datei scheitert.

Die `paneld`-Version in `/healthz` ist die **einkompilierte**
`CARGO_PKG_VERSION` aus `Cargo.toml`; `PKG_VERSION=` im Build ändert nur die
Deb-Metadaten. Bei einem reinen Repo-Rebuild (`0.1.2` → `0.1.2+lifecycle.1`)
meldet der Daemon deshalb weiter `0.1.2`, und der Test akzeptiert beide
Schreibweisen.

Nach dem Reinstall prüft der Test außerdem `systemctl is-enabled` für `paneld`
und `panel-web`: „aktiv, aber disabled" heißt, das Panel wäre nach dem nächsten
Reboot weg. Genau diesen Zustand hinterließ `apt-get purge` + `apt-get install`
einmal, weil `deb-systemd-helper` seinen Enable-Zustand über den Purge hinweg
behielt (nachzulesen im Betriebstagebuch, das nicht Teil des öffentlichen
Repositories ist).

Zwei Dinge sind dabei Absicht: Der Lauf ist **destruktiv** (Datenbank, Token und
`/etc/kodimans` sind danach weg), deshalb verweigert das Skript die Arbeit,
solange fremde Sites aktiv sind (`--force` überschreibt; der eigene Test-Vhost
aus einem abgebrochenen Lauf zählt nicht). Und das zweite `.deb` muss eine
höhere Version tragen — bei gleicher Version wäre es ein Reinstall, den
`apt-get` verweigert.

In CI läuft das als eigener Job (`lifecycle`): Paket bauen, installieren,
zweites Paket mit `PKG_VERSION=<version>+lifecycle.1` bauen, Skript fahren.

## Test-VM auf Proxmox VE

`proxmox/` stellt eine Wegwerf-VM bereit, in der `dpkg`, `systemd` und nginx
echt laufen — für alles, was auf macOS nicht prüfbar ist:

```bash
# auf dem Proxmox-Host
./packaging/proxmox/create-vm.sh --vmid 902 --storage local-lvm --snippets local

# auf der Workstation (arm64-Mac: --source baut das Paket in der VM)
./packaging/proxmox/push-and-test.sh --host ubuntu@203.0.113.50 --source

# Zustandsbericht, auch nach einem Reboot (nur lesend)
sudo ./packaging/proxmox/verify-vm.sh --require ufw,panel-backup.timer

# aufräumen
./packaging/proxmox/destroy-vm.sh --vmid 902
```

Details, Optionen, Snapshot/Rollback und Troubleshooting:
[`proxmox/README.md`](proxmox/README.md).

## Signiertes APT-Repository

```bash
# einmalig: Schlüssel erzeugen (Passphrase aus einer Datei, Backup archivieren)
./packaging/apt/new-key.sh --home /root/.gnupg/panel-archive \
  --passphrase-file /root/.panel-archive.pass

# pro Release: Paket bauen, Repository fortschreiben, signieren
./packaging/build-deb.sh
APT_GPG_HOME=/root/.gnupg/panel-archive APT_GPG_KEY=<fingerprint> \
  APT_GPG_PASSPHRASE_FILE=/root/.panel-archive.pass \
  ./packaging/apt/build-repo.sh --export-key

# vor dem Hochladen: apt muss das Ergebnis akzeptieren
./packaging/apt/selftest.sh
```

`build-repo.sh` legt die klassische Struktur an (`dists/stable`, `pool/main/…`),
also genau das, was `deb https://…/apt stable main` erwartet. Es ist kein
`aptly`/`reprepro` im Spiel: `dpkg-scanpackages` schreibt die Indizes,
`gzip -9n` komprimiert sie reproduzierbar, ein paar Zeilen `bash` schreiben
`Release`, und `gpg` signiert. Ältere Versionen bleiben im Pool und im Index
(`--multiversion`), damit ein Rollback per `apt-get install
kodimans-panel=<ältere Version>` funktioniert. Dazu kopiert der Lauf
`packaging/apt/index.html` als Startseite in die Wurzel des Baums (`0644`);
fehlt die Vorlage, bricht er ab. Ohne diese Datei antwortet die Wurzel der
veröffentlichten URL mit `404` — `.nojekyll` verhindert jede Verzeichnisliste,
und apt merkt von der fehlenden Wurzel nichts, weil es nur unter `dists/` lädt.

Warum die Signatur nicht optional ist: `apt-get install` lädt das `.deb` über
dieselbe ungesicherte Verbindung wie die Metadaten. Ohne `InRelease` prüft apt
nur die Prüfsummen aus derselben Quelle — wer die Antwort ersetzen kann, ersetzt
beides. `Release.gpg` wird zusätzlich geschrieben, weil ältere Clients es lesen.
`--unsigned` gibt es nur, um die Metadaten ohne `gpg` anzusehen; apt braucht
dann `[trusted=yes]`.

Zwei Dinge, die beim ersten Aufräumen überraschen:

* Ein `.deb` aus `dist/` zu löschen entfernt es **nicht** aus dem Repository —
  Pool und Index werden aus `dist/apt/pool` gelesen, nicht aus `dist/`. Das ist
  der Preis für die Historie: eine Version verschwindet erst, wenn man ihre Datei
  aus `dist/apt/pool` löscht (der Index folgt beim nächsten Lauf) oder mit
  `--fresh` von vorn beginnt.
* `--fresh` löscht das Ausgabeverzeichnis komplett, also auch
  `kodimans-panel-archive.asc`. Deshalb gehört `--export-key` in jeden Lauf: es
  schreibt den öffentlichen Schlüssel neu, den Clients über `signed-by=`
  erwarten.

`selftest.sh` fährt die Kette unprivilegiert durch (eigenes `Dir`, keine
Systemlisten): `apt-get update` muss das Repo akzeptieren, beide Versionen
müssen sich auflösen lassen, ein manipuliertes `Packages.gz` und eine Signatur
mit fremdem Schlüssel müssen scheitern. Der echte Archivschlüssel wird dabei
nie benutzt — CI und jeder Entwickler erzeugen einen Wegwerf-Schlüssel im
temporären `GNUPGHOME`.

Unter dem isolierten `Dir` legt der Test den kompletten `Dir::Etc`-Baum an
(`apt.conf.d`, `preferences.d`, `sources.list.d`, `trusted.gpg.d`) und setzt
diesen Pfad explizit. apt ab 2.7 liest sie unabhängig vom Inhalt und bricht bei
einem fehlenden Verzeichnis mit `Unable to read …/preferences.d/ -
DirectoryExists` ab; ältere Versionen ignorierten das, und der Fehler taucht
dann nur noch als irreführendes `Unable to locate package` auf.

Die `SHA256:`-Pfade in `Release` sind relativ zu `dists/<suite>/`, nicht relativ
zum Repo-Wurzelverzeichnis — dort ankert apt sie. Mit einem `dists/stable/`-
Präfix verifiziert apt die Signatur, findet aber keinen Index, weil es
`<repo>/dists/stable/dists/stable/…` anfragt, und Indizes sind fail-ignore:
`apt-get update` endet mit 0 und ohne eine einzige `Packages`. `selftest.sh`
prüft das Format deshalb explizit und löst zusätzlich mit
`apt-get download --print-uris` auf — `install` scheitert im isolierten Baum an
den Abhängigkeiten des echten Pakets, nicht am Repository.

Ein Schlüssel mit Passphrase funktioniert in der ganzen Kette, und das ist
geprüft, nicht angenommen: `new-key.sh --passphrase-file …` legt ihn an,
`build-repo.sh` signiert mit `--pinentry-mode loopback --passphrase-file`, und
`gpg --verify` bestätigt das Ergebnis. Ohne die Datei bricht derselbe Lauf mit
`signing failed with key …` ab, statt ein Repository ohne Signatur
hinterzulassen; `gpg` selbst meldet in dieser Lage nur `Inappropriate ioctl for
device`, was nach einem Terminal-Problem klingt und nicht nach einer fehlenden
Passphrase.

`new-key.sh` schreibt den öffentlichen Schlüssel standardmäßig nach
`dist/apt/kodimans-panel-archive.asc` — also genau dorthin, wo der Schlüssel
liegt, den Clients schon importiert haben. Existiert dort ein **anderer**
Schlüssel, bricht das Skript mit beiden Fingerprints ab und verlangt `--force`.
Ein Wegwerf-Keyring aus einem Test hat so schon einmal den ausgelieferten
Public Key überschrieben: das Repository verifiziert danach lokal weiter, und
jeder Client lehnt es mit `NO_PUBKEY` ab.

Die Architektur nimmt der Test aus den übergebenen `.deb`-Dateien, nicht vom
Host: `dpkg --print-architecture` antwortet mit Homebrew-`dpkg` auf einem Mac
`darwin-arm64`, und apt würde dann einen Index suchen, den `build-repo.sh` nie
schreibt. Reine `Architecture: all`-Pakete landen im `binary-all`-Index (den
gibt es nur, wenn das Repo keine architekturspezifischen Pakete hat), und
`.deb`-Dateien für zwei verschiedene Architekturen in einem Lauf lehnt das
Skript ab, statt eine davon stillschweigend zu ignorieren. `--deb` lässt sich
mehrfach angeben, auch für verschiedene Paketnamen.

`build-repo-test.sh` deckt daneben ab, was kein apt braucht: Pool-Präfix
(`lib*` vier Zeichen, sonst einer), `Architecture: all` im Index jeder
Architektur, das Aufräumen eines Index, dessen Architektur keine Pakete mehr hat,
`--fresh`, Dateinamen mit Leerzeichen und die abgelehnten Eingaben (fehlende
Datei, kein `.deb`, leeres `dist/`). Beide Skripte laufen in CI; `selftest.sh`
braucht `gpg`, `build-repo-test.sh` nicht.

`verify-published.sh` prüft die **veröffentlichte** URL, nicht den lokalen Baum:

```bash
./packaging/apt/verify-published.sh \
  --url https://kodiman1402.github.io/kodimans-panel-apt \
  --version 0.3.6 --deb dist/kodimans-panel_0.3.6_amd64.deb
```

Es geht dieselbe Kette, die apt geht, nur ohne apt: `InRelease` gegen den
Schlüssel, den die Seite selbst ausliefert (mit `gpgv`, wie apt, aus einem
weggeworfenen Keyring — kein Import, der die Selbstsignatur des Schlüssels
befragt); der Fingerprint auf der Startseite muss der signierende sein;
`Packages` und `Packages.gz` müssen zu den Hashes in `InRelease` passen; der
Index muss die gefragte Version nennen; die `.deb` im Pool muss Größe und
SHA256 aus dem Index treffen. Mit `--deb` kommt der Byte-Vergleich gegen eine
lokale Datei dazu.

`--suite` (Standard `stable`) ist die einzige Angabe, die nicht aus der Antwort
stammt: die Suite muss bekannt sein, bevor `dists/<suite>/InRelease` geladen
werden kann. Was die Datei dann selbst behauptet, wird gegen den Aufruf geprüft
— `--suite testing` scheitert mit `404`, ein `Suite:`-Feld, das nicht zum Pfad
passt, mit `InRelease in dists/stable/ says Suite: …`. `--arch` ist aus demselben
Grund Pflichtwissen des Aufrufers: der Index für `arm64` liegt unter einem
anderen Pfad, und auf einem Mac antwortet `dpkg --print-architecture` mit
`darwin-arm64`.

Der Grund für ein zweites Prüfskript: `selftest.sh` baut das Repository selbst
und zeigt apt per `file://` darauf. Damit ist bewiesen, dass Metadaten und
Signatur stimmen — nicht, was der Webserver ausliefert. Genau auf dieser Seite
liegen die Fehler: die fehlende `index.html` (0.3.3 antwortete an der Wurzel mit
`404`, apt merkte nichts davon), eine zwischengespeicherte alte `InRelease`,
eine Pool-Datei, die vom Index abweicht, oder ein Schlüssel, der beim
Veröffentlichen ersetzt wurde. Auf einem Mac ohne `apt-get` ist das der einzige
Weg, die Kette überhaupt nachzurechnen — und `--version` ist Pflicht, weil der
Test sonst gegen einen alten, noch zwischengespeicherten Index bestehen könnte.

Den Fingerprint der Startseite liest das Skript aus dem HTML und vergleicht ihn
mit `VALIDSIG` aus dem `gpgv`-Status. Eine ersetzte Seite oder ein ersetzter
Schlüssel fällt damit auf, statt durchzurutschen.

## Was das Paket bewusst nicht macht

* `/etc/nginx/nginx.conf` nicht anfassen — `paneld` verlangt, dass
  `sites-enabled/*.conf` eingebunden ist, und meldet das beim Start.
* Keine ACME-/TLS-Konfiguration für die Panel-UI selbst: die gehört in einen
  eigenen Reverse-Proxy-Vhost (siehe Installationsanleitung).
* `/var/www` beim Deinstallieren nicht löschen — dort liegen die Websites.
* Keine Signierung der `.deb`-Datei selbst (Debian signiert Pakete nicht; die
  Vertrauenskette läuft über `InRelease`), und kein Betrieb eines
  Repo-Servers: `build-deb.sh`/`apt/build-repo.sh` erzeugen die Dateien, das
  Ausliefern (HTTPS-Webserver, Bucket, CDN) ist Sache des Betreibers. Der
  Archivschlüssel gehört nicht ins Repository und nicht ins Paket.
