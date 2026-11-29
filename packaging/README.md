# Packaging

Alles, was für ein installierbares Paket gebraucht wird — ohne `cargo-deb`,
`dh_make` oder Netzwerkzugriff. Eine vollständige Installationsanleitung steht
in [`../docs/INSTALL-UBUNTU.md`](../docs/INSTALL-UBUNTU.md).

```
packaging/
├── build-deb.sh              # baut dist/kodimans-panel_<version>_<arch>.deb
├── smoke-test.sh             # prüft eine Installation (CI + echter Server)
├── lifecycle-test.sh         # prüft Upgrade und purge über einer Installation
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
├── bin/kodimans-ddns         # A-Record über die IONOS-API (Timer bleibt aus)
├── debian/
│   ├── control.in            # @VERSION@, @ARCH@, @SIZE@ werden ersetzt
│   ├── postinst              # sysusers, Verzeichnisse, Dienststart
│   ├── prerm                 # Dienste stoppen
│   └── postrm                # Units deaktivieren, State nur bei purge löschen
├── sysusers/kodimans-panel.conf  # User panelweb, Gruppe kodimans
└── systemd/
    ├── paneld.service        # root, gehärtet, RuntimeDirectory=paneld
    ├── panel-web.service     # panelweb:kodimans, StateDirectory=kodimans-panel-web
    ├── panel-backup.service  # oneshot, liest /etc + /var/lib + /var/www
    ├── panel-backup.timer    # nächtlich 03:15, wird nicht aktiviert
    ├── kodimans-ddns.service # oneshot, spricht mit der IONOS-DNS-API
    └── kodimans-ddns.timer   # alle 5 Minuten, wird nicht aktiviert
```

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
(Ubuntu: `dpkg-dev`, macOS: `brew install dpkg`). Die Architektur kommt aus
`uname -m` (`x86_64` → `amd64`, `arm64/aarch64` → `arm64`).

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
Wegwerf-Site an und wieder weg. Er ist absichtlich idempotent und bricht beim
ersten Fehler ab, damit CI das Journal anhängen kann.

## Upgrade und Purge prüfen

`smoke-test.sh` beantwortet „funktioniert eine frische Installation?". Zwei
Fragen danach beantwortet `lifecycle-test.sh`: ob ein `apt-get install` einer
**neueren** Version den Zustand behält (Vhost, Releases, `current`, `panel.db`,
Socket, Conffile) und ob `apt-get purge` nur die eigenen Daten des Panels
entfernt — `/var/www` und `/etc/nginx` müssen unangetastet bleiben und nginx die
Website weiter ausliefern.

```bash
VERSION=0.1.3 ./packaging/build-deb.sh        # neuere Version bauen
sudo ./packaging/lifecycle-test.sh --upgrade dist/kodimans-panel_0.1.3_amd64.deb
```

Das Skript legt eine Wegwerf-Site mit zwei Releases an, rollt auf das ältere
zurück und vergleicht vor und nach dem Upgrade Release-Namen, `current`,
SHA-256 von Vhost und Conffile, Größe und Besitzer von `panel.db` sowie
`/healthz` (`sites`, `setup`, `paneld`-Version). Den Neustart des Daemons belegt
der Wechsel der `MainPID` — ein ausgetauschtes Binary bei laufendem Altprozess
fällt damit auf. Danach purged es das Paket, prüft das Überleben von `/var/www`
und `/etc/nginx`, installiert neu und nimmt die Site per `panelctl site apply`
wieder auf — mit identischer Historie.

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
zweites Paket mit `VERSION=<version>+lifecycle.1` bauen, Skript fahren.

## Test-VM auf Proxmox VE

`proxmox/` stellt eine Wegwerf-VM bereit, in der `dpkg`, `systemd` und nginx
echt laufen — für alles, was auf macOS nicht prüfbar ist:

```bash
# auf dem Proxmox-Host
./packaging/proxmox/create-vm.sh --vmid 902 --storage local-lvm --snippets local

# auf der Workstation (arm64-Mac: --source baut das Paket in der VM)
./packaging/proxmox/push-and-test.sh --host ubuntu@192.168.1.50 --source

# Zustandsbericht, auch nach einem Reboot (nur lesend)
sudo ./packaging/proxmox/verify-vm.sh --require ufw,panel-backup.timer

# aufräumen
./packaging/proxmox/destroy-vm.sh --vmid 902
```

Details, Optionen, Snapshot/Rollback und Troubleshooting:
[`proxmox/README.md`](proxmox/README.md).

## Was das Paket bewusst nicht macht

* `/etc/nginx/nginx.conf` nicht anfassen — `paneld` verlangt, dass
  `sites-enabled/*.conf` eingebunden ist, und meldet das beim Start.
* Keine ACME-/TLS-Konfiguration für die Panel-UI selbst: die gehört in einen
  eigenen Reverse-Proxy-Vhost (siehe Installationsanleitung).
* `/var/www` beim Deinstallieren nicht löschen — dort liegen die Websites.
* Keine Signierung. Die `.deb`-Dateien werden nicht signiert; die
  Paket-Metadaten (`Maintainer:` in `control.in`, `docs/SECURITY.md`) sind
  gesetzt, eine `Release`/`InRelease`-Signatur für ein eigenes Repository
  fehlt.
