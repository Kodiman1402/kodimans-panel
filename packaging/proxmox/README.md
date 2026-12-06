# Test-VM auf Proxmox VE

Ein Weg, das Paket dort zu prüfen, wo es später läuft: auf einem echten
Ubuntu 24.04 mit systemd, `dpkg` und nginx. Alles, was auf macOS nicht
funktioniert (`dpkg -i`, Units, `systemd-analyze`, `systemctl reload nginx`),
wird hier echt ausgeführt.

```
Workstation                         Proxmox VE 8                Ubuntu-24.04-VM
───────────                         ────────────                ───────────────
dist/*.deb  ──scp──┐
                   ├──▶ push-and-test.sh ──ssh──▶ vm-bootstrap.sh
Quell-Tarball ─────┘        (Snapshot)              ├── apt install .deb
                                                    ├── build-deb.sh (--source)
                                                    └── smoke-test.sh
create-vm.sh ──qm──▶ VM + cloud-init-Snippet
destroy-vm.sh ──qm──▶ VM + Snippet löschen
```

| Skript | läuft auf | Aufgabe |
| --- | --- | --- |
| `create-vm.sh` | Proxmox-Host (root) | Cloud-Image laden/prüfen, VM anlegen, cloud-init-Snippet rendern, VM starten, IP auslesen |
| `push-and-test.sh` | Workstation | Payload (`.deb` oder Quell-Tarball) kopieren, Installation anstoßen, Log mitschreiben, optional Snapshot/Rollback |
| `vm-bootstrap.sh` | in der VM (root) | Abhängigkeiten, ggf. Rust-Toolchain + Paketbau, Installation, Unit-Start, Smoke-Test |
| `verify-vm.sh` | in der VM (root) | Zustandsbericht: Package/Binaries, Units enabled+aktiv, failed Units, Rechte, UI hinter nginx, Timer, Firewall, `panelctl uptime` — Exit 1 bei Fehlern |
| `uptime-drill.sh` | in der VM (root) | **zerstört absichtlich**: killt eine Unit (Default `nginx.service`), wartet bis `panelctl uptime` sie als `failed` meldet, startet sie wieder und wartet auf `active`; `trap` stellt die Unit auch bei Abbruch wieder her |
| `acceptance-web.sh` | in der VM (oder von außen) | spielt die drei Wege, die eine angemeldete Sitzung brauchen: Registry-Login/-Logout, Daemon-Einstellungen mit und ohne Änderung, Firewall-Regel ohne Port. Passwort aus einer Datei (`0600`), nie als Argument; ohne `--firewall` ändert es nichts |
| `acceptance-postgres-idempotent.sh` | in der VM (root) | klickt „Anlegen“ auf `/databases/postgres` zweimal und einmal gegen einen `NOLOGIN`-Rollenrest: prüft 303, genau eine Datenbank, das angezeigte Passwort gegen den echten Server und räumt Paar und Konto wieder ab (`--keep` behält die Datenbank) |
| `acceptance-wave18.sh` | in der VM (root) | **verändert das Backup-Verzeichnis**: fährt die Abnahme der Restore-Probe (`ROADMAP.md` Welle 18, „Abnahme“; bis 6.12.2026 `OFFEN.md` §2) — Lauf über die CLI und der Bericht, beide Journal-Zeilen, die Prüfsummen-Gegenprobe mit einem synthetischen Release (`demo/current → releases/r1` samt Manifest), der fehlende `.db`-Teil und ein sauberer Lauf am Ende. Für die Gegenproben legt es die neueste `www-*.tgz` und alle `panel-*.db` beiseite und holt sie per `EXIT`-Trap zurück; was Handarbeit braucht (busy, Alter, Knopf, `/audit`), gibt es als `todo` aus |
| `acceptance-wave26.sh` | in der VM (root) | **verändert eine Site**: spielt die Abnahme des Papierkorbs und der Prozess-Limits (`OFFEN.md` §2, Welle 26, Schritte 1–7) — anlegen, löschen, `.trash/<tag>/<seq>` samt `<seq>.path`, `/audit`, Wiederherstellen, zweimal derselbe Name, belegter Pfad, nicht-leeres/leeres Verzeichnis, Aufbewahrung (ein Eintrag wird auf 15 Tage umbenannt), `/system` mit `Limits`/`OOM`. Legt `acceptance-*`-Dateien an und räumt sie wieder ab; Passwort aus einer Datei (`0600`). Schritt 8 bleibt `lifecycle-test.sh --upgrade` |
| `destroy-vm.sh` | Proxmox-Host (root) | VM inklusive Disks und Snippet entfernen |
| `cloud-init/user-data.tmpl` | – | Vorlage: User `ubuntu`, SSH-Keys, Pakete, `qemu-guest-agent` |

**Eine Regel für alle Läufe:** ein Kontopasswort auf der Test-VM wird
**nie** per `panelctl account password` gesetzt, um sich anzumelden. Wer das
Passwort nicht hat, fragt den Inhaber (die Testkonten `DeepSeek`/`accept-w25`
stehen in `/root/panel-test-notes.txt`, `0600`); das Betreiberkonto `Kodiman`
bleibt unangetastet. Ein Reset sperrt den Inhaber aus, hebt alle seine Sitzungen
auf und ist am 6.12.2026 genau so passiert — seitdem fragt der Befehl nach
(`--yes` nötig, sobald kein Terminal da ist). Fehlt ein Passwort für einen
Abnahmelauf, ist das ein Grund anzuhalten, nicht ein Grund, eines zu setzen.

## 1. Voraussetzungen

* Proxmox VE 8.x mit root-Zugang (die Skripte rufen `qm`, `pvesm`, `sha256sum`)
* Storage für die VM-Disk (Default `local-lvm`) **und** ein Directory-Storage
  mit aktivierten Snippets:

  ```bash
  pvesm status --content snippets          # zeigt, was schon snippets kann
  pvesm set local --content iso,vztmpl,backup,snippets
  ```

* Ein SSH-Public-Key für den Gast (Default: `/root/.ssh/authorized_keys` des
  Proxmox-Hosts, sonst `--ssh-key`). Die VM hat **keinen** Passwort-Login.
* Netz: Die VM holt sich eine Adresse per DHCP über `vmbr0`. Erreichbar muss sie
  von der Workstation sein (gleiches Netz oder VPN).
* Zeit/Größe: 2–4 Minuten für die VM, 20 GB Disk, 4 GiB RAM; der Quellbau in
  der VM dauert 6–10 Minuten.

## 2. VM anlegen

Auf dem Proxmox-Host, im Checkout (oder nach `scp` des Tarballs dorthin):

```bash
./packaging/proxmox/create-vm.sh --vmid 902 --storage local-lvm --snippets local
```

```
==> downloading https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
==> verifying the checksum of noble-server-cloudimg-amd64.img
==> rendering cloud-init user-data to /var/lib/vz/snippets/kodimans-902-user.yaml
==> creating VM 902 (kodimans-test, 4 vCPU, 4096 MiB, 20G)
==> importing noble-server-cloudimg-amd64.img into local-lvm
==> resizing scsi0 to 20G
==> attaching the cloud-init drive
==> starting VM 902
==> waiting up to 300s for the guest agent IP
  ...
VM 902 is up at 203.0.113.50 (user ubuntu, key-only login). ...
```

Wichtige Optionen (vollständig: `--help`): `--vmid`, `--storage`,
`--snippets`, `--bridge`, `--cores`, `--memory`, `--disk`, `--ssh-key`,
`--no-start`, `--no-checksum`, `--image` (vorhandenes Cloud-Image nutzen).

Das Skript rührt keine bestehenden VMs an: ist die VMID belegt, bricht es vor
dem ersten Schreibvorgang ab. Scheitert ein späterer Schritt, entfernt es die
halbfertige VM wieder, damit ein zweiter Lauf sauber startet.

Ohne Guest-Agent-IP (z. B. weil DHCP hängt) hilft die serielle Konsole:

```bash
qm terminal 902      # Verlassen mit Ctrl-O
```

## 3. Test fahren

Von der **Workstation** aus, im Repo:

```bash
./packaging/proxmox/push-and-test.sh --host ubuntu@203.0.113.50 --source
```

`--source` packt den Arbeitsbaum (getrackte plus nicht ignorierte Dateien),
kopiert ihn in die VM, installiert dort eine Rust-Toolchain und baut das Paket
mit `packaging/build-deb.sh`. Das ist der einzige Weg, der auch auf einem
**arm64**-Mac funktioniert: ein hier gebautes `.deb` ist `arm64`, die VM ist
`amd64`, und `dpkg` würde es zu Recht ablehnen.

Liegt ein passendes Paket vor, geht es schneller:

```bash
./packaging/proxmox/push-and-test.sh \
  --host ubuntu@203.0.113.50 \
  --deb dist/kodimans-panel_0.1.9_amd64.deb
```

Ohne `--source`/`--deb` nimmt das Skript das jüngste `dist/*.deb`, wenn dessen
Architektur zur VM passt, und baut sonst in der VM.

Zwei Schalter, die im Alltag stören, wenn sie fehlen:

```bash
./packaging/proxmox/push-and-test.sh --host deploy@203.0.113.50 --source \
  --key ~/.ssh/panel-test-key --version 0.1.9
```

`--key` gibt den SSH-Schlüssel für Gast **und** Proxmox-Host an; ohne ihn gilt
der Standard-Schlüssel, und weil das Skript mit `BatchMode=yes` arbeitet, bricht
es bei einem anderen Key sofort mit „SSH authentication failed“ ab. `--version`
(nur mit `--source`) baut das Paket mit einer anderen Version — nötig, sobald im
Gast schon eine höhere Version liegt, denn `apt-get install` verweigert ein
Downgrade. Dieselbe Version lässt sich auf der Workstation direkt setzen:
`PKG_VERSION=0.1.9 ./packaging/build-deb.sh`.

Mit Snapshot und automatischem Rollback bei Fehlschlag:

```bash
./packaging/proxmox/push-and-test.sh --host ubuntu@203.0.113.50 --source \
  --pve root@pve.example.com --vmid 902
```

Vor der Installation entsteht `kodimans-pre-test`; schlägt etwas fehl, wird
zurückgerollt (die VM bleibt danach gestoppt) und der Snapshot bleibt für die
Analyse stehen. Nach Erfolg wird er gelöscht. `--no-snapshot` schaltet das ab,
`--keep` lässt die kopierten Dateien in `/tmp` der VM liegen, `--skip-smoke`
installiert nur.

## 4. Ergebnis

* Lokal: `dist/vm-test-<UTC-Zeitstempel>.log` (kompletter Ablauf inklusive
  Smoke-Test)
* In der VM: `/var/log/kodimans-vm-test.log`, `journalctl -u paneld -u panel-web`
* Exit-Code des Skripts ist der des Smoke-Tests — verwendbar in einer Pipeline

Der Smoke-Test selbst prüft: Units aktiv, Socket `0660` in Gruppe `kodimans`,
Token `0640`, DB `panelweb`, `paneld --print-config`, `panelctl doctor|ping`,
`/healthz`, Erreichbarkeit von `/setup`, Site anlegen/entfernen, `nginx -t` und
den Deploy-Pfad: zwei ZIP-Releases, Rollback über `release activate`, die
Verweigerung beim Löschen des aktiven Releases und ein Git-Deploy aus einem
lokalen `file://`-Repo (siehe [`../smoke-test.sh`](../smoke-test.sh)).

## 5. Manuelle Zusatzprüfungen

Die UI lauscht nur auf `127.0.0.1:8443`; für den Browser tunnelt man:

```bash
ssh -N -L 8443:127.0.0.1:8443 ubuntu@203.0.113.50
# dann http://127.0.0.1:8443/setup
```

Sinnvolle Runden danach:

| Prüfung | Befehl / Weg |
| --- | --- |
| Setup-Wizard | Browser über den Tunnel, Konto anlegen |
| ZIP-Deploy | Datei-Upload im UI, Release erscheint unter `/var/www/<site>/releases` |
| Git-Deploy + Webhook | Repo anlegen, `curl -X POST http://127.0.0.1:8443/hooks/<id>` → 202, zweiter Aufruf nach Rotation → 404 |
| Rollback | Release zurückrollen, Symlink `current` prüfen |
| Audit-Export | `/audit` → „Als CSV herunterladen“, Datei öffnen (Kopfzeile `id,at,…`) |
| Audit-Retention | `audit_keep_days = 1` in `/etc/kodimans/panel.toml`, `systemctl restart panel-web` → Eintrag `audit_prune` unter `/audit`, Hinweis mit der Frist im Fuß |
| Härtung | `systemd-analyze security paneld.service panel-web.service` |
| Ein-Klick-Vorlagen | `/docker` → Karte „Katalog des Panels“, „Installieren“ ohne Namen drücken → Container `<präfix><vorlage>-1` läuft, Host-Verzeichnis unter `/var/lib/kodimans-panel/docker/<name>/1`; ohne Browser `sudo panelctl docker create --template redis` (Name wird abgeleitet) |
| Upgrade + Purge | `VERSION=0.1.9 ./packaging/build-deb.sh`, dann `sudo ./packaging/lifecycle-test.sh --upgrade dist/…` — vergleicht Upgrade und purged am Ende (DB danach weg, Websites bleiben) |

## 6. Wiederholen und aufräumen

Ein zweiter Testlauf auf derselben VM ist der Normalfall: `push-and-test.sh`
installiert über die bestehende Installation (das ist zugleich ein
Upgrade-Test). Für einen frischen Zustand entweder `--pve/--vmid` mit Rollback
nutzen oder die VM neu bauen.

```bash
./packaging/proxmox/destroy-vm.sh --vmid 902          # fragt nach
./packaging/proxmox/destroy-vm.sh --vmid 902 --yes    # ohne Rückfrage
```

Entfernt VM, Disks und `/var/lib/vz/snippets/kodimans-902-user.yaml`. Mehrfach
aufrufbar: fehlt die VM, ist das kein Fehler.

## 7. Nach dem Reboot

`vm-bootstrap.sh` prüft den Zustand direkt nach der Installation. Nach einem
Neustart interessiert etwas anderes: kommt alles von selbst wieder hoch? Dafür
ist `verify-vm.sh` da — es liest nur, ändert nichts und lässt sich deshalb auch
auf dem Produktivsystem fahren:

```bash
sudo ./packaging/proxmox/verify-vm.sh --require ufw,panel-backup.timer
```

Ohne `--require` sind `ufw` und der Backup-Timer nur Warnungen (beide sind
optional, das Paket aktiviert sie nicht). Mit `--require` zählen sie als Fehler;
`ufw` heißt „Firewall aktiv", jede andere Angabe ist eine Unit, die `enabled`
**und** `active` sein muss. Der Exit-Code ist 1, sobald irgendetwas fehlschlägt,
also brauchbar in `ssh vm 'sudo bash …'` hinter `&&`.

Geprüft wird: dpkg-Zustand und Übereinstimmung von Paket- und Binary-Version,
`nginx`/`paneld`/`panel-web` (enabled + active), failed Units samt Journal-
Auszug, Socket/Token/DB mit Besitzer und Modus, `/healthz` auf `8443`,
`nginx -t`, die UI über Port 80 (Weiterleitung auf `/login` oder `/setup`, Ziel
200, `/healthz` durch den Proxy), der nächste Timer-Termin, `panelctl uptime`,
das Docker-Inventar (`panelctl docker inventory`, ohne docker nur eine Notiz)
und die Firewall.

## 8. Ausfall-Nachweis (Uptime)

`panelctl uptime` zeigt, was der Daemon über Sites und Dienste weiß. Dass er es
auch merkt, wenn etwas ausfällt, beweist `uptime-drill.sh` — **es killt dafür
absichtlich eine Unit**:

```bash
sudo ./packaging/proxmox/uptime-drill.sh --unit nginx.service
```

Der Ablauf: prüfen, dass die Unit `active` ist und als `active` gemeldet wird →
`systemctl kill -s KILL --kill-who=all` → bis zu `DRILL_WAIT` (180 s) warten,
bis `panelctl uptime` sie als `failed` zeigt → `systemctl start` → wieder warten
auf `active`. Ein `trap` startet die Unit auch bei Strg-C oder einem Abbruch;
das Skript endet mit 1, wenn eine der Wartephasen abläuft. `--yes` überspringt
die Rückfrage.

Zwei Dinge, die der Drill **nicht** zeigt: den Versand der Benachrichtigung (der
läuft im Zehn-Minuten-Scan gegen die Kanäle aus `/notifications`) und die
Site-Seite (`kill -STOP` auf nginx fror früher die Prozesse ein, ohne dass
systemd das sieht — das meldet die HTTP-Probe als `site-down:<slug>`, siehe
`docs/WORKLOG.md`).

Terminiert ein Vhost TLS, antwortet Port 80 mit `301 https://…`; das Skript
erkennt das, meldet `(TLS front)` und prüft den Rest gegen 443 — es scheitert
also nicht an der richtigen Konfiguration. Nur ein selbstsigniertes Zertifikat
braucht `--insecure`, und die Fehlermeldung sagt das auch:
`self-signed? pass --insecure`.

`push-and-test.sh` ruft das Skript nach dem Smoke-Test und `verify-vm.sh`
automatisch auf (`--skip-drill` schaltet es ab) — sonst würde es nur beim
Reboot-Test benutzt und dort verrotten. Es läuft **zuletzt**, damit keine
spätere Prüfung einen Host mit gestoppter UI sieht. Auf einer VM mit aktivem
TLS-Vhost (Vorlage `kodimans-panel-ui-tls.conf`, siehe `docs/INSTALL-UBUNTU.md`
4.1) genügt für `verify-vm.sh` `--insecure`, solange das Zertifikat
selbstsigniert ist; mit einem echten Zertifikat läuft es ohne Zusatzoption
durch. Der Drill selbst fragt kein HTTP ab, nur `systemctl is-failed`.

Der Reboot selbst gehört auf den Proxmox-Host:

```bash
qm reboot 902
# nach dem Hochfahren von der Workstation (Skript liegt durch push-and-test.sh
# in /tmp, mit --keep bleibt es dort):
ssh -i ~/.ssh/panel-test-key deploy@<vm-ip> \
  'sudo bash /tmp/verify-vm.sh --require ufw,panel-backup.timer'
```

## 9. Wiederholbares Anlegen (PostgreSQL)

Das Anlegen einer PostgreSQL-Datenbank ist seit Welle 25 eine Reparatur: ein
zweiter Klick auf „Anlegen“ legt nichts doppelt an, sondern setzt `LOGIN` und
das Passwort erneut (`SELECT format(…) WHERE NOT EXISTS (…) \gexec` plus
`ALTER ROLE`). Dass das auf einem **echten** Cluster gilt und nicht nur im
Skript-Text, prüft `acceptance-postgres-idempotent.sh`:

```bash
# in der VM, als root; ein PostgreSQL-Cluster muss laufen
sudo apt install postgresql                 # falls noch nicht vorhanden
sudo ./packaging/proxmox/acceptance-postgres-idempotent.sh
# liefert die Site ein eigenes Zertifikat aus (Panel leitet /login auf https um),
# dann gegen die TLS-Adresse und mit -k für das self-signed Zertifikat:
sudo ./packaging/proxmox/acceptance-postgres-idempotent.sh \
  --web-base https://127.0.0.1 --insecure
```

Das Skript legt dafür einen temporären Admin (`accept-w25`) mit Argon2id-Hash
aus PHP an — das Passwort steht nie in `argv` —, meldet sich wie ein Browser an
(CSRF-Cookie plus Formularfeld) und klickt dreimal:

1. `name=w25accept` → 303, `pg_database` listet `site_w25accept` genau einmal,
   `s_w25accept` kann sich mit dem Passwort aus `panel.db` über TCP anmelden.
2. derselbe Klick → **303 statt 422** (vorher: `role already exists` aus
   `ON_ERROR_STOP=1`), immer noch genau eine Datenbank, und das neue Passwort
   trägt.
3. `ALTER ROLE s_w25accept NOLOGIN` → erneuter Klick → `rolcanlogin` steht
   wieder auf `t`, das Passwort des letzten Klicks trägt.

Der Lauf vom 5.12.2026 ergab **23 Prüfungen ohne Fehlschlag** (dreimal
wiederholt: erst ohne, dann mit `--keep`, dann wieder ohne — der dritte Lauf
räumt den Bestand des `--keep`-Laufs mit ab), ein zweiter Lauf gegen das
**installierte 0.3.8-Paket** aus dem Gastbau dasselbe Ergebnis, und einen Befund
außerhalb des Skripts: `paneld.service` trug kein
`AmbientCapabilities=CAP_SETUID CAP_SETGID`. systemd nimmt einem Unit mit
`User=`, `NoNewPrivileges=` und `PrivateDevices=` den `cap_setuid` aus dem
*permitted* Set, obwohl er im Bounding Set bleibt — `systemctl show` sah
unauffällig aus, und der erste Klick antwortete mit 422 „runuser: cannot set
user id: Operation not permitted“. Das Skript prüft das jetzt im Pre-flight
(`/proc/<paneld>/status`, Bit 7) und nennt die fehlende Zeile; die Unit trägt
sie, und der Smoke-Test liest sie ebenfalls zurück.

Danach Gegenprobe: MariaDB kennt `site_w25accept` nicht (die Engine-Wahl bleibt
getrennt), und `audit_log` hat drei `postgres_create`-Zeilen. Ohne `--keep`
räumt der `trap` Paar, Konto und `pg_databases`-Zeile wieder ab. Das Skript ist
kein Teil von `push-and-test.sh`: es braucht einen Cluster, den die VM nicht
mitbringt, und ein Administratorpasswort, das es sich selbst gibt.

## Troubleshooting

| Symptom | Ursache / Abhilfe |
| --- | --- |
| `storage 'local' has snippets disabled` | `pvesm set local --content iso,vztmpl,backup,snippets` |
| `no IP from the guest agent yet` | DHCP/Bridge prüfen, `qm terminal 902`; Agent: `qm agent 902 ping` |
| `SSH to ubuntu@… did not come up` | Key nicht im Snippet gelandet (Rendering-Ausgabe prüfen), Netz, `cloud-init status --long` in der Konsole |
| `Permission denied (publickey,password)` für `ubuntu@…` | Auf der VM zählt der beim Install angelegte Benutzer, nicht der cloud-init-Name `ubuntu`: `ls /home` in der Konsole, dann `ssh <benutzer>@<ip>` mit demselben Schlüssel — `authorized_keys` ist unabhängig vom Benutzernamen richtig |
| Passwort wird abgelehnt, obwohl es stimmt | Erst die Meldung lesen, sie trennt die Fälle: `Permission denied, please try again.` heißt, sshd hat das Passwort geprüft und der Hash passt nicht (zwei Läufe `passwd`/`chpasswd` kurz hintereinander setzen zwei verschiedene Passwörter — gültig ist das letzte, siehe `journalctl -t passwd -t chpasswd --since today` und `passwd -S <user>`); `Connection timed out`/`Connection refused` bei offener IP deutet auf die `sshd`-Jail von `fail2ban` (`sudo fail2ban-client status sshd`, entsperren mit `sudo fail2ban-client set sshd unbanip <ip>`, dauerhaft `ignoreip` fürs LAN in `/etc/fail2ban/jail.local`, siehe `docs/INSTALL-UBUNTU.md`, Abschnitt 4); `Permission denied (publickey)` allein heißt, sshd nimmt gar kein Passwort an (`sudo sshd -T \| grep -i passwordauthentication`). Ein Ban verhindert schon den Passwort-Prompt — kommt er, ist es nicht fail2ban |
| `apt-get install ./…deb` meldet „already newest version“ | Die Version ist unverändert (nur der Code ist neu) → `apt-get install -y --reinstall ./…deb` oder `dpkg -i`, sonst bleiben die alten Binaries liegen. `vm-bootstrap.sh` setzt seit 29.11.2026 selbst `--reinstall`, damit ein Lauf aus derselben Version den frischen Build installiert |
| `package is arm64 but this guest is amd64` | `--source` verwenden (baut in der VM) |
| `error parsing migration filename "._0002_git_deploy.sql"` | macOS-`bsdtar` hat AppleDouble-Dateien (`._*`) ins Tarball gelegt. `push-and-test.sh` schaltet das seit 29.11.2026 mit `COPYFILE_DISABLE=1` ab; bei einem älteren Stand Tarball neu packen oder im Gast `find . -name '._*' -delete` |
| `lock file version 4 requires -Znext-lockfile-bump` | Im Gast greift `/usr/bin/cargo` (Ubuntu-Paket, 1.75) statt rustup. `vm-bootstrap.sh` prüft seit 29.11.2026 `rust-version` aus dem Tarball und installiert rustup selbst nach; bei einem älteren Stand `PATH="$HOME/.cargo/bin:$PATH"` setzen |
| Paket heißt `kodimans-panel 24.04.5 LTS (Noble Numbat)` | `build-deb.sh` las die Umgebungsvariable `VERSION`, und die belegt `/etc/os-release` auf Ubuntu. Seit 29.11.2026 gilt `PKG_VERSION`; ein geerbtes `VERSION` zählt nur, wenn es wie eine Version aussieht |
| `apt-get install` meldet „downgrade“ / „newer version already installed“ | Im Gast liegt eine höhere Version (z. B. `0.1.0+lifecycle.4`) → `--version <höher>` an `push-and-test.sh` bzw. `PKG_VERSION=` an `build-deb.sh` |
| `verify-vm.sh` warnt `paneld reports 0.1.2, package is 0.1.3` | `--version`/`PKG_VERSION` setzt nur die Paketversion; die Binaries melden die aus `Cargo.toml` kompilierte. Bei der Downgrade-Umgehung ist die Warnung erwartet (ein Paket in der alten Version würde `apt` verweigern) — weg ist sie erst mit dem Versionsbump in `Cargo.toml` beim Release |
| Lauf endet lokal mit `exit 137` und ohne Ausgabe, im Gast ist der Test aber durch | Der von der Workstation gestartete Verbund wurde vom Aufrufer gestoppt (`ps -o stat` zeigt `T`, der `ssh`-Client hing als Zombie) — der Gast war zu dem Zeitpunkt fertig. Zustand im Gast prüfen: `sudo tail -n 20 /var/log/kodimans-vm-test.log` endet mit `VM test passed`, danach `sudo bash /tmp/verify-vm.sh`. Lange Läufe detached starten (`setsid nohup ./packaging/proxmox/push-and-test.sh … < /dev/null > /tmp/panel-vm-test.log 2>&1 &`), damit der Aufrufer die Prozessgruppe nicht anhält |
| `dpkg-deb: not found` auf der Workstation | Prüfung entfällt; `--source` nutzen oder `brew install dpkg` |
| Bau bricht mit `No space left on device` ab | `--disk 30G` beim Anlegen, später `qm resize 902 scsi0 30G` |
| `paneld` startet nicht | `journalctl -u paneld -b`; meist fehlender `include` in `/etc/nginx/nginx.conf` |
| `qm snapshot` schlägt fehl | Storage ohne Snapshot-Support → `--no-snapshot` |
| `qm cloudinit update` meldet Fehler | `qm cloudinit dump 902 user \| head`, Snippet-Storage prüfen |
| `ssh` bleibt nach `VM test passed` offen (Kanal hängt) | Bis 3.12.2026 hielt ein Enkelprozess das Schreibende von `exec > >(tee …)` in `vm-bootstrap.sh`, `ssh` wartete auf EOF. Seit dem Fix schließt ein `EXIT`-Trap die eigene Pipe und beendet den `tee` nach 1 s. Bei einem älteren Stand: Lauf von Hand beenden, dann im Gast `sudo tail -n 20 /var/log/kodimans-vm-test.log` (endet mit `VM test passed`) und `sudo bash /tmp/verify-vm.sh` separat starten |
| Das lokale Log bleibt minutenlang bei wenigen Bytes stehen, der Gast arbeitet aber weiter | Pufferung, nicht Stillstand: eine Pipe puffert die stdio des Gasts blockweise. `push-and-test.sh` fordert seit 3.12.2026 ein PTY (`ssh -tt`, `tr -d '\r'`) und bekommt jede Zeile sofort; der Lauf im Gast ist unabhängig davon die Wahrheit (`/var/log/kodimans-vm-test.log`). Ein früherer Ansatz (zeilenweises `read -t` auf einer Pipe) half nicht — der Puffer liegt im Gast. Mit PTY gehört `sudo -n` dazu, sonst wartet ein unkonfiguriertes `sudo` auf ein Passwort |

## Grenzen

* Proxmox unterstützt offiziell nur x86_64-Gäste; für ein echtes `arm64`-Paket
  bleibt nur ein nativer Build.
* Kein Test von Signierung/Repository, weil es beides noch nicht gibt.
* ACME/Let's Encrypt braucht eine echte Domain mit DNS-Eintrag — der
  Smoke-Test deckt es bewusst nicht ab.
* Die Units werden im CI auf `ubuntu-24.04` geprüft; die Proxmox-VM ist die
  Ergänzung für Handarbeit (Wizard, Deploys, TLS-Domains), nicht der Ersatz.
  Upgrade und `apt purge` sind inzwischen automatisiert
  ([`../lifecycle-test.sh`](../lifecycle-test.sh), CI-Job `lifecycle`), laufen
  aber genauso gut in der VM: dort `VERSION=<neu> ./packaging/build-deb.sh`
  bauen (mit rustup-`cargo`, siehe Troubleshooting) und danach
  `sudo ./packaging/lifecycle-test.sh --upgrade dist/<das neue>.deb`.
