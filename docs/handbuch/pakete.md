# Paketinstallation und Betrieb unter Ubuntu

[← Handbuch](README.md) · [Installation](../../README.md)

## Installation auf Ubuntu 24.04

Ein Befehl, der alles mitbringt (nginx, Repository, Vhost, auf Wunsch TLS,
Firewall, Timer) und dabei durch die Fragen führt:

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/install.sh | sudo bash
```

Das Skript liegt auch im Quellbaum (`./packaging/install.sh`), läuft mit
`--dry-run` ohne eine einzige Schreiboperation und mit `--yes` plus Angaben
ganz ohne Rückfragen — was es genau tut und welche Optionen es gibt, steht in
[`docs/INSTALL-UBUNTU.md`](../INSTALL-UBUNTU.md#0-ein-befehl-installation-empfohlen).
Ein Konto legt es bewusst nicht an: das erste Admin-Konto entsteht im Browser
unter `/setup`.

Wer lieber Schritt für Schritt installiert, nimmt das veröffentlichte
Repository (oder eines der anderen Paketwege):

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/kodimans-panel-archive.asc \
  | sudo tee /usr/share/keyrings/kodimans-panel-archive.asc >/dev/null
echo 'deb [signed-by=/usr/share/keyrings/kodimans-panel-archive.asc] https://kodiman1402.github.io/kodimans-panel-apt stable main' \
  | sudo tee /etc/apt/sources.list.d/kodimans-panel.list
sudo apt-get update && sudo apt-get install -y kodimans-panel
```

Sonst selbst bauen und mit `dpkg` einspielen. Die drei Wege (apt-Repository,
`.deb` von der Release-Seite, Quelltext) stehen ausführlich in
[`docs/INSTALL-UBUNTU.md`](../INSTALL-UBUNTU.md) — inklusive der Frage, was zu
tun ist, wenn das Panel nach der Installation nicht erreichbar ist:

```bash
sudo apt-get install -y nginx git openssl    # Rust-Toolchain ≥ 1.94 wird gebraucht
git clone https://github.com/Kodiman1402/kodimans-panel.git
cd kodimans-panel
./packaging/build-deb.sh                     # -> dist/kodimans-panel_<version>_<arch>.deb
sudo dpkg -i "$(ls -t dist/kodimans-panel_*.deb | head -1)"   # neuestes Paket
sudo ./packaging/smoke-test.sh               # Units, Rechte, DB, /healthz, Site-Test
```

Baue das Paket auf einem Linux-System mit derselben Architektur wie das Ziel. Wer beides in einem Schritt will, startet von der Workstation aus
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
Härtungs-Checks: [`docs/INSTALL-UBUNTU.md`](../INSTALL-UBUNTU.md).

Dass ein Upgrade den Zustand behält und ein `apt purge` Websites nicht anfasst,
prüft [`packaging/lifecycle-test.sh`](../../packaging/lifecycle-test.sh) gegen zwei
`.deb`s mit unterschiedlicher Version — es läuft in CI als eigener Job und ist
bewusst destruktiv (Datenbank und `/etc/kodimans` sind danach weg).

Ohne eigenen Server lässt sich das Paket auf einer Wegwerf-VM testen:
[`packaging/proxmox/`](../../packaging/proxmox/README.md) legt per `qm` und
cloud-init eine Ubuntu-24.04-VM an, installiert dort (optional in der VM
gebaut) das `.deb` und fährt denselben Smoke-Test — inklusive Snapshot und
Rollback.

Das Repository selbst bauen und signieren: `new-key.sh` (einmalig, eigener
`GNUPGHOME`), dann `build-repo.sh` je Release, `selftest.sh` vor dem Hochladen
und `verify-published.sh` gegen die veröffentlichte URL — Details in
[`packaging/README.md`](../../packaging/README.md#signiertes-apt-repository)
und [`docs/RELEASE.md`](../RELEASE.md).
