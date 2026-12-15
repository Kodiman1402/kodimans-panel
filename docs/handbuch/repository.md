# Aufbau des Repositorys

[← Handbuch](README.md) · [Installation](../../README.md)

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
docs/                  Architektur, Funktionsliste, Installation (Ubuntu),
                       Sicherheit, Release
```
