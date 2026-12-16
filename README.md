# Kodimans Server Panel

Verwalte Websites, nginx, TLS-Zertifikate und Deployments über eine Weboberfläche auf deinem eigenen Server.

[![Auf Ko-fi unterstützen](docs/handbuch/kofi.svg)](https://ko-fi.com/kodimanhimself) [![Webseite](docs/handbuch/webseite.svg)](https://website.kodiman.uk/) [![Telegram](docs/handbuch/telegram.svg)](https://t.me/Kodiman) [![Handbuch](docs/handbuch/handbuch.svg)](https://github.com/Kodiman1402/kodimans-panel/tree/main/docs/handbuch)

## Direktdownload der neuesten stabilen Version

[![ARM64-Paket für Raspberry Pi und ARM-Server herunterladen](docs/handbuch/download-arm64.svg)](https://github.com/Kodiman1402/kodimans-panel/releases/latest/download/kodimans-panel_arm64.deb) [![AMD64-Paket für Intel- und AMD-Server herunterladen](docs/handbuch/download-amd64.svg)](https://github.com/Kodiman1402/kodimans-panel/releases/latest/download/kodimans-panel_amd64.deb)

Die Buttons laden das passende Debian-Paket für die manuelle Installation. Für automatische Einrichtung und spätere Updates über APT nutze den Installer unten.

## Installation auf Ubuntu Server und Raspberry Pi

Auf **Ubuntu Server 24.04 LTS** kannst du für beide Architekturen denselben Befehl im Terminal ausführen. Du brauchst `sudo`, `curl` und ein laufendes `systemd`.

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/install.sh | sudo bash
```

Der Assistent erkennt die Architektur, installiert das passende Paket aus dem signierten APT-Repository und richtet nginx ein. Wähle **HTTP** für einen Test im lokalen Netz oder **HTTPS** für eine öffentliche Domain. Für HTTPS kannst du Let’s Encrypt oder ein eigenes Zertifikat verwenden.

**Erstes Admin-Konto anlegen**

Öffne nach der Installation die angezeigte Adresse mit `/setup`, zum Beispiel `http://192.168.1.50/setup` oder `https://panel.example.com/setup`. Lege dort deinen Benutzernamen und dein Passwort fest. Es gibt kein Standardpasswort. Dein Ubuntu-Konto wird nicht übernommen.

## Welcher Installationsweg passt zu meinem System?

| System | Installation |
| --- | --- |
| PC, VPS oder VM mit Ubuntu 24.04 auf Intel oder AMD (`amd64`) | Installer oben |
| Raspberry Pi 4 oder ARM-Server mit Ubuntu 24.04 in 64 Bit (`arm64`) | Installer oben |
| Neueres Ubuntu oder Debian ab 13 auf `amd64` oder `arm64` | Der Installer akzeptiert diese Versionen. Getestet wurde Ubuntu 24.04. |
| Ubuntu 22.04 oder Debian 12 | Das fertige Paket benötigt eine neuere glibc. Verwende Ubuntu 24.04 oder prüfe den [Eigenbau unter Linux](https://github.com/Kodiman1402/kodimans-panel/blob/main/docs/INSTALL-UBUNTU.md#selbst-bauen). |
| macOS mit Apple Silicon | [Lokal aus dem Quellcode starten](https://github.com/Kodiman1402/kodimans-panel/blob/main/docs/handbuch/macos.md) für Entwicklung und Tests |
| Windows | Für den Serverbetrieb eine Ubuntu-VM verwenden. Es gibt keinen nativen Windows-Installer. |

Mit `dpkg --print-architecture` prüfst du die Architektur. Auf dem Raspberry Pi muss die Ausgabe `arm64` lauten. Für `armhf` (32 Bit) gibt es kein Paket.

**Weitere Installationshilfen** · [Signiertes APT-Repository](https://kodiman1402.github.io/kodimans-panel-apt/) · [Schritt-für-Schritt-Anleitung und Fehlerhilfe](https://github.com/Kodiman1402/kodimans-panel/blob/main/docs/INSTALL-UBUNTU.md)

## Einblicke ins Panel

Die Aufnahmen zeigen Version 0.4.7. Klicke auf ein Bild, um es in voller Größe anzusehen.

[![Statusübersicht mit CPU-Auslastung, Arbeitsspeicher, freiem Speicherplatz und Laufzeit](docs/handbuch/screenshots/status.png)](docs/handbuch/screenshots/status.png)

| Sicherheit | Firewall |
| :---: | :---: |
| [![Sicherheitsprüfung mit Befunden und empfohlenen Maßnahmen](docs/handbuch/screenshots/sicherheit.png)](docs/handbuch/screenshots/sicherheit.png) | [![Firewall-Status, Regeln und Portweiterleitungen](docs/handbuch/screenshots/firewall.png)](docs/handbuch/screenshots/firewall.png) |
| **Dienste** | **System** |
| [![Dienste wie nginx und Docker prüfen, neu starten oder stoppen](docs/handbuch/screenshots/dienste.png)](docs/handbuch/screenshots/dienste.png) | [![Laufende Prozesse mit CPU-Zeit, Speicherverbrauch und Befehlen](docs/handbuch/screenshots/system.png)](docs/handbuch/screenshots/system.png) |
| **Netzwerkdiagnose** | **Container-Katalog** |
| [![Netzwerkverbindungen mit Ping und Traceroute prüfen](docs/handbuch/screenshots/netz.png)](docs/handbuch/screenshots/netz.png) | [![Container-Katalog mit nginx, Redis, Adminer, Dockhand, OpenClaw und Hermes](docs/handbuch/screenshots/container.png)](docs/handbuch/screenshots/container.png) |

## Kontakt und Projekt

Entwickelt von **[Kodiman_Himself](https://github.com/Kodiman1402)** · [Fehler melden oder Wünsche einreichen](https://github.com/Kodiman1402/kodimans-panel/issues) · [Änderungsprotokoll](https://github.com/Kodiman1402/kodimans-panel/blob/main/CHANGELOG.md)

Lizenz nach Wahl · [MIT](LICENSE-MIT) oder [Apache 2.0](LICENSE-APACHE)
