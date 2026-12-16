# Container-Logs und Katalog

[← Handbuch](README.md)

Wähle unter **Container** in der passenden Zeile **Log**. Direkt unter der Tabelle siehst du die letzten 100 Zeilen aus stdout und stderr. Bei großen Ausgaben bleiben maximal 128 KiB erhalten. Mit **Aktualisieren** lädst du die Ausgabe neu. **Schließen** führt zur Übersicht.

Bleibt die Ansicht leer, prüfe auf dem Server mit `sudo docker logs --tail 100 CONTAINERNAME`, ob Docker selbst Ausgaben erhält. Ersetze den Platzhalter durch den Namen aus der Tabelle. Anwendungen, die ausschließlich in Dateien schreiben, erscheinen hier nur, wenn sie ihre Meldungen auch an Docker übergeben.

## Dockhand, Hermes und OpenClaw installieren

Auf Ubuntu mit AMD64 oder ARM64 (z. B. Raspberry Pi mit 64-Bit-Ubuntu) brauchst du das Panel-Paket ab 0.4.7, Docker mit Compose v2 und ein freigegebenes Docker-Präfix in `/etc/kodimans/panel.toml`, zum Beispiel `docker_allowed_prefixes = ["web-"]`. Das Panel verwendet das erste Präfix. Behalte es nach der Einrichtung bei.

1. Melde dich über HTTPS oder einen SSH-Tunnel als Administrator an.
2. Öffne **Container → Weitere Anwendungen im Katalog → Installieren & einrichten**. Wähle einen freien Port und ein eigenes Passwort mit 16 bis 128 Zeichen. Für Hermes und OpenClaw brauchst du außerdem den Anbieter, die Modell-ID und den dazugehörigen API-Schlüssel. Bei OpenRouter gehört der Anbieter zur Modell-ID.
3. Klicke **Installieren und starten**. Das Panel lädt die für deine CPU passenden, per SHA-256 festgelegten Images und startet die Dienste. Plane bei der ersten Einrichtung einige Minuten ein. **Status aktualisieren** zeigt den Fortschritt.
4. Für den direkten Zugriff wähle unter **Erreichbarkeit** die Heimnetz-IP des Pi und speichere die Einstellungen. Klicke nach Abschluss auf **Öffnen**. Für den parallelen SSH-Zugang übernimm den angezeigten SSH-Befehl auf deinem Rechner, ersetze Benutzer und Server und öffne den lokalen Link. Für Dockhand etwa `ssh -N -L 3000:127.0.0.1:3000 Kodiman@kodiman-pi4` und dann [localhost:3000](http://localhost:3000). Lass das Terminal offen.
5. Über dasselbe Formular kannst du die **Einstellungen übernehmen**. Leere Passwort- und API-Schlüsselfelder behalten die bisherigen Werte bei. Ein Anbieterwechsel erfordert einen neuen API-Schlüssel. Docker-Volumes bleiben bei einer Änderung erhalten.

| Anwendung | Standardport | Zugang und Besonderheiten |
| --- | --- | --- |
| [Dockhand](https://dockhand.pro/manual/) | 3000 | Benutzer `admin`. Das Panel prüft zuerst die Anmeldung. Ändere das Passwort später in Dockhand. Der optionale lokale Docker-Socket gibt Dockhand praktisch Root-Rechte auf dem Host. Wähle ihn nur bei Bedarf aus und verbinde ihn in Dockhand unter **Settings → Environments**. |
| [Hermes](https://github.com/mwaeckerlin/hermes#readme) | 9119 | Dashboard mit Benutzer `admin`, Gateway und SSH-Sandbox ohne privilegiertes Docker-in-Docker. Für Telegram Bot-Token und eigene numerische Benutzer-ID eingeben. Leere beide Felder zum Deaktivieren. |
| [OpenClaw](https://docs.openclaw.ai/web/control-ui) | 18789 | Gateway-Passwort eingeben. Bei einer Kopplungsanfrage im Panel den Status aktualisieren, die eigene Anfrage-ID vergleichen und unter **Gerät koppeln** bestätigen. Eine optionale HTTPS-Adresse erlaubt den Ursprung eines bereits eingerichteten Reverse Proxys. |

Standardmäßig bindet das Panel die Ports an `127.0.0.1`. Für den Heimnetzzugriff stellt ein separater nginx-Dienst HTTPS auf der gewählten privaten IPv4-Adresse und demselben Port bereit. Beispiel für Dockhand ist `https://192.168.1.8:3000/`. Nur Geräte aus dem direkt angeschlossenen Subnetz erhalten Zugriff. Die Firewall bleibt unverändert. Richte keine Portweiterleitung im Router ein.

Das selbstsignierte Zertifikat gilt für die gewählte IP. Vergleiche den SHA-256-Fingerabdruck mit der Anzeige im sicher verbundenen Panel, bevor du dem Zertifikat auf deinem Gerät vertraust. OpenClaw benötigt einen sicheren Browserkontext. Die Gerätekopplung bleibt aktiv. Bei einer geänderten IP oder kurz vor Ablauf des Zertifikats nach einem Jahr übernimm die Einstellungen erneut und prüfe den neuen Fingerabdruck. Mit **Nur lokal** beendest du die Heimnetzfreigabe.

Das Panel speichert Zugangsdaten im Klartext unter `/var/lib/paneld/managed-apps` mit Verzeichnisrechten 0700 und Dateirechten 0600. Root und Personen mit Docker-Zugriff können Geheimnisse einsehen. Schütze auch Sicherungen dieser Dateien. Die App-Logs im Panel sind Administratoren vorbehalten.

## Weitere Werkzeuge

**Image laden** lädt einzeln die im Katalog verlinkten Tags. Die automatische Einrichtung verwendet eigene festgelegte Versionen und benötigt diesen Schritt nicht.

| Anwendung | Quelle | Einrichtung |
| --- | --- | --- |
| Docker Agent | [sbx/docker-agent:latest](https://hub.docker.com/r/sbx/docker-agent) | [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) benötigt die passende Laufzeit. Ein normaler Containerstart reicht nicht aus. |
| Docker Compose | [Linux-Plugin](https://docs.docker.com/compose/install/linux/) | Mit `docker compose version` prüfen. [Docker Compose](https://docs.docker.com/compose/) verwaltet mehrere Dienste. Die Panel-Stapel werden in `panel.toml` definiert. |
