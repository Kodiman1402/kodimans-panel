# Container-Logs und Katalog

[← Handbuch](README.md)

Wähle unter **Container** in der passenden Zeile **Log**. Direkt unter der Tabelle siehst du die letzten 100 Zeilen aus stdout und stderr. Bei großen Ausgaben bleiben maximal 128 KiB erhalten. Mit **Aktualisieren** lädst du die Ausgabe neu. **Schließen** führt zur Übersicht.

Bleibt die Ansicht leer, prüfe auf dem Server mit `sudo docker logs --tail 100 CONTAINERNAME`, ob Docker selbst Ausgaben erhält. Ersetze den Platzhalter durch den Namen aus der Tabelle. Anwendungen, die ausschließlich in Dateien schreiben, erscheinen hier nur, wenn sie ihre Meldungen auch an Docker übergeben.

## Zusätzliche Anwendungen

**Image laden** lädt als Administrator das Image in Docker. Die Einrichtung und der Start sind separate Schritte. Auf Ubuntu mit Intel oder AMD wählt Docker Linux/AMD64, auf einem Raspberry Pi mit 64-Bit-Ubuntu Linux/ARM64. Die Auswahl der Plattform ersetzt die Prüfung der Laufzeitvoraussetzungen nicht.

| Anwendung | Quelle | Einrichtung |
| --- | --- | --- |
| Dockhand | [fnsys/dockhand:latest](https://hub.docker.com/r/fnsys/dockhand/tags) | [Dockhand-Handbuch](https://dockhand.pro/manual/) für die Verbindung zum Host und das Datenvolume. Der Katalog bindet den Docker-Socket nicht ein. |
| OpenClaw | [openclaw/openclaw:latest](https://hub.docker.com/r/openclaw/openclaw/tags) | Beim [Docker-Setup](https://docs.openclaw.ai/install/docker) `OPENCLAW_IMAGE=openclaw/openclaw:latest` wählen und das Gateway einrichten. |
| Hermes | [mwaeckerlin/hermes](https://hub.docker.com/r/mwaeckerlin/hermes/tags) mit `gateway`, `dashboard` und `sandbox` | [Herstelleranleitung](https://github.com/mwaeckerlin/hermes#readme) und [Compose-Datei](https://github.com/mwaeckerlin/hermes/blob/master/docker-compose.yml) prüfen. Die Sandbox läuft privilegiert. Die vereinfachten Panel-Stapel unterstützen diese Option nicht. |
| Docker Agent | [sbx/docker-agent:latest](https://hub.docker.com/r/sbx/docker-agent) | [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) benötigt die passende Laufzeit. Ein normaler Containerstart reicht nicht aus. |
| Docker Compose | [Linux-Plugin](https://docs.docker.com/compose/install/linux/) | Mit `docker compose version` prüfen. [Docker Compose](https://docs.docker.com/compose/) verwaltet mehrere Dienste. Die Panel-Stapel werden in `panel.toml` definiert. |
