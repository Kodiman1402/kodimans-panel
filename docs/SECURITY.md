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
  Der Entwurf ist privat und sichtbar nur für den Maintainer und für dich; im
  Repo muss dafür *Settings → Code security → Private vulnerability reporting*
  aktiv sein.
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
* Umgehung der Git-Protokoll-Allowlist oder des Webhook-Tokens
* Rechteausweitung aus `panel-web` (User `panelweb`) heraus
* Fehler, die private Schlüssel, Passwort-Hashes oder IPC-Token preisgeben

## Bekannte, bewusste Einschränkungen

* Der Webhook-Token steht im Pfad (kein `X-Hub-Signature-256`), `git`-Deploys
  unterstützen keine privaten Repositories und keine Submodules.
* Der Token liegt im Klartext in `/run/paneld/ipc.token` (bzw. `0600` ohne
  Gruppe), damit die UI ihn präsentieren kann; er ist rotierbar.
* Das Debian-Paket ist unsigniert.
* Kein Rate-Limit pro IP auf der Webhook-Route; jeder Versuch wird auditiert.
