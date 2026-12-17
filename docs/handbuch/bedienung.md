# Sites, Kommandozeile und Zertifikate

[← Handbuch](README.md) · [Installation](../../README.md)

Die Beispiele verwenden das [lokale Entwicklungsprofil](macos.md). Bei einer Paketinstallation verwendest du `sudo panelctl` anstelle von `./target/release/panelctl`.

Sites legst du im Browser unter **Sites → + neue Site** an (`/sites/new`),
änderst sie über **Bearbeiten** (`/sites/{slug}`; der Slug bleibt, auch wenn du
den Namen änderst) und löschst sie über die Bestätigungsseite. **Logs** in
derselben Zeile zeigt die letzten Zeilen des Access- oder Fehler-Logs. Derselbe
Weg über die CLI:

```bash
./target/release/panelctl site apply --name Demo --domain demo.example.com
```

Deploys und Rollbacks gehen denselben Weg über den Daemon — ohne Browser:

```bash
./target/release/panelctl deploy zip demo --file site.zip
./target/release/panelctl deploy git demo --repo https://github.com/owner/repo.git --branch main
# privat: Token aus einer Datei, nie als Argument (steht sonst in `ps`)
./target/release/panelctl deploy git demo --repo https://github.com/owner/repo.git \
  --token-file /root/.git-token --token-user oauth2
./target/release/panelctl release list demo            # neueste zuerst, aktive mit "(active)"
./target/release/panelctl release activate demo 0000000001-000000000   # Rollback
./target/release/panelctl release remove demo 0000000001-000000000     # aktives Release: verweigert
```

`deploy zip` schickt das Archiv in 512-KiB-Chunks durch den Socket (Grenze 64 MiB,
identisch zur Web-UI), `deploy git` akzeptiert nur `https://` und `file://`.
`--token-file` ist der einzige Weg, ein Token mitzugeben; ein leeres File
bedeutet „kein Token“.

Jeder Deploy schreibt ein SHA-256-Manifest neben den Releases; der Vergleich
mit dem aktiven Release geht auch von der Shell, und der Exit-Code ist die
Antwort für einen Timer (0 = unverändert, 2 = Abweichung):

```bash
sudo panelctl integrity demo                    # Release, Manifest, neu/geändert/fehlt
sudo panelctl integrity demo >/dev/null || notify-admin.sh "Release demo geändert"
```

Der ganze Host kommt aus dem Backup zurück — erst der Plan (nur lesen, Exit 2 wenn
ein Teil fehlt), dann das Einspielen:

```bash
sudo panelctl restore-host --dir /var/backups/kodimans-panel        # Trockenlauf
sudo panelctl restore-host --dir /var/backups/kodimans-panel --with-www --apply --yes
sudo systemctl restart panel-web paneld && sudo panelctl doctor
```

`--apply` ohne `--yes` bricht ab, bevor etwas geschrieben wird; der bisherige
Stand (Datenbank, `/etc/paneld`, `/etc/kodimans`, Site-Dateien) liegt danach als
`vor-restore-<unix>.tgz` im Backup-Verzeichnis. Eine einzelne verstellte Site
braucht das nicht: `/sites/{slug}/changes` zeigt ihre Änderungen und holt einen
früheren Stand mit einem Klick zurück.

Dieselben Update-Aufrufe wie die Seite `/update` gehen auch ohne Browser:

```bash
sudo panelctl update status                    # installiert -> angeboten, je Ziel
sudo panelctl update start panel               # abgekoppelt (systemd-run)
sudo panelctl update start docker
sudo panelctl update refresh                   # nur `apt-get update`, ohne Installation
journalctl -u kodimans-update-panel -f         # mitlesen, ohne die Seite offen zu haben
```

`update start` antwortet, sobald die Unit angelegt ist — nicht, wenn apt fertig
ist. Bei einem Panel-Upgrade startet `paneld` neu; die Unit läuft in
`system.slice` weiter und schreibt ihr Ergebnis ins Journal.

Die Spalte „Verfügbar“ kommt aus dem Paketindex, den `apt-get update` zuletzt
geschrieben hat. Jeder Update-Lauf frischt ihn als `ExecStartPre` selbst auf;
`update refresh` (bzw. „Index aktualisieren“ auf `/update`) tut genau das allein —
für den Fall, dass ein frisch veröffentlichtes Paket sonst gar nicht erst
angeboten würde.

Container lassen sich ebenfalls ohne Browser ansehen, anlegen und aufräumen:

```bash
sudo panelctl docker list                       # Zustand, Image, Allowlist-Hinweis
sudo panelctl docker inventory                  # Auslastung, Volumes, Netzwerke (wie /docker)
sudo panelctl docker create --template nginx    # Name wird abgeleitet (shop-nginx-1)
sudo panelctl docker create --template nginx --name web-1   # aus docker_templates
sudo panelctl docker remove 3ce584024912        # Kurz-ID aus `docker list`, nur gestoppt
sudo panelctl docker images                     # was der Daemon geladen hat
sudo panelctl docker pull nginx:alpine          # im eigenen systemd-Lauf
sudo panelctl docker rmi nginx:1.26             # nur, wenn kein Container es nutzt
sudo panelctl docker df                         # Speicherbelegung (wie die Karte)
sudo panelctl docker daemon                     # daemon.json: Spiegel, Log-Rotation, cgroup
```

`inventory` liest nur: `docker stats --no-stream` (CPU und RAM je laufendem
Container), `docker volume ls` und `docker network ls` — dieselben Zeilen, die
`/docker` als Spalte „Auslastung“ und als Karte „Volumes und Netzwerke“ zeigt.
`df` druckt die Zeilen der Karte „Speicherbelegung“, `daemon` den Zustand der
`daemon.json` (nur lesend: Speichern startet den Daemon und damit alle Container
neu, deshalb steht die Warnung auf `/docker/daemon`). Gut für eine SSH-Sitzung
ohne Tunnel; `volume rm`, `prune`, `system prune` und ein Schreibzugriff auf
`daemon.json` bleiben der Shell bzw. der Seite vorbehalten.

Ein Container entsteht nur aus einer Vorlage — kein `--image`, keine Ports,
kein `-v` auf der Kommandozeile. Wer ein anderes Image braucht, ergänzt eine
Vorlage und startet `paneld` neu; das ist derselbe Weg wie im Browser, nur ohne
Sitzung. Der Katalog des Panels (nginx, redis, adminer, whoami) ist ohne
`panel.toml`-Eintrag da; fehlt `docker_allowed_prefixes`, sagt `/docker`,
warum kein Knopf erscheint. Ein Pull antwortet sofort und nennt die Unit
(`journalctl -u kodimans-docker-pull-nginx-alpine` zeigt den Fortschritt).

Dasselbe für Compose-Stapel aus `docker_stacks`:

```bash
sudo panelctl docker compose list               # Datei, Dienste, laufende Container
sudo panelctl docker compose up shop            # `docker compose up -d`, abgekoppelt
sudo panelctl docker compose down shop          # Volumes bleiben
```

Die `docker-compose.yml` schreibt `paneld` unter
`<root>/compose/<name>/docker-compose.yml`; sie kommt nicht aus dem Browser,
weil jede Zeile eines freien YAML-Dokuments (`privileged`,
`network_mode: host`, Bind-Mounts) ein Weg zu root wäre.

Dasselbe für die Dienste aus `/services` (der Katalog bleibt im Daemon — ein
falscher Unit-Name wird dort abgelehnt, nicht hier):

```bash
sudo panelctl service list
sudo panelctl service restart docker.service
```

Der Wizard erscheint nur, solange kein Benutzer existiert (`/setup` leitet sonst
auf `/login`). Passwortregel: mindestens 12 Zeichen, kein Benutzername im
Passwort, keine Standardpasswörter. Sessions laufen nach 12 Stunden ab.

Unter **Konto** (`/account`) änderst du dein Passwort und siehst alle aktiven
Sitzungen (IP, Gerät, Ablauf) — „Alle anderen Sitzungen abmelden“ beendet alle
anderen Browser. Admins legen unter **Benutzer** (`/users`) Konten an, ändern
Rollen (`admin`, `operator`, `viewer`) und löschen Konten; der letzte Admin
bleibt geschützt.

`demo.example.com` löst nicht öffentlich auf — der Test mit `-H Host:` zeigt,
dass der Vhost korrekt antwortet. Für einen echten Browser-Test einen Eintrag
in `/etc/hosts` auf `127.0.0.1 demo.example.com` setzen.

TLS, selbstsigniert (Browser zeigen eine Warnung):

```bash
./target/release/panelctl site apply --name "Shop" --domain shop.example.com --tls self_signed
curl -k -H 'Host: shop.example.com' https://127.0.0.1:8443/
```

Let's Encrypt (ACME http-01):

```toml
# panel.toml
acme_email = "admin@example.com"                 # schaltet ACME ein (Pflicht)
# acme_directory = "https://acme-staging-v02.api.letsencrypt.org/directory"  # Staging
# CAs mit External Account Binding (ZeroSSL, Google Trust Services): beide
# Zeilen genau so, wie die CA sie ausgibt — oder keine von beiden.
# acme_eab_kid = "kid-von-der-ca"
# acme_eab_hmac = "base64url-schluessel-von-der-ca"
```

Unter **Zertifikate** können Administratoren eine oder mehrere E-Mail-Adressen
mit Kommas trennen und über **Adressen speichern** hinterlegen. Die Adressen
gelten für alle Zertifikate des gemeinsamen ACME-Kontos. Bei der ersten
Registrierung übermittelt das Panel sie automatisch. Für ein bestehendes Konto
nach dem Speichern **Konto aktualisieren** wählen. Falls die Zertifizierungsstelle
die Änderung ablehnt, bleiben die Adressen lokal gespeichert.

Kontaktadressen und Directory-URL lassen sich auch im Panel unter **Einstellungen**
eintragen (nur Administratoren); `paneld` übernimmt sie nach dem Speichern ohne
Neustart. External Account Binding bleibt der Datei vorbehalten — der HMAC ist ein
Geheimnis und gehört nicht in ein Formular.

```bash
./target/release/panelctl site apply --name Shop --domain shop.example.com --tls acme
```

Voraussetzungen: Die Domain löst öffentlich auf Port 80 auf diesen Host auf, und
`paneld` darf ausgehend HTTPS zum CA sprechen. Der Daemon legt für die
Validierung kurz einen HTTP-Vhost an, der ausschließlich
`/.well-known/acme-challenge/` beantwortet; schlägt die Bestellung fehl, wird die
vorherige Konfiguration wiederhergestellt. Zertifikat, Key und die
Domain-Metadaten (`acme.json`) liegen unter `<root>/certs/<slug>/`, das
Panel-Konto unter `<root>/certs/acme-account.json` (`0600`).

`paneld` prüft beim Start und danach alle sechs Stunden, ob ein Zertifikat in
weniger als 30 Tagen abläuft, und erneuert es im Hintergrund. Erneuerung nutzt
den laufenden Vhost und unterbricht die Site nicht. Ein Fehlversuch wird nicht
im nächsten Takt wiederholt, sondern nach 12 h, 24 h, 48 h und dann alle 72 h —
so läuft ein DNS- oder Port-80-Fehler nicht ins Rate-Limit des CA. Zum
Ausprobieren ohne Rate-Limit-Risiko `acme_directory` auf die Staging-URL setzen
(Zertifikate sind dort nicht vertrauenswürdig). Ohne `acme_email` ist ACME aus; das Dashboard
zeigt dann eine Warnung und `tls = acme` wird mit `acme_not_configured`
abgelehnt. Wird die Adresse später auf **Einstellungen** nachgetragen, läuft die
Erneuerung sofort mit — bereits registrierte CA-Konten behalten allerdings die
Adresse, mit der sie angelegt wurden (`<root>/certs/acme-account.json`). Damit
die neue Adresse auch dort ankommt, hat **Einstellungen** unter dem Formular den
Knopf **Konto aktualisieren**: er schickt die Adresse aus `panel.toml` per
RFC-8555-`POST` an das bestehende Konto (getrennt vom Speichern, damit ein
Speichern nicht an der Erreichbarkeit der CA hängt). Gehört das gespeicherte
Konto zu einer anderen Directory als der eingestellten — etwa staging, während
Produktion konfiguriert ist —, lehnt der Daemon ab und nennt beide URLs; dann
muss `<root>/certs/acme-account.json` weg, und die nächste Ausstellung legt ein
Konto bei der eingestellten CA an. Ohne Kontodatei meldet die Seite „gibt es noch
kein Konto“. Der Vorgang steht als `acme_account_update` im Audit-Log.

### Wildcards: dns-01 statt http-01

Eine Wildcard-Domain (`*.example.com`) kann keine Zertifizierungsstelle über
HTTP prüfen — es gibt keinen Host, der `/.well-known/acme-challenge/…`
ausliefert. Dafür gibt es dns-01: ein TXT-Record unter
`_acme-challenge.example.com`. Ohne Zugangsdaten für die DNS-Zone läuft die
Challenge in zwei Schritten, und der Record kommt von Hand:

1. Site mit `*.example.com` und `tls = acme` speichern. Der Daemon lehnt den
   Vhost mit `acme_dns01` ab — ohne Paar gäbe es nichts zu liefern — und nennt den
   Weg. Im Browser legt die Oberfläche die Zeile als `ausstehend` an und startet
   den Auftrag selbst; auf der Seite **Zertifikat**
   (`/sites/<slug>/certificate`) stehen dann die Records. Auf der Kommandozeile
   zwei Schritte:

   ```bash
   ./target/release/panelctl site apply --name Shop --domain '*.example.com' --tls acme
   #   → error: Wildcard-Domains werden über DNS bestätigt …
   ./target/release/panelctl site dns-start shop --domain '*.example.com'
   #   → dns-01 order open for `shop`
   #     _acme-challenge.example.com IN TXT "9Xr1…"
   ```
2. Records in der Zone eintragen (Typ TXT). `*.example.com` und `example.com`
   im selben Zertifikat teilen sich den Namen `_acme-challenge.example.com`, aber
   mit **zwei verschiedenen Werten**: beide bleiben nebeneinander stehen.
3. Abschließen. Der Daemon setzt den Auftrag fort, vergleicht die Werte mit den
   gezeigten (`acme-pending.json`), lässt die CA validieren und schreibt
   `<root>/certs/<slug>/{fullchain,privkey}.pem`. Den Vhost rendert danach
   derselbe Weg wie immer — im Browser automatisch, auf der Kommandozeile mit
   `panelctl site dns-finish shop` und dem abschließenden `panelctl site apply`.
   Die Records dürfen anschließend weg.

Ein Fehlversuch ist harmlos: solange die Zone nicht überall verteilt ist, sagt
die CA das, die Seite bleibt mit den Records stehen, und derselbe Knopf startet
einen neuen Versuch.

#### Automatisch: `[dns]` in `panel.toml`

Steht ein Anbieter in der Konfiguration, setzt das Panel die Records selbst und
schließt den Auftrag im selben Lauf ab — der zweite Schritt entfällt, und die
Erneuerung läuft wie bei http-01 im Hintergrund. Heute gibt es Cloudflare:

```toml
[dns]
provider = "cloudflare"   # optional, das ist der Standard
token = "…"               # Zone:Read und DNS:Edit, auf die Zonen begrenzt
# zone = "example.com"    # nur nötig, wenn der Name nicht passt
```

Der Token steht in `panel.toml` — derselbe Rechte-Rahmen wie das ACME-Konto
(`0600`, geprüft vom Härtungs-Check). Ohne `zone` sucht das Panel die Zone vom
Record-Namen abwärts (`_acme-challenge.www.example.com` → `www.example.com`,
dann `example.com`); eine delegierte `_acme-challenge`-Subzone braucht `zone`
ausdrücklich. Was das Panel setzt, räumt es auch wieder ab — ebenso, wenn die
Validierung scheitert. Eine Änderung an `[dns]` greift nach einem Neustart von
`paneld`.

Das gilt auch beim **Anlegen**: eine Wildcard-Site mit `[dns]` bekommt Paar
**und** Vhost im selben Klick — der Daemon hätte einen TLS-Vhost ohne Paar
abgelehnt. Ohne Anbieter bleibt die Site `pending`, bis der Record steht und
„Prüfen und ausstellen“ gedrückt ist.

Den Live-Lauf gegen einen echten Token gibt es noch nicht (siehe
[`docs/OFFEN.md`](../OFFEN.md), Abschnitt 2); die Logik ist gegen einen
Fake-API-Client getestet.

**Ohne Anbieter, ehrlich gesagt:** ein so ausgestelltes Paar erneuert `paneld`
**nicht** automatisch — es kann den TXT-Record nicht setzen. `acme.json` merkt
sich `"challenge": "dns-01"`, die Erneuerungsschleife überspringt solche Sites
und legt stattdessen eine Warnung ab („bitte im Panel unter Zertifikat neu
ausstellen“); fällt die Restlaufzeit unter 30 Tage, erscheint auf der
Zertifikatsseite der Knopf **Auftrag starten**. Mit `[dns]` entfällt das:
`acme.json` merkt sich dann auch den Anbieter, und die Schleife erneuert selbst.
