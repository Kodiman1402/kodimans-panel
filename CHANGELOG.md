# Changelog

Alle nennenswerten Änderungen an Kodimans Server Panel. Format nach
[Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionierung nach
[SemVer](https://semver.org/lang/de/).

## [0.4.10] - 17.12.2026

- Unter **Zertifikate** können Administratoren mehrere E-Mail-Adressen für das gemeinsame ACME-Konto speichern und an die Zertifizierungsstelle übermitteln.

## [0.4.9] - 16.12.2026

* Ko-fi, Webseite, Telegram und das Handbuch sind in der Seitenleiste, bei der Anmeldung und bei der Ersteinrichtung als farbige Buttons mit Symbolen erreichbar. Jeder Link öffnet sich in einem neuen Tab.

## [0.4.8] - 16.12.2026

* Dockhand, Hermes und OpenClaw lassen sich über **Öffnen** per HTTPS im Heimnetz aufrufen. Der Zugang über SSH bleibt verfügbar.

## [0.4.7] - 16.12.2026

### Apps direkt im Panel installieren

Unter **Container → Weitere Anwendungen im Katalog → Installieren & einrichten** kannst du Dockhand, Hermes und OpenClaw auf AMD64 und ARM64 einrichten und starten. Das Panel verwaltet die Compose-Projekte und zeigt den Installationsstatus an.

* **Dockhand** richtet den Benutzer `admin` ein. Du entscheidest, ob du den Docker-Socket freigibst.
* **Hermes** startet Dashboard, Gateway und SSH-Sandbox gemeinsam. Telegram ist optional.
* **OpenClaw** unterstützt das Gateway-Passwort und die manuelle Gerätefreigabe.

Für die Einrichtung brauchst du Adminrechte, Docker mit Compose v2 und ein freigegebenes Docker-Präfix. Die Ports sind standardmäßig nur lokal erreichbar. Das Panel zeigt dir den passenden SSH-Befehl an.

## [0.4.6] - 16.12.2026

### Container-Logs und Katalog

* **Log** springt direkt zur Ausgabe oberhalb des Katalogs. Die Ansicht zeigt die letzten 100 Zeilen aus Standardausgabe und Fehlerausgabe, begrenzt auf 128 KiB. Leere Logs und Lesefehler sind getrennt erkennbar.
* **Dockhand, OpenClaw und Hermes** haben eigene Katalogkarten mit Docker-Hub-Links und Anleitungen. Admins können die Images für Linux auf AMD64 und ARM64 laden. Die Einrichtung erfolgt anschließend nach Herstelleranleitung. Für Hermes stehen Gateway, Dashboard und Sandbox separat bereit.
* **Docker Agent** führt zum Sandbox-Kit. **Docker Compose** verlinkt die Plugin-Installation und die Stapelverwaltung. Beide Werkzeuge haben eigene Systemvoraussetzungen.

## [0.4.5] - 16.12.2026

### Neu

* Unter Ko-fi führen zwei Buttons zur Webseite und zu Telegram. Alle drei
  Links öffnen sich in einem eigenen Tab oder Fenster. Die Buttons stehen
  auch bei Anmeldung und Ersteinrichtung zur Verfügung.
* Das Release enthält native Pakete für AMD64 und ARM64, darunter den
  Raspberry Pi 4 mit Ubuntu Server 24.04 in 64 Bit.

### Geändert

* Im Container-Katalog erklärt die nginx-Vorlage, dass der Container optional
  ist. Das Panel verwendet den bereits auf dem Server installierten nginx.
* Die README führt direkt zur Installation. Weitere Themen stehen im
  [Handbuch](https://github.com/Kodiman1402/kodimans-panel/tree/main/docs/handbuch).
* Beide Pakete verwenden `serde_json` 1.0.157.

## [0.4.4] - 6.12.2026

### Behoben

* **Die README im Paket nannte noch `0.4.2` als aktuellen Stand.** Beim Schnitt
  auf 0.4.3 war die Doku im Baum schon nachgezogen, das `.deb` aber nicht neu
  gebaut — im Feld las man also im Roadmap-Abschnitt der mitgelieferten
  `/usr/share/doc/kodimans-panel/README.md` den alten Satz, während die
  installierten Binaries `0.4.3` meldeten. Genau davor warnt `docs/RELEASE.md`
  („Was tatsächlich ausgeliefert wurde, war dieses Artefakt bisher nicht“): alle
  inhaltlichen Änderungen **vor** dem Paketbau committen. Dieser Schnitt holt es
  nach und bringt deshalb außer der Doku nichts mit — kein Code, keine Unit,
  keine Route.

### Geändert

* `docs/RELEASE.md` führt die 0.4.4 mit ihren Zahlen und die 0.4.3 als „Stand
  davor“, `README.md` und `docs/OFFEN.md` nennen 0.4.4, und die Checkliste hält
  den Lifecycle-Lauf 0.4.3 → 0.4.4 samt `verify-vm.sh` fest.

## [0.4.3] - 6.12.2026

### Neu

* **Das Panel trägt sein Maskottchen im Kopf der Seitenleiste** — direkt unter
  dem Namen, darunter der Spendenlink
  (`https://ko-fi.com/kodimanhimself`). Das Bild ist eine PNG-Konstante **im
  Binary** (`crates/panel-web/src/brand.rs`, `include_bytes!`), keine Datei
  neben dem Programm: eine vergessene Datei wäre sonst ein kaputtes Bild statt
  eines Compile-Fehlers, und das Paket bleibt eine Datei je Unit. Ausgeliefert
  wird es unter `/brand/icon.png`; dieselbe Adresse steht als Favicon im
  `<head>`. In schmalen Fenstern stehen Name, Bild und Link nebeneinander in
  der Kopfzeile.

### Geändert

* **Die CSP der Panel-Seiten nennt `img-src 'self'`.** Ohne diese Quelle
  blockiert `default-src 'none'` das Maskottchen; `'self'` hält Bilder bei der
  eigenen Herkunft — kein `data:`, kein fremder Host. Das Bild ist außerdem die
  einzige Antwort mit `Cache-Control: private, max-age=86400` statt `no-store`,
  weil seine Bytes sich nur mit einem neuen Build ändern (siehe
  `docs/SECURITY.md`, „Antwort-Header des Panels“).
* `/brand/` liegt außerhalb des Adressfilters und der 2FA-Pflicht: die Seiten,
  die dort erreichbar bleiben (Anmeldung, `/setup`, die Hinweisseite des
  Filters, die Erklärung zur Pflicht), tragen das Bild im Kopf, und eine
  Umleitung würde dort nur ein kaputtes Bild hinterlassen.

## [0.4.2] - 6.12.2026

### Behoben

* **Der Erstlauf scheiterte in Basisimages, weil die Vhost- und
  fail2ban-Vorlagen unter `/usr/share/doc` lagen.** `ubuntu-base` und die
  Docker-Basisimages blenden dieses Verzeichnis per
  `dpkg.cfg.d/excludes` (`path-exclude=/usr/share/doc/*`) aus; das Paket kam
  dort ohne `examples/` an, und `install.sh` brach im Schritt „nginx-Vhost“ mit
  `Fehler: Vorlage fehlt: … (Paket vollständig installiert?)` und Exit 3 ab —
  nachdem Repository und Paket schon installiert waren (gefunden im ersten
  Lauf auf einer frischen Ubuntu-24.04-Basis, 6.12.2026). Die Vorlagen liegen
  jetzt unter `/usr/share/kodimans-panel/examples/` (Betriebsmaterial, keine
  Doku), `install.sh` nimmt weiter den doc-Pfad, wenn ein Paket ≤ 0.4.1
  installiert ist, und die Meldung nennt die Ursache statt „Paket vollständig
  installiert?“. Den alten Pfad legt das Paket als relativen Symlink an; beim
  **Upgrade** von ≤ 0.4.1 kann dpkg ihn nicht anlegen, weil das Verzeichnis der
  alten Version beim Entpacken noch im Weg steht (auf der Test-VM gemessen:
  `dpkg -L` nennt den Symlink, auf der Platte blieb ein leeres Verzeichnis).
  `postinst` räumt deshalb ein leeres Verzeichnis weg und setzt den Symlink; ein
  gefülltes bleibt stehen und wird auf stderr gemeldet.
* **`paneld` startete auf einem frischen Basisimage nicht
  (`status=226/NAMESPACE`).** Die Unit listete `/etc/mysql`, `/var/log/mysql`,
  `/etc/php` und `/etc/ufw` in `ReadWritePaths` ohne führendes `-`; fehlt ein
  Pfad, bricht systemd den Start mit `Failed to set up mount namespacing: …:
  No such file or directory` ab. Auf der Test-VM existierten alle vier, im
  `ubuntu-base`-Image keiner. Alle vier tragen jetzt `-` („Eintrag ignorieren,
  wenn der Pfad fehlt"), und `smoke-test.sh` prüft jeden Eintrag ohne `-` gegen
  das Dateisystem.

### Geändert

* `docs/INSTALL-UBUNTU.md` nennt für Vhost- und fail2ban-Vorlagen den neuen
  Pfad (`/usr/share/kodimans-panel/examples/`); der Hinweis auf den Symlink
  steht am Vorlagen-Absatz.
* `smoke-test.sh` prüft die Vorlagen (neuer Pfad vorhanden, alter Pfad löst
  auf) — ein Paket im alten Layout fällt damit im Test auf, nicht erst im
  Erstlauf.

## [0.4.1] - 6.12.2026

### Hinzugefügt

* **Ein-Befehl-Installation (`packaging/install.sh`).** Ein Skript für
  Betreiber, nicht für den Bau: es prüft das System (root, systemd,
  Ubuntu ≥ 24.04, `amd64`, Terminal), erfragt Erreichbarkeit (HTTP, Let's
  Encrypt, eigenes Zertifikat), Zusatzpakete (PHP-FPM, MariaDB, Docker,
  fail2ban), Firewall, Timer und Zeitzone, zeigt eine Zusammenfassung und
  arbeitet dann ab: Grundpakete, Repository (der Archivschlüssel wird bei jedem
  Lauf geladen und sein Fingerprint verglichen — auch wenn schon einer liegt;
  erst nach dem Vergleich wird Keyring und Sources-Datei geschrieben, ein
  anderer Schlüssel bricht also ab, ohne eine Spur zu hinterlassen),
  `kodimans-panel`
  mit `--force-confold`, Zusatzpakete, `acme_email` in der Conffile, nginx-Vhost
  aus der Paketvorlage mit `nginx -t` und automatischem Rückroll auf die
  Sicherung, Let's Encrypt per certbot inklusive Erneuerungs-Hook nach
  `/etc/kodimans-panel/tls`, ufw-Regeln (OpenSSH zuerst), Timer, Zeitzone und
  zum Schluss `panelctl doctor` plus `/healthz` auf 8443 und über den Proxy.
  Drei Dinge sind Absicht: **kein Konto, kein Passwort** (das erste entsteht im
  Browser unter `/setup`), `--dry-run` schreibt wirklich nichts (geprüft über
  ein Tar-Manifest von `/etc/kodimans`, `/etc/nginx/sites-*`,
  `/etc/letsencrypt/renewal-hooks`, `/etc/apt/sources.list.d`,
  `/usr/share/keyrings` samt ufw-Regeln, Zeitzone und Timer-Zustand vor und
  nach dem Lauf), und ein **angepasster** Vhost wird nicht stillschweigend
  ersetzt — er wird gesichert und nur nach Rückfrage oder mit
  `--replace-vhost` ausgetauscht. Ohne Terminal (Pipe, `cron`) endet der Lauf
  mit Exit-Code 2, bevor der erste Schreibzugriff passiert; die Fragen kommen
  aus `/dev/tty`, sonst gilt `--yes`. Ausgeliefert wird die Datei mit dem
  Repository (`build-repo.sh` kopiert sie in die Wurzel), damit die
  Ein-Zeilen-Installation von derselben Herkunft kommt wie der Schlüssel, den
  sie prüft.

### Geändert

* **`panelctl account password` setzt kein Passwort mehr nebenbei.** Ein Reset
  hebt alle Sitzungen des Kontos auf und sperrt aus, wer das alte Passwort
  kennt — am Terminal fragt der Befehl deshalb vorher (`Type yes to continue`),
  und in einem Skript oder einer Pipe verweigert er ohne `--yes` (`-y`). Die
  Rückfrage steht **vor** der Passworteingabe und **vor** jedem Schreibzugriff;
  ein unbekannter Kontoname läuft weiter in die bisherige Meldung. Anlass: am
  6.12.2026 setzte ein Abnahmelauf das Passwort des Betreiberkontos zurück,
  statt danach zu fragen. Die Tests decken die Wahrheitstabelle
  (`confirmation()`) und die anerkannten Antworten ab.

## [0.4.0] - 6.12.2026

### Hinzugefügt

* **Papierkorb für Dateien.** Löschen ist auf `/sites/{slug}/files` kein
  endgültiger Schnitt mehr: der Daemon verschiebt die Datei, den Link oder das
  *leere* Verzeichnis nach `<site_root>/.trash/<tag>/<seq>/<pfad>` — neben
  `releases/`, also außerhalb des Docroots, wo nginx nichts ausliefert und ein
  Deploy nichts anfasst. Den Ursprungspfad merkt sich `<tag>/<seq>.path`, weil
  der Baum im Papierkorb nur den Namen trägt. Die neue Seite
  `/sites/{slug}/files/trash` listet die Einträge (Pfad, Typ, Größe, Tag) und
  stellt sie mit einem Klick wieder her; ist der alte Pfad inzwischen wieder
  belegt, lehnt der Daemon ab, statt die neue Datei zu überschreiben. Nach
  `TRASH_KEEP_DAYS` (14) Tagen räumt der Pruner auf, der beim nächsten Löschen
  mitläuft. Rekursiv gelöscht wird weiterhin nichts: ein nicht-leeres
  Verzeichnis bleibt ein Fehler, vor **und** nach dem Verschieben geprüft (ein
  Deploy kann in der Zwischenzeit hineinschreiben). Audit: `file_trash`,
  `file_restore`.
* **`rlimit`/OOM-Blick auf die Prozessliste.** `/system` zeigt je Prozess das
  harte Limit für offene Dateien und Prozesse (`Max open files`,
  `Max processes` aus `/proc/<pid>/limits`, `unbegrenzt` für `unlimited`) und
  den `oom_score` (`/proc/<pid>/oom_score`, `0–1000`): steigt der Speicherdruck,
  beendet der Kernel zuerst die Zeile mit dem höheren Wert. Gelesen wird erst
  nach dem Sortieren und Kürzen, also höchstens für die 200 gezeigten Zeilen.
  Ein Strich heißt „nicht lesbar“ (der Prozess ist inzwischen weg), nicht „0“.
* **Der Lifecycle-Test prüft ein Panel-Zertifikat über den Purge hinweg.** Er
  legt ein selbstsigniertes Zertifikat unter `/etc/paneld/ssl/<slug>` an, hängt
  einen Loopback-`server`-Block mit `ssl_certificate` an den Vhost und prüft
  nach `apt-get purge` dreierlei: `/etc/paneld/ssl` ist noch da, `nginx -t`
  läuft weiter (es parst und **lädt** die Datei, die der Vhost nennt) und das
  apt-Protokoll nennt den Grund für das liegen gebliebene Verzeichnis. Ohne
  `openssl` überspringt er den Teil mit einem Hinweis.

### Behoben

* **`apt purge` nahm die TLS-Zertifikate mit und brach damit die Website.**
  Der Purge ließ `/var/www` und `/etc/nginx` bewusst stehen, entfernte aber
  `/etc/paneld` samt `ssl/` — ein Vhost mit ACME- oder importiertem Zertifikat
  scheiterte danach an `nginx -t` („cannot load certificate … fullchain.pem“),
  spätestens beim nächsten Reload stand die Site. `postrm` prüft jetzt, ob ein
  Vhost unter `/etc/nginx` noch `/etc/paneld/ssl` nennt: dann bleibt genau
  dieses Verzeichnis stehen, der Rest geht, und stderr sagt, warum und wie man
  es loswird (`rm -rf /etc/paneld`, sobald der Vhost es nicht mehr nennt).
  Ohne Zertifikat aus dem Panel bleibt es beim bisherigen Verhalten. Gefunden
  am 5.12.2026 beim Lauf gegen das 0.3.8-Paket, behoben nach 0.3.9.

### Geändert

* **`Request::SiteFileDelete` heißt `SiteFileTrash`.** Ein Request, der
  „delete“ heißt und in den Papierkorb verschiebt, wäre eine Falle für den
  nächsten Leser. `panel-web` und `paneld` werden von dpkg zusammen ersetzt,
  ein gemischter Betrieb entsteht dabei nicht; die neuen Felder an
  `ProcessEntry` tragen `serde(default)`, damit ein Frame aus der
  Upgrade-Sekunde weiter lesbar bleibt. Neu sind `SiteFileTrashList` und
  `SiteFileRestore` sowie `Response::FileTrash`.
* **Die Lösch-Beschriftung sagt, was passiert.** Der Hinweis unter dem
  Dateibrowser nennt den Papierkorb und die 14 Tage; die Seite `/system`
  erklärt die Spalten `Limits` und `OOM` unter der Tabelle.

## [0.3.9] - 6.12.2026

### Hinzugefügt

* **`packaging/proxmox/acceptance-wave18.sh` fährt die Abnahme der
  Restore-Probe.** Lauf über die CLI samt Bericht, beide Journal-Zeilen, die
  Prüfsummen-Gegenprobe mit einem synthetischen Release, der fehlende
  `.db`-Teil und ein sauberer Lauf am Ende — 17 Prüfungen, was Handarbeit
  braucht (busy, Alter, Knopf, `/audit`) steht als `todo`. Für die Gegenproben
  legt das Skript die neueste `www-*.tgz` und alle `panel-*.db` beiseite und
  holt sie per `EXIT`-Trap zurück, auch wenn ein Fehlschlag den Lauf beendet.
* **Jeder Start der Restore-Probe steht im Journal.** `panelctl backup-probe
  --run` und der Knopf auf `/backups` protokollierten nur das Ergebnis; die
  Zeile `restore probe started` schrieb allein der wöchentliche Loop. Jetzt
  schreibt `backups::probe_start` sie für jeden Start (mit dem geprüften
  Verzeichnis), sodass `journalctl -u paneld` auch bei einem großen Archiv
  zeigt, dass gerade geprüft wird — genau das verlangt die Abnahme
  ([`docs/ROADMAP.md`](docs/ROADMAP.md) § „Welle 18“, am 6.12.2026 gefahren;
  damals `docs/OFFEN.md` §2).

### Behoben

* **Die Restore-Probe hielt jedes echte Backup für einen Angriff.** `tar -C … .`
  schreibt für jedes Verzeichnis einen eigenen Eintrag — `./`, `paneld/`,
  `paneld/ssl/`, `nginx/sites-available/` —, und `clean_name` wies jeden Namen
  ab, der leer ist oder auf `/` endet: also **jedes** von `panel-backup`
  erzeugte Archiv. Auf der Test-VM stand `backup-probe.json` deshalb seit dem
  5.12.2026 auf `ok: false` mit vier „unsicherer Pfad“-Zeilen, `sites: 0`,
  `releases: 0`, und der wöchentliche Loop verschickte den Alarm
  `backup-probe`; die Abnahme (heute [`docs/ROADMAP.md`](docs/ROADMAP.md)
  § „Welle 18“, damals `docs/OFFEN.md` §2: „vier
  Zeilen `ok`, danach `passed“) war so nicht erreichbar. Gefunden am 6.12.2026
  mit `verify-waves.sh`, also **nach** dem Release — der Unit-Test hatte die
  Lücke nicht, weil seine Fixtures nur Datei- und Symlink-Einträge schrieben
  und `tar` beim Packen die Verzeichnisse selbst hinzufügt. `clean_name`
  bekommt jetzt den Eintragstyp: für ein Verzeichnis ist das leere Ergebnis die
  Archivwurzel `./`, ein abschließender `/` fällt weg; `..`, absolute Namen und
  leere Teile bleiben abgelehnt, auch für Verzeichnisse, und für eine Datei
  bleibt ein Name mit `/` am Ende ungültig. Die Fixtures schreiben die
  Verzeichniseinträge jetzt mit, ein Test baut einen ausbrechenden
  Verzeichniseintrag von Hand; ohne den Fix sind drei Tests rot. Gegen die
  echten Archive der Test-VM vom 6.12.2026 (`nginx-sites`, `paneld-etc`, `www`
  und `panel-*.db`) meldet die Probe danach vier Mal `Ok`.
* **Der CI-Job `deb package + smoke test` scheiterte an shellcheck 0.9.** Er
  prüft `packaging/proxmox/*.sh` mit dem shellcheck aus Ubuntu 24.04 (0.9),
  lokal stand 0.11, und die beiden sind sich über `cleanup()` in
  `acceptance-wave18.sh` uneinig: 0.9 kann dem `trap` nicht folgen und meldet
  den Rumpf als unerreichbar (SC2317), 0.11 sieht die Referenz und meldet nur
  die ungenutzte Funktion (SC2329). Die Zeile schaltet jetzt beide ab
  (`# shellcheck disable=SC2317,SC2329`), damit das Skript mit beiden
  Versionen grün ist; der Tag `v0.3.9` war mit dem ersten Lauf rot und wurde
  nach dem Fix neu gesetzt.

## [0.3.8] - 5.12.2026

### Hinzugefügt

* **Engine-Wahl je Site (MariaDB oder PostgreSQL).** Bis hierher war die Engine
  eine Eigenschaft der *Seite*, nicht der Site: `site_databases` hing am Slug,
  `pg_databases` an nichts. Neu trägt jede Site ein Feld **„Datenbank-Engine“**
  (`migrations/0016`: `sites.database_engine`, Vorgabe `mariadb`), das im
  Site-Formular steht, mit jedem Speichern als `SiteSpec::database_engine` zum
  Daemon reist und im Änderungsverlauf landet (der Vhost bleibt unberührt —
  nginx kennt keine Datenbanken). „Datenbank anlegen“ auf `/databases` fragt die
  Engine der Site und geht den passenden Weg: MariaDB wie bisher
  (`DatabaseCreate`), PostgreSQL über das neue
  `Request::PostgresCreateForSite` — der Daemon leitet `site_<stamm>` und
  `s_<stamm>` aus dem Slug ab und verlangt ein Site-Verzeichnis (die
  Spiegelung von `database::resolve`), die Zeile in `pg_databases` merkt sich
  die Site (`site_id`, `ON DELETE SET NULL`, damit eine gelöschte Site keine
  Datenbank versteckt, die noch auf dem Cluster liegt), und die PostgreSQL-Seite
  zeigt sie samt Link; das Audit schreibt `postgres_site_create`. Ein Wechsel
  verschiebt **keine** Daten: die alte Datenbank bleibt samt Zeile stehen
  (Passwort, Dump, Restore, Löschen funktionieren weiter), der Weg hinüber ist
  ein Dump und ein Restore — für beide Engines vorhanden. Die JSON-API v1 nennt
  die Engine als zusätzliches Feld `database_engine`. 1 Test in `panel-core`,
  1 im Protokoll, 2 im Daemon, 4 in `panel-web`; die VM-Abnahme steht in
  [`docs/OFFEN.md`](docs/OFFEN.md) §2.
* **PostgreSQL-Restore.** Der Rückweg zu `pg_dump` war bisher die Shell:
  herunterladen ging, einspielen nicht. Auf `/databases/postgres/detail` lädt
  jetzt ein Formular einen Dump (bis 64 MiB) hoch; der Daemon nimmt **vorher**
  eine Sicherung (`<dumps>/site_<stamm>-sicherung-<unix>.sql`, `create_new` und
  `0600`) und spielt nur ein, wenn diese Sicherung gelungen ist — scheitert sie,
  ist „nichts geändert“ die Wahrheit. Eingespielt wird über `psql` mit dem Skript
  auf **stdin** (`COPY … FROM stdin` braucht den Strom, `ON_ERROR_STOP=1` macht
  aus dem ersten Fehler einen Exit-Code), und `pgsql::check_script_file` lehnt
  vorher die `psql`-Befehle ab, die als Systembenutzer `postgres` Dateien oder die
  Shell anfassen (`\!`, `\copy`, `\i`, `\o`, `\w`, `\e`, …) — `\.`, `\restrict`
  und alles, was `pg_dump` wirklich schreibt, bleibt erlaubt. Der Name der
  Sicherung steht in der Fehlermeldung auf der Seite, im Audit-Detail
  (`postgres_restore`) und im Journal. Damit gibt es den Upload für Dumps, die zu
  **keiner** Site gehören: `UploadBegin`/`UploadChunk` öffnen eine Staging-Datei
  ohne Slug (`Staged.slug` ist `Option<Slug>`), und die beiden Richtungen
  schließen sich aus — ein site-freier Upload lässt sich nicht als Release
  auspacken oder als MariaDB-Dump einspielen, ein Site-Upload nicht als
  PostgreSQL-Dump. 6 Tests in `panel-system`, 6 in `paneld`, 3 Route-Tests; die
  VM-Abnahme steht in [`docs/OFFEN.md`](docs/OFFEN.md) §2.
* **Schreibgeschützte JSON-API v1.** Wer ein Dashboard, ein Statusboard oder
  einen Cron-Job an das Panel hängen wollte, musste HTML parsen: die API-Tokens
  mit `Scope::Read` gab es seit Welle 19, benutzt wurden sie nur von
  `/api/diagnose`. Neu liefern `GET /api/v1/sites`, `GET /api/v1/monitoring`
  (mit demselben `?hours=`-Fenster wie die Seite) und `GET /api/v1/certificates`
  dasselbe JSON, das die Oberfläche rendert — `MetricsReport` und
  `CertificateListReport` unverändert durchgereicht, die Site-Liste aus der
  Datenbank plus `enabled`/`reachable` aus der Sicht des Daemons. Eine Regel gilt
  für alle Maschinen-Endpunkte (`allow_read`): Sitzung oder Bearer-Token mit
  `read`, sonst `401`, bei falschem Scope `403` — beides als `{"error": …}` mit
  `application/json` und `no-store`, nie als Loginseite. Adressfilter und
  2FA-Pflicht antworten auf `/api/` ebenfalls in JSON statt mit einem Redirect,
  den kein Skript befolgen kann. Schreiben bleibt ausdrücklich draußen: kein
  `POST` unter `/api/v1/`, damit CSRF, Audit und `write`-Scope nicht ein zweites
  Mal entworfen werden müssen. Ein gestoppter Daemon leert die Site-Liste nicht —
  `enabled`/`reachable` werden dann `null` („nicht bekannt“ statt „nein“), und
  was nur der Daemon weiß, antwortet `503` mit einem Satz. Sieben Route-Tests;
  die VM-Abnahme steht in [`OFFEN.md`](docs/OFFEN.md), Abschnitt 2, und läuft
  mit `packaging/proxmox/verify-waves.sh --api … --token …`.

* **Certificate-Transparency-Monitor.** Jedes öffentlich vertraute Zertifikat
  landet in einem CT-Log; ein Name dort, den niemand hier bestellt hat, ist der
  früheste Hinweis auf eine falsch delegierte Domain. Neu fragt `paneld` einmal
  am Tag `crt.sh` für jede Domain der eigenen Zertifikate (`panel_system::ct`,
  `?q=<domain>&output=json`, 30 s Zeitlimit, eigener `user-agent`) und legt den
  Bericht als `<root>/ct.json` (`0600`, atomar) ab — die Seite liest nur diese
  Datei, nie das Netz. Weil `crt.sh` `q=` als **Teilstring** sucht
  (`example.com` liefert auch `notexample.com`), wird jeder Eintrag lokal gegen
  den gefragten Namen gefiltert; „fremd“ heißt: ein Host aus einem Eintrag, den
  das eigene Zertifikat nicht bedient. Ein Wildcard deckt dabei genau eine Ebene
  (`*.example.com` deckt `shop.example.com`, nicht `example.com`), sodass auch
  ein fremdes Wildcard auf der eigenen Domain auffällt. Die Karte
  „Certificate Transparency“ auf `/certificates` nennt Datum, Trefferzahl,
  Aussteller und Befund; ein Alarm `ct:<domain>` erscheint bei fremden Namen und
  erlischt, wenn sie verschwinden. `ct_monitor` in `panel.toml` (Default `true`)
  schaltet jede Abfrage ab — dann startet kein Loop und es gibt keine Karte.
  Ohne Netz bleibt der letzte Bericht mit seinem Datum stehen; „nicht geprüft“
  und „geprüft, nichts da“ sind zwei verschiedene Sätze.
* **Zweiter Faktor als Pflicht für Admin-Konten.** TOTP, Wiederherstellungscodes
  und der Härtungs-Check `admin_2fa` gab es seit Welle 8 — erzwungen war nichts,
  ein Admin mit Passwort allein kam überall hin. Neu macht
  `require_2fa_for_admins = true` in `panel.toml` (Default `false`) den Faktor
  zur Bedingung: Ein `admin`-Konto ohne bestätigtes TOTP wird von der Middleware
  `two_factor_gate` auf **jeder** anderen Seite mit `303 /account` beantwortet
  (Bearer-Tokens mit `403`), offen bleiben nur `/account*` (dort steht die
  Einrichtung), `/login*`, `/logout`, `/setup` und `/healthz`. Die Middleware
  sitzt innen neben dem Adressfilter und erfasst deshalb auch die Leseseiten
  ohne Rollen-Guard (`/sites`, `/monitoring`, `/backups`). `two_factor_disable`
  antwortet mit `422` und Audit `totp_disable_failed`/`required by
  configuration`, solange die Pflicht gilt — sonst wäre sie ein POST davon
  entfernt, von derselben Sitzung aufgehoben zu werden, die sie schützt. Der
  Weg zurück (verlorenes Gerät) ist die Zeile in `panel.toml` plus
  `systemctl restart panel-web`. Operatoren und Leser sind nicht betroffen, und
  der Default bleibt aus: eine falsch gehende Uhr macht jeden TOTP-Code
  ungültig, ein aussperrender Default wäre schlimmer als das Risiko.
* **Verschlüsselte Remote-Kopien (`age`).** Die vier Teile in
  `/var/backups/kodimans-panel` enthalten die Sitzungstabelle, die
  Passwort-Hashes und die privaten Schlüssel aus `/etc/paneld`; `rclone`
  verschlüsselt den Transport, nicht das, was im Bucket liegen bleibt. Neu
  verschlüsselt `panel_system::backupage` **die Datei, die gerade hochgeht**:
  `age --encrypt --recipient <age1…>` schreibt nach
  `<backup>/.upload/<name>.age`, `rclone` lädt dieses Chiffrat hoch, danach wird
  es gelöscht — im Erfolgs- wie im Fehlerfall, denn es ist eine zweite Kopie
  derselben Geheimnisse. Das Staging liegt im Backup-Verzeichnis und nicht in
  `/tmp` (ein `www-*.tgz` ist Gigabytes groß, `/tmp` ist meist ein tmpfs), und
  `backup::list` listet nur reguläre Dateien, die Unterebene erscheint also nie
  auf `/backups`. Der Empfänger steht als `[backup] age_recipient` in
  `panel.toml` — nur native `age1…`-Empfänger (62 Zeichen, bech32), geprüft in
  `Config::validate` **und** vor jedem Upload, weil ein fast richtiger Schlüssel
  in einen Schlüssel verschlüsselt, den niemand hat. Der private Schlüssel bleibt
  beim Betreiber; `age_identity` (nur für Downloads) macht aus `…age` wieder den
  Namen, den `SiteRestore` kennt. **Kein Rückfall auf Klartext:** fehlt `age`
  oder scheitert der Aufruf, wird nichts hochgeladen und der Grund steht in
  `note` neben dem `rclone`-Zustand. `is_backup_name` akzeptiert `…age`, damit
  die Aufbewahrung greift, und „lokal, aber nicht auf dem Ziel“ vergleicht mit
  und ohne Suffix. Ohne Identität bleibt ein Download verschlüsselt:
  `RemoteBackupReport.downloaded_encrypted`, Redirect
  `/backups/remote?ok=downloaded_locked` und ein Flash, der keinen Restore
  verspricht. Die lokalen Kopien bleiben Klartext — Restore-Probe,
  `panelctl restore-host` und der Download lesen sie. `/backups/remote` zeigt in
  der Ziel-Karte, ob die Kopien verschlüsselt liegen. Achtung beim Ablegen des
  Schlüssels: `paneld` hat `ProtectHome=yes` und sieht `/root` nicht —
  `/etc/paneld` mit `0600 root` geht.
* **Restore-Probe.** Ein Backup, das sich nicht zurückspielen lässt, ist keines —
  und bis zu dieser Änderung merkte man das erst an dem Tag, an dem man es
  brauchte. `panel_system::backupprobe` liest die vier Teile des jüngsten Laufs
  und **entpackt nichts**: jedes Archiv wird durch `gzip`+`tar` gestreamt und
  jeder Eintrag bis zum Ende gelesen (ein abgeschnittenes gzip oder tar fällt
  hier auf), Pfade mit `..` brechen die Prüfung ab. Die Datenbank-Kopie wird als
  SQLite-Datei geprüft — Kopf, Seitengröße und Seitenzahl gegen die Dateigröße,
  dazu `PRAGMA integrity_check`, wenn `sqlite3` installiert ist (fehlt es, sagt
  der Bericht das, statt „ok“ zu behaupten). Aus `www-*.tgz` liest der erste
  Durchlauf das Ziel von `<slug>/current` und die Manifeste, der zweite hasht
  die Dateien des **aktiven** Releases je Site gegen das Manifest aus
  `panel_system::integrity`; eine Site ohne Manifest zählt als übersprungen,
  nicht als geprüft. Grenzen: 200 000 Einträge, 1 GiB gehasht, 8 MiB je
  Manifest, 20 Befundzeilen. Der Bericht liegt in `<root>/backup-probe.json`
  (`0600`, atomar) — `paneld` öffnet `panel.db` nicht, dieselbe Bauform wie
  `<stats>/<slug>.quota`. Ein `flock` auf `<root>/backup-probe.lock` (vor dem
  Start genommen, ein zweiter Klick bekommt `busy`) hält zwei Läufe auseinander;
  der Loop startet wöchentlich und neustartfest (`at` im Bericht, nicht ein
  `sleep(7 Tage)`). Neu: `Request::BackupProbe`/`BackupProbeRun`,
  `Response::BackupProbe`/`BackupProbeStarted`, Karte „Restore-Probe“ auf
  `/backups` mit einer Zeile je Teil und `disabled`-Knopf während eines Laufs,
  `POST /backups/probe` (CSRF, `admin`/`operator`, Audit `backup_probe`),
  `panelctl backup-probe [--run]` (Exit 2 bei Befund, 1 wenn nie gelaufen) und
  der Alarm `backup-probe` (kritisch bei Befund, Warnung ab acht Tagen; ein
  leeres Verzeichnis bleibt bei `backup-missing`). Was die Probe nicht beweist:
  dass nginx die Konfiguration akzeptiert oder ein Paket installiert ist — sie
  beweist, dass die Bytes da, vollständig und seit dem Deploy unverändert sind.
* **Traffic-Kontingent je Site.** „Wie viel hat diese Site diesen Monat
  übertragen?“ war die einzige Frage, die `/sites/{slug}/stats` nicht beantworten
  konnte, und eine Site über ihrem Kontingent sagte es niemandem. Neu summiert
  `panel_system::stathistory::month` die gespeicherten Tage des
  **Kalendermonats** — nicht des Fensters, das am neuesten Tag hängt: ein
  Monatskontingent beginnt am Ersten bei null, und ein Ruhezustand im November
  darf nicht als Dezember-Traffic erscheinen. Der Report trägt ihn als
  `month`/`month_bytes`/`month_days`. Das Kontingent steht in `sites.quota_bytes`
  (Migration `0015_site_quota.sql`, `NULL` = unbegrenzt), wandert im Snapshot mit
  (`site_history.quota_bytes`, damit ein Revert aus Welle 14 es zurückbringt) und
  geht als `SiteSpec.quota_bytes` an den Daemon (Grenzen 1 MiB … 1 PiB in
  `SiteSpec::validate`, im Formular und im Daemon geprüft), der seine eigene
  Kopie in `<stats>/<slug>.quota` ablegt (`0600`, atomar; `0` und Unsinn heißen
  unbegrenzt) — dieselbe Bauform wie `/etc/cron.d`, weil `paneld` `panel.db`
  nicht öffnet. Die Verlaufsseite zeigt eine Karte „Kontingent <Monat>“ mit
  Prozentwert (grau, bernstein ab 80 %, rot ab 100 %, nie gekappt), „x von y“
  und der Zahl der gespeicherten Tage, dazu einen Hinweis, wenn Formular und
  Daemon-Kopie auseinanderlaufen; die Live-Statistik verlinkt bei gesetztem
  Kontingent auf den Verlauf. Im Formular steht das Feld **Traffic-Kontingent pro
  Monat (GiB)** (Komma oder Punkt, leer = unbegrenzt); gespeichert werden Bytes,
  und der Änderungsverlauf nennt die Zeile „Traffic-Kontingent: unbegrenzt →
  20.0 GiB pro Monat“. `paneld` meldet `quota:<slug>`: Warnung ab 80 %, kritisch
  ab 100 %, ein Topic je Site, damit der Monatsanfang genau eine Meldung aufhebt;
  eine unlesbare Historie schweigt (das ist ein Problem der Verlaufsseite, kein
  Alarm alle zehn Minuten). Die Drosselung über `bandwidth_kbps` ist bewusst
  nicht dabei — sie bleibt in `docs/OFFEN.md`.
* **Cron-Gesundheit je Job.** Ein Cron-Job, der seit Wochen scheitert, sah
  bisher aus wie einer, der läuft: die Seite zeigte die Datei, nicht das
  Ergebnis. Jetzt rendert `panel_system::cron` jede Site-Zeile als kleinen
  Wrapper — `flock -n` auf eine Sperrdatei je Job, davor
  `kodimans-start=<stamp>`, dahinter `kodimans-exit=<code> <stamp>` — und der
  Daemon liest daraus den Zustand: „ok · vor 4 Minuten“ (mit Dauer aus Start und
  Ende), „Exit 1 · vor 2 Stunden“, „läuft seit 6 Minuten“ (Start ohne Ende, Sperre
  gehalten) oder „abgebrochen“ (Start ohne Ende, Sperre frei — `SIGKILL`, OOM,
  Reboot). Der gleiche `flock` verhindert, dass sich ein langsamer Job stapelt;
  ein übersprungener Tick schreibt bewusst nichts, statt als Fehlschlag zu
  gelten. Neu auf der Seite: die Spalte **Letzter Lauf** (Farbe plus Wort),
  „Fehlschläge in Folge“ als Warnhinweis über der Tabelle und eine Spalte
  **Dauer** bei den letzten Läufen (`CronRunReport.started/duration_secs`,
  `CronListReport.states`). `paneld` meldet nach **zwei** Fehlschlägen in Folge
  `cron-failed:<slug>:<name>` über die eingerichteten Kanäle — ein Topic je Job,
  damit die Erholung genau eine Meldung aufhebt. Gelesen werden nur die letzten
  256 KiB des Logs; Dateien im alten Format liest `parse` weiter, der nächste
  Speichervorgang schreibt sie um. Der System-Cron (`/cron`) behält den
  einfachen Exit-Suffix.
* **Domain-Ampel und CAA-Präflight (`/sites/{slug}/check`).** Bisher merkte man
  eine Domain, die nicht auf den Host zeigt, erst an einer gescheiterten
  HTTP-01-Challenge, und einen `CAA`-Record, der die CA ausschließt, erst an
  „CAA record forbids“. Neu fragt `panel_system::domaincheck` selbst DNS — ein
  kleiner UDP-Client für `A`, `AAAA`, `CAA` und `MX` statt eines `dig`-Aufrufs,
  denn `dig` steckt in `bind9-dnsutils` und fehlt auf minimalen Hosts. Die Seite
  `/sites/{slug}/check` (Link in der Werkzeugzeile der Site und in der
  Zertifikatsliste) zeigt je Domain eine Ampel: **grün** (löst auf, kein CAA
  verbietet `letsencrypt.org`), **gelb** (etwas ließ sich nicht fragen — kein
  Fehler der Domain) oder **rot** (NXDOMAIN, keine Adresse, CAA verbietet oder
  ein unbekanntes Feld mit Critical-Flag), dazu die Records und die Zone, in der
  der CAA-Satz gefunden wurde. Dieselbe Prüfung läuft im Daemon **vor jeder
  ACME-Bestellung** (Formular, Projekt, API) und **vor jeder automatischen
  Erneuerung**; nur ein rotes Ergebnis verhindert sie — Gelb ist ein Hinweis,
  denn ohne Antwort des Resolvers weiß das Panel nichts. Ein Adressvergleich mit
  den Adressen des Hosts ist nur eine Notiz (hinter NAT/CDN normal).
* **Änderungsverlauf je Site mit „diesen Stand wiederherstellen“.** Bisher ließ
  sich eine verstellte Site-Einstellung nur durch Erinnern zurücknehmen; jetzt
  hält das Panel vor jedem Speichern den Zustand *davor* fest (Migration
  `0014_site_history`, `Db::snapshot_site`, 50 Zustände je Site). Die neue Seite
  `/sites/{slug}/changes` zeigt je Eintrag, wer wann gespeichert hat und was sich
  dadurch geändert hat — feldweise und in Worten („WebSocket: an → aus“,
  „Domains: + neu.example“, „Projekt: Node.js 20, Port 3000, …“), nicht als
  Textdiff über einen JSON-Blob. Der Knopf „Diesen Stand wiederherstellen“ geht
  denselben Weg wie das Formular (`SiteDraft::from_site` → `SiteApply` →
  `save_site`), schreibt vorher selbst einen Snapshot (Audit `site_revert`, bei
  Ablehnung `site_revert_failed`) und lässt Domains, die inzwischen einer anderen
  Site gehören, mit einem Hinweis stehen. Nicht im Snapshot: `status`,
  `docroot`, die Git-Zugangsdaten sowie PHP-Poolwerte, Cron-Jobs und Releases —
  Laufzeit bzw. Deploy-Konfiguration, für die es eigene Seiten gibt. Die
  Aufbewahrung ist bewusst ein Notizzettel, kein Archiv: dafür ist das Backup da.
* **`panelctl restore-host`: der ganze Host aus dem Backup.** Neu ist
  `panel_system::hostrestore` mit zwei Stufen: `plan` liest nur (pro Art die
  neueste Datei, SHA-256, Ziel; ein fehlender Teil macht den Plan unvollständig
  und den Exit-Code 2), `apply` schreibt, nachdem jede Prüfsumme ein zweites Mal
  gestimmt hat. Datenbank (Dateikopie, `-wal`/`-shm` entfernt), `/etc/paneld` +
  `/etc/kodimans` und die nginx-Sites kommen in einem Lauf zurück, `/var/www`
  mit `--with-www`. Vorher wandert der bisherige Stand nach
  `vor-restore-<unix>.tgz` ins Backup-Verzeichnis; gelöscht wird nichts
  (Entpacken geht über den Bestand), Symlinks mit absolutem Ziel oder `..`
  werden übersprungen, `/etc` behält seine Dateirechte. Der Befehl braucht
  `--apply` **und** `--yes`, fasst weder Pakete noch Konten noch `panel.toml` an
  und endet mit `nginx -t` plus dem Hinweis auf `systemctl restart panel-web
  paneld` und `panelctl doctor`.

* **dns-01 ohne Menschen: `[dns]` setzt die TXT-Records selbst (Cloudflare).**
  Die Wildcard-Ausstellung aus 0.3.5 konnte eine Order nur öffnen und wieder
  schließen, weil ein Mensch den Record einträgt — bei jeder Ausstellung und
  bei jeder Erneuerung. Mit `[dns]` in `panel.toml` (`provider`, `token`,
  optional `zone`) läuft beides in einem Aufruf: `AcmeIssuer::issue_dns` legt
  die Order an (`begin_dns_order`), setzt jeden Record über
  `DnsProvider::present`, validiert, schreibt das Paar (`complete_dns_order`)
  und räumt die Records über `DnsProvider::cleanup` wieder ab — **auch** nach
  einer gescheiterten Validierung, weil ein liegengebliebener Wert die nächste
  Order mit einer Meldung blockiert, die die CA nicht erklärt. Neu ist
  `panel_system::dns`: `DnsProvider` (`present`/`cleanup`/`kind`) und `ApiClient`
  als Trait, damit die Tests ohne Netz laufen; `HttpApi` spricht HTTPS über
  `hyper` + `rustls` mit den Wurzeln des Hosts (`rustls-native-certs`, 20 s je
  Aufruf). Der Anbieter heißt `cloudflare` (API v4, Bearer-Token mit `Zone:Read`
  und `DNS:Edit`); ohne `zone` sucht das Panel die Zone vom Record-Namen abwärts
  (`_acme-challenge.www.example.com` → `www.example.com` → `example.com`), für
  eine delegierte `_acme-challenge`-Subzone muss `zone` gesetzt sein.
  `Config::load` prüft die Sektion beim Start (Token Pflicht, nur bekannte
  Anbieter, Zone mit mindestens zwei Teilen); ein Fehler beim Aufbau zur
  Laufzeit bleibt eine Warnung, und der Daemon fällt auf den manuellen
  Zwei-Schritt-Weg zurück. IPC: `Request::AcmeDnsStart` antwortet jetzt
  wahlweise mit `Response::AcmeDnsChallenge` (ohne `[dns]`, wie bisher) oder
  mit `Response::Certificate` (`AcmeIssuer::challenge_of` ist dafür
  öffentlich). `acme.json` merkt sich `"provider"`, und
  `AcmeIssuer::pending_renewals(ssl, provider)` meldet ein dns-01-Paar nur noch
  dann als `Renewal { needs_human: true }`, wenn kein oder ein **anderer**
  Anbieter konfiguriert ist — ein von Hand ausgestelltes Paar bleibt Handarbeit;
  `renew_expiring` nimmt für dasselbe Paar `issue_dns`. Oberfläche: die
  Zertifikatsseite und das Anlegen einer Wildcard-Site schließen die Order im
  selben Aufruf ab und schreiben den Vhost gleich mit (vorher blieb die Site
  `pending`, weil der Daemon ein `SiteApply` ohne Paar mit `acme_dns01`
  ablehnt); `/audit` unterscheidet `certificate_dns_issued` (Anbieter) von
  `certificate_dns_start` + `certificate_dns_finish` (Handbetrieb). Der Rückweg
  von der Order zum Vhost startet keine zweite Order: `apply_site_with(...,
  start_on_dns = false)` gilt auf allen drei Wegen (Order im selben Aufruf,
  `dns-start` auf der Zertifikatsseite, `dns-finish`); lehnt der Daemon trotz
  vorhandenem Paar ab, steht das als Formularfehler da statt als neue Order.
  Tests: `panel-system` 11 (`dns`) + 5 (`config`), `panel-web`
  `a_dns_order_over_a_provider_finishes_in_the_same_request`,
  `a_wildcard_site_over_a_dns_provider_is_created_in_one_request` und
  `a_provider_order_that_still_fails_does_not_start_a_second_order`.
  **Ehrliche Grenze:** ein Lauf gegen die echte Cloudflare-API steht noch aus —
  er braucht einen Token auf einer Zone und steht als Abnahme in
  [`OFFEN.md`](docs/OFFEN.md), Abschnitt 2. Weitere Anbieter (Route53,
  Hetzner, INWX) sind über den `DnsProvider`-Trait vorbereitet, aber nicht
  gebaut.

### Geändert

* **Die ausgelieferte `panel.toml` dokumentiert die neuen Schalter.** Sie wächst
  um kommentierte Abschnitte für die 2FA-Pflicht der Admins
  (`require_2fa_for_admins`), den dns-01-Weg über einen DNS-Anbieter (`[dns]`),
  den CT-Wächter (`ct_monitor`) und die `age`-Verschlüsselung der
  Remote-Kopien (`age_recipient`) — alles auskommentiert und damit wirkungslos,
  bis jemand einen Schlüssel setzt. **Für Betreiber zählt die dpkg-Regel:**
  eine unveränderte Conffile ersetzt dpkg beim Upgrade durch diese Fassung,
  eine angepasste bleibt stehen (die Kommentare fehlen dann, die Schalter
  gelten trotzdem) — wer die Kommentare behalten will, holt die Fassung aus dem
  `.deb` (`dpkg-deb --fsys-tarfile … | tar -xO ./etc/kodimans/panel.toml`) und
  übernimmt die neuen Abschnitte von Hand. Kein Schlüssel
  ändert seine Bedeutung, keine Zeile wird aktiv.

  fragt jetzt vor jeder Anweisung: die Rolle entsteht nur, wenn `pg_roles` sie
  nicht kennt, die Datenbank nur, wenn `pg_database` sie nicht kennt — beide
  als `SELECT format(…) WHERE NOT EXISTS (…) \gexec`, weil `CREATE DATABASE`
  nicht in einem `DO`-Block (Transaktion) laufen darf. `ALTER ROLE … WITH LOGIN
  PASSWORD` folgt in jedem Fall, damit ein zweiter Klick ein halb angelegtes
  Paar (Rolle ohne Login, Rolle ohne Datenbank) repariert und das Passwort der
  Seite gilt; `%I`/`%L` zitieren Name und Passwort, das Geheimnis steht weiter
  nur als Literal im Skript auf stdin. Das ist dieselbe Zusage, die MariaDB mit
  `IF NOT EXISTS` + `ALTER USER` schon gab; die Hinweise auf `/databases/postgres`
  sagen es jetzt auch. 3 neue Tests in `panel-system`, 1 in `paneld`, dazu die
  angepassten Skript-Erwartungen; auf der **Test-VM abgenommen**
  (`packaging/proxmox/acceptance-postgres-idempotent.sh`: drei Klicks, 23
  Prüfungen, kein Fehlschlag — der zweite antwortet 303 statt 422), siehe
  [`docs/OFFEN.md`](docs/OFFEN.md) §2.
* **`/api/diagnose` prüft den Scope.** Der ältere Endpunkt folgt jetzt derselben
  Regel wie `/api/v1/` — ein Token ohne `read` bekommt `403` statt `200` — und
  setzt `Cache-Control: no-store` sowie `X-Content-Type-Options: nosniff`; die
  Antwortform (`{"error": …}`) bleibt. Ein Token aus `/account/tokens` trägt
  `read` immer, betroffen sind nur von Hand in die Datenbank gelegte.

### Behoben

* **`lifecycle-test.sh` verlangte, dass die Conffile nie angefasst wird — und
  scheiterte damit am ersten Upgrade, das eine geänderte `panel.toml`
  mitbringt.** dpkg hat eine Regel, keine Willkür: eine **unveränderte**
  Conffile ersetzt es durch die neue Fassung, eine **angepasste** lässt es
  stehen. Der Test prüfte nur „unverändert“ und brach beim Lauf gegen 0.3.8 ab,
  obwohl die Datei aus dem Paket kam (0.3.8 ergänzt kommentierte Abschnitte für
  Pflicht-2FA, dns-01, CT-Wächter und `age`-Backups). Er vergleicht jetzt gegen
  den SHA-256 der Conffile **aus dem `.deb`** und akzeptiert genau zwei
  Ausgänge: unverändert (Anpassung bleibt) oder byte-gleich mit der
  Paketfassung; alles dazwischen bricht weiter ab. Gefunden am 5.12.2026 beim
  Abnahmelauf `0.3.7 -> 0.3.8`, danach mit dem korrigierten Skript wiederholt
  (grün).

* **Jede PostgreSQL-Aktion scheiterte mit „runuser: cannot set user id: Operation
  not permitted“.** Der Daemon führt SQL als Systembenutzer `postgres` aus
  (`runuser -u postgres -- psql …`, weil der Cluster auf dem Socket nur seines
  gleichen antwortet), und die Unit nennt `CAP_SETUID` im Bounding Set — systemd
  nimmt einem Dienst, der `User=`, `NoNewPrivileges=` **und** `PrivateDevices=`
  kombiniert, die Fähigkeit aber aus dem *permitted* Set (ein root-Dienst, der
  verspricht, keine Rechte zu gewinnen, soll nicht in andere Konten schlüpfen).
  `systemctl show` und der Unit-Text sahen damit gesund aus, `psql -l` von Hand
  funktionierte, und das Panel antwortete auf **jede** Datenbankseite mit 422 —
  gefunden erst beim ersten Lauf gegen einen echten Cluster (Welle 25), also
  nach 0.3.5–0.3.7. `paneld.service` trägt jetzt
  `AmbientCapabilities=CAP_SETUID CAP_SETGID`; `smoke-test.sh` und der Pre-flight
  des Abnahme-Skripts lesen die effektive Fähigkeit aus `/proc/<paneld>/status`
  (Bit 7), weil nur dort der Unterschied zwischen „steht im Bounding Set“ und
  „ist wirksam“ sichtbar ist.
* **`smoke-test.sh` konnte `panel-web` mit einem doppelten `audit_keep_days`
  unstartbar machen.** Der Retention-Schritt hängte seine Zeile blind an
  `/etc/kodimans/panel.toml`; hatte `/settings` den Schlüssel vorher schon
  gesetzt (auf der Test-VM am 5.12.2026 der Fall), stand er zweimal in der Datei
  und `panel-web` beendete sich beim Parsen mit ``duplicate key `audit_keep_days`
  in document root`` — der Smoke-Test scheiterte dann an der Anmeldung, nicht an
  der Sache. Der Test entfernt vorhandene Zeilen jetzt vor seinem Anhängen; der
  `EXIT`-Trap stellt die Datei ohnehin wieder her.

## [0.3.7] - 5.12.2026

### Behoben

* **System-Cronjobs: ein `# target:` gehört zu genau einer Aufgabe.** Der
  Leser von `<cron_dir>/kodimans-system` übernahm den Zielwert einer Aufgabe in
  die nächste, wenn deren eigener Block unlesbar war (etwa eine Zeile ohne
  Zeitplan, ein `# kind:` mit Tippfehler). Sichtbar wurde das als fremdes Ziel in
  der Tabelle, dauerhaft als falsche `# target:`-Zeile nach dem nächsten
  Speichern — eine Aufgabe hätte dann ein Kommando genannt, das nie unter ihrem
  Namen lief. Jeder `# job:`-Block beginnt jetzt mit leerem Ziel, und eine
  Dump-Aufgabe ohne Site wird übersprungen statt mit leerem Datenbanknamen
  gerendert. Tests: `a_target_does_not_leak_into_the_next_job`,
  `a_dump_job_without_a_site_is_skipped`.

* **Doku-Links, die ins Leere zeigten.** `cargo doc` brach mit `-D warnings` ab:
  elf öffentliche Beschreibungen verlinkten auf private Items (`PROTECTED`,
  `valid_name`, `open_document`, `MAX_PATH_CHARS`, `normalize_referrer`,
  `conf_path`, `Updater::state`, `WEAK_FRAGMENTS`, `Redirect::VARIABLES`) oder
  auf Crates, die das dokumentierte Crate nicht kennt (`panel_system::…` aus
  `panel-ipc`, `panel_ipc::MAX_FRAME_LEN` aus `panel-system`), und ein Link
  nannte die umbenannte Variante `Request::FileChunk` statt
  `Request::SiteFileChunk`. Kein Verhalten änderte sich, aber die gerenderten
  Docs zeigten den Text ohne Link. Die Stellen nennen den Bezeichner jetzt als
  Code, der Varianten-Link zeigt auf den existierenden Namen;
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` ist damit grün.

* **Das README im `.deb` verweist nicht mehr auf Handbücher, die es dort nicht
  gibt.** Debian legt die Handbücher flach neben die README
  (`/usr/share/doc/kodimans-panel/ARCHITECTURE.md`), im Arbeitsbaum liegen sie
  unter `docs/`; die README verlinkt durchweg in der Form
  ``[`docs/ROADMAP.md`](docs/ROADMAP.md)`` und zeigte damit im Paket auf einen
  Pfad, den es dort nicht gibt — sechs Ziele waren es vor der entlasteten
  README, mit der Funktionsliste sieben. `packaging/build-deb.sh` schreibt den
  Verweis beim Stagen zu Code-Text um: bei einem mitgelieferten Handbuch ohne
  das Verzeichnis (`OFFEN.md` statt `docs/OFFEN.md`, die Datei liegt daneben),
  bei den übrigen unverändert mit `docs/` davor (ROADMAP, RELEASE, FUNKTIONEN,
  PLAN-WELLE-*, ABNAHME-*, WORKLOG). Bleibt ein Verweis übrig, bricht der Bau ab,
  statt ein README mit totem Link zu paketieren; die Handbücher selbst kommen
  weiterhin nicht mit, dafür wären ~0,5 MB in jedem `.deb` nötig.

### Geändert

* **Höchstens 32 offene Staging-Dateien pro Daemon (Uploads).** Ein Upload, den
  der Browser abbricht, hinterlässt in `uploads/` eine Staging-Datei und in
  `paneld` ein offenes Handle; `FileUploads` (Datei-Upload, 0.3.6) räumte die
  Einträge nie auf und hatte keine Obergrenze, `deploy::Uploads` löschte zwar
  alte Dateien, behielt aber ihre Einträge. Ein Client, der den Vorgang
  wiederholt, hätte damit unbegrenzt Handles und Plattenplatz gehalten, bis der
  Daemon neu startet. Beide Register werfen jetzt beim Erreichen der Grenze den
  **ältesten** Eintrag samt Datei weg (eine laufende Übertragung ist immer der
  jüngste Eintrag) und protokollieren das mit Größe; ein Upload, der dadurch
  verschwindet, antwortet wie bisher mit `unknown_upload`. Tests:
  `fileupload::tests::the_oldest_upload_is_dropped_when_the_registry_is_full`,
  `deploy::tests::the_oldest_upload_is_dropped_when_the_registry_is_full`.

## [0.3.6] - 5.12.2026

### Hinzugefügt

* **Eigene Upload-Seite mit Menü-Eintrag (`/files`).** Das Upload-Formular gab
  es nur auf `/sites/<slug>/files` — man musste die Site also erst finden, bevor
  es etwas zum Anklicken gab (Rückmeldung: „ich finde im Panel keine
  Möglichkeit, Dateien hochzuladen“). Jetzt gibt es einen Menüpunkt **Dateien**
  (Gruppe „Websites“, direkt unter „Sites“), eine Karte **Dateien** auf der
  Statusseite und die Seite selbst: erst die Site wählen, dann die Dateien. Die
  Wahl steht als `?site=<slug>` in der Adresse — kein JavaScript, kein
  Sitzungsgedächtnis, die Seite ist als Lesezeichen tauglich; bei genau einer
  Site entfällt der erste Schritt. Das Formular trägt dasselbe
  `<input type="file" name="file" multiple>` wie der Dateimanager und postet auf
  die bestehende Route `/sites/<slug>/files/upload`, also derselbe Jail,
  dieselben Grenzen (20 Dateien, 256 MiB je Vorgang), dieselbe Audit-Zeile je
  Datei und derselbe Redirect mit `?ok=<n>`. Ein Zielverzeichnis lässt sich
  direkt eintippen (leer = Wurzel); es muss existieren, weil der Daemon keins
  anlegt. Ein veraltetes Lesezeichen (`?site=<gelöscht>`) erklärt die Seite,
  statt mit `404` zu enden, ein handgeschriebenes `?site=` bleibt der erste
  Schritt. Wie der Dateimanager nur für `admin` und `operator`: Menüpunkt,
  Karte und Seite hängen an derselben Prüfung, ein Viewer bekommt weder Link
  noch Seite. Der Hinweistext unter beiden Formularen kommt jetzt aus einer
  Funktion (`view::upload_hint`), damit die genannten Zahlen nicht von den
  Konstanten ablaufen. Tests: `the_upload_page_asks_for_a_site_and_then_offers_the_picker`,
  `the_upload_page_explains_an_empty_and_a_stale_selection`,
  `the_menu_links_the_upload_page_for_writers_only`,
  `the_dashboard_links_the_upload_page_for_writers_only` (View) sowie
  `the_upload_page_is_reachable_from_the_menu_and_picks_a_site`,
  `the_upload_page_skips_the_choice_when_there_is_one_site` und
  `the_upload_page_is_closed_for_viewers_and_strangers` (echter Router).

* **Dateimanager: mehrere Dateien in einem Vorgang hochladen.** Das Formular
  unter `/sites/<slug>/files` trug genau ein `file`-Feld; ein zweites Feld
  beantwortete der Server mit „Bitte nur eine Datei pro Upload übertragen“.
  Jetzt trägt es `multiple` und bis zu 20 Dateien (`view::MAX_UPLOAD_FILES`,
  im Hinweis genannt), und das Web liest sie der Reihe nach: jede Datei wird
  gestaged, gestreamt und committet, bevor die nächste geöffnet wird — es lebt
  also weiterhin nie mehr als eine Staging-Datei unter `<root>/uploads`, und
  eine abgebrochene Verbindung hinterlässt keine halbe Datei. Scheitert eine
  Datei (belegter Name, kein Dateiname, Ablehnung des Daemons, Limit), bleibt
  das bereits Übernommene im Release, und der `422` sagt es („Eine Datei ist
  bereits im Release (assets/logo.png); der Rest wurde nicht übertragen: …“)
  statt den Vorgang als „nichts passiert“ zu zeigen. Nach Erfolg trägt der
  Redirect `?ok=<n>`, und die Seite meldet „3 Dateien hochgeladen.“; die Zahl
  stammt allein aus dem Redirect, nie aus dem Body. Jede Datei bekommt ihre
  eigene Audit-Zeile `file_upload` mit Pfad und Größe. Das Gesamtvolumen je
  Vorgang ist auf 256 MiB gedeckelt (`view::MAX_UPLOAD_BODY_BYTES`, das
  Body-Limit der Route; vorher 64 MiB für genau eine Datei) — mehr Dateien
  brauchen mehrere Vorgänge, und der Hinweis am Formular nennt beide Grenzen.

* **`verify-vm.sh` prüft die neue Seite.** Die Prüfliste ruft feste UI-Pfade
  ohne Anmeldung ab (`/sites/demo/logs`, `/certificates`, `/backups`,
  `/audit.csv`) und erwartet `303` mit `Location: /login`; `/files` fehlte dort.
  Der zusätzliche Check ist mehr als Symmetrie: er unterscheidet ein
  installiertes Paket von einem, dessen Binär von Hand durch einen älteren oder
  neueren Stand ersetzt wurde — genau der Zustand, der beim ersten Deploy des
  Menüpunkts entstand (`dpkg-query -W` sagte 0.3.5, `/files` antwortete `404`).
  45 → 46 Checks.

### Behoben

* **Der Dateimanager war im Panel nicht verlinkt.** Die Seite
  `/sites/<slug>/files` gibt es seit 0.3.0, aber weder die Site-Liste noch das
  Site-Formular nannten sie — wer die URL nicht kannte, fand weder Browser noch
  Upload-Formular. Jetzt steht „Dateien“ in der Aktionsspalte jeder Site (hinter
  derselben Rollenprüfung wie die Seite: `admin` und `operator`, ein Viewer
  bekommt keinen Link, der nur zu einem `403` führt) und als erster Eintrag der
  Werkzeugzeile unter dem Site-Formular. Tests:
  `site_list_shows_sites_and_escapes_names` und
  `site_list_handles_an_empty_state_and_a_dead_daemon` (beide in `view::tests`),
  `the_edit_form_links_the_file_browser` sowie die Routenprüfung
  `the_file_browser_is_linked_from_the_site_list_and_the_site_page`, die beide
  echten Seiten abruft.

## [0.3.5] - 5.12.2026

### Behoben

* **PHP-Erweiterungen lassen sich auf einem gehärteten Host installieren.**
  `phpext::CommandHost::install` rief `apt-get` im Prozess von `paneld` auf —
  und der läuft in einer Sandbox (`ProtectSystem=strict`, `RestrictSUIDSGID`,
  `NoNewPrivileges`). `dpkg` scheiterte dort an der schreibgeschützten Wurzel
  (`/var/lib/dpkg`, `/var/cache/apt`) und am `setuid` auf `_apt`; auf der Seite
  blieb eine apt-Fehlermeldung, die den Grund nicht nannte. Der Lauf geht jetzt
  wie bei den Paket-Updates durch `systemd-run`: eine transiente Unit
  `panel-php-ext-<paket>` mit `--collect --pipe --wait`, in root's eigenem
  Kontext, während der Aufruf weiter blockiert — die Seite behält „ein Klick,
  eine Antwort“ statt eines abgekoppelten Jobs, den sie pollen müsste. `--pipe`
  gibt apts Ausgabe und **apts Exit-Code** zurück, `--setenv
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a` verhindert Rückfragen,
  `-o DPkg::Lock::Timeout=120` wartet wie die Update-Seite auf einen fremden
  Paketvorgang. Hosts ohne laufenden Manager (Container, Entwicklungsrechner —
  dort ist der Daemon nicht sandboxed) fallen auf `apt-get` im Prozess zurück;
  erkannt am fehlenden `systemd-run` oder an dessen Bus-Fehler. Drei
  Fehlermeldungen sind neu und nennen den nächsten Schritt: „läuft bereits eine
  Installation“ bei einer stehengebliebenen Unit, `Read-only file system` →
  Paket von Hand installieren, und der Lock-Hinweis wie bisher. Tests:
  Argumentvektor (Unit-Name, `--pipe`/`--wait`, Paket als letztes Wort nach
  `--`), Erkennung des fehlenden Managers und die beiden neuen Meldungen.

### Hinzugefügt

* **Wildcard-Zertifikate über DNS (ACME dns-01), ohne Provider-Zugang.** Eine
  Zertifizierungsstelle kann `*.example.com` nicht über HTTP prüfen — sie
  verlangt einen TXT-Record. Das Panel zeigt ihn an, der Mensch trägt ihn ein:
  `AcmeIssuer::start_dns_order` legt den Auftrag an, sammelt die
  `_acme-challenge.…`-Records (`base64url(SHA-256(keyAuthorization))` über
  `instant_acme::KeyAuthorization::dns_value`) und schreibt Auftrags-URL,
  Domains und Werte nach `<ssl>/<slug>/acme-pending.json`; der CA wird
  **nichts** bestätigt, weil eine fehlgeschlagene Prüfung ein rate-limitiertes
  Kontingent kostet. `AcmeIssuer::finish_dns_order` setzt den Auftrag über
  `Account::order(url)` fort, rechnet die Werte neu und vergleicht sie mit den
  gezeigten (bei Abweichung Abbruch statt falscher Zone), bestätigt, pollt,
  finalisiert und schreibt das Paar. IPC: `Request::AcmeDnsStart { slug,
  domains }` → `Response::AcmeDnsChallenge { slug, records }` und
  `Request::AcmeDnsFinish { slug }`; `CertificateReport` trägt `dns01` und
  `pending_dns`, damit ein Neuladen der Seite die Records nicht verliert.
  Oberfläche: das Site-Formular nimmt `*.example.com` an, der Daemon lehnt ein
  `SiteApply` für eine Wildcard-Site ohne Paar mit dem Code `acme_dns01` ab
  (kein TLS-Vhost auf Dateien, die es nicht gibt), `panel-web` legt die Zeile
  als `pending` an und startet den Auftrag; `/sites/{slug}/certificate` zeigt
  die Records mit „Prüfen und ausstellen“ (`POST …/certificate/dns-finish`)
  und im leeren Zustand „Auftrag starten“ (`POST …/certificate/dns-start`).
  **Ehrliche Grenze:** ein dns-01-Paar erneuert `paneld` **nicht** automatisch
  — es kann den Record nicht veröffentlichen. `acme.json` merkt sich deshalb
  `"challenge": "dns-01"` (alte Dateien ohne das Feld gelten als http-01, ihre
  Paare werden weiter erneuert), `pending_renewals` meldet solche Sites als
  `Renewal { needs_human: true }`, die Erneuerungsschleife überspringt sie und
  legt eine Warnung mit „bitte im Panel neu ausstellen“ ab; die Seite
  verspricht keine Hintergrund-Erneuerung mehr. Core: `Domain` akzeptiert
  genau ein führendes `*.`-Label (`*.com`, `foo.*.com`, `*` bleiben Fehler),
  `Domain::is_wildcard`/`wildcard_parent`, `is_within` kennt jetzt die
  Wildcard-Ebene. Tests: Parsing und `is_within` (`panel-core`), Auftrag,
  Record-Namen, Pending-Datei, Vergleichsabbruch, `challenge`-Schreibweise im
  JSON und die dns-01-Überspringung der Erneuerung (`panel-system`), Serde und
  abwärtskompatibler Bericht (`panel-ipc`), die Fälle im Bericht
  (`paneld`), Start/Finish/Fehler/Rolle/CSRF und die Seite (`panel-web`), ein
  `server_name *.example.com` gegen echtes nginx (Unit + Sandbox).
  Ein Provider-API-Teil (Cloudflare & Co., automatische Erneuerung für
  Wildcards) bleibt offen — er braucht Zugangsdaten je Zone.

* **`panelctl site dns-start|dns-finish`.** Derselbe zweistufige Weg ohne
  Browser: `dns-start <slug> <domain>` gibt den Auftrag frei und druckt die
  Records als Zeilen `_acme-challenge.example.com IN TXT "…"` (leer, wenn die CA
  eine frische Prüfung wiederverwendet) samt dem Folgekommando; `dns-finish
  <slug>` bestätigt, pollt, schreibt das Paar und meldet Zustand, `fullchain`
  und Namen. Damit lässt sich eine Wildcard-Site auf einem Host ohne offenen
  Browser ausstellen — und in einem Skript protokollieren.

* **Kontaktadresse eines bestehenden ACME-Kontos ändern.** `/settings` hat unter
  dem Formular einen eigenen Knopf **Konto aktualisieren**: er schickt
  `mailto:<acme_email>` als RFC-8555-`POST` (§7.3.2) an die Konto-URL des
  gespeicherten Kontos (`AcmeIssuer::update_account`, `Request::AcmeAccountUpdate`,
  `Response::AcmeAccountUpdated { registered, contacts, directory }`). Bewusst
  getrennt vom Speichern: ein Speichern darf nicht an der Erreichbarkeit der CA
  hängen, und der Aufruf ist wiederholbar. Vor dem `POST` vergleicht der Daemon
  das `directory` aus `<ssl>/acme-account.json` mit `acme_directory`; weicht es
  ab (Konto bei staging, Produktion eingestellt), wird abgelehnt statt beim
  falschen Endpunkt geändert — der Fehlertext nennt beide URLs und die Datei,
  die weg muss. `registered = false` heißt „noch kein Konto“: die Adresse
  wirkt mit der ersten Ausstellung, die Seite sagt das statt eines Fehlers. Der
  Vorgang landet als `acme_account_update` im Audit-Log (Ziel: die
  Directory-URL, Detail: die Adresse). Tests: `update_account` ohne Datei und
  mit fremdem Directory (`panel-system`), der Serde-Rundlauf (`panel-ipc`),
  Erfolg, Ablehnung, „kein Konto“, Rolle und CSRF in `panel-web`.

* **Sandbox-Test für importierte Paare.** `an_imported_pair_is_served_by_nginx`
  (`crates/panel-system/tests/nginx_sandbox.rs`) fährt den Importweg gegen ein
  echtes nginx: `certs::import_pair` schreibt das Paar samt Rechten (`0700`
  Verzeichnis, `0644` Kette, `0600` Schlüssel, keine `.import`-Reste),
  `NginxInstaller::apply` rendert den Vhost, und `openssl s_client` vergleicht
  den SHA-256-Fingerabdruck des ausgelieferten Zertifikats mit der importierten
  Datei. Belegt damit: nginx liefert genau das importierte Paar aus. Für die
  Abnahme ([`docs/ABNAHME-ZERTIFIKAT-IMPORT.md`](docs/ABNAHME-ZERTIFIKAT-IMPORT.md))
  bleiben Browser, echte CA-Kette, Audit-Log und `acme.json` übrig.

* **Bandbreiten-Limit je Site.** Das Vhost-Formular hat neben Upload-Grenze und
  Proxy-Timeout ein Feld „Bandbreite je Verbindung (KiB/s)“: gespeichert als
  `VhostOptions::bandwidth_kbps` (JSON in `sites.vhost`, `#[serde(default)]`,
  also **ohne Migration** — ein alter Datensatz ohne den Schlüssel lädt
  unverändert), gerendert als `limit_rate <n>k;` im `server`-Block. Bewusst
  **nicht** in `RateLimit`: das verlangt `rps`, ein Bandbreiten-Limit soll aber
  ohne Anfragen-Limit gelten. Es begrenzt die Übertragung genau **einer**
  Verbindung (ein Download, ein Videostream), während `limit_req` Anfragen
  zählt; eine eigene Zone im `http`-Block braucht es deshalb nicht. Grenzen im
  Core (`MIN_BANDWIDTH_KBPS` = 1, `MAX_BANDWIDTH_KBPS` = 1 000 000), `0` wird
  abgelehnt, weil nginx `0` als „kein Limit“ liest — „unbegrenzt“ heißt im
  Formular ein leeres Feld. Tests: Grenzen und Serde-Default in `panel-core`
  (`vhost_options_are_bounded`, `bandwidth_defaults_to_off_and_survives_serde`),
  `limit_rate 512k;` im Renderer (`a_bandwidth_limit_becomes_limit_rate`, plus
  „ohne Limit keine Zeile“), das Feld in `siteform` (allein, ohne Rate-Limit und
  vorbelegt aus einer gespeicherten Site), Erhalt nach einem abgelehnten POST in
  `view`, die `vhost`-Spalte in `db` und der Sandbox-Lauf
  `a_rate_limit_passes_nginx_t_and_cleans_up`, der die Zeile gegen ein echtes
  `nginx -t` prüft.

* **Eigenes Zertifikat importieren.** Die Zertifikatsseite einer Site
  (`/sites/{slug}/certificate`) hat für `admin` und `operator` ein Formular
  „Eigenes Zertifikat importieren“: Zertifikatskette und privaten Schlüssel als
  PEM einfügen, **Importieren und Vhost neu laden**. Der neue Request
  `Request::CertificateImport { slug, fullchain, privkey }` prüft im Daemon
  (`certs::import_pair`, je Feld höchstens 128 KiB): PEM-Block, `openssl`-Parse
  von Kette und Schlüssel, „Schlüssel gehört zum Zertifikat“ (Vergleich der
  SPKI) und Restlaufzeit — das alles in `<ssl>/<slug>/.import`, erst danach
  ersetzt ein `rename` das Paar, das nginx bis dahin ausliefert. Ein abgelehnter
  Upload lässt die Site also laufen und hinterlässt nichts; der Grund steht als
  Meldung über dem Formular. Erst wenn der Daemon zugestimmt hat, speichert die
  Weboberfläche `tls = imported` und lässt den Vhost mit `nginx -t` und Rollback
  neu rendern (wie jedes Speichern), und `certificate_import` steht im
  Audit-Log. `TlsState::Imported` (`panel-core`) ist damit der vierte
  TLS-Zustand: er wird wie `self_signed` ausgeliefert, aber **nie** erneuert —
  überschrieben wird ein importiertes Paar nur von einem neuen Import
  (`apply_site` in `paneld` tut für diesen Zustand bewusst nichts). Für die
  Datenbank war dafür ein Umbau nötig: `sites.tls` hat eine CHECK-Bedingung,
  und die kann SQLite nicht ändern, also baut Migration **0013** die Tabelle neu
  (create/copy/drop/rename). Sie ist der einzige `DROP TABLE` im Schema und
  deshalb `-- no-transaction` mit `PRAGMA foreign_keys = OFF` — sonst würde
  `ON DELETE CASCADE` jede Domain, jedes Deployment und jede
  Datenbankzuordnung mitlöschen; der Test
  `db::tests::migration_0013_keeps_domains_deploys_and_databases` baut 0012 mit
  Zeilen in allen Kindtabellen nach und vergleicht danach Ids, Zeilen,
  Fremdschlüssel und den Teilindex auf `hook_token`.

* **ACME-Kontaktadresse in der UI.** `/settings` hat ein Feld „Let's Encrypt
  (ACME)“ für `acme_email` und `acme_directory`. Gerendert wird wie bei den
  übrigen Panelschlüsseln (`Settings::render`, `toml_edit`, Kommentare bleiben),
  geschrieben atomar von `paneld` (`Request::ConfigWrite`); direkt danach lädt
  der Daemon die Datei neu und tauscht seinen Issuer
  (`RwLock<Option<Arc<AcmeIssuer>>>`) — die Adresse gilt damit **ohne Neustart**
  für die nächste Bestellung, und die Erneuerungsschleife startet jetzt auch bei
  abgeschaltetem ACME (und kehrt sofort zurück). Geprüft wird, was auch der
  Loader prüft: eine Adresse ohne Whitespace/Control-Zeichen, `acme_directory`
  nur mit `https://`. Leere Felder entfernen den Schlüssel (ACME aus), `viewer`
  bekommt 403, und der Save steht als `settings_save` im Audit-Log. Das Formular
  zeigt beim nächsten Aufruf die **Datei** statt des Startzustands (Fallback:
  Startwerte, wenn sie nicht lesbar ist oder nicht mehr lädt) — bei den übrigen
  Feldern fiel das vorher nicht auf, bei einer Adresse, die sofort gilt, wäre es
  eine falsche Anzeige. Grenze: ein
  bereits registriertes CA-Konto behält die Adresse, mit der es angelegt wurde
  (`<ssl>/acme-account.json`); der EAB-HMAC bleibt in `panel.toml`, weil er ein
  Geheimnis ist.

* **PostgreSQL als zweite Engine — jetzt schreibend.** `panel_system::pgsql`
  liest den lokalen Cluster **und** legt eigene Datenbanken an. Die Karte auf
  `/databases` zeigt weiterhin Version, Datenbanken, Eigentümer und Größe (auch
  fremde); verwaltet wird auf `/databases/postgres`: anlegen (Datenbank, Rolle,
  `GRANT` in einem Skript), Passwort wechseln, löschen, Tabellen mit Größen,
  die Verbindungen des Clusters und `pg_dump` als Download. Aus `shop` werden
  `site_shop` und `s_shop`; die Zeile in der neuen Tabelle `pg_databases`
  (Migration **0012**) merkt sich beide Namen und das erzeugte Passwort, damit
  der Betreiber es nachlesen kann. Die Namensgrenze steht an einer Stelle:
  `pgsql::pair` prüft beide Namen zusammen, und die Rolle kommt aus der Zeile,
  nie aus dem Formular — ein manipulierter Request trifft höchstens die eigene
  Datenbank. Gelöscht wird die Zeile erst, wenn der Daemon den Drop bestätigt
  hat; `drop_script` trennt vorher die Verbindungen dieser Datenbank
  (`pg_terminate_backend`), sonst scheitert `DROP DATABASE`. Die Aktivitätsseite
  ist **lesend** (ein Terminate auf der falschen PID beendet die Sitzung eines
  Menschen), Tabellenzeilen sind die Schätzung aus `reltuples` statt
  `count(*)`, und der Dump läuft mit `--no-owner --no-acl` und steht als
  `postgres_dump` im Audit-Log. Drei Eigenheiten des Zugriffs bleiben
  festgehalten: jeder Aufruf läuft über `runuser -u postgres -- psql`
  (Peer-Auth prüft den Systembenutzer, als `root` gäbe es „Peer authentication
  failed“), SQL geht über **stdin** statt `-c` (ein Passwort in `argv` stünde in
  `ps`), und `PgId` lehnt Namen ab, die PostgreSQL **abschneiden** würde
  (63 Byte, `[a-z0-9_]`, Sperrliste `postgres`/`template0/1`/`public`).
  `PostgresStatus` ist kein Fehler, wenn nichts da ist: `available` (Client) und
  `reachable` (Server) sind getrennte Zustände mit Begründung im Bericht. Offen
  und in der Roadmap begründet: eine Engine-Wahl je Site (PostgreSQL ist hier
  panel-eigen, keine Site-Ressource), der Restore eines Dumps und MongoDB.

* **Ping-Schalter und Port-Weiterleitung in der Firewall.** Zwei Dinge, die
  `ufw` auf der Kommandozeile nicht kann: `ufw deny icmp` landet in
  `ufw-user-input`, und dort kommt kein `echo-request` mehr an — das ACCEPT in
  `ufw-before-input` steht vorher. DNAT kennt `ufw` gar nicht. Beides pflegt
  `panel_system::ufwfiles` deshalb als **verwalteten Block** in
  `/etc/ufw/before.rules`: der Filter-Teil vor dem Kommentar `# ok icmp codes
  for INPUT` (fehlt die Marke, wird nichts geschrieben — eine Regel an der
  falschen Stelle wäre schlimmer als keine), der NAT-Teil in einem vorhandenen
  `*nat`-Abschnitt, damit kein zweiter die Ketten neu deklariert und fremde
  Regeln wegwirft. Bei gesperrtem Ping bleiben `destination-unreachable`,
  `time-exceeded`, `parameter-problem` und `echo-reply` erlaubt, sonst bricht
  die Pfad-MTU-Erkennung. Weiterleitungen sind `tcp`/`udp` auf eine IPv4-Adresse
  mit optionalem `MASQUERADE`; Loopback, `0.0.0.0`, Broadcast, Multicast und
  Link-Local sind gesperrt (die Cloud-Metadaten-Adresse `169.254.169.254` wäre
  sonst aus dem Internet erreichbar). Jede Änderung sichert die alte Datei nach
  `before.rules.kodimans.bak`, ruft `ufw reload` und stellt bei einem Fehler die
  alte Datei samt Reload wieder her; ein leerer Zustand entfernt den Block
  restlos. Neue IPC-Requests `FirewallIcmp`, `FirewallForwardAdd`,
  `FirewallForwardRemove`, Audit `firewall_icmp`/`firewall_forward_add`/
  `firewall_forward_remove`. Nur Admins; ohne `/etc/ufw/before.rules` erklärt
  die Seite die Lage statt eines Schalters ohne Wirkung.

* **Netz-Diagnose (`/net`).** Ping und Traceroute aus dem Panel, ohne rohe
  Sockets: der Daemon ruft `ping -c 4 -W 2 -n` bzw. `traceroute -n -w 2 -q 2 -m
  12` mit fester Argumentliste auf. Das Ziel ist der einzige freie Wert und wird
  gegen die DNS-Grammatik geprüft — ein führendes `-` ist ein Validierungsfehler,
  damit aus dem Formular keine Option (`-f` = Flood) wird. Ein Timeout (20 s
  bzw. 60 s, Gruppen-Kill über `panel_system::exec`) und ein nicht installiertes
  Werkzeug sind **Ergebnisse**, keine Fehler (`timed_out`, `available: false`);
  die Ausgabe ist auf 8 KiB gekürzt und wird escaped im `<pre>` gezeigt. IPv6
  nur mit `ping`, weil `traceroute` dafür ein eigenes Werkzeug bräuchte — die
  Meldung sagt das. Lesen dürfen alle Rollen, starten nur mit Schreibrecht.
* **PHP-Erweiterungen nachinstallieren (`/php`).** Je installierter PHP-Version
  zeigt die Seite alle Module, die das Panel anbietet, und ob der Paketmanager
  sie hat — gelesen mit `dpkg-query`, nicht mit `php -m`, damit die Anzeige zu
  dem passt, was `apt-get` installieren würde. Der Name kommt immer aus einer
  Liste im Binary (`panel_system::phpext::MODULES`, 23 Module); ein Paketname
  aus dem Formular existiert nicht, also kann die Seite nicht zu
  `apt-get install <beliebig>` als root werden. Installieren (nur Admins,
  auditiert als `php_module_install`) läuft über
  `apt-get install -y --no-install-recommends php<version>-<modul>` mit 300 s
  Timeout und anschließendem `systemctl reload php<version>-fpm`; scheitert der
  Reload, sagt die Seite das, statt ein Modul anzuzeigen, das die Worker nicht
  geladen haben. Beide Aufrufe laufen über `panel_system::exec` (Pipes werden
  während des Laufs geleert, ein Timeout tötet die Prozessgruppe). Ein bereits
  installiertes Modul geht nicht erneut an apt; ein laufender Paketvorgang
  („Could not get lock“) wird als solcher erklärt.
* **Content-Security-Policy je Site.** Das Vhost-Formular hat ein eigenes
  Fieldset: ein Schalter „Policy senden“, eine Liste zusätzlicher Quellen und
  vier Unter-Schalter (Inline-Skripte, Inline-Styles, `data:`-Bilder, eigene
  Einbettung). Der Header wird **nicht** als Freitext entgegengenommen, sondern
  aus geprüften Teilen gebaut (`panel_core::Csp`): Quellen sind
  `https://host[:port][/pfad]` mit optionalem `*.`-Label, nur `https`
  (eine `http://`-Quelle würde genau den Mixed Content erlauben, den der Header
  verhindert), höchstens zwölf Stück. `object-src 'none'`, `base-uri 'self'` und
  `form-action 'self'` stehen immer drin; `frame-ancestors` ist `'none'`, sofern
  die Site sich nicht selbst einbetten darf. `Csp::validate` prüft dasselbe
  erneut im Daemon (IPC und Datenbank), `NginxInstaller::render` schreibt
  `add_header Content-Security-Policy … always;` — ein Test im
  nginx-Sandkasten belegt, dass der Header auf einer echten Antwort ankommt und
  ohne Schalter wieder verschwindet. Quellen ohne den Schalter sind ein
  Formularfehler statt einer stillen Verwerfung.
* **`packaging/apt/verify-published.sh` prüft die veröffentlichte URL.** Die
  Signaturkette lief bisher nur lokal: `selftest.sh` baut das Repository selbst
  und zeigt apt per `file://` darauf. Was der Webserver tatsächlich ausliefert,
  prüfte niemand — die fehlende `index.html` in 0.3.3 war genau so ein Fall.
  Das neue Skript geht dieselbe Kette über HTTP und ohne apt: `InRelease` mit
  `gpgv` gegen den Schlüssel, den die Seite selbst ausliefert, Fingerprint der
  Startseite gegen die Signatur, `Packages(.gz)` gegen die `SHA256`-Zeilen in
  `InRelease`, Indexeintrag der gefragten Version, Größe und SHA256 der
  Pool-Datei, mit `--deb` zusätzlich der Byte-Vergleich. Es braucht kein `sudo`
  und kein `apt-get` und läuft damit auf der Release-Maschine selbst.

### Geändert

* **Zwei zurückgezogene Crates aus `Cargo.lock` ersetzt.** `cargo audit`
  meldete `pin-project-lite 0.2.18` (über `axum` und `sqlx`) und
  `sha2 0.11.2` (über `sqlx`) als yanked — von crates.io zurückgezogen, aber
  weiterhin installierbar. Beides sind Patch-Releases ohne API-Änderung
  (`0.2.19`, `0.11.3`); betroffen ist nur das Lockfile, `Cargo.toml` und
  Quelltext bleiben unverändert.
* **Die beiden gitleaks-Ausnahmen von 0.1.14 tragen keine `paths`-Bedingung
  mehr.** Ihr Pfadmuster war tot — `crates/panel-web/src/tests\\.rs$` steht in
  einem TOML-Literalstring, beide Backslashes sind also literal, und die Regel
  verlangte damit einen Backslash im Dateinamen. Erlaubt hat den Fund allein die
  Zeilennadel; die damalige Formulierung „auf Datei **und** Zeilenmuster
  eingegrenzt“ beschrieb eine Absicht, die nie gegriffen hat. Aufgefallen ist es
  beim PEM-Eintrag: der nennt seine Begründung für den Verzicht auf `paths`
  ausdrücklich als gemessen, und daneben standen zwei Einträge, die es anders
  gemacht haben. Wichtiger als die toten Zeichen ist die Richtung: eine
  *treffende* Pfadbedingung wäre das Gegenteil einer Einschränkung — gitleaks
  8.30.1 erlaubt einen Fund, sobald irgendeine Bedingung eines Eintrags passt
  (nachgemessen: Pfad trifft, Regex trifft nie → kein Fund). Sie hätte also jeden
  weiteren Schlüsselfund in `crates/panel-web/src/tests.rs` still erlaubt. Die
  Ausnahme ist jetzt die Nadel selbst, und die Kopfzeile der Datei nennt die
  Semantik, damit sie nicht wieder als Dateifilter gelesen wird. Gegenprobe mit
  8.30.1: ohne die beiden Einträge meldet der History-Scan fünf Funde (viermal
  `generic-api-key` in `tests.rs`, einmal `APT_GPG_KEY=` in `docs/WORKLOG.md`),
  mit den Nadeln keinen — und ein `api_key = "…"` in derselben Testdatei wird
  weiterhin gemeldet, genau das hätte der Dateifilter verhindert.

### Behoben

* **Ein Import auf einer ACME-Site wäre nach Monaten still überschrieben
  worden.** `pending_renewals` erkennt ACME-Sites an `<ssl>/<slug>/acme.json` —
  und der Import hat die Datei liegen lassen. Die importierte Kette war damit
  nur so lange sicher, bis sie in die 30-Tage-Frist rutschte; dann hätte der
  nächste Lauf ein Let's-Encrypt-Zertifikat bestellt und das gekaufte Paar
  ersetzt, ohne dass jemand das angeordnet hat. Die Zertifikatsseite hätte dabei
  sogar „automatisch durch paneld“ gemeldet (`managed` kommt aus derselben
  Datei). `certificates::import` entfernt `acme.json` jetzt nach einem
  erfolgreichen Import (`drop_acme_state`, Fehler beim Löschen landen als
  `error!` im Journal); ein abgelehnter Import lässt sie unangetastet. Zwei
  Tests in `paneld/src/certificates.rs` halten beide Richtungen fest.
* **wp-cli konnte an einer vollen Pipe hängen und meldete dann einen falschen
  Timeout.** `wordpress.rs` las stdout/stderr erst *nach* dem Prozessende. Ab
  etwa 64 KiB Ausgabe (der Pipe-Puffer) blockiert `wp` beim Schreiben, das
  Panel wartete auf ein Ende, das ohne Leser nicht kommt, und brach nach 30
  Sekunden mit „wp-cli hat nicht geantwortet“ ab — die Ausgabe war verloren.
  Beide Aufrufstellen (wp-cli und `git`) teilen sich jetzt
  `panel-system/src/exec.rs`: Die Pipes werden während des Laufs in eigenen
  Threads geleert, das Kind läuft in einer eigenen Prozessgruppe. Damit
  erreicht der Timeout auch die Helfer, die `git` (`git-remote-https`, `ssh`)
  und `wp` (`php`) starten — vorher überlebten sie den Kill, hielten die Pipes
  offen und liefen als Waisen weiter. `wp --version` (die Verfügbarkeitsprüfung
  vor jedem Report) hat als einziger Aufruf ohne Limit nun 5 Sekunden.
  Tests in `exec.rs` decken beide Fälle ab: 1 MiB Ausgabe wird vollständig
  gelesen, und ein Hintergrundprozess des Skripts ist nach dem Timeout nachweislich
  beendet (ohne Gruppen-Kill schlägt der Test fehl).

### Dokumentation

* **[`docs/ABNAHME-ZERTIFIKAT-IMPORT.md`](docs/ABNAHME-ZERTIFIKAT-IMPORT.md)**
  ist der Prüfplan zum Zertifikat-Import, im Stil von
  [`docs/ABNAHME-ICMP-DNAT.md`](docs/ABNAHME-ICMP-DNAT.md): Ausgangslage
  sichern, importieren (mit `journalctl`-, Audit-, Datei- und
  `openssl s_client`-Gegenproben), ein zweites Speichern und ein zweiter Import,
  ein abgelehnter Schlüssel bei weiterlaufender Site, drei Rückwege — und am
  Ende, was der Lauf nicht abdeckt (fehlendes Zwischenzertifikat, SAN-Passung,
  Passphrase, Erneuerung, Migration 0013 auf Bestand). Bei ACME-Sites prüft der
  Plan mit, dass `acme.json` nach dem Import weg ist.
* **[`docs/OFFEN.md`](docs/OFFEN.md)** ist die Abhakliste zum Stand 0.3.4: was
  über aaPanel hinausgeht (mit Belegstelle und einem Prüfkommando je Punkt), was
  nur noch abgenommen werden muss, welche Features fehlen (mit Begründung,
  Aufwand und Einstieg), was bewusst nicht kommt und in welcher Reihenfolge es
  weitergeht. Sie ersetzt die Roadmap nicht und liegt ab dem nächsten Paket auch
  unter `/usr/share/doc/kodimans-panel/OFFEN.md`.
* **README**: Die Wellen-Tabelle reicht bis 13, der Abschnitt „Offen“ verweist
  auf die Abhakliste, und das Integritätsmanifest steht dort nicht mehr als
  offener Punkt (gebaut mit Punkt 38).
* **Doku zum Zertifikat-Import**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
  hat einen eigenen Abschnitt „Eigenes Zertifikat importieren
  (`CertificateImport`)“ — Reihenfolge (erst prüfen und schreiben, dann
  `tls = imported`), was im Staging geprüft wird, warum `apply_site` für
  `Imported` nichts tut und warum Migration 0013 die Tabelle neu baut; das
  `siteform.rs`-Verzeichnis nennt `imported` als vierten TLS-Modus.
  [`docs/OFFEN.md`](docs/OFFEN.md) führt den Punkt jetzt unter „Nachweis offen“
  (Abnahme mit einem echten Paar) statt unter „fehlt“, und Abschnitt 6 warnt vor
  dem Update auf 0013 (`panel.db` vorher kopieren).
* **`docs/INSTALL-UBUNTU.md` §4.5: Domain ohne Port, obwohl 443 vergeben ist.**
  Bisher endete 4.2 beim Umweg über einen freien Port — genau der Fall, in dem
  im Browser die Startseite des NAS erscheint. 4.5 nennt die drei Wege: 443
  gehört der VM (Regelfall), das fremde Gerät schaltet per Reverse Proxy vor
  (Beispiel DSM, Ziel bewusst **https** statt `http://…:80`, sonst läuft die
  Umleitung im Kreis), oder ein Cloudflare-Tunnel ohne Portfreigabe. Dazu das
  Zertifikat (http-01 beim NAS oder Import des Paares aus
  `/etc/kodimans-panel/tls/`) und die `set_real_ip_from`/`real_ip_header`-Zeilen,
  ohne die Audit-Log, Client-Sperre, Login-Bremse und `fail2ban` nur die
  Proxy-Adresse sehen — mit Prüfkommando (`tail -1 access.log`, erste Spalte)
  und der Warnung vor `0.0.0.0/0`. Die Vorlagen im Paket bleiben unverändert;
  4.2 und das Fehlerbild „Zertifikat eines anderen Geräts“ in 4.3 verweisen
  dorthin. Ergänzend sagt 4.2, warum die IONOS-Zone nicht im DDNS-Dialog eines
  NAS landet (Query-URL mit Variablen gegen `X-API-Key`-Kopf der IONOS-API) und
  dass ein Reverse Proxy keine eigene DDNS-Zeile braucht.
* **`docs/INSTALL-UBUNTU.md` §4.5, Zertifikat beim vorgeschalteten Gerät.** Der
  Satz „bei DSM genügt http-01“ war falsch: der Let's-Encrypt-Assistent bietet
  nur Namen aus der **DDNS-Liste** an, und der Apex lässt sich dort nicht
  eintragen (Query-URL-Variablen gegen `X-API-Key`, siehe 4.2). 4.5 beschreibt
  jetzt den **Import** des Paares aus `/etc/kodimans-panel/tls/` (privater
  Schlüssel, `fullchain` mit Kette, Zwischenzertifikat leer, Zuordnung unter
  *Einstellungen*), die Abholbefehle, die Gegenprobe am SHA-256-Fingerabdruck und
  den Haken: die Kopie **altert**, weil acme.sh auf der VM erneuert und
  `panel-cert-check` nur warnt. Dazu die Variante zu Weg a — 443 gehört der VM,
  fremde Namen reisen per `ssl_preread` unverändert zum anderen Gerät, das dort
  sein eigenes Zertifikat behält (Preis: VM als SPOF).
* **`docs/INSTALL-UBUNTU.md` §4.5, Port 80 beim vorgeschalteten Gerät.** Der
  gemessene Fehler: `http://example.com` liefert keine 301 auf 443, sondern DSMs
  Wechselseite mit `location.replace("https://" + host + ":5001")`, und auf 5001
  liegt DSMs eigenes Zertifikat — im Browser „Nicht sicher“, obwohl 443 sauber
  antwortet. 4.5 nennt die Prüfkommandos (`curl -w '%{http_code} ->
  %{redirect_url}'`, `openssl s_client`), die zwei Auswege (immer `https://`,
  oder zweiter Reverse-Proxy-Eintrag HTTP 80 → `https://<VM>:443`) und HSTS in
  der lokalen Vhost-Kopie — die UI-Vorlage setzt es bewusst nicht, eigene Sites
  schon.
* **`docs/INSTALL-UBUNTU.md` §4.5, HSTS am vorschaltenden Gerät.** Dritter Weg
  gegen den `:5001`-Sprung, in DSM über *Benutzerdefinierte Kopfzeile* des
  Reverse-Proxy-Eintrags (`max-age=15768000; includeSubdomains`). Mit den drei
  Vorbehalten: wirkt erst nach dem ersten HTTPS-Aufruf, pinnt hostweit alle
  Ports und künftige Unterdomains, verfällt mit `max-age` (sechs Monate, also
  muss der Header weiterkommen); `preload` ohne Listeneintrag wirkungslos. Wer
  später auf Weg a umstellt, muss HSTS in der lokalen UI-Vhost-Kopie selbst
  setzen.
* **Die Handbücher tragen keine Werte aus einem konkreten Anschluss.** Wer das
  Paket installiert, hat in der Regel kein NAS vor der Tür; die Beispiele im
  Spiegel heißen deshalb `example.com`, `198.51.100.7` und `203.0.113.120`/`.5`
  (`docs/ABNAHME-DNS01.md` §9, `docs/RELEASE.md`), und §4.5 nennt das
  vorschaltende Gerät als ein Beispiel neben QNAP und TrueNAS. Code,
  `packaging/` und alle Vorlagen bleiben unverändert — der direkte Weg
  (443 → VM) ist und bleibt der Regelfall, ohne `set_real_ip_from` und ohne HSTS.

* **`docs/ABNAHME-DNS01.md` §9: die Abnahme ist vollständig.** Der letzte
  Punkt aus §5 („`certificate_dns_finish_failed` steht im Audit“) brauchte den
  Web-Pfad: die Aktion wird an genau einer Stelle geschrieben, in
  `crates/panel-web/src/routes/sites.rs` nach `DaemonError::Remote`, während der
  CLI-Weg (`Request::AcmeDnsFinish`) nichts protokolliert und ein Ersatz über
  die API fehlt (`api_tokens` leer, `Form<CsrfForm>` plus `guard_write`). Der
  Knopfdruck ist am 5.12.2026 erfolgt: `/audit` zeigt die Zeile, die
  PEM-Summen sind unverändert, `acme-pending.json` wurde danach von Hand
  entfernt. §9 hält außerdem zwei Beobachtungen fest, die beim nächsten Lauf
  Zeit sparen — eine wiederholte Bestellung für einen bereits geprüften Namen
  liefert **null** Records (die CA verwendet die Autorisierung wieder, der
  Fehlerfall braucht also einen frischen Namen), und `start_dns_order`
  protokolliert die *konfigurierte* Directory, während der Client aus dem
  `directory` in `acme-account.json` gebaut wird.
  [`docs/OFFEN.md`](docs/OFFEN.md) führt den Punkt deshalb nicht mehr unter
  „Nachweis offen“.

## [0.3.4] - 3.12.2026

### Behoben

* **Das `.deb` nennt in seiner eigenen Doku wieder seine Version.** Das
  veröffentlichte 0.3.3-Paket trug unter
  `/usr/share/doc/kodimans-panel/README.md` noch den Satz „Der aktuelle Stand
  ist **0.3.2**“: gebaut wurde es auf der Test-VM, bevor der Doku-Nachzug
  committet war. `CHANGELOG.md`, `control` und die Binaries meldeten 0.3.3 —
  falsch war nur die mitgelieferte README. 0.3.4 ist derselbe Code mit
  nachgezogenen Dokumenten; die Binaries unterscheiden sich allein in der
  eingebauten Versionsnummer.

### Geändert

* **Release-Assets kommen aus dem CI-Artefakt des Tags.** Bisher entstand das
  `.deb` für Release-Seite und APT-Pool vor dem Tag, also aus einem Baum,
  der noch nicht den letzten Dokumentstand trug — bei 0.3.3 `7df1f39b…` gegen
  CI-Artefakt `5915c716…`, bei 0.3.2 `b90a33a5…` gegen `e8c8e8cc…`. Ab 0.3.4
  gilt: alle inhaltlichen Änderungen vor dem Paketbau committen, das `.deb` aus
  dem Artefakt des getaggten Laufs nehmen. Begründung und Hashes stehen in
  `docs/RELEASE.md`, Abschnitt 4.

Im `.deb` ändert sich nur `/usr/share/doc/kodimans-panel/README.md`; Units,
Konfiguration, Binär-Schnittstelle und die Skripte in `packaging/` liegen
unverändert bei.

## [0.3.3] - 3.12.2026

### Behoben

* **Die Startseite des APT-Repositorys entsteht jetzt beim Bauen.** `dist/apt/`
  enthielt keine `index.html` — sie lag nur im `gh-pages`-Branch, den jeder
  Neuaufbau komplett ersetzt. Danach antwortete die Wurzel der Pages-URL mit
  `404`, während `dists/…` und die `.deb` erreichbar blieben; apt merkt davon
  nichts, weil es nur unterhalb von `dists/` lädt. Beim Schnitt von 0.3.2 kam
  die Datei deshalb per API aus dem alten Stand zurück. Jetzt ist
  `packaging/apt/index.html` die Vorlage: `build-repo.sh` kopiert sie als
  `0644` nach `<out>/index.html` und bricht mit „missing template“ samt Pfad ab,
  wenn sie fehlt — gesucht wird neben dem Skript, damit eine Kopie außerhalb
  des Baums ihre Vorlage ebenfalls findet. `selftest.sh` prüft, dass die Datei
  im gebauten Repository liegt und weltlesbar ist, `build-repo-test.sh` prüft
  zusätzlich `--fresh`, dass die Seite außerhalb von `dists/` bleibt (also
  nicht in `Release` steht) und dass sie kein `<script>` enthält.

### Geändert

* **`build-repo.sh --help` druckt den Kopf jetzt vollständig.** Der Hilfetext
  kam aus einem festen Zeilenbereich (`sed -n '2,20p'`); die Layout-Liste wuchs
  um die `index.html` und wäre abgeschnitten worden. Jetzt läuft der Kopf bis
  zur ersten Codezeile (`sed -n '2,/^set /p'`), ein zweiter Durchlauf filtert
  sie heraus — eine `{ … }`-Gruppe in einer Zeile versteht BSD-`sed` nicht.
* **`packaging/apt/selftest.sh` erklärt jetzt den stillen Leerfall.** Liegt die
  `.deb` im Arbeitsverzeichnis, in dem der Test läuft, überspringt
  `apt-get download --print-uris` sie als „schon vorhanden": Rückgabewert `0`,
  **keine** URI — und der Test meldete „apt resolved … outside the pool",
  obwohl der Pool in Ordnung war. Beim Schnitt von 0.3.2 hat genau das eine
  Fehlersuche ausgelöst; die Meldung nennt jetzt die gefundene Datei und den
  Ausweg (anderes Verzeichnis oder Pfad außerhalb). Fachlich unverändert, der
  grüne Lauf bleibt grün.

Im `.deb` ändert sich nur `/usr/share/doc/kodimans-panel/`: `README.md`,
`CHANGELOG.md` und `docs/ARCHITECTURE.md` sind neu, die Binaries unterscheiden
sich allein in der eingebauten Versionsnummer. Units, Konfiguration und die
Skripte in `packaging/` liegen unverändert bei; die Startseiten-Vorlage und die
Repository-Werkzeuge sind nicht Teil des Pakets.

## [0.3.2] - 3.12.2026

### Behoben

* **Der nginx-Sandbox-Test `hotlink_protection_answers_403_for_a_foreign_referer`
  konnte auf einem belasteten Rechner rot werden.** Der erste CI-Lauf des
  öffentlichen 0.3.1-Stands scheiterte daran: nach dem `403` prüften drei
  Folgeabfragen die Antwort genau einmal, und ein Reload ersetzt *alle* Worker —
  die nächste Verbindung kann noch bei einem alten landen, der die vorherige
  Konfiguration ausliefert (`200` ohne `Cache-Control: immutable`). Jede der drei
  Prüfungen pollt jetzt selbst (`poll_response`) statt einmal zu messen; die
  Assertion bleibt dieselbe, der Timeout ebenfalls 30 s.
* **`acceptance-web.sh` scheiterte in CI an `shellcheck` 0.9 (`SC2015`).** Die
  Prüfung „Formular zeigt Port und MaxAuthTries" stand als `A && B || die` da;
  `shellcheck` 0.9.0 (Ubuntu 24.04, alle Stufen) meldet das als `SC2015`, auch
  wenn `die` abbricht. Jetzt ein `if` über beide Werte. Nachgestellt mit
  `shellcheck-py` 0.9.0.6: vorher `SC2015`, nachher keine Meldung.

Kein Paketinhalt geändert: Testcode und Proxmox-Werkzeug, keine Datei aus dem
`.deb`. `0.3.1` bleibt als veröffentlichter Stand stehen; diese Version macht
den Tag nur CI-grün.

## [0.3.1] - 3.12.2026

### Behoben

* **paneld konnte die SSH-Einstellungen nicht speichern (`/security/ssh`).** Der
  fünfte VM-Lauf war 60/68 grün; alle acht Fehlschläge hatten eine Ursache: jedes
  Speichern antwortete `422`, und `/etc/ssh/sshd_config.d/kodimans-ssh.conf`
  entstand nie. Der Daemon war nicht schuld - `sshd -t` nahm das gerenderte
  Fragment an (rc=0) -, und das Journal blieb leer, weil der Fehler nur als
  IPC-Antwort zurückgeht. Die Ursache stand in der Unit: `ProtectSystem=strict`
  macht alles read-only, was nicht in `ReadWritePaths` steht, und **`/etc/ssh`
  fehlte** in der Liste. `write_atomic` scheiterte mit
  „Read-only file system (os error 30)", bevor `sshd -t` überhaupt lief. Dieselbe
  Lücke wie 0.2.1 bei der Slow-Query-Log-Datei. Betroffen war nicht nur die
  Seite: die SFTP-Konten einer Site schreiben ihre `Match`-Blöcke nach
  `/etc/ssh/sshd_config.d/kodimans-sftp-<slug>.conf`, also war auch Anlegen und
  Ändern eines SFTP-Kontos auf einer echten Installation kaputt.
  * `packaging/systemd/paneld.service`: `/etc/ssh` in `ReadWritePaths`.
  * `packaging/debian/postinst`: legt `/etc/ssh/sshd_config.d` an - der Eintrag
    steht ohne `-`, ein fehlendes Verzeichnis würde den Start verhindern.
  * `packaging/smoke-test.sh` und `packaging/proxmox/verify-vm.sh`: prüfen den
    Eintrag, damit die Lücke nicht wieder unbemerkt zurückkommt.
  Beweis vor dem Lauf: `systemd-run` mit `ProtectSystem=strict` und
  `ReadWritePaths=/etc/ssh` schreibt die Datei, ohne den Eintrag kommt genau die
  Meldung, die als `422` zurückkam. Der sechste VM-Lauf ist **68/68 grün**
  (`web acceptance passed.`); `sshd -T` folgt dem gespeicherten `MaxAuthTries`,
  ein zweiter Save mit gleichen Werten lässt die Datei unangetastet.
* **`acceptance-web.sh`: drei falsche Fehlschläge aus dem fünften Lauf.** Punkt
  48 meldete drei Schutz-Prüfungen als offen, obwohl die Datei korrekt war, und
  die SSH-Fehler verrieten ihren Grund nicht.
  * **`nginx`-Reload ist asynchron.** `systemctl reload nginx` kehrt zurück,
    bevor die neuen Worker die Verbindungen übernommen haben; eine einzelne
    Abfrage direkt danach antwortet noch aus dem alten Kontext (gemessen: nach
    dem Lauf lieferte derselbe Aufruf 403). Neues `web_expect` pollt mit 0,3 s
    Abstand bis zu acht Sekunden, bis der erwartete Code steht, und gibt den
    letzten Code zurück, damit ein echter Fehlschlag denselben Text behält. Alle
    vier Prüfungen aus §48 nutzen es.
  * **`mtime` war zu grob.** `stat -c %Y` hat Sekundenauflösung; „der zweite
    Save darf die Datei nicht anfassen" war damit nicht entscheidbar. `mtime_of`
    nimmt jetzt `stat -c '%y'` (Fallback `stat -f '%Fm'`, Nanosekunden), und ein
    leerer Wert fällt sofort auf, statt zwei leere Strings zu vergleichen.
  * **Der 422-Hinweis zeigte den Seitentitel.** `answer_hint` nahm die ersten
    160 Zeichen des Bodys - also „Kodimans Server Panel — SSH /* Dark-Theme …".
    Jetzt liest es zuerst den `<div class="alert">`-Block der gerenderten Seite
    und schneidet das Stylesheet heraus; ein Klartext-Fehler aus der
    Formularextraktion wird weiterhin durchgereicht.
* **`acceptance-web.sh`: die Listenprüfung war nicht eindeutig.** Der zweite
  VM-Lauf war 20/21 grün; der eine Fehlschlag („the rule is still listed after
  removing it") war wieder das Skript: `ufw status` und `/etc/ufw/user.rules`
  waren auf dem Host **sauber**, die Regel war wirklich weg. Zwei Ursachen sind
  möglich, beide sind ausgeschlossen:
  * `curl -o` lässt bei einem Transportfehler die **alte** Datei stehen — geprüft
    wurde dann die Seite von vor dem Löschen. `req` leert den Body jetzt vor
    jedem Aufruf, und beide Listenprüfungen verlangen `code = 200`.
  * `grep '203.0.113.7'` traf jede Erwähnung der Adresse. Geprüft wird jetzt die
    Zeile der Regel selbst (`name="from" value="203.0.113.7"`, das versteckte
    Feld des Entfernen-Formulars aus `firewall_rule_row`). Ein Fehlschlag nennt
    die Fundstelle (`where`) statt nur den Satz. Der dritte VM-Lauf ist damit
    **21/21 grün** (`/root/acceptance-2026-12-03-3.log`); danach geprüft:
    `docker.service` ohne Neustart, `ufw` und `/etc/ufw/user.rules` ohne Rest der
    Testregel. Die Web-Abnahme für 0.3.0 ist vollständig.
* **`acceptance-web.sh`: fünf falsche Fehlschläge im ersten echten Lauf.** Der
  Bericht meldete „400" für jede Firewall-Aktion, „could not read the rendered
  form" für die vier `<select>`-Felder und einen fehlgeschlagenen Logout — alles
  Fehler im Prüfskript, nicht im Panel. Vier Ursachen:
  * Der CSRF-Token wurde aus dem Cookie-Jar gelesen. Nach dem `301` auf `https`
    liegen dort zwei `rp_csrf`-Einträge (http und https), der ältere trägt noch
    den Gast-Token von vor der Anmeldung. Das Skript liest ihn jetzt aus dem
    gerenderten Formular, also genau den Wert, den der Handler vergleicht.
  * `token=$(csrf)` stand an drei Stellen **nach** einem POST; dort ist der Body
    ein leerer Redirect. Die überflüssigen Abfragen sind entfernt — der Token
    ist je Sitzung konstant (HMAC über die Sitzungs-ID).
  * `select_value` hielt einen leeren Wert („nicht gesetzt") für ein fehlendes
    Feld, deshalb galten `log_driver`, `cgroup_driver`, `iptables` und `ipv6`
    als unlesbar. Existenz (`has_field`) und Wert sind jetzt getrennt.
  * Ein `400` des CSRF-Wächters („Formular abgelaufen") wurde als inhaltliche
    Ablehnung gewertet — `registry login`, „invalid log size" und der Logout
    waren dadurch grün, obwohl das Formular verworfen wurde. `csrf_rejected`
    unterscheidet beides; `bad` hängt den Hinweis `[CSRF: …]` an.
* **`acceptance-web.sh`: Abbruch hinterlässt keine Sperre.** Wird die Regel für
  `203.0.113.7` angelegt und der Lauf bricht danach ab, entfernt `cleanup` sie
  wieder (`--keep-rule` ausgenommen).
* **`acceptance-web.sh`: leeres Array unter `set -u`.** Ohne `--insecure` brach
  die Erreichbarkeitsprüfung auf bash 3 mit `insecure_curl[@]: unbound variable`
  ab; `${arr[@]+…}` macht das leere Array zulässig.
* **`verify-vm.sh` verschluckte den Namen einer fehlgeschlagenen Unit.** Über
  `ssh -tt` setzt systemd den Statusmarker `●` in eine eigene Spalte; die Prüfung
  las nur die erste und meldete `1 failed: ●`, während `systemctl status ●` mit
  „Invalid unit name" antwortete — der Name, auf den es ankommt, fehlte im
  Bericht. Der Marker wird jetzt entfernt, notfalls die zweite Spalte gelesen;
  der VM-Lauf nennt die Unit wieder beim Namen.

### Geändert

* **`acceptance-web.sh` sagt, wenn Docker nicht läuft.** Der Neustart-Check
  vergleicht `ActiveEnterTimestampMonotonic`; ohne aktiven Daemon war das ein
  stilles „ok". Jetzt steht dort eine `warn`-Zeile, und Liste/Löschprüfung der
  Firewall entfallen sauber, wenn die Regel nicht angelegt wurde.

## [0.3.0] - 2026-12-03

Drei Wellen in einem Schnitt: Welle 7 (Rate-Limits je Site, SQL-Konsole nur
lesend, Pfadregeln im Proxy), Welle 8 (Sicherheit und Betrieb: Uptime-Alarme,
Härtungs-Check, Statistik-Ausbau, Integritätsmanifest) und Welle 9 und 10
(zweiter Docker-Abgleich, dann echter Betrieb: Verlauf, Website-Schutz,
SSH-Verwaltung, WordPress-Härtung, Datei-Upload und `chmod`). Die Version springt
von 0.2.7 auf 0.3.0, weil das Verhalten an mehreren Stellen dazukommt, ohne
etwas zu brechen: neue Seiten, neue IPC-Operationen, neue Dateien im
Paket-Zuschnitt — kein Migrationsschritt für bestehende Installationen (neue
Datenbankmigrationen laufen beim Start, `0009` bis `0011`).

### Hinzugefügt

* **`acceptance-web.sh`** (`packaging/proxmox/`). Die drei Abnahmewege, die eine
  angemeldete Sitzung brauchen, sind jetzt ein Aufruf statt Handarbeit:
  Registry-Login gegen `registry.invalid` (RFC 2606) mit der Zusicherung, dass
  das Passwort weder in der Antwort noch auf der Seite steht, Logout eines
  unbekannten Servers, Daemon-Einstellungen (ungültige Größe → 4xx; unveränderte
  Werte → `ok=unchanged` und `ActiveEnterTimestampMonotonic` von
  `docker.service` unverändert) und die Firewall-Regel ohne Port (ohne Quelle →
  4xx mit Begründung, mit `--firewall` anlegen und wieder löschen). Das Passwort
  kommt aus einer Datei mit `0600` und steht nie in der Prozessliste.

* **Docker-Speicherbelegung** (`/docker`, Welle 9, Punkt 40). Karte
  „Speicherbelegung“ aus `docker system df`: Größe und freigebbarer Anteil je
  Objektart (Images, Container, Volumes, Build-Cache) mit Prozentbalken in CSS.
  Gelesen wird die **Tabelle** und nicht `--format` — das Flag kennt `system df`
  erst ab Docker 25, die Tabelle druckt seit 1.x dieselben Zeilen; die Zeile
  wird von rechts gelesen, weil nur der Typ Leerzeichen enthält
  (`Local Volumes`), und beide Formen der Prozent-Angabe sind akzeptiert. Kein
  Prune-Knopf: `docker system prune` löscht Images, die kein Container mehr
  benutzt. `panelctl docker df` und ein eigener `verify-vm.sh`-Schritt drucken
  dieselben Zeilen.

* **Registry-Zugänge** (`/docker/registries`, Welle 9, Punkt 41). Das Panel
  speichert **kein** Registry-Passwort: die Seite zeigt die Server aus dockers
  eigener `config.json` (nur Name und „hat Zugangsdaten“ — das `auth`-Feld ist
  `base64(user:password)` und wird nie gelesen), meldet per
  `docker login --password-stdin` an und per `docker logout <server>` ab. Damit
  gibt es keinen zweiten Speicherort und nichts zu rotieren; das Passwort reist
  über stdin, nie über die Kommandozeile. Server und Benutzer werden geprüft
  (kein führendes `-`, keine Leerzeichen), ein Passwort mit Zeilenumbruch wird
  abgelehnt. Admin-only, Audit `docker_registry_login`/`_logout` mit Server und
  Benutzer, `credsStore`/`credHelpers` als Hinweis auf der Seite.

* **Daemon-Einstellungen** (`/docker/daemon`, Welle 9, Punkt 42). Formular für
  `registry-mirrors`, `log-driver` mit `log-opts.max-size`/`max-file`,
  `cgroupdriver`, `iptables` und `ipv6` (jeweils drei Zustände: nicht gesetzt,
  ja, nein). Gespeichert wird **gemerged**: fremde Schlüssel und fremde
  `log-opts` bleiben stehen und werden auf der Seite benannt. Danach
  `systemctl restart docker` und `docker version` — antwortet der Daemon nicht,
  schreibt `paneld` die vorherige Datei zurück und startet erneut, statt den
  Betreiber mit einer kaputten `daemon.json` und ohne Konsolenzugang
  zurückzulassen. Ohne Änderung kein Neustart. `panelctl docker daemon` zeigt
  den Zustand nur lesend.

* **Firewall-Regel ohne Port** (`/firewall`, Welle 9, Punkt 43). Eine Regel
  darf jetzt ohne Port gelten und deckt dann alle Ports einer Quelle
  (`ufw deny from 203.0.113.7`) — eine Adresse in einer Zeile sperren statt
  portweise. Im Formular bleibt das Portfeld leer, das Protokoll ist dann
  „TCP+UDP“, und ohne Quelle lehnt sowohl die Seite als auch der Daemon ab
  (sonst meint die Regel den ganzen Host). `ufw status` druckt solche Regeln mit
  `Anywhere` im Ziel; der Parser erkennt sie, die Tabelle zeigt „alle Ports“,
  und die Regel lässt sich wieder löschen. ICMP-Regeln und Port-Weiterleitung
  bleiben zurückgestellt (Punkt 52).
* **Dateirechte setzen** (`/sites/{slug}/files`, Welle 10, Punkt 51 — der
  `chmod`-Teil). Ein eigenes Formular im Dateimanager setzt die Rechte einer
  Datei oder eines Verzeichnisses im **aktiven Release**: Oktal (`644`, `0644`
  oder `0o644`), `0o000`–`0o777`. `setuid`, `setgid` und `sticky` lehnt der
  Daemon ab (eine `4755`-Datei im Docroot ist eine Rechteausweitung, keine
  Reparatur), ebenso einen Symlink (sein Ziel gehört jemand anderem) und das
  Release-Wurzelverzeichnis. Das Web parst die Oktalzahl selbst, damit ein
  Tippfehler als `422` mit Begründung auf der Seite landet und den Daemon nie
  erreicht; der Daemon prüft dieselbe Grenze erneut. Jede Änderung steht als
  `file_chmod` mit Pfad und Modus im Audit-Log.

* **Datei-Upload in den Dateimanager** (Welle 10, Punkt 51 — der Upload-Teil).
  Ein Formular auf `/sites/{slug}/files` lädt eine Datei in das angezeigte
  Verzeichnis des **aktiven** Releases. Das Web streamt
  `multipart/form-data` in 512-KiB-Blöcken über vier typisierte Operationen
  (`SiteFileUploadBegin`, `SiteFileUploadChunk`, `SiteFileUploadCommit`,
  `SiteFileUploadAbort`); der Daemon staged die Bytes in `<root>/uploads`
  (root-only, wird beim Start geleert) und veröffentlicht sie erst beim Commit:
  Scratch-Datei im Zielverzeichnis, `0644`, Eigentümer des Verzeichnisses,
  `hard_link` unter den Zielnamen. Ein vorhandener Name wird **nicht**
  überschrieben, das Ziel läuft durch denselben Jail wie der Dateibrowser, nur
  der Basisname des `filename` wird verwendet, und das Limit ist 64 MiB
  (`client_max_body_size`, `MAX_UPLOAD_BYTES`) auf allen drei Ebenen. Jeder
  Fehler bricht ab und räumt die Staging-Datei; Audit `file_upload` mit Pfad
  und Größe.

* **Integritätsmanifest je Release** (Welle 8, Punkt 38). Nach jedem Deploy
  (ZIP, Git, Restore) schreibt `paneld` `<site_root>/manifests/<release>.json`
  mit SHA-256, Größe und Pfad jeder regulären Datei — außerhalb des Docroots.
  `/sites/{slug}/integrity` vergleicht den aktiven Release über denselben Jail
  wie der Dateimanager und zeigt **neu**, **geändert** und **fehlt** (Zähler
  vollständig, Listen auf 200 gekürzt); Grenzen sind 20 000 Dateien und 512 MiB,
  darüber sagt die Seite den Grund statt minutenlang zu hashen. „Manifest neu
  aufnehmen“ schreibt den aktuellen Stand neu, ist **admin**-only und steht als
  `integrity_accept` im Audit-Log. `panelctl integrity <slug>` gibt dieselben
  Zeilen aus (Exit 0 = unverändert, 2 = Abweichung), und der Alarm
  `integrity:<slug>` läuft in einem eigenen Lauf alle sechs Stunden über die
  vorhandene Notify-Pipeline — nur für Sites, die ein Manifest haben. Ein
  Manifest ist eine Diagnose, keine Signatur: wer den Release schreiben darf,
  darf auch das Manifest schreiben.

* **WordPress-Härtung aus dem Preset** (Welle 10, Punkt 50). Eine statische Site
  mit PHP und dem Preset `wordpress` bekommt vier Regeln in den Vhost, ohne
  Plugin und ohne Datei im Release: `xmlrpc.php` antwortet `403` (die REST-API
  bleibt erreichbar), `wp-config.php`, `readme.html` und `license.txt` werden
  nicht ausgeliefert, in `wp-content/uploads/` wird kein PHP ausgeführt, und
  `wp-login.php` ist auf **5 Anfragen pro Minute und Client** begrenzt (`429`,
  `burst=10`) — über eine eigene `limit_req`-Zone `kodimans_<slug>_login`, die
  im bestehenden `conf.d`-Fragment mitgeschrieben wird. Das Preset **ist** die
  Entscheidung: kein zusätzliches Häkchen, keine Migration, und ein Deploy kann
  die Regeln nicht überschreiben. Die WordPress-Seite zeigt, ob die Härtung
  aktiv ist, und nennt jede Regel — oder sagt, welches Preset fehlt.
  Ohne PHP bleibt es beim bisherigen Verhalten (`\.php$` → `404`).

* **SSH-Einstellungen des Hosts** (`/security/ssh`, Welle 10, Punkt 49). Port,
  `PasswordAuthentication`, `PermitRootLogin` und `MaxAuthTries` als eigenes
  Fragment `<sshd_dir>/kodimans-ssh.conf` — das Panel schreibt nie in
  `sshd_config` selbst. Vor jedem Reload läuft `sshd -t`; lehnt sshd die Datei
  ab, wird die vorherige **byte-genau** zurückgeschrieben und die Seite nennt
  den Grund. Die Seite zeigt zwei Spalten: was das Panel schrieb und was
  `sshd -T` tatsächlich anwendet — eine spätere Drop-in-Datei der Distribution
  gewinnt, und der Unterschied steht als Hinweis darunter. Port 80/443 werden
  abgelehnt (die gehören nginx), `MaxAuthTries` ist auf 1–10 begrenzt; ein
  Portwechsel öffnet **keine** Firewall-Regel — die Seite sagt das, statt still
  einen Port zu öffnen. Dazu die autorisierten Schlüssel von root als Typ und
  Kommentar (nie der Schlüsselkörper) und ein Hinweis auf das Auth-Log für die
  letzten Anmeldungen. Lesen darf jede Rolle, Schreiben braucht Schreibrecht;
  jede Änderung steht als `ssh_save` im Audit-Log. Ein Host ohne `sshd` (Dev,
  Container) bekommt `available: false` mit Begründung statt einer Fehlerseite.

* **Website-Schutz je Site** (Welle 10, Punkt 48). Das Formular „Site
  bearbeiten“ hat ein Fieldset „Website-Schutz“ mit drei Schaltern, die alle
  reines nginx sind und damit vor jedem Reload durch `nginx -t` geprüft werden:
  `methods` erlaubt nur `GET`, `HEAD`, `POST` und `OPTIONS` (alles andere
  antwortet `405`), `guard_paths` liefert `wp-config.php` sowie `*.sql`,
  `*.bak`, `*.old`, `*.orig`, `*.swp`, `*.zip`, `*.tar.gz` und `*.tgz` nie aus
  (`403`), `block_scanners` weist leere User-Agents und zwölf fest im Binary
  stehende Scan-Werkzeuge (`sqlmap`, `nikto`, `nmap`, `masscan`, `acunetix`,
  `nessus`, `wpscan`, `dirbuster`, `gobuster`, `nuclei`, `zgrab`, `morfeus`)
  ab. Die User-Agent-Klasse ist ein `map` im `http`-Kontext und reist im
  bestehenden Fragment `conf.d/kodimans-limits.conf` mit — eine Datei, ein
  Include, keine Variable ohne Definition; ein ausgeschalteter Schalter
  hinterlässt weder Fragment noch `if`. Bewusst nicht dabei: Freitext-Regexe,
  ModSecurity/CRS und eine globale Referrer-Sperre (die deckt `hotlink` für
  Assets; global bräche sie mehr, als sie schützt). Ein Vhost ohne
  Schutz-Angabe bleibt Byte für Byte derselbe — das Feld ist `Option` mit
  `serde(default)`.

* **Statistik-Verlauf** (Welle 10, Punkt 47). `/sites/{slug}/stats/history`
  beantwortet die Frage, die die Live-Statistik nicht kann: „wie war der letzte
  Monat?“. Der Daemon rechnet alle zehn Minuten die letzten acht Tage des
  Access-Logs nach und merged das Ergebnis in `<root>/stats/<slug>.log` — ein
  Tag wird dabei **ersetzt**, nie doppelt gezählt, also ohne Offset-Buchhaltung
  und ohne Zustand nach einem Neustart; geschrieben wird nur, wenn sich etwas
  geändert hat, und zwar über `…tmp` + `rename`. Eine Zeile je Tag mit Requests,
  Bytes, 4xx, 5xx, Besuchern und Crawler-Zugriffen, nur Tage mit Traffic,
  Aufbewahrung 90 Tage relativ zum neuesten Tag, Datei `0600`, Verzeichnis
  `0700`. Die Seite zeigt Fenster 7/30/90 mit Balken je Tag, Summen, Ø pro
  aktivem Tag, Fehlerquote und Crawler-Anteil; `?format=csv` exportiert genau
  diese Zeilen. Gespeichert werden **nur Zähler** — die Besucherspalte ist die
  Anzahl der Tages-Hashes, nie eine Adresse und nie ein Hash. Ältere Daemons
  beantworten den neuen Request nicht; die Seite sagt dann, dass sie den Verlauf
  nicht lesen konnte, statt eine leere Tabelle zu behaupten.

* **Analyse der Site-Statistik** (Welle 8, Punkt 37). `/sites/{slug}/stats`
  zählt aus demselben Access-Log wie bisher, aber mehr: Statusklassen (1xx–5xx)
  mit Anteil und Balken, Top-Referrer, Top-Clients, Top-404 und Besucher je Tag.
  Ein `Referer` wird auf **seinen Host** gekürzt — `example.com/suche` und
  `example.com/kontakt` sind eine Quelle, ein Request ohne `Referer` heißt
  `(direkt)`; ein User-Agent wird auf einen Namen reduziert (`Chrome`, `curl`,
  `Googlebot`), Crawler tragen eine Marke, und `crawler_share` nennt ihren Anteil
  in Prozent. Die **Unique Visitors** sind FNV-1a-Hashes aus Site, Tag und
  Adresse: gezählt wird nur die Mächtigkeit der Menge, weder Adresse noch Hash
  verlassen den Daemon, im Bericht steht eine Zahl je Tag — und der Slug salzt
  den Hash, damit dieselbe Adresse auf zwei Sites zwei Besucher ist. Je Liste
  bleiben zehn Zeilen bei stabiler Sortierung (Treffer, dann alphabetisch),
  `skipped` und das Fenster 1/7/30 Tage sind unverändert. `?format=csv` lädt die
  Tages-Tabelle als Datei (RFC 4180, CRLF, Felder escapt, Formeln neutralisiert);
  der Export geht durch denselben `Request::SiteStats` wie die Seite, damit
  gelesene und heruntergeladene Zahlen nicht auseinanderlaufen. Die Summen der
  alten Felder (`requests`, `bytes`, `client_errors`, `server_errors`) sind
  unverändert — dieselbe Logdatei liefert dieselben Zahlen, und ein älterer
  Daemon ohne die neuen Felder lässt die Seite einfach ohne die neuen Tabellen.

* **Ein-Klick-Vorlagen und ein Katalog im Panel** (Welle 9, Punkt 46). `/docker`
  zeigt jede Vorlage als eigene Karte mit Image, Ports, Verzeichnissen und
  Umgebung — und mit einem eigenen Formular. „Installieren“ legt den Container
  an und startet ihn; bleibt das Namensfeld leer, leitet der Daemon den Namen
  ab (`<präfix><vorlage>-1`, dann `-2`, … bis zum ersten freien) und prüft die
  Kollision **vor** dem Anlegen der Host-Verzeichnisse. Der Browser schickt
  weiterhin nur Vorlage, Name und Tag. Dazu bringt das Panel einen eigenen
  Katalog mit (`panel-system::catalog`: nginx, redis, adminer, whoami), der ohne
  Eintrag in `panel.toml` installierbar ist: zustandslose Images ohne
  Zugangsdaten, Ports nur auf `127.0.0.1`. Eine `[[docker_templates]]`-Vorlage
  gewinnt gegen den Katalog-Eintrag desselben Namens, damit nicht zwei Karten
  mit einer Beschriftung dasselbe Formular öffnen; Datenbanken bleiben in
  `panel.toml`, weil sie ein Passwort brauchen und ein Klartext-Secret nicht in
  den Quelltext gehört. Ohne `docker_allowed_prefixes` stehen die Karten weiter
  da, aber ohne Knopf — was möglich wäre, ist die Information. `panelctl docker
  create --template nginx` funktioniert ohne `--name` (derselbe abgeleitete
  Name). Der Katalog selbst ist getestet: `cargo test` schickt jeden Eintrag
  durch dieselben Prüfungen wie eine Vorlage aus `panel.toml`.

* **Erreichbarkeit und Dienst-Zustand** (Welle 8, Punkt 36). Ein eigener Thread
  im Daemon prüft alle 60 s je Site `http://127.0.0.1:<port>/` mit
  `Host: <domain>` (5 s Timeout, höchstens acht Sites je Lauf) und je Unit des
  Dienst-Katalogs `systemctl is-failed`. `/sites` bekommt die Spalte
  „Erreichbarkeit“ (Punkt + Antwortzeit), `/monitoring` eine Karte mit Zustand,
  Antwortzeit, Fehlschlägen und dem letzten Erfolg sowie den fehlgeschlagenen
  Diensten. Drei Fehlschläge in Folge melden `site-down:<slug>` (Warning), ein
  fehlgeschlagener Dienst `unit-failed:<unit>` (Critical für
  `nginx`/`paneld`/`mariadb`/`panel-web`, sonst Warning); der nächste Erfolg
  schließt das Thema wie bei den übrigen Alarmen. Beide Seiten lesen nur den
  Cache — keine Anfrage wartet auf einen Site-Timeout, ein älterer Daemon ohne
  `Request::Uptime` lässt die Spalte neutral. `panelctl uptime` druckt denselben
  Stand und endet mit Code 2, wenn etwas unten ist. Der Smoke-Test liest das als
  eigenen Schritt und wartet dabei die erste Probe-Runde ab (bis 90 s), statt an
  „the first probe round has not finished yet“ zu scheitern — genau das passierte
  im ersten VM-Lauf. Kein Verlauf in V1, `metrics.log` bleibt unverändert.

* **Docker-Auslastung, Volumes und Netzwerke** (`/docker`). Die Container-Tabelle
  bekommt eine Spalte „Auslastung“: je laufendem Container ein Messpunkt aus
  `docker stats --no-stream` (CPU in Prozent, RAM mit Grenze), ein gestoppter
  Container zeigt `—` statt einer erfundenen Null. Darunter eine Karte
  „Volumes und Netzwerke“ aus `docker volume ls` (Name, Treiber, Pfad) und
  `docker network ls` (Name, Treiber, Geltungsbereich), gekappt auf 50 Zeilen je
  Liste — der Rest steht als Satz daneben. Alle drei Aufrufe sind **nur lesend**
  und dürfen die Seite nicht kaputt machen: ein alter Daemon ohne `stats`, ein
  fehlendes Recht oder ein Timeout wird zu einer Zeile neben der Liste, die
  Container bleiben stehen. `docker volume rm`/`prune` und `daemon.json` bleiben
  bewusst der Shell — das eine löscht Daten unwiederbringlich, das andere gilt
  für jeden Container auf dem Host. `panelctl docker inventory` zeigt dieselben
  Zeilen ohne Browser, `verify-vm.sh` liest den Befehl als eigenen Schritt (ohne
  docker nur eine Notiz).
* **`uptime-drill.sh`** (`packaging/proxmox/`). Der VM-Nachweis für Punkt 36 als
  Skript: `systemctl kill -s KILL` auf eine Unit, warten bis `panelctl uptime`
  sie als `failed` meldet, `systemctl start`, warten bis sie wieder `active` ist
  — mit `trap`, damit ein Abbruch die Unit nicht unten lässt. Die Annahme aus dem
  Plan („`kill -STOP` → `unit-failed`“) war falsch: ein eingefrorener Prozess
  bleibt für systemd `active`, das sieht nur die HTTP-Probe (`site-down`). Der
  Drill trennt die beiden Signale und `verify-vm.sh` liest `panelctl uptime`
  zusätzlich als eigenen Schritt. Auf der Test-VM durchgelaufen: `before` active
  → `failed` (die nächste Runde sah es) → `active`, `drill passed`. Derselbe
  Lauf belegt die Site-Seite: `systemctl stop nginx` bei laufender Site `demo`
  ergab nach drei Runden `demo  down  3 failed in a row`, Exit 2, und nach
  `systemctl start nginx` wieder `demo  up  1 ms`, Exit 0. `push-and-test.sh`
  kopiert das Skript mit und ruft es nach `verify-vm.sh` auf, abschaltbar über
  `--skip-drill` — es läuft zuletzt, weil es nginx absichtlich killt.
* **`panelctl docker inventory`**. Die drei neuen Messungen (`docker stats`,
  `volume ls`, `network ls`) waren bisher nur über die Seite zu sehen, also nur
  mit Sitzung. Der Unterbefehl druckt dieselben Zeilen in eine SSH-Sitzung:
  Auslastung je gemessenem Container, dann beide Listen mit Anzahl, am Ende der
  Satz des Daemons über einen fehlgeschlagenen Aufruf. Er liest ausschließlich;
  `docker list` bleibt die Container-Tabelle.

* **Härtungs-Check** (`/security`). Zwölf Prüfungen, die ausschließlich lesen:
  SSH-Login per Passwort und als root (`sshd -T`), Bindeadresse des Panels,
  Rechte von `panel.toml` und `panel.db`, Zertifikat und Restlaufzeit je Site
  (aus `sites-enabled`), `ufw` inklusive offener Datenbank-Ports,
  fail2ban-`sshd`-Jail, offene Panel-Updates, Alter der jüngsten Sicherung,
  zweiter Faktor der Admin-Konten und PHP-Wartungsende gegen eine Tabelle im
  Code (Stand 2026-12-03, keine Netzabfrage). Jeder Befund nennt Grund und
  Handlung; die Seite sortiert `critical → warn → ok`, die Karte auf `/` zählt.
  **Kein Auto-Fix**: die Operation ist `Request::SecurityAudit`, sie schreibt
  nichts. Eine Prüfung, die nicht laufen konnte, ist eine Warnung — nicht
  „in Ordnung“. Die Konten liegen in `panel.db`, die `paneld` nie öffnet,
  deshalb reicht `panel-web` Name und bestätigten zweiten Faktor im Request
  mit; die elf Host-Prüfungen werden im Daemon eine Minute gecacht, damit die
  Zählkarte nicht bei jedem Aufruf `openssl` je Site startet.

* **Rate-Limits je Site.** Das Site-Formular kennt drei Zahlenfelder
  (Anfragen/Sekunde, Burst, gleichzeitige Verbindungen); `paneld` rendert daraus
  `limit_req … nodelay` und optional `limit_conn`, beide mit Status **429** — 503
  würde „Server kaputt“ behaupten. Die Zonen selbst gehören in den `http`-Block,
  den das Distributionspaket besitzt; statt dort zu schreiben, legt `paneld` je
  Site ein Fragment unter `<paneld>/limits/<slug>.conf` ab und daraus die
  geladene Datei `conf.d/kodimans-limits.conf`. Zwei Sites teilen sich keine
  Zone (eine Zone trägt genau eine Rate), `SiteRemove` räumt mit auf, ein
  fehlgeschlagenes `apply` stellt die Zonendatei byteweise zurück, und eine
  Produktions-Installation ohne `conf.d`-Include bekommt einen Fehler mit Pfad
  statt einer Begrenzung, die nichts begrenzt.
* **SQL-Konsole, nur lesend** (`/databases/{slug}/sql`, Admin/Operator). Ein
  `SELECT`/`SHOW`/`DESCRIBE`/`EXPLAIN`/`TABLE`/`WITH … SELECT` pro Abfrage,
  höchstens 200 Zeilen, 128 KiB Ausgabe, zehn Sekunden Wanduhr (`timeout(1)`).
  Der Guard lehnt ein zweites Statement, Kommentare, `OUTFILE`/`DUMPFILE`,
  `FOR UPDATE` **und jeden Backslash** ab: der `mysql`-Client führt `\!` als
  Shell-Befehl aus, und `paneld` läuft als root. String-Literale werden beim
  Prüfen übersprungen, damit `WHERE action = 'delete'` kein `DELETE` ist. Das
  Statement geht über stdin, die Datenbank über `argv`; jede Zelle wird escapt,
  `NULL` bleibt `NULL`, und der Audit-Log bekommt die gekürzte Abfrage
  (`database_query`) — nicht ihre Daten.
* **Pfadregeln im Reverse-Proxy.** Eine Site kann zusätzlich zum Haupt-Upstream
  Pfade an andere Ziele geben (`/api/ 127.0.0.1:9000`, `/ws/ …`), höchstens
  acht, mit Pfad **und** Endung `/` (sonst fängt `/api` auch `/apix`) und ohne
  `//`, `..` oder Metazeichen. Ein Wechsel des Haupt-Upstreams verliert sie
  nicht: sie liegen in einer eigenen Spalte (`sites.proxy_routes`, Migration
  0011) und nicht in der Enum-Variante. Gerendert wird je Regel ein `location`
  vor dem Catch-all, mit denselben Proxy-Headern, WebSocket-Upgrade und
  Timeouts; `proxy_pass` trägt keinen URI-Teil, der Pfad bleibt also erhalten.
  Eine statische Site lehnt Regeln ab — im Formular und im Daemon.

### Behoben

* **Der ssh-Kanal blieb nach einem erfolgreichen VM-Lauf offen** (`push-and-test.sh`
  hing bei `==> base packages`, während der Gast längst `VM test passed` meldete).
  Ursache war nicht ein Schritt, sondern die Ausgabeumleitung in
  `vm-bootstrap.sh`: `exec > >(tee -a "$log") 2>&1` macht den `tee` zum Kind der
  Shell, und jeder Prozess, der das Skript überlebt, hält das Schreibende dieser
  Pipe — `ssh` wartet dann auf ein EOF, das erst mit dem letzten Enkel kommt. Auf
  der Test-VM gemessen: ein `setsid sleep 20 &` hinter derselben Umleitung ließ
  `ssh` 20 s länger warten, mit `>/dev/null` beim Kind kehrte es sofort zurück.
  Jetzt merkt sich das Skript die PID der Substitution (`tee_pid=$!`), schließt
  am Ende über einen `EXIT`-Trap die eigene Pipe und beendet den `tee` nach
  höchstens 1 s Karenz; der Trap läuft auch über `die`. Derselbe Aufruf kehrt
  damit in Sekunden zurück, unabhängig davon, was im Gast weiterläuft.

* **„Speichern“ unter `/settings` scheiterte auf dem Server an einem
  Read-only-Dateisystem.** Nach dem 405 kam der nächste echte Klick: „Die Datei
  /etc/kodimans/panel.toml ließ sich nicht schreiben: i/o error on
  /etc/kodimans/panel.toml.tmp: Read-only file system (os error 30)“. Richtig so
  — `panel-web` läuft als `panelweb`, und `ProtectSystem=strict` macht `/etc` für
  diese Unit read-only. Statt `/etc/kodimans` an die UI zu geben (ein
  kompromittiertes Frontend könnte dann `profile`, `root`, `sites_enabled` oder
  `php_etc` umlenken, die der Daemon als root auflöst), rendert die UI das
  Dokument jetzt nur noch und schickt es als `Request::ConfigWrite` an `paneld`;
  geschrieben wird es von der Unit, die es ohnehin liest. `paneld.service` hat
  `/etc/kodimans` in `ReadWritePaths`, `panel-web.service` ausdrücklich nicht —
  `smoke-test.sh` und `verify-vm.sh` prüfen beide Richtungen, die Web-Tests
  prüfen, dass die Datei nach einem Speichervorgang unverändert ist und der
  gerenderte Text im Request steht. `/notifications` geht denselben Weg; ohne
  erreichbaren Daemon meldet die Seite den Fehler, statt `stored` zu behaupten.
  Ein `ConfigWrite` ohne `profile` wird abgelehnt, damit kein Dokument
  entsteht, das stillschweigend auf `local-nginx` zurückfällt.
* **„Speichern“ unter `/settings` endete in einem 405.** Das Formular schickte
  auf `/settings`, diese Route beantwortet aber nur `GET` (gespeichert wird
  unter `/settings/save`) — der Browser sah „Method Not Allowed“, und in
  `panel.toml` landete nichts. Die Handler-Tests hatten den Fehler nicht
  gefunden, weil sie `/settings/save` direkt aufriefen statt das Formular zu
  benutzen. Ein neuer Test rendert die Seite, nimmt die `action` aus dem Markup
  und postet genau dorthin; ein zweiter prüft für alle Seiten mit Formularen,
  dass hinter jeder gerenderten `action` eine `POST`-Route liegt (falscher
  CSRF-Token, also ohne Nebenwirkung). Alle übrigen Formulare waren in Ordnung.

* **Der VM-Lauf schwieg, obwohl der Gast weiterarbeitete** (`push-and-test.sh`,
  3.12.2026). Das Protokoll blieb nach `==> base packages` bei 76 Byte stehen, der
  Lauf wurde als Hänger abgebrochen — im Gast lief er weiter und endete mit
  `VM test passed`. Die Ursache ist die Pufferung, nicht ein Schritt: `ssh` ohne
  `-t` gibt dem Gast eine Pipe, deren stdio blockgepuffert ist, also kommt minutenlang
  nichts an, während `apt`/`cargo` arbeiten. `stream_guest` fordert deshalb ein PTY
  (`ssh -tt`), filtert die CRLF-Zeilenenden mit `tr -d '\r'` und reicht die Zeilen
  sofort an den Log weiter; `sudo -n` gehört dazu, weil ein PTY ein unkonfiguriertes
  `sudo` nach einem Passwort fragen ließe, statt zu scheitern. Zusätzlich schreibt
  `step` die Laufzeit mit (`==> smoke test (+7m12s)`), und ein Heartbeat setzt alle
  30 Sekunden eine Zeile in den Log, solange ein langer Schritt läuft — damit ist
  Stille eine Aussage über den Kanal und nicht über den Build. Der Heartbeat wird in
  `close_log` zuerst beendet, sonst hielte er das Schreibende der Pipe offen (genau
  der Hänger, der mit `close_log` schon behoben war). Scheitert ein Schritt, holt das
  Skript die letzten 60 Zeilen von `/var/log/kodimans-vm-test.log` aus dem Gast, weil
  apt/dpkg/systemd ihre Diagnose dorthin schreiben und nicht auf stdout.

* **Fremde `log-opts` in `daemon.json` wurden nicht benannt** (`/docker/daemon`,
  Welle 9, Punkt 42). Eine Datei mit `{"log-opts": {"max-size": "10m",
  "tag": "{{.Name}}", "compress": "true"}}` behielt beim Speichern `tag` und
  `compress`, die Seite und `panelctl docker daemon` schwiegen aber darüber —
  obwohl CHANGELOG und Roadmap zusagen, dass fremde Schlüssel stehen bleiben
  **und benannt werden**. `Settings::other_log_opts` sammelt jetzt jeden
  `log-opts`-Schlüssel außer `max-size`/`max-file` (sortiert, im IPC-Feld
  `other_log_opts` mit `#[serde(default)]`, damit ältere Clients weiter
  deserialisieren); die Seite schreibt „In `log-opts` bleiben zusätzlich stehen:
  …“, `panelctl` druckt `untouched log-opts: compress, tag`. Gefunden vom
  VM-Durchlauf, nicht von den Unit-Tests.

## [0.2.7] - 2026-12-02

### Hinzugefügt

* **Docker-Images: sehen, ziehen, löschen.** `/docker` zeigte bisher nur
  Container; wer ein Image brauchte, musste auf die Shell. Jetzt listet
  `DockerStatus` zusätzlich `docker images` (ID, Repository, Tag, Größe, Alter —
  eine `<none>`-Schicht bleibt über ihre ID adressierbar), `DockerImagePull`
  zieht eine Referenz und `DockerImageRemove` löscht sie. Zwei Entscheidungen
  sind festgehalten: **ein Pull wartet nie auf eine Seite.** Er läuft als
  eigene transiente Unit (`kodimans-docker-pull-<slug>`, `systemd-run
  --collect`), und die Seite liest danach `ActiveState` und den Journal-Tail —
  dieselbe Form, die `/update` für `apt-get` benutzt; ein zweiter Pull derselben
  Referenz wird abgelehnt, solange der erste läuft. **`rmi` läuft nie mit
  `--force`** und wird abgelehnt, solange ein Container das Image benutzt: ein
  Container, dessen Image verschwindet, ist eine Seite, die über ihren Inhalt
  lügt. Die Referenz wird gegen die aktuelle Liste aufgelöst — die Seite darf
  veralten, der Runner bekommt nie die Eingabe. Beides ist Admin-Sache (ein
  Image gehört dem Host, keine Allowlist grenzt den Docker-Store ein) und steht
  im Audit-Log (`docker_image_pull`, `docker_image_remove`).

* **Compose-Stapel — die Datei schreibt der Daemon, nie der Browser.**
  `docker_stacks` in `panel.toml` beschreibt einen Stapel als Liste von
  Diensten (Image, Tag, Ports, Container-Pfade, `KEY=value`); `paneld` erzeugt
  daraus `<root>/compose/<stapel>/docker-compose.yml` und fährt ihn mit den
  drei Verben `up -d`, `down` und `restart`. Dass es **keinen** YAML-Editor
  gibt, ist die eigentliche Entscheidung: `privileged`, `network_mode: host`,
  `cap_add`, `devices` und jeder Bind-Mount wären eigene Prüfungen, und ein
  vergessener Schlüssel wäre root über ein Formular — bei `docker.sock` als
  Nachbar. Die Werte laufen deshalb durch dieselben Validatoren wie eine
  Vorlage (Ports nur an `127.0.0.1`), jede Host-Seite eines Verzeichnisses ist
  relativ (`./<dienst>/<n>`) und wird vor dem Lauf angelegt, `depends_on` folgt
  der Reihenfolge in der Datei. `up` prüft die erzeugte Datei vorher mit
  `docker compose config --quiet`, jeder Lauf geht als
  `kodimans-compose-<stapel>` an `systemd-run`, weil `up` Images ziehen darf.
  Fehlt das Compose-Plugin (auf Debian `docker-compose-v2`), sagt die Karte das
  und bietet keine Knöpfe; fehlt der Präfix in `docker_allowed_prefixes`, sagt
  sie ebenfalls, warum die Container-Tabelle für diese Container keine
  Starten/Stoppen-Knöpfe hat. Ohne Browser: `panelctl docker images`,
  `docker pull <ref>`, `docker rmi <ref>` und
  `docker compose list|up|down|restart`.

* **`/system` — Prozesse, Datenträger, Netz-Diagnose.** Der Abgleich mit aaPanel
  ließ hier die größte Betriebslücke: Ohne SSH war nicht zu sehen, was die CPU
  hält und ob ein Port überhaupt erreichbar ist. `ProcessList` liest
  `/proc/<pid>/{stat,status}` (Benutzer über `/etc/passwd`, `utime+stime` in
  Millisekunden, RSS aus der Seitengröße), sortiert nach verbrauchter CPU-Zeit
  und sagt „x von y" statt eine endlose Tabelle zu bauen. `ProcessKill{pid,force}`
  ruft `kill(2)` **direkt** — kein `sh`, kein Quoting — und verweigert PID 1,
  den Daemon selbst und eine feste Namensliste (`systemd`, `init`, `sshd`,
  `paneld`, `panel-web`, `mysqld`, `mariadbd`): ein `SIGKILL` auf eine Datenbank
  ist Datenverlust, auf `sshd` eine Aussperrung. Nur Admins, jede Aktion im
  Audit-Log. `DiskList` filtert `/proc/mounts` gegen virtuelle Dateisysteme
  (`tmpfs` meldet den RAM, keine Platte), `NetProbe{target,port}` löst über
  `ToSocketAddrs` auf oder öffnet eine TCP-Verbindung mit 3 s Timeout — ein
  abgelehnter Port ist ein Bericht, kein Fehler. Bewusst **kein** ICMP: rohe
  Sockets gehören nicht in ein Panel.

* **Dateimanager schreibt.** `/sites/{slug}/files` konnte nur lesen; wer eine
  Zeile in `robots.txt` ändern wollte, musste neu deployen. Neu:
  `SiteFileMkdir`, `SiteFileWrite{text}`, `SiteFileRename{from,to}` und
  `SiteFileDelete` (Antwort `FileChanged`). Alle vier laufen durch denselben
  Jail wie das Lesen: `..` und Steuerzeichen werden abgelehnt, der Elternpfad
  wird per `walk` **ohne** Symlink-Folgen aufgebaut, und ein Ziel, das eine
  Verknüpfung ist, wird verweigert — sonst würde ein Schreibvorgang die Freigabe
  verlassen. Grenzen: 256 KiB Text (darüber „lokal ändern und deployen"),
  `mkdir` genau eine Ebene, Löschen **nicht** rekursiv (ein volles Verzeichnis
  ist eine Antwort, kein erzwungenes `rm -r`), Umbenennen überschreibt nie.
  Jede Aktion steht im Audit-Log, jede Ablehnung erscheint als `422` mit ihrem
  Grund.

* **Weiterleitung und Hotlink-Schutz je Site.** `VhostOptions` trägt jetzt
  `redirect: Option<Redirect>` und `hotlink: bool`. `Redirect::parse` prüft
  Schema (`http(s)://`), Länge und **jede** Variable gegen eine Whitelist
  (`$request_uri`, `$uri`, `$host`, `$args`, `$is_args`, `$scheme`) — ein
  Tippfehler würde sonst still zu einer leeren Zeichenkette und die Seite
  umleitungslos umleiten. Gerendert wird `location / { return 301|302 …; }`
  statt eines `return` auf Server-Ebene, damit die ACME-Challenge und die
  `.git`/`.env`-Sperre wirksam bleiben und eine Weiterleitung die
  Zertifikatserneuerung nicht bricht. Der Hotlink-Schutz teilt sich die
  `location` mit dem Asset-Cache (`valid_referers`, `$invalid_referer → 403`):
  zwei Regex-Locations für dieselbe Dateiliste würden einander verdecken.

* **`panelctl docker create` — derselbe Weg wie das Formular, ohne Sitzung.**
  `docker list` und `docker remove` hatten kein Gegenstück für das Anlegen; wer
  ohne Browser arbeitet, musste `docker run` von Hand nachbauen (und dabei die
  Regeln der Vorlage umgehen). `panelctl docker create --template nginx --name
  web-1 [--tag 1.27]` schickt `Request::DockerCreate` und meldet den neuen
  Container mit ID und Zustand; ohne `--tag` entscheidet die Vorlage. Bild,
  Ports und Verzeichnisse kommen weiterhin nur aus `panel.toml`.

* **`/docker` erklärt ein fehlendes Formular.** Bisher verschwand das
  Anlege-Formular ohne `docker_templates` (oder ohne
  `docker_allowed_prefixes`) wortlos — auf einem frisch installierten Host sah
  es aus, als könne das Panel keine Container anlegen, obwohl in der Datei nur
  zwei Schlüssel fehlten. Jetzt steht dort, welcher der beiden fehlt, mit
  Beispiel und dem Hinweis auf `panelctl docker create`. Lesende Konten und
  Hosts ohne erreichbaren Daemon sehen den Hinweis nicht (dort ist nicht die
  Konfiguration das Problem).

* **Container anlegen — aber nur aus einer Vorlage.** `/docker` konnte bisher
  starten, stoppen und neu starten. Neu beschreibt `docker_templates` in
  `panel.toml` Image, Tag, Ports, Umgebung und Container-Pfade; das Formular
  wählt Vorlage, Name und Tag (`Request::DockerCreate`, Audit
  `docker_create`). Image, Ports und Host-Pfade kommen nie aus dem Browser:
  Ports müssen an `127.0.0.1` binden (Docker schreibt veröffentlichte Ports an
  `ufw` vorbei), und die Host-Seite eines Verzeichnisses leitet `paneld` aus dem
  Containernamen ab (`<root>/docker/<name>/<n>`, angelegt vor `docker run`).
  Eine Vorlage kann damit weder `/`, `/etc` noch `docker.sock` binden, und ein
  Name ohne erlaubtes Präfix wird abgelehnt, bevor irgendetwas angelegt wird.
  `Config::validate` prüft jede Vorlage beim Start — eine Vorlage, die docker
  ablehnen würde, wäre ein Knopf, der immer scheitert. `exec` und Compose
  bleiben der Shell.

* **`/docker` löscht jetzt auch — aber nur Gestopptes.** `docker rm` ersetzt den
  Satz „`rm` bleibt der Shell“: das Löschformular erscheint nur bei einem
  Container aus `docker_allowed_prefixes`, der nicht läuft (aufgeklappt über
  `<details>`, ohne JavaScript), und der Daemon lehnt einen laufenden ab, bevor
  er docker aufruft. `--force` gibt es nicht — ein Doppelklick kann damit keinen
  laufenden Container treffen. Audit `docker_remove`.

* **Updates für Panel und Docker (`/update`).** Neue Seite und zwei
  IPC-Aufrufe (`UpdateStatus`, `UpdateStart`) zeigen die installierte und die
  von apt angebotene Version von `kodimans-panel` und von Docker (`docker-ce`,
  sonst `docker.io` — das installierte Paket gewinnt, weil beide
  `/usr/bin/docker` mitbringen) und starten das Upgrade. Der Lauf ist
  **abgekoppelt**: er startet als transiente systemd-Unit (`systemd-run`,
  `kodimans-update-panel` bzw. `-docker`), weil ein Panel-Upgrade `paneld` neu
  startet — eine synchrone Anfrage könnte ihr eigenes Ergebnis nie melden. Der
  Befehl ist ein Argumentvektor ohne Shell, `--only-upgrade` für das Panel,
  `install -y` für Docker (Installation ist dort das Ziel), mit
  `DPkg::Lock::Timeout=120` gegen den Lock von `unattended-upgrades`. Die Seite
  zeigt danach `ActiveState` und den Journal-Tail der Unit; ein zweiter Start
  während eines Laufs und ein bereits aktuelles Ziel werden abgelehnt. Nur
  Admins, Audit `update_start`. `docker` steht außerdem im Katalog von
  `/services` (start/stop/restart).

* **`panelctl update status|start`.** Dieselben zwei IPC-Aufrufe
  (`UpdateStatus`, `UpdateStart`) von der Konsole aus: für Hosts ohne
  Browsersitzung und für einen Nachweis, der ohne Passwort auskommt. `start`
  gibt wie die Seite nur den Anstoß zurück und verweist auf
  `journalctl -u kodimans-update-…`; Ziel ist Pflicht (`panel` oder `docker`),
  es gibt keinen stillen Standard. Dazu `panelctl docker list` und
  `panelctl docker remove <id>` — derselbe `rm`-Pfad wie das Formular, also
  Allowlist und „nie `--force`“ an genau einer Stelle geprüft — sowie
  `panelctl service list|start|stop|restart|reload <unit>` für den Katalog von
  `/services` (der Daemon behält die Liste der erlaubten Units).

* **Paketindex aktualisieren (`UpdateRefresh`, `panelctl update refresh`).**
  Die Spalte „Verfügbar“ kommt aus dem Index, den `apt-get update` zuletzt
  geschrieben hat. Ein gerade veröffentlichtes Paket tauchte deshalb gar nicht
  erst auf — und ohne Angebot gab es auch keinen Knopf, also keinen Weg aus der
  Seite heraus. `/update` hat jetzt „Index aktualisieren“: derselbe abgekoppelte
  Lauf wie ein Upgrade, aber nur `apt-get update` in der transienten Unit
  `kodimans-update-index`, ohne Installation, admin-only, Audit
  `update_refresh`. Der Lauf steht wie die anderen im Journal-Tail der Seite.
  Zusätzlich führt **jeder** Update-Lauf `apt-get update` als `ExecStartPre`
  aus: der Kandidat wird weiterhin vor dem Start geprüft, aber die Installation
  entscheidet nicht mehr auf einer Woche alten Listen. Läuft schon ein Lauf,
  lehnen Refresh und Upgrade einander ab, statt um den dpkg-Lock zu
  konkurrieren.

### Behoben

* **Neue Einträge im Dateimanager gehörten `root`.** `mkdir` und `write_text`
  in `panel-system::files` legten Ordner und Dateien mit dem Benutzer des
  Daemons an — auf der Test-VM stand ein über die Seite erzeugtes Verzeichnis als
  `0755 root:root` da, und der Site-Benutzer (`www-data`) konnte danach weder
  hineinschreiben noch die Datei ändern. Ein frischer Eintrag erbt jetzt den
  Besitzer seines Elternverzeichnisses; das ist derselbe Gedanke, den
  `ownership::chown_tree` für ganze Releases umsetzt, nur einen Eintrag groß. Ein
  Test prüft, dass Ordner und Datei danach dem Elternverzeichnis gehören.

* **Der Compose-Hinweis zitierte docks kompletten Hilfetext.** Fehlt
  `docker-compose-v2`, antwortet `docker compose version` mit `unknown flag:
  --short` **und** seinem Usage-Block auf stderr; die Stack-Karte zeigte beides,
  also vier Zeilen Hilfe statt einer Diagnose. Der Hinweis nennt jetzt die erste
  Zeile des Fehlers und den Paketnamen — der Usage-Block bleibt, wo er hingehört
  (im Journal des Aufrufs). Der Stub im Test liefert dafür denselben
  mehrzeiligen stderr wie das echte `docker`.

* **Der Smoke-Test schrieb seinen Testschlüssel ans Dateiende.** Für die
  Retention-Prüfung hängte `packaging/smoke-test.sh` ein `audit_keep_days = 1`
  an `panel.toml`. Endet die Datei mit einer Tabelle — auf der Test-VM
  `[[docker_stacks.services]]` aus dem Welle-6-Durchgang —, gehört der Schlüssel
  beim Parsen zu dieser Tabelle statt zu `[audit]`, und `panel-web` startet
  danach nicht mehr; der Lauf meldete das als Ausfall der Retention, nicht als
  seinen eigenen Fehler. Der Schlüssel wird jetzt vor die erste
  Tabellenkopfzeile gesetzt.

* **Die Log-Seite hing am Host, nicht am Profil.** `hostlog` las `auth.log`,
  `syslog` und fail2ban fest aus `/var/log` — auch im Sandkasten. Zwei Tests
  fragten damit die Maschine ab statt den Code: auf dem Ubuntu-24.04-Runner
  fehlte die Datei (grün), auf 26.04 gibt es sie — und die beiden Tests, die
  ihr Fehlen erwarten, wurden rot. Die Pfade hängen jetzt an
  `Layout::host_logs` (`/var/log` in Produktion, `<root>/host-log` im
  Sandkasten), wie die nginx-Logs an `Layout::logs`; ein neuer Test schreibt
  seine eigene `syslog` und liest sie. Im Sandkasten bleibt das Verzeichnis
  leer, die Seite sagt dort „fehlt“ — dieselbe Antwort wie auf einem Host ohne
  die Datei, nur reproduzierbar.

* **`panelctl update status` verschwieg die Unit, die den Index auffrischt.**
  Ein Lauf ohne Journal und ohne Zustand bekommt bewusst keine Karte — für
  `kodimans-update-index` ist das aber genau der Zustand einer frischen
  Installation, und ohne die Zeile erfährt niemand, dass `panelctl update
  refresh` der Weg aus einer veralteten „Verfügbar“-Spalte ist. Statt der Karte
  steht jetzt eine Zeile mit Unit-Namen und Befehl da; die Seite zeigt an
  dieser Stelle den Knopf „Index aktualisieren“. `packaging/smoke-test.sh`
  prüft genau diese Zeile und war deshalb auf `main` rot.

* **`README.md` widersprach dem eigenen Stand.** Unter „Offen" standen
  Query-Kill, Slow-Query-Log und SMTP als ausstehend, obwohl Welle 4 sie gebaut
  hat und derselbe Text sie weiter oben als fertig beschreibt; die
  Zwei-Faktor-Anmeldung fehlte in „Was heute funktioniert", obwohl sie unter
  `/account/2fa` läuft. Beides korrigiert, die Lücken aus dem aaPanel-Abgleich
  als Welle 5 in [`docs/ROADMAP.md`](docs/ROADMAP.md) nachgetragen.

* **`panelctl docker remove` versprach einen Namen, den es nicht nimmt.** Die
  Hilfe sagte „Container id or name“; `paneld` prüft aber `valid_id`
  (Hex, 12–64 Zeichen) und lehnt `docker remove kodiman-web-1` mit „ist keine
  Container-ID“ ab — auch auf der Test-VM reproduziert. Die Hilfe nennt jetzt
  die ID aus `docker list`, und `README`/`INSTALL-UBUNTU` zeigen eine Kurz-ID
  statt eines Namens im Beispiel.

Vier Fehler, die erst der erste echte Durchlauf auf der Test-VM gefunden hat:

* **`panelctl … | grep -q` panickte.** `SIGPIPE` bleibt in Rust ignoriert, also
  wurde das nächste `println!` nach dem schließenden Leser zu
  „failed printing to stdout: Broken pipe“ samt Backtrace. `panelctl` setzt den
  Handler jetzt auf `SIG_DFL` zurück und endet wie jedes andere Unix-Werkzeug —
  der Smoke-Test (`panelctl git key … | grep -q '^ssh-ed25519 '`) lief deshalb
  auf 0.2.3 nicht durch.
* **`panelctl service restart docker.service` wurde abgelehnt**, obwohl
  `service list` die Unit kurz davor als steuerbar zeigte: der Katalog führt
  `docker` (so postet es die Seite), die Shell tippt `docker.service`. Der
  Suffix fällt jetzt vor der Prüfung weg — und die Sperre für `paneld`/
  `panel-web` ebenfalls, sonst wäre `paneld.service` der eine Name, der an ihr
  vorbeikäme.
* **`panelctl docker remove <volle ID>`** antwortete „gibt es nicht (mehr)“,
  weil nur die 12-stellige Kurz-ID aus `docker ps` akzeptiert wurde. Jetzt
  zählt jeder Präfix, der genau einen Container trifft; mehrdeutige Eingaben
  werden benannt statt geraten.
* **Der Journal-Tail auf `/update` zeigte Rauschen**: die `\r`-Fortschrittszeile
  von dpkg („(Lese Datenbank … 5%…100%)“) stand als eine absurde Zeile da, und
  nach `--collect` protokollierte systemd wiederholt „Failed to open
  /run/systemd/transient/…“, was wie ein Fehlschlag aussah. Beides fällt jetzt
  heraus, die Zeile behält ihr letztes Fortschrittssegment.

Dazu ist `packaging/smoke-test.sh` wiederholbar: der `ssh deploy key`-Schritt
räumt den Key vorher weg, statt an einem Rest des abgebrochenen Laufs zu
scheitern. Der Smoke-Test prüft außerdem, dass `panelctl update status` einen
Bericht mit beiden Zielen und der Index-Unit liefert — das ist der einzige
Regressionstest, der die IPC-Antwort auf einem echten Host sieht.

## [0.2.2] - 2026-12-02

Der erste Speicherversuch auf der Test-VM scheiterte mit „Read-only file
system“: `paneld.service` fährt mit `ProtectSystem=strict`, und `/etc/mysql`
lag außerhalb der erlaubten Pfade — dieselbe Fehlerklasse wie bei `/etc/cron.d`
in 0.1.14. Dazu kam, dass `/var/log/mysql` dort gar nicht existierte: ein
Drop-in hätte MariaDB beim nächsten Start an `slow_query_log_file` scheitern
lassen, aus einer Panel-Einstellung wäre ein Datenbankausfall geworden.

### Behoben

* **`paneld` darf die Slow-Log-Konfiguration schreiben.** `/etc/mysql` und
  `/var/log/mysql` stehen jetzt in `ReadWritePaths`; das `postinst` legt
  `/var/log/mysql` als `mysql:mysql 0750` an, aber nur, wenn es den Benutzer
  `mysql` gibt.
* **Einschalten ohne Log-Verzeichnis ist ein Fehler, kein halber Zustand.**
  `slowlog::write` verweigert das Einschalten mit deutscher Begründung (das
  Abschalten bleibt erlaubt), und `slowlog::set_script` setzt
  `slow_query_log_file` nur beim Einschalten — vorher scheiterte das Abschalten
  auf einem Host ohne Log-Verzeichnis an `ERROR 1231`.
* **`slow` ist ein reservierter Slug.** Sonst verschluckte `/databases/slow`
  die Datenbankseite einer Site mit genau diesem Slug.

### Tests

* `smoke-test.sh` und `verify-vm.sh` prüfen beide Pfade (Drop-in und
  Log-Verzeichnis), `push-and-test.sh` bekommt einen Linux-Vorlauf
  (`cargo check` gegen `x86_64-unknown-linux-gnu`), damit ein reines
  macOS-`cargo test` nicht als Beweis für den Daemon durchgeht.

## [0.2.1] - 2026-12-01

Zwei Befunde aus dem ersten Durchlauf auf der Test-VM, beide in der
Oberfläche und beide noch am selben Tag behoben wie `0.2.0`.

### Behoben

* **`/logs` ohne Quelle war eine Sackgasse.** Ein Klick auf „Logs“ in der
  Navigation schickt eine leere Quelle an den Daemon (`source: ""`), der sie
  als unbekannt ablehnte: „Der Daemon konnte das Log nicht lesen: unknown log
  source `` “. Der angebotene Link „Zur ersten Quelle“ zeigte auf `/logs` —
  also genau auf denselben Fehler. Der Vertrag war in Doku und Web-Test längst
  formuliert („an empty source asks the daemon for its default“), nur der
  Daemon kannte ihn nicht. Neu: `HostLogSource::default_source()` liefert die
  erste Quelle aus `Source::ALL`; `paneld` liest eine leere (oder nur aus
  Leerzeichen bestehende) Quelle als „keine Vorliebe“ und antwortet mit
  `paneld` (Daemon-Log). Ein **falscher Name** (`dmesg`) bleibt ein Fehler:
  nur die leere Anfrage darf zurückfallen, sonst läse ein Tippfehler still ein
  anderes Log als das angeklickte.
* **Container-Seite stotterte den Pfad.** Die Notiz lautete „`/usr/bin/docker`
  antwortet nicht: `/usr/bin/docker` ist nicht installiert oder nicht im
  PATH“. Jetzt ist die Notiz der Fehlertext selbst („`/usr/bin/docker` ist
  nicht installiert oder nicht im PATH“), bei laufendem Daemon aber nicht
  erreichbarem Socket die Meldung von `docker version`.
* **`Request::HostLog`-Doku** sagt jetzt, dass eine leere `source` die Vorgabe
  meint, und der Doc-Kommentar von `LogQuery` behauptete ein Zurückfallen bei
  *unbekannten* Namen, das es bewusst nicht gibt.

### Tests

* `paneld`: vier neue Tests in `hostlogs` — leere Quelle, nur Leerzeichen,
  Tippfehler, Zeilen-Clamp.
* `panel-system`: `default_source` ist der erste Eintrag; ein fehlendes Binary
  nennt sich in der Notiz genau einmal.
* `panel-web`: `the_log_page_defaults_to_the_first_source` prüft jetzt auch die
  gerenderte Seite (Log-Seite mit `paneld`, keine Fehlerseite) statt nur den
  IPC-Request.

## [0.2.0] - 2026-12-01

Diese Version fasst die Wellen 3 und 4 zusammen: Projekte (Node/Python/Go),
WordPress light, SFTP-Konten, Remote-Backups und Container auf der einen, die
vier Datenbank-Punkte auf der anderen Seite.

Welle 4 schließt die Datenbank-Lücke: ein Dump lässt sich nicht nur
herunterladen, sondern auch wieder einspielen, die Rechte des
Datenbank-Benutzers lassen sich ohne `mysql`-Sitzung zuschneiden, und eine
hängende Abfrage lässt sich vom Panel aus beenden.

Welle 4 ist damit vollständig: Dumps lassen sich einspielen, Rechte je
Datenbank-Benutzer zuschneiden, hängende Abfragen beenden, langsame Abfragen
protokollieren, und Mails gehen auf Wunsch über `msmtp` statt `sendmail`.

### Hinzugefügt

* **Slow-Query-Log** (`/databases/slow`, Welle 4). Die Seite ist serverweit
  (nicht je Site) und schaltet `slow_query_log` ein oder aus, setzt
  `long_query_time` (0,1–60 s) und zeigt die letzten Einträge mit Dauer,
  Benutzer, Host und Abfrage. Das Panel besitzt genau eine Datei in MariaDBs
  Konfigurationsbaum, `<mysql_etc>/conf.d/kodimans-slow.cnf` (gerendert,
  atomar geschrieben, `0644`); `my.cnf` wird nur gelesen. Fehlt dort das
  `!includedir` auf `conf.d`, ist das ein Zustand (`available:false` plus Grund
  und die drei Pfade) und die Seite zeigt **kein** Formular — ein Schalter, den
  MariaDB nie liest, wäre eine Lüge. Gespeichert wird zweifach, mit **einem**
  `SET GLOBAL`-Skript und ohne Reload (ein Reload würde jede Verbindung jeder
  Site trennen): die Datei gilt ab dem nächsten Start, `SET GLOBAL` setzt
  `slow_query_log`, `long_query_time` und `slow_query_log_file` sofort; ein
  gescheitertes `SET GLOBAL` meldet, dass die Datei trotzdem geschrieben ist.
  Der Daemon liest nur die letzten 256 KiB der Logdatei und höchstens 20
  Einträge — ein Slow-Log wächst, bis jemand es kürzt. Neue Schlüssel:
  `database_etc` (`/etc/mysql`) und `database_slow_log`
  (`/var/log/mysql/kodimans-slow.log`), beide absolut. Nur Admin und Operator,
  Audit `database_slow`.
* **SMTP über `msmtp`** (`/notifications`, Welle 4). Zwei neue Schlüssel in
  `panel.toml`: `notify_smtp_bin` und `notify_smtp_account`. Sind beide gesetzt,
  geht dieselbe Nachricht als `msmtp -a <account> -t` raus statt als
  `sendmail -t`; ohne sie bleibt alles wie bisher, eine bestehende Installation
  ändert sich also nicht. Der Grund für den Umweg über `msmtp`: die
  Zugangsdaten (Host, Benutzer, Passwort) stehen in `/etc/msmtprc`
  (`0600 root`), `panel.toml` ist für die UI lesbar und nennt nur den
  Kontonamen — eine Mail-Credential steht damit nirgends, wo das Panel sie
  lesen könnte. Eine halb gesetzte Kombination ist ein Konfigurationsfehler
  statt eines Kanals, der bei jeder Meldung scheitert, und der Kontoname wird
  geprüft (`[A-Za-z0-9._-]`, kein führendes `-`, weil `msmtp -a` ihn aus argv
  liest). `NotifyReport.mail_via` und die Karte auf dem Dashboard zeigen, über
  welches Programm die Mail den Host verlässt; der Testknopf nutzt denselben
  Transport.
* **Query-Kill** (`/databases/{slug}/kill?id=N`, Welle 4). Die Verbindungstabelle
  der Datenbankseite bekommt eine Spalte „Aktion“, aber nur für Zeilen, die der
  **Daemon** als Panel-Datenbank markiert (`DatabaseProcessReport::panel_database`
  aus `panel_system::database::is_panel_database`) — `mysql`,
  `information_schema` und fremde Schemata bleiben ohne Knopf, und die Seite hat
  dazu keine eigene Meinung. `DatabaseProcesses` liest zusätzlich `INFO`, damit
  die Bestätigungsseite die **Abfrage** zeigen kann (auf 1200 Zeichen geklemmt),
  neben Dauer, Host, Benutzer und Status. Der Kill ist zweistufig — ein `KILL`
  ist nicht zurückzunehmen: erst die Seite, dann `DatabaseKill{id}` aus ihrem
  Formular. Der Daemon liest die Prozessliste vor dem Kill **erneut** und lehnt
  ab, was inzwischen verschwunden ist (`not_found`) oder einer fremden Datenbank
  gehört (`validation`); in beiden Fällen geht nichts an MariaDB. Danach genau
  ein `KILL <id>;` — die ID ist ein `u64` aus der Prozessliste. Nur Admin und
  Operator, Audit `database_kill` („Verbindung 4711 (site_demo, 132 s) beendet“).
* **Rechte je Datenbank-Benutzer** (`/databases/{slug}/grants`, Welle 4). Die
  Seite liest `SHOW GRANTS` und zeigt die Rechte des Site-Kontos als Checkboxen
  — eine feste Liste aus `panel_system::database::Privilege` (`select`,
  `insert`, `update`, `delete`, `create`, `drop`, `alter`, `index`,
  `lock_tables`, `references`); `TRIGGER`, `EXECUTE` und `GRANT OPTION` kann das
  Formular nicht ausdrücken. Gespeichert wird in **einem** Lauf
  (`DatabaseGrantSave{site,privileges}`): `GRANT USAGE ON db.*` (legt die
  Datenbank-Zeile an, die das folgende `REVOKE` sonst nicht findet), `REVOKE ALL
  PRIVILEGES ON db.*`, `GRANT <Liste> ON db.*`, `FLUSH PRIVILEGES`. Ein Recht auf
  `*.*` bleibt unangetastet, eine leere Liste wird abgelehnt statt still alles zu
  entziehen, und unbekannte Wörter scheitern an der Validierung, bevor SQL
  entsteht (`ALL PRIVILEGES` und `select; DROP …` eingeschlossen). `SHOW GRANTS`
  wird auf die eigene Datenbank gefiltert — ein fremdes Schema oder ein
  `TRIGGER`-Recht hakt keine Box an. `create_script` bleibt bei `ALL PRIVILEGES`:
  eine bestehende Site darf sich nicht ändern, weil das Panel ein Formular
  dazugelernt hat. Nur Admin und Operator, Audit `database_grants`.
* **Dump einspielen** (`/databases/{slug}/restore`, Welle 4). Der Upload läuft
  über denselben gestreamten Chunk-Mechanismus wie ein ZIP-Deploy
  (`DeployBegin`/`DeployChunk`, Deckel 64 MiB); den Abschluss bildet
  `Request::DatabaseRestore` mit dem Upload als Argument statt `DeployCommit`.
  Der Daemon schreibt **vorher** einen vollständigen `mysqldump` nach
  `<dumps>/<db>-restore-<unix>.sql` (`create_new`, `0600`) und bricht ab, wenn
  diese Sicherung scheitert — ohne Rückweg wird kein Datenbestand ersetzt. Die
  Sicherung geht **gestreamt** in die Datei (`Runner::dump_to`), nicht wie der
  Download durch einen `String`: eine Produktionsdatenbank ist größer als eine
  Webseite, und ein 16-MiB-Deckel wäre hier ein Datenverlust. Ein fehlgeschlagener
  Dump hinterlässt keine halbe Datei, zwei Restores in derselben Sekunde
  bekommen `<…>-2.sql` statt eines Fehlers, und das Dump-Verzeichnis wird beim
  ersten Einsatz angelegt. Der Import geht über stdin an `mysql <db>` (ein Dump
  enthält Daten und oft Zugangsdaten; argv ist für jeden lokalen Benutzer in
  `ps` lesbar), die Fehlerausgabe wird auf 2 KiB geklemmt. Der Staging-Pfad
  heißt jetzt `<id>.upload` statt `.zip`, weil ihn zwei Verbraucher teilen. Nur
  Admin und Operator, Audit `database_restore`.
* **Projekte (Node, Python, Go)** (`/sites/{slug}/project`). `panel_core::AppProject`
  trägt Laufzeit, Version, Startbefehl, Umgebung und Port; die Werte liegen als
  JSON in `sites.project` (Migration 0010) und werden vom Daemon erneut geprüft
  (`validate`: druckbares ASCII ohne `%`, Port 1024–65535, höchstens 32
  Umgebungsvariablen, `PORT` kommt aus dem Portfeld). `ProjectInstaller`
  rendert `kodimans-<slug>.service` mit `ProtectSystem=strict`,
  `ReadWritePaths=<site_root>`, leerem `CapabilityBoundingSet`,
  `SystemCallFilter=@system-service`, `Restart=always` und — ohne `web_user` —
  `DynamicUser=yes`; `MemoryDenyWriteExecute` fehlt bewusst, weil V8 und PyPy
  ausführbaren Speicher brauchen. Geschrieben wird atomar, danach
  `daemon-reload`, `enable`, `restart`; ein Fehler stellt die vorherige Unit
  byte-genau wieder her.
* Die Seite zeigt Unit-Zustand, PID, Neustarts, Port (mit Probe, ob dort etwas
  antwortet) und das Journal; Admin und Operator können starten, stoppen, neu
  starten und das Projekt entfernen. Jede Aktion steht im Audit-Log
  (`site_project_save`, `site_project_action`, `site_project_remove`).
* Speichern verdrahtet den Proxy in der Reihenfolge Unit → Vhost: die Site wird
  `reverse_proxy` auf `127.0.0.1:<port>`. Jeder Deploy (ZIP, Git, Restore)
  startet die Unit neu, `SiteRemove` löscht sie mit.
* **WordPress light** (`/sites/{slug}/wordpress`). Die Seite liest im
  kanonisierten aktiven Release die Version (`wp-includes/version.php`), ob
  `wp-config.php` existiert und welche Plugin- und Theme-Verzeichnisse es gibt,
  und zeigt den Login-Link. Mit `wordpress_wp_bin` in `panel.toml` fragt sie
  zusätzlich wp-cli nach offenen Kern-, Plugin- und Theme-Updates und nach den
  Kern-Prüfsummen (`core verify-checksums`; ein abweichender Kern ist das
  Ergebnis, kein Fehler). wp-cli ist opt-in, weil es PHP aus dem Docroot als
  root ausführt: jeder Aufruf läuft mit `--skip-plugins --skip-themes` und einem
  Zeitlimit von 30 Sekunden. Installiert wird nichts — ein Update gehört in
  einen Deploy.
* **SFTP-Konten je Site** (`/sites/{slug}/sftp`). Je Konto ein Systembenutzer
  `kd_<slug>_<name>` (lange Slugs bekommen einen FNV-1a-Suffix, damit
  `LOGIN_NAME_MAX` = 32 hält), Home `<site_root>/sftp/<name>` und ein
  `Match`-Block in `sshd_config.d`. Das Chroot ist `<site_root>/sftp` — nicht
  das Release, denn dort liegen `.env`, Deploy-Keys und `protect/htpasswd`.
  **Nur öffentliche Schlüssel**; `authorized_keys` und `.ssh` gehören root,
  damit ein Konto sich keinen Schlüssel nachlegen kann, und ein `options`-Feld
  im Schlüssel (`command="…"`) wird verworfen. `ForceCommand internal-sftp`,
  `PasswordAuthentication no`, kein Agent-/TCP-/X11-Forwarding. Die Kontenliste
  für das gerenderte `sshd`-File kommt aus `getent passwd`, danach
  `systemctl reload ssh`; fehlt das `Include` oder `useradd`, sagt die Seite
  das, statt einen Zugang zu versprechen. Entfernen stoppt den Login und lässt
  die Dateien liegen.
* **Remote-Backups** (`/backups/remote`). Kopien des Backup-Verzeichnisses auf
  einen zweiten Host über **`rclone`** (S3, SFTP, WebDAV …) — die Zugangsdaten
  stehen in `rclone.conf`, `panel.toml` trägt nur `remote_backup_target`,
  `remote_backup_keep` (1–365, Vorgabe 7) und den Pfad zum Binary. Ein Upload
  nimmt die neueste lokale Kopie und prüft **danach** die Aufbewahrung; gelöscht
  wird nur, was das Panel selbst geschrieben hat (`panel-…`, `www-…`, …), damit
  ein geteiltes Prefix nichts Fremdes verliert. Ein Download legt die Kopie ins
  lokale Verzeichnis, von wo der normale Wiederherstellen-Weg greift. Ohne Ziel
  oder ohne `rclone` sagt die Seite, was fehlt.
* **Container** (`/docker`). `docker ps -a` als Tabelle (Name, Image, Zustand,
  Ports) und `docker logs --tail` über `?id=`. Start/Stopp/Neustart gibt es
  **nur** für Container, deren Name mit einem Präfix aus
  `docker_allowed_prefixes` beginnt — ohne Präfix ist die Seite
  schreibgeschützt. Kein `rm`, kein `exec`, kein `compose`. Ein fehlender
  Docker-Daemon ist ein Hinweis, kein Fehler.

### Geändert

* `Layout` kennt `units`: `/etc/systemd/system` in Produktion, `<root>/units` in
  der Sandbox — eine Test- oder Entwicklerrunde legt damit keine Unit auf dem
  Host an.
* `Layout` kennt `sshd_dir`: `/etc/ssh/sshd_config.d` in Produktion,
  `<root>/sshd` in der Sandbox.
* Die Navigation hat einen Eintrag mehr („Container“ zwischen Dienste und
  Cron); die Bearbeiten-Seite einer Site verlinkt zusätzlich PHP, Projekt,
  WordPress und SFTP, die Backup-Seite die Remote-Kopien.

### Behoben

* **`panel-web` ließ sich auf Linux nicht kompilieren.** `apply_timezone` rief
  `libc::tzset`, die libc-Crate 0.2.191 deklariert `tzset` aber nur für Windows
  (`src/windows/mod.rs`); auf Unix gibt es das Symbol in der Crate nicht. Der
  Aufruf stand hinter `#[cfg(target_os = "linux")]`, und auf der
  Entwicklungsmaschine (macOS) wird dieser Zweig wegkonfiguriert — der Fehler
  (`E0425`) war damit unsichtbar, bis der Paketbau in der Test-VM ihn zeigte.
  Jetzt steht eine eigene `unsafe extern "C"`-Deklaration dahinter, aktiv auf
  allen Unix-Zielen (glibc und Apples libc exportieren `tzset`); `libc` fällt
  damit aus den Abhängigkeiten von `panel-web`.

### Dokumentation

* `README.md` und `docs/ROADMAP.md` beschreiben jetzt den echten Stand. Drei
  Aussagen waren veraltet: Deploy-Keys/`ssh://` (seit 0.1.14 fertig), External
  Account Binding (in `acme_eab_kid`/`acme_eab_hmac` fertig) und die Liste
  „Offen (0.2.x)“ mit MariaDB-Verwaltung, Dateimanager und Node/Python — das
  sind die fertigen Punkte 8, 3 und 15; TOTP ist seit 0.1.13 unter
  `/account/2fa`. Beide Dateien trennen jetzt „umgesetzt“, „bewusst
  zurückgestellt“ und „nicht geplant“.

## [0.1.16] - 2026-12-01

Die Oberfläche ist neu: dunkle Sidebar mit Icon-Navigation im Stil von aaPanel
statt einer Textlink-Leiste unter dem Titel. Kein Verhalten geändert, nur
Markup und Stylesheet in `crates/panel-web/src/view.rs`.

### Geändert

* **Neue Oberfläche im Stil von aaPanel.** Statt einer zentrierten Spalte mit
  Textlink-Leiste unter dem Titel hat das Panel jetzt eine dunkle Sidebar links
  (Logo, nach Gruppen sortierte Einträge mit Icon, Konto und Abmelden am Fuß),
  eine Kopfzeile mit dem Titel der Seite und einen Inhaltsbereich aus Karten.
  Primärfarbe ist das aaPanel-Grün (`#20a53a`), Links bleiben blau. Alle Farben,
  Radien und Abstände stehen als CSS-Tokens in `:root` in
  `crates/panel-web/src/view.rs` — ein Hell-Modus müsste nur diesen Block
  überschreiben. Login, Einrichtung und Hinweisseiten haben keine Sitzung und
  damit keine Sidebar; sie bleiben zentriert. Unter 56rem Breite wird die
  Sidebar zur umbrechenden Kopfzeile, weiterhin ohne JavaScript.
* Karten haben eine Kopfzeile mit Trennlinie; Listentabellen, die lose im
  Inhalt stehen, bekommen denselben Rahmen per CSS (`main > table`), statt dass
  jede Seite eine Karte um ihr Markup legt. Die Seiten liefern weiterhin nur
  Inhalt, der Rahmen kommt aus `shell`.
* `Nav::ENTRIES` trägt jetzt zusätzlich die Gruppe (`Nav::group`), die Icons
  liegen als Inline-SVG in `ICONS`: keine Bilddateien, keine Icon-Schrift, und
  `currentColor` färbt sie im aktiven Eintrag mit.
* Die Inline-Abstände der Seiten (`style="margin-top:…"`) sind entfallen; die
  Abstände kommen aus dem Stylesheet.

### Hinzugefügt

* `AGENTS.md`: verbindliche Regeln für Arbeit auf echten Servern — insbesondere,
  dass Panel-Konten niemals ohne ausdrückliche Freigabe angelegt, geändert oder
  gelöscht werden, und dass ein `purge` vorher angekündigt wird.

## [0.1.15] - 2026-12-01

Zwei Fehler, die erst auf einem echten Host sichtbar wurden: Cron-Jobs ließen
sich nicht speichern, und eine über die Oberfläche abgeschaltete Firewall ließ
sich nicht wieder einschalten.

### Behoben

* **Cron-Jobs scheiterten mit „Read-only file system“.** `paneld` schreibt
  `/etc/cron.d/kodimans-<slug>` und den Job-Output nach
  `/var/log/kodimans/<slug>.cron.log`; beide Pfade fehlten in `ReadWritePaths`
  der Unit, und `ProtectSystem=strict` machte sie damit schreibgeschützt. Die
  Seite selbst sah in Ordnung aus, nur das Speichern antwortete
  `i/o error on /var/log/kodimans: Read-only file system`. Die Unit nennt beide
  Verzeichnisse jetzt, `postinst` legt sie an (ein Pfad, der beim Start der
  Unit fehlt, wäre derselbe Fehler), und `packaging/smoke-test.sh` liest die
  Liste mit `systemctl show -p ReadWritePaths --value` **aus der laufenden
  Unit** zurück und prüft, dass die Verzeichnisse existieren — ein Kommentar
  mit dem Pfad würde ein `grep` sonst befrieden und den Fehler verdecken.
* **Eine abgeschaltete Firewall ließ sich nicht wieder aktivieren.** `ufw
  status` druckt bei deaktivierter Firewall keine Regeltabelle; die
  SSH-Freigabe liegt aber weiter in `/etc/ufw/user.rules`. `set_enabled` fragte
  nur die Tabelle und verweigerte deshalb das Einschalten mit „keine Regel
  erlaubt SSH“ — die Firewall war damit über die Oberfläche dauerhaft aus.
  Jetzt liest `firewall::added_allows_ssh` zusätzlich `ufw show added` (die
  Kommandos, die die Regeln erzeugt haben) und akzeptiert `allow`/`limit` auf
  den nackten Port oder `<port>/tcp` ohne Quelle. Profile
  (`ufw allow OpenSSH`), Regeln mit Quelle und `deny` zählen weiterhin nicht:
  die erste könnte einen anderen Port freigeben als den konfigurierten, die
  beiden anderen halten die laufende Verbindung nicht offen.

### Geändert

* `packaging/debian/control.in` empfiehlt jetzt `cron`. Ohne cron(8) werden die
  Job-Dateien zwar geschrieben, aber nie ausgeführt.
* `Layout::ensure_dirs` legt `cron_dir` und `cron_logs` mit an (idempotent).
  Der Paketweg bleibt `postinst`; ein Dev-Lauf und eine Sandbox finden damit
  denselben Zustand vor, statt beim ersten `CronSave` an einem fehlenden
  Elternverzeichnis zu scheitern.

## [0.1.14] - 2026-12-01

### Hinzugefügt

* **Git-Deploys über `ssh://` (Deploy-Keys).** Bisher waren nur `https://` mit
  Token und `file://` erlaubt; wer einen Deploy-Key braucht (oder kein Token
  hinterlegen will), stand außen vor. Jetzt gilt: `ssh://` ist nur offen, wenn
  der Host in `git_ssh_allowed_hosts` steht, pro Site ein Key existiert und der
  Host-Key gepinnt ist — sonst bleibt das Schema zu, mit einer Meldung, die den
  fehlenden Schritt nennt. Deploys laufen mit
  `StrictHostKeyChecking=yes`, `UserKnownHostsFile=<root>/git/known_hosts`,
  `GlobalKnownHostsFile=/dev/null` und `-F /dev/null`: keine `~/.ssh/config`,
  kein Agent, kein Host-Key aus `/etc/ssh`, kein TOFU. Der Key muss `0600` sein;
  ein zu offener Key bricht den Deploy mit `chmod 600`-Hinweis ab.
  `panelctl git key <slug>` erzeugt den ed25519-Schlüssel und zeigt den Public
  Key, `panelctl git trust <host>` pinnt den Host-Key nach
  Fingerprint-Bestätigung, `panelctl git show` zeigt Allowlist, gepinnte Hosts
  und vorhandene Keys. In der UI erscheint ein `ssh://`-Fehler als
  Formularmeldung, im Webhook als `409` mit Klartext.
* **Rekursive Submodules.** `.gitmodules` wird jetzt auf jeder Ebene gelesen,
  validiert (gleiche URL-Allowlist, `ssh://` nur auf erlaubten Hosts) und mit
  gepinntem `update=checkout` ausgecheckt — statt `--recursive`, das die
  `update`-Werte tieferer Ebenen ausgeführt hätte, bevor sie geprüft waren.
  Tiefe (5) und Anzahl (64) sind begrenzt; `.git` und `.gitmodules` werden in
  jeder Ebene entfernt.

### Geändert

* `packaging/debian/control.in` hängt jetzt von `openssh-client` ab
  (`ssh-keygen`, `ssh`, `ssh-keyscan`).
* `SshKey` und `GitSource::with_credentials` sind die neuen Einstiegspunkte;
  `GitSource::new`/`with_auth` bleiben als Wrapper und lehnen `ssh://` weiter
  ab, solange kein Key übergeben wird.

### Behoben

* `git clone` brach bei jedem `ssh://`-Deploy mit `fatal: Too many arguments`
  ab: die `-c protocol.ssh.allow=always`-Schalter wurden erst nach
  `-- <repo> <dir>` angehängt und waren damit ein drittes positionales
  Argument. Alle `-c`-Schalter stehen jetzt vor dem Subcommand; der
  Regressionstest `clone_puts_every_switch_in_front_of_the_positionals` hält
  die Reihenfolge fest.
* Der Eintrag, den die Audit-Retention über sich selbst schreibt, lautete
  `1 Einträge älter als 1 Tage`; Zahl und Einheit werden jetzt gebeugt
  (`1 Eintrag älter als 1 Tag`). `packaging/smoke-test.sh` erwartet das neue
  Format und zählt beim Retention-Schritt nur die Zeilen des eigenen Laufs,
  damit ein zweiter Lauf auf derselben VM nicht an Altlasten scheitert.
* `.gitleaks.toml` erlaubt zwei Fehlalarme, die den History-Scan rot färbten:
  die Passwort-Platzhalter in `crates/panel-web/src/tests.rs` und
  `APT_GPG_KEY=…` als Beispiel in `docs/WORKLOG.md`. Beide Ausnahmen sind auf
  Datei **und** Zeilenmuster eingegrenzt.

## [0.1.13] – 2026-11-30

Vier Funktionen, die vorher SSH oder ein stilles Wegsehen erforderten:
Benachrichtigungen, Besitzreparatur, Zwei-Faktor-Anmeldung und
MariaDB-Datenbanken pro Site. Dazu eine konfigurierbare Release-Historie.

### Hinzugefügt

* **Benachrichtigungen (Mail/Webhook).** `paneld` prüft alle zehn Minuten
  Backup-Alter (48 h), Zertifikate (14 Tage bis Ablauf), freien Speicherplatz
  (Warnung < 15 %, Störung < 5 %), inaktive Firewall und fehlgeschlagene
  ACME-Erneuerungen. Gemeldet wird **einmal pro Thema** und einmal als
  „erledigt“; der Zustand liegt in `<root>/notify.json` und überlebt Neustarts.
  Mail geht über `sendmail -t`, der Webhook ist ein JSON-POST per `curl`;
  beide Pfade sind konfigurierbar (`notify_mail`, `notify_webhook`,
  `notify_from`, `notify_min_level`, `notify_mail_bin`, `notify_webhook_bin`).
  Die Statusseite zeigt offene Themen und einen „Testnachricht senden“-Knopf
  (admin, auditiert als `notify_test`).
* **Besitzreparatur nach Deploys.** Uploads, Git-Deploys und Rücksicherungen
  entpacken als root; PHP-FPM läuft als `www-data` und scheiterte danach mit
  „permission denied“ in `wp-content` & Co. Der Daemon übergibt jedes neue
  Release rekursiv an `web_user` (Symlinks werden mit `lchown` gesetzt und nie
  verfolgt). Zusätzlich repariert „Berechtigungen reparieren“ auf der
  Site-Seite das aktive Release auf Zuruf (`Request::SiteChown`, Audit
  `site_chown`); Fehler werden geloggt, nicht als Deploy-Fehler gewertet.
* **Zwei-Faktor-Anmeldung (TOTP).** Pro Konto unter `/account/2fa`
  einrichtbar, mit `otpauth://`-Link und acht einmaligen
  Wiederherstellungscodes. Nach dem Passwort gibt es nur ein signiertes
  Fünf-Minuten-Cookie (`rp_pending`), nie eine Sitzung; Codes werden gegen
  einen 30-Sekunden-Schritt ±1 geprüft, ein bereits benutzter Schritt wird
  abgelehnt (Replay-Schutz). Abschalten verlangt Passwort und Code; Passwort-
  und 2FA-Änderungen beenden alle anderen Sitzungen.
* **MariaDB-Datenbanken pro Site.** `/databases` legt `site_<slug>` und den
  Benutzer `s_<slug>` an (idempotent), erzeugt ein 24-Zeichen-Passwort, zeigt
  es in der Tabelle, erneuert es und löscht Datenbank und Benutzer erst nach
  einer Bestätigungsseite. Der Daemon leitet beide Namen aus dem validierten
  Slug ab und akzeptiert nur `site_`/`s_`-Präfixe — `DROP DATABASE mysql` ist
  nicht ausdrückbar.
* `release_keep` in `panel.toml`: Anzahl der Releases pro Site (Standard 5).
  `0` wird abgelehnt.
* **Bestehende Sites übernehmen.** `/sites/import` zeigt Verzeichnisse unter dem
  Web-Root, die der Daemon als Site erkennt (Vhost, `releases/`, Zertifikat),
  die die Datenbank aber nicht kennt, und legt sie auf Klick an
  (`Request::SiteScan`, Audit `site.import`). Der Scan ist read-only, und
  importiert wird nur die Zeile: nginx, Dateien und Zertifikate bleiben, weil
  die Site bereits läuft. Eine fehlende `current`-Verknüpfung erscheint als
  Status `error` statt als gesunde Site.
* **External Account Binding (EAB).** `acme_eab_kid` und `acme_eab_hmac` in
  `panel.toml` für CAs, die eine Konto-Bindung verlangen (ZeroSSL, Google Trust
  Services). Der HMAC wird beim Start als Base64url geprüft und dekodiert; nur
  eine der beiden Zeilen ist ein Konfigurationsfehler.
* CI hängt bei jedem `v*`-Tag ein Quell-Tarball samt SHA-256 an die
  Release-Seite (legt sie als Draft an, falls sie noch fehlt).

### Geändert

* Die Menüleiste markiert die geöffnete Seite farblich und für Screenreader
  (`aria-current="page"`). Sichtbar bleiben nur die Einträge, die die Rolle
  sehen darf; die Leiste wird aus einer Liste gerendert, statt pro Seite
  zusammengesetzt zu werden.
* `paneld.service`: `ReadWritePaths` enthält jetzt `/run/mysqld`, damit der
  MariaDB-Client den Socket erreicht. Der Smoke-Test prüft die Zeile.
* Neue Migrationen `0006_totp.sql` (bestätigtes Secret, Replay-Schritt,
  Wiederherstellungscodes) und `0007_site_databases.sql`.

### Sicherheit

* Datenbanknamen und -konten stammen nie aus einem Formular, sondern aus dem
  Slug; SQL wird mit Backticks beziehungsweise Anführungszeichen gebaut und
  Passwörter mit dem OS-CSPRNG erzeugt (kein Modulo-Bias).
* TOTP ohne handgeschriebene Krypto (`ring`, HMAC-SHA1), Recovery-Codes als
  Argon2-Hash, `rp_pending` HMAC-SHA256-signiert und an Benutzer + Ablauf
  gebunden.
* Verbindungsfehler zu MariaDB nennen nie die SQL-Anweisung — sie enthält das
  Passwort.

### Behoben

* **Ein `restart paneld` macht die UI nicht mehr taub.** `panel-web` las das
  IPC-Token nur beim eigenen Start; nach einem Neustart des Daemons (neues
  Token) antwortete jede Seite bis zum nächsten UI-Neustart mit 503. Das Token
  wird jetzt bei jedem Aufruf aus `/run` gelesen (tmpfs, ein `open(2)`), der
  Startwert bleibt Fallback. Test: `the_token_file_wins_over_the_startup_copy`.
* Fehlgeschlagene ACME-Erneuerungen werden pro Site mit Backoff wiederholt
  (12 h, 24 h, 48 h, danach 72 h) statt im 6-Stunden-Takt. Damit läuft ein
  DNS- oder Port-80-Fehler nicht ins Rate-Limit des CA; ein Erfolg löscht den
  Eintrag.
* **Eine Datenbank ohne Site-Zeile hinterlässt nichts mehr.** `/databases`
  fragte erst den Daemon — der legt `site_<slug>` und `s_<slug>` an — und
  stellte danach fest, dass es keine `sites`-Zeile gibt, an der die
  Zugangsdaten hängen könnten: HTTP 500 und ein Paar in MariaDB, das keine
  Seite mehr anzeigen oder löschen kann. Gesehen auf der Test-VM, wo
  `/var/www/klick-test` aus einem `panelctl site apply` existierte, die UI die
  Site aber nicht kannte. Anlegen, Erneuern und Löschen klären die Zeile jetzt
  **vor** dem Daemon-Aufruf und antworten mit 422 statt 500; der Daemon sieht
  in diesem Fall keine Anfrage. Test:
  `a_site_without_a_row_leaves_mariadb_alone`.

## [0.1.12] – 2026-11-30

### Behoben

* **Die Firewall-Seite kann `ufw` wieder lesen — und eine Regel bleibt stehen.**
  `paneld.service` lief mit `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`;
  `iptables`/`nft` sprechen aber Netlink, deshalb antwortete schon der
  Lesevorgang mit `ERROR: Couldn't determine iptables version` (im Panel:
  „Der Daemon konnte die Firewall nicht lesen“). Drei Lücken, alle in der Unit:
  * `AF_NETLINK` fehlte in `RestrictAddressFamilies`.
  * `CAP_NET_ADMIN` fehlte im `CapabilityBoundingSet`; ohne sie schreibt
    `iptables` „Permission denied (you must be root)“.
  * `/etc/ufw` und `/run/ufw.lock` fehlten in `ReadWritePaths`, und
    `ProtectSystem=strict` lässt `/tmp` read-only — `ufw` persistiert eine Regel
    aber über eine `mkstemp`-Datei aus `TMPDIR`. Ergebnis: `ufw allow` meldete
    „Rule added“, die Kernel-Regel war aktiv, `user.rules` blieb unverändert und
    die Regel verschwand beim nächsten `ufw reload` lautlos. Die Unit setzt
    jetzt `Environment=TMPDIR=/run/paneld`.

  Nachgestellt in der Unit-Sandbox (`systemd-run` mit denselben Eigenschaften):
  ohne Netlink der Lesefehler, ohne `CAP_NET_ADMIN` „Permission denied“, ohne
  `TMPDIR` eine Regel, die `iptables-save` zeigt und `user.rules` nicht.
  `packaging/smoke-test.sh` prüft die fünf Zeilen jetzt, damit ein späteres
  Härten sie nicht still wieder entfernt.

### Geändert

* `panel.toml` der Test-VM trägt `acme_email` — nur dort, das Repo nicht.

## [0.1.11] – 2026-11-30

### Behoben

* **Ein Upgrade lässt den Daemon nicht mehr mit dem alten Binary weiterlaufen.**
  `postinst` rief `deb-systemd-invoke start` — für einen bereits laufenden
  Dienst ist das ein No-op. Nach `dpkg -i`/`apt-get install` lag das neue
  `paneld` also auf der Platte, während der alte Prozess weiter bediente: Jeder
  Fix sah aus, als wäre er nie angekommen. Bei einer Aktualisierung
  (`$2` nicht leer) läuft jetzt `try-restart`, bei einer Erstinstallation
  weiterhin `start` — ein absichtlich gestoppter Dienst bleibt gestoppt.
  Aufgefallen beim Nachstellen des Backup-Fehlers: `/usr/bin/paneld` war um
  17:19:46 installiert, der laufende Prozess stammte von 16:21:42, und
  `backup_list` lieferte deshalb weiter das Verhalten der alten Version.
  `packaging/lifecycle-test.sh` prüft diesen PID-Wechsel schon; der Test war
  gut, der Postinst nicht.

## [0.1.10] – 2026-11-30

### Behoben

* **Ein zweiter Backup-Lauf am selben Tag überschreibt die Kopie der Nacht
  nicht mehr.** `panel-backup` hat den Dateinamen bisher nur aus dem Datum
  gebildet (`www-2026-11-30.tgz`). Lief der Helfer an einem Tag zweimal — der
  Timer um 03:15 und danach „Backup jetzt starten“ im Panel —, schrieb er
  viermal denselben Namen und ersetzte damit still die Nachtkopie. Im Panel sah
  das aus, als hätte weder der Start noch das Löschen etwas bewirkt: Nach dem
  Löschen der vier Kopien (17:00:06–17:00:18, im Audit als `backup_remove`
  belegt) schrieb der nächste Lauf 14 Sekunden später dieselben Namen wieder.
  Jetzt bleibt der Tagesname für den ersten Lauf; ein weiterer Lauf an
  demselben Tag hängt die Uhrzeit an (`www-2026-11-30_170020.tgz`) und lässt
  die vorhandenen Kopien stehen. `panel_system::backup::classify` erkennt beide
  Formen (Spalte `Stand` bleibt der Tag, die Uhrzeit steht unter `Geändert`),
  `paneld` akzeptiert beide beim Restore, und die Hinweise auf `/backups` sagen,
  was ein Lauf anrichtet und was nicht.
* **Ein manueller Lauf nach einem Fehler zerstört nicht mehr den letzten guten
  Stand.** Das war die gefährlichere Hälfte desselben Fehlers: Wer mittags nach
  einer kaputten Änderung ein Backup startete, überschrieb die Kopie von 03:15,
  also den Stand *vor* der Änderung.

## [0.1.9] – 2026-11-30

### Hinzugefügt

* **Backups lassen sich im Panel löschen.** Jede Zeile auf `/backups` hat neben
  „Wiederherstellen“ einen Link **Löschen**, der erst auf eine Rückfrage führt
  (`GET /backups/delete?file=…`) und dann per `POST` löscht — `admin` oder
  `operator`, CSRF-Token, auditiert als `backup_remove` bzw.
  `backup_remove_failed`. Die Rückfrage liest die Daemon-Liste und sucht den
  Namen darin: ein unbekannter Name ist ein 404, kein Formular. Das neue
  `Request::BackupRemove` trägt nur einen **Dateinamen**; der Daemon prüft ihn
  (`/`, `\`, `.`/`..` sind verboten), löst ihn im eigenen Backup-Verzeichnis auf
  und verweigert Symlinks und Verzeichnisse. Bisher musste man dafür als root
  auf die Shell oder bis zum Ablauf der 14-Tage-Retention warten.
* **Ersteller und Kontaktwege im Panel.** Die Fußzeile jeder Seite nennt
  `Ersteller: Kodiman_Himself` sowie die Links
  [ko-fi.com/kodimanhimself](https://ko-fi.com/kodimanhimself) und
  [@Kodiman](https://t.me/Kodiman) auf Telegram; dieselben Angaben stehen in
  `README.md` und `docs/INSTALL-UBUNTU.md`.
* **Zeitzone der VM in der Backup-Tabelle.** `Geändert` zeigt jetzt zuerst die
  Ortszeit des Servers (`2026-11-30 16:02 CET`) und darunter UTC plus Alter —
  berechnet mit `localtime_r` in `panel_system::clock::local_stamp`, weiterhin
  ohne Datums-Crate. Die Spalte `Stand` bleibt das Datum aus dem Dateinamen; die
  Seite erklärt beide Spalten, und die Installationsanleitung sagt, wie man die
  Zone setzt (`timedatectl set-timezone`), weil Ubuntu standardmäßig UTC nutzt.
* **Installationsanleitung für den Weg von der öffentlichen Seite.**
  `docs/INSTALL-UBUNTU.md` nennt neben `git clone` den Tarball-Download, den
  `rustup`-Schritt für einen nackten Build-Rechner und einen neuen Abschnitt
  „Wenn das Panel nicht erreichbar ist“ mit den fünf Befehlen, die 502,
  „Daemon nicht erreichbar“, fehlende Backups und abweichende Uhrzeiten
  zuordnen.

### Behoben

* **Der Löschknopf wäre in Produktion an der systemd-Sandbox gescheitert.**
  `paneld.service` läuft mit `ProtectSystem=strict` und führte
  `/var/backups/kodimans-panel` nicht in `ReadWritePaths` — Lesen ging, jedes
  `unlink` endete mit `Read-only file system (os error 30)`. Alle Tests waren
  grün, weil sie ohne Sandbox laufen; aufgefallen ist es erst beim Nachstellen
  des Unit-Sandboxings auf der VM. Die Unit führt jetzt
  `-/var/backups/kodimans-panel` (das `-` hält sie startfähig, solange der Timer
  noch nie gelaufen ist), `verify-vm.sh` prüft die Liste gegen das Verzeichnis,
  und die Installationsanleitung nennt den Fall samt `daemon-reload` für ein
  eigenes `PANEL_BACKUP_DIR`.
* **Kopieren der Installationsbefehle scheiterte an `<version>`.** In den
  Handbüchern stand `sudo dpkg -i dist/kodimans-panel_<version>_<arch>.deb`; die
  Shell liest `<` als Umleitung und bricht mit `-bash: version: No such file or
  directory` ab. README, `docs/INSTALL-UBUNTU.md` und `docs/RELEASE.md` holen den
  Dateinamen jetzt per `ls -t dist/kodimans-panel_*.deb | head -1`, und beide
  Anleitungen sagen, dass Bau und Installation auf dem Build-Rechner laufen —
  nicht in der VM, wo nur das installierte Paket liegt (dort hilft
  `./packaging/proxmox/push-and-test.sh --host benutzer@ip --source`).
* **Das Backup enthielt die Konfiguration nicht.** `panel-backup` archivierte
  `/etc/paneld` — dort liegen nur die Zertifikate (`ssl/<slug>`). Die Datei, die
  `paneld` tatsächlich liest (`/etc/kodimans/panel.toml`, Conffile des Pakets),
  fehlte: ein Restore hätte Datenbank, Sites, Releases und Zertifikate
  zurückgebracht, aber nicht Profil, Pfade, Ports und `acme_email`. Das
  `paneld-etc-*.tgz` trägt jetzt beide Verzeichnisse; ein fehlendes wird
  übersprungen, statt den Lauf abzubrechen. Die Spalte **Teil** nennt deshalb
  `/etc/paneld, /etc/kodimans`, und der Smoke-Test prüft, dass
  `kodimans/panel.toml` wirklich im Archiv liegt. Aufgefallen an einer 134-Byte-
  Datei: so groß ist ein tar.gz einer leeren Verzeichnisstruktur.

## [0.1.8] – 2026-11-29

### Hinzugefügt

* **PHP-FPM je Site.** Das Site-Formular, `panelctl site apply --php 8.3` und
  `panelctl render --php 8.3` erzeugen pro Site einen eigenen FPM-Pool
  (`<php_etc>/<version>/fpm/pool.d/<slug>.conf`, Homebrew-`php-fpm.d` wird
  erkannt) mit eigenem Socket (`/run/php/<slug>.sock`), `open_basedir` auf das
  Site-Verzeichnis, `session.save_path = /tmp`, `display_errors = off`,
  `security.limit_extensions = .php` und
  `disable_functions=exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec`.
  Der Vhost bekommt eine `fastcgi_pass`-Location (gequotet, weil der Sandbox-Root
  ein Leerzeichen enthält) mit `try_files $uri =404` und den nötigen
  FastCGI-Parametern ohne `include fastcgi_params` — Debian legt
  `SCRIPT_FILENAME` in `fastcgi.conf` ab, Homebrew woanders. Der Pool wird erst
  geschrieben, wenn die Version installiert ist; ein abgelehnter
  `systemctl reload php<version>-fpm` stellt die vorherige Datei wieder her.
  Ohne PHP bleibt es unverändert bei `return 404` für `.php`. Neue Migration
  `0005_site_php.sql` (`sites.php_version`), neues `php_etc` in `panel.toml`.
  Getestet mit `php-fpm -t` gegen den generierten Pool (`tests/php_pool.rs`,
  überspringt sich ohne PHP) und `nginx -t` gegen den Vhost.
* **Restore aus dem Backup.** `POST /backups/restore` (Formular an jedem
  `www-*.tgz`, `admin`/`operator`, auditiert) spielt eine Site zurück: Der
  Daemon akzeptiert nur einen Dateinamen aus der Liste (`www-`, `.tgz`, keine
  Separatoren), liest den Release, auf den `current` im Archiv zeigte (sonst
  den neuesten), entpackt ihn mit `flate2`/`tar` in ein Staging-Verzeichnis
  (nur relative Pfade unter `<slug>/releases/<release>`, keine
  Symlinks/Hardlinks/Geräte, feste Rechte `0644`/`0755`, Limits 200 000
  Einträge / 4 GiB) und übergibt es `Deployer::deploy_tree`. Das erzeugt ein
  **neues** Release und tauscht erst dann `current` — nie in-place, die alte
  Version bleibt per Rollback erreichbar. Vor dem Restore läuft `nginx -t`,
  damit ein alter Konfigurationsfehler nicht dem Restore zugeschrieben wird.
* **Monitoring auf dem Dashboard.** `Request::SystemStats` liest Load
  (`/proc/loadavg`), CPU (`/proc/stat`, Prozent als Delta zum vorherigen
  Aufruf — der Daemon hält den letzten Sample), RAM (`/proc/meminfo`,
  `MemAvailable` mit Free+Buffers+Cached als Fallback), Uptime und den
  Dateisystem-Stand des Roots (`statvfs`). Fehlt `/proc`, bleibt das Feld
  `None` und die Seite zeigt „—“; Zahlen werden nie erfunden. Dazu Warnkacheln
  aus `CertificateList` (≤ 30 Tage), `BackupList` (> 48 h) und der Diagnose.
* **Security-Header pro Vhost**: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy:
  strict-origin-when-cross-origin`, mit TLS zusätzlich
  `Strict-Transport-Security: max-age=31536000`. Ein site-weites `limit_req`
  bleibt Sache des Hosts: die `limit_req_zone` gehört in den `http`-Block, den
  das Panel in Produktion nicht besitzt (siehe `docs/INSTALL-UBUNTU.md`).

### Geändert

* Der Site-Listen-Eintrag zeigt unter dem Typ die PHP-Version der Site.
* Das signierte Repository ist veröffentlicht:
  `https://kodiman1402.github.io/kodimans-panel-apt` — eigenes öffentliches
  Repository, Branch `gh-pages`, je Release ein Commit per Force-Push, damit
  die Historie nicht um 27 MB pro Version wächst. `README.md`,
  `docs/INSTALL-UBUNTU.md` und `docs/RELEASE.md` nennen die Adresse jetzt
  konkret statt `<repo-host>`; geprüft wurde gegen das *ausgelieferte* `.asc`
  (`Good signature` auf `InRelease` und `Release.gpg`).

### Behoben

* **PHP-Site in der Produktions-Sandbox.** `paneld.service` läuft mit
  `ProtectSystem=strict` und schreibt nur in seine `ReadWritePaths`; `/etc/php`
  fehlte darin, sodass das Anlegen einer PHP-Site mit `io: i/o error on
  /etc/php/8.3/fpm/pool.d/<slug>.conf: Read-only file system (os error 30)`
  abbrach. Der Pfad ist jetzt freigegeben (systemd ignoriert ihn auf Hosts ohne
  PHP). `verify-vm.sh` vergleicht die Schreibpfade der Unit mit `systemctl show
  paneld -p ReadWritePaths`, damit ein fehlender Eintrag nicht erst beim ersten
  Site-Wechsel auffällt. Gefunden hat es der Smoke-Test in der VM, nicht die
  Unit-Tests.
* **Signiertes APT-Repository ohne Index.** Die `SHA256:`-Pfade in `Release`
  schrieben `dists/stable/main/…`, apt löst sie aber relativ zu
  `dists/<suite>/` auf und suchte deshalb `<repo>/dists/stable/dists/stable/…`.
  Indizes sind für apt „fail-ignore“: `apt-get update` lief mit *Good
  signature* durch, holte keine einzige `Packages`, und der Client sah nur
  `Unable to locate package`. `build-repo.sh` schreibt die Pfade jetzt relativ,
  `selftest.sh` bricht bei einem `dists/`-Präfix ab und prüft die Auflösung mit
  `apt-get download --print-uris` (der CI-Job `signed apt repository` war
  deshalb dauerhaft rot); `build-repo-test.sh` hatte das falsche Format sogar
  festgeschrieben.
* **Zwei Fallen im Signier-Werkzeug.** `build-repo.sh` meldet jetzt `signing
  failed with key …` samt Hinweis auf `--passphrase-file`, wenn ein
  passphrasegeschützter Schlüssel ohne Terminal nicht entsperrt werden kann —
  `gpg` selbst sagt in dieser Lage nur `Inappropriate ioctl for device`, was
  nach einem Terminal-Problem klingt. Und `new-key.sh` verweigert das
  Überschreiben eines **anderen** öffentlichen Schlüssels in
  `dist/apt/kodimans-panel-archive.asc` (beide Fingerprints, `--force` zum
  Erzwingen): Ein Wegwerf-Keyring aus einem Test hatte den ausgelieferten Key
  ersetzt, das Repository verifizierte danach lokal weiter, und jeder Client
  hätte `NO_PUBKEY` gemeldet. Die Kette mit Passphrase
  (`new-key.sh --passphrase-file` → `build-repo.sh` → `gpg --verify`) ist damit
  erstmals durchgehend geprüft, inklusive der Negativprobe ohne Passphrase.
* **Indexdateien kommen lesbar an.** `build-repo.sh` signierte unter einer
  strengen umask `InRelease` und `Release.gpg` als `0600` — die Signatur
  verifizierte lokal, der Webserver hätte `403` geliefert und apt nur eine
  fehlgeschlagene Verbindung gemeldet. Das Skript normalisiert die Rechte
  jetzt selbst, `selftest.sh` prüft sie. Derselbe Auslöser brach auch
  `dpkg-deb` („control directory has bad permissions"), deshalb setzen
  `build-deb.sh` und die Testskripte ihre umask selbst.
* **Archivschlüssel mit Passphrase neu erzeugt.** Der erste Schlüssel entstand
  ohne Passphrase. Solange kein Client ihn importiert hat, ist ein Ersatz
  folgenlos — nach der Veröffentlichung wäre derselbe Schritt Handarbeit auf
  jeder Maschine (`NO_PUBKEY`, `signed-by=` anpassen). Neuer Fingerprint
  `84E59B6FC4ABC13A66E6877638D2F1971AF657DF`, Passphrase in
  `~/.panel-archive.pass`, verschlüsseltes Keyring-Backup daneben, alter
  Keyring unverändert archiviert. `dist/apt` ist damit neu signiert; beide
  Signaturen sind gegen den ausgelieferten `.asc` verifiziert.

## [0.1.7] – 2026-11-29

### Hinzugefügt

* **Private Repositories und Submodules beim Git-Deploy.** Ein optionales
  Zugangstoken pro Site (Migration `0004_git_token.sql`,
  `sites.git_token`/`git_token_user`) öffnet private Repositories bei GitHub,
  GitLab und Gitea über `https://`. Das Token wird write-only gespeichert: die
  Deploy-Seite zeigt nur „gespeichert (Benutzer …)“, nie den Wert, und das
  Formularfeld bleibt leer (leer = gespeichertes Token behalten, „Token
  löschen“ entfernt es). Es erreicht `git` als host-scoped
  `http.https://<host>/.extraHeader` über `GIT_CONFIG_*` in der Umgebung —
  nie in der URL, nie in `argv`, also nie in `ps` oder im Audit-Log; zusätzlich
  `http.followRedirects=false`, damit kein Redirect es weitergibt. `panelctl
  deploy git` nimmt es nur per `--token-file` (plus `--token-user`).
* **Submodules** werden eine Ebene tief mitgeklont: erlaubt sind `https://`,
  `file://` und relative `./`/`../`-URLs, `submodule.<name>.update` wird auf
  `checkout` gepinnt (ein `update = !command` aus einer fremden `.gitmodules`
  läuft nie), ein verschachteltes `.gitmodules` wird abgelehnt, und der
  Auth-Header gilt nur für den Parent-Host. `.git` **und** `.gitmodules` werden
  vor dem Kopieren entfernt, auch in Submodul-Verzeichnissen.
* **Audit-Retention, standardmäßig aus.** `audit_keep_days` in `panel.toml`
  löscht Audit-Einträge, die älter als die angegebene Zahl von Tagen sind.
  Ohne den Schlüssel bleibt das Log unbegrenzt — es ist der einzige Nachweis,
  wer was getan hat, also ist das Wegräumen eine Betriebsentscheidung. `0` wird
  von `Config::validate` mit einer klaren Meldung abgelehnt, weil es alles
  löschen würde. Gelöscht wird in `panel-web` selbst (Start plus täglicher Lauf
  im bestehenden Housekeeping-Task): kein root, kein systemd-Timer, kein
  zweiter SQLite-Client mit eigenem Schema-Wissen. `Db::audit_prune` ist das
  einzige `DELETE` auf `audit_log`; direkt danach schreibt der Aufrufer einen
  Eintrag `audit_prune` (Akteur `system`, „N Einträge älter als D Tage“), der
  als neuer Eintrag seinen eigenen Lauf überlebt. Die Seite `/audit` nennt die
  eingestellte Frist neben dem Append-only-Hinweis, `panelctl doctor` und
  `panelctl config` zeigen sie ebenfalls. Ein Test in `panel-system` prüft
  Default, Übernahme aus der Datei und die Ablehnung von `0`; ein DB-Test
  prüft, dass die Grenze exklusiv ist.
* **Signiertes APT-Repository** (`packaging/apt/`). `build-repo.sh` legt aus
  einem oder mehreren `.deb` ein vollständiges Debian-Repository an
  (`dists/stable/main/binary-<arch>/Packages(.gz)`, `Release` mit
  `SHA256`-Sektion, `pool/main/<prefix>/<name>/` wie Debian) und signiert es mit
  `Release.gpg` **und** `InRelease`; unmittelbar danach verifiziert es die
  eigene Signatur und bricht bei Abweichung ab. Ältere Versionen bleiben im
  Index (`--multiversion`), damit ein Rollback per `apt-get install
  kodimans-panel=<version>` funktioniert. `new-key.sh` erzeugt einmalig einen
  Signatur-Schlüssel (ed25519, `sign`-only) in einem eigenen `GNUPGHOME` mit
  `0700` und exportiert den öffentlichen Teil für `signed-by=`. `selftest.sh`
  fährt die Kette unprivilegiert mit einem Wegwerf-Schlüssel durch und verlangt
  nicht nur, dass `apt-get update` das Repo akzeptiert, sondern auch, dass ein
  manipuliertes `Packages.gz` und eine Signatur mit fremdem Schlüssel abgelehnt
  werden. `build-repo-test.sh` prüft daneben die Metadaten ohne apt (Pool-Namen,
  Aufräumen eines Index ohne Pakete, `--fresh`, abgelehnte Eingaben). Die Clients
  brauchen dadurch kein `apt-key` und kein `[trusted=yes]`. Neuer CI-Job
  `apt-repo` (Ubuntu 24.04) prüft alle drei Skripte und den Selbsttest mit
  Dummy-Paketen und mit dem echten `.deb`. Anleitung:
  [`packaging/README.md`](packaging/README.md),
  [`docs/RELEASE.md`](docs/RELEASE.md) und
  [`docs/INSTALL-UBUNTU.md`](docs/INSTALL-UBUNTU.md).
* **Secret-Scan im Repository.** `scripts/check-secrets.sh` schickt `gitleaks`
  über die gesamte Historie (`--range origin/main..HEAD` für einen Push,
  `--worktree` für die Dateien von HEAD) und lädt das Release-Binary erst nach
  Prüfung der mitgelieferten `checksums.txt` in den Cache. Ein Fund beendet den
  Lauf mit Exit 1 und wird durch `--redact` ohne den Wert ausgegeben, damit
  CI-Logs zitierfähig bleiben. `.gitleaks.toml` nutzt das Standardregelset
  unverändert; die einzige Ausnahme sind die drei RFC-4231-Testvektoren aus
  `crates/panel-web/src/hook.rs` (veröffentlichte Sollwerte, keine
  Zugangsdaten). Neuer CI-Job `secrets` prüft Historie und HEAD-Dateibaum;
  `--print-binary` gibt den geprüften Binary-Pfad aus. Die vollständige
  Anleitung — Installation, Selbsttest mit einem synthetischen Token (das Repo
  enthält bewusst keines), eigene Regeln, `.gitleaksignore` und das Vorgehen
  beim Fund — steht in
  [`docs/SECURITY.md`](docs/SECURITY.md#secret-scanning).

## [0.1.6] – 2026-11-29

### Hinzugefügt

* **Audit-Log als CSV.** „Als CSV herunterladen“ auf `/audit` liefert `GET
  /audit.csv`: dieselbe Rolle (`admin`/`operator`), derselbe Filter (`actor`,
  `action`, `q`) und alle passenden Zeilen statt nur der aktuellen Seite — ein
  Export, der still bei 50 Einträgen endet, wäre schlimmer als keiner. Die
  Datei folgt RFC 4180 (Quoting, CRLF), die Kopfzeile spiegelt die Spalten von
  `audit_log` (`id,at,actor,action,target,detail,ip`), `at` steht als ISO-8601
  in UTC. Weil `target` und `detail` Nutzereingaben tragen, bekommt ein Feld mit
  führendem `=`, `+`, `-`, `@`, TAB oder CR ein Apostroph vorangestellt — sonst
  würde Excel die Zelle beim Öffnen als Formel ausführen. Die Antwort kommt als
  Anhang mit `text/csv; charset=utf-8`, `no-store` und `nosniff`, der Dateiname
  nur aus Präfix und UTC-Datum. Jeder Download steht selbst im Log
  (`audit_export`, mit Zeilenzahl), weil er IP-Adressen und fehlgeschlagene
  Anmeldungen aus dem Panel herausträgt. Begrenzt auf 50 000 Zeilen je Datei
  (`AUDIT_EXPORT_MAX`); liegt die Auswahl darüber, sagt die Seite es neben dem
  Link. Ohne Sitzung leitet auch `/audit.csv` nach `/login` — neuer Check in
  `verify-vm.sh` und im Smoke-Test.

## [0.1.5] – 2026-11-29

### Hinzugefügt

* **Backups sind im Panel sichtbar — und lassen sich per Klick auslösen.** Das
  Debian-Paket bringt `panel-backup` und `panel-backup.timer` mit, aber niemand
  konnte im Panel sehen, ob der Timer überhaupt läuft, wie groß die Kopien sind
  oder wann zuletzt eine entstand. Neu ist **Backups** in der Navigation
  (`/backups`): eine Tabelle mit Stand, Teil (Datenbank, `/etc/paneld`,
  nginx-Sites, `/var/www`), Größe, Änderungszeit samt Alter und Dateinamen,
  dazu Aufbewahrungsfrist und Gesamtgröße. Gelesen wird im Daemon
  (`BackupList`), weil `/var/backups/kodimans-panel` `0700` gehört `root` — die
  Kopien enthalten die Sitzungstabelle und die Passwort-Hashes, also gehen nur
  Name, Größe und mtime über den Socket, keine Inhalte. Der Daemon erkennt die
  vier Muster, die der Helfer schreibt (`panel-<datum>.db`,
  `paneld-etc-<datum>.tgz`, `nginx-sites-<datum>.tgz`, `www-<datum>.tgz`) und
  lässt alles andere als „unbekannt“ stehen, statt es zu verstecken; Symlinks
  und Verzeichnisse zählen nicht. Fehlt das Verzeichnis, ist das kein Fehler,
  sondern „noch kein Backup“. Ist die jüngste Kopie älter als 48 Stunden,
  warnt die Seite, dass `panel-backup.timer` nicht zu laufen scheint.
  **Backup jetzt starten** (`BackupRun`) ruft `systemctl start --no-block
  panel-backup.service` — dieselbe Unit mit derselben Sandbox
  (`ProtectSystem=strict`, Schreibrecht nur unter `/var/backups`) wie der
  nächtliche Lauf, statt den Helfer am Daemon vorbei zu starten. Der Unit-Name
  ist eine Konstante; nichts aus dem Request landet in einer Kommandozeile.
  `--no-block` hält den IPC-Aufruf kurz, die Seite sagt „gestartet“ und zeigt
  den neuen Stand nach dem Neuladen. Lesen darf jede Rolle, Starten nur
  `admin`/`operator`, jeder Versuch landet im Audit-Log (`backup_start`,
  `backup_start_failed`). `PANEL_BACKUP_DIR` und `PANEL_BACKUP_KEEP_DAYS`
  gelten für Daemon und Helfer gleichermaßen; Tests decken Muster, Sortierung,
  Symlink-Abweisung, Retention-Fallback und die Grenze der Stale-Warnung ab.

## [0.1.4] – 2026-11-29

### Hinzugefügt

* **Zertifikate sind im Panel sichtbar — mit Ablaufdatum und 30-Tage-Warnung.**
  Bisher sagte die Site-Liste nur „Selbstsigniert“ oder „Let's Encrypt“; wann
  das Zertifikat abläuft und ob es überhaupt noch da ist, verriet niemand. Jetzt
  gibt es eine Übersicht `/certificates` (ein `CertificateList`-Aufruf, sortiert
  nach Dringlichkeit) und eine Detailseite `/sites/{slug}/certificate` mit
  Subject, Aussteller, SANs, `notBefore`/`notAfter`, Restlaufzeit, Dateipfad und
  der Angabe, wer erneuert. Den Zustand entscheidet der Daemon:
  `missing` (kein `fullchain.pem`), `unreadable` (kaputt, Symlink oder kein
  `notAfter`), `expired`, `expiring` und `valid`. Die Schwelle für `expiring`
  ist **dieselbe 30-Tage-Grenze, ab der `paneld` neu bestellt**
  (`EXPIRY_WARNING_SECS`), damit die Seite nie „gültig“ zeigt, während im
  Hintergrund bereits ein Auftrag läuft; die Restlaufzeit wird abgerundet, damit
  29 Tage und 23 Stunden nicht als 30 erscheinen. Gelesen wird im Daemon:
  `<ssl>/<slug>` ist `0700` und gehört `root`, `panel-web` kommt nicht heran.
  `paneld` ruft `openssl x509` auf (`-nameopt RFC2253 -startdate -enddate
  -subject -issuer -ext subjectAltName`), schickt nur Fakten über den Socket —
  kein Schlüsselmaterial, keine Dateiinhalte —, lehnt Symlinks ab und parst den
  Slug erneut. Ein `acme.json` neben dem Zertifikat markiert „erneuert paneld
  automatisch“; selbstsignierte Paare nennt die Seite „beim nächsten Speichern
  der Site“. Ohne zusätzliche Crate: die openssl-Zeitstempel (`Nov 29 16:52:10
  2026 GMT`) werden über Howard Hinnants `days_from_civil` zu Unix-Sekunden und
  mit `tests` gegen `date -u`-Anker geprüft. Lesen darf jede Rolle, weil die
  Seite nichts ändert.

* **`panelctl account password` — der Weg zurück ins Panel, wenn niemand mehr
  hineinkommt.** Ein vergessenes Admin-Passwort war bisher ein Aussperren: die
  Formulare setzen eine Sitzung voraus, und `panelctl` konnte keine Konten
  anfassen. Der neue Befehl läuft als root, spricht direkt mit der
  Panel-Datenbank und setzt den Argon2id-Hash nach denselben Regeln wie das
  Formular (Länge 12–256, kein Benutzername im Passwort, keine der üblichen
  schwachen Wendungen — die Regeln liegen dafür jetzt gemeinsam in
  `panel-core::password`). Er **hebt alle Sitzungen des Kontos auf**, sonst
  bliebe ein bereits gestohlenes Cookie gültig, und schreibt einen
  Audit-Eintrag `account_password_reset` mit Akteur `panelctl`. Die Eingabe läuft
  über das Terminal ohne Echo und wird zweimal abgefragt; `--stdin` liest eine
  Zeile für Skripte. Nach dem Schreiben stellt der Befehl den Besitzer von
  `panel.db` (und der WAL-Dateien, die als root entstehen) wieder her, damit
  `panel-web` seine Datenbank weiter öffnen kann. `panelctl account list` zeigt
  Benutzer und Rollen, damit man den richtigen Namen kennt. Das Passwort für
  `panel-web` und `paneld` ist davon nicht betroffen — eine Neuanmeldung genügt
  sofort, ohne Neustart.

* **Die letzten Logzeilen einer Site sind im Panel sichtbar** (`/sites/{slug}/logs`).
  Bisher musste man für einen 502 oder einen 404 in der Fehlerkonfiguration per
  SSH nach `/var/log/nginx/<slug>.error.log`; jetzt zeigt die Site-Liste
  **Logs**, und die Seite schaltet zwischen Access- und Fehler-Log sowie
  zwischen 100/200/500 Zeilen um. Gelesen wird im Daemon: die Dateien gehören
  `root`, `panel-web` kommt nicht heran, und sie nur für die UI lesbar zu machen
  wäre der falsche Preis. `paneld` liest höchstens die letzten 256 KiB
  (`MAX_TAIL_BYTES`), schneidet eine am Fensterrand angeschnittene Zeile ab und
  antwortet mit `missing`, solange nginx das Log noch nicht angelegt hat (die
  Datei entsteht mit dem ersten Request) — das ist ein normaler Zustand, kein
  Fehler. Symlinks und Verzeichnisse lehnt der Daemon ab, der Slug wird dort
  erneut geparst, und jede Zeile läuft durch `esc`: Logs sind fremde Eingabe.
  Lesen darf jede Rolle, weil die Liste Docroot und Domains ohnehin zeigt.

## [0.1.3] – 2026-11-29

### Hinzugefügt

* **Sites lassen sich bearbeiten.** Bisher half nur „gleicher Name, neu
  anlegen“ — ein Tippfehler im Namen erzeugte dabei eine zweite Site neben der
  alten. Jetzt öffnet **Bearbeiten** in der Site-Liste das vorausgefüllte
  Formular unter `/sites/{slug}` (`GET`) und schreibt dieselbe Site (`POST`)
  über denselben `SiteApply`-Pfad wie beim Anlegen: der Slug bleibt die
  Identität, Docroot, Releases und Webhook-Token bleiben unangetastet, ein
  neuer Name ändert nur die Anzeige. Die Domain-Konfliktprüfung kennt die
  eigene Site und lehnt fremde Domains weiterhin mit `422` ab; lehnt der Daemon
  den Vhost ab, kommt das Formular im Bearbeiten-Modus zurück. Unbekannte Slugs
  antworten mit `404` statt anzulegen, und das Audit-Log unterscheidet
  `site_update`/`site_update_failed` von `site_apply`.

* **`panel-cert-check` warnt vor einem ablaufenden UI-Zertifikat.** Das
  Zertifikat aus `docs/INSTALL-UBUNTU.md` 4.1 erneuert allein der Cron-Eintrag
  von `acme.sh`; fällt der Lauf aus (abgelaufener IONOS-Key, verlorene
  ACME-Registrierung, volle Platte), warnt bisher niemand — der Standard-Eintrag
  schickt seine Ausgabe nach `/dev/null`, und der Browser meldet sich erst nach
  dem Ablauf. Der neue Helfer
  (`/usr/lib/kodimans-panel/panel-cert-check`, ein `openssl x509 -checkend` mit
  Meldung) endet mit Exit-Code 1, sobald weniger als 30 Tage Rest sind, und
  steht dann in `systemctl --failed` und im Journal;
  `panel-cert-check.timer` läuft täglich 06:17 ± 30 min und ist wie die anderen
  Timer per Paket **nicht** aktiviert. `PANEL_CERT_FILE` und
  `PANEL_CERT_WARN_DAYS` überschreiben Pfad und Schwelle; ein fehlendes
  Zertifikat (kein ACME im Einsatz) gilt als „nichts zu prüfen“, nicht als
  Fehler. Der Smoke-Test startet die Unit gegen ein 90-Tage-Zertifikat und
  verlangt, dass ein 3-Tage-Zertifikat abgelehnt wird; die CI prüft die Units
  mit `systemd-analyze verify` und die Helfer mit `shellcheck`.

* **Der `package`-Job veröffentlicht das `.deb` als Workflow-Artefakt**
  (`kodimans-panel-deb`, mit `SHA256SUMS`, 14 Tage Aufbewahrung). Release-Anhänge
  entstehen damit dort, wo die ELF-Binaries entstehen, und die Prüfsumme in den
  Release-Notes stammt aus dem Artefakt statt aus einem zweiten Bau. Der Upload
  läuft erst nach dem Smoke-Test, ein roter Lauf hinterlässt also keins.
  `docs/RELEASE.md` §4 nennt den Weg.

### Geändert

* **Die CI lintet jetzt auch die Helfer unter `packaging/bin`.** `shellcheck
  packaging/*.sh` übersah `panel-backup` und den neuen `panel-cert-check`, weil
  sie ohne `.sh` ausgeliefert werden; `kodimans-ddns` ist Python und bleibt
  außen vor. `prerm` stoppt beim Entfernen zusätzlich `panel-cert-check.timer`,
  damit kein Timer gegen ein gelöschtes Binary feuert.

* **`packaging/build-deb.sh` bricht auf Nicht-Linux ab.** `cargo build` erzeugt
  auf macOS Mach-O-Binaries, `dpkg-deb` (`brew install dpkg`) packt sie ohne
  Warnung in ein Debian-Paket — `dist/kodimans-panel_0.1.2_arm64.deb` aus der
  0.1.2-Vorbereitung war genau das und trug zusätzlich noch die alte
  Kontaktadresse im `Maintainer:`-Feld. Statt eines Pakets, das auf Ubuntu nicht
  installierbar ist, kommen jetzt drei Zeilen, die auf VM oder CI verweisen;
  `packaging/README.md` sagt dasselbe.

### Behoben

* **Die Rotationsanleitung für den IONOS-Key lief ins Leere.** Schritt 2 in
  `docs/INSTALL-UBUNTU.md` 4.1 rief `kodimans-ddns --dry-run` mit
  `ionos.env` auf, `DDNS_ZONE` steht aber in `ddns.env` — der Lauf brach mit
  „DDNS_ZONE is not set“ ab, bevor er den neuen Key geprüft hatte. Jetzt werden
  beide Dateien geladen, ein neuer Schritt 3b vergleicht den Prefix in
  `account.conf` mit dem in `ionos.env` (das Secret wird nie ausgegeben), und
  Schritt 3 nennt beim `--renew` das Apex statt des Wildcards.

## [0.1.2] – 2026-11-29

Erste Fassung, die öffentlich erscheint: Login-Bremse und Client-Adresse hinter
dem Proxy, `limit_req` auf dem Login-POST, fail2ban-Beispiel, Audit-Filter,
Release- und Deploy-Kette sowie die Ubuntu-Paketierung.

### Sicherheit

* **Login-Bremse pro Client**: Der Lockout zählt jetzt zwei Töpfe — wie bisher
  pro Konto *und* Client, zusätzlich aber pro Client über *alle* Konten. Vorher
  eröffnete jeder neue Benutzername eine frische Quote, sodass ein Bot mit
  wechselnden Namen ungebremst durchprobieren konnte. Die zweite Sperre greift
  nur, wenn die Client-Adresse echt ist (siehe nächster Punkt); sonst sähe sie
  jeden Angreifer als `127.0.0.1` und ein einzelner könnte alle aussperren.
* **Echte Client-Adresse hinter dem Proxy**: `panel-web` nahm die
  Socket-Adresse, und die ist hinter nginx immer `127.0.0.1`. Neu wertet
  `state::client_ip` bei `trust_proxy` (und nur dann, und nur wenn die Anfrage
  wirklich von Loopback kommt) `X-Real-IP` bzw. den **letzten** Eintrag von
  `X-Forwarded-For` aus. Ein selbst mitgeschicktes `X-Forwarded-For` kann die
  Sperre damit nicht auf eine fremde Adresse verschieben; der erste Eintrag
  einer Kette ist immer der des Clients und wird bewusst ignoriert. Damit steht
  im Audit-Log wieder die richtige Adresse, und `X-Real-IP` gehört in jede
  Proxy-Vorlage.
* **`limit_req` auf dem Login-POST**: beide nginx-Vorlagen drosseln `POST
  /login` auf 20 Anfragen pro Minute und Client (Spitze 5, danach 429). Der
  Schlüssel ist über `map $request_method` für alle anderen Methoden leer, und
  ein leerer Schlüssel schaltet `limit_req` ab — die Login-Seite selbst bleibt
  ungedrosselt. Auf der VM gemessen: acht GETs → achtmal `200`, acht POSTs →
  `422 422 422 422 422 429 429 429`. Die `422` stammen von axum, weil dem
  Formular das CSRF-Feld fehlt; gezählt wird erst ab `401`.
* **fail2ban-Beispiel**: `packaging/etc/fail2ban/` liefert Filter und Jail für
  das Login (401/429 auf `POST /login`, Adresse aus `$remote_addr`), als
  Beispiel unter `/usr/share/doc/kodimans-panel/examples/fail2ban/`. Wird
  bewusst nicht aktiviert: fail2ban muss installiert sein, und ein Paket, das
  von sich aus Adressen sperrt, ist keine gute Idee. Das Muster ist gegen
  typische Access-Log-Zeilen geprüft — es trifft `401`/`429` und ignoriert
  `GET /login`, `POST /setup`, den Erfolgsfall `303` und `/loginx`. Zwei Fehler
  fielen erst beim Einspielen auf und sind behoben: das Muster braucht
  `\[[^\]]*\]`, weil fail2ban den Zeitstempel vor dem Abgleich herausnimmt (in
  der Zeile steht dann `[]`), und die Jail braucht `backend = auto`, sonst liest
  sie auf Debian/Ubuntu das Journal statt `logpath` — ohne Fehlermeldung.
* `docs/INSTALL-UBUNTU.md` 4.4 beschreibt alle vier Schichten, die Prüfbefehle
  (inklusive der erwarteten `422 … 429`-Reihe und einer Tabelle, welcher Code von
  wem kommt), `ignoreip` und wie man eine Sperre von Hand aufhebt.
* `.gitignore` hält lokale Konfiguration und Schlüsselmaterial aus dem Repo
  (`/panel.toml`, `*.local.toml`, `.env`, `*.key`, `*.pem`). Die README legt für
  die Sandbox ein `panel.toml` im Repo-Root an — dort stehen später Dinge wie
  `acme_email`, die nicht in Commits gehören.
* `docs/INSTALL-UBUNTU.md` sagt jetzt, wo `acme_email` hingehört (nur in die
  Conffile auf dem Server) und dass `panelctl config` die Adresse im Klartext
  ausgibt.

### Hinzugefügt

* **`kodimans-ddns`**: hält einen A-Record über die IONOS-DNS-API auf der
  aktuellen öffentlichen IPv4. Python-Stdlib, keine neuen Abhängigkeiten
  (`panel-backup` nutzt `python3` schon als Rückfallebene). Liest den Key aus
  `/etc/kodimans-panel/ionos.env` bzw. `…/acme/ionos.env`, schreibt nur bei
  Änderung, prüft nach dem Schreiben die Zone nach und lässt sich mit
  `--dry-run` ansehen. `kodimans-ddns.{service,timer}` liegen bei, der Timer
  bleibt aus (wie `panel-backup.timer`): ob der Anschluss von außen erreichbar
  sein soll, ist eine Betriebsentscheidung. Die Details, inklusive der
  Stolperfalle, dass die Records-Schnittstelle ein **Array** erwartet (ein
  einzelnes Objekt wird mit `INVALID_DATA` abgelehnt), stehen im Kopf des
  Skripts.
* `docs/INSTALL-UBUNTU.md` 4.2 beschreibt den Weg von außen: Portfreigabe auf
  443 der VM (bei belegten 80/443 z. B. `8443 → 443`, ohne zusätzliche
  `ufw`-Regel) und den A-Record per `kodimans-ddns`. 4.3 ist die konkrete
  Anleitung für die FRITZ!Box 5690 Pro: feste IPv4 vor der Freigabe, UPnP-
  Selbstfreigaben aus, „Andere Anwendung" statt der Vorlage „HTTPS-Server"
  (die belegt außen 443 und erzeugt die irreführende Meldung), Prüfung vom
  Mobilfunknetz und eine Zuordnung von Symptom zu Ursache — inklusive der
  Warnung, nicht zusätzlich das DynDNS der Box auf denselben Record zu lassen.
  Beide Abschnitte sagen, dass der **externe** Port maßgeblich ist und nicht das
  Beispiel: ist auch der gewünschte Port vergeben, vergibt FRITZ!OS einen freien
  (im Beispiel `51234` → VM:443) und trägt ihn in die Liste ein.
* **TLS-Vorlage für die UI**: `packaging/etc/nginx/kodimans-panel-ui-tls.conf`
  terminiert TLS auf 443, leitet Port 80 dorthin um und liest die Zertifikate aus
  `/etc/kodimans-panel/tls/{fullchain,privkey}.pem`. Der Pfad ist CA-neutral:
  acme.sh schreibt per `--install-cert` hinein, certbot per `--deploy-hook`.
  Fehlen die Dateien, bricht `nginx -t` ab — der Vhost lässt sich nicht
  versehentlich ohne Zertifikat aktivieren. Wird wie die HTTP-Vorlage nur als
  Beispiel unter `/usr/share/doc/kodimans-panel/examples/` ausgeliefert.
* `docs/INSTALL-UBUNTU.md` beschreibt in 4.1 den Weg zu Zertifikaten über
  **DNS-01** mit der IONOS-API und `acme.sh` (kein offener Port, kein Privileg
  auf 80, Wildcards möglich) und was DNS-01 nicht löst. Der Abschnitt ist gegen
  einen echten Lauf geschärft: `--ecc` bei `--install-cert` (acme.sh legt EC-
  Schlüssel ab), `--force` beim Wechsel von Staging auf Produktion (sonst gilt
  das Staging-Zertifikat als „nicht geändert"), Erneuerung als Cron-Eintrag von
  acme.sh selbst, Prüfung per `curl --resolve`, solange kein A-Record existiert.
* `packaging/proxmox/verify-vm.sh` erkennt eine TLS-Terminierung: antwortet der
  Port-80-Vhost mit `301 https://…`, prüft es den Rest gegen 443 statt an der
  Weiterleitung zu scheitern. Weil das Skript `127.0.0.1` anspricht und das
  Zertifikat auf einen Namen lautet, fragt es `curl` nach dem Grund der
  Ablehnung und gibt nur bei einer reinen Namensabweichung `-k` dazu (mit
  Warnzeile). Ein selbstsigniertes Zertifikat bleibt ein Fehler mit dem Hinweis
  auf `--insecure`.
* **Webhook-Secret pro Site**: Zusätzlich zum Token in der Adresse lässt sich ein
  Secret setzen (`POST /sites/<slug>/deploy/git/secret`). Ist es gesetzt,
  akzeptiert der Hook nur noch Aufrufe mit gültiger Signatur
  (`X-Hub-Signature-256` von GitHub, `X-Gitea-Signature` von Gitea,
  `X-Gitlab-Token` von GitLab) und antwortet sonst mit 401; ein leeres Feld hebt
  die Prüfung wieder auf. Der Token bleibt in jedem Fall Pflicht.
* **Event- und Branch-Filter**: Der Hook deployt nur Push-Events auf den
  konfigurierten Branch. Pings, fremde Events, Tags, gelöschte Branches und
  Pushes auf andere Branches werden mit 200 bestätigt, ohne zu klonen.
* **Rate-Limit**: höchstens ein Webhook-Deploy pro Site alle zehn Sekunden,
  sonst 429 mit `Retry-After`. Deploys aus der UI sind nicht betroffen, und der
  Slot wird erst nach der Authentifizierung belegt.
* Request-Bodies des Hooks sind auf 256 KiB begrenzt.
* **Backup-Helfer**: `/usr/lib/kodimans-panel/panel-backup` sichert die
  UI-Datenbank (konsistent über `sqlite3 .backup`, ohne die CLI über `python3`),
  `/etc/paneld`, die nginx-Site-Dateien und `/var/www` nach
  `/var/backups/kodimans-panel` und hält 14 Tage (`PANEL_BACKUP_DIR`,
  `PANEL_BACKUP_KEEP_DAYS`, `PANEL_DB` überschreiben die Vorgaben). Der Timer
  (`03:15`, `Persistent=true`) liegt bei, wird vom Paket aber **nicht**
  aktiviert. Der Smoke-Test führt das Skript in ein temporäres Ziel aus und
  prüft Datenbank-Kopf und Aufbewahrung.
* **Zustandsbericht nach dem Reboot**: `packaging/proxmox/verify-vm.sh` liest den
  Zustand einer Installation und ändert nichts — Package- und Binary-Version,
  `nginx`/`paneld`/`panel-web` (`enabled` **und** `active`), failed Units samt
  Journal-Auszug, Socket/Token/DB mit Besitzer und Modus, `/healthz` auf `8443`,
  `nginx -t`, die UI über Port 80 (Weiterleitung auf `/login` oder `/setup`,
  Ziel 200, `/healthz` durch den Proxy), nächster Backup-Termin und Firewall.
  Es prüft alle Punkte statt beim ersten Fehler abzubrechen und endet mit Exit 1,
  sobald einer fehlschlägt. `--require ufw,panel-backup.timer` macht die beiden
  optionalen Dienste zur Pflicht; `--web-base`/`--insecure` sind für TLS
  vorbereitet. `push-and-test.sh` ruft es nach jedem Smoke-Test auf.
* **Warnung bei Versionsdrift**: `build-deb.sh` meldet, wenn der Upstream-Teil
  von `PKG_VERSION` nicht zur Version in `Cargo.toml` passt. Sonst trägt das
  Paket eine andere Version als die Binaries darin (`panelctl --version`,
  `/healthz`), und `apt` hält den Stand für neuer als den Code. Debian-Revisionen
  hinter `-`/`+` (`0.1.0+lifecycle.1`) bleiben ohne Warnung.
* **nginx-Vorlage für die UI**: `packaging/etc/nginx/kodimans-panel-ui.conf`, vom
  Paket nach `/usr/share/doc/kodimans-panel/examples/` gelegt (nicht aktiviert).
  Ohne sie ist die UI nach einer Installation nur auf `127.0.0.1:8443`
  erreichbar, und Port 80 liefert die nginx-Willkommensseite — auf einer frischen
  Maschine sieht das aus wie „das Panel läuft nicht“.

### Geändert

* `docs/INSTALL-UBUNTU.md` 4.1 hat einen Unterabschnitt „API-Key rotieren". Der
  IONOS-Key wird von zwei Programmen benutzt und liegt deshalb an zwei Stellen:
  `kodimans-ddns` liest `/etc/kodimans-panel/acme/ionos.env`, die automatische
  Erneuerung liest dagegen die Kopie `SAVED_IONOS_*` in
  `/root/.acme.sh/account.conf` — der Cron-Lauf bindet die env-Datei nicht ein.
  Wer nur die erste ändert, verliert das Zertifikat erst bei der nächsten
  Erneuerung, ohne Fehlermeldung. Dazu die Reihenfolge (DDNS zuerst, dann
  `acme.sh --renew --force`, alten Key zuletzt löschen) und der korrigierte Pfad
  in 4.2: dort stand „`ionos.env` daneben", was in ein Verzeichnis zeigt, in dem
  die Datei nicht liegt.

* Kontaktdaten für ein öffentliches Repository entpersonalisiert: in
  `packaging/debian/control.in`, `docs/SECURITY.md`, `docs/RELEASE.md` und
  `docs/INSTALL-UBUNTU.md` steht statt einer Privatadresse die GitHub-Kennung
  `Kodiman1402@users.noreply.github.com`. Sie ist bewusst kein Postfach;
  `docs/SECURITY.md` sagt das jetzt dazu und nennt Advisories (privat) und
  Issues (unkritisch) als Meldeweg. Eine Rollenadresse auf der Projekt-Domain
  kann beides später ersetzen — es sind dieselben Stellen.
* Doku-Beispiele nennen nicht mehr die Infrastruktur der Testumgebung:
  `docs/INSTALL-UBUNTU.md` und `packaging/bin/kodimans-ddns` benutzen
  `example.com`, `203.0.113.120`, `51234` und `nas.example.net` statt echter
  Domain, Adressen und Ports; die gemessenen Werte stehen weiter im
  Betriebstagebuch. `.gitattributes` nimmt das Protokoll von `git archive`
  aus, damit es auch versehentlich nicht in einem Release-Tarball landet.
* `Cargo.toml`: Version `0.1.0` → `0.1.2`. Das Testpaket hieß längst
  `0.1.2+backup.2`, die Binaries meldeten aber weiter `0.1.0` (`panelctl
  --version`, `/healthz`) — genau die Drift, vor der `build-deb.sh` jetzt warnt.
  Reine Revisionsbauten bleiben möglich (`PKG_VERSION=0.1.2+verify.1`).
* `Cargo.toml`: das redundante `homepage`-Feld ist entfernt (es wiederholte
  `repository` und erzeugte bei jedem Build sieben `redundant_homepage`-Warnungen).

### Behoben

* `packaging/lifecycle-test.sh` verglich die Site-Zahl nach dem Upgrade mit einem
  `/healthz`-Stand, der **vor** dem Anlegen der eigenen Test-Site gelesen wurde.
  Auf einem frischen Runner stand dort zwangsläufig `0`, während der Test danach
  korrekt `1` maß — `the panel reports 1 site(s) after the upgrade, expected 0`.
  Grün war der Job nur, wenn ein Vhost aus einem abgebrochenen Lauf schon aktiv
  war. Der Stand wird jetzt unmittelbar vor der Messung neu gelesen.
* `packaging/lifecycle-test.sh`: `[ … ] && [ … ] || fail …` durch ein `if`
  ersetzt. ShellCheck 0.9 aus Ubuntu 24.04 meldet dafür `SC2015` und beendet den
  CI-Schritt mit Code 1; 0.11 (Homebrew) hält den Ausdruck für in Ordnung, der
  Befund war lokal deshalb unsichtbar.
* `packaging/build-deb.sh` las die Paketversion aus `$VERSION` — und Ubuntu
  belegt diese Variable in `/etc/os-release` mit `24.04.5 LTS (Noble Numbat)`.
  Sobald ein Skript diese Datei einband, hieß das Paket entsprechend. Neu ist
  `PKG_VERSION` der Überschreibwert; ein geerbtes `VERSION` zählt nur, wenn es
  wie eine Version aussieht, ungültige Zeichen brechen den Build mit Meldung ab.
* `packaging/proxmox/vm-bootstrap.sh` installierte rustup nur, wenn gar kein
  `cargo` vorhanden war. Ubuntu 24.04 bringt `cargo 1.75`, das `Cargo.lock` in
  Version 4 nicht lesen kann (MSRV ist 1.94) — der Bootstrap vergleicht jetzt
  `rust-version` aus dem Tarball und installiert rustup bei Bedarf nach.
* `packaging/proxmox/push-and-test.sh` kennt `--key` (eigener SSH-Schlüssel für
  Gast und Proxmox-Host) und `--version` (Version des Builds im Gast).
* `packaging/proxmox/vm-bootstrap.sh` verweigerte ein Testpaket, dessen Version
  unter der bereits installierten liegt — `apt-get` ohne `--allow-downgrades`
  bricht dann ab, und Debian sortiert `0.1.2+tls.1` *unter* `0.1.2+verify.1`
  (`t` < `v`). Ein grüner Build scheiterte so an der Versionsreihenfolge; der
  Bootstrap erlaubt das Downgrade jetzt ausdrücklich (Produktionsrechner sehen
  dieses Skript nie).
* `packaging/proxmox/push-and-test.sh` kopierte nur `smoke-test.sh` in den Gast;
  der Test sucht seine Archive aber neben sich (`fixtures/`), also brach er mit
  „fixture /tmp/fixtures/zip-v1.zip is missing“ ab. Skript und `fixtures/`
  landen jetzt gemeinsam in `/tmp/panel-smoke/`.

## [0.1.0] – 2026-11-28

Erster Stand, der als Paket auf Ubuntu 24.04 installierbar ist.

### Hinzugefügt

* **Daemon** (`paneld`): typisierte Allowlist-Operationen über einen Unix-Socket
  (`/run/paneld/paneld.sock`), Token-Auth in konstanter Zeit, kein
  Netzwerk-Listener. nginx-Vhosts werden atomar geschrieben, mit `nginx -t`
  geprüft und bei Fehlern byte-genau zurückgerollt.
* **Web-UI** (`panel-web`): Setup-Wizard für den ersten Admin, Argon2id-Login,
  serverseitige Sessions in SQLite, CSRF-Schutz, Login-Lockout, Dashboard,
  Site-CRUD, Konten- und Rollenverwaltung (`admin`, `operator`, `viewer`),
  Audit-Log mit Filtern und Paging.
* **TLS**: selbstsignierte Zertifikate (SAN für alle Domains) und Let's Encrypt
  über ACME http-01 inklusive automatischer Erneuerung alle sechs Stunden;
  HTTP→HTTPS-Redirect.
* **Deploys**: ZIP-Upload als Stream (512-KiB-Chunks, 64-MiB-Limit) mit
  Zip-Slip-, Symlink- und Bomben-Schutz; Releases mit atomarem
  `current`-Symlink, Retention, Rollback per Klick und Löschen einzelner
  Releases. Git-Deploy (`https://`/`file://`, flacher Clone, entferntes `.git`)
  per Knopf oder Forge-Webhook (`POST /hooks/git/<slug>/<token>`, 202/409/502/503,
  auditiert, Token rotierbar).
* **Betrieb**: Debian-Paket `kodimans-panel` (`packaging/`), zwei gehärtete
  systemd-Units, Systembenutzer `panelweb` und Gruppe `kodimans`. Die UI läuft
  unprivilegiert: Socket `0660` und IPC-Token `0640` für die Gruppe, eigenes
  State-Verzeichnis für die SQLite-DB (`db = …`), `Secure`-Cookie hinter dem
  Reverse Proxy (`trust_proxy = true`).
* **Test-VM**: `packaging/proxmox/` richtet per `qm` und cloud-init eine
  Ubuntu-24.04-Wegwerf-VM ein, installiert dort das `.deb` (oder baut es in der
  VM) und fährt den Smoke-Test, optional mit Snapshot und Rollback.
* **CLI** (`panelctl`): `doctor`, `ping`, `config`, `render`, `nginx-test`,
  `site apply`, `site remove`.

### Sicherheit

* `paneld` ist der einzige privilegierte Prozess; `panel-web` erreicht ihn nur
  über den Socket. Git-Kindprozesse laufen mit geleertem Environment
  (`env_clear`, `GIT_CONFIG_NOSYSTEM`, `GIT_TERMINAL_PROMPT=0`), nur
  `https`/`file` sind erlaubt (`ext::` gesperrt), Timeout 120 s.
* Units mit `ProtectSystem=strict`, `NoNewPrivileges`, eingeschränktem
  `CapabilityBoundingSet`, `SystemCallFilter=@system-service` und expliziten
  `ReadWritePaths`; `paneld` bekommt nur die Pfade, die es braucht.
* Abhängigkeiten ohne bekannte Advisories (`cargo audit` in der CI). Die
  geprüfte Kette ist `sqlx` 0.9 mit gebündeltem SQLite 3.54.1
  (`libsqlite3-sys` 0.40) — vorher lieferte `sqlx` 0.8 SQLite 3.53.2 mit
  `RUSTSEC-2026-0459` aus. Der Sprung hebt die MSRV von 1.85 auf 1.94.

<!-- Vergleichslinks: nur für Versionen, die im öffentlichen Repository einen
     Tag haben. 0.1.0/0.1.1 liegen als .deb im APT-Repository, aber ohne Tag;
     0.1.3 bis 0.1.7 und 0.1.10 bis 0.1.12 waren interne Stände. -->
[0.4.10]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.9...v0.4.10
[0.4.9]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.8...v0.4.9
[0.4.8]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.7...v0.4.8
[0.4.7]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.6...v0.4.7
[0.4.6]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.9...v0.4.0
[0.3.9]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.2.7...v0.3.0
[0.2.7]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.2.2...v0.2.7
[0.2.2]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.16...v0.2.0
[0.1.16]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.9...v0.1.13
[0.1.9]: https://github.com/Kodiman1402/kodimans-panel/releases/tag/v0.1.9
[0.1.8]: https://github.com/Kodiman1402/kodimans-panel/releases/tag/v0.1.8
[0.1.2]: https://github.com/Kodiman1402/kodimans-panel/releases/tag/v0.1.2
