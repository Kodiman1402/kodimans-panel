# Kodimans Server Panel

Selbst gehostetes Webhosting-Control-Panel in Rust — Sites, nginx-Vhosts,
TLS-Zertifikate und Deploys über eine schlanke Web-Oberfläche. Inspiriert von
aaPanel, aber eine eigenständige Implementierung.

Die Crates heißen weiterhin `panel-*` (`paneld`, `panelctl`); „Kodimans Server Panel“
ist der Produktname in UI, Doku und Metadaten.

**Status: Meilensteine 0 (Fundament) bis 4 (Betrieb/Paketierung) abgeschlossen.**
Die Web-Oberfläche hat Setup-Wizard, Argon2id-Login, serverseitige Sessions in
SQLite, ein sessiongeschütztes Dashboard (nginx, Daemon, Pfade, aktive Sites),
Site-Verwaltung im Browser (anlegen, mit Bestätigungsseite löschen),
Konten-Verwaltung (Passwortwechsel, eigene Sitzungsliste mit Abmelden, Benutzer
anlegen/löschen und Rollen admin/operator/viewer), ZIP- und Git-Deploys pro
Site. TLS gibt es selbstsigniert und über Let's Encrypt (ACME http-01) inklusive
automatischer Erneuerung. Für Ubuntu 24.04 gibt es ein installierbares
Debian-Paket mit zwei gehärteten systemd-Units und getrennten Benutzern.

## Was heute funktioniert

* `paneld` — privilegierter Daemon, nur Unix-Socket (`0600`) + Token, kein
  Netzwerk-Listener, typisierte Allowlist-Operationen. Ausgehend nur HTTPS zur
  konfigurierten ACME-Directory-URL.
* `panel-web` — unprivilegierte UI (Axum, SSR): Setup-Wizard für den ersten
  Admin, Login/Logout, Dashboard, Site-CRUD inkl. Bearbeiten (`/sites`,
  `/sites/{slug}`), Logs je Site (`/sites/{slug}/logs`), Zertifikatsstatus
  (`/certificates`, `/sites/{slug}/certificate`), PHP-Erweiterungen (`/php`),
  Netz-Diagnose (`/net`), Backups (`/backups`), Konten-Verwaltung (`/account`,
  `/users`), `/healthz`, `/api/diagnose`. Bindet nur Loopback, TLS gehört vor
  einen Reverse-Proxy.
* Site-Formulare validieren vor dem Daemon-Aufruf (Domains, Slugs, Upstreams)
  und zeigen Daemon-Fehler im Formular an; abgelehnte Vhosts bleiben mit
  Status `error` und `last_error` in der Liste sichtbar. „Bearbeiten“ schreibt
  dieselbe Site neu — der Slug bleibt, ein neuer Name ändert nur die Anzeige.
* PHP-FPM je Site: ein Feld „PHP“ im Site-Formular (auch `panelctl site apply
  --php 8.3`) gibt der Site einen **eigenen** Pool unter
  `<php_etc>/<version>/fpm/pool.d/<slug>.conf` mit eigenem Socket
  (`/run/php/<slug>.sock`), `open_basedir` auf das Site-Verzeichnis und
  `disable_functions` für `exec`/`shell_exec`/… Der Vhost bekommt eine
  `fastcgi_pass`-Location mit `try_files $uri =404` und
  `security.limit_extensions = .php`; ohne PHP bleibt es bei `404` für jede
  `.php`-Datei. Die Version muss installiert sein (`php8.3-fpm`), sonst lehnt
  der Daemon ab, statt auf einen Socket zu zeigen, den es nie geben wird.
* PHP-Erweiterungen (`/php`): je installierter Version eine Tabelle mit allen
  Modulen, die das Panel anbietet (`gd`, `intl`, `mbstring`, `zip`, …) und ob sie
  installiert sind. Der Stand kommt aus `dpkg-query`, nicht aus einem `php -m`
  einer anderen SAPI. „Erweiterung installieren“ (nur Admins) schickt genau einen
  Namen aus einer Liste im Binary an den Daemon: `apt-get install -y
  --no-install-recommends php<version>-<modul>` mit Timeout, danach
  `systemctl reload php<version>-fpm`. Ohne den Reload meldet die Seite das
  ausdrücklich, statt ein Modul anzuzeigen, das die Worker nicht geladen haben.
  Ein laufender Paketvorgang (Update, unattended-upgrades) wird als solcher
  erklärt. Jede Installation steht im Audit-Log.
* Netz-Diagnose (`/net`): **Ping** (`-c 4 -W 2 -n`) und **Traceroute** (`-n -w 2
  -q 2 -m 12`) gegen eine Adresse oder einen Hostnamen. Das Panel öffnet keine
  rohen Sockets, sondern ruft die Systemwerkzeuge mit fester Argumentliste auf;
  das Ziel ist der einzige freie Wert und wird gegen die DNS-Grammatik geprüft —
  ein Wert mit führendem `-` wird abgelehnt, damit aus dem Formular keine Option
  wird. Ein Timeout (20 s/60 s) und ein fehlendes Werkzeug sind **Zustände der
  Antwort**, keine Fehlerseiten; die Ausgabe wird auf 8 KiB gekürzt, escaped im
  `<pre>` gezeigt. Lesen alle Rollen, starten nur mit Schreibrecht.
* Logs je Site: **Logs** in der Liste zeigt die letzten Zeilen von
  `<slug>.access.log` bzw. `<slug>.error.log`, umschaltbar zwischen beiden und
  zwischen 100/200/500 Zeilen. Gelesen wird im Daemon (die Dateien gehören
  `root`), höchstens die letzten 256 KiB; ein noch nicht angelegtes Log erklärt
  die Seite, statt einen Fehler zu zeigen.
* Zertifikatsstatus: **Zertifikate** in der Navigation (`/certificates`) listet
  jedes Zertifikat im Zertifikatsverzeichnis mit Ablaufdatum, Restlaufzeit,
  SANs und Erneuerungsweg, die dringendsten zuerst; **Zertifikat** in der
  Site-Zeile (`/sites/{slug}/certificate`) zeigt Subject, Aussteller und
  Dateipfad. Ab **30 Tagen Restlaufzeit** — derselben Grenze, ab der der Daemon
  neu bestellt — steht „läuft bald ab“, danach „abgelaufen“; fehlende oder
  unlesbare Dateien sind eigene Zustände. Den Inhalt liest `paneld` mit
  `openssl` (die Dateien gehören `root`); über den Socket gehen nur Fakten.
  Dieselbe Seite nimmt ein **eigenes Zertifikat** auf: für `admin` und
  `operator` stehen dort zwei Felder für Kette und Schlüssel, „Importieren und
  Vhost neu laden“ prüft im Daemon (PEM, `openssl`, Schlüssel zum Zertifikat,
  Restlaufzeit), ersetzt das Paar erst nach bestandener Prüfung und schaltet die
  Site auf `Eigenes Zertifikat`; ein abgelehnter Upload lässt die Site laufen
  und nennt den Grund über dem Formular. Mit dem Paar verschwindet
  `<ssl>/<slug>/acme.json`: nur diese Datei erkennt die Erneuerungsschleife als
  ACME-Site, und ein gekauftes Zertifikat darf sie nie durch ein
  Let's-Encrypt-Zertifikat ersetzen.
* Backups: **Backups** in der Navigation (`/backups`) zeigt die Kopien aus
  `/var/backups/kodimans-panel` mit Stand, Teil, Größe und Alter (Ortszeit des
  Servers, darunter UTC); fehlt eine
  Sicherung der letzten zwei Tage, warnt die Seite, dass
  `panel-backup.timer` nicht läuft. **Backup jetzt starten** ruft
  `systemctl start panel-backup.service` — dieselbe Unit mit derselben Sandbox
  wie der Nachtlauf. Der Daemon listet das `0700 root`-Verzeichnis und schickt
  nur Namen, Größen und mtimes; Inhalte bleiben auf dem Host. Ein Lauf legt vier
  Dateien ab: den SQLite-Schnappschuss der UI-Datenbank, ein Archiv mit
  `/etc/paneld` (Zertifikate) **und** `/etc/kodimans/panel.toml` (Konfiguration),
  die nginx-Sites und `/var/www` samt Releases. **Löschen** entfernt genau eine
  Kopie nach einer Bestätigungsseite (`/backups/delete`, `admin`/`operator`);
  der Daemon akzeptiert nur einen Dateinamen aus seiner Liste, keine Pfade, und
  nur reguläre Dateien. Starten und Löschen dürfen
  nur `admin`/`operator`, jeder Versuch steht im Audit-Log
  (`backup_start`/`backup_start_failed`, `backup_remove`/`backup_remove_failed`).
* **Restore aus dem Backup:** Bei jedem `www-*.tgz` steht ein Formular
  „Wiederherstellen“ mit Site-Auswahl (`/backups/restore`, `admin`/`operator`,
  auditiert als `site_restore`/`site_restore_failed`). Der Daemon akzeptiert
  nur den Dateinamen aus der Liste (kein Pfad), liest aus dem Archiv den
  Release, auf den `current` zeigte (sonst den neuesten), und entpackt ihn in
  ein Staging-Verzeichnis: nur relative Pfade unterhalb
  `<slug>/releases/<release>`, keine Symlinks/Hardlinks/Geräte, feste Rechte
  `0644`/`0755`, Limits für Einträge und Größe. `Deployer::deploy_tree` kopiert
  das Ergebnis in ein **neues** Release und tauscht erst dann `current` — die
  laufende Version wird nie überschrieben und bleibt per Rollback erreichbar.
* Monitoring: Das Dashboard (`/`) zeigt Load (1/5/15 Minuten), CPU-Auslastung
  seit dem letzten Aufruf, belegten Arbeitsspeicher, Laufzeit und den
  Dateisystem-Stand des Panel-Roots — gelesen vom Daemon aus `/proc` und per
  `statvfs`, ohne Shell. Fehlt `/proc` (macOS), steht „—“ statt einer erfundenen
  Null. Dazu Warnkacheln aus vorhandenen Daten: Sites im Status `error`
  (Diagnose), Zertifikate mit ≤ 30 Tagen Restlaufzeit (`CertificateList`) und
  eine Sicherung, die älter als zwei Tage ist (`BackupList`). Jeder Vhost
  sendet `X-Content-Type-Options`, `X-Frame-Options` und `Referrer-Policy`,
  mit TLS zusätzlich `Strict-Transport-Security`.
* Konten: Passwortwechsel mit Prüfung des aktuellen Passworts (meldet alle
  anderen Sitzungen ab), Sitzungsliste mit IP/Gerät und „alle anderen
  abmelden“, Benutzerverwaltung für Admins (anlegen, Rolle ändern, löschen).
  Der letzte Admin kann weder herabgestuft noch gelöscht werden, das eigene
  Konto ändert man nur über `/account`.
* Audit-Log (`/audit`, `admin` und `operator`): alle Anmelde-, Konto-, Site-
  und Deploy-Aktionen mit Zeit, Benutzer, Ziel, Detail und IP; filterbar nach
  Benutzer, Aktion und Freitext (Ziel/Detail), 50 Einträge pro Seite, neueste
  zuerst. Einträge werden nie nachträglich geändert. **Als CSV herunterladen**
  (`/audit.csv`) nimmt den aktiven Filter mit und liefert alle passenden Zeilen
  als Datei (RFC 4180, Zeitstempel in ISO-8601, Zellen mit führendem `=`, `+`,
  `-` oder `@` werden entschärft, damit die Tabellenkalkulation sie nicht
  ausführt); jeder Export steht selbst im Log (`audit_export`). Retention ist
  optional: `audit_keep_days = 90` in `panel.toml` löscht ältere Einträge
  einmal täglich, protokolliert als `audit_prune`; ohne die Zeile bleibt das
  Log unbegrenzt.
* Auth: Argon2id (19 MiB, t=2), Session-Cookies `HttpOnly`/`SameSite=Strict`,
  in der DB liegt nur der SHA-256 des Tokens, CSRF-Schutz auf allen Formularen,
  Lockout nach fünf Fehlversuchen pro Konto und pro Client, Audit-Log in SQLite.
  **Zwei-Faktor-Anmeldung** (TOTP, `/account/2fa`): Einrichtung erst nach einem
  gültigen Code, sechs Zeitfenster Toleranz, Abschalten nur mit Passwort; der
  zweite Faktor wird als eigenes Ereignis auditiert.
* `panelctl` — CLI: `doctor`, `ping`, `uptime`, `config`, `render`,
  `nginx-test`, `site apply`, `site remove`, `deploy zip`, `deploy git`,
  `release list|activate|remove`, `account list`, `account password`
  (Passwort zurücksetzen ohne Login, hebt alle Sitzungen des Kontos auf),
  `update status`, `update start panel|docker`, `update refresh`,
  `docker list`, `docker create`, `docker remove` (nur gestoppte Container aus
  der Allowlist), `docker images`, `docker pull`, `docker rmi`,
  `docker compose list|up|down|restart`, `docker inventory`, `docker df`,
  `docker daemon` (liest die `daemon.json`),
  `service list|start|stop|restart|reload`.
* nginx-Vhosts generieren, atomar schreiben, per `nginx -t` prüfen, reloaden —
  **mit automatischem Rollback**, wenn der Test fehlschlägt.
* Statische Sites (auch SPA/WordPress/Laravel-Presets) und Reverse-Proxys,
  ACME-Challenge-Pfad, `.git`/`.env`-Schutz, PHP-Quellcode-Schutz.
* Optional TLS: selbstsignierte Zertifikate (SAN für alle Domains),
  Let's Encrypt über ACME http-01 inkl. automatischer Erneuerung alle sechs
  Stunden, oder ein selbst importiertes Paar (dann erneuert niemand außer einem
  neuen Import), HTTP→HTTPS-Redirect.
* Release-Verzeichnisse mit atomarem `current`-Symlink und Retention.
* ZIP-Deploy pro statischer Site: Upload wird gestreamt (512-KiB-Chunks über den
  Socket, Limit 64 MiB), im Daemon zwischengelagert (`0600`), entpackt,
  aktiviert und in `deploys` protokolliert. Die Deploy-Seite listet die letzten
  Releases, schaltet sie per Klick wieder aktiv (Rollback) und löscht einzelne
  Releases nach einer Bestätigungsseite — das aktive bleibt geschützt.
* Git-Deploy pro statischer Site: Repository (`https://`, `file://` oder
  `ssh://`) und Branch in der Deploy-Seite hinterlegen, per Knopf oder Webhook
  ziehen. Der Daemon klont flach (`--depth 1`), entfernt `.git` und
  `.gitmodules`, lehnt Symlinks ab und legt ein normales Release an; der Commit
  steht in der Historie. Private Repositories über ein Zugangstoken
  (GitHub/GitLab/Gitea, host-scoped als HTTP-Header, write-only gespeichert) oder
  über einen Deploy-Key (`panelctl git key|trust`, Host-Allowlist, gepinnte
  `known_hosts`); Submodules werden rekursiv Ebene für Ebene geprüft. Der
  Webhook (`POST /hooks/git/<slug>/<token>`) ist pro Site tokengeschützt und
  wird auditiert.
* **Dienste** (`/services`): eine `systemctl show`-Abfrage je Seitenaufbau
  liefert Status, letzter Start, RAM und Neustarts für `nginx`, `paneld`,
  `panel-web`, `mariadb`, `fail2ban`, `cron`, `docker` und jede installierte
  `php*-fpm`-Unit; Start/Stopp/Neustart/Reload nur für Admins, `paneld` und
  `panel-web` sind sichtbar, aber nicht steuerbar.
* **Updates** (`/update`): installierte und angebotene Version von
  `kodimans-panel` und Docker (`apt-cache policy`), ein Knopf je Ziel und der
  Journal-Tail des letzten Laufs. Der Lauf startet als eigene transiente
  systemd-Unit (`systemd-run`, `kodimans-update-panel`/`-docker`) und überlebt
  den `paneld`-Neustart, den ein Panel-Upgrade auslöst; `--only-upgrade` für das
  Panel, `install -y` für Docker, kein `dist-upgrade`, kein Paketname aus dem
  Browser. Nur Admins.
* **Host-Logs** (`/logs`): `paneld`/`panel-web` über `journalctl`, dazu
  `nginx`, `auth`, `syslog` und `fail2ban` aus Dateien; die Auswahl entsteht
  aus der Antwort des Daemons, ein unbekannter Quellenname ist ein Fehler.
* **Monitoring** (`/monitoring`): Last, CPU, RAM und Disk als Inline-SVG mit
  Verlauf (1 h/24 h/7 d/30 d), dazu Alarme für `cpu-high`,
  `memory-high` und `load-high` über dieselbe Benachrichtigungs-Pipeline.
* **Firewall und Fail2ban**: `ufw`-Regeln lesen, hinzufügen, entfernen und
  schalten (Admin), Jails lesen, Adressen sperren/entsperren und Jails
  schalten; jede Änderung antwortet mit dem frischen Zustand. Dazu zwei
  Schalter, die `ufw` selbst nicht kann und die deshalb als verwalteter Block
  in `/etc/ufw/before.rules` stehen: **Ping** von außen annehmen oder
  verwerfen, und **Port-Weiterleitung** (DNAT) auf eine Adresse im internen
  Netz, mit `FORWARD`-Erlaubnis, optionalem `MASQUERADE` und den Zielen, die
  kein Tor öffnen dürfen (Loopback, Multicast, Link-Local). Fehlt die Datei,
  sagt die Seite das, statt einen Schalter ohne Wirkung anzubieten.
* **Härtungs-Check** (`/security`): zwölf Prüfungen, die nur lesen — SSH-Login
  per Passwort und als root, Bindeadresse des Panels, Rechte von `panel.toml`
  und `panel.db`, Zertifikat und Restlaufzeit je Site, `ufw` inklusive offener
  Datenbank-Ports, fail2ban-`sshd`-Jail, offene Panel-Updates, Alter der
  jüngsten Sicherung, zweiter Faktor der Admin-Konten und PHP-Wartungsende; je
  Befund Grund und Handlung, Zähler auf `/`. Kein Auto-Fix.
* **Datenbanken** (`/databases`): Datenbank und Benutzer je Site anlegen,
  Passwort erneuern, löschen; die Detailseite zeigt Tabellen mit Größen, alle
  Verbindungen des Servers, lädt einen `mysqldump` herunter (auditiert) und
  spielt einen SQL-Dump wieder ein. Vor dem Einspielen sichert der Daemon die
  aktuelle Fassung nach `<root>/dumps/<db>-restore-<unix>.sql` (`0600`,
  gestreamt, ohne 16-MiB-Deckel); scheitert diese Sicherung, wird nichts
  ersetzt. Die Rechte des Benutzers stehen auf `/databases/{slug}/grants` als
  Checkboxen (feste Liste, gelesen aus `SHOW GRANTS`); gespeichert wird in einem
  Lauf `REVOKE ALL PRIVILEGES` + `GRANT`, nur auf die eigene Datenbank. Eine
  hängende Verbindung lässt sich auf `/databases/{slug}/kill?id=N` beenden —
  nur eine, deren Datenbank das Panel angelegt hat, und erst nach einer
  Bestätigungsseite mit der laufenden Abfrage. `/databases/slow` schaltet das
  **Slow-Query-Log** des Servers ein, setzt die Zeitgrenze (0,1–60 s) und zeigt
  die letzten Einträge; die Datei `conf.d/kodimans-slow.cnf` gehört dem Panel,
  der Rest des MariaDB-Baums nicht. `/databases/{slug}/sql` ist eine
  **SQL-Konsole, nur lesend**: ein `SELECT`/`SHOW`/`DESCRIBE`/`EXPLAIN`/`TABLE`
  pro Abfrage, höchstens 200 Zeilen, zehn Sekunden; Schreibendes, Kommentare,
  ein zweites Statement und jeder Backslash werden abgelehnt (`\!` wäre ein
  Shell-Befehl als root).
* **PostgreSQL** (zweite Engine, panel-eigen): Die Karte auf `/databases` zeigt
  Version, Datenbanken, Eigentümer und Größe des lokalen Clusters, gelesen über
  `psql` als Systembenutzer `postgres` (`runuser`, weil Peer-Auth nur den
  akzeptiert) — auch, was nicht dem Panel gehört. Angelegt, umbenannt im
  Passwort und gelöscht wird auf `/databases/postgres`: Aus `shop` werden
  `site_shop` und die Rolle `s_shop`, das Passwort steht in der Tabelle,
  „Neues Passwort“ ersetzt es, „Löschen“ geht über eine Bestätigungsseite
  (`DROP DATABASE` samt Rolle, offene Verbindungen werden vorher getrennt).
  Dazu Tabellen mit Größen (Schätzung aus `reltuples`), die Verbindungen des
  Clusters — nur lesend, weil ein `pg_terminate_backend` auf der falschen PID die
  Sitzung eines Menschen beendet — und `pg_dump` als Download (`--no-owner
  --no-acl`), der als `postgres_dump` im Audit-Log steht. Ein fehlendes `psql`
  und ein nicht antwortender Server sind zwei verschiedene Zustände mit
  Begründung, keine Fehlerseite. Eine Engine-Wahl je Site gibt es bewusst nicht:
  PostgreSQL-Datenbanken hier sind panel-eigen, keine Site-Ressource.
* **Site-Statistik** (`/sites/{slug}/stats`): Requests pro Tag, 4xx/5xx, Bytes,
  Statusklassen, Top-Pfade, Top-Referrer (auf den Host gekürzt, ohne `Referer`
  `(direkt)`), Top-Clients mit Crawler-Marke und Crawler-Anteil, Top-404 sowie
  **Unique Visitors pro Tag** — als FNV-1a-Hash über Site, Tag und Adresse
  gezählt, nie gespeichert oder übertragen. Fenster 1/7/30 Tage; `?format=csv`
  lädt die Tages-Tabelle als Datei.
* **WordPress-Härtung**: das Preset `wordpress` schärft den Vhost automatisch —
  `xmlrpc.php` gesperrt, `wp-config.php`/`readme.html`/`license.txt` nicht
  ausgeliefert, kein PHP in `wp-content/uploads/`, und `wp-login.php` auf fünf
  Anfragen pro Minute und Client begrenzt (eigene Zone, `429`). Kein Plugin,
  keine Datei im Release; ein Deploy kann die Regeln nicht überschreiben.
* **SSH-Einstellungen** (`/security/ssh`): Port, Passwort-Anmeldung,
  Root-Anmeldung und `MaxAuthTries` als eigenes Fragment in
  `sshd_config.d` — `sshd_config` selbst bleibt unberührt. Vor jedem Reload
  läuft `sshd -t`; lehnt sshd die Datei ab, wird die vorherige byte-genau
  zurückgeschrieben. Die Seite zeigt zwei Spalten: was das Panel schrieb und was
  `sshd -T` tatsächlich anwendet (eine Drop-in-Datei der Distribution kann
  gewinnen). Port 80/443 sind gesperrt, ein Portwechsel öffnet keine
  Firewall-Regel, und root-Schlüssel werden nur als Typ und Kommentar gelesen.
* **Website-Schutz je Site** (Formular „Site bearbeiten“): drei Schalter, die
  reines nginx sind und damit vor jedem Reload durch `nginx -t` geprüft werden.
  „Nur GET, HEAD, POST, OPTIONS“ antwortet allem anderen mit `405`;
  „Konfigurations- und Sicherungsdateien nie ausliefern“ sperrt `wp-config.php`
  und `*.sql`/`*.bak`/`*.zip`/`*.tar.gz` mit `403`; „Leere User-Agents und
  Scan-Werkzeuge abweisen“ prüft gegen eine feste Liste im Binary (sqlmap,
  nikto, nmap, …) und ist ein `map` im `http`-Kontext — keine Freitext-Regexe,
  kein nachgeladenes Regelwerk, keine stumme `444`-Ablehnung.
* **Statistik-Verlauf** (`/sites/{slug}/stats/history`): dieselben Zahlen über
  bis zu **90 Tage**, auch nachdem `logrotate` das Access-Log geleert hat.
  `paneld` rechnet alle zehn Minuten die letzten acht Tage nach und merged sie in
  `<root>/stats/<slug>.log` — ein Tag wird ersetzt, nie doppelt gezählt (kein
  Zustand, kein Offset, kein Doppelzählen nach einem Neustart). Gespeichert
  werden ausschließlich Zähler: Requests, Bytes, 4xx, 5xx, Crawler-Zugriffe und
  die Anzahl verschiedener Besucher je Tag — keine Adresse, kein Hash. Fenster
  7/30/90, `?format=csv` exportiert dieselben Zeilen.
* **Dateien** (`/sites/{slug}/files`): Browser im aktiven Release (Symlinks
  werden gezeigt, aber nicht verfolgt), Vorschau bis 256 KiB und Download in
  512-KiB-Blöcken. Zusätzlich auch **schreibend**: leere Datei anlegen, Ordner
  anlegen (eine Ebene), Textdateien bis 256 KiB im Browser bearbeiten,
  umbenennen und löschen (Datei, Link oder *leeres* Verzeichnis — nie rekursiv).
  Jede Aktion läuft durch denselben Jail wie das Lesen (`..` abgelehnt, kein
  Symlink verfolgt, Ziel darf keine Verknüpfung sein) und steht im Audit-Log.
  Dazu `chmod`: Oktal `0`–`777`, kein `setuid`/`setgid`/`sticky`, kein
  Symlink-Ziel, nicht das Release-Wurzelverzeichnis. Und **hochladen**: eine
  Datei bis 64 MiB in das angezeigte Verzeichnis, gestreamt über den Daemon
  (Staging außerhalb des Docroots, Veröffentlichen erst beim Commit, `0644`,
  Eigentümer des Verzeichnisses); ein vorhandener Name wird nicht
  überschrieben.
* **Integrität je Release** (`/sites/{slug}/integrity`): jeder Deploy schreibt
  ein SHA-256-Manifest außerhalb des Docroots, die Seite zeigt **neu**,
  **geändert** und **fehlt** gegenüber dem aktiven Release (gleicher Jail wie
  der Dateimanager, Symlinks unverfolgt), „Manifest neu aufnehmen“ ist
  admin-only und auditiert, `panelctl integrity <slug>` liefert dieselben
  Zeilen mit Exit 0/2, und der Alarm `integrity:<slug>` meldet Abweichungen.
* **Vhost-Optionen je Site** (Formular „Site bearbeiten“): WebSocket-Upgrade,
  Asset-Cache, `client_max_body_size`, Proxy-Timeout, **Bandbreiten-Limit**
  (`limit_rate` je Verbindung in KiB/s — eine große Datei oder ein Video lädt
  nicht schneller; die Anfragen zählt weiter das Rate-Limit), **Weiterleitung**
  (`return 301`/`302`, Ziel mit `$request_uri`), **Hotlink-Schutz**
  (`valid_referers`, nur statische Sites), **Rate-Limits**
  (`limit_req`/`limit_conn` je Client-Adresse, 429) und **Pfadregeln** für einen
  Reverse-Proxy (`/api/ 127.0.0.1:9000` pro Zeile, ein `location` je Regel vor
  dem Catch-all). ACME-Challenge und `.git`/`.env`-Sperre bleiben bei einer
  Weiterleitung aktiv, damit die Erneuerung nicht bricht.
* **System** (`/system`): Prozessliste aus `/proc` (PID, Benutzer, Status,
  CPU-Zeit, RSS, Kommandozeile), Beenden mit `SIGTERM`/`SIGKILL` (Admin,
  auditiert; `init`, `sshd`, Datenbanken und die Panel-Dienste lehnt der Daemon
  ab), eingehängte Dateisysteme mit Auslastung und eine Netz-Diagnose
  (Namensauflösung, TCP-Verbindung auf einen Port, 3 s Timeout).
* **Verzeichnisschutz** (`/sites/{slug}/protect`): `auth_basic` mit
  bcrypt-`htpasswd` je Site, Realm änderbar, Passwörter werden nie auditiert.
* **Cron** (`/sites/{slug}/cron`, `/cron`): Site-Jobs laufen als Site-Benutzer,
  System-Jobs (`shell`, `dump`, `backup`) als root; jede Zeile protokolliert
  ihren Exit-Code, die Seite zeigt die letzten Läufe.
* **Einstellungen** (`/settings`) und **Meldungen** (`/notifications`):
  `panel.toml` mit `toml_edit` kommentarerhaltend und atomar schreiben
  (Sitzungsdauer, Passwortlänge, Adressfilter wirken sofort), Kanäle
  E-Mail/Webhook/Telegram mit Abos je Ereignisklasse.
* **API-Tokens** (`/account/tokens`): Bearer-Token (`kp_` + 256 Bit) für
  Skripte, nur der SHA-256 liegt in der DB, Scopes auf die Rolle geklemmt.
* **Projekte** (`/sites/{slug}/project`): Node, Python oder Go laufen in einer
  gehärteten systemd-Unit, die der Daemon schreibt und nach jedem Deploy neu
  startet; der Vhost zeigt als Reverse-Proxy auf den Port. `ProtectSystem=strict`
  mit dem Site-Verzeichnis als einzigem Schreibpfad, leeres
  `CapabilityBoundingSet`, kein `MemoryDenyWriteExecute` (V8/PyPy brauchen W+X).
* **WordPress** (`/sites/{slug}/wordpress`): Version, `wp-config`, Plugins,
  Themes, Login-Link und — mit optional konfiguriertem wp-cli — offene Updates
  und die Kern-Prüfsummen.
* **SFTP-Konten** (`/sites/{slug}/sftp`): je Konto ein Systembenutzer,
  `internal-sftp` im Chroot auf `<site>/sftp`, nur öffentliche Schlüssel;
  `authorized_keys` gehört root.
* **Remote-Backups** (`/backups/remote`): Kopien über `rclone` (S3, SFTP, …)
  mit Aufbewahrung, Download zurück ins lokale Verzeichnis und Audits.
* **Container** (`/docker`): `docker ps -a` mit Log (`?id=`), Start/Stopp/
  Neustart und Löschen (`rm`, nur gestoppt) nur für Namen auf einer
  Präfix-Allowlist; neu anlegen nur aus einer Vorlage (Image, Ports und
  Verzeichnisse kommen nie aus dem Browser). Jede Vorlage ist eine Karte mit
  eigenem Formular — **ein Klick** legt an und startet: bleibt der Name leer,
  leitet der Daemon `<präfix><vorlage>-1` ab und zählt bis zur ersten freien
  Nummer. Quellen sind `docker_templates` in `panel.toml` **und** der Katalog,
  den das Panel mitbringt (nginx, redis, adminer, whoami — zustandslos, ohne
  Zugangsdaten, Ports nur auf `127.0.0.1`); eine eigene Vorlage gewinnt gegen
  den Katalog-Eintrag desselben Namens. Ohne `docker_allowed_prefixes` stehen
  die Karten weiter da, aber ohne Knopf — und die Seite sagt, warum. Dieselben
  Vorlagen nimmt `panelctl docker create --template …` (ohne `--name`).
  Die Tabelle zeigt je laufendem Container einen Messpunkt aus
  `docker stats --no-stream` (CPU in Prozent, RAM mit Grenze); ein gestoppter
  Container hat keinen und zeigt `—` statt einer erfundenen Null.
* **Images** (`/docker`): `docker images` mit Größe und Alter, `pull` und
  `rmi` (nur Admin, nie `--force`, nie für ein Image, das ein Container
  benutzt). Ein Pull wartet Minuten auf eine Registry und läuft deshalb in
  einer eigenen systemd-Unit (`kodimans-docker-pull-…`); die Seite zeigt
  `ActiveState` und den Journal-Tail, so wie `/update` es für `apt-get` macht.
* **Volumes und Netzwerke** (`/docker`): `docker volume ls` und
  `docker network ls` mit Treiber, Pfad und Geltungsbereich, gekappt auf 50
  Zeilen je Liste (der Rest steht als Satz daneben, nicht als Wand aus `<tr>`).
  Dazu die Karte **Speicherbelegung** aus `docker system df` (Größe und
  freigebbarer Anteil je Objektart, Prozentbalken in CSS). Nur gelesen:
  `docker volume rm`, `prune` und `system prune` löschen Daten bzw. Images, die
  danach keine Seite mehr zeigen kann — das bleibt der Shell.
* **Registry-Zugänge** (`/docker/registries`): welche Registries docker kennt,
  aus seiner eigenen `config.json` — nur Server und „hat Zugangsdaten“, nie das
  `auth`-Feld. Anmelden läuft über `docker login --password-stdin`, das Passwort
  reist über stdin und wird vom Panel **nirgends** gespeichert; Abmelden über
  `docker logout <server>`. Admin-only, Audit mit Server und Benutzer.
* **Daemon-Einstellungen** (`/docker/daemon`): `registry-mirrors`,
  `log-driver`/`log-opts` (Rotation), `cgroupdriver`, `iptables`, `ipv6`.
  Gespeichert wird gemerged (fremde Schlüssel bleiben und werden benannt), dann
  `systemctl restart docker` und `docker version` als Rückmeldung — antwortet
  der Daemon nicht, wird die vorherige Datei zurückgeschrieben und erneut
  gestartet. Ohne Änderung kein Neustart. Die Seite sagt vorher, dass alle
  Container neu starten.
* **Compose-Stapel** (`/docker`): `docker_stacks` in `panel.toml` beschreibt
  Dienste, `paneld` **erzeugt** daraus
  `<root>/compose/<name>/docker-compose.yml` — ein YAML-Dokument aus dem
  Browser gibt es nicht, weil jede Zeile davon ein Weg zu root wäre. Verben:
  Starten (`up -d`), Herunterfahren (`down`, Volumes bleiben), Neustart; die
  Karte zeigt die erzeugte Datei und den Verlauf.
* Drei Profile: `dev`, `local-nginx` (macOS), `production` (Ubuntu 24.04).
* Debian-Paket für Ubuntu 24.04 (`packaging/`): `paneld`, `panel-web` und
  `panelctl`, zwei gehärtete systemd-Units (`ProtectSystem=strict`,
  `NoNewPrivileges`, eingeschränkte Capabilities), Systembenutzer `panelweb`
  und Gruppe `kodimans`. Die UI läuft unprivilegiert: Socket `0660`, IPC-Token
  `0640`, eigene SQLite-DB unter `/var/lib/kodimans-panel-web`, `Secure`-Cookie
  hinter dem Reverse Proxy. Dazu `build-deb.sh`, `smoke-test.sh` und eine
  Installationsanleitung.
* Signiertes APT-Repository (`packaging/apt/`): erzeugt `Release`, `Release.gpg`
  und `InRelease` mit dem eigenen Archivschlüssel, hält ältere Versionen im Pool
  (Rollback per `apt-get install kodimans-panel=<version>`) und prüft die eigene
  Signatur mit `apt-get update`, bevor etwas veröffentlicht wird.

## Schnellstart (macOS, arm64)

```bash
brew install nginx
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
cargo build --release

# Sandbox-Konfiguration (Ports 8080/8443, UI auf 8444, alles unter /tmp/rp)
cat > panel.toml <<'EOF'
profile = "local-nginx"
root = "/tmp/rp"
http_port = 8080
https_port = 8443
listen = "127.0.0.1:8444"
EOF

./target/release/paneld &            # legt Sandbox, Socket, Token und panel.db an
./target/release/panel-web &         # UI auf http://127.0.0.1:8444
open http://127.0.0.1:8444           # Setup-Wizard: Admin-Konto anlegen
./target/release/panelctl doctor     # zeigt Pfade, nginx-Version, Daemon-Status
curl -H 'Host: demo.example.com' http://127.0.0.1:8080/
```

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

Kontaktadresse und Directory-URL lassen sich auch im Panel unter **Einstellungen**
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
`_acme-challenge.example.com`. Das Panel hat **keine** Zugangsdaten für eine
DNS-Zone, deshalb läuft die Challenge in zwei Schritten, und der Record kommt von
Hand:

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

**Der Preis, ehrlich gesagt:** ein so ausgestelltes Paar erneuert `paneld`
**nicht** automatisch — es kann den TXT-Record nicht setzen. `acme.json` merkt
sich `"challenge": "dns-01"`, die Erneuerungsschleife überspringt solche Sites
und legt stattdessen eine Warnung ab („bitte im Panel unter Zertifikat neu
ausstellen“); fällt die Restlaufzeit unter 30 Tage, erscheint auf der
Zertifikatsseite der Knopf **Auftrag starten**. Wer die Erneuerung automatisieren
will, braucht eine Provider-Anbindung (Cloudflare & Co.) — die ist offen, siehe
[`docs/OFFEN.md`](docs/OFFEN.md), Abschnitt 3.

## Deploy (ZIP-Upload)

1. Site im Browser anlegen (Typ „statisch“); Domain zeigt auf den Server.
2. In der Site-Liste auf **Deploy** klicken oder direkt
   `/sites/<slug>/deploy` öffnen.
3. ZIP auswählen und hochladen. `index.html` muss im Archiv **auf der obersten
   Ebene** liegen — `<meinordner>/index.html` würde als
   `<slug>/current/meinordner/index.html` ausgeliefert.
4. Der Upload läuft als Stream zum Daemon (max. 64 MiB, Chunks à 512 KiB).
   Das neue Release wird entpackt und `current` atomar umgehängt — nginx liest
   die Dateien pro Request, ein Reload ist also nicht nötig. Die letzten fünf
   Releases bleiben liegen. Abgelehnte Archive (Zip-Slip, Symlinks,
   Zip-Bomben, Doppeleinträge) erzeugen **kein** neues Release und lassen
   `current` unangetastet.
5. Rollback: In der Historie steht neben jedem älteren Release ein
   **Aktivieren**-Knopf. Er hängt `current` auf dieses Release zurück
   (`ReleaseActivate`), ohne Dateien zu kopieren oder zu löschen — der Wechsel
   ist beliebig oft in beide Richtungen möglich. Nur `admin`/`operator`,
   CSRF-geschützt und nur bei statischen Sites; ein unbekannter Release-Name
   wird mit 422 abgelehnt und ändert nichts.
6. Aufräumen: Der **Löschen**-Link einer Zeile öffnet eine Bestätigungsseite
   und löscht danach das Release-Verzeichnis (`ReleaseRemove`), nicht nur die
   Zeile in der Historie. Das aktive Release ist ausgenommen — `current` würde
   sonst ins Leere zeigen; der Daemon antwortet mit `release_active` und die
   Seite erklärt es (422). Ein gelöschtes Release lässt sich nicht
   wiederherstellen, ist also auch kein Rollback-Ziel mehr.

Dieselben vier Schritte gehen auch ohne Browser über `panelctl` (siehe oben:
`deploy zip`, `deploy git`, `release list`, `release activate`, `release remove`).
Die Weboberfläche bleibt der bequemere Weg, weil sie die Historie mit Quelle,
Größe und Zeitstempeln zeigt; die CLI ist der Weg für Skripte, Cronjobs und
Abnahmeläufe — `packaging/smoke-test.sh` fährt genau diese Sequenz in CI.

Wichtig für den Proxy vor `panel-web`: `panel-web` selbst erlaubt 64 MiB plus
Formular-Overhead, der Proxy muss das ebenfalls durchlassen — bei nginx
`client_max_body_size 64m;` im Panel-Vhost, bei Caddy
`request_body { max_size 64MB }`. Sonst bricht der Upload mit 413 ab, bevor die
Anwendung ihn sieht.

## Deploy aus Git (Webhook)

1. Auf der Deploy-Seite einer **statischen** Site im Feld „Git-Quelle“ die
   Repository-URL (`https://…` oder `file:///pfad/zum/repo`) und den Branch
   eintragen (leer = `main`), dann **Speichern und ziehen**. Der erste Speicher-
   vorgang erzeugt den Webhook-Token; er bleibt auch beim Abschalten der URL
   erhalten. Für ein **privates** Repository zusätzlich das Zugangstoken
   einsetzen (GitHub: Fine-grained/classic Token, GitLab: `oauth2` als Benutzer,
   Gitea: Benutzername) — das Feld ist leer, die Karte sagt nur „Token
   gespeichert“; ein leeres Feld behält das gespeicherte Token, „Token löschen“
   entfernt es. Ein Token verlangt `https://`, weil `file://` keinen HTTP-Header
   transportiert.
2. Der Daemon klont nur den Branch-Kopf, liest `HEAD`, entfernt `.git` und
   `.gitmodules` (auch in Submodul-Verzeichnissen) und kopiert den Worktree in
   ein neues Release — dieselben Regeln wie beim ZIP: Symlinks und
   Spezialdateien werden abgelehnt, Eintrags- und Größenlimits gelten, `current`
   wird erst nach vollständigem Kopieren getauscht. Die Historie zeigt Quelle
   `git` und den Commit (7 Zeichen). Submodules werden **eine Ebene** tief
   mitgeklont: erlaubt sind `https://`, `file://` und relative `./`/`../`-URLs,
   `update` wird pro Submodul auf `checkout` gepinnt (ein `update = !command`
   aus einer fremden `.gitmodules` läuft nie), und ein verschachteltes
   `.gitmodules` lehnt der Daemon ab.
3. **Webhook** für GitHub/GitLab: In der Forge einen Webhook auf
   `https://<panel-domain>/hooks/git/<slug>/<token>` (POST, Inhalt egal)
   eintragen — die Adresse steht auf der Deploy-Seite. Antworten: `202` mit
   Release und Commit, `409` wenn kein Repository hinterlegt ist (oder die Site
   ein Reverse-Proxy ist), `502` wenn der Klon scheitert, `503` wenn `paneld`
   nicht läuft. Ein falscher Token antwortet wie eine unbekannte Site mit `404`.
4. **Token erneuern** macht die alte Adresse sofort ungültig; Depot-Adresse in
   der Forge dann nachziehen. Jeder Webhook-Aufruf landet im Audit-Log
   (Aktor `webhook`), inklusive abgelehnter Versuche.
5. `panel-web` muss für die Forge erreichbar sein (Reverse-Proxy, TLS); es gibt
   keinen eigenen Netzwerk-Listener für `paneld`. `git` muss auf dem Server
   installiert sein — `panelctl doctor` bzw. das Dashboard warnt sonst.

Grenzen: kein `ssh://`/keine Deploy-Keys (private Repositories laufen über
`https://` mit Token) und Submodules nur eine Ebene tief. `file://` ist für
lokale Spiegel gedacht; die Rechte entsprechen einem ZIP-Upload durch denselben
Account. Den Body des Webhooks sichert zusätzlich ein Secret ab, sobald eines
gesetzt ist (`X-Hub-Signature-256` von GitHub, `X-Gitea-Signature` von Gitea,
`X-Gitlab-Token` von GitLab); das Feld steht auf der Deploy-Seite, ein leerer
Wert schaltet die Prüfung ab.

## Installation auf Ubuntu 24.04

Wer ein veröffentlichtes Repository hat, installiert und aktualisiert mit apt.
Das offizielle liegt unter `https://kodiman1402.github.io/kodimans-panel-apt`:

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/kodimans-panel-archive.asc \
  | sudo tee /usr/share/keyrings/kodimans-panel-archive.asc >/dev/null
echo 'deb [signed-by=/usr/share/keyrings/kodimans-panel-archive.asc] https://kodiman1402.github.io/kodimans-panel-apt stable main' \
  | sudo tee /etc/apt/sources.list.d/kodimans-panel.list
sudo apt-get update && sudo apt-get install -y kodimans-panel
```

Sonst selbst bauen und mit `dpkg` einspielen. Die drei Wege (apt-Repository,
`.deb` von der Release-Seite, Quelltext) stehen ausführlich in
[`docs/INSTALL-UBUNTU.md`](docs/INSTALL-UBUNTU.md) — inklusive der Frage, was zu
tun ist, wenn das Panel nach der Installation nicht erreichbar ist:

```bash
sudo apt-get install -y nginx git openssl    # Rust-Toolchain ≥ 1.94 wird gebraucht
git clone https://github.com/Kodiman1402/kodimans-panel.git
cd kodimans-panel
./packaging/build-deb.sh                     # -> dist/kodimans-panel_<version>_<arch>.deb
sudo dpkg -i "$(ls -t dist/kodimans-panel_*.deb | head -1)"   # neuestes Paket
sudo ./packaging/smoke-test.sh               # Units, Rechte, DB, /healthz, Site-Test
```

Diese drei Befehle laufen auf dem Rechner, auf dem der Quelltext liegt — nicht in
der VM. Wer beides in einem Schritt will, startet von der Workstation aus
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
Härtungs-Checks: [`docs/INSTALL-UBUNTU.md`](docs/INSTALL-UBUNTU.md).

Dass ein Upgrade den Zustand behält und ein `apt purge` Websites nicht anfasst,
prüft [`packaging/lifecycle-test.sh`](packaging/lifecycle-test.sh) gegen zwei
`.deb`s mit unterschiedlicher Version — es läuft in CI als eigener Job und ist
bewusst destruktiv (Datenbank und `/etc/kodimans` sind danach weg).

Ohne eigenen Server lässt sich das Paket auf einer Wegwerf-VM testen:
[`packaging/proxmox/`](packaging/proxmox/README.md) legt per `qm` und
cloud-init eine Ubuntu-24.04-VM an, installiert dort (optional in der VM
gebaut) das `.deb` und fährt denselben Smoke-Test — inklusive Snapshot und
Rollback.

Das Repository selbst bauen und signieren: `new-key.sh` (einmalig, eigener
`GNUPGHOME`), dann `build-repo.sh` je Release, `selftest.sh` vor dem Hochladen
und `verify-published.sh` gegen die veröffentlichte URL — Details in
[`packaging/README.md`](packaging/README.md#signiertes-apt-repository)
und [`docs/RELEASE.md`](docs/RELEASE.md).

## Konfiguration

`panel.toml` (siehe `panel.toml.example`, `/etc/kodimans/panel.toml` im Paket)
oder `PANEL_CONFIG=/pfad/panel.toml`. Unbekannte Schlüssel werden abgelehnt,
damit Tippfehler nicht still ignoriert werden.

| Profil | Root | nginx | Reload | Ports |
| --- | --- | --- | --- | --- |
| `dev` | `./.sandbox` | Fakes | – | – |
| `local-nginx` | `~/Library/Application Support/kodimans-server-panel` | Homebrew-nginx, eigenes Prefix | `nginx -s reload` | 8080/8443 |
| `production` | `/var/lib/paneld` | `/usr/sbin/nginx` | `systemctl reload nginx` | 80/443 |

Schlüssel für den Betrieb unter getrennten Benutzern (alle optional, Default
ist das bisherige Verhalten):

| Schlüssel | Bedeutung |
| --- | --- |
| `group` | Gruppe, die IPC-Socket (`0660`) und Token (`0640`) lesen darf; ohne Angabe bleiben beide root-only. Numerische gid wird akzeptiert. |
| `db` | SQLite-Datei der UI (absolut), Default `<root>/panel.db`. Im Paket `/var/lib/kodimans-panel-web/panel.db`. |
| `php_etc` | Wurzel des PHP-Baums, Default `/etc/php`. Pools landen unter `<php_etc>/<version>/fpm/pool.d/` (Homebrew: `<version>/php-fpm.d/`); auf macOS z. B. `/opt/homebrew/etc/php`. |
| `trust_proxy` | `X-Forwarded-Proto` glauben: Cookies bekommen `Secure`, sobald der Proxy HTTPS meldet. Nur setzen, wenn die UI ausschließlich über den Proxy erreichbar ist. |

## Sicherheitsmodell (Kurzfassung)

* Nur `paneld` läuft privilegiert und hat **keinen Netzwerk-Listener**;
  ausgehend spricht es nur HTTPS mit der konfigurierten ACME-Directory.
* Die UI erreicht den Daemon über einen Unix-Socket mit Zufallstoken; beides ist
  standardmäßig `0600`/root-only. Im Paket teilen sich `paneld` (root) und
  `panel-web` (User `panelweb`) die Gruppe `kodimans`: Socket `0660`, Token
  `0640`, Verzeichnis `/run/paneld` `0750`. Zertifikate und Staging-Uploads
  bleiben `0700` und damit für die UI unsichtbar.
* Jede Anfrage wird im Daemon erneut validiert (Defense in Depth), auch wenn
  die Web-Schicht schon geprüft hat.
* Domains, Slugs und Pfade sind typisierte Werte (`Domain`, `Slug`), keine
  freien Strings; Pfade werden zusätzlich gegen nginx-Metazeichen geprüft.
* Vhosts werden erst nach erfolgreichem `nginx -t` aktiv; bei Fehlern wird die
  vorherige Datei byte-genau wiederhergestellt.
* Deployments schreiben nie in das laufende Verzeichnis, sondern tauschen
  `current` atomar. Archive landen zuerst in `<root>/uploads` (`0600`), werden
  gegen Zip-Slip, Symlinks und Zip-Bomben geprüft und bei jedem Fehler wieder
  gelöscht; ein CSRF-Token wird geprüft, bevor das erste Archivbyte den Daemon
  erreicht.
* Git-Deploys laufen als `git`-Kindprozess mit geleertem Environment
  (`env_clear`, `GIT_CONFIG_NOSYSTEM`, `GIT_TERMINAL_PROMPT=0`), erlaubten
  Protokollen `https`/`file` (und `ssh` nur mit Deploy-Key; `ext::` ist
  gesperrt), 120-Sekunden-Timeout und flachem Clone. Ein Zugangstoken geht als
  host-scoped `http.<host>/.extraHeader` über `GIT_CONFIG_*` in die Umgebung des
  Kindprozesses — nie in die URL, nie in `argv`, und mit
  `http.followRedirects=false` reicht es auch kein Redirect weiter. Bei `ssh://`
  ersetzt `GIT_SSH_COMMAND` die Umgebung von `git` vollständig: nur der Key der
  Site, nur die gepinnte `known_hosts`, `-F /dev/null` (keine
  `~/.ssh/config`), `StrictHostKeyChecking=yes`, kein Agent, keine Passphrase.
  Der Worktree wird mit denselben Regeln wie ein Archiv in ein Release kopiert
  (Symlinks abgelehnt, Größenlimits, `.git`/`.gitmodules` in jeder
  Submodul-Ebene entfernt). Der Webhook ist tokengeschützt, vergleicht in
  konstanter Zeit und protokolliert jeden Versuch im Audit-Log.
* Die Web-Schicht hält keine privilegierten Rechte: sie spricht nur über den
  Socket mit `paneld`. Passwort-Hashes (Argon2id) und Sessions liegen in
  `panel.db` (`0600`); der Server-Secret für CSRF-Tokens steht in `settings`.
* Alle HTML-Antworten tragen `Cache-Control: no-store`, `Content-Security-Policy`
  (`default-src 'none'`), `X-Content-Type-Options` und `Referrer-Policy`.

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Tests

```bash
cargo test --workspace          # 1057 Tests, inkl. echtem nginx- und php-fpm-Integrationstest
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Secret-Scan (kein Rust-Test, deshalb separat):

```bash
./scripts/check-secrets.sh                            # alle Commits
./scripts/check-secrets.sh --range origin/main..HEAD  # nur was der Push bringt
./scripts/check-secrets.sh --worktree                 # nur die Dateien von HEAD
```

Vorinstalliert sein muss nichts: das Skript holt das `gitleaks`-Release-Binary,
prüft es gegen die `checksums.txt` derselben Version und cached es unter
`~/.cache/kodimans-panel-secrets`; ein `gitleaks` im `PATH` wird bevorzugt.
Exit 0 = sauber, 1 = Fund (redigiert, ohne den Wert), 2 = Aufruffehler.

Weil dieses Repository bewusst kein Beispiel-Secret enthält, steht der
Selbsttest mit einem synthetischen Token in
[`docs/SECURITY.md`](docs/SECURITY.md#secret-scanning) — zusammen mit den
Installationsvarianten (`brew`, `go install`), der Tabelle, was man an Version,
Cache, Regeln und Ausnahmen selbst einstellt, und dem Ablauf, wenn wirklich ein
Secret im Log steht.

Der Integrationstest (`crates/panel-system/tests/nginx_sandbox.rs`) startet ein
echtes nginx in einem temporären Prefix, prüft HTTP 200, Alias-Antwort,
`.env`-Schutz, Proxy-Konfiguration, den TLS-Redirect und den ACME-Bootstrap
(Challenge-Datei wird ausgeliefert, alles andere ist 404, Restore stellt den
vorherigen Vhost byte-genau wieder her). Fehlt nginx, wird der Test
übersprungen statt zu scheitern. `crates/panel-system/tests/php_pool.rs` prüft
den generierten FPM-Pool mit `php-fpm -t` (übersprungen, wenn kein `php-fpm`
installiert ist) und dass Debian- sowie Homebrew-Layout erkannt werden.

Die ACME-Protokollschicht selbst braucht einen echten CA-Endpunkt; die
Entscheidungslogik (Erneuerungsfenster, Domain-/CA-Wechsel,
Challenge-Token-Prüfung, Konto-Datei, `pending_renewals`) ist ohne Netz
unit-getestet. Der Durchlauf gegen Let's Encrypt Staging ist in
`docs/ARCHITECTURE.md` beschrieben.

Die `panel-web`-Tests fahren den echten Router (`tower::oneshot`) gegen ein
Stub-`paneld` auf einem temporären Unix-Socket: Site anlegen/bearbeiten/löschen,
CSRF- und Rollenprüfung, Daemon-Fehler und Domain-Konflikte sind damit ohne
root und ohne nginx abgedeckt. Beim Bearbeiten prüfen sie zusätzlich, dass ein
neuer Name keine zweite Site erzeugt, der Docroot bleibt und ein unbekannter
Slug `404` liefert. Dazu kommen Passwortwechsel (inkl.
Sitzungs-Invalidierung), Sitzungsliste, Benutzerverwaltung und die
Schutzregeln für den letzten bzw. den eigenen Admin-Account. Der ZIP-Upload
wird als echtes `multipart/form-data` durch den Router geschickt: geprüft
werden Chunking (512 KiB), die Reihenfolge `begin → chunk… → commit`, das
Byte-genaue Wiederzusammensetzen, `abort` auf jedem Fehlerpfad und der
Eintrag in der Deploy-Historie. Rollback und Release-Löschung laufen ebenfalls
durch den Router: `ReleaseActivate` bewegt nur `activated_at`, das Löschen
leert Dateiverzeichnis und Historiezeile, und das aktive Release wird mit 422
abgelehnt. Das Audit-Log wird auf DB- und HTTP-Ebene geprüft: Filter nach
Benutzer/Aktion, Suche in Ziel und Detail (`%` bleibt Literal), Sortierung,
Paging per `LIMIT/OFFSET`, das Klemmen kaputter `page`-Werte, die
Rollenprüfung (403 für `viewer`) und die Maskierung gespeicherter Details.
Die Backup-Seite läuft durch denselben Router: Tabelle mit Größe und Alter,
leerer Zustand, Warnung ohne frische Kopie, Start mit Audit-Eintrag, Fehlschlag
ohne systemd-Text auf der Seite, 403 für `viewer` und 400 ohne CSRF-Token; die
Muster- und Sortierlogik des Verzeichnisses ist in `panel-system` getestet.

Git-Deploys werden auf allen Ebenen getestet: `panel-system` klont echte lokale
Repositories (`file://`) mit `git`, prüft Commit, fehlende Branches, belegte
Staging-Verzeichnisse und das Entfernen von `.git`; der Daemon-Test deckt
Staging-Aufräumen und Fehlercodes ab (`validation`, `not_found`, `git`).
`panel-web` schickt Formular und Webhook durch den Router: Speichern+Ziehen
inkl. Historie und Audit, ungültige URLs ohne Daemon-Aufruf, 403 für `viewer`,
422 für Reverse-Proxys, 404 für falsche/fehlende Tokens, 409 ohne Repository,
502 bei Clone-Fehlern sowie Token-Rotation. Fehlt `git`, überspringen diese
Tests sich selbst.

## Repository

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
docs/                  Architektur, Installation (Ubuntu), Sicherheit, Release
```

## Roadmap

Die Feature-Entwicklung läuft in Wellen. Was in welcher Welle steckt und **was
bewusst nicht gebaut wird**, steht mit Begründung in
[`docs/ROADMAP.md`](docs/ROADMAP.md) — Wellen 1 bis 13 sind umgesetzt, aus Welle 9
fehlen nur noch die bewusst zurückgestellten Punkte 44 und 45; 52 ist in Welle 12
nachgeholt (Code fertig, VM-Abnahme offen). Der Nachzügler 38 aus Welle 8 ist mit
Welle 10 fertig geworden. Was heute offen ist, steht als Abhakliste mit Aufwand,
Einstieg und Reihenfolge in [`docs/OFFEN.md`](docs/OFFEN.md). Der aktuelle Stand
ist **0.3.6** — Welle 7 bis 10 in einem Schnitt, dazu der Patch am
SSH-Speichern, der CI-Nachlauf, die Startseite des APT-Repositorys, die jetzt
beim Bauen aus einer Vorlage entsteht, der Nachschnitt, mit dem das `.deb`
wieder seine eigene Version mitbringt, der dns-01-Weg samt Import eines eigenen
Zertifikats, die PHP-Erweiterungen, die jetzt in einer eigenen systemd-Unit
installiert werden statt im sandboxed `paneld` — und zuletzt der Upload im
Panel: eine eigene Seite `/files` mit Menüpunkt, die mehrere Dateien je Vorgang
annimmt, statt einem Formular, das man nur über die Site-URL fand (Was sich
geändert hat, steht in [`CHANGELOG.md`](CHANGELOG.md)):

| Welle | Inhalt | Stand |
|-------|--------|-------|
| 1 (0.1.17) | Dienste, Statistik je Site, Dateien (lesend), PHP je Site, Verzeichnisschutz, Host-Logs | fertig |
| 2 (0.1.18) | Monitoring, Fail2ban, Datenbanken, Cron, Proxy-Optionen, Meldungen, Einstellungen, API-Tokens | fertig |
| 3 (0.2.x) | Projekte (Node/Python/Go), WordPress light, Remote-Backups, SFTP-Konten, Container | fertig |
| 4 (0.2.x) | Dump einspielen, Rechte je Datenbank-Benutzer, Query-Kill, Slow-Query-Log, SMTP | Punkte 20–24 fertig |
| 5 (0.2.6) | Weiterleitung/Hotlink-Schutz, `/system`, schreibender Dateimanager | Punkte 25–28 fertig |
| 6 (0.2.7) | Docker-Images, Compose-Stapel | Punkte 29–31 fertig |
| 7 | Rate-Limits je Site, SQL-Konsole (lesend), Pfadregeln im Reverse-Proxy | Punkte 32–34 fertig |
| 8 | Härtungs-Check `/security`, Uptime und Service-Health, Analytics-Ausbau, Integritätsmanifest je Release | Punkte 35–38 fertig — Plan in [`docs/PLAN-WELLE-8.md`](docs/PLAN-WELLE-8.md) |
| 9 | Docker-Auslastung und Inventar, Speicherbelegung, Registry-Zugänge, Daemon-Einstellungen, IP-Regel ohne Port | Punkte 39–43 fertig; 44/45/52 zurückgestellt |
| 10 | Statistik-Verlauf, Advanced Website Protection, SSH, WordPress-Härtung, Datei-Upload und `chmod` | Punkte 47–51 fertig — Plan in [`docs/PLAN-WELLE-10.md`](docs/PLAN-WELLE-10.md) |
| 11 | Content-Security-Policy je Site, PHP-Erweiterungen, Netz-Diagnose `/net` | Punkte 53–55 fertig; Punkt 52 an Welle 12 weitergereicht |
| 12 | Ping-Schalter und Port-Weiterleitung (`/firewall`) | Punkt 52 fertig (Code), VM-Abnahme offen — [`docs/ABNAHME-ICMP-DNAT.md`](docs/ABNAHME-ICMP-DNAT.md) |
| 13 | PostgreSQL als zweite Engine (lesend, dann schreibend) | Teil 1 und 2 fertig; Engine-Wahl je Site, Restore und MongoDB offen |

Außerhalb der Wellen kam der **Import eines eigenen Zertifikats** dazu: ein
Formular auf `/sites/{slug}/certificate`, der Request `CertificateImport`, der
vierte TLS-Zustand `imported` und Migration 0013 (die Tabelle `sites` wird neu
gebaut, weil SQLite eine CHECK-Bedingung nicht ändern kann). Der Punkt stand in
[`docs/OFFEN.md`](docs/OFFEN.md) als Lücke; fertig ist er bis auf die Abnahme mit
einem echten Zertifikat auf der Test-VM — der Prüfplan steht in
[`docs/ABNAHME-ZERTIFIKAT-IMPORT.md`](docs/ABNAHME-ZERTIFIKAT-IMPORT.md).

Davor, als Historie:

1. **Phase 1** – `panel-web`: Wizard, Login, Sessions, SQLite-Migrationen,
   Site-CRUD inkl. Bearbeiten (`/sites/{slug}`), Logs je Site
   (`/sites/{slug}/logs`), Zertifikatsstatus (`/certificates`,
   `/sites/{slug}/certificate`) sowie Konten (Passwortwechsel,
   Sitzungsliste, Rollen und Benutzerverwaltung) sind fertig.
2. **Phase 2** – Let's Encrypt (ACME http-01) inkl. Konto-Verwaltung,
   Bootstrap-Vhost, Hintergrund-Erneuerung und External Account Binding
   (`acme_eab_kid`/`acme_eab_hmac` für ZeroSSL, Google Trust Services und
   interne CAs) sind fertig. Dazu seit 0.3.5: die Kontoadresse eines
   bestehenden Kontos ändern und Wildcards über **dns-01** (Panel zeigt die
   TXT-Records, ein Mensch trägt sie ein — solche Paare erneuert `paneld`
   bewusst nicht selbst). Offen sind eine feinere Retry-/Rate-Limit-Steuerung
   und eine Provider-Anbindung, die dns-01 automatisch erneuert.
3. **Phase 3** – ZIP-Upload inkl. Streaming zum Daemon, Zip-Slip-Schutz,
   Release-Aktivierung, Deploy-Historie, Rollback auf ein älteres Release per
   Klick, das Löschen einzelner Releases (aktives Release geschützt) und
   Git-Pull mit Webhook inkl. privater Repositories (Zugangstoken) und
   Submodules sind fertig; der Webhook-Body lässt sich per Secret signieren
   (`X-Hub-Signature-256`, `X-Gitea-Signature`, `X-Gitlab-Token`). Seit 0.1.14
   dazu `ssh://` über Deploy-Keys: Host-Allowlist, gepinnte `known_hosts`,
   `panelctl git key|trust`.
4. **Phase 4** – Audit-Log-UI (Filter nach Benutzer/Aktion/Freitext, Paging,
   Zugriff für `admin`/`operator`), Betrieb unter getrennten Benutzern (Gruppe
   für Socket/Token, eigene DB für die UI, `Secure`-Cookie hinter dem Proxy),
   `panelctl account password` als Weg zurück ohne Sitzung, die
   Ubuntu-24.04-Paketierung (Debian-Paket, zwei gehärtete systemd-Units,
   Smoke-Test, Installationsanleitung), die Backup-Übersicht mit
   Start-per-Klick (`/backups`), der CSV-Export des Audit-Logs (`/audit.csv`)
   und die optionale Audit-Retention (`audit_keep_days`) sind fertig. Dazu das
   signierte APT-Repository (`packaging/apt/`, inklusive Selbsttest in CI);
   offen ist dort nur das Veröffentlichen unter einer festen Host-Adresse — eine
   Betriebsaufgabe, kein Code.
5. **Phase 5 (0.1.8)** – die aaPanel-Lücken sind geschlossen:
   - **PHP-FPM je Site**: eigene Pool-Datei pro Site unter
     `/etc/php/<version>/fpm/pool.d/<slug>.conf` mit eigenem Socket
     (`/run/php/<slug>.sock`), `open_basedir` auf das Site-Verzeichnis,
     `disable_functions` für Shell-Aufrufe. Der Vhost bekommt eine
     `fastcgi_pass`-Location; ohne PHP bleibt es bei `return 404` für `.php`.
   - **Backup-Restore**: Zurückspielen in ein *neues* Release, `nginx -t`
     vorher, dann Symlink tauschen — nie in das laufende Release hinein.
   - **Monitoring**: CPU, RAM, Disk und Load aus `/proc` auf dem Dashboard,
     Warnkacheln aus vorhandenen Daten (Zertifikat läuft ab, letztes Backup
     alt, Sites im Status `error`) sowie Security-Header.

### Offen

Die Abhakliste mit Aufwand, Einstieg und Reihenfolge steht in
[`docs/OFFEN.md`](docs/OFFEN.md); hier die Kurzfassung. Diese Punkte sind
bewusst zurückgestellt — jeweils mit Begründung im „Nicht enthalten“-Satz der
Welle in [`docs/ROADMAP.md`](docs/ROADMAP.md):

* **Zertifikate**: dns-01 für Wildcards ist gebaut, aber manuell — ein Mensch
  trägt die TXT-Records ein und stößt die Erneuerung an; automatisch wird es
  erst mit einer Provider-Anbindung (Cloudflare & Co., Zugangsdaten je Zone).
  Offen ist außerdem eine feinere Retry-/Rate-Limit-Steuerung.
* **WordPress**: Installation und Updates aus dem Panel, Staging-Klon. Ein
  Update schreibt ins Release und gehört damit in einen Deploy.
* **Datenbanken**: PostgreSQL ist als panel-eigene Engine gebaut (anlegen,
  Passwort, löschen, Tabellen, Dump); offen sind die Engine-Wahl je Site, der
  Restore eines PostgreSQL-Dumps und MongoDB. Die SQL-Konsole je Datenbank ist
  gebaut — nur lesend.
* **System**: `rlimit`/`oom`-Blick auf einzelne Prozesse. `ping` und
  `traceroute` sind mit der Netz-Diagnose (`/net`) gebaut.
* **Docker**: `exec` in einen Container, eigene Netzwerke **anlegen** und eine
  freie Compose-Datei aus dem Browser — heute wird sie aus `docker_stacks`
  **erzeugt**. Ein YAML-Dokument zu prüfen heißt, `privileged`, `network_mode:
  host`, `cap_add`, `devices` und jeden Bind-Mount zu kennen; ein vergessener
  Schlüssel wäre root über ein Formular. Wer das braucht, schreibt die Datei
  auf der Shell. Volumes und Netzwerke werden gelesen, nicht verwaltet:
  `docker volume rm` und `prune` sind der eine Klick, nach dem nichts mehr
  nachzuvollziehen ist, und `daemon.json` (Spiegel, Log-Rotation, cgroup-Treiber)
  gilt für jeden Container auf dem Host.
* **Betrieb**: Auswertung mit GoAccess. Das Integritätsmanifest pro Release ist
  mit Punkt 38 gebaut und auf `/sites/{slug}/integrity` sichtbar.
* **APT-Repository**: Veröffentlichung unter einer festen Host-Adresse
  (Erzeugung, Signatur und Selbsttest sind fertig).

Bewusst nicht geplant: Mailserver, unverschlüsseltes FTP (SFTP-Konten je Site
gibt es), Web-Terminal, Code-Editor mit Vorschau, KI-Assistent, App-Store mit
Fremdinstallern, Multi-WebServer.

## Autor und Unterstützung

Kodimans Server Panel wird von **Kodiman_Himself** entwickelt.

* Ko-fi: <https://ko-fi.com/kodimanhimself>
* Telegram: [@Kodiman](https://t.me/Kodiman) — <https://t.me/Kodiman>
* Fehler und Wünsche: <https://github.com/Kodiman1402/kodimans-panel/issues>

Beides steht auch im Panel selbst (Fußzeile jeder Seite), damit die Zuordnung
sichtbar bleibt, wenn jemand nur die Oberfläche sieht.

## Lizenz

MIT OR Apache-2.0 — siehe [`LICENSE-MIT`](LICENSE-MIT) und
[`LICENSE-APACHE`](LICENSE-APACHE).
