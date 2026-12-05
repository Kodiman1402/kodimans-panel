# Was heute funktioniert

Die ausführliche Liste: was im Panel tatsächlich benutzt werden kann, mit Route
und Befehl je Punkt. Sie beschreibt den **Stand**, nicht den Plan — der steht in
[`ROADMAP.md`](ROADMAP.md), die Architektur in [`ARCHITECTURE.md`](ARCHITECTURE.md).
Die [`README.md`](../README.md) trägt nur die Kurzfassung; diese Datei wächst mit
jedem Release mit und ist die Fassung, in der man nachschlägt, wenn ein Knopf
oder ein Grenzwert gesucht wird.

Stand: 0.3.6 (5.12.2026).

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
