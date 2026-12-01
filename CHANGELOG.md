# Changelog

Alle nennenswerten Änderungen an Kodimans Server Panel. Format nach
[Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionierung nach
[SemVer](https://semver.org/lang/de/).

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
[0.1.15]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/Kodiman1402/kodimans-panel/compare/v0.1.9...v0.1.13
[0.1.9]: https://github.com/Kodiman1402/kodimans-panel/releases/tag/v0.1.9
[0.1.8]: https://github.com/Kodiman1402/kodimans-panel/releases/tag/v0.1.8
[0.1.2]: https://github.com/Kodiman1402/kodimans-panel/releases/tag/v0.1.2
