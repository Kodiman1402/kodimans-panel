# Offene Punkte

Stand **5.12.2026**, Version **0.3.6** (auf dem Testhost liegt Paketstand 0.3.6,
in der VM selbst gebaut und per `dpkg -i` installiert; 0.3.5 kam aus dem eigenen
APT-Repository, 0.3.6 wandert mit dem nächsten regulären Release dorthin. Der
Import eines eigenen Zertifikats, die
dns-01-Challenge für Wildcards und die Installation einer PHP-Erweiterung sind
dort am 5.12.2026 abgenommen —
[`ABNAHME-ZERTIFIKAT-IMPORT.md`](ABNAHME-ZERTIFIKAT-IMPORT.md) §7,
[`ABNAHME-DNS01.md`](ABNAHME-DNS01.md) §9). Diese Datei ist die Abhakliste:
was gebaut **und belegt** ist
(Abschnitt 1), was nur noch **abgenommen** werden muss (2), welche **Features
fehlen** (3), was **bewusst nicht** kommt (4), in welcher **Reihenfolge** es
weitergeht (5), was die aktuelle Installation ausmacht (6) und wie ein
geschlossener Punkt nachgetragen wird (7).

Die Herleitung steht in [`ROADMAP.md`](ROADMAP.md) (Wellen 1–13), die
Betriebsanweisungen in [`../README.md`](../README.md) und
[`ARCHITECTURE.md`](ARCHITECTURE.md). Diese Datei ersetzt die Roadmap nicht: die
Roadmap erzählt, *wie* etwas gebaut wurde, hier steht, *was heute fehlt*.

Aufwandsklassen: **klein** = ein Nachmittag ohne neuen IPC-Schnitt,
**mittel** = neuer IPC-Request plus Seite und Tests, **groß** = eigener Entwurf
(Daten- oder Berechtigungsmodell) mit Abnahme auf der Test-VM.

Regeln, die für jeden Punkt hier gelten (aus den Betriebsanweisungen): kein
JavaScript, jede Schreiboperation als typisierte Operation in `panel-ipc`,
Prüfungen im Daemon statt im Browser, Konten/`panel.toml`/`panel.db` nie ohne
ausdrückliche Freigabe anfassen.

## 1. Was über aaPanel hinausgeht — gebaut und belegt

Die acht Punkte aus dem Abgleich. „Beleg“ ist die Stelle im Code, „Prüfung“ das,
womit man es in einer Minute nachzählt; alle Zeilenangaben beziehen sich auf
`fdf97c6`.

| # | Merkmal | Beleg | Prüfung |
|---|---------|-------|---------|
| 1 | **Audit-Log** | Tabelle `audit_log` mit `at, actor, action, target, detail, ip` (`crates/panel-web/src/db.rs:336`, `:699`), Seite `/audit` (`crates/panel-web/src/routes/audit.rs`), Aufbewahrung über `audit_keep_days` — der **einzige** `DELETE` auf der Tabelle steht in `db.rs:806` und wird nur vom Pruner aufgerufen. Sichtbar nur für Admin/Operator (`crates/panel-web/src/view.rs:120`), weil das Protokoll eine Sicherheitsakte ist | `grep -rn 'audit(' crates/panel-web/src/routes/*.rs \| wc -l` → 103 Aufrufe in 33 Dateien |
| 2 | **API-Token mit Scopes** | `Scope::{Read,Write,Admin}` (`crates/panel-web/src/state.rs:120`), Tabelle `api_tokens` (`db.rs:1500`), gespeichert ist nur der SHA-256; `Scope::ceiling(role)` klemmt beim Anlegen auf die Rolle, `Authorization: Bearer` bevorzugt den Header, Maschinen bekommen `401` statt eines Login-Redirects (Roadmap Punkt 14) | `grep -n 'api_tokens' crates/panel-web/src/db.rs` |
| 3 | **Härtungs-Check, 12 Prüfungen** | `crates/paneld/src/security.rs`: `ssh_password_auth` (:293), `ssh_root_login` (:351), `panel_listen` (:396), `toml_perms` (:445), `db_perms` (:498), `tls_every_site` (:546), `fail2ban_active` (:640), `firewall_active` (:708), `updates_pending` (:795), `backup_age` (:855), `admin_2fa` (:895), `php_eol` (:946). Kein Auto-Fix — jeder Befund nennt die Handlung | `grep -c 'fn .*(.*) -> SecurityCheck' crates/paneld/src/security.rs` → 12 |
| 4 | **Uptime-Probes je Site** | `crates/paneld/src/uptime.rs`, Loopback-Probe mit `Host:`-Header alle 60 s (max. 8 Sites je Lauf), drei Fehlschläge → `site-down:<slug>`, `Request::Uptime` (`crates/paneld/src/main.rs:502`); ohne Browser `panelctl uptime` (Exit 2 bei Ausfall) und `packaging/proxmox/uptime-drill.sh` | `grep -n 'uptime::spawn' crates/paneld/src/main.rs` |
| 5 | **Integritätsmanifest je Release** | `crates/panel-system/src/integrity.rs` schreibt `<site_root>/manifests/<release>.json` (SHA-256 je Datei, **außerhalb** des Docroots, `:238`), `Request::SiteIntegrity` (`crates/panel-ipc/src/protocol.rs:180`), Seite `/sites/{slug}/integrity`, `panelctl integrity <slug>`, Alarm `integrity:<slug>` | `grep -n 'fn manifest_path' -A 3 crates/panel-system/src/integrity.rs` |
| 6 | **Compose wird erzeugt, nicht hochgeladen** | `Docker::stack_yaml` (`crates/panel-system/src/docker.rs:1545`) rendert die YAML aus `docker_stacks`; `Config::validate` prüft beim Start (Ports nur `127.0.0.1`, Container-Pfade absolut ohne `..`, doppelte Namen), `docker compose config --quiet` vor `up` (`docker.rs:2153`). Deshalb kann `privileged`, `cap_add` oder ein fremder Bind-Mount gar nicht erst im Formular stehen | `grep -n 'stack_yaml' crates/panel-system/src/docker.rs` |
| 7 | **Release-Rollback** | `Request::ReleaseActivate` (`crates/panel-ipc/src/protocol.rs:145`), `Release::activate` (`crates/panel-system/src/release.rs:123`) bewegt **nur** den `current`-Symlink, das alte Release bleibt liegen (`deploy.rs:585`); in der Oberfläche auf `/sites/{slug}/deploy` (`crates/panel-web/src/routes/deploy.rs`) | `grep -n 'fn activate' -A 3 crates/panel-system/src/release.rs` |
| 8 | **Kein JavaScript** | CSP `default-src 'none'` für die eigenen Seiten (`crates/panel-web/src/http.rs:55`), Icons als Inline-SVG, kein Template-Engine | `grep -c '<script' crates/panel-web/src/view.rs` → 19, **alle** in XSS-Tests (`assert!(!html.contains(...))`, ab `:11912`) |

Was damit praktisch abgedeckt ist, ohne dass aaPanel dafür ein Gegenstück hat:
jede Änderung ist nachvollziehbar (1), Zugriff ohne Browser und ohne geteiltes
Passwort (2), der Host prüft sich selbst (3, 4), ein manipuliertes Release
fällt auf (5), Docker bleibt ohne freies YAML root-sicher (6), ein Deploy lässt
sich zurücknehmen (7) und die Oberfläche hat keine Skript-Angriffsfläche (8).

## 2. Nachweis offen — Code fertig, Abnahme fehlt

| Punkt | Stand | Was fehlt |
|-------|-------|-----------|
| **ICMP-Schalter und Port-Weiterleitung** (Welle 12, Punkt 52) | Code, Tests und Rollback stehen (`crates/panel-system/src/ufwfiles.rs`, verwalteter Block in `/etc/ufw/before.rules`), die Seite ist `/firewall` | Die sieben Schritte aus [`ABNAHME-ICMP-DNAT.md`](ABNAHME-ICMP-DNAT.md): gesperrter Ping wird verworfen, PMTU-Typen kommen weiter durch, eine Weiterleitung trägt auf einen zweiten Host, der Rückweg (`before.rules` aus der Sicherung plus `ufw reload`) stellt den Ausgangszustand her. Unit-Tests prüfen den erzeugten Text, nicht den Kernel |
| **Welle 10 auf der VM** (Punkte 47–51) | `cargo test` deckt die Punkte ab | Ein Durchlauf mit echtem Traffic, einem `sshd`-Reload und einem Browser; die Roadmap sagt das selbst (Zeile 37–39) |
| **ACME-Kontoadresse eines bestehenden Kontos ändern** | Code, Tests und Doku stehen (`AcmeIssuer::update_account` mit Directory-Vergleich vor dem `POST`, `Request::AcmeAccountUpdate`, Knopf „Konto aktualisieren“ auf `/settings`, Audit-Aktion `acme_account_update`) | Ein Lauf gegen Let's Encrypt **staging**: Adresse in `/settings` ändern, speichern, Knopf drücken, im Konto bei der CA steht die neue Adresse (`journalctl -u paneld` → `updated the ACME account contacts`), `/audit` zeigt `acme_account_update`. Danach `acme_directory` auf Produktion stellen und erneut drücken: die Seite muss ablehnen und beide URLs nennen (das Konto liegt noch bei staging). Ohne `<ssl>/acme-account.json` meldet sie „gibt es noch kein Konto“, nicht einen Fehler |

Alle drei brauchen keinen neuen Entwurf, sondern einen VM-Lauf mit Protokoll
in [`WORKLOG.md`](WORKLOG.md). Der **Import eines eigenen Zertifikats** ist am
5.12.2026 durchgelaufen und dort protokolliert
([`ABNAHME-ZERTIFIKAT-IMPORT.md`](ABNAHME-ZERTIFIKAT-IMPORT.md) §7); an ihm
fehlt nur noch ein **gekauftes** Paar, weil das Staging-Zertifikat im Browser
warnt, und der Punkt „Site speichern, Prüfsummen bleiben gleich“ (Unit-Test).

## 3. Was noch fehlt — mit Grund, Aufwand und Einstieg

Die Reihenfolge in der Tabelle ist die der Roadmap (Welle 9, dann 11–13), nicht
die Empfehlung; die steht in Abschnitt 5. Die Punktnummern sind die der Roadmap,
damit ein Eintrag hier ohne Suche dort zu finden ist.

| Punkt | Warum zurückgestellt | Aufwand | Womit anfangen |
|-------|----------------------|---------|----------------|
| **IPv6-Port-Weiterleitung** | DNAT läuft über `iptables`; `ip6tables` bräuchte eine zweite Tabelle mit eigener Abnahme (Welle 12) | **mittel** | `ufwfiles.rs` um eine zweite Tabelle erweitern; das Formular lehnt IPv6-Ziele heute bewusst ab |
| **ACME DNS-01 mit Provider-API** | Die DNS-Challenge selbst ist gebaut (manuell: Panel zeigt die TXT-Records, ein Mensch trägt sie ein). Automatisch erneuern lässt sich ein Wildcard-Paar nur, wenn das Panel den Record selbst setzen kann — das verlangt Zugangsdaten je Zone (Welle 11) | **mittel–groß** | Ein `DnsProvider`-Trait (`present`/`cleanup` je Record) und eine erste Implementierung (Cloudflare-API-Token in `panel.toml`, je Site eine Zone); `start_dns_order`/`finish_dns_order` bleiben, der Provider tritt zwischen sie; `acme.json` merkt sich dann den Provider, und `pending_renewals` darf die Site wieder selbst erneuern |
| **ACME: feinere Retry- und Rate-Limit-Steuerung** | Heute gilt ein fester Erneuerungsvorlauf (30 Tage) und der ACME-Client wiederholt nach eigenem Muster (README „Offen“) | **klein–mittel** | Vorlauf und Wiederholungen als `panel.toml`-Schlüssel, Zustand je Site in `acme.json`, Anzeige auf `/certificates` |
| **Docker-Netzwerke anlegen und Volumes verwalten** | `docker network ls`/`volume ls` werden gelesen; `network create`, `volume rm` und `prune` nicht — ein `prune` ist der eine Klick, nach dem nichts mehr nachzuvollziehen ist | **mittel** | `network create` mit geprüftem Namen ist unkritisch; `volume rm` nur für ein Volume, das kein Container nutzt (wie `rmi` bei Punkt 29) |
| **PostgreSQL-Restore** | `pg_dump` liefert `COPY`-Blöcke mit `\.`-Trennern; die Upload-Strecke würde sie als SQL behandeln (Welle 13) | **mittel** | Erkennung im Upload (`COPY … FROM stdin`), Import über `runuser -u postgres -- psql` mit stdin statt `-c` |
| **Engine-Wahl je Site** (MariaDB oder PostgreSQL) | `site_databases` hängt am Slug, `pg_databases` nicht; eine Site an eine Engine zu binden erweitert `SiteSpec` (Welle 13) | **mittel** | `SiteSpec::database_engine`, Migration, der Deploy nimmt die Wahl mit |
| **Verbindungen in PostgreSQL beenden** | Bewusst lesend: ein `pg_terminate_backend` auf der falschen PID beendet die Sitzung eines Menschen | **klein**, aber riskant | Zwei-Schritt-Bestätigung wie beim MariaDB-`KILL` (Punkt 22) |
| **MongoDB** | Eigener Client, eigenes Rechte-Modell, keine gemeinsame Fläche mit MariaDB/PostgreSQL | **groß** | Eigenes Modul `panel_system::mongodb` nach dem Muster von `pgsql.rs` |
| **Unterkonten je Site** | Jede Site-Route müsste filtern; eine Lücke wäre ein Datenleck zwischen Kunden | **groß** | Berechtigungsmodell (Site-Zuordnung je Konto), `can_write` um eine Site-Menge erweitern, Test je Route |
| **WordPress-Installation, -Updates, Staging** | Ein `core update` schreibt ins Release **und** in die Datenbank; ein Release-Rollback macht die Schemaänderung nicht rückgängig | **groß** | Erst ein Konzept (Kopie, Sicherung, Rückweg), dann `wp-cli`-Aufrufe als eigene abgekoppelte Unit |
| **Freie Compose-Datei und `exec` in Container** | `privileged`, `network_mode: host`, `cap_add`, `devices`, fremde Bind-Mounts wären root über ein Formular; `exec` ist ein Web-Terminal | **groß**, nur mit Prüfkatalog | Bleibt bewusst offen (Abschnitt 4) — die erzeugte YAML deckt den Regelfall |
| **Java / .NET / Ruby als Projekt-Runtime** | `Runtime` kennt nur `Node`, `Python`, `Go` (`crates/panel-core/src/app.rs:44`) — Lücke aus dem Abgleich vom 3.12.2026 | **mittel** | Neuer `Runtime`-Zweig plus `ExecStart`-Vorlage in `panel_system::project`; der systemd-Weg ist derselbe |
| **Papierkorb für Dateien** | Löschen ist heute endgültig und bewusst nicht rekursiv (Punkt 27) | **mittel** | `<site_root>/.trash/<datum>/` plus „Wiederherstellen“ und ein Pruner, der an der Aufbewahrung hängt |
| **Panel-eigenes TLS** | Das Panel hört auf `127.0.0.1` hinter einem Proxy; ein Listener auf `0.0.0.0` wäre eine neue Angriffsfläche | **klein** technisch, eigene Abnahme | Bleibt offen, solange ein Proxy davorsteht |
| **`rlimit`/OOM-Blick auf Prozesse** | Die Prozessliste (`/system`) zeigt CPU und RSS, kein Limit (README „Offen“) | **klein** | `/proc/<pid>/limits` und `oom_score` in `ProcessList` aufnehmen |
| **Auswertung mit GoAccess** | Zusätzliches Paket; die eigene Auswertung deckt Top-Pfade, Fehler und Besucher ab (Punkt 37) | **klein** | Bleibt offen, solange `/sites/{slug}/stats` reicht |
| **APT-Repository unter fester Adresse** | Erzeugung, Signatur und Selbsttest sind fertig; die feste Adresse ist eine DNS-/TLS-Aufgabe außerhalb des Repositories | **extern** | Zonen-Eintrag plus Zertifikat für die Repository-Domain |
| **WAF / Anti-DDoS** | Ein eigenes Regelwerk als root ist ein eigenes Produkt; fail2ban, Rate-Limits, Hotlink-Schutz und CSP decken die häufigen Fälle | **groß** | Nicht in dieser Linie |
| **System-Hardening mit `chattr`** (Punkt 44) | Es blockiert genau die Operationen, die das Panel selbst ausführt (Deploy, PHP-Pool, Vhost, `apt`); aaPanel verlangt selbst „vor Installation/Update ausschalten“ — ein Schalter, den man vor jedem Deploy umlegen muss, ist eine Falle | **groß**, eigener Entwurf mit Abnahme | Bleibt zurückgestellt; wer es braucht, sperrt einzelne Pfade auf der Shell |
| **Scan-Erkennung** (Punkt 45) | Ein Auswertungsdienst mit eigener Datenhaltung und ohne fail2ban ein zweites Sperrsystem daneben | **groß** | `fail2ban` mit einem `nginx-*`-Filter; das Jail zeigt `/fail2ban` bereits |
| **phpMyAdmin oder schreibende SQL-Konsole** | „Was schreibt, gehört in die Anwendung“ (Welle 7); Dump, Restore und Rechte je Benutzer sind gebaut | **bewusst nicht** | Wer schreiben muss, nutzt `mysql` auf der Shell |

## 4. Bewusst nicht geplant

Diese Liste ist eine Entscheidung, keine Lücke. Wer sie angreift, ändert die
Linie des Projekts und braucht dafür einen eigenen Entwurf.

* **Web-Terminal.** Eine Root-Shell im Browser ist die größte Angriffsfläche,
  die ein Panel haben kann, und braucht JavaScript und WebSockets.
* **App-Store, der Fremdinstaller als root nachlädt.** Genau das macht aaPanel;
  es ist ein Supply-Chain-Risiko. Software kommt gepinnt und signiert aus dem
  eigenen APT-Repository.
* **Mailserver** (Postfix/Dovecot). Blacklists, DMARC, Spam-Abwehr — ein eigener
  Beruf, kein Menüpunkt.
* **Unverschlüsseltes FTP.** Klartext-Passwort und ein zweiter Daemon neben
  `sshd`; die SFTP-Konten je Site (Punkt 18) decken denselben Bedarf.
* **Multi-Webserver** (nginx + Apache + OpenLiteSpeed). Verdreifacht die
  vhost-Logik für seltenen Nutzen.
* **Code-Editor im Browser.** Als Nur-Lese-Ansicht in Ordnung (`/sites/{slug}/files`
  kann Text bis 256 KiB anzeigen und schreiben), als Editor mit Live-Vorschau
  eine XSS- und Fehlklick-Fläche.
* **Freies YAML/`exec` in Container und schreibende SQL-Konsole.** Siehe
  Abschnitt 3, jeweils mit Begründung.

## 5. Vorschlag für die Reihenfolge

Nach Nutzen je Aufwand, nicht nach Wellen-Nummer:

1. **Abnahmen nachholen** (Abschnitt 2) — der Code ist fertig, es fehlt ein
   VM-Lauf mit Protokoll. Ohne diesen Nachweis bleibt „fertig“ eine Behauptung.
2. **ACME DNS-01 mit Provider-API** (mittel–groß) — die manuelle DNS-Challenge
   ist gebaut (4.12.2026) und abgenommen (5.12.2026): Wildcards funktionieren,
   kosten aber einen Menschen je Ausstellung *und* je Erneuerung. Der nächste
   Schritt ist die automatische Erneuerung: ein Provider, der den TXT-Record
   selbst setzt.
3. **PostgreSQL-Restore, dann Engine-Wahl je Site** (mittel) — erst der Rückweg,
   dann die Bindung; eine Engine-Wahl ohne Restore wäre eine Einbahnstraße.
4. **Unterkonten je Site** (groß) — der einzige Punkt, der ein neues
   Berechtigungsmodell braucht. Erst angehen, wenn mehrere Menschen dieselbe
   Installation verwalten.

Der Import eines eigenen Zertifikats stand hier bis zu diesem Stand an zweiter
Stelle; er ist gebaut und am 5.12.2026 abgenommen
([`ABNAHME-ZERTIFIKAT-IMPORT.md`](ABNAHME-ZERTIFIKAT-IMPORT.md) §7). Die
**ACME-Kontoadresse** ist an ihrer Stelle gebaut (4.12.2026): ein eigener Knopf
auf `/settings` schickt `mailto:<acme_email>` per RFC-8555-`POST` an das
bestehende Konto, lehnt aber ab, wenn das gespeicherte Konto zu einer anderen
Directory gehört. Sie steht jetzt in Abschnitt 2, weil der Nachweis einen echten
CA-Lauf braucht. Das **Bandbreiten-Limit je Site** ist ebenfalls gebaut
(4.12.2026): `VhostOptions::bandwidth_kbps` → `limit_rate <n>k` je Verbindung,
Feld im Vhost-Formular, Grenzen im Core (1–1 000 000 KiB/s), ein
Renderer-Test und ein `nginx -t`-Lauf in der Sandbox. Es braucht keine Abnahme,
weil es keine Systemgrenze anfasst — nur eine Zeile im Vhost. Die **DNS-01
Challenge** ist an der Stelle des früheren DNS-01-Punkts gebaut (4.12.2026) und
am 5.12.2026 auf der Test-VM abgenommen ([`ABNAHME-DNS01.md`](ABNAHME-DNS01.md)
§9, Fehlerzeile im Audit eingeschlossen): Wildcards sind möglich, der Preis ist
ein Mensch je Ausstellung und je Erneuerung. Der Provider-Teil bleibt als
eigener Punkt in Abschnitt 3, weil er Zugangsdaten je Zone braucht.

Was dazwischen immer geht und keinen Entwurf braucht: `rlimit`/OOM in der
Prozessliste, Papierkorb, Java/.NET-Runtimes.

## 6. Zustand der Installation (für den nächsten Lauf)

* **Version 0.3.6** ist auf dem Testhost installiert — und zwar **das
  veröffentlichte Paket**: `kodimans-panel_0.3.6_amd64.deb` aus dem
  CI-Artefakt des Tags (Lauf `47499587448`, 10.837.922 Bytes, `679f6fed…`),
  zusätzlich per `apt-get install --reinstall` aus dem Repository geholt
  (`apt-cache policy` → `*** 0.3.6 500`). `paneld` und `panel-web` aktiv,
  `/healthz` meldet
  `{"paneld":"0.3.6","profile":"production","setup":true,"sites":2,"status":"ok"}`,
  13 Migrationen angewandt (`0013_site_tls_imported.sql` als letzte; 0.3.6 bringt
  keine neue). `packaging/proxmox/verify-vm.sh` meldet **46 Checks, 0 Fehler** —
  neu darin: `/files -> 303 /login`, also „Route ist im installierten Build und
  die Sitzungsprüfung steht davor“. `dpkg --verify kodimans-panel` ist bis auf
  die bewusst geänderte `/etc/kodimans/panel.toml` still; die handkopierte Binär
  aus dem ersten Deploy-Versuch ist weg. Das erste in der VM gebaute Paket
  (10.833.256 Bytes, Commit `92cb9ef`) wurde damit durch die ausgelieferten
  Bytes ersetzt — die Paketnummer allein hätte den Unterschied nicht gezeigt.
* **Der `apt-mark hold` ist aufgehoben.** 0.3.5 kam über ein echtes
  `apt-get install` aus dem Repository; gehalten war nur die lokal gebaute
  0.3.4. Wer den Stand einfriert, setzt `apt-mark hold kodimans-panel` erneut.
* **Die Inhaltsprüfung `grep -ac 'name="acme_email"'` ist entfallen.** Sie
  unterschied die lokal gebaute 0.3.4 vom Repo-Paket gleicher Nummer. Ab 0.3.5
  trägt das Paket die echte Version, `dpkg-query -W kodimans-panel` genügt.
* **Migration `0013_site_tls_imported.sql`** ist angewandt (2 Sites, 3 Domains
  unverändert). Sie baut `sites` neu, weil SQLite eine CHECK-Bedingung nicht
  ändern kann (neu: `tls = 'imported'`). Sie ist die **einzige** Migration mit
  `DROP TABLE` und läuft deshalb mit `-- no-transaction`,
  `PRAGMA foreign_keys = OFF` und explizitem `BEGIN`/`COMMIT` — sonst risse
  `ON DELETE CASCADE` Domains, Deploys und Datenbankzuordnungen mit. Vor jedem
  Update `panel.db` kopieren (`cp /var/lib/kodimans-panel-web/panel.db
  ~/panel-$(date +%F).db`); der Test
  `migration_0013_keeps_domains_deploys_and_databases` spielt den Weg 0012 →
  0013 mit gefüllten Kindtabellen durch.
* **PHP-Erweiterungen laufen (5.12.2026 geprüft).** `php8.3-gd` über `/php`
  installiert: Audit-Zeile 143 (`DeepSeek`, `php_module_install`, `gd`, `8.3`),
  im Log `reloaded=true`, `php -m` zeigt `gd`, `php8.3-fpm` blieb aktiv
  (`NRestarts=0`), keine `panel-php-ext-*`-Unit zurückgeblieben. Der Weg:
  `paneld` startet `apt-get` über `systemd-run --collect --pipe --wait`, weil
  die eigene Sandbox (`ProtectSystem=strict`, `NoNewPrivileges`) jedes Schreiben
  nach `/usr` verbietet; ohne `systemd-run` (oder bei Bus-Fehler) läuft der
  Vorgang im Prozess.
* **Testkonto `DeepSeek` (admin)** trägt seit dem 5.12.2026 ein neues Passwort
  für den Live-Test; es steht in `/root/panel-test-notes.txt` (0600) auf dem
  Host, **nicht** in diesem Repository. Ändern mit
  `printf '%s\n' 'NEUES' | panelctl account password DeepSeek --stdin`.
* **Kein `.git` auf dem Host.** Updates laufen aus dem APT-Repository;
  `./packaging/build-deb.sh` braucht kein Git, ein GitHub-Deploy-Key wäre der
  saubere Weg für eigene Builds.
* **Rollback** ist jetzt ein Paketwechsel:
  `apt-get install --allow-downgrades kodimans-panel=0.3.4` — der Pool behält
  jede Version. Zusätzlich liegt `/home/kodiman/panel-rollback-10cc681.tar.gz`:
  entpacken, `./packaging/build-deb.sh`, dann
  `dpkg --force-confold -i dist/kodimans-panel_0.3.4_amd64.deb`.
* **Installations-Fallstricke** (gekostet: ein abgebrochener `dpkg`-Lauf):
  `NEEDRESTART_SUSPEND=1`, `DEBIAN_FRONTEND=noninteractive`,
  `dpkg --force-confold`. Einen `dpkg`-Lauf **nie** abbrechen — ein
  abgeschnittenes `postinst` hinterlässt `panel.toml` als `root:root 0640` und
  `panel-web` in einer Neustartschleife.
* **ACME:** `acme_email` und `acme_directory` aus `/settings` wirken **ohne**
  Neustart (`paneld` tauscht den Issuer nach dem Schreiben, `main.rs:1053`); nur
  `listen`, `timezone` und `audit_keep_days` brauchen
  `systemctl restart panel-web`. Ein **bereits registriertes** Konto behält seine
  Adresse in `<ssl>/acme-account.json`, bis der Knopf **Konto aktualisieren**
  auf `/settings` gedrückt wird — er schickt die neue Adresse per
  RFC-8555-`POST` an die Konto-URL und lehnt ab, wenn das Konto zu einer anderen
  `acme_directory` gehört (siehe Abschnitt 2).

## 7. Pflege dieser Datei

Wer einen Punkt schließt:

1. Zeile aus Abschnitt 2 oder 3 entfernen (nicht kommentieren — die Historie
   steht in der Roadmap),
2. die Welle in [`ROADMAP.md`](ROADMAP.md) um den Punkt ergänzen,
3. den Abschnitt „Offen“ in [`../README.md`](../README.md) kürzen, falls der
   Punkt dort stand,
4. den VM-Nachweis in [`WORKLOG.md`](WORKLOG.md) eintragen.

Ein Punkt gilt erst als geschlossen, wenn er auf der Test-VM gelaufen ist und
in `docs/WORKLOG.md` steht — dieselbe Regel wie in der Roadmap.

