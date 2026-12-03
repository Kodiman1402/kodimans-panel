# Plan Welle 10 — echter Betrieb: Verlauf, Schutz, SSH

Verbindlich ab 3.12.2026. Grundlage ist der dritte Abgleich mit aaPanel (Stand
3.12.2026; Wellen 1–9 sind gebaut, der Nachzügler 38 aus Welle 8 ist mit dieser
Welle erledigt). Dieses
Dokument ist die Arbeitsanweisung: Reihenfolge, Umfang, Grenzen und
Abnahmekriterien. Was hier nicht steht, wird in dieser Welle nicht gebaut.

Die Welle beantwortet die Frage, die nach den ersten neun Wellen übrig bleibt:
**was fehlt, wenn eine Site ein Jahr läuft?** Nicht „welche Menüpunkte hat
aaPanel noch“, sondern „welche davon sind Betrieb und nicht Demo“. Die Linie
bleibt: kein JavaScript, kein Fremdregelwerk als root, jede Fähigkeit ist eine
typisierte Operation in `panel-ipc`, jede Prüfung liegt im Daemon, und was das
Panel schreibt, ist idempotent und rücknehmbar.

## Reihenfolge

| # | Punkt | Abhängigkeit |
|---|-------|--------------|
| 38 | Integritätsmanifest je Release | Nachzügler aus Welle 8; baut auf `deploy.rs` und dem Jail aus `files.rs` — **fertig** |
| 47 | Statistik-Verlauf (`/sites/{slug}/stats/history`) | baut auf `sitestats.rs` auf — **fertig** |
| 48 | Advanced Website Protection | baut auf dem nginx-Renderer und `limits`-Fragmenten auf |
| 49 | SSH-Verwaltung light (`/security/ssh`) | baut auf dem `sshd_config.d`-Weg aus Punkt 18 auf |
| 50 | WordPress-Härtung | baut auf dem Preset `wordpress` und Punkt 48 auf |
| 51 | Datei-Upload und `chmod` | baut auf dem Jail und der Chunk-Mechanik aus Punkt 26/30 auf |

38 zuerst, weil es die letzte Zusage der vorigen Welle ist und kleiner ist als
alles andere hier. 47 ist gebaut (siehe unten) und war der Test, ob ein
eigener Speicher ohne neue Angriffsfläche auskommt — er ist es. 48 und 50
gehören zusammen (50 ist ein Preset von 48), 49 ist unabhängig, 51 schließt ab.

## 38 — Integritätsmanifest je Release (fertig)

Ein SHA-256-Manifest je Release, **außerhalb** des Docroots
(`<site_root>/manifests/<release>.json`), aufgenommen beim Deploy. Die Seite
vergleicht über denselben Jail wie der Dateimanager und zeigt neu/geändert/fehlt;
„Manifest neu aufnehmen“ ist Admin, wird auditiert und ist der einzige
Schreibvorgang. Grenzen: 20 000 Dateien, 512 MiB, sonst bricht die Aufnahme mit
einem Grund ab statt den Host zu belasten. Ein Alarm `integrity:<slug>` läuft
über die vorhandene `notify`-Pipeline.

**Abnahme (erfüllt):** ein Deploy schreibt ein Manifest; eine geänderte Datei
erscheint als „geändert“; ein Manifest ohne Vergleichsdatei ist ein Zustand,
kein Fehler; `panelctl integrity <slug>` gibt dieselben Zeilen aus (Exit 0/2).

Umgesetzt über `panel_system::integrity` (Manifest, Vergleich, Jail),
`SiteIntegrity`/`IntegrityAccept` in `panel-ipc`, `paneld/src/integrity.rs`
(Übersetzung), `/sites/{slug}/integrity` und `panelctl integrity`. Der Alarm
läuft in einem **eigenen** Lauf alle sechs Stunden und nur für Sites, deren
`manifests/`-Verzeichnis existiert: Hashen ist die teuerste Prüfung im Panel,
und eine Site ohne Manifest hat nichts zu vergleichen.

## 47 — Statistik-Verlauf (fertig)

`/sites/{slug}/stats/history` liest `<root>/stats/<slug>.log`, das `paneld` alle
zehn Minuten aus dem Access-Log fortschreibt. Eine Zeile je Tag (Requests,
Bytes, 4xx, 5xx, Besucher, Crawler-Zugriffe), nur Tage mit Traffic, 90 Tage
Aufbewahrung relativ zum neuesten Tag, `0600`, Rewrite über `…tmp` + `rename`.
Der Merge ist idempotent: die letzten acht Tage werden nachgerechnet und
**ersetzt**, nie addiert — keine Offset-Buchhaltung, kein Zustand nach einem
Neustart. Fenster 7/30/90, `?format=csv` exportiert genau die Zeilen der Seite.

Gespeichert werden nur Zähler: die Besucherspalte ist die Mächtigkeit der
Tages-Hash-Menge aus `sitestats`, weder Adresse noch Hash erreichen Datei oder
IPC. Ausführliche Begründung (Tages- statt Stundenzeilen, zehn statt einer
Minute) im [`WORKLOG`](WORKLOG.md).

**Abnahme (erfüllt):** zwei Läufe über dasselbe Log ändern die Datei nicht
(`a_merge_replaces_a_day_instead_of_adding_it_again`); ein rotierter Log
behält ältere Tage (`a_merge_keeps_days_outside_the_recount`); die Seite zeigt
`missing`, leer und Lesefehler als drei verschiedene Aussagen; der CSV-Export
enthält keine Adresse.

## 48 — Advanced Website Protection (fertig)

Schutzregeln je Site aus **festen Kategorien**, nicht aus Freitext. aaPanel
nennt das „Advanced Website Protection“; gebaut wurde der Teil, den man ohne
Fremdregelwerk prüfen kann.

* `panel_core::Protection` als `Option`-Feld in `VhostOptions` (ein Objekt, das
  als JSON in `sites.vhost` reist — dieselbe Mechanik wie Punkt 9):
  * `methods` — nur `GET`, `HEAD`, `POST`, `OPTIONS`, alles andere `405`.
  * `guard_paths` — `wp-config.php`, `*.sql`, `*.bak`, `*.old`, `*.orig`,
    `*.swp`, `*.zip`, `*.tar.gz`, `*.tgz` nie ausliefern (`403`).
  * `block_scanners` — leere User-Agents und zwölf fest im Binary stehende
    Scan-Werkzeuge (`Protection::SCANNERS`), ebenfalls `403`.
* Rendering: `if`/`location` im `server`-Block, die User-Agent-Klasse als `map`
  im `http`-Kontext — im **bestehenden** Fragment `<root>/limits/<slug>.conf`,
  das `sync_limit_zones` schon generiert. Eine Datei, ein Include, keine
  Variable ohne Definition.
* Warum `403`/`405` und nicht `444`: ein stummer Abbruch steht in keinem Log und
  ist bei einem Fehlalarm nicht zu finden.
* **Nicht gebaut** (gestrichen, nicht nur abgeschaltet): `block_referrers` —
  global ist das ein kaputtes Web; der Fall, den man will, ist `hotlink`
  (Punkt 9). Ebenso kein ModSecurity/CRS, keine Body-Inspektion, keine
  Geo-Sperre.

**Abnahme (erfüllt):** `protection_switches_reach_the_vhost` prüft `if`/`return`
und den Pfad-Guard im gerenderten Vhost; `the_scanner_map_is_written_to_the_http_fragment`
prüft Map, leeren Agenten, jeden Scanner und das Aufräumen beim Abschalten;
`a_vhost_without_protection_keeps_its_json_shape` hält fest, dass ein alter
Vhost ohne das Feld weiter deserialisiert und nichts erfindet; das Formular
behält ein gesetztes Häkchen nach einem `422`.


## 49 — SSH-Verwaltung light (fertig)

Ein Fragment `<sshd_dir>/kodimans-ssh.conf` mit `Port`,
`PasswordAuthentication`, `PermitRootLogin` und `MaxAuthTries` — derselbe Weg,
den die SFTP-Konten (Punkt 18) schon gehen: `sshd -t` **vor** dem Reload,
Rollback bei einem Fehler.

* Lesen: `sshd -T` als Wahrheit (nicht die Datei), dazu die autorisierten
  Schlüssel von root als **Typ und Kommentar**, nie der Schlüsselkörper.
  Die letzten Anmeldungen bleiben im Auth-Log (`/logs`) — ein `last`-Aufruf
  wäre ein zweiter Weg zu derselben Information ohne Schreibnutzen.
* Schreiben: vier Werte, sonst nichts. Kein Schlüssel anlegen oder löschen,
  kein Konto, kein Terminal. Lesen darf jede Rolle, Schreiben braucht
  Schreibrecht; Audit `ssh_save` mit Port und den beiden Schaltern (nie ein
  Geheimnis — es gibt keins).
* Portwechsel ist eine **Warnung auf der Seite**: die Firewall-Regel für den
  neuen Port muss vorher stehen, und das Panel öffnet sie nicht selbst.
* Grenzen: `Port` 1–65535, aber nicht 80/443 (nginx); `MaxAuthTries` 1–10.
  `Match`-Blöcke der SFTP-Konten bleiben unberührt, weil das Fragment nur
  globale Direktiven enthält.

**Abnahme (erfüllt):** ein Wert außerhalb der Grenzen wird abgelehnt, ohne die
Datei anzufassen (`an_invalid_setting_never_touches_the_file`); `sshd -t`
schlägt fehl → die alte Datei steht wieder (`a_rejected_file_is_rolled_back_byte_for_byte`);
dieselben Werte ein zweites Mal schreiben prüft und lädt nicht erneut
(`a_save_writes_tests_and_reloads_exactly_once`); die Seite zeigt beide
Spalten, die Schlüssel ohne Körper und für Viewer kein Formular; ein Tippfehler
im Port endet als `422` mit den getippten Werten und erreicht den Daemon nicht.



## 50 — WordPress-Härtung (fertig)

Kein Plugin, keine Datei im Release: das Preset `wordpress` schärft den Vhost.
Ein Deploy überschreibt damit nichts, und „erneut anwenden“ ist kein Klick,
sondern passiert bei jedem `SiteApply` — die Regeln stehen im generierten Vhost.

* `xmlrpc.php` → `403` (die REST-API bleibt erreichbar; `xmlrpc` ist der alte
  Weg und der beliebteste Brute-Force-Eingang).
* `wp-config.php`, `readme.html`, `license.txt` werden nicht ausgeliefert.
* In `/wp-content/uploads/` wird kein PHP ausgeführt.
* `wp-login.php` bekommt eine eigene `limit_req`-Zone
  (`kodimans_<slug>_login`, 5 Anfragen/Minute, `burst=10`, `429`), damit ein
  Passwort-Angriff nicht das allgemeine Site-Limit verbraucht.
* Anzeige: eigene Karte im WordPress-Bereich (`/sites/{slug}/wordpress`) mit
  jeder Regel und — ohne Preset — dem Satz, welches Preset fehlt. Der
  Härtungsstand wird **nicht** gespeichert: was im Vhost steht, gilt, und der
  Vhost entsteht aus dem Preset.
* Grenzen: kein `wp-config.php`-Schreiben (Konstanten wie `DISALLOW_FILE_EDIT`
  gehören in den Deploy des Betreibers), keine Plugin-Verwaltung, kein Update.

Abweichung vom ursprünglichen Entwurf: ein zusätzliches Feld
`wordpress_hardening` wäre ein zweiter Zustand neben dem Preset gewesen — zwei
Wahrheiten, die auseinanderlaufen können. Das Preset ist die Entscheidung, die
der Betreiber schon trifft.

**Abnahme (erfüllt):** `a_wordpress_site_gets_the_preset_hardening` prüft jede
der vier Regeln und dass die Login-Zone im exakten Match den FastCGI-Block
mitbringt; `the_wordpress_login_zone_is_written_to_the_http_fragment` prüft die
Zone und ihr Verschwinden beim Presetwechsel; ein Nicht-WordPress-Preset bekommt
keine der Regeln (`a_non_wordpress_site_gets_none_of_that`), ein WordPress-Preset
ohne PHP ebenso wenig; die Seite sagt „Nicht aktiv: das Preset“ bzw. nennt die
Regeln.


## 51 — Datei-Upload und `chmod` (fertig)

Der Dateimanager liest heute; er soll auch schreiben können — aber nicht mehr,
als ein Betreiber für ein einzelnes Asset braucht.

**Fertig: `chmod`.**

* `SiteFileMode { slug, path, mode }` als eigene Operation, `0o000`–`0o777`.
  `setuid`/`setgid`/`sticky` sind abgelehnt: eine `4755`-Datei im Docroot ist
  eine Rechteausweitung, keine Reparatur. Ein Symlink wird abgelehnt, nicht
  verfolgt (sein Ziel gehört jemand anderem), und das Release-Wurzelverzeichnis
  bleibt unberührt.
* Das Web parst Oktal selbst (`644`, `0644`, `0o644`), damit ein Tippfehler
  (`abc`, `999`, `4755`) als `422` mit Begründung auf der Seite landet und den
  Daemon nie erreicht; der Daemon prüft dieselbe Grenze noch einmal
  (`files::MAX_MODE`), weil ein handgeschriebener Frame genau die Eingabe ist,
  auf die es ankommt.
* Audit `file_chmod` mit Pfad und angewandtem Modus (`assets/app.css 0644`).

**Fertig: der Binär-Upload.**

* Vier Operationen statt einer: `SiteFileUploadBegin { slug, path }`,
  `SiteFileUploadChunk { upload, data }`, `SiteFileUploadCommit { upload }`,
  `SiteFileUploadAbort { upload }`. `Begin` prüft Ziel und Jail **bevor** ein
  Byte gestaged wird: ein belegter Name oder ein Pfad aus dem Release kostet
  keine Übertragung.
* Staging liegt in `<root>/uploads` (`0700`, root) — dort kann weder `panelweb`
  noch nginx lesen. Beim Commit kopiert der Daemon in eine Scratch-Datei **im
  Zielverzeichnis**, setzt `0644` und den Eigentümer des Verzeichnisses und
  veröffentlicht mit `hard_link`: der Link legt die Datei an oder scheitert,
  aber er ersetzt nie eine Datei, die in der Zwischenzeit entstanden ist.
  `rename` würde genau das tun.
* Ein Upload überschreibt **nichts**. Der Editor schreibt, was im Textfeld
  steht; ein Upload zeigt den alten Inhalt nicht — also ist der zweite Upload
  eine Entscheidung (vorher löschen), kein Unfall.
* Das Web streamt `multipart/form-data` in 512-KiB-Blöcke
  (`UPLOAD_CHUNK_BYTES`), limitiert auf 64 MiB (`panel_system::files::MAX_UPLOAD_BYTES`,
  derselbe Wert wie `client_max_body_size` und `panel_ipc::MAX_UPLOAD_BYTES`)
  und bricht bei jedem Fehler ab (`SiteFileUploadAbort`). Ein geschlossener Tab
  hinterlässt damit höchstens eine Staging-Datei, die der nächste Start von
  `paneld` entfernt — nie eine halbe Datei im Docroot.
* Der Dateiname kommt aus `filename`; nur der Basisname wird verwendet
  (`C:\Bilder\logo.png` und `../../etc/passwd` werden zu `logo.png` bzw.
  `passwd`), `check_name` im Daemon prüft Länge und Zeichen erneut.
* Audit `file_upload` mit Pfad und Größe (nie Inhalt).
* Grenze, die bleibt: der Upload landet im **aktiven** Release. Ein neuer
  Deploy ersetzt ihn; was bleiben soll, gehört in die Quelle. Für ganze Bäume
  ist `Deploy` weiter der richtige Weg.


## Regeln für jeden Punkt

* **Erst grün, dann weiter.** Kein Punkt beginnt, bevor `cargo fmt --check`,
  `cargo clippy --workspace --all-targets -- -D warnings` und `cargo test
  --workspace` sauber sind. Ein Test, der nur auf einem Entwicklerrechner grün
  ist, ist kein Test.
* **Neue IPC-Felder tragen `#[serde(default)]`.** Ein älterer Daemon darf eine
  neue Seite nicht mit einem Fehler beantworten, sondern mit leeren Feldern.
* **Jede Schreiboperation ist idempotent** oder rücknehmbar: Datei über `…tmp` +
  `rename`, Vhost über `nginx -t` + Rollback, `sshd` über `sshd -t` + Rollback.
* **Deutsch in der Oberfläche, Englisch im Code.** Fremde Strings laufen durch
  `esc`; Zahlen, Pfade und Fehlermeldungen aus dem Daemon werden zitiert, nicht
  umformuliert.
* **Doku gehört zum Punkt.** `CHANGELOG.md`, `docs/ROADMAP.md` (Stand),
  `docs/WORKLOG.md` (Begründung) und — wenn ein Weg neu ist —
  `docs/ARCHITECTURE.md`. Ein Punkt ohne diese vier ist nicht fertig.
* **Keine Benutzerkonten, keine Secrets im Klartext** (`AGENTS.md`). Ein Test
  auf einer echten Maschine ist kein Sandkasten.

## Nicht in dieser Welle

* **Web-Terminal.** aaPanel hat eins; hier bleibt es draußen. Eine Root-Shell im
  Browser ist die größte Angriffsfläche, die ein Panel haben kann, und braucht
  JavaScript und WebSockets — beides schließt die Linie aus. `panelctl` ist der
  Ersatz: dieselben Operationen, auditierbar, ohne Shell im Browser.
* **ModSecurity/CRS als WAF-Regelwerk.** Ein fremdes Regelwerk als root ist
  nicht prüfbar und nicht rücknehmbar; Punkt 48 baut die Regeln, die man
  versteht.
* **App-Installer, der Fremdsoftware als root nachlädt.** Supply-Chain-Risiko;
  wenn Software, dann gepinnt und signiert aus dem eigenen APT-Repository.
* **Staging-Klon je Site.** Ein Klon braucht eine zweite Datenbank, einen
  zweiten Vhost und eine Sync-Richtung — das ist ein eigener Zuschnitt
  (Punkt 16), kein Häkchen.
* **Geo-Datenbank für Länder-Sperren.** Eine IP-Datenbank mit monatlichem
  Update ist ein eigener Abgleich mit eigener Fehlerquelle; ohne sie bleibt die
  Länder-Sperre weg statt halb zu funktionieren.

