# Release-Checkliste

## 0.4.10 · 17.12.2026

Auf AMD64 und ARM64 die Neuinstallation und das Upgrade von 0.4.9 prüfen.
Die Tests für Zertifikate prüfen Administratorrechte, CSRF, mehrere Kontakte
und die Übernahme der gespeicherten Adressen beim nächsten Seitenaufruf.

## 0.4.9 · 16.12.2026

Auf AMD64 und ARM64 die vier Projektlinks und ihre Farben im installierten Panel prüfen. Der öffentliche APT-Test prüft die Neuinstallation und das Upgrade von 0.4.8 einschließlich der bestehenden Konfiguration.

## 0.4.7 · 16.12.2026

Der Workflow „Managed apps“ prüft die Einrichtung der drei Apps und den Portwechsel auf AMD64 und ARM64. Die Testläufe verwenden Platzhalter für API-Schlüssel. Der APT-Test prüft die Neuinstallation und das Upgrade von 0.4.6 auf beiden Architekturen.

## 0.4.6 · 16.12.2026

Der Linux-Test prüft beide Logkanäle eines kurzlebigen Docker-Containers.
Der APT-Test aktualisiert auf beiden Architekturen von 0.4.5 auf 0.4.6.

## 0.4.5 · 16.12.2026

Die Paketjobs liefern `kodimans-panel-deb` (AMD64) und
`kodimans-panel-deb-arm64` (ARM64). Beide getesteten Pakete mit derselben
Version im APT-Repository und im GitHub-Release veröffentlichen. Die
gemeinsame Datei `SHA256SUMS` muss beide Paketnamen enthalten.
Anschließend den Workflow `test-published-apt.yml` auf beiden Architekturen
ausführen und die Aktualisierung von 0.4.4 prüfen.

## Frühere Versionen

> **0.4.4 ist veröffentlicht** (6.12.2026): ein reiner Doku-Schnitt ohne
> Codeänderung. Die `README.md` im ausgelieferten 0.4.3-`.deb` nannte im
> Roadmap-Abschnitt noch `0.4.2` als aktuellen Stand, weil der Nachzug damals
> erst nach dem Paketbau in den Baum kam; 0.4.4 baut denselben Code mit
> korrigierter Doku und belegt damit die Regel aus §4 („Was tatsächlich
> ausgeliefert wurde, war dieses Artefakt bisher nicht“) am Artefakt selbst:
> Tag-Lauf `47637755833` mit 11 von 11 grünen Jobs, `.deb` 11.700.732 Bytes
> (`ade1f697…`), `gh-pages` `ff97294` (27 Versionen), Lifecycle 0.4.3 → 0.4.4
> und `verify-vm.sh` 47 Checks auf der Test-VM.
>
> **0.4.3 ist der Stand davor** (6.12.2026): das Panel trägt sein Maskottchen im
> Kopf der Seitenleiste — eine PNG-Konstante im Binary (`include_bytes!` in
> `crates/panel-web/src/brand.rs`), ausgeliefert unter `/brand/icon.png` auch
> ohne Sitzung (`image/png`, `Cache-Control: private, max-age=86400`), darunter
> der Spendenlink zu Ko-fi; Tag-Lauf `47634813146` mit 11 von 11 grünen Jobs,
> `.deb` 11.699.852 Bytes (`c4c09c67…`), `gh-pages` `beeb4c4` (26 Versionen),
> auf der Test-VM `verify-vm.sh` 47 Checks ohne Fehler.
>
> **0.4.2 ist der Stand davor** (6.12.2026): die Betriebsvorlagen (nginx-Vhost,
> TLS-Vhost, fail2ban) liegen unter `/usr/share/kodimans-panel/examples` statt
> unter `/usr/share/doc`, das `postinst` zieht den alten Pfad beim Upgrade als
> relativen Symlink nach, und `paneld.service` verträgt fehlende
> `ReadWritePaths` (`-`-Präfix) — vorher brach der Erstlauf in jedem Basisimage
> mit „Vorlage fehlt“ ab, und `paneld` startete dort mit `226/NAMESPACE` nicht.
> Tag-Lauf `47629692778` mit 11 von 11 grünen Jobs, `.deb` 11.643.750 Bytes
> (`f735fed2…`), `gh-pages` `f41bd5a` (25 Versionen), Release seit 08:56:01 UTC.
> Belegt auf der Test-VM (Upgrade mit **gefülltem** `examples/`, `verify-vm.sh`
> 47 Checks, `smoke-test.sh` grün) und in einem `systemd`-Container mit
> `path-exclude=/usr/share/doc/*` (Erstlauf `install.sh --yes --mode http`,
> Exit 0, `paneld` active).
>
> **0.4.1 ist der Stand davor** (6.12.2026): die Ein-Befehl-Installation als
> Paket-Begleiter — [`../packaging/install.sh`](../packaging/install.sh) liegt
> im Repository (`https://kodiman1402.github.io/kodimans-panel-apt/install.sh`,
> bytegleich mit dem Tag), führt auf einem frischen Ubuntu 24.04 durch alle
> Entscheidungen und schreibt nichts ohne Bestätigung und nichts ohne Terminal;
> dazu `panelctl account password` mit Rückfrage vor dem Reset. Tag-Lauf
> `47623505902` mit 11 von 11 grünen Jobs, `.deb` 11.642.456 Bytes
> (`77a0e87b…`), `gh-pages` `bce8218` (24 Versionen), Release seit 07:41:39 UTC.
>
> **0.4.0 ist der Stand davor** (6.12.2026): Papierkorb für Dateien (14 Tage,
> Wiederherstellen), `rlimit`/OOM-Spalten auf `/system` und ein `apt purge`, der
> `/etc/paneld/ssl` stehen lässt, solange ein Vhost es nennt (Welle 26,
> [`CHANGELOG.md`](../CHANGELOG.md)). Tag-Lauf `47614653363` mit 10 von 10
> grünen Jobs, `.deb` 11.641.586 Bytes (`4d5abfed…`), `gh-pages` `e322434`
> (23 Versionen), Release seit 05:55:48 UTC. Auf der Test-VM `verify-vm.sh`
> 46 Checks, `verify-waves.sh` „all 11 measurement(s) passed“ und das neue
> [`../packaging/proxmox/acceptance-wave26.sh`](../packaging/proxmox/acceptance-wave26.sh)
> 41 Prüfungen ohne Fehlschlag; der Lifecycle `0.4.0 → 0.4.0+lifecycle.1` lief
> mit dem Zertifikatsteil durch. Die Einzelheiten stehen im Arbeitsprotokoll
> (`docs/WORKLOG.md`, nicht Teil des Exports).
>
> **0.3.9 ist der Stand davor** (6.12.2026): die Restore-Probe hielt jedes echte
> `tar`-Backup für einen Angriff (`clean_name` verbot jeden Verzeichniseintrag,
> also jedes von `panel-backup` erzeugte Archiv), jeder Start der Probe steht
> jetzt im Journal, und
> [`../packaging/proxmox/acceptance-wave18.sh`](../packaging/proxmox/acceptance-wave18.sh)
> fährt die Abnahme der Welle 18 — deren Handarbeitsschritte (busy, Alter,
> Knopf, `/audit`) sind am 6.12.2026 auf der VM gefahren. Die Abschnitte unten
> beschreiben den Weg dorthin und 0.3.8 als den Stand davor.

Rückblick auf **0.4.4** (6.12.2026: reine Doku — die mitgelieferte
`README.md` nennt wieder den veröffentlichten Stand, nachdem die 0.4.3 im Paket
noch `0.4.2` als aktuell auswies). Der Tag-Lauf `47637755833` ist mit **11 von
11 Jobs grün** (`rustfmt`, `clippy`, `msrv`, `secret scan (gitleaks)`,
`cargo audit`, `test`, `deb package + smoke test`, `upgrade + purge`,
`signed apt repository`, `installer`, `source tarball`). Das `.deb` ist das
CI-Artefakt des Tags: 11.700.732 Bytes, `ade1f697…` — bytegleich mit der Datei
auf der Release-Seite, im APT-Pool und in `dist/SHA256SUMS` (97 Bytes). Das
APT-Repository führt **27 Versionen**, zuletzt `0.4.4`, ausgeliefert als
`gh-pages`-Commit `ff97294` (`InRelease` vom 6.12.2026 10:23:54 UTC);
`verify-published.sh --version 0.4.4 --deb …` meldet `OK: published APT
repository verified` (Signatur, Fingerprint der Startseite, `Packages(.gz)`
gegen `InRelease`, Indexeintrag, Pool-Größe, SHA256, Byte-Gleichheit), und
`selftest.sh` prüfte den signierten Index auf der Test-VM (apt-get update,
Auflösung, abgelehnte Manipulation, abgelehnter fremder Schlüssel). `install.sh`
ist unverändert (`31e7a86f…`, 39.282 Bytes) und liegt bytegleich unter derselben
Adresse. Release „Kodimans Server Panel 0.4.4“ ist seit 10:31:15 UTC öffentlich
(`draft=false`, `make_latest`, kein Prerelease) mit vier Assets — Tarball
1.815.976 Bytes (`50d6be5e…`), dessen `.sha256`, `.deb` (`ade1f697…`) und
`SHA256SUMS`. Im Paket: `Version: 0.4.4`, alle drei Binaries melden `0.4.4`, die
README darin „Stand 0.4.4 (veröffentlicht: 0.4.4)“, im README kein
`](docs/`-Verweis mehr (der Bau schreibt ihn auf `OFFEN.md` um), und die
PNG-Signatur steckt weiter genau einmal in `usr/bin/panel-web`. Auf der Test-VM
holte `apt-get install kodimans-panel` die 0.4.4 aus dem eigenen Repository
(`apt-cache policy`: installiert = Kandidat = `0.4.4`); `nginx`, `paneld` und
`panel-web` sind `active`, `/healthz` meldet `0.4.4`, die README unter
`/usr/share/doc/kodimans-panel` trägt den neuen Stand,
`verify-vm.sh --require ufw,panel-backup.timer` gibt **47 Checks, 0 Fehler**,
`smoke-test.sh` endet mit `smoke test passed`, und `lifecycle-test.sh --upgrade`
fährt 0.4.3 → 0.4.4 über die laufende Installation (Vhost, Releases, `current`,
`panel.db` und Conffile unverändert), purged und adoptiert die Website danach
wieder. Davor **0.4.3** (6.12.2026: das Maskottchen im Kopf der
Seitenleiste — eine PNG-Konstante im Binary (`include_bytes!` in
`crates/panel-web/src/brand.rs`, 50.916 Bytes, 147 × 192 Pixel), ausgeliefert
unter `/brand/icon.png` mit `image/png`, `Cache-Control: private, max-age=86400`
und `X-Content-Type-Options: nosniff`; die Adresse steht auf Anmeldung, `/setup`,
Hinweisseite und als Favicon, also auch ohne Sitzung, darunter der Spendenlink zu
Ko-fi). Das APT-Repository führt **26 Versionen**, zuletzt `0.4.3`, ausgeliefert
als `gh-pages`-Commit `beeb4c4` (`InRelease` vom 6.12.2026 09:53:08 UTC, `.deb`
mit 11.699.852 Bytes, `c4c09c67…`); `verify-published.sh --version 0.4.3 --deb …`
meldet gegen die echte URL `OK: published APT repository verified` — Signatur,
Fingerprint der Startseite, `Packages(.gz)` gegen `InRelease`, Indexeintrag,
Pool-Größe und SHA256 sowie Byte-Gleichheit mit dem `.deb`. `install.sh` liegt
unter derselben Adresse und ist bytegleich mit `packaging/install.sh` aus dem Tag
(39.282 Bytes, `31e7a86f…`); auf der Test-VM lief er als
`install.sh --dry-run --yes --mode http --no-ufw` mit Exit 0 durch. Die Test-VM
hat 0.4.3 per `apt-get install kodimans-panel` aus dem eigenen Repository geholt
(`apt-cache policy`: installiert = Kandidat = `0.4.3`), `dpkg -s` meldet
`Version: 0.4.3`, `nginx`, `paneld` und `panel-web` sind `active`,
`/brand/icon.png` antwortet mit 200 und ist bytegleich zum Baum (`6ea043ae…`),
`/login` liefert 200, `smoke-test.sh` endet mit `smoke test passed`,
`verify-vm.sh --require ufw,panel-backup.timer` meldet **47 Checks, 0 Fehler**,
und `lifecycle-test.sh --upgrade` fährt 0.4.2 → 0.4.3 über die laufende
Installation (Vhost, Releases, `current`, `panel.db` und Conffile unverändert),
purged und adoptiert die Website danach wieder. Release „Kodimans Server Panel
0.4.3“ ist seit 09:56:03 UTC öffentlich (`draft=false`, `make_latest`, kein
Prerelease) mit vier Assets — Tarball 1.813.055 Bytes (`3617e12d…`), dessen
`.sha256`, `.deb` (`c4c09c67…`) und `SHA256SUMS` (97 Bytes, bytegleich mit
`dist/SHA256SUMS`). Das `.deb` ist das CI-Artefakt des Tags (Lauf `47634813146`,
Job `deb package + smoke test`); der Lauf ist mit **11 von 11 Jobs grün**
(`rustfmt`, `clippy`, `msrv`, `secret scan (gitleaks)`, `cargo audit`, `test`,
`deb package + smoke test`, `upgrade + purge`, `signed apt repository`,
`installer`, `source tarball`). Die `README.md` **im Paket** trug im
Roadmap-Abschnitt noch den Satz von 0.4.2; genau das holt 0.4.4 nach.

Davor **0.4.2** (6.12.2026: die Betriebsvorlagen liegen unter
`/usr/share/kodimans-panel/examples` statt unter `/usr/share/doc` — die
Basisimages blenden das Verzeichnis per `dpkg.cfg.d/excludes`
(`path-exclude=/usr/share/doc/*`) aus, dort kam das Paket ohne `examples/` an
und `install.sh` brach im Schritt „nginx-Vhost“ mit Exit 3 ab; `postinst` zieht
den alten Pfad beim Upgrade als relativen Symlink nach, und `paneld.service`
verträgt fehlende `ReadWritePaths`). Das APT-Repository führt **25 Versionen**,
zuletzt `0.4.2`, ausgeliefert als `gh-pages`-Commit `f41bd5a` (`InRelease` vom
6.12.2026 08:53:19 UTC, `.deb` mit 11.643.750 Bytes, `f735fed2…`);
`verify-published.sh --version 0.4.2 --deb …` meldet gegen die echte URL
`OK: published APT repository verified` — Signatur, Fingerprint der Startseite,
`Packages(.gz)` gegen `InRelease`, Indexeintrag, Pool-Größe und SHA256 sowie
Byte-Gleichheit mit dem `.deb`. `install.sh` liegt unter derselben Adresse und
ist bytegleich mit `packaging/install.sh` aus dem Tag (39.282 Bytes,
`31e7a86f…`). Die Test-VM hat es per `apt-get download` aus dem Repository
geholt (`apt-cache policy`: Kandidat `0.4.2`, Paket-Hash `f735fed2…` wie das
Release-Artefakt) und danach gemeldet: `apt-get install --reinstall` grün,
`dpkg-query` `0.4.2`, `paneld` `active`, `/usr/share/doc/kodimans-panel/examples`
der Symlink `-> ../../kodimans-panel/examples`, `smoke-test.sh` endet mit
`smoke test passed`, `verify-vm.sh --require ufw,panel-backup.timer` meldet
**47 Checks, 0 Fehler**. Vorher auf derselben VM das **Upgrade** von 0.4.1 mit
*gefülltem* `examples/` gemessen (leeres Verzeichnis geräumt, Symlink gesetzt,
Vorlagen im neuen Pfad) und im `systemd`-Container mit
`path-exclude=/usr/share/doc/*`, aber ohne `/etc/mysql`, der **Erstlauf**
(`install.sh --yes --mode http`): Exit 0, Vhost bytegleich zur Vorlage,
`nginx -t` grün, `/healthz` 200 — genau dieser Schritt scheiterte vorher. Nach
der Veröffentlichung lief derselbe Erstlauf in einem **frischen** Container
gegen die echte URL: `install.sh` mit SHA-256 `31e7a86f…` (= Tag), Exit 0,
Paket `f735fed2…` (= Release-Asset), `/healthz` 200 über Proxy und direkt,
offen bleibt daran nur die echte VM statt des Containers.
Release „Kodimans Server Panel 0.4.2“ ist seit 08:56:01 UTC öffentlich
(`draft=false`, `make_latest`, kein Prerelease) mit vier Assets — Tarball
1.753.203 Bytes (`89d2d693…`, 303 Einträge), dessen `.sha256`, `.deb`
(`f735fed2…`) und `SHA256SUMS` (97 Bytes). Das `.deb` ist das CI-Artefakt des
Tags (Lauf `47629692778`, Job `deb package + smoke test`); der Lauf ist mit
**11 von 11 Jobs grün** (`rustfmt`, `clippy`, `msrv`, `secret scan (gitleaks)`,
`cargo audit`, `test`, `deb package + smoke test`, `upgrade + purge`,
`signed apt repository`, `installer`, `source tarball`).

Davor **0.4.1** (6.12.2026: die Ein-Befehl-Installation als Paket-Begleiter —
`install.sh` im Repository, `panelctl account password` mit Rückfrage; davor
0.4.0 mit Welle 26: Papierkorb, Prozess-Limits, Purge-Fix; davor 0.3.9 mit dem
Fix an der Restore-Probe, der Startzeile im Journal und dem Abnahmeskript der
Welle 18). 24 Versionen im APT-Repository, zuletzt `0.4.1`, ausgeliefert als
`gh-pages`-Commit `bce8218` (`InRelease` vom 6.12.2026 07:39:27 UTC, `.deb` mit
11.642.456 Bytes, `77a0e87b…`);
`verify-published.sh --version 0.4.1 --deb …` meldet gegen die echte URL
`OK: published APT repository verified` — Signatur, Fingerprint der Startseite,
`Packages(.gz)` gegen `InRelease`, Indexeintrag, Pool-Größe und SHA256 sowie
Byte-Gleichheit mit dem `.deb`. `install.sh` liegt unter derselben Adresse und
ist bytegleich mit `packaging/install.sh` aus dem Tag (38.858 Bytes,
`1307b646…`). Die Test-VM hat es danach per `apt-get install kodimans-panel` aus
dem Repository geholt (`apt-cache policy`: Kandidat `0.4.1`, `dpkg-query`:
`0.4.1`); das Paket in ihrem apt-Cache trägt denselben SHA-256 wie das
Release-Artefakt, `verify-vm.sh` meldet **46 Checks, 0 Fehler**,
`verify-waves.sh` „all 11 measurement(s) passed“, und ein `--dry-run` des
Installers gegen die echte URL erkennt den vorhandenen, angepassten Vhost und
lässt ihn stehen. Release „Kodimans Server Panel 0.4.1“ ist seit 07:41:39 UTC
öffentlich (`draft=false`, `make_latest`, kein Prerelease) mit vier Assets —
Tarball 1.748.073 Bytes (`ad07fa44…`), dessen `.sha256`, `.deb` (`77a0e87b…`)
und `SHA256SUMS` (97 Bytes). Das `.deb` ist das CI-Artefakt des Tags (Lauf
`47623505902`, Job `deb package + smoke test`); der Lauf ist mit **11 von 11
Jobs grün** (`rustfmt`, `clippy`, `msrv`, `secret scan (gitleaks)`,
`cargo audit`, `test`, `deb package + smoke test`, `upgrade + purge`,
`signed apt repository`, `installer`, `source tarball`) — der erste Anlauf
(`47623370241`) war rot, weil `Cargo.toml` auf `0.4.1` stand, `Cargo.lock` aber
noch `0.4.0` trug: `cargo build --locked` verweigert das Nachziehen, und die
drei bauenden Jobs brachen nach Sekunden ab. Fix: `Cargo.lock` nachgezogen,
`main` gepusht, Tag neu gesetzt (der rote Lauf wurde beim Überschreiben des
Tags abgebrochen).

Davor **0.4.0** (6.12.2026, Welle 26 als Paket): 23 Versionen im
APT-Repository, `gh-pages`-Commit `e322434` (`InRelease` vom 6.12.2026
05:53:20 UTC, `.deb` mit 11.641.586 Bytes, `4d5abfed…`); `verify-published.sh
--version 0.4.0 --deb …` meldete gegen die echte URL `OK: published APT
repository verified`. Die Test-VM hat es damals per
`apt-get install --allow-downgrades --reinstall …=0.4.0` aus dem Repository
geholt (`apt-cache policy`: Kandidat `0.4.0`, `dpkg-query`: `0.4.0`; der
Lifecycle-Test hatte `0.4.0+lifecycle.1` hinterlassen, deshalb der Downgrade);
das Paket in ihrem apt-Cache trug denselben SHA-256 wie das Release-Artefakt,
`verify-vm.sh` meldete **46 Checks, 0 Fehler** und `verify-waves.sh` „all 11
measurement(s) passed“. Vorher auf derselben VM der Lifecycle
`0.4.0 → 0.4.0+lifecycle.1` mit dem Zertifikatsteil („`/etc/paneld/ssl`
survived the purge and nginx -t still loads it“); der Purge nahm dabei die
UI-Datenbank mit, sie kam anschließend aus der nächtlichen Kopie in
`/var/backups/kodimans-panel/` zurück. Release „Kodimans Server Panel 0.4.0“
ist seit 05:55:48 UTC
öffentlich (`draft=false`, `make_latest`, kein Prerelease) mit vier Assets —
Tarball 1.726.167 Bytes (`09dd86f8…`), dessen `.sha256`, `.deb` (`4d5abfed…`)
und `SHA256SUMS` (97 Bytes). Das `.deb` ist das CI-Artefakt des Tags (Lauf
`47614653363`, Job `deb package + smoke test`); der Lauf ist mit **10 von 10
Jobs grün** (`rustfmt`, `clippy`, `msrv`, `secret scan (gitleaks)`,
`cargo audit`, `test`, `deb package + smoke test`, `upgrade + purge`,
`signed apt repository`, `source tarball`). Vorher **0.3.9** (6.12.2026):
`gh-pages` `0ce14ef` mit 22 Versionen (`InRelease` 04:05:16 UTC, `.deb`
11.586.230 Bytes, `71581a12…`); dessen erster Tag-Lauf (`47604874625`) war rot,
weil shellcheck 0.9 im CI den `cleanup`-Rumpf des neuen Abnahmeskripts für
unerreichbar hält (SC2317), während 0.11 lokal nur die ungenutzte Funktion
meldet (SC2329) — beide Codes stehen seither in derselben `disable`-Zeile, der
Tag wurde nach dem Fix neu gesetzt (öffentlicher Stand `0b92e70`); der rote
Lauf ist am 6.12.2026 auf Wunsch des Betreibers gelöscht, weil er sich nicht
wiederholen lässt (siehe unten) und die Actions-Seite sonst den Tag falsch
darstellt — gültig ist `47605715632`. Die VM
meldete dazu `verify-vm.sh` 47 Checks und `verify-waves.sh` „all 9
measurement(s) passed“, das Release stand seit 04:07:06 UTC mit Tarball
1.702.474 Bytes (`a0bf5494…`). Vorher
**0.3.8** (5.12.2026: Wellen 24 und 25 als Paket —
„Datenbank anlegen“ fragt die Engine der **Site** statt der Seite, PostgreSQL
legt Rolle und Datenbank so an, dass ein zweiter Klick repariert statt mit 422
zu scheitern, und `paneld.service` bringt die fehlenden
`AmbientCapabilities=CAP_SETUID CAP_SETGID` mit, ohne die jede
PostgreSQL-Seite im Feld 422 antwortete). Das APT-Repository führt 21
Versionen, zuletzt `0.3.8`, ausgeliefert als `gh-pages`-Commit `daede03`
(`InRelease` vom 6.12.2026 02:16:01 UTC, `.deb` mit 11.583.934 Bytes,
`4b6910fe…`); `packaging/apt/selftest.sh` auf der VM endet mit
`OK: signed APT repository verified`, und `verify-published.sh --version 0.3.8
--deb …` meldet gegen die echte URL `OK: published APT repository verified` —
Signatur, Fingerprint der Startseite, `Packages(.gz)` gegen `InRelease`,
Indexeintrag, Pool-Größe und SHA256 sowie Byte-Gleichheit mit dem `.deb`. Die
Test-VM hat es danach per `apt-get install --reinstall` aus dem Repository
geholt (`apt-cache policy`: Kandidat `0.3.8`, `dpkg-query`: `0.3.8`); das
Paket in ihrem apt-Cache trägt denselben SHA-256 wie das Release-Artefakt, die
Unit meldet `AmbientCapabilities=cap_setgid cap_setuid`, und `verify-vm.sh`
meldet **46 Checks, 0 Fehler**. Release „Kodimans Server Panel 0.3.8“ ist seit
02:19:00 UTC öffentlich (`draft=false`, `make_latest`, kein Prerelease) mit vier
Assets — Tarball 1.695.008 Bytes (`93ece2a7…`), dessen `.sha256`, `.deb`
(`4b6910fe…`) und `SHA256SUMS` (97 Bytes). Das `.deb` ist das CI-Artefakt des
Tags (Lauf `47596876901`, Job `deb package + smoke test`); der Lauf ist mit
**10 von 10 Jobs grün** (`rustfmt`, `clippy`, `msrv`,
`secret scan (gitleaks)`, `cargo audit`, `test`, `deb package + smoke test`,
`upgrade + purge`, `signed apt repository`, `source tarball`). Vorher **0.3.7**
(5.12.2026: das README im `.deb` verweist
nicht mehr auf Handbücher, die es dort nicht gibt — `build-deb.sh` schreibt
die `docs/`-Verweise beim Stagen zu Code-Text um und bricht ab, wenn einer
übrig bleibt; daneben zwei Korrekturen aus der zweiten Durchsicht, ein
wanderndes `# target:` in System-Cronjobs und eine Obergrenze für offene
Uploads). Das APT-Repository führt 20 Versionen, zuletzt `0.3.7`, ausgeliefert
als `gh-pages`-Commit `50db41a` und von außen geprüft (Index mit 20 Paketen,
`InRelease` vom 5.12.2026 13:07:20 UTC mit `Good signature` gegen die
ausgelieferte `kodimans-panel-archive.asc`, `.deb` mit 10.834.088 Bytes,
`c80ac6f6…`); `packaging/apt/selftest.sh` auf der VM endet mit
`OK: signed APT repository verified`, und `verify-published.sh --version 0.3.7
--deb …` meldet gegen die echte URL `OK: published APT repository
verified` — Signatur, Fingerprint der Startseite, `Packages(.gz)` gegen
`InRelease`, Indexeintrag, Pool-Größe und SHA256 sowie Byte-Gleichheit mit dem
`.deb`. Die Test-VM hat es danach per `apt-get install --reinstall` aus dem
Repository geholt (`apt-cache policy`: Kandidat `0.3.7`, `dpkg-query`: `0.3.7`);
im installierten `/usr/share/doc/kodimans-panel/README.md` findet
`grep -c '](docs/'` **0** Treffer, während der Arbeitsbaum weiter verlinkt;
`packaging/proxmox/verify-vm.sh` meldete danach **46 Checks, 0 Fehler** (als
`sudo -n` aus dem Hintergrund — `sudo -v` scheitert ohne Terminal, obwohl die
VM `NOPASSWD: ALL` erlaubt). Release „Kodimans Server Panel 0.3.7“ ist
seit 13:13:51 UTC öffentlich (`draft=false`, `make_latest`, kein Prerelease)
mit vier Assets — Tarball 1.457.647 Bytes (`8a661872…`, 279 Einträge unter
`kodimans-panel-0.3.7/`), dessen `.sha256`, `.deb` (`c80ac6f6…`) und
`SHA256SUMS` (191 Bytes). Das `.deb` ist das CI-Artefakt des Tags (Job
`deb package + smoke test`, Lauf `47522809152`) und damit byte-identisch mit dem
im Pool liegenden; der Lauf meldete beim Stagen
`==> README: 17 links to docs/ rewritten for the package`, und das ist der
eigentliche Nachweis für den Umbau. Der CI-Lauf zum Tag ist vollständig
grün — 10 von 10 Jobs (`rustfmt`, `clippy`, `msrv`,
`secret scan (gitleaks)`, `cargo audit`, `test`, `deb package + smoke test`,
`upgrade + purge`, `signed apt repository`, `source tarball`).
Vorher **0.3.6** (5.12.2026: der Upload ist im Panel erreichbar — eine eigene
Seite `/files` mit Menüpunkt, bis zu 20 Dateien je Vorgang; Anlass war die
Rückmeldung „ich finde im Panel keine Möglichkeit, Dateien hochzuladen“).
Damals führte das Repository 19 Versionen, zuletzt `0.3.6`, ausgeliefert als
`gh-pages`-Commit `f02c8f5` (`InRelease` vom 5.12.2026 08:36:49 UTC, `.deb` mit
10.837.922 Bytes, `679f6fed…`); `selftest.sh` meldete auf der VM sein `OK`,
`verify-published.sh` gegen die echte URL ebenfalls, und die Test-VM holte das
Paket per `apt-get install --reinstall` (`apt-cache policy`: `*** 0.3.6 500`),
danach meldete `vm-verify.sh` 46 Checks ohne Fehler. Release „Kodimans Server
Panel 0.3.6“ war seit 08:38:58 UTC öffentlich (`draft=false`, `make_latest`,
kein Prerelease) mit vier Assets — Tarball 1.450.915 Bytes (`068da237…`,
278 Einträge), dessen `.sha256`, `.deb` (`679f6fed…`) und `SHA256SUMS`; der
CI-Lauf `47499587448` war mit 11 von 11 Jobs grün.
Vorher **0.3.5** (5.12.2026: PHP-Erweiterungen laufen in einer transienten
systemd-Unit, weil `paneld` mit `ProtectSystem=strict` und `NoNewPrivileges`
selbst nicht nach `/usr` schreiben kann; der erste Lauf auf der Test-VM —
`php8.3-gd` über `/php` — ist der Nachweis). Damals führte das Repository
18 Versionen, zuletzt `0.3.5`, ausgeliefert als `gh-pages`-Commit `ea8c0e2`
(`InRelease` vom 5.12.2026 07:25:29 UTC, `.deb` mit 10.827.294 Bytes,
`caf484a7…`); `selftest.sh` meldete 54 Prüfungen ohne Fehler, `verify-published.sh`
sein `OK`. Release „Kodimans Server Panel 0.3.5“
ist seit 07:28 UTC öffentlich (`draft=false`, kein Prerelease) mit vier Assets —
Tarball 1.438.717 Bytes (`cfdb433e…`, 278 Einträge unter
`kodimans-panel-0.3.5/`), dessen `.sha256`, `.deb` (`caf484a7…`) und
`SHA256SUMS` (191 Bytes). Das `.deb` war wie bei 0.3.4 das CI-Artefakt des Tags
(Job `deb package + smoke test`) und damit byte-identisch mit dem im Pool
liegenden. Die drei Installationsjobs (`.deb`, `upgrade + purge`,
`apt repository`) laufen seit jenem Tag nur noch auf Tags und von Hand: drei
Ubuntu-Maschinen mit echtem apt sind für einen Doku-Push zu teuer.
Vorher **0.3.4** (3.12.2026: Nachschnitt ohne Codeänderung — das 0.3.3-Paket
trug in `/usr/share/doc/kodimans-panel/README.md` noch „Der aktuelle Stand ist
0.3.2“, weil die Test-VM vor dem Doku-Nachzug gebaut hatte; `gh-pages`-Commit
`e326293`, 17 Versionen, `.deb` 10.401.650 Bytes `87376482…`, Tarball 1.261.100
Bytes `956ba0b6…` mit 261 Einträgen, `shasum -a 256 -c SHA256SUMS` von außen
`OK`).
Davor `v0.3.3` (3.12.2026: die Startseite des
APT-Repositorys entsteht beim Bauen aus `packaging/apt/index.html`, im `.deb` neu
`/usr/share/doc/kodimans-panel/`; Release-`.deb` `7df1f39b…` gegen CI-Artefakt
`5915c716…` — daraus folgt der 0.3.4-Schnitt), `v0.3.2` (reiner Test- und
Werkzeug-Patch — der Hotlink-Test maß nach einem nginx-Reload eine Antwort, die
noch ein alter Worker gab, und `shellcheck` 0.9 meldete `SC2015` in
`acceptance-web.sh`; öffentliches Repository `e9110a5`), `v0.3.1` (3.12.2026,
`ReadWritePaths` der Unit kannte `/etc/ssh` nicht, jedes Speichern auf
`/security/ssh` antwortete `422`; davor `0.3.0` vom selben Tag) und `v0.1.15`
(1. Dezember 2026); die Tags `v0.2.1` (`fe18d9f`) und `v0.2.2` (`cb0812f`) liegen
im öffentlichen Repository ohne eigene Release-Seite.
Öffentlich wird je Release der Stand im Repository
`Kodiman1402/kodimans-panel` abgelegt, getaggt als `v0.3.8` — der Commit
`ff3f9da` (Autor, Committer und Tagger geprüft: `Kodiman Himself
<Kodiman1402@users.noreply.github.com>`; ein Klon unter dem Tag trägt 259
Dateien, ohne `AGENTS.md` und ohne `docs/WORKLOG.md`). Commit und Tag brauchen
**kein** `gh`, nur die Git-Credentials; `gh` ist erst für die Notizen, die Assets
und das Veröffentlichen des Drafts nötig — und seit 0.3.4 auch, um das
CI-Artefakt des Tags zu holen (`gh run download <id> -n kodimans-panel-deb`), das
an die Stelle von `build-deb.sh` tritt. Entwicklungshistorie und Betriebstagebuch
bleiben im internen Repository. Doku-Commits auf dem öffentlichen `main` über dem
Tag korrigieren nur den ausgelieferten Text; der Tag selbst bleibt stehen, damit
Tag und Tarball unverändert bleiben (bei 0.3.4 war das `878c601`, bei 0.3.5
`a78f7ad`, bei 0.3.6 der Commit mit dieser Checkliste; 0.3.8 bekam seinen
Release-Absatz in einem Doku-Commit über dem Tag `ff3f9da`).
Das `.deb` liegt im
signierten APT-Repository
(`https://kodiman1402.github.io/kodimans-panel-apt`, Fingerprint
`84E59B6FC4ABC13A66E6877638D2F1971AF657DF`), das Quell-Tarball samt SHA-256 an
der Release-Seite. Diese Liste ist die Reihenfolge, in der aus dem Arbeitsstand
ein Release wird.

## 1. Vor der ersten Veröffentlichung

* [x] `repository` in `Cargo.toml` (`[workspace.package]`) gesetzt und in allen
      sechs Crates über `repository.workspace = true` geerbt. `homepage` fehlt
      bewusst: ohne Projektseite zeigen crates.io und GitHub ohnehin auf
      `repository`, und Cargo warnt, wenn beide identisch sind
      (`redundant_homepage`). Sobald es eine Projektseite gibt, `homepage` im
      Workspace ergänzen — dann reicht eine Zeile für alle Crates.
* [x] `Maintainer:` in `packaging/debian/control.in` gesetzt
      (`Kodiman Himself <Kodiman1402@users.noreply.github.com>` — Name wie im
      Git-Autor, die Adresse ist eine GitHub-Kennung ohne Postfach, siehe
      `docs/SECURITY.md`).
* [x] `docs/SECURITY.md`: Meldeweg eingetragen — GitHub Security Advisories als
      privater Weg, Issues für unkritische Befunde.
* [x] GitHub: *Settings → Code security → Private vulnerability reporting*
      aktiviert (1.12.2026, im öffentlichen Repository). Der `PUT`-Aufruf
      `PUT /repos/<owner>/<repo>/private-vulnerability-reporting` mit dem
      hinterlegten Token funktionierte diesmal und antwortet mit `204`;
      `GET` bestätigt `{"enabled": true}`. Der Weg über die Weboberfläche
      bleibt gleichwertig.
* [x] `CHANGELOG.md`: Vergleichslinks ergänzen, sobald Tag und URL stehen
      (`[0.1.14]` zeigt auf `compare/v0.1.13...v0.1.14`, seit dem Tag gesetzt).
* [x] `LICENSE-MIT` / `LICENSE-APACHE`: Copyright-Inhaber bleibt
      „Kodimans Server Panel contributors“ und passt zu `authors` in
      `Cargo.toml`.

## 2. Prüfen

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
shellcheck packaging/*.sh packaging/apt/*.sh packaging/proxmox/*.sh packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm packaging/bin/panel-backup packaging/bin/panel-cert-check
cargo audit
```

CI (`.github/workflows/ci.yml`) macht dasselbe auf `ubuntu-24.04`, inklusive
Paketbau, `systemd-analyze verify`, Installation und Smoke-Test. Ein eigener Job
(`lifecycle`) prüft danach Upgrade und `apt purge` mit
`packaging/lifecycle-test.sh` gegen ein zweites `.deb` mit höherer Version. Der
Job `apt-repo` baut mit einem Wegwerf-Schlüssel ein signiertes Repository, prüft
zuerst `build-repo-test.sh` (Metadaten ohne apt) und `new-key.sh` (sign-only) und
lässt dann `packaging/apt/selftest.sh` prüfen, dass apt es akzeptiert und eine
Manipulation ablehnt — einmal mit Dummy-Paketen (zwei Versionen), einmal mit dem
echten `.deb`.

Scheitern dagegen *alle* Jobs nach drei Sekunden mit der Annotation „The job
was not started because recent account payments have failed or your spending
limit needs to be increased“, ist der Code in Ordnung: Das interne Repository
`kodimans-panel-archive` ist privat, und dessen Actions-Minuten sind ein
Kontingent (3.12.2026 erschöpft). Öffentliche Repositories — `kodimans-panel`
und `kodimans-panel-apt` — verbrauchen keins; dort läuft dieselbe Pipeline
weiter, und der Spiegel enthält denselben Baum. Vor der Fehlersuche im Code
also erst `gh run view <id>` samt Annotation lesen.

Was der Mac nicht sieht: `#[cfg(target_os = "linux")]`-Zweige werden auf macOS
wegkonfiguriert und dort nie kompiliert. Genau so blieb `libc::tzset` in
`panel-web` seit Welle 2 unbemerkt — die libc-Crate deklariert `tzset` nur für
Windows, und erst der Paketbau in der Test-VM (2.12.2026) brach mit `E0425` ab.

Ein Ersatz auf der Workstation ist nur ein halber:

```bash
rustup target add x86_64-unknown-linux-gnu
cargo check --workspace --target x86_64-unknown-linux-gnu   # scheitert hier an ring
```

`cargo check` linkt nicht, muss aber die `build.rs`-Skripte laufen lassen, und
`ring` übersetzt dabei C-Code: ohne `x86_64-linux-gnu-gcc` (Cross-Toolchain oder
Linux-Container; auf der Workstation ist beides nicht installiert) endet der
Lauf mit `ToolNotFound`, bevor der eigene Code geprüft wird. Der Schritt unten
auf einem Ubuntu bleibt deshalb Pflicht, nicht Kür.

## 3. Paket bauen und gegenprüfen

```bash
./packaging/build-deb.sh
deb=$(ls -t dist/kodimans-panel_*.deb | head -1)   # neuestes Paket
dpkg-deb --info "$deb"
dpkg-deb --contents "$deb"
```

`<version>`/`<arch>` sind in allen Handbüchern Platzhalter: in einer kopierten
Zeile liest die Shell `<` als Umleitung (`-bash: version: No such file or
directory`), deshalb holen die Befehle den Dateinamen per `ls -t … | head -1`.

Kontrollpunkte: `./usr/bin/{paneld,panel-web,panelctl}`, die beiden
Dienst-Units unter `/usr/lib/systemd/system` und die Helfer
`panel-backup`, `panel-cert-check` und `kodimans-ddns` unter
`/usr/lib/kodimans-panel/`, `sysusers.d`, `conffiles` enthält
`/etc/kodimans/panel.toml`, `Depends: nginx, git, openssl, systemd, adduser`.

Dazu kommt ein Punkt, der beim Bauen geprüft wird statt beim Hinsehen: die
`README.md` im Paket verweist auf kein Handbuch, das dort fehlt. Die Handbücher
liegen flach unter `/usr/share/doc/kodimans-panel/` (`OFFEN.md`,
`INSTALL-UBUNTU.md`, `ARCHITECTURE.md`, `SECURITY.md`, `CHANGELOG.md`,
Lizenzen), `ROADMAP.md`, `RELEASE.md`, `FUNKTIONEN.md`, `PLAN-WELLE-*` und
`ABNAHME-*` kommen bewusst nicht mit — `build-deb.sh` schreibt die
entsprechenden Verweise beim Stagen zu Code-Text um und bricht ab, wenn einer
übrig bleibt. Nachprüfen:

```bash
deb=$(ls -t dist/kodimans-panel_*.deb | head -1)
dpkg-deb --fsys-tarfile "$deb" | tar -xO ./usr/share/doc/kodimans-panel/README.md | grep -c '](docs/'   # 0
```

Mit der entlasteten README (0.3.6) kam die Funktionsliste als Link dazu, obwohl
das Paket die Datei nicht enthält; sechs solche Verweise (ROADMAP, RELEASE,
PLAN-WELLE-8/10, beide `ABNAHME-*`) waren es schon vorher. Die Handbücher
mitzuliefern wurde verworfen: ~0,5 MB in jedem `.deb`, das nur die Links bedient.

Smoke-Test auf einem frischen Ubuntu 24.04 (VM oder Container mit systemd):

```bash
sudo dpkg -i dist/kodimans-panel_*.deb
sudo ./packaging/smoke-test.sh
```

Danach der Lifecycle-Test: er installiert ein zweites `.deb` mit höherer
Version über die laufende Installation (Vhost, Releases, `current`, `panel.db`
und Conffile müssen unverändert bleiben), purged anschließend das Paket und
verlangt, dass `/var/www` und `/etc/nginx` unangetastet sind, die Website weiter
ausgeliefert wird und ein Reinstall die Site samt Historie wieder aufnimmt.
Das gilt auch für eine Site **mit** Panel-TLS: nennt ein Vhost noch
`/etc/paneld/ssl`, lässt `postrm` genau dieses Verzeichnis stehen und sagt es
auf stderr — ohne die Dateien scheiterte `nginx -t` an „cannot load
certificate“, die Website stünde. Zurück bleiben die Zertifikate als Altlast;
sie gehören von Hand gelöscht (`rm -rf /etc/paneld`), sobald der Vhost sie
nicht mehr nennt. Der Test baut den Fall mit einem selbstsignierten Zertifikat
auf und prüft nach dem Purge `nginx -t` (es lädt das Zertifikat), den Verbleib
der Datei und die Warnung im apt-Protokoll; ohne `openssl` überspringt er ihn
mit einem Hinweis.

Er vergleicht die Versionen mit `dpkg --compare-versions` und verweigert
gleiche Versionen als Reinstall — auf der VM muss also die **0.1.14 schon
installiert** (und smoke-getestet) sein, wenn 0.1.15 darüberläuft. Der Lauf
endet nach `purge` und Reinstall mit einer frischen 0.1.15-Installation; dort
prüft `smoke-test.sh` den neuen Schritt `cron wiring`.

```bash
./packaging/build-deb.sh                     # Version kommt aus Cargo.toml
sudo ./packaging/lifecycle-test.sh --upgrade dist/kodimans-panel_0.1.15_amd64.deb
```

Manuell zusätzlich: Setup-Wizard, Site anlegen, Site bearbeiten (Name ändern →
gleicher Slug, `?ok=updated`), Logs ansehen (Access/Fehler umschalten, `missing`
bei einer Site ohne Request), `panelctl account list`, `panelctl account
password` gegen eine Wegwerf-DB (Anmeldung danach, alte Sitzung abgelehnt),
ZIP-Deploy, Git-Deploy mit Webhook (202), ein privates Repository per Token
(`panelctl deploy git … --token-file`, danach Feld leeren und erneut ziehen:
das gespeicherte Token muss weiter greifen), ein Repo mit Submodul (zwei Ebenen:
`panelctl git key <slug>` → Public Key bei der Forge, `panelctl git trust
<host>`, dann `ssh://…` als Quelle — ohne beides muss das Formular den fehlenden
Schritt nennen),
Rollback, Release löschen, Token-Rotation (alter Webhook → 404),
`systemd-analyze security paneld.service`.

Drei dieser Wege brauchen nur eine angemeldete Sitzung und keine Hand:
`packaging/proxmox/acceptance-web.sh` meldet sich wie ein Browser an (CSRF-Cookie
plus Formularfeld) und spielt Registry-Login/-Logout, die
Daemon-Einstellungen (ungültige Größe → 422; unveränderte Werte → `ok=unchanged`
und kein Neustart) und die Firewall-Regel ohne Port (ohne Quelle → 422; mit
Quelle → anlegen und wieder löschen). Das Passwort kommt aus einer Datei mit
`0600` und steht nie in der Prozessliste:

```bash
sudo ./packaging/proxmox/acceptance-web.sh \
  --password-file /root/.panel-test-pw --user Kodiman --firewall
```

Und einmal neu starten: `qm reboot <vmid>` auf dem Proxmox-Host, danach
`sudo ./packaging/proxmox/verify-vm.sh --require ufw,panel-backup.timer`.
Damit ist belegt, dass alle Units von selbst `enabled`+`active` zurückkommen und
die UI auf Port 80 antwortet — der einzige Punkt, den weder CI noch Smoke-Test
abdecken, weil beide auf einem laufenden System testen.

Zwei Dinge, an denen `verify-vm.sh` hängt, wenn die VM gerade einen
`lifecycle-test.sh` hinter sich hat: `setup` muss `true` sein (sonst antwortet
`/login` mit `303` statt `200` — der Einrichtungsassistent ist beim `purge`
verschwunden), und `panel-backup.timer`/`kodimans-ddns.timer` müssen auch
*laufen*, nicht nur `enabled` sein: ein früheres `systemctl stop` überlebt eine
Neuinstallation, und `--require` will `active`, nicht `enabled`.

Für diese Handarbeit auf einer echten VM (statt Container) gibt es
[`../packaging/proxmox/README.md`](../packaging/proxmox/README.md): `create-vm.sh`
legt eine Ubuntu-24.04-VM an, `push-and-test.sh` installiert das Paket (oder
baut es in der VM, wenn die Workstation arm64 ist) und fährt den Smoke-Test,
optional mit Snapshot und Rollback bei Fehlschlag. Vor einem Release ist das
der Gegencheck zu CI, weil dort nur der Runner-Kernel getestet wird.

## 3b. APT-Repository signieren und veröffentlichen

Das `.deb` allein ist ein Download; damit `apt-get install kodimans-panel`
funktioniert, braucht es einen signierten Index daneben. `packaging/apt/` macht
das ohne `aptly`/`reprepro`, mit `dpkg-scanpackages` und `gpg`.

Einmalig, auf der Release-Maschine (nicht in CI, nicht im Checkout):

```bash
./packaging/apt/new-key.sh --home /root/.gnupg/panel-archive \
  --passphrase-file /root/.panel-archive.pass
```

Das Skript legt einen Signatur-Schlüssel (ed25519, `sign`-Only, kein
Encrypt-Subkey) in einem eigenen `GNUPGHOME` mit `0700` an, exportiert den
öffentlichen Teil als `kodimans-panel-archive.asc` und verweigert den zweiten
Lauf, wenn schon ein Schlüssel existiert. Fingerprint notieren,
`/root/.panel-archive.pass` und ein Backup des Homes getrennt vom Server
aufbewahren: ohne den Schlüssel ist kein `apt-get update` mehr möglich, ein
verlorener Schlüssel bedeutet für alle Clients einen Key-Wechsel von Hand
(`deb [signed-by=…]` anpassen).

Der Schlüssel läuft nach drei Jahren ab (`--expire 3y`). Abgelaufen ist er für
apt so gut wie nicht vorhanden: jedes `apt-get update` scheitert, bis die Clients
einen neuen Schlüssel importiert haben. Rechtzeitig verlängern — derselbe
Fingerprint, kein Client muss etwas tun:

```bash
gpg --homedir /root/.gnupg/panel-archive --quick-set-expire <fingerprint> 3y
APT_GPG_HOME=/root/.gnupg/panel-archive APT_GPG_KEY=<fingerprint> \
  ./packaging/apt/build-repo.sh --export-key
```

Danach die neue `kodimans-panel-archive.asc` mit ausliefern.

**Stand des Archivschlüssels (30.11.2026).** Fingerprint
`84E59B6FC4ABC13A66E6877638D2F1971AF657DF`, gültig bis 30.11.2029, Keyring
unter `~/.gnupg/kodimans-panel-archive` (`0700`, nur der Signaturschlüssel).
Der private Teil ist **passphrasegeschützt**, die Passphrase liegt in
`~/.panel-archive.pass` (`0600`) und `build-repo.sh` bekommt sie über
`APT_GPG_PASSPHRASE_FILE`; ohne sie bricht das Signieren ab, statt ein
unsigniertes Repository zu hinterlassen. Verschlüsseltes Backup des Keyrings:
`dist/kodimans-panel-archive-key-20261130.tar.gz.gpg` (AES-256, dieselbe
Passphrase) — das gehört an einen zweiten Ort, getrennt vom Rechner, auf dem
signiert wird, und ohne die Passphrase ist es wertlos, also nicht daneben
ablegen.

Ein Vorläufer ohne Passphrase lag unter
`~/.gnupg/kodimans-panel-archive.prepassphrase-20261130`. Er hat nie einen
Client erreicht und ist gelöscht, seit das Repository unter der festen Adresse
steht; das passphrasegeschützte Backup bleibt der einzige Zweitschlüssel.
Ein Passphraseschutz lässt sich notfalls nachträglich setzen
(`gpg --homedir … --passwd`), ohne den Fingerprint zu ändern — nach dem ersten
Client ist ein *Schlüsselwechsel* dagegen Handarbeit auf jeder Maschine, weil
dort `signed-by=` auf die importierte Datei zeigt und apt `NO_PUBKEY` meldet.

Pro Release:

```bash
# 1. Tag pushen. Die CI baut das .deb im Job `deb package + smoke test`;
#    dieses Artefakt ist das Paket, das ausgeliefert wird.
gh run download <run-id> -n kodimans-panel-deb -D /tmp/deb
cp /tmp/deb/kodimans-panel_<version>_amd64.deb dist/
# 2. Repository bauen und signieren — auf der Maschine mit dem Archivschlüssel.
./packaging/apt/build-repo-test.sh          # Metadaten, ohne apt und ohne gpg
APT_GPG_HOME=~/.gnupg/kodimans-panel-archive \
APT_GPG_KEY=<fingerprint> \
APT_GPG_PASSPHRASE_FILE=~/.panel-archive.pass \
  ./packaging/apt/build-repo.sh --export-key --deb dist/kodimans-panel_<version>_amd64.deb
# 3. Signatur inhaltlich prüfen — braucht apt, also auf der Test-VM.
#    Diese Zeilen laufen auf der Release-Maschine: hinüberlegen, dann drüben
#    starten. Es muss das ganze packaging/ sein (build-repo.sh kopiert seine
#    index.html), und der Zugang läuft über den Schlüssel.
ssh kodiman@<vm> 'mkdir -p /tmp/st'
scp -r packaging kodiman@<vm>:/tmp/st
scp dist/kodimans-panel_<version>_amd64.deb kodiman@<vm>:/tmp/
ssh kodiman@<vm> \
  'cd /tmp/st && bash packaging/apt/selftest.sh --deb /tmp/kodimans-panel_<version>_amd64.deb'
# 4. Veröffentlichen (Abschnitt „GitHub Pages als Ablage“), dann die echte URL
#    prüfen — ohne apt, also hier auf der Release-Maschine.
./packaging/apt/verify-published.sh \
  --url https://kodiman1402.github.io/kodimans-panel-apt \
  --version <version> --deb dist/kodimans-panel_<version>_amd64.deb
```

`build-deb.sh` läuft nur noch, wenn bewusst lokal gebaut wird (Test-VM,
Fehlersuche) — was veröffentlicht wird, kommt aus der CI und hat dort den
Smoke-Test bestanden. Bis 0.3.3 war die Reihenfolge umgekehrt (erst Paket, dann
Tag), und genau daran hing der Fehler im 0.3.3-Paket.

Die Pfade im Block gehören zur Release-Maschine, also zu dem Rechner, auf dem der
Archivschlüssel liegt — hier der Mac (`~/.gnupg/kodimans-panel-archive`,
`~/.panel-archive.pass`). Auf der Test-VM existiert beides nicht: sie ist für
Schritt 3 zuständig (`selftest.sh` braucht `apt-get`, verträgt kein `sudo`), das
Signieren bleibt auf der Maschine mit dem Schlüssel, das `.deb` wandert per
`scp` dorthin. Schritt 4 läuft umgekehrt nur auf der Release-Maschine: die VM
hat zwar apt, aber `verify-published.sh` braucht es nicht — und der Mac hat den
Schlüssel, gegen den geprüft wird.

`<vm>` steht für `benutzer@host` der Test-VM (Beispiel
`kodiman@203.0.113.120`); die spitzen Klammern sind Platzhalter und gehören nicht
in den Befehl — in bash würde `<vm>` sonst als Datei-Umleitung gelesen
(`-bash: vm: No such file or directory`), und ein Aufruf wie
`./packaging/apt/selftest.sh` scheitert auf der VM, weil dort kein Arbeitsbaum
liegt.

Für Schritt 3 wandert das **ganze** `packaging/`-Verzeichnis mit, nicht nur
`selftest.sh` und `build-repo.sh`: `build-repo.sh` holt seine Vorlage
`index.html` aus dem eigenen Verzeichnis und bricht ohne sie mit `missing
template: …/index.html` ab (die Landing-Page gehört zum veröffentlichten
Wurzelverzeichnis). Der Zugang zur VM läuft über den hinterlegten Schlüssel
(`ssh -i ~/.ssh/panel-test-ssh`), nicht über ein Passwort.

`build-repo.sh` kopiert jedes übergebene `.deb` in `pool/main/<prefix>/<name>/`
(`lib*` → vier Zeichen, sonst der erste Buchstabe, wie Debian), indiziert den
**ganzen** Pool mit `--multiversion` — alte Versionen bleiben drin, damit ein
Rollback per `=version` geht — und schreibt `dists/stable/Release` mit
`SHA256`-Sektion, `Release.gpg` und `InRelease`. Direkt danach prüft es die
eigene Signatur (`gpg --verify`) und bricht ab, wenn sie nicht stimmt; ein halb
signiertes Repository wird so nie veröffentlicht. `Date:` ist die einzige Zeile,
die sich bei gleichem Inhalt ändert — Reproduzierbarkeit ist hier kein Ziel, die
Signatur soll den Stand zertifizieren.

`selftest.sh --deb …` läuft **ohne** `sudo`: als root warnt apt über den
unsandbaren Download (`_apt` darf das temporäre Verzeichnis nicht lesen), und
der Test wertet jede Warnung als Fehler.

Nach dem Hochladen prüft `verify-published.sh` die **veröffentlichte** URL:

```bash
./packaging/apt/verify-published.sh \
  --url https://kodiman1402.github.io/kodimans-panel-apt \
  --version <version> --deb dist/kodimans-panel_<version>_amd64.deb
```

Es braucht kein apt und kein `sudo` (curl, `gpgv`, gzip) und ist damit der
einzige Test, der auf der Release-Maschine selbst läuft: `InRelease` gegen den
Schlüssel, den die Seite ausliefert, der Fingerprint der Startseite gegen die
Signatur, `Packages(.gz)` gegen die Hashes in `InRelease`, der Indexeintrag der
Version, Größe und SHA256 der Pool-Datei — und mit `--deb` der Byte-Vergleich
mit dem gebauten Paket. `selftest.sh` kann das nicht leisten: es baut das Repo
selbst und zeigt apt per `file://` darauf, sieht also nie, was der Webserver
ausliefert. Die fehlende `index.html` in 0.3.3 war genau so ein Fall.

Veröffentlichen heißt: den Inhalt von `dist/apt/` so ausliefern, dass
`https://<domain>/dists/stable/InRelease` erreichbar ist (Webserver, Bucket/CDN,
rsync — egal). Aktuell liegt er unter
`https://kodiman1402.github.io/kodimans-panel-apt`; der Aufbau darunter
(`dists/`, `pool/`) ist bei jeder Ablage gleich. Vor dem Hochladen
`selftest.sh` laufen lassen: es
baut das Repo mit einem Wegwerf-Schlüssel nach, prüft mit einem isolierten
`apt-get update`, dass die übergebenen Versionen auflösbar sind, und verlangt,
dass ein manipuliertes `Packages.gz` und eine Signatur mit fremdem Schlüssel
abgelehnt werden. Das ist der einzige Test, der die Signatur *inhaltlich* prüft,
bevor sie veröffentlicht ist — `verify-published.sh` tut dasselbe danach, mit
dem echten Schlüssel und über HTTP.

Danach am Client einmalig:

```bash
curl -fsSL https://kodiman1402.github.io/kodimans-panel-apt/kodimans-panel-archive.asc \
  | sudo tee /usr/share/keyrings/kodimans-panel-archive.asc >/dev/null
echo 'deb [signed-by=/usr/share/keyrings/kodimans-panel-archive.asc] https://kodiman1402.github.io/kodimans-panel-apt stable main' \
  | sudo tee /etc/apt/sources.list.d/kodimans-panel.list
sudo apt-get update && sudo apt-get install kodimans-panel
```

Kein `apt-key`, kein `[trusted=yes]`: der Schlüssel gilt nur für dieses eine
Repository.

Direkt nach dem Upload einmal von außen prüfen, bevor irgendjemand den
Client-Befehl bekommt:

```bash
./packaging/apt/verify-published.sh \
  --url https://kodiman1402.github.io/kodimans-panel-apt --version <version>
```

Das ist mehr als die zwei `curl`-Zeilen, die hier standen: es rechnet die
Signaturkette nach (siehe oben) und bricht mit `FAILED:` und der Abweichung ab,
statt dass man Beträge von Hand vergleicht. Zwei Dinge bleiben Handarbeit, weil
kein Skript sie sieht: die Pages-URL antwortet erst, wenn der Build durch ist
(`gh api repos/<owner>/kodimans-panel-apt/pages/builds/latest --jq .status` muss
`built` sagen, vorher liefert die Wurzel noch den alten Stand), und `curl` auf
`dists/stable/InRelease` zeigt mit `head -3`, ob überhaupt eine signierte Datei
zurückkommt:

```bash
curl -fsSI https://kodiman1402.github.io/kodimans-panel-apt/dists/stable/InRelease | head -1   # HTTP/2 200
curl -fsS  https://kodiman1402.github.io/kodimans-panel-apt/dists/stable/InRelease | head -3   # -----BEGIN PGP SIGNED MESSAGE-----
```

Ein `403` ist kein Netzproblem: die Dateien liegen mit `0600` auf dem Server,
weil der Upload die Rechte mitnimmt. `build-repo.sh` setzt sie inzwischen
selbst auf `0644`, aber ein `rsync -p` oder ein Tar-Entpacken als anderer
Benutzer kann das überschreiben — dann `chmod -R a+rX` über den veröffentlichten
Baum und erneut prüfen.

### GitHub Pages als Ablage

Das Archiv liegt im eigenen öffentlichen Repository `kodimans-panel-apt` auf dem
Branch `gh-pages`, nicht im Quellcode-Repository: dort ist `dist/` per
`.gitignore` ausgeschlossen, und ein öffentliches Quellcode-Repository hätte die
`.deb` nur unnötig mit der eigenen Historie vermischt. Der Branch enthält genau
den Inhalt von `dist/apt/` plus eine leere `.nojekyll` — ohne diese Datei
verarbeitet Jekyll den Baum und liefert Teile davon nicht aus.

```bash
rm -rf /tmp/apt-pages && mkdir -p /tmp/apt-pages
cp -R dist/apt/. /tmp/apt-pages/ && cd /tmp/apt-pages
touch .nojekyll && git init -q -b gh-pages
git add -A && git commit -q -m "apt: Index und Pakete <version>"
git push -f https://github.com/Kodiman1402/kodimans-panel-apt.git gh-pages
cd - && rm -rf /tmp/apt-pages
```

**Die `index.html` kommt aus der Vorlage.** `build-repo.sh` kopiert
`packaging/apt/index.html` als `dist/apt/index.html` in den Baum, der `cp -R`
oben nimmt sie also mit. Fingerprint, Adresse oder Installationszeilen ändert
man in der Vorlage — nicht im Branch — und prüft danach die veröffentlichte
Seite (`curl -fsS https://<repo-host>/apt/ | grep Fingerprint`). Fehlt die
Vorlage, bricht der Build mit `missing template: <pfad>` ab, statt einen Baum
ohne Wurzel zu veröffentlichen.

Bis 0.3.2 war das anders: die Datei lag nur im `gh-pages`-Branch, `dist/apt/`
enthielt sie nicht, und der Neuaufbau oben ersetzte den Baum komplett. Danach
antwortete die Wurzel mit `404`, während `dists/…` und die `.deb` erreichbar
blieben. Zurück kam sie per API aus dem vorherigen Stand, und Pages brauchte
danach zwei Anstöße (`POST /pages/builds` oder ein leerer Commit) statt einem.

Der Force-Push ist Absicht: jeder Release-Stand ist ein einzelner Commit ohne
Vorgeschichte, sonst summieren sich die ~27 MB pro Release in der Historie.
Danach wie oben prüfen; der erste Build braucht bei Pages meist eine Minute.
Wer keine öffentliche Ablage betreiben will, liefert denselben Baum per
`rsync -av --delete --chmod=D755,F644` auf einen eigenen Webserver aus —
`.nojekyll` ist dort überflüssig, die Rechteprüfung nicht.

Der Branch braucht eine `index.html`: mit `.nojekyll` generiert Pages keine
Verzeichnisliste, die Wurzel der Pages-URL antwortet sonst mit `404`, während
`dists/…` und die `.deb` längst erreichbar sind. Die Datei kommt aus
`packaging/apt/index.html` (siehe oben) — von Hand nachzulegen ist nichts. Die
Release-Seite mit den `.deb` als Assets gehört ins selbe öffentliche Repository:
erst als **Draft**
anlegen, dann Assets hochladen, dann `draft: false` — und `tag_name` in jedem
`PATCH` mitsetzen, sonst verliert der Eintrag seine Tag-Bindung und heißt
`untagged-…`. Nach einem Force-Push auf `gh-pages` den Release-Tag nachziehen
(`git tag -f v0.1.15 <commit> && git push -f origin refs/tags/v0.1.15`).

Bei `0.1.15` hat das zugeschlagen, und zwar ohne dass es auffällt:
`GET /releases/tags/<tag>` antwortet für einen **Draft** mit `404` — der
Eintrag existiert, ist aber über seinen Tag nicht adressierbar. Wer danach den
Titel setzt (`gh release edit <tag> --title …`), arbeitet auf einem Eintrag,
den die Gegenprobe gerade nicht gefunden hat, und `gh` patcht `tag_name` nicht
mit. Verlässlich ist nur der Weg über die Id: `GET /releases` nehmen,
`draft == true` und den Tag dort prüfen, dann
`gh api -X PATCH repos/<owner>/<repo>/releases/<id> -f tag_name=<tag>
-F name=… -F body=@notes.md` — und beim Veröffentlichen `-F draft=false`
**zusammen mit** `-f tag_name=<tag>` schicken. Danach
`GET /releases/tags/<tag>`: erst wenn das `200` liefert, ist die Bindung da.

## 4. Tag und Veröffentlichung

Das öffentliche Repository trägt keinen Entwicklungsverlauf: es bekommt je
Release einen Commit aus dem Arbeitsstand, damit Adressen, Ports und Messtwerte
aus dem Betriebstagebuch nicht mitveröffentlicht werden. `.gitattributes` sorgt
dafür schon beim Export (`export-ignore`), nicht erst beim Weglassen von Hand:

```bash
git archive HEAD | tar -x -C ../kodimans-panel-public
cd ../kodimans-panel-public
git config user.name "Kodiman Himself"
git config user.email "Kodiman1402@users.noreply.github.com"
git add -A
git commit -m "Kodimans Server Panel 0.1.15"
git tag -a v0.1.15 -m "Kodimans Server Panel 0.1.15"
git push origin main --tags
```

Die beiden `git config`-Zeilen sind nicht schmückend: ein frischer Checkout ohne
eigenes Repository erbt `user.name` und `user.email` aus der globalen Config, und
im Commit-Objekt steht **neben** dem Autor auch der Committer. Ein Commit mit
`--author` in Platzhalterform trägt die private Adresse also weiterhin als
`%ce`, sichtbar über `git log --format=%ce` und über die Commit-API. Deshalb nach
dem Commit beide Seiten prüfen:

```bash
git log -1 --format='%an <%ae>%n%cn <%ce>'
```

Der annotierte Tag trägt dieselbe Identität als Tagger — vor dem Tag also
dieselbe Kontrolle.

Die Kontrolle oben deckt nur Commits ab, die **lokal** entstehen. Ein
Squash-Merge über die Weboberfläche oder `gh pr merge --squash` legt den Commit
bei GitHub an, und dort zählt die **primäre** Adresse des Kontos: sie wird
`%ae`, `%ce` wird `GitHub <noreply@github.com>`, und der Commit gilt als
*Verified*, weil GitHub ihn signiert — die `git config` im Checkout greift
dabei nicht. Am 6.12.2026 stand so `ungatonga@t-online.de` in `main`
(`99d359c`, der Squash des Lockfile-PR), während die acht Commits davor
`…@users.noreply.github.com` trugen.

```bash
git config user.name "Kodiman Himself"
git config user.email "Kodiman1402@users.noreply.github.com"
git rev-parse HEAD^{tree}                                  # vor dem Amend
git commit --amend --no-edit \
  --author='Kodiman Himself <Kodiman1402@users.noreply.github.com>'
git log -1 --format='%an <%ae>%n%cn <%ce>%n%T'             # Baum vergleichen
git push --force-with-lease=main:99d359c origin HEAD:main
```

Das geht nur, solange nichts auf dem Commit steht (kein Tag, kein Release):
Baum und Parent bleiben beim Amend gleich, das Ergebnis war `cf5f523`, und der
CI-Lauf auf dem alten SHA bricht per `concurrency` ab und lässt sich löschen.
Auf der PR-Seite bleibt `99d359c` trotzdem als „merged commit“ stehen — das Feld
ist eingefroren und zeigt danach ins Leere. Ein Commit unter einem
veröffentlichten Tag ist so **nicht** zu reparieren. Vorsorge: im Konto
*Settings → Emails* „Keep my email addresses private“ und „Block command line
pushes that expose my email“ setzen, dann nehmen auch Merges über die
Oberfläche die noreply-Adresse; oder lokal `git merge --squash` und selbst
pushen, dann greift die Prüfung oben.

Getaggt wird also im öffentlichen Checkout, nicht im Arbeitsstand — ein Tag im
internen Repository zeigt auf Commits, die niemand außerhalb sehen kann.

Wird ein Tag nachträglich verschoben, dann mit `git tag -f <tag> <commit>` und
`git push -f origin <tag>` — nicht mit `git tag -d` und neu anlegen: Das
Löschen löst auf GitHub die Verknüpfung zum Release, der Eintrag heißt danach
`untagged-…`, und `tag_name` muss ihn von Hand wieder binden. Verschieben ist
unbedenklich, solange das Release ein Draft ist; ein veröffentlichtes Release
sollte auf dem Tag bleiben, den die Clients gesehen haben.

Was **nicht** geht: einen Lauf des alten Stands nach dem Verschieben neu
starten. GitHub checkt einen Tag-Lauf gegen den Commit aus, für den er
angestoßen wurde, und verweigert danach den Checkout mit `The ref
'refs/tags/v0.3.9' does not point to the expected commit 'f45df1a4…'. The ref
may have been updated after the workflow was triggered.` — der Lauf bleibt rot,
egal wie oft man ihn wiederholt (so am 6.12.2026 um 06:45 passiert, Lauf
`47604874625`, Versuch 2). Ein solcher Lauf ist Geschichte: nicht erneut
starten. Er lässt sich löschen (Actions → Lauf → *Delete run*), dann muss der
Befund hier und im `docs/WORKLOG.md` stehen, weil die Laufnummer nichts mehr
findet — am 6.12.2026 ist das so gemacht worden. Praktisch heißt das: erst
`main` grün (und `shellcheck` lokal), dann taggen; ein Fix kommt in den Tag,
bevor der Lauf des alten Stands überhaupt fertig ist.

**Beim Versionsbump wandert `Cargo.lock` mit ins Commit.** `build-deb.sh` baut
mit `cargo build --release --locked`; steht in `Cargo.toml`
(`[workspace.package]`) eine neue Version und im Lock noch die alte, verweigert
Cargo das Nachziehen („cannot update the lock file … because `--locked` was
passed“), und `deb package`, `upgrade + purge` und `signed apt repository`
brechen nach Sekunden ab, während Lints und `installer` grün bleiben — das Bild
sieht nach einem Netzfehler aus, ist aber ein vergessener Lock. Am 6.12.2026
traf es den ersten `v0.4.1`-Lauf (`47623370241`). `cargo check --offline
--workspace` (oder `cargo metadata`) schreibt die sechs Workspace-Einträge neu;
danach `git status` und der Blick ins Commit: der Lock gehört in dasselbe
Commit wie die Version. Der CI-Job `lockfile` prüft das jetzt bei jedem Push mit
`cargo metadata --locked --format-version 1` und schlägt mit derselben Meldung
fehl — auf `main`, also vor dem Tag. Er ist der einzige, der es merkt: `fmt` und
`installer` bauen gar nicht, und `clippy`, `test` und `msrv` bauen ohne
`--locked` und schreiben den Lock im Wegwerf-Checkout still um.

Erst danach: Release-Notes aus `CHANGELOG.md`, `.deb` und Tarball anhängen.
Anhänge nicht aus dem Arbeitsbaum, sondern aus einem sauberen Checkout des Tags
bauen (`git archive` + `cargo build --release --locked`).

Seit 0.1.13 hängt der CI-Job `tarball` bei jedem `v*`-Tag das Quell-Tarball
samt `.sha256` an die Release-Seite und legt sie als Draft an, wenn sie noch
fehlt. Das `.deb` kommt weiter aus dem Workflow-Artefakt `kodimans-panel-deb`.

Der Job legt diesen Draft mit dem **Titel** `v0.1.14` an, nicht mit dem Namen
des Releases. Wer die Seite gleichzeitig von Hand anlegt, erzeugt zwei Einträge
am selben Tag — die API lässt das zu, die Oberfläche nicht —, und
`gh release upload <tag>`/`gh release edit <tag>` treffen nur den ersten
Treffer: Am 1.12.2026 landeten die Notizen dadurch im CI-Eintrag, während der
eigene als Draft ohne Assets zurückblieb, und veröffentlicht war der mit
„Release notes folgen". Richtig ist: erst taggen, den Draft des Jobs abwarten
(`gh release view v0.1.14`), dann alles **auf die Release-ID** schreiben:

```bash
gh api repos/<owner>/<repo>/releases --jq '.[] | select(.tag_name=="v0.1.14") | .id'
gh api -X PATCH repos/<owner>/<repo>/releases/<id> --input release.json   # name, body, tag_name, make_latest
gh release upload <tag> dist/kodimans-panel_0.1.14_amd64.deb dist/SHA256SUMS
gh api -X PATCH repos/<owner>/<repo>/releases/<id> -f draft=false
```

Beim Anhängen ist die **Id** die falsche Adresse: `gh release upload <id>`
antwortet `release not found` (gh will dort einen Tag), und ein `POST` auf
`/releases/<id>/assets` über `gh api` endet mit `404`, weil Uploads nur unter
`uploads.github.com` liegen. `gh release upload <tag>` funktioniert dagegen
**auch für einen Draft** — gh sucht ihn über die Liste, nicht über
`GET /releases/tags/<tag>` (das für Drafts `404` liefert). Alles andere
(PATCH, Freigeben) läuft weiter über die Id; am 6.12.2026 bei `0.4.3` genau so
gegangen.

Zwei Stolpersteine von `0.4.4` (6.12.2026), beide ohne Schaden, aber mit einem
zweiten Anlauf:

* **`gh release upload` sucht den Draft im aktuellen Repository.** Im internen
  Baum (anderer Remote, dort gibt es kein Release) antwortet es
  `release not found`, obwohl der Draft im öffentlichen Repository liegt —
  richtig ist `gh release upload <tag> <dateien> --repo <owner>/<repo>` oder der
  Aufruf aus dem öffentlichen Checkout. Das gilt auch für
  `gh release download`.
* **`make_latest` verträgt sich nicht mit einem Draft.** Ein `PATCH` mit
  `draft=true` **und** `make_latest=true` endet mit `422 Validation Failed:
  Latest release cannot be draft or prerelease.` Also erst `name`/`body`/
  `tag_name` patchen und die Assets hochladen, dann beim Veröffentlichen
  `-F draft=false -F make_latest=true -f tag_name=<tag>` zusammen schicken.

`tag_name` gehört in jeden `PATCH`; ohne das Feld heißt der Eintrag danach
`untagged-…`. Gibt es nach einem versehentlichen zweiten Eintrag zwei Releases
am Tag, das behalten, das die Assets trägt, und das andere mit
`gh api -X DELETE …/releases/<id>` entfernen.

Seit 0.1.3 legt der `package`-Job das `.deb` samt `SHA256SUMS` als
Workflow-Artefakt ab: Actions → Lauf des Commits → Artifacts →
`kodimans-panel-deb`. Das ist der Anhang, der zum Tag gehört, und die Prüfsumme
stammt aus dem Artefakt statt aus einer zweiten Maschine. Der Upload läuft nach
dem Smoke-Test — ein roter Lauf hinterlässt kein Artefakt. Wer trotzdem selbst
baut, nimmt eine Linux-Maschine: `packaging/build-deb.sh` bricht auf macOS ab,
weil `cargo build` dort Mach-O-Binaries erzeugt und `dpkg-deb` sie trotzdem
paketiert.

**Was tatsächlich ausgeliefert wurde, war dieses Artefakt bisher nicht.** Bei
`0.3.2` trug die Release-Seite `b90a33a5…`, das CI-Artefakt desselben Tags
lautete `e8c8e8cc…`; bei `0.3.3` steht `7df1f39b…` (10.400.646 Bytes) auf der
Seite und im APT-Pool, das CI-Artefakt ist `5915c716…` (10.401.802 Bytes). Die
Abweichung ist ein Neubau, kein anderer Code: gleiche 42 Dateien im `data.tar`,
gleicher `control.tar`, identische Versionsnummer; nur die drei Binaries
unterscheiden sich um wenige hundert Bytes (eingebettete Pfade) — und bei `0.3.3`
zusätzlich `/usr/share/doc/kodimans-panel/README.md`, weil die VM um 18:28 aus
einem Stand baute, dessen README noch „Der aktuelle Stand ist 0.3.2“ sagte; der
README-Nachzug kam erst danach. Folge: die veröffentlichte `0.3.3`-`.deb`
beschreibt sich in ihrer eigenen Doku als `0.3.2` (CHANGELOG und Binaries sind
korrekt).

Daraus die Regel für den nächsten Schnitt: **alle inhaltlichen Änderungen —
auch `README.md` — vor dem Paketbau committen**, und das `.deb` für Release-Seite
und APT-Pool aus dem CI-Artefakt des Tags nehmen, nicht aus einem Lauf davor. Das
nachträgliche Ersetzen einer schon veröffentlichten Version im Pool ist keine
Reparatur: apt-Clients, die die Datei schon geholt haben, laufen danach gegen
einen anderen Hash in der neu signierten `InRelease`.

## 5. Nach dem Release

* [x] Upgrade-Pfad von 0.1.0 auf den nächsten Stand mit echter `panel.db`
      durchspielen — `packaging/lifecycle-test.sh` (CI-Job `lifecycle`):
      Site + zwei Releases, `apt-get install` der höheren Version, Vergleich von
      Vhost, Releases, `current`, `panel.db` und Conffile, danach `apt purge`.
      Die Migrationen selbst sind additiv; geprüft ist der Weg 0.1.0 → nächster
      Stand, nicht ein Datenbestand aus einer älteren Vorversion (die es nicht
      gibt).
* [x] APT-Repository unter der festen Host-Adresse veröffentlichen
      (Abschnitt 3b): `new-key.sh` einmalig, `build-repo.sh --export-key` je
      Release, `selftest.sh --deb …` vor dem Upload und `verify-published.sh`
      danach gegen die echte URL. Vorher die fehlende
      Passphrase auf den Archivschlüssel setzen (Abschnitt 3b). Den Fingerprint
      des Archivschlüssels in die Release-Notes schreiben
      (`84E59B6FC4ABC13A66E6877638D2F1971AF657DF`) — Clients können ihn sonst
      nicht gegenprüfen, und ein stiller Schlüsselwechsel bliebe unbemerkt.
      Am 30.11.2026 von der Test-VM `panel-test` (Ubuntu 24.04) aus
      gegengeprüft: Schlüssel und Quelle wie in `INSTALL-UBUNTU.md` gesetzt,
      `apt-get update` ohne Signaturwarnung, `apt-cache policy` listet alle
      fünf Versionen aus der Pages-URL, `apt-get download` bytegleich zur
      lokalen Datei, `apt-get install kodimans-panel=0.1.8` nach
      `apt-get remove` mit unverändertem Conffile. Die Einzelheiten stehen im
      Betriebstagebuch des internen Repositories.
* [ ] Offene Punkte aus `docs/ARCHITECTURE.md` priorisieren. Der CSV-Export
      (0.1.6), die Retention (0.1.7, opt-in), private Repositories per Token und
      Submodules in einer Ebene (0.1.7) sind erledigt; der eigene FPM-Pool je
      Site, der Restore aus dem Backup und das Dashboard-Monitoring samt
      Security-Headern sind es seit 0.1.8. `X-Hub-Signature-256` ist
      seit 0.1.3 implementiert, EAB und das ACME-Backoff seit 0.1.13.
      `ssh://` mit Deploy-Keys und rekursive Submodules sind in 0.1.14
      implementiert (Host-Allowlist, gepinnte `known_hosts`, `panelctl git
      key|trust|show`, Ebene-für-Ebene-Prüfung); der
      Tarball-Release-Workflow pro Tag ist der CI-Job `tarball`.
