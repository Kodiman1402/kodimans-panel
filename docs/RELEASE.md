# Release-Checkliste

Stand: Phase 4 abgeschlossen, **v0.1.2 vorbereitet, noch nicht getaggt**.
Öffentlich wird ein Einzel-Commit des Stands 0.1.2 im Repository
`Kodiman1402/kodimans-panel`; die Entwicklungshistorie und das Betriebstagebuch
bleiben im internen Repository. Diese Liste ist die Reihenfolge, in der aus
dem Arbeitsstand ein Release wird.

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
* [ ] GitHub: *Settings → Code security → Private vulnerability reporting*
      aktivieren — **im öffentlichen Repository**; im internen bringt die
      Einstellung nichts. Nur im Web-UI möglich; der API-Aufruf
      (`PUT /repos/…/private-vulnerability-reporting`) antwortet mit dem
      hinterlegten Token `404`. Solange sie fehlt, bleiben Issues der einzige
      Weg — für ausnutzbare Befunde der schlechteste.
* [ ] `CHANGELOG.md`: Vergleichslinks ergänzen, sobald Tag und URL stehen.
* [x] `LICENSE-MIT` / `LICENSE-APACHE`: Copyright-Inhaber bleibt
      „Kodimans Server Panel contributors“ und passt zu `authors` in
      `Cargo.toml`.

## 2. Prüfen

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
shellcheck packaging/*.sh packaging/proxmox/*.sh packaging/debian/postinst packaging/debian/prerm packaging/debian/postrm
cargo audit
```

CI (`.github/workflows/ci.yml`) macht dasselbe auf `ubuntu-24.04`, inklusive
Paketbau, `systemd-analyze verify`, Installation und Smoke-Test. Ein eigener Job
(`lifecycle`) prüft danach Upgrade und `apt purge` mit
`packaging/lifecycle-test.sh` gegen ein zweites `.deb` mit höherer Version.

## 3. Paket bauen und gegenprüfen

```bash
./packaging/build-deb.sh
dpkg-deb --info dist/kodimans-panel_<version>_<arch>.deb
dpkg-deb --contents dist/kodimans-panel_<version>_<arch>.deb
```

Kontrollpunkte: `./usr/bin/{paneld,panel-web,panelctl}`, beide Units unter
`/usr/lib/systemd/system`, `sysusers.d`, `conffiles` enthält
`/etc/kodimans/panel.toml`, `Depends: nginx, git, openssl, systemd, adduser`.

Smoke-Test auf einem frischen Ubuntu 24.04 (VM oder Container mit systemd):

```bash
sudo dpkg -i dist/kodimans-panel_*.deb
sudo ./packaging/smoke-test.sh
```

Danach der Lifecycle-Test: er installiert ein zweites `.deb` mit höherer
Version über die laufende Installation (Vhost, Releases, `current`, `panel.db`
und Conffile müssen unverändert bleiben), purged anschließend das Paket und
verlangt, dass `/var/www` und `/etc/nginx` unangetastet sind, die Website weiter
ausgeliefert wird und ein Reinstall die Site samt Historie wieder aufnimmt:

```bash
VERSION=0.1.3 ./packaging/build-deb.sh
sudo ./packaging/lifecycle-test.sh --upgrade dist/kodimans-panel_0.1.3_amd64.deb
```

Manuell zusätzlich: Setup-Wizard, Site anlegen, ZIP-Deploy, Git-Deploy mit
Webhook (202), Rollback, Release löschen, Token-Rotation (alter Webhook → 404),
`systemd-analyze security paneld.service`.

Und einmal neu starten: `qm reboot <vmid>` auf dem Proxmox-Host, danach
`sudo ./packaging/proxmox/verify-vm.sh --require ufw,panel-backup.timer`.
Damit ist belegt, dass alle Units von selbst `enabled`+`active` zurückkommen und
die UI auf Port 80 antwortet — der einzige Punkt, den weder CI noch Smoke-Test
abdecken, weil beide auf einem laufenden System testen.

Für diese Handarbeit auf einer echten VM (statt Container) gibt es
[`../packaging/proxmox/README.md`](../packaging/proxmox/README.md): `create-vm.sh`
legt eine Ubuntu-24.04-VM an, `push-and-test.sh` installiert das Paket (oder
baut es in der VM, wenn die Workstation arm64 ist) und fährt den Smoke-Test,
optional mit Snapshot und Rollback bei Fehlschlag. Vor einem Release ist das
der Gegencheck zu CI, weil dort nur der Runner-Kernel getestet wird.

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
git commit -m "Kodimans Server Panel 0.1.2"
git tag -a v0.1.2 -m "Kodimans Server Panel 0.1.2"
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

Getaggt wird also im öffentlichen Checkout, nicht im Arbeitsstand — ein Tag im
internen Repository zeigt auf Commits, die niemand außerhalb sehen kann.

Erst danach: Release-Notes aus `CHANGELOG.md`, `.deb` und Tarball anhängen.
Anhänge nicht aus dem Arbeitsbaum, sondern aus einem sauberen Checkout des Tags
bauen (`git archive` + `cargo build --release --locked`).

## 5. Nach dem Release

* [x] Upgrade-Pfad von 0.1.0 auf den nächsten Stand mit echter `panel.db`
      durchspielen — `packaging/lifecycle-test.sh` (CI-Job `lifecycle`):
      Site + zwei Releases, `apt-get install` der höheren Version, Vergleich von
      Vhost, Releases, `current`, `panel.db` und Conffile, danach `apt purge`.
      Die Migrationen selbst sind additiv; geprüft ist der Weg 0.1.0 → nächster
      Stand, nicht ein Datenbestand aus einer älteren Vorversion (die es nicht
      gibt).
* [ ] Offene Punkte aus `docs/ARCHITECTURE.md` (private Repos, Submodules,
      `X-Hub-Signature-256`, Audit-Retention/CSV) priorisieren.
