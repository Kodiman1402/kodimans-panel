# Tests

[← Handbuch](README.md) · [Installation](../../README.md)

```bash
cargo test --workspace          # 1855 Tests, inkl. echtem nginx- und php-fpm-Integrationstest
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
[`docs/SECURITY.md`](../SECURITY.md#secret-scanning) — zusammen mit den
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
