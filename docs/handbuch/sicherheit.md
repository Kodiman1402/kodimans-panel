# Sicherheitsmodell

[← Handbuch](README.md) · [Installation](../../README.md)

* Nur `paneld` läuft privilegiert und hat **keinen Netzwerk-Listener**;
  ausgehend spricht es HTTPS mit der konfigurierten ACME-Directory, mit dem
  DNS-Anbieter aus `[dns]` (nur wenn gesetzt) und einmal am Tag mit `crt.sh`
  (nur solange `ct_monitor` an ist).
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
  (`default-src 'none'; img-src 'self'` — die einzige Bildquelle ist das
  Maskottchen unter `/brand/icon.png`), `X-Content-Type-Options` und
  `Referrer-Policy`.

Details: [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md).
