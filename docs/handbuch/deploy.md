# Websites veröffentlichen

[← Handbuch](README.md) · [Installation](../../README.md)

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

Dieselben vier Schritte gehen auch ohne Browser über `panelctl` (`deploy zip`,
`deploy git`, `release list`, `release activate`, `release remove` — die
vollständige Liste steht in [`docs/FUNKTIONEN.md`](../FUNKTIONEN.md), Punkt
`panelctl`).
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
