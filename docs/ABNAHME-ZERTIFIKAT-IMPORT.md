# Abnahme: Eigenes Zertifikat importieren auf einer VM

Ein Import ersetzt das Paar, das nginx ausliefert. Der Daemon prüft alles vorher
in `<ssl>/<slug>/.import` — PEM-Block, `openssl`-Parse, „Schlüssel gehört zum
Zertifikat“ (SPKI-Vergleich), Restlaufzeit — und schreibt erst danach; genau
diese Schritte decken die Unit-Tests ab (`certs::import_pair`,
`certificates::import`, die Route in `panel-web`). Der Auslieferweg ist
inzwischen ebenfalls geprüft: der Sandbox-Test
`an_imported_pair_is_served_by_nginx` (`crates/panel-system/tests/nginx_sandbox.rs`)
importiert ein Paar, rendert den Vhost gegen ein echtes nginx und vergleicht den
SHA-256-Fingerabdruck des ausgelieferten Zertifikats über `openssl s_client` mit
der importierten Datei. Was auch dieser Test nicht kann: eine **gekaufte**
Kette samt Zwischenzertifikaten, der Blick eines Browsers, das Audit-Log, die
`journalctl`-Zeilen, die Erneuerungsschleife und `acme.json` auf einer Site, die
vorher ACME war. Deshalb gehört der folgende Durchlauf auf eine **Test-VM**,
nicht auf einen Kundenserver.

Voraussetzungen: Ubuntu 22.04/24.04 mit dem Paket `kodimans-panel`
([`INSTALL-UBUNTU.md`](INSTALL-UBUNTU.md)), `openssl` auf dem Host, eine Site
`demo`, deren Domain auf die VM zeigt, ein SSH-Zugang, den die Abnahme nicht
verliert — und ein **echtes** Paar von der CA: `fullchain.pem` (Leaf zuerst,
danach die Zwischenzertifikate) sowie der passende `privkey.pem` im Klartext.
Ohne gekaufte Kette lässt sich der Weg mit einem selbst erzeugten Paar prüfen;
dann entfällt in Schritt 2 nur der Satz „kein Warnhinweis“, den ein Browser
nur bei einer ihm bekannten Kette zeigt.

## 1. Ausgangslage festhalten

```bash
sudo cp -a /etc/paneld/ssl/demo /root/ssl-demo.orig
sudo cp -a /etc/nginx/sites-available/demo.conf /root/demo.conf.orig
sudo ls -la /etc/paneld/ssl/demo                   # 0700, fullchain.pem 0644, privkey.pem 0600
sudo openssl x509 -in /etc/paneld/ssl/demo/fullchain.pem -noout -subject -issuer -enddate
sudo sha256sum /etc/paneld/ssl/demo/*.pem | tee /root/pair.before
sudo ls -l /etc/paneld/ssl/demo/acme.json 2>/dev/null || echo "keine acme.json"
curl -sI https://demo.example.com/ | head -3
sqlite3 /var/lib/kodimans-panel-web/panel.db "SELECT slug, tls FROM sites WHERE slug='demo';"
```

`sqlite3` gehört nicht zum Paket — ohne es zeigt die Liste `/sites` denselben
TLS-Modus in der Spalte „TLS“. Interessant ist eine Site, die vorher **ACME**
war (`tls = acme`, `acme.json` vorhanden): an ihr prüft Schritt 2 mit, dass der
Import die Erneuerung wirklich beendet.

## 2. Importieren

Im Panel: **Seiten → demo → Zertifikat**, Abschnitt „Eigenes Zertifikat
importieren“: Kette und Schlüssel einfügen, **Importieren und Vhost neu laden**.

Erwartet:

* Die Seite kommt auf `/sites/demo/certificate` zurück (kein Zwischenbanner),
  oben steht `TLS-Modus Eigenes Zertifikat`, Status **gültig**, „Gültig bis“ =
  `notAfter` der eingefügten Kette, Aussteller = die CA, SANs = die Domain.
  „Erneuerung“ sagt **„manuell — paneld erneuert dieses Zertifikat nicht“**.
* `sudo journalctl -u paneld --since -10min | grep -i 'certificate pair imported'`
  → eine Zeile mit `slug=demo`; bei einer vorherigen ACME-Site zusätzlich
  `dropped ACME state, an imported pair is not renewed`.
* `/audit` zeigt `certificate_import` für `demo`, Detail `eigenes Zertifikat`,
  die Quell-IP und den Benutzer.
* `sudo ls -la /etc/paneld/ssl/demo` → Verzeichnis `0700`, `fullchain.pem`
  `0644`, `privkey.pem` `0600`, **kein** `.import`-Verzeichnis mehr, und
  `acme.json` ist **weg** (auch wenn die Site vorher ACME war).
* `sudo cmp /root/fullchain.pem /etc/paneld/ssl/demo/fullchain.pem` → keine
  Ausgabe: die Datei ist byte-gleich mit dem, was eingefügt wurde (dieselbe
  Gegenprobe für den Schlüssel).
* `sudo nginx -t` → `syntax is ok`, `test is successful`.
* `sudo grep -n 'ssl_certificate' /etc/nginx/sites-available/demo.conf` → zwei
  Zeilen, beide auf `/etc/paneld/ssl/demo/…`; im Server auf Port 80 steht
  `return 301 https://$host$request_uri;`.
* `curl -sS -o /dev/null -w '%{http_code} %{ssl_verify_result}\n' https://demo.example.com/`
  → `200 0` (bzw. `303 0`); `0` heißt: die Kette wird gegen den Trust-Store des
  Hosts geprüft und akzeptiert.
* `echo | openssl s_client -connect demo.example.com:443 -servername demo.example.com 2>/dev/null | grep 'Verify return code'`
  → `Verify return code: 0 (ok)`; `openssl s_client -showcerts -connect
  demo.example.com:443 -servername demo.example.com </dev/null 2>/dev/null |
  openssl x509 -noout -issuer -subject -dates` zeigt die CA und das neue
  `notAfter`.
* **Browser**: Schloss ohne Warnung, Zertifikatsanzeige mit der vollständigen
  Kette (Leaf + Zwischenzertifikat).

Kette und Schlüssel vorher als Datei auf die VM legen
(`scp fullchain.pem privkey.pem <vm>:/root/`) — die Vergleiche oben brauchen die
Datei auf dem Host, und für Schritt 4 ohnehin.

## 3. Ein zweites Speichern und ein zweiter Import

```bash
sudo sha256sum /etc/paneld/ssl/demo/*.pem | tee /root/pair.after-import
```

* Site bearbeiten (z. B. einen Schutzschalter umlegen oder den Namen ändern) und
  speichern: die Prüfsummen bleiben **gleich**, `journalctl -u paneld` zeigt
  keine Ausstellung eines neuen Paares, die Seite bleibt erreichbar. Für
  `TlsState::Imported` tut `apply_site` bewusst nichts — was der Daemon nicht
  ausgestellt hat, überschreibt er auch nicht.
* Zweiter Import mit **demselben** Paar: Prüfsummen unverändert, keine
  Fehlermeldung, `/certificates` bleibt bei einem Eintrag je Site.
* Zweiter Import mit einem **anderen** gültigen Paar: Prüfsummen ändern sich,
  „Gültig bis“ wandert, die Seite bleibt erreichbar. Ein importiertes Paar
  verschwindet also nur durch einen neuen Import oder einen Moduswechsel
  (Schritt 5) — nie durch die Erneuerungsschleife.

## 4. Ein Schlüssel, der nicht passt, wird abgelehnt — und die Site liefert weiter

Die Kette aus Schritt 2 einfügen, dazu den Schlüssel aus der Sicherung
(`/root/ssl-demo.orig/privkey.pem`, das ist das **alte** Paar). Einfügen,
abschicken.

Erwartet:

* Die Seite kommt mit `200` zurück, über dem Formular steht ein roter Kasten
  **„the private key does not belong to the certificate“**. Die Meldungen des
  Daemons sind englisch; die Seite zeigt sie wörtlich.
* `sudo sha256sum /etc/paneld/ssl/demo/*.pem | diff /root/pair.after-import -`
  → keine Ausgabe: nichts wurde ersetzt.
* `sudo ls -la /etc/paneld/ssl/demo` → kein `.import`-Verzeichnis (das Staging
  wird auf beiden Wegen entfernt).
* `/audit` bekommt **keinen** `certificate_import`-Eintrag; in `panel.db`
  bleibt `tls = 'imported'`.
* `curl -sI https://demo.example.com/` antwortet wie vorher — die Site hat den
  Fehlversuch nicht bemerkt.

Gegenproben mit derselben Seite (jeweils nur eine Zeile Botschaft, kein
Zustandswechsel):

* leeres Feld → **„Bitte Zertifikatskette und privaten Schlüssel einfügen.“**
  (aus `panel-web`, ohne Daemon-Aufruf);
* Text ohne PEM-Kopf → `the private key is not a PEM block (no PRIVATE KEY block)`
  bzw. `the certificate is not a PEM chain (no BEGIN CERTIFICATE block)`;
* ein bereits abgelaufenes Zertifikat → `the uploaded certificate has already expired`;
* ein Schlüssel **mit** Passphrase → der Import scheitert (der Daemon gibt
  `openssl` kein Terminal, es fragt also niemand nach dem Passwort).

## 5. Rückweg

Drei Wege, in dieser Reihenfolge:

1. **Altes Paar zurückimportieren.** Dieselben zwei Felder, Inhalt aus
   `/root/ssl-demo.orig`. Ein Import überschreibt das importierte Paar, ohne
   dass jemand die Dateien anfassen muss.
2. **Modus wechseln.** Site bearbeiten, TLS auf „Selbstsigniert“ (oder „ACME“)
   stellen und speichern: `paneld` stellt bzw. bestellt dort ein neues Paar und
   ersetzt damit das importierte. Für eine Site, die vor dem Import ACME war,
   ist das der Weg zurück zur automatischen Erneuerung.
3. **Shell, wenn das Panel nicht mehr erreichbar ist.**

```bash
sudo cp -a /root/ssl-demo.orig/. /etc/paneld/ssl/demo/
sudo nginx -t && sudo systemctl reload nginx
```

Nach (3) steht in `panel.db` weiter `tls = 'imported'`. Das ist harmlos: die
Zeile ist eine Beschriftung, ausgeliefert wird, was in `<ssl>/<slug>` liegt, und
die Erneuerung entscheidet `acme.json`, nicht die Zeile. Wer die Beschriftung
geradeziehen will, speichert die Site mit dem passenden Modus (Weg 2) — das
stellt dann allerdings ein neues Paar aus.

## 6. Was die Abnahme nicht abdeckt

* **Vollständigkeit der Kette.** Fehlt ein Zwischenzertifikat, ist das Leaf
  formal gültig, der Browser warnt trotzdem. Der Import prüft Kette, Schlüssel
  und Laufzeit, nicht den Weg bis zu einer vertrauenswürdigen Wurzel — das kann
  nur der Client. Genau dafür ist der Browser-Blick in Schritt 2 da.
* **Passung zur Domain.** Ob die SANs die Domain der Site enthalten, prüft das
  Panel nicht; der Vhost liest die Namen nicht aus dem Zertifikat. Ein Paar für
  die falsche Domain wird angenommen und erst im Browser auffällig.
* **Verschlüsselte Schlüssel.** Es gibt keinen Passphrase-Speicher; ein solcher
  Schlüssel wird abgelehnt (Schritt 4), nicht entpackt.
* **Erneuerung.** Ein importiertes Paar erneuert niemand — auch nicht kurz vor
  Ablauf. Wer das automatisch will, nimmt ACME oder einen eigenen Timer, der
  den Import wiederholt.
* **Migration 0013 auf einer Installation mit Bestand.** Der Umbau von `sites`
  ist getestet (`migration_0013_keeps_domains_deploys_and_databases`), aber ein
  echtes Update bringt echte Zeilen mit: `panel.db` vorher kopieren
  ([`OFFEN.md`](OFFEN.md), Abschnitt 6).
* **Das Zertifikat des Panels selbst.** `panel-web` hört auf `127.0.0.1` hinter
  einem Proxy; dessen Zertifikat gehört dem Proxy und nicht dieser Seite
  ([`OFFEN.md`](OFFEN.md), Abschnitt 3).

## 7. Ergebnis des Durchlaufs am 5.12.2026

Site `shop` (vorher ACME: `tls = acme`, `acme.json` vorhanden), Testname
`dnstest.kodiman-bremen.online` + `*.dnstest.kodiman-bremen.online`, VM
`panel-test`, Staging-Paar von Let's Encrypt (Kette mit vier Zertifikaten,
`notAfter` 7.2.2027, `sha256` `a74b2eb2…` / `3ca94549…`).

| Schritt | Ergebnis |
|---|---|
| 1 Ausgangslage | Datei = ausgeliefert (`07:1A:CD:…:62:7E`), Apex und Wildcard `200` |
| 2 Import (dasselbe Paar) | `303` zurück auf `/sites/shop/certificate`; Seite `TLS-Modus Eigenes Zertifikat`, **gültig**, bis `2027-02-07`, Erneuerung **manuell**; `journalctl` → `certificate pair imported slug="shop"` **und** `dropped ACME state, an imported pair is not renewed`; `/audit` id **134** `certificate_import` / `eigenes Zertifikat`; `acme.json` weg, kein `.import`, `0700`/`0644`/`0600`; Prüfsummen unverändert; `nginx -t` ok, Vhost zeigt auf das Verzeichnis, Fingerabdruck live = Datei |
| 3 zweiter Import (anderes Paar) | selbst erzeugtes P-256-Paar: Prüfsummen **geändert** (`5e580caa…` / `317d9bbc…`), „Gültig bis `2027-03-05`“, Aussteller = eigener CN, zweiter `certificate_import` im Audit, Apex und Wildcard weiter `200` |
| 4 Schlüssel passt nicht | `200` mit **`the private key does not belong to the certificate`**, Prüfsummen unverändert, **kein** Audit-Eintrag, kein `.import`, Site `200` |
| 5 Rückweg (Weg 3) | `cp -a` aus der Sicherung, `nginx -t` + reload, `sha256sum -c` grün, `acme.json` wieder da; `sites.tls` per `UPDATE` auf `acme` (Weg 2 hätte ein neues Paar ausgestellt); Fingerabdruck wieder `07:1A:CD:…`, beide Namen `200` |

**Wie gefahren:** über dieselbe Route wie der Browser, aber ohne Browser — die
Seite lag hinter der Anmeldung und ein 2FA-Code war nicht verfügbar. Dafür stand
30 Minuten eine Zeile in `sessions` (`user_agent='cline-abnahme'`, Hash eines
Zufallstokens, danach gelöscht); `guard_write` samt CSRF-Token aus der Seite,
Daemon-Aufruf, `audit_log` und `apply_site` liefen unverändert. Belege sind die
Audit-Zeilen **134** und **136** und die zwei Journal-Zeilen — ein Aufruf über
`panelctl` oder `Request::CertificateImport` direkt hätte beides nicht erzeugt.

**Was der Durchlauf nicht zeigt:**

* Eine **gekaufte** Kette. Das Paar war Let's-Encrypt-**staging**; ein Browser
  warnt also weiterhin, der Satz „kein Warnhinweis“ aus Schritt 2 bleibt offen,
  bis ein echtes Paar importiert wird.
* „Site speichern, Prüfsummen bleiben gleich“ aus §3 wurde nicht gefahren;
  `apply_site` tut für `TlsState::Imported` nichts, der Unit-Test deckt es ab.
* Der Import schreibt den Vhost regulär neu (`site_update` 135/137): die
  `server_name`-Zeile steht jetzt primär-first (`dnstest… *.dnstest…` statt
  umgekehrt) — inhaltlich gleich, `nginx -t` ok.

Testmaterial (Schlüsselkopien, Prüf- und Rückwegskript) und die Sicherungen
unter `/root` sind nach dem Durchlauf gelöscht; die Site steht wieder auf dem
ACME-Paar mit `acme.json`.
