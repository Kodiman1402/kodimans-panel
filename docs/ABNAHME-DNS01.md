# Abnahme: Wildcard-Zertifikat über dns-01 auf einer VM

Eine Zertifizierungsstelle kann `*.example.com` nicht über HTTP prüfen — sie
verlangt einen TXT-Record unter `_acme-challenge.example.com`. Diese Abnahme
beschreibt den Weg **ohne** `[dns]` in `panel.toml`: das Panel hat dann keinen
DNS-Zugang, also zeigt es den Record an und ein Mensch trägt ihn ein; der
zweite Schritt bestätigt erst, wenn die Zone antwortet. (Mit einem Anbieter
setzt `paneld` beides selbst — siehe [`OFFEN.md`](OFFEN.md), Abschnitt 2, dort
steht die noch offene Abnahme dieses Wegs.) Die Unit-Tests decken die
Mechanik ab: Auftrag anlegen, Record-Namen und -Werte, `acme-pending.json`, den
Abbruch bei abweichenden Werten, die Überspringung in der Erneuerung und die
Seite. Was **kein** Test kann: eine echte Zone, die Antwort einer echten CA, die
Auslieferung an eine Subdomain durch nginx, den Takt der Erneuerungsschleife und
das Audit-Log. Deshalb gehört dieser Durchlauf auf eine **Test-VM** gegen die
**Staging**-Directory von Let's Encrypt — nicht auf einen Kundenserver und nicht
gegen Produktion.

Voraussetzungen: Ubuntu 22.04/24.04 mit dem Paket `kodimans-panel`
([`INSTALL-UBUNTU.md`](INSTALL-UBUNTU.md)), `dig` (`dnsutils`), eine Site mit
Slug `shop`, eine eigene Domain `example.com`, deren Zone du selbst bearbeiten
kannst, und in `/settings` die **Staging**-Directory
(`https://acme-staging-v02.api.letsencrypt.org/directory`) samt Kontoadresse.

Zwei Eigenschaften des Wegs sind Absicht und werden hier mitgeprüft: der CA wird
im ersten Schritt **nichts** bestätigt (eine fehlgeschlagene Prüfung kostet
Rate-Limit), und ein dns-01-Paar wird **nie** von selbst erneuert (das Panel kann
den Record nicht veröffentlichen).

## 1. Ausgangslage festhalten

```bash
sudo cp -a /etc/paneld/ssl/shop /root/ssl-shop.orig 2>/dev/null || echo "noch kein Paar"
sudo ls -la /etc/paneld/ssl/shop 2>/dev/null
dig +short TXT _acme-challenge.example.com
dig +short A foo.example.com
curl -sI http://foo.example.com/ | head -3
sudo journalctl -u paneld --since -5min | tail -5
```

Ein alter TXT-Record unter demselben Namen stört nicht — mehrere TXT-Werte
stehen nebeneinander. Eine leere Zone macht die Erwartung in Schritt 3 aber
eindeutig, deshalb vorher aufräumen, falls dort noch etwas liegt.

## 2. Auftrag starten — der CA wird noch nichts bestätigt

Im Panel: **Seiten → shop** (oder neu anlegen), Domain `*.example.com`, TLS
**Let's Encrypt**, speichern. Der Daemon lehnt ein `SiteApply` für eine
Wildcard-Site ohne Paar mit dem Code `acme_dns01` ab (ein TLS-Vhost auf Dateien,
die es nicht gibt, wäre schlimmer), `panel-web` legt die Zeile als `pending` an
und startet den Auftrag.

Ohne Browser, derselbe Weg:

```bash
sudo panelctl site dns-start shop --domain '*.example.com' --domain example.com
```

Der Unterschied zum Web-Weg: eine **Site-Zeile** entsteht dabei noch nicht —
`dns-start` arbeitet nur im Zertifikatsverzeichnis `<ssl>/shop`. Die Zeile legt
erst das `site apply` aus Schritt 4 an (dort existiert das Paar, der Daemon nimmt
die Wildcard also an). Deshalb entfallen beim CLI-Weg die zwei Punkte, die von
`/sites/shop/certificate` handeln; die Datei-Prüfungen darunter gelten.

Die `panelctl`-Beispiele laufen mit `sudo`: das Werkzeug liest
`/etc/kodimans/panel.toml`, und die Datei ist `0640 root:kodimans` — als
normaler Benutzer bricht schon der Start mit `Permission denied (os error 13)`
ab, bevor irgendetwas mit der Zone passiert.

Erwartet:

* Ausgabe `dns-01 order open for shop`, darunter je Record eine Zeile
  `_acme-challenge.example.com IN TXT "…"`. Wildcard und Parent teilen sich den
  **Namen** und unterscheiden sich im **Wert** — es sind zwei Records.
* Die Seite `/sites/shop/certificate` zeigt den Abschnitt **„DNS-Challenge
  offen“** mit derselben Tabelle, dem Hinweis, dass mehrere TXT-Werte am selben
  Namen nebeneinander bestehen bleiben, und genau einem Knopf („Prüfen und
  ausstellen“). Ist der Auftrag von der CA schon bestätigt (sie hat eine frische
  Validierung wiederverwendet), steht dort stattdessen, dass kein Record nötig
  ist und der Knopf den Auftrag abschließt.
* `sudo cat /etc/paneld/ssl/shop/acme-pending.json` → `order` (URL bei der CA),
  `domains` und `records` mit denselben Werten wie auf der Seite.
* `sudo journalctl -u paneld --since -5min | grep -i 'dns-01'` →
  `starting a dns-01 order` und je Record `waiting for a TXT record`.
* `/audit` zeigt `certificate_dns_start` für `shop` — **nur über den Web-Weg**:
  das Audit schreibt `panel-web` (`routes/sites.rs`), `panelctl` spricht direkt
  den Daemon und protokolliert nicht. Das betrifft jede CLI-Operation, nicht nur
  dns-01; wer den Nachweis im Audit braucht, drückt den Knopf im Browser.
* **Nichts bestätigt:** kein `fullchain.pem` geschrieben, kein Zugriff auf
  `/.well-known/acme-challenge/` im nginx-Log, und der Auftrag steht bei der CA
  noch auf `pending`.
* Ein zweiter Start **überschreibt** `acme-pending.json`. Die Werte müssen dabei
  nicht neu sein: gegen Let's Encrypt staging kam am 4./5.12.2026 die noch offene
  Order zurück (gleiche `order`-URL, gleiche Werte), weil der Code zwar immer
  `new_order` ruft, die CA aber eine frische, gleichlautende Anfrage bedient.
  Ein neuer Lauf ist also kein Erneuerungs-Trick — solange der Auftrag offen ist,
  bleibt er samt Werten derselbe.

## 3. Records eintragen und die Verteilung prüfen

Die Werte **byte-gleich** eintragen (base64url, kein Padding, keine Leerzeichen,
keine Anführungszeichen in der Zone). Zwei TXT-Werte am selben Namen; TTL 60
macht den Lauf kurz.

```bash
dig +short TXT _acme-challenge.example.com
dig +short TXT @1.1.1.1 _acme-challenge.example.com
dig +short TXT @8.8.8.8 _acme-challenge.example.com
```

Erwartet: beide Werte, in Anführungszeichen, bei **allen** Resolvern dieselben.
Die CA fragt aus mehreren Netzen — ein einzelner Resolver mit dem richtigen Wert
beweist nichts. Wer mit CNAME-Delegation arbeitet (`_acme-challenge` → eigener
Zonenschnitt), muss zusätzlich prüfen, dass die Kette bis zum Ziel auflöst; das
Panel zeigt nur den logischen Namen.

## 4. Ausstellen

Im Panel **„Prüfen und ausstellen“** (`POST …/certificate/dns-finish`), ohne
Browser `sudo panelctl site dns-finish shop`. Der zweite Schritt rechnet die
Werte aus dem Kontoschlüssel und den Tokens des Auftrags **neu** und vergleicht
sie mit `acme-pending.json` — bei Abweichung bricht er ab, statt eine fremde Zone
zu bestätigen. Danach bestätigt er, pollt, finalisiert und schreibt das Paar.

Über die CLI gehört ein dritter Schritt dazu: `acme_dns_finish` rendert bewusst
**keinen** Vhost (das übernimmt `panel-web`, damit `sites/` nur an einer Stelle
geschrieben wird). Nach `dns-finish` also die Site anwenden:

```bash
sudo panelctl site apply --name shop --tls acme \
  --domain '*.example.com' --alias example.com
```

Sonst liegt das Paar in `<ssl>/shop`, und nginx weiß nichts davon. Der Aufruf
stellt keinen neuen Auftrag, weil das Paar jetzt existiert.

Erwartet:

* Die Seite kommt auf `/sites/shop/certificate` zurück: Status **gültig**,
  „Gültig bis“ ≈ 90 Tage, SANs `*.example.com` und `example.com`, der Abschnitt
  „DNS-Challenge offen“ ist **weg**.
* Die SANs im Paar: `sudo openssl x509 -in …/fullchain.pem -noout -text` →
  im Abschnitt `X509v3 Subject Alternative Name` steht
  `DNS:*.example.com, DNS:example.com`.
* `sudo cat /etc/paneld/ssl/shop/acme.json` → `"challenge": "dns-01"` neben
  `domains` und `directory` (der Staging-URL); `sudo ls
  /etc/paneld/ssl/shop` → `acme-pending.json` ist **weg**.
* `sudo nginx -t` → `syntax is ok`; `sudo grep -n 'server_name\|ssl_certificate'
  /etc/nginx/sites-available/shop.conf` → `server_name *.example.com
  example.com;` und zwei `ssl_certificate`-Zeilen auf `/etc/paneld/ssl/shop/…`.
* Ausgeliefert wird genau dieses Paar — Fingerabdruck vergleichen:

  ```bash
  sudo openssl x509 -in /etc/paneld/ssl/shop/fullchain.pem -noout -fingerprint -sha256
  echo | openssl s_client -connect foo.example.com:443 -servername foo.example.com 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256
  ```

  beide Zeilen sind identisch, und
  `curl -sk -o /dev/null -w '%{http_code}\n' https://foo.example.com/` liefert
  `200`. Gegen **Staging** ist die Kette dem Host unbekannt: ohne `-k` bricht
  `curl` mit einem Zertifikatsfehler ab. Das ist erwartet und kein Fehler des
  Panels.
* `/audit` zeigt `certificate_dns_finish` für `shop` (Web-Weg, siehe Schritt 2);
  `journalctl -u paneld` zeigt die Ausstellung mit `directory=…staging…`.
* Der TXT-Record darf jetzt entfernt werden — er gilt nur für diesen Auftrag.

## 5. Ein Fehlversuch lässt alles stehen

Panel: In der Zone **einen der beiden Werte verfälschen** (oder beide entfernen,
bevor die TTL abgelaufen ist), dann „Prüfen und ausstellen“. Das ist der Fall, für
den die zweite Stufe existiert.

Erwartet:

* Die Seite kommt mit einer Fehlermeldung zurück, die den Text der CA wörtlich
  zeigt (bei gestörter Validierung eine `urn:ietf:params:acme:error:…`-Meldung),
  und die Records stehen **weiterhin** da — derselbe Auftrag, dieselben Werte.
* `/audit` zeigt `certificate_dns_finish_failed` für `shop`.
* `sudo sha256sum /etc/paneld/ssl/shop/*.pem` ist unverändert (nichts
  überschrieben), `acme-pending.json` liegt weiter da, `nginx -t` ist unberührt,
  die Site liefert wie vorher.
* Ein **erneutes** Drücken nach dem Korrigieren der Zone stellt aus — derselbe
  Auftrag, dieselben Records, kein neuer Satz.

Nur **einmal** absichtlich scheitern lassen: jede fehlgeschlagene Validierung
zählt gegen das Rate-Limit der CA. Für den Nachweis reicht ein Fehlversuch.

Gegenprobe ohne Zone:

```bash
panelctl site dns-finish shop    # nach einer erfolgreichen Ausstellung
```

→ `no open DNS challenge in /etc/paneld/ssl/shop: start the order again`. Die
Meldung entsteht lokal, es geht keine Anfrage an die CA.

## 6. Die Erneuerung überspringt und warnt

Die Erneuerungsschleife prüft alle sechs Stunden, der erste Lauf kommt direkt
nach dem Start. Erneuert wird, sobald weniger als **30 Tage** Restlaufzeit übrig
sind. Für den Nachweis wird die Restlaufzeit des Paares künstlich verkürzt — das
ist ein Eingriff in die Dateien, also vorher sichern:

```bash
sudo cp -a /etc/paneld/ssl/shop /root/ssl-shop.after
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3 \
  -subj "/CN=*.example.com" -addext "subjectAltName=DNS:*.example.com,DNS:example.com" \
  -keyout /tmp/short.key -out /tmp/short.crt
sudo cp /tmp/short.crt /etc/paneld/ssl/shop/fullchain.pem
sudo cp /tmp/short.key /etc/paneld/ssl/shop/privkey.pem
sudo systemctl restart paneld          # erster Lauf sofort
sudo journalctl -u paneld --since -2min | grep -i 'dns-01\|renew'
```

`acme.json` bleibt dabei unverändert — genau das entscheidet über den Weg: Datei
vorhanden, `"challenge": "dns-01"` → ein Mensch muss ran.

Erwartet:

* `journalctl` zeigt `dns-01 certificate needs a manual renewal` mit `slug=shop`
  und **keine** Anfrage an die CA (kein `requesting certificate`, kein neuer
  Auftrag, `acme-pending.json` entsteht nicht).
* Im Panel liegt eine Warnung zum Zertifikat von `shop`: „… wurde über DNS
  bestätigt und läuft bald ab. Bitte im Panel unter ‚Zertifikat‘ neu ausstellen
  (TXT-Records setzen).“ Sie erscheint **einmal** je Bedingung, nicht bei jedem
  Lauf (Thema `acme-manual:shop`). Abgelegt wird sie von `alerts::record_event`
  in `state.events` — im **Speicher** des Daemons, nicht in der Web-Datenbank.
  Wer in `panel.db` nach ihr sucht, findet nichts; sichtbar wird sie auf der
  Alarmseite und im Versand. Ein Neustart des Daemons setzt die Bedingung
  zurück, der nächste Lauf warnt also erneut.
* Der Abschluss des Laufs zählt `0` erneuerte Zertifikate — die Site wurde
  übersprungen, nicht stillschweigend erneuert.
* Gegenprobe mit einer **http-01**-Site im selben Zustand (kurze Restlaufzeit,
  `acme.json` ohne `challenge` oder mit `http-01`): *die* wird im selben Lauf
  erneuert. Damit ist belegt, dass nicht die Schleife klemmt, sondern die
  Challenge-Art entscheidet.

Zurück:

```bash
sudo cp -a /root/ssl-shop.after/. /etc/paneld/ssl/shop/
sudo nginx -t && sudo systemctl reload nginx
sudo systemctl restart paneld
```

Nach dem Zurückspielen ist die Warnung erledigt; die Site liefert wieder das
echte Paar. Zwei Beobachtungen aus dem Durchlauf: nginx liest Zertifikate beim
Austausch der Dateien **nicht** neu — bis `systemctl reload nginx` liefert es
weiter das alte Paar, geprüft wird also nur, was die Schleife auf der Platte
sieht; und das kurzlebige Paar braucht `0644`/`0600 root:root` wie das echte,
sonst scheitert der Lauf am Lesen statt an der Challenge-Art.

## 7. Rückweg

1. **TXT-Records aus der Zone entfernen.** Sie gelten nur für diesen Auftrag;
   ein liegengebliebener Record ist kein Sicherheitsproblem, aber Ballast.
2. **Offenen Auftrag verwerfen**, wenn niemand ihn mehr abschließen will. Ein
   eigenes Kommando dafür gibt es **nicht**: `panelctl site` kennt nur
   `dns-start` und `dns-finish`. Der Weg ist ein neuer `dns-start` (er ersetzt
   ihn), ein Zertifikatsimport (`certificates::import` ruft
   `discard_dns_order`), oder die Datei von Hand löschen —
   `acme-pending.json` beschreibt nur den offenen Auftrag, bei der CA
   verfällt er von selbst:
   `sudo rm /etc/paneld/ssl/shop/acme-pending.json`.
3. **Paar aus der Sicherung zurückholen**, falls der dns-01-Lauf durch einen
   kürzeren Weg ersetzt werden soll:
   `sudo cp -a /root/ssl-shop.orig/. /etc/paneld/ssl/shop/ && sudo nginx -t &&
   sudo systemctl reload nginx` — die Sicherung enthält auch `acme.json`, der
   Zustand ist danach der von vorher.
4. **Directory zurückstellen.** Nach einem Staging-Lauf gehört
   `acme_directory` in `/settings` wieder auf Produktion. Erledigt am 5.12.2026
   direkt in `/etc/kodimans/panel.toml` (Sicherung, Rechte `0640 root:kodimans`,
   danach `paneld` und `panel-web` neu gestartet) — die Oberfläche schreibt dieselbe
   Datei. Das gespeicherte Kontokonto ist dann noch das Staging-Konto; der Knopf
   **Konto aktualisieren** verweigert genau diesen Wechsel und nennt beide URLs
   ([`OFFEN.md`](OFFEN.md), Abschnitt 2). Wer das prüfen will, hat damit
   gleichzeitig die Abnahme der Kontoadresse in der Hand.

## 8. Was die Abnahme nicht abdeckt

* **Automatische Erneuerung.** Sie ist für dns-01 ohne Provider bewusst nicht
  gebaut: ohne DNS-Zugang kann das Panel den Record nicht setzen. Mit `[dns]`
  in `panel.toml` erneuert `paneld` selbst; dieser Weg ist gebaut, aber noch
  nicht auf einer VM abgenommen
  ([`OFFEN.md`](OFFEN.md), Abschnitt 2).
* **Zonen mit CNAME-Delegation** (`_acme-challenge.example.com` → anderer
  Zonenschnitt). Das Panel zeigt den logischen Namen; ob die Delegation greift,
  entscheidet die Zone. Ein Durchlauf mit `dig +trace` deckt das ab, ist aber
  eine DNS-Übung, keine Panel-Abnahme.
* **Viele Namen an einem Auftrag.** Zwei Records (Wildcard + Parent) sind der
  Regelfall; ein Auftrag mit zweistelligen SAN-Zahlen prüft dieselbe Mechanik
  langsamer, nicht anders.
* **Rate-Limits und Wiederholungsmuster.** Der Client wiederholt nach eigenem
  Muster ([`OFFEN.md`](OFFEN.md), Abschnitt 3: feinere Steuerung offen).
* **Produktions-Directory.** Für den Nachweis reicht Staging; die Mechanik ist
  identisch, nur der Vertrauensstatus der Kette unterscheidet sich.
* **Gleichzeitige Bedienung.** Zwei Personen, die denselben Auftrag starten,
  ersetzen sich gegenseitig (der letzte gewinnt); ein Schloss je Site gibt es
  nicht. Für einen Einzelplatzbetrieb ist das hinnehmbar, für mehrere Operatoren
  wäre es ein eigener Punkt.

## 9. Ergebnis des Durchlaufs am 5.12.2026

Zone `example.com` bei einem DNS-Anbieter mit API (`dig NS` zeigt dessen
Nameserver, SOA im gleichen Haus), Site `shop`, Testnamen
`*.dnstest.example.com` + `dnstest.example.com`, Staging.

| Punkt | Ergebnis |
|---|---|
| 2 Auftrag | `dns-01 order open`, ein Name, zwei Werte, `acme-pending.json`, kein PEM |
| 3 Verteilung | beide Werte bei Systemresolver, 1.1.1.1, 8.8.8.8, 9.9.9.9 |
| 4 Ausstellung | `Valid`, SAN = Wildcard + Parent, `"challenge": "dns-01"`, Kette 4, SPKI identisch |
| 4 Vhost | `server_name *.dnstest… dnstest…`, `nginx -t` ok, Fingerabdruck live = Datei, `200` für Subdomain und Apex — lokal **und** von außen über `57000` |
| 5 Fehlversuch | `order ended in status Invalid`, PEMs/SANs unverändert, Auftrag bleibt; nachgeholt am 5.12.2026 über den Web-Knopf: `certificate_dns_finish_failed` steht in `/audit` (siehe unten) |
| 6 Erneuerung | `WARN … needs a manual renewal slug=shop`, kein Auftrag, `0` erneuert |
| 7 Rückweg | kein `dns-abort`; Verwerfen per `dns-start`/Import/`rm` |

**Der letzte Punkt aus §5 ist am 5.12.2026 nachgeholt.** Er braucht den
Web-Pfad: `certificate_dns_finish_failed` wird an genau einer Stelle
geschrieben, in `crates/panel-web/src/routes/sites.rs`, im Zweig nach
`DaemonError::Remote` — also nur, wenn der Aufruf über die Seite kommt. Der Weg
über `panelctl site dns-finish` (→ `Request::AcmeDnsFinish`) protokolliert
nichts, und ein Ersatz über die API fehlt (`api_tokens` ist leer, die Route
nimmt `Form<CsrfForm>` plus `guard_write`). Also Auftrag per `panelctl site
dns-start` öffnen, auf `/sites/shop/certificate` **Prüfen und ausstellen**
drücken, danach `acme-pending.json` löschen. Ergebnis: die Seite kam mit „Die
Zertifizierungsstelle hat den Auftrag nicht bestätigt: ACME: certificate order
ended in status Invalid“ zurück, die Records standen weiter da, und `/audit`
zeigte `certificate_dns_finish_failed` für `shop` mit demselben Text, dem
Akteur und der Adresse des Browsers. `sha256sum` der beiden PEM war vor und nach
dem Versuch identisch, `acme-pending.json` lag danach weiter da und wurde von
Hand entfernt; die Site lieferte unverändert denselben Fingerabdruck, `200` für
Apex und Subdomain. Die Gegenprobe „ohne Zone“ endet wie beschrieben: `no open
DNS challenge in …: start the order again` mit `EXIT=1`, ohne die CA zu fragen —
`finish_dns_order` liest `acme-pending.json` vor dem ersten Netzzugriff.

Zwei Beobachtungen aus dem Nachlauf, die beim nächsten Mal Zeit sparen:

* **Eine wiederholte Bestellung braucht keinen Record.** Für einen Namen, den
  die CA vor kurzem schon geprüft hat, antwortet `dns-start` mit „the CA reused
  a recent validation, no record needed“ und null Records — ein Klick auf
  „Prüfen und ausstellen“ würde dann **gelingen**. Wer den Fehlerfall zeigen
  will, nimmt einen frischen Namen (hier `*.kaputt2.dnstest.example.com`); der
  erste Anlauf mit `dnstest.example.com` hätte nichts bewiesen.
* **Die Journal-Zeile nennt die Konfiguration, nicht die CA.** `start_dns_order`
  protokolliert `directory=%self.config.directory` — in diesem Anschluss stand
  dort Produktion, der Auftrag lief aber gegen Staging: `AcmeIssuer::account`
  liest `acme-account.json`, und
  `instant_acme::AccountBuilder::from_credentials` baut den Client aus dem
  **dort gespeicherten** `directory` (die Konfiguration wird nur für die
  Entscheidung `needs_issue` und für Log/Anzeige benutzt). Für diese Abnahme war
  das der gewünschte Fall — der absichtliche Fehlversuch kostete kein
  Produktionskontingent. Im Betrieb ist es eine Falle: ein gespeichertes Konto
  bei einer anderen CA wird weiter benutzt, während Log und Konfiguration
  Produktion sagen; wer die CA wirklich wechseln will, muss das Konto neu
  anlegen (die Kontoadresse lässt sich laut
  [`OFFEN.md`](OFFEN.md) Abschnitt 2 umstellen, `update_account` lehnt eine
  fremde Directory ausdrücklich ab).

Drei Befunde, die nicht das Zertifikat betreffen, aber beim Betrieb auffallen:

* **Gehören 80 und 443 einem anderen Gerät, hängt die VM an einem freien Port.**
  In diesem Anschluss beantwortete ein NAS beide Ports (`Server: noindex`,
  fremdes Zertifikat), die VM war über `57000 → VM:443` erreichbar (`/healthz`
  nannte die laufende Version). Der Wildcard-Test lief dort genauso: `--resolve`
  auf `198.51.100.7:57000` mit SNI `foo.dnstest.example.com` lieferte denselben
  Fingerabdruck, `200` für Subdomain und Apex. Für **http-01** nützt der Port
  nichts — die CA prüft Port 80, und der gehört dem anderen Gerät; ohne Eingriff
  an Router oder NAS bleibt dns-01 der einzige Weg. Achtung beim Verallgemeinern:
  ein weiterer offener Port (`8443`) war **nicht** die VM, dort antwortete ein
  fremder Apache. Wer prüfen will, ob er die richtige Kiste erwischt, vergleicht
  Fingerabdruck und `/healthz`.
* **443 blieb beim NAS, weil dort fremde Namen hängen.** Auf dem Gerät lagen 24
  Reverse-Proxy-Einträge, 21 davon Namen aus einer fremden DDNS-Zone auf
  Container im LAN — ein Umzug der Portfreigabe hätte sie von außen gekappt, und
  für diese Namen kann die VM kein Zertifikat bekommen. Stattdessen ein Eintrag
  `example.com → https://203.0.113.120:443` (Weg b in
  [`INSTALL-UBUNTU.md`](INSTALL-UBUNTU.md) §4.5). Damit Audit-Log und
  Client-Sperre in `panel-web` echt bleiben, vertraut der UI-Vhost
  `X-Forwarded-For` von `203.0.113.5` (`set_real_ip_from`,
  `real_ip_recursive`); nachgemessen steht im `access.log` die Client-Adresse und
  nicht der Proxy.
* **`panelctl site apply` legt keine Zeile in `sites` an.** `save_site` lebt nur
  in `crates/panel-web/src/db.rs`; der Daemon rendert Vhost und Docroot. `shop`
  stand in `sites-enabled`, fehlte im Panel und wurde nach dem Durchlauf von Hand
  ergänzt (`slug`, `docroot`, `tls = acme`, Domains primär `dnstest.…` plus
  `*.dnstest.…`), geschrieben als `panelweb`, damit `panel.db-wal` nicht root
  gehört. Ein Deploy aus der Oberfläche ruft kein `SiteApply` — der Vhost bleibt
  also, wie er abgenommen wurde. Gilt für jeden CLI-Deploy.

Mit dem Nachlauf ist die Abnahme vollständig: `/sites/shop/certificate` zeigte
Status **gültig**, 63 Tage Restlaufzeit (bis 7.2.2027), SAN Wildcard **und**
Parent, Erneuerung „manuell — über DNS bestätigt“, und beide Audit-Wege sind
gesehen (Erfolg `certificate_dns_finish` am 5.12., Fehler
`certificate_dns_finish_failed` im Nachlauf). Offen bleiben nur Dinge, die nicht
zur Challenge gehören: der Inhalt der Site, der Handgriff am vorschaltenden
Gerät (Eintrag `example.com → https://203.0.113.120:443`, Zertifikat für den
Namen) und die Kontoadresse der CA. `shop` liefert weiter den Platzhalter
(`PLACEHOLDER_HTML` aus `crates/panel-system/src/release.rs:16`), weil auf der
VM kein Quelltext liegt. `acme_directory` steht seit dem 5.12.2026 wieder auf
Produktion (`/etc/kodimans/panel.toml`); gespeichertes Konto und Paar sind aber
noch die der Staging-CA — für ein Produktionspaar braucht es einen Auftrag mit
einem Konto bei der Produktions-Directory.
