# Abnahme: Ping-Schalter und Port-Weiterleitung auf einer VM

Diese Regeln schreibt das Panel in `/etc/ufw/before.rules` — eine Datei, die
`ufw` bei jedem `reload` auswertet und deren Fehler den Host vom Netz trennen
können. Unit-Tests prüfen den Text, nicht den Kernel. Deshalb gehört der
folgende Durchlauf auf eine **Test-VM**, nicht auf einen Kundenserver.

Voraussetzungen: Ubuntu 22.04/24.04, `ufw` installiert und aktiv, ein
SSH-Zugang, den die Abnahme nicht verliert (Konsole/Recovery der VM
bereithalten), ein zweiter Host im selben Netz als Weiterleitungsziel mit
laufendem `python3 -m http.server 8080`.

## 1. Ausgangslage festhalten

```bash
sudo cp /etc/ufw/before.rules /root/before.rules.orig
sudo ufw status verbose
sudo iptables-save  > /root/iptables.orig
sudo ip6tables-save > /root/ip6tables.orig
ping -c 1 <Server-IP>            # von einem zweiten Host aus
```

## 2. Ping abschalten

Im Panel: **Firewall → Ping → „Ping abschalten“**.

Erwartet:

* Die Seite meldet „verwirft Ping“ und im Audit-Log steht `firewall_icmp`.
* `sudo grep -n "kodimans-panel" /etc/ufw/before.rules` zeigt **zwei** Marker
  (`>>>` und `<<<`), dazwischen fünf `-A`-Zeilen (vier ICMP-ACCEPTs, ein DROP).
* Der Block steht **oberhalb** von `# ok icmp codes for INPUT`:
  `grep -n "ok icmp codes\|kodimans-panel" /etc/ufw/before.rules`.
* `ping -c 1 <Server-IP>` vom zweiten Host: **100 % Paketverlust**.
* `ping -c 1 <Server-IP>` **auf** dem Server: antwortet (Loopback bleibt frei).
* `traceroute <Server-IP>` vom zweiten Host läuft weiter durch — unterwegs
  antworten die Router, nur der letzte Hop bleibt stumm.
* `sudo ufw status verbose` ist unverändert (der Block steht nicht in der
  Tabelle, das ist so gewollt).

## 3. Ping wieder erlauben

Im Panel: **„Ping erlauben“**.

Erwartet:

* `grep -c kodimans-panel /etc/ufw/before.rules` → `0`.
* `diff /root/before.rules.orig /etc/ufw/before.rules` → **keine Ausgabe**.
* `ping -c 1 <Server-IP>` antwortet wieder.

## 4. Port-Weiterleitung

Ziel: `<Ziel-IP>:8080` (der zweite Host). Im Panel:
**Port-Weiterleitung → 9000, TCP, `<Ziel-IP>`, 8080, Schnittstelle leer,
MASQUERADE an**.

Erwartet:

* `grep -A4 '^\*nat' /etc/ufw/before.rules` zeigt den verwalteten Block mit
  `-A PREROUTING … -j DNAT --to-destination <Ziel-IP>:8080` und
  `-A POSTROUTING … -j MASQUERADE`.
* `grep ip_forward /etc/ufw/sysctl.conf` → `net/ipv4/ip_forward=1`.
* `sudo sysctl net.ipv4.ip_forward` → `= 1`.
* `curl -s http://<Server-IP>:9000/` liefert die Verzeichnisliste des zweiten
  Hosts.
* `sudo ufw status verbose` zeigt **keine** FWD-Zeile — die Weiterleitung
  steht in `before.rules`, nicht in `ufw`'s Regeltabelle. Erwartet.

## 5. Aufräumen

Im Panel: **Entfernen**.

Erwartet:

* `grep -c kodimans-panel /etc/ufw/before.rules` → `0`.
* `grep -c '^\*nat' /etc/ufw/before.rules` → wie in `before.rules.orig`
  (die Hülle verschwindet, wenn das Panel sie angelegt hat).
* `sudo iptables-save -t nat | grep -c DNAT` → `0`.
* `curl http://<Server-IP>:9000/` → Verbindung abgelehnt.
* `diff /root/before.rules.orig /etc/ufw/before.rules` → keine Ausgabe.

## 6. Rückweg, wenn etwas schiefgeht

```bash
sudo cp /root/before.rules.orig /etc/ufw/before.rules
sudo ufw reload
sudo iptables-save | diff /root/iptables.orig - | head -40
```

Das Panel macht denselben Schritt selbst, wenn `ufw reload` eine neue Datei
ablehnt: alte Datei zurückschreiben, erneut laden, Fehler melden. Die Sicherung
liegt zusätzlich unter `/etc/ufw/before.rules.kodimans.bak` (einmalig, vor der
ersten Änderung).

## 7. Was die Abnahme nicht abdeckt

* **IPv6-Weiterleitung.** DNAT läuft hier über `iptables`; `ip6tables` hat eine
  eigene Tabelle, die das Panel nicht verwaltet. Das Formular lehnt ein
  IPv6-Ziel mit einem Satz ab, der das sagt.
* **Docker.** Ein vorhandener `*nat`-Abschnitt wird weiterbenutzt, aber Docker
  setzt seine Ketten zur Laufzeit selbst neu; nach einem Docker-Neustart kann
  `ufw reload` dessen Regeln verwerfen. Wer beides betreibt, prüft das im
  Betrieb und nicht in dieser Abnahme.
* **NAT hinter NAT.** `MASQUERADE` ist die übliche Wahl für ein Ziel hinter
  diesem Server; im selben Subnetz ist es falsch (asymmetrisches Routing). Die
  Seite erklärt den Unterschied, die Entscheidung bleibt beim Betreiber.
