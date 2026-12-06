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

## 6a. Durchgeführt am 5.12.2026 (0.3.7) — mit einem Befund

Auf der Test-VM (`kodiman-panel-test`, 203.0.113.120, Ubuntu 24.04, `ufw`
active, Konto `DeepSeek`), Weiterleitungsziel NAS `203.0.113.5:5000`, Client
der Mac im selben Netz. Ausgangslage: `before.rules` 2537 B, kein `*nat`, kein
Panel-Block, `# ok icmp codes for INPUT` in Zeile 33, `ip_forward=1`.

| Schritt | Ergebnis |
|---------|----------|
| 2 Ping aus | Marker Zeile 33/39, dazwischen **fünf** `-A`-Zeilen, Block über Zeile 41; `ping` vom Mac **100 % Verlust**; Loopback und eigene IP antworten; `echo-reply` kommt durch (VM pingt den Mac, 2/2); `/audit` zeigt `firewall_icmp` + „Ping verworfen"; `ufw status verbose` unverändert |
| 3 Ping an | `grep -c kodimans-panel` → 0, `diff` gegen die Sicherung **leer**, kein `echo-request -j DROP` mehr in `iptables-save`, `ping` 2/2 |
| 4 Weiterleitung | `DNAT` + `MASQUERADE` im `*nat`-Block, `sysctl.conf` Zeile 43 `net/ipv4/ip_forward=1`, `ufw status` ohne FWD-Zeile; `curl` vom Mac auf `:19000` → **200**, Antwort **byte-identisch** mit dem direkten Zugriff auf die NAS |
| 5 Entfernen | Marker 0, kein `*nat`-Abschnitt mehr, `diff` leer, `curl :19000` → keine Verbindung, Sicherung `.kodimans.bak` liegt |
| 6 Rückweg | nicht nötig — Datei kam bei jedem Schritt von selbst zurück |

**Der Befund:** `iptables-save -t nat | grep -c DNAT` war nach Schritt 5 **1**,
nicht 0. Ursache ist `ufw` selbst: `reload` baut die `*nat`-Tabelle nicht neu
auf, sondern **hängt** die Zeilen aus `before.rules` an. Die alte Regel blieb
also im Kern stehen. Das ist nicht nur Kosmetik — nachgemessen: eine danach
**neu** angelegte Weiterleitung auf denselben Port (19000 → Mac:8080) landete
hinter der alten (19000 → NAS:5000), und weil `iptables` die erste passende
Regel nimmt, griff weiter die alte. `curl :19000` lief ins Leere (000), obwohl
Datei und Seite die neue Regel zeigten. Die MASQUERADE-Zeile in
`POSTROUTING` blieb ebenso liegen (sie würde lokal erzeugten Verkehr zu diesem
Ziel mit-SNATen).

Behoben in `crates/panel-system/src/ufwfiles.rs`: `prune_nat` nimmt **vor** dem
`ufw reload` die DNAT-Zeilen (`PREROUTING`) und die MASQUERADE-Zeilen
(`POSTROUTING`) aus dem Kern — aber nur, was exakt dem Muster dieses Moduls
entspricht (`-p tcp|udp`, `--dport`, `-j DNAT --to-destination IPv4[:PORT]`
bzw. `-d IPv4/32 … -j MASQUERADE`). Fremde Regeln (Docker) bleiben stehen.
Danach legt `ufw` genau die Regeln aus der Datei an, ohne Dubletten. Der
Rückweg beim gescheiterten Reload räumt ebenso. Tests:
`a_changed_forward_is_not_shadowed_by_its_old_rule` (ohne den Fix rot: 0 statt
2 Löschungen), `removing_the_last_forward_takes_its_rules_out_of_the_kernel`,
`foreign_nat_rules_are_left_alone`, `delete_args_accepts_only_the_panels_own_shape`.

Damit ist die Zeile „`sudo iptables-save -t nat | grep -c DNAT` → `0`" aus
Schritt 5 ab dem Paket mit diesem Fix erfüllt. Mit 0.3.7 gilt sie nicht: dort
bleibt eine Regel stehen, bis der Host neu startet (wirkungslos, solange keine
FORWARD-Erlaubnis für ihr Ziel existiert — die entfernt `ufw reload` schon).

Zwei Punkte, die dieser Aufbau nicht zeigt: `traceroute` vom Mac blieb bei
**allen** Hops stumm, weil Client und Server im selben `/24` liegen und es
damit keinen Zwischenrouter gibt, dessen Antwort die PMTU-Regeln belegen
könnte; ersatzweise ist oben der `echo-reply`-Durchlass belegt. Und
`net/ipv4/ip_forward=1` bleibt nach dem Entfernen der letzten Weiterleitung
absichtlich stehen (andere Dienste brauchen es; ohne DNAT leitet es nichts
weiter, `DEFAULT_FORWARD_POLICY` bleibt `DROP`).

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
