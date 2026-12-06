//! Was `ufw` selbst nicht kann: ICMP-Politik und Port-Weiterleitung.
//!
//! `ufw deny icmp` schreibt eine Regel in `ufw-user-input` — diese Kette läuft
//! **nach** `ufw-before-input`, und dort steht das ACCEPT für `echo-request`.
//! Ein Paket, das die Kette vorher mit ACCEPT verlässt, sieht das spätere DROP
//! nie. `ufw deny icmp` ist deshalb wirkungslos, und DNAT kennt `ufw` gar nicht.
//!
//! Der einzige verlässliche Ort ist ein **verwalteter Block** in
//! `/etc/ufw/before.rules`, zwischen zwei Markern:
//!
//! * Der Filter-Teil steht **vor** dem Kommentar `# ok icmp codes for INPUT`,
//!   also vor dem ACCEPT, das er überstimmen soll. Fehlt diese Marke, bricht
//!   [`splice`] ab — eine Regel an der falschen Stelle wäre schlimmer als keine.
//! * Der NAT-Teil steht in einem `*nat`-Abschnitt. Gibt es schon einen (Docker,
//!   Handarbeit), werden die Zeilen **dort** eingefügt; ein zweiter Abschnitt
//!   würde die Ketten neu deklarieren und fremde Regeln wegwerfen.
//!
//! Nichts hier schreibt ungeprüft: [`apply`] sichert die alte Datei, schreibt
//! die neue, ruft `ufw reload` und stellt die alte Datei samt Reload wieder her,
//! wenn der Reload scheitert. `ufw reload` ist der einzige Weg, der die Datei
//! wirklich benutzt — `ufw allow` würde sie ignorieren.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Result, SystemError};
use crate::firewall::Proto;

/// Anfang des verwalteten Blocks. Der Text ist absichtlich lang: Wer die Datei
/// von Hand öffnet, soll sehen, dass hier nichts von Hand hineingehört.
pub const MARK_BEGIN: &str = "# >>> kodimans-panel — verwaltet, nicht von Hand ändern";
/// Ende des verwalteten Blocks (in jedem der beiden Abschnitte).
pub const MARK_END: &str = "# <<< kodimans-panel";

/// Die Marke, vor der der Filter-Teil stehen muss.
///
/// `ufw` schreibt sie seit Jahren unverändert in `before.rules`; sie ist der
/// Anker, der die Reihenfolge garantiert.
const ICMP_ANCHOR: &str = "# ok icmp codes for INPUT";

/// ICMP-Typen, die immer erlaubt bleiben.
///
/// Ohne sie bricht die Pfad-MTU-Erkennung (ein Router meldet „zu groß“ per
/// `destination-unreachable`/`fragmentation-needed`), und eine gesperrte
/// Gegenstelle sieht aus wie ein Timeout statt wie ein Fehler. `ufw` erlaubt
/// sie in seiner Standarddatei ebenfalls — der Block wiederholt sie, damit ein
/// gesperrter Ping nicht versehentlich auch sie erwischt.
const ICMP_ALWAYS: &[&str] = &[
    "destination-unreachable",
    "time-exceeded",
    "parameter-problem",
    "echo-reply",
];

/// Wo die beiden verwalteten Dateien liegen.
#[derive(Debug, Clone)]
pub struct Paths {
    pub before: PathBuf,
    pub sysctl: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            before: PathBuf::from("/etc/ufw/before.rules"),
            sysctl: PathBuf::from("/etc/ufw/sysctl.conf"),
        }
    }
}

impl Paths {
    /// Die Sicherung, die [`apply`] vor der ersten Änderung anlegt.
    pub fn backup(&self) -> PathBuf {
        PathBuf::from(format!("{}.kodimans.bak", self.before.display()))
    }
}

/// Antwortet der Server auf Ping von außen?
///
/// `echo_request: true` ist der Zustand ohne Block — `ufw` erlaubt es von
/// Haus aus. Nur das Abschalten schreibt Regeln.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icmp {
    pub echo_request: bool,
}

impl Default for Icmp {
    fn default() -> Self {
        Self { echo_request: true }
    }
}

impl Icmp {
    /// `true` heißt: kein Block nötig, `ufw`'s Standard gilt.
    pub fn is_default(&self) -> bool {
        self.echo_request
    }
}

/// Eine Port-Weiterleitung: eingehender Port → Adresse im internen Netz.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// Nur `tcp` oder `udp`: ein Port ohne Protokoll lässt sich nicht
    /// weiterleiten, und zwei Regeln aus einem Formular wären eine Überraschung.
    pub proto: Proto,
    /// Port auf der öffentlichen Seite.
    pub port: u16,
    /// Ziel im internen Netz — IPv4, weil DNAT hier über `iptables` läuft.
    pub to: Ipv4Addr,
    /// Port auf dem Ziel.
    pub to_port: u16,
    /// `MASQUERADE` für das Ziel: nötig, wenn es den Client nicht selbst
    /// erreicht (anderes Netz hinter diesem Server), falsch im selben Netz.
    pub masquerade: bool,
    /// Eingangsschnittstelle; `None` heißt „egal welche“.
    pub iface: Option<String>,
}

impl Forward {
    /// Validate one forwarding rule from untrusted parts.
    pub fn new(
        proto: Proto,
        port: u16,
        to: &str,
        to_port: u16,
        masquerade: bool,
        iface: Option<&str>,
    ) -> Result<Self> {
        if !matches!(proto, Proto::Tcp | Proto::Udp) {
            return Err(SystemError::Invalid(
                "Eine Weiterleitung braucht ein Protokoll — bitte TCP oder UDP wählen. \
                 „TCP+UDP“ wären zwei Regeln aus einem Formular."
                    .into(),
            ));
        }
        if port == 0 || to_port == 0 {
            return Err(SystemError::Invalid(
                "Port 0 gibt es nicht — erlaubt sind 1 bis 65535.".into(),
            ));
        }

        let to = validate_target(to)?;
        let iface = match iface.map(str::trim).filter(|raw| !raw.is_empty()) {
            Some(raw) => Some(validate_iface(raw)?),
            None => None,
        };

        Ok(Self {
            proto,
            port,
            to,
            to_port,
            masquerade,
            iface,
        })
    }

    /// `8080/tcp → 10.0.0.5:80` — wie Tabelle und Audit-Log es lesen.
    pub fn describe(&self) -> String {
        format!(
            "{}/{} → {}:{}",
            self.port,
            self.proto.as_str(),
            self.to,
            self.to_port
        )
    }

    /// Zwei Regeln auf demselben öffentlichen Port und Protokoll würden sich im
    /// Kernel gegenseitig überschreiben — die letzte gewinnt, ohne Meldung.
    fn conflicts_with(&self, other: &Self) -> bool {
        self.port == other.port && self.proto == other.proto && self.iface == other.iface
    }
}

/// Der verwaltete Teil von `before.rules`, so wie die Seite ihn zurückliest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub icmp: Icmp,
    pub forwards: Vec<Forward>,
    /// Der Host hat einen Block — irgendwann von diesem Panel geschrieben.
    pub present: bool,
}

impl State {
    /// Nichts zu schreiben: `ufw`'s eigener Standard ist, was wir wollen.
    pub fn is_empty(&self) -> bool {
        self.icmp.is_default() && self.forwards.is_empty()
    }

    /// Prüft die Regeln gegeneinander — das Formular fügt eine hinzu, also
    /// entscheidet hier, ob sie sich mit einer bestehenden beißt.
    pub fn with_forward(self, forward: Forward) -> Result<Self> {
        if let Some(clash) = self
            .forwards
            .iter()
            .find(|known| known.conflicts_with(&forward))
        {
            return Err(SystemError::Invalid(format!(
                "Port {}/{} wird bereits nach {} weitergeleitet — bitte zuerst die andere \
                 Regel entfernen.",
                forward.port,
                forward.proto.as_str(),
                clash.describe()
            )));
        }
        let mut forwards = self.forwards;
        forwards.push(forward);
        forwards.sort_by(|left, right| {
            (left.port, left.proto.as_str()).cmp(&(right.port, right.proto.as_str()))
        });
        Ok(Self {
            icmp: self.icmp,
            forwards,
            present: self.present,
        })
    }

    /// Die Regel, die das Formular meint — oder der Satz, warum es sie nicht gibt.
    pub fn find_forward(&self, port: u16, proto: Proto, to_port: u16) -> Result<&Forward> {
        self.forwards
            .iter()
            .find(|known| known.port == port && known.proto == proto && known.to_port == to_port)
            .ok_or_else(|| {
                SystemError::Invalid(format!(
                    "Keine Weiterleitung für Port {}/{} nach Port {to_port} — die Seite ist \
                     veraltet, bitte neu laden.",
                    port,
                    proto.as_str()
                ))
            })
    }

    /// Dieselbe Regel ohne die gefundene.
    pub fn without_forward(&self, forward: &Forward) -> Self {
        Self {
            icmp: self.icmp,
            forwards: self
                .forwards
                .iter()
                .filter(|known| *known != forward)
                .cloned()
                .collect(),
            present: self.present,
        }
    }
}

/// Das Ziel einer Weiterleitung: IPv4, kein Panel-Adressat.
///
/// Abgelehnt werden Loopback, `0.0.0.0`, Broadcast, Multicast und Link-Local.
/// Die letzten beiden sind kein Purismus: `169.254.169.254` ist auf jedem
/// Cloud-Server die Metadaten-Schnittstelle mit Instanz-Rolle und Tokens — eine
/// Weiterleitung dorthin würde sie aus dem Internet erreichbar machen, und das
/// ist genau der Fehler, für den ein Weiterleitungsformular gebaut wird.
fn validate_target(raw: &str) -> Result<Ipv4Addr> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(SystemError::Invalid(
            "Bitte eine Ziel-Adresse angeben — Beispiele: 10.0.0.5 oder 192.168.1.20.".into(),
        ));
    }
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(SystemError::Invalid(format!(
            "Die Ziel-Adresse `{text}` darf keine Leerzeichen enthalten."
        )));
    }

    let Ok(target) = text.parse::<Ipv4Addr>() else {
        let hint = if text.parse::<Ipv6Addr>().is_ok() {
            " — IPv6-Weiterleitung braucht `ip6tables`, das verwaltet diese Seite nicht."
        } else {
            " — erlaubt ist eine IPv4-Adresse wie 10.0.0.5."
        };
        return Err(SystemError::Invalid(format!(
            "Die Ziel-Adresse `{text}` ist keine IPv4-Adresse{hint}"
        )));
    };

    let refusal = if target.is_loopback() {
        Some("Loopback ist der Server selbst")
    } else if target.is_unspecified() {
        Some("0.0.0.0 ist keine Adresse")
    } else if target.is_broadcast() {
        Some("die Broadcast-Adresse ist kein Host")
    } else if target.is_multicast() {
        Some("Multicast-Adressen sind keine Hosts")
    } else if target.is_link_local() {
        Some("Link-Local ist reserviert (169.254.0.0/16, u. a. die Metadaten-Schnittstelle)")
    } else {
        None
    };
    if let Some(reason) = refusal {
        return Err(SystemError::Invalid(format!(
            "`{target}` ist als Weiterleitungsziel nicht erlaubt: {reason}."
        )));
    }

    Ok(target)
}

/// Ein Schnittstellenname, wie ihn der Kernel vergibt (`eth0`, `ens18`,
/// `br-1a2b3c`, `enp0s3`, `wg0`) — höchstens 15 Zeichen, kein Leerzeichen.
fn validate_iface(raw: &str) -> Result<String> {
    let ok = raw.len() <= 15
        && !raw.starts_with('-')
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '@'));
    if ok {
        Ok(raw.to_string())
    } else {
        Err(SystemError::Invalid(format!(
            "`{raw}` ist kein Schnittstellenname — erlaubt sind bis zu 15 Zeichen aus \
             Buchstaben, Ziffern und `_ - . : @`, Beispiele: eth0, ens18, wg0."
        )))
    }
}

/// Die Filter-Zeilen des Blocks: ICMP-Politik und die FORWARD-Erlaubnisse.
///
/// `ufw`'s `DEFAULT_FORWARD_POLICY` ist `DROP` — ohne die ACCEPT-Zeilen kommt
/// ein weitergeleitetes Paket zwar durch DNAT, aber nicht durch `FORWARD`.
fn filter_lines(state: &State) -> Vec<String> {
    let mut lines = Vec::new();
    if !state.icmp.echo_request {
        for kind in ICMP_ALWAYS {
            lines.push(format!(
                "-A ufw-before-input -p icmp --icmp-type {kind} -j ACCEPT"
            ));
        }
        lines.push("-A ufw-before-input -p icmp --icmp-type echo-request -j DROP".to_string());
    }
    for forward in &state.forwards {
        let mut line = String::from("-A ufw-before-forward");
        if let Some(iface) = &forward.iface {
            line.push_str(&format!(" -i {iface}"));
        }
        line.push_str(&format!(
            " -p {} -d {}/32 --dport {} -j ACCEPT",
            forward.proto.as_str(),
            forward.to,
            forward.to_port
        ));
        lines.push(line);
    }
    lines
}

/// Die NAT-Zeilen: DNAT auf das Ziel, optional MASQUERADE für den Rückweg.
fn nat_lines(state: &State) -> Vec<String> {
    let mut lines = Vec::new();
    for forward in &state.forwards {
        let mut line = String::from("-A PREROUTING");
        if let Some(iface) = &forward.iface {
            line.push_str(&format!(" -i {iface}"));
        }
        line.push_str(&format!(
            " -p {} --dport {} -j DNAT --to-destination {}:{}",
            forward.proto.as_str(),
            forward.port,
            forward.to,
            forward.to_port
        ));
        lines.push(line);

        if forward.masquerade {
            lines.push(format!(
                "-A POSTROUTING -d {}/32 -p {} --dport {} -j MASQUERADE",
                forward.to,
                forward.proto.as_str(),
                forward.to_port
            ));
        }
    }
    lines
}

/// Eine Zeile im Block, die zu `ufw` geht — oder ein Kommentar/Leerzeile.
fn is_rule(line: &str) -> bool {
    line.starts_with("-A ") || line.starts_with("-I ")
}

/// Liest den verwalteten Teil zurück.
///
/// Die Regeln selbst sind die Quelle der Wahrheit — nicht ein Kommentar
/// daneben, der veralten könnte.
pub fn parse(text: &str) -> State {
    let mut state = State::default();

    for line in text.lines() {
        let line = line.trim();
        if line == MARK_BEGIN {
            state.present = true;
            continue;
        }
        if !is_rule(line) {
            continue;
        }

        if line.contains("--icmp-type echo-request") && line.ends_with("-j DROP") {
            state.icmp.echo_request = false;
            continue;
        }

        if line.starts_with("-A PREROUTING") {
            let Some(port) = token_after(line, "--dport").and_then(|raw| raw.parse::<u16>().ok())
            else {
                continue;
            };
            let Some(to) = token_after(line, "--to-destination") else {
                continue;
            };
            let Some((address, to_port)) = to.split_once(':') else {
                continue;
            };
            let (Ok(to), Ok(to_port)) = (address.parse::<Ipv4Addr>(), to_port.parse::<u16>())
            else {
                continue;
            };
            let Some(proto) = token_after(line, "-p").and_then(proto_of) else {
                continue;
            };
            state.forwards.push(Forward {
                proto,
                port,
                to,
                to_port,
                masquerade: false,
                iface: token_after(line, "-i").map(str::to_string),
            });
            continue;
        }

        // `MASQUERADE` steht in `POSTROUTING` und gehört zur DNAT-Regel davor:
        // gleiche Zieladresse, gleiches Protokoll, gleicher Zielport.
        if line.starts_with("-A POSTROUTING") && line.ends_with("-j MASQUERADE") {
            let Some(address) = token_after(line, "-d").and_then(|raw| raw.split('/').next())
            else {
                continue;
            };
            let Some(proto) = token_after(line, "-p").and_then(proto_of) else {
                continue;
            };
            let Some(to_port) =
                token_after(line, "--dport").and_then(|raw| raw.parse::<u16>().ok())
            else {
                continue;
            };
            if let Some(forward) = state.forwards.iter_mut().find(|known| {
                known.to.to_string() == address && known.proto == proto && known.to_port == to_port
            }) {
                forward.masquerade = true;
            }
        }
    }

    state.forwards.sort_by(|left, right| {
        (left.port, left.proto.as_str()).cmp(&(right.port, right.proto.as_str()))
    });
    state
}

/// Der Wert hinter einem Flag (`--dport 80` → `80`).
fn token_after<'a>(line: &'a str, flag: &str) -> Option<&'a str> {
    let mut words = line.split_whitespace();
    while let Some(word) = words.next() {
        if word == flag {
            return words.next();
        }
    }
    None
}

/// `tcp`/`udp` aus einer Regelzeile. `any` gibt es in diesem Block nicht.
fn proto_of(raw: &str) -> Option<Proto> {
    match raw {
        "tcp" => Some(Proto::Tcp),
        "udp" => Some(Proto::Udp),
        _ => None,
    }
}

/// Entfernt die verwalteten Blöcke samt Markern.
fn strip(text: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    let mut skip_blank = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == MARK_BEGIN {
            inside = true;
            continue;
        }
        if trimmed == MARK_END {
            inside = false;
            // Die Leerzeile hinter dem Block gehört zu ihm, sonst wüchse die
            // Datei bei jedem Speichern um eine Zeile.
            skip_blank = true;
            continue;
        }
        if inside {
            continue;
        }
        if skip_blank {
            skip_blank = false;
            if trimmed.is_empty() {
                continue;
            }
        }
        out.push(line);
    }
    let mut joined = out.join("\n");
    // `lines()` verliert ein abschließendes Newline; die Datei hatte eins.
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// Entfernt einen `*nat`-Abschnitt, der nur noch unsere Deklarationen enthält.
///
/// Sonst bliebe nach dem Löschen der letzten Weiterleitung ein Abschnitt
/// stehen, der bei jedem `ufw reload` die `PREROUTING`-Kette neu deklariert —
/// also fremde Regeln wegwirft, ohne dass es dafür einen Grund gibt.
fn drop_empty_nat(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines.iter().position(|line| line.trim() == "*nat") else {
        return text.to_string();
    };
    let Some(end) = lines[start..]
        .iter()
        .position(|line| line.trim() == "COMMIT")
        .map(|offset| start + offset)
    else {
        return text.to_string();
    };

    let meaningful = lines[start + 1..end].iter().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty()
            && trimmed != ":PREROUTING ACCEPT [0:0]"
            && trimmed != ":POSTROUTING ACCEPT [0:0]"
    });
    if meaningful {
        return text.to_string();
    }

    let mut kept: Vec<&str> = Vec::new();
    kept.extend_from_slice(&lines[..start]);
    // Die Leerzeile, die den Abschnitt abgrenzt, geht mit.
    let mut rest = end + 1;
    while rest < lines.len() && lines[rest].trim().is_empty() {
        rest += 1;
    }
    kept.extend_from_slice(&lines[rest..]);

    let mut joined = kept.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// Fügt die NAT-Zeilen ein: in einen vorhandenen `*nat`-Abschnitt oder als
/// neuen Abschnitt vor `*filter`.
fn insert_nat(text: &str, lines: &[String]) -> Result<String> {
    let all: Vec<&str> = text.lines().collect();
    let block: Vec<String> = std::iter::once(MARK_BEGIN.to_string())
        .chain(lines.iter().cloned())
        .chain(std::iter::once(MARK_END.to_string()))
        .collect();

    if let Some(start) = all.iter().position(|line| line.trim() == "*nat") {
        let Some(end) = all[start..]
            .iter()
            .position(|line| line.trim() == "COMMIT")
            .map(|offset| start + offset)
        else {
            return Err(SystemError::Invalid(
                "Die `/etc/ufw/before.rules` hat einen `*nat`-Abschnitt ohne `COMMIT` — \
                 bitte die Datei von Hand prüfen."
                    .into(),
            ));
        };
        let mut out: Vec<String> = all[..end].iter().map(|line| line.to_string()).collect();
        out.extend(block);
        out.extend(all[end..].iter().map(|line| line.to_string()));
        return Ok(join_with_newline(out, text));
    }

    let Some(filter) = all.iter().position(|line| line.trim() == "*filter") else {
        return Err(SystemError::Invalid(
            "Die `/etc/ufw/before.rules` hat keinen `*filter`-Abschnitt — die Datei sieht \
             nicht aus wie die von `ufw`. Es wurde nichts geändert."
                .into(),
        ));
    };

    let mut out: Vec<String> = all[..filter].iter().map(|line| line.to_string()).collect();
    out.push("*nat".to_string());
    out.push(":PREROUTING ACCEPT [0:0]".to_string());
    out.push(":POSTROUTING ACCEPT [0:0]".to_string());
    out.extend(block);
    out.push("COMMIT".to_string());
    out.push(String::new());
    out.extend(all[filter..].iter().map(|line| line.to_string()));
    Ok(join_with_newline(out, text))
}

fn join_with_newline(lines: Vec<String>, original: &str) -> String {
    let mut joined = lines.join("\n");
    if original.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

/// Fügt die Filter-Zeilen vor dem ACCEPT ein, das sie überstimmen sollen.
fn insert_filter(text: &str, lines: &[String]) -> Result<String> {
    let all: Vec<&str> = text.lines().collect();

    let before_icmp_codes = all
        .iter()
        .position(|line| line.trim().starts_with(ICMP_ANCHOR));
    let before_any_icmp = all
        .iter()
        .position(|line| line.trim().starts_with("-A ufw-before-input -p icmp"));
    let after_chain_decl = all
        .iter()
        .position(|line| line.trim() == ":ufw-before-forward - [0:0]")
        .map(|index| index + 1);

    let Some(at) = before_icmp_codes.or(before_any_icmp).or(after_chain_decl) else {
        return Err(SystemError::Invalid(
            "In `/etc/ufw/before.rules` fehlt der Abschnitt, vor dem die ICMP-Regel stehen \
             müsste („# ok icmp codes for INPUT“). Eine Regel an der falschen Stelle würde \
             nicht greifen, deshalb wurde nichts geändert."
                .into(),
        ));
    };

    let mut out: Vec<String> = all[..at].iter().map(|line| line.to_string()).collect();
    out.push(MARK_BEGIN.to_string());
    out.extend(lines.iter().cloned());
    out.push(MARK_END.to_string());
    out.push(String::new());
    out.extend(all[at..].iter().map(|line| line.to_string()));
    Ok(join_with_newline(out, text))
}

/// Baut die neue `before.rules`.
///
/// Idempotent: zweimal dieselbe [`State`] ergibt zweimal dieselbe Datei.
/// [`State::is_empty`] entfernt den Block restlos — der Host steht dann wieder
/// auf `ufw`'s eigenem Standard.
pub fn splice(text: &str, state: &State) -> Result<String> {
    let mut out = drop_empty_nat(&strip(text));
    if state.is_empty() {
        return Ok(out);
    }

    let nat = nat_lines(state);
    if !nat.is_empty() {
        out = insert_nat(&out, &nat)?;
    }
    let filter = filter_lines(state);
    if !filter.is_empty() {
        out = insert_filter(&out, &filter)?;
    }
    Ok(out)
}

/// Datei- und `ufw`-Zugriff; als Trait, damit Tests nichts anfassen.
pub trait Host: Send + Sync {
    /// Inhalt der Datei, oder `None`, wenn es sie nicht gibt.
    fn read(&self, path: &Path) -> Result<Option<String>>;
    fn write(&self, path: &Path, text: &str) -> Result<()>;
    /// `ufw reload` — lädt alle `*.rules`-Dateien neu.
    fn reload(&self) -> Result<()>;
    /// Ruft `iptables <args>` auf und liefert `stdout`. `None` heißt: `iptables`
    /// ist nicht installiert — dann gibt es auch keine Regel zu räumen.
    fn iptables(&self, args: &[&str]) -> Result<Option<String>>;
}

/// Der echte Host: `std::fs` und `/usr/sbin/ufw`.
#[derive(Debug, Clone)]
pub struct CommandHost {
    ufw: PathBuf,
}

impl CommandHost {
    pub fn new(ufw: impl Into<PathBuf>) -> Self {
        Self { ufw: ufw.into() }
    }
}

impl Default for CommandHost {
    fn default() -> Self {
        Self::new("ufw")
    }
}

impl Host for CommandHost {
    fn read(&self, path: &Path) -> Result<Option<String>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(text)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(SystemError::io(path, err)),
        }
    }

    fn write(&self, path: &Path, text: &str) -> Result<()> {
        std::fs::write(path, text).map_err(|err| SystemError::io(path, err))
    }

    fn reload(&self) -> Result<()> {
        let output = Command::new(&self.ufw)
            .arg("reload")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|err| SystemError::io(&self.ufw, err))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("{} reload", self.ufw.display()),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }

    fn iptables(&self, args: &[&str]) -> Result<Option<String>> {
        let binary = Path::new("iptables");
        let output = match Command::new(binary).args(args).output() {
            Ok(output) => output,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(SystemError::io(binary, err)),
        };
        if output.status.success() {
            return Ok(Some(String::from_utf8_lossy(&output.stdout).to_string()));
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Err(SystemError::Command {
            cmd: format!("iptables {}", args.join(" ")),
            stderr: if stderr.is_empty() { stdout } else { stderr },
        })
    }
}

/// Liest den Zustand des Hosts. `None` heißt: `ufw` ist nicht installiert.
pub fn read_state(host: &dyn Host, paths: &Paths) -> Result<Option<State>> {
    Ok(host.read(&paths.before)?.map(|text| parse(&text)))
}

/// Nimmt die DNAT-Regeln des Panels aus der laufenden `PREROUTING`-Kette.
///
/// `ufw reload` baut die `*nat`-Tabelle **nicht** neu auf: die Zeilen aus
/// `before.rules` werden bei jedem Laden angehängt. Ohne dieses Aufräumen
/// stünde eine geänderte Weiterleitung hinter ihrer alten Fassung, und weil
/// `iptables` die erste passende Regel nimmt, gälte weiter die alte — die
/// neue wäre angelegt und wirkungslos (auf der Test-VM nachgemessen: zwei
/// DNAT-Zeilen für denselben Port, `curl` lief ins Leere). Entfernt wird nur,
/// was genau dem Muster dieses Moduls entspricht; fremde Regeln (Docker)
/// bleiben stehen.
///
/// Aufzurufen **vor** dem Reload: danach legt `ufw` genau die Regeln aus der
/// neuen Datei an, ohne Dubletten.
fn prune_nat(host: &dyn Host) -> Result<()> {
    for chain in ["PREROUTING", "POSTROUTING"] {
        let Some(rules) = host.iptables(&["-t", "nat", "-S", chain])? else {
            return Ok(());
        };
        for line in rules.lines() {
            let Some(args) = delete_args(line) else {
                continue;
            };
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            host.iptables(&args)?;
        }
    }
    Ok(())
}

/// Baut aus einer `iptables -S`-Zeile die `-D`-Argumente — oder `None`, wenn
/// die Zeile nicht das Muster dieses Moduls trägt.
///
/// Erlaubt sind genau zwei Formen, je mit `tcp` oder `udp`:
///
/// ```text
/// -A PREROUTING  [-i IF] -p P [-m P] --dport N -j DNAT --to-destination IPv4[:PORT]
/// -A POSTROUTING -d IPv4/32 -p P [-m P] --dport N -j MASQUERADE
/// ```
///
/// Alles andere (Docker-Ketten, andere Ziele, Kommentare) wird nicht angefasst:
/// ein zu breites Muster würde beim Aufräumen fremde Regeln löschen.
fn delete_args(line: &str) -> Option<Vec<String>> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let chain = *tokens.get(1)?;
    if tokens.first()? != &"-A" || !matches!(chain, "PREROUTING" | "POSTROUTING") {
        return None;
    }
    let mut port = false;
    let mut source = false;
    let mut destination = false;
    let mut target = false;
    let mut index = 2;
    while index < tokens.len() {
        match tokens[index] {
            "-p" | "-m" => {
                index += 1;
                if !matches!(tokens.get(index)?, &"tcp" | &"udp") {
                    return None;
                }
            }
            "-i" if chain == "PREROUTING" => {
                index += 1;
                let iface = tokens.get(index)?;
                if !iface
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
                {
                    return None;
                }
            }
            "-d" if chain == "POSTROUTING" => {
                index += 1;
                let value = tokens.get(index)?;
                value.strip_suffix("/32")?.parse::<Ipv4Addr>().ok()?;
                source = true;
            }
            "--dport" => {
                index += 1;
                tokens.get(index)?.parse::<u16>().ok()?;
                port = true;
            }
            "-j" => {
                index += 1;
                let expected = if chain == "PREROUTING" {
                    "DNAT"
                } else {
                    "MASQUERADE"
                };
                if tokens.get(index)? != &expected {
                    return None;
                }
                target = true;
            }
            "--to-destination" if chain == "PREROUTING" => {
                index += 1;
                let value = tokens.get(index)?;
                let (host, port_part) = match value.split_once(':') {
                    Some((host, port)) => (host, Some(port)),
                    None => (*value, None),
                };
                host.parse::<Ipv4Addr>().ok()?;
                if let Some(port) = port_part {
                    port.parse::<u16>().ok()?;
                }
                destination = true;
            }
            _ => return None,
        }
        index += 1;
    }
    let complete = if chain == "PREROUTING" {
        port && target && destination
    } else {
        port && target && source
    };
    if !complete {
        return None;
    }
    let mut args = vec![
        "-t".to_string(),
        "nat".to_string(),
        "-D".to_string(),
        chain.to_string(),
    ];
    args.extend(tokens[2..].iter().map(|token| token.to_string()));
    Some(args)
}

/// Schreibt den Zustand und lädt `ufw` neu — mit Rückweg.
///
/// Ablauf: alte Datei sichern (einmalig), neue schreiben, `ufw reload`. Scheitert
/// der Reload, wird die alte Datei zurückgeschrieben und erneut geladen; der
/// Fehler sagt, ob das geklappt hat. Ohne diesen Rückweg könnte eine kaputte
/// Regel den Host beim nächsten Reboot ohne Firewall starten.
pub fn apply(host: &dyn Host, paths: &Paths, state: &State) -> Result<()> {
    let Some(before) = host.read(&paths.before)? else {
        return Err(SystemError::Other(
            "`/etc/ufw/before.rules` fehlt — ist `ufw` installiert? Es wurde nichts geändert."
                .into(),
        ));
    };

    let next = splice(&before, state)?;

    // Die Weiterleitung braucht `ip_forward`; ohne sie käme DNAT nie zum Ziel.
    ensure_forwarding(host, paths, !state.forwards.is_empty())?;

    if next == before {
        return Ok(());
    }

    let backup = paths.backup();
    if host.read(&backup)?.is_none() {
        host.write(&backup, &before)?;
    }

    host.write(&paths.before, &next)?;
    let applied = prune_nat(host).and_then(|()| host.reload());
    match applied {
        Ok(()) => Ok(()),
        Err(err) => {
            let restored = host
                .write(&paths.before, &before)
                .and_then(|()| prune_nat(host))
                .and_then(|()| host.reload());
            Err(match restored {
                Ok(()) => SystemError::Other(format!(
                    "Die neue Regel ließ sich nicht setzen ({err}) — die alte \
                     `/etc/ufw/before.rules` ist wiederhergestellt und geladen. \
                     Es wurde nichts geändert."
                )),
                Err(rollback) => SystemError::Other(format!(
                    "Die neue Regel ließ sich nicht setzen ({err}), und das Zurückschreiben \
                     der alten Datei ebenfalls ({rollback}). Die Sicherung liegt unter {}. \
                     Bitte sofort von Hand prüfen: `ufw reload`.",
                    backup.display()
                )),
            })
        }
    }
}

/// Setzt `net/ipv4/ip_forward` in `/etc/ufw/sysctl.conf`.
///
/// Wird nur gesetzt, nie zurückgenommen: Andere Dienste (VPN, Docker) können
/// die Weiterleitung ebenfalls brauchen, und ohne DNAT-Regeln leitet ein
/// gesetztes `ip_forward` nichts weiter — `DEFAULT_FORWARD_POLICY` bleibt
/// `DROP`.
fn ensure_forwarding(host: &dyn Host, paths: &Paths, needed: bool) -> Result<()> {
    if !needed {
        return Ok(());
    }

    let current = host.read(&paths.sysctl)?.unwrap_or_default();
    let already = current.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#') && line.replace(' ', "") == "net/ipv4/ip_forward=1"
    });
    if already {
        return Ok(());
    }

    let mut next = current.clone();
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    if !next.contains("kodimans") {
        next.push_str(
            "# kodimans-panel: Port-Weiterleitung braucht ip_forward (vom Panel gesetzt)\n",
        );
    }
    next.push_str("net/ipv4/ip_forward=1\n");
    host.write(&paths.sysctl, &next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// Eine `before.rules`, wie `ufw` sie auf Ubuntu 22.04/24.04 schreibt.
    const BEFORE: &str = "\
# /etc/ufw/before.rules
#
*filter
:ufw-before-input - [0:0]
:ufw-before-output - [0:0]
:ufw-before-forward - [0:0]
:ufw-not-local - [0:0]

# allow all on loopback
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-output -o lo -j ACCEPT

# quickly process packets for which we already have a connection
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# ok icmp codes for INPUT
-A ufw-before-input -p icmp --icmp-type destination-unreachable -j ACCEPT
-A ufw-before-input -p icmp --icmp-type time-exceeded -j ACCEPT
-A ufw-before-input -p icmp --icmp-type parameter-problem -j ACCEPT
-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT

COMMIT
";

    struct FakeHost {
        files: Mutex<HashMap<PathBuf, String>>,
        reloads: Mutex<usize>,
        /// Lässt die ersten N Reloads scheitern (für den Rückweg-Test).
        fail_reloads: usize,
        /// Die `nat`-Ketten des Kerns, in ihrer Reihenfolge.
        kernel: Mutex<Vec<String>>,
        /// Gezählte Löschungen — belegt, dass wirklich aufgeräumt wurde.
        deletes: Mutex<usize>,
    }

    impl FakeHost {
        fn new() -> Self {
            let mut files = HashMap::new();
            files.insert(PathBuf::from("/etc/ufw/before.rules"), BEFORE.to_string());
            files.insert(
                PathBuf::from("/etc/ufw/sysctl.conf"),
                "# ufw sysctl\nnet/ipv4/ip_forward=0\n".to_string(),
            );
            Self {
                files: Mutex::new(files),
                reloads: Mutex::new(0),
                fail_reloads: 0,
                kernel: Mutex::new(Vec::new()),
                deletes: Mutex::new(0),
            }
        }

        fn failing(reloads: usize) -> Self {
            Self {
                fail_reloads: reloads,
                ..Self::new()
            }
        }

        /// Derselbe Host, aber mit bereits geladenen Regeln im Kern — so sieht
        /// es aus, wenn `ufw reload` eine frühere Fassung angehängt hat.
        fn with_kernel(rules: &[&str]) -> Self {
            let host = Self::new();
            *host.kernel.lock().unwrap() = rules.iter().map(|rule| rule.to_string()).collect();
            host
        }

        fn text(&self, path: &str) -> String {
            self.files
                .lock()
                .unwrap()
                .get(&PathBuf::from(path))
                .cloned()
                .unwrap_or_default()
        }

        fn reloads(&self) -> usize {
            *self.reloads.lock().unwrap()
        }

        /// Die noch geladenen Regeln der Ketten, in Kern-Reihenfolge.
        fn kernel(&self) -> Vec<String> {
            self.kernel.lock().unwrap().clone()
        }

        fn deletes(&self) -> usize {
            *self.deletes.lock().unwrap()
        }
    }

    impl Host for FakeHost {
        fn read(&self, path: &Path) -> Result<Option<String>> {
            Ok(self.files.lock().unwrap().get(path).cloned())
        }

        fn write(&self, path: &Path, text: &str) -> Result<()> {
            self.files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), text.to_string());
            Ok(())
        }

        fn reload(&self) -> Result<()> {
            {
                let mut reloads = self.reloads.lock().unwrap();
                *reloads += 1;
                if *reloads <= self.fail_reloads {
                    return Err(SystemError::Other(
                        "iptables-restore: line 42 failed".into(),
                    ));
                }
            }
            // `ufw reload` baut die `*nat`-Tabelle nicht neu auf, es hängt die
            // Zeilen aus `before.rules` an das Ende der Kette — genau daher
            // kam der Fehler, den `prune_nat` behebt.
            let text = self.text("/etc/ufw/before.rules");
            let mut kernel = self.kernel.lock().unwrap();
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with("-A PREROUTING") || line.starts_with("-A POSTROUTING") {
                    kernel.push(line.to_string());
                }
            }
            Ok(())
        }

        fn iptables(&self, args: &[&str]) -> Result<Option<String>> {
            let mut kernel = self.kernel.lock().unwrap();
            match args {
                ["-t", "nat", "-S", chain] => Ok(Some(
                    kernel
                        .iter()
                        .filter(|line| line.split_whitespace().nth(1) == Some(chain))
                        .map(|line| format!("{line}\n"))
                        .collect(),
                )),
                ["-t", "nat", "-D", chain, rest @ ..] => {
                    let spec = rest.join(" ");
                    let position = kernel
                        .iter()
                        .position(|line| *line == format!("-A {chain} {spec}"));
                    match position {
                        Some(index) => {
                            kernel.remove(index);
                            *self.deletes.lock().unwrap() += 1;
                            Ok(Some(String::new()))
                        }
                        None => Err(SystemError::Other(
                            "iptables: Bad rule (does a matching rule exist in that chain?)".into(),
                        )),
                    }
                }
                other => Err(SystemError::Other(format!(
                    "unerwarteter iptables-Aufruf: {other:?}"
                ))),
            }
        }
    }

    fn paths() -> Paths {
        Paths::default()
    }

    fn forward() -> Forward {
        Forward::new(Proto::Tcp, 8080, "10.0.0.5", 80, true, Some("eth0")).unwrap()
    }

    fn ping_off() -> State {
        State {
            icmp: Icmp {
                echo_request: false,
            },
            forwards: Vec::new(),
            present: false,
        }
    }

    #[test]
    fn a_ping_block_is_parsed_back() {
        let text = splice(BEFORE, &ping_off()).unwrap();
        let parsed = parse(&text);

        assert!(parsed.present);
        assert!(!parsed.icmp.echo_request);
        assert!(parsed.forwards.is_empty());
    }

    #[test]
    fn a_forward_is_parsed_back_with_its_masquerade() {
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };
        let text = splice(BEFORE, &state).unwrap();
        let parsed = parse(&text);

        assert_eq!(parsed.forwards.len(), 1);
        let rule = &parsed.forwards[0];
        assert_eq!(rule.port, 8080);
        assert_eq!(rule.to_port, 80);
        assert_eq!(rule.proto, Proto::Tcp);
        assert_eq!(rule.to, "10.0.0.5".parse::<Ipv4Addr>().unwrap());
        assert!(rule.masquerade);
        assert_eq!(rule.iface.as_deref(), Some("eth0"));
    }

    #[test]
    fn the_filter_block_lands_before_the_standard_icmp_accept() {
        let text = splice(BEFORE, &ping_off()).unwrap();

        let drop_at = text.find("--icmp-type echo-request -j DROP").unwrap();
        let anchor_at = text.find(ICMP_ANCHOR).unwrap();
        assert!(drop_at < anchor_at, "der DROP muss vor dem ACCEPT stehen");
        // Und die Typen, ohne die PMTU bricht, bleiben erlaubt.
        for kind in ICMP_ALWAYS {
            assert!(text.contains(kind), "{kind} fehlt");
        }
    }

    #[test]
    fn splicing_twice_changes_nothing() {
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };
        let once = splice(BEFORE, &state).unwrap();
        let twice = splice(&once, &state).unwrap();

        assert_eq!(once, twice);
    }

    #[test]
    fn an_empty_state_removes_the_block_completely() {
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };
        let written = splice(BEFORE, &state).unwrap();
        let restored = splice(&written, &State::default()).unwrap();

        assert_eq!(
            restored, BEFORE,
            "die Datei muss wieder `ufw`'s Original sein"
        );
        assert!(!restored.contains(MARK_BEGIN));
        assert!(!restored.contains("*nat"), "die leere Hülle muss weg sein");
    }

    #[test]
    fn a_file_without_the_icmp_anchor_is_refused() {
        let text = "*filter\n:ufw-before-input - [0:0]\nCOMMIT\n";

        let err = splice(text, &ping_off()).unwrap_err();
        assert!(err.to_string().contains("ok icmp codes"), "{err}");
    }

    #[test]
    fn an_existing_nat_section_is_reused() {
        let text = "\
*filter
:ufw-before-forward - [0:0]
# ok icmp codes for INPUT
COMMIT

*nat
:POSTROUTING ACCEPT [0:0]
-A POSTROUTING -s 172.17.0.0/16 -o eth0 -j MASQUERADE
COMMIT
";
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };
        let result = splice(text, &state).unwrap();

        assert_eq!(result.matches("*nat").count(), 1, "kein zweiter Abschnitt");
        let dnat_at = result.find("-j DNAT").unwrap();
        let filter_commit = result.find("COMMIT\n").unwrap();
        assert!(dnat_at > filter_commit, "DNAT steht im nat-Abschnitt");
        assert!(result.contains("-s 172.17.0.0/16"), "fremde Regeln bleiben");
    }

    #[test]
    fn the_cloud_metadata_address_is_refused() {
        // 169.254.169.254 trägt auf Cloud-Servern Instanz-Rolle und Tokens —
        // eine Weiterleitung dorthin wäre ein offenes Tor.
        let err = Forward::new(Proto::Tcp, 8080, "169.254.169.254", 80, true, None).unwrap_err();
        assert!(err.to_string().contains("Link-Local"), "{err}");
    }

    #[test]
    fn loopback_and_nonsense_targets_are_refused() {
        for target in ["127.0.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1"] {
            assert!(
                Forward::new(Proto::Tcp, 8080, target, 80, true, None).is_err(),
                "{target} hätte abgelehnt werden müssen"
            );
        }
        let err = Forward::new(Proto::Tcp, 8080, "::1", 80, true, None).unwrap_err();
        assert!(err.to_string().contains("ip6tables"), "{err}");
        assert!(Forward::new(Proto::Tcp, 8080, "10.0.0.5 && id", 80, true, None).is_err());
        assert!(Forward::new(Proto::Tcp, 0, "10.0.0.5", 80, true, None).is_err());
        assert!(Forward::new(Proto::Tcp, 8080, "10.0.0.5", 0, true, None).is_err());
        assert!(Forward::new(Proto::Any, 8080, "10.0.0.5", 80, true, None).is_err());
    }

    #[test]
    fn a_second_argument_cannot_be_smuggled_in_through_the_interface() {
        // Die Zeile geht so in `before.rules`; ein Leerzeichen würde dort ein
        // zusätzliches Token erzeugen (`-i eth0 -j ACCEPT`).
        assert!(Forward::new(
            Proto::Tcp,
            8080,
            "10.0.0.5",
            80,
            true,
            Some("eth0 -j ACCEPT")
        )
        .is_err());
        assert!(Forward::new(Proto::Tcp, 8080, "10.0.0.5", 80, true, Some("a\tb")).is_err());
        assert!(Forward::new(Proto::Tcp, 8080, "10.0.0.5", 80, true, Some("-eth0")).is_err());
        assert!(Forward::new(
            Proto::Tcp,
            8080,
            "10.0.0.5",
            80,
            true,
            Some(&"x".repeat(16))
        )
        .is_err());
        assert!(Forward::new(Proto::Tcp, 8080, "10.0.0.5", 80, true, Some("")).is_ok());
        assert!(Forward::new(Proto::Tcp, 8080, "10.0.0.5", 80, true, Some("wg0")).is_ok());
        assert!(Forward::new(Proto::Tcp, 8080, "10.0.0.5", 80, true, Some("br-1a2b3c")).is_ok());
    }

    #[test]
    fn a_second_rule_on_the_same_public_port_is_refused() {
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };
        let twin = Forward::new(Proto::Tcp, 8080, "10.0.0.9", 8080, true, Some("eth0")).unwrap();

        let err = state.with_forward(twin).unwrap_err();
        assert!(err.to_string().contains("bereits"), "{err}");
    }

    #[test]
    fn the_same_port_on_another_protocol_is_fine() {
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };
        let udp = Forward::new(Proto::Udp, 8080, "10.0.0.5", 8080, false, Some("eth0")).unwrap();

        let state = state.with_forward(udp).unwrap();
        assert_eq!(state.forwards.len(), 2);
    }

    #[test]
    fn apply_writes_the_file_and_reloads_once() {
        let host = FakeHost::new();
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };

        apply(&host, &paths(), &state).unwrap();

        assert_eq!(host.reloads(), 1);
        assert!(host.text("/etc/ufw/before.rules").contains("-j DNAT"));
        assert!(host
            .text("/etc/ufw/sysctl.conf")
            .contains("net/ipv4/ip_forward=1"));
        assert_eq!(
            host.text("/etc/ufw/before.rules.kodimans.bak"),
            BEFORE,
            "die Sicherung ist das Original"
        );
    }

    #[test]
    fn apply_is_idempotent_and_does_not_reload_twice() {
        let host = FakeHost::new();
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };

        apply(&host, &paths(), &state).unwrap();
        apply(&host, &paths(), &state).unwrap();

        assert_eq!(host.reloads(), 1, "der zweite Lauf ändert nichts");
    }

    #[test]
    fn a_failed_reload_restores_the_old_file() {
        let host = FakeHost::failing(1);
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };

        let err = apply(&host, &paths(), &state).unwrap_err();

        assert!(err.to_string().contains("wiederhergestellt"), "{err}");
        assert_eq!(
            host.text("/etc/ufw/before.rules"),
            BEFORE,
            "die alte Datei ist zurück"
        );
        assert_eq!(host.reloads(), 2, "ein Versuch, ein Rückweg");
    }

    #[test]
    fn a_missing_before_rules_is_reported_not_created() {
        let host = FakeHost::new();
        host.files.lock().unwrap().remove(&paths().before);

        let err = apply(&host, &paths(), &State::default()).unwrap_err();
        assert!(err.to_string().contains("before.rules"), "{err}");
        assert!(host.read(&paths().before).unwrap().is_none());
    }
    /// Der Kern hält die alte Fassung einer Weiterleitung noch, die Datei
    /// trägt schon die neue: `ufw reload` hängt nur an, also stünde die alte
    /// vorn und gewänne. `apply` muss sie vorher aus dem Kern nehmen.
    #[test]
    fn a_changed_forward_is_not_shadowed_by_its_old_rule() {
        let host = FakeHost::with_kernel(&[
            "-A PREROUTING -p tcp -m tcp --dport 19000 -j DNAT --to-destination 192.168.178.5:5000",
            "-A POSTROUTING -d 192.168.178.5/32 -p tcp -m tcp --dport 5000 -j MASQUERADE",
        ]);
        let state = State {
            forwards: vec![
                Forward::new(Proto::Tcp, 19000, "192.168.178.119", 8080, true, None).unwrap(),
            ],
            ..ping_off()
        };

        apply(&host, &paths(), &state).unwrap();

        assert_eq!(host.deletes(), 2, "alte DNAT- und MASQUERADE-Zeile");
        let kernel = host.kernel();
        assert_eq!(kernel.len(), 2, "{kernel:?}");
        assert!(
            kernel[0].contains("192.168.178.119:8080"),
            "die neue Regel steht vorn: {kernel:?}"
        );
        assert!(
            !kernel.iter().any(|line| line.contains("192.168.178.5")),
            "die alte ist weg: {kernel:?}"
        );
    }

    #[test]
    fn removing_the_last_forward_takes_its_rules_out_of_the_kernel() {
        let state = State {
            forwards: vec![forward()],
            ..ping_off()
        };
        let host = FakeHost::with_kernel(&[
            "-A PREROUTING -i eth0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 10.0.0.5:80",
            "-A POSTROUTING -d 10.0.0.5/32 -p tcp -m tcp --dport 80 -j MASQUERADE",
        ]);
        host.write(&paths().before, &splice(BEFORE, &state).unwrap())
            .unwrap();

        apply(&host, &paths(), &ping_off()).unwrap();

        assert_eq!(host.deletes(), 2);
        assert!(host.kernel().is_empty(), "{:?}", host.kernel());
    }

    #[test]
    fn foreign_nat_rules_are_left_alone() {
        let host = FakeHost::with_kernel(&[
            "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
            "-A PREROUTING -p tcp -m tcp --dport 19000 -j DNAT --to-destination 192.168.178.5:5000",
            "-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE",
        ]);
        let state = State {
            forwards: vec![
                Forward::new(Proto::Tcp, 19000, "192.168.178.119", 8080, false, None).unwrap(),
            ],
            ..ping_off()
        };

        apply(&host, &paths(), &state).unwrap();

        assert_eq!(host.deletes(), 1, "nur die eigene DNAT-Zeile");
        let kernel = host.kernel();
        assert!(
            kernel.iter().any(|line| line.contains("-j DOCKER")),
            "{kernel:?}"
        );
        assert!(
            kernel.iter().any(|line| line.contains("docker0")),
            "{kernel:?}"
        );
    }

    #[test]
    fn delete_args_accepts_only_the_panels_own_shape() {
        assert!(delete_args(
            "-A PREROUTING -p tcp --dport 19000 -j DNAT --to-destination 192.168.178.5:5000"
        )
        .is_some());
        assert!(delete_args(
            "-A PREROUTING -i eth0 -p udp -m udp --dport 53 -j DNAT --to-destination 10.0.0.5"
        )
        .is_some());
        assert!(delete_args(
            "-A POSTROUTING -d 192.168.178.5/32 -p tcp -m tcp --dport 5000 -j MASQUERADE"
        )
        .is_some());

        // Fremde Formen bleiben unangetastet.
        assert!(delete_args("-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER").is_none());
        assert!(
            delete_args("-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE").is_none()
        );
        assert!(delete_args(
            "-A PREROUTING -p tcp --dport 19000 -j DNAT --to-destination 1.2.3.4:80 \
             -m comment --comment x"
        )
        .is_none());
        assert!(delete_args(
            "-A PREROUTING -p icmp --dport 19000 -j DNAT --to-destination 1.2.3.4:80"
        )
        .is_none());
        assert!(delete_args(
            "-A PREROUTING -p tcp --dport 19000 -j DNAT --to-destination 2001:db8::1"
        )
        .is_none());
    }

    /// Ohne `iptables` (Sandkasten, abgespecktes System) darf `apply` nicht
    /// scheitern — es gibt dann nichts zu räumen.
    #[test]
    fn a_missing_iptables_is_not_an_error() {
        struct NoIptables(FakeHost);

        impl Host for NoIptables {
            fn read(&self, path: &Path) -> Result<Option<String>> {
                self.0.read(path)
            }
            fn write(&self, path: &Path, text: &str) -> Result<()> {
                self.0.write(path, text)
            }
            fn reload(&self) -> Result<()> {
                self.0.reload()
            }
            fn iptables(&self, _args: &[&str]) -> Result<Option<String>> {
                Ok(None)
            }
        }

        let host = NoIptables(FakeHost::with_kernel(&[
            "-A PREROUTING -p tcp -m tcp --dport 19000 -j DNAT --to-destination 192.168.178.5:5000",
        ]));
        let state = State {
            forwards: vec![
                Forward::new(Proto::Tcp, 19000, "192.168.178.119", 8080, true, None).unwrap(),
            ],
            ..ping_off()
        };

        apply(&host, &paths(), &state).unwrap();
        assert_eq!(host.0.reloads(), 1);
    }
}
