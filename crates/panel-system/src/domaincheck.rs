//! DNS preflight: what the records say about a site's domains.
//!
//! Two questions decide whether a certificate order can work at all, and both
//! are answered before anything is written:
//!
//! 1. Does the name resolve? A domain without `A`/`AAAA` makes http-01 fail
//!    with "unauthorized", and the vhost points into nothing.
//! 2. Does a `CAA` record allow the CA? RFC 8659 lets a zone name the CAs that
//!    may issue; Let's Encrypt then refuses with "CAA record forbids".
//!
//! The module speaks DNS itself instead of shelling out to `dig`: `dig` is part
//! of `bind9-dnsutils`, which a minimal host does not have, and a text parser
//! for its output would be the more fragile half of the job. The client is
//! small on purpose — four record types, one UDP query per type, no EDNS, no
//! DNSSEC. That is enough to answer "resolves" and "allowed" and nothing more.
//!
//! A name that cannot be asked (no resolver, timeout, SERVFAIL) is **not** a
//! red light: the panel cannot tell the operator that a working setup is broken
//! just because the resolver of the host is. Such a report is yellow and says
//! what failed — [`blocking`] only refuses on facts the panel actually saw.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use panel_core::Domain;

use crate::error::{Result, SystemError};

/// Longest name the panel accepts (RFC 1035, the same limit `panel_core` uses).
pub const MAX_NAME_LEN: usize = 253;
/// Names one request may carry; each answer costs up to four queries.
pub const MAX_DOMAINS: usize = 5;
/// Time one query may take before the next nameserver (or the next type) gets
/// its turn. A resolver that answers at all answers in milliseconds.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Records one answer may hold; a zone with more than that is not a site zone.
pub const MAX_RECORDS: usize = 32;
/// Levels the CAA lookup climbs (`www.example.com` → `example.com` → `com`).
pub const CAA_ZONE_STEPS: usize = 8;
/// What Let's Encrypt writes into `issue` records. Staging uses the same name.
pub const LETS_ENCRYPT_IDENTITY: &str = "letsencrypt.org";

/// Largest UDP answer the client reads. Without EDNS a resolver answers with at
/// most 512 bytes and sets `TC` when it had to cut; the headroom keeps a
/// resolver that ignores that rule from being truncated silently.
const MAX_PACKET: usize = 1500;
/// Compression pointers must not form a loop; a name is at most 128 labels.
const MAX_POINTER_JUMPS: usize = 64;

/// The record types the preflight asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    A,
    Aaaa,
    Caa,
    Mx,
}

impl RecordType {
    /// Type number as it travels in the wire format.
    pub fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Aaaa => 28,
            RecordType::Caa => 257,
            RecordType::Mx => 15,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
            RecordType::Caa => "CAA",
            RecordType::Mx => "MX",
        }
    }
}

/// The response code of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rcode {
    NoError,
    NxDomain,
    ServerFailure,
    Refused,
    Other(u8),
}

impl Rcode {
    fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Rcode::NoError,
            2 => Rcode::ServerFailure,
            3 => Rcode::NxDomain,
            5 => Rcode::Refused,
            other => Rcode::Other(other),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Rcode::NoError => "NOERROR",
            Rcode::NxDomain => "NXDOMAIN",
            Rcode::ServerFailure => "SERVFAIL",
            Rcode::Refused => "REFUSED",
            Rcode::Other(_) => "ERROR",
        }
    }

    /// `true` for everything but `NOERROR`; those answers carry no records.
    pub fn is_failure(self) -> bool {
        !matches!(self, Rcode::NoError)
    }
}

/// One `CAA` record (RFC 8659).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caa {
    /// Bit 7 is the "critical" flag: a tag nobody understands then forbids
    /// issuance instead of being ignored.
    pub flags: u8,
    /// `issue`, `issuewild` or `iodef`, lower case.
    pub tag: String,
    /// `letsencrypt.org`, `;`, or `letsencrypt.org; accounturi=…`.
    pub value: String,
}

impl Caa {
    /// `true` when the record must be understood to be obeyed.
    pub fn critical(&self) -> bool {
        self.flags & 0x80 != 0
    }

    /// The record as a zone file writes it, for the page and the audit log.
    pub fn as_line(&self) -> String {
        format!("{} {} \"{}\"", self.flags, self.tag, self.value)
    }
}

/// One `MX` record. Only shown, never judged: mail and TLS are separate
/// questions, and a domain without mail is a normal web domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mx {
    pub preference: u16,
    pub exchange: String,
}

/// One record out of the answer section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Caa(Caa),
    Mx(Mx),
}

/// A parsed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The name that was asked for (from the question section).
    pub name: String,
    pub rcode: Rcode,
    pub records: Vec<Record>,
    /// The resolver had to cut the answer (`TC` bit): more records exist.
    pub truncated: bool,
}

impl Answer {
    /// An empty answer with a code — the starting point for a resolver that
    /// fills `records`, and the NODATA case in tests.
    pub fn new(name: impl Into<String>, rcode: Rcode) -> Self {
        Self {
            name: name.into(),
            rcode,
            records: Vec::new(),
            truncated: false,
        }
    }

    /// All IPv4 and IPv6 addresses, in answer order, duplicates dropped.
    pub fn addrs(&self) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::new();
        for record in &self.records {
            let ip = match record {
                Record::A(ip) => IpAddr::V4(*ip),
                Record::Aaaa(ip) => IpAddr::V6(*ip),
                _ => continue,
            };
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    pub fn caa(&self) -> Vec<Caa> {
        self.records
            .iter()
            .filter_map(|record| match record {
                Record::Caa(caa) => Some(caa.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn mx(&self) -> Vec<Mx> {
        self.records
            .iter()
            .filter_map(|record| match record {
                Record::Mx(mx) => Some(mx.clone()),
                _ => None,
            })
            .collect()
    }
}

/// The resolver, as a trait so tests never touch the network.
pub trait Lookup: Send + Sync {
    /// Ask `name` for `kind`. A `NXDOMAIN` answer is an [`Answer`], not an
    /// error; an error means the question could not be asked at all.
    fn query(&self, name: &str, kind: RecordType) -> Result<Answer>;
}

/// The real resolver: UDP to the nameservers of `/etc/resolv.conf`.
#[derive(Debug, Clone)]
pub struct UdpLookup {
    servers: Vec<SocketAddr>,
    timeout: Duration,
}

impl UdpLookup {
    /// A resolver for explicit servers (tests, and hosts whose `resolv.conf`
    /// the daemon may not read).
    pub fn new(servers: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self { servers, timeout }
    }

    /// The nameservers of this host.
    ///
    /// An empty list is a valid state: [`Lookup::query`] then fails with a
    /// message instead of guessing a public resolver. Asking `8.8.8.8` behind
    /// the operator's back would leak every check to a third party.
    pub fn system() -> Self {
        let servers = std::fs::read_to_string("/etc/resolv.conf")
            .map(|text| nameservers(&text))
            .unwrap_or_default()
            .into_iter()
            .map(|ip| SocketAddr::new(ip, 53))
            .collect();
        Self::new(servers, QUERY_TIMEOUT)
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }
}

impl Lookup for UdpLookup {
    fn query(&self, name: &str, kind: RecordType) -> Result<Answer> {
        if self.servers.is_empty() {
            return Err(SystemError::Other(
                "kein Nameserver: /etc/resolv.conf nennt keine Adresse".into(),
            ));
        }

        let mut last = None;
        for server in &self.servers {
            match self.ask(*server, name, kind) {
                Ok(answer) => return Ok(answer),
                Err(err) => last = Some(err),
            }
        }
        Err(last.unwrap_or_else(|| {
            SystemError::Other(format!(
                "{} ließ sich nicht beantworten: kein Nameserver erreichbar",
                kind.as_str()
            ))
        }))
    }
}

impl UdpLookup {
    /// One question to one server. A wrong answer id is ignored, not trusted —
    /// it is either a stale reply or somebody else's packet.
    fn ask(&self, server: SocketAddr, name: &str, kind: RecordType) -> Result<Answer> {
        let id = query_id();
        let packet = build_query(id, name, kind)?;

        let bind = if server.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let socket = UdpSocket::bind(bind).map_err(|source| SystemError::Io {
            path: std::path::PathBuf::from(bind),
            source,
        })?;
        socket.connect(server).map_err(|source| SystemError::Io {
            path: std::path::PathBuf::from(bind),
            source,
        })?;
        socket.send(&packet).map_err(|err| {
            SystemError::Other(format!("Anfrage an {server} nicht gesendet: {err}"))
        })?;

        let deadline = Instant::now() + self.timeout;
        let mut buffer = [0u8; MAX_PACKET];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket
                .set_read_timeout(Some(left))
                .map_err(|err| SystemError::Other(format!("Zeitlimit nicht setzbar: {err}")))?;
            match socket.recv(&mut buffer) {
                Ok(read) => match parse_answer(&buffer[..read], id) {
                    Ok(answer) => return Ok(answer),
                    // A foreign or cut packet: keep waiting, the real one may
                    // still be on its way.
                    Err(err) => tracing::debug!(error = %err, "discarding a DNS answer"),
                },
                Err(err) => {
                    return Err(SystemError::Other(format!(
                        "{} über {server}: {}",
                        kind.as_str(),
                        match err.kind() {
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut =>
                                "keine Antwort innerhalb des Zeitlimits",
                            _ => "Antwort nicht gelesen",
                        }
                    )))
                }
            }
        }

        Err(SystemError::Other(format!(
            "{} über {server}: keine Antwort innerhalb des Zeitlimits",
            kind.as_str()
        )))
    }
}

/// `nameserver` lines of a `resolv.conf`, without comments.
///
/// Three entries are enough: glibc tries the next one anyway, and a check that
/// waits on five dead resolvers is a check nobody runs twice.
pub fn nameservers(text: &str) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if !parts.next().is_some_and(|word| word == "nameserver") {
            continue;
        }
        let Some(value) = parts.next() else { continue };
        // `127.0.0.53` is systemd-resolved, `::1` a local stub — both fine.
        if let Ok(ip) = value.parse::<IpAddr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        if out.len() >= 3 {
            break;
        }
    }
    out
}

/// A random query id. `ring` is already in the tree for the database
/// passwords; a counter plus the clock would do as well, but this is shorter.
fn query_id() -> u16 {
    let mut bytes = [0u8; 2];
    let random = ring::rand::SystemRandom::new();
    if ring::rand::SecureRandom::fill(&random, &mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.subsec_nanos())
            .unwrap_or(0);
        return (nanos as u16) ^ (std::process::id() as u16);
    }
    u16::from_be_bytes(bytes)
}

/// Build the question packet: header, one `QNAME`, `QTYPE`, `CLASS IN`.
///
/// The name is validated by the caller; [`labels`] checks it again so a query
/// can never be built from a name that would overflow a label.
pub fn build_query(id: u16, name: &str, kind: RecordType) -> Result<Vec<u8>> {
    let labels = labels(name)?;

    let mut packet = Vec::with_capacity(12 + name.len() + 6);
    packet.extend_from_slice(&id.to_be_bytes());
    // `0x0100`: recursion desired. The resolver of the host is a full resolver;
    // asking for iteration would need glue and a second round per zone.
    packet.extend_from_slice(&[0x01, 0x00]);
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    packet.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    packet.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    packet.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    for label in &labels {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&kind.code().to_be_bytes());
    packet.extend_from_slice(&[0x00, 0x01]); // CLASS IN
    Ok(packet)
}

/// Split a name into labels, lower-cased, after checking the DNS grammar.
///
/// The trailing dot of an FQDN is dropped: `example.com.` and `example.com` are
/// the same question.
pub fn labels(name: &str) -> Result<Vec<String>> {
    let trimmed = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > MAX_NAME_LEN {
        return Err(SystemError::Invalid(format!(
            "`{name}` ist kein Domainname (1 bis {MAX_NAME_LEN} Zeichen)."
        )));
    }
    let mut out = Vec::new();
    for label in trimmed.split('.') {
        let valid = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !valid {
            return Err(SystemError::Invalid(format!(
                "`{name}` ist kein Domainname (erlaubt sind Buchstaben, Ziffern und `-` je \
                 Abschnitt)."
            )));
        }
        out.push(label.to_string());
    }
    Ok(out)
}

/// Read a possibly compressed name starting at `*pos` and advance the cursor.
///
/// A pointer (`0xC0` prefix) moves the read position into the packet; the
/// cursor the caller gets back stays **behind** the pointer, which is what the
/// record parser needs to find the bytes that follow the name.
fn parse_name(message: &[u8], pos: &mut usize) -> Result<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = *pos;
    let mut jumped = false;
    let mut jumps = 0;
    let mut end = *pos;

    loop {
        let Some(&length) = message.get(cursor) else {
            return Err(SystemError::Other("DNS-Antwort endet im Namen".into()));
        };

        // Top two bits set: a pointer to an earlier offset.
        if length & 0xC0 == 0xC0 {
            let Some(&low) = message.get(cursor + 1) else {
                return Err(SystemError::Other("DNS-Antwort endet im Zeiger".into()));
            };
            let target = usize::from(u16::from_be_bytes([length & 0x3F, low]));
            if target >= message.len() {
                return Err(SystemError::Other(
                    "DNS-Zeiger zeigt hinter die Antwort".into(),
                ));
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(SystemError::Other("DNS-Zeiger bildet eine Schleife".into()));
            }
            if !jumped {
                end = cursor + 2;
                jumped = true;
            }
            cursor = target;
            continue;
        }

        // A label of length 0 ends the name.
        if length == 0 {
            if !jumped {
                end = cursor + 1;
            }
            break;
        }
        // `0x40`/`0x80` are extended label types (RFC 6891 era); nothing the
        // panel asks for uses them.
        if length & 0xC0 != 0 {
            return Err(SystemError::Other(
                "unbekannter Label-Typ in der DNS-Antwort".into(),
            ));
        }

        let start = cursor + 1;
        let stop = start + usize::from(length);
        let Some(bytes) = message.get(start..stop) else {
            return Err(SystemError::Other("DNS-Label ragt über die Antwort".into()));
        };
        labels.push(String::from_utf8_lossy(bytes).to_ascii_lowercase());
        cursor = stop;
        if labels.len() > MAX_NAME_LEN {
            return Err(SystemError::Other("DNS-Name ist zu lang".into()));
        }
    }

    *pos = end;
    Ok(labels.join("."))
}

fn read_u16(message: &[u8], at: usize) -> Option<u16> {
    let bytes = message.get(at..at + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(message: &[u8], at: usize) -> Option<u32> {
    let bytes = message.get(at..at + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Parse one answer packet.
///
/// Only the answer section is decoded; `NS`/`AR` are ignored, because the
/// question is "does this name have an address" and not "how is the zone
/// built". Records of types the panel does not know are skipped by their
/// length, which is also the only safe way through a truncated packet.
pub fn parse_answer(message: &[u8], id: u16) -> Result<Answer> {
    if message.len() < 12 {
        return Err(SystemError::Other(
            "DNS-Antwort ist kürzer als 12 Bytes".into(),
        ));
    }
    if read_u16(message, 0) != Some(id) {
        return Err(SystemError::Other(
            "DNS-Antwort gehört zu einer anderen Anfrage".into(),
        ));
    }
    let flags = read_u16(message, 2).unwrap_or(0);
    if flags & 0x8000 == 0 {
        return Err(SystemError::Other("Paket ist keine DNS-Antwort".into()));
    }
    let truncated = flags & 0x0200 != 0;
    let rcode = Rcode::from_bits((flags & 0x000F) as u8);
    let questions = read_u16(message, 4).unwrap_or(0);
    let answers = read_u16(message, 6).unwrap_or(0);

    let mut pos = 12;
    let mut asked = String::new();
    for _ in 0..questions {
        asked = parse_name(message, &mut pos)?;
        // QTYPE and QCLASS; parsed only to advance the cursor.
        pos += 4;
    }

    let mut records: Vec<Record> = Vec::new();
    for _ in 0..answers {
        if records.len() >= MAX_RECORDS {
            break;
        }

        // Owner name; the answer for `example.com` usually points at the name
        // in the question, which is what compression is for.
        let _owner = parse_name(message, &mut pos)?;
        let Some(rtype) = read_u16(message, pos) else {
            return Err(SystemError::Other("DNS-Antwort endet im Record".into()));
        };
        let class = read_u16(message, pos + 2).unwrap_or(0);
        // TTL is read only to skip it; the panel does not cache.
        let _ttl = read_u32(message, pos + 4).unwrap_or(0);
        let Some(length) = read_u16(message, pos + 8) else {
            return Err(SystemError::Other("DNS-Antwort endet in der Länge".into()));
        };
        pos += 10;

        let end = pos + usize::from(length);
        if end > message.len() {
            return Err(SystemError::Other(
                "DNS-Record ragt über die Antwort hinaus".into(),
            ));
        }

        // CLASS IN only: anything else (CH, HS) is not a public zone.
        if class == 1 {
            match rtype {
                1 if length == 4 => {
                    let raw = &message[pos..end];
                    records.push(Record::A(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])));
                }
                28 if length == 16 => {
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(&message[pos..end]);
                    records.push(Record::Aaaa(Ipv6Addr::from(raw)));
                }
                // CAA: flags(1), tag length(1), tag, value.
                257 if length >= 2 => {
                    let flags = message[pos];
                    let tag_len = usize::from(message[pos + 1]);
                    if pos + 2 + tag_len <= end {
                        let tag = String::from_utf8_lossy(&message[pos + 2..pos + 2 + tag_len])
                            .to_ascii_lowercase();
                        let value =
                            String::from_utf8_lossy(&message[pos + 2 + tag_len..end]).to_string();
                        records.push(Record::Caa(Caa { flags, tag, value }));
                    }
                }
                // MX: preference(2), exchange (a name, may be compressed).
                15 if length >= 3 => {
                    let preference = read_u16(message, pos).unwrap_or(0);
                    let mut cursor = pos + 2;
                    if let Ok(exchange) = parse_name(message, &mut cursor) {
                        // A null MX (RFC 7505) points at the root: `0 .`.
                        let exchange = if exchange.is_empty() {
                            ".".to_string()
                        } else {
                            exchange
                        };
                        records.push(Record::Mx(Mx {
                            preference,
                            exchange,
                        }));
                    }
                }
                _ => {}
            }
        }

        // Always jump to the record's end: `parse_name` may have followed a
        // pointer and stopped at the pointer, not at the RDATA boundary.
        pos = end;
    }

    let mut answer = Answer::new(asked, rcode);
    answer.truncated = truncated;
    answer.records = records;
    Ok(answer)
}

/// The traffic light of one domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Light {
    /// Resolves, and no CAA record forbids the CA.
    Ok,
    /// Could not be checked (no resolver, timeout) or is worth a look.
    Warn,
    /// A fact the panel saw: the order would fail.
    Blocked,
}

impl Light {
    pub fn as_str(self) -> &'static str {
        match self {
            Light::Ok => "ok",
            Light::Warn => "warn",
            Light::Blocked => "blocked",
        }
    }

    /// The German word the page prints next to the dot.
    pub fn label(self) -> &'static str {
        match self {
            Light::Ok => "grün",
            Light::Warn => "gelb",
            Light::Blocked => "rot",
        }
    }
}

/// What the comparison needs besides the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// CA identity as `CAA` spells it (`letsencrypt.org`).
    pub caa_identity: String,
    /// Addresses of this host, for a note only. Empty means "not compared".
    pub host_addrs: Vec<IpAddr>,
}

impl Context {
    pub fn new(caa_identity: impl Into<String>) -> Self {
        Self {
            caa_identity: caa_identity.into(),
            host_addrs: Vec::new(),
        }
    }

    pub fn with_host_addrs(mut self, addrs: Vec<IpAddr>) -> Self {
        self.host_addrs = addrs;
        self
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new(LETS_ENCRYPT_IDENTITY)
    }
}

/// Everything one check found out about one name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainReport {
    /// The name that was asked for, without `*.` and without the final dot.
    pub domain: String,
    pub wildcard: bool,
    pub light: Light,
    /// Why it is red. `None` unless `light` is [`Light::Blocked`].
    pub reason: Option<String>,
    pub a: Vec<IpAddr>,
    pub aaaa: Vec<IpAddr>,
    /// Records that decide, already from the zone that owns them.
    pub caa: Vec<Caa>,
    /// Zone the CAA lookup stopped at, when it found one.
    pub caa_zone: Option<String>,
    pub mx: Vec<Mx>,
    /// Everything the page explains below the light.
    pub notes: Vec<String>,
}

impl DomainReport {
    fn new(domain: impl Into<String>, wildcard: bool) -> Self {
        Self {
            domain: domain.into(),
            wildcard,
            light: Light::Ok,
            reason: None,
            a: Vec::new(),
            aaaa: Vec::new(),
            caa: Vec::new(),
            caa_zone: None,
            mx: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Red, unless something earlier already was. The first fact wins: it is
    /// the one the operator has to fix first.
    fn block(&mut self, reason: impl Into<String>) {
        if self.light != Light::Blocked {
            self.light = Light::Blocked;
            self.reason = Some(reason.into());
        }
    }

    fn warn(&mut self, text: impl Into<String>) {
        if self.light == Light::Ok {
            self.light = Light::Warn;
        }
        self.notes.push(text.into());
    }

    fn note(&mut self, text: impl Into<String>) {
        self.notes.push(text.into());
    }
}

/// Split a name the panel accepts into its base name and the wildcard flag.
///
/// `panel_core::Domain` already enforces the grammar (ASCII, labels, a wildcard
/// only as the first label); the extra check here is the one that matters for
/// CAA: without a dot there is no zone to look in and no CA to ask.
pub fn name(raw: &str) -> Result<(String, bool)> {
    let domain = Domain::parse(raw.trim()).map_err(SystemError::Validation)?;
    let wildcard = domain.is_wildcard();
    let base = if wildcard {
        domain.wildcard_parent()
    } else {
        domain.as_str()
    };

    if !base.contains('.') {
        return Err(SystemError::Invalid(format!(
            "`{raw}` ist keine Domain mit Top-Level — dafür gibt es kein Zertifikat."
        )));
    }

    Ok((base.to_string(), wildcard))
}

/// `www.example.com` → `www.example.com`, `example.com`, `com`.
fn ancestors(name: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(CAA_ZONE_STEPS);
    let mut current = name.trim_end_matches('.').to_string();
    while !current.is_empty() && out.len() < CAA_ZONE_STEPS {
        out.push(current.clone());
        match current.split_once('.') {
            Some((_, rest)) => current = rest.to_string(),
            None => break,
        }
    }
    out
}

/// Walk up from `name` and stop at the first zone that publishes `CAA`.
///
/// RFC 8659 §3: the *closest* record set wins, and a zone without one is not a
/// permission — the lookup continues at the parent. That is why
/// `www.example.com` can be forbidden by a record on `example.com`.
pub fn caa_records(lookup: &dyn Lookup, name: &str) -> Result<(Option<String>, Vec<Caa>)> {
    for candidate in ancestors(name) {
        let answer = lookup.query(&candidate, RecordType::Caa)?;
        // NXDOMAIN for a parent means the tree ends here; there is no higher
        // zone to ask, so the answer is "no CAA".
        if answer.rcode == Rcode::NxDomain {
            return Ok((None, Vec::new()));
        }
        let records = answer.caa();
        if !records.is_empty() {
            return Ok((Some(candidate), records));
        }
    }
    Ok((None, Vec::new()))
}

/// What the CAA records mean for one CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaaVerdict {
    /// No `CAA` record anywhere up the tree: every CA may issue.
    Absent,
    /// A record names this CA.
    Allowed,
    /// A record exists and does not name this CA — the order would fail.
    Forbidden(String),
}

/// Decide whether `identity` may issue for `name`.
///
/// `wildcard` selects `issuewild` over `issue` (RFC 8659 §5.3): a zone that
/// publishes `issuewild` speaks only through it, and a zone that does not uses
/// `issue` for wildcards too.
pub fn caa_verdict(records: &[Caa], identity: &str, wildcard: bool) -> CaaVerdict {
    if records.is_empty() {
        return CaaVerdict::Absent;
    }

    // An unknown tag with the critical flag forbids issuance (§4.1). `iodef` is
    // known and never blocks: it only names a mailbox for reports.
    for record in records {
        let known = matches!(record.tag.as_str(), "issue" | "issuewild" | "iodef");
        if record.critical() && !known {
            return CaaVerdict::Forbidden(format!(
                "CAA-Feld `{}` ist mit dem Critical-Flag gesetzt und dem Panel unbekannt — \
                 keine CA darf ausstellen.",
                record.tag
            ));
        }
    }

    let tag = if wildcard && records.iter().any(|record| record.tag == "issuewild") {
        "issuewild"
    } else {
        "issue"
    };

    let identity = identity.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut mentioned = Vec::new();
    for record in records.iter().filter(|record| record.tag == tag) {
        // `letsencrypt.org; accounturi=…`: the parameters narrow the *account*,
        // not the CA, so the issuer before the first `;` decides.
        let issuer = record
            .value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        // An empty issuer (`issue ""`, `issue ";"`) names no CA and therefore
        // forbids everyone — including this one.
        if issuer.is_empty() {
            continue;
        }
        if issuer == identity {
            return CaaVerdict::Allowed;
        }
        mentioned.push(record.as_line());
    }

    if mentioned.is_empty() {
        return CaaVerdict::Forbidden(format!(
            "CAA verbietet jede Ausstellung (`{tag}` ohne CA-Namen) — der Record muss \
             `{identity}` nennen."
        ));
    }
    CaaVerdict::Forbidden(format!(
        "CAA verbietet `{identity}` (`{tag}` nennt: {})",
        mentioned.join(", ")
    ))
}

/// Check one name: addresses, `CAA`, and `MX` for the page.
///
/// The order of the questions is the order of the fixes: a name that does not
/// resolve is the answer, and the CA question is not asked. Everything that
/// could not be asked lands in `notes` as a yellow light, never as red — see
/// the module documentation.
pub fn check(lookup: &dyn Lookup, raw: &str, ctx: &Context) -> Result<DomainReport> {
    let (domain, wildcard) = name(raw)?;
    let mut report = DomainReport::new(&domain, wildcard);

    if wildcard {
        report.note(format!(
            "`*` deckt nur eine Ebene ab und wird über DNS bestätigt (dns-01); geprüft \
             wird der Name `{domain}`."
        ));
    }

    let mut unreachable = 0usize;

    match lookup.query(&domain, RecordType::A) {
        Ok(answer) if answer.rcode == Rcode::NxDomain => {
            report.block(format!(
                "`{domain}` existiert nicht im DNS (NXDOMAIN) — es gibt keinen A-/AAAA-Eintrag \
                 und damit nichts, worauf der Vhost zeigen könnte."
            ));
            return Ok(report);
        }
        Ok(answer) if answer.rcode.is_failure() => {
            unreachable += 1;
            report.note(format!(
                "A-Abfrage beantwortet mit {} — der Resolver dieses Hosts kennt die Domain nicht.",
                answer.rcode.as_str()
            ));
        }
        Ok(answer) => {
            report.a = answer.addrs().into_iter().filter(IpAddr::is_ipv4).collect();
        }
        Err(err) => {
            unreachable += 1;
            report.note(format!("A-Abfrage fehlgeschlagen: {err}"));
        }
    }

    match lookup.query(&domain, RecordType::Aaaa) {
        Ok(answer) if answer.rcode == Rcode::NxDomain => {
            // Already handled above; a second NXDOMAIN only says the resolver
            // is consistent.
        }
        Ok(answer) if answer.rcode.is_failure() => {
            report.note(format!(
                "AAAA-Abfrage beantwortet mit {} — IPv6 bleibt ungeprüft.",
                answer.rcode.as_str()
            ));
        }
        Ok(answer) => {
            report.aaaa = answer.addrs().into_iter().filter(IpAddr::is_ipv6).collect();
        }
        Err(err) => {
            report.note(format!("AAAA-Abfrage fehlgeschlagen: {err}"));
        }
    }

    if report.a.is_empty() && report.aaaa.is_empty() {
        if unreachable > 0 {
            // Without an answer the panel cannot say the domain is broken.
            report.warn(
                "Die Domain ließ sich nicht auflösen — der Resolver dieses Hosts antwortet \
                 nicht. Das ist kein Fehler der Domain, sondern einer der Prüfung.",
            );
            return Ok(report);
        }
        report.block(format!(
            "`{domain}` löst auf keine Adresse auf (weder A noch AAAA) — die HTTP-01-Prüfung \
             der CA kann diesen Namen nicht erreichen."
        ));
    } else if !ctx.host_addrs.is_empty() {
        let resolved: Vec<IpAddr> = report.a.iter().chain(report.aaaa.iter()).copied().collect();
        if !resolved.iter().any(|ip| ctx.host_addrs.contains(ip)) {
            // A note, not a light: behind NAT or a CDN the addresses differ by
            // design, and the panel cannot know which case it is looking at.
            report.note(format!(
                "Die Domain zeigt auf {}, dieser Host nutzt {}. Hinter NAT oder einem CDN ist \
                 das normal; sonst zeigt der Eintrag auf einen anderen Server.",
                join_addrs(&resolved),
                join_addrs(&ctx.host_addrs),
            ));
        }
    }

    match caa_records(lookup, &domain) {
        Ok((Some(zone), records)) => {
            report.caa_zone = Some(zone.clone());
            match caa_verdict(&records, &ctx.caa_identity, wildcard) {
                CaaVerdict::Allowed => {
                    report.note(format!("CAA in `{zone}` erlaubt `{}`.", ctx.caa_identity))
                }
                CaaVerdict::Forbidden(reason) => report.block(format!(
                    "Die Ausstellung würde scheitern: {reason} (Zone `{zone}`)."
                )),
                CaaVerdict::Absent => {}
            }
            report.caa = records;
        }
        Ok((None, _)) => report.note("Kein CAA-Record — jede CA darf für diese Domain ausstellen."),
        Err(err) => report.warn(format!(
            "CAA ließ sich nicht prüfen: {err} — ob die CA darf, zeigt erst die Bestellung."
        )),
    }

    // Mail is shown, never judged: a web domain without MX is normal.
    match lookup.query(&domain, RecordType::Mx) {
        Ok(answer) if !answer.rcode.is_failure() => report.mx = answer.mx(),
        Ok(_) => {}
        Err(err) => tracing::debug!(domain = %domain, error = %err, "cannot read MX records"),
    }

    Ok(report)
}

/// The message a preflight refuses with, or `None` when the order may start.
///
/// Only a [`Light::Blocked`] report stops an order. A yellow one is a warning:
/// the panel does not know enough to say the order will fail, and refusing on a
/// guess would be worse than letting the CA answer.
pub fn blocking(report: &DomainReport) -> Option<String> {
    if report.light != Light::Blocked {
        return None;
    }
    Some(report.reason.clone().unwrap_or_else(|| {
        format!(
            "`{}` ist laut DNS-Prüfung nicht ausstellbar.",
            report.domain
        )
    }))
}

/// `203.0.113.7, 2001:db8::1`
fn join_addrs(addrs: &[IpAddr]) -> String {
    addrs
        .iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The address this host would use to reach the internet.
///
/// `connect` on a UDP socket only asks the routing table; no packet leaves the
/// host. Behind NAT the result is the private address — which is exactly why
/// [`check`] turns a difference into a note and not into a red light.
pub fn route_addrs() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for (probe, bind) in [
        ("1.1.1.1:53", "0.0.0.0:0"),
        ("[2606:4700:4700::1111]:53", "[::]:0"),
    ] {
        let Ok(socket) = UdpSocket::bind(bind) else {
            continue;
        };
        if socket.connect(probe).is_err() {
            continue;
        }
        let Ok(local) = socket.local_addr() else {
            continue;
        };
        if !local.ip().is_unspecified() && !local.ip().is_loopback() && !out.contains(&local.ip()) {
            out.push(local.ip());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Answers from a table instead of the network. A name that was not
    /// registered answers `NOERROR` with no records — the NODATA case, which is
    /// what a zone without that type really returns.
    struct Fake {
        answers: Vec<((String, RecordType), Answer)>,
        failures: Vec<(String, RecordType)>,
        asked: std::sync::Mutex<Vec<(String, RecordType)>>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                answers: Vec::new(),
                failures: Vec::new(),
                asked: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn with(mut self, name: &str, kind: RecordType, answer: Answer) -> Self {
            self.answers.push(((name.to_string(), kind), answer));
            self
        }

        fn failing(mut self, name: &str, kind: RecordType) -> Self {
            self.failures.push((name.to_string(), kind));
            self
        }

        fn asked(&self) -> Vec<(String, RecordType)> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Lookup for Fake {
        fn query(&self, name: &str, kind: RecordType) -> Result<Answer> {
            self.asked.lock().unwrap().push((name.to_string(), kind));
            if self
                .failures
                .iter()
                .any(|(failed, failed_kind)| failed == name && *failed_kind == kind)
            {
                return Err(SystemError::Other(format!(
                    "{name} {} nicht erreichbar",
                    kind.as_str()
                )));
            }
            Ok(self
                .answers
                .iter()
                .find(|((asked, asked_kind), _)| asked == name && *asked_kind == kind)
                .map(|(_, answer)| answer.clone())
                .unwrap_or_else(|| Answer::new(name, Rcode::NoError)))
        }
    }

    fn a(name: &str, addrs: &[&str]) -> Answer {
        let mut answer = Answer::new(name, Rcode::NoError);
        for addr in addrs {
            answer.records.push(Record::A(addr.parse().unwrap()));
        }
        answer
    }

    fn aaaa(name: &str, addrs: &[&str]) -> Answer {
        let mut answer = Answer::new(name, Rcode::NoError);
        for addr in addrs {
            answer.records.push(Record::Aaaa(addr.parse().unwrap()));
        }
        answer
    }

    fn caa(name: &str, records: &[(u8, &str, &str)]) -> Answer {
        let mut answer = Answer::new(name, Rcode::NoError);
        for (flags, tag, value) in records {
            answer.records.push(Record::Caa(Caa {
                flags: *flags,
                tag: tag.to_string(),
                value: value.to_string(),
            }));
        }
        answer
    }

    fn nxdomain(name: &str) -> Answer {
        Answer::new(name, Rcode::NxDomain)
    }

    #[test]
    fn resolv_conf_nameservers_are_read_without_the_comments() {
        let text = "\
# generated by resolvconf
nameserver 127.0.0.53
nameserver 2001:db8::53 ; backup
search example.com
options edns0
nameserver 127.0.0.53
nameserver nicht-eine-adresse
";
        assert_eq!(
            nameservers(text),
            vec![
                "127.0.0.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(nameservers("").is_empty());
        assert!(nameservers("domain example.com\n").is_empty());
    }

    #[test]
    fn a_query_is_a_header_a_name_and_a_type() {
        let packet = build_query(0x1234, "example.com", RecordType::A).unwrap();

        assert_eq!(&packet[..2], &[0x12, 0x34]);
        // RD set, one question, nothing else.
        assert_eq!(&packet[2..6], &[0x01, 0x00, 0x00, 0x01]);
        assert_eq!(&packet[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &packet[12..],
            &[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]
        );
        // The trailing dot of an FQDN must not produce an empty label.
        assert_eq!(
            build_query(1, "example.com.", RecordType::A).unwrap(),
            build_query(1, "example.com", RecordType::A).unwrap()
        );
    }

    #[test]
    fn a_name_that_is_not_a_dns_name_never_becomes_a_packet() {
        for bad in [
            "",
            " ",
            "example..com",
            "-example.com",
            "example-.com",
            "exa mple.com",
        ] {
            assert!(labels(bad).is_err(), "`{bad}` should be refused");
        }
        assert!(labels("_acme-challenge.example.com").is_err());
        assert!(labels(&"a".repeat(64)).is_err());
    }

    #[test]
    fn caa_has_its_own_record_type_number() {
        assert_eq!(RecordType::A.code(), 1);
        assert_eq!(RecordType::Aaaa.code(), 28);
        assert_eq!(RecordType::Caa.code(), 257);
        assert_eq!(RecordType::Mx.code(), 15);
    }

    /// Wire-format helpers: a name without compression.
    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// One resource record with a fixed TTL of 300.
    fn rr(owner: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut out = owner.to_vec();
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        out.extend_from_slice(&300u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    /// A complete answer: header, one question, then `records`.
    fn packet(id: u16, flags: u16, qname: &str, qtype: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        out.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
        out.extend_from_slice(&encode_name(qname));
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        for record in records {
            out.extend_from_slice(record);
        }
        out
    }

    /// `0x8180`: response, recursion available, `NOERROR`.
    const ANSWER: u16 = 0x8180;

    #[test]
    fn a_and_aaaa_records_are_decoded_and_deduplicated() {
        // Two A records that share the question's name through a pointer
        // (`0xC0 0x0C` = offset 12), the way every resolver answers.
        let packet = packet(
            7,
            ANSWER,
            "example.com",
            1,
            &[
                rr(&[0xC0, 0x0C], 1, &[203, 0, 113, 7]),
                rr(&[0xC0, 0x0C], 1, &[203, 0, 113, 7]),
                rr(
                    &[0xC0, 0x0C],
                    28,
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ),
            ],
        );

        let answer = parse_answer(&packet, 7).unwrap();

        assert_eq!(answer.rcode, Rcode::NoError);
        assert_eq!(answer.name, "example.com");
        assert_eq!(
            answer.addrs(),
            vec![
                "203.0.113.7".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(!answer.truncated);
    }

    #[test]
    fn caa_records_keep_flags_tag_and_value() {
        // flags 0, tag "issue", value "letsencrypt.org"
        let mut rdata = vec![0x00, 0x05];
        rdata.extend_from_slice(b"issue");
        rdata.extend_from_slice(b"letsencrypt.org");
        let packet = packet(
            1,
            ANSWER,
            "example.com",
            257,
            &[rr(&[0xC0, 0x0C], 257, &rdata)],
        );

        let answer = parse_answer(&packet, 1).unwrap();

        assert_eq!(
            answer.caa(),
            vec![Caa {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into(),
            }]
        );
        assert_eq!(answer.caa()[0].as_line(), "0 issue \"letsencrypt.org\"");
        assert!(!answer.caa()[0].critical());
    }

    #[test]
    fn mx_names_may_be_compressed() {
        let mut rdata = 10u16.to_be_bytes().to_vec();
        rdata.extend_from_slice(&[0xC0, 0x0C]); // the question's name
        let packet = packet(
            1,
            ANSWER,
            "example.com",
            15,
            &[rr(&[0xC0, 0x0C], 15, &rdata)],
        );

        let answer = parse_answer(&packet, 1).unwrap();

        assert_eq!(
            answer.mx(),
            vec![Mx {
                preference: 10,
                exchange: "example.com".into()
            }]
        );
    }

    #[test]
    fn a_null_mx_points_at_the_root() {
        // `0 .` — RFC 7505: the domain accepts no mail at all.
        let mut rdata = 0u16.to_be_bytes().to_vec();
        rdata.push(0x00); // root
        let packet = packet(
            1,
            ANSWER,
            "example.com",
            15,
            &[rr(&[0xC0, 0x0C], 15, &rdata)],
        );

        let answer = parse_answer(&packet, 1).unwrap();

        assert_eq!(
            answer.mx(),
            vec![Mx {
                preference: 0,
                exchange: ".".into()
            }]
        );
    }

    #[test]
    fn nxdomain_is_an_answer_without_records() {
        let packet = packet(9, 0x8183, "example.com", 1, &[]);

        let answer = parse_answer(&packet, 9).unwrap();

        assert_eq!(answer.rcode, Rcode::NxDomain);
        assert!(answer.rcode.is_failure());
        assert!(answer.records.is_empty());
    }

    #[test]
    fn a_foreign_packet_or_a_cut_one_is_an_error_not_a_panic() {
        let good = packet(
            1,
            ANSWER,
            "example.com",
            1,
            &[rr(&[0xC0, 0x0C], 1, &[1, 2, 3, 4])],
        );

        // Wrong id (a stale answer to an earlier question).
        assert!(parse_answer(&good, 2).is_err());
        // Not an answer at all.
        let mut query = good.clone();
        query[2] = 0x01;
        assert!(parse_answer(&query, 1).is_err());
        // Every prefix must fail cleanly.
        for cut in 0..good.len() {
            assert!(
                parse_answer(&good[..cut], 1).is_err(),
                "prefix {cut} should fail"
            );
        }
    }

    #[test]
    fn a_pointer_loop_is_refused_instead_of_hanging() {
        // The owner name points at itself.
        let mut packet = packet(1, ANSWER, "example.com", 1, &[]);
        packet[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        let at = packet.len() as u8;
        packet.extend_from_slice(&[0xC0, at]);
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);

        let err = parse_answer(&packet, 1).unwrap_err();
        assert!(err.to_string().contains("Schleife"), "{err}");
    }

    #[test]
    fn a_wildcard_is_checked_through_its_parent() {
        assert_eq!(
            name("*.example.com").unwrap(),
            ("example.com".to_string(), true)
        );
        assert_eq!(
            name("www.example.com").unwrap(),
            ("www.example.com".to_string(), false)
        );
        // A name without a dot has no zone to ask — and Let's Encrypt would
        // refuse it anyway.
        assert!(name("intern").is_err());
        assert!(name("exa mple.com").is_err());
    }

    #[test]
    fn the_caa_lookup_climbs_one_label_at_a_time() {
        assert_eq!(
            ancestors("a.b.example.com"),
            vec!["a.b.example.com", "b.example.com", "example.com", "com"]
        );
        assert_eq!(ancestors("example.com"), vec!["example.com", "com"]);
    }

    #[test]
    fn an_issue_record_names_the_ca_itself() {
        let records = vec![Caa {
            flags: 0,
            tag: "issue".into(),
            value: "letsencrypt.org".into(),
        }];

        assert_eq!(
            caa_verdict(&records, LETS_ENCRYPT_IDENTITY, false),
            CaaVerdict::Allowed
        );
        // Case and a trailing dot are the same name.
        assert_eq!(
            caa_verdict(&records, "Letsencrypt.ORG", false),
            CaaVerdict::Allowed
        );
        assert_eq!(
            caa_verdict(&records, "LETSENCRYPT.ORG.", false),
            CaaVerdict::Allowed
        );
    }

    #[test]
    fn account_parameters_do_not_hide_the_ca() {
        let records = vec![Caa {
            flags: 0,
            tag: "issue".into(),
            value: "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/1"
                .into(),
        }];

        assert_eq!(
            caa_verdict(&records, LETS_ENCRYPT_IDENTITY, false),
            CaaVerdict::Allowed
        );
    }

    #[test]
    fn another_ca_in_issue_forbids_this_one() {
        let records = vec![Caa {
            flags: 0,
            tag: "issue".into(),
            value: "pki.goog".into(),
        }];

        match caa_verdict(&records, LETS_ENCRYPT_IDENTITY, false) {
            CaaVerdict::Forbidden(reason) => {
                assert!(reason.contains("pki.goog"), "{reason}");
                assert!(reason.contains("letsencrypt.org"), "{reason}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_issue_forbids_every_ca() {
        for value in ["", ";", " ; "] {
            let records = vec![Caa {
                flags: 0,
                tag: "issue".into(),
                value: value.into(),
            }];
            match caa_verdict(&records, LETS_ENCRYPT_IDENTITY, false) {
                CaaVerdict::Forbidden(reason) => {
                    assert!(reason.contains("jede Ausstellung"), "{reason}")
                }
                other => panic!("expected a refusal for `{value}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn issuewild_speaks_only_for_wildcards() {
        let records = vec![
            Caa {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into(),
            },
            Caa {
                flags: 0,
                tag: "issuewild".into(),
                value: "pki.goog".into(),
            },
        ];

        // A plain name is covered by `issue`.
        assert_eq!(
            caa_verdict(&records, LETS_ENCRYPT_IDENTITY, false),
            CaaVerdict::Allowed
        );
        // A wildcard is covered by `issuewild` alone — and that names another CA.
        assert!(matches!(
            caa_verdict(&records, LETS_ENCRYPT_IDENTITY, true),
            CaaVerdict::Forbidden(_)
        ));
    }

    #[test]
    fn without_issuewild_the_issue_set_covers_wildcards_too() {
        let records = vec![Caa {
            flags: 0,
            tag: "issue".into(),
            value: "letsencrypt.org".into(),
        }];

        assert_eq!(
            caa_verdict(&records, LETS_ENCRYPT_IDENTITY, true),
            CaaVerdict::Allowed
        );
    }

    #[test]
    fn a_critical_unknown_tag_forbids_and_a_critical_iodef_does_not() {
        let unknown = vec![Caa {
            flags: 128,
            tag: "futuretag".into(),
            value: "x".into(),
        }];
        match caa_verdict(&unknown, LETS_ENCRYPT_IDENTITY, false) {
            CaaVerdict::Forbidden(reason) => assert!(reason.contains("futuretag"), "{reason}"),
            other => panic!("expected a refusal, got {other:?}"),
        }

        let iodef = vec![
            Caa {
                flags: 128,
                tag: "iodef".into(),
                value: "mailto:ops@example.com".into(),
            },
            Caa {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into(),
            },
        ];
        assert_eq!(
            caa_verdict(&iodef, LETS_ENCRYPT_IDENTITY, false),
            CaaVerdict::Allowed
        );
    }

    #[test]
    fn no_records_at_all_is_not_a_refusal() {
        assert_eq!(
            caa_verdict(&[], LETS_ENCRYPT_IDENTITY, false),
            CaaVerdict::Absent
        );
    }

    #[test]
    fn a_domain_that_resolves_without_caa_is_green() {
        let lookup = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", &["203.0.113.7"]),
            )
            .with(
                "example.com",
                RecordType::Aaaa,
                aaaa("example.com", &["2001:db8::1"]),
            );

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Ok);
        assert_eq!(report.reason, None);
        assert_eq!(report.domain, "example.com");
        assert_eq!(report.a, vec!["203.0.113.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(report.aaaa, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("Kein CAA-Record")));
        assert_eq!(blocking(&report), None);
    }

    #[test]
    fn nxdomain_is_red_and_stops_before_the_caa_question() {
        let lookup = Fake::new().with("example.com", RecordType::A, nxdomain("example.com"));

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Blocked);
        assert!(report.reason.as_deref().unwrap_or("").contains("NXDOMAIN"));
        assert!(blocking(&report).is_some());
        // Only the A question was asked: there is nothing left to ask.
        assert_eq!(lookup.asked(), vec![("example.com".into(), RecordType::A)]);
    }

    #[test]
    fn a_name_without_any_address_is_red() {
        // Both questions are answered, both empty: NODATA for A and AAAA.
        let lookup = Fake::new();

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Blocked);
        assert!(report
            .reason
            .as_deref()
            .unwrap_or("")
            .contains("keine Adresse"));
    }

    #[test]
    fn an_unreachable_resolver_is_yellow_not_red() {
        let lookup = Fake::new()
            .failing("example.com", RecordType::A)
            .failing("example.com", RecordType::Aaaa);

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Warn);
        assert!(report.reason.is_none());
        assert_eq!(blocking(&report), None);
        assert!(report.notes.iter().any(|note| note.contains("Abfrage")));
    }

    #[test]
    fn a_caa_record_that_forbids_the_ca_is_red() {
        let lookup = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", &["203.0.113.7"]),
            )
            .with(
                "example.com",
                RecordType::Caa,
                caa("example.com", &[(0, "issue", "pki.goog")]),
            );

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Blocked);
        assert_eq!(report.caa_zone.as_deref(), Some("example.com"));
        assert!(report.reason.as_deref().unwrap_or("").contains("pki.goog"));
        assert!(blocking(&report).unwrap().contains("CAA"));
    }

    #[test]
    fn a_caa_record_on_the_parent_zone_decides_for_a_subdomain() {
        let lookup = Fake::new()
            .with(
                "www.example.com",
                RecordType::A,
                a("www.example.com", &["203.0.113.7"]),
            )
            // The subdomain itself has no CAA; the apex does.
            .with(
                "example.com",
                RecordType::Caa,
                caa("example.com", &[(0, "issue", "letsencrypt.org")]),
            );

        let report = check(&lookup, "www.example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Ok);
        assert_eq!(report.caa_zone.as_deref(), Some("example.com"));
        assert_eq!(report.caa.len(), 1);
        assert!(report.notes.iter().any(|note| note.contains("erlaubt")));
    }

    #[test]
    fn a_wildcard_is_green_when_the_parent_resolves_and_issuewild_allows_it() {
        let lookup = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", &["203.0.113.7"]),
            )
            .with(
                "example.com",
                RecordType::Caa,
                caa("example.com", &[(0, "issuewild", "letsencrypt.org")]),
            );

        let report = check(&lookup, "*.example.com", &Context::default()).unwrap();

        assert!(report.wildcard);
        assert_eq!(report.domain, "example.com");
        assert_eq!(report.light, Light::Ok);
        assert!(report.notes.iter().any(|note| note.contains("dns-01")));
    }

    #[test]
    fn mx_records_are_collected_for_the_page_but_never_judged() {
        let mut mx = Answer::new("example.com", Rcode::NoError);
        mx.records.push(Record::Mx(Mx {
            preference: 10,
            exchange: "mail.example.com".into(),
        }));
        let lookup = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", &["203.0.113.7"]),
            )
            .with("example.com", RecordType::Mx, mx);

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Ok);
        assert_eq!(report.mx.len(), 1);
        assert_eq!(report.mx[0].exchange, "mail.example.com");
    }

    #[test]
    fn a_different_address_is_a_note_not_a_light() {
        let lookup = Fake::new().with(
            "example.com",
            RecordType::A,
            a("example.com", &["203.0.113.7"]),
        );
        let ctx = Context::default().with_host_addrs(vec!["198.51.100.9".parse().unwrap()]);

        let report = check(&lookup, "example.com", &ctx).unwrap();

        // Behind NAT this is the normal case, so it must not turn the light.
        assert_eq!(report.light, Light::Ok);
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("198.51.100.9")));
    }

    #[test]
    fn a_single_stack_name_is_green_and_a_failed_aaaa_is_only_a_note() {
        let lookup = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", &["203.0.113.7"]),
            )
            .failing("example.com", RecordType::Aaaa);

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Ok);
        assert!(report.notes.iter().any(|note| note.contains("AAAA")));
    }

    #[test]
    fn a_caa_lookup_that_cannot_be_asked_is_yellow() {
        let lookup = Fake::new()
            .with(
                "example.com",
                RecordType::A,
                a("example.com", &["203.0.113.7"]),
            )
            .failing("example.com", RecordType::Caa);

        let report = check(&lookup, "example.com", &Context::default()).unwrap();

        assert_eq!(report.light, Light::Warn);
        assert_eq!(blocking(&report), None);
        assert!(report
            .notes
            .iter()
            .any(|note| note.contains("CAA ließ sich nicht prüfen")));
    }
}
