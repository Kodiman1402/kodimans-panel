//! Access-log statistics for one site.
//!
//! The panel does not keep its own counter: nginx already writes a combined log
//! line per request, and counting a bounded window of it is enough for the
//! questions the page answers (requests per day, 4xx/5xx ratio, top URLs, bytes
//! sent). Nothing is stored, nothing is written.
//!
//! Two properties matter:
//!
//! * **Bounded work.** The window is [`STATS_WINDOW_BYTES`]; a log of several
//!   gigabytes costs the same as a small one. `truncated` says when older lines
//!   were dropped, so a ratio never pretends to cover the whole file.
//! * **No panics on hostile input.** Logs are foreign text: a rotated, partially
//!   written or hand-edited line is skipped and counted in `skipped`.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::error::Result;
use crate::logs::tail_window;

/// How much of the end of an access log is analysed (8 MiB ≈ 50 000 lines).
pub const STATS_WINDOW_BYTES: u64 = 8 * 1024 * 1024;

/// How many lines the window is allowed to yield.
pub const STATS_MAX_LINES: usize = 200_000;

/// How many URLs the page lists.
pub const MAX_TOP_PATHS: usize = 10;

/// How many referrers, user agents and 404 paths the page lists.
pub const MAX_TOP_REFERRERS: usize = 10;
pub const MAX_TOP_AGENTS: usize = 10;
pub const MAX_TOP_NOT_FOUND: usize = 10;

/// How long a URL may be in the report; query strings are cut off anyway.
const MAX_PATH_CHARS: usize = 120;

/// How long a referrer host or an agent label may be.
const MAX_REFERRER_CHARS: usize = 120;
const MAX_AGENT_CHARS: usize = 40;

/// What a request without `Referer` is counted as.
pub const DIRECT_REFERRER: &str = "(direkt)";

/// A calendar day from an nginx timestamp (`10/Oct/2000:13:55:36 -0700`).
///
/// The panel deliberately keeps the day *as written in the log*, without
/// converting the time zone: "requests per day" is a server-local question, and
/// a conversion would need a tz database for no gain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Day {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl Day {
    fn month_number(name: &str) -> Option<u8> {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        MONTHS
            .iter()
            .position(|candidate| *candidate == name)
            .map(|index| index as u8 + 1)
    }

    /// `10/Oct/2000` → `Day { 2000, 10, 10 }`.
    pub fn parse(token: &str) -> Option<Self> {
        let mut parts = token.split('/');
        let day = parts.next()?.parse::<u8>().ok()?;
        let month = Self::month_number(parts.next()?)?;
        let year = parts.next()?.parse::<u16>().ok()?;
        if parts.next().is_some() || !(1..=31).contains(&day) || year < 1970 {
            return None;
        }
        Some(Day { year, month, day })
    }

    /// `2026-12-01` — the form the page shows and sorts by.
    pub fn label(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// The same label back into a day, from the panel's own history file.
    ///
    /// Strict on purpose: only `YYYY-MM-DD` with four digits and a day inside
    /// the Gregorian calendar is accepted, so a hand-edited line cannot become
    /// a `0000-00-00` row in a table.
    pub fn parse_iso(token: &str) -> Option<Self> {
        let token = token.trim();
        let mut parts = token.split('-');
        let year = parts.next()?.parse::<u16>().ok()?;
        let month = parts.next()?.parse::<u8>().ok()?;
        let day = parts.next()?.parse::<u8>().ok()?;
        if parts.next().is_some()
            || token.len() != 10
            || year < 1970
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
        {
            return None;
        }
        Some(Day { year, month, day })
    }

    /// The day `days` before this one (negative values move forward).
    ///
    /// Goes through [`Day::epoch_day`], so month and year borders need no
    /// special case: retention windows are plain subtraction.
    pub fn minus_days(&self, days: i64) -> Self {
        Self::from_epoch_day(self.epoch_day() - days)
    }

    /// The inverse of [`Day::epoch_day`] (Howard Hinnant's `civil_from_days`).
    pub fn from_epoch_day(days: i64) -> Self {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let day_of_era = z - era * 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let year = year_of_era + era * 400;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_position = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * month_position + 2) / 5 + 1;
        let month = if month_position < 10 {
            month_position + 3
        } else {
            month_position - 9
        };
        Day {
            year: u16::try_from(year + i64::from(month <= 2)).unwrap_or(u16::MAX),
            month: u8::try_from(month).unwrap_or(1),
            day: u8::try_from(day).unwrap_or(1),
        }
    }

    /// Days since the Unix epoch, for the chart's x axis.
    pub fn epoch_day(&self) -> i64 {
        // Howard Hinnant's `days_from_civil`, valid for every Gregorian date.
        let year = i64::from(self.year) - i64::from(self.month <= 2);
        let era = year.div_euclid(400);
        let year_of_era = year - era * 400;
        let month = i64::from(self.month);
        let day = i64::from(self.day);
        let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }
}

/// One parsed access-log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub day: Day,
    /// Request path without query string, cut to [`MAX_PATH_CHARS`].
    pub path: String,
    pub status: u16,
    pub bytes: u64,
    /// `$remote_addr` as written in the log.
    ///
    /// The address is **never** stored, shown or sent anywhere: it only feeds
    /// the FNV-1a hash behind [`SiteStats::unique_visitors`]. A panel that kept
    /// addresses would need a retention policy and a legal basis; the count of
    /// distinct hashes answers the same question without either.
    pub ip: String,
    /// `$http_referer`, reduced to its host by [`normalize_referrer`].
    pub referrer: String,
    /// Short label of `$http_user_agent`, from [`agent_label`].
    pub agent: String,
    /// True when [`agent_label`] recognised a crawler.
    pub crawler: bool,
}

/// Cut the query string off and bound the length; the rest is the URL the page
/// counts. A path with markup is kept as is — escaping happens in the view.
fn normalize_path(request_path: &str) -> String {
    let base = request_path
        .split(['?', '#'])
        .next()
        .unwrap_or(request_path);
    let trimmed: String = base.chars().take(MAX_PATH_CHARS).collect();
    if trimmed.is_empty() {
        "-".to_string()
    } else {
        trimmed
    }
}

/// The next `"…"` field of a combined log line, plus what follows it.
fn quoted(input: &str) -> Option<(&str, &str)> {
    let rest = input.trim_start();
    let body = rest.strip_prefix('"')?;
    let end = body.find('"')?;
    Some((&body[..end], &body[end + 1..]))
}

/// One whitespace-separated token, plus the rest of the line.
fn next_token(input: &str) -> Option<(&str, &str)> {
    let input = input.trim_start();
    if input.is_empty() {
        return None;
    }
    match input.find(char::is_whitespace) {
        Some(index) => Some((&input[..index], &input[index..])),
        None => Some((input, "")),
    }
}

/// A referrer reduced to the host it came from.
///
/// `https://example.com/suche?q=1` and `http://example.com/kontakt` are the
/// same referrer for the question the table answers; keeping the path would
/// split one source into hundreds of rows. A request without a `Referer` is
/// [`DIRECT_REFERRER`] — a bookmark or a typed URL, not a gap in the data.
fn normalize_referrer(raw: &str) -> String {
    let value = raw.trim();
    if value.is_empty() || value == "-" {
        return DIRECT_REFERRER.to_string();
    }
    // `scheme://host/…`; a protocol-relative `//host` keeps its `//`, which the
    // host cut below removes as a leftover slash.
    let rest = match value.split_once("://") {
        Some((_, rest)) => rest,
        None => value,
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // `user:pass@host` — the credentials are not part of the source.
    let host = match host.rsplit_once('@') {
        Some((_, host)) => host,
        None => host,
    };
    let host = strip_port(host).trim();
    if host.is_empty() {
        return DIRECT_REFERRER.to_string();
    }
    host.chars().take(MAX_REFERRER_CHARS).collect()
}

/// Cut `:port` off a host, keeping a bracketed IPv6 address intact.
fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        return match host.find(']') {
            Some(end) => &host[..=end],
            None => host,
        };
    }
    match host.rsplit_once(':') {
        Some((head, port))
            if !head.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
        {
            head
        }
        _ => host,
    }
}

/// FNV-1a over the visitor identity of one day.
///
/// The hash never leaves this process: [`SiteStats`] only carries the *number*
/// of distinct values. A 64-bit hash of address + salt + day is not reversible,
/// and a collision costs one count in a table, not correctness anywhere else.
fn visitor_hash(salt: &str, day: Day, ip: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let stamp = day.label();
    let parts = salt
        .bytes()
        .chain(std::iter::once(0x1f))
        .chain(stamp.bytes())
        .chain(std::iter::once(0x1f))
        .chain(ip.bytes());
    for byte in parts {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Crawlers we can name; `(needle, label)` in lowercase, checked first.
const CRAWLERS: &[(&str, &str)] = &[
    ("googlebot", "Googlebot"),
    ("bingbot", "Bingbot"),
    ("duckduckbot", "DuckDuckBot"),
    ("yandexbot", "YandexBot"),
    ("baiduspider", "Baiduspider"),
    ("applebot", "Applebot"),
    ("petalbot", "PetalBot"),
    ("ahrefsbot", "AhrefsBot"),
    ("semrushbot", "SemrushBot"),
    ("mj12bot", "MJ12bot"),
    ("bytespider", "Bytespider"),
    ("gptbot", "GPTBot"),
    ("claudebot", "ClaudeBot"),
    ("ccbot", "CCBot"),
    ("facebookexternalhit", "Facebook"),
    ("twitterbot", "Twitterbot"),
    ("slurp", "Yahoo Slurp"),
    ("bot", "Crawler"),
    ("crawler", "Crawler"),
    ("spider", "Crawler"),
];

/// Browsers and command-line clients we can name. The order matters: `Edg/`
/// also contains `Chrome/`, which also contains `Safari/`.
const CLIENTS: &[(&str, &str)] = &[
    ("edg/", "Edge"),
    ("opr/", "Opera"),
    ("chrome/", "Chrome"),
    ("crios", "Chrome"),
    ("firefox/", "Firefox"),
    ("fxios", "Firefox"),
    ("safari/", "Safari"),
    ("curl/", "curl"),
    ("wget/", "Wget"),
    ("python-requests", "Python"),
    ("python-urllib", "Python"),
    ("go-http-client", "Go"),
    ("okhttp", "OkHttp"),
    ("libwww-perl", "Perl"),
    ("postmanruntime", "Postman"),
    ("httpie", "HTTPie"),
];

/// A user agent reduced to a name a table can show, plus whether it crawls.
///
/// A full `User-Agent` is unique per browser build, so counting it verbatim
/// would give a list in which every row appears once. The label is what the
/// browser or tool calls itself; anything unrecognised falls back to its first
/// token, and a `Mozilla/5.0` with no known client behind it becomes
/// `Sonstige`.
pub fn agent_label(raw: &str) -> (String, bool) {
    let raw = raw.trim();
    if raw.is_empty() || raw == "-" {
        return ("unbekannt".to_string(), false);
    }
    let lower = raw.to_ascii_lowercase();

    for (needle, label) in CRAWLERS {
        if lower.contains(needle) {
            return ((*label).to_string(), true);
        }
    }
    for (needle, label) in CLIENTS {
        if lower.contains(needle) {
            return ((*label).to_string(), false);
        }
    }

    let token = raw.split(['/', ' ']).next().unwrap_or("").trim();
    if token.is_empty() || token.eq_ignore_ascii_case("mozilla") {
        return ("Sonstige".to_string(), false);
    }
    (token.chars().take(MAX_AGENT_CHARS).collect(), false)
}

/// Parse one combined-format line.
///
/// Returns `None` for anything that is not a complete request line — an empty
/// line, a truncated window border, a log in another format. The caller counts
/// those instead of failing.
pub fn parse_line(line: &str) -> Option<Entry> {
    let open = line.find('[')?;
    let close = open + line[open..].find(']')?;
    let stamp = &line[open + 1..close];
    // `10/Oct/2000:13:55:36 -0700` — the date is the first colon-separated part.
    let day = Day::parse(stamp.split(':').next()?)?;
    // Everything before the stamp is `$remote_addr` plus two dashes; an
    // address is at most an IPv6 literal here, so a short cut is enough.
    let ip: String = line[..open]
        .split_whitespace()
        .next()
        .unwrap_or("-")
        .chars()
        .take(64)
        .collect();

    let (request, rest) = quoted(&line[close + 1..])?;
    // `GET /path HTTP/1.1`; a broken request is logged as `-`.
    let mut request_parts = request.split_whitespace();
    let _method = request_parts.next()?;
    let raw_path = request_parts.next()?;
    if raw_path == "-" {
        return None;
    }

    let (status_token, after_status) = next_token(rest)?;
    let status: u16 = status_token.parse().ok()?;
    let (bytes_token, after_bytes) = next_token(after_status)?;
    // `$body_bytes_sent` is `-` when nginx never sent a body (e.g. 304).
    let bytes: u64 = match bytes_token {
        "-" => 0,
        value => value.parse().ok()?,
    };

    // Two quoted fields follow the size: the referrer and the agent. An older
    // or hand-written log may stop after the size; that is the same format with
    // nothing to say, not a broken line.
    let (referrer, after_referrer) = quoted(after_bytes).unwrap_or(("-", ""));
    let (agent, _) = quoted(after_referrer).unwrap_or(("-", ""));
    let (agent, crawler) = agent_label(agent);

    Some(Entry {
        day,
        path: normalize_path(raw_path),
        status,
        bytes,
        ip,
        referrer: normalize_referrer(referrer),
        agent,
        crawler,
    })
}

/// Requests of one day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DayStat {
    pub day: Day,
    pub requests: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    pub bytes: u64,
    /// Requests of this day made by a recognised crawler.
    ///
    /// Kept per day so the stored history can show a crawler share for a single
    /// day; the report's [`SiteStats::crawler_share`] is the same ratio over the
    /// whole window.
    pub crawlers: u64,
}

/// One counted URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathStat {
    pub path: String,
    pub hits: u64,
}

/// One counted referrer host (`(direkt)` for requests without one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceStat {
    pub source: String,
    pub hits: u64,
}

/// One counted user agent, with the crawler flag of its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStat {
    pub label: String,
    pub hits: u64,
    pub crawler: bool,
}

/// Distinct visitors of one day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DayVisitors {
    pub day: Day,
    pub visitors: u64,
}

/// Everything the statistics page shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteStats {
    /// The file that was read.
    pub path: String,
    /// Size of the whole file at read time.
    pub file_bytes: u64,
    pub requests: u64,
    pub bytes: u64,
    pub client_errors: u64,
    pub server_errors: u64,
    /// Lines that could not be parsed.
    pub skipped: u64,
    /// Oldest first; only days with requests appear.
    pub days: Vec<DayStat>,
    /// Most requested first, then alphabetically.
    pub top_paths: Vec<PathStat>,
    /// Requests per status class: index 0 is 1xx … index 4 is 5xx.
    pub status_classes: [u64; 5],
    /// Referrer hosts, most frequent first; `(direkt)` collects requests
    /// without a `Referer`.
    pub top_referrers: Vec<SourceStat>,
    /// User agents, most frequent first.
    pub top_agents: Vec<AgentStat>,
    /// Share of the requests made by a recognised crawler, in percent.
    pub crawler_share: u8,
    /// The URLs that answered 404 most often.
    pub top_not_found: Vec<PathStat>,
    /// Distinct visitors per day, oldest first.
    ///
    /// Counted from FNV-1a hashes of address + site + day; neither the address
    /// nor the hash leaves the daemon.
    pub unique_visitors: Vec<DayVisitors>,
    /// True when the read window did not cover the whole file.
    pub truncated: bool,
    /// True when the log does not exist yet.
    pub missing: bool,
    /// The day window the sums cover.
    pub window_days: u32,
}

impl SiteStats {
    /// 4xx and 5xx as a share of all requests, in percent.
    pub fn error_ratio(&self) -> f64 {
        if self.requests == 0 {
            return 0.0;
        }
        (self.client_errors + self.server_errors) as f64 / self.requests as f64 * 100.0
    }
}

/// How many days [`count`] uses when the caller has no window of its own.
///
/// The *offered* windows (`1|7|30`) are a question of the user interface and
/// live as `panel_ipc::SITE_STATS_WINDOWS`; this crate does not depend on the
/// protocol crate, so only the default is repeated here.
pub const DEFAULT_WINDOW_DAYS: u32 = 30;

/// Count the lines of one access log; the whole window is used.
pub fn count(path: &Path) -> Result<SiteStats> {
    count_days(path, DEFAULT_WINDOW_DAYS)
}

/// Count the lines of one access log, limited to the last `days` days.
pub fn count_days(path: &Path, days: u32) -> Result<SiteStats> {
    count_days_for(path, days, "")
}

/// Count one access log for a site, if counted for one.
///
/// `salt` separates the visitor hashes of two sites that happen to share an
/// access log: the panel passes the slug, so `10.0.0.1` on `a.example` and on
/// `b.example` are two visitors, not one. Tests and tools pass `""`.
///
/// The reference is the *newest* day in the log, not today: after a quiet week
/// the page still shows the last week that had requests instead of an empty
/// table. `days` is clamped to `1..=3650`.
pub fn count_days_for(path: &Path, days: u32, salt: &str) -> Result<SiteStats> {
    let days = days.clamp(1, 3650);
    let tail = tail_window(path, STATS_MAX_LINES, STATS_WINDOW_BYTES)?;

    let mut stats = SiteStats {
        path: path.display().to_string(),
        file_bytes: tail.bytes,
        truncated: tail.truncated,
        missing: tail.missing,
        window_days: days,
        ..SiteStats::default()
    };

    // One pass over the window: every parsed line is counted, every line that is
    // neither empty nor parseable is a skip. Parsing twice would double the work
    // on a file of up to 200 000 lines without telling anything new.
    let mut entries: Vec<Entry> = Vec::with_capacity(tail.lines.len());
    for line in &tail.lines {
        match parse_line(line) {
            Some(entry) => entries.push(entry),
            // A trailing newline is not a broken record.
            None if line.trim().is_empty() => {}
            None => stats.skipped += 1,
        }
    }

    // Only days inside the window count; the sums, the ratio and the URL list
    // are all built from the same set, so they cannot disagree.
    let newest = entries.iter().map(|entry| entry.day.epoch_day()).max();
    let cutoff = newest.map(|day| day - i64::from(days) + 1);

    let mut per_day: BTreeMap<Day, DayStat> = BTreeMap::new();
    let mut paths: BTreeMap<String, u64> = BTreeMap::new();
    let mut referrers: BTreeMap<String, u64> = BTreeMap::new();
    let mut not_found: BTreeMap<String, u64> = BTreeMap::new();
    // Label → (hits, crawler); the flag belongs to the label, so the first
    // sighting decides and every later one agrees.
    let mut agents: BTreeMap<String, (u64, bool)> = BTreeMap::new();
    let mut per_day_visitors: BTreeMap<Day, HashSet<u64>> = BTreeMap::new();
    let mut crawlers: u64 = 0;

    for entry in entries {
        if let Some(cutoff) = cutoff {
            if entry.day.epoch_day() < cutoff {
                stats.truncated = true;
                continue;
            }
        }

        stats.requests += 1;
        stats.bytes += entry.bytes;
        let client = (400..500).contains(&entry.status);
        let server = entry.status >= 500;
        if client {
            stats.client_errors += 1;
        }
        if server {
            stats.server_errors += 1;
        }
        if let Some(class) = status_class(entry.status) {
            stats.status_classes[class] += 1;
        }
        if entry.crawler {
            crawlers += 1;
        }

        let day = per_day.entry(entry.day).or_insert(DayStat {
            day: entry.day,
            requests: 0,
            client_errors: 0,
            server_errors: 0,
            bytes: 0,
            crawlers: 0,
        });
        day.requests += 1;
        day.bytes += entry.bytes;
        day.client_errors += u64::from(client);
        day.server_errors += u64::from(server);
        day.crawlers += u64::from(entry.crawler);

        per_day_visitors
            .entry(entry.day)
            .or_default()
            .insert(visitor_hash(salt, entry.day, &entry.ip));
        *referrers.entry(entry.referrer).or_insert(0) += 1;
        let slot = agents.entry(entry.agent).or_insert((0, entry.crawler));
        slot.0 += 1;
        if entry.status == 404 {
            *not_found.entry(entry.path.clone()).or_insert(0) += 1;
        }
        *paths.entry(entry.path).or_insert(0) += 1;
    }

    stats.days = per_day.into_values().collect();
    stats.top_paths = path_stats(paths, MAX_TOP_PATHS);
    stats.top_not_found = path_stats(not_found, MAX_TOP_NOT_FOUND);
    stats.top_referrers = ranked(referrers, MAX_TOP_REFERRERS)
        .into_iter()
        .map(|(source, hits)| SourceStat { source, hits })
        .collect();

    let mut top_agents: Vec<AgentStat> = agents
        .into_iter()
        .map(|(label, (hits, crawler))| AgentStat {
            label,
            hits,
            crawler,
        })
        .collect();
    top_agents.sort_by(|left, right| {
        right
            .hits
            .cmp(&left.hits)
            .then_with(|| left.label.cmp(&right.label))
    });
    top_agents.truncate(MAX_TOP_AGENTS);
    stats.top_agents = top_agents;

    stats.unique_visitors = per_day_visitors
        .into_iter()
        .map(|(day, visitors): (Day, HashSet<u64>)| DayVisitors {
            day,
            visitors: visitors.len() as u64,
        })
        .collect();
    // A site without requests has no share; the division would be by zero.
    let share = crawlers
        .saturating_mul(100)
        .checked_div(stats.requests)
        .unwrap_or(0);
    stats.crawler_share = u8::try_from(share).unwrap_or(100);

    Ok(stats)
}

/// The counter of a status class: 1xx → 0 … 5xx → 4, `None` outside.
fn status_class(status: u16) -> Option<usize> {
    let class = usize::from(status / 100);
    (1..=5).contains(&class).then_some(class - 1)
}

/// Most hits first, the name breaks ties so the order is stable between two
/// calls with the same data.
fn ranked(counts: BTreeMap<String, u64>, limit: usize) -> Vec<(String, u64)> {
    let mut rows: Vec<(String, u64)> = counts.into_iter().collect();
    rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    rows.truncate(limit);
    rows
}

/// The same ranking, as the `PathStat` rows the page and the CLI expect.
fn path_stats(counts: BTreeMap<String, u64>, limit: usize) -> Vec<PathStat> {
    ranked(counts, limit)
        .into_iter()
        .map(|(path, hits)| PathStat { path, hits })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(stamp: &str, request: &str, status: u16, bytes: &str) -> String {
        format!("203.0.113.7 - - [{stamp}] \"{request}\" {status} {bytes} \"-\" \"curl/8\"")
    }

    fn write(dir: &Path, name: &str, lines: &[String]) -> std::path::PathBuf {
        let path = dir.join(name);
        let mut content = String::new();
        for line in lines {
            content.push_str(line);
            content.push('\n');
        }
        std::fs::write(&path, content).unwrap();
        path
    }

    /// A line with a referrer and an agent, plus the caller's address.
    fn full_line(
        ip: &str,
        stamp: &str,
        request: &str,
        status: u16,
        bytes: &str,
        referrer: &str,
        agent: &str,
    ) -> String {
        format!("{ip} - - [{stamp}] \"{request}\" {status} {bytes} \"{referrer}\" \"{agent}\"")
    }

    #[test]
    fn parses_a_combined_line() {
        let entry = parse_line(&line(
            "10/Oct/2000:13:55:36 -0700",
            "GET /index.html HTTP/1.1",
            200,
            "2326",
        ))
        .unwrap();

        assert_eq!(
            entry.day,
            Day {
                year: 2000,
                month: 10,
                day: 10
            }
        );
        assert_eq!(entry.path, "/index.html");
        assert_eq!(entry.status, 200);
        assert_eq!(entry.bytes, 2326);
    }

    #[test]
    fn the_query_string_is_not_part_of_the_counted_path() {
        let entry = parse_line(&line(
            "10/Oct/2000:13:55:36 -0700",
            "GET /suche?q=panel&page=2 HTTP/1.1",
            200,
            "10",
        ))
        .unwrap();
        assert_eq!(entry.path, "/suche");
    }

    #[test]
    fn a_body_less_response_counts_zero_bytes() {
        let entry = parse_line(&line(
            "10/Oct/2000:13:55:36 -0700",
            "GET /a HTTP/1.1",
            304,
            "-",
        ))
        .unwrap();
        assert_eq!(entry.bytes, 0);
    }

    #[test]
    fn broken_lines_are_skipped_not_guessed() {
        assert!(parse_line("").is_none());
        assert!(parse_line("keine Ahnung").is_none());
        assert!(parse_line(&line(
            "10/Foo/2000:13:55:36 -0700",
            "GET /a HTTP/1.1",
            200,
            "1"
        ))
        .is_none());
        assert!(parse_line(&line("10/Oct/2000:13:55:36 -0700", "-", 400, "0")).is_none());
        assert!(parse_line("[10/Oct/2000:13:55:36 -0700] kaputt").is_none());
    }

    #[test]
    fn days_convert_between_label_and_epoch_and_back() {
        let day = Day {
            year: 2026,
            month: 2,
            day: 9,
        };
        assert_eq!(Day::parse_iso("2026-02-09"), Some(day));
        assert_eq!(Day::from_epoch_day(day.epoch_day()), day);

        // Month and year borders are plain subtraction.
        let march_first = Day {
            year: 2026,
            month: 3,
            day: 1,
        };
        assert_eq!(
            march_first.minus_days(1),
            Day {
                year: 2026,
                month: 2,
                day: 28
            }
        );
        let new_year = Day {
            year: 2026,
            month: 1,
            day: 1,
        };
        assert_eq!(
            new_year.minus_days(1),
            Day {
                year: 2025,
                month: 12,
                day: 31
            }
        );
        // A leap day exists in 2024: one day before the first of March, and two
        // days before is the 28th.
        assert_eq!(
            Day::parse_iso("2024-03-01").unwrap().minus_days(1),
            Day {
                year: 2024,
                month: 2,
                day: 29
            }
        );
        assert_eq!(
            Day::parse_iso("2024-03-01").unwrap().minus_days(2),
            Day {
                year: 2024,
                month: 2,
                day: 28
            }
        );
    }

    #[test]
    fn a_label_that_is_not_a_calendar_day_is_refused() {
        assert_eq!(
            Day::parse_iso("2026-12-01"),
            Some(Day {
                year: 2026,
                month: 12,
                day: 1
            })
        );
        assert!(Day::parse_iso("2026-13-01").is_none());
        assert!(Day::parse_iso("2026-12-32").is_none());
        assert!(Day::parse_iso("2026-12").is_none());
        assert!(Day::parse_iso("2026-12-01-01").is_none());
        assert!(Day::parse_iso("01.12.2026").is_none());
        assert!(Day::parse_iso("").is_none());
        // Four digits are part of the contract: the history file sorts by text.
        assert!(Day::parse_iso("626-12-01").is_none());
    }

    #[test]
    fn days_sort_and_serialize() {
        let day = Day {
            year: 2026,
            month: 2,
            day: 9,
        };
        assert_eq!(day.label(), "2026-02-09");
        // 2026-02-09 is 20 493 days after the epoch.
        assert_eq!(day.epoch_day(), 20_493);
        let mut days = [
            Day {
                year: 2026,
                month: 12,
                day: 1,
            },
            Day {
                year: 2026,
                month: 2,
                day: 9,
            },
        ];
        days.sort();
        assert_eq!(days[0].month, 2);
    }

    #[test]
    fn counting_fills_days_ratios_and_the_top_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                line("01/Dec/2026:10:00:00 +0000", "GET / HTTP/1.1", 200, "100"),
                line("01/Dec/2026:10:00:01 +0000", "GET /a HTTP/1.1", 200, "50"),
                line("01/Dec/2026:10:00:02 +0000", "GET /a HTTP/1.1", 404, "10"),
                line("02/Dec/2026:09:00:00 +0000", "POST /a HTTP/1.1", 500, "20"),
                line("02/Dec/2026:09:00:01 +0000", "GET /b HTTP/1.1", 301, "-"),
                "kaputte Zeile".to_string(),
            ],
        );

        let stats = count(&path).unwrap();

        assert_eq!(stats.requests, 5);
        assert_eq!(stats.bytes, 180);
        assert_eq!(stats.client_errors, 1);
        assert_eq!(stats.server_errors, 1);
        assert_eq!(stats.skipped, 1);
        assert!(!stats.missing);
        // 1 x 4xx and 1 x 5xx of 5 requests = 40 %.
        assert_eq!(stats.error_ratio(), 40.0);

        assert_eq!(stats.days.len(), 2, "only days with requests");
        assert_eq!(stats.days[0].day.label(), "2026-12-01");
        assert_eq!(stats.days[0].requests, 3);
        assert_eq!(stats.days[1].day.label(), "2026-12-02");
        assert_eq!(stats.days[1].server_errors, 1);

        assert_eq!(stats.top_paths[0].path, "/a");
        assert_eq!(stats.top_paths[0].hits, 3);
    }

    #[test]
    fn a_site_without_requests_has_no_ratio() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leer.access.log");

        let stats = count(&path).unwrap();

        assert!(stats.missing);
        assert_eq!(stats.requests, 0);
        assert_eq!(stats.error_ratio(), 0.0);
        assert!(stats.days.is_empty());
        assert!(stats.top_paths.is_empty());
    }

    #[test]
    fn the_window_keeps_only_the_newest_days() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                line("28/Nov/2026:10:00:00 +0000", "GET /alt HTTP/1.1", 200, "1"),
                line("30/Nov/2026:10:00:00 +0000", "GET /neu HTTP/1.1", 200, "1"),
                line("01/Dec/2026:10:00:00 +0000", "GET /neu HTTP/1.1", 200, "1"),
            ],
        );

        let stats = count_days(&path, 2).unwrap();

        assert_eq!(stats.window_days, 2);
        assert_eq!(stats.requests, 2, "the 28th is outside the window");
        assert!(stats.truncated, "dropped days have to be visible");
        assert_eq!(stats.days.len(), 2);
        assert_eq!(stats.days[0].day.label(), "2026-11-30");
        assert_eq!(stats.top_paths.len(), 1);
        assert_eq!(stats.top_paths[0].path, "/neu");
    }

    #[test]
    fn a_single_day_window_never_drops_the_newest_day() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                line("30/Nov/2026:10:00:00 +0000", "GET /a HTTP/1.1", 200, "1"),
                line("01/Dec/2026:10:00:00 +0000", "GET /b HTTP/1.1", 200, "1"),
            ],
        );

        let stats = count_days(&path, 0).unwrap();

        assert_eq!(stats.window_days, 1, "0 is clamped to one day");
        assert_eq!(stats.requests, 1);
        assert_eq!(stats.days[0].day.label(), "2026-12-01");
    }

    #[test]
    fn a_referrer_counts_by_host_and_direct_traffic_has_a_name() {
        let entry = |referrer: &str| {
            parse_line(&full_line(
                "10.0.0.1",
                "01/Dec/2026:10:00:00 +0000",
                "GET / HTTP/1.1",
                200,
                "1",
                referrer,
                "curl/8",
            ))
            .unwrap()
        };

        assert_eq!(
            entry("https://example.com/suche?q=panel").referrer,
            "example.com"
        );
        assert_eq!(entry("http://example.com:8080/a").referrer, "example.com");
        assert_eq!(entry("-").referrer, DIRECT_REFERRER);
        assert_eq!(entry("").referrer, DIRECT_REFERRER);
        // A hand-written or exotic referrer still gets a name instead of a row
        // that is just its own URL.
        assert_eq!(
            entry("android-app://com.google.android.gm").referrer,
            "com.google.android.gm"
        );
    }

    #[test]
    fn the_user_agent_is_reduced_to_a_name_a_table_can_show() {
        // Order matters: this one names Safari, Chrome and Edge at once.
        let chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 \
                      (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        assert_eq!(agent_label(chrome), ("Chrome".to_string(), false));
        assert_eq!(
            agent_label("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
            ("Googlebot".to_string(), true)
        );
        assert_eq!(agent_label("curl/8.4.0"), ("curl".to_string(), false));
        assert_eq!(agent_label(""), ("unbekannt".to_string(), false));
        assert_eq!(agent_label("-"), ("unbekannt".to_string(), false));
        // No client we know: `Mozilla/5.0` alone is not a name, but a tool that
        // introduces itself is.
        assert_eq!(
            agent_label("Mozilla/5.0 (X11; Linux)"),
            ("Sonstige".to_string(), false)
        );
        assert_eq!(agent_label("MyTool/1.2"), ("MyTool".to_string(), false));
    }

    #[test]
    fn status_classes_count_every_range() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                line("01/Dec/2026:10:00:00 +0000", "GET /a HTTP/1.1", 101, "1"),
                line("01/Dec/2026:10:00:01 +0000", "GET /b HTTP/1.1", 200, "1"),
                line("01/Dec/2026:10:00:02 +0000", "GET /c HTTP/1.1", 301, "1"),
                line("01/Dec/2026:10:00:03 +0000", "GET /d HTTP/1.1", 404, "1"),
                line("01/Dec/2026:10:00:04 +0000", "GET /e HTTP/1.1", 500, "1"),
            ],
        );

        let stats = count(&path).unwrap();

        assert_eq!(stats.status_classes, [1, 1, 1, 1, 1]);
    }

    #[test]
    fn the_top_list_names_the_urls_that_answered_404() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                line(
                    "01/Dec/2026:10:00:00 +0000",
                    "GET /fehlt HTTP/1.1",
                    404,
                    "1",
                ),
                line(
                    "01/Dec/2026:10:00:01 +0000",
                    "GET /fehlt HTTP/1.1",
                    404,
                    "1",
                ),
                line("01/Dec/2026:10:00:02 +0000", "GET /alt HTTP/1.1", 404, "1"),
                // A 500 is a server fault, not a missing page: it belongs in the
                // ratio, not in this list.
                line(
                    "01/Dec/2026:10:00:03 +0000",
                    "GET /kaputt HTTP/1.1",
                    500,
                    "1",
                ),
                line("01/Dec/2026:10:00:04 +0000", "GET / HTTP/1.1", 200, "1"),
            ],
        );

        let stats = count(&path).unwrap();

        assert_eq!(stats.top_not_found.len(), 2);
        assert_eq!(stats.top_not_found[0].path, "/fehlt");
        assert_eq!(stats.top_not_found[0].hits, 2);
        assert_eq!(stats.top_not_found[1].path, "/alt");
    }

    #[test]
    fn crawlers_are_counted_apart_from_humans() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                full_line(
                    "10.0.0.1",
                    "01/Dec/2026:10:00:00 +0000",
                    "GET / HTTP/1.1",
                    200,
                    "1",
                    "https://example.com/",
                    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                ),
                full_line(
                    "10.0.0.2",
                    "01/Dec/2026:10:00:01 +0000",
                    "GET / HTTP/1.1",
                    200,
                    "1",
                    "https://example.com/",
                    "curl/8.4.0",
                ),
                full_line(
                    "10.0.0.3",
                    "01/Dec/2026:10:00:02 +0000",
                    "GET / HTTP/1.1",
                    200,
                    "1",
                    "-",
                    "curl/8.4.0",
                ),
                full_line(
                    "10.0.0.4",
                    "01/Dec/2026:10:00:03 +0000",
                    "GET / HTTP/1.1",
                    200,
                    "1",
                    "-",
                    "curl/8.4.0",
                ),
            ],
        );

        let stats = count(&path).unwrap();

        // One of four requests is a crawler.
        assert_eq!(stats.crawler_share, 25);
        assert_eq!(stats.top_agents[0].label, "curl");
        assert_eq!(stats.top_agents[0].hits, 3);
        assert!(!stats.top_agents[0].crawler);
        assert_eq!(stats.top_agents[1].label, "Googlebot");
        assert!(stats.top_agents[1].crawler);
        // Two of four requests came without a referrer; on equal hits the name
        // breaks the tie, and `(` sorts before `e`.
        assert_eq!(stats.top_referrers[0].source, DIRECT_REFERRER);
        assert_eq!(stats.top_referrers[0].hits, 2);
        assert_eq!(stats.top_referrers[1].source, "example.com");
        assert_eq!(stats.top_referrers[1].hits, 2);
    }

    #[test]
    fn visitors_are_counted_per_day_and_per_site() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                // Same address, same day: one visitor.
                line("01/Dec/2026:10:00:00 +0000", "GET / HTTP/1.1", 200, "1"),
                line("01/Dec/2026:10:00:01 +0000", "GET / HTTP/1.1", 200, "1"),
                // Same address, next day: one visitor again.
                line("02/Dec/2026:10:00:00 +0000", "GET / HTTP/1.1", 200, "1"),
            ],
        );

        let stats = count_days_for(&path, 30, "demo").unwrap();

        assert_eq!(stats.unique_visitors.len(), 2);
        assert_eq!(stats.unique_visitors[0].day.label(), "2026-12-01");
        assert_eq!(stats.unique_visitors[0].visitors, 1);
        assert_eq!(stats.unique_visitors[1].day.label(), "2026-12-02");
        assert_eq!(stats.unique_visitors[1].visitors, 1);

        // The salt keeps two sites apart, the day keeps two days apart.
        let first = stats.unique_visitors[0].day;
        let second = stats.unique_visitors[1].day;
        assert_ne!(
            visitor_hash("demo", first, "203.0.113.7"),
            visitor_hash("other", first, "203.0.113.7")
        );
        assert_ne!(
            visitor_hash("demo", first, "203.0.113.7"),
            visitor_hash("demo", second, "203.0.113.7")
        );
    }

    #[test]
    fn the_address_never_reaches_the_report() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            "demo.access.log",
            &[
                full_line(
                    "203.0.113.7",
                    "01/Dec/2026:10:00:00 +0000",
                    "GET / HTTP/1.1",
                    200,
                    "1",
                    "-",
                    "curl/8",
                ),
                full_line(
                    "198.51.100.9",
                    "01/Dec/2026:10:00:01 +0000",
                    "GET / HTTP/1.1",
                    200,
                    "1",
                    "-",
                    "curl/8",
                ),
            ],
        );

        let stats = count(&path).unwrap();

        assert_eq!(stats.unique_visitors[0].visitors, 2);
        // Everything the report carries is formatted once and searched for the
        // addresses: a count is allowed, the address itself is not.
        let report = format!("{stats:?}");
        assert!(!report.contains("203.0.113.7"), "{report}");
        assert!(!report.contains("198.51.100.9"), "{report}");
    }
}
