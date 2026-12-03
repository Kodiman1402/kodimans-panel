//! Out-of-band notifications: mail and webhook.
//!
//! The dashboard tells whoever opens it that a certificate expires, that the
//! nightly backup is missing or that the disk is filling up. That requires
//! someone to look. This module is the other half: it tells the operator once,
//! through a channel that is not the panel.
//!
//! Three rules of the house shape it:
//! * **One message per topic, not one per tick.** The daemon scans every ten
//!   minutes; a condition that stays true is announced when it appears and again
//!   when it clears, never in between. Without that, a full disk would produce
//!   144 mails a day and be filtered away within a week.
//! * **A command, not a library.** `sendmail` and `curl` exist on every host the
//!   panel supports, need no TLS stack of their own and can be replaced by a
//!   three-line shell script in a test. `notify_mail_bin` and
//!   `notify_webhook_bin` are configuration for exactly that reason — the same
//!   shape as `firewall_bin`.
//! * **A broken notification never breaks the panel.** Delivery errors are
//!   logged, reported in the status answer and retried on the next tick; they
//!   never fail a request that had another job.
//!
//! The state file (`<root>/notify.json`) records which topics are currently
//! announced. It is written atomically, because the unprivileged web process
//! reads it while the daemon writes it.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::error::{Result, SystemError};

/// File name of the notification state inside the daemon root.
pub const STATE_FILE: &str = "notify.json";

/// Bumped when the shape of the state file changes; a file with another version
/// is ignored instead of guessed at.
const STATE_VERSION: u32 = 1;

/// Severity of a notice. Ordered the way it reads: info < warning < critical.
///
/// `Warning` is the default: it is the level that is sent when nothing is
/// configured, so a missing setting cannot silence a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    #[default]
    Warning,
    Critical,
}

impl Level {
    /// Value used in the state file, the webhook payload and `panel.toml`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Warning => "warning",
            Level::Critical => "critical",
        }
    }

    /// German label for the dashboard.
    pub fn label(&self) -> &'static str {
        match self {
            Level::Info => "Hinweis",
            Level::Warning => "Warnung",
            Level::Critical => "Störung",
        }
    }

    /// Parse a value from `panel.toml` or the state file. An unknown value is
    /// read as `warning`: that is the level which is sent by default, so a
    /// typo cannot silence a notification.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Level::Info,
            "critical" => Level::Critical,
            _ => Level::Warning,
        }
    }
}

/// One class of event, so the notification page can offer per-class
/// subscriptions instead of a single on/off switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventClass {
    Certificate,
    Backup,
    Monitor,
    Site,
    Access,
    /// Everything that carries no known prefix. Always delivered: a message the
    /// panel cannot classify must not be the one that gets silently dropped.
    Other,
}

impl EventClass {
    pub const ALL: [EventClass; 5] = [
        EventClass::Certificate,
        EventClass::Backup,
        EventClass::Monitor,
        EventClass::Site,
        EventClass::Access,
    ];

    /// Value in `panel.toml`, the form and the audit detail.
    pub fn as_str(&self) -> &'static str {
        match self {
            EventClass::Certificate => "certificate",
            EventClass::Backup => "backup",
            EventClass::Monitor => "monitor",
            EventClass::Site => "site",
            EventClass::Access => "access",
            EventClass::Other => "other",
        }
    }

    /// German label for the settings page.
    pub fn label(&self) -> &'static str {
        match self {
            EventClass::Certificate => "Zertifikate",
            EventClass::Backup => "Backups",
            EventClass::Monitor => "Ressourcen-Alarme",
            EventClass::Site => "Sites und Deploys",
            EventClass::Access => "Anmeldungen und Sperren",
            EventClass::Other => "Sonstiges",
        }
    }

    /// Parse a value from the file or a form; `None` for anything unknown.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "certificate" | "cert" | "certificates" => Some(EventClass::Certificate),
            "backup" | "backups" => Some(EventClass::Backup),
            "monitor" | "monitoring" | "resource" => Some(EventClass::Monitor),
            "site" | "sites" | "deploy" => Some(EventClass::Site),
            "access" | "login" | "security" => Some(EventClass::Access),
            "other" => Some(EventClass::Other),
            _ => None,
        }
    }

    /// Class of a topic such as `cert:demo`, `backup-stale`, `disk` or `cpu-high`.
    ///
    /// The mapping is prefix-based because the topics are produced by the
    /// scanners, not by a central list: an unknown prefix becomes
    /// [`EventClass::Other`] and is therefore always sent.
    pub fn of_topic(topic: &str) -> Self {
        let topic = topic.trim().to_ascii_lowercase();
        if topic.starts_with("cert") {
            EventClass::Certificate
        } else if topic.starts_with("backup") || topic.starts_with("restore") {
            EventClass::Backup
        } else if ["disk", "cpu", "memory", "load", "monitor", "metrics"]
            .iter()
            .any(|prefix| topic.starts_with(prefix))
        {
            EventClass::Monitor
        } else if topic.starts_with("site") || topic.starts_with("deploy") {
            EventClass::Site
        } else if ["login", "auth", "fail2ban", "brute", "lockout"]
            .iter()
            .any(|prefix| topic.starts_with(prefix))
        {
            EventClass::Access
        } else {
            EventClass::Other
        }
    }
}

/// One condition worth telling the operator about.
///
/// `topic` is the identity: `backup-stale`, `cert:demo`, `disk`. Two notices
/// with the same topic describe the same condition, which is what makes
/// suppression work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub level: Level,
    pub topic: String,
    pub text: String,
}

impl Notice {
    pub fn new(level: Level, topic: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            level,
            topic: topic.into(),
            text: text.into(),
        }
    }
}

/// A configured `sendmail` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    /// `sendmail`-compatible binary; reads the message including the headers
    /// from stdin with `-t`. Unused when [`Mail::smtp`] is set.
    pub bin: PathBuf,
    pub from: String,
    pub to: String,
    /// `msmtp` instead of `sendmail`: `msmtp -a <account> -t`.
    ///
    /// The account block in `/etc/msmtprc` holds host, user and password; this
    /// configuration only names it, so a `panel.toml` that is readable for the
    /// UI user never carries a mail password.
    pub smtp: Option<Smtp>,
}

/// One `msmtprc` account, addressed by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Smtp {
    pub bin: PathBuf,
    pub account: String,
}

impl Mail {
    /// How this target sends, for the page and the daemon log.
    pub fn route(&self) -> String {
        match &self.smtp {
            Some(smtp) => format!("{} -a {}", smtp.bin.display(), smtp.account),
            None => format!("{} -t", self.bin.display()),
        }
    }
}

/// A configured webhook target, POSTed as JSON by `curl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Webhook {
    pub bin: PathBuf,
    pub url: String,
}

/// A Telegram bot target: `curl` posts `chat_id` and `text` to the Bot API.
///
/// The token is part of the URL, so every error message that could echo it is
/// redacted before it reaches the log or the status page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Telegram {
    pub bin: PathBuf,
    pub token: String,
    pub chat: String,
}

impl Telegram {
    /// `bot<id>:…` plus the chat, for logs and the page. The secret half never
    /// leaves the process.
    pub fn label(&self) -> String {
        format!("bot{} chat {}", redact_token(&self.token), self.chat)
    }
}

/// `123456:<secret>` becomes `123456:…`; a value without the colon keeps at
/// most four characters, so no format leaks a whole credential.
fn redact_token(token: &str) -> String {
    match token.split_once(':') {
        Some((id, _)) if !id.is_empty() => format!("{id}:…"),
        _ => {
            let head: String = token.chars().take(4).collect();
            format!("{head}…")
        }
    }
}

/// How a message leaves the host. A trait so that tests can record deliveries
/// without starting a process.
///
/// `Send + Sync` because the notifier lives in the daemon state that is shared
/// with the tokio workers.
pub trait Transport: Send + Sync {
    fn mail(&self, target: &Mail, subject: &str, body: &str) -> Result<()>;
    fn webhook(&self, target: &Webhook, payload: &str) -> Result<()>;
    /// Deliver one plain-text message to a Telegram chat.
    fn telegram(&self, target: &Telegram, text: &str) -> Result<()>;
}

/// What one [`Notifier::send`] achieved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SendReport {
    /// Number of channels that accepted the message.
    pub delivered: usize,
    /// One line per channel that failed, for the log and the status answer.
    pub failures: Vec<String>,
}

/// The messages a scan produced: what is new and what cleared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Conditions announced for the first time (or escalated).
    pub opened: Vec<Notice>,
    /// Conditions that are gone, with the text that was last announced.
    pub cleared: Vec<Notice>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.opened.is_empty() && self.cleared.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OpenEntry {
    level: String,
    text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    open: BTreeMap<String, OpenEntry>,
}

impl Default for StateFile {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            open: BTreeMap::new(),
        }
    }
}

/// Mail and webhook delivery with the flapping suppression in front of it.
pub struct Notifier {
    state_path: PathBuf,
    mail: Option<Mail>,
    webhook: Option<Webhook>,
    telegram: Option<Telegram>,
    min_level: Level,
    /// Classes the operator subscribed to. Empty means "all of them"; a class
    /// that is not listed is not sent — except [`EventClass::Other`], which is
    /// always delivered.
    events: Vec<EventClass>,
    transport: Box<dyn Transport>,
    /// topic -> (level, text) of the last announcement that was sent.
    reported: BTreeMap<String, (Level, String)>,
}

impl Notifier {
    /// Build a notifier from `panel.toml`, or `None` when neither channel is
    /// configured.
    pub fn from_config(config: &crate::Config) -> Option<Self> {
        // `msmtp` needs both halves; `validate` already refuses a half-set pair,
        // and a config built in a test may not have been through it.
        let smtp = match (&config.notify_smtp_bin, &config.notify_smtp_account) {
            (Some(bin), Some(account)) => Some(Smtp {
                bin: bin.clone(),
                account: account.clone(),
            }),
            _ => None,
        };
        let mail = config.notify_mail.as_ref().map(|to| Mail {
            bin: config.notify_mail_bin.clone(),
            from: config
                .notify_from
                .clone()
                .unwrap_or_else(|| format!("panel@{}", hostname())),
            to: to.clone(),
            smtp,
        });
        let webhook = config.notify_webhook.as_ref().map(|url| Webhook {
            bin: config.notify_webhook_bin.clone(),
            url: url.clone(),
        });
        // Telegram needs both halves: a token without a chat has no recipient,
        // a chat without a token no sender. A half-configured pair is ignored
        // instead of producing a notifier that fails on every message.
        let telegram = match (
            config.notify_telegram_token.as_deref(),
            config.notify_telegram_chat.as_deref(),
        ) {
            (Some(token), Some(chat)) if !token.is_empty() && !chat.is_empty() => Some(Telegram {
                bin: config.notify_telegram_bin.clone(),
                token: token.to_string(),
                chat: chat.to_string(),
            }),
            _ => None,
        };
        if mail.is_none() && webhook.is_none() && telegram.is_none() {
            return None;
        }

        let state_path = config.root.join(STATE_FILE);
        let reported = load_state(&state_path)
            .open
            .into_iter()
            .map(|(topic, entry)| (topic, (Level::parse(&entry.level), entry.text)))
            .collect();
        let events = config
            .notify_events
            .iter()
            .filter_map(|raw| EventClass::parse(raw))
            .collect();

        Some(Self {
            state_path,
            mail,
            webhook,
            telegram,
            min_level: config.notify_min_level,
            events,
            transport: Box::new(CommandTransport),
            reported,
        })
    }

    /// Test seam: [`Self::from_config`] with an explicit transport.
    pub fn with_transport(config: &crate::Config, transport: Box<dyn Transport>) -> Option<Self> {
        Self::from_config(config).map(|mut notifier| {
            notifier.transport = transport;
            notifier
        })
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub fn min_level(&self) -> Level {
        self.min_level
    }

    /// Recipient of the mail channel, if it is configured.
    pub fn mail_to(&self) -> Option<&str> {
        self.mail.as_ref().map(|mail| mail.to.as_str())
    }

    /// How the mail channel sends (`sendmail -t` or `msmtp -a <account>`), for
    /// the page: which program leaves the host is part of the configuration.
    pub fn mail_route(&self) -> Option<String> {
        self.mail.as_ref().map(Mail::route)
    }

    /// Webhook URL without its path, so the dashboard and the audit log do not
    /// show a token that is part of the URL.
    pub fn webhook_label(&self) -> Option<String> {
        self.webhook
            .as_ref()
            .map(|webhook| redact_url(&webhook.url))
    }

    /// Telegram target without the bot secret.
    pub fn telegram_label(&self) -> Option<String> {
        self.telegram.as_ref().map(Telegram::label)
    }

    /// Whether `topic` belongs to a class the operator subscribed to.
    ///
    /// An empty subscription list means "everything"; `Other` is always
    /// included, so a topic with an unknown prefix cannot disappear because
    /// nobody ticked a box for it.
    pub fn subscribed(&self, topic: &str) -> bool {
        if self.events.is_empty() {
            return true;
        }
        let class = EventClass::of_topic(topic);
        class == EventClass::Other || self.events.contains(&class)
    }

    /// Topics that are currently announced, most severe first. Reads the state
    /// file, so the web process does not have to wait for a delivery.
    pub fn open_from(path: &Path) -> Vec<Notice> {
        let mut notices: Vec<Notice> = load_state(path)
            .open
            .into_iter()
            .map(|(topic, entry)| Notice {
                level: Level::parse(&entry.level),
                topic,
                text: entry.text,
            })
            .collect();
        notices.sort_by(|left, right| {
            right
                .level
                .cmp(&left.level)
                .then_with(|| left.topic.cmp(&right.topic))
        });
        notices
    }

    /// Compare a scan against what was already announced.
    ///
    /// Pure: the caller sends the plan and then calls [`Self::commit`], so a
    /// slow `sendmail` does not hold the notifier hostage.
    pub fn plan(&self, notices: &[Notice]) -> Plan {
        // One entry per topic; if a scan reports the same topic twice, the
        // more severe message wins.
        let mut current: BTreeMap<&str, &Notice> = BTreeMap::new();
        for notice in notices {
            current
                .entry(notice.topic.as_str())
                .and_modify(|seen| {
                    if notice.level > seen.level {
                        *seen = notice;
                    }
                })
                .or_insert(notice);
        }

        let opened = current
            .values()
            .filter(|notice| {
                notice.level >= self.min_level
                    && self.subscribed(&notice.topic)
                    && !self.reported.contains_key(&notice.topic)
            })
            .map(|notice| (*notice).clone())
            .collect();

        let cleared = self
            .reported
            .iter()
            .filter(|(topic, _)| !current.contains_key(topic.as_str()))
            .map(|(topic, (level, text))| Notice::new(*level, topic.clone(), text.clone()))
            .collect();

        Plan { opened, cleared }
    }

    /// Remember a plan as announced. Only called after the messages were sent,
    /// so a failed delivery is retried on the next scan.
    pub fn commit(&mut self, plan: &Plan) -> Result<()> {
        if plan.is_empty() {
            return Ok(());
        }
        for notice in &plan.opened {
            self.reported
                .insert(notice.topic.clone(), (notice.level, notice.text.clone()));
        }
        for notice in &plan.cleared {
            self.reported.remove(&notice.topic);
        }
        self.persist()
    }

    /// Deliver one message through every configured channel.
    ///
    /// Succeeds when at least one channel accepted it; a partially failed
    /// delivery is reported in [`SendReport::failures`] instead of being
    /// retried, because a retry would duplicate the message on the channel
    /// that works.
    pub fn send(&self, notice: &Notice, resolved: bool) -> Result<SendReport> {
        let subject = subject(notice, resolved);
        let body = mail_body(notice, resolved);
        let mut report = SendReport::default();

        if let Some(mail) = &self.mail {
            match self.transport.mail(mail, &subject, &body) {
                Ok(()) => report.delivered += 1,
                Err(err) => report.failures.push(format!("mail {}: {err}", mail.to)),
            }
        }
        if let Some(webhook) = &self.webhook {
            let payload = webhook_payload(notice, resolved);
            match self.transport.webhook(webhook, &payload) {
                Ok(()) => report.delivered += 1,
                Err(err) => report.failures.push(format!("webhook: {err}")),
            }
        }
        if let Some(telegram) = &self.telegram {
            match self.transport.telegram(telegram, &body) {
                Ok(()) => report.delivered += 1,
                Err(err) => report
                    .failures
                    .push(format!("telegram {}: {err}", telegram.label())),
            }
        }

        if report.delivered == 0 {
            return Err(SystemError::Other(format!(
                "kein Kanal konnte zustellen: {}",
                report.failures.join("; ")
            )));
        }
        Ok(report)
    }

    /// Send an obvious test message through all channels; used by the
    /// "Testnachricht" button, so a typo in the configuration is found now
    /// rather than during the next incident.
    pub fn test(&self) -> Result<SendReport> {
        self.send(
            &Notice::new(
                Level::Info,
                "test",
                "Testnachricht des Kodimans Server Panels. Kommt diese Nachricht an, \
                 sind die Benachrichtigungen korrekt eingestellt.",
            ),
            false,
        )
    }

    fn persist(&self) -> Result<()> {
        let state = StateFile {
            version: STATE_VERSION,
            open: self
                .reported
                .iter()
                .map(|(topic, (level, text))| {
                    (
                        topic.clone(),
                        OpenEntry {
                            level: level.as_str().to_string(),
                            text: text.clone(),
                        },
                    )
                })
                .collect(),
        };
        let json = serde_json::to_vec_pretty(&state).map_err(|err| {
            SystemError::Other(format!(
                "cannot serialise {}: {err}",
                self.state_path.display()
            ))
        })?;

        if let Some(parent) = self.state_path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| SystemError::io(parent, err))?;
        }
        // Write next to the target and rename: the web process reads the file
        // at any moment, and a half-written JSON file would look like "nothing
        // is open" exactly when something is.
        let tmp = self.state_path.with_extension("json.tmp");
        std::fs::write(&tmp, &json).map_err(|err| SystemError::io(&tmp, err))?;
        std::fs::rename(&tmp, &self.state_path)
            .map_err(|err| SystemError::io(&self.state_path, err))
    }
}

fn load_state(path: &Path) -> StateFile {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return StateFile::default(),
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "cannot read notification state");
            return StateFile::default();
        }
    };

    match serde_json::from_str::<StateFile>(&raw) {
        Ok(state) if state.version == STATE_VERSION => state,
        Ok(state) => {
            tracing::warn!(
                path = %path.display(),
                version = state.version,
                "ignoring notification state with an unknown version"
            );
            StateFile::default()
        }
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "ignoring unreadable notification state");
            StateFile::default()
        }
    }
}

fn subject(notice: &Notice, resolved: bool) -> String {
    if resolved {
        format!("[kodimans-panel] erledigt: {}", notice.topic)
    } else {
        format!(
            "[kodimans-panel] {}: {}",
            notice.level.as_str(),
            notice.topic
        )
    }
}

fn mail_body(notice: &Notice, resolved: bool) -> String {
    let status = if resolved { "erledigt" } else { "offen" };
    format!(
        "Kodimans Server Panel auf {host}\n\
         \n\
         Stufe:   {level} ({label})\n\
         Thema:   {topic}\n\
         Status:  {status}\n\
         Zeit:    {when}\n\
         \n\
         {text}\n\
         \n\
         --\n\
         Ein offenes Thema wird einmal gemeldet und einmal als erledigt; in der\n\
         Zwischenzeit bleibt es ruhig. Abschalten: notify_mail/notify_webhook in\n\
         panel.toml entfernen und paneld neu starten.\n",
        host = hostname(),
        level = notice.level.as_str(),
        label = notice.level.label(),
        topic = notice.topic,
        status = status,
        when = local_when(),
        text = notice.text,
    )
}

fn webhook_payload(notice: &Notice, resolved: bool) -> String {
    serde_json::json!({
        "source": "kodimans-panel",
        "version": crate::VERSION,
        "event": if resolved { "resolved" } else { "open" },
        "level": notice.level.as_str(),
        "topic": notice.topic,
        "text": notice.text,
        "host": hostname(),
        "at": unix_now(),
    })
    .to_string()
}

fn local_when() -> String {
    let now = unix_now();
    crate::clock::local_stamp(now).unwrap_or_else(|| format!("{now} (Unix)"))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or_default()
}

/// `https://hooks.example.com/services/…` -> `https://hooks.example.com/…`.
fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    match rest.split_once('/') {
        Some((host, _)) => format!("{scheme}://{host}/…"),
        None => format!("{scheme}://{rest}"),
    }
}

fn hostname() -> String {
    for candidate in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(raw) = std::fs::read_to_string(candidate) {
            let name = raw.trim();
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    std::env::var("HOSTNAME")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

/// Default transport: one process per message.
///
/// Both binaries are configured paths, so a test can point them at a stub and a
/// host without an MTA can leave the mail channel off entirely.
#[derive(Debug, Default, Clone, Copy)]
pub struct CommandTransport;

impl Transport for CommandTransport {
    fn mail(&self, target: &Mail, subject: &str, body: &str) -> Result<()> {
        let message = build_mail(target, subject, body);
        // `msmtp` takes the account from argv and the recipients from `To:`,
        // just like `sendmail -t`; only the binary and the account differ.
        match &target.smtp {
            Some(smtp) => run_with_stdin(
                &smtp.bin,
                &["-a", smtp.account.as_str(), "-t"],
                &message,
                &format!("{} -a {} -t", smtp.bin.display(), smtp.account),
            ),
            None => run_with_stdin(
                &target.bin,
                &["-t"],
                &message,
                &format!("{} -t", target.bin.display()),
            ),
        }
    }

    fn webhook(&self, target: &Webhook, payload: &str) -> Result<()> {
        run_with_stdin(
            &target.bin,
            &[
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "10",
                "--request",
                "POST",
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                &target.url,
            ],
            payload,
            &format!("{} (webhook)", target.bin.display()),
        )
    }

    fn telegram(&self, target: &Telegram, text: &str) -> Result<()> {
        let url = format!("https://api.telegram.org/bot{}/sendMessage", target.token);
        let chat = format!("chat_id={}", target.chat);
        run_with_stdin(
            &target.bin,
            &[
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "10",
                "--data-urlencode",
                &chat,
                // `text@-` reads the message from stdin, so a long text or one
                // with `&` and `%` cannot break the form encoding.
                "--data-urlencode",
                "text@-",
                &url,
            ],
            text,
            &format!("{} (telegram)", target.bin.display()),
        )
        // The token is part of the URL; a curl error that echoes the request
        // must not put it into the log.
        .map_err(|err| SystemError::Other(err.to_string().replace(&target.token, "<token>")))
    }
}

/// `sendmail`-style message: headers first, then the body, separated by an
/// empty line. `sendmail -t` takes the recipients from `To:`.
fn build_mail(target: &Mail, subject: &str, body: &str) -> String {
    format!(
        "From: {from}\nTo: {to}\nSubject: {subject}\nMIME-Version: 1.0\n\
         Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{body}\n",
        from = header_value(&target.from),
        to = header_value(&target.to),
        subject = header_value(subject),
    )
}

/// A header value must not contain a line break; otherwise a topic could inject
/// `Bcc:` or a second message.
fn header_value(value: &str) -> String {
    value.replace(['\r', '\n'], " ")
}

fn run_with_stdin(bin: &Path, args: &[&str], input: &str, label: &str) -> Result<()> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                SystemError::Other(format!(
                    "`{}` ist nicht installiert oder nicht im PATH.",
                    bin.display()
                ))
            } else {
                SystemError::io(bin, err)
            }
        })?;

    // Write and *close* stdin before waiting: a child that reads until EOF would
    // otherwise wait for a parent that waits for the child.
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|err| SystemError::io(bin, err))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|err| SystemError::io(bin, err))?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(SystemError::Command {
        cmd: label.to_string(),
        stderr: if stderr.is_empty() {
            format!("exit status {}", output.status)
        } else {
            stderr
        },
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::{Config, ProfileKind};

    /// Transport that records deliveries instead of starting a process.
    #[derive(Clone, Default)]
    struct Recorder {
        mail: Arc<Mutex<Vec<(String, String)>>>,
        webhook: Arc<Mutex<Vec<String>>>,
        telegram: Arc<Mutex<Vec<String>>>,
        fail: bool,
    }

    impl Transport for Recorder {
        fn mail(&self, _target: &Mail, subject: &str, body: &str) -> Result<()> {
            if self.fail {
                return Err(SystemError::Other("sendmail ist nicht erreichbar".into()));
            }
            self.mail
                .lock()
                .unwrap()
                .push((subject.to_string(), body.to_string()));
            Ok(())
        }

        fn webhook(&self, _target: &Webhook, payload: &str) -> Result<()> {
            if self.fail {
                return Err(SystemError::Other("curl fehlgeschlagen".into()));
            }
            self.webhook.lock().unwrap().push(payload.to_string());
            Ok(())
        }

        fn telegram(&self, _target: &Telegram, text: &str) -> Result<()> {
            if self.fail {
                return Err(SystemError::Other("telegram fehlgeschlagen".into()));
            }
            self.telegram.lock().unwrap().push(text.to_string());
            Ok(())
        }
    }

    fn config(dir: &Path) -> Config {
        let mut config = Config::for_profile(ProfileKind::Dev).expect("dev defaults");
        config.root = dir.to_path_buf();
        config.notify_mail = Some("admin@example.com".into());
        config.notify_webhook = Some("https://hooks.example.com/services/secret".into());
        config
    }

    fn notifier(config: &Config, recorder: &Recorder) -> Notifier {
        Notifier::with_transport(config, Box::new(recorder.clone())).expect("notifier")
    }

    fn announce(notifier: &mut Notifier, notices: &[Notice]) -> Plan {
        let plan = notifier.plan(notices);
        for notice in &plan.opened {
            notifier.send(notice, false).expect("delivery");
        }
        for notice in &plan.cleared {
            notifier.send(notice, true).expect("delivery");
        }
        notifier.commit(&plan).expect("commit");
        plan
    }

    #[test]
    fn without_a_channel_there_is_no_notifier() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.notify_mail = None;
        config.notify_webhook = None;

        assert!(Notifier::from_config(&config).is_none());
    }

    /// The whole point of the topic bookkeeping: one message while the
    /// condition holds, one when it clears.
    #[test]
    fn announces_once_and_reports_the_recovery_once() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::default();
        let mut notifier = notifier(&config(dir.path()), &recorder);
        let notices = vec![Notice::new(
            Level::Warning,
            "backup-stale",
            "Das letzte Backup ist 3 Tage alt.",
        )];

        let plan = announce(&mut notifier, &notices);
        assert_eq!(plan.opened.len(), 1);
        assert_eq!(plan.cleared.len(), 0);

        // Same condition on the next scan: nothing goes out.
        let plan = announce(&mut notifier, &notices);
        assert!(plan.is_empty(), "a steady condition must stay quiet");
        assert_eq!(recorder.mail.lock().unwrap().len(), 1);

        let plan = announce(&mut notifier, &[]);
        assert_eq!(plan.cleared.len(), 1);
        assert_eq!(plan.cleared[0].topic, "backup-stale");
        assert_eq!(plan.cleared[0].text, "Das letzte Backup ist 3 Tage alt.");
        assert_eq!(recorder.mail.lock().unwrap().len(), 2);
        let (subject, _) = recorder.mail.lock().unwrap()[1].clone();
        assert_eq!(subject, "[kodimans-panel] erledigt: backup-stale");

        // And it may announce again after a real recovery and a new failure.
        let plan = announce(&mut notifier, &notices);
        assert_eq!(plan.opened.len(), 1);
    }

    #[test]
    fn keeps_topics_below_the_minimum_level_out_of_the_inbox() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::default();
        let mut config = config(dir.path());
        config.notify_min_level = Level::Critical;
        let mut notifier = notifier(&config, &recorder);

        let plan = announce(
            &mut notifier,
            &[Notice::new(Level::Warning, "disk", "86 % belegt")],
        );
        assert!(plan.is_empty());
        assert!(recorder.mail.lock().unwrap().is_empty());

        let plan = announce(
            &mut notifier,
            &[Notice::new(Level::Critical, "disk", "97 % belegt")],
        );
        assert_eq!(plan.opened.len(), 1);
        assert_eq!(recorder.mail.lock().unwrap().len(), 1);
    }

    /// A failed delivery must not count as announced, otherwise the one mail
    /// that would have explained the outage is the one that got lost.
    #[test]
    fn retries_a_topic_after_a_failed_delivery() {
        let dir = tempfile::tempdir().unwrap();
        let broken = Recorder {
            fail: true,
            ..Recorder::default()
        };
        let broken_notifier = notifier(&config(dir.path()), &broken);
        let notices = vec![Notice::new(Level::Critical, "nginx", "nginx fehlt")];

        let plan = broken_notifier.plan(&notices);
        assert_eq!(plan.opened.len(), 1);
        assert!(broken_notifier.send(&plan.opened[0], false).is_err());
        // No commit: the topic stays unannounced and is retried.
        assert_eq!(broken_notifier.plan(&notices).opened.len(), 1);
        assert!(Notifier::open_from(broken_notifier.state_path()).is_empty());

        let working = Recorder::default();
        let mut retry = notifier(&config(dir.path()), &working);
        let plan = announce(&mut retry, &notices);
        assert_eq!(plan.opened.len(), 1);
        assert_eq!(working.mail.lock().unwrap().len(), 1);
        assert_eq!(Notifier::open_from(retry.state_path()).len(), 1);
    }

    #[test]
    fn mail_and_webhook_carry_level_topic_and_text() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::default();
        let notifier = notifier(&config(dir.path()), &recorder);
        let notice = Notice::new(Level::Warning, "cert:demo", "läuft in 9 Tagen ab");

        let report = notifier.send(&notice, false).expect("both channels");
        assert_eq!(report.delivered, 2);
        assert!(report.failures.is_empty());

        let mail = recorder.mail.lock().unwrap();
        assert_eq!(mail[0].0, "[kodimans-panel] warning: cert:demo");
        assert!(mail[0].1.contains("läuft in 9 Tagen ab"));
        assert!(mail[0].1.contains("Thema:   cert:demo"));
        assert!(mail[0].1.contains("Status:  offen"));

        let payload = recorder.webhook.lock().unwrap()[0].clone();
        let json: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON");
        assert_eq!(json["source"], "kodimans-panel");
        assert_eq!(json["event"], "open");
        assert_eq!(json["level"], "warning");
        assert_eq!(json["topic"], "cert:demo");
        assert_eq!(json["text"], "läuft in 9 Tagen ab");
        assert!(json["at"].as_i64().unwrap_or_default() > 0);
    }

    /// A restart must not replay every open topic; the state file is the
    /// memory that survives `systemctl restart paneld`.
    #[test]
    fn remembers_open_topics_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let first = Recorder::default();
        let notices = vec![Notice::new(Level::Critical, "disk", "97 % belegt")];
        let mut before = notifier(&config(dir.path()), &first);
        assert_eq!(announce(&mut before, &notices).opened.len(), 1);

        let second = Recorder::default();
        let mut after = notifier(&config(dir.path()), &second);
        assert!(after.plan(&notices).is_empty());
        assert_eq!(second.mail.lock().unwrap().len(), 0);

        let open = Notifier::open_from(after.state_path());
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].level, Level::Critical);
        assert_eq!(open[0].text, "97 % belegt");

        // Clearing after the restart still produces exactly one "erledigt".
        assert_eq!(announce(&mut after, &[]).cleared.len(), 1);
        assert_eq!(second.mail.lock().unwrap().len(), 1);
    }

    #[test]
    fn hides_the_token_inside_a_webhook_url() {
        let dir = tempfile::tempdir().unwrap();
        let notifier = notifier(&config(dir.path()), &Recorder::default());
        assert_eq!(
            notifier.webhook_label().as_deref(),
            Some("https://hooks.example.com/…")
        );
        assert_eq!(notifier.mail_to(), Some("admin@example.com"));
        assert_eq!(redact_url("http://localhost:9000"), "http://localhost:9000");
    }

    #[test]
    fn ignores_a_state_file_from_another_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STATE_FILE);
        std::fs::write(
            &path,
            r#"{"version":99,"open":{"disk":{"level":"critical","text":"x"}}}"#,
        )
        .unwrap();

        assert!(Notifier::open_from(&path).is_empty());
        std::fs::write(&path, "not json").unwrap();
        assert!(Notifier::open_from(&path).is_empty());
    }

    /// The real transport: a stub on disk receives the rendered message.
    #[test]
    fn command_transport_pipes_a_sendmail_message() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let captured = dir.path().join("captured.txt");
        let stub = dir.path().join("sendmail");
        std::fs::write(
            &stub,
            format!("#!/bin/sh\ncat > '{}'\n", captured.display()),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let target = Mail {
            bin: stub,
            from: "panel@example.com".into(),
            to: "admin@example.com".into(),
            smtp: None,
        };
        CommandTransport
            .mail(&target, "[kodimans-panel] warning: disk", "Zeile eins")
            .expect("stub exits 0");

        let message = std::fs::read_to_string(&captured).unwrap();
        assert!(message.contains("To: admin@example.com"));
        assert!(message.contains("Subject: [kodimans-panel] warning: disk"));
        assert!(message.contains("\n\nZeile eins\n"));
    }

    #[test]
    fn command_transport_reports_a_failing_stub() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let stub = dir.path().join("curl");
        std::fs::write(
            &stub,
            "#!/bin/sh\ncat >/dev/null\necho 'curl: (7) refused' >&2\nexit 7\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let target = Webhook {
            bin: stub,
            url: "https://hooks.example.com/x".into(),
        };
        let err = CommandTransport
            .webhook(&target, "{}")
            .expect_err("exit 7 must fail");
        assert!(err.to_string().contains("refused"), "{err}");
    }

    #[test]
    fn a_missing_binary_names_the_path() {
        let target = Mail {
            bin: PathBuf::from("/nonexistent/sendmail"),
            from: "panel@example.com".into(),
            to: "admin@example.com".into(),
            smtp: None,
        };
        let err = CommandTransport
            .mail(&target, "s", "b")
            .expect_err("missing binary");
        assert!(err.to_string().contains("/nonexistent/sendmail"), "{err}");
    }

    /// `msmtp` is addressed by account: the account comes from `panel.toml`, the
    /// password never does — it lives in `msmtprc`.
    #[test]
    fn command_transport_calls_msmtp_with_the_configured_account() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let captured = dir.path().join("captured.txt");
        let recorded = dir.path().join("args.txt");
        let stub = dir.path().join("msmtp");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\ncat > '{}'\n",
                recorded.display(),
                captured.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let target = Mail {
            // The sendmail path is deliberately bogus: with SMTP configured it
            // must not be touched at all.
            bin: PathBuf::from("/nonexistent/sendmail"),
            from: "panel@example.com".into(),
            to: "admin@example.com".into(),
            smtp: Some(Smtp {
                bin: stub.clone(),
                account: "kodimans".into(),
            }),
        };
        assert_eq!(
            target.route(),
            format!("{} -a kodimans", stub.display()),
            "the page names the program that leaves the host"
        );

        CommandTransport
            .mail(&target, "[kodimans-panel] warning: disk", "Zeile eins")
            .expect("stub exits 0");

        assert_eq!(
            std::fs::read_to_string(&recorded).unwrap(),
            "-a\nkodimans\n-t\n",
            "the account is an argument, the recipients come from `To:`"
        );
        let message = std::fs::read_to_string(&captured).unwrap();
        assert!(message.contains("To: admin@example.com"), "{message}");
        assert!(message.contains("\n\nZeile eins\n"), "{message}");
    }

    /// The account name is the only thing `panel.toml` knows about the mailbox.
    #[test]
    fn smtp_from_the_config_reaches_the_notifier() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.notify_smtp_bin = Some(PathBuf::from("/usr/bin/msmtp"));
        config.notify_smtp_account = Some("kodimans".into());

        let notifier = Notifier::from_config(&config).expect("a recipient is set");
        assert_eq!(
            notifier.mail_route().as_deref(),
            Some("/usr/bin/msmtp -a kodimans")
        );

        // Without the pair the mail channel keeps using `sendmail`.
        config.notify_smtp_bin = None;
        config.notify_smtp_account = None;
        let notifier = Notifier::from_config(&config).expect("a recipient is set");
        assert_eq!(
            notifier.mail_route().as_deref(),
            Some(format!("{} -t", config.notify_mail_bin.display()).as_str())
        );
    }

    // ------------------------------------------------------ telegram + abos --

    fn telegram_config(dir: &Path) -> Config {
        let mut config = config(dir);
        config.notify_telegram_token = Some("123456:geheim".into());
        config.notify_telegram_chat = Some("-100987".into());
        config
    }

    #[test]
    fn a_half_configured_telegram_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.notify_mail = None;
        config.notify_webhook = None;
        config.notify_telegram_token = Some("123:abc".into());
        // No chat: nothing to deliver to, so the notifier must not exist.
        assert!(Notifier::from_config(&config).is_none());

        config.notify_telegram_chat = Some("-100".into());
        assert!(Notifier::from_config(&config).is_some());
    }

    #[test]
    fn telegram_receives_the_plain_text_body() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::default();
        let config = telegram_config(dir.path());
        let notifier = notifier(&config, &recorder);

        let report = notifier
            .send(
                &Notice::new(Level::Critical, "disk", "Nur noch 4 % frei"),
                false,
            )
            .expect("delivery");

        // Mail and webhook are configured in `config()` too.
        assert_eq!(report.delivered, 3);
        let sent = recorder.telegram.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("Nur noch 4 % frei"), "{}", sent[0]);
    }

    #[test]
    fn the_telegram_label_never_shows_the_secret() {
        let telegram = Telegram {
            bin: PathBuf::from("curl"),
            token: "123456:geheim".into(),
            chat: "-100".into(),
        };
        let label = telegram.label();
        assert!(!label.contains("geheim"), "{label}");
        assert!(label.contains("-100"), "{label}");
    }

    #[test]
    fn topics_map_to_classes_by_prefix() {
        assert_eq!(EventClass::of_topic("cert:demo"), EventClass::Certificate);
        assert_eq!(EventClass::of_topic("backup-stale"), EventClass::Backup);
        assert_eq!(EventClass::of_topic("disk"), EventClass::Monitor);
        assert_eq!(EventClass::of_topic("cpu-high"), EventClass::Monitor);
        assert_eq!(EventClass::of_topic("site-down"), EventClass::Site);
        assert_eq!(EventClass::of_topic("site-down:demo"), EventClass::Site);
        assert_eq!(EventClass::of_topic("login-brute"), EventClass::Access);
        // A failed unit is deliberately `Other`: an operator who unsubscribed
        // from "Sites und Deploys" must still hear that nginx is gone.
        assert_eq!(EventClass::of_topic("unit-failed:nginx"), EventClass::Other);
        assert_eq!(EventClass::of_topic("irgendwas"), EventClass::Other);
    }

    #[test]
    fn subscriptions_drop_the_classes_that_are_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::default();
        let mut config = config(dir.path());
        config.notify_events = vec!["certificate".into(), "backup".into()];
        let mut notifier = notifier(&config, &recorder);

        let plan = notifier.plan(&[
            Notice::new(Level::Warning, "cert:demo", "läuft ab"),
            Notice::new(Level::Warning, "disk", "voll"),
            Notice::new(Level::Warning, "unbekannt", "etwas anderes"),
        ]);

        let topics: Vec<&str> = plan.opened.iter().map(|n| n.topic.as_str()).collect();
        assert!(topics.contains(&"cert:demo"), "{topics:?}");
        assert!(!topics.contains(&"disk"), "not subscribed: {topics:?}");
        // Unclassified topics are always delivered.
        assert!(topics.contains(&"unbekannt"), "{topics:?}");

        for notice in &plan.opened {
            notifier.send(notice, false).expect("delivery");
        }
        notifier.commit(&plan).expect("commit");
    }

    #[test]
    fn an_empty_subscription_list_sends_everything() {
        let dir = tempfile::tempdir().unwrap();
        let recorder = Recorder::default();
        let config = config(dir.path());
        let notifier = notifier(&config, &recorder);

        for topic in ["cert:demo", "disk", "site-down", "login-brute", "x"] {
            assert!(notifier.subscribed(topic), "{topic}");
        }
    }
}
