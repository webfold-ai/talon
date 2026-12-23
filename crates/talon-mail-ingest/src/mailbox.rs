//! The report mailbox: one trait, a fixture reader, a JMAP reader and an IMAP
//! fallback.
//!
//! A mailbox is configured by **slot name**, never by a credential: the
//! account and the token live in owner-held slots, and a [`SlotResolver`]
//! hands them to the reader at start. Nothing here prints a resolved value.
//!
//! The JMAP reader speaks the JMAP JSON protocol over an injectable
//! [`JmapTransport`] (the live one is ureq). The IMAP fallback speaks the IMAP
//! protocol over an injectable [`ImapStream`], so the wire logic is tested
//! against a scripted peer and the deployment supplies the TLS stream. Neither
//! live path is exercised in this slice: the owner-held account is not read.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

/// One message as the mailbox handed it over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailMessage {
    /// The mailbox's id for it (a UID, a JMAP email id, a file name).
    pub uid: String,
    /// The raw message bytes.
    pub raw: Vec<u8>,
    /// When the mailbox received it, unix seconds.
    pub received_at: i64,
    /// The subject, when known.
    pub subject: Option<String>,
}

/// A mailbox failure. Never carries a credential.
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    /// The transport failed.
    #[error("mailbox transport: {0}")]
    Transport(String),
    /// The peer answered something the protocol does not allow.
    #[error("mailbox protocol: {0}")]
    Protocol(String),
    /// A slot the reader needs is not available.
    #[error("mailbox slot {0:?} is not available")]
    Slot(String),
}

/// The result type of the mailbox.
pub type Result<T> = std::result::Result<T, MailboxError>;

/// A reader of unseen report messages.
pub trait Mailbox {
    /// The unseen messages, in mailbox order.
    fn unseen(&mut self) -> Result<Vec<MailMessage>>;
    /// Mark one message seen. Called only after its rows are durable.
    fn mark_seen(&mut self, uid: &str) -> Result<()>;
}

/// A slot resolver: a slot name in, its value out, at start.
pub trait SlotResolver {
    /// Resolve one slot, or `None` when it is not held.
    fn resolve(&self, slot: &str) -> Option<String>;
}

/// Fixed slots, for tests and for a deployment that wires its store in.
#[derive(Clone, Debug, Default)]
pub struct StaticSlots {
    slots: BTreeMap<String, String>,
}

impl StaticSlots {
    /// An empty resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Hold one slot.
    pub fn with(mut self, slot: &str, value: &str) -> Self {
        self.slots.insert(slot.to_string(), value.to_string());
        self
    }
}

impl SlotResolver for StaticSlots {
    fn resolve(&self, slot: &str) -> Option<String> {
        self.slots.get(slot).cloned()
    }
}

/// A fixture-backed mailbox over a list of messages.
#[derive(Clone, Debug, Default)]
pub struct FixtureMailbox {
    messages: Vec<MailMessage>,
    seen: BTreeSet<String>,
}

impl FixtureMailbox {
    /// A mailbox with no messages.
    pub fn new() -> Self {
        Self::default()
    }

    /// A mailbox over these messages, in order.
    pub fn from_messages(messages: impl IntoIterator<Item = MailMessage>) -> Self {
        FixtureMailbox {
            messages: messages.into_iter().collect(),
            seen: BTreeSet::new(),
        }
    }

    /// A mailbox over every file in `dir`, as one message per file. The uid is
    /// the file name and the received time is `now`.
    pub fn from_dir(dir: &std::path::Path, now: i64) -> std::io::Result<Self> {
        let mut messages = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            messages.push(MailMessage {
                uid: name,
                raw: std::fs::read(entry.path())?,
                received_at: now,
                subject: None,
            });
        }
        messages.sort_by(|a, b| a.uid.cmp(&b.uid));
        Ok(FixtureMailbox::from_messages(messages))
    }

    /// The uids marked seen so far.
    pub fn seen(&self) -> &BTreeSet<String> {
        &self.seen
    }
}

impl Mailbox for FixtureMailbox {
    fn unseen(&mut self) -> Result<Vec<MailMessage>> {
        Ok(self
            .messages
            .iter()
            .filter(|m| !self.seen.contains(&m.uid))
            .cloned()
            .collect())
    }

    fn mark_seen(&mut self, uid: &str) -> Result<()> {
        self.seen.insert(uid.to_string());
        Ok(())
    }
}

// ── JMAP ────────────────────────────────────────────────────────────────────

/// The HTTP operations the JMAP reader needs, so the protocol logic is tested
/// without a network.
pub trait JmapTransport {
    /// GET a URL with a bearer token.
    fn get(&self, url: &str, token: &str) -> Result<String>;
    /// POST a JSON body with a bearer token.
    fn post(&self, url: &str, token: &str, body: &str) -> Result<String>;
}

/// The live transport: ureq over the platform TLS verifier.
#[derive(Debug, Clone, Default)]
pub struct UreqJmapTransport;

impl JmapTransport for UreqJmapTransport {
    fn get(&self, url: &str, token: &str) -> Result<String> {
        let response = ureq::get(url)
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        response
            .into_body()
            .read_to_string()
            .map_err(|e| MailboxError::Transport(e.to_string()))
    }

    fn post(&self, url: &str, token: &str, body: &str) -> Result<String> {
        let response = ureq::post(url)
            .header("Authorization", &format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        response
            .into_body()
            .read_to_string()
            .map_err(|e| MailboxError::Transport(e.to_string()))
    }
}

/// How the JMAP reader is configured: by slot name and host role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JmapConfig {
    /// The JMAP session URL (a mailbox host role names it in deployment).
    pub session_url: String,
    /// The slot holding the account name.
    pub account_slot: String,
    /// The slot holding the API token.
    pub token_slot: String,
    /// The role this mailbox plays (`dmarc-reports`, `tls-reports`).
    pub host_role: String,
}

/// The session facts the reader needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JmapSession {
    /// The API endpoint.
    pub api_url: String,
    /// The mail account id.
    pub account_id: String,
}

/// A JMAP mailbox reader.
pub struct JmapMailbox<T, S> {
    config: JmapConfig,
    transport: T,
    slots: S,
    session: Option<JmapSession>,
    seen: BTreeSet<String>,
}

impl<T: JmapTransport, S: SlotResolver> JmapMailbox<T, S> {
    /// Build the reader. Nothing is resolved until a call needs it.
    pub fn new(config: JmapConfig, transport: T, slots: S) -> Self {
        JmapMailbox {
            config,
            transport,
            slots,
            session: None,
            seen: BTreeSet::new(),
        }
    }

    fn token(&self) -> Result<String> {
        self.slots
            .resolve(&self.config.token_slot)
            .ok_or_else(|| MailboxError::Slot(self.config.token_slot.clone()))
    }

    fn account(&self) -> Result<String> {
        self.slots
            .resolve(&self.config.account_slot)
            .ok_or_else(|| MailboxError::Slot(self.config.account_slot.clone()))
    }

    /// Read the session document (once).
    pub fn session(&mut self) -> Result<&JmapSession> {
        if self.session.is_none() {
            let token = self.token()?;
            let body = self.transport.get(&self.config.session_url, &token)?;
            let value: serde_json::Value = serde_json::from_str(&body)
                .map_err(|e| MailboxError::Protocol(format!("session is not JSON: {e}")))?;
            let api_url = value
                .get("apiUrl")
                .and_then(|v| v.as_str())
                .ok_or_else(|| MailboxError::Protocol("session has no apiUrl".into()))?
                .to_string();
            let account_id = value
                .pointer("/primaryAccounts/urn:ietf:params:jmap:mail")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or_else(|| self.account().ok())
                .ok_or_else(|| MailboxError::Protocol("session names no mail account".into()))?;
            self.session = Some(JmapSession {
                api_url,
                account_id,
            });
        }
        Ok(self.session.as_ref().expect("just set"))
    }

    /// The inbox mailbox id.
    pub fn inbox(&mut self) -> Result<String> {
        let session = self.session()?.clone();
        let token = self.token()?;
        let body = serde_json::json!({
            "using": ["urn:ietf:params:jmap:mail"],
            "methodCalls": [["Mailbox/query", {
                "accountId": session.account_id,
                "filter": { "role": "inbox" }
            }, "0"]]
        })
        .to_string();
        let response = self.transport.post(&session.api_url, &token, &body)?;
        first_method_args(&response, "Mailbox/query")?
            .get("ids")
            .and_then(|v| v.as_array())
            .and_then(|ids| ids.first())
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| MailboxError::Protocol("no inbox mailbox".into()))
    }
}

fn first_method_args(response: &str, method: &str) -> Result<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_str(response)
        .map_err(|e| MailboxError::Protocol(format!("response is not JSON: {e}")))?;
    let calls = value
        .get("methodResponses")
        .and_then(|v| v.as_array())
        .ok_or_else(|| MailboxError::Protocol("response has no methodResponses".into()))?;
    for call in calls {
        let Some(parts) = call.as_array() else {
            continue;
        };
        if parts.first().and_then(|v| v.as_str()) == Some(method) {
            return Ok(parts.get(1).cloned().unwrap_or(serde_json::Value::Null));
        }
    }
    Err(MailboxError::Protocol(format!("no {method} response")))
}

impl<T: JmapTransport, S: SlotResolver> Mailbox for JmapMailbox<T, S> {
    fn unseen(&mut self) -> Result<Vec<MailMessage>> {
        let inbox = self.inbox()?;
        let session = self.session()?.clone();
        let token = self.token()?;
        let query = serde_json::json!({
            "using": ["urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Email/query", {
                    "accountId": session.account_id,
                    "filter": { "inMailbox": inbox, "notKeyword": "$seen" }
                }, "0"],
                ["Email/get", {
                    "accountId": session.account_id,
                    "#ids": { "resultOf": "0", "name": "Email/query", "path": "/ids" },
                    "properties": ["blobId", "receivedAt", "subject"]
                }, "1"],
                ["Blob/get", {
                    "accountId": session.account_id,
                    "#blobIds": { "resultOf": "1", "name": "Email/get", "path": "/list/*/blobId" },
                    "properties": ["data"]
                }, "2"]
            ]
        })
        .to_string();
        let response = self.transport.post(&session.api_url, &token, &query)?;
        let emails = first_method_args(&response, "Email/get")?;
        let blobs = first_method_args(&response, "Blob/get")?;
        let blob_data: BTreeMap<String, String> = blobs
            .get("data")
            .and_then(|v| v.as_object())
            .map(|map| {
                map.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let mut messages = Vec::new();
        for email in emails
            .get("list")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
        {
            let id = email
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let blob = email
                .get("blobId")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let raw = blob_data
                .get(blob)
                .map(|data| decode_base64url(data))
                .transpose()?
                .unwrap_or_default();
            messages.push(MailMessage {
                uid: id,
                raw,
                received_at: parse_rfc3339(email.get("receivedAt").and_then(|v| v.as_str())),
                subject: email
                    .get("subject")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            });
        }
        Ok(messages)
    }

    fn mark_seen(&mut self, uid: &str) -> Result<()> {
        let session = self.session()?.clone();
        let token = self.token()?;
        let body = serde_json::json!({
            "using": ["urn:ietf:params:jmap:mail"],
            "methodCalls": [["Email/set", {
                "accountId": session.account_id,
                "update": { uid: { "keywords/$seen": true } }
            }, "0"]]
        })
        .to_string();
        let response = self.transport.post(&session.api_url, &token, &body)?;
        let args = first_method_args(&response, "Email/set")?;
        if args.get("updated").and_then(|v| v.get(uid)).is_some() {
            self.seen.insert(uid.to_string());
            Ok(())
        } else {
            Err(MailboxError::Protocol(format!(
                "Email/set did not update {uid}: {}",
                args.get("notUpdated").cloned().unwrap_or_default()
            )))
        }
    }
}

/// Decode JMAP's base64url data (no padding).
pub fn decode_base64url(text: &str) -> Result<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for byte in text.bytes().filter(|b| *b != b'=') {
        let value = ALPHABET
            .iter()
            .position(|c| *c == byte)
            .ok_or_else(|| MailboxError::Protocol("invalid base64url".into()))?
            as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Ok(out)
}

fn parse_rfc3339(text: Option<&str>) -> i64 {
    let Some(text) = text else { return 0 };
    // `YYYY-MM-DDTHH:MM:SSZ` - the fields JMAP returns.
    let bytes = text.as_bytes();
    let number = |range: std::ops::Range<usize>| -> i64 {
        text.get(range)
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
    };
    if bytes.len() < 19 {
        return 0;
    }
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let (hour, minute, second) = (number(11..13), number(14..16), number(17..19));
    days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ── IMAP ───────────────────────────────────────────────────────────────────

/// The stream an IMAP session runs over: the deployment supplies a TLS one.
pub trait ImapStream: Read + Write + Send {}
impl<T: Read + Write + Send> ImapStream for T {}

/// An IMAP mailbox reader over any stream.
pub struct ImapMailbox<S: ImapStream, R: SlotResolver> {
    stream: S,
    slots: R,
    user_slot: String,
    password_slot: String,
    host_role: String,
    tag: u32,
    selected: bool,
}

impl<S: ImapStream, R: SlotResolver> ImapMailbox<S, R> {
    /// Build the reader over `stream`, configured by slot names.
    pub fn new(
        stream: S,
        slots: R,
        user_slot: impl Into<String>,
        password_slot: impl Into<String>,
        host_role: impl Into<String>,
    ) -> Self {
        ImapMailbox {
            stream,
            slots,
            user_slot: user_slot.into(),
            password_slot: password_slot.into(),
            host_role: host_role.into(),
            tag: 0,
            selected: false,
        }
    }

    /// The host role this mailbox plays.
    pub fn host_role(&self) -> &str {
        &self.host_role
    }

    fn slot(&self, name: &str) -> Result<String> {
        self.slots
            .resolve(name)
            .ok_or_else(|| MailboxError::Slot(name.to_string()))
    }

    fn read_line(&mut self) -> Result<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match self.stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    line.push(byte[0]);
                    if line.ends_with(b"\r\n") {
                        break;
                    }
                }
                Err(e) => return Err(MailboxError::Transport(e.to_string())),
            }
        }
        String::from_utf8(line).map_err(|_| MailboxError::Protocol("non-UTF-8 response".into()))
    }

    fn read_exact(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut out = vec![0u8; len];
        self.stream
            .read_exact(&mut out)
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        Ok(out)
    }

    fn command(&mut self, command: &str) -> Result<String> {
        self.tag += 1;
        let tag = format!("A{:04}", self.tag);
        self.stream
            .write_all(format!("{tag} {command}\r\n").as_bytes())
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        self.stream
            .flush()
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        let mut collected = String::new();
        loop {
            let line = self.read_line()?;
            collected.push_str(&line);
            if line.starts_with(&tag) {
                if line.to_ascii_uppercase().contains(" NO ")
                    || line.to_ascii_uppercase().contains(" BAD ")
                {
                    return Err(MailboxError::Protocol(line));
                }
                return Ok(collected);
            }
            // A literal announced as {n} is followed by n bytes and the rest of the line.
            if let Some(open) = line.rfind('{') {
                if let Ok(size) = line[open + 1..].trim_end_matches("}\r\n").parse::<usize>() {
                    let body = self.read_exact(size)?;
                    collected.push_str(&String::from_utf8_lossy(&body));
                }
            }
        }
    }

    /// Log in and select the inbox.
    pub fn open(&mut self) -> Result<()> {
        let greeting = self.read_line()?;
        if !greeting.to_ascii_uppercase().starts_with("* OK") {
            return Err(MailboxError::Protocol(greeting));
        }
        let user = self.slot(&self.user_slot)?;
        let password = self.slot(&self.password_slot)?;
        // The credential is written to the stream, never to an error or a log.
        let tag = format!("A{:04}", self.tag + 1);
        self.tag += 1;
        self.stream
            .write_all(format!("{tag} LOGIN {user} {password}\r\n").as_bytes())
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        self.stream
            .flush()
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        loop {
            let line = self.read_line()?;
            if line.starts_with(&tag) {
                if line.to_ascii_uppercase().contains(" OK") {
                    break;
                }
                return Err(MailboxError::Protocol("LOGIN refused".into()));
            }
        }
        self.command("SELECT INBOX")?;
        self.selected = true;
        Ok(())
    }

    /// The unseen UIDs.
    pub fn search_unseen(&mut self) -> Result<Vec<String>> {
        if !self.selected {
            self.open()?;
        }
        let response = self.command("UID SEARCH UNSEEN")?;
        for line in response.lines() {
            if let Some(rest) = line.strip_prefix("* SEARCH") {
                return Ok(rest.split_whitespace().map(str::to_string).collect());
            }
        }
        Ok(Vec::new())
    }

    /// Fetch one message's raw bytes without marking it seen.
    pub fn fetch(&mut self, uid: &str) -> Result<Vec<u8>> {
        if !self.selected {
            self.open()?;
        }
        self.tag += 1;
        let tag = format!("A{:04}", self.tag);
        self.stream
            .write_all(format!("{tag} UID FETCH {uid} (BODY.PEEK[])\r\n").as_bytes())
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        self.stream
            .flush()
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        let mut collected = Vec::new();
        loop {
            let line = self.read_line()?;
            if line.starts_with(&tag) {
                if line.to_ascii_uppercase().contains(" OK") {
                    break;
                }
                return Err(MailboxError::Protocol(line));
            }
            if let Some(open) = line.rfind('{') {
                if let Ok(size) = line[open + 1..].trim_end_matches("}\r\n").parse::<usize>() {
                    collected.extend(self.read_exact(size)?);
                }
            }
        }
        Ok(collected)
    }

    /// Mark one UID seen.
    pub fn store_seen(&mut self, uid: &str) -> Result<()> {
        self.command(&format!("UID STORE {uid} +FLAGS (\\Seen)"))?;
        Ok(())
    }

    /// The stream, for a test that inspects what was written.
    pub fn stream(&self) -> &S {
        &self.stream
    }

    /// Log out.
    pub fn logout(&mut self) -> Result<()> {
        self.command("LOGOUT")?;
        Ok(())
    }
}

impl<S: ImapStream, R: SlotResolver> Mailbox for ImapMailbox<S, R> {
    fn unseen(&mut self) -> Result<Vec<MailMessage>> {
        let uids = self.search_unseen()?;
        let mut out = Vec::new();
        for uid in uids {
            let raw = self.fetch(&uid)?;
            out.push(MailMessage {
                uid,
                raw,
                received_at: 0,
                subject: None,
            });
        }
        Ok(out)
    }

    fn mark_seen(&mut self, uid: &str) -> Result<()> {
        self.store_seen(uid)
    }
}
