//! The report mailbox: one trait, a fixture reader, a JMAP reader and an IMAP
//! fallback.
//!
//! A mailbox is configured by **slot name**, never by a credential: the
//! account and the token live in owner-held slots, and a [`SlotResolver`]
//! hands them to the reader at start. Nothing here prints a resolved value.
//!
//! The JMAP reader speaks the JMAP JSON protocol over an injectable
//! [`JmapTransport`] (the live one is ureq, with connect and read timeouts and
//! a response cap). The IMAP fallback speaks the IMAP protocol over an
//! injectable [`ImapStream`], with a deadline on every read and write, a cap
//! on every server literal, and EOF as an error. Neither live path is
//! exercised in this slice: the owner-held account is not read.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::time::Duration;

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

/// The default connect and read deadline of the JMAP transport.
pub const JMAP_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest JMAP response body accepted, in bytes.
pub const MAX_JMAP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// The HTTP operations the JMAP reader needs, so the protocol logic is tested
/// without a network.
pub trait JmapTransport {
    /// GET a URL with a bearer token.
    fn get(&self, url: &str, token: &str) -> Result<String>;
    /// POST a JSON body with a bearer token.
    fn post(&self, url: &str, token: &str, body: &str) -> Result<String>;
}

/// Refuse a body over [`MAX_JMAP_BODY_BYTES`].
pub fn check_body_cap(len: usize) -> Result<()> {
    if len > MAX_JMAP_BODY_BYTES {
        Err(MailboxError::Transport(format!(
            "the JMAP response is {len} bytes, over the {MAX_JMAP_BODY_BYTES} cap"
        )))
    } else {
        Ok(())
    }
}

/// The live transport: ureq over the platform TLS verifier, with connect and
/// read deadlines and a capped body.
#[derive(Clone)]
pub struct UreqJmapTransport {
    agent: ureq::Agent,
}

impl UreqJmapTransport {
    /// A transport with a connect deadline and a read deadline.
    pub fn new(connect: Duration, read: Duration) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(connect))
            .timeout_global(Some(read))
            .build()
            .into();
        UreqJmapTransport { agent }
    }
}

impl Default for UreqJmapTransport {
    fn default() -> Self {
        Self::new(JMAP_TIMEOUT, JMAP_TIMEOUT)
    }
}

impl std::fmt::Debug for UreqJmapTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UreqJmapTransport").finish_non_exhaustive()
    }
}

fn read_body(response: &mut ureq::http::Response<ureq::Body>) -> Result<String> {
    let bytes = response
        .body_mut()
        .with_config()
        .limit(MAX_JMAP_BODY_BYTES as u64)
        .read_to_vec()
        .map_err(|e| MailboxError::Transport(e.to_string()))?;
    check_body_cap(bytes.len())?;
    String::from_utf8(bytes)
        .map_err(|e| MailboxError::Protocol(format!("the response is not UTF-8: {e}")))
}

impl JmapTransport for UreqJmapTransport {
    fn get(&self, url: &str, token: &str) -> Result<String> {
        let mut response = self
            .agent
            .get(url)
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        read_body(&mut response)
    }

    fn post(&self, url: &str, token: &str, body: &str) -> Result<String> {
        let mut response = self
            .agent
            .post(url)
            .header("Authorization", &format!("Bearer {token}"))
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        read_body(&mut response)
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

/// The default page size of the unseen query.
pub const JMAP_PAGE_SIZE: usize = 100;

/// A JMAP mailbox reader.
pub struct JmapMailbox<T, S> {
    config: JmapConfig,
    transport: T,
    slots: S,
    session: Option<JmapSession>,
    page_size: usize,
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
            page_size: JMAP_PAGE_SIZE,
            seen: BTreeSet::new(),
        }
    }

    /// Set the query page size (a test uses a small one to see pagination).
    pub fn with_page_size(mut self, page_size: usize) -> Self {
        self.page_size = page_size.max(1);
        self
    }

    /// The host role this mailbox plays.
    pub fn host_role(&self) -> &str {
        &self.config.host_role
    }

    /// The uids marked seen so far.
    pub fn seen(&self) -> &BTreeSet<String> {
        &self.seen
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

    /// One page of unseen email ids, from `position`.
    fn query_page(
        &self,
        session: &JmapSession,
        token: &str,
        inbox: &str,
        position: usize,
    ) -> Result<Vec<String>> {
        let body = serde_json::json!({
            "using": ["urn:ietf:params:jmap:mail"],
            "methodCalls": [["Email/query", {
                "accountId": session.account_id,
                "filter": { "inMailbox": inbox, "notKeyword": "$seen" },
                "position": position,
                "limit": self.page_size
            }, "0"]]
        })
        .to_string();
        let response = self.transport.post(&session.api_url, token, &body)?;
        let args = first_method_args(&response, "Email/query")?;
        Ok(args
            .get("ids")
            .and_then(|v| v.as_array())
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| id.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// The messages of one page of ids.
    fn page_messages(
        &self,
        session: &JmapSession,
        token: &str,
        ids: &[String],
    ) -> Result<Vec<MailMessage>> {
        let body = serde_json::json!({
            "using": ["urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Email/get", {
                    "accountId": session.account_id,
                    "ids": ids,
                    "properties": ["blobId", "receivedAt", "subject"]
                }, "0"],
                ["Blob/get", {
                    "accountId": session.account_id,
                    "#blobIds": { "resultOf": "0", "name": "Email/get", "path": "/list/*/blobId" },
                    "properties": ["data"]
                }, "1"]
            ]
        })
        .to_string();
        let response = self.transport.post(&session.api_url, token, &body)?;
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
        let mut messages = Vec::new();
        let mut position = 0;
        loop {
            let ids = self.query_page(&session, &token, &inbox, position)?;
            if ids.is_empty() {
                break;
            }
            let page = self.page_messages(&session, &token, &ids)?;
            position += ids.len();
            let full_page = ids.len() == self.page_size;
            messages.extend(page);
            if !full_page {
                break;
            }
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

/// The default deadline for one IMAP read or write.
pub const IMAP_TIMEOUT: Duration = Duration::from_secs(60);

/// The largest server literal the client will allocate, the same cap the
/// report pipeline applies to a message.
pub const MAX_IMAP_LITERAL: usize = crate::pipeline::MAX_REPORT_BYTES;

/// The stream an IMAP session runs over.
///
/// The deployment supplies a TLS stream: [`is_secure`](ImapStream::is_secure)
/// must be true for the live reader, and a plain `TcpStream` is refused. The
/// stream also carries the deadline: `TcpStream` maps it to its read and write
/// timeouts, and a TLS stream must do the same.
pub trait ImapStream: Read + Write + Send {
    /// Set the read and write deadline. The default is a no-op for in-memory
    /// streams, which cannot block on a peer.
    fn set_deadline(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }

    /// True when the bytes on this stream are a TLS channel, or a scripted
    /// fixture that stands in for one.
    fn is_secure(&self) -> bool {
        false
    }
}

impl ImapStream for std::net::TcpStream {
    fn set_deadline(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(timeout)?;
        self.set_write_timeout(timeout)
    }
}

/// An IMAP mailbox reader over any stream.
pub struct ImapMailbox<S: ImapStream, R: SlotResolver> {
    stream: S,
    slots: R,
    user_slot: String,
    password_slot: String,
    host_role: String,
    tag: u32,
    selected: bool,
    timeout: Duration,
    max_literal: usize,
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
            timeout: IMAP_TIMEOUT,
            max_literal: MAX_IMAP_LITERAL,
        }
    }

    /// Set the deadline and the literal cap (a test uses small ones).
    pub fn with_limits(mut self, timeout: Duration, max_literal: usize) -> Self {
        self.timeout = timeout;
        self.max_literal = max_literal;
        self
    }

    /// The host role this mailbox plays.
    pub fn host_role(&self) -> &str {
        &self.host_role
    }

    /// The stream, for a test that inspects what was written.
    pub fn stream(&self) -> &S {
        &self.stream
    }

    fn slot(&self, name: &str) -> Result<String> {
        self.slots
            .resolve(name)
            .ok_or_else(|| MailboxError::Slot(name.to_string()))
    }

    fn deadline(&mut self) -> Result<()> {
        self.stream
            .set_deadline(Some(self.timeout))
            .map_err(|e| MailboxError::Transport(e.to_string()))
    }

    /// One CRLF-terminated line. EOF is an error: an empty answer without a
    /// terminator is a closed connection, never a line.
    fn read_line(&mut self) -> Result<String> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match self.stream.read(&mut byte) {
                Ok(0) => {
                    return Err(MailboxError::Protocol(if line.is_empty() {
                        "the server closed the connection (EOF)".into()
                    } else {
                        "the server closed the connection mid-line".into()
                    }))
                }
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

    /// Exactly `len` bytes, refused before allocation when the literal (or the
    /// running total) is over the cap.
    fn read_literal(&mut self, len: usize, so_far: usize) -> Result<Vec<u8>> {
        if len > self.max_literal || so_far.saturating_add(len) > self.max_literal {
            return Err(MailboxError::Protocol(format!(
                "the server announced a {len}-byte literal, over the {} byte cap",
                self.max_literal
            )));
        }
        let mut out = vec![0u8; len];
        self.stream
            .read_exact(&mut out)
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        Ok(out)
    }

    fn write_command(&mut self, tag: &str, command: &str) -> Result<()> {
        self.deadline()?;
        self.stream
            .write_all(format!("{tag} {command}\r\n").as_bytes())
            .map_err(|e| MailboxError::Transport(e.to_string()))?;
        self.stream
            .flush()
            .map_err(|e| MailboxError::Transport(e.to_string()))
    }

    fn command(&mut self, command: &str) -> Result<String> {
        self.tag += 1;
        let tag = format!("A{:04}", self.tag);
        self.write_command(&tag, command)?;
        let mut collected = String::new();
        loop {
            let line = self.read_line()?;
            if line.to_ascii_uppercase().starts_with("* BYE") {
                return Err(MailboxError::Protocol(line));
            }
            collected.push_str(&line);
            if line.starts_with(&tag) {
                let upper = line.to_ascii_uppercase();
                if upper.contains(" NO ") || upper.contains(" BAD ") {
                    return Err(MailboxError::Protocol(line));
                }
                return Ok(collected);
            }
            if let Some(size) = literal_size(&line) {
                let body = self.read_literal(size, 0)?;
                collected.push_str(&String::from_utf8_lossy(&body));
            }
        }
    }

    /// Check the stream is a TLS one, read the greeting and log in.
    pub fn open(&mut self) -> Result<()> {
        if !self.stream.is_secure() {
            return Err(MailboxError::Protocol(
                "refusing a plaintext IMAP stream: the live reader needs a TLS stream".into(),
            ));
        }
        self.deadline()?;
        let greeting = self.read_line()?;
        let upper = greeting.to_ascii_uppercase();
        if upper.starts_with("* BYE") || !upper.starts_with("* OK") {
            return Err(MailboxError::Protocol(greeting));
        }
        // CAPABILITY before LOGIN (RFC 3501 Section 6.1.1).
        self.command("CAPABILITY")?;
        let user = quoted(&self.slot(&self.user_slot)?)?;
        let password = quoted(&self.slot(&self.password_slot)?)?;
        self.command(&format!("LOGIN {user} {password}"))?;
        self.command("SELECT INBOX")?;
        self.selected = true;
        Ok(())
    }

    /// The unseen UIDs, numeric only.
    pub fn search_unseen(&mut self) -> Result<Vec<String>> {
        if !self.selected {
            self.open()?;
        }
        let response = self.command("UID SEARCH UNSEEN")?;
        let mut uids = Vec::new();
        for line in response.lines() {
            let upper = line.to_ascii_uppercase();
            let Some(rest) = upper
                .strip_prefix("* SEARCH")
                .map(|_| &line["* SEARCH".len()..])
            else {
                continue;
            };
            for token in rest.split_whitespace() {
                if token.starts_with('(') {
                    // A CONDSTORE modifier such as `(MODSEQ 9)`.
                    continue;
                }
                let uid: u32 = token.parse().map_err(|_| {
                    MailboxError::Protocol(format!("the server sent a non-numeric UID: {token:?}"))
                })?;
                uids.push(uid.to_string());
            }
        }
        Ok(uids)
    }

    /// Fetch one message's raw bytes without marking it seen.
    pub fn fetch(&mut self, uid: &str) -> Result<Vec<u8>> {
        if !self.selected {
            self.open()?;
        }
        let uid = uid_number(uid)?;
        self.tag += 1;
        let tag = format!("A{:04}", self.tag);
        self.write_command(&tag, &format!("UID FETCH {uid} (BODY.PEEK[])"))?;
        let mut collected = Vec::new();
        loop {
            let line = self.read_line()?;
            if line.to_ascii_uppercase().starts_with("* BYE") {
                return Err(MailboxError::Protocol(line));
            }
            if line.starts_with(&tag) {
                if line.to_ascii_uppercase().contains(" OK") {
                    break;
                }
                return Err(MailboxError::Protocol(line));
            }
            if let Some(size) = literal_size(&line) {
                let body = self.read_literal(size, collected.len())?;
                collected.extend_from_slice(&body);
            }
        }
        if collected.is_empty() {
            return Err(MailboxError::Protocol(
                "the FETCH returned no message body".into(),
            ));
        }
        Ok(collected)
    }

    /// Mark one UID seen.
    pub fn store_seen(&mut self, uid: &str) -> Result<()> {
        let uid = uid_number(uid)?;
        self.command(&format!("UID STORE {uid} +FLAGS (\\Seen)"))?;
        Ok(())
    }

    /// Log out; the server's `* BYE` is expected here.
    pub fn logout(&mut self) -> Result<()> {
        self.tag += 1;
        let tag = format!("A{:04}", self.tag);
        self.write_command(&tag, "LOGOUT")?;
        loop {
            let line = self.read_line()?;
            if line.starts_with(&tag) {
                return Ok(());
            }
        }
    }
}

fn literal_size(line: &str) -> Option<usize> {
    let open = line.rfind('{')?;
    line[open + 1..]
        .trim_end_matches("}\r\n")
        .trim_end_matches('+')
        .parse()
        .ok()
}

fn uid_number(uid: &str) -> Result<u32> {
    uid.parse::<u32>()
        .map_err(|_| MailboxError::Protocol(format!("not a numeric UID: {uid:?}")))
}

/// Quote a value as an IMAP string, refusing CR, LF and NUL (which would end
/// or split the command).
fn quoted(value: &str) -> Result<String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err(MailboxError::Protocol(
            "a mail credential contains CR, LF or NUL".into(),
        ));
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_jmap_body_cap_refuses_one_byte_over() {
        assert!(check_body_cap(0).is_ok());
        assert!(check_body_cap(MAX_JMAP_BODY_BYTES).is_ok());
        let err = check_body_cap(MAX_JMAP_BODY_BYTES + 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("over the"), "{err}");
    }

    #[test]
    fn a_quoted_value_escapes_and_refuses_line_breaks() {
        assert_eq!(quoted("plain").unwrap(), "\"plain\"");
        assert_eq!(quoted("a\"b\\c").unwrap(), "\"a\\\"b\\\\c\"");
        assert!(quoted("a\r\nb").is_err());
        assert!(quoted("a\0b").is_err());
    }

    #[test]
    fn a_uid_must_be_numeric() {
        assert_eq!(uid_number("42").unwrap(), 42);
        assert!(uid_number("42; DROP").is_err());
        assert!(uid_number("").is_err());
    }

    #[test]
    fn a_literal_size_is_read_from_the_response_line() {
        assert_eq!(literal_size("* 1 FETCH (BODY[] {5}\r\n"), Some(5));
        assert_eq!(literal_size("* 1 FETCH (BODY[] {5+}\r\n"), Some(5));
        assert_eq!(literal_size("A0001 OK done\r\n"), None);
    }

    #[test]
    fn the_rfc3339_parser_reads_jmap_dates() {
        assert_eq!(parse_rfc3339(Some("2026-12-23T10:00:00Z")), 1_798_020_000);
        assert_eq!(parse_rfc3339(None), 0);
    }
}
