//! talon-mail-ingest: the report mailbox reader and the ingest pipeline.
//!
//! [`Mailbox`] has four implementations: [`FixtureMailbox`] over the
//! workspace's report fixtures, [`JmapMailbox`] over the JMAP JSON protocol and
//! [`ImapMailbox`] over the IMAP protocol. The live two are configured by slot
//! names and are not exercised in this slice - the owner-held account is not
//! read - so their protocol logic is tested against scripted peers.
//!
//! [`ingest`] is the pipeline: fetch unseen, extract attachments, parse with
//! `talon-mail-report`, deduplicate by report id and content hash, enrich when
//! the resolver is live, persist, and only then mark the message seen.

#![forbid(unsafe_code)]

mod mailbox;
mod pipeline;

pub use mailbox::{
    decode_base64url, FixtureMailbox, ImapMailbox, ImapStream, JmapConfig, JmapMailbox,
    JmapSession, JmapTransport, MailMessage, Mailbox, MailboxError, SlotResolver, StaticSlots,
    UreqJmapTransport,
};
pub use pipeline::{
    ingest, parse_structures, report_payloads, IngestError, IngestOptions, Receipt, RowFields,
    Structured, MAX_REPORT_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use talon_mail_core::StaticResolver;
    use talon_mail_store::{Store, TenantScope};

    const AGGREGATE: &[u8] = include_bytes!("../../../fixtures/report/aggregate-rfc7489.xml");
    const TLSRPT: &[u8] = include_bytes!("../../../fixtures/report/tlsrpt-rfc8460.json");
    const FAILURE: &[u8] = include_bytes!("../../../fixtures/report/failure-report.eml");

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir()
                .join(format!("talon-mail-ingest-test-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn message(uid: &str, raw: &[u8], at: i64) -> MailMessage {
        MailMessage {
            uid: uid.into(),
            raw: raw.to_vec(),
            received_at: at,
            subject: None,
        }
    }

    fn fixture_mailbox() -> FixtureMailbox {
        FixtureMailbox::from_messages(vec![
            message("aggregate", AGGREGATE, 1_700_000_000),
            message("tlsrpt", TLSRPT, 1_700_000_001),
            message("failure", FAILURE, 1_700_000_002),
        ])
    }

    #[test]
    fn the_fixture_pipeline_records_every_report() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        let mut mailbox = fixture_mailbox();
        let resolver = StaticResolver::new();
        let receipt = ingest(
            &mut mailbox,
            &mut store,
            &resolver,
            &IngestOptions::new("acme", 1_700_000_003),
        )
        .unwrap();
        assert_eq!(receipt.messages, 3);
        assert_eq!(receipt.reports, 3);
        assert_eq!(receipt.duplicates, 0);
        assert_eq!(receipt.failures, 0);
        assert!(receipt.rows >= 4, "{receipt:?}");
        assert_eq!(mailbox.seen().len(), 3);
        let scope = TenantScope::tenant("acme");
        assert_eq!(store.reports(&scope, None).len(), 3);
        assert_eq!(
            store.observations(&scope, None).len(),
            receipt.observations as usize
        );
        assert_eq!(
            store.findings(&scope, None).len(),
            receipt.findings as usize
        );
    }

    #[test]
    fn a_duplicate_is_recorded_once_and_counted() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        let resolver = StaticResolver::new();
        let options = IngestOptions::new("acme", 1_700_000_003);
        let mut first = fixture_mailbox();
        let one = ingest(&mut first, &mut store, &resolver, &options).unwrap();
        assert_eq!(one.reports, 3);
        // A second mailbox with the same reports: each is already recorded.
        let mut second = fixture_mailbox();
        let two = ingest(&mut second, &mut store, &resolver, &options).unwrap();
        assert_eq!(two.reports, 0);
        assert_eq!(two.duplicates, 3);
        let scope = TenantScope::tenant("acme");
        assert_eq!(store.reports(&scope, None).len(), 3);
    }

    #[test]
    fn a_message_with_no_report_is_left_unseen() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        let mut mailbox = FixtureMailbox::from_messages(vec![message(
            "junk",
            b"Subject: hello\r\n\r\nnot a report",
            1_700_000_000,
        )]);
        let resolver = StaticResolver::new();
        let receipt = ingest(
            &mut mailbox,
            &mut store,
            &resolver,
            &IngestOptions::new("acme", 1),
        )
        .unwrap();
        assert_eq!(receipt.failures, 1);
        assert!(mailbox.seen().is_empty());
    }

    #[test]
    fn a_message_with_one_failed_attachment_stays_unseen() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        let raw = format!(
            "From: reports@example.org\r\nTo: dmarc@example.com\r\nSubject: report\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/xml; name=\"good.xml\"\r\nContent-Disposition: attachment; filename=\"good.xml\"\r\n\r\n{}\r\n--b\r\nContent-Type: application/xml; name=\"bad.xml\"\r\nContent-Disposition: attachment; filename=\"bad.xml\"\r\n\r\n<feedback><broken>\r\n--b--\r\n",
            String::from_utf8_lossy(AGGREGATE)
        );
        let mut mailbox =
            FixtureMailbox::from_messages(vec![message("mixed", raw.as_bytes(), 1_700_000_000)]);
        let resolver = StaticResolver::new();
        let receipt = ingest(
            &mut mailbox,
            &mut store,
            &resolver,
            &IngestOptions::new("acme", 1),
        )
        .unwrap();
        assert_eq!(receipt.reports, 1, "the good attachment is recorded");
        assert_eq!(receipt.failures, 1, "the bad one is counted");
        assert!(
            mailbox.seen().is_empty(),
            "the message is retried for the failed attachment"
        );
    }

    #[test]
    fn a_msp_scope_reads_the_clients_reports() {
        let dir = TempDir::new();
        let mut store = Store::open(&dir.0).unwrap();
        let mut mailbox = fixture_mailbox();
        let resolver = StaticResolver::new();
        ingest(
            &mut mailbox,
            &mut store,
            &resolver,
            &IngestOptions::new("client", 1),
        )
        .unwrap();
        let scope = TenantScope::msp("msp", ["client"]);
        assert_eq!(store.reports(&scope, None).len(), 3);
        let other = TenantScope::tenant("other");
        assert_eq!(store.reports(&other, None).len(), 0);
    }

    // ── the JMAP reader over a scripted transport ──────────────────────────

    #[derive(Default)]
    struct ScriptedJmap {
        get: String,
        posts: RefCell<VecDeque<String>>,
    }

    impl JmapTransport for ScriptedJmap {
        fn get(&self, _url: &str, _token: &str) -> std::result::Result<String, MailboxError> {
            Ok(self.get.clone())
        }

        fn post(
            &self,
            _url: &str,
            _token: &str,
            _body: &str,
        ) -> std::result::Result<String, MailboxError> {
            Ok(self.posts.borrow_mut().pop_front().unwrap_or_default())
        }
    }

    fn session_doc() -> String {
        r#"{"apiUrl":"https://mail.example.com/api","primaryAccounts":{"urn:ietf:params:jmap:mail":"acct"}}"#.into()
    }

    #[test]
    fn the_jmap_reader_pages_the_unseen_query_and_marks_seen() {
        let page_one = r#"{"methodResponses":[["Email/get",{"list":[{"id":"e1","blobId":"b1","receivedAt":"2026-12-23T10:00:00Z","subject":"r"},{"id":"e2","blobId":"b2","receivedAt":"2026-12-23T10:00:01Z","subject":"r"}]},"0"],["Blob/get",{"data":{"b1":"aGVsbG8","b2":"d29ybGQ="}},"1"]]}"#;
        let page_two = r#"{"methodResponses":[["Email/get",{"list":[{"id":"e3","blobId":"b3","receivedAt":"2026-12-23T10:00:02Z","subject":"r"}]},"0"],["Blob/get",{"data":{"b3":"IQ"}},"1"]]}"#;
        let transport = ScriptedJmap {
            get: session_doc(),
            posts: RefCell::new(VecDeque::from(vec![
                r#"{"methodResponses":[["Mailbox/query",{"ids":["inbox"]},"0"]]}"#.into(),
                r#"{"methodResponses":[["Email/query",{"ids":["e1","e2"]},"0"]]}"#.into(),
                page_one.into(),
                r#"{"methodResponses":[["Email/query",{"ids":["e3"]},"0"]]}"#.into(),
                page_two.into(),
                r#"{"methodResponses":[["Email/set",{"updated":{"e1":null}},"0"]]}"#.into(),
            ])),
        };
        let slots = StaticSlots::new()
            .with("reports-account", "dmarc@example.com")
            .with("reports-token", "not-a-real-token");
        let config = JmapConfig {
            session_url: "https://mail.example.com/.well-known/jmap".into(),
            account_slot: "reports-account".into(),
            token_slot: "reports-token".into(),
            host_role: "dmarc-reports".into(),
        };
        let mut reader = JmapMailbox::new(config, transport, slots).with_page_size(2);
        assert_eq!(reader.host_role(), "dmarc-reports");
        let messages = reader.unseen().unwrap();
        assert_eq!(messages.len(), 3, "both pages are read");
        assert_eq!(messages[0].raw, b"hello".to_vec());
        assert_eq!(messages[1].raw, b"world".to_vec());
        assert_eq!(messages[2].raw, b"!".to_vec());
        assert_eq!(messages[0].received_at, 1_798_020_000);
        reader.mark_seen("e1").unwrap();
        assert!(reader.seen().contains("e1"));
    }

    #[test]
    fn a_missing_slot_is_named_but_never_a_value() {
        let transport = ScriptedJmap::default();
        let config = JmapConfig {
            session_url: "https://mail.example.com/.well-known/jmap".into(),
            account_slot: "reports-account".into(),
            token_slot: "reports-token".into(),
            host_role: "dmarc-reports".into(),
        };
        let mut reader = JmapMailbox::new(config, transport, StaticSlots::new());
        let err = reader.unseen().unwrap_err().to_string();
        assert!(err.contains("reports-token"), "{err}");
        assert!(!err.contains("not-a-real-token"));
    }

    // ── the IMAP fallback over a scripted stream ───────────────────────────

    struct ScriptedStream {
        input: VecDeque<u8>,
        written: Vec<u8>,
    }

    impl ScriptedStream {
        fn new(script: &[u8]) -> Self {
            ScriptedStream {
                input: script.iter().copied().collect(),
                written: Vec::new(),
            }
        }
    }

    impl Read for ScriptedStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let mut read = 0;
            while read < buf.len() {
                match self.input.pop_front() {
                    Some(byte) => {
                        buf[read] = byte;
                        read += 1;
                    }
                    None => break,
                }
            }
            Ok(read)
        }
    }

    impl Write for ScriptedStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl ImapStream for ScriptedStream {
        fn is_secure(&self) -> bool {
            true
        }
    }

    /// A stream that is not TLS, to prove the live reader refuses it.
    struct PlainStream(ScriptedStream);

    impl Read for PlainStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for PlainStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    impl ImapStream for PlainStream {}

    fn slots() -> StaticSlots {
        StaticSlots::new()
            .with("reports-user", "dmarc@example.com")
            .with("reports-password", "not-a-real-password")
    }

    const OPEN: &[u8] = b"* OK ready\r\n* CAPABILITY IMAP4rev1\r\nA0001 OK CAPABILITY done\r\nA0002 OK LOGIN done\r\nA0003 OK SELECT done\r\n";

    #[test]
    fn the_imap_fallback_searches_fetches_and_stores() {
        let mut script = OPEN.to_vec();
        script.extend_from_slice(
            b"* SEARCH 7\r\nA0004 OK SEARCH done\r\n* 1 FETCH (BODY[] {5}\r\nhello)\r\nA0005 OK FETCH done\r\nA0006 OK STORE done\r\n",
        );
        let stream = ScriptedStream::new(&script);
        let mut reader = ImapMailbox::new(
            stream,
            slots(),
            "reports-user",
            "reports-password",
            "dmarc-reports",
        );
        assert_eq!(reader.host_role(), "dmarc-reports");
        let messages = reader.unseen().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].uid, "7");
        assert_eq!(messages[0].raw, b"hello".to_vec());
        reader.mark_seen("7").unwrap();
        let written = String::from_utf8_lossy(&reader.stream().written);
        assert!(written.contains("UID SEARCH UNSEEN"));
        assert!(written.contains("UID FETCH 7"));
        assert!(written.contains("UID STORE 7 +FLAGS"));
        assert!(written.contains("LOGIN \"dmarc@example.com\" \"not-a-real-password\""));
    }

    #[test]
    fn an_eof_mid_response_is_an_error_not_a_hang() {
        // The greeting arrives, then the peer closes: the CAPABILITY command
        // must end with an error.
        let stream = ScriptedStream::new(b"* OK ready\r\n");
        let mut reader = ImapMailbox::new(
            stream,
            slots(),
            "reports-user",
            "reports-password",
            "dmarc-reports",
        );
        let err = reader.open().unwrap_err().to_string();
        assert!(err.contains("EOF"), "{err}");
    }

    #[test]
    fn an_unbounded_server_literal_is_refused_before_reading() {
        let mut script = OPEN.to_vec();
        script.extend_from_slice(b"* 1 FETCH (BODY[] {1000000}\r\n");
        let stream = ScriptedStream::new(&script);
        let mut reader = ImapMailbox::new(
            stream,
            slots(),
            "reports-user",
            "reports-password",
            "dmarc-reports",
        )
        .with_limits(Duration::from_secs(1), 16);
        let err = reader.fetch("7").unwrap_err().to_string();
        assert!(err.contains("over the 16 byte cap"), "{err}");
    }

    #[test]
    fn a_plaintext_stream_is_refused() {
        let stream = PlainStream(ScriptedStream::new(b"* OK ready\r\n"));
        let mut reader = ImapMailbox::new(
            stream,
            slots(),
            "reports-user",
            "reports-password",
            "dmarc-reports",
        );
        let err = reader.open().unwrap_err().to_string();
        assert!(err.contains("TLS"), "{err}");
    }

    #[test]
    fn a_non_numeric_uid_from_the_server_is_refused() {
        let mut script = OPEN.to_vec();
        script.extend_from_slice(b"* SEARCH 7 evil\r\nA0004 OK SEARCH done\r\n");
        let stream = ScriptedStream::new(&script);
        let mut reader = ImapMailbox::new(
            stream,
            slots(),
            "reports-user",
            "reports-password",
            "dmarc-reports",
        );
        let err = reader.search_unseen().unwrap_err().to_string();
        assert!(err.contains("non-numeric UID"), "{err}");
    }
}
