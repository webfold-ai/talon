//! The ingest pipeline: fetch unseen messages, extract the report
//! attachments, parse them with `talon-mail-report`, deduplicate, enrich,
//! persist and only then mark the message seen.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use mail_parser::MimeHeaders;
use serde::Serialize;
use talon_mail_core::{Resolver, Severity};
use talon_mail_report::{
    analyze_bytes, detect, parse_aggregate, parse_failure_report, parse_tlsrpt, Aggregate,
    FailureReport, InputKind, TlsRptPolicy,
};
use talon_mail_store::{
    Finding, FindingStatus, Observation, Report, ReportKind, ReportRow, RowMeta, Store, TenantScope,
};

use crate::mailbox::{Mailbox, MailboxError};

/// The 10 MiB cap on an uncompressed report, the analyzer's own.
pub const MAX_REPORT_BYTES: usize = talon_mail_report::MAX_REPORT_BYTES;

/// How one ingest run is configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestOptions {
    /// The tenant whose mailbox this is.
    pub tenant_id: String,
    /// The source stamped on every row (`report-mailbox`).
    pub source: String,
    /// Look up PTR and the Team Cymru ASN when the resolver is live.
    pub enrich: bool,
    /// The run's clock, unix seconds.
    pub now: i64,
}

impl IngestOptions {
    /// Options for one tenant at `now`, no enrichment.
    pub fn new(tenant_id: impl Into<String>, now: i64) -> Self {
        IngestOptions {
            tenant_id: tenant_id.into(),
            source: "report-mailbox".into(),
            enrich: false,
            now,
        }
    }

    /// Turn enrichment on.
    pub fn with_enrich(mut self, enrich: bool) -> Self {
        self.enrich = enrich;
        self
    }
}

/// The counts of one run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Receipt {
    /// Messages read from the mailbox.
    pub messages: u64,
    /// Reports persisted.
    pub reports: u64,
    /// Reports recognised but already recorded.
    pub duplicates: u64,
    /// Report rows persisted.
    pub rows: u64,
    /// Attachments that were not a report or did not parse.
    pub failures: u64,
    /// Observations persisted.
    pub observations: u64,
    /// Findings persisted.
    pub findings: u64,
}

/// A pipeline failure: the mailbox or the record, never a message's content.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    /// The mailbox failed.
    #[error("mailbox: {0}")]
    Mailbox(#[from] MailboxError),
    /// The record failed.
    #[error("record: {0}")]
    Store(#[from] talon_mail_store::StoreError),
}

/// Run one ingest pass over the mailbox's unseen messages.
///
/// A message that carries no report, or a report that does not parse, is
/// counted in `failures` and left unseen for a later retry; a message whose
/// reports are durable is marked seen. Nothing is marked seen before its rows
/// are durable.
pub fn ingest(
    mailbox: &mut dyn Mailbox,
    store: &mut Store,
    resolver: &dyn Resolver,
    options: &IngestOptions,
) -> std::result::Result<Receipt, IngestError> {
    let scope = TenantScope::tenant(&options.tenant_id);
    let mut receipt = Receipt::default();

    // What the record already holds, for the duplicate check.
    let mut seen_ids: BTreeSet<String> = store
        .reports(&scope, None)
        .into_iter()
        .map(|r| r.report_id)
        .collect();
    let mut seen_raw: BTreeSet<String> = store
        .reports(&scope, None)
        .into_iter()
        .map(|r| r.raw_ref)
        .collect();

    let messages = mailbox.unseen()?;
    for message in messages {
        receipt.messages += 1;
        let mut durable = false;
        let mut failed = false;
        for (name, payload) in report_payloads(&message.raw) {
            let analyzed = analyze_bytes(&name, &payload, resolver, None, options.enrich);
            let source_facts = source_facts(&analyzed);
            let structures = parse_structures(&name, &payload);
            if structures.is_empty() {
                receipt.failures += 1;
                failed = true;
                continue;
            }
            for structured in structures {
                let raw_ref = store.put_report_raw(&payload)?;
                let content_hash = raw_ref
                    .strip_prefix("reports/")
                    .unwrap_or(&raw_ref)
                    .to_string();
                let report_id = structured.report_id();
                if seen_ids.contains(&report_id) || seen_raw.contains(&raw_ref) {
                    receipt.duplicates += 1;
                    durable = true;
                    continue;
                }
                let domain = structured.domain();
                let stored_id = format!("{}/{}/{}", options.tenant_id, report_id, content_hash);
                let meta = RowMeta::new(&options.tenant_id, options.now, &options.source);
                let report = Report {
                    id: stored_id.clone(),
                    meta: meta.clone(),
                    domain: domain.clone(),
                    kind: structured.kind(),
                    org_name: structured.org_name(),
                    report_id: report_id.clone(),
                    date_begin: structured.date_begin(options.now),
                    date_end: structured.date_end(options.now),
                    received_at: message.received_at,
                    raw_ref: raw_ref.clone(),
                };

                let mut rows = Vec::new();
                for (index, row) in structured.rows().into_iter().enumerate() {
                    rows.push(ReportRow {
                        id: format!("{stored_id}/{index}"),
                        meta: meta.clone(),
                        report_id: stored_id.clone(),
                        source_host: source_facts
                            .get(&row.source_ip_index)
                            .and_then(|facts| facts.ptr.clone()),
                        source_ip: row.source_ip,
                        count: row.count,
                        spf_result: row.spf_result,
                        dkim_result: row.dkim_result,
                        disposition: row.disposition,
                        header_from: row.header_from,
                        envelope_from: row.envelope_from,
                        dkim_domain: row.dkim_domain,
                        selector: row.selector,
                    });
                }

                let mut observations = Vec::new();
                for (index, source) in structured.sources().into_iter().enumerate() {
                    let facts = source_facts.get(&source).cloned().unwrap_or_default();
                    observations.push(Observation {
                        id: format!("{stored_id}/source/{index}"),
                        meta: meta.clone(),
                        domain: domain.clone(),
                        kind: "sender-source".into(),
                        value: facts.describe(&source),
                        resolver: "report-mailbox".into(),
                    });
                }

                let mut findings = Vec::new();
                for (index, finding) in analyzed.findings.iter().enumerate() {
                    findings.push(Finding {
                        id: format!("{stored_id}/finding/{index}"),
                        meta: meta.clone(),
                        domain: domain.clone(),
                        rule_id: finding.id.clone(),
                        severity: severity_name(finding.severity).into(),
                        title: finding.message.clone(),
                        evidence_ref: raw_ref.clone(),
                        first_seen: message.received_at,
                        last_seen: message.received_at,
                        status: FindingStatus::Open,
                    });
                }

                receipt.rows += rows.len() as u64;
                receipt.observations += observations.len() as u64;
                receipt.findings += findings.len() as u64;
                store.put_many(rows)?;
                store.put_many(observations)?;
                store.put_many(findings)?;
                store.put(report)?;
                receipt.reports += 1;
                seen_ids.insert(report_id);
                seen_raw.insert(raw_ref);
                durable = true;
            }
        }
        // Seen only when every payload of the message was durable: a message
        // with one good and one malformed attachment stays unseen so the bad
        // one is retried, and its good report is already recorded (deduplicated).
        if durable && !failed {
            mailbox.mark_seen(&message.uid)?;
        }
    }
    Ok(receipt)
}

fn severity_name(severity: Severity) -> &'static str {
    severity.as_str()
}

/// What the analyzer measured about one sender IP.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceFacts {
    /// The PTR name.
    pub ptr: Option<String>,
    /// The Team Cymru AS number.
    pub asn: Option<String>,
    /// The announced origin prefix.
    pub origin: Option<String>,
}

impl SourceFacts {
    /// The one-line form the Observation keeps.
    pub fn describe(&self, ip: &str) -> String {
        format!(
            "{ip} ptr={} asn={} origin={}",
            self.ptr.as_deref().unwrap_or_default(),
            self.asn.as_deref().unwrap_or_default(),
            self.origin.as_deref().unwrap_or_default()
        )
    }
}

/// The enrichment of each source IP, from the analyzer's facts.
fn source_facts(analyzed: &talon_mail_core::Report) -> BTreeMap<String, SourceFacts> {
    analyzed
        .facts
        .get("sources")
        .and_then(|s| s.as_array())
        .map(|sources| {
            sources
                .iter()
                .filter_map(|source| {
                    let ip = source.get("source_ip")?.as_str()?;
                    let text = |name: &str| {
                        source
                            .get(name)
                            .and_then(|v| v.as_str())
                            .filter(|v| !v.is_empty())
                            .map(str::to_string)
                    };
                    Some((
                        ip.to_string(),
                        SourceFacts {
                            ptr: text("ptr"),
                            asn: text("asn"),
                            origin: text("origin"),
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn looks_like_report(content_type: &str, filename: &str) -> bool {
    let content_type = content_type.to_ascii_lowercase();
    let filename = filename.to_ascii_lowercase();
    content_type.contains("xml")
        || content_type.contains("zip")
        || content_type.contains("gzip")
        || content_type.contains("json")
        || content_type.contains("rfc822")
        || filename.ends_with(".xml")
        || filename.ends_with(".zip")
        || filename.ends_with(".gz")
        || filename.ends_with(".json")
        || filename.ends_with(".eml")
}

/// Every report-looking payload of a message: its attachments, or the message
/// itself when it carries none.
pub fn report_payloads(raw: &[u8]) -> Vec<(String, Vec<u8>)> {
    // A DMARC failure report is the message itself, not an attachment of it:
    // its embedded original message must not be mistaken for the report.
    if parse_failure_report(raw).is_some() {
        return vec![("message.eml".into(), raw.to_vec())];
    }
    let Some(message) = mail_parser::MessageParser::default().parse(raw) else {
        return vec![("message.eml".into(), raw.to_vec())];
    };
    let mut out = Vec::new();
    for part in message.parts.iter() {
        let content_type = part
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("")))
            .unwrap_or_default();
        let filename = part.attachment_name().unwrap_or_default().to_string();
        if looks_like_report(&content_type, &filename) {
            let name = if filename.is_empty() {
                format!("attachment.{content_type}")
            } else {
                filename
            };
            out.push((name, part.contents().to_vec()));
        }
    }
    if out.is_empty() {
        out.push(("message.eml".into(), raw.to_vec()));
    }
    out
}

/// One report recognised in a payload.
#[derive(Clone, Debug)]
pub enum Structured {
    /// A DMARC aggregate report.
    Aggregate(Aggregate),
    /// A DMARC failure report.
    Failure(FailureReport),
    /// TLS-RPT policies.
    Tlsrpt(Vec<TlsRptPolicy>, String),
}

/// One persisted row's fields, independent of the store's types.
pub struct RowFields {
    /// The sending IP.
    pub source_ip: String,
    /// Its index in the source list, for the PTR lookup.
    pub source_ip_index: String,
    /// Message count.
    pub count: u64,
    /// `pass` or `fail`.
    pub spf_result: String,
    /// `pass` or `fail`.
    pub dkim_result: String,
    /// The disposition.
    pub disposition: String,
    /// The header From domain.
    pub header_from: String,
    /// The envelope From.
    pub envelope_from: Option<String>,
    /// The DKIM domain.
    pub dkim_domain: Option<String>,
    /// The selector.
    pub selector: Option<String>,
}

impl Structured {
    /// The report's own id.
    pub fn report_id(&self) -> String {
        match self {
            Structured::Aggregate(a) => a.report_id.clone(),
            Structured::Failure(f) => {
                let domain = f.reported_domain.clone().unwrap_or_default();
                let from = f.original_from.clone().unwrap_or_default();
                format!("failure/{domain}/{from}")
            }
            Structured::Tlsrpt(policies, domain) => {
                format!("tlsrpt/{domain}/{}", policies.len())
            }
        }
    }

    /// The domain the report is about.
    pub fn domain(&self) -> String {
        match self {
            Structured::Aggregate(a) => a.policy_domain.clone(),
            Structured::Failure(f) => f
                .reported_domain
                .clone()
                .or_else(|| f.original_from.clone())
                .unwrap_or_default(),
            Structured::Tlsrpt(_, domain) => domain.clone(),
        }
    }

    /// The reporting organisation.
    pub fn org_name(&self) -> String {
        match self {
            Structured::Aggregate(a) => a.org_name.clone(),
            Structured::Failure(f) => f.reporting_mta.clone().unwrap_or_default(),
            Structured::Tlsrpt(_, _) => "tls-rpt".into(),
        }
    }

    /// Which report kind.
    pub fn kind(&self) -> ReportKind {
        match self {
            Structured::Aggregate(_) => ReportKind::Aggregate,
            Structured::Failure(_) => ReportKind::Failure,
            Structured::Tlsrpt(_, _) => ReportKind::Tlsrpt,
        }
    }

    /// Window start.
    pub fn date_begin(&self, fallback: i64) -> i64 {
        match self {
            Structured::Aggregate(a) => a.date_begin.unwrap_or(fallback),
            _ => fallback,
        }
    }

    /// Window end.
    pub fn date_end(&self, fallback: i64) -> i64 {
        match self {
            Structured::Aggregate(a) => a.date_end.unwrap_or(fallback),
            _ => fallback,
        }
    }

    /// The normalized rows.
    pub fn rows(&self) -> Vec<RowFields> {
        match self {
            Structured::Aggregate(a) => a
                .rows
                .iter()
                .map(|row| RowFields {
                    source_ip: row.source_ip.clone(),
                    source_ip_index: row.source_ip.clone(),
                    count: row.count,
                    spf_result: verdict(row.spf_pass),
                    dkim_result: verdict(row.dkim_pass),
                    disposition: row.disposition.clone(),
                    header_from: row.header_from.clone(),
                    envelope_from: row.envelope_from.clone(),
                    dkim_domain: row.auth_dkim_domains.first().cloned(),
                    selector: None,
                })
                .collect(),
            Structured::Failure(f) => {
                let header_from = f
                    .original_from
                    .clone()
                    .and_then(|from| from.rsplit_once('@').map(|(_, d)| d.to_string()))
                    .unwrap_or_default();
                vec![RowFields {
                    source_ip: f.source_ip.clone().unwrap_or_default(),
                    source_ip_index: f.source_ip.clone().unwrap_or_default(),
                    count: 1,
                    spf_result: verdict(!f.spf_failed()),
                    dkim_result: verdict(!f.dkim_failed()),
                    disposition: f.dmarc_disposition().unwrap_or_default(),
                    header_from,
                    envelope_from: f.original_mail_from.clone(),
                    dkim_domain: f.dkim_results.first().cloned(),
                    selector: None,
                }]
            }
            Structured::Tlsrpt(policies, _) => policies
                .iter()
                .map(|policy| RowFields {
                    source_ip: String::new(),
                    source_ip_index: String::new(),
                    count: policy.successful + policy.failed,
                    spf_result: "none".into(),
                    dkim_result: "none".into(),
                    disposition: policy.policy_type.clone(),
                    header_from: policy.domain.clone(),
                    envelope_from: None,
                    dkim_domain: None,
                    selector: None,
                })
                .collect(),
        }
    }

    /// The sender identities the report names.
    pub fn sources(&self) -> Vec<String> {
        let mut sources: Vec<String> = self
            .rows()
            .into_iter()
            .map(|row| row.source_ip)
            .filter(|ip| !ip.is_empty())
            .collect();
        sources.sort();
        sources.dedup();
        sources
    }
}

fn verdict(passed: bool) -> String {
    if passed { "pass" } else { "fail" }.to_string()
}

/// Recognise every report in a payload, unwrapping zip, gzip and eml.
pub fn parse_structures(name: &str, bytes: &[u8]) -> Vec<Structured> {
    let mut out = Vec::new();
    for payload in unwrap_payload(name, bytes, 0) {
        if let Some(structured) = parse_one(&payload) {
            out.push(structured);
        }
    }
    out
}

fn parse_one(bytes: &[u8]) -> Option<Structured> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        if let Ok(policies) = parse_tlsrpt(bytes) {
            let domain = policies
                .first()
                .map(|p| p.domain.clone())
                .unwrap_or_default();
            return Some(Structured::Tlsrpt(policies, domain));
        }
        return None;
    }
    if trimmed.starts_with('<') {
        return parse_aggregate(&text).ok().map(Structured::Aggregate);
    }
    if let Some(failure) = parse_failure_report(bytes) {
        return Some(Structured::Failure(failure));
    }
    None
}

fn unwrap_payload(name: &str, bytes: &[u8], depth: usize) -> Vec<Vec<u8>> {
    if depth > 2 {
        return Vec::new();
    }
    match detect(name, bytes) {
        InputKind::Xml | InputKind::Json => vec![bytes.to_vec()],
        InputKind::Gzip => {
            let mut out = Vec::new();
            let decoder = flate2::read::GzDecoder::new(bytes);
            if decoder
                .take(MAX_REPORT_BYTES as u64 + 1)
                .read_to_end(&mut out)
                .is_ok()
                && out.len() <= MAX_REPORT_BYTES
            {
                vec![out]
            } else {
                Vec::new()
            }
        }
        InputKind::Zip => {
            let cursor = std::io::Cursor::new(bytes);
            let Ok(mut archive) = zip::ZipArchive::new(cursor) else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for index in 0..archive.len() {
                let Ok(entry) = archive.by_index(index) else {
                    continue;
                };
                if entry.is_dir() || entry.size() as usize > MAX_REPORT_BYTES {
                    continue;
                }
                let mut content = Vec::new();
                if entry
                    .take(MAX_REPORT_BYTES as u64 + 1)
                    .read_to_end(&mut content)
                    .is_ok()
                    && content.len() <= MAX_REPORT_BYTES
                {
                    out.push(content);
                }
            }
            out
        }
        InputKind::Eml => {
            if parse_failure_report(bytes).is_some() {
                return vec![bytes.to_vec()];
            }
            report_payloads(bytes)
                .into_iter()
                .flat_map(|(name, payload)| unwrap_payload(&name, &payload, depth + 1))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode_base64url;

    const AGGREGATE: &[u8] = include_bytes!("../../../fixtures/report/aggregate-rfc7489.xml");
    const TLSRPT: &[u8] = include_bytes!("../../../fixtures/report/tlsrpt-rfc8460.json");
    const FAILURE: &[u8] = include_bytes!("../../../fixtures/report/failure-report.eml");

    #[test]
    fn the_aggregate_fixture_parses_into_rows() {
        let structured = parse_structures("aggregate.xml", AGGREGATE);
        assert_eq!(structured.len(), 1);
        let report = &structured[0];
        assert_eq!(report.report_id(), "1234567890");
        assert_eq!(report.domain(), "example.com");
        assert_eq!(report.rows().len(), 2);
        assert_eq!(report.kind(), ReportKind::Aggregate);
    }

    #[test]
    fn the_tlsrpt_fixture_parses() {
        let structured = parse_structures("tlsrpt.json", TLSRPT);
        assert_eq!(structured.len(), 1);
        assert_eq!(structured[0].kind(), ReportKind::Tlsrpt);
        assert!(!structured[0].domain().is_empty());
    }

    #[test]
    fn the_failure_fixture_parses() {
        let structured = parse_structures("failure.eml", FAILURE);
        assert_eq!(structured.len(), 1);
        assert_eq!(structured[0].kind(), ReportKind::Failure);
        assert_eq!(structured[0].rows().len(), 1);
    }

    #[test]
    fn a_gzip_wrapper_unwraps_to_the_same_report() {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(AGGREGATE).unwrap();
        let gz = encoder.finish().unwrap();
        let structured = parse_structures("aggregate.xml.gz", &gz);
        assert_eq!(structured.len(), 1);
        assert_eq!(structured[0].report_id(), "1234567890");
    }

    #[test]
    fn a_zip_wrapper_unwraps_to_the_same_report() {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file("report.xml", zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(AGGREGATE).unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        let structured = parse_structures("aggregate.zip", &bytes);
        assert_eq!(structured.len(), 1);
        assert_eq!(structured[0].report_id(), "1234567890");
    }

    #[test]
    fn an_eml_wrapper_unwraps_to_its_attachment() {
        let raw = format!(
            "From: reports@example.org\r\nTo: dmarc@example.com\r\nSubject: report\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/xml; name=\"report.xml\"\r\nContent-Disposition: attachment; filename=\"report.xml\"\r\n\r\n{}\r\n--b--\r\n",
            String::from_utf8_lossy(AGGREGATE)
        );
        let structured = parse_structures("wrapper.eml", raw.as_bytes());
        assert_eq!(structured.len(), 1);
        assert_eq!(structured[0].report_id(), "1234567890");
    }

    #[test]
    fn a_malformed_report_is_no_structure() {
        assert!(parse_structures("bad.xml", b"<feedback><broken>").is_empty());
    }

    #[test]
    fn the_source_facts_keep_the_ptr_the_asn_and_the_origin() {
        let facts = serde_json::json!({
            "sources": [
                {"source_ip": "192.0.2.1", "ptr": "mail.example.com", "asn": "64500", "origin": "192.0.2.0/24"},
                {"source_ip": "192.0.2.2", "asn": "64501"}
            ]
        });
        let report = talon_mail_core::Report::new("example.com").with_facts(facts);
        let map = source_facts(&report);
        assert_eq!(map["192.0.2.1"].ptr.as_deref(), Some("mail.example.com"));
        assert_eq!(map["192.0.2.1"].asn.as_deref(), Some("64500"));
        assert_eq!(map["192.0.2.1"].origin.as_deref(), Some("192.0.2.0/24"));
        assert_eq!(map["192.0.2.2"].ptr, None);
        assert!(map["192.0.2.1"].describe("192.0.2.1").contains("asn=64500"));
    }

    #[test]
    fn base64url_round_trips() {
        assert_eq!(decode_base64url("aGVsbG8").unwrap(), b"hello".to_vec());
        assert_eq!(decode_base64url("").unwrap(), Vec::<u8>::new());
        assert!(decode_base64url("!!").is_err());
    }
}
