//! DMARC report analyzer: aggregate XML, failure reports, TLS-RPT JSON.
//!
//! Input may be raw XML, a zip or gzip archive (10 MiB uncompressed cap), an
//! eml carrying the report as an attachment, or a TLS-RPT JSON document. The
//! aggregate report model follows RFC 7489 Appendix C; the failure report is
//! the RFC 5965 message; the TLS-RPT JSON is RFC 8460 Appendix A.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::Read;
use talon_mail_core::domain::ascii_name;
use talon_mail_core::{Answer, Finding, RecordType, Report, Resolver, TagList};

/// The uncompressed size cap for an archive.
pub const MAX_REPORT_BYTES: usize = 10 * 1024 * 1024;

/// Report ids already seen, for the duplicate-id finding.
pub type SeenReports = std::collections::BTreeSet<String>;

/// One `record` row of an aggregate report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Row {
    /// The sending IP.
    pub source_ip: String,
    /// Message count.
    pub count: u64,
    /// `none`, `quarantine` or `reject`.
    pub disposition: String,
    /// The disposition reason type (`sampled_out`, ...).
    pub disposition_reason: Option<String>,
    /// policy_evaluated dkim: pass or fail.
    pub dkim_pass: bool,
    /// policy_evaluated spf: pass or fail.
    pub spf_pass: bool,
    /// identifiers/header_from.
    pub header_from: String,
    /// identifiers/envelope_from.
    pub envelope_from: Option<String>,
    /// identifiers/envelope_to.
    pub envelope_rcpt: Option<String>,
    /// auth_results dkim domains.
    pub auth_dkim_domains: Vec<String>,
    /// auth_results dkim results.
    pub auth_dkim_results: Vec<String>,
    /// auth_results spf domains.
    pub auth_spf_domains: Vec<String>,
    /// auth_results spf results.
    pub auth_spf_results: Vec<String>,
}

/// The aggregate report metadata and policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Aggregate {
    /// feedback/version.
    pub version: String,
    /// report_metadata/org_name.
    pub org_name: String,
    /// report_metadata/email.
    pub email: String,
    /// report_metadata/report_id.
    pub report_id: String,
    /// date_range/begin.
    pub date_begin: Option<i64>,
    /// date_range/end.
    pub date_end: Option<i64>,
    /// policy_published/domain.
    pub policy_domain: String,
    /// policy_published/p.
    pub policy_p: String,
    /// policy_published/sp.
    pub policy_sp: String,
    /// policy_published/pct.
    pub policy_pct: String,
    /// policy_published/adkim.
    pub policy_adkim: String,
    /// policy_published/aspf.
    pub policy_aspf: String,
    /// The rows.
    pub rows: Vec<Row>,
}

impl Aggregate {
    /// Total messages.
    pub fn total(&self) -> u64 {
        self.rows.iter().map(|r| r.count).sum()
    }

    /// Messages that passed DMARC (DKIM or SPF aligned).
    pub fn passed(&self) -> u64 {
        self.rows
            .iter()
            .filter(|r| r.dkim_pass || r.spf_pass)
            .map(|r| r.count)
            .sum()
    }

    /// Pass rate in percent, or `None` with no messages.
    pub fn pass_rate(&self) -> Option<f64> {
        let total = self.total();
        if total == 0 {
            None
        } else {
            Some(self.passed() as f64 * 100.0 / total as f64)
        }
    }

    /// Totals per disposition.
    pub fn dispositions(&self) -> std::collections::BTreeMap<String, u64> {
        let mut map = std::collections::BTreeMap::new();
        for row in &self.rows {
            *map.entry(row.disposition.clone()).or_insert(0) += row.count;
        }
        map
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct SourceRow {
    source_ip: String,
    total: u64,
    pass: u64,
    fail: u64,
    dispositions: Vec<String>,
    ptr: Option<String>,
    asn: Option<String>,
    origin: Option<String>,
}

/// Parse an aggregate report XML document.
pub fn parse_aggregate(xml: &str) -> Result<Aggregate, String> {
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut stack: Vec<String> = Vec::new();
    let mut aggregate = Aggregate::default();
    let mut current: Option<Row> = None;
    let mut saw_feedback = false;
    let mut last_dkim: Option<usize> = None;
    let mut last_spf: Option<usize> = None;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(element)) => {
                let name = element.name().as_ref().to_string();
                stack.push(name.clone());
                if stack.len() == 1 && name.eq_ignore_ascii_case("feedback") {
                    saw_feedback = true;
                }
                if name == "record" && stack.len() == 2 {
                    current = Some(Row::default());
                }
                if name == "dkim" {
                    if let Some(row) = current.as_ref() {
                        last_dkim = Some(row.auth_dkim_domains.len());
                    }
                }
                if name == "spf" {
                    if let Some(row) = current.as_ref() {
                        last_spf = Some(row.auth_spf_domains.len());
                    }
                }
            }
            Ok(quick_xml::events::Event::End(element)) => {
                let name = element.name().as_ref().to_string();
                if name == "record" && stack.len() == 2 {
                    if let Some(row) = current.take() {
                        aggregate.rows.push(row);
                    }
                }
                stack.pop();
            }
            Ok(quick_xml::events::Event::Text(text)) => {
                let value = text.into_inner().into_owned();
                let value = value.trim().to_string();
                if value.is_empty() {
                    continue;
                }
                let path = stack.join("/");
                let relative = path.strip_prefix("feedback/record/").map(str::to_string);
                if let Some(relative) = relative {
                    if let Some(row) = current.as_mut() {
                        match relative.as_str() {
                            "row/source_ip" => row.source_ip = value,
                            "row/count" => row.count = value.parse().unwrap_or(0),
                            "row/policy_evaluated/disposition" => row.disposition = value,
                            "row/policy_evaluated/reason/type" => {
                                row.disposition_reason = Some(value)
                            }
                            "row/policy_evaluated/dkim" => {
                                row.dkim_pass = value.eq_ignore_ascii_case("pass")
                            }
                            "row/policy_evaluated/spf" => {
                                row.spf_pass = value.eq_ignore_ascii_case("pass")
                            }
                            "identifiers/header_from" => row.header_from = value,
                            "identifiers/envelope_from" => row.envelope_from = Some(value),
                            "identifiers/envelope_to" => row.envelope_rcpt = Some(value),
                            "auth_results/dkim/domain" => {
                                if let Some(index) = last_dkim {
                                    if index < row.auth_dkim_domains.len() {
                                        row.auth_dkim_domains[index] = value;
                                    } else {
                                        row.auth_dkim_domains.push(value);
                                    }
                                } else {
                                    row.auth_dkim_domains.push(value);
                                }
                            }
                            "auth_results/dkim/result" => {
                                let room =
                                    row.auth_dkim_results.len() < row.auth_dkim_domains.len();
                                row.auth_dkim_results.extend(room.then_some(value));
                            }
                            "auth_results/spf/domain" => {
                                if let Some(index) = last_spf {
                                    if index < row.auth_spf_domains.len() {
                                        row.auth_spf_domains[index] = value;
                                    } else {
                                        row.auth_spf_domains.push(value);
                                    }
                                } else {
                                    row.auth_spf_domains.push(value);
                                }
                            }
                            "auth_results/spf/result" => {
                                let room = row.auth_spf_results.len() < row.auth_spf_domains.len();
                                row.auth_spf_results.extend(room.then_some(value));
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
                match path.as_str() {
                    "feedback/version" => aggregate.version = value,
                    "feedback/report_metadata/org_name" => aggregate.org_name = value,
                    "feedback/report_metadata/email" => aggregate.email = value,
                    "feedback/report_metadata/report_id" => aggregate.report_id = value,
                    "feedback/report_metadata/date_range/begin" => {
                        aggregate.date_begin = value.parse().ok()
                    }
                    "feedback/report_metadata/date_range/end" => {
                        aggregate.date_end = value.parse().ok()
                    }
                    "feedback/policy_published/domain" => aggregate.policy_domain = value,
                    "feedback/policy_published/p" => aggregate.policy_p = value,
                    "feedback/policy_published/sp" => aggregate.policy_sp = value,
                    "feedback/policy_published/pct" => aggregate.policy_pct = value,
                    "feedback/policy_published/adkim" => aggregate.policy_adkim = value,
                    "feedback/policy_published/aspf" => aggregate.policy_aspf = value,
                    _ => {}
                }
            }
            Ok(quick_xml::events::Event::Eof) => {
                if !stack.is_empty() {
                    return Err(format!("malformed XML: unclosed <{}>", stack.join("><")));
                }
                break;
            }
            Ok(_) => {}
            Err(err) => return Err(format!("malformed XML at the report: {err}")),
        }
    }
    if !saw_feedback {
        return Err("the root element is not <feedback>".to_string());
    }
    Ok(aggregate)
}

/// A TLS-RPT policy section (RFC 8460 Appendix A).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsRptPolicy {
    /// policy/domain.
    pub domain: String,
    /// policy/policy-type.
    pub policy_type: String,
    /// summary/total-successful-session-count.
    pub successful: u64,
    /// summary/total-failure-session-count.
    pub failed: u64,
    /// failure-details result types with counts.
    pub failures: Vec<(String, u64)>,
}

/// Parse a TLS-RPT JSON report.
pub fn parse_tlsrpt(bytes: &[u8]) -> Result<Vec<TlsRptPolicy>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid TLS-RPT JSON: {e}"))?;
    let policies = value
        .get("policies")
        .and_then(|p| p.as_array())
        .ok_or("the TLS-RPT JSON has no policies array")?;
    let mut out = Vec::new();
    for policy in policies {
        let mut entry = TlsRptPolicy {
            domain: policy
                .pointer("/policy/domain")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            policy_type: policy
                .pointer("/policy/policy-type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            successful: policy
                .pointer("/summary/total-successful-session-count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            failed: policy
                .pointer("/summary/total-failure-session-count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            failures: Vec::new(),
        };
        if let Some(details) = policy.get("failure-details").and_then(|d| d.as_array()) {
            for detail in details {
                let result = detail
                    .get("result-type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let count = detail
                    .get("failed-session-count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                entry.failures.push((result, count));
            }
        }
        out.push(entry);
    }
    Ok(out)
}

/// A parsed RFC 5965 failure report (feedback report plus the original mail).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FailureReport {
    /// The Feedback-Type field (`auth-failure`, `abuse`, ...).
    pub feedback_type: String,
    /// The User-Agent field.
    pub user_agent: String,
    /// The Version field.
    pub version: String,
    /// Original-Mail-From.
    pub original_mail_from: Option<String>,
    /// Original-Rcpt-To.
    pub original_rcpt_to: Option<String>,
    /// Arrival-Date.
    pub arrival_date: Option<String>,
    /// Reporting-MTA (from the feedback part or the outer Received).
    pub reporting_mta: Option<String>,
    /// Source-IP.
    pub source_ip: Option<String>,
    /// Reported-Domain.
    pub reported_domain: Option<String>,
    /// Authentication-Results fields, in order.
    pub authentication_results: Vec<String>,
    /// Received-SPF fields, in order.
    pub received_spf: Vec<String>,
    /// DKIM result tokens seen (`dkim=fail`, `dkim=pass`, ...).
    pub dkim_results: Vec<String>,
    /// The SPF result tokens seen (`spf=fail`, ...).
    pub spf_results: Vec<String>,
    /// The DMARC tokens seen (`dmarc=fail header.from=...`).
    pub dmarc_results: Vec<String>,
    /// The original message's From.
    pub original_from: Option<String>,
    /// The original message's Subject.
    pub original_subject: Option<String>,
    /// The original message's Date.
    pub original_date: Option<String>,
    /// The delivery result from Action/Status fields, when present.
    pub delivery_result: Option<String>,
}

impl FailureReport {
    /// True when SPF failed in the carried authentication results.
    pub fn spf_failed(&self) -> bool {
        self.spf_results.iter().any(|r| {
            let r = r.to_ascii_lowercase();
            r.contains("fail") || r.contains("softfail") || r.contains("permerror")
        })
    }

    /// True when DKIM failed or was absent in the carried authentication
    /// results.
    pub fn dkim_failed(&self) -> bool {
        self.dkim_results.iter().any(|r| {
            let r = r.to_ascii_lowercase();
            r.contains("fail")
                || r.contains("permerror")
                || r.contains("temperror")
                || r.contains("none")
        })
    }

    /// The DMARC disposition tokens, when the report carries them.
    pub fn dmarc_disposition(&self) -> Option<String> {
        self.dmarc_results.first().cloned()
    }
}

/// The ISO 8601 / RFC 3339 form of a mail date (`2026-12-23T09:58:00+00:00`).
pub fn iso8601(date: &mail_parser::DateTime) -> String {
    let sign = if date.tz_before_gmt { '-' } else { '+' };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
        date.year,
        date.month,
        date.day,
        date.hour,
        date.minute,
        date.second,
        sign,
        date.tz_hour,
        date.tz_minute
    )
}

fn header_strings(message: &mail_parser::Message, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(value) = message.header(name) {
        match value {
            mail_parser::HeaderValue::Text(text) => out.push(text.to_string()),
            mail_parser::HeaderValue::TextList(list) => {
                out.extend(list.iter().map(|s| s.to_string()))
            }
            _ => {}
        }
    }
    out
}

fn parse_feedback_fields(text: &str) -> std::collections::BTreeMap<String, String> {
    let mut fields: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut last_key = String::new();
    for line in text.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(value) = fields.get_mut(&last_key) {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            last_key = key.trim().to_ascii_lowercase();
            fields.insert(last_key.clone(), value.trim().to_string());
        }
    }
    fields
}

/// Parse an RFC 5965 failure report from a raw eml, if it is one.
pub fn parse_failure_report(bytes: &[u8]) -> Option<FailureReport> {
    use mail_parser::MimeHeaders;
    let message = mail_parser::MessageParser::default().parse(bytes)?;
    let mut feedback_text = String::new();
    let mut original: Option<&mail_parser::Message> = None;
    for part in message.parts.iter() {
        if let Some(content_type) = part.content_type() {
            let ctype = content_type.ctype().to_ascii_lowercase();
            let subtype = content_type
                .subtype()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if ctype == "message" && subtype == "feedback-report" {
                feedback_text.push_str(part.text_contents().unwrap_or_default());
                feedback_text.push('\n');
            }
            if ctype == "message" && subtype == "rfc822" {
                original = part.message();
            }
        }
    }
    if feedback_text.is_empty() {
        return None;
    }
    let fields = parse_feedback_fields(&feedback_text);
    let feedback_type = fields.get("feedback-type").cloned().unwrap_or_default();
    if feedback_type.is_empty() {
        return None;
    }
    let mut report = FailureReport {
        feedback_type,
        user_agent: fields.get("user-agent").cloned().unwrap_or_default(),
        version: fields.get("version").cloned().unwrap_or_default(),
        original_mail_from: fields.get("original-mail-from").cloned(),
        original_rcpt_to: fields.get("original-rcpt-to").cloned(),
        arrival_date: fields.get("arrival-date").cloned(),
        reporting_mta: fields.get("reporting-mta").cloned(),
        source_ip: fields.get("source-ip").cloned(),
        reported_domain: fields.get("reported-domain").cloned(),
        authentication_results: Vec::new(),
        received_spf: Vec::new(),
        dkim_results: Vec::new(),
        spf_results: Vec::new(),
        dmarc_results: Vec::new(),
        original_from: None,
        original_subject: None,
        original_date: None,
        delivery_result: fields
            .get("status")
            .cloned()
            .or_else(|| fields.get("action").cloned()),
    };
    if let Some(auth) = fields.get("authentication-results") {
        report.authentication_results.push(auth.clone());
    }
    if let Some(ip) = fields.get("source-ip") {
        report.source_ip = Some(ip.clone());
    }
    if let Some(mta) = fields.get("reporting-mta") {
        report.reporting_mta = Some(mta.clone());
    }
    if let Some(original) = original {
        report.original_from = original
            .from()
            .and_then(|address| match address {
                mail_parser::Address::List(list) => list.first(),
                mail_parser::Address::Group(groups) => {
                    groups.first().and_then(|g| g.addresses.first())
                }
            })
            .and_then(|addr| addr.address())
            .map(str::to_string);
        report.original_subject = original.subject().map(str::to_string);
        report.original_date = original.date().map(iso8601);
        report
            .authentication_results
            .extend(header_strings(original, "Authentication-Results"));
        report
            .received_spf
            .extend(header_strings(original, "Received-SPF"));
        for signature in header_strings(original, "DKIM-Signature") {
            if let Some(domain) = signature
                .split(';')
                .find_map(|tag| tag.trim().strip_prefix("d="))
            {
                report.dkim_results.push(format!("dkim={domain}"));
            }
        }
    }
    for auth in &report.authentication_results {
        for token in auth.split(';') {
            let token = token.trim().to_ascii_lowercase();
            if token.starts_with("dkim=") {
                report.dkim_results.push(token);
            } else if token.starts_with("spf=") {
                report.spf_results.push(token);
            } else if token.starts_with("dmarc=") {
                report.dmarc_results.push(token);
            }
        }
    }
    for received in &report.received_spf {
        let token = received
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !token.is_empty() {
            report.spf_results.push(format!("spf={token}"));
        }
    }
    Some(report)
}

fn analyze_failure(report: &mut Report, failure: &FailureReport) {
    let domain = failure
        .reported_domain
        .clone()
        .or_else(|| {
            failure
                .original_from
                .as_deref()
                .and_then(|a| a.rsplit_once('@').map(|(_, d)| d.to_string()))
        })
        .unwrap_or_default();
    let mut failed = Vec::new();
    if failure.spf_failed() {
        failed.push("SPF");
        report.add(Finding::warn(
            "report.failure.spf",
            format!("the failure report carries an SPF failure for {domain}"),
            failure.spf_results.join(", "),
            "RFC 7208 Section 2.6",
        ));
    }
    if failure.dkim_failed() {
        failed.push("DKIM");
        report.add(Finding::warn(
            "report.failure.dkim",
            format!("the failure report carries a DKIM failure for {domain}"),
            failure.dkim_results.join(", "),
            "RFC 6376 Section 6.1",
        ));
    }
    if let Some(disposition) = failure.dmarc_disposition() {
        report.add(Finding::warn(
            "report.failure.dmarc",
            format!("the failure report carries a DMARC result for {domain}: {disposition}"),
            disposition,
            "RFC 7489 Section 6.6",
        ));
    }
    report.add(Finding::warn(
        "report.failure.auth-failure",
        format!(
            "{} failure report for {domain}: {} failed",
            failure.feedback_type,
            if failed.is_empty() {
                "no named mechanism".to_string()
            } else {
                failed.join(" and ")
            }
        ),
        format!(
            "source {} | original from {} | original subject {}",
            failure.source_ip.clone().unwrap_or_default(),
            failure.original_from.clone().unwrap_or_default(),
            failure.original_subject.clone().unwrap_or_default()
        ),
        "RFC 5965 Section 3",
    ));
    report.facts = json!({
        "kind": "failure",
        "feedback_type": failure.feedback_type,
        "user_agent": failure.user_agent,
        "version": failure.version,
        "original_mail_from": failure.original_mail_from,
        "original_rcpt_to": failure.original_rcpt_to,
        "arrival_date": failure.arrival_date,
        "reporting_mta": failure.reporting_mta,
        "source_ip": failure.source_ip,
        "reported_domain": failure.reported_domain,
        "authentication_results": failure.authentication_results,
        "received_spf": failure.received_spf,
        "dkim_results": failure.dkim_results,
        "spf_results": failure.spf_results,
        "dmarc_results": failure.dmarc_results,
        "original_from": failure.original_from,
        "original_subject": failure.original_subject,
        "original_date": failure.original_date,
        "delivery_result": failure.delivery_result,
    });
}

/// What the analyzer recognised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputKind {
    /// Raw XML.
    Xml,
    /// A zip archive.
    Zip,
    /// A gzip stream.
    Gzip,
    /// An eml.
    Eml,
    /// A TLS-RPT JSON document.
    Json,
}

/// Detect the input kind from the bytes and the file name.
pub fn detect(name: &str, bytes: &[u8]) -> InputKind {
    if bytes.starts_with(b"PK\x03\x04") {
        return InputKind::Zip;
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return InputKind::Gzip;
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).to_ascii_lowercase();
    if head.contains("return-path:")
        || head.contains("received:")
        || head.starts_with("from ")
        || head.starts_with("from:")
        || head.contains("\nmime-version:")
        || head.contains("\nfrom:")
        || head.contains("\nsubject:")
    {
        return InputKind::Eml;
    }
    let trimmed = String::from_utf8_lossy(bytes);
    let trimmed = trimmed.trim_start();
    if trimmed.starts_with('{') {
        return InputKind::Json;
    }
    let _ = name;
    InputKind::Xml
}

fn decompress_zip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let cursor = std::io::Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor).map_err(|e| format!("invalid zip: {e}"))?;
    let mut best: Option<Vec<u8>> = None;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|e| format!("cannot read zip entry: {e}"))?;
        if entry.is_dir() {
            continue;
        }
        if entry.size() as usize > MAX_REPORT_BYTES {
            return Err(format!(
                "the archive entry is {} bytes, over the {MAX_REPORT_BYTES} cap",
                entry.size()
            ));
        }
        let name = entry
            .name()
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        let mut content = Vec::new();
        entry
            .take(MAX_REPORT_BYTES as u64 + 1)
            .read_to_end(&mut content)
            .map_err(|e| format!("cannot read zip entry: {e}"))?;
        if content.len() > MAX_REPORT_BYTES {
            return Err(format!(
                "the archive entry exceeds the {MAX_REPORT_BYTES} cap"
            ));
        }
        let looks_report = name.ends_with(".xml") || name.ends_with(".json");
        if looks_report || best.is_none() {
            best = Some(content);
            if looks_report {
                break;
            }
        }
    }
    best.ok_or_else(|| "the zip has no file".to_string())
}

fn decompress_gzip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder
        .take(MAX_REPORT_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("invalid gzip: {e}"))?;
    if out.len() > MAX_REPORT_BYTES {
        return Err(format!(
            "the gzip stream exceeds the {MAX_REPORT_BYTES} cap"
        ));
    }
    Ok(out)
}

fn extract_eml(bytes: &[u8]) -> Result<(Vec<u8>, Option<String>), String> {
    use mail_parser::MimeHeaders;
    let message = mail_parser::MessageParser::default()
        .parse(bytes)
        .ok_or("the eml could not be parsed")?;
    let envelope = message
        .header("Return-Path")
        .and_then(|h| match h {
            mail_parser::HeaderValue::Text(t) => {
                Some(t.trim_matches(|c| c == '<' || c == '>').to_string())
            }
            _ => None,
        })
        .or_else(|| match message.from() {
            Some(mail_parser::Address::List(list)) => list
                .first()
                .and_then(|a| a.address())
                .map(|s| s.to_string()),
            _ => None,
        });
    for part in message.parts.iter() {
        let content_type = part
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("")).to_ascii_lowercase())
            .unwrap_or_default();
        let filename = part
            .attachment_name()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let looks_report = content_type.contains("xml")
            || content_type.contains("zip")
            || content_type.contains("gzip")
            || filename.ends_with(".xml")
            || filename.ends_with(".zip")
            || filename.ends_with(".gz");
        if looks_report {
            return Ok((part.contents().to_vec(), envelope));
        }
    }
    Err("the eml carries no DMARC report attachment".to_string())
}

/// Analyze one report.
pub fn analyze_bytes(
    name: &str,
    bytes: &[u8],
    resolver: &dyn Resolver,
    seen: Option<&mut SeenReports>,
    enrich: bool,
) -> Report {
    let mut report = Report::new(name.to_string());
    let kind = detect(name, bytes);
    let (payload, envelope) = match kind {
        InputKind::Zip => match decompress_zip(bytes) {
            Ok(payload) => (payload, None),
            Err(err) => {
                report.add(Finding::error(
                    "report.archive.too-large",
                    err,
                    name.to_string(),
                    "RFC 7489 Appendix C",
                ));
                return report;
            }
        },
        InputKind::Gzip => match decompress_gzip(bytes) {
            Ok(payload) => (payload, None),
            Err(err) => {
                report.add(Finding::error(
                    "report.archive.too-large",
                    err,
                    name.to_string(),
                    "RFC 7489 Appendix C",
                ));
                return report;
            }
        },
        InputKind::Eml => {
            if let Some(failure) = parse_failure_report(bytes) {
                analyze_failure(&mut report, &failure);
                return report;
            }
            match extract_eml(bytes) {
                Ok((payload, envelope)) => {
                    let nested = detect("attachment", &payload);
                    let payload = match nested {
                        InputKind::Zip => decompress_zip(&payload).unwrap_or(payload),
                        InputKind::Gzip => decompress_gzip(&payload).unwrap_or(payload),
                        _ => payload,
                    };
                    (payload, envelope)
                }
                Err(err) => {
                    report.add(Finding::error(
                        "report.eml.no-report",
                        err,
                        name.to_string(),
                        "RFC 7489 Appendix C",
                    ));
                    return report;
                }
            }
        }
        InputKind::Xml | InputKind::Json => (bytes.to_vec(), None),
    };

    let text = String::from_utf8_lossy(&payload).into_owned();
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        analyze_tlsrpt(&mut report, &payload);
        return report;
    }

    let aggregate = match parse_aggregate(&text) {
        Ok(aggregate) => aggregate,
        Err(err) => {
            report.add(Finding::error(
                "report.xml.invalid",
                err,
                talon_mail_core::util::truncate(&text, 200),
                "RFC 7489 Appendix C",
            ));
            return report;
        }
    };
    analyze_aggregate(
        &mut report,
        &aggregate,
        resolver,
        seen,
        envelope.as_deref(),
        enrich,
    );
    report
}

fn analyze_tlsrpt(report: &mut Report, bytes: &[u8]) {
    match parse_tlsrpt(bytes) {
        Ok(policies) => {
            for policy in &policies {
                if policy.failed > 0 {
                    report.add(Finding::warn(
                        "report.tlsrpt.failure",
                        format!(
                            "{}: {} failed sessions of {}",
                            policy.domain,
                            policy.failed,
                            policy.failed + policy.successful
                        ),
                        policy
                            .failures
                            .iter()
                            .map(|(kind, count)| format!("{kind}: {count}"))
                            .collect::<Vec<_>>()
                            .join(", "),
                        "RFC 8460 Appendix A",
                    ));
                }
            }
            report.facts = json!({
                "kind": "tlsrpt",
                "policies": policies,
            });
        }
        Err(err) => {
            report.add(Finding::error(
                "report.tlsrpt.invalid",
                err,
                "TLS-RPT JSON",
                "RFC 8460 Appendix A",
            ));
        }
    }
}

fn analyze_aggregate(
    report: &mut Report,
    aggregate: &Aggregate,
    resolver: &dyn Resolver,
    seen: Option<&mut SeenReports>,
    envelope: Option<&str>,
    enrich: bool,
) {
    if aggregate.report_id.is_empty() {
        report.add(Finding::error(
            "report.metadata.missing",
            "the report has no report_id",
            aggregate.org_name.clone(),
            "RFC 7489 Appendix C",
        ));
    }
    if aggregate.date_begin.is_none() || aggregate.date_end.is_none() {
        report.add(Finding::error(
            "report.metadata.missing",
            "the report has no date_range",
            aggregate.report_id.clone(),
            "RFC 7489 Appendix C",
        ));
    }
    if let Some(seen) = seen {
        if !aggregate.report_id.is_empty() && !seen.insert(aggregate.report_id.clone()) {
            report.add(Finding::warn(
                "report.metadata.duplicate-id",
                format!("report id {} was already analyzed", aggregate.report_id),
                aggregate.report_id.clone(),
                "RFC 7489 Appendix C",
            ));
        }
    }
    if let Some(envelope) = envelope {
        let org_domain = aggregate
            .email
            .rsplit_once('@')
            .map(|(_, d)| ascii_name(d))
            .unwrap_or_default();
        let envelope_domain = ascii_name(
            envelope
                .rsplit_once('@')
                .map(|(_, d)| d)
                .unwrap_or(envelope),
        );
        if !org_domain.is_empty()
            && !envelope_domain.is_empty()
            && org_domain != envelope_domain
            && !talon_mail_core::domain::is_subdomain_of(&org_domain, &envelope_domain)
        {
            report.add(Finding::warn(
                "report.metadata.sender-mismatch",
                format!(
                    "the report names {org_domain} but the envelope sender is {envelope_domain}"
                ),
                format!("{envelope} vs {}", aggregate.email),
                "RFC 7489 Appendix C",
            ));
        }
    }

    if !aggregate.policy_domain.is_empty() {
        let answer = resolver
            .resolve(
                &format!("_dmarc.{}", ascii_name(&aggregate.policy_domain)),
                RecordType::Txt,
            )
            .unwrap_or_else(|_| Answer::empty());
        if let Some(raw) = answer
            .txt()
            .into_iter()
            .find(|t| t.trim_start().to_ascii_uppercase().starts_with("V=DMARC"))
        {
            let tags = TagList::parse(&raw);
            let mut differs = Vec::new();
            for (tag, published) in [
                ("p", aggregate.policy_p.as_str()),
                ("sp", aggregate.policy_sp.as_str()),
                ("pct", aggregate.policy_pct.as_str()),
                ("adkim", aggregate.policy_adkim.as_str()),
                ("aspf", aggregate.policy_aspf.as_str()),
            ] {
                if published.is_empty() {
                    continue;
                }
                let live = tags.get(tag).unwrap_or("");
                if !live.eq_ignore_ascii_case(published) {
                    differs.push(format!("{tag}: report {published} vs live {live}"));
                }
            }
            if !differs.is_empty() {
                report.add(Finding::info(
                    "report.policy.differs",
                    format!(
                        "policy_published differs from the live record of {}",
                        aggregate.policy_domain
                    ),
                    differs.join("; "),
                    "RFC 7489 Appendix C",
                ));
            }
        }
    }

    let mut unknown_sources: Vec<(String, u64)> = Vec::new();
    for row in &aggregate.rows {
        let auth_dkim_pass = row
            .auth_dkim_results
            .iter()
            .any(|r| r.eq_ignore_ascii_case("pass"));
        let auth_spf_pass = row
            .auth_spf_results
            .iter()
            .any(|r| r.eq_ignore_ascii_case("pass"));
        if !auth_dkim_pass && !auth_spf_pass {
            match unknown_sources
                .iter_mut()
                .find(|(ip, _)| ip == &row.source_ip)
            {
                Some((_, count)) => *count += row.count,
                None => unknown_sources.push((row.source_ip.clone(), row.count)),
            }
        }
        let envelope_domain = row.envelope_from.as_deref().unwrap_or(&row.header_from);
        if auth_spf_pass && !row.dkim_pass && !row.spf_pass && envelope_domain != row.header_from {
            report.add(Finding::info(
                "report.row.forwarder-likely",
                format!(
                    "{}: SPF passed for {envelope_domain} but DMARC failed for {}: a forwarder",
                    row.source_ip, row.header_from
                ),
                format!("count {}", row.count),
                "RFC 7489 Section 11.4",
            ));
        }
        if auth_dkim_pass && !row.dkim_pass {
            report.add(Finding::warn(
                "report.row.alignment-fail",
                format!(
                    "{}: DKIM passed but the signing domain does not align with {}",
                    row.source_ip, row.header_from
                ),
                row.auth_dkim_domains.join(", "),
                "RFC 7489 Section 3.1.1",
            ));
        }
        let override_reason = row.disposition_reason.as_deref().unwrap_or("");
        if row.disposition == "none"
            && (aggregate.policy_p.eq_ignore_ascii_case("reject")
                || aggregate.policy_p.eq_ignore_ascii_case("quarantine"))
            && (aggregate
                .policy_pct
                .parse::<u16>()
                .map(|pct| pct < 100)
                .unwrap_or(false)
                || matches!(
                    override_reason,
                    "sampled_out" | "policy_test_mode" | "local_policy"
                ))
        {
            report.add(Finding::warn(
                "report.disposition.override",
                format!(
                    "{}: disposition none while the published policy is {} at pct {} ({override_reason})",
                    row.source_ip, aggregate.policy_p, aggregate.policy_pct
                ),
                format!("count {}", row.count),
                "RFC 7489 Appendix C",
            ));
        }
    }
    for (ip, count) in &unknown_sources {
        report.add(Finding::warn(
            "report.row.source-unknown",
            format!("{ip} failed both SPF and DKIM on every row ({count} messages): a sender-discovery gap"),
            ip.clone(),
            "RFC 7489 Section 11.4",
        ));
    }

    let mut sources: Vec<SourceRow> = Vec::new();
    for row in &aggregate.rows {
        let entry = match sources.iter_mut().find(|s| s.source_ip == row.source_ip) {
            Some(entry) => entry,
            None => {
                sources.push(SourceRow {
                    source_ip: row.source_ip.clone(),
                    ..Default::default()
                });
                sources.last_mut().unwrap()
            }
        };
        entry.total += row.count;
        if row.dkim_pass || row.spf_pass {
            entry.pass += row.count;
        } else {
            entry.fail += row.count;
        }
        if !entry.dispositions.contains(&row.disposition) {
            entry.dispositions.push(row.disposition.clone());
        }
    }
    if enrich && resolver.is_live() {
        for source in &mut sources {
            let ip: std::net::IpAddr = match source.source_ip.parse() {
                Ok(ip) => ip,
                Err(_) => continue,
            };
            let reverse = match ip {
                std::net::IpAddr::V4(v4) => format!(
                    "{}.{}.{}.{}.in-addr.arpa",
                    v4.octets()[3],
                    v4.octets()[2],
                    v4.octets()[1],
                    v4.octets()[0]
                ),
                std::net::IpAddr::V6(v6) => {
                    let mut name = String::new();
                    for nibble in v6.octets().iter().rev() {
                        name.push_str(&format!("{:x}.{:x}.", nibble & 0x0f, nibble >> 4));
                    }
                    format!("{name}ip6.arpa")
                }
            };
            let ptr = resolver
                .resolve(&reverse, RecordType::Ptr)
                .unwrap_or_else(|_| Answer::empty());
            source.ptr = ptr.ptr().first().cloned();
            let origin_name = match ip {
                std::net::IpAddr::V4(v4) => format!(
                    "{}.{}.{}.{}.origin.asn.cymru.com",
                    v4.octets()[3],
                    v4.octets()[2],
                    v4.octets()[1],
                    v4.octets()[0]
                ),
                std::net::IpAddr::V6(_) => String::new(),
            };
            if !origin_name.is_empty() {
                let origin = resolver
                    .resolve(&origin_name, RecordType::Txt)
                    .unwrap_or_else(|_| Answer::empty());
                if let Some(text) = origin.txt().first() {
                    let fields: Vec<&str> = text.split('|').map(str::trim).collect();
                    if let Some(asn) = fields.first() {
                        source.asn = Some((*asn).to_string());
                    }
                    if let Some(prefix) = fields.get(1) {
                        source.origin = Some((*prefix).to_string());
                    }
                }
            }
        }
    }

    report.facts = json!({
        "kind": "aggregate",
        "report_id": aggregate.report_id,
        "org_name": aggregate.org_name,
        "email": aggregate.email,
        "date_range": { "begin": aggregate.date_begin, "end": aggregate.date_end },
        "policy": {
            "domain": aggregate.policy_domain,
            "p": aggregate.policy_p,
            "sp": aggregate.policy_sp,
            "pct": aggregate.policy_pct,
            "adkim": aggregate.policy_adkim,
            "aspf": aggregate.policy_aspf,
        },
        "totals": {
            "messages": aggregate.total(),
            "passed": aggregate.passed(),
            "failed": aggregate.total() - aggregate.passed(),
            "pass_rate": aggregate.pass_rate(),
            "dispositions": aggregate.dispositions(),
        },
        "sources": sources,
        "rows": aggregate.rows.len(),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use talon_mail_core::StaticResolver;

    /// RFC 7489 Appendix C, abridged to the fields the analyzer reads.
    const AGGREGATE: &str = include_str!("../../../fixtures/report/aggregate-rfc7489.xml");

    /// RFC 8460 Appendix A, abridged.
    const TLSRPT: &str = include_str!("../../../fixtures/report/tlsrpt-rfc8460.json");

    fn codes(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    fn resolver() -> StaticResolver {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=none; rua=mailto:d@example.com",
        );
        resolver
    }

    #[test]
    fn parses_the_rfc_example() {
        let aggregate = parse_aggregate(AGGREGATE).unwrap();
        assert_eq!(aggregate.report_id, "1234567890");
        assert_eq!(aggregate.policy_p, "none");
        assert_eq!(aggregate.rows.len(), 2);
        assert_eq!(aggregate.total(), 5);
        assert_eq!(aggregate.passed(), 3);
        assert_eq!(aggregate.pass_rate(), Some(60.0));
        assert_eq!(aggregate.rows[0].auth_spf_results, vec!["fail"]);
    }

    #[test]
    fn malformed_xml_is_a_finding() {
        let report = analyze_bytes(
            "malformed.xml",
            include_bytes!("../../../fixtures/report/malformed.xml"),
            &resolver(),
            None,
            false,
        );
        assert!(codes(&report).contains(&"report.xml.invalid"));
    }

    #[test]
    fn failure_report_fixture_is_analysed() {
        let raw = include_bytes!("../../../fixtures/report/failure-report.eml");
        let report = analyze_bytes("failure-report.eml", raw, &resolver(), None, false);
        let codes = codes(&report);
        assert!(
            !codes.contains(&"report.eml.no-report"),
            "{:?}",
            report.findings
        );
        assert!(
            codes.contains(&"report.failure.auth-failure"),
            "{:?}",
            report.findings
        );
        assert!(
            codes.contains(&"report.failure.spf"),
            "{:?}",
            report.findings
        );
        assert!(
            codes.contains(&"report.failure.dkim"),
            "{:?}",
            report.findings
        );
        assert!(
            codes.contains(&"report.failure.dmarc"),
            "{:?}",
            report.findings
        );
        assert_eq!(report.facts["feedback_type"], "auth-failure");
        assert_eq!(report.facts["source_ip"], "192.0.2.55");
        assert_eq!(report.facts["reported_domain"], "example.net");
        assert_eq!(report.facts["original_from"], "support@example.net");
        assert_eq!(report.facts["original_subject"], "Your account");
        assert_eq!(report.facts["original_date"], "2026-12-23T09:58:00+00:00");
    }

    #[test]
    fn aggregate_findings_and_facts() {
        let report = analyze_bytes("report.xml", AGGREGATE.as_bytes(), &resolver(), None, false);
        assert!(codes(&report).contains(&"report.row.source-unknown"));
        assert!(codes(&report).contains(&"report.policy.differs"));
        assert_eq!(report.facts["totals"]["messages"], 5);
        assert_eq!(report.facts["sources"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn duplicate_report_id_from_state() {
        let mut seen = SeenReports::new();
        seen.insert("1234567890".to_string());
        let report = analyze_bytes(
            "report.xml",
            AGGREGATE.as_bytes(),
            &resolver(),
            Some(&mut seen),
            false,
        );
        assert!(codes(&report).contains(&"report.metadata.duplicate-id"));
    }

    #[test]
    fn gzip_and_zip_wrap_the_same_aggregate() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(AGGREGATE.as_bytes()).unwrap();
        let gz = gz.finish().unwrap();
        let report = analyze_bytes("report.xml.gz", &gz, &resolver(), None, false);
        assert_eq!(
            report.facts["totals"]["messages"], 5,
            "{:?}",
            report.findings
        );

        let mut zip_writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip_writer
            .start_file("example.com!example.com!1374441600!1374528000.xml", options)
            .unwrap();
        zip_writer.write_all(AGGREGATE.as_bytes()).unwrap();
        let zip_bytes = zip_writer.finish().unwrap().into_inner();
        let report = analyze_bytes("report.zip", &zip_bytes, &resolver(), None, false);
        assert_eq!(
            report.facts["totals"]["messages"], 5,
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn eml_wrapping_the_zip() {
        use base64::Engine;
        let mut zip_writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        zip_writer.start_file("report.xml", options).unwrap();
        zip_writer.write_all(AGGREGATE.as_bytes()).unwrap();
        let zip_bytes = zip_writer.finish().unwrap().into_inner();
        let eml = format!(
            "Return-Path: <dmarc@example.com>\r\nFrom: dmarc@example.com\r\nTo: postmaster@example.com\r\nSubject: Report\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n--b\r\nContent-Type: application/zip\r\nContent-Disposition: attachment; filename=\"report.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
            base64::engine::general_purpose::STANDARD.encode(&zip_bytes)
        );
        let report = analyze_bytes("report.eml", eml.as_bytes(), &resolver(), None, false);
        assert_eq!(
            report.facts["totals"]["messages"], 5,
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn eml_without_a_report() {
        let eml = "From: a@example.com\r\nSubject: hi\r\n\r\nhello\r\n";
        let report = analyze_bytes("hi.eml", eml.as_bytes(), &resolver(), None, false);
        assert!(codes(&report).contains(&"report.eml.no-report"));
    }

    #[test]
    fn tlsrpt_json() {
        let report = analyze_bytes("tls.json", TLSRPT.as_bytes(), &resolver(), None, false);
        assert!(codes(&report).contains(&"report.tlsrpt.failure"));
        assert_eq!(report.facts["policies"][0]["failed"], 2);
        assert_eq!(report.facts["policies"][0]["successful"], 10);
    }

    #[test]
    fn archive_over_the_cap_is_refused() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&vec![b'x'; MAX_REPORT_BYTES + 10]).unwrap();
        let gz = gz.finish().unwrap();
        let report = analyze_bytes("big.xml.gz", &gz, &resolver(), None, false);
        assert!(codes(&report).contains(&"report.archive.too-large"));
    }

    #[test]
    fn forwarder_and_alignment_rows() {
        let xml = r#"<feedback><version>1.0</version><report_metadata><org_name>o</org_name><email>d@example.com</email><report_id>r1</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata><policy_published><domain>example.com</domain><p>reject</p><pct>25</pct></policy_published><record><row><source_ip>192.0.2.9</source_ip><count>4</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf><reason><type>sampled_out</type></reason></policy_evaluated></row><identifiers><header_from>example.com</header_from><envelope_from>list.example.net</envelope_from></identifiers><auth_results><dkim><domain>other.example</domain><result>pass</result></dkim><spf><domain>list.example.net</domain><result>pass</result></spf></auth_results></record></feedback>"#;
        let report = analyze_bytes("r.xml", xml.as_bytes(), &resolver(), None, false);
        assert!(codes(&report).contains(&"report.row.forwarder-likely"));
        assert!(codes(&report).contains(&"report.row.alignment-fail"));
        assert!(codes(&report).contains(&"report.disposition.override"));
    }

    #[test]
    fn enrichment_reads_ptr_and_cymru() {
        let mut resolver = resolver();
        resolver.ptr("1.2.0.192.in-addr.arpa", &["mail.example.net"]);
        resolver.txt_one(
            "1.2.0.192.origin.asn.cymru.com",
            "64496 | 192.0.2.0/24 | US | arin | 2010-01-01",
        );
        let live = LiveFixture { inner: resolver };
        let report = analyze_bytes("report.xml", AGGREGATE.as_bytes(), &live, None, true);
        let sources = report.facts["sources"].as_array().unwrap();
        let first = sources
            .iter()
            .find(|s| s["source_ip"] == "192.0.2.1")
            .unwrap();
        assert_eq!(first["ptr"], "mail.example.net");
        assert_eq!(first["asn"], "64496");
    }

    /// A resolver that claims to be live so the enrichment path runs offline.
    struct LiveFixture {
        inner: StaticResolver,
    }

    impl Resolver for LiveFixture {
        fn resolve(
            &self,
            name: &str,
            rtype: RecordType,
        ) -> Result<Answer, talon_mail_core::ResolveError> {
            self.inner.resolve(name, rtype)
        }

        fn is_live(&self) -> bool {
            true
        }
    }

    #[test]
    fn detection_uses_magic_bytes() {
        assert_eq!(detect("x", b"PK\x03\x04abc"), InputKind::Zip);
        assert_eq!(detect("x", &[0x1f, 0x8b, 0x08]), InputKind::Gzip);
        assert_eq!(detect("x", b"{\"policies\": []}"), InputKind::Json);
        assert_eq!(detect("x", b"<feedback/>"), InputKind::Xml);
        let eml = b"Return-Path: <a@b.c>\r\n\r\nbody";
        assert_eq!(detect("x", eml), InputKind::Eml);
    }
}
