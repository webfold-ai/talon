//! Offline evaluation of one eml: SPF, DKIM, DMARC and ARC re-evaluated with
//! mail-auth over the resolver seam, plus the header, link and attachment
//! signals.
//!
//! The DNS cache is a parameter (`DnsCache`), so the unit tests preload the
//! answers and never touch the network; the CLI passes [`mail_auth::dns::NoCache`]
//! and a live hickory resolver. The hosted receive path is designed in
//! `docs/tools.md`, not built here.

use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::dns::{DnsCache, Mx, Negative, RecordSet, ResolverCache, TxtRecord};
use mail_auth::spf::verify::SpfParameters;
use mail_auth::{
    ArcResult, AuthenticatedMessage, DkimResult, DmarcResult, MessageAuthenticator, SpfResult,
};
use mail_parser::MimeHeaders;
use serde_json::json;
use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use talon_mail_core::domain::{ascii_name, host_of, organizational_domain};
use talon_mail_core::{Finding, Report};

/// A `ResolverCache` backed by a mutex-guarded map, for fixtures.
#[derive(Debug)]
pub struct MapCache<K, V> {
    map: Mutex<HashMap<K, V>>,
}

impl<K, V> Default for MapCache<K, V> {
    fn default() -> Self {
        MapCache {
            map: Mutex::new(HashMap::new()),
        }
    }
}

impl<K, V> MapCache<K, V> {
    /// Insert a value now (the expiry is not tracked in fixtures).
    pub fn put(&self, key: K, value: V)
    where
        K: Hash + Eq,
    {
        self.map.lock().unwrap().insert(key, value);
    }
}

impl<K, V> ResolverCache<K, V> for MapCache<K, V>
where
    K: Hash + Eq + Clone,
    V: Clone,
{
    fn get<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.lock().unwrap().get(name).cloned()
    }

    fn remove<Q>(&self, name: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.map.lock().unwrap().remove(name)
    }

    fn insert(&self, key: K, value: V, _valid_until: Instant) {
        self.map.lock().unwrap().insert(key, value);
    }
}

/// A `DnsCache` preloaded by tests: every answer the evaluation needs.
#[derive(Default)]
pub struct FixtureCache {
    txt: MapCache<Box<str>, TxtRecord>,
    mx: MapCache<Box<str>, Result<RecordSet<Mx>, Negative>>,
    ipv4: MapCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>,
    ipv6: MapCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>>,
    ptr: MapCache<IpAddr, Result<RecordSet<Box<str>>, Negative>>,
}

fn fqdn(name: &str) -> Box<str> {
    format!("{}.", name.trim_end_matches('.').to_ascii_lowercase()).into_boxed_str()
}

impl FixtureCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Preload a parsed TXT record.
    pub fn txt(&self, name: &str, record: TxtRecord) -> &Self {
        self.txt.put(fqdn(name), record);
        self
    }

    /// Preload MX records.
    pub fn mx(&self, name: &str, hosts: &[&str]) -> &Self {
        let records = hosts
            .iter()
            .map(|host| Mx {
                preference: 10,
                exchanges: vec![Box::<str>::from(*host)].into(),
            })
            .collect::<Vec<_>>();
        self.mx.put(
            fqdn(name),
            Ok(RecordSet {
                records: Arc::from(records),
                dnssec_status: mail_auth::DnssecStatus::Insecure,
            }),
        );
        self
    }

    /// Preload A records.
    pub fn a(&self, name: &str, addresses: &[Ipv4Addr]) -> &Self {
        self.ipv4.put(
            fqdn(name),
            Ok(RecordSet {
                records: Arc::from(addresses.to_vec()),
                dnssec_status: mail_auth::DnssecStatus::Insecure,
            }),
        );
        self
    }
}

impl DnsCache for FixtureCache {
    type Txt = MapCache<Box<str>, TxtRecord>;
    type Mx = MapCache<Box<str>, Result<RecordSet<Mx>, Negative>>;
    type Ipv4 = MapCache<Box<str>, Result<RecordSet<Ipv4Addr>, Negative>>;
    type Ipv6 = MapCache<Box<str>, Result<RecordSet<Ipv6Addr>, Negative>>;
    type Ptr = MapCache<IpAddr, Result<RecordSet<Box<str>>, Negative>>;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.txt)
    }

    fn mx(&self) -> Option<&Self::Mx> {
        Some(&self.mx)
    }

    fn ipv4(&self) -> Option<&Self::Ipv4> {
        Some(&self.ipv4)
    }

    fn ipv6(&self) -> Option<&Self::Ipv6> {
        Some(&self.ipv6)
    }

    fn ptr(&self) -> Option<&Self::Ptr> {
        Some(&self.ptr)
    }
}

/// Build the live authenticator, optionally pinning the DNS server.
pub fn authenticator_with_server(server: Option<IpAddr>) -> Result<MessageAuthenticator, String> {
    use mail_auth::hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
    let config = match server {
        Some(ip) => {
            ResolverConfig::from_parts(None, Vec::new(), vec![NameServerConfig::udp_and_tcp(ip)])
        }
        None => {
            let (config, _) = mail_auth::hickory_resolver::system_conf::read_system_conf()
                .map_err(|e| e.to_string())?;
            config
        }
    };
    MessageAuthenticator::new(config, ResolverOpts::default()).map_err(|e| e.to_string())
}

/// The three verdicts and their evaluated domains.
#[derive(Debug, Clone, Default)]
pub struct Verdicts {
    /// SPF result token.
    pub spf: String,
    /// The domain SPF was evaluated for.
    pub spf_domain: String,
    /// DKIM results, one per signature.
    pub dkim: Vec<String>,
    /// DMARC result token.
    pub dmarc: String,
    /// The RFC 5322 From domain DMARC was evaluated for.
    pub dmarc_domain: String,
    /// ARC result token.
    pub arc: String,
}

fn host_name(host: &mail_parser::Host<'_>) -> Option<String> {
    match host {
        mail_parser::Host::Name(name) => Some(name.to_string()),
        mail_parser::Host::IpAddr(ip) => Some(ip.to_string()),
    }
}

fn host_address(host: &mail_parser::Host<'_>) -> Option<String> {
    host_name(host)
}

fn header_text(message: &mail_parser::Message, name: &str) -> Option<String> {
    message.header(name).and_then(|value| match value {
        mail_parser::HeaderValue::Text(text) => Some(text.to_string()),
        mail_parser::HeaderValue::TextList(list) => Some(
            list.iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        _ => None,
    })
}

fn first_address(address: Option<&mail_parser::Address>) -> Option<(Option<String>, String)> {
    match address? {
        mail_parser::Address::List(list) => {
            let first = list.first()?;
            Some((
                first.name().map(str::to_string),
                first.address().unwrap_or_default().to_string(),
            ))
        }
        mail_parser::Address::Group(groups) => {
            let first = groups.first()?.addresses.first()?;
            Some((
                first.name().map(str::to_string),
                first.address().unwrap_or_default().to_string(),
            ))
        }
    }
}

fn extract_links(html: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for haystack in [html, text] {
        let lower = haystack.to_ascii_lowercase();
        let mut index = 0;
        while let Some(found) = lower[index..].find("http") {
            let start = index + found;
            let rest = &haystack[start..];
            if !(rest.starts_with("http://") || rest.starts_with("https://")) {
                index = start + 4;
                continue;
            }
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']')
                })
                .unwrap_or(rest.len());
            let link = rest[..end].trim_end_matches(['.', ',', ';']).to_string();
            if !link.is_empty() && !out.contains(&link) {
                out.push(link);
            }
            index = start + end.max(4);
        }
    }
    out
}

fn dangerous_attachment(name: &str, content_type: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let extension = lower.rsplit('.').next().unwrap_or("");
    const DANGEROUS: &[&str] = &[
        "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe", "ps1", "jar", "msi",
        "docm", "xlsm", "pptm", "hta", "wsf", "lnk", "iso", "img",
    ];
    DANGEROUS.contains(&extension)
        || content_type.contains("x-msdownload")
        || content_type.contains("x-msdos-program")
        || content_type.contains("vba")
}

/// Evaluate one raw message. `brands` is the brand list the lookalike reverse
/// match runs against; `resolver` is used for the optional BIMI and
/// lookalike record reads.
#[allow(clippy::too_many_arguments)]
pub async fn test_message<C: DnsCache>(
    raw: &[u8],
    authenticator: &MessageAuthenticator,
    cache: &C,
    brands: &[String],
    bimi_present: bool,
) -> Report {
    let mut report = Report::new("message".to_string());
    let Some(parsed) = mail_parser::MessageParser::default().parse(raw) else {
        report.add(Finding::error(
            "mail.parse.invalid",
            "the message could not be parsed",
            format!("{} bytes", raw.len()),
            "RFC 5322 Section 3",
        ));
        return report;
    };
    let Some(message) = AuthenticatedMessage::parse(raw) else {
        report.add(Finding::error(
            "mail.parse.invalid",
            "mail-auth could not parse the message",
            format!("{} bytes", raw.len()),
            "RFC 5322 Section 3",
        ));
        return report;
    };

    let from = first_address(parsed.from());
    let from_domain = from
        .as_ref()
        .and_then(|(_, address)| address.rsplit_once('@').map(|(_, d)| ascii_name(d)))
        .unwrap_or_default();
    report.subject = from_domain.clone();

    let return_path = header_text(&parsed, "Return-Path").unwrap_or_default();
    let return_path_domain = return_path
        .trim_matches(|c| c == '<' || c == '>')
        .rsplit_once('@')
        .map(|(_, d)| ascii_name(d))
        .unwrap_or_default();
    let earliest = parsed.received_all().last();
    let client_ip: Option<IpAddr> = header_text(&parsed, "Received-SPF")
        .and_then(|text| {
            text.split("client-ip=")
                .nth(1)
                .and_then(|rest| rest.split(';').next())
                .and_then(|ip| ip.trim().parse().ok())
        })
        .or_else(|| earliest.and_then(|received| received.from_ip));
    let helo = earliest
        .and_then(|received| received.helo.as_ref())
        .and_then(host_name)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let envelope_sender = if !return_path.is_empty() {
        return_path
            .trim_matches(|c| c == '<' || c == '>')
            .to_string()
    } else {
        earliest
            .and_then(|received| received.from.as_ref())
            .and_then(host_address)
            .map(|address| format!("postmaster@{address}"))
            .unwrap_or_else(|| format!("postmaster@{helo}"))
    };
    let envelope_domain = envelope_sender
        .rsplit_once('@')
        .map(|(_, d)| ascii_name(d))
        .unwrap_or_else(|| ascii_name(&helo));
    let hostname = "talon-mail.local".to_string();

    let (spf_output, spf_token) = match client_ip {
        Some(ip) => {
            let params = SpfParameters::helo_and_mail_from(ip, &helo, &hostname, &envelope_sender);
            let output = authenticator
                .verify_spf(mail_auth::dns::Parameters::new(params).with_cache(cache))
                .await;
            let token = output.result().to_string();
            (Some(output), token)
        }
        None => (None, "none".to_string()),
    };

    let dkim_outputs = authenticator
        .verify_dkim(mail_auth::dns::Parameters::new(&message).with_cache(cache))
        .await;
    let dkim_tokens: Vec<String> = dkim_outputs
        .iter()
        .map(|output| match output.result() {
            DkimResult::Pass => "pass".to_string(),
            DkimResult::Fail(_) => "fail".to_string(),
            DkimResult::Neutral(_) => "neutral".to_string(),
            DkimResult::PermError(_) => "permerror".to_string(),
            DkimResult::TempError(_) => "temperror".to_string(),
            DkimResult::None => "none".to_string(),
        })
        .collect();

    if dkim_outputs.is_empty() {
        report.add(Finding::warn(
            "mail.dkim.none",
            "the message carries no DKIM signature",
            "0 signatures",
            "RFC 6376 Section 6",
        ));
    }
    for output in &dkim_outputs {
        let body_hash_mismatch = matches!(
            output.result(),
            DkimResult::Neutral(mail_auth::Error::Dkim(
                mail_auth::dkim::DkimError::BodyHashMismatch
            )) | DkimResult::Fail(mail_auth::Error::Dkim(
                mail_auth::dkim::DkimError::BodyHashMismatch
            ))
        );
        if body_hash_mismatch {
            report.add(Finding::error(
                "mail.dkim.body-mismatch",
                "a DKIM body hash does not match: the body was modified in transit or forged",
                output
                    .signature()
                    .map(|signature| format!("d={} s={}", signature.d, signature.s))
                    .unwrap_or_default(),
                "RFC 6376 Section 6.1.3",
            ));
        }
    }

    let (dmarc_token, dmarc_domain) = if let Some(spf_output) = &spf_output {
        let params = DmarcParameters::new(&message, &dkim_outputs, &envelope_domain, spf_output);
        let output = authenticator
            .verify_dmarc(mail_auth::dns::Parameters::new(params).with_cache(cache))
            .await;
        let token = match output.result() {
            DmarcResult::Pass => "pass".to_string(),
            DmarcResult::Fail(_) => "fail".to_string(),
            DmarcResult::None => "none".to_string(),
            DmarcResult::TempError(_) => "temperror".to_string(),
            DmarcResult::PermError(_) => "permerror".to_string(),
        };
        (token, output.domain().to_string())
    } else {
        ("none".to_string(), from_domain.clone())
    };

    let arc_output = authenticator
        .verify_arc(mail_auth::dns::Parameters::new(&message).with_cache(cache))
        .await;
    let arc_token = match arc_output.result() {
        ArcResult::Pass => "pass",
        ArcResult::None => "none",
        ArcResult::Fail(_) => "fail",
        _ => "other",
    }
    .to_string();

    let verdicts = Verdicts {
        spf: spf_token.clone(),
        spf_domain: envelope_domain.clone(),
        dkim: dkim_tokens.clone(),
        dmarc: dmarc_token.clone(),
        dmarc_domain,
        arc: arc_token.clone(),
    };

    if matches!(
        spf_output.as_ref().map(|o| o.result()),
        Some(SpfResult::Fail | SpfResult::PermError | SpfResult::TempError)
    ) {
        report.add(Finding::error(
            "mail.spf.fail",
            format!("SPF for {envelope_domain} is {spf_token}"),
            envelope_sender.clone(),
            "RFC 7208 Section 2.6",
        ));
    }
    if !dkim_tokens.is_empty() && dkim_tokens.iter().all(|t| t != "pass") {
        report.add(Finding::error(
            "mail.dkim.fail",
            format!("no DKIM signature passed ({})", dkim_tokens.join(", ")),
            format!("{} signature(s)", dkim_tokens.len()),
            "RFC 6376 Section 6.1",
        ));
    }
    if dmarc_token == "fail" {
        report.add(Finding::error(
            "mail.dmarc.fail",
            format!("DMARC failed for {from_domain}"),
            format!("spf={spf_token} dkim={}", dkim_tokens.join(",")),
            "RFC 7489 Section 6.6",
        ));
    }
    if arc_token == "fail" {
        report.add(Finding::warn(
            "mail.arc.seal-invalid",
            "the ARC chain does not validate",
            "ARC-Seal/ARC-Message-Signature present",
            "RFC 8617 Section 5",
        ));
    }

    if let Some((Some(display), _)) = &from {
        {
            if let Some(candidate) = display
                .split_whitespace()
                .find(|word| word.contains('.') && !word.contains('@'))
            {
                let candidate =
                    candidate.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '-');
                let candidate_domain = ascii_name(candidate);
                if !candidate_domain.is_empty()
                    && candidate_domain != from_domain
                    && organizational_domain(&candidate_domain)
                        != organizational_domain(&from_domain)
                {
                    let mut evidence = candidate_domain.clone();
                    if !brands.is_empty() {
                        if let Some((brand, score, reason)) =
                            talon_mail_lookalike::closest_brand(&candidate_domain, brands)
                        {
                            evidence = format!(
                                "{candidate_domain} looks like {brand} (score {score:.2}: {reason})"
                            );
                        }
                    }
                    report.add(Finding::warn(
                        "mail.from.display-name-domain",
                        format!("the display name carries {candidate_domain}, not {from_domain}"),
                        evidence,
                        "RFC 5322 Section 3.4",
                    ));
                }
            }
        }
    }

    let reply_to = first_address(parsed.reply_to());
    if let Some((_, address)) = &reply_to {
        if let Some((_, domain)) = address.rsplit_once('@') {
            let domain = ascii_name(domain);
            if !from_domain.is_empty() && domain != from_domain {
                report.add(Finding::warn(
                    "mail.reply-to.other-domain",
                    format!("Reply-To {domain} differs from From {from_domain}"),
                    address.clone(),
                    "RFC 5322 Section 3.6.2",
                ));
            }
        }
    }

    if parsed.message_id().is_none() {
        report.add(Finding::warn(
            "mail.message-id.missing",
            "no Message-ID header",
            "",
            "RFC 5322 Section 3.6.4",
        ));
    }
    match parsed.date() {
        None => report.add(Finding::warn(
            "mail.date.missing-or-skewed",
            "no Date header",
            "",
            "RFC 5322 Section 3.6.1",
        )),
        Some(date) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let skew = (now - date.to_timestamp()).abs();
            if skew > 24 * 3600 {
                report.add(Finding::warn(
                    "mail.date.missing-or-skewed",
                    format!("the Date header is {skew} seconds from now"),
                    format!("{date:?}"),
                    "RFC 5322 Section 3.6.1",
                ));
            }
        }
    }

    if !return_path_domain.is_empty() && return_path_domain != from_domain {
        report.add(Finding::info(
            "mail.return-path.other-domain",
            format!(
                "Return-Path {return_path_domain} differs from From {from_domain}: a list or forwarder"
            ),
            return_path.clone(),
            "RFC 5321 Section 4.4",
        ));
    }

    let html = parsed
        .body_html(0)
        .map(|body| body.into_owned())
        .unwrap_or_default();
    let text = parsed
        .body_text(0)
        .map(|body| body.into_owned())
        .unwrap_or_default();
    let links = extract_links(&html, &text);
    for link in &links {
        if let Some(host) = host_of(link) {
            if !brands.is_empty() {
                if let Some((brand, score, reason)) =
                    talon_mail_lookalike::closest_brand(&host, brands)
                {
                    if score >= 0.65 {
                        report.add(Finding::error(
                            "mail.links.lookalike",
                            format!("link host {host} looks like {brand}"),
                            format!("{link} ({reason})"),
                            "the lookalike check",
                        ));
                    }
                }
            }
        }
    }

    for part in parsed.attachments() {
        let name = part.attachment_name().unwrap_or_default().to_string();
        let content_type = part
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("")))
            .unwrap_or_default();
        if dangerous_attachment(&name, &content_type) {
            report.add(Finding::warn(
                "mail.attachments.dangerous-type",
                format!("dangerous attachment {name} ({content_type})"),
                name,
                "the attachment policy",
            ));
        }
    }

    if bimi_present {
        report.add(Finding::info(
            "mail.bimi.present",
            "the From domain publishes a BIMI record",
            format!("default._bimi.{from_domain}"),
            "BIMI: draft-blank-ietf-bimi",
        ));
    }

    let headers: Vec<serde_json::Value> = [
        "From",
        "Reply-To",
        "Return-Path",
        "Message-ID",
        "Date",
        "Subject",
    ]
    .iter()
    .filter_map(|name| {
        header_text(&parsed, name).map(|value| json!({"name": name, "value": value}))
    })
    .collect();
    report.facts = json!({
        "headers": headers,
        "client_ip": client_ip.map(|ip| ip.to_string()),
        "helo": helo,
        "envelope_sender": envelope_sender,
        "envelope_domain": envelope_domain,
        "from_domain": from_domain,
        "verdicts": {
            "spf": {"result": verdicts.spf, "domain": verdicts.spf_domain},
            "dkim": verdicts.dkim,
            "dmarc": {"result": verdicts.dmarc, "domain": verdicts.dmarc_domain},
            "arc": verdicts.arc,
        },
        "links": links,
        "attachments": parsed.attachments().count(),
        "grade": report.grade().as_str(),
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use mail_auth::crypto::{RsaKey, Sha256};
    use mail_auth::dkim::generate::DkimKeyPair;
    use mail_auth::dkim::DkimSigner;
    use mail_auth::dkim::DomainKey;
    use mail_auth::dmarc::DmarcRecord;
    use mail_auth::dns::TxtRecordParser;
    use mail_auth::headers::HeaderWriter;
    use mail_auth::spf::SpfRecord;

    fn codes(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    fn authenticator() -> MessageAuthenticator {
        let config = mail_auth::hickory_resolver::config::ResolverConfig::from_parts(
            None,
            Vec::new(),
            Vec::new(),
        );
        MessageAuthenticator::new(config, Default::default()).unwrap()
    }

    const MESSAGE: &str = "From: Alice <alice@example.com>\r\nTo: Bob <bob@example.net>\r\nSubject: hi\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@example.com>\r\n\r\nHello Bob.\r\n";

    #[tokio::test]
    async fn unsigned_message_raises_no_signature() {
        let no_cache = mail_auth::dns::NoCache;
        let report =
            test_message(MESSAGE.as_bytes(), &authenticator(), &no_cache, &[], false).await;
        assert!(
            report.facts["verdicts"]["dkim"]
                .as_array()
                .unwrap()
                .is_empty(),
            "zero signatures must verify for an unsigned message"
        );
        assert!(codes(&report).contains(&"mail.dkim.none"));
        assert!(!codes(&report).contains(&"mail.dkim.fail"));
        assert_eq!(report.facts["from_domain"], "example.com");
    }

    /// A message signed with a key generated now and served from the fixture
    /// cache, so DKIM verifies without the network.
    #[allow(deprecated)] // mail-auth 0.17 still exposes from_der; from_key_der needs rustls_pki_types
    fn signed_fixture() -> (String, FixtureCache) {
        let key_pair = DkimKeyPair::generate_rsa(2048).unwrap();
        let record = format!("v=DKIM1; k=rsa; p={}", key_pair.encoded_public_key());
        let (private_der, _public_der) = key_pair.into_inner();
        let signer = DkimSigner::from_key(RsaKey::<Sha256>::from_der(&private_der).unwrap())
            .domain("example.com")
            .selector("sel1")
            .headers(["From", "To", "Subject", "Date", "Message-ID"]);
        let base = "From: Alice <alice@example.com>\r\nTo: Bob <bob@example.net>\r\nSubject: hi\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@example.com>\r\nReceived: from mail.example.com ([192.0.2.1]) by mx.example.net; Wed, 23 Dec 2026 10:00:01 +0000\r\n\r\nHello Bob.\r\n";
        let signature = signer.sign(base.as_bytes()).unwrap();
        let signed = format!("{}{}", signature.to_header(), base);
        let cache = FixtureCache::new();
        cache.txt(
            "sel1._domainkey.example.com",
            TxtRecord::from(DomainKey::parse(record.as_bytes()).unwrap()),
        );
        cache.txt(
            "_dmarc.example.com",
            TxtRecord::from(DmarcRecord::parse(b"v=DMARC1; p=none").unwrap()),
        );
        cache.txt(
            "example.com",
            TxtRecord::from(SpfRecord::parse(b"v=spf1 ip4:192.0.2.0/24 -all").unwrap()),
        );
        cache.txt(
            "mail.example.com",
            TxtRecord::from(SpfRecord::parse(b"v=spf1 ip4:192.0.2.0/24 -all").unwrap()),
        );
        cache.a("example.com", &["192.0.2.1".parse().unwrap()]);
        cache.a("mail.example.com", &["192.0.2.1".parse().unwrap()]);
        (signed, cache)
    }

    #[tokio::test]
    async fn signed_message_verifies_offline() {
        let (signed, cache) = signed_fixture();
        let report = test_message(signed.as_bytes(), &authenticator(), &cache, &[], true).await;
        assert_eq!(
            report.facts["verdicts"]["dkim"][0], "pass",
            "{:?}",
            report.findings
        );
        assert!(codes(&report).contains(&"mail.bimi.present"));
        assert!(!codes(&report).contains(&"mail.dkim.none"));
    }

    #[tokio::test]
    async fn broken_body_hash_is_reported() {
        let (signed, cache) = signed_fixture();
        // One byte of the body changed: the body hash no longer matches.
        let tampered = signed.replace("Hello Bob.", "Hello Bob!");
        assert_ne!(tampered, signed);
        let report = test_message(tampered.as_bytes(), &authenticator(), &cache, &[], false).await;
        assert!(
            codes(&report).contains(&"mail.dkim.body-mismatch"),
            "{:?}",
            report.findings
        );
        assert!(codes(&report).contains(&"mail.dkim.fail"));
    }

    #[tokio::test]
    async fn display_name_domain_and_reply_to() {
        let raw = "From: \"PayPal.com Security\" <alice@example.com>\r\nReply-To: help@other.example\r\nSubject: hi\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@example.com>\r\n\r\nbody\r\n";
        let no_cache = mail_auth::dns::NoCache;
        let report = test_message(
            raw.as_bytes(),
            &authenticator(),
            &no_cache,
            &["paypal.com".to_string()],
            false,
        )
        .await;
        assert!(codes(&report).contains(&"mail.reply-to.other-domain"));
        assert!(codes(&report).contains(&"mail.from.display-name-domain"));
    }

    #[tokio::test]
    async fn missing_message_id_and_date() {
        let raw = "From: a@example.com\r\nSubject: hi\r\n\r\nbody\r\n";
        let no_cache = mail_auth::dns::NoCache;
        let report = test_message(raw.as_bytes(), &authenticator(), &no_cache, &[], false).await;
        assert!(codes(&report).contains(&"mail.message-id.missing"));
        assert!(codes(&report).contains(&"mail.date.missing-or-skewed"));
    }

    #[tokio::test]
    async fn lookalike_link_is_an_error() {
        let raw = "From: a@example.com\r\nSubject: hi\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@example.com>\r\nContent-Type: text/html\r\n\r\n<a href=\"https://gοοgle.com/login\">click</a>\r\n";
        let no_cache = mail_auth::dns::NoCache;
        let report = test_message(
            raw.as_bytes(),
            &authenticator(),
            &no_cache,
            &["google.com".to_string()],
            false,
        )
        .await;
        assert!(codes(&report).contains(&"mail.links.lookalike"));
    }

    #[tokio::test]
    async fn dangerous_attachment_detected() {
        let raw = "From: a@example.com\r\nSubject: hi\r\nDate: Wed, 23 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"invoice.exe\"\r\n\r\nMZ\r\n--b--\r\n";
        let no_cache = mail_auth::dns::NoCache;
        let report = test_message(raw.as_bytes(), &authenticator(), &no_cache, &[], false).await;
        assert!(codes(&report).contains(&"mail.attachments.dangerous-type"));
    }

    #[test]
    fn links_are_extracted_and_deduplicated() {
        let html = "<a href=\"https://example.com/a\">x</a><a href=\"https://example.com/a\">y</a>";
        let links = extract_links(html, "see https://example.org/b.");
        assert_eq!(
            links,
            vec!["https://example.com/a", "https://example.org/b"]
        );
    }

    #[test]
    fn attachment_types() {
        assert!(dangerous_attachment(
            "invoice.exe",
            "application/octet-stream"
        ));
        assert!(dangerous_attachment(
            "macro.docm",
            "application/vnd.ms-word"
        ));
        assert!(!dangerous_attachment("report.pdf", "application/pdf"));
    }
}
