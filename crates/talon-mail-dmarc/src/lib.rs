//! DMARC record checker and generator.
//!
//! `check` reads `_dmarc.<domain>` TXT, falls back to the organizational
//! domain (RFC 7489 Section 6.6.3), parses the record with mail-auth's DMARC
//! parser as the authority and with its own tag walk for the tags mail-auth
//! normalises away, and emits one finding per defect class. `generate` builds
//! a record and round-trips it through `check` over a static resolver.

use serde_json::json;
use talon_mail_core::domain::{ascii_name, host_of, is_subdomain_of, organizational_domain};
use talon_mail_core::{Answer, Finding, RecordType, Report, Resolver, StaticResolver, TagList};

/// The TXT name a DMARC record lives at.
pub fn record_name(domain: &str) -> String {
    format!("_dmarc.{}", ascii_name(domain))
}

/// The tags RFC 7489 (and the reporting extensions) define.
const KNOWN_TAGS: &[&str] = &[
    "v", "p", "sp", "np", "rua", "ruf", "fo", "rf", "ri", "pct", "adkim", "aspf", "t", "psd",
];

/// The severity ranking of a policy value, for the sp comparison.
fn policy_rank(value: &str) -> u8 {
    match value.to_ascii_lowercase().as_str() {
        "reject" => 2,
        "quarantine" => 1,
        _ => 0,
    }
}

fn dmarc_records(answer: &Answer) -> Vec<String> {
    answer
        .txt()
        .into_iter()
        .filter(|s| s.trim_start().to_ascii_uppercase().starts_with("V=DMARC"))
        .collect()
}

/// Check the DMARC posture of `domain`.
pub fn check(domain: &str, resolver: &dyn Resolver) -> Report {
    let domain = ascii_name(domain);
    let mut report = Report::new(domain.clone());
    let name = record_name(&domain);
    let answer = resolver
        .resolve(&name, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let mut records = dmarc_records(&answer);
    let mut inherited_from: Option<String> = None;

    if records.is_empty() {
        let org = organizational_domain(&domain);
        if org != domain {
            let org_name = record_name(&org);
            let org_answer = resolver
                .resolve(&org_name, RecordType::Txt)
                .unwrap_or_else(|_| Answer::empty());
            let org_records = dmarc_records(&org_answer);
            if !org_records.is_empty() {
                report.add(Finding::info(
                    "dmarc.record.inherited",
                    format!(
                        "no DMARC record at {name}; the organizational domain {org} has one and it applies by inheritance"
                    ),
                    format!("{} TXT: {}", org_name, org_records.join(" | ")),
                    "RFC 7489 Section 6.6.3",
                ));
                records = org_records;
                inherited_from = Some(org);
            }
        }
    }

    if records.is_empty() {
        report.add(Finding::error(
            "dmarc.record.missing",
            format!("no DMARC record at {name}"),
            format!("{name} TXT: none"),
            "RFC 7489 Section 6.3",
        ));
        report.facts = json!({
            "record_name": name,
            "records": 0,
            "inherited_from": serde_json::Value::Null,
        });
        return report;
    }

    if records.len() > 1 {
        report.add(Finding::error(
            "dmarc.record.multiple",
            format!(
                "{} DMARC records at {name}; exactly one is allowed",
                records.len()
            ),
            records.join(" | "),
            "RFC 7489 Section 6.6.3",
        ));
    }

    let raw = records[0].clone();
    let tags = TagList::parse(&raw);
    let strings = answer
        .txt_strings()
        .into_iter()
        .find(|s| {
            s.concat()
                .trim_start()
                .to_ascii_uppercase()
                .starts_with("V=DMARC")
        })
        .unwrap_or_else(|| vec![raw.clone()]);

    // mail-auth is the parsing authority.
    use mail_auth::dmarc::DmarcRecord;
    use mail_auth::dns::TxtRecordParser;
    let mail_auth_parsed = DmarcRecord::parse(raw.as_bytes());
    if let Err(err) = &mail_auth_parsed {
        report.add(Finding::error(
            "dmarc.v.invalid",
            format!("mail-auth rejects the DMARC record: {err}"),
            raw.clone(),
            "RFC 7489 Section 6.4",
        ));
    }

    let version_ok = tags
        .version()
        .map(|v| v.eq_ignore_ascii_case("DMARC1"))
        .unwrap_or(false);
    if !version_ok && mail_auth_parsed.is_ok() {
        report.add(Finding::error(
            "dmarc.v.invalid",
            "the record does not start with v=DMARC1",
            raw.clone(),
            "RFC 7489 Section 6.4",
        ));
    }

    let psd = tags
        .get("psd")
        .map(|v| v.eq_ignore_ascii_case("y"))
        .unwrap_or(false);
    let policy = tags.get("p").map(str::to_ascii_lowercase);
    match policy.as_deref() {
        None if !psd => report.add(Finding::error(
            "dmarc.p.missing",
            "the p= tag is required unless the record is a PSD policy",
            raw.clone(),
            "RFC 7489 Section 6.3",
        )),
        Some("none") => report.add(Finding::info(
            "dmarc.p.none",
            "p=none: the policy is monitoring only, no mail is blocked",
            raw.clone(),
            "RFC 7489 Section 6.3",
        )),
        _ => {}
    }

    let pct = tags.get("pct").and_then(|v| v.parse::<u16>().ok());
    if let Some(pct) = pct {
        if pct < 100 {
            report.add(Finding::info(
                "dmarc.pct.partial",
                format!("pct={pct}: only {pct}% of failing mail is subject to the policy"),
                raw.clone(),
                "RFC 7489 Section 6.3",
            ));
        }
        if policy.as_deref() == Some("reject") && pct < 100 {
            report.add(Finding::warn(
                "dmarc.pct-with-reject",
                format!(
                    "p=reject with pct={pct}: the remaining {}% is not rejected",
                    100 - pct
                ),
                raw.clone(),
                "RFC 7489 Section 6.3",
            ));
        }
    }

    let rua = tags.all("rua");
    if rua.is_empty() {
        report.add(Finding::warn(
            "dmarc.rua.missing",
            "no rua= aggregate report address: you will not see authentication failures",
            raw.clone(),
            "RFC 7489 Section 6.3",
        ));
    }
    check_external(&mut report, "rua", &rua, &domain, resolver);
    let ruf = tags.all("ruf");
    check_external(&mut report, "ruf", &ruf, &domain, resolver);

    let adkim_missing = tags.get("adkim").is_none();
    let aspf_missing = tags.get("aspf").is_none();
    if adkim_missing || aspf_missing {
        let mut which = Vec::new();
        if adkim_missing {
            which.push("adkim");
        }
        if aspf_missing {
            which.push("aspf");
        }
        report.add(Finding::info(
            "dmarc.alignment.default",
            format!(
                "{} absent: relaxed alignment is the default",
                which.join(" and ")
            ),
            raw.clone(),
            "RFC 7489 Section 6.3",
        ));
    }

    for name in tags.names() {
        if !name.is_empty() && !KNOWN_TAGS.contains(&name) {
            report.add(Finding::info(
                "dmarc.tag.unknown",
                format!("unknown tag {name}= is ignored by receivers"),
                raw.clone(),
                "RFC 7489 Section 6.3",
            ));
        }
    }

    if let (Some(sp), Some(p)) = (tags.get("sp"), policy.as_deref()) {
        if sp.to_ascii_lowercase() != p {
            report.add(Finding::info(
                "dmarc.sp.narrower-than-p",
                format!("sp={sp} differs from p={p}: subdomains get a different policy"),
                raw.clone(),
                "RFC 7489 Section 6.3",
            ));
        }
        if policy_rank(sp) < policy_rank(p) {
            report.add(Finding::warn(
                "dmarc.sp.weaker-than-p",
                format!("sp={sp} is weaker than p={p}: subdomains are less protected"),
                raw.clone(),
                "RFC 7489 Section 6.3",
            ));
        }
    }

    if strings.len() == 1 && raw.len() > 255 {
        report.add(Finding::warn(
            "dmarc.record.too-long",
            format!(
                "the record is {} octets in one TXT string; a TXT character-string is at most 255, so the zone must split it (string count: {})",
                raw.len(),
                strings.len()
            ),
            raw.clone(),
            "RFC 1035 Section 3.3.14",
        ));
    }

    let parsed_facts = match &mail_auth_parsed {
        Ok(record) => json!({
            "adkim": record.adkim.to_string(),
            "aspf": record.aspf.to_string(),
            "fo": format!("{:?}", record.fo),
            "np": record.np.to_string(),
            "p": record.p.to_string(),
            "sp": record.sp.to_string(),
            "psd": format!("{:?}", record.psd),
            "rua": record.rua.iter().map(|u| u.uri()).collect::<Vec<_>>(),
            "ruf": record.ruf.iter().map(|u| u.uri()).collect::<Vec<_>>(),
            "t": record.t,
        }),
        Err(err) => json!({ "mail_auth_error": err.to_string() }),
    };
    report.facts = json!({
        "record_name": name,
        "records": records.len(),
        "inherited_from": inherited_from,
        "raw": raw,
        "string_count": strings.len(),
        "octets": raw.len(),
        "tags": tags.entries(),
        "mail_auth": parsed_facts,
        "grade": report.grade().as_str(),
    });
    report
}

fn check_external(
    report: &mut Report,
    tag: &str,
    values: &[&str],
    domain: &str,
    resolver: &dyn Resolver,
) {
    let org = organizational_domain(domain);
    for value in values {
        for uri in talon_mail_core::util::split_uris(value) {
            let Some(host) = host_of(&uri) else { continue };
            if is_subdomain_of(&host, &org) {
                continue;
            }
            let authorization = format!("{host}._report._dmarc.{org}");
            let answer = resolver
                .resolve(&authorization, RecordType::Txt)
                .unwrap_or_else(|_| Answer::empty());
            let authorized = answer
                .txt()
                .iter()
                .any(|t| t.trim_start().to_ascii_uppercase().starts_with("V=DMARC"));
            if !authorized {
                report.add(Finding::warn(
                    format!("dmarc.{tag}.external-unauthorized"),
                    format!(
                        "{tag} points at {host}, outside {org}, without a v=DMARC1 authorization record at {authorization}"
                    ),
                    uri,
                    "RFC 7489 Section 7.1",
                ));
            }
        }
    }
}

/// Options for `dmarc generate`.
#[derive(Debug, Clone, Default)]
pub struct GenerateOptions {
    /// The domain the record is for.
    pub domain: String,
    /// `p=`: none, quarantine or reject.
    pub policy: String,
    /// Optional `sp=`.
    pub sp: Option<String>,
    /// Aggregate report destinations (`rua=`).
    pub rua: Vec<String>,
    /// Failure report destinations (`ruf=`).
    pub ruf: Vec<String>,
    /// Optional `adkim=`.
    pub adkim: Option<String>,
    /// Optional `aspf=`.
    pub aspf: Option<String>,
    /// Optional `pct=`.
    pub pct: Option<u16>,
    /// Optional `fo=`.
    pub fo: Option<String>,
    /// Optional `rf=`.
    pub rf: Option<String>,
    /// Optional `ri=`.
    pub ri: Option<u32>,
}

/// The result of `dmarc generate`.
#[derive(Debug, Clone)]
pub struct Generated {
    /// The TXT name.
    pub record_name: String,
    /// The record value.
    pub value: String,
    /// Suggested TTL.
    pub ttl: u32,
    /// Publication notes.
    pub notes: Vec<String>,
    /// The round-trip check over the generated value.
    pub report: Report,
}

/// Build a DMARC record and round-trip it through [`check`].
pub fn generate(options: &GenerateOptions) -> Generated {
    let domain = ascii_name(&options.domain);
    let mut parts = vec![format!("v=DMARC1; p={}", options.policy)];
    if let Some(sp) = &options.sp {
        parts.push(format!("sp={sp}"));
    }
    if !options.rua.is_empty() {
        parts.push(format!("rua={}", options.rua.join(",")));
    }
    if !options.ruf.is_empty() {
        parts.push(format!("ruf={}", options.ruf.join(",")));
    }
    for (name, value) in [
        ("adkim", options.adkim.as_deref()),
        ("aspf", options.aspf.as_deref()),
        ("fo", options.fo.as_deref()),
        ("rf", options.rf.as_deref()),
    ] {
        if let Some(value) = value {
            parts.push(format!("{name}={value}"));
        }
    }
    if let Some(pct) = options.pct {
        parts.push(format!("pct={pct}"));
    }
    if let Some(ri) = options.ri {
        parts.push(format!("ri={ri}"));
    }
    let value = parts.join("; ");

    let name = record_name(&domain);
    let mut resolver = StaticResolver::new();
    resolver.txt_one(&name, &value);
    let report = check(&domain, &resolver);
    Generated {
        record_name: name,
        value,
        ttl: 3600,
        notes: vec![
            "suggested TTL: 3600 seconds".to_string(),
            "Cloudflare: paste the value as one TXT content string. Cloudflare splits a value over 255-octet strings itself; split it yourself only when the value is longer than 255 octets and the provider does not."
                .to_string(),
        ],
        report,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use talon_mail_core::Severity;

    fn codes(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn missing_record_is_an_error() {
        let resolver = StaticResolver::new();
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.record.missing"));
        assert_eq!(report.grade().as_str(), "B");
    }

    #[test]
    fn multiple_records_is_an_error() {
        let mut resolver = StaticResolver::new();
        resolver.txt(
            "_dmarc.example.com",
            &[&["v=DMARC1; p=none"], &["v=DMARC1; p=reject"]],
        );
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.record.multiple"));
    }

    #[test]
    fn subdomain_inherits_from_organizational_domain() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=reject; rua=mailto:d@example.com",
        );
        let report = check("mail.example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.record.inherited"));
        assert!(!codes(&report).contains(&"dmarc.record.missing"));
    }

    #[test]
    fn p_none_and_partial_pct_are_informational() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=reject; pct=25; rua=mailto:d@example.com",
        );
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.pct.partial"));
        assert!(codes(&report).contains(&"dmarc.pct-with-reject"));
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=none; rua=mailto:d@example.com",
        );
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.p.none"));
        assert_eq!(
            report
                .findings
                .iter()
                .find(|f| f.id == "dmarc.p.none")
                .unwrap()
                .severity,
            Severity::Info
        );
    }

    #[test]
    fn missing_p_and_rua() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_dmarc.example.com", "v=DMARC1");
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.p.missing"));
        assert!(codes(&report).contains(&"dmarc.rua.missing"));
        assert!(codes(&report).contains(&"dmarc.alignment.default"));
    }

    #[test]
    fn external_rua_needs_authorization() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=reject; rua=mailto:reports@thirdparty.example",
        );
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.rua.external-unauthorized"));

        resolver.txt_one("thirdparty.example._report._dmarc.example.com", "v=DMARC1");
        let report = check("example.com", &resolver);
        assert!(!codes(&report).contains(&"dmarc.rua.external-unauthorized"));
    }

    #[test]
    fn unknown_tag_and_psd_policy() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=none; psd=y; x-future=1; rua=mailto:d@example.com",
        );
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"dmarc.tag.unknown"));
        assert!(!codes(&report).contains(&"dmarc.p.missing"));
    }

    #[test]
    fn too_long_single_string_is_reported() {
        let long = format!(
            "v=DMARC1; p=none; rua=mailto:{}@example.com",
            "a".repeat(260)
        );
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_dmarc.example.com", &long);
        let report = check("example.com", &resolver);
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "dmarc.record.too-long")
            .unwrap();
        assert!(finding.message.contains("string count: 1"));
    }

    #[test]
    fn generate_round_trips_clean() {
        let generated = generate(&GenerateOptions {
            domain: "example.com".into(),
            policy: "reject".into(),
            sp: Some("reject".into()),
            rua: vec!["mailto:dmarc@example.com".into()],
            ruf: vec!["mailto:forensic@example.com".into()],
            adkim: Some("s".into()),
            aspf: Some("s".into()),
            pct: Some(100),
            fo: Some("1".into()),
            rf: Some("afrf".into()),
            ri: Some(86400),
        });
        assert_eq!(generated.record_name, "_dmarc.example.com");
        assert_eq!(generated.ttl, 3600);
        assert_eq!(
            generated.report.errors(),
            0,
            "{:?}",
            generated.report.findings
        );
        assert!(generated.value.starts_with("v=DMARC1; p=reject"));
    }
}
