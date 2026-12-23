//! MTA-STS record and policy checker, and the record + policy generator.
//!
//! `check` reads `_mta-sts.<domain>` TXT (RFC 8461 Section 3.1), then the
//! policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt` through the
//! fetcher seam, compares its mx patterns with the domain's live MX records
//! and pairs it with TLS-RPT (RFC 8460). `generate` emits both publication
//! artifacts and round-trips them through `check`.

use serde_json::json;
use std::collections::BTreeMap;
use talon_mail_core::domain::ascii_name;
use talon_mail_core::{
    Answer, Fetched, Fetcher, Finding, RecordType, Report, Resolver, StaticFetcher, StaticResolver,
    TagList,
};

/// The TXT name of the MTA-STS record.
pub fn record_name(domain: &str) -> String {
    format!("_mta-sts.{}", ascii_name(domain))
}

/// The policy URL.
pub fn policy_url(domain: &str) -> String {
    format!(
        "https://mta-sts.{}/.well-known/mta-sts.txt",
        ascii_name(domain)
    )
}

/// The previous scan's state: domain -> id.
pub type State = BTreeMap<String, String>;

fn sts_records(answer: &Answer) -> Vec<String> {
    answer
        .txt()
        .into_iter()
        .filter(|s| s.trim_start().to_ascii_uppercase().starts_with("V=STS"))
        .collect()
}

/// Check MTA-STS for `domain`.
pub fn check(
    domain: &str,
    resolver: &dyn Resolver,
    fetcher: &dyn Fetcher,
    state: Option<&mut State>,
) -> Report {
    let domain = ascii_name(domain);
    let mut report = Report::new(domain.clone());
    let name = record_name(&domain);
    let answer = resolver
        .resolve(&name, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let records = sts_records(&answer);
    let mut record_id: Option<String> = None;
    if records.is_empty() {
        report.add(Finding::error(
            "mtasts.record.missing",
            format!("no MTA-STS record at {name}"),
            format!("{name} TXT: none"),
            "RFC 8461 Section 3.1",
        ));
    } else {
        if records.len() > 1 {
            report.add(Finding::warn(
                "mtasts.record.multiple",
                format!(
                    "{} MTA-STS records at {name}; one is expected",
                    records.len()
                ),
                records.join(" | "),
                "RFC 8461 Section 3.1",
            ));
        }
        let tags = TagList::parse(&records[0]);
        match tags.get("id") {
            Some(id) if !id.is_empty() => record_id = Some(id.to_string()),
            _ => report.add(Finding::error(
                "mtasts.record.invalid",
                "the record has no id= tag (a policy change is not signalled)",
                records[0].clone(),
                "RFC 8461 Section 3.1",
            )),
        }
        if let Some(version) = tags.version() {
            if !version.eq_ignore_ascii_case("STSv1") {
                report.add(Finding::error(
                    "mtasts.record.invalid",
                    format!("v={version}; only v=STSv1 is defined"),
                    records[0].clone(),
                    "RFC 8461 Section 3.1",
                ));
            }
        }
        if let Some(previous) = state.as_ref().and_then(|s| s.get(&domain)) {
            if record_id.as_deref() == Some(previous.as_str()) {
                report.add(Finding::info(
                    "mtasts.id.unchanged",
                    "the policy id is unchanged since the previous scan",
                    records[0].clone(),
                    "RFC 8461 Section 3.1",
                ));
            }
        }
    }
    if let (Some(state), Some(id)) = (state, record_id.clone()) {
        state.insert(domain.clone(), id);
    }

    let url = policy_url(&domain);
    match fetcher.get(&url) {
        Err(err) => {
            let text = err.to_string().to_ascii_lowercase();
            let tls =
                text.contains("tls") || text.contains("certificate") || text.contains("handshake");
            report.add(Finding::error(
                if tls {
                    "mtasts.policy.tls-invalid"
                } else {
                    "mtasts.policy.unreachable"
                },
                format!("cannot fetch {url}: {err}"),
                url.clone(),
                "RFC 8461 Section 3.2",
            ));
        }
        Ok(fetched) => check_policy(&mut report, &domain, &fetched, resolver),
    }

    let tlsrpt = resolver
        .resolve(&format!("_smtp._tls.{domain}"), RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    if !tlsrpt.txt().iter().any(|t| {
        t.trim_start()
            .to_ascii_uppercase()
            .starts_with("V=TLSRPTV1")
    }) {
        report.add(Finding::warn(
            "mtasts.tlsrpt.missing",
            "no TLS-RPT record: you will not receive TLS failure reports (RFC 8460 pairs the two)",
            format!("_smtp._tls.{domain} TXT: none"),
            "RFC 8460 Section 3",
        ));
    }

    report.facts = json!({
        "record_name": name,
        "record_id": record_id,
        "policy_url": url,
        "grade": report.grade().as_str(),
    });
    report
}

fn check_policy(report: &mut Report, domain: &str, fetched: &Fetched, resolver: &dyn Resolver) {
    if !fetched.is_success() {
        report.add(Finding::error(
            "mtasts.policy.unreachable",
            format!("{} answered HTTP {}", fetched.url, fetched.status),
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        ));
        return;
    }
    if fetched.body.len() > 64 * 1024 {
        report.add(Finding::error(
            "mtasts.policy.too-large",
            format!(
                "the policy is {} bytes; the limit is 65536",
                fetched.body.len()
            ),
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        ));
    }
    let content_type = fetched.content_type.as_deref().unwrap_or("");
    if !content_type.to_ascii_lowercase().starts_with("text/plain") {
        report.add(Finding::warn(
            "mtasts.policy.content-type",
            format!("content-type is {content_type:?}; text/plain is expected"),
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        ));
    }
    let text = fetched.text();
    let mut fields: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once(':') {
            fields
                .entry(key.trim().to_ascii_lowercase())
                .or_default()
                .push(value.trim().to_string());
        } else {
            report.add(Finding::warn(
                "mtasts.policy.invalid",
                format!("line without a colon: {line:?}"),
                fetched.url.clone(),
                "RFC 8461 Section 3.2",
            ));
        }
    }
    match fields.get("version").and_then(|v| v.first()) {
        Some(v) if v.eq_ignore_ascii_case("STSv1") => {}
        Some(v) => report.add(Finding::error(
            "mtasts.policy.invalid",
            format!("version: {v}; only STSv1 is defined"),
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        )),
        None => report.add(Finding::error(
            "mtasts.policy.invalid",
            "the policy has no version field",
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        )),
    }
    match fields
        .get("mode")
        .and_then(|v| v.first())
        .map(|s| s.as_str())
    {
        Some("enforce") => {}
        Some("testing") => report.add(Finding::info(
            "mtasts.mode.testing",
            "mode: testing - failures are reported but mail is still delivered",
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        )),
        Some("none") => report.add(Finding::info(
            "mtasts.mode.none",
            "mode: none - MTA-STS is effectively off",
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        )),
        Some(other) => report.add(Finding::error(
            "mtasts.mode.invalid",
            format!("mode: {other}; enforce, testing or none"),
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        )),
        None => report.add(Finding::error(
            "mtasts.mode.invalid",
            "the policy has no mode field",
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        )),
    }
    if let Some(max_age) = fields
        .get("max_age")
        .and_then(|v| v.first())
        .and_then(|v| v.parse::<u64>().ok())
    {
        if !(86_400..=31_557_600).contains(&max_age) {
            report.add(Finding::warn(
                "mtasts.max_age.out-of-range",
                format!("max_age {max_age}; RFC 8461 recommends 86400 to 31557600"),
                fetched.url.clone(),
                "RFC 8461 Section 3.2",
            ));
        }
    } else {
        report.add(Finding::warn(
            "mtasts.max_age.out-of-range",
            "the policy has no numeric max_age",
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        ));
    }
    let patterns: Vec<String> = fields.get("mx").cloned().unwrap_or_default();
    let mx_answer = resolver
        .resolve(domain, RecordType::Mx)
        .unwrap_or_else(|_| Answer::empty());
    let mx_hosts: Vec<String> = mx_answer.mx().into_iter().map(|(_, host)| host).collect();
    for host in &mx_hosts {
        if !patterns.iter().any(|pattern| mx_matches(pattern, host)) {
            report.add(Finding::error(
                "mtasts.mx.uncovered",
                format!("MX host {host} is not matched by any policy mx pattern"),
                patterns.join(", "),
                "RFC 8461 Section 3.2",
            ));
        }
    }
    if patterns.is_empty() {
        report.add(Finding::error(
            "mtasts.mx.uncovered",
            "the policy has no mx pattern",
            fetched.url.clone(),
            "RFC 8461 Section 3.2",
        ));
    }
}

/// Match an MX host against an MTA-STS pattern: exact, or `*.example.com`
/// which matches exactly one label below `example.com`.
pub fn mx_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(rest) = host.strip_suffix(suffix) {
            let label = rest.trim_end_matches('.');
            return !label.is_empty() && !label.contains('.');
        }
        false
    } else {
        pattern == host
    }
}

/// Options for `mtasts generate`.
#[derive(Debug, Clone, Default)]
pub struct GenerateOptions {
    /// The domain.
    pub domain: String,
    /// The mx patterns.
    pub mx: Vec<String>,
    /// enforce, testing or none.
    pub mode: String,
    /// max_age in seconds.
    pub max_age: u64,
    /// The policy id.
    pub id: String,
}

/// The result of `mtasts generate`.
#[derive(Debug, Clone)]
pub struct Generated {
    /// The `_mta-sts` TXT value.
    pub record_value: String,
    /// The policy file content.
    pub policy: String,
    /// The two publication locations.
    pub locations: Vec<String>,
    /// The cache-control header to serve the policy with.
    pub cache_control: String,
    /// The round-trip check.
    pub report: Report,
}

/// Build the MTA-STS record and policy and round-trip them through [`check`].
pub fn generate(options: &GenerateOptions) -> Generated {
    let domain = ascii_name(&options.domain);
    let id = if options.id.is_empty() {
        "1".to_string()
    } else {
        options.id.clone()
    };
    let record_value = format!("v=STSv1; id={id}");
    let mode = if options.mode.is_empty() {
        "enforce".to_string()
    } else {
        options.mode.clone()
    };
    let max_age = if options.max_age == 0 {
        604_800
    } else {
        options.max_age
    };
    let mut policy = format!("version: STSv1\nmode: {mode}\n");
    for pattern in &options.mx {
        policy.push_str(&format!("mx: {pattern}\n"));
    }
    policy.push_str(&format!("max_age: {max_age}\n"));

    let mut resolver = StaticResolver::new();
    resolver.txt_one(&record_name(&domain), &record_value);
    resolver.txt_one(
        &format!("_smtp._tls.{domain}"),
        "v=TLSRPTv1; rua=mailto:tls@example.com",
    );
    let mut fetcher = StaticFetcher::new();
    fetcher.insert(Fetched::new(
        &policy_url(&domain),
        200,
        Some("text/plain"),
        policy.as_bytes(),
    ));
    let report = check(&domain, &resolver, &fetcher, None);
    Generated {
        record_value,
        policy,
        locations: vec![record_name(&domain), policy_url(&domain)],
        cache_control: format!("Cache-Control: max-age={max_age}"),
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

    fn policy_fetcher(body: &str) -> StaticFetcher {
        let mut fetcher = StaticFetcher::new();
        fetcher.text(&policy_url("example.com"), "text/plain", body);
        fetcher
    }

    #[test]
    fn missing_record_and_policy() {
        let report = check(
            "example.com",
            &StaticResolver::new(),
            &StaticFetcher::new(),
            None,
        );
        assert!(codes(&report).contains(&"mtasts.record.missing"));
        assert!(codes(&report).contains(&"mtasts.policy.unreachable"));
    }

    #[test]
    fn testing_mode_and_bad_max_age() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_mta-sts.example.com", "v=STSv1; id=1");
        let policy = "version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 60\n";
        let report = check("example.com", &resolver, &policy_fetcher(policy), None);
        assert!(codes(&report).contains(&"mtasts.mode.testing"));
        assert!(codes(&report).contains(&"mtasts.max_age.out-of-range"));
        assert!(codes(&report).contains(&"mtasts.tlsrpt.missing"));
    }

    #[test]
    fn mx_uncovered() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_mta-sts.example.com", "v=STSv1; id=1");
        resolver.mx(
            "example.com",
            &[(10, "mx1.example.com"), (20, "mx2.example.com")],
        );
        let policy = "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 604800\n";
        let report = check("example.com", &resolver, &policy_fetcher(policy), None);
        let finding = report
            .findings
            .iter()
            .find(|f| f.id == "mtasts.mx.uncovered")
            .unwrap();
        assert!(finding.message.contains("mx2.example.com"));
        assert_eq!(finding.severity, Severity::Error);
    }

    #[test]
    fn wildcard_mx_pattern_matches_one_label() {
        assert!(mx_matches("*.example.com", "mx1.example.com"));
        assert!(!mx_matches("*.example.com", "a.mx1.example.com"));
        assert!(mx_matches("mx.example.com", "MX.example.com."));
    }

    #[test]
    fn content_type_and_too_large() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_mta-sts.example.com", "v=STSv1; id=1");
        let mut fetcher = StaticFetcher::new();
        fetcher.insert(Fetched::new(
            &policy_url("example.com"),
            200,
            Some("text/html"),
            &vec![b'x'; 70_000],
        ));
        let report = check("example.com", &resolver, &fetcher, None);
        assert!(codes(&report).contains(&"mtasts.policy.content-type"));
        assert!(codes(&report).contains(&"mtasts.policy.too-large"));
    }

    #[test]
    fn id_unchanged_uses_state() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_mta-sts.example.com", "v=STSv1; id=7");
        let policy = "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 604800\n";
        let mut state = State::new();
        state.insert("example.com".into(), "7".into());
        let report = check(
            "example.com",
            &resolver,
            &policy_fetcher(policy),
            Some(&mut state),
        );
        assert!(codes(&report).contains(&"mtasts.id.unchanged"));
    }

    #[test]
    fn generate_round_trips_clean() {
        let generated = generate(&GenerateOptions {
            domain: "example.com".into(),
            mx: vec!["mx1.example.com".into(), "*.example.net".into()],
            mode: "enforce".into(),
            max_age: 604_800,
            id: "20261223".into(),
        });
        assert_eq!(generated.record_value, "v=STSv1; id=20261223");
        assert!(generated.policy.contains("mode: enforce"));
        assert!(generated.policy.contains("mx: *.example.net"));
        assert_eq!(generated.cache_control, "Cache-Control: max-age=604800");
        assert_eq!(generated.locations.len(), 2);
        assert_eq!(
            generated.report.errors(),
            0,
            "{:?}",
            generated.report.findings
        );
    }
}
