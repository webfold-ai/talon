//! Security-contact discovery: does a domain tell the world where to report a
//! vulnerability, and is the contact current?
//!
//! Two places are read, both public:
//!
//! * DNS at `_security.<domain>`, the `dnssecuritytxt` draft's
//!   `security_contact=`, `security_policy=` and `security_expires=`.
//! * One HTTPS fetch of `/.well-known/security.txt`, RFC 9116's `Contact`,
//!   `Expires` and `Policy`.
//!
//! The verdicts are the ones a disclosure program cares about: no contact
//! published, published but expired, a contact address that is not this
//! domain's, and a policy that points at the file itself instead of the policy
//! page. The reference implementation this check follows is the disclosure
//! template's own `security_contact_check.py`.

use serde_json::json;
use talon_mail_core::{Fetcher, Finding, RecordType, Report, Resolver};

/// The `_security` TXT fields (the dnssecuritytxt draft).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsSecurityTxt {
    /// `security_contact=` values.
    pub contacts: Vec<String>,
    /// `security_policy=` values.
    pub policies: Vec<String>,
    /// `security_expires=` values.
    pub expires: Vec<String>,
}

impl DnsSecurityTxt {
    /// True when the record carried any of the three fields.
    pub fn any(&self) -> bool {
        !self.contacts.is_empty() || !self.policies.is_empty() || !self.expires.is_empty()
    }
}

/// The `security.txt` fields (RFC 9116).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityTxt {
    /// `Contact` values.
    pub contacts: Vec<String>,
    /// `Expires` values.
    pub expires: Vec<String>,
    /// `Policy` values.
    pub policies: Vec<String>,
}

/// Parse the `_security` TXT strings into the draft's fields.
pub fn parse_dns_security_txt(records: &[String]) -> DnsSecurityTxt {
    let mut out = DnsSecurityTxt::default();
    for record in records {
        for line in record.lines() {
            let line = line.trim();
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().to_string();
            match key.trim().to_ascii_lowercase().as_str() {
                "security_contact" => out.contacts.push(value),
                "security_policy" => out.policies.push(value),
                "security_expires" => out.expires.push(value),
                _ => {}
            }
        }
    }
    out
}

/// Parse an RFC 9116 `security.txt` body.
pub fn parse_security_txt(text: &str) -> SecurityTxt {
    let mut out = SecurityTxt::default();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().to_string();
        match key.trim().to_ascii_lowercase().as_str() {
            "contact" => out.contacts.push(value),
            "expires" => out.expires.push(value),
            "policy" => out.policies.push(value),
            _ => {}
        }
    }
    out
}

/// `current`, `expired`, `absent` or `unparseable` for an RFC 3339 timestamp.
pub fn expiry_state(value: Option<&str>, now: i64) -> &'static str {
    let Some(value) = value else {
        return "absent";
    };
    match parse_rfc3339(value) {
        Some(at) if at <= now => "expired",
        Some(_) => "current",
        None => "unparseable",
    }
}

/// Parse an RFC 3339 timestamp to unix seconds.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, time) = text.split_once(['T', 't', ' '])?;
    let mut date = date.split('-');
    let year: i64 = date.next()?.parse().ok()?;
    let month: i64 = date.next()?.parse().ok()?;
    let day: i64 = date.next()?.parse().ok()?;
    let mut time_part = time;
    let mut offset = 0i64;
    if let Some(stripped) = time_part
        .strip_suffix('Z')
        .or_else(|| time_part.strip_suffix('z'))
    {
        time_part = stripped;
    } else if let Some(index) = time_part.rfind(['+', '-']) {
        let sign = if &time_part[index..=index] == "-" {
            -1
        } else {
            1
        };
        let offset_text = &time_part[index + 1..];
        let (hours, minutes) = offset_text.split_once(':').unwrap_or((offset_text, "0"));
        offset = sign * (hours.parse::<i64>().ok()? * 3600 + minutes.parse::<i64>().ok()? * 60);
        time_part = &time_part[..index];
    }
    let mut clock = time_part.split(':');
    let hour: i64 = clock.next()?.parse().ok()?;
    let minute: i64 = clock.next()?.parse().ok()?;
    let second_text = clock.next().unwrap_or("0");
    let second: i64 = second_text.split('.').next()?.parse().ok()?;
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset)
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

fn contact_domain(contact: &str) -> Option<String> {
    let at = contact.find('@')?;
    let rest = &contact[at + 1..];
    let domain: String = rest
        .chars()
        .take_while(|c| !matches!(c, ',' | ' ' | ';' | '>'))
        .collect();
    (!domain.is_empty()).then_some(domain.to_ascii_lowercase())
}

fn is_this_domain(contact_domain: &str, domain: &str) -> bool {
    contact_domain == domain
        || contact_domain.ends_with(&format!(".{domain}"))
        || domain.ends_with(&format!(".{contact_domain}"))
}

/// Check the security contact of `domain` and return the findings.
///
/// `now` is unix seconds, so the expiry verdict is a fixture in tests.
pub fn check_security_contact(
    domain: &str,
    resolver: &dyn Resolver,
    fetcher: &dyn Fetcher,
    now: i64,
) -> Report {
    let domain = talon_mail_core::domain::ascii_name(domain);
    let mut report = Report::new(domain.clone());

    let dns = resolver
        .resolve(&format!("_security.{domain}"), RecordType::Txt)
        .map(|answer| parse_dns_security_txt(&answer.txt()))
        .unwrap_or_default();
    let dns = dns.any().then_some(dns);

    let url = format!("https://{domain}/.well-known/security.txt");
    let fetched = fetcher.get(&url).ok();
    let file = fetched
        .as_ref()
        .filter(|f| f.is_success())
        .map(|f| parse_security_txt(&f.text()))
        .filter(|f| !f.contacts.is_empty() || !f.expires.is_empty() || !f.policies.is_empty());

    let mut problems: Vec<String> = Vec::new();

    if let Some(dns) = &dns {
        if dns.contacts.is_empty() {
            problems.push("the _security record carries no security_contact".into());
            report.add(Finding::warn(
                "security-contact.dns.no-contact",
                "the _security DNS record carries no security_contact",
                dns.policies.join(", "),
                "dnssecuritytxt draft, security_contact=",
            ));
        }
        if dns.expires.len() > 1 {
            problems.push("the _security record carries more than one security_expires".into());
        }
        match expiry_state(dns.expires.first().map(String::as_str), now) {
            "expired" => {
                problems.push("the _security record's security_expires has passed".into());
                report.add(Finding::warn(
                    "security-contact.expired",
                    "the _security DNS record's security_expires has passed: a stale contact is no contact",
                    dns.expires.first().cloned().unwrap_or_default(),
                    "dnssecuritytxt draft, security_expires=",
                ));
            }
            "absent" | "unparseable" => {
                problems.push(
                    "the _security record's security_expires is missing or unparseable".into(),
                );
            }
            _ => {}
        }
    }

    match fetched.as_ref() {
        None => problems.push(format!("the security.txt at {url} could not be fetched")),
        Some(fetched) if !fetched.is_success() => {
            problems.push(format!("no security.txt at {url} ({})", fetched.status))
        }
        Some(fetched) => {
            if let Some(content_type) = fetched.content_type.as_deref() {
                if !content_type.starts_with("text/plain") {
                    problems.push(format!("the security.txt was served as {content_type}"));
                }
            }
        }
    }

    if let Some(file) = &file {
        if file.contacts.is_empty() {
            problems.push("the security.txt has no Contact field".into());
            report.add(Finding::warn(
                "security-contact.file.no-contact",
                "the security.txt has no Contact field (RFC 9116 requires it)",
                url.clone(),
                "RFC 9116 Section 2.5.1",
            ));
        }
        match expiry_state(file.expires.first().map(String::as_str), now) {
            "expired" => {
                problems.push("the security.txt's Expires has passed".into());
                report.add(Finding::warn(
                    "security-contact.expired",
                    "the security.txt's Expires has passed: RFC 9116 says a stale file should not be used",
                    file.expires.first().cloned().unwrap_or_default(),
                    "RFC 9116 Section 2.5.5",
                ));
            }
            "absent" => {
                problems.push("the security.txt has no Expires field".into());
                report.add(Finding::warn(
                    "security-contact.file.no-expires",
                    "the security.txt has no Expires field (RFC 9116 requires it)",
                    url.clone(),
                    "RFC 9116 Section 2.5.5",
                ));
            }
            _ => {}
        }
        if file.policies.is_empty() {
            problems.push("the security.txt has no Policy field".into());
        }
        for policy in &file.policies {
            let trimmed = policy.trim_end_matches('/');
            if trimmed.ends_with("/.well-known/security.txt") || trimmed.ends_with("/security.txt")
            {
                problems.push("the Policy field points at the security.txt itself".into());
                report.add(Finding::warn(
                    "security-contact.policy-self",
                    "the Policy field points at the security.txt file itself: a reporter needs the policy page",
                    policy.clone(),
                    "RFC 9116 Section 2.5.8",
                ));
            }
        }
        for contact in &file.contacts {
            if let Some(contact_domain) = contact_domain(contact) {
                if !is_this_domain(&contact_domain, &domain) {
                    problems.push(format!(
                        "a Contact address points at {contact_domain}, not {domain}"
                    ));
                    report.add(Finding::info(
                        "security-contact.foreign",
                        format!("a Contact address points at {contact_domain}, not {domain}"),
                        contact.clone(),
                        "RFC 9116 Section 2.5.1",
                    ));
                }
            }
        }
    }

    let published = dns.as_ref().is_some_and(|d| !d.contacts.is_empty())
        || file.as_ref().is_some_and(|f| !f.contacts.is_empty());
    if !published {
        report.add(Finding::warn(
            "security-contact.missing",
            "no security contact is published (no _security DNS record and no security.txt)",
            format!("{domain}: _security TXT none; {url} none"),
            "RFC 9116 Section 2; dnssecuritytxt draft",
        ));
    } else if problems.is_empty() {
        report.add(Finding::info(
            "security-contact.published",
            "a current security contact is published",
            url.clone(),
            "RFC 9116 Section 2",
        ));
    }

    report.facts = json!({
        "domain": domain,
        "dns": dns.as_ref().map(|d| json!({
            "contacts": d.contacts, "policies": d.policies, "expires": d.expires
        })),
        "file": file.as_ref().map(|f| json!({
            "contacts": f.contacts, "policies": f.policies, "expires": f.expires
        })),
        "verdict": if published && problems.is_empty() { "published" }
                   else if published { "published-with-problems" }
                   else { "not-published" },
        "problems": problems,
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use talon_mail_core::{Fetched, StaticFetcher, StaticResolver};

    const NOW: i64 = 1_798_000_000; // 2026-12-23, before the 2027 fixtures

    fn resolver(txt: &[&str]) -> StaticResolver {
        let mut resolver = StaticResolver::new();
        // One answer holding every record: `txt_one` replaces rather than appends.
        let records: Vec<&[&str]> = txt.iter().map(std::slice::from_ref).collect();
        resolver.txt("_security.example.com", &records);
        resolver
    }

    fn fetcher(body: Option<&str>) -> StaticFetcher {
        let mut fetcher = StaticFetcher::new();
        if let Some(body) = body {
            fetcher.text(
                "https://example.com/.well-known/security.txt",
                "text/plain",
                body,
            );
        }
        fetcher
    }

    #[test]
    fn the_rfc3339_parser_reads_z_and_offsets() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(parse_rfc3339("2026-12-23T10:00:00Z"), Some(1_798_020_000));
        assert_eq!(parse_rfc3339("not a date"), None);
    }

    #[test]
    fn nothing_published_is_the_missing_verdict() {
        let report = check_security_contact(
            "example.com",
            &StaticResolver::new(),
            &StaticFetcher::new(),
            NOW,
        );
        assert!(report.with_code("security-contact.missing").count() == 1);
        assert_eq!(report.facts["verdict"], "not-published");
    }

    #[test]
    fn a_current_dns_contact_is_published() {
        let resolver = resolver(&[
            "security_contact=mailto:security@example.com",
            "security_expires=2027-12-23T00:00:00Z",
        ]);
        let report = check_security_contact("example.com", &resolver, &fetcher(None), NOW);
        assert_eq!(report.with_code("security-contact.missing").count(), 0);
        assert_eq!(report.with_code("security-contact.expired").count(), 0);
    }

    #[test]
    fn an_expired_contact_is_a_finding() {
        let resolver = resolver(&[
            "security_contact=mailto:security@example.com",
            "security_expires=2020-01-01T00:00:00Z",
        ]);
        let report = check_security_contact("example.com", &resolver, &fetcher(None), NOW);
        assert_eq!(report.with_code("security-contact.expired").count(), 1);
    }

    #[test]
    fn a_file_contact_with_a_foreign_address_and_a_self_policy() {
        let body = "Contact: mailto:security@other.example\nExpires: 2027-01-01T00:00:00Z\nPolicy: https://example.com/.well-known/security.txt\n";
        let report = check_security_contact(
            "example.com",
            &StaticResolver::new(),
            &fetcher(Some(body)),
            NOW,
        );
        assert_eq!(report.with_code("security-contact.foreign").count(), 1);
        assert_eq!(report.with_code("security-contact.policy-self").count(), 1);
        assert_eq!(report.facts["verdict"], "published-with-problems");
    }

    #[test]
    fn an_expired_file_is_a_finding() {
        let body = "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n";
        let report = check_security_contact(
            "example.com",
            &StaticResolver::new(),
            &fetcher(Some(body)),
            NOW,
        );
        assert_eq!(report.with_code("security-contact.expired").count(), 1);
    }

    #[test]
    fn a_non_plain_content_type_is_reported() {
        let mut f = StaticFetcher::new();
        f.insert(Fetched::new(
            "https://example.com/.well-known/security.txt",
            200,
            Some("text/html"),
            b"Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n",
        ));
        let report = check_security_contact("example.com", &StaticResolver::new(), &f, NOW);
        let problems = report.facts["problems"].as_array().unwrap();
        assert!(problems
            .iter()
            .any(|p| p.as_str().unwrap().contains("text/html")));
    }

    #[test]
    fn the_dns_fields_parse() {
        let parsed = parse_dns_security_txt(&[
            "security_contact=mailto:a@example.com".into(),
            "security_policy=https://example.com/policy".into(),
            "security_expires=2027-01-01T00:00:00Z".into(),
        ]);
        assert!(parsed.any());
        assert_eq!(parsed.contacts.len(), 1);
        assert_eq!(parsed.policies.len(), 1);
        assert_eq!(parsed.expires.len(), 1);
    }
}
