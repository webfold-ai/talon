//! SMTP TLS Reporting (TLS-RPT) record checker (RFC 8460 Section 3).

use serde_json::json;
use talon_mail_core::domain::ascii_name;
use talon_mail_core::util::split_uris;
use talon_mail_core::{Answer, Fetcher, Finding, RecordType, Report, Resolver, TagList};

/// The TXT name of the TLS-RPT record.
pub fn record_name(domain: &str) -> String {
    format!("_smtp._tls.{}", ascii_name(domain))
}

fn tlsrpt_records(answer: &Answer) -> Vec<String> {
    answer
        .txt()
        .into_iter()
        .filter(|s| s.trim_start().to_ascii_uppercase().starts_with("V=TLSRPT"))
        .collect()
}

/// Check TLS-RPT for `domain`.
pub fn check(domain: &str, resolver: &dyn Resolver, fetcher: &dyn Fetcher) -> Report {
    let domain = ascii_name(domain);
    let mut report = Report::new(domain.clone());
    let name = record_name(&domain);
    let answer = resolver
        .resolve(&name, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let records = tlsrpt_records(&answer);
    if records.is_empty() {
        report.add(Finding::warn(
            "tlsrpt.record.missing",
            format!("no TLS-RPT record at {name}: TLS failures are not reported"),
            format!("{name} TXT: none"),
            "RFC 8460 Section 3",
        ));
    } else {
        let raw = &records[0];
        let tags = TagList::parse(raw);
        if let Some(version) = tags.version() {
            if !version.eq_ignore_ascii_case("TLSRPTv1") {
                report.add(Finding::error(
                    "tlsrpt.v.invalid",
                    format!("v={version}; only v=TLSRPTv1 is defined"),
                    raw.clone(),
                    "RFC 8460 Section 3",
                ));
            }
        }
        match tags.get("rua") {
            None => report.add(Finding::error(
                "tlsrpt.rua.missing",
                "no rua= reporting URI: the record reports nothing",
                raw.clone(),
                "RFC 8460 Section 3",
            )),
            Some(rua) => {
                for uri in split_uris(rua) {
                    let valid = uri.starts_with("mailto:") || uri.starts_with("https://");
                    if !valid {
                        report.add(Finding::warn(
                            "tlsrpt.rua.invalid",
                            format!("{uri} is neither a mailto: nor an https: URI"),
                            raw.clone(),
                            "RFC 8460 Section 3",
                        ));
                    } else if uri.starts_with("https://") {
                        match fetcher.head(&uri) {
                            Ok(status) if status < 400 => {}
                            Ok(status) => report.add(Finding::warn(
                                "tlsrpt.rua.https-unreachable",
                                format!("HEAD {uri} answered {status}"),
                                raw.clone(),
                                "RFC 8460 Section 3",
                            )),
                            Err(err) => report.add(Finding::warn(
                                "tlsrpt.rua.https-unreachable",
                                format!("HEAD {uri} failed: {err}"),
                                raw.clone(),
                                "RFC 8460 Section 3",
                            )),
                        }
                    }
                }
            }
        }
    }

    let mtasts = resolver
        .resolve(&format!("_mta-sts.{domain}"), RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    if !mtasts
        .txt()
        .iter()
        .any(|t| t.trim_start().to_ascii_uppercase().starts_with("V=STSV1"))
    {
        report.add(Finding::warn(
            "tlsrpt.mtasts.missing",
            "no MTA-STS record: TLS-RPT reports have no policy to report against",
            format!("_mta-sts.{domain} TXT: none"),
            "RFC 8461 Section 3",
        ));
    }

    report.facts = json!({
        "record_name": name,
        "records": records.len(),
        "raw": records.first(),
        "grade": report.grade().as_str(),
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use talon_mail_core::{StaticFetcher, StaticResolver};

    fn codes(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn missing_record_and_mtasts() {
        let report = check("example.com", &StaticResolver::new(), &StaticFetcher::new());
        assert!(codes(&report).contains(&"tlsrpt.record.missing"));
        assert!(codes(&report).contains(&"tlsrpt.mtasts.missing"));
    }

    #[test]
    fn missing_rua_is_an_error() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_smtp._tls.example.com", "v=TLSRPTv1");
        resolver.txt_one("_mta-sts.example.com", "v=STSv1; id=1");
        let report = check("example.com", &resolver, &StaticFetcher::new());
        assert!(codes(&report).contains(&"tlsrpt.rua.missing"));
        assert!(!codes(&report).contains(&"tlsrpt.mtasts.missing"));
    }

    #[test]
    fn invalid_rua_scheme() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_smtp._tls.example.com",
            "v=TLSRPTv1; rua=ftp://reports.example.com/",
        );
        let report = check("example.com", &resolver, &StaticFetcher::new());
        assert!(codes(&report).contains(&"tlsrpt.rua.invalid"));
    }

    #[test]
    fn https_rua_reachability() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_smtp._tls.example.com",
            "v=TLSRPTv1; rua=https://reports.example.com/tls",
        );
        let mut fetcher = StaticFetcher::new();
        fetcher.status("https://reports.example.com/tls", 200);
        let report = check("example.com", &resolver, &fetcher);
        assert!(!codes(&report).contains(&"tlsrpt.rua.https-unreachable"));
        let report = check("example.com", &resolver, &StaticFetcher::new());
        assert!(codes(&report).contains(&"tlsrpt.rua.https-unreachable"));
    }

    #[test]
    fn bad_version() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_smtp._tls.example.com",
            "v=TLSRPTv2; rua=mailto:x@example.com",
        );
        let report = check("example.com", &resolver, &StaticFetcher::new());
        assert!(codes(&report).contains(&"tlsrpt.v.invalid"));
    }
}
