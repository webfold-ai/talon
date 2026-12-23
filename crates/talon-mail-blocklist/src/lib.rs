//! DNSBL / URIBL checker with per-zone metadata.
//!
//! The zone table records, per zone: kind, return codes and their meanings,
//! whether registration or a key is required, the test point and the removal
//! or lookup URL. Queries run sequentially with the resolver's timeout, at
//! most one query per zone per run. A Spamhaus answer of `127.0.1.2` means
//! "you queried from a public or open resolver" and is reported as
//! `blocklist.refused`, never as a listing.

use serde_json::json;
use std::net::IpAddr;
use talon_mail_core::domain::ascii_name;
use talon_mail_core::{Finding, RecordType, Report, Resolver};

/// What a zone lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneKind {
    /// IPv4 and IPv6 addresses.
    Ip,
    /// Domains (URIBL / domain blocklists).
    Domain,
    /// Bogons (unallocated or reserved address space); reported separately.
    Bogon,
}

/// One blocklist zone and its metadata.
#[derive(Debug, Clone, Copy)]
pub struct Zone {
    /// The zone name.
    pub name: &'static str,
    /// What it lists.
    pub kind: ZoneKind,
    /// Known return codes as (full answer address, meaning).
    pub codes: &'static [(&'static str, &'static str)],
    /// The default meaning of an answer not in `codes`.
    pub default_meaning: &'static str,
    /// Whether registration or a key is required to query.
    pub registration: &'static str,
    /// The documented test point.
    pub test_point: &'static str,
    /// The removal or lookup URL.
    pub lookup_url: &'static str,
    /// True when the zone is documented to refuse queries from public
    /// resolvers.
    pub refuses_public_resolvers: bool,
}

const LISTED: &str = "listed";

/// The curated zone table. The metadata was assembled from each zone's
/// published pages on 2026-12-23; the live receipt records which answered.
pub const ZONES: &[Zone] = &[
    Zone {
        name: "zen.spamhaus.org",
        kind: ZoneKind::Ip,
        codes: &[
            ("127.0.1.2", "query refused: public or open resolver"),
            ("127.0.1.3", "query refused: lookup key blocked"),
            (
                "127.255.255.252",
                "query refused: see the Spamhaus error page",
            ),
            (
                "127.255.255.254",
                "query refused: public resolver or over quota",
            ),
            ("127.0.0.2", "listed: SBL"),
            ("127.0.0.3", "listed: SBL"),
            ("127.0.0.4", "listed: XBL"),
            ("127.0.0.9", "listed: SBL DROP"),
            ("127.0.0.10", "listed: PBL"),
            ("127.0.0.11", "listed: PBL"),
        ],
        default_meaning: LISTED,
        registration: "free for low volume; data query key for high volume",
        test_point: "127.0.0.2.zen.spamhaus.org",
        lookup_url: "https://check.spamhaus.org/",
        refuses_public_resolvers: true,
    },
    Zone {
        name: "b.barracudacentral.org",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "registration required",
        test_point: "127.0.0.2.b.barracudacentral.org",
        lookup_url: "https://www.barracudacentral.org/rbl/removal-request",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "bl.spamcop.net",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.bl.spamcop.net",
        lookup_url: "https://www.spamcop.net/bl.shtml",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "psbl.surriel.com",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.psbl.surriel.com",
        lookup_url: "https://psbl.surriel.com/",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "cbl.abuseat.org",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.cbl.abuseat.org",
        lookup_url: "https://www.abuseat.org/lookup.cgi",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "dnsbl-1.uceprotect.net",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none for level 1",
        test_point: "127.0.0.2.dnsbl-1.uceprotect.net",
        lookup_url: "https://www.uceprotect.net/en/rblcheck.php",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "ips.backscatterer.org",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.ips.backscatterer.org",
        lookup_url: "https://www.backscatterer.org/?target=lookup",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "bl.mailspike.net",
        kind: ZoneKind::Ip,
        codes: &[
            ("127.0.0.10", "listed: low reputation"),
            ("127.0.0.11", "listed: spam"),
        ],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.bl.mailspike.net",
        lookup_url: "https://mailspike.io/",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "hostkarma.junkemailfilter.com",
        kind: ZoneKind::Ip,
        codes: &[
            ("127.0.0.1", "white: good reputation"),
            ("127.0.0.2", "listed: spam"),
            ("127.0.0.3", "yellow: questionable"),
            ("127.0.0.4", "brown: bulk mail"),
            ("127.0.0.5", "black: spam"),
        ],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.hostkarma.junkemailfilter.com",
        lookup_url: "http://ipadmin.junkemailfilter.com/",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "all.s5h.net",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.all.s5h.net",
        lookup_url: "https://www.s5h.net/",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "rbl.interserver.net",
        kind: ZoneKind::Ip,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none",
        test_point: "127.0.0.2.rbl.interserver.net",
        lookup_url: "https://www.interserver.net/rbl/",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "fullbogons.cymru.com",
        kind: ZoneKind::Bogon,
        codes: &[("127.0.0.2", "bogon: unallocated or reserved address space")],
        default_meaning: "bogon",
        registration: "none",
        test_point: "0.0.0.0.0.<reversed address>.fullbogons.cymru.com (see Team Cymru docs)",
        lookup_url: "https://team-cymru.com/community-services/bogon-reference/",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "multi.uribl.com",
        kind: ZoneKind::Domain,
        codes: &[
            ("127.0.0.2", "listed: URIBL"),
            ("127.0.0.14", "listed: URIBL"),
        ],
        default_meaning: LISTED,
        registration: "none for low volume",
        test_point: "test.multi.uribl.com",
        lookup_url: "https://uribl.com/lookup.shtml",
        refuses_public_resolvers: true,
    },
    Zone {
        name: "multi.surbl.org",
        kind: ZoneKind::Domain,
        codes: &[
            ("127.0.0.2", "listed: SURBL"),
            ("127.0.0.4", "listed: SURBL"),
        ],
        default_meaning: LISTED,
        registration: "none",
        test_point: "test.multi.surbl.org",
        lookup_url: "https://www.surbl.org/surbl-analysis",
        refuses_public_resolvers: false,
    },
    Zone {
        name: "dbl.spamhaus.org",
        kind: ZoneKind::Domain,
        codes: &[
            ("127.0.1.2", "query refused: public or open resolver"),
            ("127.0.1.4", LISTED),
        ],
        default_meaning: LISTED,
        registration: "free for low volume; data query key for high volume",
        test_point: "example.com.dbl.spamhaus.org",
        lookup_url: "https://check.spamhaus.org/",
        refuses_public_resolvers: true,
    },
    Zone {
        name: "url.rbl.s5h.net",
        kind: ZoneKind::Domain,
        codes: &[("127.0.0.2", LISTED)],
        default_meaning: LISTED,
        registration: "none",
        test_point: "test.url.rbl.s5h.net",
        lookup_url: "https://www.s5h.net/",
        refuses_public_resolvers: false,
    },
];

/// The parsed query target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// An IPv4 or IPv6 address.
    Ip(IpAddr),
    /// A domain.
    Domain(String),
}

/// Parse `target` as an IP address or a domain.
pub fn classify(target: &str) -> Result<Target, String> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(Target::Ip(ip));
    }
    let domain = ascii_name(target);
    if domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') {
        Ok(Target::Domain(domain))
    } else {
        Err(format!("{target:?} is neither an IP address nor a domain"))
    }
}

/// The reversed label form of an address, without the arpa suffix.
pub fn reversed_labels(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4
            .octets()
            .iter()
            .rev()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join("."),
        IpAddr::V6(v6) => {
            let mut labels = Vec::with_capacity(32);
            for octet in v6.octets().iter().rev() {
                labels.push(format!("{:x}", octet & 0x0f));
                labels.push(format!("{:x}", octet >> 4));
            }
            labels.join(".")
        }
    }
}

/// The query name for `target` in `zone`, or `None` when the zone's kind does
/// not apply.
pub fn query_name(target: &Target, zone: &Zone) -> Option<String> {
    match (target, zone.kind) {
        (Target::Ip(ip), ZoneKind::Ip | ZoneKind::Bogon) => {
            Some(format!("{}.{}", reversed_labels(*ip), zone.name))
        }
        (Target::Domain(domain), ZoneKind::Domain) => Some(format!("{domain}.{}", zone.name)),
        _ => None,
    }
}

/// One zone's answer.
#[derive(Debug, Clone)]
pub struct ZoneAnswer {
    /// The zone.
    pub zone: &'static str,
    /// The query name.
    pub query: String,
    /// The answer addresses.
    pub addresses: Vec<String>,
    /// The meaning of the first answer.
    pub meaning: Option<String>,
    /// The lookup URL.
    pub lookup_url: &'static str,
    /// True when the query errored.
    pub error: bool,
    /// True when the answer is a public-resolver refusal.
    pub refused: bool,
}

fn meaning_for(zone: &Zone, address: &str) -> String {
    zone.codes
        .iter()
        .find(|(code, _)| *code == address)
        .map(|(_, meaning)| meaning.to_string())
        .unwrap_or_else(|| zone.default_meaning.to_string())
}

/// Query every applicable zone once and return the answers.
pub fn query_all(target: &Target, resolver: &dyn Resolver) -> Vec<ZoneAnswer> {
    let mut out = Vec::new();
    for zone in ZONES {
        let Some(query) = query_name(target, zone) else {
            continue;
        };
        match resolver.resolve(&query, RecordType::A) {
            Ok(answer) => {
                let addresses: Vec<String> = answer.a().iter().map(|ip| ip.to_string()).collect();
                // Spamhaus (and the zones that document it) answer errors
                // under 127.0.1.0/24 and 127.255.255.0/24; neither is a
                // listing. Only zones that document the refusal range are
                // read that way: another zone's 127.0.1.x is reported by its
                // own codes.
                let refusal = if zone.refuses_public_resolvers {
                    addresses.iter().find(|address| {
                        address.starts_with("127.0.1.") || address.starts_with("127.255.255.")
                    })
                } else {
                    None
                };
                let refused = refusal.is_some();
                let meaning = refusal
                    .map(|address| meaning_for(zone, address))
                    .or_else(|| addresses.first().map(|address| meaning_for(zone, address)));
                out.push(ZoneAnswer {
                    zone: zone.name,
                    query,
                    addresses,
                    meaning,
                    lookup_url: zone.lookup_url,
                    error: false,
                    refused,
                });
            }
            Err(_) => out.push(ZoneAnswer {
                zone: zone.name,
                query,
                addresses: Vec::new(),
                meaning: None,
                lookup_url: zone.lookup_url,
                error: true,
                refused: false,
            }),
        }
    }
    out
}

fn fcrdns(ip: IpAddr, resolver: &dyn Resolver) -> (Option<String>, bool) {
    let reverse = format!("{}.in-addr.arpa", reversed_labels(ip));
    let ptr = resolver
        .resolve(&reverse, RecordType::Ptr)
        .map(|answer| answer.ptr().into_iter().next())
        .unwrap_or(None);
    let Some(name) = ptr.clone() else {
        return (None, false);
    };
    let forward = resolver
        .resolve(&name, RecordType::A)
        .map(|answer| answer.a())
        .unwrap_or_default();
    let matches = match ip {
        IpAddr::V4(v4) => forward.contains(&v4),
        IpAddr::V6(_) => false,
    };
    (ptr, matches)
}

/// Check `target` against the zone table.
pub fn check(target: &str, resolver: &dyn Resolver) -> Report {
    let mut report = Report::new(target.to_string());
    let parsed = match classify(target) {
        Ok(parsed) => parsed,
        Err(err) => {
            report.add(Finding::error(
                "blocklist.target.invalid",
                err,
                target.to_string(),
                "blocklist: an IPv4, IPv6 or domain",
            ));
            return report;
        }
    };
    let answers = query_all(&parsed, resolver);
    let mut listed = 0;
    let mut refused = 0;
    let mut errors = 0;
    let mut bogon = false;
    for answer in &answers {
        if answer.error {
            errors += 1;
            report.add(Finding::warn(
                "blocklist.timeout",
                format!("{} did not answer", answer.zone),
                answer.query.clone(),
                "DNSBL query",
            ));
            continue;
        }
        if answer.addresses.is_empty() {
            continue;
        }
        let zone = ZONES.iter().find(|z| z.name == answer.zone).unwrap();
        if zone.kind == ZoneKind::Bogon {
            bogon = true;
            report.add(Finding::warn(
                "blocklist.bogon",
                format!(
                    "{} is a bogon (reported separately from a listing)",
                    answer.query
                ),
                answer.addresses.join(", "),
                "Team Cymru bogon reference",
            ));
            continue;
        }
        if answer.refused {
            refused += 1;
            report.add(Finding::warn(
                "blocklist.refused",
                format!(
                    "{} refused the query (public/open resolver): not a listing",
                    answer.zone
                ),
                format!("{} -> {}", answer.query, answer.addresses.join(", ")),
                "the zone's query policy",
            ));
            continue;
        }
        listed += 1;
        report.add(Finding::error(
            "blocklist.listed",
            format!(
                "{} answers {} ({})",
                answer.zone,
                answer.addresses.join(", "),
                answer.meaning.clone().unwrap_or_default()
            ),
            format!("{} -> {}", answer.query, answer.addresses.join(", ")),
            answer.lookup_url,
        ));
    }
    let fcrdns = match parsed {
        Target::Ip(ip) => {
            let (ptr, matches) = fcrdns(ip, resolver);
            if ptr.is_none() {
                report.add(Finding::info(
                    "blocklist.fcrdns.missing",
                    "no PTR for the address: forward-confirmed reverse DNS is missing",
                    ip.to_string(),
                    "RFC 1912 Section 2.1",
                ));
                json!({"ptr": null, "forward_matches": false})
            } else if !matches {
                report.add(Finding::info(
                    "blocklist.fcrdns.missing",
                    "the PTR does not resolve back to the address",
                    ptr.clone().unwrap_or_default(),
                    "RFC 1912 Section 2.1",
                ));
                json!({"ptr": ptr, "forward_matches": false})
            } else {
                json!({"ptr": ptr, "forward_matches": true})
            }
        }
        Target::Domain(_) => json!(null),
    };
    report.facts = json!({
        "target": target,
        "kind": match parsed { Target::Ip(_) => "ip", Target::Domain(_) => "domain" },
        "zones_queried": answers.len(),
        "listed": listed,
        "refused": refused,
        "errors": errors,
        "bogon": bogon,
        "fcrdns": fcrdns,
        "answers": answers.iter().map(|a| json!({
            "zone": a.zone,
            "query": a.query,
            "addresses": a.addresses,
            "meaning": a.meaning,
            "error": a.error,
            "refused": a.refused,
        })).collect::<Vec<_>>(),
        "grade": report.grade().as_str(),
    });
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use talon_mail_core::{Answer, ResolveError, StaticResolver};

    fn codes(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn classify_targets() {
        assert_eq!(
            classify("192.0.2.1").unwrap(),
            Target::Ip("192.0.2.1".parse().unwrap())
        );
        assert_eq!(
            classify("Example.COM").unwrap(),
            Target::Domain("example.com".into())
        );
        assert!(classify("not a domain").is_err());
    }

    #[test]
    fn ipv4_and_ipv6_query_names() {
        let zone = ZONES.iter().find(|z| z.name == "zen.spamhaus.org").unwrap();
        assert_eq!(
            query_name(&Target::Ip("192.0.2.1".parse().unwrap()), zone).unwrap(),
            "1.2.0.192.zen.spamhaus.org"
        );
        let name = query_name(&Target::Ip("2001:db8::1".parse().unwrap()), zone).unwrap();
        let labels: Vec<&str> = name
            .trim_end_matches(".zen.spamhaus.org")
            .split('.')
            .collect();
        assert_eq!(labels.len(), 32);
        assert_eq!(labels[0], "1");
    }

    #[test]
    fn domain_zones_only_for_domains() {
        let uribl = ZONES.iter().find(|z| z.name == "multi.uribl.com").unwrap();
        assert!(query_name(&Target::Ip("192.0.2.1".parse().unwrap()), uribl).is_none());
        assert_eq!(
            query_name(&Target::Domain("example.com".into()), uribl).unwrap(),
            "example.com.multi.uribl.com"
        );
    }

    #[test]
    fn test_points_end_with_their_zone() {
        for zone in ZONES {
            if zone.test_point.contains("127.0.0.2") || zone.test_point.contains("test.") {
                assert!(
                    zone.test_point.ends_with(zone.name),
                    "{} does not end with {}",
                    zone.test_point,
                    zone.name
                );
            }
        }
    }

    #[test]
    fn listed_and_refused_are_distinct() {
        let mut resolver = StaticResolver::new();
        resolver.a("1.2.0.192.zen.spamhaus.org", &["127.0.0.2"]);
        let report = check("192.0.2.1", &resolver);
        assert!(codes(&report).contains(&"blocklist.listed"));
        assert_eq!(report.facts["listed"], 1);
        assert_eq!(report.facts["refused"], 0);

        let mut resolver = StaticResolver::new();
        resolver.a("1.2.0.192.zen.spamhaus.org", &["127.0.1.2"]);
        let report = check("192.0.2.1", &resolver);
        assert!(codes(&report).contains(&"blocklist.refused"));
        assert!(!codes(&report).contains(&"blocklist.listed"));
        assert_eq!(report.facts["refused"], 1);
    }

    #[test]
    fn refusal_range_only_for_zones_that_document_it() {
        // hostkarma does not document a refusal range: its 127.0.1.x answers
        // are reported by their codes, not as a refusal.
        let mut resolver = StaticResolver::new();
        resolver.a("1.2.0.192.hostkarma.junkemailfilter.com", &["127.0.1.2"]);
        let report = check("192.0.2.1", &resolver);
        assert!(!codes(&report).contains(&"blocklist.refused"));
        assert_eq!(report.facts["refused"], 0);
    }

    #[test]
    fn clean_address_is_not_listed() {
        let mut resolver = StaticResolver::new();
        resolver.nxdomain("127.0.0.2");
        let report = check("192.0.2.1", &resolver);
        assert!(!codes(&report).contains(&"blocklist.listed"));
        assert!(codes(&report).contains(&"blocklist.fcrdns.missing"));
    }

    #[test]
    fn timeouts_are_warnings() {
        struct TimeoutResolver;
        impl Resolver for TimeoutResolver {
            fn resolve(&self, _: &str, _: RecordType) -> Result<Answer, ResolveError> {
                Err(ResolveError::Timeout)
            }
        }
        let report = check("192.0.2.1", &TimeoutResolver);
        assert!(codes(&report).contains(&"blocklist.timeout"));
        assert_eq!(
            report.facts["errors"].as_u64().unwrap(),
            ZONES.iter().filter(|z| z.kind != ZoneKind::Domain).count() as u64
        );
    }

    #[test]
    fn fcrdns_forward_confirmation() {
        let mut resolver = StaticResolver::new();
        resolver.ptr("1.2.0.192.in-addr.arpa", &["mail.example.com"]);
        resolver.a("mail.example.com", &["192.0.2.1"]);
        let (ptr, matches) = fcrdns("192.0.2.1".parse().unwrap(), &resolver);
        assert_eq!(ptr.as_deref(), Some("mail.example.com"));
        assert!(matches);
        let (_, matches) = fcrdns("192.0.2.2".parse().unwrap(), &resolver);
        assert!(!matches);
    }

    #[test]
    fn domain_target_queries_only_domain_zones() {
        let report = check("example.com", &StaticResolver::new());
        let expected = ZONES.iter().filter(|z| z.kind == ZoneKind::Domain).count();
        assert_eq!(
            report.facts["zones_queried"].as_u64().unwrap(),
            expected as u64
        );
    }

    #[test]
    fn bogon_is_reported_separately() {
        let mut resolver = StaticResolver::new();
        let query = format!(
            "{}.fullbogons.cymru.com",
            reversed_labels("10.0.0.1".parse().unwrap())
        );
        resolver.a(&query, &["127.0.0.2"]);
        let report = check("10.0.0.1", &resolver);
        assert!(codes(&report).contains(&"blocklist.bogon"));
        assert!(!codes(&report).contains(&"blocklist.listed"));
        assert_eq!(report.facts["bogon"], true);
    }
}
