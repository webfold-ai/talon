//! Domain health: the composed scorecard.
//!
//! Runs the record checkers (DMARC, SPF, DKIM for the given selectors,
//! MTA-STS, TLS-RPT) plus the DNS facts (NS count, DNSSEC, CAA, MX), the SMTP
//! reachability probe, the HTTPS probe and the MX blocklist rows. The score is
//! a weighted sum over the categories, and the weights are printed in the
//! facts.

pub mod security_contact;

use serde_json::json;
use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use talon_mail_core::domain::ascii_name;
use talon_mail_core::{Answer, Fetcher, Finding, RecordType, Report, Resolver};

/// The category weights, summing to 100.
pub const WEIGHTS: &[(&str, u32)] = &[
    ("dmarc", 25),
    ("spf", 15),
    ("dkim", 10),
    ("mtasts", 10),
    ("tlsrpt", 5),
    ("mx", 15),
    ("smtp_tls", 10),
    ("https", 10),
];

/// The measured SMTP state of one MX host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SmtpProbe {
    /// TCP connected.
    pub connected: bool,
    /// The 220 banner, when read.
    pub banner: Option<String>,
    /// The EHLO response advertised STARTTLS.
    pub starttls: bool,
    /// A TLS certificate or hostname failure on STARTTLS, when measured.
    pub tls_error: Option<String>,
    /// The transport error, when not connected.
    pub error: Option<String>,
}

/// A port-level prober, so the health check's SMTP leg is a fixture in tests.
pub trait MailProbe {
    /// Probe `host:port`.
    fn probe(&self, host: &str, port: u16) -> SmtpProbe;
}

/// The live prober: TCP connect, read the banner, EHLO, look for STARTTLS.
#[derive(Debug, Clone)]
pub struct TcpProbe {
    /// Per-connection timeout.
    pub timeout: Duration,
}

impl Default for TcpProbe {
    fn default() -> Self {
        TcpProbe {
            timeout: Duration::from_secs(10),
        }
    }
}

impl MailProbe for TcpProbe {
    fn probe(&self, host: &str, port: u16) -> SmtpProbe {
        use std::io::{BufRead, BufReader, Write};
        let mut state = SmtpProbe::default();
        let address = match (host, port).to_socket_addrs() {
            Ok(mut addresses) => match addresses.next() {
                Some(address) => address,
                None => {
                    state.error = Some("no address".into());
                    return state;
                }
            },
            Err(err) => {
                state.error = Some(err.to_string());
                return state;
            }
        };
        let stream = match TcpStream::connect_timeout(&address, self.timeout) {
            Ok(stream) => stream,
            Err(err) => {
                state.error = Some(err.to_string());
                return state;
            }
        };
        state.connected = true;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            state.banner = Some(line.trim_end().to_string());
        }
        let mut writer = stream;
        let _ = writer.write_all(b"EHLO talon-mail.health\r\n");
        let mut response = String::new();
        for _ in 0..40 {
            line.clear();
            if reader.read_line(&mut line).is_err() {
                break;
            }
            response.push_str(&line);
            if line.len() >= 4 && line.as_bytes()[3] == b' ' {
                break;
            }
        }
        state.starttls = response.to_ascii_uppercase().contains("STARTTLS");
        state
    }
}

/// A prober backed by a fixed map, for tests.
#[derive(Debug, Clone, Default)]
pub struct StaticProbe {
    responses: BTreeMap<String, SmtpProbe>,
}

impl StaticProbe {
    /// An empty probe.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the answer for `host`.
    pub fn set(&mut self, host: &str, probe: SmtpProbe) -> &mut Self {
        self.responses.insert(ascii_name(host), probe);
        self
    }
}

impl MailProbe for StaticProbe {
    fn probe(&self, host: &str, _port: u16) -> SmtpProbe {
        self.responses
            .get(&ascii_name(host))
            .cloned()
            .unwrap_or_default()
    }
}

/// Options for `health check`.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The domain.
    pub domain: String,
    /// DKIM selectors (not enumerable, so they are given).
    pub selectors: Vec<String>,
}

fn category_score(report: &Report) -> u32 {
    100u32.saturating_sub(report.findings.iter().map(|f| f.severity.points()).sum())
}

/// Check the health of `options.domain`.
pub fn check(
    options: &Options,
    resolver: &dyn Resolver,
    fetcher: &dyn Fetcher,
    probe: &dyn MailProbe,
) -> Report {
    let domain = ascii_name(&options.domain);
    let mut report = Report::new(domain.clone());

    let dmarc = talon_mail_dmarc::check(&domain, resolver);
    let spf = talon_mail_spf::check(&domain, resolver);
    let dkim = if options.selectors.is_empty() {
        None
    } else {
        Some(talon_mail_dkim::check(
            &talon_mail_dkim::CheckOptions {
                domain: domain.clone(),
                selectors: options.selectors.clone(),
                eml: None,
            },
            resolver,
        ))
    };
    let mtasts = talon_mail_mtasts::check(&domain, resolver, fetcher, None);
    let tlsrpt = talon_mail_tlsrpt::check(&domain, resolver, fetcher);
    for sub in [&dmarc, &spf, &mtasts, &tlsrpt] {
        report.absorb((*sub).clone());
    }
    if let Some(dkim) = &dkim {
        report.absorb(dkim.clone());
    }

    let ns = resolver
        .resolve(&domain, RecordType::Ns)
        .unwrap_or_else(|_| Answer::empty());
    let ns_names = ns.ns();
    if ns_names.len() < 2 {
        report.add(Finding::warn(
            "health.ns.count",
            format!("{} NS record(s); two or more are expected", ns_names.len()),
            ns_names.join(", "),
            "RFC 1034 Section 4.2.2",
        ));
    }
    let soa = resolver
        .resolve(&domain, RecordType::Soa)
        .unwrap_or_else(|_| Answer::empty());
    let soa_mname = soa.soa().first().map(|(mname, _, _)| mname.clone());
    let mut ns_soa_answered: Vec<serde_json::Value> = Vec::new();
    for name in &ns_names {
        let address = resolver
            .resolve(name, RecordType::A)
            .unwrap_or_else(|_| Answer::empty());
        if address.a().is_empty() {
            report.add(Finding::error(
                "health.ns.lame",
                format!("NS {name} has no A record"),
                format!("{name} A: none (SOA mname is {:?})", soa_mname),
                "RFC 1034 Section 4.2.2",
            ));
        }
        for ip in address.a() {
            let soa_from_ns =
                resolver.resolve_at(std::net::IpAddr::V4(ip), &domain, RecordType::Soa);
            let answers = soa_from_ns
                .as_ref()
                .map(|answer| !answer.soa().is_empty())
                .unwrap_or(false);
            ns_soa_answered.push(json!({"ns": name, "address": ip.to_string(), "soa": answers}));
            if !answers {
                report.add(Finding::error(
                    "health.ns.lame",
                    format!("NS {name} ({ip}) does not answer the zone's SOA"),
                    soa_from_ns
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "no SOA in the answer".to_string()),
                    "RFC 1034 Section 4.2.2",
                ));
            }
        }
    }
    let ds = resolver
        .resolve(&domain, RecordType::Ds)
        .unwrap_or_else(|_| Answer::empty());
    if ds.ds().is_empty() {
        report.add(Finding::warn(
            "health.dnssec.unsigned",
            "no DS at the zone: DNSSEC is not signed",
            format!("{domain} DS: none"),
            "RFC 4034 Section 5",
        ));
    } else {
        report.add(Finding::info(
            "health.dnssec.signed",
            format!("{} DS record(s): DNSSEC is signed", ds.ds().len()),
            format!("{domain} DS: {}", ds.ds().len()),
            "RFC 4034 Section 5",
        ));
    }
    let caa = resolver
        .resolve(&domain, RecordType::Caa)
        .unwrap_or_else(|_| Answer::empty());
    if caa.caa().is_empty() {
        report.add(Finding::info(
            "health.caa.missing",
            "no CAA record: any CA may issue for the zone",
            format!("{domain} CAA: none"),
            "RFC 8659 Section 3",
        ));
    }

    let mx = resolver
        .resolve(&domain, RecordType::Mx)
        .unwrap_or_else(|_| Answer::empty());
    let mx_hosts: Vec<String> = mx.mx().into_iter().map(|(_, host)| host).collect();
    if mx_hosts.is_empty() {
        report.add(Finding::error(
            "health.mx.missing",
            "no MX record: the domain cannot receive mail",
            format!("{domain} MX: none"),
            "RFC 5321 Section 5.1",
        ));
    }
    let mut smtp_probes = Vec::new();
    let mut any_timeout = false;
    let mut any_refused = false;
    for host in &mx_hosts {
        let state = probe.probe(host, 25);
        if !state.connected {
            if state
                .error
                .as_deref()
                .map(|e| e.to_ascii_lowercase().contains("timed out"))
                .unwrap_or(false)
            {
                any_timeout = true;
            } else {
                any_refused = true;
            }
        }
        if state.connected && !state.starttls {
            report.add(Finding::error(
                "health.smtp.starttls.missing",
                format!("{host} does not advertise STARTTLS"),
                state.banner.clone().unwrap_or_default(),
                "RFC 3207 Section 4",
            ));
        }
        if let Some(tls_error) = &state.tls_error {
            report.add(Finding::error(
                "health.smtp.tls.invalid",
                format!("{host} STARTTLS failed: {tls_error}"),
                tls_error.clone(),
                "RFC 3207 Section 4; RFC 8461 Section 4.1",
            ));
        }
        if let Some(banner) = &state.banner {
            let name = banner.split_whitespace().nth(1).unwrap_or("").to_string();
            if !name.is_empty() {
                let forward = resolver
                    .resolve(&name, RecordType::A)
                    .unwrap_or_else(|_| Answer::empty());
                if forward.a().is_empty() {
                    report.add(Finding::warn(
                        "health.smtp.banner.mismatch",
                        format!("the banner name {name} has no A record"),
                        banner.clone(),
                        "RFC 5321 Section 4.1.4",
                    ));
                }
            }
        }
        smtp_probes.push(json!({
            "host": host,
            "connected": state.connected,
            "banner": state.banner,
            "starttls": state.starttls,
            "tls_error": state.tls_error,
            "error": state.error,
        }));
    }
    let measurement_limit = if !mx_hosts.is_empty() && !any_refused && any_timeout {
        Some("TCP 25 timed out from the build host: its egress may block port 25, so this is a measurement limit, not a finding about the domain")
    } else {
        None
    };
    if any_refused {
        report.add(Finding::error(
            "health.mx.unreachable",
            "at least one MX refused or reset the SMTP connection",
            mx_hosts.join(", "),
            "RFC 5321 Section 3.1",
        ));
    }

    for host in &mx_hosts {
        let address = resolver
            .resolve(host, RecordType::A)
            .unwrap_or_else(|_| Answer::empty());
        for ip in address.a() {
            let block = talon_mail_blocklist::check(&ip.to_string(), resolver);
            for zone in block.findings.iter().filter(|f| f.id == "blocklist.listed") {
                report.add(Finding::error(
                    "health.mx.blocklisted",
                    format!("MX {host} ({ip}) is listed: {}", zone.message),
                    zone.evidence.clone(),
                    zone.reference.clone(),
                ));
            }
        }
    }

    for name in [domain.clone(), format!("www.{domain}")] {
        let url = format!("https://{name}/");
        match fetcher.get(&url) {
            Ok(fetched) if fetched.status < 500 => {
                if fetched.status >= 300 {
                    report.add(Finding::info(
                        "health.https.redirect-chain",
                        format!("{url} answers {} (a redirect)", fetched.status),
                        url.clone(),
                        "RFC 9110 Section 15.4",
                    ));
                }
                let hsts = fetched
                    .header("strict-transport-security")
                    .map(|v| !v.is_empty())
                    .unwrap_or(false);
                if !hsts {
                    report.add(Finding::info(
                        "health.https.hsts.missing",
                        format!("{name} sends no Strict-Transport-Security header"),
                        url.clone(),
                        "RFC 6797 Section 6.1",
                    ));
                }
            }
            Ok(fetched) => report.add(Finding::error(
                "health.https.down",
                format!("{url} answers HTTP {}", fetched.status),
                url.clone(),
                "RFC 9110 Section 15",
            )),
            Err(err) => {
                let text = err.to_string().to_ascii_lowercase();
                let tls = text.contains("certificate")
                    || text.contains("tls")
                    || text.contains("handshake");
                report.add(Finding::error(
                    if tls {
                        "health.https.tls-invalid"
                    } else {
                        "health.https.down"
                    },
                    format!("{url} is unreachable: {err}"),
                    url.clone(),
                    if tls {
                        "RFC 6125 Section 6.4"
                    } else {
                        "RFC 9110 Section 15"
                    },
                ))
            }
        }
    }

    let mut categories = BTreeMap::new();
    categories.insert("dmarc", category_score(&dmarc));
    categories.insert("spf", category_score(&spf));
    categories.insert("mtasts", category_score(&mtasts));
    categories.insert("tlsrpt", category_score(&tlsrpt));
    categories.insert("dkim", dkim.as_ref().map(category_score).unwrap_or(50));
    let mx_score = if mx_hosts.is_empty() {
        0
    } else if any_refused {
        70
    } else {
        100
    };
    categories.insert("mx", mx_score);
    let smtp_score = if mx_hosts.is_empty() {
        0
    } else if smtp_probes
        .iter()
        .any(|p| p["starttls"] == false && p["connected"] == true)
    {
        90
    } else {
        100
    };
    categories.insert("smtp_tls", smtp_score);
    let https_score = if report.findings.iter().any(|f| f.id == "health.https.down") {
        50
    } else {
        100
    };
    categories.insert("https", https_score);
    let score: u32 = WEIGHTS
        .iter()
        .map(|(name, weight)| categories.get(name).copied().unwrap_or(0) * weight / 100)
        .sum();

    report.facts = json!({
        "domain": domain,
        "weights": WEIGHTS.iter().map(|(n, w)| json!({"category": n, "weight": w})).collect::<Vec<_>>(),
        "categories": categories,
        "score": score,
        "grades": {
            "dmarc": dmarc.grade().as_str(),
            "spf": spf.grade().as_str(),
            "dkim": dkim.as_ref().map(|r| r.grade().as_str()),
            "mtasts": mtasts.grade().as_str(),
            "tlsrpt": tlsrpt.grade().as_str(),
        },
        "ns": ns_names,
        "soa_mname": soa_mname,
        "ns_soa": ns_soa_answered,
        "mx": mx_hosts,
        "smtp": smtp_probes,
        "measurement_limit": measurement_limit,
        "selectors": options.selectors,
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

    fn fixture() -> StaticResolver {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=reject; rua=mailto:d@example.com",
        );
        resolver.txt_one("example.com", "v=spf1 ip4:192.0.2.0/24 -all");
        resolver.mx("example.com", &[(10, "mx.example.com")]);
        resolver.a("mx.example.com", &["192.0.2.25"]);
        resolver.ns("example.com", &["ns1.example.com", "ns2.example.com"]);
        resolver.a("ns1.example.com", &["192.0.2.53"]);
        resolver.a("ns2.example.com", &["192.0.2.54"]);
        resolver.soa(
            "example.com",
            "ns1.example.com",
            "hostmaster.example.com",
            1,
        );
        resolver.ds("example.com", &[(1, 13, 2, "AB")]);
        resolver.caa("example.com", &[(0, "issue", "letsencrypt.org")]);
        resolver.txt_one("_mta-sts.example.com", "v=STSv1; id=1");
        resolver.txt_one(
            "_smtp._tls.example.com",
            "v=TLSRPTv1; rua=mailto:t@example.com",
        );
        resolver
    }

    fn fetcher() -> StaticFetcher {
        let mut fetcher = StaticFetcher::new();
        fetcher.text(
            "https://mta-sts.example.com/.well-known/mta-sts.txt",
            "text/plain",
            "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 604800\n",
        );
        fetcher.insert(talon_mail_core::Fetched::new(
            "https://example.com/",
            200,
            Some("text/html"),
            b"ok",
        ));
        fetcher.insert(talon_mail_core::Fetched::new(
            "https://www.example.com/",
            301,
            None,
            b"",
        ));
        fetcher
    }

    fn probe() -> StaticProbe {
        let mut probe = StaticProbe::new();
        probe.set(
            "mx.example.com",
            SmtpProbe {
                connected: true,
                banner: Some("220 mx.example.com ESMTP".into()),
                starttls: true,
                ..Default::default()
            },
        );
        probe
    }

    fn options() -> Options {
        Options {
            domain: "example.com".into(),
            selectors: vec![],
        }
    }

    #[test]
    fn healthy_domain_scores_high() {
        let report = check(&options(), &fixture(), &fetcher(), &probe());
        assert!(codes(&report).contains(&"health.dnssec.signed"));
        assert!(!codes(&report).contains(&"health.mx.unreachable"));
        assert!(
            report.facts["score"].as_u64().unwrap() >= 70,
            "{}",
            report.facts
        );
        assert_eq!(
            report.facts["weights"].as_array().unwrap().len(),
            WEIGHTS.len()
        );
    }

    #[test]
    fn missing_mx_is_an_error() {
        let mut resolver = fixture();
        resolver.insert("example.com", RecordType::Mx, Answer::empty());
        let report = check(&options(), &resolver, &fetcher(), &probe());
        assert!(codes(&report).contains(&"health.mx.missing"));
        assert_eq!(report.facts["categories"]["mx"], 0);
    }

    #[test]
    fn starttls_missing_and_tls_invalid() {
        let mut probe = StaticProbe::new();
        probe.set(
            "mx.example.com",
            SmtpProbe {
                connected: true,
                banner: Some("220 mx.example.com ESMTP".into()),
                starttls: false,
                tls_error: Some("certificate expired".into()),
                ..Default::default()
            },
        );
        let report = check(&options(), &fixture(), &fetcher(), &probe);
        assert!(codes(&report).contains(&"health.smtp.starttls.missing"));
        assert!(codes(&report).contains(&"health.smtp.tls.invalid"));
    }

    #[test]
    fn port_25_timeout_is_a_measurement_limit_not_a_finding() {
        let mut probe = StaticProbe::new();
        probe.set(
            "mx.example.com",
            SmtpProbe {
                connected: false,
                error: Some("connection timed out".into()),
                ..Default::default()
            },
        );
        let report = check(&options(), &fixture(), &fetcher(), &probe);
        assert!(!codes(&report).contains(&"health.mx.unreachable"));
        assert!(report.facts["measurement_limit"]
            .as_str()
            .unwrap()
            .contains("port 25"));
    }

    #[test]
    fn refused_connection_is_unreachable() {
        let mut probe = StaticProbe::new();
        probe.set(
            "mx.example.com",
            SmtpProbe {
                connected: false,
                error: Some("connection refused".into()),
                ..Default::default()
            },
        );
        let report = check(&options(), &fixture(), &fetcher(), &probe);
        assert!(codes(&report).contains(&"health.mx.unreachable"));
    }

    #[test]
    fn ns_count_and_lame() {
        let mut resolver = fixture();
        resolver.ns("example.com", &["ns1.example.com"]);
        resolver.insert("ns1.example.com", RecordType::A, Answer::empty());
        let report = check(&options(), &resolver, &fetcher(), &probe());
        assert!(codes(&report).contains(&"health.ns.count"));
        assert!(codes(&report).contains(&"health.ns.lame"));
    }

    #[test]
    fn https_down() {
        let report = check(&options(), &fixture(), &StaticFetcher::new(), &probe());
        assert!(codes(&report).contains(&"health.https.down"));
        assert_eq!(report.facts["categories"]["https"], 50);
    }

    #[test]
    fn mx_blocklisted() {
        let mut resolver = fixture();
        resolver.a("25.2.0.192.zen.spamhaus.org", &["127.0.0.2"]);
        let report = check(&options(), &resolver, &fetcher(), &probe());
        assert!(codes(&report).contains(&"health.mx.blocklisted"));
    }
}
