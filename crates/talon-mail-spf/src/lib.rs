//! SPF record checker and generator (with flattening).
//!
//! `check` reads the `v=spf1` TXT record, walks it with mail-auth's SPF
//! parser, counts the DNS-querying terms (RFC 7208 Section 4.6.4) live to a
//! depth of 12 and reports the structural defects. `generate` emits a record,
//! optionally flattening every include and mx to IP networks, and round-trips
//! through `check`.

use mail_auth::dns::TxtRecordParser;
use mail_auth::spf::{Macro, Mechanism, Qualifier, SpfRecord};
use serde_json::json;
use std::time::Instant;
use talon_mail_core::domain::ascii_name;
use talon_mail_core::{Answer, Finding, RecordType, Report, Resolver, StaticResolver};

/// The maximum include/redirect depth RFC 7208 Section 4.6.4 allows.
pub const MAX_DEPTH: u32 = 12;
/// The DNS-query limit of RFC 7208 Section 4.6.4.
pub const LOOKUP_LIMIT: u32 = 10;
/// The MX host limit of RFC 7208 Section 4.6.4.
pub const MX_LIMIT: u32 = 10;
/// The void lookup limit of RFC 7208 Section 4.6.4.
pub const VOID_LIMIT: u32 = 2;

fn spf_records(answer: &Answer) -> Vec<String> {
    answer
        .txt()
        .into_iter()
        .filter(|s| s.trim_start().to_ascii_lowercase().starts_with("v=spf1"))
        .collect()
}

/// The literal text of a macro string, when it carries no `%{}` variable.
pub fn macro_literal(macro_string: &Macro) -> Option<String> {
    match macro_string {
        Macro::Literal(text) => Some(String::from_utf8_lossy(text).into_owned()),
        Macro::List(items) => {
            let mut out = String::new();
            for item in items.iter() {
                out.push_str(&macro_literal(item)?);
            }
            Some(out)
        }
        Macro::None => None,
        Macro::Variable { .. } => None,
    }
}

fn has_variable(macro_string: &Macro) -> bool {
    match macro_string {
        Macro::Variable { .. } => true,
        Macro::List(items) => items.iter().any(has_variable),
        Macro::Literal(_) | Macro::None => false,
    }
}

/// One row of the term table.
#[derive(Debug, Clone)]
pub struct TermRow {
    /// The mechanism name (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`,
    /// `all`, `ip4`, `ip6`).
    pub mechanism: String,
    /// The domain the term points at, when it is a literal.
    pub target: Option<String>,
    /// How many DNS lookups this term costs.
    pub lookups: u32,
    /// The record the term came from.
    pub from: String,
}

/// The measurement of one SPF record walk.
#[derive(Debug, Clone, Default)]
pub struct Walk {
    /// Total DNS-querying terms, includes and redirects followed.
    pub lookups: u32,
    /// Total MX hosts resolved by mx mechanisms.
    pub mx_hosts: u32,
    /// Queries that returned no records.
    pub void_lookups: u32,
    /// The term table.
    pub terms: Vec<TermRow>,
    /// The include tree as `(domain, depth, children)` flattened.
    pub include_tree: Vec<(String, u32)>,
    /// True when the depth limit was hit.
    pub depth_exceeded: bool,
    /// True when a literal include target had no SPF record.
    pub missing_includes: Vec<String>,
}

fn walk(domain: &str, resolver: &dyn Resolver, depth: u32, seen: &mut Vec<String>, out: &mut Walk) {
    if depth > MAX_DEPTH {
        out.depth_exceeded = true;
        return;
    }
    let domain = ascii_name(domain);
    if seen.contains(&domain) {
        return;
    }
    seen.push(domain.clone());
    out.include_tree.push((domain.clone(), depth));
    let answer = resolver
        .resolve(&domain, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let records = spf_records(&answer);
    let Some(raw) = records.first() else {
        out.void_lookups += 1;
        return;
    };
    let Ok(record) = SpfRecord::parse(raw.as_bytes()) else {
        return;
    };
    for directive in record.directives.iter() {
        match &directive.mechanism {
            Mechanism::All => out.terms.push(TermRow {
                mechanism: "all".into(),
                target: None,
                lookups: 0,
                from: domain.clone(),
            }),
            Mechanism::Ip4 { .. } => out.terms.push(TermRow {
                mechanism: "ip4".into(),
                target: None,
                lookups: 0,
                from: domain.clone(),
            }),
            Mechanism::Ip6 { .. } => out.terms.push(TermRow {
                mechanism: "ip6".into(),
                target: None,
                lookups: 0,
                from: domain.clone(),
            }),
            Mechanism::Include { macro_string } => {
                out.lookups += 1;
                let target = macro_literal(macro_string);
                out.terms.push(TermRow {
                    mechanism: "include".into(),
                    target: target.clone(),
                    lookups: 1,
                    from: domain.clone(),
                });
                if let Some(target) = target {
                    let before = out.void_lookups;
                    walk(&target, resolver, depth + 1, seen, out);
                    if out.void_lookups > before {
                        out.missing_includes.push(target);
                    }
                }
            }
            Mechanism::A { macro_string, .. } => {
                out.lookups += 1;
                let target = macro_literal(macro_string).unwrap_or_else(|| domain.clone());
                let answer = resolver
                    .resolve(&target, RecordType::A)
                    .unwrap_or_else(|_| Answer::empty());
                if answer.a().is_empty() {
                    out.void_lookups += 1;
                }
                out.terms.push(TermRow {
                    mechanism: "a".into(),
                    target: Some(target),
                    lookups: 1,
                    from: domain.clone(),
                });
            }
            Mechanism::Mx { macro_string, .. } => {
                out.lookups += 1;
                let target = macro_literal(macro_string).unwrap_or_else(|| domain.clone());
                let answer = resolver
                    .resolve(&target, RecordType::Mx)
                    .unwrap_or_else(|_| Answer::empty());
                let hosts = answer.mx();
                if hosts.is_empty() {
                    out.void_lookups += 1;
                }
                out.mx_hosts += hosts.len() as u32;
                out.terms.push(TermRow {
                    mechanism: "mx".into(),
                    target: Some(target),
                    lookups: 1,
                    from: domain.clone(),
                });
            }
            Mechanism::Ptr { macro_string } => {
                out.lookups += 1;
                out.terms.push(TermRow {
                    mechanism: "ptr".into(),
                    target: macro_literal(macro_string),
                    lookups: 1,
                    from: domain.clone(),
                });
            }
            Mechanism::Exists { macro_string } => {
                out.lookups += 1;
                out.terms.push(TermRow {
                    mechanism: "exists".into(),
                    target: macro_literal(macro_string),
                    lookups: 1,
                    from: domain.clone(),
                });
            }
        }
    }
    if let Some(redirect) = &record.redirect {
        out.lookups += 1;
        let target = macro_literal(redirect);
        out.terms.push(TermRow {
            mechanism: "redirect".into(),
            target: target.clone(),
            lookups: 1,
            from: domain.clone(),
        });
        if let Some(target) = target {
            walk(&target, resolver, depth + 1, seen, out);
        }
    }
}

/// Walk the SPF record of `domain`.
pub fn walk_record(domain: &str, resolver: &dyn Resolver) -> (Vec<String>, Walk) {
    let domain = ascii_name(domain);
    let answer = resolver
        .resolve(&domain, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let records = spf_records(&answer);
    let mut out = Walk::default();
    if records.len() == 1 {
        let mut seen = Vec::new();
        walk(&domain, resolver, 0, &mut seen, &mut out);
    }
    (records, out)
}

fn mechanism_key(mechanism: &Mechanism) -> String {
    match mechanism {
        Mechanism::All => "all".into(),
        Mechanism::Ip4 { addr, mask } => format!("ip4:{addr}/{mask}"),
        Mechanism::Ip6 { addr, mask } => format!("ip6:{addr}/{mask}"),
        Mechanism::Include { macro_string } => {
            format!(
                "include:{}",
                macro_literal(macro_string).unwrap_or_default()
            )
        }
        Mechanism::A {
            macro_string,
            ip4_mask,
            ip6_mask,
        } => format!(
            "a:{}//{ip4_mask}/{ip6_mask}",
            macro_literal(macro_string).unwrap_or_default()
        ),
        Mechanism::Mx {
            macro_string,
            ip4_mask,
            ip6_mask,
        } => format!(
            "mx:{}//{ip4_mask}/{ip6_mask}",
            macro_literal(macro_string).unwrap_or_default()
        ),
        Mechanism::Ptr { macro_string } => {
            format!("ptr:{}", macro_literal(macro_string).unwrap_or_default())
        }
        Mechanism::Exists { macro_string } => {
            format!("exists:{}", macro_literal(macro_string).unwrap_or_default())
        }
    }
}

fn has_cidr(mechanism: &Mechanism) -> bool {
    match mechanism {
        Mechanism::A {
            ip4_mask, ip6_mask, ..
        }
        | Mechanism::Mx {
            ip4_mask, ip6_mask, ..
        } => *ip4_mask != u32::MAX || *ip6_mask != u128::MAX,
        Mechanism::Ip4 { mask, .. } => *mask != u32::MAX,
        Mechanism::Ip6 { mask, .. } => *mask != u128::MAX,
        _ => false,
    }
}

/// Check the SPF posture of `domain`.
pub fn check(domain: &str, resolver: &dyn Resolver) -> Report {
    let domain = ascii_name(domain);
    let mut report = Report::new(domain.clone());
    let answer = resolver
        .resolve(&domain, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let records = spf_records(&answer);

    if records.is_empty() {
        report.add(Finding::error(
            "spf.record.missing",
            format!("no v=spf1 TXT record at {domain}"),
            format!("{domain} TXT: none"),
            "RFC 7208 Section 3.4",
        ));
        report.facts = json!({"records": 0});
        return report;
    }
    if records.len() > 1 {
        report.add(Finding::error(
            "spf.record.multiple",
            format!(
                "{} v=spf1 records at {domain}; exactly one is allowed",
                records.len()
            ),
            records.join(" | "),
            "RFC 7208 Section 3.4",
        ));
    }

    let raw = records[0].clone();
    let parsed = SpfRecord::parse(raw.as_bytes());
    match &parsed {
        Ok(_) => {}
        Err(err) => report.add(Finding::error(
            "spf.record.invalid",
            format!("mail-auth rejects the SPF record: {err}"),
            raw.clone(),
            "RFC 7208 Section 4.5",
        )),
    }

    let (_, walk) = walk_record(&domain, resolver);

    if walk.lookups > LOOKUP_LIMIT {
        report.add(Finding::error(
            "spf.lookups.over-ten",
            format!(
                "{} DNS-querying terms (limit {LOOKUP_LIMIT}); receivers return permerror",
                walk.lookups
            ),
            format!("lookups: {}", walk.lookups),
            "RFC 7208 Section 4.6.4",
        ));
    }
    if walk.void_lookups >= VOID_LIMIT {
        report.add(Finding::warn(
            "spf.void-lookups",
            format!(
                "{} void lookups (limit {VOID_LIMIT}); receivers may return permerror",
                walk.void_lookups
            ),
            walk.missing_includes.join(", "),
            "RFC 7208 Section 4.6.4",
        ));
    }
    if walk.mx_hosts > MX_LIMIT {
        report.add(Finding::warn(
            "spf.mx-over-ten",
            format!(
                "mx mechanisms resolve to {} hosts (limit {MX_LIMIT})",
                walk.mx_hosts
            ),
            format!("mx hosts: {}", walk.mx_hosts),
            "RFC 7208 Section 4.6.4",
        ));
    }
    if walk.depth_exceeded {
        report.add(Finding::error(
            "spf.include.depth-exceeded",
            format!("include/redirect nesting deeper than {MAX_DEPTH}"),
            format!("depth limit: {MAX_DEPTH}"),
            "RFC 7208 Section 4.6.4",
        ));
    }

    if let Ok(record) = &parsed {
        let mut has_all = false;
        let mut ptr_present = false;
        let mut macro_present = false;
        let mut cidr_present = false;
        let mut keys: Vec<String> = Vec::new();
        let mut duplicates: Vec<String> = Vec::new();
        let mut redirect_after_all = false;
        for directive in record.directives.iter() {
            let key = mechanism_key(&directive.mechanism);
            if keys.contains(&key) {
                if !duplicates.contains(&key) {
                    duplicates.push(key.clone());
                }
            } else {
                keys.push(key);
            }
            match &directive.mechanism {
                Mechanism::All => {
                    has_all = true;
                    match &directive.qualifier {
                        Qualifier::Pass => report.add(Finding::error(
                            "spf.all.open",
                            "+all authorises every sender: the record is useless against forgery",
                            raw.clone(),
                            "RFC 7208 Section 5.1",
                        )),
                        Qualifier::SoftFail => report.add(Finding::info(
                            "spf.all.softfail",
                            "~all is monitoring: failing mail is marked, not rejected",
                            raw.clone(),
                            "RFC 7208 Section 5.1",
                        )),
                        Qualifier::Fail | Qualifier::Neutral => {}
                    }
                }
                Mechanism::Ptr { .. } => ptr_present = true,
                mechanism => {
                    if has_cidr(mechanism) {
                        cidr_present = true;
                    }
                    if let Mechanism::Include { macro_string }
                    | Mechanism::A { macro_string, .. }
                    | Mechanism::Mx { macro_string, .. }
                    | Mechanism::Ptr { macro_string }
                    | Mechanism::Exists { macro_string } = mechanism
                    {
                        if has_variable(macro_string) {
                            macro_present = true;
                        }
                    }
                }
            }
        }
        if record.redirect.is_some() {
            if let Some(m) = &record.redirect {
                if has_variable(m) {
                    macro_present = true;
                }
            }
            if has_all {
                redirect_after_all = true;
            }
        }
        if !has_all && record.redirect.is_none() {
            report.add(Finding::error(
                "spf.all.missing",
                "no all mechanism and no redirect: what happens to unlisted senders is undefined",
                raw.clone(),
                "RFC 7208 Section 5.1",
            ));
        }
        if redirect_after_all {
            report.add(Finding::warn(
                "spf.redirect-after-all",
                "redirect= is ignored because the record has an all mechanism",
                raw.clone(),
                "RFC 7208 Section 6.1",
            ));
        }
        if ptr_present {
            report.add(Finding::warn(
                "spf.ptr-present",
                "ptr is deprecated: it is slow and unreliable, use a or mx",
                raw.clone(),
                "RFC 7208 Section 5.5",
            ));
        }
        for key in duplicates {
            report.add(Finding::info(
                "spf.mechanism.duplicate",
                format!("mechanism {key} appears more than once"),
                raw.clone(),
                "RFC 7208 Section 4.6.1",
            ));
        }
        if macro_present {
            report.add(Finding::info(
                "spf.macro-present",
                "the record uses a %{} macro: receivers must expand it, and a mis-expansion is a permerror",
                raw.clone(),
                "RFC 7208 Section 7",
            ));
        }
        if cidr_present {
            report.add(Finding::info(
                "spf.cidr-present",
                "a mechanism carries a CIDR length",
                raw.clone(),
                "RFC 7208 Section 5.3",
            ));
        }
    }

    let term_table: Vec<serde_json::Value> = walk
        .terms
        .iter()
        .map(|t| {
            json!({
                "mechanism": t.mechanism,
                "target": t.target,
                "lookups": t.lookups,
                "from": t.from,
            })
        })
        .collect();
    report.facts = json!({
        "records": records.len(),
        "raw": raw,
        "lookups": walk.lookups,
        "lookup_limit": LOOKUP_LIMIT,
        "mx_hosts": walk.mx_hosts,
        "void_lookups": walk.void_lookups,
        "terms": term_table,
        "include_tree": walk.include_tree.iter().map(|(d, depth)| json!({"domain": d, "depth": depth})).collect::<Vec<_>>(),
        "mail_auth_parsed": parsed.is_ok(),
        "grade": report.grade().as_str(),
    });
    report
}

/// Options for `spf generate`.
#[derive(Debug, Clone, Default)]
pub struct GenerateOptions {
    /// The domain the record is for.
    pub domain: String,
    /// `include:` targets.
    pub includes: Vec<String>,
    /// `ip4:` entries (a bare address or an address/prefix).
    pub ip4: Vec<String>,
    /// `ip6:` entries.
    pub ip6: Vec<String>,
    /// Emit the `a` mechanism.
    pub a: bool,
    /// Emit the `mx` mechanism.
    pub mx: bool,
    /// The all qualifier: softfail, fail or neutral (default fail).
    pub all: String,
    /// Resolve includes and mx to IP networks.
    pub flatten: bool,
}

/// The result of `spf generate`.
#[derive(Debug, Clone)]
pub struct Generated {
    /// The record value.
    pub value: String,
    /// DNS lookups of the original record.
    pub lookups_before: u32,
    /// DNS lookups of the emitted record.
    pub lookups_after: u32,
    /// Elapsed milliseconds (flattening only).
    pub elapsed_ms: u128,
    /// What the flattener resolved.
    pub flattened: Vec<String>,
    /// Notes for the operator.
    pub notes: Vec<String>,
    /// The round-trip check over the generated value.
    pub report: Report,
}

/// Build an SPF record, optionally flattened, and round-trip it through
/// [`check`] over `resolver`.
pub fn generate(options: &GenerateOptions, resolver: &dyn Resolver) -> Generated {
    let domain = ascii_name(&options.domain);
    let all = match options.all.to_ascii_lowercase().as_str() {
        "softfail" => "~all",
        "neutral" => "?all",
        _ => "-all",
    };
    let mut parts = vec!["v=spf1".to_string()];
    let mut flattened = Vec::new();
    let mut elapsed_ms = 0;
    if options.flatten {
        let started = Instant::now();
        let mut ip4: Vec<String> = options.ip4.clone();
        let mut ip6: Vec<String> = options.ip6.clone();
        for include in &options.includes {
            flatten_include(
                include,
                resolver,
                0,
                &mut Vec::new(),
                &mut ip4,
                &mut ip6,
                &mut flattened,
            );
        }
        if options.a {
            collect_host_addresses(&domain, resolver, &mut ip4, &mut ip6, &mut flattened);
        }
        if options.mx {
            let answer = resolver
                .resolve(&domain, RecordType::Mx)
                .unwrap_or_else(|_| Answer::empty());
            for (_, host) in answer.mx() {
                collect_host_addresses(&host, resolver, &mut ip4, &mut ip6, &mut flattened);
            }
        }
        dedupe(&mut ip4);
        dedupe(&mut ip6);
        for network in &ip4 {
            parts.push(format!("ip4:{network}"));
        }
        for network in &ip6 {
            parts.push(format!("ip6:{network}"));
        }
        elapsed_ms = started.elapsed().as_millis();
    } else {
        for include in &options.includes {
            parts.push(format!("include:{include}"));
        }
        for network in &options.ip4 {
            parts.push(format!("ip4:{network}"));
        }
        for network in &options.ip6 {
            parts.push(format!("ip6:{network}"));
        }
        if options.a {
            parts.push("a".to_string());
        }
        if options.mx {
            parts.push("mx".to_string());
        }
    }
    parts.push(all.to_string());
    let value = parts.join(" ");

    // Before/after lookup counts: the original shape against the emitted one.
    let before_resolver = OverrideResolver {
        inner: resolver,
        name: domain.clone(),
        value: unflattened(options, all),
    };
    let (_, before) = walk_record(&domain, &before_resolver);
    let after_resolver = OverrideResolver {
        inner: resolver,
        name: domain.clone(),
        value: value.clone(),
    };
    let (_, after) = walk_record(&domain, &after_resolver);

    let report = check(&domain, &after_resolver);
    Generated {
        value,
        lookups_before: before.lookups,
        lookups_after: after.lookups,
        elapsed_ms,
        flattened,
        notes: vec![
            "ip4/ip6 mechanisms cost no DNS lookup; include, a, mx, ptr, exists and redirect do"
                .to_string(),
        ],
        report,
    }
}

fn unflattened(options: &GenerateOptions, all: &str) -> String {
    let mut parts = vec!["v=spf1".to_string()];
    for include in &options.includes {
        parts.push(format!("include:{include}"));
    }
    for network in &options.ip4 {
        parts.push(format!("ip4:{network}"));
    }
    for network in &options.ip6 {
        parts.push(format!("ip6:{network}"));
    }
    if options.a {
        parts.push("a".to_string());
    }
    if options.mx {
        parts.push("mx".to_string());
    }
    parts.push(all.to_string());
    parts.join(" ")
}

fn dedupe(values: &mut Vec<String>) {
    let mut seen = Vec::new();
    values.retain(|value| {
        if seen.contains(value) {
            false
        } else {
            seen.push(value.clone());
            true
        }
    });
    values.sort();
}

fn collect_host_addresses(
    host: &str,
    resolver: &dyn Resolver,
    ip4: &mut Vec<String>,
    ip6: &mut Vec<String>,
    flattened: &mut Vec<String>,
) {
    let a = resolver
        .resolve(host, RecordType::A)
        .unwrap_or_else(|_| Answer::empty());
    for addr in a.a() {
        ip4.push(addr.to_string());
    }
    let aaaa = resolver
        .resolve(host, RecordType::Aaaa)
        .unwrap_or_else(|_| Answer::empty());
    for addr in aaaa.aaaa() {
        ip6.push(addr.to_string());
    }
    flattened.push(format!(
        "{host}: {} A, {} AAAA",
        a.a().len(),
        aaaa.aaaa().len()
    ));
}

fn flatten_include(
    include: &str,
    resolver: &dyn Resolver,
    depth: u32,
    seen: &mut Vec<String>,
    ip4: &mut Vec<String>,
    ip6: &mut Vec<String>,
    flattened: &mut Vec<String>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    let include = ascii_name(include);
    if seen.contains(&include) {
        return;
    }
    seen.push(include.clone());
    let answer = resolver
        .resolve(&include, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let records = spf_records(&answer);
    let Some(raw) = records.first() else {
        flattened.push(format!("{include}: no SPF record"));
        return;
    };
    let Ok(record) = SpfRecord::parse(raw.as_bytes()) else {
        flattened.push(format!("{include}: unparsable SPF record"));
        return;
    };
    flattened.push(format!("{include}: {}", raw));
    for directive in record.directives.iter() {
        match &directive.mechanism {
            Mechanism::Ip4 { addr, mask } => ip4.push(cidr_v4(*addr, *mask)),
            Mechanism::Ip6 { addr, mask } => ip6.push(cidr_v6(*addr, *mask)),
            Mechanism::Include { macro_string } => {
                if let Some(target) = macro_literal(macro_string) {
                    flatten_include(&target, resolver, depth + 1, seen, ip4, ip6, flattened);
                }
            }
            Mechanism::A {
                macro_string,
                ip4_mask,
                ip6_mask,
            } => {
                let target = macro_literal(macro_string).unwrap_or_else(|| include.clone());
                let a = resolver
                    .resolve(&target, RecordType::A)
                    .unwrap_or_else(|_| Answer::empty());
                for addr in a.a() {
                    ip4.push(cidr_v4(addr, *ip4_mask));
                }
                let aaaa = resolver
                    .resolve(&target, RecordType::Aaaa)
                    .unwrap_or_else(|_| Answer::empty());
                for addr in aaaa.aaaa() {
                    ip6.push(cidr_v6(addr, *ip6_mask));
                }
            }
            Mechanism::Mx {
                macro_string,
                ip4_mask,
                ip6_mask,
            } => {
                let target = macro_literal(macro_string).unwrap_or_else(|| include.clone());
                let mx = resolver
                    .resolve(&target, RecordType::Mx)
                    .unwrap_or_else(|_| Answer::empty());
                for (_, host) in mx.mx() {
                    let a = resolver
                        .resolve(&host, RecordType::A)
                        .unwrap_or_else(|_| Answer::empty());
                    for addr in a.a() {
                        ip4.push(cidr_v4(addr, *ip4_mask));
                    }
                    let aaaa = resolver
                        .resolve(&host, RecordType::Aaaa)
                        .unwrap_or_else(|_| Answer::empty());
                    for addr in aaaa.aaaa() {
                        ip6.push(cidr_v6(addr, *ip6_mask));
                    }
                }
            }
            Mechanism::All | Mechanism::Ptr { .. } | Mechanism::Exists { .. } => {}
        }
    }
    if let Some(redirect) = &record.redirect {
        if let Some(target) = macro_literal(redirect) {
            flatten_include(&target, resolver, depth + 1, seen, ip4, ip6, flattened);
        }
    }
}

fn cidr_v4(addr: std::net::Ipv4Addr, mask: u32) -> String {
    let bits = mask.count_ones();
    if bits == 32 {
        addr.to_string()
    } else {
        format!("{addr}/{bits}")
    }
}

fn cidr_v6(addr: std::net::Ipv6Addr, mask: u128) -> String {
    let bits = mask.count_ones();
    if bits == 128 {
        addr.to_string()
    } else {
        format!("{addr}/{bits}")
    }
}

/// A generator helper: a static resolver preloaded with one record, for the
/// round-trip tests of callers that do not need a full fixture.
pub fn resolver_with(domain: &str, record: &str) -> StaticResolver {
    let mut resolver = StaticResolver::new();
    resolver.txt_one(domain, record);
    resolver
}

/// A resolver that serves one TXT record for one name and delegates the rest.
struct OverrideResolver<'a> {
    inner: &'a dyn Resolver,
    name: String,
    value: String,
}

impl Resolver for OverrideResolver<'_> {
    fn resolve(
        &self,
        name: &str,
        rtype: RecordType,
    ) -> Result<Answer, talon_mail_core::ResolveError> {
        if rtype == RecordType::Txt && talon_mail_core::resolver::normalize_name(name) == self.name
        {
            return Ok(Answer {
                rcode: talon_mail_core::Rcode::NoError,
                records: vec![talon_mail_core::Record {
                    name: self.name.clone(),
                    ttl: 3600,
                    data: talon_mail_core::Rdata::Txt(vec![self.value.clone()]),
                }],
            });
        }
        self.inner.resolve(name, rtype)
    }

    fn is_live(&self) -> bool {
        self.inner.is_live()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn missing_record() {
        let report = check("example.com", &StaticResolver::new());
        assert_eq!(codes(&report), vec!["spf.record.missing"]);
    }

    #[test]
    fn multiple_records() {
        let mut resolver = StaticResolver::new();
        resolver.txt(
            "example.com",
            &[&["v=spf1 -all"], &["v=spf1 include:x.example -all"]],
        );
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.record.multiple"));
    }

    #[test]
    fn open_all_and_softfail() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("example.com", "v=spf1 ip4:192.0.2.0/24 +all");
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.all.open"));

        let mut resolver = StaticResolver::new();
        resolver.txt_one("example.com", "v=spf1 ip4:192.0.2.0/24 ~all");
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.all.softfail"));
        assert!(codes(&report).contains(&"spf.cidr-present"));
    }

    #[test]
    fn missing_all() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("example.com", "v=spf1 ip4:192.0.2.1");
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.all.missing"));
    }

    #[test]
    fn ptr_and_redirect_after_all() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("example.com", "v=spf1 ptr redirect=_spf.other.example -all");
        resolver.txt_one("_spf.other.example", "v=spf1 -all");
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.ptr-present"));
        assert!(codes(&report).contains(&"spf.redirect-after-all"));
    }

    #[test]
    fn duplicates_macro_and_lookup_count() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "example.com",
            "v=spf1 include:%{d}.spf.example include:%{d}.spf.example a mx -all",
        );
        resolver.txt_one("example.com.spf.example", "v=spf1 ip4:192.0.2.0/24 -all");
        resolver.mx("example.com", &[(10, "mx.example.com")]);
        resolver.a("mx.example.com", &["192.0.2.10"]);
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.mechanism.duplicate"));
        assert!(codes(&report).contains(&"spf.macro-present"));
        let facts = &report.facts;
        assert_eq!(facts["lookups"], 4); // 2 includes + a + mx
    }

    #[test]
    fn over_ten_lookups() {
        let mut resolver = StaticResolver::new();
        let mut record = String::from("v=spf1");
        for i in 0..11 {
            record.push_str(&format!(" include:i{i}.example"));
            resolver.txt_one(&format!("i{i}.example"), "v=spf1 -all");
        }
        record.push_str(" -all");
        resolver.txt_one("example.com", &record);
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.lookups.over-ten"));
    }

    #[test]
    fn void_lookups_and_mx_over_ten() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "example.com",
            "v=spf1 include:absent.example include:absent2.example mx -all",
        );
        let mut mx = Vec::new();
        for i in 0..11 {
            mx.push((10u16, format!("mx{i}.example")));
        }
        resolver.mx(
            "example.com",
            &mx.iter().map(|(p, h)| (*p, h.as_str())).collect::<Vec<_>>(),
        );
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.void-lookups"));
        assert!(codes(&report).contains(&"spf.mx-over-ten"));
    }

    #[test]
    fn include_depth_is_bounded() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("example.com", "v=spf1 include:d0.example -all");
        for i in 0..15 {
            resolver.txt_one(
                &format!("d{i}.example"),
                &format!("v=spf1 include:d{}.example -all", i + 1),
            );
        }
        let report = check("example.com", &resolver);
        assert!(codes(&report).contains(&"spf.include.depth-exceeded"));
    }

    #[test]
    fn generate_round_trips_clean() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_spf.provider.example", "v=spf1 ip4:198.51.100.0/24 -all");
        let generated = generate(
            &GenerateOptions {
                domain: "example.com".into(),
                includes: vec!["_spf.provider.example".into()],
                ip4: vec!["192.0.2.0/24".into()],
                ip6: vec!["2001:db8::/32".into()],
                a: true,
                mx: true,
                all: "fail".into(),
                flatten: false,
            },
            &resolver,
        );
        assert_eq!(
            generated.value,
            "v=spf1 include:_spf.provider.example ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx -all"
        );
        assert_eq!(
            generated.report.errors(),
            0,
            "{:?}",
            generated.report.findings
        );
    }

    #[test]
    fn flatten_reduces_lookups_to_zero() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_spf.provider.example",
            "v=spf1 include:_spf.inner.example ip4:198.51.100.0/24 mx -all",
        );
        resolver.txt_one("_spf.inner.example", "v=spf1 ip4:203.0.113.0/24 -all");
        resolver.mx("_spf.provider.example", &[(10, "mail.provider.example")]);
        resolver.a("mail.provider.example", &["198.51.100.7"]);
        let generated = generate(
            &GenerateOptions {
                domain: "example.com".into(),
                includes: vec!["_spf.provider.example".into()],
                ip4: vec!["198.51.100.0/24".into()],
                all: "fail".into(),
                flatten: true,
                ..Default::default()
            },
            &resolver,
        );
        assert!(generated.value.ends_with("-all"));
        assert!(generated.value.contains("ip4:203.0.113.0/24"));
        assert!(generated.value.contains("ip4:198.51.100.7"));
        assert_eq!(generated.lookups_after, 0);
        assert!(generated.lookups_before >= 3);
        // The duplicates are collapsed.
        assert_eq!(generated.value.matches("ip4:198.51.100.0/24").count(), 1);
        assert_eq!(
            generated.report.errors(),
            0,
            "{:?}",
            generated.report.findings
        );
    }
}
