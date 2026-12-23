//! Lookalike domain candidates, registration state, optional RDAP and the
//! reverse match against a brand list.
//!
//! Candidate generation covers the families named in the item: bitsquatting,
//! deletion, transposition, repetition, keyboard and alphabet substitution,
//! insertion, vowel swap, singular/plural, hyphenation and joined forms,
//! homoglyphs (Unicode confusables, single characters and sequences),
//! punycode (encode every candidate, decode any `xn--` candidate) and TLD
//! swap. Each candidate is capped and deduplicated: at most
//! [`MAX_CANDIDATES`] survive, so a run is a bounded number of DNS queries.

use serde_json::json;
use std::collections::BTreeMap;
use talon_mail_core::domain::{ascii_name, registrable_domain};
use talon_mail_core::{Fetcher, Finding, RecordType, Report, Resolver};

/// The hard cap on generated candidates (one DNS read each).
pub const MAX_CANDIDATES: usize = 2000;

/// The TLDs the TLD-swap family tries.
pub const SWAP_TLDS: &[&str] = &[
    "com", "net", "org", "io", "co", "au", "cloud", "app", "dev", "ai", "xyz", "online", "top",
    "site", "shop", "store", "tech", "digital",
];

/// The families, in the order they are tried when a candidate collides.
pub const FAMILIES: &[&str] = &[
    "bitsquatting",
    "deletion",
    "transposition",
    "repetition",
    "substitution-keyboard",
    "substitution-alphabet",
    "insertion",
    "vowel-swap",
    "singular-plural",
    "hyphenation",
    "joined",
    "homoglyph-char",
    "homoglyph-sequence",
    "punycode",
    "tld-swap",
];

/// The default alphabet for insertion and full-alphabet substitution.
pub const DEFAULT_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz0123456789-";

/// One generated candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateSpec {
    /// The candidate domain (ASCII where possible, Unicode for homoglyphs).
    pub domain: String,
    /// The family that produced it.
    pub family: &'static str,
}

/// The keyboard-adjacent neighbours of a character.
fn keyboard_neighbours(c: char) -> &'static [char] {
    match c {
        'q' => &['w', 'a', '1'],
        'w' => &['q', 'e', 's', '2'],
        'e' => &['w', 'r', 'd', '3'],
        'r' => &['e', 't', 'f', '4'],
        't' => &['r', 'y', 'g', '5'],
        'y' => &['t', 'u', 'h', '6'],
        'u' => &['y', 'i', 'j', '7'],
        'i' => &['u', 'o', 'k', '8'],
        'o' => &['i', 'p', 'l', '9'],
        'p' => &['o', '0'],
        'a' => &['q', 'w', 's', 'z'],
        's' => &['a', 'w', 'e', 'd', 'x', 'z'],
        'd' => &['s', 'e', 'r', 'f', 'c', 'x'],
        'f' => &['d', 'r', 't', 'g', 'v', 'c'],
        'g' => &['f', 't', 'y', 'h', 'b', 'v'],
        'h' => &['g', 'y', 'u', 'j', 'n', 'b'],
        'j' => &['h', 'u', 'i', 'k', 'm', 'n'],
        'k' => &['j', 'i', 'o', 'l', 'm'],
        'l' => &['k', 'o', 'p'],
        'z' => &['a', 's', 'x'],
        'x' => &['z', 's', 'd', 'c'],
        'c' => &['x', 'd', 'f', 'v'],
        'v' => &['c', 'f', 'g', 'b'],
        'b' => &['v', 'g', 'h', 'n'],
        'n' => &['b', 'h', 'j', 'm'],
        'm' => &['n', 'j', 'k'],
        _ => &[],
    }
}

/// Curated Unicode confusables for generation. `unicode-security`'s skeleton
/// gives the canonical direction (used for scoring and the reverse match);
/// this table is the inverse direction it does not expose, and it covers the
/// scripts that matter for our brands: Latin, Cyrillic, Greek, digits.
const HOMOGLYPHS: &[(char, &[&str])] = &[
    ('a', &["а", "α", "4"]),
    ('b', &["ь", "6"]),
    ('c', &["с", "ϲ"]),
    ('d', &["ԁ", "cl"]),
    ('e', &["е", "ε"]),
    ('g', &["ɡ", "q"]),
    ('h', &["һ", "n"]),
    ('i', &["і", "ι", "1", "l"]),
    ('j', &["ј"]),
    ('k', &["к", "κ"]),
    ('l', &["ӏ", "1", "i"]),
    ('m', &["м", "rn"]),
    ('n', &["п", "h"]),
    ('o', &["о", "ο", "0"]),
    ('p', &["р", "ρ"]),
    ('q', &["ԛ", "g"]),
    ('s', &["ѕ", "5"]),
    ('t', &["т", "τ"]),
    ('u', &["и", "υ"]),
    ('v', &["ν", "ѵ"]),
    ('w', &["ш", "vv"]),
    ('x', &["х", "χ"]),
    ('y', &["у", "γ"]),
    ('z', &["з", "2"]),
];

/// Sequence homoglyphs (two ASCII characters that look like one, and the
/// reverse direction).
const SEQUENCE_HOMOGLYPHS: &[(&str, &str)] = &[("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u")];

fn push_unique(out: &mut Vec<CandidateSpec>, domain: String, family: &'static str) {
    if out.len() >= MAX_CANDIDATES {
        return;
    }
    if !out.iter().any(|c| c.domain == domain) {
        out.push(CandidateSpec { domain, family });
    }
}

/// Generate the candidates for `domain` using `alphabet` for the insertion
/// and full-alphabet substitution families.
pub fn generate_with_alphabet(domain: &str, alphabet: &str) -> Vec<CandidateSpec> {
    let domain = domain.trim_end_matches('.');
    let (label, suffix) = match domain.split_once('.') {
        Some((label, suffix)) => (label, Some(suffix)),
        None => (domain, None),
    };
    let with_suffix = |candidate: &str| match suffix {
        Some(suffix) => format!("{candidate}.{suffix}"),
        None => candidate.to_string(),
    };
    let chars: Vec<char> = label.chars().collect();
    let mut out: Vec<CandidateSpec> = Vec::new();
    let alphabet_chars: Vec<char> = alphabet.chars().collect();

    // bitsquatting: one bit flipped per byte of the ASCII form
    for (index, c) in chars.iter().enumerate() {
        let byte = *c as u32;
        for bit in 0..8u32 {
            let flipped = byte ^ (1 << bit);
            if let Some(new) = char::from_u32(flipped) {
                if new.is_ascii_alphanumeric() && new != *c {
                    let mut candidate = chars.clone();
                    candidate[index] = new;
                    push_unique(
                        &mut out,
                        with_suffix(&candidate.iter().collect::<String>()),
                        "bitsquatting",
                    );
                }
            }
        }
    }
    // deletion
    for index in 0..chars.len() {
        let mut candidate = chars.clone();
        candidate.remove(index);
        if !candidate.is_empty() {
            push_unique(
                &mut out,
                with_suffix(&candidate.iter().collect::<String>()),
                "deletion",
            );
        }
    }
    // transposition
    for index in 0..chars.len().saturating_sub(1) {
        let mut candidate = chars.clone();
        candidate.swap(index, index + 1);
        push_unique(
            &mut out,
            with_suffix(&candidate.iter().collect::<String>()),
            "transposition",
        );
    }
    // repetition
    for index in 0..chars.len() {
        let mut candidate = chars.clone();
        candidate.insert(index, chars[index]);
        push_unique(
            &mut out,
            with_suffix(&candidate.iter().collect::<String>()),
            "repetition",
        );
    }
    // substitution: keyboard adjacent
    for (index, c) in chars.iter().enumerate() {
        for neighbour in keyboard_neighbours(*c) {
            let mut candidate = chars.clone();
            candidate[index] = *neighbour;
            push_unique(
                &mut out,
                with_suffix(&candidate.iter().collect::<String>()),
                "substitution-keyboard",
            );
        }
    }
    // substitution: the whole alphabet
    for (index, c) in chars.iter().enumerate() {
        for replacement in &alphabet_chars {
            if replacement == c {
                continue;
            }
            let mut candidate = chars.clone();
            candidate[index] = *replacement;
            push_unique(
                &mut out,
                with_suffix(&candidate.iter().collect::<String>()),
                "substitution-alphabet",
            );
        }
    }
    // insertion
    for index in 0..=chars.len() {
        for inserted in &alphabet_chars {
            let mut candidate = chars.clone();
            candidate.insert(index, *inserted);
            push_unique(
                &mut out,
                with_suffix(&candidate.iter().collect::<String>()),
                "insertion",
            );
        }
    }
    // vowel swap
    const VOWELS: &[char] = &['a', 'e', 'i', 'o', 'u'];
    for (index, c) in chars.iter().enumerate() {
        if !VOWELS.contains(c) {
            continue;
        }
        for vowel in VOWELS {
            if vowel == c {
                continue;
            }
            let mut candidate = chars.clone();
            candidate[index] = *vowel;
            push_unique(
                &mut out,
                with_suffix(&candidate.iter().collect::<String>()),
                "vowel-swap",
            );
        }
    }
    // singular/plural
    let label_string: String = chars.iter().collect();
    if let Some(stripped) = label_string.strip_suffix('s') {
        push_unique(&mut out, with_suffix(stripped), "singular-plural");
    } else {
        push_unique(
            &mut out,
            with_suffix(&format!("{label_string}s")),
            "singular-plural",
        );
    }
    // hyphenation and joined forms
    for index in 1..chars.len() {
        let mut candidate = chars.clone();
        candidate.insert(index, '-');
        push_unique(
            &mut out,
            with_suffix(&candidate.iter().collect::<String>()),
            "hyphenation",
        );
    }
    if label_string.contains('-') {
        push_unique(
            &mut out,
            with_suffix(&label_string.replace('-', "")),
            "joined",
        );
    } else if let Some(suffix) = suffix {
        push_unique(&mut out, format!("{label_string}-{suffix}"), "hyphenation");
        push_unique(&mut out, format!("{label_string}{suffix}"), "joined");
    }
    // homoglyphs: single characters and sequences
    for (index, c) in chars.iter().enumerate() {
        if let Some((_, alternatives)) = HOMOGLYPHS.iter().find(|(from, _)| from == c) {
            for alternative in *alternatives {
                if alternative.chars().count() == 1 {
                    let mut candidate = chars.clone();
                    candidate[index] = alternative.chars().next().unwrap();
                    push_unique(
                        &mut out,
                        with_suffix(&candidate.iter().collect::<String>()),
                        "homoglyph-char",
                    );
                }
            }
        }
    }
    for (from, to) in SEQUENCE_HOMOGLYPHS {
        if label_string.contains(from) {
            push_unique(
                &mut out,
                with_suffix(&label_string.replacen(from, to, 1)),
                "homoglyph-sequence",
            );
        }
        if label_string.contains(to) {
            push_unique(
                &mut out,
                with_suffix(&label_string.replacen(to, from, 1)),
                "homoglyph-sequence",
            );
        }
    }
    // punycode: encode every candidate so far; decode any xn-- label
    for spec in out.clone() {
        if let Ok(ascii) = idna::domain_to_ascii(&spec.domain) {
            if ascii != spec.domain {
                push_unique(&mut out, ascii, "punycode");
            }
        }
    }
    for spec in out.clone() {
        if let Some((first, rest)) = spec.domain.split_once('.') {
            if first.starts_with("xn--") {
                let (decoded, _) = idna::domain_to_unicode(&spec.domain);
                if decoded != spec.domain {
                    push_unique(&mut out, decoded, "punycode");
                }
                let _ = rest;
            }
        }
    }
    // TLD swap
    if let Some((_, suffix)) = domain.split_once('.') {
        let base = domain.trim_end_matches(&format!(".{suffix}"));
        for tld in SWAP_TLDS {
            if *tld != suffix {
                push_unique(&mut out, format!("{base}.{tld}"), "tld-swap");
            }
        }
    }
    out
}

/// Generate with [`DEFAULT_ALPHABET`].
pub fn generate(domain: &str) -> Vec<CandidateSpec> {
    generate_with_alphabet(domain, DEFAULT_ALPHABET)
}

/// Levenshtein distance.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            current[j + 1] = (previous[j + 1] + 1)
                .min(current[j] + 1)
                .min(previous[j] + cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

/// Normalised similarity in 0..=1 (1 is identical).
pub fn similarity(a: &str, b: &str) -> f64 {
    let max = a.chars().count().max(b.chars().count());
    if max == 0 {
        return 1.0;
    }
    1.0 - levenshtein(a, b) as f64 / max as f64
}

/// Lowercase, no trailing dot, Unicode preserved (the form confusable
/// analysis runs on; DNS reads use [`ascii_name`] instead).
pub fn unicode_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_lowercase()
}

/// The confusable skeleton of a domain, via unicode-security.
pub fn skeleton(domain: &str) -> String {
    unicode_security::skeleton(domain).collect()
}

/// The best brand match for a suspicious domain, with the reason and score.
pub fn closest_brand(domain: &str, brands: &[String]) -> Option<(String, f64, String)> {
    let domain = unicode_name(domain);
    let domain_skeleton = skeleton(&domain);
    let domain_registrable = registrable_domain(&domain);
    let mut best: Option<(String, f64, String)> = None;
    for brand in brands {
        let brand = unicode_name(brand);
        let brand_skeleton = skeleton(&brand);
        let brand_registrable = registrable_domain(&brand);
        let mut score = similarity(&domain, &brand);
        let mut reason = format!("Levenshtein similarity {score:.2}");
        if domain_skeleton == brand_skeleton {
            score = 1.0;
            reason = "confusable skeleton equality (unicode-security)".to_string();
        } else if domain_registrable == brand_registrable {
            score = score.max(0.9);
            reason = format!("shared registrable domain {domain_registrable}");
        } else if domain.contains(&brand) || brand.contains(&domain) {
            score = score.max(0.8);
            reason = "one label is a substring of the other".to_string();
        } else if 1.0 - score < 0.35 {
            reason = format!("Levenshtein distance under 0.35 ({score:.2})");
        } else {
            continue;
        }
        if best.as_ref().map(|(_, s, _)| score > *s).unwrap_or(true) {
            best = Some((brand, score, reason));
        }
    }
    best
}

/// One checked candidate.
#[derive(Debug, Clone)]
pub struct CheckedCandidate {
    /// The candidate domain.
    pub domain: String,
    /// The family.
    pub family: String,
    /// The similarity to the original (0..1).
    pub score: f64,
    /// Registered (true), unregistered (false), or unresolved (null).
    pub registered: Option<bool>,
    /// A/AAAA answers.
    pub addresses: Vec<String>,
    /// Whether the candidate has MX records.
    pub mx: bool,
    /// RDAP registration date, when asked and available.
    pub registered_at: Option<String>,
    /// RDAP registrar, when asked and available.
    pub registrar: Option<String>,
    /// The HTTPS title, when probed.
    pub title: Option<String>,
}

/// Options for `lookalike check`.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The domain to build candidates around.
    pub domain: String,
    /// Brand domains for the reverse match.
    pub against: Vec<String>,
    /// Ask RDAP for registration data.
    pub rdap: bool,
    /// Fetch HTTPS titles of registered candidates.
    pub probe: bool,
}

/// The outcome of `lookalike check`.
#[derive(Debug, Clone)]
pub struct Analysis {
    /// Every checked candidate.
    pub candidates: Vec<CheckedCandidate>,
    /// Counts per family.
    pub family_counts: BTreeMap<String, usize>,
    /// The reverse match against the brand list, if any.
    pub brand_match: Option<(String, f64, String)>,
    /// The report (findings plus the watchlist facts).
    pub report: Report,
}

fn registration_state(
    domain: &str,
    resolver: &dyn Resolver,
) -> (Option<bool>, Vec<String>, bool, bool) {
    let mut records = Vec::new();
    let mut nxdomain = 0;
    let mut error = false;
    for rtype in [RecordType::Ns, RecordType::A, RecordType::Aaaa] {
        match resolver.resolve(domain, rtype) {
            Ok(answer) => {
                if answer.is_nxdomain() {
                    nxdomain += 1;
                }
                for record in answer.records {
                    match record.data {
                        talon_mail_core::Rdata::A(ip) => records.push(ip.to_string()),
                        talon_mail_core::Rdata::Aaaa(ip) => records.push(ip.to_string()),
                        talon_mail_core::Rdata::Ns(ns) => records.push(format!("NS {ns}")),
                        _ => {}
                    }
                }
            }
            Err(_) => error = true,
        }
    }
    let registered = if !records.is_empty() {
        Some(true)
    } else if error {
        None
    } else if nxdomain == 3 {
        Some(false)
    } else {
        Some(true)
    };
    let mx = if registered == Some(true) {
        resolver
            .resolve(domain, RecordType::Mx)
            .map(|answer| !answer.mx().is_empty())
            .unwrap_or(false)
    } else {
        false
    };
    (registered, records, mx, error)
}

fn rdap_lookup(domain: &str, fetcher: &dyn Fetcher) -> (Option<String>, Option<String>, bool) {
    let bootstrap_url = "https://data.iana.org/rdap/dns.json";
    let bootstrap = match fetcher.get(bootstrap_url) {
        Ok(fetched) if fetched.is_success() => fetched.text(),
        _ => return (None, None, false),
    };
    let value: serde_json::Value = match serde_json::from_str(&bootstrap) {
        Ok(value) => value,
        Err(_) => return (None, None, false),
    };
    let tld = domain.rsplit('.').next().unwrap_or("");
    let mut server: Option<String> = None;
    if let Some(services) = value.get("services").and_then(|s| s.as_array()) {
        for service in services {
            let Some(entry) = service.as_array() else {
                continue;
            };
            if entry.len() < 2 {
                continue;
            }
            let tlds = entry[0].as_array().cloned().unwrap_or_default();
            if tlds.iter().any(|t| t.as_str() == Some(tld)) {
                if let Some(url) = entry[1].as_array().and_then(|u| u.first()) {
                    server = url.as_str().map(|s| s.trim_end_matches('/').to_string());
                }
                break;
            }
        }
    }
    let Some(server) = server else {
        return (None, None, false);
    };
    let url = format!("{server}/domain/{domain}");
    let fetched = match fetcher.get(&url) {
        Ok(fetched) if fetched.is_success() => fetched,
        _ => return (None, None, false),
    };
    let value: serde_json::Value = match serde_json::from_str(&fetched.text()) {
        Ok(value) => value,
        Err(_) => return (None, None, false),
    };
    let mut registered_at = None;
    if let Some(events) = value.get("events").and_then(|e| e.as_array()) {
        for event in events {
            if event.get("eventAction").and_then(|a| a.as_str()) == Some("registration") {
                registered_at = event
                    .get("eventDate")
                    .and_then(|d| d.as_str())
                    .map(str::to_string);
            }
        }
    }
    let mut registrar = None;
    if let Some(entities) = value.get("entities").and_then(|e| e.as_array()) {
        for entity in entities {
            if entity
                .get("roles")
                .and_then(|r| r.as_array())
                .map(|roles| roles.iter().any(|role| role.as_str() == Some("registrar")))
                == Some(true)
            {
                for vcard in entity
                    .get("vcardArray")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flat_map(|v| v.iter())
                {
                    if let Some(items) = vcard.as_array() {
                        for item in items {
                            if item
                                .as_array()
                                .map(|fields| fields.first().and_then(|f| f.as_str()) == Some("fn"))
                                .unwrap_or(false)
                            {
                                registrar = item
                                    .as_array()
                                    .and_then(|fields| fields.get(3))
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                        }
                    }
                }
            }
        }
    }
    (registered_at, registrar, true)
}

fn extract_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after = lower[start..].find('>')? + start + 1;
    let end = lower[after..].find("</title")? + after;
    let title = body[after..end].trim();
    if title.is_empty() {
        None
    } else {
        Some(talon_mail_core::util::truncate(title, 120))
    }
}

/// Run the lookalike check.
pub fn check(options: &Options, resolver: &dyn Resolver, fetcher: &dyn Fetcher) -> Analysis {
    let original = unicode_name(&options.domain);
    let specs = generate(&original);
    let mut family_counts: BTreeMap<String, usize> = BTreeMap::new();
    for spec in &specs {
        *family_counts.entry(spec.family.to_string()).or_insert(0) += 1;
    }
    let mut candidates = Vec::new();
    let mut unresolved = 0;
    let mut registered_count = 0;
    let mut mx_count = 0;
    for spec in &specs {
        let ascii = ascii_name(&spec.domain);
        let (registered, addresses, mx, error) = registration_state(&ascii, resolver);
        if error {
            unresolved += 1;
        }
        if registered == Some(true) {
            registered_count += 1;
        }
        if mx {
            mx_count += 1;
        }
        let mut registered_at = None;
        let mut registrar = None;
        if options.rdap && registered == Some(true) {
            let (at, reg, _) = rdap_lookup(&ascii, fetcher);
            registered_at = at;
            registrar = reg;
        }
        let mut title = None;
        if options.probe && registered == Some(true) {
            let url = format!("https://{}/", ascii);
            if let Ok(fetched) = fetcher.get(&url) {
                title = extract_title(&fetched.text());
            }
        }
        let score = if skeleton(&spec.domain) == skeleton(&original) {
            1.0
        } else if spec.domain.contains("xn--") {
            {
                let (decoded, _) = idna::domain_to_unicode(&spec.domain);
                if decoded == original {
                    0.95
                } else {
                    similarity(&spec.domain, &original)
                }
            }
        } else {
            similarity(&spec.domain, &original)
        };
        candidates.push(CheckedCandidate {
            domain: spec.domain.clone(),
            family: spec.family.to_string(),
            score,
            registered,
            addresses,
            mx,
            registered_at,
            registrar,
            title,
        });
    }

    let brand_match = if options.against.is_empty() {
        None
    } else {
        closest_brand(&original, &options.against)
    };

    let mut report = Report::new(original.clone());
    if unresolved > 0 {
        report.add(Finding::warn(
            "lookalike.unresolved",
            format!("{unresolved} candidate(s) had no answer (timeout or resolver error)"),
            format!("of {} candidates", candidates.len()),
            "lookalike check: a bounded DNS read per candidate",
        ));
    }
    if let Some((brand, score, reason)) = &brand_match {
        report.add(Finding::error(
            "lookalike.match",
            format!("{original} is a lookalike of {brand} (score {score:.2}: {reason})"),
            original.clone(),
            "confusable skeleton / normalized Levenshtein",
        ));
    }
    let watchlist: Vec<serde_json::Value> = candidates
        .iter()
        .filter(|c| c.registered == Some(true))
        .map(|c| {
            json!({
                "domain": c.domain,
                "family": c.family,
                "score": c.score,
                "addresses": c.addresses,
                "mx": c.mx,
                "registered_at": c.registered_at,
                "registrar": c.registrar,
                "title": c.title,
            })
        })
        .collect();
    report.facts = json!({
        "original": original,
        "candidates": candidates.len(),
        "families": family_counts,
        "registered": registered_count,
        "mx_bearing": mx_count,
        "unresolved": unresolved,
        "brand_match": brand_match,
        "watchlist": watchlist,
        "family_weights": {
            "homoglyph-char": 1.0,
            "homoglyph-sequence": 1.0,
            "punycode": 0.95,
            "bitsquatting": 0.8,
            "substitution-keyboard": 0.8,
            "transposition": 0.8,
            "deletion": 0.7,
            "insertion": 0.7,
            "substitution-alphabet": 0.6,
            "vowel-swap": 0.6,
            "repetition": 0.6,
            "singular-plural": 0.6,
            "hyphenation": 0.5,
            "joined": 0.5,
            "tld-swap": 0.5,
        },
        "grade": report.grade().as_str(),
    });
    Analysis {
        candidates,
        family_counts,
        brand_match,
        report,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use talon_mail_core::{StaticFetcher, StaticResolver};

    #[test]
    fn insertion_count_is_exact() {
        let alphabet = "ab";
        let candidates = generate_with_alphabet("xy", alphabet);
        let insertions: Vec<&CandidateSpec> = candidates
            .iter()
            .filter(|c| c.family == "insertion")
            .collect();
        // (len + 1) positions * alphabet size
        assert_eq!(insertions.len(), (2 + 1) * 2);
        assert!(insertions.iter().any(|c| c.domain == "axy"));
        assert!(insertions.iter().any(|c| c.domain == "xya"));
    }

    #[test]
    fn candidate_cap_is_enforced() {
        let candidates = generate("averylongbrandlabel.example");
        assert!(candidates.len() <= MAX_CANDIDATES);
    }

    #[test]
    fn greek_omicron_homoglyph_matches_google() {
        let brands = vec!["google.com".to_string()];
        let match_ = closest_brand("gοοgle.com", &brands).unwrap();
        assert_eq!(match_.0, "google.com");
        assert_eq!(match_.1, 1.0);
    }

    #[test]
    fn cyrillic_a_matches_example() {
        let brands = vec!["example.org".to_string()];
        let match_ = closest_brand("exаmple.org", &brands).unwrap();
        assert_eq!(match_.0, "example.org");
        assert_eq!(match_.1, 1.0);
    }

    #[test]
    fn rn_sequence_skeleton_matches_m() {
        // unicode-security's skeleton folds the sequence "rn" onto "m".
        assert_eq!(skeleton("rnicrosoft.com"), skeleton("microsoft.com"));
        let brands = vec!["microsoft.com".to_string()];
        assert!(closest_brand("rnicrosoft.com", &brands).is_some());
    }

    #[test]
    fn punycode_encode_decode_round_trips() {
        let ascii = idna::domain_to_ascii("exаmple.org").unwrap();
        let (decoded, _) = idna::domain_to_unicode(&ascii);
        assert_eq!(decoded, "exаmple.org");
        assert!(generate("exаmple.org")
            .iter()
            .any(|c| c.family == "punycode"));
    }

    #[test]
    fn registered_candidates_are_watchlisted() {
        let mut resolver = StaticResolver::new();
        resolver.a("examplle.com", &["192.0.2.50"]);
        resolver.mx("examplle.com", &[(10, "mx.examplle.com")]);
        resolver.nxdomain("example.com");
        for spec in generate("example.com") {
            if spec.domain != "examplle.com" && spec.family != "tld-swap" {
                resolver.nxdomain(&spec.domain);
            }
        }
        let analysis = check(
            &Options {
                domain: "example.com".into(),
                against: vec!["example.com".into()],
                rdap: false,
                probe: false,
            },
            &resolver,
            &StaticFetcher::new(),
        );
        let found = analysis
            .candidates
            .iter()
            .find(|c| c.domain == "examplle.com")
            .unwrap();
        assert_eq!(found.registered, Some(true));
        assert!(found.mx);
        assert!(analysis.report.facts["watchlist"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["domain"] == "examplle.com"));
    }

    #[test]
    fn tld_swap_and_families_are_present() {
        let families: Vec<&str> = generate("example.com").iter().map(|c| c.family).collect();
        for family in [
            "bitsquatting",
            "deletion",
            "transposition",
            "repetition",
            "tld-swap",
        ] {
            assert!(families.contains(&family), "missing {family}");
        }
    }

    #[test]
    fn rdap_bootstrap_reads_the_registry_server() {
        let mut fetcher = StaticFetcher::new();
        fetcher.text(
            "https://data.iana.org/rdap/dns.json",
            "application/json",
            r#"{"services": [[["com"], ["https://rdap.example.com/"]]]}"#,
        );
        fetcher.text(
            "https://rdap.example.com/domain/example.com",
            "application/json",
            r#"{"events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]}]}"#,
        );
        let (registered_at, registrar, ok) = rdap_lookup("example.com", &fetcher);
        assert!(ok);
        assert_eq!(registered_at.as_deref(), Some("1995-08-14T04:00:00Z"));
        assert_eq!(registrar.as_deref(), Some("Example Registrar"));
    }
}
