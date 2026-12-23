//! BIMI: record checker, record generator and logo converter.
//!
//! `check` reads `default._bimi.<domain>` TXT, fetches the SVG logo and the
//! authority certificate, validates the logo against the BIMI SVG profile,
//! parses the certificate (logotype hash, subject, expiry, issuer) and checks
//! the DMARC precondition. `generate` emits the record. `convert_logo`
//! validates, sanitises, hashes (the SHA-256 a validated mark certificate must
//! carry) and, with the `previews` feature, rasterises previews.

use aws_lc_rs::digest::{digest, SHA256};
use base64::Engine;
use serde_json::json;
use talon_mail_core::domain::{ascii_name, is_subdomain_of, organizational_domain};
use talon_mail_core::util::to_hex_upper;
use talon_mail_core::{
    Answer, Fetcher, Finding, RecordType, Report, Resolver, StaticFetcher, StaticResolver, TagList,
};

/// The TXT name of the BIMI record.
pub fn record_name(domain: &str) -> String {
    format!("default._bimi.{}", ascii_name(domain))
}

/// The BIMI certificate authority names published by the BIMI Group. Read
/// from <https://bimigroup.org/> on 2026-12-23; a warning only.
const KNOWN_ISSUERS: &[&str] = &[
    "digicert",
    "entrust",
    "sectigo",
    "globalsign",
    "comodo",
    "certum",
    "ssl.com",
];

fn bimi_records(answer: &Answer) -> Vec<String> {
    answer
        .txt()
        .into_iter()
        .filter(|s| s.trim_start().to_ascii_uppercase().starts_with("V=BIMI"))
        .collect()
}

fn dmarc_policy(domain: &str, resolver: &dyn Resolver) -> Option<String> {
    let mut candidates = vec![ascii_name(domain)];
    let org = organizational_domain(domain);
    if org != candidates[0] {
        candidates.push(org);
    }
    for candidate in candidates {
        let answer = resolver
            .resolve(&format!("_dmarc.{candidate}"), RecordType::Txt)
            .unwrap_or_else(|_| Answer::empty());
        for raw in answer.txt() {
            if !raw.trim_start().to_ascii_uppercase().starts_with("V=DMARC") {
                continue;
            }
            let tags = TagList::parse(&raw);
            if let Some(p) = tags.get("p") {
                return Some(p.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Check the BIMI posture of `domain`.
pub fn check(domain: &str, resolver: &dyn Resolver, fetcher: &dyn Fetcher) -> Report {
    let domain = ascii_name(domain);
    let mut report = Report::new(domain.clone());
    let name = record_name(&domain);
    let answer = resolver
        .resolve(&name, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    let records = bimi_records(&answer);
    let mut logo_hash: Option<String> = None;
    if records.is_empty() {
        report.add(Finding::info(
            "bimi.record.missing",
            format!("no BIMI record at {name}: BIMI is optional"),
            format!("{name} TXT: none"),
            "BIMI: draft-blank-ietf-bimi",
        ));
    } else {
        let raw = &records[0];
        let tags = TagList::parse(raw);
        if tags
            .version()
            .map(|v| !v.eq_ignore_ascii_case("BIMI1"))
            .unwrap_or(true)
        {
            report.add(Finding::error(
                "bimi.record.invalid",
                "the record does not start with v=BIMI1",
                raw.clone(),
                "BIMI: draft-blank-ietf-bimi",
            ));
        }
        match tags.get("l") {
            None => report.add(Finding::error(
                "bimi.l.missing",
                "no l= logo URL",
                raw.clone(),
                "BIMI: draft-blank-ietf-bimi",
            )),
            Some(l) => {
                if !l.starts_with("https://") {
                    report.add(Finding::error(
                        "bimi.record.invalid",
                        "the logo URL must be HTTPS",
                        l.to_string(),
                        "BIMI: draft-blank-ietf-bimi",
                    ));
                }
                match fetcher.get(l) {
                    Err(err) => report.add(Finding::error(
                        "bimi.logo.unreachable",
                        format!("cannot fetch {l}: {err}"),
                        l.to_string(),
                        "BIMI: draft-blank-ietf-bimi",
                    )),
                    Ok(fetched) if !fetched.is_success() => report.add(Finding::error(
                        "bimi.logo.unreachable",
                        format!("{l} answered HTTP {}", fetched.status),
                        l.to_string(),
                        "BIMI: draft-blank-ietf-bimi",
                    )),
                    Ok(fetched) => {
                        let text = fetched.text();
                        let violations = validate_svg(&text);
                        let hash = sha256_upper(text.as_bytes());
                        logo_hash = Some(hash.clone());
                        if !violations.is_empty() {
                            report.add(Finding::error(
                                "bimi.logo.noncompliant",
                                format!(
                                    "the logo breaks {} BIMI SVG rule(s): {}",
                                    violations.len(),
                                    violations
                                        .iter()
                                        .map(|v| v.rule)
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ),
                                violations
                                    .iter()
                                    .map(|v| format!("{}: {}", v.rule, v.message))
                                    .collect::<Vec<_>>()
                                    .join("; "),
                                "BIMI SVG profile (bimigroup.org)",
                            ));
                        }
                    }
                }
            }
        }
        match tags.get("a") {
            None | Some("") => report.add(Finding::warn(
                "bimi.a.missing",
                "no authority certificate: most receivers will not display the logo",
                raw.clone(),
                "BIMI: draft-blank-ietf-bimi",
            )),
            Some(a) => check_authority(&mut report, a, &domain, fetcher, logo_hash.as_deref()),
        }
    }

    match dmarc_policy(&domain, resolver).as_deref() {
        Some("quarantine") | Some("reject") => {}
        Some(p) => report.add(Finding::error(
            "bimi.dmarc.not-enforcing",
            format!("DMARC p={p}: BIMI requires p=quarantine or p=reject"),
            format!("_dmarc.{domain} p={p}"),
            "BIMI: draft-blank-ietf-bimi",
        )),
        None => report.add(Finding::error(
            "bimi.dmarc.not-enforcing",
            "no DMARC policy: BIMI requires p=quarantine or p=reject",
            format!("_dmarc.{domain} TXT: none"),
            "BIMI: draft-blank-ietf-bimi",
        )),
    }

    report.facts = json!({
        "record_name": name,
        "records": records.len(),
        "logo_sha256": logo_hash,
        "grade": report.grade().as_str(),
    });
    report
}

fn check_authority(
    report: &mut Report,
    url: &str,
    domain: &str,
    fetcher: &dyn Fetcher,
    logo_hash: Option<&str>,
) {
    if !url.starts_with("https://") {
        report.add(Finding::error(
            "bimi.record.invalid",
            "the authority URL must be HTTPS",
            url.to_string(),
            "BIMI: draft-blank-ietf-bimi",
        ));
        return;
    }
    let fetched = match fetcher.get(url) {
        Ok(fetched) if fetched.is_success() => fetched,
        Ok(fetched) => {
            report.add(Finding::error(
                "bimi.authority.unreachable",
                format!("{url} answered HTTP {}", fetched.status),
                url.to_string(),
                "BIMI: draft-blank-ietf-bimi",
            ));
            return;
        }
        Err(err) => {
            report.add(Finding::error(
                "bimi.authority.unreachable",
                format!("cannot fetch {url}: {err}"),
                url.to_string(),
                "BIMI: draft-blank-ietf-bimi",
            ));
            return;
        }
    };
    let body = fetched.text();
    let pem_body: String = body
        .lines()
        .filter(|line| !line.trim().starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let der = match base64::engine::general_purpose::STANDARD.decode(pem_body.trim()) {
        Ok(der) => der,
        Err(err) => {
            report.add(Finding::error(
                "bimi.authority.unreachable",
                format!("the authority file is not PEM: {err}"),
                url.to_string(),
                "BIMI: draft-blank-ietf-bimi",
            ));
            return;
        }
    };
    let (_, cert) = match x509_parser::parse_x509_certificate(&der) {
        Ok(parsed) => parsed,
        Err(err) => {
            report.add(Finding::error(
                "bimi.authority.unreachable",
                format!("the authority file is not a certificate: {err}"),
                url.to_string(),
                "BIMI: draft-blank-ietf-bimi",
            ));
            return;
        }
    };
    let not_after = cert.validity().not_after.timestamp();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if not_after < now {
        report.add(Finding::error(
            "bimi.authority.expired",
            "the authority certificate has expired",
            url.to_string(),
            "BIMI: draft-blank-ietf-bimi",
        ));
    }

    let mut logotype: Option<Vec<u8>> = None;
    let mut san_names: Vec<String> = Vec::new();
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == "2.5.29.17" {
            if let x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) =
                ext.parsed_extension()
            {
                for name in &san.general_names {
                    if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                        san_names.push(dns.to_ascii_lowercase());
                    }
                }
            }
        }
        if ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.12" {
            logotype = Some(ext.value.to_vec());
        }
    }
    match &logotype {
        None => report.add(Finding::error(
            "bimi.authority.logotype-missing",
            "the certificate carries no logotype extension (1.3.6.1.5.5.7.1.12)",
            url.to_string(),
            "BIMI: draft-blank-ietf-bimi",
        )),
        Some(extension) => {
            if let Some(hash) = logo_hash {
                let digest = hex_to_bytes(hash);
                if !extension
                    .windows(digest.len())
                    .any(|window| window == digest.as_slice())
                {
                    report.add(Finding::error(
                        "bimi.authority.logo-hash-mismatch",
                        format!("the logotype extension does not carry the logo SHA-256 {hash}"),
                        url.to_string(),
                        "BIMI: draft-blank-ietf-bimi",
                    ));
                }
            }
        }
    }

    let mut common_names: Vec<String> = Vec::new();
    for attribute in cert.subject().iter_attributes() {
        if attribute.attr_type().to_id_string() == "2.5.4.3" {
            common_names.push(attribute.as_str().unwrap_or_default().to_ascii_lowercase());
        }
    }
    let covered = common_names
        .iter()
        .chain(san_names.iter())
        .any(|name| is_subdomain_of(domain, name) || wildcard_covers(name, domain));
    if !covered {
        report.add(Finding::error(
            "bimi.authority.subject-mismatch",
            format!(
                "no subject CN or SAN covers {domain} (CN: {}, SAN: {})",
                common_names.join(", "),
                san_names.join(", ")
            ),
            url.to_string(),
            "BIMI: draft-blank-ietf-bimi",
        ));
    }
    let issuer = cert.issuer().to_string().to_ascii_lowercase();
    if !KNOWN_ISSUERS.iter().any(|known| issuer.contains(known)) {
        report.add(Finding::warn(
            "bimi.authority.issuer-unrecognized",
            format!("issuer {issuer:?} is not on the BIMI Group CA list"),
            url.to_string(),
            "BIMI: draft-blank-ietf-bimi",
        ));
    }
}

fn wildcard_covers(name: &str, domain: &str) -> bool {
    let Some(suffix) = name.strip_prefix("*.") else {
        return false;
    };
    let domain = domain.trim_end_matches('.');
    let Some(prefix) = domain.strip_suffix(suffix.trim_end_matches('.')) else {
        return false;
    };
    let label = prefix.trim_end_matches('.');
    !label.is_empty() && !label.contains('.')
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks(2)
        .filter_map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect()
}

/// SHA-256 in uppercase hex.
pub fn sha256_upper(bytes: &[u8]) -> String {
    to_hex_upper(digest(&SHA256, bytes).as_ref())
}

/// One BIMI SVG profile violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Short rule name (`script`, `event-handler`, ...).
    pub rule: &'static str,
    /// What was found.
    pub message: String,
    /// The BIMI rule text.
    pub reference: &'static str,
}

const SVG_REF: &str = "BIMI SVG profile (bimigroup.org)";

fn forbidden_element(name: &str) -> Option<(&'static str, &'static str)> {
    match name.to_ascii_lowercase().as_str() {
        "script" => Some(("script", "scripts are not allowed")),
        "animate" | "animatetransform" | "animatemotion" | "set" => {
            Some(("animation", "animation elements are not allowed"))
        }
        "foreignobject" => Some(("foreign-object", "foreignObject is not allowed")),
        "filter" => Some(("filter", "filters are not allowed")),
        "mask" => Some(("mask", "masks are not allowed")),
        "text" | "tspan" | "textpath" => Some((
            "text",
            "text is not allowed: convert it to paths before publishing",
        )),
        _ => None,
    }
}

/// Validate an SVG against the BIMI SVG profile rules this slice implements.
pub fn validate_svg(svg: &str) -> Vec<Violation> {
    let mut violations = Vec::new();
    if svg.len() > 32 * 1024 {
        violations.push(Violation {
            rule: "file-size",
            message: format!("{} bytes; receivers cap a BIMI SVG at 32 KiB", svg.len()),
            reference: SVG_REF,
        });
    }
    let mut reader = quick_xml::Reader::from_str(svg);
    let mut root_seen = false;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(element))
            | Ok(quick_xml::events::Event::Empty(element)) => {
                let name = element.name().as_ref().to_string();
                if !root_seen {
                    root_seen = true;
                    if !name.eq_ignore_ascii_case("svg") {
                        violations.push(Violation {
                            rule: "root-element",
                            message: format!("root element is {name}, not svg"),
                            reference: SVG_REF,
                        });
                    }
                    if !element
                        .attributes()
                        .flatten()
                        .any(|a| a.key.as_ref().eq_ignore_ascii_case("viewBox"))
                    {
                        violations.push(Violation {
                            rule: "viewbox",
                            message: "no viewBox: a BIMI SVG must have a square viewBox".into(),
                            reference: SVG_REF,
                        });
                    }
                }
                if let Some((rule, message)) = forbidden_element(&name) {
                    violations.push(Violation {
                        rule,
                        message: format!("<{name}>: {message}"),
                        reference: SVG_REF,
                    });
                }
                for attribute in element.attributes().flatten() {
                    let key = attribute.key.as_ref().to_string();
                    let lower = key.to_ascii_lowercase();
                    let value = attribute.value.to_string();
                    if lower.starts_with("on") {
                        violations.push(Violation {
                            rule: "event-handler",
                            message: format!("attribute {key} is an event handler"),
                            reference: SVG_REF,
                        });
                    }
                    if lower == "filter" || lower == "mask" {
                        violations.push(Violation {
                            rule: if lower == "filter" { "filter" } else { "mask" },
                            message: format!("attribute {key} is not allowed"),
                            reference: SVG_REF,
                        });
                    }
                    if (lower == "href" || lower == "xlink:href")
                        && (value.starts_with("http://") || value.starts_with("https://"))
                    {
                        violations.push(Violation {
                            rule: "external-reference",
                            message: format!("{key}={value} is an external reference"),
                            reference: SVG_REF,
                        });
                    }
                    if lower == "style" && value.contains("url(") && !value.contains("url(#") {
                        violations.push(Violation {
                            rule: "external-reference",
                            message: "style url() points outside the document".into(),
                            reference: SVG_REF,
                        });
                    }
                }
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                violations.push(Violation {
                    rule: "xml",
                    message: format!("the SVG is not well-formed XML: {err}"),
                    reference: SVG_REF,
                });
                break;
            }
        }
    }
    // A square viewBox check on the parsed value.
    if let Some(viewbox) = find_attribute(svg, "viewBox") {
        let numbers: Vec<f64> = viewbox
            .split([' ', ','])
            .filter_map(|n| n.trim().parse::<f64>().ok())
            .collect();
        if numbers.len() == 4 && (numbers[2] - numbers[3]).abs() > f64::EPSILON {
            violations.push(Violation {
                rule: "viewbox",
                message: format!("viewBox {viewbox:?} is not square"),
                reference: SVG_REF,
            });
        }
    }
    violations
}

fn find_attribute(svg: &str, name: &str) -> Option<String> {
    let mut reader = quick_xml::Reader::from_str(svg);
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(element))
            | Ok(quick_xml::events::Event::Empty(element)) => {
                for attribute in element.attributes().flatten() {
                    if attribute.key.as_ref().eq_ignore_ascii_case(name) {
                        return Some(attribute.value.to_string());
                    }
                }
            }
            Ok(quick_xml::events::Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// The outcome of `bimi convert-logo`.
#[derive(Debug, Clone)]
pub struct Conversion {
    /// Every violation found in the input.
    pub violations: Vec<Violation>,
    /// The sanitised SVG.
    pub sanitized: String,
    /// Uppercase SHA-256 of the sanitised SVG.
    pub sha256: String,
    /// Preview files written (`<dir>/preview-<px>.png`), when the feature is on.
    pub previews: Vec<String>,
    /// True when a PNG was wrapped (and reported non-compliant for BIMI).
    pub png_wrapped: bool,
    /// Notes for the operator.
    pub notes: Vec<String>,
}

/// Validate and sanitise an SVG (or wrap a PNG) for BIMI.
pub fn convert_logo(
    svg: &str,
    png: Option<&[u8]>,
    previews_dir: Option<&std::path::Path>,
) -> Conversion {
    let mut violations = validate_svg(svg);
    let mut notes = Vec::new();
    let mut png_wrapped = false;
    let source = if let Some(png) = png {
        png_wrapped = true;
        violations.push(Violation {
            rule: "raster",
            message: "BIMI requires a vector SVG; a PNG is only wrapped for review".into(),
            reference: SVG_REF,
        });
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\" viewBox=\"0 0 100 100\"><image width=\"100\" height=\"100\" xlink:href=\"data:image/png;base64,{}\"/></svg>",
            base64::engine::general_purpose::STANDARD.encode(png)
        )
    } else {
        svg.to_string()
    };
    let sanitized = sanitize(&source, &mut violations);
    let sha256 = sha256_upper(sanitized.as_bytes());
    notes.push(format!(
        "the SHA-256 the mark certificate must carry: {sha256}"
    ));
    if violations.iter().any(|v| v.rule == "text") {
        notes.push(
            "text cannot be removed safely: convert every text element to paths in the design tool"
                .to_string(),
        );
    }
    #[cfg(feature = "previews")]
    let previews = previews_dir
        .map(|dir| render_previews(&sanitized, dir))
        .unwrap_or_default();
    #[cfg(not(feature = "previews"))]
    let previews = {
        let _ = previews_dir;
        notes.push(
            "raster previews need the `previews` feature (resvg); not built in this slice"
                .to_string(),
        );
        Vec::new()
    };
    Conversion {
        violations,
        sanitized,
        sha256,
        previews,
        png_wrapped,
        notes,
    }
}

/// Remove what can be removed; leave text (with its violation) and report
/// what is left.
fn sanitize(svg: &str, violations: &mut Vec<Violation>) -> String {
    let mut reader = quick_xml::Reader::from_str(svg);
    reader.config_mut().trim_text(false);
    let mut writer = quick_xml::Writer::new(Vec::new());
    let mut skip_depth = 0usize;
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(element)) => {
                let name = element.name().as_ref().to_string();
                let lower = name.to_ascii_lowercase();
                if skip_depth > 0 {
                    skip_depth += 1;
                    continue;
                }
                if matches!(
                    lower.as_str(),
                    "script"
                        | "animate"
                        | "animatetransform"
                        | "animatemotion"
                        | "set"
                        | "foreignobject"
                        | "filter"
                        | "mask"
                ) {
                    violations.push(Violation {
                        rule: "sanitised",
                        message: format!("<{name}> was removed"),
                        reference: SVG_REF,
                    });
                    skip_depth = 1;
                    continue;
                }
                let mut clean = quick_xml::events::BytesStart::new(&name);
                for attribute in element.attributes().flatten() {
                    let key = attribute.key.as_ref().to_string();
                    let lower_key = key.to_ascii_lowercase();
                    let value = attribute.value.to_string();
                    let external_href = (lower_key == "href" || lower_key == "xlink:href")
                        && (value.starts_with("http://") || value.starts_with("https://"));
                    if lower_key.starts_with("on")
                        || lower_key == "filter"
                        || lower_key == "mask"
                        || external_href
                    {
                        continue;
                    }
                    clean.push_attribute((key.as_str(), value.as_str()));
                }
                let _ = writer.write_event(quick_xml::events::Event::Start(clean));
            }
            Ok(quick_xml::events::Event::End(element)) => {
                if skip_depth > 0 {
                    skip_depth -= 1;
                    continue;
                }
                let _ = writer.write_event(quick_xml::events::Event::End(element));
            }
            Ok(quick_xml::events::Event::Empty(element)) => {
                if skip_depth > 0 {
                    continue;
                }
                let name = element.name().as_ref().to_string();
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "script"
                        | "animate"
                        | "animatetransform"
                        | "animatemotion"
                        | "set"
                        | "foreignobject"
                        | "filter"
                        | "mask"
                ) {
                    violations.push(Violation {
                        rule: "sanitised",
                        message: format!("<{name}/> was removed"),
                        reference: SVG_REF,
                    });
                    continue;
                }
                let mut clean = quick_xml::events::BytesStart::new(&name);
                for attribute in element.attributes().flatten() {
                    let key = attribute.key.as_ref().to_string();
                    let lower_key = key.to_ascii_lowercase();
                    let value = attribute.value.to_string();
                    let external_href = (lower_key == "href" || lower_key == "xlink:href")
                        && (value.starts_with("http://") || value.starts_with("https://"));
                    if lower_key.starts_with("on")
                        || lower_key == "filter"
                        || lower_key == "mask"
                        || external_href
                    {
                        continue;
                    }
                    clean.push_attribute((key.as_str(), value.as_str()));
                }
                let _ = writer.write_event(quick_xml::events::Event::Empty(clean));
            }
            Ok(quick_xml::events::Event::Text(text)) => {
                if skip_depth == 0 {
                    let _ = writer.write_event(quick_xml::events::Event::Text(text));
                }
            }
            Ok(quick_xml::events::Event::CData(text)) => {
                if skip_depth == 0 {
                    let _ = writer.write_event(quick_xml::events::Event::CData(text));
                }
            }
            Ok(quick_xml::events::Event::Decl(decl)) => {
                let _ = writer.write_event(quick_xml::events::Event::Decl(decl));
            }
            Ok(quick_xml::events::Event::Comment(comment)) => {
                if skip_depth == 0 {
                    let _ = writer.write_event(quick_xml::events::Event::Comment(comment));
                }
            }
            Ok(quick_xml::events::Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                violations.push(Violation {
                    rule: "xml",
                    message: format!("stopped at a malformed event: {err}"),
                    reference: SVG_REF,
                });
                break;
            }
        }
    }
    String::from_utf8_lossy(&writer.into_inner()).into_owned()
}

#[cfg(feature = "previews")]
fn render_previews(svg: &str, dir: &std::path::Path) -> Vec<String> {
    let mut written = Vec::new();
    let tree = match resvg::usvg::Tree::from_str(svg, &resvg::usvg::Options::default()) {
        Ok(tree) => tree,
        Err(_) => return written,
    };
    let size = tree.size();
    for px in [16u32, 32, 64, 128] {
        let mut pixmap = match resvg::tiny_skia::Pixmap::new(px, px) {
            Some(pixmap) => pixmap,
            None => continue,
        };
        let scale = px as f32 / size.width().max(size.height());
        let transform = resvg::tiny_skia::Transform::from_scale(scale, scale);
        resvg::render(&tree, transform, &mut pixmap.as_mut());
        let path = dir.join(format!("preview-{px}.png"));
        if pixmap.save_png(&path).is_ok() {
            written.push(path.display().to_string());
        }
    }
    written
}

/// Options for `bimi generate`.
#[derive(Debug, Clone, Default)]
pub struct GenerateOptions {
    /// The domain.
    pub domain: String,
    /// The HTTPS logo URL.
    pub logo_url: String,
    /// The optional HTTPS authority certificate URL.
    pub authority_url: Option<String>,
}

/// The result of `bimi generate`.
#[derive(Debug, Clone)]
pub struct Generated {
    /// The TXT name.
    pub record_name: String,
    /// The TXT value.
    pub value: String,
    /// The round-trip check.
    pub report: Report,
}

/// The smallest SVG the BIMI profile accepts: square, no scripts, no text.
pub const COMPLIANT_SVG: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\"><rect width=\"100\" height=\"100\" fill=\"#0b5\"/></svg>";

/// Build the BIMI record and round-trip it through [`check`].
pub fn generate(options: &GenerateOptions) -> Generated {
    let domain = ascii_name(&options.domain);
    let mut value = format!("v=BIMI1; l={}", options.logo_url);
    if let Some(authority) = &options.authority_url {
        value.push_str(&format!("; a={authority}"));
    }
    let mut resolver = StaticResolver::new();
    resolver.txt_one(&record_name(&domain), &value);
    resolver.txt_one(
        &format!("_dmarc.{domain}"),
        "v=DMARC1; p=reject; rua=mailto:d@example.com",
    );
    let mut fetcher = StaticFetcher::new();
    fetcher.text(&options.logo_url, "image/svg+xml", COMPLIANT_SVG);
    let report = check(&domain, &resolver, &fetcher);
    Generated {
        record_name: record_name(&domain),
        value,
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

    fn checking_resolver() -> StaticResolver {
        let mut resolver = StaticResolver::new();
        resolver.txt_one(
            "_dmarc.example.com",
            "v=DMARC1; p=reject; rua=mailto:d@example.com",
        );
        resolver
    }

    #[test]
    fn logo_validator_catches_the_profile_rules() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 50"><script>alert(1)</script><rect onload="x()" filter="url(#f)" width="10" height="10"/><text>hi</text><animate attributeName="x"/><foreignObject/><image href="https://evil.example/x.png"/></svg>"#;
        let violations = validate_svg(svg);
        let rules: Vec<&str> = violations.iter().map(|v| v.rule).collect();
        for expected in [
            "script",
            "event-handler",
            "filter",
            "text",
            "animation",
            "foreign-object",
            "external-reference",
            "viewbox",
        ] {
            assert!(rules.contains(&expected), "missing {expected}: {rules:?}");
        }
    }

    #[test]
    fn compliant_svg_has_no_violations() {
        assert!(validate_svg(COMPLIANT_SVG).is_empty());
    }

    #[test]
    fn sanitizer_removes_what_it_can_and_keeps_text() {
        let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><script>alert(1)</script><rect onload="x()" width="10" height="10"/><text>hi</text></svg>"#;
        let mut violations = validate_svg(svg);
        let clean = sanitize(svg, &mut violations);
        assert!(!clean.contains("<script"));
        assert!(!clean.contains("onload"));
        assert!(clean.contains("<text"));
        assert!(violations.iter().any(|v| v.rule == "sanitised"));
    }

    #[test]
    fn conversion_hashes_the_final_svg() {
        let conversion = convert_logo(COMPLIANT_SVG, None, None);
        assert!(conversion.violations.is_empty());
        assert_eq!(conversion.sha256.len(), 64);
        assert_eq!(
            conversion.sha256,
            sha256_upper(conversion.sanitized.as_bytes())
        );
        assert!(!conversion.png_wrapped);
    }

    #[test]
    fn png_is_wrapped_and_flagged() {
        let conversion = convert_logo(COMPLIANT_SVG, Some(&[0x89, b'P', b'N', b'G']), None);
        assert!(conversion.png_wrapped);
        assert!(conversion.violations.iter().any(|v| v.rule == "raster"));
        assert!(conversion.sanitized.contains("data:image/png;base64,"));
    }

    #[test]
    fn record_missing_is_informational() {
        let report = check("example.com", &checking_resolver(), &StaticFetcher::new());
        assert!(codes(&report).contains(&"bimi.record.missing"));
        assert_eq!(
            report
                .findings
                .iter()
                .find(|f| f.id == "bimi.record.missing")
                .unwrap()
                .severity,
            Severity::Info
        );
    }

    #[test]
    fn dmarc_precondition_and_missing_authority() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("_dmarc.example.com", "v=DMARC1; p=none");
        resolver.txt_one(
            "default._bimi.example.com",
            "v=BIMI1; l=https://example.com/logo.svg",
        );
        let mut fetcher = StaticFetcher::new();
        fetcher.text(
            "https://example.com/logo.svg",
            "image/svg+xml",
            COMPLIANT_SVG,
        );
        let report = check("example.com", &resolver, &fetcher);
        assert!(codes(&report).contains(&"bimi.dmarc.not-enforcing"));
        assert!(codes(&report).contains(&"bimi.a.missing"));
    }

    #[test]
    fn logo_unreachable_and_noncompliant() {
        let mut resolver = checking_resolver();
        resolver.txt_one(
            "default._bimi.example.com",
            "v=BIMI1; l=https://example.com/logo.svg",
        );
        let report = check("example.com", &resolver, &StaticFetcher::new());
        assert!(codes(&report).contains(&"bimi.logo.unreachable"));

        let mut fetcher = StaticFetcher::new();
        fetcher.text(
            "https://example.com/logo.svg",
            "image/svg+xml",
            "<svg viewBox=\"0 0 1 2\"><script/></svg>",
        );
        let report = check("example.com", &resolver, &fetcher);
        assert!(codes(&report).contains(&"bimi.logo.noncompliant"));
    }

    #[test]
    fn l_missing_and_bad_version() {
        let mut resolver = checking_resolver();
        resolver.txt_one("default._bimi.example.com", "v=BIMI2");
        let report = check("example.com", &resolver, &StaticFetcher::new());
        assert!(codes(&report).contains(&"bimi.record.invalid"));
        assert!(codes(&report).contains(&"bimi.l.missing"));
    }

    #[test]
    fn generate_round_trips_clean() {
        let generated = generate(&GenerateOptions {
            domain: "example.com".into(),
            logo_url: "https://example.com/logo.svg".into(),
            authority_url: None,
        });
        assert_eq!(generated.record_name, "default._bimi.example.com");
        assert_eq!(generated.value, "v=BIMI1; l=https://example.com/logo.svg");
        assert_eq!(
            generated.report.errors(),
            0,
            "{:?}",
            generated.report.findings
        );
    }
}
