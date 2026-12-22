//! Report writers: JSON Lines, a single JSON document, SARIF 2.1.0 and JUnit XML.
//!
//! Output is deterministic: findings are sorted (severity descending, then rule, URL, source,
//! evidence), JSON objects have sorted keys, and no timestamps, durations or host names are
//! emitted, so two runs over the same input are byte-identical.

use super::baseline::Suppression;
use super::rules::{Finding, Rule, RuleSet, Severity};
use super::util::fnv1a_hex;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// One JSON object per line (default; matches the plain `talon-scan` convention).
    Jsonl,
    /// One JSON document with a summary.
    Json,
    /// SARIF 2.1.0.
    Sarif,
    /// JUnit XML.
    Junit,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s {
            "jsonl" => Some(Format::Jsonl),
            "json" => Some(Format::Json),
            "sarif" => Some(Format::Sarif),
            "junit" => Some(Format::Junit),
            _ => None,
        }
    }
}

/// Everything a writer needs.
pub struct ReportInput<'a> {
    pub rules: &'a RuleSet,
    pub active: &'a [Finding],
    pub suppressed: &'a [(Finding, Suppression)],
    /// Minimum severity that fails the run; `None` = never fail on severity (custom-rule
    /// findings, which have no severity, always count).
    pub fail_on: Option<Severity>,
    pub warnings: &'a [String],
    pub inputs: usize,
    pub records: usize,
    pub skipped: usize,
    pub truncated: usize,
    /// The disclosure contact per scanned host ([`super::contact`]); `Some` adds the
    /// `disclosure_contacts` section to the JSON document and nothing to the other formats.
    pub contacts: Option<&'a [super::contact::Contact]>,
}

/// Does this finding fail the run under the `fail_on` threshold?
pub fn is_gating(f: &Finding, fail_on: Option<Severity>) -> bool {
    match f.severity {
        None => true,
        Some(s) => fail_on.is_some_and(|t| s >= t),
    }
}

/// Sort findings into the canonical order and drop exact duplicates.
pub fn sort_findings(v: &mut Vec<Finding>) {
    v.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.url.cmp(&b.url))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
    v.dedup();
}

fn finding_json(f: &Finding, rules: &RuleSet, sup: Option<&Suppression>) -> Value {
    let rule = rules.rule(&f.rule);
    let mut o = Map::new();
    o.insert("rule".into(), json!(f.rule));
    o.insert(
        "severity".into(),
        f.severity.map_or(Value::Null, |s| json!(s.as_str())),
    );
    o.insert("advisory".into(), json!(f.advisory));
    o.insert("title".into(), rule.map_or(Value::Null, |r| json!(r.title)));
    o.insert("url".into(), json!(f.url));
    o.insert("source".into(), json!(f.source));
    o.insert("file".into(), json!(f.file));
    o.insert("evidence".into(), json!(f.evidence));
    o.insert(
        "reference".into(),
        rule.map_or(Value::Null, |r| json!(r.reference)),
    );
    o.insert(
        "cwe".into(),
        rule.and_then(|r| r.cwe.as_ref())
            .map_or(Value::Null, |c| json!(c)),
    );
    if let Some(s) = sup {
        o.insert(
            "suppression".into(),
            json!({"reason": s.reason, "expires": s.expires.to_string()}),
        );
    }
    Value::Object(o)
}

fn counts(active: &[Finding]) -> BTreeMap<&'static str, usize> {
    let mut m: BTreeMap<&'static str, usize> =
        Severity::ALL.iter().map(|s| (s.as_str(), 0)).collect();
    for f in active {
        if let Some(s) = f.severity {
            *m.entry(s.as_str()).or_insert(0) += 1;
        } else {
            *m.entry("unrated").or_insert(0) += 1;
        }
    }
    m
}

/// Render in the requested format. All formats end with a newline.
pub fn render(format: Format, input: &ReportInput<'_>) -> String {
    match format {
        Format::Jsonl => render_jsonl(input),
        Format::Json => render_json(input),
        Format::Sarif => render_sarif(input),
        Format::Junit => render_junit(input),
    }
}

fn render_jsonl(input: &ReportInput<'_>) -> String {
    let mut out = String::new();
    for f in input.active {
        out.push_str(&finding_json(f, input.rules, None).to_string());
        out.push('\n');
    }
    out
}

fn render_json(input: &ReportInput<'_>) -> String {
    let gating = input
        .active
        .iter()
        .filter(|f| is_gating(f, input.fail_on))
        .count();
    let mut doc = json!({
        "schema": "talon.web.report/1",
        "tool": {"name": "talon-scan", "version": env!("CARGO_PKG_VERSION")},
        "summary": {
            "inputs": input.inputs,
            "records": input.records,
            "skipped": input.skipped,
            "truncated_bodies": input.truncated,
            "findings": input.active.len(),
            "suppressed": input.suppressed.len(),
            "gating": gating,
            "fail_on": input.fail_on.map_or("none", Severity::as_str),
            "by_severity": counts(input.active),
        },
        "findings": input.active.iter().map(|f| finding_json(f, input.rules, None)).collect::<Vec<_>>(),
        "suppressed": input.suppressed.iter().map(|(f, s)| finding_json(f, input.rules, Some(s))).collect::<Vec<_>>(),
        "warnings": input.warnings,
    });
    if let Some(contacts) = input.contacts {
        doc["disclosure_contacts"] = json!(contacts);
    }
    let mut s = serde_json::to_string_pretty(&doc).unwrap_or_default();
    s.push('\n');
    s
}

/// Percent-encode a path for use as a SARIF artifact URI (keeps `/`, drops backslashes).
fn uri_path(p: &str) -> String {
    let p = p.replace('\\', "/");
    let mut out = String::new();
    for b in p.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sarif_rule(r: &Rule) -> Value {
    let mut tags = vec![json!("security"), json!(r.category)];
    if let Some(c) = &r.cwe {
        tags.push(json!(format!("external/cwe/{}", c.to_ascii_lowercase())));
    }
    json!({
        "id": r.id,
        "name": r.id,
        "shortDescription": {"text": r.title},
        "fullDescription": {"text": r.description},
        "help": {"text": r.remediation},
        "helpUri": r.reference,
        "defaultConfiguration": {"level": r.severity.sarif_level()},
        "properties": {
            "security-severity": r.severity.security_score(),
            "tags": tags,
            "precision": "medium",
            "advisory": r.advisory,
        },
    })
}

fn render_sarif(input: &ReportInput<'_>) -> String {
    let mut rule_defs: Vec<Value> = input.rules.rules.iter().map(sarif_rule).collect();
    let mut index: BTreeMap<String, usize> = input
        .rules
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| (r.id.clone(), i))
        .collect();
    // Custom (--rules) findings get a minimal rule entry each, in first-seen (sorted) order.
    for f in input
        .active
        .iter()
        .chain(input.suppressed.iter().map(|(f, _)| f))
    {
        if !index.contains_key(&f.rule) {
            index.insert(f.rule.clone(), rule_defs.len());
            rule_defs.push(json!({
                "id": f.rule,
                "name": f.rule,
                "shortDescription": {"text": format!("User-supplied rule {}", f.rule)},
                "defaultConfiguration": {"level": "warning"},
            }));
        }
    }
    let result = |f: &Finding, sup: Option<&Suppression>| -> Value {
        let title = input
            .rules
            .rule(&f.rule)
            .map_or(f.rule.as_str(), |r| r.title.as_str());
        let level = f.severity.map_or("warning", Severity::sarif_level);
        let mut o = json!({
            "ruleId": f.rule,
            "ruleIndex": index.get(&f.rule).copied().unwrap_or(0),
            "level": level,
            "message": {"text": format!("{title}: {}", f.evidence)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri_path(&f.file)},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{"name": f.url, "kind": "resource"}],
            }],
            "partialFingerprints": {
                "talonWebV1": fnv1a_hex(&[&f.rule, &f.url, &f.evidence]),
            },
            "properties": {
                "url": f.url,
                "source": f.source,
                "evidence": f.evidence,
                "severity": f.severity.map_or("unrated", Severity::as_str),
                "advisory": f.advisory,
            },
        });
        if let (Some(s), Some(obj)) = (sup, o.as_object_mut()) {
            obj.insert(
                "suppressions".into(),
                json!([{"kind": "external", "status": "accepted", "justification": format!("{} (expires {})", s.reason, s.expires)}]),
            );
        }
        o
    };
    let mut results: Vec<Value> = input.active.iter().map(|f| result(f, None)).collect();
    results.extend(input.suppressed.iter().map(|(f, s)| result(f, Some(s))));
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "talon-scan",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/webfold-ai/talon",
                "rules": rule_defs,
            }},
            "results": results,
        }],
    });
    let mut s = serde_json::to_string_pretty(&doc).unwrap_or_default();
    s.push('\n');
    s
}

/// Escape text for XML and drop characters XML 1.0 cannot represent.
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 => {}
            c if matches!(c as u32, 0xFFFE | 0xFFFF) => {}
            c => out.push(c),
        }
    }
    out
}

fn render_junit(input: &ReportInput<'_>) -> String {
    let mut cases = String::new();
    let mut tests = 0usize;
    let mut failures = 0usize;
    let mut skipped = 0usize;
    let mut with_findings = std::collections::BTreeSet::new();
    let class_of = |rule: &str| -> String {
        let cat = input
            .rules
            .rule(rule)
            .map_or("custom", |r| r.category.as_str());
        format!("talon.web.{cat}")
    };
    for f in input.active {
        with_findings.insert(f.rule.clone());
        tests += 1;
        let name = format!("{} {}", f.rule, f.url);
        let sev = f.severity.map_or("unrated", Severity::as_str);
        let title = input
            .rules
            .rule(&f.rule)
            .map_or(f.rule.as_str(), |r| r.title.as_str());
        if is_gating(f, input.fail_on) {
            failures += 1;
            cases.push_str(&format!(
                "    <testcase classname=\"{}\" name=\"{}\" time=\"0\">\n      <failure message=\"{}\" type=\"{}\">{}</failure>\n    </testcase>\n",
                xml_escape(&class_of(&f.rule)),
                xml_escape(&name),
                xml_escape(&format!("{title}: {}", f.evidence)),
                sev,
                xml_escape(&format!("source: {}\nurl: {}\nevidence: {}", f.source, f.url, f.evidence)),
            ));
        } else {
            cases.push_str(&format!(
                "    <testcase classname=\"{}\" name=\"{}\" time=\"0\">\n      <system-out>{}</system-out>\n    </testcase>\n",
                xml_escape(&class_of(&f.rule)),
                xml_escape(&name),
                xml_escape(&format!("non-gating ({sev}): {title}: {}", f.evidence)),
            ));
        }
    }
    for (f, s) in input.suppressed {
        with_findings.insert(f.rule.clone());
        tests += 1;
        skipped += 1;
        cases.push_str(&format!(
            "    <testcase classname=\"{}\" name=\"{}\" time=\"0\">\n      <skipped message=\"{}\"/>\n    </testcase>\n",
            xml_escape(&class_of(&f.rule)),
            xml_escape(&format!("{} {}", f.rule, f.url)),
            xml_escape(&format!("suppressed by baseline until {}: {}", s.expires, s.reason)),
        ));
    }
    for r in &input.rules.rules {
        if !with_findings.contains(&r.id) {
            tests += 1;
            cases.push_str(&format!(
                "    <testcase classname=\"{}\" name=\"{}\" time=\"0\"/>\n",
                xml_escape(&class_of(&r.id)),
                xml_escape(&r.id)
            ));
        }
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"talon-scan web\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\" time=\"0\">\n  <testsuite name=\"talon.web\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\" skipped=\"{skipped}\" time=\"0\">\n{cases}  </testsuite>\n</testsuites>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(rule: &str, sev: Option<Severity>, ev: &str) -> Finding {
        Finding {
            rule: rule.into(),
            severity: sev,
            advisory: false,
            url: "https://a.test/p?q=1".into(),
            source: "har:x.har#entries[0]".into(),
            file: "dir with space/x.har".into(),
            evidence: ev.into(),
        }
    }

    #[test]
    fn xml_escaping_strips_control_chars() {
        assert_eq!(
            xml_escape("a<b>&\"'\u{0}\u{1}c\n"),
            "a&lt;b&gt;&amp;&quot;&apos;c\n"
        );
    }

    #[test]
    fn sorting_is_severity_then_rule_and_dedups() {
        let mut v = vec![
            f("SS-WEB-B", Some(Severity::Low), "e"),
            f("SS-WEB-A", Some(Severity::Low), "e"),
            f("SS-WEB-C", Some(Severity::High), "e"),
            f("SS-WEB-A", Some(Severity::Low), "e"),
        ];
        sort_findings(&mut v);
        let ids: Vec<_> = v.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(ids, ["SS-WEB-C", "SS-WEB-A", "SS-WEB-B"]);
    }

    #[test]
    fn gating_respects_threshold_and_unrated() {
        let low = f("R", Some(Severity::Low), "");
        assert!(is_gating(&low, Some(Severity::Low)));
        assert!(!is_gating(&low, Some(Severity::Medium)));
        assert!(!is_gating(&low, None));
        assert!(
            is_gating(&f("R", None, ""), None),
            "unrated custom findings always gate"
        );
    }

    #[test]
    fn uri_path_encodes() {
        assert_eq!(uri_path("dir with space/x.har"), "dir%20with%20space/x.har");
        assert_eq!(uri_path("a\\b"), "a/b");
    }

    #[test]
    fn sarif_has_required_shape() {
        let rules = RuleSet::builtin().unwrap();
        let active = vec![
            f("SS-WEB-HDR-001", Some(Severity::Medium), "x"),
            f("custom-rule", None, "y"),
        ];
        let doc: Value = serde_json::from_str(&render_sarif(&ReportInput {
            rules: &rules,
            active: &active,
            suppressed: &[],
            fail_on: Some(Severity::Low),
            warnings: &[],
            inputs: 1,
            records: 1,
            skipped: 0,
            truncated: 0,
            contacts: None,
        }))
        .unwrap();
        assert_eq!(doc["version"], "2.1.0");
        let run = &doc["runs"][0];
        let defs = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(
            defs.len(),
            rules.rules.len() + 1,
            "custom rule gets an entry"
        );
        let res = run["results"].as_array().unwrap();
        assert_eq!(res.len(), 2);
        for r in res {
            let idx = r["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(
                defs[idx]["id"], r["ruleId"],
                "ruleIndex must point at the rule"
            );
            assert!(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string());
            assert!(
                r["partialFingerprints"]["talonWebV1"]
                    .as_str()
                    .unwrap()
                    .len()
                    == 16
            );
        }
        assert_eq!(res[0]["level"], "warning");
    }

    #[test]
    fn junit_counts_add_up() {
        let rules = RuleSet::builtin().unwrap();
        let active = vec![
            f("SS-WEB-HDR-001", Some(Severity::Medium), "gating"),
            f("SS-WEB-HDR-012", Some(Severity::Info), "non gating"),
        ];
        let sup = vec![(
            f("SS-WEB-HDR-009", Some(Severity::Low), "suppressed"),
            Suppression {
                rule: "SS-WEB-HDR-009".into(),
                url: None,
                source: None,
                evidence_contains: None,
                expires: super::super::util::Date::parse("2030-01-01").unwrap(),
                reason: "r".into(),
            },
        )];
        let xml = render_junit(&ReportInput {
            rules: &rules,
            active: &active,
            suppressed: &sup,
            fail_on: Some(Severity::Low),
            warnings: &[],
            inputs: 1,
            records: 1,
            skipped: 0,
            truncated: 0,
            contacts: None,
        });
        assert!(xml.contains("failures=\"1\""), "{xml}");
        assert!(xml.contains("skipped=\"1\""));
        assert_eq!(xml.matches("<failure ").count(), 1);
        assert!(xml.contains("<skipped message="));
        assert!(xml.contains("<system-out>non-gating"));
        // every rule appears exactly once as either a finding case or a passing case
        let expected_tests = 2 + 1 + rules.rules.len() - 3;
        assert!(
            xml.contains(&format!("tests=\"{expected_tests}\"")),
            "{xml}"
        );
    }
}
