//! Fixture-driven tests for the built-in web rule pack.
//!
//! `tests/fixtures/web/base.json` is a deliberately clean HTTPS page: every rule must stay silent
//! on it. Each file under `tests/fixtures/web/cases/` maps a rule id to a *minimal mutation* of
//! that page (a few `ops`) that must make the rule fire, plus optional `near_miss` mutations that
//! look similar but must NOT fire it. Together they are the mutation control for the pack:
//!
//! * the clean page proves every rule can stay quiet;
//! * the mutated page proves the same rule can fire, and fires for the stated reason;
//! * the near misses pin the rule's boundaries;
//! * removing the rule from the pack removes the finding, so the finding really came from it.
//!
//! `every_rule_has_a_fixture` fails when a rule is added to `rules/web/rules.json` without a case
//! (and when a case names a rule that no longer exists).
//!
//! Strings in fixtures may contain `<~>`, which is removed on load. It lets credential-shaped test
//! tokens live in the repo split in two so secret scanners do not mistake them for real ones.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use talon::web::record::WebRecord;
use talon::web::report::{render, Format, ReportInput};
use talon::web::rules::{Finding, RuleSet, Severity};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/web")
}

fn unsplit(s: &str) -> String {
    s.replace("<~>", "")
}

/// Mutable fixture state that ops edit before it is normalised into a `WebRecord`.
#[derive(Clone)]
struct Fx {
    url: String,
    status: u16,
    req: Vec<(String, String)>,
    resp: Vec<(String, String)>,
    body: String,
}

fn pairs_from_object(v: &Value) -> Vec<(String, String)> {
    v.as_object()
        .map(|o| {
            o.iter()
                .map(|(k, v)| (k.clone(), unsplit(v.as_str().unwrap_or(""))))
                .collect()
        })
        .unwrap_or_default()
}

fn pairs_from_array(v: &Value) -> Vec<(String, String)> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|p| {
                    (
                        p[0].as_str().unwrap_or("").to_string(),
                        unsplit(p[1].as_str().unwrap_or("")),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn load_base() -> Fx {
    let v: Value =
        serde_json::from_str(&fs::read_to_string(fixtures().join("base.json")).unwrap()).unwrap();
    Fx {
        url: v["url"].as_str().unwrap().to_string(),
        status: v["status"].as_u64().unwrap() as u16,
        req: pairs_from_object(&v["request_headers"]),
        resp: pairs_from_array(&v["response_headers"]),
        body: unsplit(v["body"].as_str().unwrap()),
    }
}

fn apply(fx: &mut Fx, ops: &[Value]) {
    for op in ops {
        let s = |k: &str| {
            unsplit(
                op[k]
                    .as_str()
                    .unwrap_or_else(|| panic!("op {op} lacks {k}")),
            )
        };
        match op["op"].as_str().unwrap() {
            "remove_header" => {
                let n = s("name");
                fx.resp.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
            }
            "set_header" | "set_content_type" => {
                let (n, v) = if op["op"] == "set_content_type" {
                    ("Content-Type".to_string(), s("value"))
                } else {
                    (s("name"), s("value"))
                };
                fx.resp.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
                fx.resp.push((n, v));
            }
            "add_header" => fx.resp.push((s("name"), s("value"))),
            "add_cookie" => fx.resp.push(("Set-Cookie".into(), s("value"))),
            "set_request_header" => {
                let n = s("name");
                fx.req.retain(|(k, _)| !k.eq_ignore_ascii_case(&n));
                fx.req.push((n, s("value")));
            }
            "set_body" => fx.body = s("text"),
            "append_body" => fx.body.push_str(&s("text")),
            "set_url" => fx.url = s("url"),
            "set_status" => fx.status = op["value"].as_u64().unwrap() as u16,
            other => panic!("unknown fixture op {other}"),
        }
    }
}

fn build(fx: &Fx) -> WebRecord {
    let mut r = WebRecord::new(fx.url.clone(), "fixture");
    r.file = "fixture.json".into();
    r.status = fx.status;
    r.set_request_headers(fx.req.clone());
    r.set_response_headers(fx.resp.clone());
    r.body = fx.body.clone();
    r.body_len = fx.body.len() as u64;
    r
}

fn run(rules: &RuleSet, rec: &WebRecord) -> Vec<Finding> {
    let mut out = Vec::new();
    rules.evaluate(rec, &mut out);
    out
}

fn ids(f: &[Finding]) -> BTreeSet<String> {
    f.iter().map(|f| f.rule.clone()).collect()
}

/// `(rule id, case)` for every fixture case in every file.
fn all_cases() -> Vec<(String, Value)> {
    let mut out = Vec::new();
    let mut files: Vec<_> = fs::read_dir(fixtures().join("cases"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    for f in files {
        let v: Value = serde_json::from_str(&fs::read_to_string(&f).unwrap()).unwrap();
        for (k, c) in v.as_object().unwrap() {
            out.push((k.clone(), c.clone()));
        }
    }
    out
}

fn ops_of(v: &Value) -> Vec<Value> {
    v["ops"].as_array().cloned().unwrap_or_default()
}

#[test]
fn every_rule_has_a_fixture() {
    let rules = RuleSet::builtin().unwrap();
    let have: BTreeSet<String> = all_cases().into_iter().map(|(k, _)| k).collect();
    let want: BTreeSet<String> = rules.rules.iter().map(|r| r.id.clone()).collect();
    let missing: Vec<_> = want.difference(&have).collect();
    let orphans: Vec<_> = have.difference(&want).collect();
    assert!(
        missing.is_empty(),
        "rules without a fixture case: {missing:?}"
    );
    assert!(
        orphans.is_empty(),
        "fixture cases for unknown rules: {orphans:?}"
    );
    let mut seen = BTreeSet::new();
    for (k, _) in all_cases() {
        assert!(seen.insert(k.clone()), "duplicate fixture case for {k}");
    }
}

#[test]
fn clean_baseline_page_triggers_no_rule() {
    let rules = RuleSet::builtin().unwrap();
    let rec = build(&load_base());
    let findings = run(&rules, &rec);
    assert!(
        findings.is_empty(),
        "the clean page must be silent: {findings:#?}"
    );
}

#[test]
fn each_mutation_fires_exactly_its_rule() {
    let rules = RuleSet::builtin().unwrap();
    for (id, case) in all_cases() {
        let ops = ops_of(&case);
        assert!(
            !ops.is_empty(),
            "{id}: a mutation case needs at least one op"
        );
        let mut fx = load_base();
        apply(&mut fx, &ops);
        let rec = build(&fx);
        let findings = run(&rules, &rec);
        let mut expected: BTreeSet<String> = BTreeSet::from([id.clone()]);
        for a in case["also"].as_array().cloned().unwrap_or_default() {
            expected.insert(a.as_str().unwrap().to_string());
        }
        assert_eq!(
            ids(&findings),
            expected,
            "{id}: mutated page should trigger exactly the expected rules; findings: {findings:#?}"
        );
        let want = unsplit(
            case["expect"]
                .as_str()
                .unwrap_or_else(|| panic!("{id}: missing expect")),
        );
        let target: Vec<_> = findings.iter().filter(|f| f.rule == id).collect();
        assert!(
            target.iter().any(|f| f.evidence.contains(&want)),
            "{id}: evidence should contain {want:?}, got {:?}",
            target.iter().map(|f| &f.evidence).collect::<Vec<_>>()
        );
        // The rule's severity in the finding matches the rule data (library table may override).
        let rule = rules.rule(&id).unwrap();
        assert!(target.iter().all(|f| f.severity.is_some()));
        if id != "SS-WEB-JSLIB-001" {
            assert!(
                target.iter().all(|f| f.severity == Some(rule.severity)),
                "{id}"
            );
        }
    }
}

#[test]
fn near_misses_do_not_fire_the_rule() {
    let rules = RuleSet::builtin().unwrap();
    let mut n = 0;
    for (id, case) in all_cases() {
        let main_ops = ops_of(&case);
        for nm in case["near_miss"].as_array().cloned().unwrap_or_default() {
            let name = nm["name"].as_str().unwrap().to_string();
            let ops = ops_of(&nm);
            assert_ne!(
                ops, main_ops,
                "{id}/{name}: a near miss must differ from the positive case"
            );
            let mut fx = load_base();
            apply(&mut fx, &ops);
            let findings = run(&rules, &build(&fx));
            assert!(
                !ids(&findings).contains(&id),
                "{id}: near miss {name:?} must not fire; findings: {findings:#?}"
            );
            n += 1;
        }
    }
    assert!(
        n >= 60,
        "expected a healthy number of near-miss cases, found {n}"
    );
}

#[test]
fn removing_a_rule_removes_its_finding_and_only_its_finding() {
    let full = RuleSet::builtin().unwrap();
    for (id, case) in all_cases() {
        let mut fx = load_base();
        apply(&mut fx, &ops_of(&case));
        let rec = build(&fx);
        let with = run(&full, &rec);
        let mut cut = RuleSet::builtin().unwrap();
        cut.rules.retain(|r| r.id != id);
        let without = run(&cut, &rec);
        assert!(with.iter().any(|f| f.rule == id), "{id}");
        assert!(
            !without.iter().any(|f| f.rule == id),
            "{id}: finding must vanish with the rule"
        );
        assert_eq!(
            without.len(),
            with.iter().filter(|f| f.rule != id).count(),
            "{id}: other findings must be unaffected"
        );
    }
}

#[test]
fn rule_parameters_are_data_driven() {
    // Mutation control on the *rule data*: lowering the HSTS threshold in the JSON changes the
    // verdict for the same record, so the threshold really comes from rules.json.
    let src =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/web/rules.json"))
            .unwrap();
    let mut fx = load_base();
    apply(
        &mut fx,
        &[
            serde_json::json!({"op":"set_header","name":"Strict-Transport-Security","value":"max-age=300"}),
        ],
    );
    let rec = build(&fx);
    let strict = RuleSet::from_json(&src).unwrap();
    assert!(ids(&run(&strict, &rec)).contains("SS-WEB-HDR-008"));
    assert!(src.contains("\"min_age\": 15552000"));
    let lax = RuleSet::from_json(&src.replace("\"min_age\": 15552000", "\"min_age\": 60")).unwrap();
    assert!(!ids(&run(&lax, &rec)).contains("SS-WEB-HDR-008"));
}

#[test]
fn secrets_never_leak_into_any_output_format() {
    let rules = RuleSet::builtin().unwrap();
    let mut checked = 0;
    for (id, case) in all_cases() {
        let leaks: Vec<String> = case["no_leak"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .map(|v| unsplit(v.as_str().unwrap()))
            .collect();
        if leaks.is_empty() {
            continue;
        }
        let mut fx = load_base();
        apply(&mut fx, &ops_of(&case));
        let findings = run(&rules, &build(&fx));
        assert!(!findings.is_empty(), "{id}");
        let warnings: Vec<String> = Vec::new();
        for format in [Format::Jsonl, Format::Json, Format::Sarif, Format::Junit] {
            let text = render(
                format,
                &ReportInput {
                    rules: &rules,
                    active: &findings,
                    suppressed: &[],
                    fail_on: Some(Severity::Low),
                    warnings: &warnings,
                    inputs: 1,
                    records: 1,
                    skipped: 0,
                    truncated: 0,
                    contacts: None,
                },
            );
            for leak in &leaks {
                assert!(
                    !text.contains(leak.as_str()),
                    "{id}: secret material {leak:?} leaked into {format:?} output"
                );
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 14,
        "the leak check should cover the secret rules, covered {checked}"
    );
}

#[test]
fn records_without_captured_headers_skip_header_rules() {
    // A saved-HTML or webfold-WARC record has no headers; that must not read as "all missing".
    let rules = RuleSet::builtin().unwrap();
    let mut rec = WebRecord::new("https://app.example.test/", "fixture");
    rec.status = 200;
    rec.content_type = "text/html".into();
    rec.body = "<html><body><p>hi</p></body></html>".into();
    rec.headers_captured = false;
    assert!(run(&rules, &rec).is_empty());
    rec.headers_captured = true;
    let f = run(&rules, &rec);
    assert!(
        ids(&f).contains("SS-WEB-HDR-001"),
        "with headers captured, the absence is reported"
    );
}

#[test]
fn builtin_rule_metadata_is_complete() {
    let rules = RuleSet::builtin().unwrap();
    for r in &rules.rules {
        assert!(r.id.starts_with("SS-WEB-"), "{}", r.id);
        assert!(r.reference.starts_with("https://"), "{}", r.id);
        assert!(
            !r.title.is_empty() && !r.description.is_empty() && !r.remediation.is_empty(),
            "{}",
            r.id
        );
        if r.advisory {
            assert_eq!(
                r.severity,
                Severity::Info,
                "{}: advisory rules are info-level",
                r.id
            );
        }
    }
    // Severity spread sanity: the pack is not all one level.
    let kinds: BTreeSet<_> = rules.rules.iter().map(|r| r.severity).collect();
    assert!(kinds.len() >= 4);
}

#[test]
fn catalogue_file_is_up_to_date() {
    let rules = RuleSet::builtin().unwrap();
    let generated = talon::web::catalogue::markdown(&rules);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/WEB-RULES.md");
    let on_disk = fs::read_to_string(&path).unwrap_or_default();
    assert!(
        generated == on_disk,
        "docs/WEB-RULES.md is stale; regenerate with: cargo run --bin talon-scan -- --print-web-catalogue > docs/WEB-RULES.md"
    );
}
