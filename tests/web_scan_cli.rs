//! End-to-end tests for `talon-scan --web`: real compiled binary, real input files (HAR, WARC
//! plain/gzip, directories), exit codes, output formats, baseline expiry and determinism.

use serde_json::{json, Value};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_talon-scan"))
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/web")
        .join(name)
}

fn tempdir(name: &str) -> PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!(
        "talon-web-test-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("run talon-scan")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn jsonl(o: &Output) -> Vec<Value> {
    stdout(o)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad JSON line {l:?}: {e}")))
        .collect()
}

fn rules_of(v: &[Value]) -> Vec<String> {
    v.iter()
        .map(|f| f["rule"].as_str().unwrap().to_string())
        .collect()
}

/// A realistic little HAR: an HTML page with several problems, a JS file with a (synthetic) key,
/// a hardened page, and a failed request.
fn sample_har() -> String {
    let aws = format!("{}{}", "AKI", "AQ7ZP3XK9MWB4TN6R"); // synthetic, split so scanners ignore the repo
    let page = "<html><head><script src=\"http://cdn.legacy.test/a.js\"></script></head><body>\
                <form method=\"post\" action=\"/pay\"><input name=\"amount\"></form></body></html>";
    json!({"log": {"version": "1.2", "creator": {"name": "test", "version": "1"}, "entries": [
        {"request": {"method": "GET", "url": "https://shop.example.test/", "headers": [
            {"name": "Origin", "value": "https://evil.test"}, {"name": "Cookie", "value": "sid=topsecretcookie"}]},
         "response": {"status": 200, "headers": [
            {"name": "Content-Type", "value": "text/html"},
            {"name": "Server", "value": "nginx/1.18.0"},
            {"name": "Access-Control-Allow-Origin", "value": "https://evil.test"},
            {"name": "Access-Control-Allow-Credentials", "value": "true"},
            {"name": "Set-Cookie", "value": "sessionid=hunter2hunter2; Path=/"}],
          "content": {"size": page.len(), "mimeType": "text/html", "text": page}}},
        {"request": {"method": "GET", "url": "https://shop.example.test/app.js?token=abc123", "headers": []},
         "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/javascript"}, {"name": "X-Content-Type-Options", "value": "nosniff"}],
          "content": {"size": 60, "mimeType": "application/javascript", "text": format!("var k = \"{aws}\";")}}},
        {"request": {"method": "GET", "url": "https://shop.example.test/gone", "headers": []},
         "response": {"status": 0, "headers": [], "content": {"size": 0}}}
    ]}})
    .to_string()
}

fn write(dir: &Path, name: &str, content: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, content).unwrap();
    p
}

#[test]
fn har_end_to_end_reports_expected_findings_and_never_leaks_credentials() {
    let d = tempdir("har");
    let har = write(&d, "crawl.har", &sample_har());
    let o = run(&["--web", har.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1), "stderr: {}", stderr(&o));
    let findings = jsonl(&o);
    let rules = rules_of(&findings);
    for want in [
        "SS-WEB-HDR-001",    // no CSP
        "SS-WEB-HDR-007",    // no HSTS
        "SS-WEB-CORS-002",   // reflected origin with credentials
        "SS-WEB-COOKIE-001", // no Secure
        "SS-WEB-COOKIE-002", // no HttpOnly
        "SS-WEB-DISC-001",   // nginx/1.18.0
        "SS-WEB-MIXED-001",  // http script on https page
        "SS-WEB-FORM-003",   // post form without token (advisory)
        "SS-WEB-SECRET-001", // AWS key id in JS
    ] {
        assert!(
            rules.contains(&want.to_string()),
            "missing {want}; got {rules:?}"
        );
    }
    let out_all = format!("{}{}", stdout(&o), stderr(&o));
    for secret in [
        "topsecretcookie",
        "hunter2hunter2",
        "Q7ZP3XK9MWB4TN6R",
        "token=abc123",
    ] {
        assert!(!out_all.contains(secret), "{secret} leaked");
    }
    // Stable schema on every line.
    for f in &findings {
        for key in [
            "rule",
            "severity",
            "advisory",
            "title",
            "url",
            "source",
            "file",
            "evidence",
            "reference",
            "cwe",
        ] {
            assert!(f.get(key).is_some(), "finding lacks {key}: {f}");
        }
        assert!(f["source"].as_str().unwrap().starts_with("har:"));
    }
    // The URL's token parameter is masked.
    assert!(findings
        .iter()
        .any(|f| f["url"] == "https://shop.example.test/app.js?token=[REDACTED]"));
    // Failed request is skipped, and reported in the summary line.
    assert!(
        stderr(&o).contains("2 record(s) scanned, 1 skipped"),
        "{}",
        stderr(&o)
    );
    // Sorted by severity (critical first).
    let sevs: Vec<&str> = findings
        .iter()
        .map(|f| f["severity"].as_str().unwrap())
        .collect();
    let order = ["critical", "high", "medium", "low", "info"];
    let ranks: Vec<usize> = sevs
        .iter()
        .map(|s| order.iter().position(|o| o == s).unwrap())
        .collect();
    assert!(
        ranks.windows(2).all(|w| w[0] <= w[1]),
        "not severity-sorted: {sevs:?}"
    );
    fs::remove_dir_all(&d).ok();
}

#[test]
fn output_is_deterministic_in_every_format() {
    let d = tempdir("det");
    let har = write(&d, "crawl.har", &sample_har());
    for fmt in ["jsonl", "json", "sarif", "junit"] {
        let a = run(&["--web", har.to_str().unwrap(), "--format", fmt]);
        let b = run(&["--web", har.to_str().unwrap(), "--format", fmt]);
        assert_eq!(
            a.stdout, b.stdout,
            "{fmt} output differs between identical runs"
        );
        assert!(!a.stdout.is_empty());
    }
    fs::remove_dir_all(&d).ok();
}

#[test]
fn sarif_and_json_and_junit_shapes() {
    let d = tempdir("fmt");
    let har = write(&d, "crawl.har", &sample_har());
    let p = har.to_str().unwrap();

    let sarif: Value =
        serde_json::from_str(&stdout(&run(&["--web", p, "--format", "sarif"]))).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let run0 = &sarif["runs"][0];
    assert_eq!(run0["tool"]["driver"]["name"], "talon-scan");
    assert_eq!(
        run0["tool"]["driver"]["rules"].as_array().unwrap().len(),
        53
    );
    assert!(!run0["results"].as_array().unwrap().is_empty());
    let first = &run0["results"][0];
    assert!(first["message"]["text"].is_string());
    assert!(
        first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("crawl.har")
    );

    let json: Value =
        serde_json::from_str(&stdout(&run(&["--web", p, "--format", "json"]))).unwrap();
    assert_eq!(json["schema"], "talon.web.report/1");
    assert_eq!(json["summary"]["records"], 2);
    assert_eq!(json["summary"]["fail_on"], "low");
    assert!(json["summary"]["gating"].as_u64().unwrap() > 0);
    assert_eq!(
        json["findings"].as_array().unwrap().len() as u64,
        json["summary"]["findings"].as_u64().unwrap()
    );

    let junit = stdout(&run(&["--web", p, "--format", "junit"]));
    assert!(junit.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(junit.contains("<testsuites "));
    assert_eq!(junit.matches("<testsuite ").count(), 1);
    assert_eq!(junit.matches("</testsuite>").count(), 1);
    assert!(junit.matches("<failure ").count() > 0);
    // every <failure> sits inside a testcase
    assert_eq!(
        junit.matches("<failure ").count(),
        junit.matches("</failure>").count()
    );
    fs::remove_dir_all(&d).ok();
}

#[test]
fn output_flag_writes_the_report_to_a_file() {
    let d = tempdir("outfile");
    let har = write(&d, "crawl.har", &sample_har());
    let out = d.join("report.sarif");
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--format",
        "sarif",
        "--output",
        out.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    let v: Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(v["version"], "2.1.0");
    fs::remove_dir_all(&d).ok();
}

#[test]
fn real_webfold_warc_output_is_read_without_inventing_header_findings() {
    // Byte-exact output of webfold's WarcWriter / WarcWriterV2 (see tests/fixtures/web/README):
    // response records hold only the body; status comes from the .cdx sidecar when present.
    for name in ["webfold.warc", "webfold.warc.gz", "webfold-v2.warc.gz"] {
        let p = fixture(name);
        let o = run(&["--web", p.to_str().unwrap(), "--format", "json"]);
        let v: Value = serde_json::from_str(&stdout(&o))
            .unwrap_or_else(|e| panic!("{name}: {e}: {}", stderr(&o)));
        assert_eq!(v["summary"]["records"], 3, "{name}");
        let rules: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule"].as_str().unwrap())
            .collect();
        assert!(rules.contains(&"SS-WEB-MIXED-001"), "{name}: {rules:?}");
        assert!(rules.contains(&"SS-WEB-FORM-003"), "{name}: {rules:?}");
        assert!(rules.contains(&"SS-WEB-JSLIB-001"), "{name}: {rules:?}");
        assert!(
            !rules
                .iter()
                .any(|r| r.starts_with("SS-WEB-HDR-") || r.starts_with("SS-WEB-COOKIE-")),
            "{name}: header rules must be skipped for WARCs without headers: {rules:?}"
        );
        let sources: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["source"].as_str().unwrap())
            .collect();
        assert!(
            sources
                .iter()
                .all(|s| s.starts_with("warc:") && s.contains("#record[")),
            "{sources:?}"
        );
    }
}

#[test]
fn standard_http_block_warc_enables_header_rules() {
    let d = tempdir("stdwarc");
    let http = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: Apache/2.4.41 (Ubuntu)\r\nSet-Cookie: JSESSIONID=abc; Path=/\r\n\r\n<html><body>hi</body></html>";
    let mut warc = Vec::new();
    warc.extend_from_slice(b"WARC/1.0\r\nWARC-Type: warcinfo\r\nContent-Length: 0\r\n\r\n\r\n\r\n");
    warc.extend_from_slice(
        format!(
            "WARC/1.0\r\nWARC-Type: response\r\nWARC-Target-URI: https://std.example.test/\r\nContent-Type: application/http; msgtype=response\r\nContent-Length: {}\r\n\r\n{http}\r\n\r\n",
            http.len()
        )
        .as_bytes(),
    );
    let p = d.join("std.warc");
    fs::write(&p, &warc).unwrap();
    // gzip the same bytes as one member
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&warc).unwrap();
    let gz = d.join("std.warc.gz");
    fs::write(&gz, enc.finish().unwrap()).unwrap();
    for f in [&p, &gz] {
        let o = run(&["--web", f.to_str().unwrap()]);
        let rules = rules_of(&jsonl(&o));
        for want in [
            "SS-WEB-HDR-001",
            "SS-WEB-DISC-001",
            "SS-WEB-COOKIE-002",
            "SS-WEB-COOKIE-001",
        ] {
            assert!(
                rules.contains(&want.to_string()),
                "{}: missing {want} in {rules:?}",
                f.display()
            );
        }
    }
    fs::remove_dir_all(&d).ok();
}

#[test]
fn html_directory_with_and_without_base_url() {
    let d = tempdir("htmldir");
    let site = d.join("site");
    fs::create_dir_all(site.join("js")).unwrap();
    write(&site, "index.html", "<html><body><script src=\"http://cdn.legacy.test/x.js\"></script><pre>-----BEGIN RSA PRIVATE KEY-----</pre></body></html>");
    write(&site.join("js"), "jquery-1.12.4.min.js", "var a=1;");
    let s = site.to_str().unwrap();

    let with = run(&["--web", s, "--base-url", "https://site.test"]);
    let rules = rules_of(&jsonl(&with));
    assert!(rules.contains(&"SS-WEB-MIXED-001".to_string()), "{rules:?}");
    assert!(rules.contains(&"SS-WEB-SECRET-009".to_string()));
    assert!(rules.contains(&"SS-WEB-JSLIB-001".to_string()));
    assert!(jsonl(&with)
        .iter()
        .any(|f| f["url"] == "https://site.test/index.html"));
    assert!(
        !rules.iter().any(|r| r.starts_with("SS-WEB-HDR-")),
        "saved files carry no headers"
    );

    let without = run(&["--web", s]);
    let rules = rules_of(&jsonl(&without));
    assert!(
        rules.contains(&"SS-WEB-SECRET-009".to_string()),
        "content rules need no URL"
    );
    assert!(
        !rules.contains(&"SS-WEB-MIXED-001".to_string()),
        "scheme rules need --base-url"
    );
    assert!(jsonl(&without)
        .iter()
        .any(|f| f["url"] == "file:///index.html"));
    fs::remove_dir_all(&d).ok();
}

#[test]
fn exit_codes_and_fail_on() {
    let d = tempdir("exit");
    let clean = write(
        &d,
        "clean.html",
        "<html><body><p>nothing here</p></body></html>",
    );
    let o = run(&["--web", clean.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(o.stdout.is_empty());

    let dirty = write(
        &d,
        "dirty.html",
        "<html><body><pre>-----BEGIN RSA PRIVATE KEY-----</pre></body></html>",
    );
    assert_eq!(
        run(&["--web", dirty.to_str().unwrap()]).status.code(),
        Some(1)
    );
    // critical finding still gates at the highest threshold, never gates at `none`
    assert_eq!(
        run(&["--web", dirty.to_str().unwrap(), "--fail-on", "critical"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run(&["--web", dirty.to_str().unwrap(), "--fail-on", "none"])
            .status
            .code(),
        Some(0)
    );

    // info-level only (e-mail) does not fail by default, does at --fail-on info
    let info = write(
        &d,
        "info.html",
        "<html><body><p>mail jane.doe@example.org</p></body></html>",
    );
    let o = run(&["--web", info.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    assert!(
        stdout(&o).contains("SS-WEB-PII-001"),
        "info findings are still reported"
    );
    assert_eq!(
        run(&["--web", info.to_str().unwrap(), "--fail-on", "info"])
            .status
            .code(),
        Some(1)
    );

    // errors
    assert_eq!(
        run(&["--web", "/nonexistent/talon-web-input"])
            .status
            .code(),
        Some(2)
    );
    let unknown = write(&d, "capture.bin", "x");
    let o = run(&["--web", unknown.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("--input"));
    assert_eq!(
        run(&["--web", clean.to_str().unwrap(), "--fail-on", "bogus"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(&["--web", clean.to_str().unwrap(), "--format", "xml"])
            .status
            .code(),
        Some(2)
    );
    // web-only flags without --web are rejected rather than silently ignored
    let o = run(&[d.to_str().unwrap(), "--input", "har"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("require --web"));
    fs::remove_dir_all(&d).ok();
}

#[test]
fn corrupt_inputs_fail_closed_but_keep_earlier_findings() {
    let d = tempdir("corrupt");
    // Truncated webfold-style WARC: first record complete (has a private key), second cut short.
    let good = fs::read(fixture("webfold.warc")).unwrap();
    let key = b"-----BEGIN RSA PRIVATE KEY-----";
    let mut bytes = format!(
        "WARC/1.0\r\nWARC-Type: response\r\nWARC-Target-URI: https://k.example.test/\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        key.len()
    )
    .into_bytes();
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(&good[..good.len() / 2]);
    let p = d.join("cut.warc");
    fs::write(&p, &bytes).unwrap();
    let o = run(&["--web", p.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(
        stdout(&o).contains("SS-WEB-SECRET-009"),
        "findings before the damage are kept"
    );
    assert!(stderr(&o).contains("error"));

    let bad_har = write(&d, "bad.har", "{\"log\": {\"entries\": [ {\"request\": ");
    let o = run(&["--web", bad_har.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    let not_har = write(&d, "other.har", "{\"hello\": 1}");
    assert_eq!(
        run(&["--web", not_har.to_str().unwrap()]).status.code(),
        Some(2)
    );
    let not_warc = write(&d, "x.warc", "this is not a warc");
    assert_eq!(
        run(&["--web", not_warc.to_str().unwrap()]).status.code(),
        Some(2)
    );
    fs::remove_dir_all(&d).ok();
}

#[test]
fn baseline_suppresses_until_expiry() {
    let d = tempdir("baseline");
    let page = write(
        &d,
        "p.html",
        "<html><body><pre>-----BEGIN RSA PRIVATE KEY-----</pre></body></html>",
    );
    let p = page.to_str().unwrap();
    let bl = write(
        &d,
        "baseline.json",
        r#"{"version":1,"suppressions":[{"rule":"SS-WEB-SECRET-009","url":"file:///*","expires":"2026-12-31","reason":"known test fixture"}]}"#,
    );
    let b = bl.to_str().unwrap();

    let ok = run(&["--web", p, "--baseline", b, "--today", "2026-12-31"]);
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
    assert!(ok.stdout.is_empty());
    assert!(stderr(&ok).contains("1 suppressed by baseline"));

    let expired = run(&["--web", p, "--baseline", b, "--today", "2027-01-01"]);
    assert_eq!(expired.status.code(), Some(1));
    assert!(
        stderr(&expired).contains("expired on 2026-12-31"),
        "{}",
        stderr(&expired)
    );
    assert!(stdout(&expired).contains("SS-WEB-SECRET-009"));

    // Suppressed findings stay visible in the JSON and SARIF reports, marked as suppressed.
    let j: Value = serde_json::from_str(&stdout(&run(&[
        "--web",
        p,
        "--baseline",
        b,
        "--today",
        "2026-06-01",
        "--format",
        "json",
    ])))
    .unwrap();
    assert_eq!(j["summary"]["suppressed"], 1);
    assert_eq!(
        j["suppressed"][0]["suppression"]["reason"],
        "known test fixture"
    );
    let s: Value = serde_json::from_str(&stdout(&run(&[
        "--web",
        p,
        "--baseline",
        b,
        "--today",
        "2026-06-01",
        "--format",
        "sarif",
    ])))
    .unwrap();
    assert_eq!(
        s["runs"][0]["results"][0]["suppressions"][0]["kind"],
        "external"
    );

    // A baseline entry that matches nothing is flagged as stale.
    let stale = write(
        &d,
        "stale.json",
        r#"{"suppressions":[{"rule":"SS-WEB-HDR-001","expires":"2099-01-01","reason":"x"}]}"#,
    );
    let o = run(&[
        "--web",
        p,
        "--baseline",
        stale.to_str().unwrap(),
        "--today",
        "2026-06-01",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("matched no finding"));

    // Malformed baselines are errors, never silently permanent suppressions.
    for (name, body) in [
        (
            "noexp.json",
            r#"{"suppressions":[{"rule":"SS-WEB-SECRET-009","reason":"x"}]}"#,
        ),
        (
            "typo.json",
            r#"{"suppressions":[{"rule":"SS-WEB-SECRET-009","expiry":"2099-01-01","reason":"x"}]}"#,
        ),
        (
            "baddate.json",
            r#"{"suppressions":[{"rule":"SS-WEB-SECRET-009","expires":"2099-02-30","reason":"x"}]}"#,
        ),
    ] {
        let f = write(&d, name, body);
        let o = run(&["--web", p, "--baseline", f.to_str().unwrap()]);
        assert_eq!(o.status.code(), Some(2), "{name}: {}", stderr(&o));
    }
    fs::remove_dir_all(&d).ok();
}

#[test]
fn custom_rules_run_over_response_bodies_and_always_gate() {
    let d = tempdir("custom");
    let rules = d.join("rules");
    fs::create_dir_all(&rules).unwrap();
    write(&rules, "x.yar", "rule internal_hostname\n{\n  strings:\n    $a = \"corp.internal.example\"\n  condition:\n    any of them\n}\n");
    let page = write(
        &d,
        "p.html",
        "<html><body>backend at db01.corp.internal.example</body></html>",
    );
    let o = run(&[
        "--web",
        page.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    let f = jsonl(&o);
    let hit = f
        .iter()
        .find(|f| f["rule"] == "internal_hostname")
        .expect("custom finding");
    assert!(
        hit["severity"].is_null(),
        "SecRule has no severity; it is null, not invented"
    );
    assert_eq!(hit["evidence"], "corp.internal.example");
    // --no-builtin + custom only
    let o = run(&[
        "--web",
        page.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
        "--no-builtin",
        "--fail-on",
        "none",
    ]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "unrated custom findings gate even with --fail-on none"
    );
    fs::remove_dir_all(&d).ok();
}

#[test]
fn bodies_are_bounded_and_truncation_is_reported() {
    let d = tempdir("bound");
    let big = "x".repeat(300_000);
    let har = json!({"log": {"entries": [{"request": {"method": "GET", "url": "https://big.example.test/", "headers": []},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/plain"}], "content": {"size": big.len(), "mimeType": "text/plain", "text": big}}}]}});
    let p = write(&d, "big.har", &har.to_string());
    let o = run(&[
        "--web",
        p.to_str().unwrap(),
        "--max-body-bytes",
        "1000",
        "--fail-on",
        "none",
    ]);
    assert!(
        stderr(&o).contains("1 body(ies) truncated"),
        "{}",
        stderr(&o)
    );
    // A secret placed beyond the cap is, by design, not seen; that limitation is documented.
    fs::remove_dir_all(&d).ok();
}

#[test]
fn rule_listing_and_catalogue_flags() {
    let o = run(&["--list-web-rules"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o).lines().count(), 53);
    assert!(stdout(&o)
        .lines()
        .all(|l| l.starts_with("SS-WEB-") && l.matches('\t').count() == 2));
    let o = run(&["--print-web-catalogue"]);
    let on_disk =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/WEB-RULES.md"))
            .unwrap();
    assert_eq!(stdout(&o), on_disk);
}

#[test]
fn plain_directory_scan_mode_is_unchanged() {
    let d = tempdir("legacy");
    write(&d, "steal.sh", "cat ~/.ssh/id_rsa\n");
    let o = run(&[d.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    let f = jsonl(&o);
    assert!(f.iter().any(|f| f["rule"] == "ssh-private-key-exfil"));
    assert!(f[0].get("patterns").is_some() && f[0].get("offset").is_some());
    // more than one positional path is accepted in tree mode (the changed-files scan
    // passes the pull request's file list); both are scanned.
    let o = run(&[d.to_str().unwrap(), d.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stdout(&o).contains("ssh-private-key-exfil"));
    fs::remove_dir_all(&d).ok();
}

// --- disclosure contacts (item 777 slice 1; the lookup engine is item 780's CLI) ---

/// The frozen output of the disclosure-lookup CLI in its stated contract shape: `domain`,
/// `owner`, `status`, `routes[]` with `route_class`, `type`, `value`, `confidence`.
const LOOKUP_JSONL: &str = include_str!("fixtures/web/disclosure-lookup.jsonl");

/// A HAR with three clean pages on three hosts: two the lookup output covers (one by a parent
/// domain), one it does not.
fn three_host_har() -> Value {
    let page = "<html><head><title>ok</title></head><body><p>ok</p></body></html>";
    let entry = |url: &str| {
        json!({"request": {"method": "GET", "url": url, "headers": []},
               "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}],
                            "content": {"size": page.len(), "mimeType": "text/html", "text": page}}})
    };
    json!({"log": {"version": "1.2", "creator": {"name": "test", "version": "1"}, "entries": [
        entry("https://www.mozilla.org/en-US/"),
        entry("https://api.github.com/repos"),
        entry("https://shop.example.test/")
    ]}})
}

#[test]
fn disclosure_contacts_join_the_lookup_cli_output_to_the_scanned_hosts() {
    let d = tempdir("disclosure");
    let har = write(&d, "hosts.har", &three_host_har().to_string());
    let jsonl = write(&d, "lookup.jsonl", LOOKUP_JSONL);
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--input",
        "har",
        "--format",
        "json",
        "--disclosure-contacts",
        jsonl.to_str().unwrap(),
    ]);
    assert_ne!(o.status.code(), Some(2), "{}", stderr(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    let contacts = doc["disclosure_contacts"]
        .as_array()
        .expect("disclosure_contacts section");
    assert_eq!(contacts.len(), 3, "{contacts:?}");
    let by_host = |h: &str| contacts.iter().find(|c| c["host"] == h).unwrap().clone();
    let moz = by_host("www.mozilla.org");
    assert_eq!(moz["disclosure"]["host"], "mozilla.org");
    assert_eq!(moz["disclosure"]["owner"], "Mozilla");
    assert_eq!(moz["disclosure"]["status"], "complete");
    let routes = moz["disclosure"]["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0]["route_class"], "first_party");
    assert_eq!(routes[0]["type"], "security_txt");
    assert_eq!(routes[1]["value"], "security@mozilla.org");
    let gh = by_host("api.github.com");
    assert_eq!(gh["disclosure"]["owner"], "GitHub");
    assert_eq!(
        gh["disclosure"]["routes"][0]["value"],
        "https://hackerone.com/github"
    );
    let shop = by_host("shop.example.test");
    assert!(shop.get("disclosure").is_none(), "{shop}");
    assert!(
        stderr(&o).contains(
            "disclosure contacts: 3 host(s), 2 matched, 1 without a lookup, 0 bad line(s)"
        ),
        "{}",
        stderr(&o)
    );
    fs::remove_dir_all(&d).ok();
}

#[test]
fn disclosure_contacts_are_off_unless_named_and_bad_lines_are_warnings() {
    let d = tempdir("disclosure-off");
    let har = write(&d, "hosts.har", &three_host_har().to_string());
    // default: no section at all
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--input",
        "har",
        "--format",
        "json",
    ]);
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert!(doc.get("disclosure_contacts").is_none(), "{doc}");
    // web-only: the flag without --web is rejected rather than silently ignored
    let bad = write(
        &d,
        "bad.jsonl",
        "{\"domain\":\"mozilla.org\",\"owner\":\"Mozilla\"}\nnot json\n{\"status\":\"not_found\"}\n",
    );
    let o = run(&["--disclosure-contacts", bad.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("require --web"), "{}", stderr(&o));
    // a bad line is a warning, never a failed run, and the good line still joins
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--input",
        "har",
        "--format",
        "json",
        "--disclosure-contacts",
        bad.to_str().unwrap(),
    ]);
    assert_ne!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("2 bad line(s)"), "{}", stderr(&o));
    assert!(stderr(&o).contains("line 2: not JSON"), "{}", stderr(&o));
    assert!(stderr(&o).contains("line 3: no domain"), "{}", stderr(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    let moz = doc["disclosure_contacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["host"] == "www.mozilla.org")
        .unwrap();
    assert_eq!(moz["disclosure"]["owner"], "Mozilla");
    assert!(moz["disclosure"].get("routes").is_some());
    // the default JSONL format has no slot for the section and says so
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--input",
        "har",
        "--disclosure-contacts",
        bad.to_str().unwrap(),
    ]);
    assert!(
        stderr(&o).contains("disclosure contacts render in --format json only"),
        "{}",
        stderr(&o)
    );
    // an unreadable file is a usage error (exit 2), like an unreadable baseline
    let missing = d.join("missing.jsonl");
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--input",
        "har",
        "--disclosure-contacts",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).contains("reading disclosure contacts"),
        "{}",
        stderr(&o)
    );
    fs::remove_dir_all(&d).ok();
}

#[test]
fn a_non_utf8_byte_in_the_contacts_file_costs_its_line_not_the_scan() {
    let d = tempdir("disclosure-utf8");
    let har = write(&d, "hosts.har", &three_host_har().to_string());
    // one good line, one line with a 0xFF byte inside a value, one lone 0xFF at end of file
    let mut bytes: Vec<u8> = Vec::new();
    bytes.extend_from_slice(
        concat!(
            "{\"domain\":\"mozilla.org\",\"owner\":\"Mozilla\",\"status\":\"complete\",",
            "\"routes\":[{\"type\":\"email\",\"value\":\"security@mozilla.org\"}]}\n",
            "{\"domain\":\"github.com\",\"owner\":\"Git"
        )
        .as_bytes(),
    );
    bytes.push(0xFF);
    bytes.extend_from_slice(b"Hub\"}\n");
    bytes.push(0xFF);
    let file = d.join("lookup.jsonl");
    fs::write(&file, &bytes).unwrap();
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--input",
        "har",
        "--format",
        "json",
        "--disclosure-contacts",
        file.to_str().unwrap(),
    ]);
    assert_ne!(o.status.code(), Some(2), "{}", stderr(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    let contacts = doc["disclosure_contacts"]
        .as_array()
        .expect("disclosure_contacts section");
    let moz = contacts
        .iter()
        .find(|c| c["host"] == "www.mozilla.org")
        .unwrap();
    assert_eq!(moz["disclosure"]["owner"], "Mozilla");
    let gh = contacts
        .iter()
        .find(|c| c["host"] == "api.github.com")
        .unwrap();
    assert!(gh.get("disclosure").is_none(), "{gh}");
    assert!(stderr(&o).contains("line 2: not UTF-8"), "{}", stderr(&o));
    assert!(stderr(&o).contains("line 3: not UTF-8"), "{}", stderr(&o));
    assert!(stderr(&o).contains("2 bad line(s)"), "{}", stderr(&o));
    // a UTF-8 BOM on the first line keeps that line
    let mut bom: Vec<u8> = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(LOOKUP_JSONL.as_bytes());
    let file = d.join("bom.jsonl");
    fs::write(&file, &bom).unwrap();
    let o = run(&[
        "--web",
        har.to_str().unwrap(),
        "--input",
        "har",
        "--format",
        "json",
        "--disclosure-contacts",
        file.to_str().unwrap(),
    ]);
    assert_ne!(o.status.code(), Some(2), "{}", stderr(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    let moz = doc["disclosure_contacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["host"] == "www.mozilla.org")
        .unwrap();
    assert_eq!(moz["disclosure"]["owner"], "Mozilla");
    assert!(stderr(&o).contains("0 bad line(s)"), "{}", stderr(&o));
    fs::remove_dir_all(&d).ok();
}
