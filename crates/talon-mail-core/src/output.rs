//! The three output writers: table (default), JSON (`talon.mail.report/v1`) and
//! SARIF 2.1.0.
//!
//! SARIF carries each finding code as a rule whose `help.text` is the
//! finding's reference, so talon can consume a Talon Mail scan directly.

use crate::finding::{Finding, Report};
use serde_json::{json, Value};

/// The JSON schema identifier of a Talon Mail report.
pub const SCHEMA: &str = "talon.mail.report/v1";

/// The SARIF schema URL.
pub const SARIF_SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json";

/// The JSON form: the versioned report object.
pub fn to_json_value(report: &Report) -> Value {
    json!({
        "schema": SCHEMA,
        "subject": report.subject,
        "grade": report.grade().as_str(),
        "findings": report.findings,
        "facts": report.facts,
    })
}

/// The JSON form as a pretty string.
pub fn to_json(report: &Report) -> String {
    serde_json::to_string_pretty(&to_json_value(report)).unwrap_or_else(|_| "{}".to_string())
}

/// The table form: a header, then one row per finding.
pub fn to_table(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "subject: {}\ngrade: {}  (errors {}, warnings {}, info {})\n",
        report.subject,
        report.grade(),
        report.errors(),
        report.warnings(),
        report.infos()
    ));
    if report.findings.is_empty() {
        out.push_str("no findings\n");
    } else {
        let sev_width = 8usize;
        let id_width = report
            .findings
            .iter()
            .map(|f| f.id.len())
            .max()
            .unwrap_or(4)
            .max(4);
        out.push_str(&format!(
            "{:<sev_width$}  {:<id_width$}  {}\n",
            "SEVERITY", "CODE", "MESSAGE"
        ));
        for finding in &report.findings {
            out.push_str(&format!(
                "{:<sev_width$}  {:<id_width$}  {}\n",
                finding.severity.as_str(),
                finding.id,
                finding.message
            ));
            if !finding.evidence.is_empty() {
                out.push_str(&format!(
                    "{}  evidence: {}\n",
                    " ".repeat(sev_width + id_width + 2),
                    finding.evidence
                ));
            }
        }
    }
    if !report.facts.is_null() {
        out.push_str("\nfacts:\n");
        out.push_str(&serde_json::to_string_pretty(&report.facts).unwrap_or_default());
        out.push('\n');
    }
    out
}

/// The SARIF 2.1.0 form of one run for one report.
pub fn to_sarif_value(report: &Report, tool_version: &str) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::new();
    for finding in &report.findings {
        if !rules.iter().any(|r| r["id"] == finding.id) {
            rules.push(rule_for(finding));
        }
        results.push(result_for(finding));
    }
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "talon-mail",
                    "version": tool_version,
                    "informationUri": "https://github.com/webfold-ai/talon",
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {
                "subject": report.subject,
                "grade": report.grade().as_str(),
            }
        }]
    })
}

fn rule_for(finding: &Finding) -> Value {
    json!({
        "id": finding.id,
        "name": finding.id,
        "shortDescription": { "text": finding.message },
        "help": { "text": finding.reference },
        "properties": {
            "severity": finding.severity.as_str(),
            "reference": finding.reference,
        }
    })
}

fn result_for(finding: &Finding) -> Value {
    json!({
        "ruleId": finding.id,
        "level": finding.severity.sarif_level(),
        "message": { "text": finding.message },
        "properties": {
            "evidence": finding.evidence,
            "reference": finding.reference,
            "severity": finding.severity.as_str(),
        }
    })
}

/// Merge several reports into one SARIF file (a command that checks a list).
pub fn to_sarif_multi(reports: &[Report], tool_version: &str) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::new();
    for report in reports {
        for finding in &report.findings {
            if !rules.iter().any(|r| r["id"] == finding.id) {
                rules.push(rule_for(finding));
            }
            let mut result = result_for(finding);
            result["properties"]["subject"] = json!(report.subject);
            results.push(result);
        }
    }
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "talon-mail",
                "version": tool_version,
                "informationUri": "https://github.com/webfold-ai/talon",
                "rules": rules,
            }},
            "results": results,
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn sample() -> Report {
        let mut report = Report::new("example.com");
        report.add(Finding::error(
            "dmarc.record.missing",
            "no DMARC record",
            "_dmarc.example.com TXT: none",
            "RFC 7489 Section 6.6.3",
        ));
        report.add(Finding::warn(
            "dmarc.rua.missing",
            "no aggregate report address",
            "p=none",
            "RFC 7489 Section 6.3",
        ));
        report.with_facts(json!({"p": "none"}))
    }

    #[test]
    fn json_carries_the_schema() {
        let value = to_json_value(&sample());
        assert_eq!(value["schema"], SCHEMA);
        assert_eq!(value["grade"], "C");
        assert_eq!(value["findings"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn sarif_has_rules_and_levels() {
        let value = to_sarif_value(&sample(), "0.1.0");
        assert_eq!(value["version"], "2.1.0");
        assert_eq!(value["$schema"], SARIF_SCHEMA);
        assert!(SARIF_SCHEMA.starts_with("https://docs.oasis-open.org/"));
        let run = &value["runs"][0];
        assert_eq!(run["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(run["results"][1]["level"], "warning");
        assert_eq!(
            run["tool"]["driver"]["rules"][0]["help"]["text"],
            "RFC 7489 Section 6.6.3"
        );
    }

    #[test]
    fn table_lists_each_finding() {
        let table = to_table(&sample());
        assert!(table.contains("dmarc.record.missing"));
        assert!(table.contains("dmarc.rua.missing"));
        assert!(table.contains("grade: C"));
    }

    #[test]
    fn empty_report_is_clean() {
        let report = Report::new("example.com");
        assert!(report.is_clean());
        assert_eq!(report.grade().as_str(), "A");
        assert!(to_table(&report).contains("no findings"));
    }

    #[test]
    fn severity_points_grade() {
        assert_eq!(Severity::Error.points(), 20);
        assert_eq!(Severity::Warn.points(), 5);
        assert_eq!(Severity::Info.points(), 1);
    }
}
