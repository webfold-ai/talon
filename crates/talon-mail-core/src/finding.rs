//! The finding model every checker returns.
//!
//! A [`Report`] is `{ subject, findings, facts }`: the subject that was
//! checked, one [`Finding`] per defect class (never one per occurrence), and
//! the facts the check measured as free-form JSON. The JSON form is
//! versioned with `"schema": "talon.mail.report/v1"` so talon can key on it.
//!
//! A finding is also expressible in talon's own `SecRule` form ([`Finding::to_sec_rule`]),
//! so a mail finding fires through `talon::fires`/`talon::detect` - the one
//! rule-firing implementation - rather than through a second matcher here.

use serde::{Deserialize, Serialize};
use std::fmt;

/// How bad a finding is. The order is the declaration order: `Info` sorts
/// before `Warn` before `Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational: a fact worth showing, not a defect.
    Info,
    /// A defect that does not stop the domain working.
    Warn,
    /// A defect that does.
    Error,
}

impl Severity {
    /// This severity on talon's one ordered `Severity` scale.
    ///
    /// `Info` is a fact worth showing (talon's `Informational`); `Warn` is a
    /// defect that does not stop the domain working (`Medium`); `Error` does
    /// stop it (`High`). No mail finding claims talon's `Critical`: the
    /// checker model has no "blocks mail entirely" rung to map from, and an
    /// invented one would overstate every error.
    #[must_use]
    pub fn talon_severity(self) -> talon::Severity {
        match self {
            Severity::Info => talon::Severity::Informational,
            Severity::Warn => talon::Severity::Medium,
            Severity::Error => talon::Severity::High,
        }
    }

    /// The stable lowercase name used in JSON, SARIF properties and tables.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::Error => "error",
        }
    }

    /// The SARIF 2.1.0 result level for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Warn => "warning",
            Severity::Error => "error",
        }
    }

    /// The grade penalty of one finding at this severity.
    pub fn points(self) -> u32 {
        match self {
            Severity::Error => 20,
            Severity::Warn => 5,
            Severity::Info => 1,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One defect class in one subject.
///
/// `id` is the stable code (`dmarc.record.missing`), `evidence` is the record
/// or response that produced it, and `reference` is the RFC section or spec
/// page the code is derived from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable code, dotted by tool family.
    pub id: String,
    /// Severity of the finding.
    pub severity: Severity,
    /// One-line human explanation.
    pub message: String,
    /// The record, response or value that produced the finding.
    pub evidence: String,
    /// The RFC section or specification page the code comes from.
    pub reference: String,
}

impl Finding {
    /// Build a finding.
    pub fn new(
        id: impl Into<String>,
        severity: Severity,
        message: impl Into<String>,
        evidence: impl Into<String>,
        reference: impl Into<String>,
    ) -> Self {
        Finding {
            id: id.into(),
            severity,
            message: message.into(),
            evidence: evidence.into(),
            reference: reference.into(),
        }
    }

    /// Build an error finding.
    pub fn error(
        id: impl Into<String>,
        message: impl Into<String>,
        evidence: impl Into<String>,
        reference: impl Into<String>,
    ) -> Self {
        Self::new(id, Severity::Error, message, evidence, reference)
    }

    /// Build a warning finding.
    pub fn warn(
        id: impl Into<String>,
        message: impl Into<String>,
        evidence: impl Into<String>,
        reference: impl Into<String>,
    ) -> Self {
        Self::new(id, Severity::Warn, message, evidence, reference)
    }

    /// This finding in talon's one `SecRule` form: the id is the rule name,
    /// the evidence is the pattern, the condition is `AnyOf`, and the
    /// severity is mapped onto talon's scale.
    ///
    /// The evidence is the record, response or value that produced the
    /// finding, so the rule fires when that same text appears in the target
    /// (a message, a zone's exported records). `message` and `reference` have
    /// no field in `SecRule`; the SARIF writer carries them as the rule's
    /// `shortDescription`/`help.text`.
    #[must_use]
    pub fn to_sec_rule(&self) -> talon::SecRule {
        talon::SecRule::with_severity(
            self.id.clone(),
            vec![self.evidence.clone()],
            talon::Cond::AnyOf,
            self.severity.talon_severity(),
        )
    }

    /// Does this finding fire on `target`? Decided by talon's own `fires`.
    #[must_use]
    pub fn fires(&self, target: &str) -> bool {
        talon::fires(&self.to_sec_rule(), target)
    }

    /// Build an informational finding.
    pub fn info(
        id: impl Into<String>,
        message: impl Into<String>,
        evidence: impl Into<String>,
        reference: impl Into<String>,
    ) -> Self {
        Self::new(id, Severity::Info, message, evidence, reference)
    }
}

/// A to F grade derived from the findings of one report.
///
/// The score is `100 - sum(points)` with 20 points per error, 5 per warning
/// and 1 per information finding; A is 90 and above, B 80, C 70, D 60 and F
/// below 60. The weights are printed with the scorecard so a reader can
/// recompute the grade from the finding list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grade {
    /// 90 to 100.
    A,
    /// 80 to 89.
    B,
    /// 70 to 79.
    C,
    /// 60 to 69.
    D,
    /// Below 60.
    F,
}

impl Grade {
    /// Derive the grade from a finding list.
    pub fn from_findings(findings: &[Finding]) -> Self {
        let penalty: u32 = findings.iter().map(|f| f.severity.points()).sum();
        let score = 100u32.saturating_sub(penalty);
        match score {
            90..=u32::MAX => Grade::A,
            80..=89 => Grade::B,
            70..=79 => Grade::C,
            60..=69 => Grade::D,
            _ => Grade::F,
        }
    }

    /// The letter as a string.
    pub fn as_str(self) -> &'static str {
        match self {
            Grade::A => "A",
            Grade::B => "B",
            Grade::C => "C",
            Grade::D => "D",
            Grade::F => "F",
        }
    }

    /// The numeric score of the grade band (its lower bound).
    pub fn floor(self) -> u32 {
        match self {
            Grade::A => 90,
            Grade::B => 80,
            Grade::C => 70,
            Grade::D => 60,
            Grade::F => 0,
        }
    }
}

impl fmt::Display for Grade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The result of one checker: what was checked, what is wrong, what was seen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// The domain, address, file or record the report is about.
    pub subject: String,
    /// One finding per defect class.
    pub findings: Vec<Finding>,
    /// The measured facts, free-form JSON.
    pub facts: serde_json::Value,
}

impl Report {
    /// An empty report for `subject`.
    pub fn new(subject: impl Into<String>) -> Self {
        Report {
            subject: subject.into(),
            findings: Vec::new(),
            facts: serde_json::Value::Null,
        }
    }

    /// Attach the measured facts.
    pub fn with_facts(mut self, facts: serde_json::Value) -> Self {
        self.facts = facts;
        self
    }

    /// Add a finding.
    pub fn add(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    /// Merge another report's findings into this one (a composed check).
    pub fn absorb(&mut self, other: Report) {
        self.findings.extend(other.findings);
    }

    /// Number of error findings.
    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }

    /// Number of warning findings.
    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warn)
            .count()
    }

    /// Number of informational findings.
    pub fn infos(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Info)
            .count()
    }

    /// The grade derived from the findings.
    pub fn grade(&self) -> Grade {
        Grade::from_findings(&self.findings)
    }

    /// True when no finding is an error.
    pub fn is_clean(&self) -> bool {
        self.errors() == 0
    }

    /// The findings with one given code.
    pub fn with_code<'a>(&'a self, code: &'a str) -> impl Iterator<Item = &'a Finding> + 'a {
        self.findings.iter().filter(move |f| f.id == code)
    }

    /// Every finding as talon's `SecRule` form, in report order.
    #[must_use]
    pub fn to_sec_rules(&self) -> Vec<talon::SecRule> {
        self.findings.iter().map(Finding::to_sec_rule).collect()
    }

    /// The ids of this report's findings that fire on `target`, decided by
    /// talon's own `detect` over [`Report::to_sec_rules`].
    #[must_use]
    pub fn detect(&self, target: &str) -> Vec<String> {
        talon::detect(&self.to_sec_rules(), target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Report {
        let mut report = Report::new("example.com");
        report.add(Finding::error(
            "dmarc.record.missing",
            "no DMARC record",
            "v=DMARC1 not found at _dmarc.example.com",
            "RFC 7489 Section 6.6.3",
        ));
        report.add(Finding::info(
            "dmarc.p.none",
            "p=none: monitoring only",
            "p=none",
            "RFC 7489 Section 6.3",
        ));
        report
    }

    #[test]
    fn a_finding_is_one_sec_rule() {
        let finding = &sample().findings[0];
        let rule = finding.to_sec_rule();
        assert_eq!(rule.name, "dmarc.record.missing");
        assert_eq!(
            rule.patterns,
            vec!["v=DMARC1 not found at _dmarc.example.com".to_string()]
        );
        assert_eq!(rule.cond, talon::Cond::AnyOf);
        assert_eq!(rule.severity, Some(talon::Severity::High));
        assert_eq!(rule.severity_unmapped, None);
    }

    #[test]
    fn severity_maps_onto_talons_one_scale() {
        assert_eq!(
            Severity::Info.talon_severity(),
            talon::Severity::Informational
        );
        assert_eq!(Severity::Warn.talon_severity(), talon::Severity::Medium);
        assert_eq!(Severity::Error.talon_severity(), talon::Severity::High);
    }

    #[test]
    fn talons_firing_path_decides_a_mail_finding() {
        let finding = &sample().findings[0];
        assert!(
            finding.fires("checking _dmarc.example.com: v=DMARC1 not found at _dmarc.example.com")
        );
        assert!(!finding.fires("v=DMARC1; p=reject"));
    }

    #[test]
    fn a_report_detects_through_talon() {
        let report = sample();
        assert_eq!(report.to_sec_rules().len(), 2);
        assert_eq!(report.detect("p=none"), vec!["dmarc.p.none".to_string()]);
        assert!(report.detect("nothing to see").is_empty());
    }
}
