//! Zero Data Retention (ZDR) — `lift_zdr` + `ZdrRule`.
//!
//! ## What this is
//!
//! ZDR is a Ptyktos-internal convention: the LLM tier must not log, persist, or
//! train on customer data. Each `ZdrRule` is a hard "this is what the absence
//! of retention looks like" assertion that the reconciliation tool checks
//! against the runtime config of the deployed LLM tier.
//!
//! ## What this is NOT
//!
//! This module does not enforce ZDR. It is a lib that produces `ZdrRule` rows
//! and runs them against a runtime config snapshot. Enforcement is a separate
//! process (a `sangsec-comply --framework zdr --report runtime.json` call
//! returning a non-zero exit code if any rule is violated).
//!
//! ## Rule format
//!
//! `<id> <assertion> <enforcement>` per TSV row, e.g.:
//!   `ZDR-LOG-1\tno prompt/response logging in LLM tier\tDENY`
//!   `ZDR-TRN-1\tno fine-tune on customer data\tDENY`
//!   `ZDR-RTM-1\tretain zero customer PII past session\tDENY`

#![forbid(unsafe_code)]

use crate::{parse_controls, parse_policy, Control, PolicyRule, SecRule};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZdrRule {
    pub id: String,
    pub assertion: String,
    pub enforcement: String, // "DENY" | "WARN" | "ALLOW"
}

pub fn lift_zdr(src: &str) -> Vec<ZdrRule> {
    crate::tsv_rows(src)
        .into_iter()
        .filter_map(|row| match row.as_slice() {
            [id, assertion, enforcement, ..] => Some(ZdrRule {
                id: id.clone(),
                assertion: assertion.clone(),
                enforcement: enforcement.clone(),
            }),
            [id, assertion] => Some(ZdrRule {
                id: id.clone(),
                assertion: assertion.clone(),
                enforcement: "DENY".to_string(),
            }),
            _ => None,
        })
        .collect()
}

pub fn lift_zdr_file(path: impl AsRef<Path>) -> Vec<ZdrRule> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_zdr(&s)
}

pub fn zdr_to_secrules(rules: &[ZdrRule]) -> Vec<SecRule> {
    rules
        .iter()
        .map(|r| SecRule {
            name: r.id.clone(),
            patterns: vec![r.id.clone()],
            cond: crate::Cond::AnyOf,
        })
        .collect()
}

pub fn parse_zdr_controls_tsv(src: &str) -> Vec<Control> {
    parse_controls(src)
        .into_iter()
        .filter(|c| c.id.starts_with("ZDR-"))
        .collect()
}

pub fn parse_zdr_policy_tsv(src: &str) -> Vec<PolicyRule> {
    parse_policy(src)
        .into_iter()
        .filter(|p| p.control.starts_with("ZDR-"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "ZDR-LOG-1\tno prompt/response logging\tDENY\nZDR-TRN-1\tno fine-tune on customer data\tDENY\n";

    #[test]
    fn lift_zdr_parses_basic() {
        let rules = lift_zdr(FIXTURE);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].id, "ZDR-LOG-1");
        assert_eq!(rules[0].enforcement, "DENY");
    }
}
