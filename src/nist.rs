//! NIST 800-53 Rev. 5 controls — `lift_nist` + `NistControl`.
//!
//! ## What this is
//!
//! NIST 800-53 Rev. 5 (Security and Privacy Controls for Information Systems and
//! Organizations) is the canonical US federal control catalog. The official
//! distribution is OSCAL JSON/YAML. Each control has an `id` (e.g. `AC-2`,
//! `account-management`), a `family` (Access Control), a `class` (Operational), and
//! a prose description.
//!
//! Reference: <https://csrc.nist.gov/projects/risk-management/sp800-53-controls/release-search>
//!
//! ## What this is NOT
//!
//! This module reads OSCAL. It does not call out to nvd.nist.gov, does not run
//! CVE lookups, and does not implement the FedRAMP continuous-monitoring wrapper.
//! That's `sangsec-fetch` (future) or a separate monitoring bin.

#![forbid(unsafe_code)]

use crate::{parse_controls, Control, SecRule};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NistControl {
    pub id: String,     // e.g. "AC-2"
    pub title: String,  // e.g. "Account Management"
    pub family: String, // e.g. "Access Control"
    pub class: String,  // e.g. "Operational" | "Technical" | "Management" | "Preventive"
}

pub fn lift_nist(json: &str) -> Vec<NistControl> {
    use hashtrinity::codec::syntax::{parse_surface, Surface};
    let term = match parse_surface(Surface::Json, json) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for entry in top_level_seq(&term) {
        let id = str_field(&entry, "id").unwrap_or_default();
        let title = str_field(&entry, "title").unwrap_or_default();
        let family = str_field(&entry, "family").unwrap_or_default();
        let class = str_field(&entry, "class").unwrap_or_default();
        if !id.is_empty() {
            out.push(NistControl {
                id,
                title,
                family,
                class,
            });
        }
    }
    out
}

pub fn lift_nist_file(path: impl AsRef<Path>) -> Vec<NistControl> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_nist(&s)
}

pub fn nist_to_secrules(controls: &[NistControl]) -> Vec<SecRule> {
    controls
        .iter()
        .map(|c| SecRule {
            name: c.id.clone(),
            patterns: vec![c.id.clone()],
            cond: crate::Cond::AnyOf,
        })
        .collect()
}

pub fn parse_nist_controls_tsv(src: &str) -> Vec<Control> {
    parse_controls(src)
        .into_iter()
        .filter(|c| {
            // NIST 800-53 control ids: XX-NN (e.g. AC-2, SI-2, RA-5). The parser is
            // lenient: a row whose id is "AC-2\tAccount Management\t..." matches.
            let parts: Vec<&str> = c.id.split('-').collect();
            parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty()
        })
        .collect()
}

fn top_level_seq(term: &hashtrinity::codec::syntax::SyntaxTerm) -> Vec<hashtrinity::codec::syntax::SyntaxTerm> {
    use hashtrinity::codec::syntax::SyntaxTerm;
    if let SyntaxTerm::Bu(fields) = term {
        for (_k, v) in fields {
            if let SyntaxTerm::Fourth(items) = v {
                return items.clone();
            }
        }
    }
    if let SyntaxTerm::Fourth(items) = term {
        return items.clone();
    }
    Vec::new()
}

fn str_field<'a>(term: &'a hashtrinity::codec::syntax::SyntaxTerm, key: &str) -> Option<String> {
    use hashtrinity::codec::syntax::{Atom, SyntaxTerm};
    if let SyntaxTerm::Bu(fields) = term {
        for (k, v) in fields {
            if k == key {
                if let SyntaxTerm::B(Atom::Str(s)) = v {
                    return Some(s.clone());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"[
      { "id": "AC-2", "title": "Account Management", "family": "Access Control", "class": "Operational" },
      { "id": "RA-5", "title": "Vulnerability Monitoring and Scanning", "family": "Risk Assessment", "class": "Operational" },
      { "id": "SI-2", "title": "Flaw Remediation", "family": "System and Information Integrity", "class": "Operational" }
    ]"#;

    #[test]
    fn lift_nist_parses_basic() {
        let controls = lift_nist(FIXTURE);
        assert_eq!(controls.len(), 3);
        assert_eq!(controls[0].id, "AC-2");
        assert_eq!(controls[0].family, "Access Control");
        assert_eq!(controls[1].id, "RA-5");
    }

    #[test]
    fn parse_nist_controls_tsv_filters_correctly() {
        let tsv = "AC-2\tAccount Management\nCIS-UBUNTU-22-01.01\tcramfs\nRA-5\tVuln Scanning\nbadid\t\n";
        let controls = parse_nist_controls_tsv(tsv);
        // Should include AC-2, RA-5, but NOT CIS-* (not XX-NN shape), and NOT "badid" (no -NN)
        assert!(controls.iter().any(|c| c.id == "AC-2"));
        assert!(controls.iter().any(|c| c.id == "RA-5"));
        assert!(!controls.iter().any(|c| c.id.starts_with("CIS-")));
        assert!(!controls.iter().any(|c| c.id == "badid"));
    }
}
