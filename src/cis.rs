//! CIS Benchmarks — `lift_cis` + `CisControl`.
//!
//! ## What this is
//!
//! The Center for Internet Security publishes Benchmarks (Ubuntu, RHEL, Windows, AWS,
//! Azure, Docker, Kubernetes, etc.) as either prose (PDF), CIS-CAT Assessor output
//! (XML/JSON), or the Benchmarks' own YAML/JSON. This module reads the Benchmarks'
//! raw YAML and produces a `Vec<CisControl>`.
//!
//! Reference: <https://www.cisecurity.org/cis-benchmarks/> (paid for full text;
//! the YAML is available via the cisagov/scc Docker image or via the public
//! `cisagov/benchmark-repository`).
//!
//! ## What this is NOT
//!
//! This module does not download anything. The operator supplies a cached
//! `benchmark.yaml` (or a directory of them). sangsec is a parser, not a feed.

#![forbid(unsafe_code)]

use crate::{parse_controls, Control, SecRule};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CisControl {
    pub id: String,
    pub title: String,
    pub level: u8, // 1 = L1 (essential), 2 = L2 (defense in depth)
    pub assessment_status: String, // pass | fail | not_applicable | manual
    pub section: String,           // e.g. "1.1" for "Filesystem"
}

pub fn lift_cis(yaml: &str) -> Vec<CisControl> {
    use hashtrinity::codec::syntax::{parse_surface, Surface};
    let term = match parse_surface(Surface::Yaml, yaml) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for entry in top_level_seq(&term) {
        let id = str_field(&entry, "id").unwrap_or_default();
        let title = str_field(&entry, "title").unwrap_or_default();
        let level = match str_field(&entry, "level").as_deref() {
            Some("L1" | "1") => 1,
            Some("L2" | "2") => 2,
            _ => 1,
        };
        let assessment_status = str_field(&entry, "assessment_status").unwrap_or_default();
        let section = str_field(&entry, "section").unwrap_or_default();
        if !id.is_empty() {
            out.push(CisControl {
                id,
                title,
                level,
                assessment_status,
                section,
            });
        }
    }
    out
}

pub fn lift_cis_file(path: impl AsRef<Path>) -> Vec<CisControl> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_cis(&s)
}

pub fn cis_to_secrules(controls: &[CisControl]) -> Vec<SecRule> {
    controls
        .iter()
        .map(|c| SecRule {
            name: c.id.clone(),
            patterns: vec![c.id.clone()],
            cond: crate::Cond::AnyOf,
        })
        .collect()
}

pub fn parse_cis_controls_tsv(src: &str) -> Vec<Control> {
    parse_controls(src)
        .into_iter()
        .filter(|c| c.id.starts_with("CIS-"))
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

    const FIXTURE: &str = r#"
controls:
  - id: CIS-UBUNTU-22-01.01
    title: Disable unused filesystems
    level: L1
    assessment_status: fail
    section: "1.1"
  - id: CIS-UBUNTU-22-01.02
    title: Ensure mounting of cramfs is disabled
    level: L1
    assessment_status: pass
    section: "1.1"
"#;

    #[test]
    fn lift_cis_parses_basic() {
        let controls = lift_cis(FIXTURE);
        assert_eq!(controls.len(), 2);
        assert_eq!(controls[0].id, "CIS-UBUNTU-22-01.01");
        assert_eq!(controls[0].level, 1);
        assert_eq!(controls[0].assessment_status, "fail");
    }
}
