//! CISA SCuBA (Secure Cloud Business Applications) — `lift_scuba` + `ScubaControl`.
//!
//! ## What this is
//!
//! CISA's ScuBA program publishes baseline configurations for cloud business apps
//! (Microsoft 365, Google Workspace, Slack, Zoom, GitHub, etc.) as YAML.
//! One control per row: `<id> <title> <severity> <automatable> <assessment_status>`.
//!
//! Reference: <https://github.com/cisagov/ScuBA> (CISA, public domain).
//!
//! ## What this is NOT
//!
//! This module does NOT fetch the YAML. The operator supplies a path or a string
//! (the local cache or a snapshot). This is a parser + a control catalog, not a feed
//! integrator — sangsec is a lib, the fetch is a separate concern (a future
//! `sangsec-fetch` bin or a wrapper around `git pull` on a mirror).

#![forbid(unsafe_code)]

use crate::{parse_controls, Control, SecRule};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScubaControl {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub automatable: bool,
    pub assessment_status: String,
}

/// `lift_scuba(yaml)` — parse a CISA SCuBA baseline YAML into `Vec<ScubaControl>`.
///
/// A real ScuBA YAML is product-specific (e.g. `m365.yaml`); this parser reads the
/// per-product flat `controls:` list and emits one `ScubaControl` per entry. The format
/// the CISA repo uses is intentionally minimal — a list of `{id, name, criticality,
/// automation, assessment_status}` — so the parser is a flat YAML reader, not a full
/// YAML 1.2 implementation. Use hashtrinity's own `SyntaxTerm` for the same reason
/// `lift_semgrep` does (no new deps, no panics on malformed input).
pub fn lift_scuba(yaml: &str) -> Vec<ScubaControl> {
    use hashtrinity::codec::syntax::{parse_surface, Surface, SyntaxTerm};
    let term = match parse_surface(Surface::Yaml, yaml) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for entry in top_level_seq(&term, "controls") {
        let id = str_field(&entry, "id").unwrap_or_default();
        let title = str_field(&entry, "name").unwrap_or_default();
        let severity = str_field(&entry, "criticality").unwrap_or_default();
        let automatable = matches!(
            str_field(&entry, "automation").as_deref(),
            Some("automatable" | "fully" | "yes" | "true")
        );
        let assessment_status = str_field(&entry, "assessment_status").unwrap_or_default();
        if !id.is_empty() {
            out.push(ScubaControl {
                id,
                title,
                severity,
                automatable,
                assessment_status,
            });
        }
    }
    out
}

/// `lift_scuba_file(path)` — convenience wrapper around `lift_scuba`.
pub fn lift_scuba_file(path: impl AsRef<Path>) -> Vec<ScubaControl> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_scuba(&s)
}

/// `scuba_to_secrules` — turn ScuBA controls into SecRules whose `name` is the
/// control id and whose `patterns` is the control id (so `fires(rule, target)`
/// matches when the target string contains the id). Lets `sangsec-scan` work on
/// ScuBA control corpora.
pub fn scuba_to_secrules(controls: &[ScubaControl]) -> Vec<SecRule> {
    controls
        .iter()
        .map(|c| SecRule { name: c.id.clone(), patterns: vec![c.id.clone()], cond: crate::Cond::AnyOf })
        .collect()
}

/// `parse_scuba_controls_tsv(src)` — the controls table for `eval_compliance`,
/// in the same shape as `policies/darkweb-controls.tsv`.
pub fn parse_scuba_controls_tsv(src: &str) -> Vec<Control> {
    let mut out: Vec<Control> = parse_controls(src)
        .into_iter()
        .filter(|c| c.id.starts_with("SCUBA-"))
        .collect();
    for c in &mut out {
        if c.id.starts_with("SCUBA-") {
            c.id = c.id.clone();
        }
    }
    out
}

fn top_level_seq(term: &hashtrinity::codec::syntax::SyntaxTerm, _key: &str) -> Vec<hashtrinity::codec::syntax::SyntaxTerm> {
    use hashtrinity::codec::syntax::{Atom, SyntaxTerm};
    if let SyntaxTerm::Bu(fields) = term {
        for (k, v) in fields {
            if let SyntaxTerm::Fourth(items) = v {
                return items.clone();
            }
            let _ = k;
        }
    }
    if let SyntaxTerm::Fourth(items) = term {
        return items.clone();
    }
    let _ = Atom::Bool(true);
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
  - id: SCUBA-M365-AM-1
    name: Audit log search enabled
    criticality: HIGH
    automation: automatable
    assessment_status: pass
  - id: SCUBA-M365-AM-2
    name: Audit log retention 90+ days
    criticality: MEDIUM
    automation: automatable
    assessment_status: fail
"#;

    #[test]
    fn lift_scuba_parses_basic() {
        let controls = lift_scuba(FIXTURE);
        assert_eq!(controls.len(), 2);
        assert_eq!(controls[0].id, "SCUBA-M365-AM-1");
        assert_eq!(controls[0].severity, "HIGH");
        assert!(controls[0].automatable);
        assert_eq!(controls[1].id, "SCUBA-M365-AM-2");
        assert_eq!(controls[1].assessment_status, "fail");
    }

    #[test]
    fn lift_scuba_handles_empty() {
        let controls = lift_scuba("");
        assert!(controls.is_empty());
    }

    #[test]
    fn lift_scuba_handles_garbage() {
        let controls = lift_scuba("this is not yaml: [unterminated");
        assert!(controls.is_empty());
    }

    #[test]
    fn scuba_to_secrules_makes_fireable_rules() {
        let controls = lift_scuba(FIXTURE);
        let rules = scuba_to_secrules(&controls);
        assert_eq!(rules.len(), 2);
        let target = "see SCUBA-M365-AM-1 in the audit log config";
        assert!(crate::fires(&rules[0], target));
    }
}
