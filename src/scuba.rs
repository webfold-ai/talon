//! CISA SCuBA (Secure Cloud Business Applications) — OSCAL Catalog loader.
//!
//! CISA ScuBA has been publishing in OSCAL format (catalog + profile) since 2024.
//! The YAML baseline (pre-2024) is also supported — it's converted to OSCAL
//! Catalog JSON on load via the generic TSV/YAML → OSCAL path in `oscal.rs`.
//!
//! Reference: <https://github.com/cisagov/ScuBA> (CISA, public domain).

#![forbid(unsafe_code)]

use crate::{oscal, Catalog};
use std::path::Path;
use hashtrinity::codec::syntax::{parse_surface, Atom, Surface, SyntaxTerm};

/// `lift_scuba(path)` — read a ScuBA catalog (OSCAL JSON OR legacy YAML) and
/// return an OSCAL `Catalog`. The caller decides the format by extension:
/// `.json` → OSCAL, `.yaml`/`.yml` → legacy CISA YAML (TSV-extracted first).
pub fn lift_scuba(path: impl AsRef<Path>) -> Result<Catalog, oscal::OscalError> {
    let path = path.as_ref();
    let s = std::fs::read_to_string(path).map_err(oscal::OscalError::Io)?;
    if path.extension().and_then(|e| e.to_str()) == Some("json") {
        oscal::parse_catalog(&s)
    } else {
        // legacy YAML: extract id+title rows, convert via the TSV path
        let rows = extract_yaml_rows(&s);
        let json = oscal::oscal_from_tsv(&rows, "scuba", "CISA ScuBA (Secure Cloud Business Applications)");
        oscal::parse_catalog(&json)
    }
}

/// `lift_scuba_json(json)` — direct OSCAL JSON parse.
pub fn lift_scuba_json(json: &str) -> Result<Catalog, oscal::OscalError> {
    oscal::parse_catalog(json)
}

fn extract_yaml_rows(yaml: &str) -> Vec<(String, String)> {
    use hashtrinity::codec::syntax::{parse_surface, Atom, Surface, SyntaxTerm};
    let term = match parse_surface(Surface::Yaml, yaml) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    // unwrap to the list of controls. ScuBA per-product YAMLs are a flat
    // `controls:` list at the top.
    let items: Vec<SyntaxTerm> = match &term {
        SyntaxTerm::Bu(fields) => fields
            .iter()
            .find_map(|(_, v)| match v {
                SyntaxTerm::Fourth(items) => Some(items.clone()),
                _ => None,
            })
            .unwrap_or_default(),
        SyntaxTerm::Fourth(items) => items.clone(),
        _ => Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|c| {
            if let SyntaxTerm::Bu(fields) = c {
                let id = fields.iter().find_map(|(k, v)| {
                    if k == "id" {
                        if let SyntaxTerm::B(Atom::Str(s)) = v {
                            return Some(s.clone());
                        }
                    }
                    None
                })?;
                let name = fields.iter().find_map(|(k, v)| {
                    if k == "name" {
                        if let SyntaxTerm::B(Atom::Str(s)) = v {
                            return Some(s.clone());
                        }
                    }
                    None
                })?;
                Some((id, name))
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn lift_scuba_tsv_to_oscal() {
        let tsv = "SCUBA-M365-AM-1\tAudit log search enabled\nSCUBA-M365-AA-1\tMFA enforced\n";
        let json = oscal::oscal_from_tsv(
            &tsv.lines()
                .filter(|l| !l.starts_with('#') && !l.is_empty())
                .map(|l| {
                    let mut parts = l.splitn(2, '\t');
                    (
                        parts.next().unwrap().to_string(),
                        parts.next().unwrap_or("").to_string(),
                    )
                })
                .collect::<Vec<_>>(),
            "scuba",
            "CISA ScuBA",
        );
        let cat = oscal::parse_catalog(&json).unwrap();
        assert_eq!(cat.groups[0].controls.len(), 2);
        assert_eq!(cat.groups[0].controls[0].id, "SCUBA-M365-AM-1");
    }
}
