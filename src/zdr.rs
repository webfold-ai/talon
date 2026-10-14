//! Zero Data Retention — OSCAL Catalog loader.
//!
//! All compliance frameworks normalize to OSCAL. This module is a thin
//! wrapper that reads the framework's authoring format (TSV in the
//! repo's policies/ directory, or OSCAL JSON for native-OSCAL frameworks)
//! and produces an OSCAL `Catalog`.
//!
//! Reference: zdr

#![forbid(unsafe_code)]

use crate::oscal::{self, Catalog, OscalError};
use std::path::Path;

/// `lift_zdr(path)` — read a Zero Data Retention catalog (TSV or OSCAL JSON) and
/// return an OSCAL `Catalog`.
pub fn lift_zdr(path: impl AsRef<Path>) -> Result<Catalog, OscalError> {
    let path = path.as_ref();
    let s = std::fs::read_to_string(path).map_err(OscalError::Io)?;
    if path.extension().and_then(|e| e.to_str()) == Some("json") {
        oscal::parse_catalog(&s)
    } else {
        // TSV → OSCAL
        let rows = crate::tsv_rows(&s)
            .into_iter()
            .filter_map(|r| match r.as_slice() {
                [id, title, ..] if !id.is_empty() && !title.is_empty() => {
                    Some((id.clone(), title.clone()))
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        let json = oscal::oscal_from_tsv(&rows, "zdr", "Zero Data Retention");
        oscal::parse_catalog(&json)
    }
}

/// `lift_zdr_json(json)` — direct OSCAL JSON parse.
pub fn lift_zdr_json(json: &str) -> Result<Catalog, OscalError> {
    oscal::parse_catalog(json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn lift_zdr_tsv_to_oscal() {
        let tsv = "Zdr-1\tTest control\n";
        let rows: Vec<(String, String)> = tsv
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let mut p = l.splitn(2, '\t');
                (p.next().unwrap().to_string(), p.next().unwrap_or("").to_string())
            })
            .collect();
        let json = oscal::oscal_from_tsv(&rows, "zdr", "Zero Data Retention");
        let cat = oscal::parse_catalog(&json).unwrap();
        assert_eq!(cat.groups[0].controls.len(), 1);
    }
}
