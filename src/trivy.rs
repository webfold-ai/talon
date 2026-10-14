//! `trivy` JSON → OSCAL `Observation` — the scanner-integration lifter.
//!
//! trivy's JSON is stable; each `Vulnerability` becomes one OSCAL Observation
//! linked (via the sangsec extension `props: [{name: "sangsec-control-ids", value: ...}]`)
//! to the NIST control(s) it touches. The default mapping is "any trivy finding
//! touches NIST RA-5 (vulnerability monitoring)"; product-specific mappings
//! (e.g. M365 findings → ScuBA controls) live in a `--policy` TSV or an
//! upstream OSCAL Profile.
//!
//! Reference: <https://github.com/aquasecurity/trivy>

#![forbid(unsafe_code)]

use crate::oscal::{Observation, Subject};
use std::path::Path;

/// `lift_trivy(json)` — read a `trivy image -f json` report and return
/// one OSCAL `Observation` per `Vulnerability`.
pub fn lift_trivy(json: &str) -> Vec<Observation> {
    use hashtrinity::codec::syntax::{parse_surface, Surface};
    let term = match parse_surface(Surface::Json, json) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for result in top_level_seq_field(&term, "Results") {
        let target = str_field(&result, "Target").unwrap_or_default();
        for vuln in top_level_seq_field(&result, "Vulnerabilities") {
            let cve = str_field(&vuln, "VulnerabilityID").unwrap_or_default();
            let package = str_field(&vuln, "PkgName").unwrap_or_default();
            let installed = str_field(&vuln, "InstalledVersion").unwrap_or_default();
            let fixed = str_field(&vuln, "FixedVersion").unwrap_or_default();
            let severity = str_field(&vuln, "Severity").unwrap_or_default();
            let title = str_field(&vuln, "Title").unwrap_or_default();
            // sangsec default mapping: any trivy finding touches NIST RA-5
            // (vulnerability monitoring and scanning). Operator can override
            // by supplying a `--policy` TSV with their own patterns.
            let mut control_ids = vec!["RA-5".to_string()];
            if !cve.is_empty() {
                control_ids.push(format!("nist-cve:{}", cve));
            }
            let desc = format!(
                "{cve} in {package} {installed} (fixed: {}) [{severity}]: {title}",
                if fixed.is_empty() { "none".to_string() } else { fixed.clone() }
            );
            out.push(Observation {
                uuid: format!("trivy-{:x}", hash_str(&desc)),
                title: format!("trivy: {cve} ({package})"),
                description: desc,
                methods: vec!["EXAMINE".to_string()],
                types: vec!["finding".to_string()],
                subjects: vec![Subject {
                    subject_type: "component".to_string(),
                    subject_uuid: target.clone(),
                }],
                relevant_evidence: vec![crate::oscal::RelevantEvidence {
                    description: format!("trivy JSON: {cve}"),
                    href: format!("trivy://{target}/{cve}"),
                }],
                collected: "1970-01-01T00:00:00Z".to_string(),
                expires: "1970-01-01T00:00:00Z".to_string(),
                remarks: String::new(),
                control_ids,
            });
        }
    }
    out
}

pub fn lift_trivy_file(path: impl AsRef<Path>) -> Vec<Observation> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_trivy(&s)
}

fn top_level_seq_field<'a>(term: &'a hashtrinity::codec::syntax::SyntaxTerm, key: &str) -> Vec<hashtrinity::codec::syntax::SyntaxTerm> {
    use hashtrinity::codec::syntax::SyntaxTerm;
    if let SyntaxTerm::Bu(fields) = term {
        for (k, v) in fields {
            if k == key {
                if let SyntaxTerm::Fourth(items) = v {
                    return items.clone();
                }
            }
        }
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

fn hash_str(s: &str) -> u64 {
    // FNV-1a 64-bit
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = r#"{
      "Results": [{
        "Target": "alpine:3.18",
        "Vulnerabilities": [{
          "VulnerabilityID": "CVE-2024-1234",
          "PkgName": "openssl",
          "InstalledVersion": "3.1.0",
          "FixedVersion": "3.1.5",
          "Severity": "CRITICAL",
          "Title": "openssl: out-of-bounds write"
        }]
      }]
    }"#;
    #[test]
    fn lift_trivy_returns_observations() {
        let obs = lift_trivy(FIXTURE);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].title, "trivy: CVE-2024-1234 (openssl)");
        assert!(obs[0].control_ids.contains(&"RA-5".to_string()));
    }
}
