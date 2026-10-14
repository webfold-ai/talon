//! `trivy` JSON → `SecRule` — the scanner-integration lifter for
//! `trivy image -f json` output (and `trivy fs`, `trivy rootfs`).
//!
//! ## What this is
//!
//! `trivy` is a popular container/file vulnerability scanner. Its JSON output
//! is stable (`{ArtifactName, Results: [{Target, Class, Type, Vulnerabilities: [...]}]}`).
//! This module reads that JSON and produces one `SecRule` per vulnerability. The
//! rule's name is the CVE id, the patterns are the package name + the fixed
//! version (so the reconciliation CLI can later cross-check a service's actual
//! package list against the scanner's "fixed in" claim), and the rule's `cond`
//! is `AnyOf` — any match fires.
//!
//! Reference: <https://github.com/aquasecurity/trivy>
//!
//! ## What this is NOT
//!
//! This module does not exec `trivy`. The operator runs `trivy image ... -f
//! json > report.json` and pipes the file to `sangsec-comply --framework trivy
//! --report report.json`.

#![forbid(unsafe_code)]

use crate::SecRule;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrivyFinding {
    pub target: String,         // image or filesystem path
    pub class: String,          // os-pkgs | lang-pkgs | config | secret
    pub type_: String,          // debian | alpine | npm | pip | ...
    pub cve: String,            // CVE-2024-1234
    pub package: String,        // libfoo
    pub installed_version: String,
    pub fixed_version: String,  // empty if no fix yet
    pub severity: String,       // CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    pub title: String,
}

pub fn lift_trivy(json: &str) -> Vec<TrivyFinding> {
    use hashtrinity::codec::syntax::{parse_surface, Surface};
    let term = match parse_surface(Surface::Json, json) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for result in top_level_seq_field(&term, "Results") {
        let target = str_field(&result, "Target").unwrap_or_default();
        let class = str_field(&result, "Class").unwrap_or_default();
        let type_ = str_field(&result, "Type").unwrap_or_default();
        for vuln in top_level_seq_field(&result, "Vulnerabilities") {
            out.push(TrivyFinding {
                target: target.clone(),
                class: class.clone(),
                type_: type_.clone(),
                cve: str_field(&vuln, "VulnerabilityID").unwrap_or_default(),
                package: str_field(&vuln, "PkgName").unwrap_or_default(),
                installed_version: str_field(&vuln, "InstalledVersion").unwrap_or_default(),
                fixed_version: str_field(&vuln, "FixedVersion").unwrap_or_default(),
                severity: str_field(&vuln, "Severity").unwrap_or_default(),
                title: str_field(&vuln, "Title").unwrap_or_default(),
            });
        }
    }
    out
}

pub fn lift_trivy_file(path: impl AsRef<Path>) -> Vec<TrivyFinding> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_trivy(&s)
}

pub fn trivy_to_secrules(findings: &[TrivyFinding]) -> Vec<SecRule> {
    findings
        .iter()
        .map(|f| {
            let mut patterns = vec![f.cve.clone(), f.package.clone()];
            if !f.fixed_version.is_empty() {
                patterns.push(format!("{}={}", f.package, f.fixed_version));
            }
            SecRule {
                name: f.cve.clone(),
                patterns,
                cond: crate::Cond::AnyOf,
            }
        })
        .collect()
}

fn top_level_seq_field<'a>(
    term: &'a hashtrinity::codec::syntax::SyntaxTerm,
    key: &str,
) -> Vec<hashtrinity::codec::syntax::SyntaxTerm> {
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

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"{
      "Results": [
        {
          "Target": "alpine:3.18",
          "Class": "os-pkgs",
          "Type": "alpine",
          "Vulnerabilities": [
            {
              "VulnerabilityID": "CVE-2024-1234",
              "PkgName": "openssl",
              "InstalledVersion": "3.1.0",
              "FixedVersion": "3.1.5",
              "Severity": "CRITICAL",
              "Title": "openssl: out-of-bounds write"
            },
            {
              "VulnerabilityID": "CVE-2024-5678",
              "PkgName": "zlib",
              "InstalledVersion": "1.2.13",
              "FixedVersion": "",
              "Severity": "HIGH",
              "Title": "zlib: memory corruption"
            }
          ]
        }
      ]
    }"#;

    #[test]
    fn lift_trivy_parses_basic() {
        let findings = lift_trivy(FIXTURE);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].cve, "CVE-2024-1234");
        assert_eq!(findings[0].package, "openssl");
        assert_eq!(findings[0].fixed_version, "3.1.5");
        assert_eq!(findings[0].severity, "CRITICAL");
    }

    #[test]
    fn trivy_to_secrules_fires_on_cve_id() {
        let findings = lift_trivy(FIXTURE);
        let rules = trivy_to_secrules(&findings);
        let target = "see CVE-2024-1234 in the report";
        assert!(crate::fires(&rules[0], target));
    }
}
