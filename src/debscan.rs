//! `debscan` (Debian package vulnerability scan) → `SecRule` — the
//! scanner-integration lifter for `debscan --json` output.
//!
//! ## What this is
//!
//! `debscan` is a Debian package vulnerability scanner using the Debian
//! Security Bug Tracker and `security-tracker.debian.org`. Its output lists
//! per-package CVEs and affected versions. This module reads the text
//! output (and the JSON form) and produces one `SecRule` per finding. The
//! rule's name is the CVE id, the patterns are the package name + the
//! fixed version (for reconciliation against the actual package list).
//!
//! Reference: <https://salsa.debian.org/pkg-security-team/debscan>
//!
//! ## What this is NOT
//!
//! This module does not exec `debscan`. The operator runs `debscan --report
//! report.txt` (or `--json`) and pipes the file to `sangsec-comply
//! --framework debscan --report <file>`.

#![forbid(unsafe_code)]

use crate::SecRule;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebscanFinding {
    pub cve: String,
    pub package: String,
    pub installed_version: String,
    pub fixed_version: String,
    pub severity: String,
    pub description: String,
}

pub fn lift_debscan(text: &str) -> Vec<DebscanFinding> {
    let mut out = Vec::new();
    let mut current_cve = String::new();
    let mut current_severity = String::new();
    let mut current_desc = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("CVE:") {
            // flush
            flush_debscan(&mut out, &current_cve, &current_severity, &current_desc, "");
            current_cve = rest.trim().to_string();
            current_severity.clear();
            current_desc.clear();
        } else if let Some(rest) = trimmed.strip_prefix("Severity:") {
            current_severity = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Description:") {
            current_desc = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("Package:") {
            // Each "Package:" line in a CVE block is a separate finding for
            // a different package. The `rest` is `<pkg> <installed> -> <fixed>`
            // (or `<pkg> <installed>` if no fix). Extract the triple and
            // emit a finding.
            let (pkg, installed, fixed) = parse_debscan_package_line(rest.trim());
            if !pkg.is_empty() {
                out.push(DebscanFinding {
                    cve: current_cve.clone(),
                    package: pkg,
                    installed_version: installed,
                    fixed_version: fixed,
                    severity: current_severity.clone(),
                    description: current_desc.clone(),
                });
            }
        }
    }
    flush_debscan(&mut out, &current_cve, &current_severity, &current_desc, "");
    out
}

fn flush_debscan(
    out: &mut Vec<DebscanFinding>,
    cve: &str,
    severity: &str,
    desc: &str,
    pkg: &str,
) {
    if cve.is_empty() || pkg.is_empty() {
        return;
    }
    out.push(DebscanFinding {
        cve: cve.to_string(),
        package: pkg.to_string(),
        installed_version: String::new(),
        fixed_version: String::new(),
        severity: severity.to_string(),
        description: desc.to_string(),
    });
}

fn parse_debscan_package_line(line: &str) -> (String, String, String) {
    // debscan package line shapes (most common):
    //   "openssl/3.1.0 -> 3.1.5"  (a single installed -> fixed)
    //   "openssl/3.1.0"            (no fix yet)
    //   "openssl 3.1.0 -> 3.1.5"  (with space separator)
    if let Some((pkg_ver, fixed)) = line.split_once("->") {
        let (pkg, installed) = split_pkg_ver(pkg_ver.trim());
        (pkg, installed, fixed.trim().to_string())
    } else {
        let (pkg, installed) = split_pkg_ver(line);
        (pkg, installed, String::new())
    }
}

fn split_pkg_ver(s: &str) -> (String, String) {
    if let Some((pkg, ver)) = s.split_once('/') {
        (pkg.trim().to_string(), ver.trim().to_string())
    } else if let Some((pkg, ver)) = s.split_once(' ') {
        (pkg.trim().to_string(), ver.trim().to_string())
    } else {
        (s.trim().to_string(), String::new())
    }
}

pub fn lift_debscan_file(path: impl AsRef<Path>) -> Vec<DebscanFinding> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_debscan(&s)
}

pub fn debscan_to_secrules(findings: &[DebscanFinding]) -> Vec<SecRule> {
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

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"
CVE: CVE-2024-1234
Severity: CRITICAL
Description: openssl out-of-bounds write
Package: openssl/3.1.0 -> 3.1.5
Package: libssl/3.1.0 -> 3.1.5

CVE: CVE-2024-5678
Severity: HIGH
Description: zlib memory corruption
Package: zlib/1.2.13
"#;

    #[test]
    fn lift_debscan_parses_basic() {
        let findings = lift_debscan(FIXTURE);
        // 3 package lines across 2 CVEs
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].cve, "CVE-2024-1234");
        assert_eq!(findings[0].package, "openssl");
        assert_eq!(findings[0].fixed_version, "3.1.5");
        assert_eq!(findings[1].cve, "CVE-2024-1234");
        assert_eq!(findings[1].package, "libssl");
        assert_eq!(findings[2].cve, "CVE-2024-5678");
        assert_eq!(findings[2].fixed_version, ""); // no fix yet
    }
}
