//! `lynis` report → `SecRule` — the scanner-integration lifter for
//! `lynis audit system` (and `lynis audit dockerfile` etc).
//!
//! ## What this is
//!
//! `lynis` is a host-audit tool. Its text report (and `.dat` report) lists
//! `Warning[]=...` and `Suggestion[]=...` lines plus a `tests_executed_*=`
//! dictionary. This module reads the text report (the `.dat` file is keyed
//! differently and is read by a future sibling) and produces one `SecRule`
//! per warning/suggestion. The rule's name is the lynis test id (e.g.
//! `LYNIS:NETW-3030`), the patterns are the test id + the warning text
//! (case-insensitive).
//!
//! Reference: <https://github.com/CISOfy/lynis>
//!
//! ## What this is NOT
//!
//! This module does not exec `lynis`. The operator runs `lynis audit system
//! --report-file /var/log/lynis-report.dat` and pipes the file to
//! `sangsec-comply --framework lynis --report <file>`.

#![forbid(unsafe_code)]

use crate::SecRule;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LynisFinding {
    pub test_id: String,     // e.g. "LYNIS:NETW-3030"
    pub description: String, // full warning/suggestion text
    pub severity: String,    // derived (see `derive_severity`)
    pub section: String,     // e.g. "Networking"
}

pub fn lift_lynis(text: &str) -> Vec<LynisFinding> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Warning[]=") {
            if let Some(f) = parse_lynis_line(rest) {
                out.push(f);
            }
            let _ = rest;
        } else if let Some(rest) = trimmed.strip_prefix("Suggestion[]=") {
            if let Some(f) = parse_lynis_line(rest) {
                out.push(f);
            }
            let _ = rest;
        }
    }
    out
}

fn parse_lynis_line(rest: &str) -> Option<LynisFinding> {
    // lynis text-report format (after strip_prefix removes "Warning[]="):
    //   "<id>|<description>|<details>|<test_link>"
    // e.g. "NETW-3030|Check iptables kernel module is loaded|[...]|[test:NETW-3030]"
    let parts: Vec<&str> = rest.split('|').collect();
    let id = parts.first().copied().unwrap_or("").trim().to_string();
    if id.is_empty() {
        return None;
    }
    let description = parts.get(1).copied().unwrap_or("").trim().to_string();
    let severity = derive_severity(&id, &description);
    let section = derive_section(&id);
    Some(LynisFinding {
        test_id: format!("LYNIS:{}", id),
        description,
        severity,
        section,
    })
}

fn derive_severity(id: &str, _desc: &str) -> String {
    // lynis itself doesn't ship severities on every line. Map by test id
    // family prefix per the published lynis controls reference:
    //   AUTH, FIREWALL, NETW → HIGH
    //   CRYPTO, MALW, BANN → HIGH
    //   PERM, FILE, KRNL → MEDIUM
    //   LOGG, TIME, NAME → LOW
    let family = id.split('-').next().unwrap_or("").to_uppercase();
    match family.as_str() {
        "AUTH" | "FIREWALL" | "NETW" | "CRYPTO" | "MALW" | "BANN" => "HIGH".to_string(),
        "PERM" | "FILE" | "KRNL" | "PORT" | "PROC" => "MEDIUM".to_string(),
        _ => "LOW".to_string(),
    }
}

fn derive_section(id: &str) -> String {
    let family = id.split('-').next().unwrap_or("").to_uppercase();
    match family.as_str() {
        "AUTH" | "ACCT" | "USB" => "Accounts & Sessions",
        "FIREWALL" | "NETW" | "PORT" => "Networking",
        "CRYPTO" | "SSL" | "TLS" => "Cryptography",
        "PERM" | "FILE" | "HOME" => "File permissions",
        "KRNL" | "BOOT" => "Kernel & Boot",
        "LOGG" | "TIME" => "Logging & Time",
        "MALW" | "BANN" | "HRD" => "Malware & Hardening",
        "PROC" | "SGS" => "Processes & Services",
        "PHP" | "WEB" => "Web stack",
        "DNS" | "MAIL" | "SSH" => "Services",
        _ => "Other",
    }
    .to_string()
}

pub fn lift_lynis_file(path: impl AsRef<Path>) -> Vec<LynisFinding> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_lynis(&s)
}

pub fn lynis_to_secrules(findings: &[LynisFinding]) -> Vec<SecRule> {
    findings
        .iter()
        .map(|f| SecRule {
            name: f.test_id.clone(),
            patterns: vec![f.test_id.clone(), f.description.clone()],
            cond: crate::Cond::AnyOf,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"
[+] Software\Patches
-
Warning[]=PERM-0230|File is world-writable|[FILE:/tmp/xyz]|[test:PERM-0230]
Suggestion[]=KRNL-5830|Consider disabling unused filesystems|[test:KRNL-5830]
Warning[]=AUTH-9230|Default password on a service account|[test:AUTH-9230]
"#;

    #[test]
    fn lift_lynis_parses_basic() {
        let findings = lift_lynis(FIXTURE);
        // 2 warnings + 1 suggestion
        assert!(findings.len() >= 2);
        assert!(findings.iter().any(|f| f.test_id == "LYNIS:PERM-0230"));
        assert!(findings.iter().any(|f| f.test_id == "LYNIS:AUTH-9230"));
    }

    #[test]
    fn lynis_severity_mapping() {
        let findings = lift_lynis(FIXTURE);
        let auth = findings.iter().find(|f| f.test_id == "LYNIS:AUTH-9230").unwrap();
        assert_eq!(auth.severity, "HIGH");
    }
}
