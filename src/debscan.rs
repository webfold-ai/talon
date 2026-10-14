//! `debscan` report → OSCAL `Observation`.

#![forbid(unsafe_code)]

use crate::oscal::Observation;
use std::path::Path;

pub fn lift_debscan(text: &str) -> Vec<Observation> {
    let mut out = Vec::new();
    let mut current_cve = String::new();
    let mut current_severity = String::new();
    let mut current_desc = String::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("CVE:") {
            current_cve = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("Severity:") {
            current_severity = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("Description:") {
            current_desc = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("Package:") {
            let (pkg, installed, fixed) = parse_pkg_line(rest.trim());
            if !pkg.is_empty() && !current_cve.is_empty() {
                let desc = format!(
                    "{current_cve} in {pkg} {installed} (fixed: {}) [{current_severity}]: {current_desc}",
                    if fixed.is_empty() { "none".to_string() } else { fixed.clone() }
                );
                out.push(Observation {
                    uuid: format!("debscan-{:x}", hash_str(&desc)),
                    title: format!("debscan: {current_cve} ({pkg})"),
                    description: desc,
                    methods: vec!["EXAMINE".to_string()],
                    types: vec!["finding".to_string()],
                    subjects: vec![],
                    relevant_evidence: vec![],
                    collected: "1970-01-01T00:00:00Z".to_string(),
                    expires: "1970-01-01T00:00:00Z".to_string(),
                    remarks: String::new(),
                    control_ids: vec!["RA-5".to_string(), "SI-2".to_string()],
                });
            }
        }
    }
    out
}

fn parse_pkg_line(line: &str) -> (String, String, String) {
    if let Some((pv, fixed)) = line.split_once("->") {
        let (p, v) = split_pv(pv.trim());
        (p, v, fixed.trim().to_string())
    } else {
        let (p, v) = split_pv(line);
        (p, v, String::new())
    }
}

fn split_pv(s: &str) -> (String, String) {
    if let Some((p, v)) = s.split_once('/') {
        (p.trim().to_string(), v.trim().to_string())
    } else if let Some((p, v)) = s.split_once(' ') {
        (p.trim().to_string(), v.trim().to_string())
    } else {
        (s.trim().to_string(), String::new())
    }
}

pub fn lift_debscan_file(path: impl AsRef<Path>) -> Vec<Observation> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_debscan(&s)
}

fn hash_str(s: &str) -> u64 {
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
    const FIXTURE: &str = "CVE: CVE-2024-1234\nSeverity: CRITICAL\nDescription: openssl oob write\nPackage: openssl/3.1.0 -> 3.1.5\n";
    #[test]
    fn lift_debscan_returns_observations() {
        let obs = lift_debscan(FIXTURE);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].title, "debscan: CVE-2024-1234 (openssl)");
        assert!(obs[0].control_ids.contains(&"RA-5".to_string()));
    }
}
