//! `lynis` report → OSCAL `Observation`.

#![forbid(unsafe_code)]

use crate::oscal::Observation;
use std::path::Path;

pub fn lift_lynis(text: &str) -> Vec<Observation> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Warning[]=") {
            if let Some(o) = parse_lynis_line(rest, "warning") {
                out.push(o);
            }
        } else if let Some(rest) = trimmed.strip_prefix("Suggestion[]=") {
            if let Some(o) = parse_lynis_line(rest, "suggestion") {
                out.push(o);
            }
        }
    }
    out
}

fn parse_lynis_line(rest: &str, kind: &str) -> Option<Observation> {
    let parts: Vec<&str> = rest.split('|').collect();
    let id = parts.first().copied().unwrap_or("").trim().to_string();
    if id.is_empty() {
        return None;
    }
    let description = parts.get(1).copied().unwrap_or("").trim().to_string();
    let severity = derive_severity(&id);
    let section = derive_section(&id);
    let test_id = format!("LYNIS:{}", id);
    Some(Observation {
        uuid: format!("lynis-{:x}", hash_str(&test_id)),
        title: format!("lynis: {test_id} ({section}, {severity})"),
        description: format!("[{kind}] {description}"),
        methods: vec!["EXAMINE".to_string()],
        types: vec!["finding".to_string()],
        subjects: vec![],
        relevant_evidence: vec![],
        collected: "1970-01-01T00:00:00Z".to_string(),
        expires: "1970-01-01T00:00:00Z".to_string(),
        remarks: String::new(),
        control_ids: vec![test_id.clone()],
    })
}

fn derive_severity(id: &str) -> String {
    let family = id.split('-').next().unwrap_or("").to_uppercase();
    match family.as_str() {
        "AUTH" | "FIREWALL" | "NETW" | "CRYPTO" | "MALW" | "BANN" => "HIGH",
        "PERM" | "FILE" | "KRNL" | "PORT" | "PROC" => "MEDIUM",
        _ => "LOW",
    }
    .to_string()
}

fn derive_section(id: &str) -> String {
    let family = id.split('-').next().unwrap_or("").to_uppercase();
    match family.as_str() {
        "AUTH" | "ACCT" | "USB" => "Accounts & Sessions",
        "FIREWALL" | "NETW" | "PORT" => "Networking",
        "CRYPTO" | "SSL" | "TLS" => "Cryptography",
        "PERM" | "FILE" | "HOME" => "File permissions",
        "KRNL" | "BOOT" => "Kernel & Boot",
        _ => "Other",
    }
    .to_string()
}

pub fn lift_lynis_file(path: impl AsRef<Path>) -> Vec<Observation> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    lift_lynis(&s)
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
    const FIXTURE: &str = "\nWarning[]=AUTH-9230|Default password|[test:AUTH-9230]\nWarning[]=PERM-0230|World-writable file|[test:PERM-0230]\n";
    #[test]
    fn lift_lynis_returns_observations() {
        let obs = lift_lynis(FIXTURE);
        assert_eq!(obs.len(), 2);
        assert!(obs.iter().any(|o| o.title.contains("LYNIS:AUTH-9230")));
    }
}
