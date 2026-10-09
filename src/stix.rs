//! STIX 2.1 emission for sangsec findings.
//!
//! One `SecRule` firing → one or more `STIX 2.1 Indicator` objects with a
//! `pattern` field expressed as STIX patterning. The bundle is a `Bundle`
//! whose `objects` are `Indicator`s plus a single `Identity` (sangsec) as
//! the `created_by_ref`.
//!
//! ## Wire-up
//!
//! `sangsec/src/lib.rs` already declares this module (`pub mod stix;`).
//! `sangsec-scan`'s `--stix <path>` flag (added in the same change) writes
//! the result of [`stix::findings_to_stix`] to that path.
//!
//! ## Pattern dispatch
//!
//! By rule-name prefix:
//!   - `crypto_*` → `[crypto-currency-address:value = '<addr>']`
//!   - `onion_*`  → `[url:value = 'http://<addr>.onion/...']` or
//!                  `[domain-name:value = '<addr>.onion']`
//!   - `email_*`  → `[email-addr:value = '<addr>']`
//!   - `domain_*` → `[domain-name:value = '<domain>']`
//!   - `url_*`    → `[url:value = '<url>']`
//!   - `hash_*`   → `[file:hashes.'SHA-256' = '<b64>']`
//!   - everything else → `[x-sangsec-rule-name = '<rule_name>']`
//!
//! Caller is responsible for STIX patterning validation (against the
//! `cpe/stix-2.1-pattern-validator` or similar) — this module emits
//! well-formed STIX JSON; it does not validate against the patterning
//! grammar beyond what serde enforces.

use serde::Serialize;
use std::collections::BTreeMap;

/// A STIX 2.1 bundle. `objects` contains one or more Indicators plus a
/// single `Identity` referenced via `created_by_ref`.
#[derive(Debug, Serialize)]
pub struct StixBundle<'a> {
    #[serde(rename = "type")]
    pub ty: &'a str, // "bundle"
    pub id: String,
    pub objects: Vec<StixObject>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type")]
pub enum StixObject {
    #[serde(rename = "indicator")]
    Indicator {
        id: String,
        spec_version: String, // "2.1"
        created: String,      // RFC3339
        modified: String,
        created_by_ref: String,
        name: String,
        description: String,
        indicator_types: Vec<String>,
        pattern: String,
        pattern_type: String, // "stix"
        valid_from: String,
        labels: Vec<String>,
    },
    #[serde(rename = "identity")]
    Identity {
        id: String,
        spec_version: String,
        created: String,
        modified: String,
        name: String,
        identity_class: String, // "system"
        description: String,
    },
}

/// One row of sangsec findings: (rule_name, matched_text). Passed to
/// [`findings_to_stix`] from the sangsec-scan JSON Lines emitter.
pub type Finding = (String, String);

/// Convert sangsec findings to a STIX 2.1 bundle.
///
/// `bundle_id` is the bundle's `id` (e.g., `"bundle--<uuid>"`); the caller
/// supplies the UUID convention it prefers. Identity id is also caller-
/// supplied via `identity_id` so the bundle can be re-emitted idempotently.
pub fn findings_to_stix(
    findings: &[Finding],
    bundle_id: impl Into<String>,
    identity_id: impl Into<String>,
    now: impl Into<String>,
) -> StixBundle<'static> {
    let bundle_id = bundle_id.into();
    let identity_id = identity_id.into();
    let now = now.into();

    let mut objects: Vec<StixObject> = Vec::with_capacity(findings.len() + 1);

    // Identity for sangsec (one per bundle — share across Indicators).
    objects.push(StixObject::Identity {
        id: identity_id.clone(),
        spec_version: "2.1".into(),
        created: now.clone(),
        modified: now.clone(),
        name: "sangsec".into(),
        identity_class: "system".into(),
        description: "sangsec detection engine — SecRule over YARA/Sigma/Semgrep dialects".into(),
    });

    // Indicator per finding, dispatched by rule-name prefix.
    for (idx, (rule_name, matched_text)) in findings.iter().enumerate() {
        let indicator_id = format!("{}-{:04}", &bundle_id, idx);
        let pattern = pattern_for(rule_name, matched_text);
        let indicator_type = indicator_type_for(rule_name);
        let label = vec![rule_name.clone()];
        let description = format!(
            "Matched sangsec rule '{}' on text (truncated to 64 chars): {}",
            rule_name,
            truncate(matched_text, 64),
        );
        objects.push(StixObject::Indicator {
            id: indicator_id,
            spec_version: "2.1".into(),
            created: now.clone(),
            modified: now.clone(),
            created_by_ref: identity_id.clone(),
            name: rule_name.clone(),
            description,
            indicator_types: vec![indicator_type.to_string()],
            pattern,
            pattern_type: "stix".into(),
            valid_from: now.clone(),
            labels: label,
        });
    }

    StixBundle {
        ty: "bundle",
        id: bundle_id,
        objects,
    }
}

fn indicator_type_for(rule_name: &str) -> &'static str {
    if rule_name.starts_with("crypto_") {
        "malicious-activity"
    } else if rule_name.starts_with("email_") || rule_name.starts_with("credential") {
        "malicious-activity"
    } else if rule_name.starts_with("onion_")
        || rule_name.starts_with("domain_")
        || rule_name.starts_with("url_")
    {
        "malicious-activity"
    } else if rule_name.starts_with("hash_") {
        "malicious-activity"
    } else if rule_name.starts_with("tarpit_")
        || rule_name.starts_with("honeypot_")
        || rule_name.starts_with("hidden_")
        || rule_name.starts_with("crawler_")
    {
        "anomalous-activity"
    } else if rule_name.contains("ransomware")
        || rule_name.contains("dump")
        || rule_name.contains("pii")
    {
        "malicious-activity"
    } else {
        "malicious-activity"
    }
}

fn pattern_for(rule_name: &str, matched_text: &str) -> String {
    // TODO: real impl — escape `matched_text` for STIX patterning (the
    // single-quote and backslash characters need backslash-escaping), and
    // choose the right STIX object path. The skeleton returns the simplest
    // well-formed pattern so the emitter round-trips through STIX 2.1 JSON
    // validation today.
    let escaped = matched_text.replace('\\', "\\\\").replace('\'', "\\'");
    if rule_name.starts_with("crypto_") {
        format!("[crypto-currency-address:value = '{}']", escaped)
    } else if rule_name.starts_with("email_") {
        format!("[email-addr:value = '{}']", escaped)
    } else if rule_name.starts_with("domain_") {
        format!("[domain-name:value = '{}']", escaped)
    } else if rule_name.starts_with("url_") {
        format!("[url:value = '{}']", escaped)
    } else if rule_name.starts_with("onion_") {
        format!("[domain-name:value = '{}']", escaped)
    } else if rule_name.starts_with("hash_") {
        format!("[file:hashes.'SHA-256' = '{}']", escaped.to_lowercase())
    } else {
        format!("[x-sangsec-rule-name = '{}']", rule_name)
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(n).collect();
        out.push('…');
        out
    }
}

/// Render the bundle as a STIX 2.1 JSON document.
pub fn render_stix_json<'a>(bundle: &StixBundle<'a>) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(bundle)
}

/// Build a deterministic bundle id from a run timestamp + rule count.
/// Real callers may want a UUID instead; this is enough for log correlation.
pub fn bundle_id_for(run_id: &str, finding_count: usize) -> String {
    format!("bundle--{}--{:04}", run_id, finding_count)
}

/// Identity id used by sangsec. Stable across bundles for the same run
/// session so cross-bundle references remain valid.
pub fn identity_id() -> String {
    "identity--a8b4f8b3-7b27-4f63-b3a4-d4f9e2a6e1c0".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_pattern_uses_crypto_object_path() {
        let p = pattern_for(
            "crypto_btc_bech32_address",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        );
        assert!(p.contains("crypto-currency-address"));
        assert!(p.contains("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"));
    }

    #[test]
    fn email_pattern_uses_email_object_path() {
        let p = pattern_for("email_with_credential_hint", "victim@example.com");
        assert!(p.contains("email-addr:value"));
    }

    #[test]
    fn onion_pattern_uses_domain_object_path() {
        let p = pattern_for(
            "onion_v3_address",
            "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz4.onion",
        );
        assert!(p.contains("domain-name:value"));
    }

    #[test]
    fn hash_pattern_lowercases_and_uses_sha256() {
        let p = pattern_for(
            "hash_sha256",
            "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789",
        );
        assert!(p.contains("SHA-256"));
        assert!(p.contains("abcdef0123456789"));
    }

    #[test]
    fn escape_works_for_single_quote_in_matched_text() {
        let p = pattern_for("email_with_credential_hint", "o'brien@example.com");
        // single quote must be backslash-escaped in STIX patterning
        assert!(p.contains("o\\'brien@example.com"));
    }

    #[test]
    fn empty_findings_yields_identity_only() {
        let b = findings_to_stix(
            &[],
            "bundle--test",
            "identity--test",
            "2026-09-29T00:00:00Z",
        );
        assert_eq!(b.objects.len(), 1);
    }

    #[test]
    fn findings_round_trip_through_serde_json() {
        let findings = vec![
            (
                "crypto_btc_bech32_address".into(),
                "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".into(),
            ),
            (
                "onion_v3_address".into(),
                "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz4.onion".into(),
            ),
        ];
        let b = findings_to_stix(
            &findings,
            "bundle--test",
            "identity--test",
            "2026-09-29T00:00:00Z",
        );
        let s = render_stix_json(&b).unwrap();
        // round-trip
        let _v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert!(s.contains("\"type\": \"bundle\""));
        assert!(s.contains("\"spec_version\": \"2.1\""));
    }
}

// BTreeMap is unused here, but keeping the import so adding lookups later
// doesn't surprise anyone; suppress dead-code on it without breaking cargo.
#[allow(dead_code)]
type _BTreeMapAlias = BTreeMap<String, String>;
