//! `--baseline` suppression files with mandatory expiry dates.
//!
//! ```json
//! {
//!   "version": 1,
//!   "suppressions": [
//!     {
//!       "rule": "SS-WEB-HDR-012",
//!       "url": "https://app.example.test/*",
//!       "expires": "2027-03-31",
//!       "reason": "Permissions-Policy rollout tracked in SEC-142"
//!     }
//!   ]
//! }
//! ```
//!
//! Every entry needs `rule`, `expires` (`YYYY-MM-DD`, valid through the end of that day, UTC) and a
//! non-empty `reason`. `url`, `source` and `evidence_contains` optionally narrow the match (`*`
//! globs for `url`/`source`). Unknown keys are rejected so a typo such as `expiry` cannot silently
//! produce a permanent suppression. An expired entry stops suppressing and is reported.

use super::rules::Finding;
use super::util::{glob_match, Date};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

/// One suppression entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suppression {
    pub rule: String,
    pub url: Option<String>,
    pub source: Option<String>,
    pub evidence_contains: Option<String>,
    pub expires: Date,
    pub reason: String,
}

impl Suppression {
    fn matches(&self, f: &Finding) -> bool {
        f.rule == self.rule
            && self.url.as_deref().is_none_or(|g| glob_match(g, &f.url))
            && self
                .source
                .as_deref()
                .is_none_or(|g| glob_match(g, &f.source))
            && self
                .evidence_contains
                .as_deref()
                .is_none_or(|needle| f.evidence.contains(needle))
    }

    fn describe(&self) -> String {
        format!(
            "{}{} (expires {})",
            self.rule,
            self.url
                .as_deref()
                .map_or(String::new(), |u| format!(" @ {u}")),
            self.expires
        )
    }
}

/// A parsed baseline file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baseline {
    pub suppressions: Vec<Suppression>,
}

/// Result of applying a baseline to a finding list.
#[derive(Debug, Default)]
pub struct Applied {
    pub active: Vec<Finding>,
    pub suppressed: Vec<(Finding, Suppression)>,
    /// Human-readable notes: expired entries that matched findings, and entries that matched nothing.
    pub warnings: Vec<String>,
}

const ALLOWED_KEYS: &[&str] = &[
    "rule",
    "url",
    "source",
    "evidence_contains",
    "expires",
    "reason",
];

impl Baseline {
    /// Parse and validate a baseline document.
    pub fn parse(src: &str) -> Result<Baseline> {
        let doc: Value = serde_json::from_str(src).context("baseline is not valid JSON")?;
        if let Some(v) = doc.get("version") {
            if v.as_u64() != Some(1) {
                bail!("baseline: unsupported version {v} (expected 1)");
            }
        }
        let arr = doc
            .get("suppressions")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("baseline: missing `suppressions` array"))?;
        let mut out = Vec::new();
        for (i, e) in arr.iter().enumerate() {
            let obj = e
                .as_object()
                .ok_or_else(|| anyhow!("baseline: suppression #{i} is not an object"))?;
            for k in obj.keys() {
                if !ALLOWED_KEYS.contains(&k.as_str()) {
                    bail!("baseline: suppression #{i} has unknown key `{k}`");
                }
            }
            let get = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_string);
            let rule = get("rule")
                .filter(|r| !r.trim().is_empty() && r != "*")
                .ok_or_else(|| anyhow!("baseline: suppression #{i} needs a specific `rule` id"))?;
            let expires_s = get("expires").ok_or_else(|| {
                anyhow!("baseline: suppression #{i} ({rule}) has no `expires` date")
            })?;
            let expires = Date::parse(&expires_s).ok_or_else(|| {
                anyhow!("baseline: suppression #{i} ({rule}): `expires` must be YYYY-MM-DD, got {expires_s:?}")
            })?;
            let reason = get("reason")
                .filter(|r| !r.trim().is_empty())
                .ok_or_else(|| {
                    anyhow!("baseline: suppression #{i} ({rule}) needs a non-empty `reason`")
                })?;
            out.push(Suppression {
                rule,
                url: get("url"),
                source: get("source"),
                evidence_contains: get("evidence_contains"),
                expires,
                reason,
            });
        }
        Ok(Baseline { suppressions: out })
    }

    /// Split findings into active and suppressed as of `today`.
    pub fn apply(&self, findings: Vec<Finding>, today: Date) -> Applied {
        let mut applied = Applied::default();
        let mut used = vec![false; self.suppressions.len()];
        let mut expired_hits = vec![0usize; self.suppressions.len()];
        for f in findings {
            let mut matched: Option<usize> = None;
            for (i, s) in self.suppressions.iter().enumerate() {
                if !s.matches(&f) {
                    continue;
                }
                if today > s.expires {
                    expired_hits[i] += 1;
                    continue;
                }
                matched = Some(i);
                break;
            }
            match matched {
                Some(i) => {
                    used[i] = true;
                    applied.suppressed.push((f, self.suppressions[i].clone()));
                }
                None => applied.active.push(f),
            }
        }
        for (i, s) in self.suppressions.iter().enumerate() {
            if expired_hits[i] > 0 {
                applied.warnings.push(format!(
                    "baseline entry {} expired on {}; {} finding(s) are active again",
                    s.describe(),
                    s.expires,
                    expired_hits[i]
                ));
            } else if !used[i] && today <= s.expires {
                applied.warnings.push(format!(
                    "baseline entry {} matched no finding (stale?)",
                    s.describe()
                ));
            }
        }
        applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(rule: &str, url: &str) -> Finding {
        Finding {
            rule: rule.into(),
            severity: None,
            advisory: false,
            url: url.into(),
            source: "har:x#entries[0]".into(),
            file: "x.har".into(),
            evidence: "Content-Security-Policy header absent".into(),
        }
    }

    const DOC: &str = r#"{"version":1,"suppressions":[
        {"rule":"R1","url":"https://a.test/*","expires":"2026-12-31","reason":"tracked"},
        {"rule":"R2","expires":"2026-01-01","reason":"old"}]}"#;

    #[test]
    fn suppresses_until_expiry_inclusive() {
        let b = Baseline::parse(DOC).unwrap();
        let day = |s| Date::parse(s).unwrap();
        let a = b.apply(vec![finding("R1", "https://a.test/x")], day("2026-12-31"));
        assert_eq!(a.suppressed.len(), 1);
        assert!(a.active.is_empty());
        let a = b.apply(vec![finding("R1", "https://a.test/x")], day("2027-01-01"));
        assert!(a.suppressed.is_empty());
        assert_eq!(a.active.len(), 1);
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("expired on 2026-12-31")),
            "{:?}",
            a.warnings
        );
    }

    #[test]
    fn url_glob_must_match() {
        let b = Baseline::parse(DOC).unwrap();
        let a = b.apply(
            vec![finding("R1", "https://other.test/x")],
            Date::parse("2026-06-01").unwrap(),
        );
        assert_eq!(a.active.len(), 1);
        assert!(a.warnings.iter().any(|w| w.contains("matched no finding")));
    }

    #[test]
    fn rejects_malformed_entries() {
        for (doc, needle) in [
            (
                r#"{"suppressions":[{"rule":"R","reason":"x"}]}"#,
                "no `expires`",
            ),
            (
                r#"{"suppressions":[{"rule":"R","expires":"2026-13-01","reason":"x"}]}"#,
                "YYYY-MM-DD",
            ),
            (
                r#"{"suppressions":[{"rule":"R","expires":"2026-01-01"}]}"#,
                "`reason`",
            ),
            (
                r#"{"suppressions":[{"rule":"*","expires":"2026-01-01","reason":"x"}]}"#,
                "specific",
            ),
            (
                r#"{"suppressions":[{"rule":"R","expiry":"2026-01-01","expires":"2026-01-01","reason":"x"}]}"#,
                "unknown key",
            ),
            (r#"{"version":2,"suppressions":[]}"#, "unsupported version"),
            (r#"{"nope":1}"#, "suppressions"),
            ("not json", "valid JSON"),
        ] {
            let err = Baseline::parse(doc).unwrap_err().to_string();
            assert!(err.contains(needle), "{doc}: {err}");
        }
    }

    #[test]
    fn evidence_narrowing() {
        let b = Baseline::parse(
            r#"{"suppressions":[{"rule":"R1","evidence_contains":"nothing like this","expires":"2099-01-01","reason":"x"}]}"#,
        )
        .unwrap();
        let a = b.apply(
            vec![finding("R1", "https://a.test/")],
            Date::parse("2026-01-01").unwrap(),
        );
        assert_eq!(a.active.len(), 1);
    }
}
