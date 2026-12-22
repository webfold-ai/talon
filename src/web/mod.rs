//! Passive web-security scanning over captured traffic.
//!
//! The pipeline is: **adapters** ([`adapters`]: HAR, WARC, saved-HTML directory) normalise each
//! captured exchange into a [`WebRecord`]; the **rule pack** ([`rules`], data in `rules/web/`)
//! evaluates it with talon's `SecRule` engine plus native predicates ([`checks`]); a
//! **baseline** ([`baseline`]) suppresses accepted findings until their expiry date; and
//! **reports** ([`report`]) render JSON, SARIF 2.1.0 or JUnit XML.
//!
//! Everything here is passive. Nothing sends traffic, replays requests or attempts exploitation;
//! active scanning (the other half of what Nuclei-style tools do) is out of scope by design.

pub mod adapters;
pub mod baseline;
pub mod catalogue;
pub mod checks;
pub mod cli;
pub mod contact;
pub mod html;
pub mod record;
pub mod report;
pub mod rules;
pub mod util;

use adapters::{AdapterStats, InputKind, Limits};
use anyhow::Result;
use rules::{Finding, RuleSet};
use std::path::PathBuf;

pub use record::WebRecord;

/// What to scan and how.
pub struct ScanOptions<'a> {
    pub rules: &'a RuleSet,
    pub limits: Limits,
    /// Base URL for `html-dir` inputs.
    pub base_url: Option<String>,
}

/// Aggregate adapter statistics across all inputs.
#[derive(Debug, Default, Clone)]
pub struct ScanStats {
    pub inputs: usize,
    pub records: usize,
    pub skipped: usize,
    pub truncated: usize,
    pub warnings: Vec<String>,
}

/// Result of [`scan`]: sorted, de-duplicated findings plus per-input errors.
///
/// Errors are collected instead of aborting so that a truncated archive still yields the
/// findings from the records read before the damage; callers must treat any error as a failed
/// run (the CLI exits 2).
#[derive(Debug, Default)]
pub struct ScanOutcome {
    pub findings: Vec<Finding>,
    pub stats: ScanStats,
    pub errors: Vec<String>,
    /// The distinct hosts of the records read, sorted, for the disclosure join
    /// ([`contact::join`]). Empty for a record whose URL does not parse.
    pub hosts: Vec<String>,
}

fn merge(stats: &mut ScanStats, s: AdapterStats) {
    stats.records += s.records;
    stats.skipped += s.skipped;
    stats.truncated += s.truncated;
    for w in s.warnings {
        if stats.warnings.len() < 200 {
            stats.warnings.push(w);
        }
    }
}

/// Run the rule pack over every input. Memory use is bounded by one record per adapter plus the
/// findings list.
pub fn scan(inputs: &[(PathBuf, InputKind)], opts: &ScanOptions<'_>) -> Result<ScanOutcome> {
    let mut out = ScanOutcome::default();
    for (path, kind) in inputs {
        out.stats.inputs += 1;
        let mut findings = Vec::new();
        let res = adapters::read_input(
            path,
            *kind,
            &opts.limits,
            opts.base_url.as_deref(),
            &mut |rec| {
                if let Some(parts) = rec.url_parts() {
                    out.hosts.push(parts.host);
                }
                opts.rules.evaluate(&rec, &mut findings)
            },
        );
        out.findings.extend(findings);
        match res {
            Ok(s) => merge(&mut out.stats, s),
            Err(e) => out.errors.push(format!("{}: {e:#}", path.display())),
        }
    }
    out.hosts.sort();
    out.hosts.dedup();
    report::sort_findings(&mut out.findings);
    Ok(out)
}
