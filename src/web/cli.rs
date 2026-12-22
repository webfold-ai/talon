//! The `talon-scan --web` driver, kept in the library so integration tests can exercise it
//! in-process. The binary only parses flags, writes the report and sets the exit status.

use super::adapters::{InputKind, Limits};
use super::baseline::Baseline;
use super::contact;
use super::report::{is_gating, render, Format, ReportInput};
use super::rules::{RuleSet, Severity};
use super::util::Date;
use super::{scan, ScanOptions};
use crate::SecRule;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;

/// Exit code: scan completed, no gating findings.
pub const EXIT_CLEAN: i32 = 0;
/// Exit code: scan completed, gating findings reported.
pub const EXIT_FINDINGS: i32 = 1;
/// Exit code: usage or I/O error, including unreadable or corrupt inputs.
pub const EXIT_ERROR: i32 = 2;

/// Options for one web scan.
pub struct WebCliOptions {
    pub inputs: Vec<PathBuf>,
    /// Force an adapter for every input (`None` = detect from each path).
    pub input_kind: Option<InputKind>,
    pub base_url: Option<String>,
    pub format: Format,
    pub baseline: Option<PathBuf>,
    /// Override "today" for baseline expiry (tests, reproducible CI).
    pub today: Option<Date>,
    /// `None` = never fail on severity (unrated custom findings still fail).
    pub fail_on: Option<Severity>,
    pub limits: Limits,
    pub use_builtin: bool,
    pub custom_rules: Vec<SecRule>,
    /// `--disclosure-contacts`: JSON Lines written by the disclosure-lookup CLI (item 780), one
    /// object per host, joined to the scanned hosts. `None` = no disclosure section.
    pub disclosure_contacts: Option<PathBuf>,
}

/// What the caller should emit.
pub struct WebCliResult {
    /// The rendered report (stdout, or `--output`).
    pub report: String,
    pub exit_code: i32,
    /// Lines for stderr (summary, warnings, errors).
    pub diagnostics: Vec<String>,
}

/// Run a web scan end to end.
pub fn run(opts: WebCliOptions) -> Result<WebCliResult> {
    let mut rules = if opts.use_builtin {
        RuleSet::builtin()?
    } else {
        RuleSet::empty()
    };
    rules.add_custom(opts.custom_rules.clone());
    if rules.rules.is_empty() && rules.custom.is_empty() {
        bail!("no rules loaded (--no-builtin with no --rules given anything)");
    }
    let baseline = match &opts.baseline {
        Some(p) => {
            let src = std::fs::read_to_string(p)
                .with_context(|| format!("reading baseline {}", p.display()))?;
            Some(Baseline::parse(&src).with_context(|| format!("baseline {}", p.display()))?)
        }
        None => None,
    };

    let mut inputs = Vec::new();
    for p in &opts.inputs {
        if !p.exists() {
            bail!("path does not exist: {}", p.display());
        }
        let kind = match opts.input_kind {
            Some(k) => k,
            None => InputKind::detect(p).ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot tell the input type of {}; pass --input har|warc|html-dir",
                    p.display()
                )
            })?,
        };
        inputs.push((p.clone(), kind));
    }

    let outcome = scan(
        &inputs,
        &ScanOptions {
            rules: &rules,
            limits: opts.limits.clone(),
            base_url: opts.base_url.clone(),
        },
    )?;

    let today = opts.today.unwrap_or_else(Date::today_utc);
    let (active, suppressed, mut warnings) = match &baseline {
        Some(b) => {
            let a = b.apply(outcome.findings, today);
            (a.active, a.suppressed, a.warnings)
        }
        None => (outcome.findings, Vec::new(), Vec::new()),
    };
    warnings.extend(outcome.stats.warnings.iter().cloned());

    // The disclosure join happens before the report so the JSON document can carry it; its
    // notes go out with the other diagnostics.
    let (contacts, mut contact_notes) = match &opts.disclosure_contacts {
        Some(p) => {
            let src = std::fs::read_to_string(p)
                .with_context(|| format!("reading disclosure contacts {}", p.display()))?;
            let (disclosures, bad) = contact::parse_jsonl(&src);
            let contacts = contact::join(&outcome.hosts, &disclosures);
            let matched = contacts.iter().filter(|c| c.disclosure.is_some()).count();
            let mut notes = vec![format!(
                "talon-scan: web: disclosure contacts: {} host(s), {} matched, {} without a lookup, {} bad line(s)",
                contacts.len(),
                matched,
                contacts.len() - matched,
                bad.len()
            )];
            if opts.format != Format::Json {
                notes.push(
                    "talon-scan: warning: disclosure contacts render in --format json only".into(),
                );
            }
            notes.extend(
                bad.iter()
                    .map(|b| format!("talon-scan: warning: disclosure contacts: {b}")),
            );
            (contacts, notes)
        }
        None => (Vec::new(), Vec::new()),
    };
    let contacts = if opts.disclosure_contacts.is_some() {
        Some(contacts.as_slice())
    } else {
        None
    };

    let gating = active.iter().filter(|f| is_gating(f, opts.fail_on)).count();
    let report = render(
        opts.format,
        &ReportInput {
            rules: &rules,
            active: &active,
            suppressed: &suppressed,
            fail_on: opts.fail_on,
            warnings: &warnings,
            inputs: outcome.stats.inputs,
            records: outcome.stats.records,
            skipped: outcome.stats.skipped,
            truncated: outcome.stats.truncated,
            contacts,
        },
    );

    let mut diagnostics = Vec::new();
    for e in &outcome.errors {
        diagnostics.push(format!("talon-scan: error: {e}"));
    }
    for w in &warnings {
        diagnostics.push(format!("talon-scan: warning: {w}"));
    }
    diagnostics.append(&mut contact_notes);
    diagnostics.push(format!(
        "talon-scan: web: {} input(s), {} record(s) scanned, {} skipped, {} body(ies) truncated, {} finding(s) ({} gating, {} suppressed by baseline), {} rule(s) loaded",
        outcome.stats.inputs,
        outcome.stats.records,
        outcome.stats.skipped,
        outcome.stats.truncated,
        active.len(),
        gating,
        suppressed.len(),
        rules.rules.len() + rules.custom.len(),
    ));
    let exit_code = if !outcome.errors.is_empty() {
        EXIT_ERROR
    } else if gating > 0 {
        EXIT_FINDINGS
    } else {
        EXIT_CLEAN
    };
    Ok(WebCliResult {
        report,
        exit_code,
        diagnostics,
    })
}
