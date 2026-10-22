//! `sangsec-comply` — OSCAL-native compliance reporting CLI.
//!
//! Reads an OSCAL Catalog (controls) + an OSCAL AssessmentResults (findings
//! already linked to controls) → emits an OSCAL POA&M (one item per control
//! that has a not-satisfied status).
//!
//! ## Usage
//!
//! ```sh
//! # Catalog = a NIST 800-53 OSCAL JSON (or any framework's OSCAL JSON)
//! # Results = an OSCAL AssessmentResults JSON (from sangsec-recon, or hand-written)
//! sangsec-comply \
//!   --catalog NIST_SP-800-53_rev5_catalog.json \
//!   --results assessment-results.json \
//!   --poam poam.json
//! ```
//!
//! ## Where the catalog comes from
//!
//! The catalog is a cached OSCAL JSON. The operator fetches it from the
//! upstream (e.g. <https://github.com/usnistgov/oscal-content> for NIST 800-53,
//! cisagov/ScuBA for CISA, cisagov/benchmark-repository for CIS) and caches
//! it. sangsec does not fetch — the operator does.
//!
//! For TSV-only frameworks (ZDR, GDPR starter) the catalog can be generated
//! once via:
//! ```sh
//! # bin/oscal-from-tsv --framework zdr --input policies/zdr-controls.tsv
//! ```
//!
//! ## Exit code
//!
//! 0 if all controls are satisfied (no POA&M items),
//! 1 if any control has findings (a POA&M is emitted with at least one item),
//! 2 on error.

use anyhow::{bail, Context, Result};
use sangsec::{
    findings_to_poam, oscal, parse_assessment_results, parse_catalog, Poam,
};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

fn parse_args() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let mut catalog = None;
    let mut results = None;
    let mut poam = None;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--catalog" => catalog = Some(PathBuf::from(iter.next().context("--catalog needs a value")?)),
            "--results" => results = Some(PathBuf::from(iter.next().context("--results needs a value")?)),
            "--poam" => poam = Some(PathBuf::from(iter.next().context("--poam needs a value")?)),
            "-h" | "--help" => {
                eprintln!("{}", HELP);
                std::process::exit(0);
            }
            other => bail!("unknown arg: {other}"),
        }
    }
    let catalog = catalog.context("--catalog is required")?;
    let results = results.context("--results is required")?;
    let poam = poam.context("--poam is required")?;
    Ok((catalog, results, poam))
}

const HELP: &str = "sangsec-comply — OSCAL-native compliance reporting

USAGE:
    sangsec-comply --catalog <CATALOG_OSCAL.json> --results <AR_OSCAL.json> --poam <POAM_OSCAL.json>

INPUTS:
    --catalog <PATH>  OSCAL Catalog JSON (NIST 800-53, ScuBA, CIS, ZDR, GDPR, ...)
    --results <PATH>  OSCAL AssessmentResults JSON (from sangsec-recon or hand-written)
    --poam <PATH>     Output: OSCAL Plan-of-Action-and-Milestones JSON

EXIT:
    0  all controls satisfied (no POAM items)
    1  some controls have findings (POAM has items)
    2  parse error
";

fn main() -> Result<()> {
    let (catalog_path, results_path, poam_path) = parse_args()?;

    let catalog_text = fs::read_to_string(&catalog_path)
        .with_context(|| format!("read catalog {}", catalog_path.display()))?;
    let results_text = fs::read_to_string(&results_path)
        .with_context(|| format!("read results {}", results_path.display()))?;

    let catalog = parse_catalog(&catalog_text)
        .with_context(|| format!("parse catalog {}", catalog_path.display()))?;
    let results = parse_assessment_results(&results_text)
        .with_context(|| format!("parse results {}", results_path.display()))?;

    let poam: Poam = findings_to_poam(&results, &catalog);

    // Serialize via serde_json. The Poam struct has serde::Serialize.
    let json = serde_json::to_string_pretty(&serde_json::json!({
        "plan-of-action-and-milestones": poam_to_json(&poam),
    }))?;
    fs::write(&poam_path, &json)
        .with_context(|| format!("write poam {}", poam_path.display()))?;

    eprintln!(
        "sangsec-comply: catalog={} results={} -> poam={} ({} item(s))",
        catalog_path.display(),
        results_path.display(),
        poam_path.display(),
        poam.poam_items.len()
    );

    if poam.poam_items.is_empty() {
        std::process::exit(0);
    } else {
        std::process::exit(1);
    }
}

fn poam_to_json(poam: &Poam) -> serde_json::Value {
    let items: Vec<serde_json::Value> = poam
        .poam_items
        .iter()
        .map(|it| {
            json!({
                "uuid": it.uuid,
                "title": it.title,
                "description": it.description,
                "props": [{"name": "status", "value": it.status}],
                "origins": it.observations.iter().map(|o| json!({"observation-uuid": o})).collect::<Vec<_>>(),
                "related-observations": it.related_observations.iter().map(|o| json!({"observation-uuid": o})).collect::<Vec<_>>(),
                "due": it.due,
            })
        })
        .collect();
    let observations: Vec<serde_json::Value> = poam
        .observations
        .iter()
        .map(|o| {
            json!({
                "uuid": o.uuid,
                "title": o.title,
                "description": o.description,
                "collected": o.collected,
            })
        })
        .collect();
    json!({
        "uuid": poam.uuid,
        "metadata": metadata_to_json(&poam.metadata),
        "observations": observations,
        "poam-items": items,
    })
}

fn metadata_to_json(m: &sangsec::Metadata) -> serde_json::Value {
    json!({
        "title": m.title,
        "last-modified": m.last_modified,
        "version": m.version,
        "oscal-version": m.oscal_version,
    })
}
