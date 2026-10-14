//! `sangsec-recon` — multi-source OSCAL reconciliation CLI.

use anyhow::{bail, Context, Result};
use sangsec::{
    link_observations_to_controls, oscal, parse_assessment_results, parse_catalog,
    AssessmentResults, Catalog, Observation, OscalResult,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

fn parse_args() -> Result<(Option<PathBuf>, Vec<PathBuf>, PathBuf)> {
    let mut catalog = None;
    let mut results = Vec::new();
    let mut out = None;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--catalog" => catalog = Some(PathBuf::from(iter.next().context("--catalog needs a value")?)),
            "--results" => results.push(PathBuf::from(iter.next().context("--results needs a value")?)),
            "--out" => out = Some(PathBuf::from(iter.next().context("--out needs a value")?)),
            "-h" | "--help" => {
                eprintln!("{}", HELP);
                std::process::exit(0);
            }
            other => bail!("unknown arg: {other}"),
        }
    }
    if results.is_empty() {
        bail!("need at least one --results <PATH>");
    }
    let out = out.context("--out is required")?;
    Ok((catalog, results, out))
}

const HELP: &str = "sangsec-recon — OSCAL multi-source reconciliation

USAGE:
    sangsec-recon [--catalog <CATALOG.json>] --results <AR.json> [--results <AR.json> ...] --out <MERGED.json>

EXIT:
    0  all observations linked to a control
    1  some observations unlinked
    2  parse error
";

fn main() -> Result<()> {
    let (catalog_path, results_paths, out_path) = parse_args()?;

    // Load all ARs.
    let mut all_observations: Vec<Observation> = Vec::new();
    for p in &results_paths {
        let s = fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
        let ar = parse_assessment_results(&s)
            .with_context(|| format!("parse {}", p.display()))?;
        for r in ar.results {
            all_observations.extend(r.observations);
        }
    }
    // Unlinked count: any observation whose control_ids is empty
    // (the substring fallback inside link_observations_to_controls only runs
    // when a catalog is provided; without a catalog all are unlinked).
    let unlinked_count = all_observations
        .iter()
        .filter(|o| o.control_ids.is_empty())
        .count();

    // Load the optional catalog.
    let catalog_opt: Option<Catalog> = if let Some(p) = catalog_path {
        let s = fs::read_to_string(&p).with_context(|| format!("read catalog {}", p.display()))?;
        Some(parse_catalog(&s).with_context(|| format!("parse catalog {}", p.display()))?)
    } else {
        None
    };

    // Cross-link.
    let merged: AssessmentResults = match &catalog_opt {
        Some(cat) => link_observations_to_controls(&all_observations, cat),
        None => {
            let now = "1970-01-01T00:00:00Z".to_string();
            AssessmentResults {
                uuid: format!("recon-{:x}", hash_str(&format!("{:?}", all_observations.len()))),
                metadata: sangsec::Metadata {
                    title: "sangsec recon (no catalog)".to_string(),
                    last_modified: now.clone(),
                    version: "0.1.0".to_string(),
                    oscal_version: "1.1.2".to_string(),
                },
                import_ap: None,
                results: vec![OscalResult {
                    uuid: "recon-1".to_string(),
                    title: "merged findings (unlinked — no catalog provided)".to_string(),
                    description: format!(
                        "{} observations merged from {} AR(s)",
                        all_observations.len(),
                        results_paths.len()
                    ),
                    start: now.clone(),
                    end: now.clone(),
                    reviewed_controls: vec![],
                    observations: all_observations,
                    findings: vec![],
                }],
            }
        }
    };

    // Emit JSON.
    let json = serde_json::to_string_pretty(&ar_to_json(&merged))?;
    fs::write(&out_path, &json).with_context(|| format!("write {}", out_path.display()))?;

    eprintln!(
        "sangsec-recon: {} AR(s) -> {} ({} observation(s), {} unlinked)",
        results_paths.len(),
        out_path.display(),
        merged.results.iter().map(|r| r.observations.len()).sum::<usize>(),
        unlinked_count
    );

    if unlinked_count == 0 {
        Ok(())
    } else {
        std::process::exit(1);
    }
}

fn hash_str(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn ar_to_json(ar: &AssessmentResults) -> serde_json::Value {
    let results: Vec<serde_json::Value> = ar.results.iter().map(|r| {
        let observations: Vec<serde_json::Value> = r.observations.iter().map(|o| observation_to_json(o)).collect();
        let reviewed_controls: Vec<serde_json::Value> = r.reviewed_controls.iter().map(|c| {
            serde_json::json!({"control-id": c.control_id})
        }).collect();
        serde_json::json!({
            "uuid": r.uuid,
            "title": r.title,
            "description": r.description,
            "start": r.start,
            "end": r.end,
            "reviewed-controls": reviewed_controls,
            "observations": observations,
        })
    }).collect();
    serde_json::json!({
        "assessment-results": {
            "uuid": ar.uuid,
            "metadata": {
                "title": ar.metadata.title,
                "last-modified": ar.metadata.last_modified,
                "version": ar.metadata.version,
                "oscal-version": ar.metadata.oscal_version,
            },
            "results": results,
        }
    })
}

fn observation_to_json(o: &Observation) -> serde_json::Value {
    let mut props = vec![];
    for c in &o.control_ids {
        props.push(serde_json::json!({"name": "sangsec-control-ids", "value": c}));
    }
    let methods: Vec<serde_json::Value> = o.methods.iter().map(|m| {
        serde_json::json!({"name": "value", "value": m})
    }).collect();
    let types: Vec<serde_json::Value> = o.types.iter().map(|t| {
        serde_json::json!({"name": "value", "value": t})
    }).collect();
    let subjects: Vec<serde_json::Value> = o.subjects.iter().map(|s| {
        serde_json::json!({"type": s.subject_type, "subject-uuid": s.subject_uuid})
    }).collect();
    let evidence: Vec<serde_json::Value> = o.relevant_evidence.iter().map(|e| {
        serde_json::json!({"description": e.description, "href": e.href})
    }).collect();
    serde_json::json!({
        "uuid": o.uuid,
        "title": o.title,
        "description": o.description,
        "methods": methods,
        "types": types,
        "subjects": subjects,
        "relevant-evidence": evidence,
        "collected": o.collected,
        "expires": o.expires,
        "props": props,
    })
}
