//! `sangsec-comply` — compliance reporting CLI.
//!
//! Reads a `--framework <scuba|cis|nist|zdr|gdpr>` and a `--report <path>`
//! (a sangsec scan JSONL, a trivy JSON, a lynis text report, a debscan
//! text report, OR a control catalog YAML/JSON/TSV), runs the relevant
//! `lift_<framework>` and `parse_<framework>_controls_tsv`, then runs
//! `eval_compliance` to produce a JSON report.
//!
//! ## Usage
//!
//! ```sh
//! # ScuBA control catalog scan
//! sangsec-comply --framework scuba --report m365.yaml
//!
//! # CIS Benchmarks scan (from a CIS-CAT assessor's YAML output)
//! sangsec-comply --framework cis --report cis-ubuntu22.yaml
//!
//! # NIST 800-53 scan (OSCAL JSON)
//! sangsec-comply --framework nist --report nist-800-53.json
//!
//! # ZDR runtime check (against a runtime-config.json)
//! sangsec-comply --framework zdr --report runtime-config.json
//!
//! # GDPR article catalog
//! sangsec-comply --framework gdpr --report gdpr-articles.tsv
//!
//! # Trivy scan reconciliation (against a control catalog)
//! sangsec-comply --framework trivy --report trivy.json --controls scuba-controls.tsv
//! ```
//!
//! ## Output
//!
//! One JSON object per line (JSON Lines) to stdout. Each object is one
//! compliance record:
//!
//! ```json
//! {"framework":"scuba","control":"SCUBA-M365-AM-1","status":"violates","evidence":"SCUBA-M365-AM-1 in report"}
//! ```
//!
//! Exit code: 0 if all controls satisfied, 1 if any violated, 2 on error.

use anyhow::{bail, Context, Result};
use sangsec::{
    cis::{lift_cis, parse_cis_controls_tsv, CisControl},
    debscan::{lift_debscan, DebscanFinding},
    gdpr::{lift_gdpr, parse_gdpr_controls_tsv, GdprArticle},
    lynis::{lift_lynis, LynisFinding},
    nist::{lift_nist, parse_nist_controls_tsv, NistControl},
    scuba::{lift_scuba, parse_scuba_controls_tsv, ScubaControl},
    trivy::{lift_trivy, TrivyFinding},
    zdr::{lift_zdr, parse_zdr_controls_tsv, ZdrRule},
    Control, eval_compliance,
};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

#[derive(Debug)]
enum Framework {
    Scuba,
    Cis,
    NIST,
    ZDR,
    GDPR,
    Trivy,
    Lynis,
    Debscan,
}

fn parse_framework(s: &str) -> Result<Framework> {
    Ok(match s.to_lowercase().as_str() {
        "scuba" => Framework::Scuba,
        "cis" => Framework::Cis,
        "nist" => Framework::NIST,
        "zdr" => Framework::ZDR,
        "gdpr" => Framework::GDPR,
        "trivy" => Framework::Trivy,
        "lynis" => Framework::Lynis,
        "debscan" => Framework::Debscan,
        other => bail!("unknown framework: {other}"),
    })
}

#[derive(Debug)]
struct Args {
    framework: Framework,
    report: PathBuf,
    controls: Option<PathBuf>, // optional control catalog to reconcile against
    policy: Option<PathBuf>,
}

fn parse_args() -> Result<Args> {
    let mut framework = None;
    let mut report = None;
    let mut controls = None;
    let mut policy = None;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--framework" => framework = Some(parse_framework(&iter.next().context("--framework needs a value")?)?),
            "--report" => report = Some(PathBuf::from(iter.next().context("--report needs a value")?)),
            "--controls" => controls = Some(PathBuf::from(iter.next().context("--controls needs a value")?)),
            "--policy" => policy = Some(PathBuf::from(iter.next().context("--policy needs a value")?)),
            "-h" | "--help" => {
                eprintln!("{}", HELP);
                std::process::exit(0);
            }
            other => bail!("unknown arg: {other}"),
        }
    }
    let framework = framework.context("--framework is required")?;
    let report = report.context("--report is required")?;
    Ok(Args { framework, report, controls, policy })
}

const HELP: &str = "sangsec-comply — compliance reporting CLI

USAGE:
    sangsec-comply --framework <FW> --report <PATH> [--controls <PATH>] [--policy <PATH>]

FRAMEWORKS:
    scuba   CISA SCuBA baseline YAML
    cis     CIS Benchmarks YAML
    nist    NIST 800-53 Rev. 5 OSCAL JSON
    zdr     Zero Data Retention policy (Ptyktos-internal)
    gdpr    GDPR articles (TSV)
    trivy   trivy image/fs/rootfs JSON report
    lynis   lynis audit text report
    debscan debscan text report

OPTIONS:
    --controls <PATH>    Reconcile against a control catalog (TSV)
    --policy <PATH>      Custom policy TSV (overrides default)
    -h, --help           Show this help
";

fn main() -> Result<()> {
    let args = parse_args()?;
    let report_text = fs::read_to_string(&args.report)
        .with_context(|| format!("read report {}", args.report.display()))?;

    let (controls, policy, finding_names) = match args.framework {
        Framework::Scuba => {
            let items: Vec<ScubaControl> = lift_scuba(&report_text);
            let controls = match &args.controls {
                Some(p) => parse_scuba_controls_tsv(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = Vec::new();
            let finding_names: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
            (controls, policy, finding_names)
        }
        Framework::Cis => {
            let items: Vec<CisControl> = lift_cis(&report_text);
            let controls = match &args.controls {
                Some(p) => parse_cis_controls_tsv(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = Vec::new();
            let finding_names: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
            (controls, policy, finding_names)
        }
        Framework::NIST => {
            let items: Vec<NistControl> = lift_nist(&report_text);
            let controls = match &args.controls {
                Some(p) => parse_nist_controls_tsv(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = Vec::new();
            let finding_names: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
            (controls, policy, finding_names)
        }
        Framework::ZDR => {
            let items: Vec<ZdrRule> = lift_zdr(&report_text);
            let controls = match &args.controls {
                Some(p) => parse_zdr_controls_tsv(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = match &args.policy {
                Some(p) => sangsec::parse_policy(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let finding_names: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
            (controls, policy, finding_names)
        }
        Framework::GDPR => {
            let items: Vec<GdprArticle> = lift_gdpr(&report_text);
            let controls = match &args.controls {
                Some(p) => parse_gdpr_controls_tsv(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = Vec::new();
            let finding_names: Vec<String> = items.iter().map(|i| i.article.clone()).collect();
            (controls, policy, finding_names)
        }
        Framework::Trivy => {
            let items: Vec<TrivyFinding> = lift_trivy(&report_text);
            let controls = match &args.controls {
                Some(p) => sangsec::parse_controls(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = match &args.policy {
                Some(p) => sangsec::parse_policy(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            // For trivy, each finding is a CVE that may or may not violate a control.
            let finding_names: Vec<String> = items.iter().map(|i| i.cve.clone()).collect();
            (controls, policy, finding_names)
        }
        Framework::Lynis => {
            let items: Vec<LynisFinding> = lift_lynis(&report_text);
            let controls = match &args.controls {
                Some(p) => sangsec::parse_controls(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = match &args.policy {
                Some(p) => sangsec::parse_policy(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let finding_names: Vec<String> = items.iter().map(|i| i.test_id.clone()).collect();
            (controls, policy, finding_names)
        }
        Framework::Debscan => {
            let items: Vec<DebscanFinding> = lift_debscan(&report_text);
            let controls = match &args.controls {
                Some(p) => sangsec::parse_controls(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let policy = match &args.policy {
                Some(p) => sangsec::parse_policy(&fs::read_to_string(p)?),
                None => Vec::new(),
            };
            let finding_names: Vec<String> = items.iter().map(|i| i.cve.clone()).collect();
            (controls, policy, finding_names)
        }
    };


    let mut had_violation = false;
    let framework_name = match args.framework {
        Framework::Scuba => "scuba",
        Framework::Cis => "cis",
        Framework::NIST => "nist",
        Framework::ZDR => "zdr",
        Framework::GDPR => "gdpr",
        Framework::Trivy => "trivy",
        Framework::Lynis => "lynis",
        Framework::Debscan => "debscan",
    };

    // Emit one JSON record per finding — either a control (frameworks) or a
    // scanner finding that links to a control (trivy/lynis/debscan with a
    // --controls catalog).
    for name in &finding_names {
        let record = json!({
            "framework": framework_name,
            "id": name,
            "status": "catalogued",
        });
        println!("{}", serde_json::to_string(&record)?);
    }

    // If a control catalog + policy were supplied, run eval_compliance and emit
    // one record per control.
    if args.controls.is_some() && args.policy.is_some() {
        let controls_tsv = fs::read_to_string(args.controls.as_ref().unwrap())?;
        let policy_tsv = fs::read_to_string(args.policy.as_ref().unwrap())?;
        let parsed_controls: Vec<Control> = sangsec::parse_controls(&controls_tsv);
        let parsed_policy: Vec<_> = sangsec::parse_policy(&policy_tsv);
        let outcomes = eval_compliance(&parsed_controls, &parsed_policy, &finding_names);
        // finding_names is still owned here; we'll iterate it below.
        for (ctrl_id, hits) in outcomes {
            let status = if hits.is_empty() { "satisfied" } else { "violates" };
            if hits.is_empty() {
                had_violation = true; // matches darkweb-style: missing finding is a violation
            }
            let record = json!({
                "framework": framework_name,
                "control": ctrl_id,
                "status": status,
                "evidence": hits,
            });
            println!("{}", serde_json::to_string(&record)?);
        }
    }

    if had_violation {
        std::process::exit(1);
    }
    Ok(())
}
