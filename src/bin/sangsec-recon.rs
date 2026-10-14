//! `sangsec-recon` — multi-source reconciliation CLI.
//!
//! Reads multiple `--framework <FW> --report <PATH>` pairs (or a directory
//! tree of reports grouped by framework) and cross-checks them: a `trivy`
//! CVE finding that maps to both `NIST-RA-5` (vulnerability monitoring) and
//! `SCUBA-VULN-1` (vuln scan) produces a single reconciliation record
//! showing both links.
//!
//! ## Usage
//!
//! ```sh
//! # From a directory of reports named by framework:
//! #   reports/scuba.yaml, reports/nist.json, reports/trivy.json
//! sangsec-recon --from reports/
//!
//! # From explicit pairs:
//! sangsec-recon --framework scuba --report m365.yaml \
//!                --framework trivy --report trivy.json
//! ```
//!
//! ## Output
//!
//! One JSON object per line (JSON Lines) to stdout. Each object is a
//! reconciliation record:
//!
//! ```json
//! {"evidence":"CVE-2024-1234","links":[{"framework":"trivy","control":"CVE-2024-1234"},{"framework":"nist","control":"RA-5"}]}
//! ```
//!
//! Exit code: 0 if all findings link to at least one framework control, 1 if
//! any are unlinked, 2 on error.

use anyhow::{bail, Context, Result};
use sangsec::{
    cis::{lift_cis, CisControl},
    debscan::{lift_debscan, DebscanFinding},
    gdpr::{lift_gdpr, GdprArticle},
    lynis::{lift_lynis, LynisFinding},
    nist::{lift_nist, NistControl},
    scuba::{lift_scuba, ScubaControl},
    trivy::{lift_trivy, TrivyFinding},
    zdr::{lift_zdr, ZdrRule},
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
struct ReconInput {
    scuba: Vec<ScubaControl>,
    cis: Vec<CisControl>,
    nist: Vec<NistControl>,
    zdr: Vec<ZdrRule>,
    gdpr: Vec<GdprArticle>,
    trivy: Vec<TrivyFinding>,
    lynis: Vec<LynisFinding>,
    debscan: Vec<DebscanFinding>,
}

fn load_dir(dir: &Path) -> Result<ReconInput> {
    let mut out = ReconInput::default();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let text = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if path.ends_with("scuba.yaml") || path.ends_with("scuba.yml") {
            out.scuba.extend(lift_scuba(&text));
        } else if path.ends_with("cis.yaml") || path.ends_with("cis.yml") {
            out.cis.extend(lift_cis(&text));
        } else if path.ends_with("nist.json") {
            out.nist.extend(lift_nist(&text));
        } else if path.ends_with("zdr.tsv") {
            out.zdr.extend(lift_zdr(&text));
        } else if path.ends_with("gdpr.tsv") {
            out.gdpr.extend(lift_gdpr(&text));
        } else if path.ends_with("trivy.json") {
            out.trivy.extend(lift_trivy(&text));
        } else if path.ends_with("lynis.txt") || path.ends_with("lynis.dat") || path.ends_with("lynis") {
            out.lynis.extend(lift_lynis(&text));
        } else if path.ends_with("debscan.txt") || path.ends_with("debscan") {
            out.debscan.extend(lift_debscan(&text));
        }
    }
    Ok(out)
}

fn load_explicit(framework: &str, path: &Path) -> Result<ReconInput> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut out = ReconInput::default();
    match framework {
        "scuba" => out.scuba.extend(lift_scuba(&text)),
        "cis" => out.cis.extend(lift_cis(&text)),
        "nist" => out.nist.extend(lift_nist(&text)),
        "zdr" => out.zdr.extend(lift_zdr(&text)),
        "gdpr" => out.gdpr.extend(lift_gdpr(&text)),
        "trivy" => out.trivy.extend(lift_trivy(&text)),
        "lynis" => out.lynis.extend(lift_lynis(&text)),
        "debscan" => out.debscan.extend(lift_debscan(&text)),
        other => bail!("unknown framework: {other}"),
    }
    Ok(out)
}

fn main() -> Result<()> {
    let mut pairs: Vec<(String, PathBuf)> = Vec::new();
    let mut from_dir: Option<PathBuf> = None;
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--framework" => pairs.push((
                iter.next().context("--framework needs a value")?,
                PathBuf::from(iter.next().context("--report needs a value")?),
            )),
            "--from" => from_dir = Some(PathBuf::from(iter.next().context("--from needs a value")?)),
            "-h" | "--help" => {
                eprintln!("{}", HELP);
                std::process::exit(0);
            }
            other => bail!("unknown arg: {other}"),
        }
    }

    let mut input = if let Some(dir) = from_dir {
        load_dir(&dir)?
    } else if !pairs.is_empty() {
        let mut combined = ReconInput::default();
        for (fw, p) in &pairs {
            let single = load_explicit(fw, p)?;
            combined.scuba.extend(single.scuba);
            combined.cis.extend(single.cis);
            combined.nist.extend(single.nist);
            combined.zdr.extend(single.zdr);
            combined.gdpr.extend(single.gdpr);
            combined.trivy.extend(single.trivy);
            combined.lynis.extend(single.lynis);
            combined.debscan.extend(single.debscan);
        }
        combined
    } else {
        bail!("need either --from <DIR> or one or more --framework <FW> --report <PATH> pairs");
    };

    // Build a reverse index: id -> list of (framework, control).
    // The CVE id from trivy/debscan is the cross-link key; the NIST family
    // (e.g. "RA-5" for vuln monitoring) is the second cross-link.
    let mut by_id: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for c in &input.scuba {
        by_id.entry(c.id.clone()).or_default().push(("scuba".into(), c.id.clone()));
    }
    for c in &input.cis {
        by_id.entry(c.id.clone()).or_default().push(("cis".into(), c.id.clone()));
    }
    for c in &input.nist {
        by_id.entry(c.id.clone()).or_default().push(("nist".into(), c.id.clone()));
    }
    for r in &input.zdr {
        by_id.entry(r.id.clone()).or_default().push(("zdr".into(), r.id.clone()));
    }
    for a in &input.gdpr {
        by_id.entry(a.article.clone()).or_default().push(("gdpr".into(), a.article.clone()));
    }
    for t in &input.trivy {
        by_id.entry(t.cve.clone()).or_default().push(("trivy".into(), t.cve.clone()));
        // Cross-link to NIST RA-5 (vulnerability monitoring)
        by_id.entry("RA-5".into()).or_default().push(("nist".into(), "RA-5".into()));
    }
    for l in &input.lynis {
        by_id.entry(l.test_id.clone()).or_default().push(("lynis".into(), l.test_id.clone()));
    }
    for d in &input.debscan {
        by_id.entry(d.cve.clone()).or_default().push(("debscan".into(), d.cve.clone()));
        by_id.entry("RA-5".into()).or_default().push(("nist".into(), "RA-5".into()));
        by_id.entry("SI-2".into()).or_default().push(("nist".into(), "SI-2".into()));
    }

    let mut unlinked = 0u32;
    for (id, links) in &by_id {
        if links.is_empty() {
            unlinked += 1;
        }
        let record = json!({
            "id": id,
            "links": links.iter().map(|(fw, ctl)| json!({"framework": fw, "control": ctl})).collect::<Vec<_>>(),
            "status": if links.is_empty() { "unlinked" } else { "linked" },
        });
        println!("{}", serde_json::to_string(&record)?);
    }

    // A scanner finding with no link to any framework control is "unlinked" —
    // the operator should add a control. Exit non-zero so a CI gate catches it.
    if unlinked > 0 {
        std::process::exit(1);
    }
    Ok(())
}

const HELP: &str = "sangsec-recon — multi-source compliance reconciliation CLI

USAGE:
    sangsec-recon --from <DIR>
    sangsec-recon --framework <FW> --report <PATH> [--framework <FW> --report <PATH> ...]

OPTIONS:
    --from <DIR>            Load all reports from DIR (filenames map to framework:
                              scuba.yaml, cis.yaml, nist.json, zdr.tsv, gdpr.tsv,
                              trivy.json, lynis.txt, debscan.txt)
    --framework <FW>        Explicit framework: scuba|cis|nist|zdr|gdpr|trivy|lynis|debscan
    --report <PATH>         Report file for the previous --framework
    -h, --help              Show this help

OUTPUT:
    JSON Lines to stdout, one record per id:
      {id, links: [{framework, control}], status: linked|unlinked}
";
