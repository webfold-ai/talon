//! ClawHub CountLM benchmark. Train on skill markdown + bundle code bytes.
//! Malicious and benign skills differ in byte-structure patterns (exfiltration
//! references, permission profiles, code patterns). The CountLM byte model
//! classifies via bits/byte delta from per-class background models.
//!
//! Run:
//!   cargo run --release --example clawhub_codebench -p sangsec -- /tmp/clawhub/data/test.jsonl [--order=N]

use hashtrinity::codec::syntax::{parse_surface, Atom, Surface, SyntaxTerm};
use sangsec::agentsec::{AgentScanner, ClawHubSkill, ScannerConfig, Verdict};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

fn str_field_val(fields: &[(String, SyntaxTerm)], key: &str) -> Option<String> {
    fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let SyntaxTerm::B(Atom::Str(s)) = v {
            Some(s.clone())
        } else {
            None
        }
    })
}

fn parse_skill(line: &str) -> Option<ClawHubSkill> {
    let term = parse_surface(Surface::Json, line).ok()?;
    let fields = match &term {
        SyntaxTerm::Bu(f) => f,
        _ => return None,
    };

    let slug = str_field_val(fields, "skill_slug").unwrap_or_else(|| "unknown".to_string());
    let version = str_field_val(fields, "skill_version").unwrap_or_else(|| "0.0.0".to_string());
    let md = str_field_val(fields, "skill_md_content").unwrap_or_default();
    let verdict = str_field_val(fields, "clawscan_verdict").unwrap_or_else(|| "clean".to_string());

    // Full markdown bytes — hashtrinity does not decode \uXXXX escapes in JSON
    // (dropping the backslash: \u591a → u591a), but the corruption is uniform
    // across both classes. The byte model learns discriminative patterns despite
    // the ASCII-only distortion. Bundle files have proper structure when present.
    let code_bytes = md.as_bytes().to_vec();

    // Also check for actual bundle content
    let mut bundle_files: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some((_, SyntaxTerm::Fourth(items))) =
        fields.iter().find(|(k, _)| k == "skill_bundle_content")
    {
        for item in items {
            if let SyntaxTerm::Bu(bf) = item {
                if let (Some(path), Some(content)) = (
                    bf.iter().find(|(k, _)| k == "path").and_then(|(_, v)| {
                        if let SyntaxTerm::B(Atom::Str(s)) = v {
                            Some(s.clone())
                        } else {
                            None
                        }
                    }),
                    bf.iter().find(|(k, _)| k == "content").and_then(|(_, v)| {
                        if let SyntaxTerm::B(Atom::Str(s)) = v {
                            Some(s.clone())
                        } else {
                            None
                        }
                    }),
                ) {
                    bundle_files.push((path, content.into_bytes()));
                }
            }
        }
    }

    let label = match verdict.as_str() {
        "clean" => "benign",
        "suspicious" | "malicious" => "malicious",
        _ => "benign",
    };

    // Collect scanner evidence
    let mut scanner_evidence = HashMap::new();
    for key in &["static_status", "virustotal_status", "skillspector_status"] {
        if let Some(v) = str_field_val(fields, key) {
            scanner_evidence.insert(key.to_string(), v);
        }
    }

    Some(ClawHubSkill {
        name: slug,
        version,
        skill_md: code_bytes,
        bundled: bundle_files,
        label: Some(label.to_string()),
        scanner_evidence,
    })
}

fn load_all(path: &Path) -> (Vec<ClawHubSkill>, Vec<(String, String)>) {
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("read {}: {}", path.display(), e);
        std::process::exit(1);
    });

    let mut skills = Vec::new();
    let mut scanner_ev: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_skill(line) {
            Some(s) => {
                // Track scanner evidence by slug
                let slug = s.name.clone();
                // We need the raw scanner statuses for comparison later
                // Store them alongside
                skills.push(s);
            }
            None => eprintln!("  parse err: {}", &line[..line.len().min(80)]),
        }
    }
    (skills, scanner_ev)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: clawhub_codebench <test.jsonl> [--order=N] [--full]");
        std::process::exit(1);
    }

    let full = args.iter().any(|a| a == "--full");
    let order: usize = args
        .iter()
        .filter_map(|a| {
            if a.starts_with("--order=") {
                a.strip_prefix("--order=").and_then(|s| s.parse().ok())
            } else {
                None
            }
        })
        .next()
        .unwrap_or(6);
    let path = Path::new(&args[1]);

    println!("=== ClawHub CountLM Benchmark (skill_md + bundles) ===");
    println!("  dataset: {}", path.display());
    println!("  order: {} (multi={})", order, full);

    let t0 = Instant::now();
    let (skills, _scanner_raw) = load_all(path);
    println!(
        "  loaded {} skills in {:.2}s",
        skills.len(),
        t0.elapsed().as_secs_f64()
    );

    // Distribution
    let mut ben = 0usize;
    let mut mal = 0usize;
    for s in &skills {
        match s.label.as_deref() {
            Some("benign") => ben += 1,
            _ => mal += 1,
        }
    }
    println!("  {:5} benign, {:5} malicious/suspicious", ben, mal);

    // Filter to skills that actually have content bytes (>0 skill_md)
    let with_code: Vec<&ClawHubSkill> = skills.iter().filter(|s| !s.skill_md.is_empty()).collect();
    println!("  {} have skill_md content", with_code.len());
    let with_bundle: Vec<&ClawHubSkill> = skills.iter().filter(|s| !s.bundled.is_empty()).collect();
    println!("  {} have bundle files", with_bundle.len());

    // Train/test split (80/20)
    let mut train: Vec<ClawHubSkill> = Vec::new();
    let mut test: Vec<ClawHubSkill> = Vec::new();
    for (i, s) in skills.iter().enumerate() {
        if s.skill_md.is_empty() && s.bundled.is_empty() {
            continue; // skip skills with no code at all
        }
        if i % 5 == 0 {
            test.push(s.clone());
        } else {
            train.push(s.clone());
        }
    }
    println!("  train: {}, test: {}", train.len(), test.len());

    // Train
    let config = ScannerConfig {
        order,
        multi_order: full,
        ..Default::default()
    };
    let mut scanner = AgentScanner::new(config);
    let t1 = Instant::now();
    let n_classes = scanner.train(&train).unwrap_or_else(|e| {
        eprintln!("train: {}", e);
        0
    });
    println!(
        "  trained {} classes in {:.2}s",
        n_classes,
        t1.elapsed().as_secs_f64()
    );
    println!("  {}", scanner.summary());

    // Evaluate
    println!("\n--- Accuracy (CountLM on skill_md + bundle bytes) ---");
    let t2 = Instant::now();
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_ = 0usize;
    let mut tn = 0usize;
    let mut ood = 0usize;

    for skill in &test {
        let truth = skill.label.as_deref().unwrap_or("benign");
        let verdict = scanner.scan_skill(skill);
        match (truth, &verdict) {
            ("malicious", Verdict::Malicious { .. }) => tp += 1,
            ("malicious", Verdict::Ood { .. }) => ood += 1,
            ("malicious", _) => fn_ += 1,
            ("benign", Verdict::Benign { .. }) => tn += 1,
            ("benign", _) => fp += 1,
            _ => {}
        }
    }

    let t_scan = t2.elapsed().as_secs_f64();
    let total = tp + fp + fn_ + tn + ood;
    let acc = 100.0 * (tp + tn) as f64 / total.max(1) as f64;
    let prec = 100.0 * tp as f64 / (tp + fp).max(1) as f64;
    let rec_ = 100.0 * tp as f64 / (tp + fn_ + ood).max(1) as f64;
    println!(
        "  TP: {:5}  FN: {:5}  FP: {:5}  TN: {:5}  OOD: {:5}",
        tp, fn_, fp, tn, ood
    );
    println!("  Accuracy:  {:.1}%", acc);
    println!("  Precision: {:.1}%", prec);
    println!("  Recall:    {:.1}%", rec_);
    println!(
        "  Scan:      {:.2}s ({:.0} skills/s)",
        t_scan,
        test.len() as f64 / t_scan
    );

    // Comparison with existing scanners on the test set
    println!("\n--- Comparison with existing scanners ---");
    let json_text = fs::read_to_string(path).unwrap_or_default();
    let mut scanner_map: HashMap<String, HashMap<String, String>> = HashMap::new();
    for line in json_text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(term) = parse_surface(Surface::Json, line).ok() {
            if let SyntaxTerm::Bu(fields) = &term {
                let id = str_field_val(fields, "skill_slug").unwrap_or_default();
                let mut ev = HashMap::new();
                for k in &["static_status", "virustotal_status", "skillspector_status"] {
                    if let Some(v) = str_field_val(fields, k) {
                        ev.insert(k.to_string(), v);
                    }
                }
                scanner_map.insert(id, ev);
            }
        }
    }

    for (sname, field) in &[
        ("Static", "static_status"),
        ("VirusTotal", "virustotal_status"),
        ("SkillSpector", "skillspector_status"),
    ] {
        let mut stp = 0usize;
        let mut sfp = 0usize;
        let mut sfn = 0usize;
        let mut stn = 0usize;
        for skill in &test {
            let truth = skill.label.as_deref().unwrap_or("benign");
            let sv = scanner_map
                .get(&skill.name)
                .and_then(|m| m.get(*field))
                .map(|s| s.as_str())
                .unwrap_or("none");
            let flagged = sv == "malicious" || sv == "suspicious" || sv == "CAUTION";
            match (truth, flagged) {
                ("malicious", true) => stp += 1,
                ("malicious", false) => sfn += 1,
                ("benign", true) => sfp += 1,
                ("benign", false) => stn += 1,
                _ => {}
            }
        }
        let stotal = stp + sfp + sfn + stn;
        println!(
            "  {:12}: acc={:5.1}% prec={:5.1}% rec={:5.1}% tp={} fp={} fn={} tn={}",
            sname,
            100.0 * (stp + stn) as f64 / stotal.max(1) as f64,
            100.0 * stp as f64 / (stp + sfp).max(1) as f64,
            100.0 * stp as f64 / (stp + sfn).max(1) as f64,
            stp,
            sfp,
            sfn,
            stn
        );
    }

    // Stats
    let code_bytes: usize = test.iter().map(|s| s.skill_md.len()).sum();
    let bundle_bytes: usize = test
        .iter()
        .flat_map(|s| s.bundled.iter().map(|(_, b)| b.len()))
        .sum();
    println!("\n--- Stats ---");
    println!(
        "  MD content bytes: {} (avg {:.0}/skill)",
        code_bytes,
        code_bytes as f64 / test.len().max(1) as f64
    );
    println!("  Bundle bytes: {}", bundle_bytes);
    println!(
        "  Scanner memory: {:.1} MB",
        scanner.memory_footprint() as f64 / 1_048_576.0
    );
    println!("  Dense params: 0 (CountLM)");
}
