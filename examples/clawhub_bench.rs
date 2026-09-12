//! ClawHub Security Signals bench — CountLM agent skill scanner vs SkillSpector/VirusTotal/Static.
//! Run:
//!   cargo run --release --example clawhub_bench -p sangsec -- /tmp/clawhub/data/eval_holdout.jsonl
//!
//! The eval_holdout split has 3,368 skills with verdicts + 3 scanner statuses.
//! Tests train/test splits, measures accuracy, and compares against the three scanners.

use hashtrinity::codec::syntax::{parse_surface, Surface, SyntaxTerm};
use sangsec::agentsec::{AgentScanner, ClawHubSkill, ScannerConfig, Verdict};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

/// Field names in the Hugging Face dataset (OpenClaw/clawhub-security-signals).
const HF_FIELD_SLUG: &str = "skill_slug";
const HF_FIELD_VERSION: &str = "skill_version";
const HF_FIELD_CONTENT: &str = "skill_md_content";
const HF_FIELD_VERDICT: &str = "clawscan_verdict";
const HF_FIELD_STATIC: &str = "static_status";
const HF_FIELD_VT: &str = "virustotal_status";
const HF_FIELD_SPECTOR: &str = "skillspector_status";

fn json_str<'a>(fields: &'a [(String, SyntaxTerm)], key: &str) -> Option<&'a str> {
    fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let SyntaxTerm::B(hashtrinity::codec::syntax::Atom::Str(s)) = v {
            Some(s.as_str())
        } else {
            None
        }
    })
}

fn parse_clawhub_line(line: &str) -> Option<ClawHubSkill> {
    let term = parse_surface(Surface::Json, line).ok()?;
    let fields = match &term {
        SyntaxTerm::Bu(f) => f,
        _ => return None,
    };

    let name = json_str(fields, HF_FIELD_SLUG)
        .unwrap_or("unknown")
        .to_string();
    let version = json_str(fields, HF_FIELD_VERSION)
        .unwrap_or("0.0.0")
        .to_string();
    let label = json_str(fields, HF_FIELD_VERDICT).map(|s| s.to_string());
    let md_content = json_str(fields, HF_FIELD_CONTENT).unwrap_or("").to_string();
    let skill_md = md_content.into_bytes();

    // Bundle: currently skill_bundle_content is a sparse array; skip for now
    let bundled = Vec::new();

    // Scanner evidence
    let mut scanner_evidence = HashMap::new();
    for key in &[HF_FIELD_STATIC, HF_FIELD_VT, HF_FIELD_SPECTOR] {
        if let Some(v) = json_str(fields, key) {
            scanner_evidence.insert(key.to_string(), v.to_string());
        }
    }

    Some(ClawHubSkill {
        name,
        version,
        skill_md,
        bundled,
        label,
        scanner_evidence,
    })
}

fn load_all(path: &Path) -> Vec<ClawHubSkill> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("read {}: {}", path.display(), e);
        std::process::exit(1);
    });

    let mut skills = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_clawhub_line(line) {
            Some(s) => skills.push(s),
            None => eprintln!(
                "  parse error (first 80 chars): {}",
                &line[..line.len().min(80)]
            ),
        }
    }
    skills
}

/// Map the verdict-based label ("clean", "suspicious", "malicious") into binary.
fn binarize_label(label: &str) -> &str {
    match label {
        "clean" => "benign",
        "suspicious" => "malicious",
        "malicious" => "malicious",
        _ => label,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: clawhub_bench <eval_holdout.jsonl> [--full] [--order=N]");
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

    println!("=== ClawHub CountLM Agent Skill Scanner Benchmark ===");
    println!("  dataset: {}", path.display());
    println!("  orders: {} (multi={})", order, full);
    let t_load = Instant::now();
    let skills = load_all(path);
    println!(
        "  loaded {} skills in {:.2}s",
        skills.len(),
        t_load.elapsed().as_secs_f64()
    );

    // Print verdict distribution
    let mut verdict_counts: HashMap<&str, usize> = HashMap::new();
    for s in &skills {
        let l = s.label.as_deref().unwrap_or("none");
        *verdict_counts.entry(l).or_insert(0) += 1;
    }
    println!("  ClawScan verdicts:");
    for (v, n) in verdict_counts.iter() {
        println!(
            "    {:12}: {:5} ({:.1}%)",
            v,
            n,
            100.0 * *n as f64 / skills.len() as f64
        );
    }

    // Binary: malicious = suspicious + malicious; benign = clean
    let mut malicious_count = 0;
    let mut benign_count = 0;
    for s in &skills {
        let l = binarize_label(s.label.as_deref().unwrap_or("clean"));
        if l == "benign" {
            benign_count += 1;
        } else {
            malicious_count += 1;
        }
    }
    println!(
        "  Binary split: {} benign, {} malicious (incl. suspicious)",
        benign_count, malicious_count
    );

    // -- Train / test split --
    // Random-ish split: every 5th skill is test (20% holdout)
    // Use deterministic "slug hash" as seed for reproducibility
    let mut train_set: Vec<ClawHubSkill> = Vec::new();
    let mut test_set: Vec<ClawHubSkill> = Vec::new();
    for (i, s) in skills.iter().enumerate() {
        if i % 5 == 0 {
            test_set.push(s.clone());
        } else {
            let mut ts = s.clone();
            ts.label = Some(binarize_label(ts.label.as_deref().unwrap_or("clean")).to_string());
            train_set.push(ts);
        }
    }
    // Binarize test labels
    for s in &mut test_set {
        s.label = Some(binarize_label(s.label.as_deref().unwrap_or("clean")).to_string());
    }

    println!("\n--- Training ---");
    println!("  train: {}, test: {}", train_set.len(), test_set.len());

    let config = ScannerConfig {
        order,
        multi_order: full,
        ..Default::default()
    };
    let mut scanner = AgentScanner::new(config);
    let t_train = Instant::now();
    let n_classes = scanner.train(&train_set).unwrap_or_else(|e| {
        eprintln!("train error: {}", e);
        0
    });
    println!(
        "  trained {} classes in {:.2}s",
        n_classes,
        t_train.elapsed().as_secs_f64()
    );
    println!("  {}", scanner.summary());

    // -- Evaluate --
    println!("\n--- Accuracy (CountLM vs ClawScan ground truth) ---");
    let t_scan = Instant::now();
    let mut tp = 0usize; // true positive (malicious caught)
    let mut fp = 0usize; // false positive (benign flagged)
    let mut fn_ = 0usize; // false negative (malicious missed)
    let mut tn = 0usize; // true negative (benign cleared)
    let mut ood_catch = 0usize; // malicious flagged OOD (partial catch)

    let mut countlm_verdicts: Vec<&str> = Vec::new();
    let mut ground_truths: Vec<&str> = Vec::new();

    for skill in &test_set {
        let truth = skill.label.as_deref().unwrap_or("benign");
        let verdict = scanner.scan_skill(skill);

        let is_mal_pred = matches!(verdict, Verdict::Malicious { .. });
        let is_ood_pred = matches!(verdict, Verdict::Ood { .. });
        let is_benign_pred = matches!(verdict, Verdict::Benign { .. });

        countlm_verdicts.push(if is_mal_pred {
            "malicious"
        } else if is_ood_pred {
            "ood"
        } else {
            "benign"
        });
        ground_truths.push(truth);

        match (truth, is_mal_pred, is_ood_pred, is_benign_pred) {
            ("malicious", true, _, _) => tp += 1,
            ("malicious", _, true, _) => ood_catch += 1,
            ("malicious", _, _, true) => fn_ += 1,
            ("benign", true, _, _) => fp += 1,
            ("benign", _, true, _) => fp += 1, // OOD on benign = false positive
            ("benign", _, _, true) => tn += 1,
            _ => {}
        }
    }
    let scan_time = t_scan.elapsed().as_secs_f64();
    let total_pred = tp + fp + fn_ + tn + ood_catch;
    let accuracy = 100.0 * (tp + tn) as f64 / total_pred.max(1) as f64;
    let precision = 100.0 * tp as f64 / (tp + fp).max(1) as f64;
    let recall = 100.0 * tp as f64 / (tp + fn_ + ood_catch).max(1) as f64;

    println!("  True positives:  {:5}  (malicious→Malicious)", tp);
    println!(
        "  OOD catch:        {:5}  (malicious→Ood, partial)",
        ood_catch
    );
    println!("  False negatives: {:5}  (malicious→Benign)", fn_);
    println!("  False positives: {:5}  (benign→Malicious/Ood)", fp);
    println!("  True negatives:  {:5}  (benign→Benign)", tn);
    println!("  Accuracy:           {:.1}%", accuracy);
    println!("  Precision:          {:.1}%", precision);
    println!("  Recall:             {:.1}%", recall);
    println!(
        "  Scan time:          {:.3}s ({:.2} skills/s)",
        scan_time,
        test_set.len() as f64 / scan_time
    );
    println!(
        "  Throughput:         {:.0} bytes/s",
        test_set.iter().map(|s| s.skill_md.len()).sum::<usize>() as f64 / scan_time
    );

    // -- Comparison with existing scanners --
    println!("\n--- Comparison: CountLM vs SkillSpector / VirusTotal / Static ---");
    println!("  (against ClawScan ground truth, mal = suspicious + malicious)");

    // Count each scanner's performance on the test set
    for (scanner_name, field_key) in &[
        ("SkillSpector", HF_FIELD_SPECTOR),
        ("VirusTotal", HF_FIELD_VT),
        ("StaticAnalysis", HF_FIELD_STATIC),
    ] {
        let mut s_tp = 0usize;
        let mut s_fp = 0usize;
        let mut s_fn = 0usize;
        let mut s_tn = 0usize;
        for skill in &test_set {
            let truth = skill.label.as_deref().unwrap_or("benign");
            let sv = skill
                .scanner_evidence
                .get(*field_key)
                .map(|s| s.as_str())
                .unwrap_or("none");
            let is_flagged = sv == "malicious" || sv == "suspicious" || sv == "CAUTION";
            match (truth, is_flagged) {
                ("malicious", true) => s_tp += 1,
                ("malicious", false) => s_fn += 1,
                ("benign", true) => s_fp += 1,
                ("benign", false) => s_tn += 1,
                _ => {}
            }
        }
        let s_total = s_tp + s_fp + s_fn + s_tn;
        let s_acc = 100.0 * (s_tp + s_tn) as f64 / s_total.max(1) as f64;
        let s_prec = 100.0 * s_tp as f64 / (s_tp + s_fp).max(1) as f64;
        let s_rec = 100.0 * s_tp as f64 / (s_tp + s_fn).max(1) as f64;
        println!(
            "  {:15}: acc={:5.1}% prec={:5.1}% rec={:5.1}% tp={:5} fp={:5} fn={:5} tn={:5}",
            scanner_name, s_acc, s_prec, s_rec, s_tp, s_fp, s_fn, s_tn
        );
    }

    println!();
    println!("--- Disagreement analysis (CountLM vs SkillSpector on test set) ---");
    let mut both_flag = 0usize;
    let mut countlm_only = 0usize;
    let mut spector_only = 0usize;
    let mut neither = 0usize;
    let mut countlm_catches_spector_missed: Vec<&str> = Vec::new();

    for skill in &test_set {
        let verdict = scanner.scan_skill(skill);
        let countlm_flags = matches!(verdict, Verdict::Malicious { .. });
        let spector_flags = skill
            .scanner_evidence
            .get(HF_FIELD_SPECTOR)
            .map(|s| s == "malicious" || s == "suspicious")
            .unwrap_or(false);

        match (countlm_flags, spector_flags) {
            (true, true) => both_flag += 1,
            (true, false) => {
                countlm_only += 1;
                countlm_catches_spector_missed.push(&skill.name);
            }
            (false, true) => spector_only += 1,
            (false, false) => neither += 1,
        }
    }
    println!("  Both flag:          {:5}", both_flag);
    println!("  CountLM only:       {:5}", countlm_only);
    println!("  SkillSpector only:  {:5}", spector_only);
    println!("  Neither:            {:5}", neither);
    if !countlm_catches_spector_missed.is_empty() {
        println!(
            "  CountLM-caught-SkillSpector-missed ({} skills):",
            countlm_catches_spector_missed.len()
        );
        for s in countlm_catches_spector_missed.iter().take(20) {
            println!("    {}", s);
        }
        if countlm_catches_spector_missed.len() > 20 {
            println!(
                "    ... and {} more",
                countlm_catches_spector_missed.len() - 20
            );
        }
    }

    // Check agreement with ClawScan verdict specifically:
    println!("\n--- Agreement with ClawScan verdict (mal vs benign) ---");
    let mut ct_spector_agree = 0usize;
    let mut ct_spector_disagree = 0usize;
    for skill in &test_set {
        let truth = skill.label.as_deref().unwrap_or("benign");
        let spector_v = skill
            .scanner_evidence
            .get(HF_FIELD_SPECTOR)
            .map(|s| s.as_str())
            .unwrap_or("none");
        let spector_mal = spector_v == "malicious" || spector_v == "suspicious";
        let truth_mal = truth == "malicious";
        if spector_mal == truth_mal {
            ct_spector_agree += 1;
        } else {
            ct_spector_disagree += 1;
        }
    }
    println!(
        "  SkillSpector vs ClawScan: {} agree, {} disagree ({:.1}%)",
        ct_spector_agree,
        ct_spector_disagree,
        100.0 * ct_spector_agree as f64 / (ct_spector_agree + ct_spector_disagree).max(1) as f64
    );

    // Model size estimate
    let mem = scanner.memory_footprint();
    println!("\n--- Resource usage ---");
    println!("  Estimated memory: {:.2} MB", mem as f64 / 1_048_576.0);
    println!("  Orders: 3–8 (multi-order fusion)");
    println!("  Dense params: 0 (CountLM is purely counting, no SGD)");
}
