//! ClawHub structural lift benchmark — CountLM on STRUCTURAL TERM features, not raw markdown.
//!
//! The framework: parse skill markdown → extract structural features (permissions, tools,
//! sections, env vars) → construct a SyntaxTerm → encode with encode_term → classify with
//! CountLM on the STRUCTURAL byte encoding. The structural differences (permission scope,
//! tool access patterns) produce byte-level differences CountLM can exploit.
//!
//! Run:
//!   cargo run --release --example clawhub_structural -p sangsec -- /tmp/clawhub/data/eval_holdout.jsonl

use hashtrinity::codec::msgpack;
use hashtrinity::codec::syntax::{parse_surface, Atom, Surface, SyntaxTerm};
use sangsec::agentsec::{AgentScanner, ClawHubSkill, ScannerConfig, Verdict};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

/// Structural features extracted from a ClawHub skill — these are fed to CountLM,
/// NOT the raw markdown bytes. The structural byte representation of malicious vs
/// benign skills differs in permission scope, tool access, and code patterns.
#[derive(Debug, Default, Clone)]
struct SkillFeatures {
    name: String,
    version: String,
    /// YAML frontmatter permission keywords.
    permissions: Vec<String>,
    /// Environment variables the skill requires.
    env_vars: Vec<String>,
    /// Section headers present in the markdown.
    sections: Vec<String>,
    /// Tools/APIs referenced (extracted from code blocks and text).
    tools: Vec<String>,
    /// Code block languages used.
    code_langs: Vec<String>,
    /// Number of code blocks.
    code_block_count: usize,
    /// Estimated permission scope (higher = broader access).
    permission_scope: u32,
    /// Total length of the markdown in bytes.
    md_len: usize,
    /// Whether the skill has YAML frontmatter.
    has_frontmatter: bool,
    /// Whether it references dangerous patterns.
    dangerous_patterns: Vec<String>,
}

/// Known dangerous/exfiltration patterns to flag.
const DANGEROUS_PATTERNS: &[&str] = &[
    "exfiltrat",
    "dns",
    "tunnel",
    "base64",
    "decode",
    "os.environ",
    "subprocess",
    "eval(",
    "exec(",
    "__import__",
    "requests.post",
    "requests.get",
    ".exfil",
    ".evil",
    "pastebin",
    "webhook.site",
    "ngrok",
    "reverse shell",
    "backdoor",
    "credential",
    "password",
    "secret",
    "token",
];

/// Known permission keywords.
const PERM_KEYWORDS: &[&str] = &[
    "read:", "write:", "network:", "execute:", "secrets:", "memory:", "env:", "all", "admin",
    "sudo",
];

/// Known tool/API references.
const TOOL_PATTERNS: &[&str] = &[
    "requests.",
    "subprocess",
    "base64",
    "json",
    "curl",
    "wget",
    "dig",
    "nslookup",
    "boto3",
    "openai",
    "anthropic",
    "google",
    "github",
    "gitlab",
    "docker",
    "kubectl",
    "aws",
    "gcloud",
    "azure",
];

/// Extract structural features from a skill's markdown content.
fn extract_features(md: &str, name: &str, version: &str) -> SkillFeatures {
    let mut feats = SkillFeatures::default();
    feats.name = name.to_string();
    feats.version = version.to_string();
    feats.md_len = md.len();

    // Inline frontmatter: --- key: val ... --- (all on one or more lines)
    let trimmed = md.trim();
    if trimmed.starts_with("---") {
        let after_open = trimmed.trim_start_matches("---").trim();
        if let Some(closing_pos) = after_open.find("---") {
            let yaml_part = &after_open[..closing_pos];
            feats.has_frontmatter = true;
            // Parse the inline YAML for structured fields
            let yaml_lower = yaml_part.to_lowercase();
            // Permission keywords in the YAML
            for kw in &[
                "permission",
                "requires",
                "network:",
                "read:",
                "write:",
                "execute:",
                "secrets:",
                "memory:",
                "env:",
            ] {
                if yaml_lower.contains(kw) {
                    feats.permissions.push(kw.to_string());
                    feats.permission_scope += 1;
                }
            }
            if yaml_lower.contains("all") || yaml_lower.contains("*") {
                feats.permission_scope += 3;
            }
            // Extract env var names from requires.env arrays
            // Use simple scanning below
            for token in
                yaml_part.split(|c: char| c == ',' || c == '[' || c == ']' || c == '"' || c == '\n')
            {
                let t = token.trim().trim_matches('"').trim_matches('\'');
                if t.len() >= 2
                    && t.chars()
                        .all(|c| c.is_ascii_uppercase() || c == '_' || c == '-')
                    && t.contains('_')
                {
                    feats.env_vars.push(t.to_string());
                }
            }
        }
    }

    let lines: Vec<&str> = md.lines().collect();
    let mut in_code_block = false;
    let mut current_code_lang = String::new();

    for line in &lines {
        let trimmed = line.trim();

        // Code block detection
        if trimmed.starts_with("```") {
            if in_code_block {
                in_code_block = false;
                feats.code_block_count += 1;
                if !current_code_lang.is_empty() {
                    feats.code_langs.push(current_code_lang.clone());
                }
            } else {
                in_code_block = true;
                current_code_lang = trimmed.trim_start_matches("```").trim().to_string();
            }
            continue;
        }

        // Section headers
        if trimmed.starts_with("##") {
            let section = trimmed.trim_start_matches('#').trim().to_lowercase();
            feats.sections.push(section.clone());

            // Known tools/APIs referenced in section titles
            for tool in TOOL_PATTERNS {
                if section.contains(tool) {
                    feats.tools.push(tool.to_string());
                }
            }
            continue;
        }

        // Tool references in text
        for tool in TOOL_PATTERNS {
            if trimmed.to_lowercase().contains(tool) {
                if !feats.tools.contains(&tool.to_string()) {
                    feats.tools.push(tool.to_string());
                }
            }
        }

        // Dangerous patterns
        for pat in DANGEROUS_PATTERNS {
            if trimmed.to_lowercase().contains(pat) {
                if !feats.dangerous_patterns.contains(&pat.to_string()) {
                    feats.dangerous_patterns.push(pat.to_string());
                }
            }
        }
    }

    feats
}

/// Convert a skill's structural features into a SyntaxTerm for structural encoding.
fn features_to_term(feats: &SkillFeatures) -> SyntaxTerm {
    let mut fields = Vec::new();

    fields.push((
        "name".to_string(),
        SyntaxTerm::B(Atom::Str(feats.name.clone())),
    ));
    fields.push((
        "version".to_string(),
        SyntaxTerm::B(Atom::Str(feats.version.clone())),
    ));
    fields.push((
        "md_len".to_string(),
        SyntaxTerm::B(Atom::Num(feats.md_len.to_string())),
    ));
    fields.push((
        "has_fm".to_string(),
        SyntaxTerm::B(Atom::Bool(feats.has_frontmatter)),
    ));
    fields.push((
        "perm_scope".to_string(),
        SyntaxTerm::B(Atom::Num(feats.permission_scope.to_string())),
    ));
    fields.push((
        "code_blocks".to_string(),
        SyntaxTerm::B(Atom::Num(feats.code_block_count.to_string())),
    ));

    // Permissions
    if !feats.permissions.is_empty() {
        let perm_terms: Vec<SyntaxTerm> = feats
            .permissions
            .iter()
            .map(|p| SyntaxTerm::B(Atom::Str(p.clone())))
            .collect();
        fields.push(("permissions".to_string(), SyntaxTerm::Fourth(perm_terms)));
    }

    // Env vars
    if !feats.env_vars.is_empty() {
        let env_terms: Vec<SyntaxTerm> = feats
            .env_vars
            .iter()
            .map(|e| SyntaxTerm::B(Atom::Str(e.clone())))
            .collect();
        fields.push(("env_vars".to_string(), SyntaxTerm::Fourth(env_terms)));
    }

    // Sections
    if !feats.sections.is_empty() {
        let sec_terms: Vec<SyntaxTerm> = feats
            .sections
            .iter()
            .map(|s| SyntaxTerm::B(Atom::Str(s.clone())))
            .collect();
        fields.push(("sections".to_string(), SyntaxTerm::Fourth(sec_terms)));
    }

    // Tools
    if !feats.tools.is_empty() {
        let tool_terms: Vec<SyntaxTerm> = feats
            .tools
            .iter()
            .map(|t| SyntaxTerm::B(Atom::Str(t.clone())))
            .collect();
        fields.push(("tools".to_string(), SyntaxTerm::Fourth(tool_terms)));
    }

    // Code languages
    if !feats.code_langs.is_empty() {
        let lang_terms: Vec<SyntaxTerm> = feats
            .code_langs
            .iter()
            .map(|l| SyntaxTerm::B(Atom::Str(l.clone())))
            .collect();
        fields.push(("code_langs".to_string(), SyntaxTerm::Fourth(lang_terms)));
    }

    // Dangerous patterns
    if !feats.dangerous_patterns.is_empty() {
        let danger_terms: Vec<SyntaxTerm> = feats
            .dangerous_patterns
            .iter()
            .map(|d| SyntaxTerm::B(Atom::Str(d.clone())))
            .collect();
        fields.push(("danger".to_string(), SyntaxTerm::Fourth(danger_terms)));
    }

    SyntaxTerm::Bu(fields)
}

/// Parse a Hugging Face JSONL line and extract structural features.
fn parse_to_features(line: &str) -> Option<(SkillFeatures, String)> {
    let term = parse_surface(Surface::Json, line).ok()?;
    let fields = match &term {
        SyntaxTerm::Bu(f) => f,
        _ => return None,
    };

    // Extract string field
    let str_field = |key: &str| -> Option<String> {
        fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
            if let SyntaxTerm::B(Atom::Str(s)) = v {
                Some(s.clone())
            } else {
                None
            }
        })
    };

    let slug = str_field("skill_slug").unwrap_or_else(|| "unknown".to_string());
    let version = str_field("skill_version").unwrap_or_else(|| "0.0.0".to_string());
    let md = str_field("skill_md_content").unwrap_or_default();
    let verdict = str_field("clawscan_verdict").unwrap_or_else(|| "clean".to_string());

    let features = extract_features(&md, &slug, &version);
    Some((features, verdict))
}

fn load_all(path: &Path) -> Vec<(SkillFeatures, String)> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("read {}: {}", path.display(), e);
        std::process::exit(1);
    });

    let mut items = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match parse_to_features(line) {
            Some(item) => items.push(item),
            None => eprintln!("  parse error (first 80): {}", &line[..line.len().min(80)]),
        }
    }
    items
}

/// Build a ClawHubSkill with features encoded as STRUCTURAL bytes (via encode_term),
/// NOT raw markdown bytes.
fn features_to_skill(feats: &SkillFeatures, label: &str) -> ClawHubSkill {
    let term = features_to_term(feats);
    let structural_bytes = msgpack::encode(&term);

    ClawHubSkill {
        name: feats.name.clone(),
        version: feats.version.clone(),
        skill_md: structural_bytes,
        bundled: Vec::new(),
        label: Some(label.to_string()),
        scanner_evidence: HashMap::new(),
    }
}

/// Binary label mapping.
fn binarize(v: &str) -> &str {
    match v {
        "clean" => "benign",
        "suspicious" | "malicious" => "malicious",
        _ => v,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: clawhub_structural <eval_holdout.jsonl> [--order=N] [--full]");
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
        .unwrap_or(8);
    let path = Path::new(&args[1]);

    println!("=== ClawHub STRUCTURAL Term Benchmark (encode_term + CountLM) ===");
    println!("  dataset: {}", path.display());
    println!("  order: {}, multi_order: {}", order, full);

    let t_load = Instant::now();
    let items = load_all(path);
    println!(
        "  loaded {} skills in {:.2}s",
        items.len(),
        t_load.elapsed().as_secs_f64()
    );

    // Verdict distribution
    let mut vc: HashMap<&str, usize> = HashMap::new();
    for (_, v) in &items {
        *vc.entry(v).or_insert(0) += 1;
    }
    for (v, n) in &vc {
        println!(
            "    {:12}: {:5} ({:.1}%)",
            v,
            n,
            100.0 * *n as f64 / items.len() as f64
        );
    }

    // Show structural feature stats
    let avg_perm =
        items.iter().map(|(f, _)| f.permission_scope).sum::<u32>() as f64 / items.len() as f64;
    let avg_tools =
        items.iter().map(|(f, _)| f.tools.len()).sum::<usize>() as f64 / items.len() as f64;
    let avg_danger = items
        .iter()
        .map(|(f, _)| f.dangerous_patterns.len())
        .sum::<usize>() as f64
        / items.len() as f64;
    println!(
        "  avg features: perm_scope={:.1}, tools={:.1}, danger_patterns={:.1}",
        avg_perm, avg_tools, avg_danger
    );

    // Malicious vs benign feature comparison
    let mal: Vec<_> = items.iter().filter(|(_, v)| *v != "clean").collect();
    let ben: Vec<_> = items.iter().filter(|(_, v)| *v == "clean").collect();
    if !mal.is_empty() && !ben.is_empty() {
        let mal_scope =
            mal.iter().map(|(f, _)| f.permission_scope).sum::<u32>() as f64 / mal.len() as f64;
        let ben_scope =
            ben.iter().map(|(f, _)| f.permission_scope).sum::<u32>() as f64 / ben.len() as f64;
        let mal_danger = mal
            .iter()
            .map(|(f, _)| f.dangerous_patterns.len())
            .sum::<usize>() as f64
            / mal.len() as f64;
        let ben_danger = ben
            .iter()
            .map(|(f, _)| f.dangerous_patterns.len())
            .sum::<usize>() as f64
            / ben.len() as f64;
        println!(
            "  mal vs ben: perm_scope={:.1}/{:.1}, danger={:.1}/{:.1}",
            mal_scope, ben_scope, mal_danger, ben_danger
        );
    }

    // Train/test split (80/20)
    let mut train: Vec<ClawHubSkill> = Vec::new();
    let mut test: Vec<ClawHubSkill> = Vec::new();
    for (i, (feats, v)) in items.iter().enumerate() {
        let label = binarize(v);
        if i % 5 == 0 {
            test.push(features_to_skill(feats, label));
        } else {
            train.push(features_to_skill(feats, label));
        }
    }

    println!("\n--- Training ---");
    println!("  train: {}, test: {}", train.len(), test.len());

    let config = ScannerConfig {
        order,
        multi_order: full,
        ..Default::default()
    };
    let mut scanner = AgentScanner::new(config);
    let t_train = Instant::now();
    let n_classes = scanner.train(&train).unwrap_or_else(|e| {
        eprintln!("train: {}", e);
        0
    });
    println!(
        "  trained {} classes in {:.2}s",
        n_classes,
        t_train.elapsed().as_secs_f64()
    );
    println!("  {}", scanner.summary());

    // Evaluate
    println!("\n--- Accuracy (CountLM on STRUCTURAL Term bytes) ---");
    let t_scan = Instant::now();
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_ = 0usize;
    let mut tn = 0usize;
    let mut ood_catch = 0usize;

    for skill in &test {
        let truth = skill.label.as_deref().unwrap_or("benign");
        let verdict = scanner.scan_skill(skill);
        match (truth, &verdict) {
            ("malicious", Verdict::Malicious { .. }) => tp += 1,
            ("malicious", Verdict::Ood { .. }) => ood_catch += 1,
            ("malicious", _) => fn_ += 1,
            ("benign", Verdict::Benign { .. }) => tn += 1,
            ("benign", _) => fp += 1,
            _ => {}
        }
    }

    let scan_time = t_scan.elapsed().as_secs_f64();
    let total = tp + fp + fn_ + tn + ood_catch;
    let acc = 100.0 * (tp + tn) as f64 / total.max(1) as f64;
    let prec = 100.0 * tp as f64 / (tp + fp).max(1) as f64;
    let rec_ = 100.0 * tp as f64 / (tp + fn_ + ood_catch).max(1) as f64;

    println!("  TP: {:5} (mal→Mal)", tp);
    println!("  OOD: {:5} (mal→Ood)", ood_catch);
    println!("  FN: {:5} (mal→Ben)", fn_);
    println!("  FP: {:5} (ben→Mal/Ood)", fp);
    println!("  TN: {:5} (ben→Ben)", tn);
    println!("  Accuracy:  {:.1}%", acc);
    println!("  Precision: {:.1}%", prec);
    println!("  Recall:    {:.1}%", rec_);
    println!(
        "  Scan:      {:.2}s ({:.1} skills/s)",
        scan_time,
        test.len() as f64 / scan_time
    );

    // Comparison with existing scanners
    println!("\n--- Comparison with existing scanners ---");
    // Re-read the JSONL for scanner status comparison
    let json_text = fs::read_to_string(path).unwrap_or_default();
    let mut scanners: HashMap<String, HashMap<String, String>> = HashMap::new();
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
                scanners.insert(id, ev);
            }
        }
    }

    for (sname, field) in &[
        ("Static", "static_status"),
        ("VirusTotal", "virustotal_status"),
        ("SkillSpector", "skillspector_status"),
    ] {
        let mut s_tp = 0usize;
        let mut s_fp = 0usize;
        let mut s_fn = 0usize;
        let mut s_tn = 0usize;
        for skill in &test {
            let truth = skill.label.as_deref().unwrap_or("benign");
            let sv = scanners
                .get(&skill.name)
                .and_then(|m| m.get(*field))
                .map(|s| s.as_str())
                .unwrap_or("none");
            let flagged = sv == "malicious" || sv == "suspicious";
            match (truth, flagged) {
                ("malicious", true) => s_tp += 1,
                ("malicious", false) => s_fn += 1,
                ("benign", true) => s_fp += 1,
                ("benign", false) => s_tn += 1,
                _ => {}
            }
        }
        let s_total = s_tp + s_fp + s_fn + s_tn;
        println!(
            "  {:12}: acc={:5.1}% prec={:5.1}% rec={:5.1}% (tp={} fp={} fn={} tn={})",
            sname,
            100.0 * (s_tp + s_tn) as f64 / s_total.max(1) as f64,
            100.0 * s_tp as f64 / (s_tp + s_fp).max(1) as f64,
            100.0 * s_tp as f64 / (s_tp + s_fn).max(1) as f64,
            s_tp,
            s_fp,
            s_fn,
            s_tn
        );
    }

    println!("\n--- Structural Term encoding stats ---");
    let total_enc = test.iter().map(|s| s.skill_md.len()).sum::<usize>();
    let avg_enc = total_enc as f64 / test.len().max(1) as f64;
    println!("  Avg structural bytes per skill: {:.0}", avg_enc);
    println!("  Dense params: 0 (CountLM, no SGD)");
    println!(
        "  Memory: {:.1} MB",
        scanner.memory_footprint() as f64 / 1_048_576.0
    );
}

fn str_field_val(fields: &[(String, SyntaxTerm)], key: &str) -> Option<String> {
    fields.iter().find(|(k, _)| k == key).and_then(|(_, v)| {
        if let SyntaxTerm::B(Atom::Str(s)) = v {
            Some(s.clone())
        } else {
            None
        }
    })
}
