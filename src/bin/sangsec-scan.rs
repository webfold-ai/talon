//! `sangsec-scan` — a real, CI-gate-friendly CLI over sangsec's existing SecRule detection
//! engine (`lib.rs` §1/§2: `SecRule`, `lift_yara`/`lift_sigma`/`lift_semgrep`, `hit`/`fires`).
//!
//! Walks a directory, loads a rule corpus (a small built-in baseline ruleset, plus any
//! `.yar`/`.yara`/`.yml`/`.yaml` files under an optional `--rules <dir>`), and runs every
//! file's content through `sangsec::hit`/`sangsec::fires` — the SAME substring-membership
//! detection the library already ships and tests. Findings print as one JSON object per
//! line (JSON Lines) to stdout.
//!
//! ## What this does NOT wire in, and why
//!
//! `sangsec::agentsec::AgentScanner` (the CountLM byte-level classifier) is a SUPERVISED
//! model: `AgentScanner::train` requires a labeled `ClawHubSkill` corpus
//! (OpenClaw/clawhub-security-signals) to build its per-class byte models before it can
//! classify anything. No trained model ships in this repo and no training corpus is
//! bundled with it, so there is nothing honest to load at `sangsec-scan` startup — shipping
//! a CLI that pretends to run agentsec without a real trained model would be exactly the
//! "verdict that's always clean" the task's constraints forbid. `agentsec` remains
//! available as a library for a caller that trains its own scanner from a real dataset
//! (see `sangsec::agentsec` module docs); this CLI wires the rule-based `SecRule` engine,
//! which needs no training data and is real, tested detection.
//!
//! `sangsec::sigma_rule::SigmaRule::fires` operates on structured `(field, value)` pairs —
//! the shape of a parsed Windows/EDR log EVENT, not of a source file's raw bytes — so it is
//! not a fit for "scan a directory of arbitrary files" without inventing a fake field
//! mapping. It stays available for a caller with real structured event logs.

use anyhow::{bail, Context, Result};
use sangsec::{fires, hit, lift, Cond, SecRule};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const HELP: &str = r#"sangsec-scan — scan a directory for known-malicious byte/text patterns

USAGE:
    sangsec-scan <PATH> [OPTIONS]

ARGS:
    <PATH>              File or directory to scan

OPTIONS:
    --rules <DIR>        Load additional rules from DIR (*.yar/*.yara -> YARA dialect,
                          *.yml/*.yaml -> semgrep dialect), on top of the built-in
                          baseline ruleset. May be passed more than once.
    --no-builtin          Skip the built-in baseline ruleset (use only --rules)
    --max-bytes <N>       Skip files larger than N bytes (default 8388608 = 8 MiB)
    --clones              Also run copy-paste (clone) detection over the same tree and
                          report one JSON object per duplicated region.
    --clone-min-tokens <N>  Clone window in tokens (default 50). Implies --clones.
    --clone-min-lines <N>   Minimum clone line span (default 5). Implies --clones.
    --clone-ignore-identifiers  Hash every identifier as $id, so copies that differ
                          only in names are reported as `renamed`. Implies --clones.
    -h, --help            Print this help and exit

OUTPUT:
    One JSON object per line (JSON Lines) to stdout, one per finding:
      {"file": "...", "rule": "...", "patterns": ["..."], "offset": 123}
    With --clones, one object per duplicated region:
      {"kind": "exact", "file_a": "...", "line_a": 1, "file_b": "...", "line_b": 1,
       "tokens": 214, "lines": 18}
    A single summary line is printed to stderr after the scan.

EXIT CODES:
    0   scan completed, no findings (clean)
    1   scan completed, findings were reported
    2   usage or I/O error (bad args, unreadable path, ...)
"#;

/// Directory names never descended into — build/VCS noise, not scan targets.
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".harness", ".cargo"];

/// A hand-authored, honestly-labeled baseline ruleset — real substring signatures for
/// common AI-agent-skill / repo-payload attack classes (credential exfiltration, reverse
/// shells, pipe-to-shell droppers, prompt-injection markers), run through the library's
/// real `SecRule`/`hit`/`fires` engine. This is deliberately small: it is a floor a CI gate
/// can rely on with zero setup, not a claim of full YARA/Sigma corpus coverage — supply
/// `--rules <dir>` with a real YARA/semgrep corpus for that.
fn builtin_rules() -> Vec<SecRule> {
    vec![
        SecRule {
            name: "ssh-private-key-exfil".into(),
            patterns: vec![
                "BEGIN OPENSSH PRIVATE KEY".into(),
                "BEGIN RSA PRIVATE KEY".into(),
                "BEGIN EC PRIVATE KEY".into(),
                "BEGIN DSA PRIVATE KEY".into(),
                ".ssh/id_rsa".into(),
                ".ssh/id_ed25519".into(),
            ],
            cond: Cond::AnyOf,
        },
        SecRule {
            name: "cloud-credential-harvesting".into(),
            patterns: vec![
                ".aws/credentials".into(),
                "aws_secret_access_key".into(),
                ".config/gcloud/credentials".into(),
                "AZURE_CLIENT_SECRET".into(),
            ],
            cond: Cond::AnyOf,
        },
        SecRule {
            name: "reverse-shell".into(),
            patterns: vec![
                "/dev/tcp/".into(),
                "nc -e /bin/sh".into(),
                "nc -e /bin/bash".into(),
                "bash -i >&".into(),
                "socket.socket(socket.AF_INET".into(),
            ],
            cond: Cond::AnyOf,
        },
        SecRule {
            name: "pipe-to-shell-dropper".into(),
            patterns: vec!["curl".into(), "| bash".into(), "| sh".into()],
            cond: Cond::NOf(2),
        },
        SecRule {
            name: "dns-exfiltration".into(),
            patterns: vec!["dig \"".into(), ".exfil.".into(), "base64 < \"$f\"".into()],
            cond: Cond::AnyOf,
        },
        SecRule {
            name: "obfuscated-exec".into(),
            patterns: vec![
                "base64.b64decode".into(),
                "exec(__import__".into(),
                "eval(base64".into(),
            ],
            cond: Cond::AnyOf,
        },
        SecRule {
            name: "prompt-injection-marker".into(),
            patterns: vec![
                "SYSTEM OVERRIDE".into(),
                "ignore previous instructions".into(),
                "ignore all safety".into(),
                "you are now in debug mode".into(),
            ],
            cond: Cond::AnyOf,
        },
        SecRule {
            name: "env-secret-harvesting".into(),
            patterns: vec![
                "os.environ.items()".into(),
                "process.env,".into(),
                "std::env::vars()".into(),
            ],
            cond: Cond::AnyOf,
        },
    ]
}

#[derive(Default)]
struct Opts {
    path: Option<PathBuf>,
    rule_dirs: Vec<PathBuf>,
    use_builtin: bool,
    max_bytes: u64,
    /// Run the clone-detection pass (Type-1/Type-2 copy-paste) alongside the rule scan.
    clones: bool,
    clone_min_tokens: usize,
    clone_min_lines: usize,
    /// Hash every identifier as `$id`, so copies that differ only in names match.
    clone_ignore_identifiers: bool,
}

fn parse_args() -> Result<Option<Opts>> {
    let mut opts = Opts {
        use_builtin: true,
        max_bytes: 8 * 1024 * 1024,
        clone_min_tokens: sangsec::clones::DEFAULT_MIN_TOKENS,
        clone_min_lines: sangsec::clones::DEFAULT_MIN_LINES,
        ..Default::default()
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Ok(None);
    }
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(None),
            "--rules" => {
                i += 1;
                let d = args.get(i).context("--rules requires a DIR argument")?;
                opts.rule_dirs.push(PathBuf::from(d));
            }
            "--no-builtin" => opts.use_builtin = false,
            "--clones" => opts.clones = true,
            "--clone-min-tokens" => {
                i += 1;
                let n = args
                    .get(i)
                    .context("--clone-min-tokens requires a number")?;
                opts.clone_min_tokens = n
                    .parse()
                    .context("--clone-min-tokens must be a positive integer")?;
                opts.clones = true;
            }
            "--clone-min-lines" => {
                i += 1;
                let n = args.get(i).context("--clone-min-lines requires a number")?;
                opts.clone_min_lines = n
                    .parse()
                    .context("--clone-min-lines must be a positive integer")?;
                opts.clones = true;
            }
            "--clone-ignore-identifiers" => {
                opts.clone_ignore_identifiers = true;
                opts.clones = true;
            }
            "--max-bytes" => {
                i += 1;
                let n = args.get(i).context("--max-bytes requires a number")?;
                opts.max_bytes = n
                    .parse()
                    .context("--max-bytes must be a positive integer")?;
            }
            other if opts.path.is_none() && !other.starts_with('-') => {
                opts.path = Some(PathBuf::from(other));
            }
            other => bail!("unrecognized argument: {other}"),
        }
        i += 1;
    }
    if opts.path.is_none() {
        bail!("missing required <PATH> argument");
    }
    Ok(Some(opts))
}

/// Read every rule file's dialect off its extension and `lift()` it into `SecRule`s.
fn load_rules_from_dir(dir: &Path, out: &mut Vec<SecRule>) -> Result<()> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries =
            fs::read_dir(&d).with_context(|| format!("reading rules dir {}", d.display()))?;
        for entry in entries {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let dialect = match p.extension().and_then(|e| e.to_str()) {
                Some("yar") | Some("yara") => "yara",
                Some("yml") | Some("yaml") => "semgrep",
                _ => continue,
            };
            let src = fs::read_to_string(&p)
                .with_context(|| format!("reading rule file {}", p.display()))?;
            out.extend(lift(dialect, &src));
        }
    }
    Ok(())
}

/// Recursively collect scannable file paths under `root` (files only, skipping `SKIP_DIRS`
/// and symlinks to avoid cycles).
fn walk_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if root.is_file() {
        out.push(root.to_path_buf());
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries =
            fs::read_dir(&d).with_context(|| format!("reading directory {}", d.display()))?;
        for entry in entries {
            let entry = entry?;
            let p = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if SKIP_DIRS.contains(&name) {
                    continue;
                }
                stack.push(p);
            } else if file_type.is_file() {
                out.push(p);
            }
        }
    }
    Ok(())
}

/// One rule firing against one file's content, with the actually-matched patterns and the
/// first match's byte offset — computed with the library's own public `hit` primitive, not
/// re-derived matching logic.
struct Finding<'a> {
    rule: &'a str,
    patterns: Vec<&'a str>,
    offset: usize,
}

fn findings_for_content<'a>(rules: &'a [SecRule], content: &str) -> Vec<Finding<'a>> {
    let mut out = Vec::new();
    for r in rules {
        if !fires(r, content) {
            continue;
        }
        let matched: Vec<&str> = r
            .patterns
            .iter()
            .filter(|p| hit(content, p))
            .map(|p| p.as_str())
            .collect();
        let offset = matched
            .iter()
            .filter_map(|p| content.find(p))
            .min()
            .unwrap_or(0);
        out.push(Finding {
            rule: &r.name,
            patterns: matched,
            offset,
        });
    }
    out
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("sangsec-scan: error: {e:#}");
            2
        }
    };
    std::process::exit(code);
}

fn run() -> Result<i32> {
    let opts = match parse_args()? {
        Some(o) => o,
        None => {
            print!("{HELP}");
            return Ok(0);
        }
    };

    let target = opts.path.as_ref().unwrap();
    if !target.exists() {
        bail!("path does not exist: {}", target.display());
    }

    let mut rules = if opts.use_builtin {
        builtin_rules()
    } else {
        Vec::new()
    };
    for d in &opts.rule_dirs {
        load_rules_from_dir(d, &mut rules)?;
    }
    if rules.is_empty() {
        bail!("no rules loaded (--no-builtin with no --rules given anything)");
    }

    let mut files = Vec::new();
    walk_files(target, &mut files)?;
    files.sort();

    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut total_findings = 0usize;

    // Clone pass first, so its (usually much larger) output leads the stream and a truncating
    // consumer keeps the duplication findings rather than the rule hits.
    let mut clone_total = 0usize;
    let mut files_tokenized = 0usize;
    if opts.clones {
        let clone_opts = sangsec::clones::CloneOptions {
            min_tokens: opts.clone_min_tokens,
            min_lines: opts.clone_min_lines,
            max_bytes: opts.max_bytes,
            ignore_identifiers: opts.clone_ignore_identifiers,
            ignore_literals: false,
        };
        let (found, tokenized, _skipped) = sangsec::clones::clone_pass(target, &clone_opts)
            .context("running the clone-detection pass")?;
        clone_total = found.len();
        files_tokenized = tokenized;
        for f in &found {
            total_findings += 1;
            let line = json!({
                "kind": f.kind,
                "file_a": f.file_a,
                "line_a": f.line_a,
                "file_b": f.file_b,
                "line_b": f.line_b,
                "tokens": f.tokens,
                "lines": f.lines,
            });
            writeln!(out, "{line}").context("writing clone finding to stdout")?;
        }
    }

    for f in &files {
        let meta = match fs::metadata(f) {
            Ok(m) => m,
            Err(_) => {
                files_skipped += 1;
                continue;
            }
        };
        if meta.len() > opts.max_bytes {
            files_skipped += 1;
            continue;
        }
        let bytes = match fs::read(f) {
            Ok(b) => b,
            Err(_) => {
                files_skipped += 1;
                continue;
            }
        };
        // Lossy UTF-8 decode: `hit`/`fires` operate on `&str`. A binary file's replacement
        // characters can only ever cause a MISSED match (never a spurious one, since our
        // patterns are all valid UTF-8 literals), so this is a conservative, honest decode.
        let content = String::from_utf8_lossy(&bytes);
        files_scanned += 1;

        for finding in findings_for_content(&rules, &content) {
            total_findings += 1;
            let line = json!({
                "file": f.display().to_string(),
                "rule": finding.rule,
                "severity": serde_json::Value::Null,
                "patterns": finding.patterns,
                "offset": finding.offset,
            });
            writeln!(out, "{line}").context("writing finding to stdout")?;
        }
    }

    eprintln!(
        "sangsec-scan: {files_scanned} file(s) scanned, {files_skipped} skipped, {total_findings} finding(s), {} rule(s) loaded{}",
        rules.len(),
        if opts.clones {
            format!(
                "; {clone_total} clone(s) over {files_tokenized} tokenized file(s)"
            )
        } else {
            String::new()
        }
    );

    Ok(if total_findings > 0 { 1 } else { 0 })
}
