//! `talon-scan` — a real, CI-gate-friendly CLI over talon's existing SecRule detection
//! engine (`lib.rs` §1/§2: `SecRule`, `lift_yara`/`lift_sigma`/`lift_semgrep`, `hit`/`fires`).
//!
//! Walks a directory, loads a rule corpus (a small built-in baseline ruleset, plus any
//! `.yar`/`.yara`/`.yml`/`.yaml` files under an optional `--rules <dir>`), and runs every
//! file's content through `talon::hit`/`talon::fires` — the SAME substring-membership
//! detection the library already ships and tests. Findings print as one JSON object per
//! line (JSON Lines) to stdout.
//!
//! ## What this does NOT wire in, and why
//!
//! `talon::agentsec::AgentScanner` (the CountLM byte-level classifier) is a SUPERVISED
//! model: `AgentScanner::train` requires a labeled `ClawHubSkill` corpus
//! (OpenClaw/clawhub-security-signals) to build its per-class byte models before it can
//! classify anything. No trained model ships in this repo and no training corpus is
//! bundled with it, so there is nothing honest to load at `talon-scan` startup — shipping
//! a CLI that pretends to run agentsec without a real trained model would be exactly the
//! "verdict that's always clean" the task's constraints forbid. `agentsec` remains
//! available as a library for a caller that trains its own scanner from a real dataset
//! (see `talon::agentsec` module docs); this CLI wires the rule-based `SecRule` engine,
//! which needs no training data and is real, tested detection.
//!
//! `talon::sigma_rule::SigmaRule::fires` operates on structured `(field, value)` pairs —
//! the shape of a parsed Windows/EDR log EVENT, not of a source file's raw bytes — so it is
//! not a fit for "scan a directory of arbitrary files" without inventing a fake field
//! mapping. It stays available for a caller with real structured event logs.

use anyhow::{bail, Context, Result};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use talon::web::adapters::{InputKind, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_INPUT_BYTES};
use talon::web::cli::WebCliOptions;
use talon::web::report::Format;
use talon::web::rules::{RuleSet, Severity as WebSeverity};
use talon::web::util::Date;
use talon::{fires, hit, lift, Cond, SecRule, Severity};

const HELP: &str = r#"talon-scan — scan a directory for known-malicious byte/text patterns,
or (with --web) captured web traffic for passive web-security issues

USAGE:
    talon-scan <PATH> [OPTIONS]
    talon-scan --web <INPUT>... [OPTIONS]

ARGS:
    <PATH>              File or directory to scan

OPTIONS:
    --rules <DIR>        Load additional rules from DIR (*.yar/*.yara -> YARA dialect,
                          *.yml/*.yaml -> semgrep dialect), on top of the built-in
                          baseline ruleset. May be passed more than once.
    --no-builtin          Skip the built-in baseline ruleset (use only --rules)
    --max-bytes <N>       Skip files larger than N bytes (default 8388608 = 8 MiB)
    -h, --help            Print this help and exit

WEB MODE (passive; never sends traffic or exploit payloads):
    --web                 Scan captured traffic instead of a source tree. Each <INPUT> is a
                          HAR 1.2 file (.har), a WARC (.warc / .warc.gz, response records),
                          or a directory of saved HTML responses.
    --input <KIND>        Force the adapter: har | warc | html-dir (default: detect)
    --base-url <URL>      html-dir only: URL the directory maps to (enables scheme-based rules)
    --format <FMT>        jsonl (default) | json | sarif | junit
    --output <FILE>       Write the report to FILE instead of stdout
    --baseline <FILE>     JSON suppression file; every entry needs an expiry date
    --fail-on <SEV>       Lowest severity that fails the run: info|low|medium|high|critical|none
                          (default low; advisory rules are info and so never fail by default)
    --today <YYYY-MM-DD>  Override today's date for baseline expiry (reproducible CI)
    --max-body-bytes <N>  Body bytes kept per record (default 2097152)
    --max-input-bytes <N> Bytes read per input after decompression (default 1073741824)
    --disclosure-contacts <FILE>
                          JSON Lines from the disclosure-lookup CLI (item 780), one object per
                          host (domain, owner, status, routes). Joined to the scanned hosts and
                          written as a `disclosure_contacts` section in --format json. talon reads
                          the file; it runs no lookup and sends nothing.
    --list-web-rules      Print the built-in web rule ids and exit
    --print-web-catalogue Print the generated rule catalogue (Markdown) and exit

OUTPUT:
    One JSON object per line (JSON Lines) to stdout, one per finding:
      {"file": "...", "rule": "...", "severity": "high", "patterns": ["..."], "offset": 123}
    `severity` is the rule's OWN declared severity (Sigma `level:`, Semgrep `severity:`),
    worst-first; it is null for a rule that declares none, plus a "severity_note" naming the
    label if it declared one this build can't map. A single summary line is printed to
    stderr after the scan.

EXIT CODES:
    0   scan completed, no (gating) findings (clean)
    1   scan completed, (gating) findings were reported
    2   usage or I/O error (bad args, unreadable or corrupt input, ...)
"#;

/// Directory names never descended into — build/VCS noise, not scan targets.
const SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".harness", ".cargo"];

/// A hand-authored, honestly-labeled baseline ruleset — real substring signatures for
/// common AI-agent-skill / repo-payload attack classes (credential exfiltration, reverse
/// shells, pipe-to-shell droppers, prompt-injection markers), run through the library's
/// real `SecRule`/`hit`/`fires` engine. This is deliberately small: it is a floor a CI gate
/// can rely on with zero setup, not a claim of full YARA/Sigma corpus coverage — supply
/// `--rules <dir>` with a real YARA/semgrep corpus for that.
///
/// These eight rules are HAND-AUTHORED here, not lifted from a corpus, so they have no
/// upstream `level:`/`severity:` key to lift — the `Severity` on each is this file's own
/// explicit editorial call (a stolen private key or a reverse shell is Critical; an
/// obfuscation/prompt-injection marker is Medium), stated in code rather than left `null`.
/// Rules loaded from a real corpus carry the corpus's own severity instead.
fn builtin_rules() -> Vec<SecRule> {
    vec![
        SecRule::with_severity(
            "ssh-private-key-exfil",
            vec![
                "BEGIN OPENSSH PRIVATE KEY".into(),
                "BEGIN RSA PRIVATE KEY".into(),
                "BEGIN EC PRIVATE KEY".into(),
                "BEGIN DSA PRIVATE KEY".into(),
                ".ssh/id_rsa".into(),
                ".ssh/id_ed25519".into(),
            ],
            Cond::AnyOf,
            Severity::Critical,
        ),
        SecRule::with_severity(
            "cloud-credential-harvesting",
            vec![
                ".aws/credentials".into(),
                "aws_secret_access_key".into(),
                ".config/gcloud/credentials".into(),
                "AZURE_CLIENT_SECRET".into(),
            ],
            Cond::AnyOf,
            Severity::High,
        ),
        SecRule::with_severity(
            "reverse-shell",
            vec![
                "/dev/tcp/".into(),
                "nc -e /bin/sh".into(),
                "nc -e /bin/bash".into(),
                "bash -i >&".into(),
                "socket.socket(socket.AF_INET".into(),
            ],
            Cond::AnyOf,
            Severity::Critical,
        ),
        SecRule::with_severity(
            "pipe-to-shell-dropper",
            vec!["curl".into(), "| bash".into(), "| sh".into()],
            Cond::NOf(2),
            Severity::High,
        ),
        SecRule::with_severity(
            "dns-exfiltration",
            vec!["dig \"".into(), ".exfil.".into(), "base64 < \"$f\"".into()],
            Cond::AnyOf,
            Severity::High,
        ),
        SecRule::with_severity(
            "obfuscated-exec",
            vec![
                "base64.b64decode".into(),
                "exec(__import__".into(),
                "eval(base64".into(),
            ],
            Cond::AnyOf,
            Severity::High,
        ),
        SecRule::with_severity(
            "prompt-injection-marker",
            vec![
                "SYSTEM OVERRIDE".into(),
                "ignore previous instructions".into(),
                "ignore all safety".into(),
                "you are now in debug mode".into(),
            ],
            Cond::AnyOf,
            Severity::Medium,
        ),
        SecRule::with_severity(
            "env-secret-harvesting",
            vec![
                "os.environ.items()".into(),
                "process.env,".into(),
                "std::env::vars()".into(),
            ],
            Cond::AnyOf,
            Severity::Medium,
        ),
    ]
}

struct WebFlags {
    enabled: bool,
    used_without_web: bool,
    input: Option<InputKind>,
    base_url: Option<String>,
    format: Format,
    output: Option<PathBuf>,
    baseline: Option<PathBuf>,
    fail_on: Option<WebSeverity>,
    today: Option<Date>,
    max_body_bytes: usize,
    max_input_bytes: u64,
    list_rules: bool,
    print_catalogue: bool,
    disclosure_contacts: Option<PathBuf>,
}

impl Default for WebFlags {
    fn default() -> Self {
        WebFlags {
            enabled: false,
            used_without_web: false,
            input: None,
            base_url: None,
            format: Format::Jsonl,
            output: None,
            baseline: None,
            fail_on: Some(WebSeverity::Low),
            today: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            list_rules: false,
            print_catalogue: false,
            disclosure_contacts: None,
        }
    }
}

#[derive(Default)]
struct Opts {
    paths: Vec<PathBuf>,
    rule_dirs: Vec<PathBuf>,
    use_builtin: bool,
    max_bytes: u64,
    web: WebFlags,
}

fn parse_args() -> Result<Option<Opts>> {
    let mut opts = Opts {
        use_builtin: true,
        max_bytes: 8 * 1024 * 1024,
        ..Default::default()
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return Ok(None);
    }
    let mut i = 0;
    // Fetch the value following a flag.
    macro_rules! value {
        ($flag:expr, $what:expr) => {{
            i += 1;
            args.get(i)
                .with_context(|| format!("{} requires {}", $flag, $what))?
        }};
    }
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(None),
            "--rules" => {
                let d = value!("--rules", "a DIR argument");
                opts.rule_dirs.push(PathBuf::from(d));
            }
            "--no-builtin" => opts.use_builtin = false,
            "--max-bytes" => {
                let n = value!("--max-bytes", "a number");
                opts.max_bytes = n
                    .parse()
                    .context("--max-bytes must be a positive integer")?;
            }
            "--web" => opts.web.enabled = true,
            "--input" => {
                let k = value!("--input", "har, warc or html-dir");
                opts.web.input =
                    Some(InputKind::parse(k).with_context(|| {
                        format!("--input must be har, warc or html-dir, got {k}")
                    })?);
                opts.web.used_without_web = true;
            }
            "--base-url" => {
                opts.web.base_url = Some(value!("--base-url", "a URL").clone());
                opts.web.used_without_web = true;
            }
            "--format" => {
                let f = value!("--format", "jsonl, json, sarif or junit");
                opts.web.format = Format::parse(f).with_context(|| {
                    format!("--format must be jsonl, json, sarif or junit, got {f}")
                })?;
                opts.web.used_without_web = true;
            }
            "--output" => {
                opts.web.output = Some(PathBuf::from(value!("--output", "a FILE argument")));
                opts.web.used_without_web = true;
            }
            "--baseline" => {
                opts.web.baseline = Some(PathBuf::from(value!("--baseline", "a FILE argument")));
                opts.web.used_without_web = true;
            }
            "--fail-on" => {
                let v = value!("--fail-on", "a severity");
                opts.web.fail_on = if v == "none" {
                    None
                } else {
                    Some(WebSeverity::parse(v).with_context(|| {
                        format!("--fail-on must be info|low|medium|high|critical|none, got {v}")
                    })?)
                };
                opts.web.used_without_web = true;
            }
            "--today" => {
                let d = value!("--today", "a YYYY-MM-DD date");
                opts.web.today = Some(
                    Date::parse(d)
                        .with_context(|| format!("--today must be YYYY-MM-DD, got {d}"))?,
                );
                opts.web.used_without_web = true;
            }
            "--max-body-bytes" => {
                let n = value!("--max-body-bytes", "a number");
                opts.web.max_body_bytes = n
                    .parse()
                    .context("--max-body-bytes must be a positive integer")?;
                opts.web.used_without_web = true;
            }
            "--max-input-bytes" => {
                let n = value!("--max-input-bytes", "a number");
                opts.web.max_input_bytes = n
                    .parse()
                    .context("--max-input-bytes must be a positive integer")?;
                opts.web.used_without_web = true;
            }
            "--disclosure-contacts" => {
                opts.web.disclosure_contacts = Some(PathBuf::from(value!(
                    "--disclosure-contacts",
                    "a FILE argument"
                )));
                opts.web.used_without_web = true;
            }
            "--list-web-rules" => opts.web.list_rules = true,
            "--print-web-catalogue" => opts.web.print_catalogue = true,
            other if !other.starts_with('-') => opts.paths.push(PathBuf::from(other)),
            other => bail!("unrecognized argument: {other}"),
        }
        i += 1;
    }
    if opts.web.list_rules || opts.web.print_catalogue {
        return Ok(Some(opts));
    }
    if opts.web.used_without_web && !opts.web.enabled {
        bail!("--input, --base-url, --format, --output, --baseline, --fail-on, --today, --max-*-bytes and --disclosure-contacts (web) options require --web");
    }
    if opts.paths.is_empty() {
        bail!("missing required <PATH> argument");
    }
    if !opts.web.enabled && opts.paths.len() > 1 {
        bail!("unrecognized argument: {}", opts.paths[1].display());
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
    /// The firing rule's own declared severity — `None` when the rule declares none or its
    /// label was outside the vocabulary (see `severity_note`).
    severity: Option<Severity>,
    /// The raw, unmapped severity label, when the rule carried one this build doesn't know.
    severity_unmapped: Option<&'a str>,
}

impl Finding<'_> {
    /// Sort key: the declared severity, with an UNDECLARED/unknown rule sorting LAST (below
    /// even `informational`) — `None` outranks nothing, so it takes the highest rank and the
    /// ascending sort drops it at the bottom. Findings therefore print worst-first, and `null`
    /// never masquerades as "informational".
    fn rank(&self) -> i32 {
        match self.severity {
            Some(s) => -(s as i32),
            // `i32::MAX` sorts LAST under the ascending `sort_by_key` below.
            None => i32::MAX,
        }
    }
}

/// Sort key for a finding, free-function form so the scan loop can rank before rendering.
fn finding_rank(f: &Finding<'_>) -> i32 {
    f.rank()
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
            severity: r.severity,
            severity_unmapped: r.severity_unmapped.as_deref(),
        });
    }
    // Worst-first, stable within a severity (file/dir walk order), undeclared last.
    out.sort_by(|a, b| a.rank().cmp(&b.rank()));
    out
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("talon-scan: error: {e:#}");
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

    if opts.web.list_rules || opts.web.print_catalogue {
        let rules = RuleSet::builtin()?;
        if opts.web.print_catalogue {
            print!("{}", talon::web::catalogue::markdown(&rules));
        } else {
            for r in &rules.rules {
                println!("{}\t{}\t{}", r.id, r.severity.as_str(), r.title);
            }
        }
        return Ok(0);
    }
    if opts.web.enabled {
        return run_web(&opts);
    }

    let target = &opts.paths[0];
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
    let mut unmapped_labels: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    // (sort rank, rendered JSON line) for every finding, sorted before printing.
    let mut lines: Vec<(i32, String)> = Vec::new();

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
            // An unknown severity LABEL is reported, never rounded to a guess: the finding
            // carries `severity: null` plus a note naming the label this build can't map.
            let mut line = json!({
                "file": f.display().to_string(),
                "rule": finding.rule,
                "severity": finding.severity.map(Severity::as_str),
                "patterns": finding.patterns,
                "offset": finding.offset,
            });
            if let (Some(obj), Some(raw)) = (line.as_object_mut(), finding.severity_unmapped) {
                obj.insert(
                    "severity_note".to_string(),
                    json!(format!(
                        "rule declares severity {raw:?}, which is not in this build's \
                         vocabulary (informational|low|medium|high|critical, \
                         warning=medium, error=high); not guessed"
                    )),
                );
                unmapped_labels.insert(raw.to_string());
            }
            // Collected then sorted, not streamed: severity order is only meaningful ACROSS
            // files (a critical finding in file Z must outrank a medium one in file A), and a
            // per-file sort would let that silently break as soon as two files are scanned.
            lines.push((finding_rank(&finding), line.to_string()));
        }
    }

    // Worst-first, ties in scan order (stable) — the top line is the worst thing found.
    lines.sort_by_key(|(rank, _)| *rank);
    for (_, line) in &lines {
        writeln!(out, "{line}").context("writing finding to stdout")?;
    }

    if !unmapped_labels.is_empty() {
        let mut labels: Vec<&String> = unmapped_labels.iter().collect();
        labels.sort();
        eprintln!(
            "talon-scan: warning: {} unmapped severity label(s) (reported as null, never guessed): {}",
            labels.len(),
            labels
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    eprintln!(
        "talon-scan: {files_scanned} file(s) scanned, {files_skipped} skipped, {total_findings} finding(s), {} rule(s) loaded",
        rules.len()
    );

    Ok(if total_findings > 0 { 1 } else { 0 })
}

/// `--web`: scan captured traffic with the passive web rule pack.
fn run_web(opts: &Opts) -> Result<i32> {
    let mut custom = Vec::new();
    for d in &opts.rule_dirs {
        load_rules_from_dir(d, &mut custom)?;
    }
    let result = talon::web::cli::run(WebCliOptions {
        inputs: opts.paths.clone(),
        input_kind: opts.web.input,
        base_url: opts.web.base_url.clone(),
        format: opts.web.format,
        baseline: opts.web.baseline.clone(),
        today: opts.web.today,
        fail_on: opts.web.fail_on,
        limits: talon::web::adapters::Limits {
            max_body_bytes: opts.web.max_body_bytes,
            max_input_bytes: opts.web.max_input_bytes,
        },
        use_builtin: opts.use_builtin,
        custom_rules: custom,
        disclosure_contacts: opts.web.disclosure_contacts.clone(),
    })?;
    match &opts.web.output {
        Some(p) => fs::write(p, &result.report)
            .with_context(|| format!("writing report to {}", p.display()))?,
        None => {
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            out.write_all(result.report.as_bytes())
                .context("writing report to stdout")?;
        }
    }
    for line in &result.diagnostics {
        eprintln!("{line}");
    }
    Ok(result.exit_code)
}
