//! `skill-scan` — static gate over agent skills.
//!
//! Usage:
//!   skill-scan <PATH>... [OPTIONS]
//!
//! One JSON object per finding on stdout (JSON Lines), a summary on stderr, and an exit code a
//! CI gate can act on: 0 clean, 1 findings at or above --fail-on, 2 usage error.
//!
//! This scans the skill's own bytes. It never executes a skill, and a clean report is not a
//! proof of safety.

use std::path::PathBuf;
use std::process::ExitCode;

use talon::skills::{scan, Severity};

struct Opts {
    paths: Vec<PathBuf>,
    max_bytes: usize,
    overlap_threshold: f64,
    fail_on: Severity,
    text: bool,
    quiet: bool,
}

const USAGE: &str = "\
skill-scan — static quality and security gate for agent skills

USAGE:
    skill-scan <PATH>... [OPTIONS]

ARGS:
    <PATH>...                 A skill directory, a directory of skills, or a SKILL.md file.

OPTIONS:
    --max-bytes <N>           Skip bundled files larger than N bytes (default 1048576)
    --overlap-threshold <F>   Report skill pairs at or above this similarity (default 0.45)
    --fail-on <SEVERITY>      Exit 1 at or above this severity (informational|low|medium|high|critical, default low)
    --text                    Human-readable output instead of JSON Lines
    --quiet                   Do not print the summary
    -h, --help                Print this help
";

fn parse_severity(value: &str) -> Option<Severity> {
    match value.to_ascii_lowercase().as_str() {
        "informational" | "info" => Some(Severity::Informational),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn parse_args() -> Result<Option<Opts>, String> {
    let mut paths = Vec::new();
    let mut max_bytes = 1_048_576usize;
    // 0.45, not 0.60: two skills that are the same prose with a word added measure 0.471
    // Jaccard over 3-word shingles (tests/skill_scan_cli.rs), so the old default reported
    // nothing for exactly the near-duplicates this gate exists to surface.
    let mut overlap_threshold = 0.45f64;
    let mut fail_on = Severity::Low;
    let mut text = false;
    let mut quiet = false;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "--max-bytes" => {
                i += 1;
                let value = args.get(i).ok_or("--max-bytes needs a value")?;
                max_bytes = value.parse().map_err(|_| "--max-bytes must be a number")?;
            }
            "--overlap-threshold" => {
                i += 1;
                let value = args.get(i).ok_or("--overlap-threshold needs a value")?;
                overlap_threshold = value
                    .parse()
                    .map_err(|_| "--overlap-threshold must be a number")?;
            }
            "--fail-on" => {
                i += 1;
                let value = args.get(i).ok_or("--fail-on needs a value")?;
                fail_on = parse_severity(value).ok_or("--fail-on must be a severity")?;
            }
            "--text" => text = true,
            "--quiet" => quiet = true,
            other if other.starts_with('-') => {
                return Err(format!("unrecognized argument: {other}"))
            }
            other => paths.push(PathBuf::from(other)),
        }
        i += 1;
    }
    if paths.is_empty() {
        return Err("at least one <PATH> is required".into());
    }
    Ok(Some(Opts {
        paths,
        max_bytes,
        overlap_threshold,
        fail_on,
        text,
        quiet,
    }))
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(Some(opts)) => opts,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("skill-scan: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let report = scan(&opts.paths, opts.max_bytes, opts.overlap_threshold);
    if opts.text {
        for finding in &report.findings {
            println!(
                "{:12} {:24} {} :: {}",
                finding.severity.as_str(),
                finding.rule,
                finding.skill,
                finding.detail
            );
        }
    } else {
        for finding in &report.findings {
            let line = serde_json::json!({
                "skill": finding.skill,
                "file": finding.file,
                "rule": finding.rule,
                "severity": finding.severity.as_str(),
                "detail": finding.detail,
            });
            println!("{line}");
        }
    }
    if !opts.quiet {
        eprintln!(
            "skill-scan: {} skills, {} findings (worst {}), {} overlapping pairs, {} name collisions",
            report.skills,
            report.findings.len(),
            report
                .worst()
                .map(|s| s.as_str())
                .unwrap_or("none"),
            report.overlaps.len(),
            report.collisions.len()
        );
    }
    if report.count_at_or_above(opts.fail_on) > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
