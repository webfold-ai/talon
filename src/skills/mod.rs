//! Skill scanning: discover agent skills on disk, check each one, and report what a reviewer
//! (or a CI gate) needs to know before the skill is trusted with an agent's tool access.
//!
//! The pieces mirror what NVIDIA's SkillEvaluator does for agent skills, in the shape this
//! repository already uses (a rule/scan subsystem under `src/`, a `*-scan` binary, JSON Lines
//! findings, an exit code a CI gate can act on):
//!
//! * `checks` — contract, quality and security gates (front matter, coercion, dangerous
//!   commands, credential access, exfiltration, obfuscation);
//! * `overlap` — near-duplicate and same-name detection, so two skills that do the same thing
//!   are visible before both are installed.
//!
//! Scope: this is a *static* gate over the skill's own bytes. It does not execute a skill, and
//! a clean report is not a proof of safety.

pub mod checks;
pub mod overlap;

use std::path::{Path, PathBuf};

pub use checks::{Finding, Severity, Skill};
use overlap::Overlap;

/// Directories never descended into.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".harness",
    ".cargo",
    "dist",
    "build",
];

/// Everything the scan found.
#[derive(Debug, Default)]
pub struct Report {
    /// Skills discovered (a directory with a `SKILL.md`).
    pub skills: usize,
    pub findings: Vec<Finding>,
    pub overlaps: Vec<Overlap>,
    /// Skills that claim the same name.
    pub collisions: Vec<(String, Vec<String>)>,
}

impl Report {
    /// The highest severity present, if any.
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// How many findings are at or above `severity`.
    pub fn count_at_or_above(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= severity)
            .count()
    }
}

/// Find every `SKILL.md` under `root`.
pub fn discover(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy().into_owned();
            if path.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    continue;
                }
                stack.push(path);
            } else if name == "SKILL.md" {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Load one skill: its front matter, its `SKILL.md`, and its bundled reviewable files.
pub fn load_skill(skill_md: &Path, max_bytes: usize) -> Option<Skill> {
    let dir = skill_md.parent()?;
    let text = std::fs::read_to_string(skill_md).ok()?;
    let fields = checks::parse_front_matter(&text);
    let name = fields
        .iter()
        .find(|(k, _)| k == "name")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| {
            dir.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        });
    let description = fields
        .iter()
        .find(|(k, _)| k == "description")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let extra = fields
        .into_iter()
        .filter(|(k, _)| k != "name" && k != "description")
        .collect();
    let mut files = Vec::new();
    collect_files(dir, dir, max_bytes, &mut files);
    Some(Skill {
        name,
        description,
        extra,
        dir: dir.to_string_lossy().to_string(),
        skill_md: Some(text),
        files,
    })
}

/// Read the reviewable files bundled with a skill, relative to the skill directory.
fn collect_files(root: &Path, dir: &Path, max_bytes: usize, out: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            collect_files(root, &path, max_bytes, out);
        } else if name != "SKILL.md" && checks::is_reviewable(&path) {
            if let Ok(body) = std::fs::read_to_string(&path) {
                if body.len() <= max_bytes {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .to_string();
                    out.push((rel, body));
                }
            }
        }
    }
}

/// Scan every skill under the given paths.
pub fn scan(paths: &[PathBuf], max_bytes: usize, overlap_threshold: f64) -> Report {
    let mut report = Report::default();
    let mut skills: Vec<Skill> = Vec::new();
    for path in paths {
        let mut roots = Vec::new();
        if path.is_dir() {
            roots = discover(path);
        } else if path.file_name().map(|n| n == "SKILL.md").unwrap_or(false) {
            roots.push(path.clone());
        }
        for skill_md in roots {
            let Some(skill) = load_skill(&skill_md, max_bytes) else {
                continue;
            };
            let front_matter = skill.skill_md.clone().unwrap_or_default();
            report
                .findings
                .extend(checks::check_contract(&skill, &front_matter));
            report
                .findings
                .extend(checks::check_security(&skill, max_bytes));
            skills.push(skill);
        }
    }
    report.skills = skills.len();
    report.overlaps = overlap::find_overlaps(&skills, overlap_threshold, 3);
    report.collisions = overlap::name_collisions(&skills);
    for (name, dirs) in &report.collisions {
        report.findings.push(Finding {
            rule: "skill-name-collision",
            severity: Severity::High,
            skill: name.clone(),
            file: dirs.first().cloned().unwrap_or_default(),
            detail: format!("{} skills claim this name", dirs.len()),
        });
    }
    for pair in &report.overlaps {
        report.findings.push(Finding {
            rule: "skill-near-duplicate",
            severity: Severity::Medium,
            skill: pair.left.clone(),
            file: pair.right.clone(),
            detail: format!("similarity {:.3} to `{}`", pair.similarity, pair.right),
        });
    }
    report
        .findings
        .sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.rule.cmp(b.rule)));
    report
}
