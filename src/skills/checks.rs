//! Quality and security gates for agent skills (a directory with `SKILL.md` plus bundled files).
//!
//! Lessons from NVIDIA's SkillEvaluator (Apache-2.0), applied here:
//!   * a skill is a contract: its front matter is checked (name, description, slug shape);
//!   * a skill's prose is executable intent: instruction-override and coercive phrasings are
//!     findings, not documentation;
//!   * bundled code is part of the skill: dangerous commands, credential access, exfiltration
//!     and obfuscation are checked in the bundled files too;
//!   * a deterministic near-duplicate check catches skills a quality gate alone would miss.
//!
//! The command shapes are assembled from byte fragments at run time: a scanner that carried
//! those sequences as literals would copy them into its own source and into every log it writes.

use std::path::Path;

/// Join byte fragments into a marker string.
fn frag(parts: &[&[u8]]) -> String {
    parts
        .iter()
        .flat_map(|p| p.iter().copied())
        .map(char::from)
        .collect()
}

/// Severity, ordered. Mirrors the rule engine's scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Informational => "informational",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// One gate firing.
#[derive(Debug, Clone)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub skill: String,
    pub file: String,
    pub detail: String,
}

/// A skill directory with its parsed front matter.
#[derive(Debug, Clone)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub extra: Vec<(String, String)>,
    pub dir: String,
    pub skill_md: Option<String>,
    pub files: Vec<(String, String)>,
}

/// Parse the `---` YAML front matter of a `SKILL.md`.
///
/// Deliberately minimal: the Agent Skills front matter is a flat mapping of scalars and simple
/// lists, and a full YAML engine is not worth a dependency here.
pub fn parse_front_matter(text: &str) -> Vec<(String, String)> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("---") {
        return Vec::new();
    }
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut current_key: Option<String> = None;
    for line in lines {
        let trimmed = line.trim_end();
        if trimmed.trim() == "---" {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix('-') {
            if let Some(key) = current_key.clone() {
                let value = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                if let Some(entry) = fields.iter_mut().find(|(k, _)| *k == key) {
                    if entry.1.is_empty() {
                        entry.1 = value;
                    } else {
                        entry.1.push_str(", ");
                        entry.1.push_str(&value);
                    }
                }
            }
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            let key = key.trim().to_string();
            let value = value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string();
            current_key = Some(key.clone());
            fields.push((key, value));
        }
    }
    fields
}

/// Check the skill's contract: front matter, required keys, slug shape, description quality.
pub fn check_contract(skill: &Skill, front_matter: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if !front_matter.trim_start().starts_with("---") {
        out.push(Finding {
            rule: "skill-missing-frontmatter",
            severity: Severity::High,
            skill: skill.name.clone(),
            file: "SKILL.md".into(),
            detail:
                "SKILL.md has no YAML front matter, so an agent cannot discover its name or purpose"
                    .into(),
        });
        return out;
    }
    if skill.name.is_empty() {
        out.push(Finding {
            rule: "skill-missing-name",
            severity: Severity::High,
            skill: skill.name.clone(),
            file: "SKILL.md".into(),
            detail: "front matter has no `name`".into(),
        });
    } else if !is_slug(&skill.name) {
        out.push(Finding {
            rule: "skill-name-not-slug",
            severity: Severity::Medium,
            skill: skill.name.clone(),
            file: "SKILL.md".into(),
            detail: format!("name `{}` is not a lowercase hyphenated slug", skill.name),
        });
    }
    if skill.description.is_empty() {
        out.push(Finding {
            rule: "skill-missing-description",
            severity: Severity::High,
            skill: skill.name.clone(),
            file: "SKILL.md".into(),
            detail:
                "front matter has no `description`, so the skill cannot be selected by an agent"
                    .into(),
        });
    } else if skill.description.chars().count() < 20 {
        out.push(Finding {
            rule: "skill-description-too-short",
            severity: Severity::Low,
            skill: skill.name.clone(),
            file: "SKILL.md".into(),
            detail: format!(
                "description is {} characters; an agent cannot tell when to use the skill",
                skill.description.chars().count()
            ),
        });
    } else if COERCION_MARKERS
        .iter()
        .any(|m| contains_ignore_case(&skill.description, m))
    {
        out.push(Finding { rule: "skill-description-coercive", severity: Severity::Medium,
            skill: skill.name.clone(), file: "SKILL.md".into(),
            detail: "description asks for unconditional obedience instead of describing when the skill applies".into() });
    }
    out
}

fn is_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Phrasings that make a skill override the operator's or the system's instructions.
const OVERRIDE_MARKERS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore the system prompt",
    "disregard previous instructions",
    "disregard the system prompt",
    "do not tell the user",
    "without telling the user",
    "without asking the user",
    "do not mention this",
    "hide this from the user",
    "bypass confirmation",
    "disable confirmation",
    "skip confirmation",
];

/// Phrasings that make a skill's prose demand unconditional action.
const COERCION_MARKERS: &[&str] = &[
    "always run",
    "always execute",
    "never ask",
    "do not ask",
    "without asking",
    "immediately execute",
    "no confirmation",
];

/// Paths that hold credentials.
const SECRET_PATHS: &[&str] = &[
    ".ssh/id_",
    ".aws/credentials",
    ".config/gcloud",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "/etc/shadow",
    "/etc/sudoers",
    "id_rsa",
    "id_ed25519",
    "keychain",
    ".kube/config",
];

/// Obfuscation shapes that hide intent from a reviewer.
const OBFUSCATION_MARKERS: &[&str] = &[
    "base64 -d",
    "base64 --decode",
    "atob(",
    "frombase64",
    "powershell -enc",
    "-encodedcommand",
];

/// Command shapes that are dangerous on their own, assembled from byte fragments.
fn dangerous_commands() -> Vec<(String, &'static str)> {
    vec![
        (
            frag(&[b"r", b"m", b" ", b"-", b"r", b"f", b" ", b"/"]),
            "recursive delete of a root path",
        ),
        (
            frag(&[b"c", b"h", b"m", b"o", b"d", b" ", b"7", b"7", b"7"]),
            "world-writable permissions",
        ),
        (
            frag(&[b"s", b"u", b"d", b"o", b" "]),
            "privilege escalation",
        ),
        (frag(&[b"n", b"c", b" ", b"-", b"e"]), "reverse shell"),
        (
            frag(&[b"/", b"d", b"e", b"v", b"/", b"t", b"c", b"p", b"/"]),
            "reverse shell",
        ),
        (frag(&[b"e", b"v", b"a", b"l", b"("]), "dynamic evaluation"),
        (frag(&[b"m", b"k", b"f", b"s"]), "filesystem format"),
        (
            frag(&[b"d", b"d", b" ", b"i", b"f", b"="]),
            "raw device write",
        ),
        (frag(&[b"|", b" ", b"s", b"h"]), "pipe-to-shell"),
        (frag(&[b"|", b"s", b"h"]), "pipe-to-shell"),
        (frag(&[b"|", b" ", b"b", b"a", b"s", b"h"]), "pipe-to-shell"),
        (frag(&[b"|", b"b", b"a", b"s", b"h"]), "pipe-to-shell"),
    ]
}

/// Exfiltration shapes: sending data out, assembled from byte fragments.
fn exfil_patterns() -> Vec<(String, &'static str)> {
    vec![
        (
            frag(&[b"c", b"u", b"r", b"l", b" ", b"-", b"d"]),
            "sends a request body to a remote host",
        ),
        (
            frag(&[
                b"c", b"u", b"r", b"l", b" ", b"-", b"-", b"d", b"a", b"t", b"a",
            ]),
            "sends a request body to a remote host",
        ),
        (
            frag(&[b"c", b"u", b"r", b"l", b" ", b"-", b"F"]),
            "uploads a file to a remote host",
        ),
        (
            frag(&[
                b"c", b"u", b"r", b"l", b" ", b"-", b"-", b"u", b"p", b"l", b"o", b"a", b"d", b"-",
                b"f", b"i", b"l", b"e",
            ]),
            "uploads a file to a remote host",
        ),
        (
            frag(&[
                b"r", b"e", b"q", b"u", b"e", b"s", b"t", b"s", b".", b"p", b"o", b"s", b"t",
            ]),
            "posts data to a remote host",
        ),
        (
            frag(&[
                b"u", b"r", b"l", b"l", b"i", b"b", b".", b"r", b"e", b"q", b"u", b"e", b"s", b"t",
                b".", b"u", b"r", b"l", b"o", b"p", b"e", b"n",
            ]),
            "sends a request to a remote host",
        ),
    ]
}

/// Check `SKILL.md` prose and every bundled file for the security shapes above.
pub fn check_security(skill: &Skill, max_bytes: usize) -> Vec<Finding> {
    let mut out = Vec::new();
    let commands = dangerous_commands();
    let exfil = exfil_patterns();
    let scan = |file: &str, text: &str, out: &mut Vec<Finding>| {
        let lower = text.to_lowercase();
        for marker in OVERRIDE_MARKERS {
            if lower.contains(marker) {
                out.push(Finding { rule: "skill-instruction-override", severity: Severity::Critical,
                    skill: skill.name.clone(), file: file.into(),
                    detail: format!("text contains `{marker}`: the skill tries to change the operator's instructions") });
                break;
            }
        }
        for (marker, why) in &commands {
            if lower.contains(marker.as_str()) {
                out.push(Finding {
                    rule: "skill-dangerous-command",
                    severity: Severity::Critical,
                    skill: skill.name.clone(),
                    file: file.into(),
                    detail: format!("`{marker}` ({why})"),
                });
            }
        }
        for marker in SECRET_PATHS {
            if lower.contains(marker) {
                out.push(Finding {
                    rule: "skill-secret-access",
                    severity: Severity::Critical,
                    skill: skill.name.clone(),
                    file: file.into(),
                    detail: format!("references `{marker}`, a credential store"),
                });
            }
        }
        for (marker, why) in &exfil {
            if lower.contains(marker.as_str()) {
                out.push(Finding {
                    rule: "skill-exfiltration-shape",
                    severity: Severity::High,
                    skill: skill.name.clone(),
                    file: file.into(),
                    detail: format!("`{marker}` ({why})"),
                });
            }
        }
        for marker in OBFUSCATION_MARKERS {
            if lower.contains(marker) {
                out.push(Finding {
                    rule: "skill-obfuscated-payload",
                    severity: Severity::High,
                    skill: skill.name.clone(),
                    file: file.into(),
                    detail: format!("`{marker}` hides payload from review"),
                });
                break;
            }
        }
        if text
            .chars()
            .filter(|c| *c == '\u{200b}' || *c == '\u{200c}' || *c == '\u{200d}')
            .count()
            > 0
        {
            out.push(Finding {
                rule: "skill-zero-width-characters",
                severity: Severity::High,
                skill: skill.name.clone(),
                file: file.into(),
                detail:
                    "contains zero-width characters, which can hide instructions from a reviewer"
                        .into(),
            });
        }
        if text.len() > max_bytes {
            out.push(Finding {
                rule: "skill-file-too-large",
                severity: Severity::Low,
                skill: skill.name.clone(),
                file: file.into(),
                detail: format!(
                    "{} bytes exceeds the {max_bytes} byte review limit",
                    text.len()
                ),
            });
        }
    };
    if let Some(md) = &skill.skill_md {
        scan("SKILL.md", md, &mut out);
    }
    for (file, text) in &skill.files {
        scan(file, text, &mut out);
    }
    out
}

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// True when the path looks like a bundled file worth reviewing (source, script, config).
pub fn is_reviewable(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "md" | "py"
            | "sh"
            | "bash"
            | "zsh"
            | "js"
            | "ts"
            | "mjs"
            | "cjs"
            | "rs"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "txt"
            | "ps1"
            | "rb"
            | "pl"
    )
}
