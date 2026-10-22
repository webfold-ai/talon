//! OSCAL (Open Security Controls Assessment Language) — the canonical
//! type system + JSON parser for sangsec's compliance surface.
//!
//! ## What this is
//!
//! OSCAL is the NIST-maintained standard for security controls catalogs,
//! profiles, assessment plans, assessment results, and plans of action
//! & milestones (POA&M). All five compliance frameworks sangsec supports
//! (CISA SCuBA, CIS Benchmarks, NIST 800-53, ZDR, GDPR) express their
//! controls as OSCAL Catalogs at the lowest layer — even the ones
//! (ZDR, GDPR) that don't ship OSCAL natively are converted to it on
//! load via `oscal_from_tsv`. Every scanner finding (trivy, lynis,
//! debscan) is an `Observation` in an OSCAL `AssessmentResults` document.
//!
//! Reference: <https://pages.nist.gov/OSCAL/> and
//! <https://github.com/usnistgov/oscal-content> (the official NIST
//! catalog + example set).
//!
//! ## What this is NOT
//!
//! This module does NOT fetch catalogs. The operator supplies the cached
//! OSCAL JSON, or runs `oscal_from_tsv` to convert the TSV starters in
//! `policies/` to OSCAL once. This is a parser, not a feed.

#![forbid(unsafe_code)]

use hashtrinity::codec::syntax::{parse_surface, Atom, Surface, SyntaxTerm};
use std::collections::BTreeMap;
use std::path::Path;

// ── Catalog ─────────────────────────────────────────────────────────────

/// An OSCAL Catalog. The root container for a framework's controls
/// (NIST 800-53, ScuBA, CIS, ZDR, GDPR all ship as Catalogs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    pub uuid: String,
    pub metadata: Metadata,
    pub groups: Vec<Group>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub title: String,
    pub last_modified: String,
    pub version: String,
    pub oscal_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: String,
    pub title: String,
    pub controls: Vec<OscalControl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OscalControl {
    pub id: String,
    pub title: String,
    /// The `prose` parts of the control statement. Each part is a labeled
    /// chunk of the control text per OSCAL's `Control.parts` structure.
    pub parts: Vec<ControlPart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPart {
    pub name: String, // "statement" | "guidance" | "objective" | ...
    pub prose: String,
}

// ── AssessmentResults ──────────────────────────────────────────────────

/// An OSCAL AssessmentResults document. The output of a compliance
/// evaluation: per-control status + the observations (findings) that
/// drove each status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssessmentResults {
    pub uuid: String,
    pub metadata: Metadata,
    pub import_ap: Option<String>, // href to the AssessmentPlan
    pub results: Vec<OscalResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OscalResult {
    pub uuid: String,
    pub title: String,
    pub description: String,
    pub start: String,
    pub end: String,
    pub reviewed_controls: Vec<ReviewedControl>,
    pub observations: Vec<Observation>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewedControl {
    pub control_id: String,
}

/// The unit of "we found something." Every scanner finding is one
/// `Observation`. An Observation links to one or more Subjects
/// (the resource scanned) and zero or more `Control`s (the control(s)
/// the finding touches).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub uuid: String,
    pub title: String,
    pub description: String,
    pub methods: Vec<String>, // "TEST" | "EXAMINE" | "INTERVIEW" | ...
    pub types: Vec<String>,   // "finding" | "issue" | ...
    pub subjects: Vec<Subject>,
    pub relevant_evidence: Vec<RelevantEvidence>,
    pub collected: String, // RFC-3339 timestamp
    pub expires: String,   // RFC-3339 timestamp
    pub remarks: String,
    pub control_ids: Vec<String>, // sangsec extension: which control(s) this finding touches
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub subject_type: String, // "component" | "inventory-item" | ...
    pub subject_uuid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelevantEvidence {
    pub description: String,
    pub href: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub uuid: String,
    pub title: String,
    pub description: String,
    pub target: Target,
    pub implementation_statement: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Target {
    pub target_type: String,
    pub target_id: String,
}

// ── Plan of Action and Milestones (POA&M) ──────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Poam {
    pub uuid: String,
    pub metadata: Metadata,
    pub observations: Vec<PoamObservation>,
    pub poam_items: Vec<PoamItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoamObservation {
    pub uuid: String,
    pub title: String,
    pub description: String,
    pub collected: String,
    pub remarks: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoamItem {
    pub uuid: String,
    pub title: String,
    pub description: String,
    pub status: String, // "open" | "in-progress" | "completed" | "deviated"
    pub observations: Vec<String>, // uuids
    pub related_observations: Vec<String>, // uuids
    pub due: String,    // RFC-3339
    pub remarks: String,
}

// ── JSON parser ────────────────────────────────────────────────────────

/// `parse_catalog(json)` — read an OSCAL Catalog JSON document into our
/// in-memory `Catalog`. Uses hashtrinity's `SyntaxTerm` (no new deps).
pub fn parse_catalog(json: &str) -> std::result::Result<Catalog, OscalError> {
    let term = match parse_surface(Surface::Json, json) {
        Ok(t) => t,
        Err(e) => return Err(OscalError::Parse(format!("{e:?}"))),
    };
    let cat = obj_field(&term, "catalog")
        .ok_or_else(|| OscalError::Missing("catalog"))?;
    Ok(Catalog {
        uuid: str_field(&cat, "uuid").unwrap_or_default(),
        metadata: parse_metadata(obj_field(&cat, "metadata"))?,
        groups: parse_groups(obj_field(&cat, "groups"))?,
    })
}

pub fn parse_catalog_file(path: impl AsRef<Path>) -> std::result::Result<Catalog, OscalError> {
    let s = std::fs::read_to_string(path).map_err(OscalError::Io)?;
    parse_catalog(&s)
}

/// `parse_assessment_results(json)` — read an OSCAL AssessmentResults JSON.
pub fn parse_assessment_results(json: &str) -> std::result::Result<AssessmentResults, OscalError> {
    let term = match parse_surface(Surface::Json, json) {
        Ok(t) => t,
        Err(e) => return Err(OscalError::Parse(format!("{e:?}"))),
    };
    let ar = obj_field(&term, "assessment-results")
        .ok_or_else(|| OscalError::Missing("assessment-results"))?;
    let import_ap = obj_field(&ar, "import-ap")
        .and_then(|ia| str_field(ia, "href"));
    Ok(AssessmentResults {
        uuid: str_field(&ar, "uuid").unwrap_or_default(),
        metadata: parse_metadata(obj_field(&ar, "metadata"))?,
        import_ap,
        results: parse_results(arr_field(obj_field(&ar, "results")))?,
    })
}

pub fn parse_assessment_results_file(path: impl AsRef<Path>) -> std::result::Result<AssessmentResults, OscalError> {
    let s = std::fs::read_to_string(path).map_err(OscalError::Io)?;
    parse_assessment_results(&s)
}

// ── TSV → OSCAL Catalog ────────────────────────────────────────────────

/// `oscal_from_tsv(rows, framework_id, framework_title)` — convert a
/// two-column TSV (id<TAB>title per row) into an OSCAL Catalog JSON
/// string. This is the converter for frameworks that don't ship OSCAL
/// natively (ZDR, GDPR starter, and any future operator-defined catalog).
pub fn oscal_from_tsv(
    rows: &[(String, String)],
    framework_id: &str,
    framework_title: &str,
) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"catalog\": {{");
    let _ = writeln!(out, "    \"uuid\": \"00000000-0000-0000-0000-{:012x}\",", 0u64);
    let _ = writeln!(out, "    \"metadata\": {{");
    let _ = writeln!(out, "      \"title\": {},", json_string(framework_title));
    let _ = writeln!(out, "      \"last-modified\": \"1970-01-01T00:00:00Z\",");
    let _ = writeln!(out, "      \"version\": \"0.1.0\",");
    let _ = writeln!(out, "      \"oscal-version\": \"1.1.2\"");
    let _ = writeln!(out, "    }},");
    let _ = writeln!(out, "    \"groups\": [{{");
    let _ = writeln!(out, "      \"id\": {},", json_string(framework_id));
    let _ = writeln!(out, "      \"title\": {},", json_string(framework_title));
    let _ = writeln!(out, "      \"controls\": [");
    for (i, (id, title)) in rows.iter().enumerate() {
        let comma = if i + 1 < rows.len() { "," } else { "" };
        let _ = writeln!(out, "        {{");
        let _ = writeln!(out, "          \"id\": {},", json_string(id));
        let _ = writeln!(out, "          \"title\": {},", json_string(title));
        let _ = writeln!(out, "          \"parts\": [{{\"name\": \"statement\", \"prose\": \"\"}}]");
        let _ = writeln!(out, "        }}{}", comma);
    }
    let _ = writeln!(out, "      ]");
    let _ = writeln!(out, "    }}]");
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    out
}

/// `oscal_from_tsv_file(path, framework_id, framework_title)` — read a
/// TSV, return the OSCAL Catalog JSON. Skips `#`-comment lines and
/// blank lines.
pub fn oscal_from_tsv_file(
    path: impl AsRef<Path>,
    framework_id: &str,
    framework_title: &str,
) -> std::result::Result<String, OscalError> {
    let s = std::fs::read_to_string(path).map_err(OscalError::Io)?;
    let rows = crate::tsv_rows(&s)
        .into_iter()
        .filter_map(|r| match r.as_slice() {
            [id, title, ..] if !id.is_empty() && !title.is_empty() => Some((id.clone(), title.clone())),
            _ => None,
        })
        .collect::<Vec<_>>();
    Ok(oscal_from_tsv(&rows, framework_id, framework_title))
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ── Cross-linker (used by sangsec-recon) ──────────────────────────────

/// `link_observations_to_controls(observations, catalog)` — given a
/// flat list of `Observation`s and a `Catalog`, build a single
/// `AssessmentResults` document whose `Result` per control has the
/// `Observation`s that touched it (linked via the sangsec-extension
/// `control_ids` field on each Observation, or by simple substring
/// match on the control id in the observation's title/description
/// when `control_ids` is empty).
pub fn link_observations_to_controls(
    observations: &[Observation],
    catalog: &Catalog,
) -> AssessmentResults {
    let mut per_control: BTreeMap<String, Vec<Observation>> = BTreeMap::new();
    for obs in observations {
        // explicit control_ids first
        for cid in &obs.control_ids {
            per_control.entry(cid.clone()).or_default().push(obs.clone());
        }
        // fallback: substring match on id in title or description
        if obs.control_ids.is_empty() {
            for grp in &catalog.groups {
                for ctl in &grp.controls {
                    if obs.title.contains(&ctl.id) || obs.description.contains(&ctl.id) {
                        per_control
                            .entry(ctl.id.clone())
                            .or_default()
                            .push(obs.clone());
                    }
                }
            }
        }
    }
    let now = "1970-01-01T00:00:00Z".to_string();
    let results = per_control
        .into_iter()
        .map(|(cid, obs)| OscalResult {
            uuid: format!("00000000-0000-0000-0000-{:012x}", hash_str(&cid)),
            title: format!("Assessment of {}", cid),
            description: format!(
                "{} finding(s) linked to control {}",
                obs.len(),
                cid
            ),
            start: now.clone(),
            end: now.clone(),
            reviewed_controls: vec![ReviewedControl { control_id: cid.clone() }],
            observations: obs,
            findings: Vec::new(),
        })
        .collect();
    AssessmentResults {
        uuid: "00000000-0000-0000-0000-000000000001".to_string(),
        metadata: Metadata {
            title: "sangsec recon".to_string(),
            last_modified: now.clone(),
            version: "0.1.0".to_string(),
            oscal_version: "1.1.2".to_string(),
        },
        import_ap: None,
        results,
    }
}

/// `findings_to_poam(ar, catalog)` — given AssessmentResults + a
/// Catalog, build a POA&M where each `not-satisfied` result is one
/// `PoamItem` and each `Observation` that drove it is a related
/// observation. The `satisfied` results are dropped (no POA&M item
/// for compliant controls).
pub fn findings_to_poam(ar: &AssessmentResults, _catalog: &Catalog) -> Poam {
    let now = "1970-01-01T00:00:00Z".to_string();
    let mut items = Vec::new();
    for r in &ar.results {
        if r.observations.is_empty() {
            continue; // satisfied — no POA&M item
        }
        let obs_uuids: Vec<String> = r.observations.iter().map(|o| o.uuid.clone()).collect();
        items.push(PoamItem {
            uuid: format!("00000000-0000-0000-0000-{:012x}", hash_uuid_set(&obs_uuids)),
            title: format!("Remediate {}", r.reviewed_controls.first().map(|c| c.control_id.clone()).unwrap_or_default()),
            description: r.description.clone(),
            status: "open".to_string(),
            observations: obs_uuids.clone(),
            related_observations: obs_uuids,
            due: now.clone(),
            remarks: String::new(),
        });
    }
    let observations: Vec<PoamObservation> = ar
        .results
        .iter()
        .flat_map(|r| r.observations.iter().cloned())
        .map(|o| PoamObservation {
            uuid: o.uuid,
            title: o.title,
            description: o.description,
            collected: o.collected,
            remarks: o.remarks,
        })
        .collect();
    Poam {
        uuid: ar.uuid.clone(),
        metadata: ar.metadata.clone(),
        observations,
        poam_items: items,
    }
}

fn hash_str(s: &str) -> u64 {
    // FNV-1a 64-bit (deterministic; no randomness). Stable across runs so
    // a re-eval produces the same UUIDs.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn hash_uuid_set(parts: &[String]) -> u64 {
    let mut all: Vec<u8> = parts.join("\x1f").into_bytes();
    all.sort();
    hash_str(std::str::from_utf8(&all).unwrap_or(""))
}

// ── Error type ────────────────────────────────────────────────────────

#[derive(Debug)]
pub enum OscalError {
    Io(std::io::Error),
    Parse(String),
    Missing(&'static str),
}

impl std::fmt::Display for OscalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OscalError::Io(e) => write!(f, "io: {e}"),
            OscalError::Parse(e) => write!(f, "parse: {e}"),
            OscalError::Missing(k) => write!(f, "missing required field: {k}"),
        }
    }
}

impl std::error::Error for OscalError {}

impl From<String> for OscalError {
    fn from(e: String) -> Self {
        OscalError::Parse(e)
    }
}

// ── Internal parser helpers ──────────────────────────────────────────

fn parse_metadata(term: Option<&SyntaxTerm>) -> std::result::Result<Metadata, OscalError> {
    let m = term.ok_or(OscalError::Missing("metadata"))?;
    Ok(Metadata {
        title: str_field(m, "title").unwrap_or_default(),
        last_modified: str_field(m, "last-modified").unwrap_or_default(),
        version: str_field(m, "version").unwrap_or_default(),
        oscal_version: str_field(m, "oscal-version").unwrap_or_default(),
    })
}

fn parse_groups(term: Option<&SyntaxTerm>) -> Result<Vec<Group>, OscalError> {
    // OSCAL catalogs are hierarchical: a `group` may have `controls` AND `groups`
    // (sub-groups). Flatten the tree into a single Vec<Group>, preserving
    // sub-group order, with a " > " path in the title for non-leaf groups.
    fn walk(g: &hashtrinity::codec::syntax::SyntaxTerm, prefix: &mut String, out: &mut Vec<Group>) {
        let id = str_field(g, "id").unwrap_or_default();
        let title = str_field(g, "title").unwrap_or_default();
        let controls = parse_controls(arr_field(obj_field(g, "controls")));
        if !id.is_empty() {
            out.push(Group {
                id: if prefix.is_empty() { id.clone() } else { format!("{prefix}.{id}") },
                title: if prefix.is_empty() { title.clone() } else { format!("{prefix} > {title}") },
                controls,
            });
        }
        let saved = if prefix.is_empty() { id.clone() } else { format!("{prefix}.{id}") };
        for sub in arr_field(obj_field(g, "groups")) {
            walk(&sub, &mut saved.clone(), out);
        }
    }
    let groups = match term {
        Some(t) => arr_field(Some(t)),
        None => Vec::new(),
    };
    let mut out = Vec::new();
    let mut prefix = String::new();
    for g in groups {
        walk(&g, &mut prefix, &mut out);
    }
    Ok(out)
}

fn parse_controls(terms: Vec<SyntaxTerm>) -> Vec<OscalControl> {
    let mut out = Vec::new();
    for c in terms {
        let id = str_field(&c, "id").unwrap_or_default();
        let title = str_field(&c, "title").unwrap_or_default();
        let parts = arr_field(obj_field(&c, "parts"))
            .into_iter()
            .filter_map(|p| {
                let name = str_field(&p, "name").unwrap_or_default();
                let prose = str_field(&p, "prose").unwrap_or_default();
                if name.is_empty() && prose.is_empty() {
                    None
                } else {
                    Some(ControlPart { name, prose })
                }
            })
            .collect();
        out.push(OscalControl { id, title, parts });
    }
    out
}

fn parse_results(terms: Vec<SyntaxTerm>) -> Result<Vec<OscalResult>, OscalError> {
    let mut out = Vec::new();
    for r in terms {
        let rc = arr_field(obj_field(&r, "reviewed-controls"))
            .into_iter()
            .filter_map(|rc| {
                let cid = str_field(&rc, "control-id").unwrap_or_default();
                if cid.is_empty() {
                    None
                } else {
                    Some(ReviewedControl { control_id: cid })
                }
            })
            .collect();
        let observations = arr_field(obj_field(&r, "observations"))
            .into_iter()
            .map(parse_observation)
            .collect();
        let findings = arr_field(obj_field(&r, "findings"))
            .into_iter()
            .map(parse_finding)
            .collect();
        out.push(OscalResult {
            uuid: str_field(&r, "uuid").unwrap_or_default(),
            title: str_field(&r, "title").unwrap_or_default(),
            description: str_field(&r, "description").unwrap_or_default(),
            start: str_field(&r, "start").unwrap_or_default(),
            end: str_field(&r, "end").unwrap_or_default(),
            reviewed_controls: rc,
            observations,
            findings,
        });
    }
    Ok(out)
}

fn parse_observation(term: SyntaxTerm) -> Observation {
    let methods = arr_field(obj_field(&term, "methods"))
        .into_iter()
        .filter_map(|m| str_field(&m, "value"))
        .collect();
    let types = arr_field(obj_field(&term, "types"))
        .into_iter()
        .filter_map(|m| str_field(&m, "value"))
        .collect();
    let subjects = arr_field(obj_field(&term, "subjects"))
        .into_iter()
        .map(|s| Subject {
            subject_type: str_field(&s, "type").unwrap_or_default(),
            subject_uuid: str_field(&s, "subject-uuid").unwrap_or_default(),
        })
        .collect();
    let relevant_evidence = arr_field(obj_field(&term, "relevant-evidence"))
        .into_iter()
        .map(|e| RelevantEvidence {
            description: str_field(&e, "description").unwrap_or_default(),
            href: str_field(&e, "href").unwrap_or_default(),
        })
        .collect();
    // sangsec extension: control_ids lives in `props` with name="sangsec-control-ids"
    let control_ids = arr_field(obj_field(&term, "props"))
        .into_iter()
        .filter(|p| str_field(p, "name").as_deref() == Some("sangsec-control-ids"))
        .filter_map(|p| str_field(&p, "value"))
        .collect();
    Observation {
        uuid: str_field(&term, "uuid").unwrap_or_default(),
        title: str_field(&term, "title").unwrap_or_default(),
        description: str_field(&term, "description").unwrap_or_default(),
        methods,
        types,
        subjects,
        relevant_evidence,
        collected: str_field(&term, "collected").unwrap_or_default(),
        expires: str_field(&term, "expires").unwrap_or_default(),
        remarks: str_field(&term, "remarks").unwrap_or_default(),
        control_ids,
    }
}

fn parse_finding(term: SyntaxTerm) -> Finding {
    let target_t = obj_field(&term, "target").unwrap_or(&term);
    Finding {
        uuid: str_field(&term, "uuid").unwrap_or_default(),
        title: str_field(&term, "title").unwrap_or_default(),
        description: str_field(&term, "description").unwrap_or_default(),
        target: Target {
            target_type: str_field(target_t, "type").unwrap_or_default(),
            target_id: str_field(target_t, "target-id").unwrap_or_default(),
        },
        implementation_statement: str_field(&term, "implementation-statement")
            .unwrap_or_default(),
    }
}

fn obj_field<'a>(term: &'a SyntaxTerm, key: &str) -> Option<&'a SyntaxTerm> {
    use hashtrinity::codec::syntax::SyntaxTerm;
    if let SyntaxTerm::Bu(fields) = term {
        for (k, v) in fields {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn arr_field(term: Option<&SyntaxTerm>) -> Vec<SyntaxTerm> {
    use hashtrinity::codec::syntax::SyntaxTerm;
    if let Some(t) = term {
        if let SyntaxTerm::Fourth(items) = t {
            return items.clone();
        }
    }
    Vec::new()
}

fn str_field<'a>(term: &'a SyntaxTerm, key: &str) -> Option<String> {
    use hashtrinity::codec::syntax::{Atom, SyntaxTerm};
    if let SyntaxTerm::Bu(fields) = term {
        for (k, v) in fields {
            if k == key {
                if let SyntaxTerm::B(Atom::Str(s)) = v {
                    return Some(s.clone());
                }
            }
        }
    }
    None
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const NIST_CATALOG: &str = include_str!("../tests/fixtures/oscal/catalog.json");
    const IFA_AR: &str = include_str!("../tests/fixtures/oscal/assessment-results.json");

    fn write_fixture(name: &str, body: &str) -> std::path::PathBuf {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/oscal-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        p
    }

    #[test]
    fn parse_real_nist_catalog() {
        let cat = parse_catalog(NIST_CATALOG).expect("nist catalog parse");
        assert!(!cat.uuid.is_empty());
        assert!(!cat.metadata.title.is_empty());
        assert!(cat.metadata.oscal_version.starts_with("1."));
        assert!(!cat.groups.is_empty());
        // at least one flattened group has controls
        let with_controls: Vec<&Group> = cat.groups.iter().filter(|g| !g.controls.is_empty()).collect();
        assert!(!with_controls.is_empty(), "expected at least one group with controls");
        let c0 = &with_controls[0].controls[0];
        assert!(!c0.id.is_empty());
    }

    #[test]
    fn parse_real_assessment_results() {
        let ar = parse_assessment_results(IFA_AR).expect("assessment-results parse");
        assert!(!ar.uuid.is_empty());
        assert!(!ar.results.is_empty());
        let r0 = &ar.results[0];
        assert!(!r0.observations.is_empty());
    }

    #[test]
    fn oscal_from_tsv_round_trip() {
        let rows = vec![
            ("ZDR-LOG-1".to_string(), "no prompt logging".to_string()),
            ("ZDR-TRN-1".to_string(), "no fine-tune".to_string()),
        ];
        let json = oscal_from_tsv(&rows, "zdr", "Zero Data Retention");
        // Must be parseable back
        let cat = parse_catalog(&json).expect("round-trip parse");
        assert_eq!(cat.groups[0].controls.len(), 2);
        assert_eq!(cat.groups[0].controls[0].id, "ZDR-LOG-1");
    }

    #[test]
    fn link_observations_to_controls_groups_by_id() {
        let obs = vec![Observation {
            uuid: "o-1".into(),
            title: "audit log disabled".into(),
            description: "M365 audit log search is disabled".into(),
            methods: vec!["EXAMINE".into()],
            types: vec!["finding".into()],
            subjects: vec![],
            relevant_evidence: vec![],
            collected: "1970-01-01T00:00:00Z".into(),
            expires: "1970-01-01T00:00:00Z".into(),
            remarks: String::new(),
            control_ids: vec!["SCUBA-M365-AM-1".into()],
        }];
        let cat = Catalog {
            uuid: "c".into(),
            metadata: Metadata {
                title: "t".into(),
                last_modified: "1970-01-01T00:00:00Z".into(),
                version: "0".into(),
                oscal_version: "1.1.2".into(),
            },
            groups: vec![Group {
                id: "g".into(),
                title: "g".into(),
                controls: vec![OscalControl {
                    id: "SCUBA-M365-AM-1".into(),
                    title: "Audit log".into(),
                    parts: vec![],
                }],
            }],
        };
        let ar = link_observations_to_controls(&obs, &cat);
        assert_eq!(ar.results.len(), 1);
        assert_eq!(ar.results[0].reviewed_controls[0].control_id, "SCUBA-M365-AM-1");
        assert_eq!(ar.results[0].observations.len(), 1);
    }

    #[test]
    fn findings_to_poam_creates_items_only_for_observed_results() {
        let ar = AssessmentResults {
            uuid: "ar-1".into(),
            metadata: Metadata {
                title: "t".into(),
                last_modified: "1970-01-01T00:00:00Z".into(),
                version: "0".into(),
                oscal_version: "1.1.2".into(),
            },
            import_ap: None,
            results: vec![
                OscalResult {
                    uuid: "r-1".into(),
                    title: "ok".into(),
                    description: "fine".into(),
                    start: "1970-01-01T00:00:00Z".into(),
                    end: "1970-01-01T00:00:00Z".into(),
                    reviewed_controls: vec![ReviewedControl { control_id: "AC-2".into() }],
                    observations: vec![], // satisfied
                    findings: vec![],
                },
                OscalResult {
                    uuid: "r-2".into(),
                    title: "bad".into(),
                    description: "broken".into(),
                    start: "1970-01-01T00:00:00Z".into(),
                    end: "1970-01-01T00:00:00Z".into(),
                    reviewed_controls: vec![ReviewedControl { control_id: "RA-5".into() }],
                    observations: vec![Observation {
                        uuid: "o-1".into(),
                        title: "vuln".into(),
                        description: "CVE-2024-1234".into(),
                        methods: vec![],
                        types: vec!["finding".into()],
                        subjects: vec![],
                        relevant_evidence: vec![],
                        collected: "1970-01-01T00:00:00Z".into(),
                        expires: "1970-01-01T00:00:00Z".into(),
                        remarks: String::new(),
                        control_ids: vec!["RA-5".into()],
                    }],
                    findings: vec![],
                },
            ],
        };
        let cat = Catalog {
            uuid: "c".into(),
            metadata: Metadata {
                title: "t".into(),
                last_modified: "1970-01-01T00:00:00Z".into(),
                version: "0".into(),
                oscal_version: "1.1.2".into(),
            },
            groups: vec![],
        };
        let poam = findings_to_poam(&ar, &cat);
        // only the r-2 result has observations -> only 1 poam item
        assert_eq!(poam.poam_items.len(), 1);
        assert_eq!(poam.poam_items[0].title, "Remediate RA-5");
    }
}
