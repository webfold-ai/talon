//! Passive advisory review of caller-supplied local inventory evidence, using Talon's SCA keyspace
//! join. No target discovery, network access, database download, filesystem reads, or enforcement.
//! An exact scoped identity is REQUIRED; raw names, CPE guesses and unparsed PURLs confer no match.
//! No match is ever a certificate of safety or absence of vulnerabilities. See the source handoff.
use std::collections::{BTreeMap, BTreeSet};

const MAX_COMPONENTS: usize = 100_000;
const MAX_RECORDS: usize = 200_000;
const MAX_COMPARISONS: usize = 100_000;
const MAX_REPORT_TEXT_BYTES: usize = 32 * 1024 * 1024;
const MAX_TEXT_BYTES: usize = 2048;

/// Already-normalized identity from a trusted local inventory/advisory adapter. Each qualifier
/// must agree byte-for-byte. None is explicit not-applicable, NOT an advisory wildcard.
/// Callers unable to establish applicable qualifiers must supply no identity, not guessed values.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageKey {
    pub ecosystem: String,
    pub group: Option<String>,
    pub name: String,
    pub distribution: Option<(String, String)>,
    pub architecture: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Component {
    pub source_pointer: String,
    pub reference: Option<String>,
    pub identity: Option<PackageKey>,
    pub version: Option<String>,
}

/// Normalized constraints only. Exact versions compare opaque bytes, not a fuzzy name/version.
/// The interval is a stable SemVer release interval [introduced, fixed_exclusive). Prerelease,
/// build metadata, distro, packaging-specific comparisons, and unknown forms are unsupported.
/// An importer must preserve unsupported source constraints rather than approximating them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionRule {
    Exact(String),
    StableSemverInterval { introduced: Option<String>, fixed_exclusive: Option<String> },
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Affected,
    Unaffected,
    Unknown,
}

/// Advisory record provided by caller; no severity/EPSS/exploitability rank or attack detail.
/// Namespace + id names the advisory; record_ref identifies the actual source row.
/// Source fix data is informational and never used as evidence that a fix is installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advisory {
    pub identity: PackageKey,
    pub namespace: String,
    pub advisory_id: String,
    pub record_ref: String,
    pub rule: VersionRule,
    pub disposition: Disposition,
    pub fixed_versions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub source: String,
    /// Caller-supplied revision or immutable digest. This function does not authenticate it.
    pub revision: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    MatchedAffectedRecord,
    MatchedUnaffectedRecord,
    OutsideDeclaredConstraint,
    UnknownConstraint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coverage {
    /// Component couldn't be normalized or version wasn't available.
    UnknownIdentityOrVersion,
    /// No exact scope appeared in supplied records; says nothing about actual safety.
    NoApplicableRecords,
    /// At least one matching record explicitly asserted affected.
    AffectedRecordPresent,
    /// No affected record matched; one or more applicable records could not be interpreted.
    UnknownConstraint,
    /// All supplied applicable records evaluated without an affected match. Not an all-clear.
    NoAffectedMatchInSuppliedRecords,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordReview {
    pub namespace: String,
    pub advisory_id: String,
    pub record_ref: String,
    pub outcome: Outcome,
    pub fixed_versions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentReview {
    pub source_pointer: String,
    pub reference: Option<String>,
    pub identity: Option<PackageKey>,
    pub version: Option<String>,
    pub coverage: Coverage,
    /// Positive and contradictory/uninterpreted source records remain visible independently.
    pub records: Vec<RecordReview>,
    pub conflicting_records: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    pub snapshot: Snapshot,
    pub components: Vec<ComponentReview>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewError {
    InvalidSnapshot,
    InvalidComponentPointer,
    DuplicateComponentPointer,
    InvalidAdvisoryRecord,
    DuplicateAdvisoryRecord,
    BudgetExceeded,
}

fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT_BYTES && !s.chars().any(char::is_control)
}
fn optional(s: &Option<String>) -> bool { s.as_deref().map_or(true, valid) }
pub(crate) fn valid_key(key: &PackageKey) -> bool {
    valid(&key.ecosystem) && valid(&key.name) && optional(&key.group) &&
        optional(&key.architecture) &&
        key.distribution.as_ref().map_or(true, |(kind, version)| valid(kind) && valid(version))
}
fn stable_semver(s: &str) -> Option<(u64, u64, u64)> {
    if s.len() > 64 { return None; }
    fn part(p: &str) -> Option<u64> {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
            None
        } else { p.parse().ok() }
    }
    let mut p = s.split('.');
    let v = (part(p.next()?)?, part(p.next()?)?, part(p.next()?)?);
    p.next().is_none().then_some(v)
}
fn applies(rule: &VersionRule, key: &PackageKey, version: &str) -> Option<bool> {
    match rule {
        VersionRule::Exact(expected) if valid(expected) => Some(expected == version),
        VersionRule::StableSemverInterval { introduced, fixed_exclusive } => {
            // An explicit format subset, not a claim of package-manager range parity.
            // OS packages, Maven, PyPI, etc require their own comparison semantics.
            if !matches!(key.ecosystem.as_str(), "cargo" | "npm") ||
                key.distribution.is_some() || (introduced.is_none() && fixed_exclusive.is_none()) {
                return None;
            }
            let v = stable_semver(version)?;
            let lo = match introduced { Some(s) => Some(stable_semver(s)?), None => None };
            let hi = match fixed_exclusive { Some(s) => Some(stable_semver(s)?), None => None };
            if matches!((lo, hi), (Some(a), Some(b)) if a >= b) { return None; }
            Some(lo.map_or(true, |n| v >= n) && hi.map_or(true, |n| v < n))
        }
        _ => None,
    }
}
fn outcome(record: &Advisory, version: &str) -> Outcome {
    match (applies(&record.rule, &record.identity, version), record.disposition) {
        (Some(false), _) => Outcome::OutsideDeclaredConstraint,
        (Some(true), Disposition::Affected) => Outcome::MatchedAffectedRecord,
        (Some(true), Disposition::Unaffected) => Outcome::MatchedUnaffectedRecord,
        _ => Outcome::UnknownConstraint,
    }
}

/// Typed extension of the legacy SCA complete-key join. Compile no external data, access no live
/// system and perform no action on a host. Bounds prevent silent partial reports.
pub fn review_sbom(
    components: &[Component],
    advisory_records: &[Advisory],
    snapshot: Snapshot,
) -> Result<Review, ReviewError> {
    if !valid(&snapshot.source) || !valid(&snapshot.revision) { return Err(ReviewError::InvalidSnapshot); }
    if components.len() > MAX_COMPONENTS || advisory_records.len() > MAX_RECORDS {
        return Err(ReviewError::BudgetExceeded);
    }
    let mut by_key: BTreeMap<&PackageKey, Vec<&Advisory>> = BTreeMap::new();
    let mut record_ids = BTreeSet::new();
    for a in advisory_records {
        if !valid_key(&a.identity) || !valid(&a.namespace) || !valid(&a.advisory_id) ||
            !valid(&a.record_ref) || a.fixed_versions.len() > 64 || !a.fixed_versions.iter().all(|s| valid(s)) {
            return Err(ReviewError::InvalidAdvisoryRecord);
        }
        if !record_ids.insert((&a.namespace, &a.record_ref)) {
            return Err(ReviewError::DuplicateAdvisoryRecord);
        }
        by_key.entry(&a.identity).or_default().push(a);
    }
    for records in by_key.values_mut() {
        records.sort_by(|a,b| (&a.namespace, &a.advisory_id, &a.record_ref).cmp(&(&b.namespace, &b.advisory_id, &b.record_ref)));
    }
    // Budget the projected receipt BEFORE cloning any advisory output. A large input must either
    // fit the ordinary bounds or fail as a whole, not allocate a partial report.
    let mut pointers = BTreeSet::new();
    let mut comparisons = 0usize;
    let mut text_bytes = 0usize;
    for c in components {
        let add = |total: &mut usize, n| -> Result<(), ReviewError> {
            *total = total.checked_add(n).ok_or(ReviewError::BudgetExceeded)?;
            if *total > MAX_REPORT_TEXT_BYTES { return Err(ReviewError::BudgetExceeded); }
            Ok(())
        };
        if !valid(&c.source_pointer) || !optional(&c.reference) {
            return Err(ReviewError::InvalidComponentPointer);
        }
        if !pointers.insert(c.source_pointer.as_str()) {
            return Err(ReviewError::DuplicateComponentPointer);
        }
        add(&mut text_bytes, c.source_pointer.len())?;
        add(&mut text_bytes, c.reference.as_ref().map_or(0, String::len))?;
        if let Some(key) = c.identity.as_ref().filter(|k| valid_key(k)) {
            add(&mut text_bytes, key.ecosystem.len()+key.name.len()+
                key.group.as_ref().map_or(0,String::len)+key.architecture.as_ref().map_or(0,String::len)+
                key.distribution.as_ref().map_or(0,|(a,b)|a.len()+b.len()))?;
            if let Some(version)=c.version.as_ref().filter(|v| valid(v)) {
                add(&mut text_bytes, version.len())?;
                if let Some(rows)=by_key.get(key) {
                    comparisons=comparisons.checked_add(rows.len()).ok_or(ReviewError::BudgetExceeded)?;
                    if comparisons > MAX_COMPARISONS { return Err(ReviewError::BudgetExceeded); }
                    for row in rows {
                        add(&mut text_bytes, row.namespace.len()+row.advisory_id.len()+row.record_ref.len())?;
                        for fixed in &row.fixed_versions { add(&mut text_bytes, fixed.len())?; }
                    }
                }
            }
        } else if let Some(version)=c.version.as_ref().filter(|v| valid(v)) {
            add(&mut text_bytes,version.len())?;
        }
    }
    let mut out = Vec::with_capacity(components.len());
    for c in components {
        let mut result = ComponentReview {
            source_pointer: c.source_pointer.clone(), reference: c.reference.clone(),
            identity: c.identity.as_ref().filter(|k| valid_key(k)).cloned(),
            version: c.version.as_ref().filter(|v| valid(v)).cloned(),
            coverage: Coverage::UnknownIdentityOrVersion, records: Vec::new(), conflicting_records: false,
        };
        if let (Some(key), Some(version)) = (&result.identity, &result.version) {
            result.coverage = Coverage::NoApplicableRecords;
            if let Some(rows) = by_key.get(key) {
                let mut affected = BTreeSet::new();
                let mut unaffected = BTreeSet::new();
                let mut unknown = false;
                for row in rows {
                    let value = outcome(row, version);
                    match value {
                        Outcome::MatchedAffectedRecord => { affected.insert((&row.namespace, &row.advisory_id)); }
                        Outcome::MatchedUnaffectedRecord => { unaffected.insert((&row.namespace, &row.advisory_id)); }
                        Outcome::UnknownConstraint => { unknown = true; }
                        Outcome::OutsideDeclaredConstraint => {}
                    }
                    result.records.push(RecordReview {
                        namespace: row.namespace.clone(), advisory_id: row.advisory_id.clone(),
                        record_ref: row.record_ref.clone(), outcome: value, fixed_versions: row.fixed_versions.clone(),
                    });
                }
                // Conflicting source declarations never suppress a positive provider assertion.
                result.conflicting_records = !affected.is_disjoint(&unaffected);
                result.coverage = if !affected.is_empty() { Coverage::AffectedRecordPresent }
                    else if unknown { Coverage::UnknownConstraint }
                    else { Coverage::NoAffectedMatchInSuppliedRecords };
            }
        }
        out.push(result);
    }
    Ok(Review { snapshot, components: out })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(ecosystem: &str, name: &str) -> PackageKey {
        PackageKey { ecosystem: ecosystem.into(), group: None, name: name.into(), distribution: None, architecture: None }
    }
    fn comp(i: &str, identity: Option<PackageKey>, v: Option<&str>) -> Component {
        Component { source_pointer: i.into(), reference: None, identity, version: v.map(str::to_owned) }
    }
    fn rec(k: &PackageKey, id: &str, row: &str, rule: VersionRule, d: Disposition) -> Advisory {
        Advisory { identity:k.clone(), namespace:"synthetic-policy".into(), advisory_id:id.into(), record_ref:row.into(), rule, disposition:d, fixed_versions:vec![] }
    }
    fn exact(v: &str) -> VersionRule { VersionRule::Exact(v.into()) }
    fn snap() -> Snapshot { Snapshot { source:"synthetic-local".into(),revision:"fixture-1".into() } }
    fn range(lo: &str, hi: &str) -> VersionRule {
        VersionRule::StableSemverInterval { introduced:Some(lo.into()), fixed_exclusive:Some(hi.into()) }
    }
    #[test]
    fn exact_join_preserves_multiple_records_and_never_guesses_package_identity() {
        let k=key("cargo","unit-fixture");
        let rows=[rec(&k,"A","r1",exact("1.2.3"),Disposition::Affected),
            rec(&k,"B","r2",exact("1.2.3"),Disposition::Affected)];
        let mut group=k.clone(); group.group=Some("different".into());
        let mut arch=k.clone();arch.architecture=Some("other".into());
        let c=[comp("/0",Some(k.clone()),Some("1.2.3")),comp("/1",Some(key("npm","unit-fixture")),Some("1.2.3")),
            comp("/2",Some(group),Some("1.2.3")),comp("/3",None,Some("1.2.3")),comp("/4",Some(k.clone()),None),
            comp("/5",Some(key("cargo","Unit-Fixture")),Some("1.2.3")),comp("/6",Some(arch),Some("1.2.3"))];
        let r=review_sbom(&c,&rows,snap()).unwrap();
        assert_eq!(r.components[0].coverage,Coverage::AffectedRecordPresent);
        assert_eq!(r.components[0].records.len(),2);
        for i in [1,2,5,6] { assert_eq!(r.components[i].coverage,Coverage::NoApplicableRecords); }
        for i in [3,4] { assert_eq!(r.components[i].coverage,Coverage::UnknownIdentityOrVersion); }
    }
    #[test]
    fn strict_release_interval_boundary_and_unsupported_forms_are_explicit() {
        let k=key("cargo","unit-fixture");
        let rows=[rec(&k,"A","r",range("1.2.0","2.0.0"),Disposition::Affected)];
        for (v,cov) in [("1.1.9",Coverage::NoAffectedMatchInSuppliedRecords),("1.2.0",Coverage::AffectedRecordPresent),
            ("1.10.0",Coverage::AffectedRecordPresent),("2.0.0",Coverage::NoAffectedMatchInSuppliedRecords),
            ("1.2.0-beta.1",Coverage::UnknownConstraint),("1.2.0+meta",Coverage::UnknownConstraint),
            ("01.2.0",Coverage::UnknownConstraint),("1.2",Coverage::UnknownConstraint),
            ("18446744073709551616.2.0",Coverage::UnknownConstraint)] {
            assert_eq!(review_sbom(&[comp("/0",Some(k.clone()),Some(v))],&rows,snap()).unwrap().components[0].coverage,cov);
        }
        let deb=key("deb","unit-fixture");
        let rows=[rec(&deb,"A","r",range("1.0.0","2.0.0"),Disposition::Affected)];
        assert_eq!(review_sbom(&[comp("/0",Some(deb),Some("1.5.0"))],&rows,snap()).unwrap().components[0].coverage,Coverage::UnknownConstraint);
    }
    #[test]
    fn disagreement_and_unknown_are_not_silently_suppressed() {
        let k=key("npm","unit-fixture");
        let rows=[rec(&k,"A","r1",exact("1"),Disposition::Affected),
            rec(&k,"A","r2",exact("1"),Disposition::Unaffected),
            rec(&k,"B","r3",VersionRule::Unsupported,Disposition::Affected)];
        let c=[comp("/0",Some(k),Some("1"))];
        let a=review_sbom(&c,&rows,snap()).unwrap();
        assert_eq!(a.components[0].coverage,Coverage::AffectedRecordPresent);
        assert!(a.components[0].conflicting_records);
        assert_eq!(a.components[0].records[2].outcome,Outcome::UnknownConstraint);
        let mut reversed=rows.to_vec();reversed.reverse();
        assert_eq!(review_sbom(&c,&reversed,snap()).unwrap(),a);
    }
    #[test]
    fn malformed_intervals_duplicate_inputs_and_budget_are_not_partial_success() {
        let k=key("cargo","unit-fixture");let c=comp("/0",Some(k.clone()),Some("1.0.0"));
        let malformed=rec(&k,"A","r",range("2.0.0","1.0.0"),Disposition::Affected);
        assert_eq!(review_sbom(&[c.clone()],&[malformed.clone()],snap()).unwrap().components[0].coverage,Coverage::UnknownConstraint);
        assert_eq!(review_sbom(&[c.clone(),c.clone()],&[],snap()),Err(ReviewError::DuplicateComponentPointer));
        assert_eq!(review_sbom(&[c.clone()],&[malformed.clone(),malformed],snap()),Err(ReviewError::DuplicateAdvisoryRecord));
        let rows=(0..101).map(|n|rec(&k,"A",&format!("r{n}"),exact("1"),Disposition::Affected)).collect::<Vec<_>>();
        let many=(0..1000).map(|n|comp(&format!("/{n}"),Some(k.clone()),Some("1"))).collect::<Vec<_>>();
        assert_eq!(review_sbom(&many,&rows,snap()),Err(ReviewError::BudgetExceeded));
    }
}
