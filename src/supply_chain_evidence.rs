//! Evidence admission for cloud supply-chain review. No scanning, network,
//! enforcement, remediation or certification. A trusted caller supplies
//! artifact identity, tenant scope and verification receipts; authentication
//! and signature verification remain outside this pure library.
use crate::sbom_inventory::{parse_sbom_inventory, Inventory};
use anyhow::{bail, Result};
use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Scope {
    pub tenant: String,
    pub project: String,
    pub environment: String,
    pub artifact_sha256: String,
}

/// A digest identifies exact bytes, not the trustworthiness of their author.
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn identifier(s: &str) -> bool {
    !s.is_empty() && s.trim() == s && s.len() <= 256 && !s.chars().any(char::is_control)
}
impl Scope {
    fn valid(&self) -> bool {
        identifier(&self.tenant)
            && identifier(&self.project)
            && identifier(&self.environment)
            && digest(&self.artifact_sha256)
    }
}

/// An admitted locally parsed inventory; never claims exhaustive inventory.
#[derive(Clone, Debug, Serialize)]
pub struct BoundInventory {
    scope: Scope,
    sbom: Inventory,
    recorded_at: u64,
}
impl BoundInventory {
    pub fn read(scope: Scope, exact_sbom_bytes: &[u8], recorded_at: u64) -> Result<Self> {
        if !scope.valid() {
            bail!("invalid supplied inventory scope")
        }
        Ok(Self {
            scope,
            sbom: parse_sbom_inventory(exact_sbom_bytes)?,
            recorded_at,
        })
    }
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    pub fn inventory(&self) -> &Inventory {
        &self.sbom
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SignatureReceipt {
    pub scope: Scope,
    pub sbom_sha256: String,
    pub evidence_sha256: String,
    pub verification_policy: String,
    pub verified_at: u64,
}

/// The adapter must check the actual signature, certificate/trust policy,
/// statement subject and claimed scope. A signed document's self-asserted
/// success boolean is not a verification receipt. No default verifier exists.
pub trait SignatureVerifier {
    fn verified_receipt(&self, signed_evidence: &[u8]) -> Result<SignatureReceipt>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ScanReceipt {
    pub scope: Scope,
    pub sbom_sha256: String,
    pub report_sha256: String,
    pub source_snapshot_sha256: String,
    pub observed_at: u64,
    pub snapshot_at: u64,
    pub assessed: u32,
    pub unknown: u32,
    pub findings: u32,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RemediationReceipt {
    pub scope: Scope,
    pub review_id: String,
    pub report_sha256: String,
    pub recorded_at: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Status {
    Missing,
    Recorded,
    Partial,
    Stale,
    Invalid,
    Foreign,
    Unverified,
}
#[derive(Clone, Debug, Serialize)]
pub struct Assessment {
    pub inventory: Status,
    pub attestation: Status,
    pub advisory_review: Status,
    pub remediation_record: Status,
    pub component_count: usize,
    pub declared_subjects: usize,
    pub components_without_version: usize,
    pub components_without_reference: usize,
    pub components_without_license: usize,
    pub reported_findings: Option<u32>,
    pub assessed: Option<u32>,
    pub unknown: Option<u32>,
    /// A valid recording is not a security all-clear or a compliance certificate.
    pub certification: &'static str,
}
fn fresh(when: u64, now: u64, max_age: u64) -> Status {
    if when > now {
        Status::Invalid
    } else if now - when > max_age {
        Status::Stale
    } else {
        Status::Recorded
    }
}

/// All arguments must come from the authenticated tenant's local evidence
/// store. A foreign inventory is rejected without exposing its contents.
/// The advisory receipt is an already-produced internal summary, not a new
/// scan or an independent proof that all relevant components were reviewed.
pub fn assess(
    expected: &Scope,
    inventory: &BoundInventory,
    now: u64,
    max_age: u64,
    signed: Option<(&dyn SignatureVerifier, &[u8], &str)>,
    scan: Option<&ScanReceipt>,
    remediation: Option<&RemediationReceipt>,
) -> Result<Assessment> {
    if !expected.valid() || max_age == 0 {
        bail!("invalid review policy")
    }
    if expected != &inventory.scope {
        bail!("inventory outside requested scope")
    }
    let sbom = &inventory.sbom;
    let components = sbom
        .components
        .iter()
        .filter(|c| !c.is_subject)
        .collect::<Vec<_>>();
    let no_version = components.iter().filter(|c| c.version.is_none()).count();
    let no_reference = components.iter().filter(|c| c.reference.is_none()).count();
    let no_license = components
        .iter()
        .filter(|c| {
            c.licenses.is_empty()
                || c.licenses
                    .iter()
                    .all(|l| matches!(l.value.as_str(), "NOASSERTION" | "NONE"))
        })
        .count();
    let subjects = sbom.components.iter().filter(|c| c.is_subject).count();
    let inventory_status = match fresh(inventory.recorded_at, now, max_age) {
        Status::Recorded
            if components.is_empty()
                || subjects == 0
                || no_version != 0
                || no_reference != 0
                || no_license != 0 =>
        {
            Status::Partial
        }
        x => x,
    };
    let attestation = match signed {
        None => Status::Missing,
        Some((_, bytes, policy))
            if bytes.is_empty() || bytes.len() > 4_000_000 || !identifier(policy) =>
        {
            Status::Invalid
        }
        Some((verifier, bytes, policy)) => match verifier.verified_receipt(bytes) {
            Err(_) => Status::Unverified,
            Ok(r) if r.scope != *expected => Status::Foreign,
            Ok(r)
                if r.sbom_sha256 != sbom.input_sha256
                    || r.evidence_sha256 != hex::encode(apeiron::crypto::sha256::sha256(bytes))
                    || r.verification_policy != policy =>
            {
                Status::Invalid
            }
            Ok(r) => fresh(r.verified_at, now, max_age),
        },
    };
    let mut counts = (None, None, None);
    let advisory_review = match scan {
        None => Status::Missing,
        Some(r) if r.scope != *expected => Status::Foreign,
        Some(r)
            if r.sbom_sha256 != sbom.input_sha256
                || !digest(&r.report_sha256)
                || !digest(&r.source_snapshot_sha256)
                || r.snapshot_at > r.observed_at
                || r.observed_at < inventory.recorded_at
                || r.assessed
                    .checked_add(r.unknown)
                    .is_none_or(|n| n as usize != components.len()) =>
        {
            Status::Invalid
        }
        Some(r) => {
            let status = fresh(r.observed_at, now, max_age);
            let source = fresh(r.snapshot_at, now, max_age);
            if status == Status::Invalid || source == Status::Invalid {
                Status::Invalid
            } else if status == Status::Stale || source == Status::Stale {
                Status::Stale
            } else {
                counts = (Some(r.findings), Some(r.assessed), Some(r.unknown));
                if r.unknown != 0 || components.is_empty() || inventory_status != Status::Recorded {
                    Status::Partial
                } else {
                    Status::Recorded
                }
            }
        }
    };
    // Remediation is a record of review on this exact artifact/report only.
    // A replacement artifact requires a separate inventory and verification.
    let remediation_record = match remediation {
        None => Status::Missing,
        Some(r) if r.scope != *expected => Status::Foreign,
        Some(r) if !identifier(&r.review_id) || !digest(&r.report_sha256) => Status::Invalid,
        Some(r) => match scan {
            Some(s)
                if matches!(advisory_review, Status::Recorded | Status::Partial)
                    && s.report_sha256 == r.report_sha256
                    && r.recorded_at >= s.observed_at =>
            {
                fresh(r.recorded_at, now, max_age)
            }
            _ => Status::Unverified,
        },
    };
    Ok(Assessment {
        inventory: inventory_status,
        attestation,
        advisory_review,
        remediation_record,
        component_count: components.len(),
        declared_subjects: subjects,
        components_without_version: no_version,
        components_without_reference: no_reference,
        components_without_license: no_license,
        reported_findings: counts.0,
        assessed: counts.1,
        unknown: counts.2,
        certification: "not_assessed",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const SBOM: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"example","bom-ref":"subject"}},"components":[{"type":"library","name":"example-lib","version":"1.0","bom-ref":"component","licenses":[{"license":{"id":"MIT"}}]}]}"#;
    fn scope() -> Scope {
        Scope {
            tenant: "org-a".into(),
            project: "p".into(),
            environment: "test".into(),
            artifact_sha256: "a".repeat(64),
        }
    }
    fn inventory() -> BoundInventory {
        BoundInventory::read(scope(), SBOM, 100).unwrap()
    }
    fn scan(i: &BoundInventory) -> ScanReceipt {
        ScanReceipt {
            scope: scope(),
            sbom_sha256: i.inventory().input_sha256.clone(),
            report_sha256: "b".repeat(64),
            source_snapshot_sha256: "c".repeat(64),
            observed_at: 110,
            snapshot_at: 105,
            assessed: 1,
            unknown: 0,
            findings: 0,
        }
    }
    struct FixtureVerifier(SignatureReceipt);
    impl SignatureVerifier for FixtureVerifier {
        fn verified_receipt(&self, _: &[u8]) -> Result<SignatureReceipt> {
            Ok(self.0.clone())
        }
    }
    struct RefusingVerifier;
    impl SignatureVerifier for RefusingVerifier {
        fn verified_receipt(&self, _: &[u8]) -> Result<SignatureReceipt> {
            bail!("synthetic verification refusal")
        }
    }
    fn verifier(i: &BoundInventory) -> FixtureVerifier {
        FixtureVerifier(SignatureReceipt {
            scope: scope(),
            sbom_sha256: i.inventory().input_sha256.clone(),
            evidence_sha256: hex::encode(apeiron::crypto::sha256::sha256(b"synthetic attestation")),
            verification_policy: "fixture-policy".into(),
            verified_at: 111,
        })
    }
    #[test]
    fn exact_scope_and_recording_are_not_certification() {
        let i = inventory();
        let s = scan(&i);
        let v = verifier(&i);
        let r = assess(
            &scope(),
            &i,
            120,
            30,
            Some((&v, b"synthetic attestation", "fixture-policy")),
            Some(&s),
            None,
        )
        .unwrap();
        assert_eq!(r.inventory, Status::Recorded);
        assert_eq!(r.attestation, Status::Recorded);
        assert_eq!(r.advisory_review, Status::Recorded);
        assert_eq!(r.reported_findings, Some(0));
        assert_eq!(r.remediation_record, Status::Missing);
        assert_eq!(r.certification, "not_assessed");
    }
    #[test]
    fn scope_is_exact_and_foreign_counts_not_exposed() {
        let i = inventory();
        let mut foreign = scope();
        foreign.tenant = "org-b".into();
        assert!(assess(&foreign, &i, 120, 30, None, None, None).is_err());
        let mut s = scan(&i);
        s.scope = foreign;
        let r = assess(&scope(), &i, 120, 30, None, Some(&s), None).unwrap();
        assert_eq!(r.advisory_review, Status::Foreign);
        assert_eq!(r.reported_findings, None);
    }
    #[test]
    fn no_assertion_and_missing_components_are_partial_not_clear() {
        let input=br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"example","packages":[{"name":"missing-id-version","licenseDeclared":"NOASSERTION"}]}"#;
        let i = BoundInventory::read(scope(), input, 100).unwrap();
        let mut s = scan(&i);
        s.assessed = 0;
        s.unknown = 1;
        let r = assess(&scope(), &i, 120, 30, None, Some(&s), None).unwrap();
        assert_eq!(r.inventory, Status::Partial);
        assert_eq!(r.advisory_review, Status::Partial);
        assert_eq!(r.components_without_license, 1);
        assert_eq!(r.components_without_reference, 1);
        assert_eq!(r.components_without_version, 1);
        assert_eq!(r.unknown, Some(1));
    }
    #[test]
    fn verification_failure_or_digest_mismatch_remains_unverified() {
        let i = inventory();
        let mut v = verifier(&i);
        let r = assess(
            &scope(),
            &i,
            120,
            30,
            Some((&RefusingVerifier, b"synthetic", "fixture-policy")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(r.attestation, Status::Unverified);
        let r = assess(
            &scope(),
            &i,
            120,
            30,
            Some((&v, b"different bytes", "fixture-policy")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(r.attestation, Status::Invalid);
        let wrong_policy = assess(
            &scope(),
            &i,
            120,
            30,
            Some((&v, b"synthetic attestation", "other-policy")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(wrong_policy.attestation, Status::Invalid);
        v.0.scope.environment = "prod".into();
        let r = assess(
            &scope(),
            &i,
            120,
            30,
            Some((&v, b"synthetic attestation", "fixture-policy")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(r.attestation, Status::Foreign);
    }
    #[test]
    fn stale_future_and_count_mismatch_do_not_report_findings() {
        let i = inventory();
        let mut s = scan(&i);
        for (time, n, status) in [
            (60, 1, Status::Stale),
            (130, 1, Status::Invalid),
            (110, 2, Status::Invalid),
        ] {
            s.snapshot_at = time;
            s.assessed = n;
            let r = assess(&scope(), &i, 120, 30, None, Some(&s), None).unwrap();
            assert_eq!(r.advisory_review, status);
            assert_eq!(r.reported_findings, None);
        }
    }
    #[test]
    fn remediation_record_is_bound_to_review_not_automatic_closure() {
        let i = inventory();
        let mut s = scan(&i);
        s.findings = 3;
        let mut m = RemediationReceipt {
            scope: scope(),
            review_id: "review-123".into(),
            report_sha256: s.report_sha256.clone(),
            recorded_at: 112,
        };
        let r = assess(&scope(), &i, 120, 30, None, Some(&s), Some(&m)).unwrap();
        assert_eq!(r.remediation_record, Status::Recorded);
        assert_eq!(r.reported_findings, Some(3));
        m.report_sha256 = "d".repeat(64);
        let r = assess(&scope(), &i, 120, 30, None, Some(&s), Some(&m)).unwrap();
        assert_eq!(r.remediation_record, Status::Unverified);
    }
    #[test]
    fn parser_rejects_duplicate_component_identity_and_retains_source_pointer() {
        let input=br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","bom-ref":"dup"},{"type":"library","name":"b","bom-ref":"dup"}]}"#;
        assert!(BoundInventory::read(scope(), input, 100).is_err());
        let ambiguous = br#"{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6"}"#;
        assert!(BoundInventory::read(scope(), ambiguous, 100).is_err());
        assert_eq!(
            inventory().inventory().components[1].source_pointer,
            "/components/0"
        );
    }
}
