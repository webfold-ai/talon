//! Passive evidence linkage for an already supplied local SBOM.
//!
//! A bound receipt demonstrates only that the observed fields came from the exact
//! inventory bytes and row. The normalized key remains an assertion made by the
//! caller; neither its truth, authority, applicability, nor safety is established.
//! No PURL parsing, advisory matching, network access, or host action occurs here.
use crate::sbom_inventory::{parse_sbom_inventory, Inventory};
use crate::sca_advisory::{valid_key, PackageKey};
use std::collections::BTreeMap;

/// An independently obtained caller assertion, not an attestation or trusted identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityAssertion {
    pub input_sha256: String,
    pub source_pointer: String,
    pub observed_reference: Option<String>,
    pub observed_purl: String,
    pub observed_name: String,
    pub observed_group: Option<String>,
    pub observed_version: String,
    pub asserted_key: PackageKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityReceiptError {
    InvalidInventory,
    TooManyAssertions,
    WrongInputDigest,
    UnknownPointer,
    DuplicatePointer,
    MissingOrMismatchedObservation,
    InvalidAssertedKey,
}

/// An exact inventory and its separately retained caller assertions. Rows absent
/// from `assertions` have unknown identity; no safety or applicability is inferred.
/// Output order, rows, and absence semantics are those of the original inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryIdentityReceipt {
    pub inventory: Inventory,
    pub assertions: BTreeMap<String, IdentityAssertion>,
}

/// Reparse the supplied bytes, then validate the digest and every observation
/// before returning a receipt. Missing assertions are legitimate and remain
/// unknown. An incomplete, stale, duplicate or contradictory assertion refuses
/// the entire operation instead of returning partial success.
pub fn bind_inventory_identity(
    input: &[u8],
    assertions: Vec<IdentityAssertion>,
) -> Result<InventoryIdentityReceipt, IdentityReceiptError> {
    let inventory =
        parse_sbom_inventory(input).map_err(|_| IdentityReceiptError::InvalidInventory)?;
    if assertions.len() > inventory.components.len() {
        return Err(IdentityReceiptError::TooManyAssertions);
    }
    let by_pointer: BTreeMap<_, _> = inventory
        .components
        .iter()
        .map(|r| (r.source_pointer.as_str(), r))
        .collect();
    let mut bound = BTreeMap::new();
    for assertion in assertions {
        if assertion.input_sha256 != inventory.input_sha256 {
            return Err(IdentityReceiptError::WrongInputDigest);
        }
        let row = by_pointer
            .get(assertion.source_pointer.as_str())
            .ok_or(IdentityReceiptError::UnknownPointer)?;
        if bound.contains_key(&assertion.source_pointer) {
            return Err(IdentityReceiptError::DuplicatePointer);
        }
        if row.reference != assertion.observed_reference
            || row.name != assertion.observed_name
            || row.group != assertion.observed_group
            || row.version.as_deref() != Some(assertion.observed_version.as_str())
            || !row.purls.contains(&assertion.observed_purl)
        {
            return Err(IdentityReceiptError::MissingOrMismatchedObservation);
        }
        if !valid_key(&assertion.asserted_key) {
            return Err(IdentityReceiptError::InvalidAssertedKey);
        }
        bound.insert(assertion.source_pointer.clone(), assertion);
    }
    Ok(InventoryIdentityReceipt {
        inventory,
        assertions: bound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const INPUT: &[u8] = br#"{
      "bomFormat":"CycloneDX", "specVersion":"1.5", "components":[
       {"type":"library","bom-ref":"one","group":"synthetic","name":"UnitCase","version":"1.0.0","purl":"pkg:cargo/UnitCase@1.0.0"},
       {"type":"library","bom-ref":"two","group":"synthetic","name":"UnitCase","version":"1.0.0","purl":"pkg:cargo/UnitCase@1.0.0"},
       {"type":"library","name":"UnknownVersion","purl":"pkg:cargo/UnknownVersion"},
       {"type":"library","name":"UnknownPurl","version":"1.0.0"}
      ]
    }"#;
    fn claim() -> IdentityAssertion {
        IdentityAssertion {
            input_sha256: parse_sbom_inventory(INPUT).unwrap().input_sha256,
            source_pointer: "/components/0".into(),
            observed_reference: Some("one".into()),
            observed_purl: "pkg:cargo/UnitCase@1.0.0".into(),
            observed_name: "UnitCase".into(),
            observed_group: Some("synthetic".into()),
            observed_version: "1.0.0".into(),
            asserted_key: PackageKey {
                ecosystem: "cargo".into(),
                group: None,
                name: "unitcase".into(),
                distribution: None,
                architecture: None,
            },
        }
    }
    #[test]
    fn exact_linkage_preserves_unasserted_rows_and_separate_caller_claim() {
        let claim = claim();
        let receipt = bind_inventory_identity(INPUT, vec![claim.clone()]).unwrap();
        assert_eq!(receipt.inventory, parse_sbom_inventory(INPUT).unwrap());
        assert_eq!(receipt.assertions.len(), 1);
        assert_eq!(receipt.assertions.get("/components/0"), Some(&claim));
        for i in [1, 2, 3] {
            assert!(!receipt.assertions.contains_key(&format!("/components/{i}")));
        }
        let empty = bind_inventory_identity(INPUT, vec![]).unwrap();
        assert!(empty.assertions.is_empty());
        assert_eq!(empty.inventory, receipt.inventory);
        // Same raw fields in distinct rows do not confer shared identity.
        assert_eq!(
            receipt.inventory.components[0].purls,
            receipt.inventory.components[1].purls
        );
        assert!(receipt.inventory.components[2].version.is_none());
        assert!(receipt.inventory.components[3].purls.is_empty());
    }
    #[test]
    fn modified_bytes_and_wrong_row_do_not_bind() {
        let mut other = INPUT.to_vec();
        other.push(b' ');
        assert_eq!(
            bind_inventory_identity(&other, vec![claim()]),
            Err(IdentityReceiptError::WrongInputDigest)
        );
        let mut c = claim();
        c.source_pointer = "/components/1".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::MissingOrMismatchedObservation)
        );
        let mut c = claim();
        c.source_pointer = "/components/99".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::UnknownPointer)
        );
    }
    #[test]
    fn mismatched_raw_fields_and_missing_observations_refuse() {
        let mut c = claim();
        c.observed_name = "unitcase".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::MissingOrMismatchedObservation)
        );
        let mut c = claim();
        c.observed_group = None;
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::MissingOrMismatchedObservation)
        );
        let mut c = claim();
        c.observed_purl = "pkg:cargo/unitcase@1.0.0".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::MissingOrMismatchedObservation)
        );
        let mut c = claim();
        c.observed_version = "1.0".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::MissingOrMismatchedObservation)
        );
        let mut c = claim();
        c.source_pointer = "/components/2".into();
        c.observed_reference = None;
        c.observed_name = "UnknownVersion".into();
        c.observed_group = None;
        c.observed_purl = "pkg:cargo/UnknownVersion".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::MissingOrMismatchedObservation)
        );
        let mut c = claim();
        c.source_pointer = "/components/3".into();
        c.observed_reference = None;
        c.observed_name = "UnknownPurl".into();
        c.observed_group = None;
        c.observed_purl = "".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c]),
            Err(IdentityReceiptError::MissingOrMismatchedObservation)
        );
    }
    #[test]
    fn duplicate_or_conflicting_claims_and_invalid_lexical_key_refuse_whole_receipt() {
        let c = claim();
        let mut other = c.clone();
        other.asserted_key.name = "different".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c.clone(), other]),
            Err(IdentityReceiptError::DuplicatePointer)
        );
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c.clone(), c.clone()]),
            Err(IdentityReceiptError::DuplicatePointer)
        );
        let mut bad = c.clone();
        bad.asserted_key.name = "\n".into();
        assert_eq!(
            bind_inventory_identity(INPUT, vec![bad]),
            Err(IdentityReceiptError::InvalidAssertedKey)
        );
        assert_eq!(
            bind_inventory_identity(INPUT, vec![c; 5]),
            Err(IdentityReceiptError::TooManyAssertions)
        );
        assert_eq!(
            bind_inventory_identity(b"{}", vec![]),
            Err(IdentityReceiptError::InvalidInventory)
        );
    }
}
