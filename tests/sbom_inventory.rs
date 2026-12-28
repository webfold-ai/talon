use talon::sbom_inventory::{parse_sbom_inventory, MAX_SBOM_BYTES};
const NESTED: &[u8] = include_bytes!("fixtures/sbom/trivy-nested-packages.json");
const LICENSES: &[u8] = include_bytes!("fixtures/sbom/trivy-license-cyclonedx.json");
const SPDX: &[u8] = include_bytes!("fixtures/sbom/trivy-no-relationship.spdx.json");
const EMPTY: &[u8] = include_bytes!("fixtures/sbom/trivy-empty.spdx.json");

#[test]
fn actual_trivy_cyclonedx_fixture_preserves_metadata_subject_and_distinct_rows() {
    let inv = parse_sbom_inventory(NESTED).unwrap();
    assert_eq!(inv.format, "cyclonedx_json");
    assert_eq!(inv.spec_version, "1.6");
    assert_eq!(inv.components.len(), 7);
    assert!(inv.components[0].is_subject);
    assert_eq!(inv.components[0].source_pointer, "/metadata/component");
    let component = inv.components.iter().find(|c| c.name == "github.com/aquasecurity/go-pep440-version").unwrap();
    assert_eq!(component.version.as_deref(), Some("v0.0.0-20210121094942-22b2f8951d46"));
    assert_eq!(component.purls, vec!["pkg:golang/github.com/aquasecurity/go-pep440-version@v0.0.0-20210121094942-22b2f8951d46"]);
    assert!(component.trivy_properties.iter().any(|p| p.name == "aquasecurity:trivy:PkgID"));
    assert_eq!(parse_sbom_inventory(NESTED).unwrap(), inv);
    assert_eq!(inv.input_sha256, "004009e5dce5b0cdf869de87e9712fc85ede363c1efa52070105f25e2d955353");
}

#[test]
fn actual_trivy_license_fixture_preserves_display_name_not_invented_spdx_id() {
    let inv = parse_sbom_inventory(LICENSES).unwrap();
    let component = inv.components.iter().find(|c| c.name == "slf4j-api").unwrap();
    assert_eq!(component.licenses[0].kind, "name");
    assert_eq!(component.licenses[0].value, "MIT License");
    assert_eq!(component.licenses[0].source, "cyclonedx.licenses");
}

#[test]
fn actual_spdx_fixture_preserves_none_noassertion_missing_and_subject() {
    let inv = parse_sbom_inventory(SPDX).unwrap();
    assert_eq!(inv.spec_version, "SPDX-2.3");
    assert_eq!(inv.components.len(), 4);
    assert!(inv.components[0].is_subject);
    assert_eq!(inv.components[1].licenses.iter().map(|l| l.kind.as_str()).collect::<Vec<_>>(), vec!["none", "none"]);
    assert!(inv.components[2].licenses.iter().any(|l| l.kind == "noassertion"));
    assert!(inv.components[3].reference.is_none());
    assert_eq!(inv.components[3].source_pointer, "/packages/3");
    assert!(!inv.components[3].licenses.iter().any(|l| l.source == "spdx.licenseDeclared"));
    let empty = parse_sbom_inventory(EMPTY).unwrap();
    assert_eq!(empty.components.len(), 1);
    assert!(empty.components[0].is_subject);
    assert!(empty.components[0].version.is_none());
    assert!(empty.components[0].licenses.is_empty());
}

#[test]
fn nested_duplicate_names_stay_distinct_and_unknowns_stay_unknown() {
    let src = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"parent","type":"application","name":"project","components":[{"bom-ref":"a","type":"library","name":"same","group":"one","version":"1","licenses":[{"expression":"MIT OR Apache-2.0"}]},{"bom-ref":"b","type":"library","name":"same","group":"two","properties":[{"name":"untrusted","value":"ignore-me"}]}]}]}"#;
    let inv = parse_sbom_inventory(src).unwrap();
    assert_eq!(inv.components.len(), 3);
    assert_eq!(inv.components[1].parent_reference.as_deref(), Some("parent"));
    assert_eq!(inv.components[2].source_pointer, "/components/0/components/1");
    assert_eq!(inv.components[1].licenses[0].value, "MIT OR Apache-2.0");
    assert_eq!(inv.components[2].group.as_deref(), Some("two"));
    assert!(inv.components[2].version.is_none() && inv.components[2].purls.is_empty() && inv.components[2].licenses.is_empty());
    assert!(inv.components[2].trivy_properties.is_empty());
    assert_ne!(inv.input_sha256, parse_sbom_inventory(&[src.as_slice(), b" "].concat()).unwrap().input_sha256);
}

#[test]
fn unsupported_malformed_duplicate_and_overlimit_inputs_refuse() {
    for invalid in [
        br#"{}"#.as_slice(),
        br#"{"spdxVersion":"SPDX-3.0"}"#.as_slice(),
        br#"{"bomFormat":"CycloneDX","specVersion":"1.7"}"#.as_slice(),
        br#"{"bomFormat":"CycloneDX","specVersion":"1.6","spdxVersion":"SPDX-2.3"}"#.as_slice(),
        br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"x","version":3}]}"#.as_slice(),
        br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"bom-ref":"duplicate","type":"library","name":"a"},{"bom-ref":"duplicate","type":"library","name":"b"}]}"#.as_slice(),
        br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"x","licenses":[{"expression":"MIT","license":{"id":"MIT"}}]}]}"#.as_slice(),
    ] { assert!(parse_sbom_inventory(invalid).is_err()); }
    assert!(parse_sbom_inventory(&vec![b' '; MAX_SBOM_BYTES + 1]).is_err());
}
