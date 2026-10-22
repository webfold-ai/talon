//! Integration test: parse the REAL NIST 800-53 Rev 5 OSCAL catalog
//! (10MB JSON) and assert it loads correctly.
//!
//! The catalog is fetched once during dev: NIST publishes it at
//! <https://github.com/usnistgov/oscal-content>. The fixture path is
//! `tests/fixtures/oscal/nist-800-53.json`. If the file is missing
//! the test is `#[ignore]`d — it costs ~5s to download.
//!
//! Run with: `cargo test --test oscal_real_nist -- --ignored`
//! (after manually placing the file at the path above).

#![cfg(test)]

#[test]

fn parse_real_nist_800_53_catalog() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/oscal/nist-800-53.json");
    let json = std::fs::read_to_string(&path)
        .expect("nist-800-53.json not present; download from usnistgov/oscal-content/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json");
    let cat = sangsec::parse_catalog(&json).expect("nist 800-53 parse");
    // NIST 800-53 Rev 5 has ~1000 controls across ~20 control families
    assert!(cat.groups.len() >= 5, "expected at least 5 control families");
    let total: usize = cat.groups.iter().map(|g| g.controls.len()).sum();
    assert!(total >= 100, "expected at least 100 controls, got {total}");
    // Every control should have an id like "ac-2", "au-2", etc.
    let c0 = &cat.groups[0].controls[0];
    assert!(c0.id.contains('-'), "control id should be a hyphenated family-num pair, got {:?}", c0.id);
}
