//! The fixture pipeline end to end: every report fixture through the ingest
//! pipeline into a fresh record, with the receipt printed as JSON.
//!
//! Run from the workspace root:
//! `cargo run -p talon-mail-ingest --example fixture-pipeline`

use std::path::Path;

use talon_mail_core::StaticResolver;
use talon_mail_ingest::{ingest, FixtureMailbox, IngestOptions};
use talon_mail_store::Store;

fn main() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("talon-fixture-pipeline-{}", std::process::id()));
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/report")
        .canonicalize()
        .expect("the report fixtures are in the workspace");
    let mut store = Store::open(&dir).expect("the record opens");
    let mut mailbox = FixtureMailbox::from_dir(&fixtures, now).expect("the fixtures read");
    let resolver = StaticResolver::new();
    let receipt = ingest(
        &mut mailbox,
        &mut store,
        &resolver,
        &IngestOptions::new("example", now),
    )
    .expect("the pipeline runs");
    println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
    std::fs::remove_dir_all(&dir).ok();
}
