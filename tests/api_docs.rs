//! docs/API.md must cover the library's public surface, so the page cannot drift silently.
//!
//! The test re-reads the declarations in `src/` (the same source `cargo doc --no-deps` reads)
//! and asserts that every `pub fn/struct/enum/trait/const/type/mod` name appears in the page.
//! It deliberately does not parse the Markdown: a name anywhere in the page counts, which is
//! the property the page promises (one line per public item).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// `pub <kind> name` declarations in one file, skipping `pub(crate)`/`pub(super)` and
/// `pub use` re-exports.
fn public_names(src: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for line in src.lines() {
        let line = line.trim_start();
        let Some(rest) = line.strip_prefix("pub ") else {
            continue;
        };
        let rest = rest.strip_prefix("async ").unwrap_or(rest);
        let mut words = rest.split_whitespace();
        let Some(kind) = words.next() else { continue };
        if !matches!(
            kind,
            "fn" | "struct" | "enum" | "trait" | "const" | "type" | "mod"
        ) {
            continue;
        }
        let Some(name) = words.next() else { continue };
        let name: String = name
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            names.insert(name);
        }
    }
    names
}

#[test]
fn every_public_library_item_is_in_the_api_reference() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut sources = Vec::new();
    rust_sources(&root.join("src"), &mut sources);
    // The binaries are not the library surface.
    sources.retain(|p| !p.components().any(|c| c.as_os_str() == "bin"));

    let api = std::fs::read_to_string(root.join("docs/API.md")).expect("docs/API.md exists");

    let mut missing = Vec::new();
    for path in &sources {
        let src = std::fs::read_to_string(path).expect("read source");
        for name in public_names(&src) {
            // A name must appear as its own token, not inside a longer identifier.
            let documented = api.match_indices(&name).any(|(i, _)| {
                let before = api[..i].chars().next_back();
                let after = api[i + name.len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            if !documented {
                missing.push(format!("{} ({})", name, path.display()));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "docs/API.md is missing {} public item(s): {:#?}",
        missing.len(),
        missing
    );
}
