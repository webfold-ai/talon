//! Clone detection — Type-1/Type-2 copy-paste, over jscpd's published Rust engine.
//!
//! ## Why this is a wire and not a port
//!
//! jscpd stopped being a JavaScript tool. Upstream is now a Rust workspace (68,721 LOC across
//! 7 crates) whose detector is a Rabin-Karp rolling hash over per-token hashes
//! (`cpd-core/src/hash.rs:60,78`) with a window of `min_tokens` and an open-clone state machine
//! (`cpd-core/src/detect.rs:255`). `cpd-core`, `cpd-finder` and `cpd-tokenizer` are MIT and on
//! crates.io (0.1.20/0.1.20/0.1.19 — verified by downloading the cpd-core tarball and finding
//! `hash.rs`, `detect.rs`, `similarity.rs` in it). The substrate therefore consumes the
//! published crates; there is no algorithm re-derived here.
//!
//! Full analysis and kill list: `planning/sangsec-subsumption/specs/kucherenko-jscpd.md`.
//!
//! ## Scope: stage 1 only
//!
//! Type-3 (structural) clones need a bag of AST node-type shingles per function. Upstream's
//! producer is `cpd-tokenizer::functions`; the substrate has no AST — `codegraph-mcp`'s
//! `Parser::extract` is a stub returning an empty record. Type-4 (embeddings) is barred by
//! FACE-2/SEED-2. Both are omitted deliberately, not overlooked.
//!
//! ## What upstream guarantees that this module leans on
//!
//! - **A hash hit is never trusted.** `detect.rs:559` `windows_match` re-compares the underlying
//!   `min_tokens` token hashes slice-for-slice, so a 64-bit hash collision cannot invent a clone.
//! - **One clone per contiguous run.** The `open_clone` state machine extends a match only while
//!   its own anchor keeps matching, so a duplicated block is reported once, not once per window.
//! - **`min_lines` is a line SPAN**, measured `end.line - start.line`, mirroring jscpd v4's
//!   `LinesLengthCloneValidator` (`detect.rs:584`).

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cpd_core::detect::{detect_prepared, PreparedSource};
use cpd_tokenizer::formats;
use cpd_tokenizer::tokenizer::{tokenize_format_to_detection, Mode, TokenizeOptions};

/// Default window. Matches upstream `RunConfig::default` (`cpd-finder/.../orchestrate.rs:70`).
pub const DEFAULT_MIN_TOKENS: usize = 50;
/// Default line span. Matches upstream `RunConfig::default` (`orchestrate.rs:71`).
pub const DEFAULT_MIN_LINES: usize = 5;

/// One duplicated region, as this module reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneFinding {
    pub file_a: String,
    pub line_a: u32,
    pub file_b: String,
    pub line_b: u32,
    /// Shared token count — the window plus whatever the run extended it by.
    pub tokens: u32,
    /// Line span, i.e. `lines - 1` (upstream's `min_lines` convention).
    pub lines: u32,
    /// `exact` or `renamed`; `renamed` only when a normalization option was requested.
    pub kind: &'static str,
}

/// Knobs for [`clone_pass`].
#[derive(Debug, Clone)]
pub struct CloneOptions {
    pub min_tokens: usize,
    pub min_lines: usize,
    /// Files larger than this are skipped unread (matches `sangsec-scan --max-bytes`).
    pub max_bytes: u64,
    /// Hash every identifier as `$id` — a Type-2 "renamed" clone. Upstream's
    /// `--ignore-identifiers` (`cpd-tokenizer/src/tokenizer.rs:64`).
    pub ignore_identifiers: bool,
    /// Hash string/numeric literals as `$str`/`$num` (`tokenizer.rs:65`).
    pub ignore_literals: bool,
}

impl Default for CloneOptions {
    fn default() -> Self {
        Self {
            min_tokens: DEFAULT_MIN_TOKENS,
            min_lines: DEFAULT_MIN_LINES,
            max_bytes: 8 * 1024 * 1024,
            ignore_identifiers: false,
            ignore_literals: false,
        }
    }
}

/// The clone pass proper: tokenize every recognised source file, then run the rolling-hash
/// detector over the whole set at once (clones are CROSS-FILE, so there is no per-file entry
/// point — that is the one structural difference from `lint_path`).
///
/// Returns the findings plus how many files were tokenized, so a caller can report a real
/// denominator instead of a bare count.
pub fn clone_pass(root: &Path, opts: &CloneOptions) -> Result<(Vec<CloneFinding>, usize, usize)> {
    let files = collect_source_files(root, opts.max_bytes)?;

    let tok_opts = TokenizeOptions::new(Mode::Mild);
    let tok_opts = TokenizeOptions {
        ignore_identifiers: opts.ignore_identifiers,
        ignore_literals: opts.ignore_literals,
        ..tok_opts
    };

    // Group by format: upstream detects within a format group only (a Rust clone never
    // matches a Python one), and `detect_prepared` takes exactly that shape. BTreeMap so the
    // group order — and therefore the finding order — is deterministic across runs.
    let mut groups: BTreeMap<String, Vec<PreparedSource>> = BTreeMap::new();
    let mut tokenized = 0usize;
    let mut skipped = 0usize;

    for (path, format) in &files {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        // Same reasoning as `sangsec-scan`: a lossy decode can only cause a MISSED match
        // (replacement chars are not tokens any other file would share), never a spurious one.
        let source = String::from_utf8_lossy(&bytes);
        let tokens = tokenize_format_to_detection(format, &source, &tok_opts);
        tokenized += 1;
        // A file with no tokens cannot hold a `min_tokens`-wide window; skipping it here keeps
        // it out of the prepared set rather than relying on detect()'s own length guard. It is
        // still counted as tokenized — it WAS scanned, it just cannot hold a clone.
        if tokens.len() < opts.min_tokens {
            continue;
        }
        let id = path.to_string_lossy().to_string();
        groups
            .entry(format.clone())
            .or_default()
            .push(PreparedSource::from_detection_tokens(
                id,
                format.clone(),
                &tokens,
            ));
    }

    let clones = detect_prepared(
        groups.into_values().collect(),
        opts.min_tokens,
        opts.min_lines,
        &Default::default(),
    );

    let mut out: Vec<CloneFinding> = clones
        .into_iter()
        .map(|c| CloneFinding {
            file_a: c.fragment_a.source_id,
            line_a: c.fragment_a.start.line,
            file_b: c.fragment_b.source_id,
            line_b: c.fragment_b.start.line,
            tokens: c.token_count,
            lines: c
                .fragment_a
                .end
                .line
                .saturating_sub(c.fragment_a.start.line),
            kind: c.kind.as_str(),
        })
        .collect();

    // Largest first: a gate that truncates its output should show the worst duplication, and a
    // stable sort keeps ties in a deterministic order so two runs diff cleanly.
    out.sort_by(|x, y| {
        y.tokens
            .cmp(&x.tokens)
            .then_with(|| x.file_a.cmp(&y.file_a))
            .then_with(|| x.line_a.cmp(&y.line_a))
            .then_with(|| x.file_b.cmp(&y.file_b))
            .then_with(|| x.line_b.cmp(&y.line_b))
    });

    Ok((out, tokenized, skipped))
}

/// Every file under `root` whose extension (or shebang) names a format upstream can lex.
///
/// Files in build/VCS noise are skipped with the same list `lint_path` uses, so the two passes
/// agree on what "a source file" is.
fn collect_source_files(root: &Path, max_bytes: u64) -> Result<Vec<(PathBuf, String)>> {
    let mut stack = vec![root.to_path_buf()];
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        let entries =
            std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?;
        for entry in entries {
            let entry = entry?;
            let p = entry.path();
            if p.is_dir() {
                // Same skip list as `lint_path` (`sangsec/src/lib.rs:1855`). The entries are
                // matched against a path with a trailing separator appended, because a DirEntry
                // for a directory has no trailing slash — matching "target/" against
                // ".../target" directly never fires, and the walk descends into build output.
                let name = format!("{}/", p.to_string_lossy().trim_end_matches('/'));
                if SKIP_DIRS.iter().any(|d| name.contains(d)) {
                    continue;
                }
                stack.push(p);
                continue;
            }
            let Ok(meta) = std::fs::metadata(&p) else {
                continue;
            };
            if meta.len() > max_bytes {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            let format = match formats::get_format_by_extension(ext) {
                Some(f) => f,
                None => continue,
            };
            out.push((p, format.to_string()));
        }
    }
    out.sort();
    Ok(out)
}

/// Directory names never descended into — build/VCS noise, not scan targets.
const SKIP_DIRS: &[&str] = &[
    ".git/",
    "target/",
    "node_modules/",
    ".lake/",
    "dist/",
    "build/",
    ".venv/",
    "__pycache__/",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    const BODY_A: &str = r#"
fn alpha_handler(input: u64) -> u64 {
    let mut acc = 0u64;
    for i in 0..input {
        acc = acc.wrapping_add(i.saturating_mul(3));
        if acc % 7 == 0 {
            acc = acc.rotate_left(5) ^ i;
        }
    }
    acc.wrapping_mul(2).wrapping_add(1)
}
"#;

    #[test]
    fn detects_an_exact_copy_under_a_small_window() {
        let dir = std::env::temp_dir().join("sangsec-clones-exact");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write(&dir, "a.rs", BODY_A);
        write(&dir, "b.rs", BODY_A);

        let opts = CloneOptions {
            min_tokens: 20,
            min_lines: 2,
            ..Default::default()
        };
        let (found, tokenized, _) = clone_pass(&dir, &opts).unwrap();
        assert_eq!(tokenized, 2, "both files must be tokenized");
        assert!(
            found.iter().any(|f| f.kind == "exact"),
            "expected an exact clone, got {found:?}"
        );
        // A clone of a file with itself is not a clone.
        assert!(
            found.iter().all(|f| f.file_a != f.file_b),
            "self-pair reported: {found:?}"
        );
    }

    #[test]
    fn a_larger_window_never_reports_more_than_a_smaller_one() {
        // This is the number that fails the port if it breaks: a clone detector whose count does
        // not fall as the window widens is not filtering on the window at all.
        let dir = std::env::temp_dir().join("sangsec-clones-monotone");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write(&dir, "a.rs", BODY_A);
        write(&dir, "b.rs", BODY_A);

        let mut counts = Vec::new();
        for min_tokens in [10usize, 20, 40, 80] {
            let opts = CloneOptions {
                min_tokens,
                min_lines: 1,
                ..Default::default()
            };
            counts.push(clone_pass(&dir, &opts).unwrap().0.len());
        }
        for w in counts.windows(2) {
            assert!(
                w[1] <= w[0],
                "clone count rose as min_tokens grew: {counts:?}"
            );
        }
    }

    #[test]
    fn unrelated_files_produce_nothing() {
        let dir = std::env::temp_dir().join("sangsec-clones-none");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write(
            &dir,
            "a.rs",
            "fn one() -> u64 { let x = 1; x.wrapping_add(2) }\n",
        );
        write(
            &dir,
            "b.rs",
            "fn totally_different() -> u64 { 999u64.wrapping_pow(3) }\n",
        );
        let opts = CloneOptions {
            min_tokens: 20,
            ..Default::default()
        };
        let (found, tokenized, _) = clone_pass(&dir, &opts).unwrap();
        assert_eq!(tokenized, 2);
        assert!(found.is_empty(), "expected no clones, got {found:?}");
    }

    #[test]
    fn skip_dirs_are_not_descended() {
        let dir = std::env::temp_dir().join("sangsec-clones-skip");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("target")).unwrap();
        write(&dir, "a.rs", BODY_A);
        write(&dir.join("target"), "gen.rs", BODY_A);

        let opts = CloneOptions {
            min_tokens: 20,
            ..Default::default()
        };
        let (_found, tokenized, _) = clone_pass(&dir, &opts).unwrap();
        assert_eq!(tokenized, 1, "target/ must not be tokenized");
    }
}
