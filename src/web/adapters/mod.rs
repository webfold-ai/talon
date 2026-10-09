//! Input adapters: turn captured traffic into [`WebRecord`]s, one at a time.
//!
//! Records are delivered through a callback so memory stays bounded by one record (plus the
//! reader's buffers), never by the size of the capture:
//!
//! * [`har`] — HAR 1.2 JSON, entries streamed one by one.
//! * [`warc`] — WARC/1.0 and 1.1, plain or gzip (multi-member or single-stream), response
//!   records only.
//! * [`htmldir`] — a directory of saved responses (HTML plus common text assets).

use super::record::WebRecord;
use anyhow::{bail, Result};
use std::path::Path;

pub mod har;
pub mod htmldir;
pub mod warc;

/// Default per-record body cap: 2 MiB.
pub const DEFAULT_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Default cap on bytes consumed from one input (HAR file size, or WARC bytes after
/// decompression): 1 GiB. Bounds CPU spent on decompression bombs.
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 1 << 30;

/// Resource limits applied by every adapter.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Bytes of body kept per record (the rest is dropped and `body_truncated` set).
    pub max_body_bytes: usize,
    /// Bytes read from one input file (after decompression for gzip WARC).
    pub max_input_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }
}

/// Which adapter to use for an input path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Har,
    Warc,
    HtmlDir,
}

impl InputKind {
    /// Parse the `--input` flag value (`har`, `warc`, `html-dir`).
    pub fn parse(s: &str) -> Option<InputKind> {
        match s {
            "har" => Some(InputKind::Har),
            "warc" => Some(InputKind::Warc),
            "html-dir" | "htmldir" => Some(InputKind::HtmlDir),
            _ => None,
        }
    }

    /// Guess the adapter from the path: directories and single saved text files (`.html`, `.js`,
    /// ...) are `html-dir`; `.har` is HAR; `.warc` and `.warc.gz` are WARC.
    pub fn detect(path: &Path) -> Option<InputKind> {
        if path.is_dir() {
            return Some(InputKind::HtmlDir);
        }
        let name = path.file_name()?.to_str()?.to_ascii_lowercase();
        if name.ends_with(".har") {
            Some(InputKind::Har)
        } else if name.ends_with(".warc") || name.ends_with(".warc.gz") {
            Some(InputKind::Warc)
        } else if [
            ".html", ".htm", ".xhtml", ".js", ".css", ".json", ".xml", ".txt", ".map",
        ]
        .iter()
        .any(|e| name.ends_with(e))
        {
            // A single saved response file.
            Some(InputKind::HtmlDir)
        } else {
            None
        }
    }
}

/// Counters an adapter reports back; surfaced in the scan summary so nothing is dropped silently.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdapterStats {
    /// Records delivered to the callback.
    pub records: usize,
    /// Exchanges/records/files seen but not turned into a record (failed requests, non-response
    /// WARC records, unreadable files, ...). Each has an entry in `warnings`.
    pub skipped: usize,
    /// Records whose body was cut at the body limit.
    pub truncated: usize,
    /// Human-readable notes (bounded in length by the adapters).
    pub warnings: Vec<String>,
}

impl AdapterStats {
    pub(crate) fn warn(&mut self, msg: String) {
        // Keep the list bounded: a hostile capture must not be able to grow it without limit.
        if self.warnings.len() < 100 {
            self.warnings.push(msg);
        } else if self.warnings.len() == 100 {
            self.warnings
                .push("further warnings suppressed".to_string());
        }
    }
}

/// Read `path` with the adapter for `kind`, calling `sink` once per record. `base_url` is only
/// used by the `html-dir` adapter (saved files carry no URL of their own).
pub fn read_input(
    path: &Path,
    kind: InputKind,
    limits: &Limits,
    base_url: Option<&str>,
    sink: &mut dyn FnMut(WebRecord),
) -> Result<AdapterStats> {
    if !path.exists() {
        bail!("input does not exist: {}", path.display());
    }
    match kind {
        InputKind::Har => har::read(path, limits, sink),
        InputKind::Warc => warc::read(path, limits, sink),
        InputKind::HtmlDir => htmldir::read(path, limits, base_url, sink),
    }
}
