//! Untrusted-input boundary: a captured HAR archive read by
//! `sangsec::web::adapters::har::read`. The adapter takes a path, so the fuzzer input is written to a
//! scratch file first. Emitted records are discarded; the target asserts only that the reader
//! neither panics nor hangs, and that input size is bounded by `Limits::max_input_bytes`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sangsec::web::adapters::{har, Limits};
use std::{fs, path::PathBuf};

fuzz_target!(|data: &[u8]| {
    let path: PathBuf = std::env::temp_dir().join(format!("sangsec-fuzz-har-{}", std::process::id()));
    if fs::write(&path, data).is_err() {
        return;
    }
    let limits = Limits {
        max_input_bytes: 1 << 20,
        ..Limits::default()
    };
    let _ = har::read(&path, &limits, &mut |_| {});
});
