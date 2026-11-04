//! Untrusted-input boundary: rule source in any supported dialect, lifted into the shared
//! `SecRule` form by `sangsec::lift`, then evaluated by `sangsec::detect` against the
//! remaining bytes. The first byte selects the dialect; the rest is the rule text, and the
//! same text is used as the scan target. The target asserts only that lifting and matching
//! do not panic or hang.
#![no_main]

use libfuzzer_sys::fuzz_target;

const DIALECTS: [&str; 5] = ["yara", "sigma", "semgrep", "zap-xml", "zap-txt"];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let dialect = DIALECTS[usize::from(selector) % DIALECTS.len()];
    let text = String::from_utf8_lossy(rest);
    let rules = sangsec::lift(dialect, &text);
    let _ = sangsec::detect(&rules, &text);
});
