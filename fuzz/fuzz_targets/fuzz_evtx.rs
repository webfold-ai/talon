//! Untrusted-input boundary: raw Windows event log bytes handed to `sangsec::evtx::parse_evtx`.
//! Evtx files come from endpoints and are not trusted. The target asserts only that parsing
//! does not panic or hang.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sangsec::evtx::parse_evtx(data);
});
