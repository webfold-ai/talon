# Third-party dependency licences

Resolved with `cargo metadata --all-features` (this repository has no committed `Cargo.lock`, so versions are whatever resolved at audit time). The two git dependencies `modelfold` and `verdict` were **not** resolved (not public; their transitive crates are listed in those repositories' own audit files), so this list is **incomplete**: **UNVERIFIED** for everything they pull in. Licence strings are the crates' own SPDX `license` fields, not independently verified.

**Copyleft flag:** `indymilter` 0.2.0 is **GPL-3.0-or-later** and is reachable through the optional `milter` feature (the `talon` binary). A binary built with that feature is a combined work that may have to be distributed under the GPL; the library without the feature is not affected. Counsel review needed before any release of the `talon` binary.

| crate | version | licence | source |
|---|---|---|---|
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | crates.io |
| aho-corasick | 1.1.5 | Unlicense OR MIT | crates.io |
| anyhow | 1.0.105 | MIT OR Apache-2.0 | crates.io |
| apeiron | 0.1.0 | Apache-2.0 | git https://github.com/webfold-ai/apeiron |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | crates.io |
| bitflags | 1.3.2 | MIT/Apache-2.0 | crates.io |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | crates.io |
| bytes | 1.12.2 | MIT | crates.io |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | crates.io |
| core_detect | 1.0.0 | MIT/Apache-2.0 | crates.io |
| crc32fast | 1.5.6 | MIT OR Apache-2.0 | crates.io |
| encoding_rs | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause | crates.io |
| errno | 0.3.15 | MIT OR Apache-2.0 | crates.io |
| flate2 | 1.1.11 | MIT OR Apache-2.0 | crates.io |
| hex | 0.4.3 | MIT OR Apache-2.0 | crates.io |
| indymilter | 0.2.0 | GPL-3.0-or-later | crates.io |
| itoa | 1.0.19 | MIT OR Apache-2.0 | crates.io |
| lazy_static | 1.5.1 | MIT OR Apache-2.0 | crates.io |
| libc | 0.2.191 | MIT OR Apache-2.0 | crates.io |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | crates.io |
| log | 0.4.35 | MIT OR Apache-2.0 | crates.io |
| mail-parser | 0.9.4 | Apache-2.0 OR MIT | crates.io |
| matchers | 0.2.0 | MIT | crates.io |
| memchr | 2.8.3 | Unlicense OR MIT | crates.io |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 | crates.io |
| mio | 1.2.5 | MIT | crates.io |
| multiversion_no_op | 1.0.0 | Apache-2.0 OR MIT | crates.io |
| nu-ansi-term | 0.50.3 | MIT | crates.io |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | crates.io |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | crates.io |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | crates.io |
| pin-project-lite | 0.2.18 | Apache-2.0 OR MIT | crates.io |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | crates.io |
| quote | 1.0.47 | MIT OR Apache-2.0 | crates.io |
| redox_syscall | 0.5.18 | MIT | crates.io |
| regex | 1.13.2 | MIT OR Apache-2.0 | crates.io |
| regex-automata | 0.4.19 | MIT OR Apache-2.0 | crates.io |
| regex-syntax | 0.8.12 | MIT OR Apache-2.0 | crates.io |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | crates.io |
| sangsec | 0.1.0 | Apache-2.0 | path |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | crates.io |
| serde | 1.0.229 | MIT OR Apache-2.0 | crates.io |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | crates.io |
| serde_derive | 1.0.229 | MIT OR Apache-2.0 | crates.io |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | crates.io |
| sharded-slab | 0.1.7 | MIT | crates.io |
| signal-hook-registry | 1.4.8 | MIT OR Apache-2.0 | crates.io |
| simd-adler32 | 0.3.10 | MIT | crates.io |
| simdutf8 | 0.1.5 | MIT OR Apache-2.0 | crates.io |
| smallvec | 1.16.6 | MIT OR Apache-2.0 | crates.io |
| smtp-proto | 0.2.5 | Apache-2.0 OR MIT | crates.io |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | crates.io |
| syn | 2.0.119 | MIT OR Apache-2.0 | crates.io |
| syn | 3.0.10 | MIT OR Apache-2.0 | crates.io |
| thread_local | 1.1.10 | MIT OR Apache-2.0 | crates.io |
| tokio | 1.54.1 | MIT | crates.io |
| tokio-macros | 2.7.2 | MIT | crates.io |
| tracing | 0.1.44 | MIT | crates.io |
| tracing-attributes | 0.1.31 | MIT | crates.io |
| tracing-core | 0.1.36 | MIT | crates.io |
| tracing-log | 0.2.0 | MIT | crates.io |
| tracing-subscriber | 0.3.23 | MIT | crates.io |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | crates.io |
| valuable | 0.1.1 | MIT | crates.io |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | crates.io |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | crates.io |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | crates.io |
| wirefold | 0.1.0 | Apache-2.0 | git https://github.com/webfold-ai/wirefold |
| zlib-rs | 0.6.9 | Zlib | crates.io |
| zmij | 1.0.23 | MIT | crates.io |
