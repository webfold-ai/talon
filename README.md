# sangsec

> SangSec.lean ported to native Rust — one SecRule form for YARA / Sigma / Wazuh / Semgrep detection (DETECT), plus OBSERVE / ENFORCE / COMPLY / EDR / SEAL / LAW / LINT.

Originally extracted from the fold monorepo as part of `Ptyktos/biota`, then spun out into its
own repo (2026-09-12) so detection rules can be reused without pulling in `opsfold`'s dependency tree.

## Shared by

- `talon` (mail-security MILTER adapter, included here)
- `Ptyktos/biota` (`opsfold`) — platform-ops invariant
- `Ptyktos/syndesi` — multi-agent orchestrator (still inside Ptyktos/fold)

## Build

```sh
cargo build --release
cargo test
```

## Scanning CLI

`sangsec-scan` is a real, CI-gate-friendly command-line scanner over the library's own
`SecRule` detection engine (`lift_yara`/`lift_sigma`/`lift_semgrep` + `hit`/`fires` in
`src/lib.rs`) — see `SCANNING.md` for full usage, the built-in baseline ruleset, output
format, and exit codes.

```sh
cargo run --release --bin sangsec-scan -- ./path/to/scan
```

## History

- 2026-09-08: extracted from `twn/RnD/fold` (= `Ptyktos/fold`) into `Ptyktos/biota`
- 2026-09-12: spun out of biota into this standalone repo
