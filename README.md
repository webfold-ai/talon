# sangsec

> SangSec.lean ported to native Rust — one SecRule form for YARA / Sigma / Wazuh / Semgrep detection (DETECT), plus OBSERVE / ENFORCE / COMPLY / EDR / SEAL / LAW / LINT.

[![CI](https://github.com/Ptyktos/sangsec/actions/workflows/ci.yml/badge.svg)](https://github.com/Ptyktos/sangsec/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Ptyktos/sangsec/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Ptyktos/sangsec)

> **Status: pre-release (0.1.0).** Not published to crates.io. The badges show results only once
> the repository is public. The known open items are listed under [Status and known gaps](#status-and-known-gaps).

Originally extracted from the fold monorepo as part of `Ptyktos/biota`, then spun out into its
own repo (2026-09-12) so detection rules can be reused without pulling in `opsfold`'s dependency tree.

## What it provides

| Surface | Where | What it does |
|---|---|---|
| Library `sangsec` | `src/lib.rs` | One `SecRule` form that YARA, Sigma, Semgrep and ZAP rules all lift into (`lift`, `detect`); plus OBSERVE, ENFORCE, COMPLY, EDR, SEAL, LAW and LINT functions. |
| Wazuh rules | `src/wazuh_rule.rs` | Parses Wazuh ruleset XML and matches syslog lines. |
| Windows event logs | `src/evtx.rs` | Parses `.evtx` input (fuzzed; see `fuzz/`). |
| Web scanning (passive) | `src/web/` | Scans captured HAR, WARC or saved HTML with a built-in rule pack. Sends no requests and attempts no exploitation. |
| `sangsec-scan` | `src/bin/sangsec-scan.rs` | CLI over the rule engine and web scanner. Outputs JSON Lines, SARIF 2.1.0 or JUnit. See `SCANNING.md`. |
| `talon` (feature `milter`) | `src/bin/talon.rs` | Sendmail MILTER mail-security adapter. Optional; see the licence note below. |

The web rule catalogue is generated into `docs/WEB-RULES.md`. The rule pack under `rules/darkweb/`
is loaded at runtime by `sangsec-scan`; `src/lib.rs` does not reference it.

## Build and test

```sh
cargo build --release --bins
cargo test --lib
cargo test --test web_rules --test web_scan_cli --test sangsec_scan_cli
```

Run the scanner:

```sh
cargo run --release --bin sangsec-scan -- ./path/to/scan
```

`--locked` is used in CI. The repository does not yet commit a `Cargo.lock` (see
[Status and known gaps](#status-and-known-gaps)), so `--locked` builds fail until one is committed.

## Security and supply chain

- Vulnerability reports: [SECURITY.md](SECURITY.md) (private GitHub reporting).
- `#![forbid(unsafe_code)]` is set in `src/lib.rs`. The crate contains no `unsafe` blocks.
- Dependencies are checked by `cargo deny` (`deny.toml`) and `cargo audit` in `.github/workflows/supply-chain.yml`.
- Workflows pin every third-party action to a full commit SHA. Dependabot keeps them current.
- Fuzz targets cover the WARC, HAR, evtx and SecRule-parser boundaries (`fuzz/`).
- Details: [docs/SUPPLY-CHAIN.md](docs/SUPPLY-CHAIN.md), [docs/OPENSSF.md](docs/OPENSSF.md), [docs/RELEASING.md](docs/RELEASING.md).

## Status and known gaps

- **No committed `Cargo.lock`.** Required for `--locked` builds and for `cargo audit`/`cargo deny`
  to check the exact versions in use. It cannot be generated until every git dependency below is reachable.
- **Unpinned git dependencies.** `modelfold` and `verdict` have no `rev`. `hashtrinity` is pinned.
  `Cargo.toml` marks the two with `TODO(pin)`.
- **Known test failures.** Three tests in `tests/darkweb_rule_pack.rs` fail on `main`, because the
  tregex engine has no group support (noted in `.github/workflows/ci.yml`). That test target is excluded from CI.
- **Regex matching is a known gap.** `SCANNING.md` describes the matcher's limits. Rule firings are
  not asserted by the rule-pack smoke test.
- **Lean proofs are not in this repository.** `src/lib.rs` names the Lean modules it ports. They are
  on an unmerged branch of an internal repository.
- **Licence note for `talon`.** The `milter` feature pulls in `indymilter`, which is GPL-3.0-or-later.
  `deny.toml` carries an exception for it. Resolve this before any release that ships `talon`.
- **Internal references.** Some doc comments and examples name internal repositories and branches.
- **Fixtures.** `tests/fixtures/` holds captured WARC/HAR/evtx data and synthetic fixtures. Review before
  publishing data from real systems (see CONTRIBUTING.md).

## Shared by

- `talon` (mail-security MILTER adapter, included here)
- `Ptyktos/biota` (`opsfold`) — platform-ops invariant
- `Ptyktos/syndesi` — multi-agent orchestrator (still inside Ptyktos/fold)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Contributors are listed in [CONTRIBUTORS.md](CONTRIBUTORS.md). Changes are in [CHANGELOG.md](CHANGELOG.md).

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option, subject to
the `talon` note above.

## History

- 2026-07-06: extracted from `talon` into its own crate
- 2026-09-08: extracted from `twn/RnD/fold` (= `Ptyktos/fold`) into `Ptyktos/biota`
- 2026-09-12: spun out of biota into this standalone repo
