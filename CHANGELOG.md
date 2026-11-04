# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/) once it reaches 1.0.

## [Unreleased]

### Added
- `LICENSE-MIT` and `LICENSE-APACHE` texts for the declared `MIT OR Apache-2.0` licence.
- `deny.toml` (cargo-deny policy), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTORS.md`.
- Workflows: `scorecard.yml`, `dependency-review.yml`, `fuzz.yml` (four targets) and `supply-chain.yml`
  (cargo-audit, cargo-deny, CycloneDX SBOM).
- `fuzz/` crate with targets for the WARC, HAR, evtx and SecRule-parser boundaries.
- `docs/OPENSSF.md`, `docs/SUPPLY-CHAIN.md`, `docs/RELEASING.md`.
- `repository` and `readme` package metadata.

### Changed
- Every GitHub Action is pinned to a full commit SHA. `actions/checkout` is upgraded to v7.0.1.
- CI job renamed to `Rust checks` (the required status-check context). Adds `--locked` builds and a Hadolint job.
- `release.yml` pins the `caretakers-bump` install to a full caretaker commit.
- Source reformatted with rustfmt (`tests/darkweb_rule_pack.rs`).

### Added (lib)
- `#![forbid(unsafe_code)]` in `src/lib.rs`.

## [0.1.0]

Initial development version, not yet published. See the history section of the README.
