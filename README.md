# sangsec

> SangSec.lean ported to native Rust — one SecRule form for YARA / Sigma / Wazuh / Semgrep
> detection (DETECT), plus COMPLY (CISA SCuBA, CIS Benchmarks, NIST 800-53, ZDR, GDPR),
> OBSERVE / ENFORCE / EDR / SEAL / LAW / LINT.

Originally extracted from the fold monorepo as part of `Ptyktos/biota`, then spun out into its
own repo (2026-09-12) so detection rules can be reused without pulling in `opsfold`'s dependency tree.

## Shared by

- `talon` (mail-security MILTER adapter, included here)
- `Ptyktos/biota` (`opsfold`) — platform-ops invariant
- `Ptyktos/syndesi` — multi-agent orchestrator (still inside Ptyktos/fold)

## What's in here

### Detection (existing)

The original SangSec.lean port. `src/lib.rs` defines `SecRule` (name, patterns, cond)
and the substring/regex `hit`/`fires` detection engine. Six lifters turn external rule
formats into the same `SecRule` form:

| Lifter | Source | Module |
|---|---|---|
| `lift_yara(src)` | YARA `.yar` / `.yara` | `lib.rs` |
| `lift_sigma(src)` | Sigma `.yml` (one-shot) | `lib.rs` |
| `lift_semgrep(src)` | Semgrep `.yml` | `lib.rs` |
| `lift_zap_xml(name, src)` | ZAP XML report | `lib.rs` |
| `lift_zap_txt(name, src)` | ZAP text report | `lib.rs` |
| `WazuhRule` | Real Wazuh `.xml` | `wazuh_rule.rs` |
| `SigmaRule` | Structured Sigma | `sigma_rule.rs` |

### Compliance frameworks (added 2026-10-15)

`creaturegrc` was archived. The security/compliance work that should have lived there
moves into sangsec. Five framework lifters, each producing a typed control struct:

| Framework | Module | Source | Format |
|---|---|---|---|
| CISA SCuBA | `scuba.rs` | <https://github.com/cisagov/ScuBA> (CISA, public domain) | YAML |
| CIS Benchmarks | `cis.rs` | <https://www.cisecurity.org/cis-benchmarks/> | YAML |
| NIST 800-53 Rev. 5 | `nist.rs` | <https://csrc.nist.gov/projects/risk-management/sp800-53-controls/release-search> | OSCAL JSON |
| Zero Data Retention | `zdr.rs` | Ptyktos-internal LLM tier policy | TSV |
| GDPR | `gdpr.rs` | <https://eur-lex.europa.eu/eli/reg/2016/679/oj> | TSV |

Each framework also gets a starter control catalog (in `policies/<framework>-controls.tsv`),
a policy table (`policies/<framework>-policy.tsv` mapping finding patterns to controls),
and a starter YARA rule corpus (`rules/<framework>/*.yar`). The catalogs are
intentionally small — they're a working starter, not the full corpus. The next
agent / the user is expected to extend them with the real product-specific
catalogs (e.g. a 200-control M365 ScuBA YAML).

### Scanner integrations (added 2026-10-15)

Three lifters turn scanner output into `SecRule` for the reconciliation CLI:

| Scanner | Module | Source | Format |
|---|---|---|---|
| `trivy` | `trivy.rs` | <https://github.com/aquasecurity/trivy> | JSON |
| `lynis` | `lynis.rs` | <https://github.com/CISOfy/lynis> | text report (`Warning[]=...` lines) |
| `debscan` | `debscan.rs` | <https://salsa.debian.org/pkg-security-team/debscan> | text report |

### CLIs (added 2026-10-15)

| Bin | Purpose |
|---|---|
| `sangsec-scan` (existing) | Scan a directory with the SecRule detection engine |
| `sangsec-comply` | Compliance reporting CLI. Read a `--framework` + `--report`, run the lifter, run the policy, output JSONL. Exit 0 if all controls satisfied, 1 if any violated. |
| `sangsec-recon` | Multi-source reconciliation CLI. Read multiple `--framework` + `--report` pairs (or a `--from <DIR>` of named files), cross-check: a `trivy` CVE that maps to both `NIST-RA-5` and `SCUBA-VULN-1` produces a single reconciliation record showing both links. |
| `talon` (existing) | MILTER adapter for mail servers |

## Build

```sh
cargo build --release
cargo test
```

Binaries: `target/release/sangsec-scan`, `sangsec-comply`, `sangsec-recon`, `talon` (with `--features milter`).

## Usage

### Detection (existing)

```sh
sangsec-scan ./path/to/scan
# or with extra rule packs
sangsec-scan ./path --rules ./my-rules --no-builtin
```

### Compliance (new)

```sh
# ScuBA control catalog (YAML)
sangsec-comply --framework scuba --report m365.yaml

# CIS Benchmarks (YAML)
sangsec-comply --framework cis --report cis-ubuntu22.yaml

# NIST 800-53 (OSCAL JSON)
sangsec-comply --framework nist --report nist-800-53.json

# Zero Data Retention (Ptyktos LLM tier)
sangsec-comply --framework zdr --report zdr-controls.tsv

# GDPR (articles TSV)
sangsec-comply --framework gdpr --report gdpr-articles.tsv

# Trivy image scan
sangsec-comply --framework trivy --report trivy.json

# Lynis host audit
sangsec-comply --framework lynis --report lynis-report.txt

# Debscan Debian package scan
sangsec-comply --framework debscan --report debscan-report.txt

# Reconcile a trivy scan against a NIST catalog
sangsec-comply --framework trivy --report trivy.json \
               --controls nist-controls.tsv --policy nist-policy.tsv
```

### Reconciliation (new)

```sh
# From a directory of reports named by framework:
#   reports/scuba.yaml, reports/nist.json, reports/trivy.json
sangsec-recon --from reports/

# From explicit pairs
sangsec-recon --framework scuba --report m365.yaml \
              --framework trivy --report trivy.json
```

## Honest scope

This is a STARTER. The control counts in each catalog are small on purpose:

- ScuBA: 11 controls (M365 audit log + external sharing + DLP + MFA + vuln scan)
- CIS: 13 controls (Ubuntu 22.04 L1 filesystem + boot + ASLR)
- NIST: 15 controls (AC/IA/RA/SI subset)
- ZDR: 8 rules (LLM tier: log, train, retain, extend)
- GDPR: 43 articles (Chapters 1-4; the user extends as needed)

The next agent / the user is expected to:

1. Fetch the real catalogs (CISA ScuBA repo for M365, the CIS Benchmark for the
   target OS, the NIST OSCAL catalog, the EUR-Lex CSV) and replace the starters.
2. Add scanner-specific rule corpora (one `.yar` per finding family).
3. Add product-specific recon reports (e.g. `aws-config-reports/` per service).

The parsers handle the formats correctly. The control semantics are in the
catalogs, not the code.

## Why this is the home (not a new GRC platform)

The user said: "creaturegrc was archived, opsfold is the main thing, make sure
the security focused shit was transferred. make sure that's in sangsec."

This is the answer. sangsec now carries:

- The compliance reporting surface (CISA / CIS / NIST / ZDR / GDPR)
- The scanner ingestion surface (trivy / lynis / debscan)
- The reconciliation surface (cross-source linkage of findings to controls)

If you find yourself reaching for a GRC platform, stop. Use sangsec. The
catalog + the policy + the scanner is the GRC. The platform is a presentation
layer on top of these.

## History

- 2026-09-08: extracted from `twn/RnD/fold` (= `Ptyktos/fold`) into `Ptyktos/biota`
- 2026-09-12: spun out of biota into this standalone repo
- 2026-10-15: added 5 compliance framework lifters + 3 scanner lifters + 2 CLIs
  (sangsec-comply, sangsec-recon). The `creaturegrc` GRC surface is archived;
  sangsec absorbs the security/compliance/monitoring work.
