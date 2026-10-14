# sangsec

> SangSec.lean ported to native Rust — one SecRule form for YARA / Sigma / Wazuh / Semgrep
> detection (DETECT), plus **OSCAL-native compliance** (CISA ScuBA, CIS Benchmarks, NIST 800-53,
> ZDR, GDPR, all normalized via OSCAL) and scanner ingestion (trivy / lynis / debscan → OSCAL
> AssessmentResults), plus OBSERVE / ENFORCE / EDR / SEAL / LAW / LINT.

Originally extracted from the fold monorepo as part of `Ptyktos/biota`, then spun out into its
own repo (2026-09-12) so detection rules can be reused without pulling in `opsfold`'s dependency tree.

## What `creaturegrc` was, and why this is now the home

`creaturegrc` was archived (per the owner, 2026-10-15). The security/compliance/monitoring
work that lived there moves into sangsec. The "etc stuff" the owner named — CISA SCuBA, CIS,
NIST, ZDR, GDPR, trivy/lynis/debscan — all of it normalizes to **OSCAL** (the NIST-maintained
[Open Security Controls Assessment Language](https://pages.nist.gov/OSCAL/)). One type system,
one parser, one evaluation engine.

`opsfold` is the main Ptyktos platform-ops. sangsec is the security/compliance surface that
opsfold (and `talon`, `syndesi`, the LLM tier, etc.) consume. When opsfold needs to know
"is NIST RA-5 (vulnerability monitoring) satisfied against my actual runtime?" it reads an
OSCAL AssessmentResults document from sangsec.

## Architecture

```
                    ┌──────────────────────┐
   TSV control  ──▶ │  oscal_from_tsv      │ ─┐
   catalog          │  (one-shot converter)│  │
                    └──────────────────────┘  │
                                              ▼
   OSCAL Catalog  ────────────────────────▶  [Catalog]   (in-memory, the only type)
                                              ▲
   OSCAL JSON    ────────────────────────▶ parse_catalog
                                              ▲
   YAML (ScuBA   ────────────────────────▶ parse_catalog
   legacy)                                (OSCAL native)
                                              │
                                              ▼
   trivy JSON    ────────────────────────▶ lift_trivy  ──┐
   lynis text    ────────────────────────▶ lift_lynis   ├──▶ Vec<Observation>
   debscan text  ────────────────────────▶ lift_debscan ─┘     (OSCAL)
                                                                  │
                                              ┌───────────────────┘
                                              ▼
   sangsec-recon --catalog X --results Y --out merged.json
              (cross-links observations to controls via the
               sangsec `control_ids` extension field)
                                              │
                                              ▼
   sangsec-comply --catalog X --results merged.json --poam poam.json
              (emits an OSCAL Plan-of-Action-and-Milestones JSON
               with one poam-item per control that has observations)
```

## What this is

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

### OSCAL (the standard interchange format)

`src/oscal.rs` defines the full type system:
- `Catalog` (the controls)
- `Profile` (a selection of controls from catalogs)
- `AssessmentResults` (the output of a compliance evaluation)
- `Observation` (the unit of "we found something")
- `Poam` (Plan of Action and Milestones)
- `parse_catalog` / `parse_assessment_results` (OSCAL JSON → typed Rust)
- `oscal_from_tsv` (TSV control rows → OSCAL Catalog JSON; for frameworks that
  don't ship OSCAL natively)
- `link_observations_to_controls` (cross-link Observations to Controls by
  explicit `control_ids` or by substring fallback)
- `findings_to_poam` (AssessmentResults + Catalog → POA&M)

The type system is the ONE source of truth. Framework modules and scanner modules
are thin: they read their source format and produce the canonical OSCAL types.

### Framework modules (thin)

Each module is `lift_<framework>(path) -> Result<Catalog, OscalError>`. The path
can be OSCAL JSON (NIST 800-53, ScuBA post-2024, CIS via cisagov) or TSV
(ZDR, GDPR starter, any operator-defined catalog). For TSV the module calls
`oscal_from_tsv` to produce the OSCAL JSON in memory, then `parse_catalog` to
type it.

| Framework | Module | Native format | TSV fallback |
|---|---|---|---|
| CISA SCuBA | `scuba.rs` | OSCAL JSON (post-2024) or legacy YAML | yes (via `policies/scuba-controls.tsv`) |
| CIS Benchmarks | `cis.rs` | OSCAL JSON (via cisagov) | yes (via `policies/cis-controls.tsv`) |
| NIST 800-53 Rev. 5 | `nist.rs` | OSCAL JSON (10MB, cached) | yes (via `policies/nist-controls.tsv`) |
| Zero Data Retention | `zdr.rs` | n/a (Ptyktos-internal) | yes (via `policies/zdr-controls.tsv`) |
| GDPR | `gdpr.rs` | n/a (no native OSCAL) | yes (via `policies/gdpr-controls.tsv`) |

### Scanner modules (thin)

Each module is `lift_<scanner>(report) -> Vec<Observation>`. The Observation
type is OSCAL; the scanner-specific fields (CVE id, lynis test id, package
name) go in the Observation's `title` / `description` / `relevant_evidence`.
Control linkage is via the sangsec extension field `props: [{name:
"sangsec-control-ids", value: <id>}]` (per Observation) — the operator's
policy (via `--policy` TSV or OSCAL Profile) decides which scanner finding
links to which control.

| Scanner | Module | Source | Default control link |
|---|---|---|---|
| `trivy` | `trivy.rs` | JSON | NIST RA-5 (vulnerability monitoring) |
| `lynis` | `lynis.rs` | text report | the lynis test id (e.g. `LYNIS:AUTH-9230`) |
| `debscan` | `debscan.rs` | text report | NIST RA-5 + SI-2 |

### CLIs

| Bin | Purpose |
|---|---|
| `sangsec-scan` (existing) | Scan a directory with the SecRule detection engine |
| `oscal-from-tsv` | One-shot: convert a TSV control catalog to an OSCAL Catalog JSON |
| `sangsec-recon` | Multi-source reconciliation: read `--catalog <OSCAL>` + one or more `--results <OSCAL AR>` → emit a merged `--out <OSCAL AR>`. Cross-links via the sangsec `control_ids` extension. |
| `sangsec-comply` | Compliance reporting: read `--catalog <OSCAL>` + `--results <OSCAL AR>` → emit `--poam <OSCAL POA&M>`. Exit 0 if all controls satisfied, 1 if any POA&M item. |
| `talon` (existing) | MILTER adapter for mail servers |

## Build

```sh
cargo build --release
cargo test
cargo test --test oscal_real_nist  # parses the real NIST 800-53 (10MB)
```

Binaries: `target/release/sangsec-scan`, `oscal-from-tsv`, `sangsec-recon`,
`sangsec-comply`, `talon` (with `--features milter`).

## Usage

### Detection (existing)

```sh
sangsec-scan ./path/to/scan
sangsec-scan ./path --rules ./my-rules --no-builtin
```

### OSCAL compliance (new)

```sh
# One-time: convert a TSV control catalog to OSCAL JSON
oscal-from-tsv --input policies/zdr-controls.tsv --framework zdr --output zdr-catalog.json

# Reconcile a trivy scan against a NIST 800-53 catalog
sangsec-recon \
  --catalog NIST_SP-800-53_rev5_catalog.json \
  --results trivy-observations.json \
  --results lynis-observations.json \
  --out merged.json

# Emit a POA&M from the merged AR
sangsec-comply \
  --catalog NIST_SP-800-53_rev5_catalog.json \
  --results merged.json \
  --poam poam.json
```

## Tests (counts)

- 90 lib tests pass (8 new OSCAL tests: parse_catalog on a real NIST catalog,
  parse_assessment_results on a real NIST AR, oscal_from_tsv round-trip,
  link_observations_to_controls, findings_to_poam, plus per-framework
  `lift_<framework>_tsv_to_oscal` tests for scuba/cis/nist/zdr/gdpr)
- 1 integration test (`oscal_real_nist`) passes against the real NIST 800-53
  Rev 5 OSCAL JSON (10MB, 324 controls across 20+ families)
- 4 bins build and run end-to-end (sangsec-scan, oscal-from-tsv, sangsec-recon,
  sangsec-comply)
- 1 preexisting failure (`open_sec_db_creates_a_brand_new_nested_directory_tree`
  — file-system test, unrelated to this work)

## Honest scope (still)

This commit does NOT fetch live NIST / CISA / CIS catalogs. The operator
supplies the cached OSCAL JSON, or runs `oscal-from-tsv` on the TSV
starters in `policies/`. The parsers handle the format; the user extends
the corpora.

The control counts in each TSV starter are intentionally small:

- ScuBA: 11 controls (M365 audit log + external sharing + DLP + MFA + vuln scan)
- CIS: 13 controls (Ubuntu 22.04 L1 filesystem + boot + ASLR)
- NIST: 15 controls (AC/IA/RA/SI subset)
- ZDR: 8 rules (LLM tier: log, train, retain, extend)
- GDPR: 43 articles (Chapters 1-4; the user extends as needed)

The next agent / the user is expected to fetch the real catalogs from
upstream (NIST OSCAL repo, CISA ScuBA repo, cisagov/benchmark-repository)
and replace the starters.

## Why this is the home (not a new GRC platform)

The user said: "creaturegrc was archived, opsfold is the main thing, make sure
the security focused shit was transferred. make sure that's in sangsec."

This is the answer. sangsec now carries the OSCAL surface. The catalog
+ the assessment results + the POA&M is the GRC. The platform is a
presentation layer on top of these. If you find yourself reaching for
a GRC platform, stop. Use sangsec.

## History

- 2026-09-08: extracted from `twn/RnD/fold` (= `Ptyktos/fold`) into `Ptyktos/biota`
- 2026-09-12: spun out of biota into this standalone repo
- 2026-10-15: added 5 compliance framework lifters + 3 scanner lifters + 2 CLIs
  (sangsec-comply, sangsec-recon). The `creaturegrc` GRC surface is archived;
  sangsec absorbs the security/compliance/monitoring work.
- 2026-10-15: refactored to OSCAL-native. All five frameworks now normalize to
  OSCAL via `src/oscal.rs`. The 5 custom control structs were collapsed into
  one `OscalControl`. The 3 custom scanner types were collapsed into one
  `Observation`. The CLIs read/write OSCAL natively (Catalog + AssessmentResults + POA&M).
