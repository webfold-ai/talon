# sangsec-severity — rule severity lifted into findings

Worktree: /home/ctown/orca/workspaces/sangsec/sangsec-severity (branch yokoszn/sangsec-severity)
Base: dc13b8b

## What changed

`SecRule` gained two fields — `severity: Option<Severity>` and
`severity_unmapped: Option<String>` — plus `Severity`, one small ordered enum:

```
informational < low < medium < high < critical   (derived Ord)
```

Sources, all lifted (not invented):

| dialect | key read | mapping |
|---|---|---|
| Sigma (`lift_sigma`, text scanner) | top-level `level:` | 1:1 onto the scale |
| Semgrep / any YAML rule file (structural walk, `lift_semgrep`) | `severity:`, `metadata.severity`, and Sigma's `level:` through the same walk | `INFO`→low, `WARNING`→medium, `ERROR`→high |
| YARA / ZAP | — (no such field in those formats) | `None`, never guessed from `meta:` prose |

`Info`/`Warning`/`Error` are Semgrep's own three-level ladder, mapped as stated above
(`info` is Semgrep's advisory/naming level, so it sits above the five-level
`informational` floor). Anything outside those vocabularies yields
`severity: None` **and** preserves the raw label in `severity_unmapped` — never a
guess.

Emission (`src/bin/sangsec-scan.rs`):

* `"severity"` in every finding JSON line, instead of the old hard-coded
  `"severity": serde_json::Value::Null`.
* Findings are sorted **worst-first across the whole scan** (not per file), so the
  top line of stdout is the most severe thing found; undeclared/unknown severity
  sorts last, so `null` never masquerades as `informational`.
* An unmapped label also emits a per-finding `"severity_note"` naming it, and a
  one-line summary of unmapped labels on stderr.
* The 8 hand-authored built-ins declare their own severity explicitly in
  `builtin_rules()` (documented as this file's editorial call — they are not
  lifted from a corpus, so they have no upstream key to lift).

`SCANNING.md` no longer says severity is always null; it documents the scale, the
two vocabularies, worst-first ordering, the note, and that a YARA/ZAP rule or an
unknown level is honestly `null`.

## Also fixed (pre-existing breakage at dc13b8b)

* `src/lib.rs` defined a byte-identical top-level `fn is_ident_byte` TWICE — the
  crate did not compile at the base commit (`error[E0428]: is_ident_byte
  redefined`). Removed the second copy. Without this nothing could be built or
  tested.
* `cargo fmt --all` normalized `src/bin/talon.rs`, `src/stix.rs`,
  `src/toolpolicy.rs`, which were already rustfmt-dirty at the base commit and
  would otherwise fail the merge gate's fmt check.

## Tests (real outputs, not re-derived logic)

`src/lib.rs` unit tests:

* `sigma_level_high_lifts_to_high` — the real shipped
  `rules/darkweb/sigma/darkweb-credential-dump.yml` (`level: high`) → `High`; and
  `tests/fixtures/proc_creation_win_wmic_recon_volume.yml` (`level: medium`) →
  `Medium`.
* `semgrep_severity_error_lifts_to_high` — the real shipped
  `rules/darkweb/semgrep/darkweb-pii-redact.yml` (`severity: ERROR`) → `High`;
  `WARNING`→`Medium`, `INFO`→`Low`, `metadata.severity`→`High`.
* `unknown_level_is_none_and_reported` — Sigma `level: sev-zero` and Semgrep
  `severity: BLOCKER` both give `None` + the raw label preserved; a rule with no
  severity key gives `None`/`None`; a YARA rule's `meta: severity = "high"` stays
  `None` (not guessed).
* `severities_are_totally_ordered_and_labels_round_trip` — the scale sorts as
  informational < low < medium < high < critical and labels round-trip.

`tests/sangsec_scan_cli.rs` integration tests (drive the real compiled binary):

* `shipped_rule_pack_findings_carry_their_own_declared_severity` — runs the actual
  `rules/darkweb/` pack; asserts the Sigma rule reports `"severity":"high"` and the
  Semgrep rule reports `"severity":"high"`, and that the pack's findings come out
  worst-first.
* `unknown_level_is_reported_as_null_with_a_note` — `"severity": null` **plus**
  `severity_note` naming `BLOCKER`, and a stderr summary line naming it.
* `findings_are_emitted_in_severity_order` — a real multi-rule scan: `critical`
  (ssh-private-key-exfil) → `high` → `medium` → undeclared (`null`) last.

### The "does it fail if the lifters drop the field again" check (mutation)

Performed by temporarily rewriting the two lift sites back to the drop:

```rust
// lift_sigma
let (severity, severity_unmapped) = (None, None);
// collect_rules (the semgrep/structural walk)
let (severity, severity_unmapped) = (None, None);
```

Result — 4 tests FAIL with concrete diffs, then the mutation was reverted
(`git status` clean afterwards):

```
tests::sigma_level_high_lifts_to_high          left: None        right: Some(Medium)
tests::semgrep_severity_error_lifts_to_high    left: None        right: Some(High)
    "rule darkweb-redact-bypass-btc declares `severity: ERROR` and must lift as High"
tests::unknown_level_is_none_and_reported      left: None        right: Some("sev-zero")
sangsec_scan_cli::shipped_rule_pack_findings_carry_their_own_declared_severity
    "a Sigma rule with `level: high` must report high"
sangsec_scan_cli::unknown_level_is_reported_as_null_with_a_note
    "a note must be emitted"
```

(`severities_are_totally_ordered_and_labels_round_trip` correctly stayed green —
it pins the scale itself, not the lifting.)

## Merge gate — verbatim

```
$ cargo fmt --all -- --check
FMT CLEAN                       # (after `cargo fmt --all`; 3 pre-existing dirty files)

$ cargo check --workspace --all-targets --quiet
CHECK_EXIT=0                    # exit 0; only pre-existing warnings (unused import in
                                # src/agentsec.rs tests, dead code in examples/)

$ cargo clippy --workspace --all-targets -- -D warnings
error: unused import: `super::*`                       src/agentsec.rs:934
error: constant `PERSISTENCE_THRESHOLD` is never used    src/agentsec.rs:54
error: field `order` is never read                       src/agentsec.rs:157
error: methods `classify` and `deltas` are never used    src/agentsec.rs:163
error: using `contains()` instead of `iter().any()` …    (2×, pre-existing)
error: manual implementation of `split_once`
error: doc list item overindented
error: this `if` has identical blocks                    (4×)
error: function `malicious_skill_shell` is never used
error: function `b64_payload_skill` is never used
error: doc list item without indentation                 (2×, src/lib.rs:220/221 — the
                                                        pre-existing `hit()` doc comment)
error: items after a test module                         src/stix.rs:220
error: very complex type used. …                         (3×)
error: this `map_or` can be simplified                    src/lib.rs:2319
error: could not compile `sangsec` (lib) due to 17 previous errors
error: could not compile `sangsec` (lib test) due to 21 previous errors

$ cargo test --workspace --quiet
failures:
thread 'tests::open_sec_db_creates_a_brand_new_nested_directory_tree' panicked at
  src/lib.rs:3356:9: assertion failed: dir.join("sangsec.db").exists()
test result: FAILED. 81 passed; 1 failed; 7 ignored; 0 filtered out; finished in 118.81s

$ cargo deny check advisories
2026-10-04 [WARN] unable to find a config path, falling back to default config
advisories ok
```

### Every clippy/test failure is pre-existing — proven, not asserted

A pristine copy of the base commit `dc13b8b` (extracted with `git archive`, with
ONLY the duplicate-`is_ident_byte` removal applied so it compiles at all) was run
through the same gate:

* `cargo clippy --workspace --all-targets -- -D warnings` → **the same 21 errors**,
  same locations. The severity work adds zero.
* `cargo test --lib open_sec_db_creates` → **the same failure**. That test asserts
  `sangsec.db` is created while `open_sec_db` writes `sangsec.kv.json` — a stale
  assertion in the base tree, unrelated to findings/severity.
* (Also flaky in this environment, independently of my change:
  `edr_advisory_decision_completes_under_10ms` measured 13.9 ms against its 10 ms
  budget under load.)

## Verdict: BLOCKED-WITH-REASON

The feature itself is complete and green against everything it touches
(81 passing tests incl. 7 new severity tests, `cargo check` clean, fmt clean,
`cargo deny advisories` ok). The gate is red only because the **base commit
dc13b8b was already red and did not even compile**: I fixed the compile break
(E0428) and the fmt dirt, but the remaining 21 pre-existing clippy lints and 1
stale failing test live in `src/agentsec.rs`, `src/stix.rs`, `src/sigma_rule.rs`
and unrelated parts of `src/lib.rs` — fixing them is a separate change (dead-code
removals/`#[allow]`, doc-list reindent, a `map_or` simplification, a stale
`sangsec.db` assertion) and would mean editing modules unrelated to severity.

Ask: either (a) merge this on top with the pre-existing red carried as a known
baseline, or (b) hand me the lint/test cleanup as its own task in this worktree.

Commits (branch `yokoszn/sangsec-severity`, not pushed):
`4695481` feat(scan): lift rule severity … · `e2f812c` docs(SCANNING.md) … ·
`d379c84` style: cargo fmt --all
