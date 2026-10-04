# sangsec-scan

A real, CI-gate-friendly command-line scanner over sangsec's own `SecRule` detection
engine — the same `lift_yara` / `lift_sigma` / `lift_semgrep` / `hit` / `fires` functions
in `src/lib.rs` that the library's own test suite exercises. It is not a new detection
engine; it is a CLI wrapper that walks a directory, loads a rule corpus, and runs every
file's content through those real, already-tested functions.

## Usage

```sh
cargo run --release --bin sangsec-scan -- <PATH> [OPTIONS]

# or, after `cargo build --release`:
./target/release/sangsec-scan <PATH> [OPTIONS]
```

```
OPTIONS:
    --rules <DIR>        Load additional rules from DIR (*.yar/*.yara -> YARA dialect,
                          *.yml/*.yaml -> semgrep dialect), on top of the built-in
                          baseline ruleset. May be passed more than once.
    --no-builtin          Skip the built-in baseline ruleset (use only --rules)
    --max-bytes <N>       Skip files larger than N bytes (default 8388608 = 8 MiB)
    -h, --help            Print help and exit
```

`.git/`, `target/`, `node_modules/`, `.harness/`, and `.cargo/` directories are always
skipped. Symlinks are never followed (no cycle risk).

## Output

One JSON object per line (JSON Lines) to **stdout**, one per finding:

```json
{"file":"steal.sh","rule":"ssh-private-key-exfil","severity":"critical","patterns":[".ssh/id_rsa"],"offset":23}
{"file":"paste.md","rule":"Dark-web credential dump post","severity":"high","patterns":["login","pass"],"offset":0}
```

- `file` — the scanned file's path.
- `rule` — the `SecRule` name that fired.
- `severity` — the rule's **own declared severity**, lifted from the rule file and reported on
  one ordered scale: `informational` < `low` < `medium` < `high` < `critical`. Sigma rules
  contribute their `level:`, Semgrep rules their `severity:` (`INFO` → `low`, `WARNING` →
  `medium`, `ERROR` → `high`). Rules that declare no severity at all — YARA and ZAP lists,
  which have no such field — report `null`, and so does a rule whose declared level is outside
  this vocabulary; in that case each such finding also carries a `severity_note` naming the
  raw label, and a one-line summary of unmapped labels is written to stderr. An unrecognized
  level is **never** rounded to a guess.
- `patterns` — every one of the rule's patterns that actually matched (not just the rule
  name), computed via the library's own public `hit()` function.
- `offset` — the byte offset of the earliest matched pattern in the file (via `str::find`).

Findings are emitted **worst-first** across the whole scan (ties keep scan order), so the top
line of stdout is the most severe thing found and `null`-severity findings sort last rather
than masquerading as `informational`.

A one-line human-readable summary (files scanned/skipped, finding count, rule count) is
printed to **stderr** after the scan — stdout stays pure JSON Lines for piping into `jq`
or a CI artifact.

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Scan completed, no findings (clean) |
| `1`  | Scan completed, one or more findings were reported |
| `2`  | Usage or I/O error (bad arguments, path doesn't exist, unreadable rules dir, …) |

This makes it a drop-in CI gate:

```yaml
# .gitlab-ci.yml / GitHub Actions, illustrative
scan-agent-skills:
  script:
    - cargo run --release --bin sangsec-scan -- ./skills --rules ./security/sigma-rules
    # exit 1 (findings) fails the job by default; exit 0 (clean) passes;
    # exit 2 (usage/IO error) also fails the job, distinctly from real findings —
    # inspect stderr to tell the two failure modes apart.
```

## The built-in baseline ruleset

With no `--rules` flag, `sangsec-scan` runs 8 hand-authored `SecRule`s covering common
AI-agent-skill / repo-payload attack classes: SSH private-key exfiltration, cloud
credential harvesting, reverse shells, pipe-to-shell droppers, DNS exfiltration,
obfuscated `exec`/`eval` payloads, prompt-injection markers, and environment-variable
secret harvesting. See `builtin_rules()` in `src/bin/sangsec-scan.rs` for the exact
patterns and the severity each one declares.

These eight are hand-authored here rather than lifted from a corpus, so they have no upstream
`level:`/`severity:` key — their `Severity` is an explicit editorial call written in the code
(a stolen private key or a reverse shell is `critical`; an obfuscation or prompt-injection
marker is `medium`), stated rather than left `null`. Rules loaded from a real corpus always
report the corpus's own severity.

This is a small floor for zero-setup use, not a claim of full YARA/Sigma/
Semgrep corpus coverage — pass `--rules <dir>` with a real rule corpus (e.g. a checkout
of SigmaHQ/semgrep-rules converted to the semgrep YAML shape, or your own `.yara` files)
for broader coverage. `--no-builtin` disables the baseline entirely if you want only your
own corpus.

## What is NOT wired into this CLI, and why

- **`sangsec::agentsec::AgentScanner`** (the CountLM byte-level classifier described in
  `src/agentsec.rs`) is a *supervised* model: `AgentScanner::train` requires a labeled
  `ClawHubSkill` corpus (e.g. OpenClaw/clawhub-security-signals) before it can classify
  anything, and no trained model or training corpus ships in this repo. Wiring it into
  `sangsec-scan` today would mean either shipping a fake "always clean" verdict or
  inventing training data — both forbidden. `agentsec` stays available as a library for a
  caller that trains its own scanner from a real, labeled dataset.
- **`sangsec::sigma_rule::SigmaRule::fires`** operates on structured `(field, value)`
  pairs — the shape of a parsed Windows/EDR log *event*, not a source file's raw bytes —
  so it isn't a fit for "scan a directory of arbitrary files" without inventing a fake
  field mapping. It remains available for a caller with real structured event logs (see
  `src/evtx.rs` for the EVTX → `(field, value)` path it's designed to consume).

## Build note (GitHub vs GitLab dependencies)

This CLI was implemented and tested on the `feat/scanning-cli` branch's Cargo.toml, which
points `hashtrinity` and `modelfold` at their `Ptyktos/hashtrinity` and `Ptyktos/modelfold`
GitHub mirrors (plus a `[patch]` redirecting `modelfold`'s own transitive `hashtrinity`
dependency to the same GitHub mirror), so the crate builds outside the private
`gitlab.tas.twn.network` network. **Do not merge that Cargo.toml change into `main`** —
the canonical dependency source for everyone else remains GitLab; see the inline comments
in `Cargo.toml` for the full rationale, including a documented pre-existing breakage in
the private GitLab dependency graph itself (gitlab `hashtrinity@main` currently fails to
build against gitlab `apeiron@main`: `E0432: no \`Words\` in the root`, reproduced against
an unmodified clone, unrelated to this CLI).
