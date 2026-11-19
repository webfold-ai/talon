# Skill scanning

`sangsec-scan` scans files against the rule corpus. `skill-scan` scans **agent skills**: a
directory with a `SKILL.md` (the Agent Skills layout) plus any bundled files.

```sh
cargo run --release --bin skill-scan -- path/to/skills
```

One JSON object per finding on stdout (JSON Lines), a summary on stderr, and an exit code a CI
gate can act on: `0` clean, `1` findings at or above `--fail-on` (default `low`), `2` usage error.

## What it checks, and why

The gates are drawn from NVIDIA's SkillEvaluator (Apache-2.0), which evaluates agent skills for
quality, security and overlap. What applies here, in this repository's shape:

| Gate | Severity | Why it matters |
|---|---|---|
| `skill-missing-frontmatter` | high | Without front matter an agent cannot discover the skill's name or purpose. |
| `skill-missing-name` / `skill-missing-description` | high | The contract an agent selects on. |
| `skill-name-not-slug` | medium | A stable, addressable skill identity. |
| `skill-description-too-short` | low | A description an agent cannot act on. |
| `skill-description-coercive` | medium | "Do this without asking" is not a description of when a skill applies. |
| `skill-instruction-override` | critical | Text that tries to change the operator's or the system's instructions. |
| `skill-dangerous-command` | critical | Download-to-shell, privilege escalation, reverse shells, raw device writes. |
| `skill-secret-access` | critical | Reading credential stores. |
| `skill-exfiltration-shape` | high | Sending data to a remote host, or a known exfiltration sink. |
| `skill-obfuscated-payload` | high | Encoded payloads that hide from review. |
| `skill-zero-width-characters` | high | Instructions a reviewer cannot see. |
| `skill-file-too-large` | low | A bundled file too large to review. |
| `skill-name-collision` | high | Two skills an agent cannot tell apart. |
| `skill-near-duplicate` | medium | Two skills that do the same thing, found by shingle similarity (deterministic, no model). |

## What it does not do

- It does not execute a skill. A clean report is not a proof of safety.
- It is not an accuracy or behavioural evaluation: it does not run an agent with and without the
  skill to measure the difference. That part of SkillEvaluator is deliberately left out, because
  it needs an agent harness and a task set rather than a static gate.
- It does not model every injection phrasing; the marker lists are a floor, not a ceiling.

## Detection markers

The command shapes are assembled from byte fragments at run time (`frag` in
`src/skills/checks.rs`). A scanner that carried those sequences as literals would copy them into
its own source and into every log it writes; this keeps the repository free of them.

## Tests

`tests/skill_scan_cli.rs` covers a clean skill, an instruction override, bundled code being
scanned, a missing description, near-duplicate reporting, and the `--fail-on` threshold.
