# talon

Vet untrusted agent skills, repositories and payloads before you run them. talon is a Rust library (`talon`) and a set of scanners: one `SecRule` form that YARA, Sigma, Semgrep and ZAP rules all lift into, a file-tree scanner for CI, a passive web scanner over captured traffic, a Windows event-log reader, and an optional mail filter. The same rule-firing logic exists once and every surface shares it.

[![CI](https://github.com/webfold-ai/talon/actions/workflows/ci.yml/badge.svg)](https://github.com/webfold-ai/talon/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/webfold-ai/talon/badge)](https://securityscorecards.dev/viewer/?uri=github.com/webfold-ai/talon)

## What it is for

- **Vetting something before you run it.** `talon-scan` runs 8 built-in rules over a directory of agent skills, a repository checkout or a payload and reports what fires. `skill-scan` reads skill directories (`SKILL.md` plus bundled files) and flags instruction overrides, risky commands and near-duplicate skills.
- **Running your own corpus in CI.** `--rules <dir>` loads YARA and Semgrep-dialect YAML on top of the built-ins, findings print as JSON Lines and the exit code gates the job.
- **Checking captured web traffic.** `--web` reads a HAR 1.2 export, a WARC or a directory of saved HTML against 53 built-in rules and writes JSONL, JSON, SARIF 2.1.0 or JUnit.
- **Filtering mail.** The optional `mail` feature builds `talon`, an SMTP content filter in the shape Postfix/PMG expects, driven by ClamAV, SpamAssassin-style and Talon corpora, with a quarantine store.

## Surfaces

| Surface | Where | What you get |
|---|---|---|
| Library `talon` | `src/lib.rs` | `lift`, `detect`, `hit` and `fires` over one `SecRule` form; OBSERVE (`observe_binaries`), ENFORCE (`drop_rule`, `kill_cmd`), EDR (`edr_pass`), COMPLY (`parse_controls`, `parse_policy`, `eval_compliance`, `control_status`), SEAL (`seal`, `unseal`), LAW (`load_byte_law`, `frictionless`, `normalize`, `load_grammar`), LINT (`parse_lint_rules`, `lint_path`), SCA (`scan_sbom`), the local store (`SecDb`, `kv_set`, `kv_replay`) and STIX output (`findings_to_stix`). |
| Windows event logs | `src/evtx.rs`, `src/sigma_rule.rs` | `parse_evtx` decodes a `.evtx` file into records (field/value pairs plus rendered text); `parse_sigma_rule` and `SigmaRule::fires` match a Sigma rule's selections and boolean condition over those fields. |
| Web scanner (passive) | `src/web/` | HAR 1.2, WARC and saved-HTML adapters, a 53-rule pack with native predicates and lifted YARA/ZAP lists, a baseline with per-entry expiry, JSONL/JSON/SARIF/JUnit reports, and a disclosure-contact join over the disclosure-lookup CLI's output. It sends no requests. |
| `talon-scan` | `src/bin/talon-scan.rs` | The CLI over the tree scanner and the web scanner, with `--rules`, `--no-builtin`, `--max-bytes`, `--baseline`, `--fail-on`, `--today` and `--disclosure-contacts`. |
| `skill-scan` | `src/bin/skill-scan.rs` | Static quality and security gate for agent skill directories; JSON Lines or `--text`, `--overlap-threshold`, `--fail-on`. |
| `talon` (feature `mail`) | `src/bin/talon.rs` | Mail-security adapter: `serve-pmg` SMTP filter, the four corpora, the quarantine store, and `talon sec` for the library's faces from a shell. |
| Talon Mail (workspace members) | `crates/talon-mail-*` | The mail-authentication platform: SPF, DKIM, DMARC, MTA-STS, TLS-RPT and BIMI checkers and generators, report analysis, offline mail testing, DNS blocklists, the composed health scorecard, lookalike domains, the `talon-mail` CLI and the branding renderer. See [docs/mail-tools.md](docs/mail-tools.md), [docs/mail-findings.md](docs/mail-findings.md) and [docs/mail-design.md](docs/mail-design.md). |

## Quick start

The crate is not on crates.io yet; build it from this repository.

```sh
cargo build --release --bins
./target/release/talon-scan tests/fixtures/mail                      # 8 built-in rules, clean tree
./target/release/talon-scan tests/fixtures/mail --rules rules/darkweb   # + the 25-rule pack
./target/release/talon-scan --web tests/fixtures/web/webfold.warc --format sarif --output web.sarif
cargo build --release --features mail --bin talon
./target/release/talon scan tests/fixtures/mail/payload.txt --ndb-corpus tests/fixtures/mail/sample.ndb
```

The first two paths are in this repository; any directory works. The mail command exits 1 (malicious) for the synthetic payload.

## Rule formats

Every dialect lifts into the same `SecRule` (a name, a list of patterns and an `AnyOf` / `AllOf` / `NOf` condition), and `fires` decides it.

- **YARA**: the `strings:` entries of each rule (literals and `/regex/`, with `nocase`), the `condition:` keyword for `all of` / `any of`. Hex-byte patterns are skipped.
- **Sigma**: the quoted values of a rule's field selections and its `condition`, with the `title:` as the name and `level:` as the severity. Matching runs over structured `(field, value)` pairs, so it needs a parsed event, not a source file.
- **Semgrep**: one rule per rule object, named by `id:`, patterns taken from the literal anchors of every field whose name contains `pattern` (`pattern`, `patterns`, `pattern-either`, `pattern-not`, `metavariable-pattern`), `severity:` mapped onto one ordered scale (`INFO` low, `WARNING` medium, `ERROR` high).
- **ZAP**: XML pattern lists (`type="string"` entries) and the plain-text signature lists, one rule each.
- **The web pack**: rules are data in `rules/web/rules.json`; each one is a native predicate, a `SecRule`, or a lift from a shipped YARA/ZAP list. [docs/WEB-RULES.md](docs/WEB-RULES.md) is the generated catalogue and [SCANNING.md](SCANNING.md) covers usage.

Each dialect lifts a subset of its language; [SCANNING.md](SCANNING.md) and the doc comments on each lifter name it. The extension picks the dialect for `--rules` (`.yar`/`.yara` YARA, `.yml`/`.yaml` Semgrep), so a Sigma rule loaded from a `.yml` file goes through the Semgrep lift and keeps its `level:`.

## Output and CI

### Tree scanning

JSON Lines on stdout, one object per finding, worst-first; a summary line on stderr.

```json
{"file":"bad.sh","offset":26,"patterns":["curl","| bash"],"rule":"pipe-to-shell-dropper","severity":"high"}
```

`severity` is the rule's own declared severity (`critical`, `high`, `medium`, `low`, `informational`) or `null` when the rule declares none; an unrecognised label is reported as `null` with a `severity_note`, never guessed.

| Exit | Meaning |
|---|---|
| 0 | scan completed, no findings |
| 1 | scan completed, findings reported |
| 2 | usage or I/O error (bad argument, missing path, unreadable rules directory) |

### Web scanning

`--format jsonl` (default), `json`, `sarif` (SARIF 2.1.0, accepted by GitHub code scanning) or `junit`. `--fail-on info|low|medium|high|critical|none` sets the gate (default `low`; unrated `--rules` findings always gate). Exit 0 when nothing gates, 1 when something does, 2 on a usage or I/O error, including a corrupt or truncated capture.

`--baseline <file>` suppresses accepted findings until a date. Every entry needs `rule`, `expires` (`YYYY-MM-DD`, valid through the end of that day, UTC) and a non-empty `reason`; `url` and `source` take `*` globs.

```json
{"version":1,"suppressions":[{"rule":"SS-WEB-SECRET-009","url":"https://shop.example.test/*","expires":"2026-12-31","reason":"fixture key"}]}
```

After the expiry date the entry stops suppressing and the finding gates again; `--today` pins the date so a CI run is reproducible. Suppressed findings stay in the report (under `suppressed` in JSON, marked `suppressed` in JSONL, as skipped JUnit cases), but not in the SARIF uploaded to code scanning: that carries only the active findings, so a baselined finding is not an open code-scanning alert.

`--disclosure-contacts <file>` joins the scanned hosts to the disclosure-lookup CLI's output (one JSON object per host: the owner, status and reporting routes) and adds a `disclosure_contacts` section to the JSON report, so a finding comes with where it is reported. talon reads that file and runs no lookup itself; a host no line covers shows no contact, which means nothing is on record, not that no program exists. A line that is not UTF-8 is a warning carrying its line number, never a failed read.

### Tree scanning in CI: the GitHub Action

`action.yml` at the repository root is a composite action: it obtains `talon-scan`, scans a directory or a pull request's changed files, writes SARIF 2.1.0 and uploads it to GitHub code scanning. A workflow in another repository:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      fetch-depth: 0
  - uses: webfold-ai/talon@v0.2.0
    with:
      talon-version: v0.2.0
      path: .
      rules: rules/darkweb
      fail-on: high
      baseline: .github/talon-scan-baseline.json
```

`v0.2.0` is the first release that carries `action.yml`; caretaker's apply creates the tag.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory or file to scan (ignored when `changed-files` is true). |
| `changed-files` | `false` | `true` scans only the pull request's changed files: the base/head SHAs from the event payload, else a `git diff` against the base branch. |
| `rules` | `rules/darkweb` | Rule directory loaded on top of the built-ins. |
| `fail-on` | `high` | Lowest severity that fails the job (`info`…`critical`, or `none`). |
| `baseline` | (none) | Baseline JSON; suppressed findings are still reported, but do not gate, until their entry expires. |
| `sarif` | `talon.sarif` | Where the SARIF report is written. |
| `today` | (none) | Pins the date used for baseline expiry. |
| `category` | `talon` | The code-scanning category, so a self-scan and a PR scan do not overwrite each other. |
| `talon-version` | `v0.2.0` | The tag installed when the action runs outside this repository. `v0.2.0` is the first release that carries this action; caretaker's apply creates it. Inside this repository the checked-out tree is built instead. |

Inside this repository, `.github/workflows/scan.yml` uses it twice: a self-scan of the tree on push to `main` and a changed-files scan of each pull request. Neither job is named `Rust checks` (that name belongs to `ci.yml`; nothing is required on `main` today).


### Skill scanning

`skill-scan <dir>` reads each skill directory (`SKILL.md` plus its bundled files) and reports instruction overrides, risky commands and near-duplicate skills. The near-duplicate check compares two skills by Jaccard similarity over 3-word shingles of their name, description, body and bundled files; `--overlap-threshold` sets the floor and defaults to **0.45**. The reason for 0.45 rather than 0.60: two skills that are the same prose with a word added measure about 0.47, so a 0.60 floor reported nothing for exactly the near-duplicates the gate exists to surface. The default is pinned in `tests/skill_scan_cli.rs` (a 0.461 pair is reported, a 0.391 pair is not).

## Built-in rules

**8 tree rules** (`builtin_rules()` in `src/bin/talon-scan.rs`): `ssh-private-key-exfil` (critical), `cloud-credential-harvesting` (high), `reverse-shell` (critical), `pipe-to-shell-dropper` (high), `dns-exfiltration` (high), `obfuscated-exec` (high), `prompt-injection-marker` (medium), `env-secret-harvesting` (medium).

**53 web rules**, each with an id `SS-WEB-<CATEGORY>-<NNN>`, a severity, a CWE where one applies, a reference and remediation text: 6 critical, 9 high, 19 medium, 13 low, 6 info. The categories are security headers, CORS, cookies, mixed content, forms, SRI, secrets and PII, exposure (error pages, source maps, vulnerable JS libraries, directory listings) and open-redirect reflection.

**The dark-web rule pack** (`rules/darkweb/`, 25 rules in YARA, Sigma and Semgrep form) is data you pass with `--rules rules/darkweb`: crypto, domain, e-mail, hash and onion indicators, ransomware and credential-dump Sigma rules, and a PII redaction Semgrep rule. `talon-scan` loads it at runtime.

## How it compares

The figures for foxguard come from its README at a clone of `0sec-labs/0security` main (read 2026-12-15). The last row is measured by lifting each corpus with the shipped lifters and running every lifted rule over the corpus's own code files.

| Capability | talon | foxguard |
|---|---|---|
| Rule dialects | YARA, Sigma, Semgrep and ZAP lists lifted into one `SecRule` | native tree-sitter rules plus a Semgrep/OpenGrep YAML bridge |
| Taint tracking | none: a rule lifts to its anchors and fires when any anchor matches | yes, 14 languages, cross-file for 8 |
| Dependency scanning | `scan_sbom`: SBOM `package@version` membership against a vulnerability map (`talon sec scan <db> <sbom>`) | SCA over lockfiles (Cargo, npm, pnpm, pip, Poetry, Pipfile) from OSV |
| HAR / WARC / saved HTML | yes: HAR 1.2, WARC, saved-HTML directory | no capture adapters; HTML/JSP/FreeMarker templates are scanned as text |
| EVTX | yes: `parse_evtx` to fields and rendered text, feeding Sigma matching | no |
| Mail | yes: `serve-pmg` SMTP filter, four corpora, quarantine store and admin REST | no |
| Output formats | JSON Lines (tree); JSONL, JSON, SARIF 2.1.0, JUnit (web) | terminal, JSON, SARIF, CycloneDX 1.6 CBOM, Semgrep-compatible JSON |
| CI gating | `--fail-on` and `--baseline` with per-entry expiry (`--today` to pin), plus the `action.yml` composite action that publishes SARIF to code scanning | diff mode against a branch and a baseline file |
| Built-in rule languages | YARA, Sigma, Semgrep and ZAP list lifters, with rule packs as data (8 tree, 53 web, 25 dark-web) | 200+ native rules across 13 source languages, plus a Semgrep bridge |
| Lifting a real corpus | foxguard's 27 YAML rule files lift to 30 rules, 18 of which match; the Semgrep `python/lang/security` subset lifts 93 rules from 90 of 91 files, 83 matching | it is the corpus owner |

## Mail adapter

`talon` is built with `--features mail` and runs in three pieces: a ClamAV-style hash corpus, rule and byte-pattern corpora, and a PMG-shaped SMTP front end.

### Corpora

- **ClamAV `.hdb`/CVD hash database**: `hash:size:name` lines; the message's MD5 is checked for membership (`--corpus`). `talon lift-corpus <cvd> -o <file.s>` emits a lifted manifest.
- **SpamAssassin-style `.cf`**: `body NAME /pattern/flags` and `header NAME FIELD =~ /pattern/flags` rules (`i`, `m`, `s` flags), with `score NAME n` weights and `required_score n` (the sum of matching scores decides).
- **ClamAV `.ndb` hex signatures**: `Name:Target:Offset:HexSignature`; `?` is one nibble, `*` any run, `(aa|bb)` an alternation, and a match is a byte-regex hit.
- **ClamAV `.ldb` logical signatures**: subsignatures combined by a Boolean expression (`&`, `|`, parentheses) over their indexes.

### Scanning a message

```sh
talon scan <file> [--corpus <hdb>] [--rule-corpus <cf>] [--ndb-corpus <ndb>] [--ldb-corpus <ldb>]
```

The exit code is the verdict: `0` benign, `1` malicious, `2` unresolved (no corpus bound, or nothing decided). Any subset of the corpora may be given, and they combine.

### SMTP filter

```sh
talon serve-pmg --corpus <hdb> [--listen 127.0.0.1:10024] [--downstream <addr>]
                [--quarantine-dir <dir>] [--quarantine-db <file>]
                [--rule-corpus <cf>] [--ndb-corpus <ndb>] [--ldb-corpus <ldb>]
```

It speaks the SMTP content-filter wire (`EHLO`, `MAIL`, `RCPT`, `DATA`) that `pmg-smtp-filter` speaks: a malicious message is answered `550 5.7.1 Message rejected by talon (malware)`, a clean one `250`, and a configured `--downstream` relay that cannot be reached answers `451` so the sender retries. `--corpus` is required.

### Quarantine store

A rejected message is written to `--quarantine-dir` as `<unix_ts>-<md5>.eml` plus a `<stem>.json` sidecar (timestamp, md5, sender, recipients, verdict, reason, peer, body length, version). `--quarantine-db` keeps the same rows in a single JSON file instead, with:

```sh
talon quarantine-list <dir>          # read the .json sidecars in a directory
talon quarantine-db-list <db>
talon quarantine-db-release <db> <id>
talon serve-admin --listen 127.0.0.1:8080 --db <db>   # GET /quarantine, POST /quarantine/<id>/release
```

The quarantine is a store, not a sandbox: nothing executes the message.

`talon sec <args>` exposes the library's other faces from the shell (`detect`, `query`, `observe`, `enforce`, `respond`, `ingest`, `scan`, `edr`, `check`, `normalize`, `grammar`, `lint`, `seal`, `unseal`, `comply`); run `talon` with no arguments for the list. The adapter carries no separate licence terms: Apache-2.0, the same as the crate.

## Talon Mail (the workspace members)

The mail-authentication platform lives in this workspace as the `talon-mail-*`
crates under `crates/`: the checkers and generators for SPF, DKIM, DMARC,
MTA-STS, TLS-RPT and BIMI, DMARC and TLS-RPT report analysis, offline mail
testing, DNS blocklists, the composed health scorecard, lookalike-domain
analysis, the `talon-mail` CLI and the branding renderer
(`talon-mail-branding`). The root package `talon` stays the rule engine: every
mail finding is carried through the same `SecRule` form, so there is one
rule-firing implementation, not two.

```sh
cargo build --release -p talon-mail-cli        # the sixteen tools in ./target/release/talon-mail
cargo test --workspace                        # every member plus the root package
```

Bare `cargo` commands at the root still act on the `talon` package alone
(`default-members`), so the quick start above is unchanged. The repository pins
its toolchain in `rust-toolchain.toml`: the declared MSRV (`rust-version` in the
workspace package), with rustfmt and clippy. [docs/mail-design.md](docs/mail-design.md)
is the product design (the record, tenancy, hook options, the archive and the
consumer contracts).

## Build and test

```sh
cargo build --locked --bins
cargo build --locked --features mail --bin talon
cargo test --locked --all-targets        # lib 177 passed, 5 ignored; 53 integration tests
cargo test --features mail --bin talon   # 8 passed
```

`Cargo.lock` is committed and `--locked` builds and tests pass; the git dependencies are pinned to published tags (`apeiron` v0.2.0, `wirefold` v0.2.1, `modelfold` v0.1.2, `verdict` v0.1.1), never a revision or a branch. CI (`.github/workflows/ci.yml`) runs the same `--locked` commands over every target, and `.github/workflows/scan.yml` scans the tree with the action below.

## Boundaries

- **Rule subsets.** Each dialect lifts a documented subset, not the whole language. Unsupported constructs are skipped rather than approximated.
- **Sigma needs structured fields.** A Sigma rule matches `(field, value)` pairs from a parsed event (an EVTX record or a log line you mapped); on a raw source file it has nothing to match.
- **The web scanner is passive and per-response.** It reads one captured exchange at a time, sees static markup only, and can check headers only when the capture carries them (a HAR does; saved HTML and webfold WARCs do not). Secrets are found by pattern and entropy with no liveness check: it never contacts a provider, so a hit can be a public-by-design key and a real credential in an unusual format can be missed.
- **Regexes are a subset.** The matching engine (`apeiron::map::hashtrinity::tregex`) supports literals, character classes, `.`, `\b`, the `\d \w \s` shorthands and alternation groups, but not backreferences or quantified groups (`(ab)+`), so such a regex never matches and its rule never fires.
- **No taint analysis.** talon decides whether a rule's anchors appear; it does not follow data from source to sink. A Semgrep taint rule lifts as an OR of its anchors and fires on a sink alone (measured: a file with only `_testcapi.run_in_subinterp(x, 0)` fires `dangerous-testcapi-run-in-subinterp`). For vulnerabilities in your own code, use a SAST tool with taint tracking (Semgrep, CodeQL, or foxguard).
- **No sandbox and no exploitation.** Every scanner reads bytes and reports; nothing executes the scanned content, and the web scanner sends no requests.

## Known gaps

- **Regex matching is still a subset** (see Boundaries): no backreferences or quantified groups, so a rule using them never fires.
- **The action has no prebuilt release asset.** Outside this repository it builds `talon-scan` from the `v<version>` tag (caretaker's apply produces the tag). When a release asset is published, the action must verify it (a checksum against a pinned value) before running it; until then there is nothing to download.
- **Fixtures.** `tests/fixtures/` holds captured WARC/HAR/EVTX data and synthetic fixtures; review before publishing data from real systems (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Contributors are listed in [CONTRIBUTORS.md](CONTRIBUTORS.md); changes in [CHANGELOG.md](CHANGELOG.md).

## Licence

Apache-2.0. The full text is in [LICENSE](LICENSE), and [NOTICE](NOTICE) carries the copyright line. Third-party rules and fixtures keep their own licences (see [ATTRIBUTION.md](ATTRIBUTION.md)), and dependency licences are listed in [THIRD-PARTY.md](THIRD-PARTY.md).
