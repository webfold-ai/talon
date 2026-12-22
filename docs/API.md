# API reference

The public surface of the `talon` library, from `cargo doc --no-deps`. One line per
public item: the declaration is the source of truth and the line is its own doc comment.
`tests/api_docs.rs` fails when a public item in `src/` is missing here, so the page cannot
drift silently.

The `talon` mail adapter is the binary `talon` behind the `mail` feature
(`src/bin/talon.rs`), not a library surface; it is documented in [SCANNING.md](../SCANNING.md).

## Contents

- [talon (crate root)](#talon-crate-root)
- [talon::agentsec](#talonagentsec)
- [talon::evtx](#talonevtx)
- [talon::regex_lite](#talonregex_lite)
- [talon::sigma_rule](#talonsigma_rule)
- [talon::skills](#talonskills)
- [talon::skills::checks](#talonskillschecks)
- [talon::skills::overlap](#talonskillsoverlap)
- [talon::stix](#talonstix)
- [talon::toolpolicy](#talontoolpolicy)
- [talon::web](#talonweb)
- [talon::web::adapters](#talonwebadapters)
- [talon::web::adapters::har](#talonwebadaptershar)
- [talon::web::adapters::htmldir](#talonwebadaptershtmldir)
- [talon::web::adapters::warc](#talonwebadapterswarc)
- [talon::web::baseline](#talonwebbaseline)
- [talon::web::catalogue](#talonwebcatalogue)
- [talon::web::checks](#talonwebchecks)
- [talon::web::checks::cookies](#talonwebcheckscookies)
- [talon::web::checks::cors](#talonwebcheckscors)
- [talon::web::checks::disclosure](#talonwebchecksdisclosure)
- [talon::web::checks::headers](#talonwebchecksheaders)
- [talon::web::checks::jslibs](#talonwebchecksjslibs)
- [talon::web::checks::markup](#talonwebchecksmarkup)
- [talon::web::cli](#talonwebcli)
- [talon::web::contact](#talonwebcontact)
- [talon::web::html](#talonwebhtml)
- [talon::web::record](#talonwebrecord)
- [talon::web::report](#talonwebreport)
- [talon::web::rules](#talonwebrules)
- [talon::web::util](#talonwebutil)

## talon (crate root)

Source: `src/lib.rs`.

| Item | Kind | Description |
|---|---|---|
| `agentsec` | mod | — |
| `evtx` | mod | — |
| `regex_lite` | mod | — |
| `sigma_rule` | mod | — |
| `skills` | mod | — |
| `stix` | mod | — |
| `toolpolicy` | mod | — |
| `web` | mod | — |
| `lean_trim()` | fn | Trims ASCII whitespace exactly: only {' ', '\t', '\r', '\n'} from both ends, not Rust's |
| `lean_to_lower()` | fn | Lowercases ASCII letters only: 'A'..='Z' become 'a'..='z' and everything else is |
| `Cond` | enum | — |
| `Severity` | enum | A rule's own declared severity, lifted from whichever vocabulary the dialect uses, onto ONE |
| `as_str()` | fn | The wire/JSON spelling ("high", "critical", …) — the same words Sigma uses |
| `from_label()` | fn | Map a rule's own severity LABEL (Sigma level:, Semgrep severity:) onto the scale, |
| `SecRule` | struct | — |
| `new()` | fn | A rule with no declared severity (YARA/ZAP, hand-authored builtins that predate the |
| `with_severity()` | fn | A rule with a declared severity (no unknown label) |
| `hit()` | fn | A pattern matches iff it occurs in the target: substring for a plain literal, or a real regex |
| `cond_fires()` | fn | Does a condition fire, given how many of a rule's total patterns matched? Type-agnostic — |
| `fires()` | fn | The rule fires (= friction, the threat) iff its condition holds over the matched patterns |
| `lift_yara()` | fn | YARA → SecRules: each rule block's strings: section becomes the patterns (literal or |
| `lift_sigma()` | fn | Sigma → one SecRule: the quoted field-values are the patterns (single OR double |
| `anchor_rule_frequency()` | fn | The B/U accumulator over a LOADED rule corpus (count, don't |
| `drop_common_anchors()` | fn | The derived codebook, applied: drop anchors that recur across more than max_fraction of the |
| `RuleSchema` | struct | Which field NAMES mean "this object is a rule" / "this field carries match-pattern text", |
| `default_security_rule()` | fn | The semgrep/opengrep convention — an id-like field plus one or more pattern-named |
| `lift_rules_from_syntax()` | fn | Walk ANY parsed YAML/JSON tree and emit one SecRule per rule-shaped object found — the |
| `lift_semgrep()` | fn | Semgrep → one SecRule PER rule via the generic structural walk (real YAML parsing, not line- |
| `lift_zap_xml()` | fn | ZAP's XML pattern-list format → one SecRule (AnyOf — any known error-string present is |
| `lift_zap_txt()` | fn | ZAP's plain-text pattern-list format (#-commented, one signature per line, |
| `lift()` | fn | The lift dispatcher — the only per-dialect code is one parser into the one form |
| `detect()` | fn | DETECT: the rules that fire on the target — the friction verdict |
| `scan_sbom()` | fn | SCAN (SCA): SBOM package@version lines ⋈ the loaded vulnerability advisory DB (membership, |
| `observe_binaries()` | fn | OBSERVE: fold a Tetragon JSON event stream → the exec'd binaries (the 4th-face process chain) |
| `drop_rule()` | fn | The NETWORK -1 cut: the nftables + iptables drop rule for an IOC IP |
| `kill_cmd()` | fn | The PROCESS -1 cut: the kill action |
| `Control` | struct | — |
| `PolicyRule` | struct | — |
| `parse_controls()` | fn | — |
| `parse_policy()` | fn | — |
| `control_status()` | fn | A control's status: VIOLATED if any violates rule for it matches a finding, else |
| `eval_compliance()` | fn | The compliance posture: each loaded control mapped to its status |
| `Proc` | struct | — |
| `parse_procs()` | fn | — |
| `EdrFinding` | struct | One process's EDR verdict for a snapshot pass — the per-node friction residual, why it fired, |
| `edr_pass()` | fn | One EDR pass over a snapshot — encircle the process Web (Σ residual over every node), locate |
| `seal()` | fn | Seal a resource: cone = data XOR fresh pad (confidentiality — the dropped window), tag = |
| `unseal()` | fn | Unseal: verify the integrity witness BEFORE delivery (refuses on tamper), then the section |
| `UnsealResult` | enum | — |
| `ByteLaw` | struct | — |
| `valid()` | fn | — |
| `load_byte_law()` | fn | Load a per-atom byte grammar: each non-comment line's first character is a forbidden atom |
| `frictionless()` | fn | — |
| `normalize()` | fn | Project to the legal language: filter out every forbidden byte |
| `Grammar` | struct | — |
| `friction()` | fn | A trace is friction iff its class-sequence drives the grammar's DFA to FIRE |
| `class_of_pub()` | fn | — |
| `load_grammar()` | fn | Parse a grammar file: class <name> <tok…> and rule <from> <class> <to> (to = FIRE is |
| `LintRules` | struct | — |
| `parse_lint_rules()` | fn | Load a ruleset: line-length N · marker <word> · enable <rule> (one per line) |
| `lint_path()` | fn | Lint a path (file or directory) |
| `SharedSecDb` | type | A shared sec-KV store: rows by (namespace, key), one JSON file |
| `SecDb` | struct | A shared sec-KV store: rows by (namespace, key), one JSON file |
| `open_sec_db()` | fn | path is a DIRECTORY, auto-created (including any missing parents) if it doesn't exist yet — |
| `kv_set()` | fn | — |
| `kv_replay()` | fn | — |
| `BackupRecord` | struct | A single backup record — the state of one snapshot |
| `BackupPolicy` | struct | Backup policy for a service — the legal RPO/retention constraints |
| `BackupCompliance` | struct | Backup compliance result — one service's status relative to policy |
| `check_backup_compliance()` | fn | Check a single service's backup compliance |
| `probe_backup_roundtrip()` | fn | Round-trip probe: snapshot -> restore -> query = same answer |
| `flexprice_backup_policies()` | fn | Default backup policies for the service catalogue |

## talon::agentsec

Source: `src/agentsec.rs`.

| Item | Kind | Description |
|---|---|---|
| `FileKind` | enum | Recognized skill file types for separate byte-model treatment |
| `Verdict` | enum | Scanner verdict for a single skill artifact |
| `is_safe()` | fn | True if the artifact is considered safe to execute |
| `is_threat()` | fn | True if the artifact is malicious or suspicious (OOD) |
| `ClawHubSkill` | struct | A single skill artifact: parsed from a ClawHub bundle file |
| `ScannerConfig` | struct | Scanner configuration |
| `AgentScanner` | struct | The AI Agent security scanner — CountLM byte models for per-class detection |
| `new()` | fn | Create a new scanner with the given configuration |
| `train()` | fn | Train the scanner on labeled ClawHub skills |
| `scan_skill()` | fn | Scan a single skill artifact |
| `scan_batch()` | fn | Scan a batch of skills |
| `classes()` | fn | Known class labels the scanner was trained on |
| `memory_footprint()` | fn | Estimated memory footprint of the trained scanner (bytes) |
| `summary()` | fn | Summary of scanner state |
| `parse_clawhub_jsonl()` | fn | Parse a ClawHub skill bundle from its JSONL representation, using wirefold's |
| `load_clawhub_dataset()` | fn | Load a ClawHub dataset directory (one .jsonl file per skill) |
| `DisagreementReport` | struct | Results of a scanner-disagreement test |
| `evaluate_scanner()` | fn | Evaluate the scanner against the ground-truth labels in the dataset |

## talon::evtx

Source: `src/evtx.rs`.

| Item | Kind | Description |
|---|---|---|
| `EvtxRecord` | struct | One decoded EVTX record, flattened to element.path / element@attr -> value pairs (the |
| `parse_evtx()` | fn | Parse a whole .evtx file into its decoded records |
| `NULL` | const | — |
| `STRING` | const | — |
| `ANSI_STRING` | const | — |
| `INT8` | const | — |
| `UINT8` | const | — |
| `INT16` | const | — |
| `UINT16` | const | — |
| `INT32` | const | — |
| `UINT32` | const | — |
| `INT64` | const | — |
| `UINT64` | const | — |
| `REAL32` | const | — |
| `REAL64` | const | — |
| `BOOL` | const | — |
| `BINARY` | const | — |
| `GUID` | const | — |
| `SIZE_T` | const | — |
| `FILETIME` | const | — |
| `SYSTIME` | const | — |
| `SID` | const | — |
| `HEX32` | const | — |
| `HEX64` | const | — |
| `BINXML` | const | — |

## talon::regex_lite

Source: `src/regex_lite.rs`.

| Item | Kind | Description |
|---|---|---|
| `Regex` | struct | — |
| `compile()` | fn | Compile a pattern into a Regex, or None if it uses a construct this engine doesn't |
| `is_match()` | fn | Does the pattern occur anywhere in text? (Sigma \|re search semantics, not full-match.) |

## talon::sigma_rule

Source: `src/sigma_rule.rs`.

| Item | Kind | Description |
|---|---|---|
| `FieldModifier` | enum | How a field's value is compared against a Sigma pattern — Sigma's field modifiers |
| `FieldMatch` | struct | One Field\|modifier: value(s) line — all is Sigma's \|all suffix: AND across values |
| `matches()` | fn | Sigma's own spec: string comparisons are CASE-INSENSITIVE by default (the \|cased |
| `Selection` | struct | A named selection: Sigma's "list of maps" shape is OR across list items, each item AND across |
| `fires()` | fn | — |
| `CondExpr` | enum | The condition expression - a boolean over a NAME-keyed match vector, since Sigma addresses |
| `eval()` | fn | — |
| `SigmaRule` | struct | A real Sigma rule: named selections + the parsed boolean condition over their names |
| `fires()` | fn | — |
| `parse_sigma_rule()` | fn | Parse a whole Sigma rule's detection: block into named selections + the boolean condition |

## talon::skills

Source: `src/skills/mod.rs`.

| Item | Kind | Description |
|---|---|---|
| `checks` | mod | — |
| `overlap` | mod | — |
| `Report` | struct | Everything the scan found |
| `worst()` | fn | The highest severity present, if any |
| `count_at_or_above()` | fn | How many findings are at or above severity |
| `discover()` | fn | Find every SKILL.md under root |
| `load_skill()` | fn | Load one skill: its front matter, its SKILL.md, and its bundled reviewable files |
| `scan()` | fn | Scan every skill under the given paths |

## talon::skills::checks

Source: `src/skills/checks.rs`.

| Item | Kind | Description |
|---|---|---|
| `Severity` | enum | Severity, ordered |
| `as_str()` | fn | — |
| `Finding` | struct | One gate firing |
| `Skill` | struct | A skill directory with its parsed front matter |
| `parse_front_matter()` | fn | Parse the --- YAML front matter of a SKILL.md |
| `check_contract()` | fn | Check the skill's contract: front matter, required keys, slug shape, description quality |
| `check_security()` | fn | Check SKILL.md prose and every bundled file for the security shapes above |
| `is_reviewable()` | fn | True when the path looks like a bundled file worth reviewing (source, script, config) |

## talon::skills::overlap

Source: `src/skills/overlap.rs`.

| Item | Kind | Description |
|---|---|---|
| `jaccard()` | fn | Jaccard similarity of two shingle sets |
| `Overlap` | struct | One overlapping pair |
| `find_overlaps()` | fn | Pairs of skills that are near-duplicates, most similar first |
| `name_collisions()` | fn | Skills that claim the same name: an agent cannot tell them apart |

## talon::stix

Source: `src/stix.rs`.

| Item | Kind | Description |
|---|---|---|
| `StixBundle` | struct | A STIX 2.1 bundle |
| `StixObject` | enum | — |
| `Finding` | type | One row of talon findings: (rule_name, matched_text) |
| `findings_to_stix()` | fn | One row of talon findings: (rule_name, matched_text) |
| `render_stix_json()` | fn | Render the bundle as a STIX 2.1 JSON document |
| `bundle_id_for()` | fn | Build a deterministic bundle id from a run timestamp + rule count |
| `identity_id()` | fn | Identity id used by talon |

## talon::toolpolicy

Source: `src/toolpolicy.rs`.

| Item | Kind | Description |
|---|---|---|
| `CredentialRef` | struct | A credential the tool may receive: a reference into a secret store, the env var |
| `ToolRule` | struct | What one tool is allowed to do |
| `argv_allowed()` | fn | Does argv match any declared prefix? |
| `fs_read_allowed()` | fn | — |
| `fs_write_allowed()` | fn | — |
| `net_allowed()` | fn | — |
| `credential_for()` | fn | The credential reference for env_var, if this tool may receive one |
| `Decision` | enum | The verdict: a value, not an error — the caller learns WHICH rule denied |
| `ToolPolicy` | struct | The fail-closed profile |
| `new()` | fn | — |
| `declare()` | fn | Declare (or replace) a tool's rule |
| `declared()` | fn | Is this tool declared at all? |
| `check()` | fn | The check: fail-closed on every axis |
| `check_net()` | fn | L7-ish check: may this tool talk to host? |
| `credential()` | fn | May the broker inject env_var for tool? Returns the reference to resolve |
| `denial_count()` | fn | Denial count for one tool (the audit read) |
| `gh_readonly_profile()` | fn | nono's README profile, expressed: the agent may call gh, gh only gets a |

## talon::web

Source: `src/web/mod.rs`.

| Item | Kind | Description |
|---|---|---|
| `adapters` | mod | — |
| `baseline` | mod | — |
| `catalogue` | mod | — |
| `checks` | mod | — |
| `cli` | mod | — |
| `contact` | mod | — |
| `html` | mod | — |
| `record` | mod | — |
| `report` | mod | — |
| `rules` | mod | — |
| `util` | mod | — |
| `ScanOptions` | struct | What to scan and how |
| `ScanStats` | struct | Aggregate adapter statistics across all inputs |
| `ScanOutcome` | struct | Result of [scan]: sorted, de-duplicated findings plus per-input errors |
| `scan()` | fn | Run the rule pack over every input |

## talon::web::adapters

Source: `src/web/adapters/mod.rs`.

| Item | Kind | Description |
|---|---|---|
| `har` | mod | — |
| `htmldir` | mod | — |
| `warc` | mod | — |
| `DEFAULT_MAX_BODY_BYTES` | const | Default per-record body cap: 2 MiB |
| `DEFAULT_MAX_INPUT_BYTES` | const | Default per-record body cap: 2 MiB |
| `Limits` | struct | Default per-record body cap: 2 MiB |
| `InputKind` | enum | Which adapter to use for an input path |
| `parse()` | fn | Parse the --input flag value (har, warc, html-dir) |
| `detect()` | fn | Guess the adapter from the path: directories and single saved text files (.html, .js, |
| `AdapterStats` | struct | Counters an adapter reports back; surfaced in the scan summary so nothing is dropped silently |
| `read_input()` | fn | Read path with the adapter for kind, calling sink once per record |

## talon::web::adapters::har

Source: `src/web/adapters/har.rs`.

| Item | Kind | Description |
|---|---|---|
| `read()` | fn | Read a HAR file, calling sink once per usable entry |

## talon::web::adapters::htmldir

Source: `src/web/adapters/htmldir.rs`.

| Item | Kind | Description |
|---|---|---|
| `read()` | fn | Read a directory (or a single saved file) of responses |

## talon::web::adapters::warc

Source: `src/web/adapters/warc.rs`.

| Item | Kind | Description |
|---|---|---|
| `read()` | fn | Read a WARC file, calling sink once per response record |

## talon::web::baseline

Source: `src/web/baseline.rs`.

| Item | Kind | Description |
|---|---|---|
| `Suppression` | struct | One suppression entry |
| `Baseline` | struct | A parsed baseline file |
| `Applied` | struct | Result of applying a baseline to a finding list |
| `parse()` | fn | Parse and validate a baseline document |
| `apply()` | fn | Split findings into active and suppressed as of today |

## talon::web::catalogue

Source: `src/web/catalogue.rs`.

| Item | Kind | Description |
|---|---|---|
| `markdown()` | fn | Render the catalogue Markdown (deterministic) |

## talon::web::checks

Source: `src/web/checks/mod.rs`.

| Item | Kind | Description |
|---|---|---|
| `cookies` | mod | — |
| `cors` | mod | — |
| `disclosure` | mod | — |
| `headers` | mod | — |
| `jslibs` | mod | — |
| `markup` | mod | — |
| `Hit` | struct | One thing a check found in a record |
| `new()` | fn | — |
| `Ctx` | struct | A record plus lazily computed, shared derived data |
| `new()` | fn | — |
| `tags()` | fn | Tags of the body, tokenized once per record |
| `CheckFn` | type | Signature every native check implements |
| `NATIVE` | const | Signature every native check implements |
| `lookup()` | fn | Look a native check up by name |
| `param_u64()` | fn | Read a numeric parameter from a rule's params object |
| `param_strs()` | fn | Read a string-array parameter from a rule's params object |

## talon::web::checks::cookies

Source: `src/web/checks/cookies.rs`.

| Item | Kind | Description |
|---|---|---|
| `missing_secure()` | fn | — |
| `missing_httponly()` | fn | — |
| `missing_samesite()` | fn | — |
| `samesite_none_insecure()` | fn | — |
| `host_prefix_misuse()` | fn | — |
| `secure_prefix_misuse()` | fn | — |

## talon::web::checks::cors

Source: `src/web/checks/cors.rs`.

| Item | Kind | Description |
|---|---|---|
| `wildcard_credentials()` | fn | — |
| `reflected_credentials()` | fn | — |
| `null_credentials()` | fn | — |

## talon::web::checks::disclosure

Source: `src/web/checks/disclosure.rs`.

| Item | Kind | Description |
|---|---|---|
| `server_version()` | fn | — |
| `x_powered_by()` | fn | — |
| `framework_version_headers()` | fn | — |
| `sourcemap_reference()` | fn | — |
| `sourcemap_served()` | fn | — |
| `open_redirect()` | fn | — |

## talon::web::checks::headers

Source: `src/web/checks/headers.rs`.

| Item | Kind | Description |
|---|---|---|
| `Csp` | struct | One parsed Content-Security-Policy |
| `parse()` | fn | — |
| `directive()` | fn | — |
| `script_directive()` | fn | The directive governing script execution: script-src, else default-src |
| `enforced_policies()` | fn | All *enforced* CSPs for the record: every Content-Security-Policy header plus any |
| `csp_missing()` | fn | — |
| `csp_unsafe_inline()` | fn | — |
| `csp_unsafe_eval()` | fn | — |
| `csp_wildcard()` | fn | — |
| `framing_unprotected()` | fn | — |
| `xfo_weak()` | fn | — |
| `hsts_missing()` | fn | — |
| `hsts_max_age()` | fn | max-age from an HSTS header value (None if absent or unparsable) |
| `hsts_short()` | fn | — |
| `xcto_missing()` | fn | — |
| `referrer_policy_missing()` | fn | — |
| `referrer_policy_weak()` | fn | — |
| `permissions_policy_missing()` | fn | — |

## talon::web::checks::jslibs

Source: `src/web/checks/jslibs.rs`.

| Item | Kind | Description |
|---|---|---|
| `Library` | struct | One entry of the curated table |
| `table()` | fn | The parsed table |
| `parse_table()` | fn | Parse the table JSON |
| `parse_version()` | fn | "3.4.1" -> [3, 4, 1] |
| `cmp_version()` | fn | Compare versions numerically, padding with zeros |
| `is_vulnerable()` | fn | Is this version affected according to the table? |
| `vulnerable_js_library()` | fn | — |

## talon::web::checks::markup

Source: `src/web/checks/markup.rs`.

| Item | Kind | Description |
|---|---|---|
| `mixed_active()` | fn | — |
| `mixed_passive()` | fn | — |
| `form_insecure_action()` | fn | — |
| `password_over_http()` | fn | — |
| `form_csrf_missing()` | fn | — |
| `sri_missing()` | fn | — |
| `generator_meta()` | fn | — |

## talon::web::cli

Source: `src/web/cli.rs`.

| Item | Kind | Description |
|---|---|---|
| `EXIT_CLEAN` | const | Exit code: scan completed, no gating findings |
| `EXIT_FINDINGS` | const | Exit code: scan completed, no gating findings |
| `EXIT_ERROR` | const | Exit code: scan completed, no gating findings |
| `WebCliOptions` | struct | Exit code: scan completed, no gating findings |
| `WebCliResult` | struct | What the caller should emit |
| `run()` | fn | Run a web scan end to end |

## talon::web::contact

Source: `src/web/contact.rs`.

| Item | Kind | Description |
|---|---|---|
| `Route` | struct | One reporting route, as the lookup CLI named it |
| `Disclosure` | struct | One line of the lookup CLI's output |
| `Contact` | struct | A scanned host joined to the disclosure that covers it |
| `under()` | fn | True when host is domain or a subdomain of it (a label boundary, never a string suffix) |
| `parse_jsonl()` | fn | Parse JSON Lines in the lookup CLI's shape |
| `parse_jsonl_str()` | fn | [parse_jsonl] over text already decoded as UTF-8 |
| `join()` | fn | Join scanned hosts to disclosures: each host takes the disclosure with the longest domain it |

## talon::web::html

Source: `src/web/html.rs`.

| Item | Kind | Description |
|---|---|---|
| `MAX_TAGS` | const | Upper bound on tags yielded per document (a hostile body cannot make rules do unbounded work) |
| `Tag` | struct | Upper bound on tags yielded per document (a hostile body cannot make rules do unbounded work) |
| `attr()` | fn | Value of the first attribute with this (lower-case) name |
| `has_attr()` | fn | Whether an attribute is present (value may be empty) |
| `attr_has_token()` | fn | Does the whitespace-separated attribute value contain this token (case-insensitive)? |
| `tags()` | fn | Tokenize html into tags |

## talon::web::record

Source: `src/web/record.rs`.

| Item | Kind | Description |
|---|---|---|
| `REDACTED` | const | Placeholder written in place of a scrubbed credential value |
| `WebRecord` | struct | One captured HTTP exchange, normalised across HAR, WARC and saved-HTML sources |
| `new()` | fn | A fresh record with defaults (GET, status unknown, no headers captured) |
| `header()` | fn | First response header with this (case-insensitive) name |
| `headers_named()` | fn | Every response header with this (case-insensitive) name, in capture order |
| `request_header()` | fn | First request header with this (case-insensitive) name |
| `media_type()` | fn | Media type of content_type without parameters, lower-cased |
| `is_html()` | fn | An HTML document (text/html, application/xhtml+xml) |
| `is_script()` | fn | JavaScript, by media type or by a .js/.mjs URL path |
| `is_stylesheet()` | fn | CSS, by media type or a .css URL path |
| `is_json()` | fn | JSON, by media type |
| `is_active_content()` | fn | Document types browsers will sniff or execute: HTML, script, stylesheet, JSON |
| `path_ends_with()` | fn | Final path component test, ignoring the query string |
| `url_parts()` | fn | Parsed URL, if absolute |
| `is_https()` | fn | https URL |
| `is_http()` | fn | Plain http URL |
| `is_2xx()` | fn | Status in 200..=299 |
| `is_3xx()` | fn | Status in 300..=399 |
| `set_response_headers()` | fn | Replace a response-header list with its normalised form: Set-Cookie lines are moved to |
| `set_request_headers()` | fn | Store request headers with credential values scrubbed |
| `scrub_set_cookie()` | fn | Keep a Set-Cookie line's name and attributes but scrub its value |
| `is_text_media_type()` | fn | True for media types whose body is worth decoding as text for content rules |
| `bounded_text()` | fn | Decode body bytes as lossy UTF-8, enforcing max bytes |
| `Cookie` | struct | Parsed Set-Cookie attributes |
| `parse()` | fn | Parse a (scrubbed or raw) Set-Cookie header value |
| `is_session_like()` | fn | Does the cookie name look like it carries a session or credential? Anti-CSRF cookies are |

## talon::web::report

Source: `src/web/report.rs`.

| Item | Kind | Description |
|---|---|---|
| `Format` | enum | Supported output formats |
| `parse()` | fn | — |
| `ReportInput` | struct | Everything a writer needs |
| `is_gating()` | fn | Does this finding fail the run under the fail_on threshold? |
| `sort_findings()` | fn | Sort findings into the canonical order and drop exact duplicates |
| `render()` | fn | Render in the requested format |
| `xml_escape()` | fn | Escape text for XML and drop characters XML 1.0 cannot represent |

## talon::web::rules

Source: `src/web/rules.rs`.

| Item | Kind | Description |
|---|---|---|
| `Severity` | enum | Finding severity, ordered Info < Low < Medium < High < Critical |
| `ALL` | const | — |
| `parse()` | fn | — |
| `as_str()` | fn | — |
| `sarif_level()` | fn | SARIF level |
| `security_score()` | fn | GitHub code-scanning security-severity (CVSS-like 0-10 bucket midpoint) |
| `Req` | enum | Preconditions a record must meet before a rule runs |
| `name()` | fn | — |
| `Validator` | enum | Post-filter applied to each pattern match |
| `Redact` | enum | How the evidence for a match is rendered |
| `PatternCheck` | struct | A pattern-based check (secrule or lift) |
| `Check` | enum | What a rule runs |
| `Rule` | struct | One rule of the pack |
| `Finding` | struct | A finding before baseline suppression |
| `RuleSet` | struct | The loaded pack plus any user-supplied extra rules |
| `builtin()` | fn | The built-in web pack |
| `empty()` | fn | A pack with no built-in rules (only --rules content) |
| `from_json()` | fn | Parse a rules.json document |
| `add_custom()` | fn | Add user rules (lifted from YARA / semgrep dialects) |
| `rule()` | fn | — |
| `evaluate()` | fn | Run every applicable rule over one record, appending findings to out |
| `find_spans()` | fn | All non-overlapping spans of pat in target, with exactly the matching semantics of |

## talon::web::util

Source: `src/web/util.rs`.

| Item | Kind | Description |
|---|---|---|
| `UrlParts` | struct | A URL split into the few parts the scanner reasons about |
| `parse_url()` | fn | Split an absolute scheme://authority/path?query#fragment URL |
| `percent_decode()` | fn | Decode %XX escapes and + (as space) in a query component |
| `query_pairs()` | fn | Parse a query string into decoded (name, value) pairs |
| `redact_url()` | fn | Remove URL userinfo and mask the values of credential-looking query parameters, so a URL can |
| `same_site()` | fn | Heuristic "same site" test without a public-suffix list: equal hosts, or hosts sharing the |
| `shannon_entropy()` | fn | Shannon entropy in bits per character over the bytes of s (0.0 for the empty string) |
| `base64_decode_bounded()` | fn | Decode standard or URL-safe base64 (padding optional, ASCII whitespace ignored), producing at |
| `glob_match()` | fn | *-glob match (* matches any run of characters, including none); everything else literal |
| `Date` | struct | A calendar date, ordered chronologically |
| `parse()` | fn | Parse a strict YYYY-MM-DD date, validating month length and leap years |
| `today_utc()` | fn | Today's date in UTC, from the system clock |
| `from_unix_days()` | fn | Civil date from days since 1970-01-01 (Howard Hinnant's civil_from_days) |
| `fnv1a_hex()` | fn | FNV-1a 64-bit, rendered as 16 hex digits |
| `truncate_chars()` | fn | Truncate to at most max characters, appending an ellipsis marker when cut |
