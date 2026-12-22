# talon-scan

A real, CI-gate-friendly command-line scanner over talon's own `SecRule` detection
engine — the same `lift_yara` / `lift_sigma` / `lift_semgrep` / `hit` / `fires` functions
in `src/lib.rs` that the library's own test suite exercises. It is not a new detection
engine; it is a CLI wrapper that walks a directory, loads a rule corpus, and runs every
file's content through those real, already-tested functions.

## Usage

```sh
cargo run --release --bin talon-scan -- <PATH> [OPTIONS]

# or, after `cargo build --release`:
./target/release/talon-scan <PATH> [OPTIONS]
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
    - cargo run --release --bin talon-scan -- ./skills --rules ./security/sigma-rules
    # exit 1 (findings) fails the job by default; exit 0 (clean) passes;
    # exit 2 (usage/IO error) also fails the job, distinctly from real findings —
    # inspect stderr to tell the two failure modes apart.
```

## The built-in baseline ruleset

With no `--rules` flag, `talon-scan` runs 8 hand-authored `SecRule`s covering common
AI-agent-skill / repo-payload attack classes: SSH private-key exfiltration, cloud
credential harvesting, reverse shells, pipe-to-shell droppers, DNS exfiltration,
obfuscated `exec`/`eval` payloads, prompt-injection markers, and environment-variable
secret harvesting. See `builtin_rules()` in `src/bin/talon-scan.rs` for the exact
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

## Web scanning

`talon-scan --web` is the **passive** web-security half of what template scanners such as
Nuclei do: it reads traffic that was *already captured* (a webfold crawl, a browser HAR export, a
WARC archive, a directory of saved pages) and checks every response against a built-in rule pack.
It sends no requests, replays nothing and never attempts exploitation. **Active testing (fuzzing,
injection payloads, authentication bypass probes, brute force) is out of scope** and will not be
added to this tool; use ZAP, Burp or Nuclei against systems you are authorised to test for that.

```sh
# crawl -> capture -> gate
webfold ... -o crawl.warc.gz                         # or export a HAR from the browser / CI
talon-scan --web crawl.warc.gz --baseline .talon-baseline.json --format sarif --output web.sarif
echo $?                                               # 0 clean, 1 gating findings, 2 error
```

### Inputs

| Input | Detected by | What is recovered |
|-------|-------------|-------------------|
| HAR 1.2 | `.har` | URL, method, status, request headers (credentials scrubbed), response headers, cookies, body (`content.text`, base64 decoded) |
| WARC | `.warc`, `.warc.gz` | **Standard** `application/http; msgtype=response` records (wget, warcio, Common Crawl): full status, headers, cookies, body (chunked and gzip/deflate decoded). **webfold** records: body and media type only (see below) |
| Saved responses | a directory or a single `.html`/`.js`/`.css`/`.json`/`.map`/`.xml`/`.txt` file | body only; URL from `--base-url` (else `file:///<relative path>`) |

Force an adapter with `--input har|warc|html-dir`. Several inputs may be given in one run.

Every captured exchange is normalised to one record: `{url, method, status, request headers,
response headers, set-cookie list, content-type, body (bounded), source}`.

* **`source`** says where it came from: `har:<file>#entries[<n>]`, `warc:<file>#record[<n>]`,
  `html:<relative path>`.
* **Credentials are scrubbed on ingest.** Cookie values become `[redacted]` (names and attributes
  are kept), `Authorization`/`Cookie`/API-key request header values are dropped, and sensitive
  query parameters and URL fragments are masked in reported URLs. Evidence for secret rules is
  redacted (see below). Nothing downstream can print a live credential that was in the capture.
* **Records without response headers skip header rules** (`headers_captured = false`) instead of
  reporting every header as missing. This applies to saved-HTML directories and to webfold WARCs.

> **webfold WARCs.** `webfold::warc::WarcWriter` (and `WarcWriterV2`) currently write *only the
> response body* as the WARC block, with the page's media type in the WARC `Content-Type` header;
> the HTTP status goes to the `<file>.cdx` sidecar and the response headers are not stored at all.
> `talon-scan` reads that shape (using the sidecar for the status when it sits next to the
> WARC), so content rules (secrets, mixed content, forms, error pages, source maps, JS libraries)
> work on webfold output, but **header, cookie, CORS and redirect rules cannot run** until webfold
> writes standard `application/http; msgtype=response` blocks. Until then use a HAR for those.

### Options

```
--web                 scan captured traffic
--input <KIND>        har | warc | html-dir (default: detect from the path)
--base-url <URL>      html-dir: the URL the directory was served from
--format <FMT>        jsonl (default) | json | sarif | junit
--output <FILE>       write the report here instead of stdout
--baseline <FILE>     suppression file (below)
--fail-on <SEV>       info | low | medium | high | critical | none   (default: low)
--today <YYYY-MM-DD>  override the date used for baseline expiry
--max-body-bytes <N>  body bytes kept per record (default 2097152)
--max-input-bytes <N> bytes read per input, after decompression (default 1073741824)
--disclosure-contacts <FILE> JSON Lines from the disclosure-lookup CLI, joined to the scanned hosts
--rules <DIR>         extra YARA/semgrep rules, matched against response bodies
--no-builtin          skip the built-in web pack (use only --rules)
--list-web-rules      print the built-in rule ids and exit
--print-web-catalogue print the generated rule catalogue and exit
```

Web-only flags without `--web` are rejected rather than ignored. User rules from `--rules` are
lifted with `lift_yara`/`lift_semgrep` exactly as in the source-tree mode and run over each
response body; their findings have `severity: null` (a `SecRule` has none) and always gate.

`--disclosure-contacts` takes the JSON Lines output of the disclosure-lookup CLI (one object per
host: `domain`, `owner`, `status`, `routes` with `route_class`, `type`, `value`, `confidence`)
and joins each scanned host to the line with the longest domain covering it (`www.mozilla.org`
takes the `mozilla.org` line). The result is a `disclosure_contacts` section in `--format json`:
per host, the owner, status and routes, or nothing when no line covers it, which means "no
lookup on record", not "no program". talon reads the file and runs no lookup itself. Bad lines
are warnings on stderr; an unreadable file is exit 2. A line that is not UTF-8 is a bad line
(`line N: not UTF-8`), never a failed read, and a UTF-8 BOM at the start of the file is ignored.

### Rule pack

53 rules in `rules/web/rules.json`, documented in [docs/WEB-RULES.md](docs/WEB-RULES.md)
(generated from the data; a test fails when it is stale). Categories:

* **Security headers**: CSP absent / `'unsafe-inline'` / `'unsafe-eval'` / wildcard sources,
  clickjacking protection (`X-Frame-Options` / `frame-ancestors`), HSTS missing or short,
  `X-Content-Type-Options`, `Referrer-Policy` missing or leaky, `Permissions-Policy`.
* **CORS**: `*` with credentials, cross-origin `Origin` reflected with credentials, `null` origin.
* **Cookies**: `Secure`, `HttpOnly`, `SameSite`, `SameSite=None` without `Secure`, `__Host-` and
  `__Secure-` prefix misuse.
* **Mixed content, forms, SRI**: active and passive `http://` subresources on HTTPS pages, form
  actions over HTTP, password fields over HTTP, POST forms without a CSRF token (advisory),
  third-party scripts and stylesheets without `integrity`.
* **Secrets and PII**: AWS (key ID, secret key), Google (API key, service-account file), Azure
  storage key, GitHub, Stripe live keys, Slack, SendGrid, npm, PEM/PGP private keys, JWTs
  (structurally validated; `alg=none` flagged separately), with an entropy filter and documentation
  placeholders (`AKIA...EXAMPLE`) ignored. E-mail addresses and phone numbers are `info` only.
* **Exposure**: `Server`/`X-Powered-By`/framework version headers, generator meta tags, directory
  listings, stack traces and debug pages, database error messages, source map references and
  served source maps, known-vulnerable JavaScript libraries, open-redirect reflection (advisory).

Rules are data. A rule is one of: a **native** predicate (named function plus `params`, for
example the HSTS minimum age), a **secrule** (patterns in talon's one rule form, decided by
`fires`), or a **lift** from a shipped YARA/Sigma/Semgrep/ZAP-list file (`rules/web/web-errors.yar`
and `sql-errors.txt` are lifted with `lift_yara` and `lift_zap_txt`). Each rule has an id
(`SS-WEB-<CATEGORY>-<NNN>`), a severity, a CWE where one applies, a reference URL, a description
and a remediation.

Advisory rules (`SS-WEB-FORM-003`, `SS-WEB-REDIR-001`) are always `info`, so they are reported but
never fail the run unless you ask for `--fail-on info`.

#### Adding or changing a rule

1. Edit `rules/web/rules.json` (and the `.yar`/`.txt` sources, or `src/web/checks/` for a new
   native predicate registered in `NATIVE`).
2. Add a case for the rule id under `tests/fixtures/web/cases/` (see
   `tests/fixtures/web/README.md`): a minimal mutation of the clean base page that fires it, plus
   near misses that must not. `cargo test --test web_rules` fails if any rule has no case, if the
   clean page is not silent, if a mutation fires anything unexpected, or if a near miss fires.
3. Regenerate the catalogue: `talon-scan --print-web-catalogue > docs/WEB-RULES.md`.

### Output

`--format jsonl` (default) prints one finding per line; `json` prints one document with a summary;
`sarif` is SARIF 2.1.0 (GitHub code scanning accepts it); `junit` is JUnit XML with one failing
test case per gating finding and one passing case per quiet rule. Finding schema
(`talon.web.report/1`, stable keys):

```json
{"rule":"SS-WEB-HDR-001","severity":"medium","advisory":false,
 "title":"Content-Security-Policy header missing",
 "url":"https://shop.example.test/","source":"har:crawl.har#entries[0]","file":"crawl.har",
 "evidence":"Content-Security-Policy header absent",
 "reference":"https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP","cwe":"CWE-693"}
```

* `severity` is one of `critical|high|medium|low|info`, or `null` for `--rules` findings.
* `evidence` is a redacted snippet. Secrets show at most their first four characters and a length
  (`ghp_…[36 more chars redacted]`); e-mail and phone examples are masked; cookie values never
  appear; private keys report only the `-----BEGIN ... PRIVATE KEY-----` header line.
* Output is deterministic: findings are sorted by severity (highest first), rule, URL, source and
  evidence; exact duplicates are dropped; JSON keys are sorted; there are no timestamps. Two runs
  over the same input are byte-identical.

Upload to GitHub code scanning:

```yaml
- run: talon-scan --web crawl.har --format sarif --output web.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: web.sarif }
- run: talon-scan --web crawl.har --baseline .talon-baseline.json   # the gate
```

### Exit codes (web mode)

| Code | Meaning |
|------|---------|
| `0` | no *gating* findings. A finding gates when its severity is at or above `--fail-on` (default `low`); unrated `--rules` findings always gate |
| `1` | one or more gating findings |
| `2` | usage or I/O error, including an unreadable, truncated or corrupt input. The report still contains the findings from records read before the damage, but the run fails: a damaged capture must never look clean |

### Baseline (suppressions with expiry)

```json
{
  "version": 1,
  "suppressions": [
    {
      "rule": "SS-WEB-HDR-012",
      "url": "https://shop.example.test/*",
      "expires": "2027-03-31",
      "reason": "Permissions-Policy rollout tracked in SEC-142"
    }
  ]
}
```

`rule`, `expires` (`YYYY-MM-DD`, valid through the end of that day, UTC) and a non-empty `reason`
are mandatory; `url` and `source` take `*` globs and `evidence_contains` narrows by evidence text.
Unknown keys are an error (a typo like `expiry` must not become a permanent suppression), and
`"rule": "*"` is rejected. After the expiry date the entry stops suppressing and a warning names
it, so the finding fails the build again. Entries that match nothing are reported as stale.
Suppressed findings stay visible: in `json` under `suppressed`, in SARIF as results with an
`external` suppression, and in JUnit as skipped cases. `--today` pins the date for reproducible CI.

### Limits and bounded memory

Records stream through the rules one at a time. Per record, only the first `--max-body-bytes`
(2 MiB) of the body is scanned, so a secret beyond that offset is not seen; truncation is counted
in the summary line. HAR files are parsed one entry at a time (peak memory is the largest entry)
and rejected above `--max-input-bytes`; WARC streams are read with a byte budget after
decompression and header blocks are size-capped, so a decompression bomb ends in an error, not an
out-of-memory kill. Symlinks are never followed in directory mode.

### Limitations (read before trusting a clean result)

* **Passive and per-response.** Rules see one captured exchange at a time. Nothing is probed, so
  a hostile-`Origin` CORS reflection, a missing server-side access check, or an injectable
  parameter is only found if the capture already contains the evidence. There is no cross-record
  correlation.
* **Static markup only.** Tags are read from the response body; content that JavaScript adds at
  runtime (SPA-rendered forms, injected scripts) is invisible.
* **Header rules need captured headers.** Saved HTML and webfold WARCs have none (see above), so a
  clean result there says nothing about headers. Browser HAR exports can omit or alter headers
  (for example `Set-Cookie`, which some tools hide); the HAR `cookies` array is used as a fallback
  but only attributes, not the raw header, are known.
* **CSP analysis is token-level.** It flags `'unsafe-inline'`, `'unsafe-eval'` and `*`, `http:`,
  `https:`, `data:` in the script/object directives and respects nonces, hashes and
  `'strict-dynamic'`. It does not evaluate a full policy, so allow-listed hosts that serve JSONP or
  Angular gadgets, or host wildcards like `*.example.com`, are not flagged.
* **Secrets are pattern + entropy heuristics.** Well-known token formats are matched and
  low-entropy placeholders ignored; there is no liveness check (the scanner never contacts a
  provider), generic or custom secret formats are not covered, and a token split across markup is
  missed. Expect both false positives (public-by-design keys such as Google Maps browser keys or
  Supabase anon JWTs) and false negatives.
* **PII rules are informational.** Phone detection covers separator-formatted 3-3-4 digit numbers
  only; e-mail detection is heuristic. Both are `info`.
* **The vulnerable-library list is deliberately tiny** (seven libraries, see the table in
  [docs/WEB-RULES.md](docs/WEB-RULES.md)); versions come from file names, versioned CDN paths and
  banner comments only, so bundled or banner-less builds are invisible. Use OSV-Scanner, Retire.js
  or a full SCA tool for real coverage. The advisory ids and thresholds should be re-verified
  before you rely on them.
* **Third-party detection is heuristic.** SRI and mixed-content rules use a registrable-domain
  approximation without the public-suffix list, so unusual TLD structures can mis-classify a host.
* **CSRF and open-redirect rules are advisory.** A POST form without a token field may still be
  protected by SameSite cookies or custom headers; redirect reflection compares the captured URL's
  query values with `Location` and cannot see allow-lists.
* **Encoding.** Bodies are decoded as lossy UTF-8 (no charset sniffing). In standard WARCs,
  `br`/`zstd` content-encoded bodies are not decoded; the summary names how many were skipped.
  WARC `request` records are ignored, so request headers (and thus CORS reflection) come from HAR
  only.
* **Custom `--rules`** are matched against bodies only; the matching engine (`apeiron::map::hashtrinity::tregex`)
  supports a regex subset (no groups or backreferences), so complex regexes may silently never
  match.
* **Not a replacement** for an authenticated, active scanner or a manual review.

### How this was tested

The rule pack is verified by fixtures (`tests/web_rules.rs`: a clean page that must trigger
nothing, one minimal mutation per rule that must trigger exactly that rule, near misses that must
not, removal of the rule removes the finding, thresholds are read from data, no secret reaches any
output format), adapters by unit tests plus byte-exact webfold WARC output and hand-built HAR/WARC
files (`tests/web_scan_cli.rs` runs the real binary for exit codes, formats, baseline expiry and
determinism). Not verified: real browser (Chrome/Firefox) HAR exports, large real-world WARCs
(Common Crawl), and an end-to-end live webfold crawl (its SSRF policy refuses loopback targets and
the build sandbox has no public test site).

## The skills scanner (`skill-scan`)

`skill-scan` is a separate binary (not a `talon-scan` mode): it reads skill directories (`SKILL.md` plus bundled files) and reports instruction overrides, risky commands, missing descriptions and near-duplicate skills. The near-duplicate check compares two skills by Jaccard similarity over 3-word shingles of their name, description, body and bundled files. `--overlap-threshold` sets the floor and defaults to **0.45**; the reason is that two skills that are the same prose with a word added measure about 0.47, so a 0.60 floor reported nothing for exactly the near-duplicates the gate exists to surface. The default is pinned by `tests/skill_scan_cli.rs` (a 0.461 pair is reported, a 0.391 pair is not).

## What is NOT wired into this CLI, and why

- **`talon::agentsec::AgentScanner`** (the CountLM byte-level classifier described in
  `src/agentsec.rs`) is a *supervised* model: `AgentScanner::train` requires a labeled
  `ClawHubSkill` corpus (e.g. OpenClaw/clawhub-security-signals) before it can classify
  anything, and no trained model or training corpus ships in this repo. Wiring it into
  `talon-scan` today would mean either shipping a fake "always clean" verdict or
  inventing training data — both forbidden. `agentsec` stays available as a library for a
  caller that trains its own scanner from a real, labeled dataset.
- **`talon::sigma_rule::SigmaRule::fires`** operates on structured `(field, value)`
  pairs — the shape of a parsed Windows/EDR log *event*, not a source file's raw bytes —
  so it isn't a fit for "scan a directory of arbitrary files" without inventing a fake
  field mapping. It remains available for a caller with real structured event logs (see
  `src/evtx.rs` for the EVTX → `(field, value)` path it's designed to consume).
