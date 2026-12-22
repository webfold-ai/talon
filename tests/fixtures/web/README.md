# Web scan fixtures

* `base.json` - a deliberately clean HTTPS page. Every rule must stay silent on it.
* `cases/*.json` - one entry per rule id: `ops` (a minimal mutation of the base page that must make
  the rule fire), `expect` (text the evidence must contain), `also` (other rules the same mutation
  legitimately triggers), `near_miss` (look-alike mutations that must NOT fire it) and `no_leak`
  (secret text that must never appear in any output format). Replayed by `tests/web_rules.rs`.
  `tests/web_rules.rs::every_rule_has_a_fixture` fails if a rule has no entry.
* A `<~>` inside any fixture string is removed when it is loaded. It splits credential-shaped test
  tokens in the repository so secret scanners do not mistake them for real credentials. All
  token-like values here are random strings generated for the tests, not live credentials.
* `webfold.warc`, `webfold.warc.gz`, `webfold-v2.warc.gz` (+ `.cdx` sidecars) are the byte-exact
  output of webfold's `WarcWriter` / `WarcWriterV2` (`src/warc/mod.rs`, copied verbatim into a
  scratch crate with a stub `fetch` module and driven with three fixed pages dated 2026-10-09).
  `webfold-v2.warc.gz` deliberately has no `.cdx`, which exercises the "status unknown" path.
* `disclosure-lookup.jsonl` is a frozen stand-in for the disclosure-lookup CLI's output (item
  780's contract: `domain`, `owner`, `status`, `routes` with `route_class`, `type`, `value`,
  `confidence`), read by `tests/web_scan_cli.rs`. Written for the tests; the contact values are
  the programs' published disclosure routes. No lookup was made to produce it.
