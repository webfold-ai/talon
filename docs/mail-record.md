# Talon Mail: the record layer, ingestion, rollups and the tenant API

This is slice 3 of the Talon Mail platform: the record layer, report
ingestion, the rollups and the multi-tenant API, as four new workspace crates
plus a security-contact row class in `talon-mail-health`. The design source is
private; everything here is written generically and every example uses the
reserved documentation names (`example.com`, `example.org`, `192.0.2.0/24`).

## The crates

| crate | what it is |
| --- | --- |
| `talon-mail-store` | the entities of the record shape as typed rows over iotadb, the tenant scope, the event-log write-ahead, the tenant-indexed projection and the raw-report blob face |
| `talon-mail-ingest` | the report mailbox (fixture, JMAP, IMAP), the attachment extraction, the pipeline that persists reports and rows |
| `talon-mail-rollup` | statfold accumulators for pass/fail per domain, source and disposition over 1, 7 and 30 day windows, with an exact retraction |
| `talon-mail-api` | the tenant-scoped HTTP JSON API over the record, with its OpenAPI document |

## The record layer (`talon-mail-store`)

One `Store` holds ten entity tables: `Tenant`, `Domain`, `Selector`,
`PolicyRecord`, `Report`, `ReportRow`, `SenderSource`, `Observation`,
`Finding` and `Decision`. Every row carries a `RowMeta` - `tenant_id`,
`observed_at`, `source` and a SHA-256 content hash of the rest of the row - so
a claim always names the read that produced it.

Writes are append-only. A write seals the content hash, appends one event to
iotadb's event log (fsynced before it returns) and only then updates the
in-memory projection. Reopening the store replays the log into exactly the rows
the caller was told were durable. Nothing updates in place: a row with the same
id and a later `observed_at` supersedes the earlier one, and an older
observation replayed later does not.

The raw report bytes are iotadb's blob face, content-addressed: the same
report stored twice is one blob. `Report::raw_ref` names it, so the evidence of
a finding is the exact bytes that produced it. The blob face is scoped too:
`report_raw` answers only for a blob some report in the caller's scope
references, and the tenant rows are reachable only through
`Store::scope_for`, never unscoped.

### The tenant scope

`TenantScope` is the only way to read. There is no read method without one, and
the entity tables are private to the crate, so an unscoped read does not
compile (the crate documents the failing call as a `compile_fail` doctest). A
scope holds the exact tenant ids a caller may read:

- `TenantScope::tenant(id)` - one tenant.
- `TenantScope::msp(id, clients)` - an MSP and its clients.
- `TenantScope::resolve(tenants, id)` - the union computed server-side from the
  `parent_id` edges: an MSP sees itself and every client below it, a client
  sees only itself.

Reads go through a per-tenant index, so the tenant filter is the query, not a
filter applied to a full scan afterwards. The isolation test writes two
tenants, each with domains, reports, rows, findings, observations and sender
sources, and asserts in both directions that each tenant's reads return zero
rows of the other, per entity.

The schema version is `SCHEMA_VERSION`, written once as a schema event; a
reopen reads it back and a record from another version is refused, never
guessed at.

## Ingestion (`talon-mail-ingest`)

`Mailbox` is one trait: `unseen()` and `mark_seen(uid)`. Four implementations:

- `FixtureMailbox` - over the workspace report fixtures (aggregate XML,
  failure report, TLS-RPT JSON, and the zip, gzip and eml wrappers the tests
  build).
- `JmapMailbox` - the JMAP JSON protocol over an injectable `JmapTransport`
  (the live one is ureq): session discovery, `Mailbox/query` for the inbox,
  `Email/query` for unseen mail, `Email/get`, `Blob/get`, and `Email/set` to
  mark seen.
- `ImapMailbox` - the IMAP protocol over an injectable `ImapStream`: `LOGIN`,
  `SELECT INBOX`, `UID SEARCH UNSEEN`, `UID FETCH (BODY.PEEK[])`, `UID STORE
  +FLAGS (\Seen)` and `LOGOUT`, with literal handling.

Both live readers are configured by slot name and host role, never by a
credential: `JmapConfig { session_url, account_slot, token_slot, host_role }`
and `ImapMailbox::new(stream, slots, user_slot, password_slot, host_role)`. A
`SlotResolver` hands the values in at start; nothing prints a resolved value,
and a missing slot is an error that names the slot only. The live path is not
exercised in this slice because the report mailbox account is owner-held.

The mailbox readers are hardened against a hostile server:

- **Deadlines.** The JMAP transport is a ureq agent with a connect deadline
  and a global read deadline (30 s by default), and its body is capped at
  16 MiB. Every IMAP read and write sets the stream's deadline (60 s); the
  deployment's TLS stream must forward it (a `TcpStream` maps it to its read
  and write timeouts).
- **EOF is an error.** An IMAP read that ends before a CRLF is a closed
  connection, and every command loop ends with that error.
- **The literal cap.** A server-announced IMAP literal is checked against
  `MAX_IMAP_LITERAL` (the report cap, 10 MiB) before any allocation, and the
  running total of a FETCH is capped too.
- **TLS only.** The IMAP reader refuses a stream that is not TLS
  (`ImapStream::is_secure`), so a plain `TcpStream` is never sent a `LOGIN`.
  For the Stalwart deployment the stream is its TLS IMAP endpoint (implicit
  TLS on 993, or a STARTTLS-upgraded stream); the fixture path is a scripted
  in-memory stream marked secure.
- **Protocol hygiene.** The credentials are quoted and escaped (CR, LF and NUL
  are refused), the UIDs are required numeric before they reach a command,
  `CAPABILITY` is exchanged before `LOGIN`, and `* BYE` ends a command with an
  error.
- **Pagination.** The JMAP unseen query pages with `position` and `limit`
  (`JMAP_PAGE_SIZE`, 100), so a server's default page size cannot silently
  truncate the set.

The pipeline (`ingest`) runs per unseen message:

1. Extract the report-looking MIME parts with `mail-parser` (or the message
   itself when it carries none, and a DMARC failure report is always the
   message).
2. Unwrap zip, gzip and eml, then parse with `talon-mail-report`'s own public
   parsers (`parse_aggregate`, `parse_failure_report`, `parse_tlsrpt`), and
   take the findings from its analyzer (`analyze_bytes`) rather than
   reimplementing them.
3. Deduplicate by report id and by content hash: a duplicate is counted, not
   recorded twice.
4. Enrich each source with PTR and the Team Cymru ASN lookup when the resolver
   is live and the option is set.
5. Persist the raw blob, the `Report`, its `ReportRow`s, one `Observation` per
   source (PTR, ASN and origin in its value) and the analyzer's `Finding`s.
6. Mark the message seen only after the rows are durable **and** every
   payload of the message parsed: a message with one good and one malformed
   attachment keeps its good report (deduplicated on retry) and stays unseen
   for the bad one.

The `Receipt` carries the counts per run: messages, reports, duplicates, rows,
failures, observations, findings.

### The JMAP and IMAP dependency, and why it is not a crate

The design names the mail-access crates of the Stalwart project. At the release
the estate runs (v0.15.5) those names are **workspace-internal packages**, not
consumable crates: their Cargo.lock entries have no registry source or
checksum, and their dependencies are Stalwart's own path crates (`common`,
`directory`, `store`, `types`, `utils`, ...). There is no standalone `jmap` or
`imap` repository to depend on by tag, and the crates of those names on
crates.io are unrelated projects. A dependency by tag is therefore impossible
without vendoring a workspace, which the owner's law forbids. The chosen
alternative is the protocols themselves: JMAP as JSON over HTTP, IMAP over a
stream. `mail-parser` (Stalwart's, `0.11.9`) is a real standalone crate and is
already a workspace dependency, so the MIME parsing is reused from it.

## Rollups (`talon-mail-rollup`)

`PassFail` is a monoid with an exact inverse over the messages of one
`(domain, source, disposition)` cell in one window: `push`, `merge`, `unmerge`.
The message-weighted counts give the pass rate the enforcement gate reads, and
the `statfold` moments give the per-row sample and the 95% Wilson interval
(`statfold::infer::wilson`). `Rollup::add(row, now)` folds a `ReportRow` into
each window it falls in; `Rollup::retract(row_id)` removes exactly what it
contributed, so a retracted row or a removed duplicate restores the previous
counts instead of recomputing the window. `domain_pass_rate(domain, window)`
returns the `GateReading` - passes, fails, rate and interval - the gate acts
on.

`statfold` has no integer count monoid today; the counts here are local and
the primitive that belongs there (a `Counts` accumulator with `merge` and
`unmerge`) is named as a separate upstream change rather than forked.

## The API (`talon-mail-api`)

An HTTP JSON service on the house `servelet` stack, chosen over `axum` because
it is already in the workspace's dependency graph through iotadb, it brings no
third-party HTTP stack, and its `Router::handle` is a plain async call, so the
API tests run in process with no socket.

Each request authenticates a bearer token, resolves it to a tenant and builds
that tenant's `TenantScope` before touching the store. The token is a slot name
resolved at start (`TenantToken { tenant_id, token_slot }`), never a committed
value; the token map is private and the state's `Debug` prints only a count.
The Ory or Logto integration is a later change.

| route | answer |
| --- | --- |
| `GET /v1/domains` | the tenant's domains with each one's last policy record per family |
| `GET /v1/domains/*id` | one domain; a foreign or unknown id is 404 |
| `GET /v1/findings` | the tenant's findings |
| `GET /v1/reports` | the tenant's reports |
| `GET /v1/reports/*id` | one report and its rows; foreign is 404 |
| `GET /v1/sources` | the per-source sender table with its observations |
| `GET /v1/rollups[?window=1d]` | the rollup cells per window |
| `GET /v1/assessments` | the control-family assessment rows |

An unknown or foreign id answers `404 not_found`, never a
`403` that would confirm it exists. The OpenAPI document is
[`mail-record-openapi.json`](mail-record-openapi.json), generated from the
route table the router itself registers, and a test asserts every documented
route is served.

`TalonMailCollector` implements the `Collector` shape a GRC product consumes
(`name`, `version`, `check_prerequisites`, `collect`, `store`): one
`AssessmentRow` per control family per domain, with `control_code`, the fact,
the posture and its `observed_at`, and `framework` left empty for the GRC
product to fill.

## Security contact (`talon-mail-health`)

`security_contact::check_security_contact(domain, resolver, fetcher, now)`
reads both public places a security contact can live: `_security.<domain>` TXT
(the dnssecuritytxt draft's `security_contact=`, `security_policy=`,
`security_expires=`) and one HTTPS fetch of `/.well-known/security.txt` (RFC
9116's `Contact`, `Expires`, `Policy`). The verdicts are no contact published,
published but expired, a contact address that is not this domain's, and a
policy pointing at the file itself. The reference implementation of the check
is the disclosure template's `tools/security_contact_check.py`; the finding
codes are in the [finding catalogue](mail-findings.md). The tests use the
static resolver and the static fetcher.

## Pins and licences

Every first-party dependency is by tag, never by branch or revision:

| crate | tag |
| --- | --- |
| `iotadb` | `v0.3.1` (the design's pin) |
| `statfold` | `v0.1.0` (the design's pin) |
| `servelet` | `v0.1.1` |
| `mail-parser` | `0.11` (registry) |
| `sha2` | `0.10` (registry) |

The licences are read from each crate's own manifest by `cargo metadata` (the
same field `cargo deny check licenses` reads). Every one is on the workspace's
allow-list:

| crate | version | licence |
| --- | --- | --- |
| iotadb | 0.3.1 | Apache-2.0 |
| iotadb-log | 0.1.0 | Apache-2.0 |
| iotadb-bm25 | 0.1.0 | Apache-2.0 |
| kleis | 0.1.0 | Apache-2.0 |
| transport | 0.5.1 | Apache-2.0 |
| servelet-core | 0.1.1 | Apache-2.0 |
| servelet-router | 0.1.1 | Apache-2.0 |
| servelet-h1 | 0.1.1 | Apache-2.0 |
| servelet-tls | 0.1.1 | Apache-2.0 |
| servelet-client | 0.1.1 | Apache-2.0 |
| statfold | 0.1.0 | Apache-2.0 |
| sha2 | 0.10.9 | MIT OR Apache-2.0 |
| digest | 0.10.7 | MIT OR Apache-2.0 |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 |
| generic-array | 0.14.7 | MIT |
| typenum | 1.20.1 | MIT OR Apache-2.0 |

Eighteen new dependency entries, all Apache-2.0 or MIT/Apache-2.0 (one MIT).
The rest of the git-sourced graph was already present on the base branch
(`apeiron`, `wirefold`, `modelfold`, `verdict`, `guardfold`, `tokenizer`,
`transcode`, `autofold`, `boost`).

## Naming

One drift from the design source is deliberate: the design's `dns_provider`
values are `cloudflare` and `external`; the record uses `DnsProvider::Managed`
and `DnsProvider::External`, so the type names a capability (a zone this
deployment can write) rather than one vendor. A Cloudflare-backed zone is
`Managed`; a zone held elsewhere is `External`.

## Limits and findings

- **The Stalwart `jmap`/`imap` crates are not consumable by tag** (above). The
  protocol implementations replace them; the brief's premise is recorded here
  rather than silently worked around.
- **`cargo deny check sources`**: the base branch's two git sources
  (`autofold`, `boost`) are now allowed by its policy. The gate as specified
  resolves the workspace's default members, so this slice's crates are not in
  that graph and the count is unchanged from the base; checked with
  `--workspace` the iotadb graph brings further first-party git sources, which
  the current `allow-git` policy does not list. That policy change is not made
  here.
- **iotadb's own internals** bring `kleis` (a path member) and `hashtrinity`
  (through wirefold) transitively. They are inherited from the design-pinned
  store, not a new choice of source.
- **The live mailbox is not read in this slice**: it needs the owner-held
  report mailbox account slot and its host role, and the two API token slots
  for a running service.

## What remains for slice 4

The live mailbox run against the owner-held account; the Ory or Logto
authentication behind the per-tenant bearer tokens; the enforcement loop's
decision gate writing `Decision` receipts; and the branding/archive halves of
the platform.
