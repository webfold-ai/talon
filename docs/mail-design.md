# Talon Mail: the mail-authentication platform

Talon Mail is the mail half of this repository: a set of checker and generator
crates for email authentication (SPF, DKIM, DMARC, ARC, BIMI, MTA-STS, TLS-RPT),
a report ingester, a branding renderer and a journaling archive. It is written as
generic, self-hostable software. Every example in this document uses the
reserved documentation names (`example.com`, `example.org`), and nothing here
names a deployment, a customer or a host.

The tool crate map is in [mail-tools.md](mail-tools.md) and the finding-code
catalogue is in [mail-findings.md](mail-findings.md).

## 1. The product in one paragraph

Talon Mail evaluates a message's authentication results, reads the DNS records
a domain publishes, ingests authentication reports from a mailbox, keeps all of
it as one append-only record, rolls it up, and turns it into findings, metrics
and governed enforcement decisions. It can host or generate the authentication
records for the domains it manages, flatten SPF when the lookup count runs high,
and serve a multi-tenant console. Two further halves sit outside the
authentication core: a branding renderer (signatures, disclaimers,
external-sender banners) and an archive (journaling, retention, legal hold,
eDiscovery and export).

The evaluation of a message's authentication results and the parsing of report
bodies are delegated to the mail-authentication and MIME crates the MTA
ecosystem already publishes (`mail-auth`, `mail-parser`). Anything they do not
do - an SPF lookup counter, an MTA-STS policy fetcher, a TLS-RPT parser - is a
crate in this family. A dependency gap becomes our crate, or an upstream pull
request; never a fork.

## 2. The record shape

One append-only store holds the record. Every row carries `tenant_id`,
`observed_at`, `source` (which read produced it) and a content hash. Nothing is
updated in place; a new observation supersedes by timestamp.

| Entity | Fields (the ones that matter) |
|---|---|
| `Tenant` | `id`, `name`, `kind` (`owner` \| `msp` \| `client`), `parent_id`, `zone_slots[]`, `created_at` |
| `Domain` | `tenant_id`, `name`, `zone_id`, `dns_provider` (API-backed or external), `mta_host`, `created_at` |
| `Selector` | `domain`, `name`, `key_kind` (`rsa` \| `ed25519`), `key_bits`, `public_key` (the DNS value), `private_key_ref` (a slot name, never the key), `active_from` |
| `PolicyRecord` | `domain`, `kind` (`SPF` \| `DMARC` \| `MTA-STS` \| `TLS-RPT` \| `BIMI`), `raw`, `parsed`, `resolver`, `ttl`, `observed_at` |
| `Report` | `domain`, `kind` (`aggregate` \| `failure` \| `tls-rpt`), `org_name`, `report_id`, `date_begin`, `date_end`, `received_at`, `raw_ref` |
| `ReportRow` | `report_id`, `source_ip`, `source_host`, `count`, `spf_result`, `dkim_result`, `disposition`, `header_from`, `envelope_from`, `dkim_domain`, `selector` |
| `SenderSource` | `domain`, `identity` (an IP or a host), `kind` (`forgery` \| `forwarder` \| `misconfigured` \| `authorized`), `first_seen`, `last_seen`, `verdict_by` |
| `Observation` | `domain`, `kind`, `value`, `resolver`, `observed_at` - the raw DNS read, kept so a claim always has its output |
| `Finding` | `tenant_id`, `domain`, `rule_id`, `severity`, `title`, `evidence_ref`, `first_seen`, `last_seen`, `status` |
| `Decision` | `tenant_id`, `domain`, `action` (`none` \| `quarantine` \| `reject`), `window_days`, `pass_rate`, `policy_ref`, `receipt_ref`, `decided_at` |

The report shapes follow the DMARC aggregate XML and the TLS-RPT JSON; the
normalized row set is the parity target taken from the established Python
report parsers.

## 3. The tenancy shape

- Three kinds of tenant: the `owner` (the operator's own estate), an `msp` (a
  partner), and a `client` (one end customer). A client hangs under exactly one
  MSP or under the owner; `parent_id` is the only edge.
- A domain belongs to exactly one tenant. A selector, policy record, report,
  finding and decision belong to the domain, and so inherit the tenant.
- Isolation is enforced at the store boundary, not the UI: every read takes a
  `TenantScope` and the store query carries the tenant filter; a cross-tenant
  read is a type error before it is a policy check. The API authenticates a
  tenant and constructs its scope.
- Secrets are per tenant: each tenant's DNS-provider token, or its
  report-mailbox credential, lives in an externally held slot named by tenant
  id. Talon Mail stores the slot name, never the secret.
- The MSP view is a union over its clients' scopes, computed server-side, never
  a wildcard token.
- A tenant whose DNS is external has no zone slot: it gets an exported record
  set and a verification scan instead of a write.

Where one deployment serves more than one organisation, the pattern is one
instance with row-level-security-separated trust contexts: the boundary is
documented, and cross-read denial is measured in both directions (each
tenant's reader sees zero rows of the other). The scope type plus the store
filter are the two layers a test must measure.

## 4. The enforcement loop

Every loop is a number.

```
observe (DNS + reports, interval)
  -> evaluate (mail-auth; SPF counter; record checks)
  -> roll up (pass rate per domain/sender over the window, default 30 days)
  -> decide (gate: none | quarantine | reject)
  -> apply (the DNS write, or the MTA policy change)
  -> verify (re-read the record; re-measure the pass rate)
  -> record (every step is a row)
```

The ladder and its gates (numbers are the design's defaults, each adjustable by
policy):

| Step | Gate (all must hold over the window) | What changes |
|---|---|---|
| `none` (monitor only) | always | nothing is written; findings and metrics only |
| `quarantine` | DMARC pass rate >= 0.95 and the DKIM-aligned share >= 0.90 over 30 days, and no authorized sender below 0.50 | the DMARC policy `p=quarantine` |
| `reject` | DMARC pass rate >= 0.99 and the DKIM-aligned share >= 0.95 over 30 days, and no authorized sender below 0.90 | the DMARC policy `p=reject` |

A gate that is not met is a `Decision{action: none}` with its receipt saying
which number failed. A step down (reject -> quarantine -> none) is gated on a
pass-rate drop below the previous step's floor for 7 consecutive days, or a
forgery burst (a sender classified `forgery` above 1% of the volume). The
maximum rounds of an enforcement attempt is 3 (plan, apply, verify), then it
stops with the trace.

## 5. Hook options: where a platform touches a message

A mail platform can sit at three places in a message's path. Each option is a
real choice with a cost; the design picks per feature.

**A. The MTA's pre-signing DATA hook.** Most MTAs run filters at DATA before
they sign, in roughly this order: authentication checks, spam filter, milters,
MTA hooks, the DATA-stage system script (Sieve), then DKIM signing and queueing.
Two facilities matter: a **milter** (a process consulted at `connect`, `ehlo`,
`mail`, `rcpt` and `data`, which may add or replace headers, replace the body,
and add or delete recipients) and the **DATA-stage system Sieve script**
(`editheader`, `mime`/`foreverypart`/`replace`/`enclose`, `variables`, and
vendor extensions where the interpreter is the trusted one). Both run before
signing, which is the ordering law: **a change made at these hooks does not
break DKIM, because the signature is applied after it.** If a hook ever runs
after signing, the message must be ARC-sealed instead. The cost of this option:
it is MTA-specific, and it needs configuration access on the mail host.

**B. A submission proxy in front of the MTA.** Clients submit to the platform
on the submission port; the platform edits the message and injects it into the
MTA, which signs and relays. This is the shape of the SMTP content-filter
protocol that Postfix and its proxies speak (`EHLO`/`MAIL`/`RCPT`/`DATA`, a
reject with `550`, a pass with `250`, a temporary failure with `451` when the
downstream relay is unreachable), and this repository's `mail` feature already
implements it (`serve-pmg`). The cost: a second TLS listener with its own
certificate, the user-credential path (authenticate against the same directory,
or accept only the MTA's loopback submission), and a port change for every
client and device profile. The benefit: it is MTA-independent and sees the
message before any signing.

**C. Offline evaluation.** Read a message or a report file that is already on
disk (the `mail test` and `report analyze` tools). No hook, no ordering risk,
but no place to act either.

Hook choice per feature:

| Feature | Preferred hook | Why |
|---|---|---|
| Branding (signature, disclaimer, banner) | A, then B | must edit before signing; A is the cheapest if the MTA exposes it |
| External-sender banner | A (the authentication verdict is an input) | the verdict is computed at the same stage |
| Journaling copy for the archive | A (milter, which can add a recipient) | the copy must be taken before branding, with the envelope preserved |
| Quarantine / reject of a message | B (`serve-pmg`) | it is the proxy that answers `250`/`550`/`451` |
| Authentication findings | C or the report path | a finding needs no hook |

An MTA hook is only as good as the release that runs it: the extension set of a
Sieve interpreter and the availability of a milter facility are per-deployment
facts to read from the running configuration, not assumptions.

## 6. The branding renderer

`talon-mail-branding` is the first slice of the branding half.

- **The rule set** is a versioned per-tenant document (serde JSON):
  `RuleSet { version, tenant, domains, attributes, templates, signatures, banners, disclaimers }`.
  Signature rules match on sender group or attribute, keywords in the subject or
  text body, and a campaign date window (inclusive). Banner rules match the
  external-sender condition, the authentication verdict (show on failure, or
  always) and a sender allowlist. Disclaimer rules match a region, with one
  tenant default. Templates carry text and HTML with `{{attribute}}`
  placeholders and optional cid images; every placeholder is checked against a
  strict allow list and an unknown name is an error.
- **The renderer** is `render(raw MIME, rules, attributes, verdict, options) -> Rendered { message, notes, selection }`.
  Text and HTML bodies are modified: the banner is prepended, the signature
  appended, the disclaimer appended last. `multipart/alternative` is rebuilt
  with both bodies; quoted-printable and base64 are decoded and re-encoded;
  attachments and inline parts keep their bytes, names and cids. A message that
  is S/MIME or PGP signed is **wrapped** (a new `multipart/mixed` whose first
  part is the original byte for byte), because `multipart/signed` must have
  exactly two parts. An encrypted message is left unchanged with a note naming
  its scheme. Headers are rebuilt: the message-identifying ones are kept, and
  the direction decides the evidence headers (inbound keeps Received,
  Authentication-Results, DKIM-Signature and ARC fields; submission drops them
  because the MTA signs the branded message).
- **The ordering proof** is a test: build a message, render, DKIM-sign, verify -
  the signature verifies; sign first and then render, and the test asserts the
  verification fails on a kept signature, not that the result is empty. That is
  the law written as a test. If the renderer and the production signer are from
  different generations of the mail-auth crate, the proof demonstrates the law
  on the signer family, not on the exact production signer: say so.

## 7. The archive design

The archive is the platform's, not the MTA's: an MTA's data retention and its
deleted-item archive are neither tenant-scoped nor legal-hold-capable.

**Journaling.** Every inbound and outbound message of a tenant is copied before
it is branded. The chosen mechanism is a DATA-stage milter (ours) that receives
the message and the envelope, stamps a journal header, and injects a copy into
the tenant's journal mailbox over LMTP with the envelope preserved; the journal
recipient is excluded from the milter so the copy cannot loop. The alternative
at the same stage is a trusted Sieve `redirect :copy`, whose copy is taken
after the branding edits in the same script - the archive then records which
form it holds.

**Ingest.** From the journal mailbox over JMAP (`Email/query` by date,
`Email/get` for the envelope, headers, structure and blob id, `Blob/get` for
the raw message and attachments), with IMAP as the fallback (`UID FETCH` with
`BODY.PEEK[]`).

**The record.** Raw bytes are a blob in the object store; the parsed record is
indexed columns:

| Table | Columns (sketch) |
|---|---|
| `archive_message` | `id`, `tenant_id`, `account_id`, `direction`, `received_at`, `message_id`, `subject`, `envelope_from`, `size`, `sha256`, `blob_ref`, `journal_source`, `rule_set_version` |
| `archive_address` | `message_id`, `kind` (`from`/`to`/`cc`/`bcc`/`reply-to`), `address` |
| `archive_attachment` | `message_id`, `part_id`, `content_type`, `filename`, `sha256`, `size`, `blob_ref` |
| `archive_text` | `message_id`, `part_id`, `text` (the full-text index for eDiscovery) |
| `archive_access` | `id`, `tenant_id`, `actor`, `action` (`search`/`read`/`export`), `query`, `message_ids`, `at`, `receipt_ref` |
| `retention_policy` | `tenant_id`, `class`, `days`, `updated_at`, `decision_ref` |
| `legal_hold` | `id`, `tenant_id`, `matter`, `scope`, `state`, `receipt`, `opened_at`, `released_at` |
| `rule_set_version` | `tenant_id`, `version`, `document_json`, `sha256`, `author`, `decision_ref` |

The raw message is never rewritten; the branded output is kept beside it as a
second blob when the tenant wants the delivered form.

**Retention.** A policy table per tenant: a default, per-folder-class overrides
(sent, inbox, trash, quarantine), and the legal-hold override. A daily expiry
job deletes a message when `now > received_at + policy days` and no active hold
covers it; every deletion writes an access/decision row.

**Legal hold.** A hold is a governed decision with a receipt: the action
`archive.hold` over the tenant (or a matter scope), the context carrying the
custodians, the date range and the reason, and the receipt persisted with the
hold. The expiry job re-checks the receipt before deleting; releasing a hold is
a second decision with its own receipt.

**eDiscovery and export.** Search by sender, recipient, date range, attachment
type and free text, always inside a tenant scope. Export starts with EML and
MBOX; PST is designed against an MIT-licensed PST writer and documented as not
in the first slice.

**Encryption and audit.** At rest, the object store's encryption, with the key
in an externally held slot. Per tenant, every read, search and export takes a
`TenantScope`. Every archive read writes an access row and emits an event.
Blob deduplication is per tenant only, so a hash cannot answer "does this
message exist in another tenant".

**Evidence rows this produces.** Retention policy versions and their decision
receipts; deletion decisions (what expired, under which policy, blocked by
which hold); hold approvals and releases; archive access and export records per
actor; joiner/mover/leaver records from the directory sync; rule-set changes and
who approved them.

## 8. Consumer contracts, in generic terms

Each contract names what Talon Mail emits and in what shape. The consumers are
described by role; a deployment binds a product to each role.

| Consumer role | What it receives | Shape |
|---|---|---|
| Rule engine (this repository's `talon`) | one `SecRule` per finding, and SARIF 2.1.0 with the codes as rules | `SecRule { name, patterns, cond, severity, severity_unmapped }`, `ruleId` = the finding code, `level` from the severity |
| Metrics collector | gauges and counters over OTLP | `dmarc.pass_ratio` (gauge, `domain`, `tenant`), `spf.lookups` (gauge, `domain`), `dkim.key_bits` (gauge, `domain`, `selector`), `findings.total` (counter, `severity`, `family`), `enforcement.decisions.total` (counter, `action`, `domain`), `reports.ingested.total` (counter, `kind`, `status`) |
| Event/log collector | one JSON event per finding and per decision | a rule group per product in the collector's local rules |
| Decision service | an enforcement request and a persisted receipt | `gate(request)` with the domain, the measured numbers and the proposed action; `persist_receipt(receipt)` |
| Case/ticket system | a work item per finding that needs a human | title `<product>: <check> on <domain>`, body carrying the finding id, evidence ref, severity and suggested action, an idempotency key from the finding id |
| GRC assessment source | normalized assessment rows | a collector shape `name()`, `version()`, `check_prerequisites()`, `collect(target)`, `store()`; one `Finding` per control-family fact with `control_code` = the check id and `framework` left to the GRC product |
| Trace store | one trace per analyst step | OTLP/HTTP spans `triage` -> `classify` -> `decide` with the measured attributes and an evaluation event |
| Document surface | runbook pages and live charts | a Prometheus-compatible `/metrics` endpoint as a metrics datasource, logs through the log store |
| Mail client / MTA | the branded message, or the filter's verdict | MIME out; `250`/`550`/`451` on the content-filter wire |

## 9. The finding model and talon's rule form

A checker returns `Report { subject, findings, facts }`. A finding is one
defect class: `id` (a stable dotted code such as `dmarc.record.missing`),
`severity` (`error`, `warn`, `info`), `message`, `evidence` (the record or
response that produced it) and `reference` (the RFC section or spec page).

Talon's one rule form is `SecRule { name, patterns, cond, severity, severity_unmapped }`
and its firing path is `hit` (a literal substring, a `/regex/`, or a `(?i)`
prefix) and `fires` (the `AnyOf`/`AllOf`/`NOf` condition over the matched
patterns), with `detect` returning the names that fire. A mail finding maps
onto it field by field:

| `SecRule` field | From the finding |
|---|---|
| `name` | `id` (the finding code, which carries no product prefix) |
| `patterns` | `[evidence]` - the record or response text that produced the finding |
| `cond` | `AnyOf` (one evidence pattern) |
| `severity` | the mapped scale: `info` -> informational, `warn` -> medium, `error` -> high |
| `severity_unmapped` | `None` (the mail severity vocabulary is closed) |

So a report's findings become `Vec<SecRule>` and fire through talon's own
`fires`/`detect`; no matcher is duplicated. What talon's form does not carry:
`message` and `reference` (the SARIF writer carries them as the rule's
description and help text), and a structured target - `patterns` match over one
string, so the caller serializes the record or message text it wants matched.
A scanner that wants per-rule metadata beyond that keeps it beside the
`SecRule`, as this family's SARIF writer does.
