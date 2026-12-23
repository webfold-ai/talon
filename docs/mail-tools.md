# Talon Mail tools

This document describes the sixteen tools that make up the `talon-mail` binary in
this first cut, the finding model they emit, the DNS/HTTP seams they run on, the
dependencies and their licences, the primary sources read, and the parts that
are designed but not built here.

The mail crates are members of this repository's Cargo workspace, with two
binaries: `talon-mail` (the sixteen tools) and `talon-mail-branding` (the
renderer):

| crate | contents |
| --- | --- |
| `talon-mail-core` | the finding model, the DNS resolver seam, the HTTP fetcher seam, tag parsing, domain helpers, the table/JSON/SARIF writers |
| `talon-mail-dmarc` | `dmarc check`, `dmarc generate` |
| `talon-mail-spf` | `spf check`, `spf generate` (with `--flatten`) |
| `talon-mail-dkim` | `dkim check`, `dkim generate` |
| `talon-mail-mtasts` | `mtasts check`, `mtasts generate` |
| `talon-mail-tlsrpt` | `tlsrpt check` |
| `talon-mail-bimi` | `bimi check`, `bimi generate`, `bimi convert-logo` |
| `talon-mail-report` | `report analyze` |
| `talon-mail-mailtest` | `mail test` |
| `talon-mail-blocklist` | `blocklist check` |
| `talon-mail-health` | `health check` |
| `talon-mail-lookalike` | `lookalike check` |
| `talon-mail-cli` | the `talon-mail` binary (clap) |
| `talon-mail-branding` | the `talon-mail-branding` binary and the renderer library: signatures, disclaimers, external-sender banners |

The subcommand names are fixed: `dmarc check|generate`, `spf check|generate`,
`dkim check|generate`, `mtasts check|generate`, `tlsrpt check`,
`bimi check|generate|convert-logo`, `report analyze`, `mail test`,
`blocklist check`, `health check`, `lookalike check`.

## How to read a report

Every checker returns `Report { subject, findings, facts }`.

* A **finding** is one defect class: `id` (a stable dotted code such as
  `dmarc.record.missing`), `severity` (`error`, `warn`, `info`), `message`,
  `evidence` (the record or response that produced it) and `reference` (the
  RFC section or specification page).
* **Facts** are the measured values as JSON: the parsed record, the term
  table, the per-source table, the zone answers, the scorecard.
* The **grade** is `100 - sum(points)` with 20 points per error, 5 per warning
  and 1 per information finding; A is 90 and above, B 80, C 70, D 60, F below
  60. The weights are printed with the facts so a reader can recompute it.

Outputs: the table form is the default; `--json` prints the versioned
`talon.mail.report/v1` object (`{"schema":"talon.mail.report/v1","subject":...,
"grade":...,"findings":[...],"facts":...}`); `--sarif <file>` writes SARIF
2.1.0 with each code as a rule whose `help.text` is the finding's reference,
so talon can consume a scan directly. `docs/mail-findings.md` is the code
catalogue the talon pack reads.

The binary exits 2 when any report carries an error finding, 0 otherwise, so a
scan can gate CI.

## The seams

* **DNS**: `talon_mail_core::Resolver` is `resolve(name, rtype) -> Result<Answer>`
  for A, AAAA, TXT, MX, NS, SOA, PTR, CAA and DS. `HickoryResolver` is the live
  implementation (hickory-resolver, the `dnssec-aws-lc-rs` feature compiled
  in); `StaticResolver` is the fixture implementation every unit test uses.
  Every check takes `&dyn Resolver`.
* **HTTP**: `talon_mail_core::Fetcher` with `UreqFetcher` live and `StaticFetcher`
  for tests and the generators' round-trips.
* **mail-auth**: `mail test` and `dkim check --eml` evaluate messages with
  mail-auth; the DNS cache is a parameter, so the tests preload answers
  through `FixtureCache` and never touch the network.

## The tools

### dmarc check / dmarc generate

Reads `_dmarc.<domain>` TXT. Exactly one `v=DMARC1` record is expected; none
at a subdomain falls back to the organizational domain (RFC 7489 Section
6.6.3, policy discovery). The record is parsed by mail-auth's DMARC parser as
the authority and by Talon Mail's own tag walk for the tags mail-auth normalises
away. Findings cover a missing/invalid `v=`, a missing `p=` (unless `psd=y`),
`p=none`, partial `pct`, a missing `rua`, external `rua`/`ruf` destinations
without the `<host>._report._dmarc.<domain>` authorization record, default
alignment, unknown tags, `sp` differing from `p`, `p=reject` with `pct<100`
and an over-255-octet unsplit record. Facts: the parsed record, the tag list,
the string count and the octets.

`dmarc generate` prints the record name, the value, a suggested TTL of 3600
and the Cloudflare quoting note (the value is one string; split it over
255-octet strings only if needed), and round-trips the value through the
checker over a static resolver. Both are kept: the generator output and the
round-trip report.

### spf check / spf generate

Reads the `v=spf1` TXT at the domain. The terms are walked with mail-auth's SPF
parser; the DNS-querying mechanisms (include, a, mx, ptr, exists, redirect)
are counted live, following includes and redirects to a depth of 12. Findings:
over ten lookups (RFC 7208 Section 4.6.4), void lookups, MX hosts over ten, a
missing `all` with no redirect, `+all` (open), `~all` (monitoring), `ptr`
(deprecated, Section 5.5), `redirect=` after `all`, duplicate mechanisms,
macros, CIDR lengths, a malformed record and a depth overflow. Facts: the term
table with the per-term lookup count, the total, the MX host count, the void
count and the include tree.

`spf generate` emits the record; with `--flatten` it resolves every include,
`a` and `mx` to IP networks (depth 12), deduplicates and emits only `ip4:`/
`ip6:` terms, printing the lookup count before and after and the resolution
time. Flattening is the idea Expurgate built on rbldnsd, applied to SPF
records.

### dkim check / dkim generate

Reads `<selector>._domainkey.<domain>` TXT for each `--selector`. Findings: a
missing record, multiple records, `v=` other than DKIM1, an unsupported `k=`,
a missing or empty `p=` (revoked), an RSA modulus under 2048 bits measured by
decoding the base64 key with aws-lc-rs (never by string length), `h=` that
accepts sha1 only, `t=y`/`t=s`, a wildcard `*._domainkey` record, a single
selector (no rotation readiness) and `s=` for a non-email service. With
`--eml`, the message's signatures are verified live and failures, body-hash
mismatches and expirations are reported.

`dkim generate` generates an RSA 2048/3072/4096 or Ed25519 key pair with
aws-lc-rs (the same crypto backend mail-auth uses at this tag) or reads an
existing PEM public key, and always prints the record name and value. A
generated private key is written only to the path the user names (`--private-key`),
mode 0600, printed once as a path and never logged or committed; the fixtures
carry public keys only.

**The standard's limit**: RFC 8463 defines Ed25519 and RFC 8301 RSA. There is
no post-quantum DKIM key in the standard, so a post-quantum key cannot be
specified for DKIM today. RSA 2048 is the interop default; Ed25519 is the modern choice
where the receiver set supports it.

### mtasts check / mtasts generate

Reads `_mta-sts.<domain>` TXT (`v=STSv1; id=...`) and the policy at
`https://mta-sts.<domain>/.well-known/mta-sts.txt` over HTTPS with certificate
validation (RFC 8461 Sections 3.1 and 3.2). Findings: missing/invalid record,
policy unreachable, TLS-invalid (the certificate does not match the host),
content type not text/plain, over 64 KiB, mode testing/none/invalid, max_age
outside 86400 to 31557600, an MX host not covered by any pattern, and TLS-RPT
missing (RFC 8460 pairs the two). With `--state <file>` the previous policy id
is compared and `mtasts.id.unchanged` is reported. `mx` patterns support the
exact form and `*.example.com` (exactly one label below).

`mtasts generate` prints the record value, the policy file, both publication
locations and the cache-control header, and round-trips through the checker
with a static resolver and a file-backed policy fetcher.

### tlsrpt check

Reads `_smtp._tls.<domain>` TXT (`v=TLSRPTv1; rua=...`). Findings: a missing
record (warn), an invalid version, a missing `rua` (error), a `rua` that is
neither `mailto:` nor `https://`, an https `rua` whose HEAD request fails, and
MTA-STS missing.

### bimi check / bimi generate / bimi convert-logo

Reads `default._bimi.<domain>` TXT (`v=BIMI1; l=<svg>; a=<pem>`). Findings: a
missing record (info; BIMI is optional), an invalid record, a missing `l`, a
logo that cannot be fetched or is non-compliant, a missing authority (warn),
an authority that cannot be fetched or parsed, an expired certificate, a
missing logotype extension, a logotype hash that does not carry the SVG's
SHA-256, a subject CN/SAN that does not cover the domain, an unrecognized
issuer (warn) and DMARC not at quarantine/reject.

`convert-logo` validates against the BIMI SVG profile (scripts, event handler
attributes, external references, animation, `foreignObject`, embedded
bitmaps, text not converted to paths, filters and masks, a non-square
viewBox, a file over the 32 KiB receiver limit), sanitises what can be removed,
refuses what cannot (text stays a violation with the instruction to convert to
paths), and prints the uppercase SHA-256 of the final SVG - the value a
validated mark certificate must carry. A PNG input is wrapped as an SVG image
and reported non-compliant for BIMI (BIMI requires vector). Raster previews at
16/32/64/128 pixels are behind the optional `previews` feature (resvg); the
feature is not enabled in the default build, so `--previews` reports that
instead of writing PNGs. The `a=` certificate check decodes the logotype
extension's DER and checks that the SVG digest appears in it, rather than
fully decoding the LogotypeExtn ASN.1.

### report analyze

Detects XML, zip, gzip, eml or TLS-RPT JSON from the bytes (and the name). The
uncompressed cap is 10 MiB (`report.archive.too-large`). An eml is parsed by
mail-parser and its report attachment extracted (`report.eml.no-report` when
there is none). Aggregate reports are parsed per RFC 7489 Appendix C
(metadata, date range, policy_published, every record row and its
auth_results); failure reports are summarised from their authentication
results; TLS-RPT JSON is parsed per RFC 8460 Appendix A.

A failure report (RFC 5965) is recognised before the attachment path: the
`message/feedback-report` part with its `Feedback-Type` (auth-failure), the
authentication results it carries (`Authentication-Results`, `Received-SPF`,
DKIM results), the original mail (`message/rfc822`: From, Subject, Date), the
reporting MTA, the arrival date, the source IP, the reported domain and the
delivery result. Findings: `report.failure.auth-failure` plus
`report.failure.spf`, `report.failure.dkim` and `report.failure.dmarc` for the
mechanisms that failed. Facts: the whole extracted summary.

Findings: invalid XML, missing metadata, a duplicate report id seen before
(`--state`), a sending organization whose domain differs from the envelope
sender's, a policy that differs from the domain's live record, a source that
failed both SPF and DKIM on every row, a likely forwarder, a DKIM pass whose
domain does not align, and a `none` disposition while the published policy is
stricter (pct under 100 or an override reason). Facts: the per-source table,
the totals per disposition, the pass rate, the date range and the policy;
`--enrich` adds PTR and Team Cymru ASN/origin for each source over live DNS.

Fixtures: `fixtures/report/` carries the RFC 7489 Appendix C example, a
synthetic failure report, the RFC 8460 Appendix A TLS-RPT JSON and a malformed
XML; the zip and gzip wrappers of the same aggregate and the eml wrapping the
zip are built in the tests from those files (no binary fixtures in the tree).

### mail test

Parses the eml with mail-parser and mail-auth. The client IP comes from the
`Received-SPF` header's `client-ip=` or the earliest `Received` header's
`from` address; the envelope sender from `Return-Path` or that Received line;
the HELO from the same line. SPF, DKIM, DMARC and ARC are re-evaluated with
mail-auth, and the three verdicts plus their domains are facts. Findings:
a display-name domain that differs from From, Reply-To on another domain,
a missing Message-ID, a missing or skewed Date (over 24 hours), Return-Path on
another domain (info: a list or forwarder), a lookalike link host, a dangerous
attachment type, SPF/DKIM/DMARC failures, `mail.dkim.none` when the message has
no signature, `mail.dkim.body-mismatch` when a signature fails on its body hash,
an invalid ARC seal, and BIMI present.
The lookalike reverse match runs on the display-name domain and the link hosts.

`fixtures/mail/` carries an unsigned message and a phishing-shaped message
with a lookalike link and a mismatched display name.

**The hosted receive path (designed, not built here)**: a per-session address
on a Stalwart catch-all receives the message, and a result page is served after
it arrives. It needs a Stalwart account and a catch-all domain, an API token
for the account, and a small web service that polls or subscribes for the
session's message and renders the same report the offline tester produces.
That account requirement belongs to the hosted-receive design; this first cut
only evaluates an eml that is already on disk.

### blocklist check

Checks an IPv4 address (reversed octets), an IPv6 address (32 reversed
nibbles) or a domain against the curated zone table. One A query per applicable
zone per run. Each zone is reachable at its lookup URL; the table records the
kind, the return codes and meanings, whether registration or a key is
required, the documented test point and whether the zone refuses queries from
public resolvers.

Findings: `blocklist.listed` (error, one per zone with the return code and the
lookup URL), `blocklist.refused` (warn: Spamhaus's `127.0.1.0/24` and
`127.255.255.0/24` error ranges mean "public resolver / over quota / blocked",
never a listing), `blocklist.timeout` (warn), `blocklist.fcrdns.missing`
(info), `blocklist.bogon` (warn, the Team Cymru bogon zone reported
separately) and `blocklist.target.invalid`.

Zones in the table: `zen.spamhaus.org`, `b.barracudacentral.org`,
`bl.spamcop.net`, `psbl.surriel.com`, `cbl.abuseat.org`,
`dnsbl-1.uceprotect.net`, `ips.backscatterer.org`, `bl.mailspike.net`,
`hostkarma.junkemailfilter.com`, `all.s5h.net`, `rbl.interserver.net`,
`fullbogons.cymru.com`, and the domain zones
`multi.uribl.com`, `multi.surbl.org`, `dbl.spamhaus.org`, `url.rbl.s5h.net`.
Spamhaus (and its DBL) is marked as refusing public resolvers. The refusal
range (`127.0.1.0/24`, `127.255.255.0/24`) is read as a refusal only for the
zones that document it; another zone's `127.0.1.x` is reported by its own
codes. `dnsbl.sorbs.net` was in the item's list but is not in the table: it
stopped answering in 2024 and answered nothing in the lane receipt
(2026-12-23), so it is retired rather than kept as a dead zone.

### health check

Composes the DMARC, SPF, DKIM (`--selector`, since selectors are not
enumerable), MTA-STS and TLS-RPT checkers and adds the DNS and transport facts:
NS count under two (warn), a lame NS (an NS with no address, or an NS whose
address does not answer the zone's SOA - asked per NS address through the
resolver seam), DNSSEC unsigned
(warn) or signed (info) from the parent DS, CAA missing (info), MX missing
(error), MX unreachable (error when a connection is refused; when every
connection times out the facts record that the build host's port 25 egress may
be blocked as a measurement limit, never as a finding about the domain), SMTP
STARTTLS missing (error), a TLS failure on STARTTLS (error), a banner name with
no forward address (warn), HTTPS down / TLS-invalid / HSTS missing (info) /
redirect chain (info) for the apex and `www`, and MX addresses through the
blocklist checker.

The scorecard is a weighted sum out of 100 over dmarc 25, spf 15, dkim 10,
mtasts 10, tlsrpt 5, mx 15, smtp_tls 10 and https 10; the weights and the
category scores are printed in the facts. The live STARTTLS probe measures the
EHLO advertisement and a TLS error when one is reported; it does not itself
perform the TLS handshake (the probe seam carries a `tls_error` field so a
harness that does can plug in).

### lookalike check

Generates candidate families from the label: bitsquatting (one bit per byte),
deletion, transposition, repetition, keyboard and full-alphabet substitution,
insertion, vowel swap, singular/plural, hyphenation and joined forms,
homoglyphs (single characters and sequences), punycode (every candidate
encoded, any `xn--` candidate decoded and reported) and TLD swap. The
candidates are deduplicated and capped at 2000, so a run is a bounded number
of DNS reads (NS, A and AAAA per candidate; NXDOMAIN on all three means
unregistered, a timeout is `lookalike.unresolved`). `--rdap` resolves the IANA
bootstrap to the registry server for the registration date and registrar;
`--probe` fetches the HTTPS title with no redirects. Similarity is normalised
Levenshtein on the ASCII form, raised to 1.0 for confusable-skeleton equality
(unicode-security's UTS #39 skeleton) and 0.95 for a punycode label that
decodes to the original. With `--against` the reverse match reports
`lookalike.match` (error) with the closest brand and the reason. The watchlist
JSON is in the facts.

## Dependencies and licences

Every dependency's LICENSE file was read at the pinned version on 2026-12-23
and its first identifying line is quoted. The GitHub API's licence field is
never a verdict. `deny.toml` is the workspace's allow-list (MIT, Apache-2.0,
Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0,
Zlib and CDLA-Permissive-2.0); anything else stops the build.

| crate | version | licence file | first identifying line |
| --- | --- | --- | --- |
| clap | 4.6.10 | LICENSE-APACHE | `Apache License` |
| serde | 1.0.229 | LICENSE-APACHE | `Apache License` |
| serde_json | 1.0.154 | LICENSE-APACHE | `Apache License` |
| thiserror | 2.0.23 | LICENSE-APACHE | `Apache License` |
| tokio | 1.54.1 | LICENSE | `MIT License` |
| hickory-resolver | 0.26.4 | LICENSE-APACHE | `Apache License` |
| quick-xml | 0.43.0 | LICENSE-MIT.md | `The MIT License (MIT)` |
| idna | 1.1.0 | LICENSE-APACHE | `Apache License` |
| unicode-security | 0.1.3 | LICENSE-APACHE | `Apache License` |
| x509-parser | 0.18.1 | LICENSE-APACHE | `Apache License` |
| aws-lc-rs | 1.20.0 | LICENSE | `SPDX-License-Identifier: ISC AND (Apache-2.0 OR ISC)` |
| base64 | 0.23.1 | LICENSE-APACHE | `Apache License` |
| ureq | 3.6.0 | LICENSE-APACHE | `Apache License` |
| rustls-platform-verifier | 0.7.1 | LICENSE-APACHE | `Apache License` |
| flate2 | 1.1.11 | LICENSE-APACHE | `Apache License` |
| zip | 9.10.1 | LICENSE | `The MIT License (MIT)` |
| mail-auth | 0.17.3 | LICENSES/MIT.txt | `Permission is hereby granted, free of charge, to any` |
| mail-parser | 0.11.9 | LICENSES/MIT.txt | `Permission is hereby granted, free of charge, to any` |
| mail-parser (through mail-auth) | 1.0.6 | LICENSES/MIT.txt | `Permission is hereby granted, free of charge, to any` |
| mail-builder | 2.0.2 | LICENSES/MIT.txt | `Permission is hereby granted, free of charge, to any` |
| rustls-pki-types | 1.16.0 | LICENSE-APACHE | `Apache License` |
| critical-section | 1.2.0 | LICENSE-APACHE | `Apache License` |
| resvg (optional `previews`) | 0.50.0 | LICENSE-APACHE | `Apache License` |

The root package's `mail` feature also pins mail-parser 0.9.4, under the same
dual Apache-2.0/MIT licence.

mail-auth and mail-parser are dual `Apache-2.0 OR MIT`; resvg is
`MIT OR Apache-2.0`. No first-party crates (iotadb, apeiron, wirefold) are used
by the mail crates themselves; `talon-mail-core` depends on this workspace's own
`talon` for the rule form, whose dependencies are talon's.

Two dependency decisions with their reasons:

* **ureq is built without its default root store.** `ureq`'s default `rustls`
  feature pulls `webpki-roots`, whose current release is
  CDLA-Permissive-2.0 (a data licence, not OSI-approved, so it does not enter
  the tree under this repository's licence policy). The workspace enables
  `rustls-no-provider`, `_aws-lc-rs` and `platform-verifier` instead, and
  `UreqFetcher` sets `RootCerts::PlatformVerifier`: the platform trust store
  verifies the certificate, with the same aws-lc-rs crypto provider as
  mail-auth and hickory. rustls-platform-verifier 0.7.1 is `MIT OR
  Apache-2.0` (LICENSE-MIT first line `MIT License`, read 2026-12-23).
* **The Stalwart crates come from their crates.io releases, not a git tag.**
  `mail-auth = "0.17"` and `mail-parser = "0.11"` are pinned by `Cargo.lock`
  to 0.17.3 and 0.11.9; the crates.io release is the published form of the
  tag, and their LICENSES files were read at exactly those versions.
  `mail-parser` appears twice in the lock (0.11.9 direct, 1.0.6 through
  mail-auth); 1.0.6 is also `Apache-2.0 OR MIT` (`LICENSES/MIT.txt`, first
  line `Permission is hereby granted, free of charge, to any`, read
  2026-12-23).

## Primary sources

Fetched from rfc-editor.org on 2026-12-23 with `curl -sS -L`
(the http code and size were kept): RFC 7489, 7208, 6376, 8301, 8463, 8461,
8460, 8617, 5965, 5321, 5322, 8659, 4034, 3207, 1912, 1035, 6125, 6797 and
9110 (all `http=200`). The BIMI sources are the BIMI Group's pages at
bimigroup.org (the SVG profile, the mark certificate requirements and the
authority CA list), read 2026-12-23. The SARIF `$schema` is the OASIS copy
(`https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json`,
verified 200 on 2026-12-23); the schema's own `$id` (a raw.githubusercontent URL)
404s today, so the dereferenceable OASIS URL is emitted. The cited sections were checked against
the fetched text; where the implementation is narrower than the standard the
narrowing is named in the tool's paragraph above.

## Not built here

* `resvg` raster previews: the `previews` feature exists but is not enabled by
  default.
- The hosted receive path for `mail test` (designed above).
- Per-nameserver SOA probing and a real STARTTLS handshake in `health check`
  (the probe seam carries the fields; the default live probe does TCP + EHLO).
- A talon rule pack generated from `docs/mail-findings.md`.

## Reproducing the gates

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# cargo deny check   (needs cargo-deny on PATH)
```

The binary is `cargo build -p talon-mail-cli`; `talon-mail --help` lists the
subcommands. Live checks need the system resolver (or `--resolver <ip>`) and a
network path for the HTTP-based tools.
