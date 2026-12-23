# Talon Mail finding catalogue

Every finding code Talon Mail emits, with its severity, the condition that
produces it and the reference it carries. A talon rule pack reads this file to
build its rule set; the SARIF output carries the same codes as rules with
these references as `help.text`.

The severity is the one in the code unless the row says otherwise. "one per"
means the checker emits one finding per occurrence of the class (for example
one `blocklist.listed` per zone), never one per message.

## dmarc (talon-mail-dmarc)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `dmarc.record.missing` | error | no `v=DMARC1` TXT at `_dmarc.<domain>` and none at the organizational domain | RFC 7489 Section 6.6.3 |
| `dmarc.record.multiple` | error | two or more `v=DMARC1` records | RFC 7489 Section 6.6.3 |
| `dmarc.record.inherited` | info | none at the subdomain; the organizational domain's record applies | RFC 7489 Section 6.6.3 |
| `dmarc.v.invalid` | error | mail-auth rejects the record, or `v=` is not DMARC1 | RFC 7489 Section 6.4 |
| `dmarc.p.missing` | error | no `p=` and the record is not a PSD policy (`psd=y`) | RFC 7489 Section 6.3 |
| `dmarc.p.none` | info | `p=none`: monitoring only | RFC 7489 Section 6.3 |
| `dmarc.pct.partial` | info | `pct=` under 100 | RFC 7489 Section 6.3 |
| `dmarc.pct-with-reject` | warn | `p=reject` with `pct=` under 100 | RFC 7489 Section 6.3 |
| `dmarc.rua.missing` | warn | no `rua=` | RFC 7489 Section 6.3 |
| `dmarc.rua.external-unauthorized` | warn | an `rua` host outside the organizational domain without `v=DMARC1` at `<host>._report._dmarc.<domain>` | RFC 7489 Section 7.1 |
| `dmarc.ruf.external-unauthorized` | warn | the same for `ruf` | RFC 7489 Section 7.1 |
| `dmarc.alignment.default` | info | `adkim` and/or `aspf` absent (relaxed default) | RFC 7489 Section 6.3 |
| `dmarc.tag.unknown` | info | a tag the RFC does not define | RFC 7489 Section 6.3 |
| `dmarc.sp.narrower-than-p` | info | `sp` differs from `p` | RFC 7489 Section 6.3 |
| `dmarc.sp.weaker-than-p` | warn | `sp` is a weaker policy than `p` (subdomains less protected) | RFC 7489 Section 6.3 |
| `dmarc.record.too-long` | warn | over 255 octets carried in one TXT character-string | RFC 1035 Section 3.3.14 |

## spf (talon-mail-spf)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `spf.record.missing` | error | no `v=spf1` TXT | RFC 7208 Section 3.4 |
| `spf.record.multiple` | error | two or more `v=spf1` records | RFC 7208 Section 3.4 |
| `spf.record.invalid` | error | mail-auth rejects the record | RFC 7208 Section 4.5 |
| `spf.lookups.over-ten` | error | DNS-querying terms over 10 | RFC 7208 Section 4.6.4 |
| `spf.void-lookups` | warn | two or more queries returned no records | RFC 7208 Section 4.6.4 |
| `spf.mx-over-ten` | warn | `mx` mechanisms resolve to over 10 hosts | RFC 7208 Section 4.6.4 |
| `spf.include.depth-exceeded` | error | include/redirect nesting deeper than 12 | RFC 7208 Section 4.6.4 |
| `spf.all.missing` | error | no `all` mechanism and no `redirect` | RFC 7208 Section 5.1 |
| `spf.all.open` | error | `+all` or an unqualified `all` | RFC 7208 Section 5.1 |
| `spf.all.softfail` | info | `~all`: monitoring, not enforcement | RFC 7208 Section 5.1 |
| `spf.redirect-after-all` | warn | `redirect=` is ignored because `all` is present | RFC 7208 Section 6.1 |
| `spf.ptr-present` | warn | a `ptr` mechanism (deprecated) | RFC 7208 Section 5.5 |
| `spf.mechanism.duplicate` | info | the same mechanism appears more than once | RFC 7208 Section 4.6.1 |
| `spf.macro-present` | info | a `%{}` macro in a domain-spec | RFC 7208 Section 7 |
| `spf.cidr-present` | info | a mechanism carries a CIDR length | RFC 7208 Section 5.3 |

## dkim (talon-mail-dkim)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `dkim.record.missing` | error | no key record at `<selector>._domainkey.<domain>` | RFC 6376 Section 3.6.1 |
| `dkim.record.multiple` | warn | more than one key record at the selector | RFC 6376 Section 3.6.1 |
| `dkim.record.invalid` | error | mail-auth rejects the key record | RFC 6376 Section 3.6.1 |
| `dkim.v.invalid` | error | `v=` is not DKIM1 | RFC 6376 Section 3.6.1 |
| `dkim.k.unsupported` | error | `k=` is neither rsa nor ed25519 | RFC 6376 Section 3.6.1 |
| `dkim.p.missing` | error | no `p=` tag | RFC 6376 Section 3.6.1 |
| `dkim.p.invalid` | error | `p=` is not a decodable RSA public key | RFC 6376 Section 3.6.1 |
| `dkim.p.empty` | info | `p=` empty: the key is revoked | RFC 6376 Section 3.6.1 |
| `dkim.key.under-2048` | error | the measured RSA modulus is under 2048 bits | RFC 8301 Section 3.2 |
| `dkim.key.ed25519` | info | an Ed25519 key | RFC 8463 Section 3 |
| `dkim.h.weak` | warn | `h=` accepts sha1 only | RFC 8301 Section 3.1 |
| `dkim.t.y-testing` | info | `t=y` | RFC 6376 Section 3.6.1 |
| `dkim.t.s-no-subdomain` | info | `t=s` | RFC 6376 Section 3.6.1 |
| `dkim.s.not-service-email` | info | `s=` restricts the key to a non-email service | RFC 6376 Section 3.6.1 |
| `dkim.selectors.one` | warn | only one selector checked: no rotation readiness | RFC 6376 Section 3.6.1 |
| `dkim.wildcard` | warn | a `*._domainkey` record exists | RFC 6376 Section 3.6.1 |
| `dkim.signature.verify-failed` | error | a signature failed to verify (or its key lookup failed) | RFC 6376 Section 6.1 |
| `dkim.signature.body-mismatch` | error | the body hash does not match | RFC 6376 Section 6.1 |
| `dkim.signature.expired` | warn | the signature expired | RFC 6376 Section 3.5 |
| `dkim.signature.neutral` | warn | the signature could not be evaluated | RFC 6376 Section 6.1 |
| `dkim.signature.none` | warn | the eml carries no signature | RFC 6376 Section 6 |
| `dkim.eml.unreadable` / `dkim.eml.invalid` / `dkim.eml.resolver` / `dkim.eml.runtime` | error | the eml could not be read, parsed, or a resolver/runtime could not be built | RFC 6376 Section 6 |

## mtasts (talon-mail-mtasts)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `mtasts.record.missing` | error | no `_mta-sts` TXT | RFC 8461 Section 3.1 |
| `mtasts.record.multiple` | warn | more than one record | RFC 8461 Section 3.1 |
| `mtasts.record.invalid` | error | no `id=`, or `v=` not STSv1 | RFC 8461 Section 3.1 |
| `mtasts.id.unchanged` | info | the id equals the previous scan's (`--state`) | RFC 8461 Section 3.1 |
| `mtasts.policy.unreachable` | error | the policy fetch failed or answered non-2xx | RFC 8461 Section 3.2 |
| `mtasts.policy.tls-invalid` | error | the fetch failed on a certificate/handshake error | RFC 8461 Section 3.2 |
| `mtasts.policy.too-large` | error | the policy is over 64 KiB | RFC 8461 Section 3.2 |
| `mtasts.policy.content-type` | warn | content type is not text/plain | RFC 8461 Section 3.2 |
| `mtasts.policy.invalid` | warn/error | a malformed line, a bad version, or a missing version | RFC 8461 Section 3.2 |
| `mtasts.mode.testing` | info | `mode: testing` | RFC 8461 Section 3.2 |
| `mtasts.mode.none` | info | `mode: none` | RFC 8461 Section 3.2 |
| `mtasts.mode.invalid` | error | an unknown or missing mode | RFC 8461 Section 3.2 |
| `mtasts.max_age.out-of-range` | warn | max_age outside 86400 to 31557600, or absent | RFC 8461 Section 3.2 |
| `mtasts.mx.uncovered` | error | an MX host not matched by any mx pattern, or no pattern | RFC 8461 Section 3.2 |
| `mtasts.tlsrpt.missing` | warn | no TLS-RPT record | RFC 8460 Section 3 |

## tlsrpt (talon-mail-tlsrpt)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `tlsrpt.record.missing` | warn | no `_smtp._tls` TXT | RFC 8460 Section 3 |
| `tlsrpt.v.invalid` | error | `v=` is not TLSRPTv1 | RFC 8460 Section 3 |
| `tlsrpt.rua.missing` | error | no `rua=` | RFC 8460 Section 3 |
| `tlsrpt.rua.invalid` | warn | a `rua` that is not `mailto:` or `https://` | RFC 8460 Section 3 |
| `tlsrpt.rua.https-unreachable` | warn | the https `rua` HEAD request failed | RFC 8460 Section 3 |
| `tlsrpt.mtasts.missing` | warn | no MTA-STS record | RFC 8461 Section 3 |

## bimi (talon-mail-bimi)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `bimi.record.missing` | info | no `default._bimi` TXT (BIMI is optional) | BIMI draft |
| `bimi.record.invalid` | error | `v=` not BIMI1, or a non-HTTPS URL | BIMI draft |
| `bimi.l.missing` | error | no `l=` | BIMI draft |
| `bimi.logo.unreachable` | error | the logo fetch failed or answered non-2xx | BIMI draft |
| `bimi.logo.noncompliant` | error | the SVG breaks the BIMI SVG profile | BIMI SVG profile (bimigroup.org) |
| `bimi.a.missing` | warn | no authority certificate | BIMI draft |
| `bimi.authority.unreachable` | error | the authority fetch/parse failed | BIMI draft |
| `bimi.authority.expired` | error | the certificate is expired | BIMI draft |
| `bimi.authority.logotype-missing` | error | no logotype extension (1.3.6.1.5.5.7.1.12) | BIMI draft |
| `bimi.authority.logo-hash-mismatch` | error | the logotype extension does not carry the SVG SHA-256 | BIMI draft |
| `bimi.authority.subject-mismatch` | error | no CN/SAN covers the domain | RFC 6125 Section 6.4 |
| `bimi.authority.issuer-unrecognized` | warn | the issuer is not on the BIMI Group CA list | BIMI draft |
| `bimi.dmarc.not-enforcing` | error | DMARC is not at quarantine/reject | BIMI draft |

## report (talon-mail-report)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `report.xml.invalid` | error | the XML does not parse or is not `<feedback>` | RFC 7489 Appendix C |
| `report.archive.too-large` | error | an archive exceeds the 10 MiB cap or is broken | RFC 7489 Appendix C |
| `report.eml.no-report` | error | the eml carries no report attachment | RFC 7489 Appendix C |
| `report.metadata.missing` | error | no report_id or no date_range | RFC 7489 Appendix C |
| `report.metadata.duplicate-id` | warn | the report id was already seen (`--state`) | RFC 7489 Appendix C |
| `report.metadata.sender-mismatch` | warn | the report's org domain differs from the envelope sender's | RFC 7489 Appendix C |
| `report.policy.differs` | info | policy_published differs from the domain's live record | RFC 7489 Appendix C |
| `report.row.source-unknown` | warn | a source IP that failed both SPF and DKIM on every row, listed once with its count | RFC 7489 Section 11.4 |
| `report.row.forwarder-likely` | info | SPF passed for the envelope domain, DKIM failed, DMARC failed | RFC 7489 Section 11.4 |
| `report.row.alignment-fail` | warn | DKIM passed but its domain does not align with the From domain | RFC 7489 Section 3.1.1 |
| `report.disposition.override` | warn | disposition none while the policy is stricter at pct under 100 or with an override reason | RFC 7489 Appendix C |
| `report.failure.auth-failure` | warn | an RFC 5965 auth-failure report was analysed (one per report, with the failing domain and mechanisms) | RFC 5965 Section 3 |
| `report.failure.spf` | warn | the failure report carries an SPF failure | RFC 7208 Section 2.6 |
| `report.failure.dkim` | warn | the failure report carries a DKIM failure | RFC 6376 Section 6.1 |
| `report.failure.dmarc` | warn | the failure report carries a DMARC result | RFC 7489 Section 6.6 |
| `report.tlsrpt.failure` | warn | a TLS-RPT policy with failed sessions (with the reason codes) | RFC 8460 Appendix A |
| `report.tlsrpt.invalid` | error | the TLS-RPT JSON is invalid | RFC 8460 Appendix A |

## mail (talon-mail-mailtest)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `mail.parse.invalid` | error | the message cannot be parsed | RFC 5322 Section 3 |
| `mail.spf.fail` | error | the SPF result is fail, permerror or temperror | RFC 7208 Section 2.6 |
| `mail.dkim.fail` | error | every signature failed or errored | RFC 6376 Section 6.1 |
| `mail.dkim.body-mismatch` | error | a signature failed because its body hash does not match | RFC 6376 Section 6.1.3 |
| `mail.dkim.none` | warn | the message carries no DKIM signature | RFC 6376 Section 6 |
| `mail.dmarc.fail` | error | the DMARC result is fail | RFC 7489 Section 6.6 |
| `mail.arc.seal-invalid` | warn | the ARC chain does not validate | RFC 8617 Section 5 |
| `mail.from.display-name-domain` | warn | the display name carries a domain that is not the From domain | RFC 5322 Section 3.4 |
| `mail.reply-to.other-domain` | warn | Reply-To is on another domain | RFC 5322 Section 3.6.2 |
| `mail.message-id.missing` | warn | no Message-ID | RFC 5322 Section 3.6.4 |
| `mail.date.missing-or-skewed` | warn | no Date, or more than 24 hours from now | RFC 5322 Section 3.6.1 |
| `mail.return-path.other-domain` | info | Return-Path is on another domain (a list or forwarder) | RFC 5321 Section 4.4 |
| `mail.links.lookalike` | error | a link host is a lookalike of a brand (score 0.65 or more) | the lookalike check |
| `mail.attachments.dangerous-type` | warn | an executable or script-macro attachment | the attachment policy |
| `mail.bimi.present` | info | the From domain publishes a BIMI record | BIMI draft |

## blocklist (talon-mail-blocklist)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `blocklist.listed` | error | a zone answered with a listing code (one per zone, with the code and the lookup URL) | the zone's lookup page |
| `blocklist.refused` | warn | a zone refused the query (Spamhaus `127.0.1.0/24` or `127.255.255.0/24`): not a listing | the zone's query policy |
| `blocklist.timeout` | warn | a zone did not answer | DNSBL query |
| `blocklist.fcrdns.missing` | info | an IP with no PTR, or a PTR that does not resolve back to the IP | RFC 1912 Section 2.1 |
| `blocklist.bogon` | warn | the address is a bogon (reported separately from a listing) | Team Cymru bogon reference |
| `blocklist.target.invalid` | error | the target is neither an IP nor a domain | the blocklist CLI |

## health (talon-mail-health)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `health.ns.count` | warn | fewer than two NS records | RFC 1034 Section 4.2.2 |
| `health.ns.lame` | error | an NS host with no A record | RFC 1034 Section 4.2.2 |
| `health.dnssec.unsigned` | warn | no DS at the zone | RFC 4034 Section 5 |
| `health.dnssec.signed` | info | a DS exists | RFC 4034 Section 5 |
| `health.caa.missing` | info | no CAA record | RFC 8659 Section 3 |
| `health.mx.missing` | error | no MX record | RFC 5321 Section 5.1 |
| `health.mx.unreachable` | error | an MX refused or reset the port 25 connection | RFC 5321 Section 3.1 |
| `health.smtp.starttls.missing` | error | the EHLO response does not advertise STARTTLS | RFC 3207 Section 4 |
| `health.smtp.tls.invalid` | error | the STARTTLS probe reported a certificate/hostname failure | RFC 3207 Section 4; RFC 8461 Section 4.1 |
| `health.smtp.banner.mismatch` | warn | the banner name has no A record | RFC 5321 Section 4.1.4 |
| `health.https.down` | error | the apex or www HTTPS request failed (not a TLS failure) | RFC 9110 Section 15 |
| `health.https.tls-invalid` | error | the HTTPS request failed on a certificate/handshake error | RFC 6125 Section 6.4 |
| `health.https.hsts.missing` | info | no Strict-Transport-Security header | RFC 6797 Section 6.1 |
| `health.https.redirect-chain` | info | a 3xx answer | RFC 9110 Section 15.4 |
| `health.mx.blocklisted` | error | an MX address is listed by the blocklist checker | the zone's lookup page |

`health check` also carries every finding of the composed checkers (dmarc,
spf, dkim, mtasts, tlsrpt) with their own codes.

## security contact (talon-mail-health)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `security-contact.missing` | warn | no contact in `_security.<domain>` TXT and none in `/.well-known/security.txt` | RFC 9116 Section 2; the dnssecuritytxt draft |
| `security-contact.published` | info | a contact is published and current | RFC 9116 Section 2 |
| `security-contact.expired` | warn | `security_expires=` in DNS or `Expires:` in the file has passed | RFC 9116 Section 2.5.5; the dnssecuritytxt draft |
| `security-contact.foreign` | info | a `Contact:` address points at a domain that is not this one | RFC 9116 Section 2.5.1 |
| `security-contact.policy-self` | warn | the `Policy:` field points at the security.txt itself, not a policy page | RFC 9116 Section 2.5.8 |
| `security-contact.dns.no-contact` | warn | the `_security` record exists but carries no `security_contact=` | the dnssecuritytxt draft |
| `security-contact.file.no-contact` | warn | the security.txt has no `Contact:` | RFC 9116 Section 2.5.1 |
| `security-contact.file.no-expires` | warn | the security.txt has no `Expires:` | RFC 9116 Section 2.5.5 |

The reference implementation this check follows is the disclosure template's
`tools/security_contact_check.py` in
[Tasmanian-Cloud/vulnerability-disclosure-template](https://github.com/Tasmanian-Cloud/vulnerability-disclosure-template).

## lookalike (talon-mail-lookalike)

| code | severity | condition | reference |
| --- | --- | --- | --- |
| `lookalike.match` | error | the checked domain is a lookalike of a brand (skeleton equality, shared registrable domain, substring or Levenshtein under 0.35) | the lookalike check |
| `lookalike.unresolved` | warn | one or more candidates had no DNS answer (timeout or resolver error) | the lookalike check |

## Codes added beyond the item's list

The original tool list names most codes; these were added where the
implementation needed a class the list did not name, and are documented here
so a talon rule pack sees them:
`spf.record.invalid`, `spf.include.depth-exceeded`, `dkim.record.invalid`,
`dkim.record.multiple`, `dkim.p.invalid`, `dkim.signature.neutral`,
`dkim.signature.none`, `dkim.eml.*`, `mtasts.record.multiple`,
`mtasts.policy.invalid`, `mtasts.mode.invalid`, `dmarc.sp.weaker-than-p`,
`report.tlsrpt.failure`, `report.tlsrpt.invalid`, `blocklist.bogon`,
`blocklist.target.invalid`, `mail.parse.invalid`, `health.https.tls-invalid`
(also named by the item) and `lookalike.match`/`lookalike.unresolved`.
