# Clean-room status (maintainers' statement, not independently verified)

Public wording used for this repository: **implemented from the public documentation, in Rust, without
copying upstream source (maintainers' statement).** This is **OWNER-STATED and UNVERIFIED**: no independent
process record (who read what, when) exists in this repository, and nothing here claims formal clean-room
status as a fact.

Upstream LGPL-licensed projects (pySigma, Semgrep) are involved.

## Prior work this repository reimplements

| prior work | language | licence | URL | what is reimplemented |
|---|---|---|---|---|
| YARA | C | BSD-3-Clause | https://github.com/VirusTotal/yara | a subset of rule text (literal and `/regex/` strings, `any of them`) lifted into one rule form |
| Sigma rule format (SigmaHQ spec; pySigma is the reference library) | Python | spec: DRL 1.1 for rules; pySigma LGPL-2.1-or-later | https://github.com/SigmaHQ/sigma , https://github.com/SigmaHQ/pySigma | rule parsing (`src/sigma_rule.rs`) and matching on `(field, value)` pairs |
| Semgrep rule files (severity and structure walk only) | OCaml / Python | LGPL-2.1 | https://github.com/semgrep/semgrep | a structural walk of rule YAML, no matching engine |
| OWASP ZAP passive-scan rule shapes | Java | Apache-2.0 | https://github.com/zaproxy/zap-extensions | list-style signatures (`lift_zap_txt`) |
| Windows EVTX binary format | n/a (format) | n/a | public format descriptions | a record decoder (`src/evtx.rs`) |
| `SangSec.lean` | Lean | in-house | not in this repository | the whole library is described as a 1:1 port; own prior work, not third-party |

Implementation language: Rust. None of the upstream implementations above is Rust.

## What the implementers read (owner-stated, **UNVERIFIED**)

Public format documentation and rule corpora only (SigmaHQ spec and regression data, YARA documentation,
ZAP's public rule files). The source comments say the SigmaHQ
corpus and the ZAP corpus were also read as *test data*. Whether any upstream source *code*
was read is not recorded.

## Verification performed for this audit

1. Searched `src/` for distinctive upstream identifiers: YARA (`yr_*()` functions, `YR_*` constants),
   pySigma (`pysigma`), Semgrep (`semgrep_core`),
   ZAP (`zaproxy` as a code identifier). **Hits: none that are code identifiers.** The only matches are the
   type name `SigmaRule` (a generic name that coincides with pySigma's class name, no shared structure
   checked), and three comments citing `zaproxy/zap-extensions` as a data source.
2. Searched for upstream error strings and comment text: not performed beyond the comment check above (no
   upstream checkouts were made for this repository). **UNVERIFIED.**
3. Data tables: `rules/web/sql-errors.txt` is described as lifted in ZAP's list shape; how many strings are
   verbatim was not compared (no upstream checkout). **UNVERIFIED.**
4. Fixtures that are third-party *material* (not reimplementation) are listed in ATTRIBUTION.md section A:
   a SigmaHQ rule under the DRL, and EVTX samples of unverified origin.

## Gaps and risks

- No dated record of who read which upstream material exists, so the statement above cannot be audited.
