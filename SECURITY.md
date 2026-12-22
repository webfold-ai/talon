# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (pre-release, `main`) | Yes, best effort |

talon has not been published to a package registry. Security fixes land on `main`.

## Reporting a vulnerability

Contact: `security@webfold.ai` or `security@tasmanian.cloud`, or use GitHub private vulnerability
reporting as described below. Do not open a public issue or pull request for a security problem.

Our Vulnerability Disclosure Policy is published at
<https://webfold.ai/vulnerability-disclosure-policy>; reports made in good faith under it are
covered by its safe harbour.

Report privately through GitHub's private vulnerability reporting:
<https://github.com/webfold-ai/talon/security/advisories/new>

Include:
- the affected version or commit, and the command, input or rule that triggers the problem;
- the observed impact and the expected behaviour;
- whether the input is a real-world sample (describe it; do not attach live malware or credentials).

Target timings, not guarantees: acknowledgement within 5 business days, and a status update
within 14 days. Fixes are coordinated with the reporter before disclosure, and credit is given
on request.

## Scope

In scope: memory safety or panics reachable from untrusted input (WARC, HAR, evtx, rule text, HTML),
path handling in `talon-scan`, and the mail adapter behind the `mail` feature.

Out of scope: detection accuracy (missed or false-positive rules). Report those as normal issues.
The web scanner is passive by design; a finding that it sends requests is in scope.
