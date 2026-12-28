# Cloud supply-chain evidence

This is a passive Rust evidence contract in Talon, not a compliance verdict or
a scanning service. Use it to connect a private artifact inventory and already
recorded review evidence to an authenticated tenant/project/environment and
immutable artifact digest. The caller must obtain the artifact's digest from
its own trusted artifact store; a name, mutable tag, or SBOM field is not
artifact identity.

- Parse bounded CycloneDX 1.4–1.6 and SPDX 2.2/2.3 JSON subsets with source
  pointer and input digest. Unknown package ID/version/license remains unknown;
  not a full standard conformance checker.
- Bind the locally parsed bytes to the artifact scope. Signature verification
  is an explicit trusted adapter, checking the proof, statement, subject and
  policy. Talon checks returned scope, expected policy, exact supplied evidence
  digest, SBOM digest and verification age; it does not verify signatures by
  itself and does not provide a default verifier.
- Admit already-computed internal advisory review summaries only when scope,
  SBOM/report/snapshot identities, counts and timestamps agree. Counts are
  adapter assertions, not an independent proof of coverage. Missing, partial,
  foreign, stale and invalid are distinct from recorded.
- Separate a patch/review record from the advisory report. Never infer that
  recording remediation closes findings. A rebuilt artifact requires a new
  inventory, verification and assessment. No enforcement occurs.
- Return counts, not raw package identities or advisory contents, from the
  assessment. Authenticate and authorize before retrieving the inventory;
  privacy, retention, access logs, encryption and deletion are responsibilities
  of the owning evidence service. No export or scan target discovery here.

## Evidence relevance, not certification

| Reference | What this can contribute | Required independent evidence |
|---|---|---|
| [ISO/IEC 27017:2026](https://www.iso.org/standard/27017) | Artifact inventory, integrity/provenance, freshness, tracked review by scope | Shared provider/customer obligations, approved risk controls, operational verification |
| [ISO/IEC 27018:2025](https://www.iso.org/standard/27018) | Limited-scope evidence handling and minimised summary; explicit identity boundary | PII processing contract, data flow, retention/deletion, access and disclosure records |
| [ISO/IEC 42001:2023](https://www.iso.org/standard/42001) | Provenance and change/review evidence for AI software artifacts | AIMS ownership, model/data rights, risk and impact assessment, evaluations and monitoring |

The standards are management/control frameworks; this module always emits
`certification: not_assessed`. For AI artifacts, record the exact model or
bundle digest as a subject rather than assuming a package inventory constitutes
model provenance. The scope and audit receipt should be linked by the owning
control plane (e.g. Nexus) to the actual approval history; Talon does not own
tenant membership, audit retention, or certification. The legacy SCA API is
unchanged. This module does not add live advisory ingestion, exploit execution,
or scanner parity.
