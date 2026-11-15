# Supply chain

How sangsec's dependencies, build tooling and CI inputs are controlled, and what is still missing.

## Dependencies

- **Crates.io.** Versions are pinned by `Cargo.lock`. Builds use `--locked`, so CI fails rather than
  silently resolving new versions. `Cargo.lock` is committed.
- **Git dependencies.** Each must be pinned to a full commit SHA with `rev = "..."`:
  - `apeiron`: pinned (`85b404b8…`); `wirefold`: pinned (`28d87579…`). The codec is wirefold; the table, `tregex` and `md5` are apeiron. No other copy of the map or the codec is in the graph.
  - `modelfold`: pinned (`1c19cc8c…`); `verdict`: pinned (`bce33bf4…`). Both resolve guardfold, apeiron and wirefold to the same single commits (see `Cargo.lock`).
  Every git source must also be listed in `deny.toml` under `[sources] allow-git`. Other git URLs are denied.
- **Licences.** `deny.toml` allows a short list of permissive licences. The only exception is `indymilter`
  (GPL-3.0-or-later), which is reachable only through the optional `milter` feature. See the README.
- **Advisories.** `cargo audit --deny warnings` and `cargo deny check advisories` run in `supply-chain.yml`
  on every relevant change and daily.
- **Updates.** Dependabot opens weekly PRs for cargo (root and `/fuzz`), github-actions and docker.

## Build and CI inputs

- **GitHub Actions** are pinned to full commit SHAs. The tag is kept in a trailing comment for humans.
  Verify a new pin with `git ls-remote https://github.com/<owner>/<action> 'refs/tags/<tag>*'` and use the
  peeled (`^{}`) commit for annotated tags.
- **Least privilege.** Workflows default to `contents: read`. Jobs that need `security-events: write`,
  `id-token: write` or `contents: write` declare them.
- **No `pull_request_target`.** Untrusted pull requests run with the read-only token.
- **Secrets.** `gitleaks` runs on the full history (`gitleaks.yml`) on PRs, pushes and weekly.
  Its action may require a `GITLEAKS_LICENSE` for organisation repositories.
- **Container.** The Dockerfile is linted by Hadolint. Base images are not yet digest-pinned.

## Evidence produced

- `sangsec.sbom.json`: CycloneDX SBOM, uploaded as a workflow artifact, kept 90 days (`supply-chain.yml`).
- Scorecard results: published with `publish_results` and as SARIF in code scanning (`scorecard.yml`).
- Dependency review on pull requests (`dependency-review.yml`; needs GitHub Advanced Security on a private repo).

## Not yet in place

- Signed release artifacts and build provenance. None are published yet. See `RELEASING.md`.
- A committed, reviewed `Cargo.lock`.
- `cargo vet` or equivalent review of dependency changes.
- Verified digests for Dockerfile base images.

## Verifying a release (future)

Once releases carry signatures, verify them with cosign and the attestation (commands will be listed here
when the first release exists). Until then there is nothing to verify: build from a tagged commit.
