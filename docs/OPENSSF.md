# OpenSSF posture

What this repository does for the OpenSSF Scorecard checks, the OpenSSF Best Practices
(CII) badge, and the default-branch ruleset that caretaker applies fleet-wide. Each item
states its status. "Not done" means exactly that.

## Scorecard checks

| Check | Status | Evidence in repo | Gap |
|---|---|---|---|
| Pinned-Dependencies | Partial | Every `uses:` is a 40-hex SHA (`.github/workflows/*.yml`). `dependabot.yml` covers cargo, `/fuzz` and github-actions. | Dockerfile base images are tags, not digests (`rust:1.88-alpine`, `alpine:3.20`). Digests could not be verified from the release-prep session. Git dependencies `modelfold` and `verdict` are unpinned. |
| SAST | Done | CodeQL for Rust, `security-extended` (`codeql.yml`); Hadolint on the Dockerfile (`ci.yml`). | None known. |
| Fuzzing | Done (targets exist; not yet run in CI) | `fuzz/` crate uses `libfuzzer-sys`; `fuzz.yml` runs four targets on PRs and nightly. | The targets were written without a compile in this session (the dependencies are unreachable here). Run `fuzz.yml` once to confirm. |
| Branch-Protection | Not done | Nothing applied. | Needs the ruleset (see below) and branch protection in repo settings. |
| CI-Tests | Done (partial) | `ci.yml`: `Rust checks` job (fmt, build, lib and integration tests). | Clippy is a separate job, not yet run. Three dark-web tests fail on main and are excluded. |
| Dependency-Update-Tool | Done | `.github/dependabot.yml` (cargo, `/fuzz`, github-actions, docker). | None. |
| Token-Permissions | Done | Top-level `contents: read` or `read-all`; write scopes only on the job that needs them (`scorecard.yml`, `codeql.yml`, `release.yml`). | None known. |
| Dangerous-Workflow | Done | No `pull_request_target`; untrusted input is not interpolated into `run:`. | None known. |
| Signed-Releases | Not applicable yet | No release artifacts are published. | Add cosign and attestations when binaries are released (`docs/RELEASING.md`). |
| Packaging | Not applicable yet | `publish = false`; not on crates.io. | None until a publishing workflow exists. |
| Security-Policy | Done | `SECURITY.md` with private reporting. | None. |
| License | Done | `LICENSE-MIT`, `LICENSE-APACHE`, `license` in `Cargo.toml`. | Licence of `talon` (GPL via `indymilter`) needs a decision. See README. |
| Binary-Artifacts | Check before public | Test fixtures include `.evtx` and `.warc.gz` data, not executables. | Verify with Scorecard after going public. |
| Vulnerabilities | Pending | `cargo audit` and `cargo deny` run in `supply-chain.yml`. | Needs `Cargo.lock` (not committed). |
| Maintained | Time-gated | Repository spun out 2026-09-12. | Scores after 90 days of activity. |
| Code-Review | Not done | Requires two approving reviews once the ruleset applies. | Depends on human reviewers. |
| Contributors | Not done | `CONTRIBUTORS.md` lists one name. | Requires contributors from multiple organisations. Do not fabricate. |

## Default-branch ruleset

caretaker's `ossf apply` installs a ruleset named `default branch protection (OpenSSF)`. Its
required status check is `Rust checks`, which matches the CI job name in `ci.yml`. Keep that name.

Status: **not applied.** Applying it changes repository settings and gates every merge, so
it is a deliberate maintainer action. Before applying, two things must be true:

1. `CODEOWNERS` lists two or more real human owners. It currently has the placeholders
   `@OWNER-1 @OWNER-2` (TODO).
2. `Cargo.lock` is committed and `Rust checks` passes on `main`.

## caretaker integration

- Render the template set offline with `caretakerctl ossf render`. The binary depends on private
  git crates, so it was not built in the release-prep session. The templates in
  `caretaker-ossf/templates/` were rendered with an equivalent offline script.
- `caretakerctl ossf apply --repo webfold-ai/talon --crate-name sangsec --code-owners '<owners>' --skip-ruleset`
  opens a compliance change. The first run should skip the ruleset so open work is not blocked.
- `caretakerd` measures the compliance of each repository in its inventory. Enroll this repository there.

## Best Practices badge (CII)

Status: **not registered.** The badge is filed by a human at <https://www.bestpractices.dev>
(OAuth login). Use this checklist to fill in the survey. Do not claim a criterion met without a link.

- Basics: project description (README), how to contribute (CONTRIBUTING.md), code of conduct, license.
- Change control: public repository once public, PR-based changes, `CHANGELOG.md`.
- Reporting: `SECURITY.md` with private reporting.
- Quality: CI (`ci.yml`), tests, `cargo clippy` (not yet gating), formatting.
- Security: CodeQL, `cargo audit`, `cargo deny`, fuzzing, `forbid(unsafe_code)`. Vulnerability response timings are in `SECURITY.md`.
- Analysis: CodeQL and Scorecard.

Once the badge is registered, add its ID to the README. Do not invent one.

## Open items (owner decisions)

- [ ] **TODO(owners):** replace `@OWNER-1 @OWNER-2` in `.github/CODEOWNERS`.
- [ ] Commit `Cargo.lock` (needs the git dependencies reachable).
- [ ] Pin `modelfold` and `verdict` by full commit SHA.
- [ ] Digest-pin the Dockerfile base images.
- [ ] Decide the `talon` / `indymilter` GPL question.
- [ ] Confirm the copyright holder in `LICENSE-MIT` (currently "Ptyktos contributors").
- [ ] Apply the ruleset, and branch protection in repo settings, after the items above.
- [ ] Register the CII badge.
