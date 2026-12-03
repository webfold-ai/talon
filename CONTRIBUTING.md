# Contributing to sangsec

Thanks for considering a contribution. By participating you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md). Report security problems through [SECURITY.md](SECURITY.md),
not public issues.

## Development setup

```sh
rustup toolchain install stable --component rustfmt --component clippy
cargo build --locked --lib --bins
cargo test --locked --lib
cargo test --locked --test web_rules --test web_scan_cli --test sangsec_scan_cli
cargo fmt --all -- --check
cargo clippy --locked --lib --bins -- -D warnings
```

`--locked` requires the committed `Cargo.lock`. See the README for its current status. Some
dependencies are git dependencies on private repositories, so a build needs access to them.

Fuzzing (needs nightly and `cargo-fuzz`):

```sh
cargo +nightly fuzz run fuzz_secrule --fuzz-dir fuzz -- -max_total_time=60
```

## Before you open a pull request

- Keep `cargo fmt` clean and `cargo clippy -- -D warnings` clean for the library and CLI.
- Add a test for every behaviour change. A new or changed rule needs a fixture that exercises it.
- Do not add `unsafe` code. The crate forbids it.
- New dependencies: pin git dependencies to a full commit SHA, and keep `cargo deny check` passing.
- Update `CHANGELOG.md` under `[Unreleased]`.

## Fixtures and test data

- Use fictional names, domains and addresses (`example.com`, `example.org`).
- Redact credentials, tokens, IP addresses and personal data from captured traffic before committing it.
- Do not commit live malware, working exploit payloads, or data from systems you do not own.
  If a fixture needs a sample, describe it or use a harmless stand-in.

## Pull requests

Fill in the template. Keep changes focused. Link the issue if one exists. A maintainer must
approve changes before they merge. Contributors do not approve or merge their own changes.

## Commit sign-off

For new contributions, read the [Developer Certificate of Origin 1.1](DCO) and add your own sign-off to each commit you submit. Contributions stay under the existing open-source license applicable to the files. You retain your copyright. The DCO requires no separate CLA, copyright assignment, additional patent waiver or general permission to relicense your work.

Sign only when you can certify one of clauses (a)–(c) and acknowledge clause (d). Check any employer or third-party rights that affect your authority to submit the work. Use your own contributor details with Git:

```sh
git commit -s
```

Git adds a trailer like this fictional example:

```text
Signed-off-by: Example Contributor <contributor@example.invalid>
```

For your own most recent unpublished commit, use `git commit --amend --no-edit -s`. For a shared branch or an open pull request, ask a maintainer how to correct a missing sign-off while preserving shared history. Only the contributor can certify their authority. Never add a sign-off on behalf of another person or automatically sign third-party, bot or AI-assisted work.

The trailer records this certification. Cryptographic signing, tests, review and security reporting follow the repository's existing procedures. The policy applies prospectively and leaves earlier commits and agreements intact.
