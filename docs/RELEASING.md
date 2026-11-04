# Releasing

sangsec is pre-release (0.1.0) and not published to crates.io. This is the process as it stands.

## Version and changelog

1. Update `version` in `Cargo.toml`.
2. Move the entries under `## [Unreleased]` in `CHANGELOG.md` into a new dated section.
3. Open a pull request. `Rust checks` must pass and a maintainer must approve it.

## Automated bumps (caretaker)

`release.yml` installs `caretakers-bump` from a pinned caretaker commit.

- On every push to `main`, it runs `caretakers-bump plan` and prints the plan. Nothing is changed.
- On manual dispatch or a `v*` tag, it runs `caretakers-bump apply --auto-push`. This writes to the
  repository as the `caretakers-bump` identity.

Confirm the plan before dispatching the apply.

## Tagging

Tag only a commit on `main` that the release PR has merged, with `v<version>` matching `Cargo.toml`.

## Artifacts (not yet)

No binaries or crate packages are published. When they are, the release workflow should add:

- cosign keyless signatures, and build provenance attestations for each artifact;
- an SBOM attached to the release;
- a checksum file.

The caretaker template `release.yml` (in `caretaker-ossf/templates/workflows/`) shows the intended
pattern. Keep the action pins.

## Not part of a release yet

Packaging to crates.io: `publish = false` in `Cargo.toml` until the open items in `docs/OPENSSF.md` close.
