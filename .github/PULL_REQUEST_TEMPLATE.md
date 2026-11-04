## Summary

<!-- What changes and why. Link the issue if one exists. -->

## Changes

-

## Testing

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo test --locked --lib`
- [ ] `cargo test --locked --test web_rules --test web_scan_cli --test sangsec_scan_cli`
- [ ] Rule or fixture change: a fixture covers the new or changed rule

## Security

- [ ] No new `unsafe` (the crate forbids it)
- [ ] New dependencies are pinned (git dependencies by full commit SHA) and pass `cargo deny`
- [ ] No secrets, personal data, or live credentials in fixtures
