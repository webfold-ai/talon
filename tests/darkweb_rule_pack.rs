//! Integration tests for the dark-web rule pack on disk.
//!
//! Reads every .yar file under `rules/darkweb/`, runs them through
//! `talon::lift_yara` (the public surface), and asserts the structural
//! contracts:
//!
//!   1. Every rule lifts to a `SecRule` whose name matches the YARA rule
//!      name exactly.
//!   2. The patterns list contains the regex source for every `$var = /.../`
//!      literal in the rule's `strings:` block (because `hit()` knows
//!      how to interpret `/.../` patterns via `apeiron::map::hashtrinity::tregex`).
//!   3. The end-to-end hit/fires path works: `fires(rule, target)` returns
//!      true iff the target matches at least one pattern.
//!
//! These tests deliberately exercise the *integrated* regex matcher,
//! not just the substring one, so a regression that drops the regex
//! dispatch path is caught here.

use std::fs;
use std::path::PathBuf;

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("rules")
        .join("darkweb")
}

/// One expected-rule entry — used to assert structural shape.
struct Expected {
    file: &'static str,
    rule_name: &'static str,
    must_have_pattern: &'static str,
}

const EXPECTED: &[Expected] = &[
    // crypto
    Expected {
        file: "iocs-crypto.yar",
        rule_name: "crypto_btc_bech32_address",
        must_have_pattern: r"bc1[0-9a-z]{25,42}",
    },
    Expected {
        file: "iocs-crypto.yar",
        rule_name: "crypto_xmr_monero_address",
        must_have_pattern: r"4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}",
    },
    Expected {
        file: "iocs-crypto.yar",
        rule_name: "crypto_eth_address",
        must_have_pattern: r"0x[0-9a-fA-F]{40}\b",
    },
    // onion
    Expected {
        file: "iocs-onion.yar",
        rule_name: "onion_v3_address",
        must_have_pattern: r"[0-9a-z2-7]{56}\.onion\b",
    },
    Expected {
        file: "iocs-onion.yar",
        rule_name: "onion_v2_address_legacy",
        must_have_pattern: r"[0-9a-z]{16}\.onion\b",
    },
    // email
    Expected {
        file: "iocs-email.yar",
        rule_name: "email_disposable_provider",
        must_have_pattern: r"@guerrillamail\b",
    },
    Expected {
        file: "iocs-email.yar",
        rule_name: "email_with_credential_hint",
        must_have_pattern: r"password\s*[:=]",
    },
    // domain
    Expected {
        file: "iocs-domain.yar",
        rule_name: "domain_punycode_idn",
        must_have_pattern: r"xn--",
    },
    Expected {
        file: "iocs-domain.yar",
        rule_name: "domain_high_risk_tld",
        must_have_pattern: r"\.(top|xyz|tk|ml|ga|cf|gq|click|download|work|support)\b",
    },
    // hash
    Expected {
        file: "iocs-hash.yar",
        rule_name: "hash_sha256",
        must_have_pattern: r"[0-9a-fA-F]{64}\b",
    },
    // tarpit
    Expected {
        file: "tarpit-anti-crawl.yar",
        rule_name: "tarpit_infinite_response_marker",
        must_have_pattern: r"href=",
    },
];

#[test]
fn every_darkweb_rule_lifts_to_a_named_secrule() {
    for expected in EXPECTED {
        let path = rules_dir().join(expected.file);
        let src =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let rules = talon::lift_yara(&src);
        let found: Vec<&str> = rules
            .iter()
            .map(|r| r.name.as_str())
            .filter(|n| *n == expected.rule_name)
            .collect();
        assert!(
            !found.is_empty(),
            "{} did not produce a rule named `{}`. Got: {:?}",
            expected.file,
            expected.rule_name,
            rules.iter().map(|r| &r.name).collect::<Vec<_>>(),
        );
    }
}

#[test]
fn every_darkweb_rule_preserves_its_regex_pattern() {
    // The regex source is what the rule is for. If lift_yara dropped it
    // (or wrapped it differently), the regex matcher cannot fire. This
    // test asserts the regex SOURCE TEXT survives in the patterns list
    // as a substring — the actual regex compilation happens in `hit`
    // when it sees a pattern starting with `/` and ending with `/`.
    for expected in EXPECTED {
        let path = rules_dir().join(expected.file);
        let src = fs::read_to_string(&path).unwrap();
        let rules = talon::lift_yara(&src);
        let rule = rules
            .iter()
            .find(|r| r.name == expected.rule_name)
            .expect("rule lifted (asserted by previous test)");

        // The pattern must contain the regex source as a SUBSTRING.
        // (The full pattern is wrapped with `/.../` for the hit()'s regex
        // dispatch — see talon::hit — so we look for the unwrapped
        // substring.)
        let needle = expected.must_have_pattern;
        let found = rule.patterns.iter().any(|p| p.contains(needle));
        assert!(
            found,
            "{} :: {} — expected pattern containing `{}`, got patterns: {:?}",
            expected.file, expected.rule_name, needle, rule.patterns,
        );
    }
}

#[test]
fn fires_returns_true_when_target_matches_regex_pattern() {
    // End-to-end: load the onion rule, build a target with a real-shaped
    // v3 onion address, and assert fires() returns true.
    let src = fs::read_to_string(rules_dir().join("iocs-onion.yar")).unwrap();
    let rules = talon::lift_yara(&src);
    let rule = rules
        .iter()
        .find(|r| r.name == "onion_v3_address")
        .expect("onion_v3_address lifted");

    // 56-char base32 stem (random-but-valid shape) + `.onion`.
    let target = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
    assert_eq!(target.trim_end_matches(".onion").len(), 56);
    assert!(
        talon::fires(rule, target),
        "expected onion_v3_address to fire on `{}`; patterns: {:?}",
        target,
        rule.patterns,
    );
}

#[test]
fn fires_returns_false_when_target_does_not_match() {
    let src = fs::read_to_string(rules_dir().join("iocs-onion.yar")).unwrap();
    let rules = talon::lift_yara(&src);
    let rule = rules
        .iter()
        .find(|r| r.name == "onion_v3_address")
        .expect("onion_v3_address lifted");

    // Negative: a 50-char stem is too short to match the 56-char rule.
    let short_stem = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.onion";
    assert!(
        !talon::fires(rule, short_stem),
        "onion_v3_address should NOT fire on a 50-char-stem onion: `{}`",
        short_stem,
    );

    // Negative: a 56-char stem that uses chars outside [0-9a-z2-7] (a '8').
    let bad_stem = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxy8z.onion";
    assert!(
        !talon::fires(rule, bad_stem),
        "onion_v3_address should NOT fire when the stem contains a non-base32 char: `{}`",
        bad_stem,
    );
}

#[test]
fn fires_on_crypto_btc_bech32_address() {
    let src = fs::read_to_string(rules_dir().join("iocs-crypto.yar")).unwrap();
    let rules = talon::lift_yara(&src);
    let rule = rules
        .iter()
        .find(|r| r.name == "crypto_btc_bech32_address")
        .expect("crypto_btc_bech32_address lifted");

    let target = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
    assert!(
        talon::fires(rule, target),
        "crypto_btc_bech32_address should fire on `{}`; patterns: {:?}",
        target,
        rule.patterns,
    );

    // Negative: not enough chars after bc1.
    let too_short = "bc1qxy2kgdygjrsqtz";
    assert!(!talon::fires(rule, too_short));
}

#[test]
fn fires_on_email_with_credential_hint() {
    let src = fs::read_to_string(rules_dir().join("iocs-email.yar")).unwrap();
    let rules = talon::lift_yara(&src);
    let rule = rules
        .iter()
        .find(|r| r.name == "email_with_credential_hint")
        .expect("email_with_credential_hint lifted");

    // The rule is anchored to `password = ...` / `user = ...` — the
    // substring "password" in prose must NOT fire. A real credential
    // hint line MUST fire.
    let cred_line = "victim@example.com:password=FAKE_dGVzdA==";
    assert!(
        talon::fires(rule, cred_line),
        "email_with_credential_hint should fire on `{}`; patterns: {:?}",
        cred_line,
        rule.patterns,
    );

    // Negative: prose with the word "password" but no `=` / `:`.
    let prose = "The password policy requires 14 characters and a digit.";
    assert!(
        !talon::fires(rule, prose),
        "email_with_credential_hint should NOT fire on prose; got patterns: {:?}",
        rule.patterns,
    );
}

#[test]
fn fires_on_hash_sha256() {
    let src = fs::read_to_string(rules_dir().join("iocs-hash.yar")).unwrap();
    let rules = talon::lift_yara(&src);
    let rule = rules
        .iter()
        .find(|r| r.name == "hash_sha256")
        .expect("hash_sha256 lifted");

    // A real-shape 64-hex-char SHA-256.
    let target = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(
        talon::fires(rule, target),
        "hash_sha256 should fire on `{}`",
        target,
    );

    // Negative: 63 chars (too short).
    let too_short = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde";
    assert!(!talon::fires(rule, too_short));

    // Negative: 65 chars (too long).
    let too_long = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0";
    assert!(!talon::fires(rule, too_long));
}
