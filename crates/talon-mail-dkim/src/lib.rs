//! DKIM key-record checker and key generator.
//!
//! `check` reads `<selector>._domainkey.<domain>` TXT for each selector,
//! validates the key record (RFC 6376 Section 3.6.1), measures the RSA modulus
//! with aws-lc-rs (never by string length) and can verify an eml's signatures.
//! `generate` creates an RSA or Ed25519 key pair with aws-lc-rs, writes the
//! private key to the path the user names (mode 0600) and prints the public
//! record.

use aws_lc_rs::encoding::AsDer;
use base64::Engine;
use mail_auth::dkim::DomainKey;
use mail_auth::dns::TxtRecordParser;
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use talon_mail_core::domain::ascii_name;
use talon_mail_core::{Answer, Finding, RecordType, Report, Resolver, StaticResolver, TagList};

/// The TXT name of a selector's key record.
pub fn record_name(domain: &str, selector: &str) -> String {
    format!("{}._domainkey.{}", selector.trim(), ascii_name(domain))
}

fn key_records(answer: &Answer) -> Vec<String> {
    answer
        .txt()
        .into_iter()
        .filter(|raw| {
            let tags = TagList::parse(raw);
            tags.get("p").is_some()
                || tags
                    .version()
                    .map(|v| v.eq_ignore_ascii_case("DKIM1"))
                    .unwrap_or(false)
        })
        .collect()
}

/// Options for `dkim check`.
#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    /// The signing domain.
    pub domain: String,
    /// The selectors to check (at least one).
    pub selectors: Vec<String>,
    /// An optional message whose DKIM signatures are verified live.
    pub eml: Option<PathBuf>,
}

/// The measured state of one selector.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SelectorState {
    /// The selector.
    pub selector: String,
    /// The TXT name.
    pub record_name: String,
    /// How many DKIM key records were found.
    pub records: usize,
    /// `rsa` or `ed25519`, when the record said.
    pub algorithm: Option<String>,
    /// The RSA modulus size in bits, measured from the DER key.
    pub key_bits: Option<usize>,
    /// True when p= was empty (revoked).
    pub revoked: bool,
}

/// Check the DKIM key records of `domain` for `selectors`.
pub fn check(options: &CheckOptions, resolver: &dyn Resolver) -> Report {
    let domain = ascii_name(&options.domain);
    let mut report = Report::new(domain.clone());
    if options.selectors.len() == 1 {
        report.add(Finding::warn(
            "dkim.selectors.one",
            "a single selector means no rotation readiness; keep two selectors so a key can be retired",
            options.selectors[0].clone(),
            "RFC 6376 Section 3.6.1",
        ));
    }
    let mut states = Vec::new();
    for selector in &options.selectors {
        let name = record_name(&domain, selector);
        let answer = resolver
            .resolve(&name, RecordType::Txt)
            .unwrap_or_else(|_| Answer::empty());
        let records = key_records(&answer);
        let mut state = SelectorState {
            selector: selector.clone(),
            record_name: name.clone(),
            records: records.len(),
            algorithm: None,
            key_bits: None,
            revoked: false,
        };
        if records.is_empty() {
            report.add(Finding::error(
                "dkim.record.missing",
                format!("no DKIM key record at {name}"),
                format!("{name} TXT: none"),
                "RFC 6376 Section 3.6.1",
            ));
            states.push(state);
            continue;
        }
        if records.len() > 1 {
            report.add(Finding::warn(
                "dkim.record.multiple",
                format!(
                    "{} DKIM key records at {name}; one key per selector",
                    records.len()
                ),
                records.join(" | "),
                "RFC 6376 Section 3.6.1",
            ));
        }
        let raw = &records[0];
        if let Err(err) = DomainKey::parse(raw.as_bytes()) {
            report.add(Finding::error(
                "dkim.record.invalid",
                format!("mail-auth rejects the key record: {err}"),
                raw.clone(),
                "RFC 6376 Section 3.6.1",
            ));
        }
        let tags = TagList::parse(raw);
        if let Some(v) = tags.version() {
            if !v.eq_ignore_ascii_case("DKIM1") {
                report.add(Finding::error(
                    "dkim.v.invalid",
                    format!("v={v}; only v=DKIM1 is defined"),
                    raw.clone(),
                    "RFC 6376 Section 3.6.1",
                ));
            }
        }
        let algorithm = tags
            .get("k")
            .map(|k| k.to_ascii_lowercase())
            .unwrap_or_else(|| "rsa".to_string());
        state.algorithm = Some(algorithm.clone());
        if algorithm != "rsa" && algorithm != "ed25519" {
            report.add(Finding::error(
                "dkim.k.unsupported",
                format!("k={algorithm}; receivers support rsa and ed25519"),
                raw.clone(),
                "RFC 6376 Section 3.6.1",
            ));
        }
        match tags.get("p") {
            None => report.add(Finding::error(
                "dkim.p.missing",
                "the p= tag is required",
                raw.clone(),
                "RFC 6376 Section 3.6.1",
            )),
            Some("") => {
                state.revoked = true;
                report.add(Finding::info(
                    "dkim.p.empty",
                    "p= is empty: the key is revoked, signatures with this selector fail",
                    raw.clone(),
                    "RFC 6376 Section 3.6.1",
                ));
            }
            Some(p) => {
                if algorithm == "ed25519" {
                    report.add(Finding::info(
                        "dkim.key.ed25519",
                        "Ed25519 key (RFC 8463): modern, but not every receiver supports it",
                        raw.clone(),
                        "RFC 8463 Section 3",
                    ));
                } else if algorithm == "rsa" {
                    match decode_public_key(p) {
                        Ok(key) => {
                            let bits = key.modulus_len() * 8;
                            state.key_bits = Some(bits);
                            if bits < 2048 {
                                report.add(Finding::error(
                                    "dkim.key.under-2048",
                                    format!("RSA key is {bits} bits; RFC 8301 requires at least 1024 and recommends 2048"),
                                    format!("measured modulus: {bits} bits"),
                                    "RFC 8301 Section 3.2",
                                ));
                            }
                        }
                        Err(err) => report.add(Finding::error(
                            "dkim.p.invalid",
                            format!("p= is not a valid RSA public key: {err}"),
                            raw.clone(),
                            "RFC 6376 Section 3.6.1",
                        )),
                    }
                }
            }
        }
        if let Some(h) = tags.get("h") {
            let hashes: Vec<String> = h
                .split(':')
                .map(|s| s.trim().to_ascii_lowercase())
                .collect();
            if hashes.iter().any(|h| h == "sha1") && !hashes.iter().any(|h| h == "sha256") {
                report.add(Finding::warn(
                    "dkim.h.weak",
                    "h= accepts sha1 only; sha256 is required by RFC 8301",
                    raw.clone(),
                    "RFC 8301 Section 3.1",
                ));
            }
        }
        if let Some(t) = tags.get("t") {
            if t.split(':').any(|v| v.trim() == "y") {
                report.add(Finding::info(
                    "dkim.t.y-testing",
                    "t=y: the domain is testing DKIM, receivers should not treat failures as forgeries",
                    raw.clone(),
                    "RFC 6376 Section 3.6.1",
                ));
            }
            if t.split(':').any(|v| v.trim() == "s") {
                report.add(Finding::info(
                    "dkim.t.s-no-subdomain",
                    "t=s: signatures are only valid for the exact domain, not its subdomains",
                    raw.clone(),
                    "RFC 6376 Section 3.6.1",
                ));
            }
        }
        if let Some(s) = tags.get("s") {
            if s != "*" && !s.eq_ignore_ascii_case("email") {
                report.add(Finding::info(
                    "dkim.s.not-service-email",
                    format!("s={s}: the key is restricted to a service other than email"),
                    raw.clone(),
                    "RFC 6376 Section 3.6.1",
                ));
            }
        }
        states.push(state);
    }

    let wildcard = format!("*._domainkey.{domain}");
    let wildcard_answer = resolver
        .resolve(&wildcard, RecordType::Txt)
        .unwrap_or_else(|_| Answer::empty());
    if !key_records(&wildcard_answer).is_empty() {
        report.add(Finding::warn(
            "dkim.wildcard",
            format!("a wildcard key record exists at {wildcard}; it silently answers for every missing selector"),
            wildcard_answer.txt().join(" | "),
            "RFC 6376 Section 3.6.1",
        ));
    }

    if let Some(eml) = &options.eml {
        verify_eml(&mut report, eml, &domain);
    }

    report.facts = json!({
        "selectors": states,
        "grade": report.grade().as_str(),
    });
    report
}

fn decode_public_key(p: &str) -> Result<aws_lc_rs::rsa::PublicKey, String> {
    let cleaned: String = p.chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(cleaned)
        .map_err(|e| e.to_string())?;
    aws_lc_rs::rsa::PublicKey::from_der(&der).map_err(|e| format!("{e:?}"))
}

fn verify_eml(report: &mut Report, path: &Path, _domain: &str) {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(err) => {
            report.add(Finding::error(
                "dkim.eml.unreadable",
                format!("cannot read {}: {err}", path.display()),
                path.display().to_string(),
                "RFC 6376 Section 6",
            ));
            return;
        }
    };
    let Some(message) = mail_auth::AuthenticatedMessage::parse(&raw) else {
        report.add(Finding::error(
            "dkim.eml.invalid",
            "the message could not be parsed",
            path.display().to_string(),
            "RFC 5322 Section 3",
        ));
        return;
    };
    let authenticator = match mail_auth::MessageAuthenticator::new_system_conf() {
        Ok(authenticator) => authenticator,
        Err(err) => {
            report.add(Finding::error(
                "dkim.eml.resolver",
                format!("cannot build the live resolver: {err}"),
                path.display().to_string(),
                "RFC 6376 Section 6",
            ));
            return;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            report.add(Finding::error(
                "dkim.eml.runtime",
                format!("cannot build a runtime: {err}"),
                path.display().to_string(),
                "RFC 6376 Section 6",
            ));
            return;
        }
    };
    let outputs = runtime.block_on(authenticator.verify_dkim(&message));
    if outputs.is_empty() {
        report.add(Finding::warn(
            "dkim.signature.none",
            "the message carries no DKIM signature",
            path.display().to_string(),
            "RFC 6376 Section 6",
        ));
    }
    for output in outputs {
        match output.result() {
            mail_auth::DkimResult::Pass => {}
            mail_auth::DkimResult::Fail(err) => {
                let id = if err.to_string().to_ascii_lowercase().contains("body") {
                    "dkim.signature.body-mismatch"
                } else {
                    "dkim.signature.verify-failed"
                };
                report.add(Finding::error(
                    id,
                    format!("DKIM signature failed: {err}"),
                    output.signature().map(|s| s.d.clone()).unwrap_or_default(),
                    "RFC 6376 Section 6.1",
                ));
            }
            mail_auth::DkimResult::Neutral(err) => {
                let expired = err.to_string().to_ascii_lowercase().contains("expir");
                report.add(Finding::new(
                    if expired {
                        "dkim.signature.expired"
                    } else {
                        "dkim.signature.neutral"
                    },
                    talon_mail_core::Severity::Warn,
                    format!("DKIM signature could not be evaluated: {err}"),
                    output.signature().map(|s| s.d.clone()).unwrap_or_default(),
                    "RFC 6376 Section 6.1",
                ));
            }
            mail_auth::DkimResult::PermError(err) | mail_auth::DkimResult::TempError(err) => {
                report.add(Finding::error(
                    "dkim.signature.verify-failed",
                    format!("DKIM key lookup failed: {err}"),
                    output.signature().map(|s| s.d.clone()).unwrap_or_default(),
                    "RFC 6376 Section 6.1",
                ));
            }
            mail_auth::DkimResult::None => {}
        }
    }
}

/// Options for `dkim generate`.
#[derive(Debug, Clone)]
pub struct GenerateOptions {
    /// The signing domain.
    pub domain: String,
    /// The selector.
    pub selector: String,
    /// RSA modulus size: 2048, 3072 or 4096.
    pub bits: usize,
    /// Generate an Ed25519 key instead of RSA.
    pub ed25519: bool,
    /// An existing public key in PEM (RSA only); when set no key is generated.
    pub pubkey_file: Option<PathBuf>,
    /// Where to write a generated private key (mode 0600).
    pub private_key_path: Option<PathBuf>,
}

impl Default for GenerateOptions {
    fn default() -> Self {
        GenerateOptions {
            domain: String::new(),
            selector: "default".into(),
            bits: 2048,
            ed25519: false,
            pubkey_file: None,
            private_key_path: None,
        }
    }
}

/// The result of `dkim generate`.
#[derive(Debug, Clone)]
pub struct Generated {
    /// The TXT name.
    pub record_name: String,
    /// The TXT value.
    pub value: String,
    /// `rsa` or `ed25519`.
    pub algorithm: String,
    /// The RSA modulus size, when RSA.
    pub key_bits: Option<usize>,
    /// The path a generated private key was written to (never its content).
    pub private_key_written: Option<String>,
    /// Operator notes.
    pub notes: Vec<String>,
}

/// Generate a DKIM key pair (or read an existing public key) and print the
/// record.
pub fn generate(options: &GenerateOptions) -> Result<Generated, String> {
    let domain = ascii_name(&options.domain);
    let name = record_name(&domain, &options.selector);
    let mut notes = Vec::new();
    let mut private_key_written = None;

    let (algorithm, value, key_bits) = if options.ed25519 {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|e| format!("{e:?}"))?;
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|e| format!("{e:?}"))?;
        let public = key_pair.public_key();
        let public_b64 = base64::engine::general_purpose::STANDARD.encode(public.as_ref());
        if let Some(path) = &options.private_key_path {
            write_private_key(path, pkcs8.as_ref())?;
            private_key_written = Some(path.display().to_string());
        }
        notes.push(
            "Ed25519 (RFC 8463): publish k=ed25519 and the raw 32-byte public key.".to_string(),
        );
        (
            "ed25519".to_string(),
            format!("v=DKIM1; k=ed25519; p={public_b64}"),
            None,
        )
    } else {
        if !matches!(options.bits, 2048 | 3072 | 4096) {
            return Err(format!(
                "--bits {} is not supported: use 2048, 3072 or 4096",
                options.bits
            ));
        }
        if let Some(pem_path) = &options.pubkey_file {
            let pem = std::fs::read_to_string(pem_path)
                .map_err(|e| format!("cannot read {}: {e}", pem_path.display()))?;
            let der = public_key_from_pem(&pem)?;
            let key = aws_lc_rs::rsa::PublicKey::from_der(&der)
                .map_err(|e| format!("invalid RSA public key: {e:?}"))?;
            let bits = key.modulus_len() * 8;
            let public_b64 = base64::engine::general_purpose::STANDARD.encode(&der);
            (
                "rsa".to_string(),
                format!("v=DKIM1; k=rsa; p={public_b64}; h=sha256"),
                Some(bits),
            )
        } else {
            use aws_lc_rs::rsa::{KeyPair, KeySize};
            use aws_lc_rs::signature::KeyPair as _;
            let size = match options.bits {
                2048 => KeySize::Rsa2048,
                3072 => KeySize::Rsa3072,
                _ => KeySize::Rsa4096,
            };
            let key_pair = KeyPair::generate(size).map_err(|e| format!("{e:?}"))?;
            let public_der = key_pair
                .public_key()
                .as_der()
                .map_err(|e| format!("{e:?}"))?;
            let private_der = key_pair.as_der().map_err(|e| format!("{e:?}"))?;
            if let Some(path) = &options.private_key_path {
                write_private_key(path, private_der.as_ref())?;
                private_key_written = Some(path.display().to_string());
            }
            let public_b64 = base64::engine::general_purpose::STANDARD.encode(public_der.as_ref());
            notes.push(
                "RSA 2048 is the interop default; Ed25519 is the modern choice where the receiver set supports it (RFC 8301, RFC 8463)."
                    .to_string(),
            );
            (
                "rsa".to_string(),
                format!("v=DKIM1; k=rsa; p={public_b64}; h=sha256"),
                Some(options.bits),
            )
        }
    };
    notes.push(
        "Stalwart key path: the Stalwart role's key directory, from the design (docs/design.md); the private key is never committed."
            .to_string(),
    );
    Ok(Generated {
        record_name: name,
        value,
        algorithm,
        key_bits,
        private_key_written,
        notes,
    })
}

fn write_private_key(path: &Path, der: &[u8]) -> Result<(), String> {
    use base64::engine::general_purpose::STANDARD;
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        wrap_64(&STANDARD.encode(der))
    );
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot chmod 0600 {}: {e}", path.display()))?;
    }
    file.write_all(pem.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn wrap_64(text: &str) -> String {
    text.as_bytes()
        .chunks(64)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Decode a PEM public key (`-----BEGIN PUBLIC KEY-----`) into DER.
pub fn public_key_from_pem(pem: &str) -> Result<Vec<u8>, String> {
    let body: String = pem
        .lines()
        .filter(|line| !line.trim().starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map_err(|e| format!("invalid PEM base64: {e}"))
}

/// A static resolver carrying one DKIM record, for round-trip tests.
pub fn resolver_with(domain: &str, selector: &str, record: &str) -> StaticResolver {
    let mut resolver = StaticResolver::new();
    resolver.txt_one(&record_name(domain, selector), record);
    resolver
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(report: &Report) -> Vec<&str> {
        report.findings.iter().map(|f| f.id.as_str()).collect()
    }

    fn generated_record() -> (String, String) {
        // One 2048-bit key generated at test time; the record is public.
        let generated = generate(&GenerateOptions {
            domain: "example.com".into(),
            selector: "sel1".into(),
            ..Default::default()
        })
        .unwrap();
        (generated.record_name, generated.value)
    }

    #[test]
    fn missing_key_record() {
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["sel1".into()],
                eml: None,
            },
            &StaticResolver::new(),
        );
        assert!(codes(&report).contains(&"dkim.record.missing"));
        assert!(codes(&report).contains(&"dkim.selectors.one"));
    }

    #[test]
    fn generated_rsa_key_round_trips() {
        let (name, value) = generated_record();
        let mut resolver = StaticResolver::new();
        resolver.txt_one(&name, &value);
        resolver.txt_one("sel2._domainkey.example.com", &value);
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["sel1".into(), "sel2".into()],
                eml: None,
            },
            &resolver,
        );
        assert!(!codes(&report).contains(&"dkim.record.missing"));
        assert!(!codes(&report).contains(&"dkim.key.under-2048"));
        assert!(!codes(&report).contains(&"dkim.selectors.one"));
        let facts = &report.facts["selectors"][0];
        assert_eq!(facts["key_bits"], 2048);
        assert_eq!(facts["algorithm"], "rsa");
    }

    #[test]
    fn revoked_key_and_missing_p() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("sel1._domainkey.example.com", "v=DKIM1; k=rsa; p=");
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["sel1".into(), "sel2".into()],
                eml: None,
            },
            &resolver,
        );
        assert!(codes(&report).contains(&"dkim.p.empty"));
        assert!(codes(&report).contains(&"dkim.record.missing"));

        let mut resolver = StaticResolver::new();
        resolver.txt_one("sel1._domainkey.example.com", "v=DKIM1; k=rsa");
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["sel1".into(), "sel2".into()],
                eml: None,
            },
            &resolver,
        );
        assert!(codes(&report).contains(&"dkim.p.missing"));
    }

    #[test]
    fn unsupported_algorithm_and_bad_version() {
        let mut resolver = StaticResolver::new();
        resolver.txt_one("sel1._domainkey.example.com", "v=DKIM2; k=ml-dsa; p=abc");
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["sel1".into(), "sel2".into()],
                eml: None,
            },
            &resolver,
        );
        assert!(codes(&report).contains(&"dkim.v.invalid"));
        assert!(codes(&report).contains(&"dkim.k.unsupported"));
    }

    #[test]
    fn weak_hash_and_testing_flags() {
        let (_, value) = generated_record();
        let value = value.replace("h=sha256", "h=sha1");
        let value = format!("{value}; t=y:s; s=other");
        let mut resolver = StaticResolver::new();
        resolver.txt_one("sel1._domainkey.example.com", &value);
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["sel1".into(), "sel2".into()],
                eml: None,
            },
            &resolver,
        );
        assert!(codes(&report).contains(&"dkim.h.weak"));
        assert!(codes(&report).contains(&"dkim.t.y-testing"));
        assert!(codes(&report).contains(&"dkim.t.s-no-subdomain"));
        assert!(codes(&report).contains(&"dkim.s.not-service-email"));
    }

    #[test]
    fn wildcard_selector_warns() {
        let (_, value) = generated_record();
        let mut resolver = StaticResolver::new();
        resolver.txt_one("sel1._domainkey.example.com", &value);
        resolver.txt_one("*._domainkey.example.com", &value);
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["sel1".into(), "sel2".into()],
                eml: None,
            },
            &resolver,
        );
        assert!(codes(&report).contains(&"dkim.wildcard"));
    }

    #[test]
    fn ed25519_is_informational() {
        let generated = generate(&GenerateOptions {
            domain: "example.com".into(),
            selector: "ed".into(),
            ed25519: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(generated.algorithm, "ed25519");
        assert!(generated.value.contains("k=ed25519"));
        let mut resolver = StaticResolver::new();
        resolver.txt_one(&generated.record_name, &generated.value);
        let report = check(
            &CheckOptions {
                domain: "example.com".into(),
                selectors: vec!["ed".into(), "other".into()],
                eml: None,
            },
            &resolver,
        );
        assert!(codes(&report).contains(&"dkim.key.ed25519"));
    }

    #[test]
    fn pem_round_trip_with_an_existing_public_key() {
        use aws_lc_rs::rsa::{KeyPair, KeySize};
        use aws_lc_rs::signature::KeyPair as _;
        let key_pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = key_pair.public_key().as_der().unwrap();
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            wrap_64(&base64::engine::general_purpose::STANDARD.encode(der.as_ref()))
        );
        let decoded = public_key_from_pem(&pem).unwrap();
        assert_eq!(decoded, der.as_ref());
    }

    #[test]
    fn private_key_is_written_once_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "talon-mail-dkim-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stalwart.key");
        let generated = generate(&GenerateOptions {
            domain: "example.com".into(),
            selector: "sel1".into(),
            private_key_path: Some(path.clone()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            generated.private_key_written.as_deref(),
            Some(path.display().to_string().as_str())
        );
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("-----BEGIN PRIVATE KEY-----"));
        // The record value is public and never contains the private key.
        assert!(!generated.value.contains("PRIVATE KEY"));
        assert!(!generated.value.contains(&content[40..80]));
        std::fs::remove_dir_all(&dir).unwrap();

        // Without a named path nothing is written and nothing is returned.
        let generated = generate(&GenerateOptions {
            domain: "example.com".into(),
            selector: "sel1".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(generated.private_key_written.is_none());
    }

    #[test]
    fn bits_must_be_supported() {
        let err = generate(&GenerateOptions {
            domain: "example.com".into(),
            bits: 1024,
            ..Default::default()
        })
        .unwrap_err();
        assert!(err.contains("2048"));
    }
}
