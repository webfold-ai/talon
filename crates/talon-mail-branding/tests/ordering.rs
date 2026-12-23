//! The ordering proof, both directions.
//!
//! Law: a signature or banner injected after DKIM signing breaks the
//! signature. So the branding must render first and the MTA signs after:
//!
//! 1. render, then sign -> the DKIM signature verifies;
//! 2. sign, then render -> it does not.
//!
//! The key is generated in the test and stays in the test's memory. The
//! public key is carried by a static TXT cache, so no DNS query is made.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::time::Instant;

use mail_auth::crypto::{RsaKey, Sha256};
use mail_auth::dkim::generate::DkimKeyPair;
use mail_auth::dkim::{DkimSigner, DomainKey};
use mail_auth::dns::TxtRecordParser;
use mail_auth::headers::HeaderWriter;
use mail_auth::signer::Ready;
use mail_auth::{
    AuthenticatedMessage, DkimResult, DnsCache, MessageAuthenticator, NoCache, Parameters,
    ResolverCache, TxtRecord,
};
use mail_builder::MessageBuilder;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer};
use talon_mail_branding::{render, Attributes, AuthVerdict, RenderOptions, RuleSet};

const DOMAIN: &str = "acme.example";
const SELECTOR: &str = "proof";

/// A TXT cache carrying exactly the DKIM record, and a negative answer for
/// everything else so a verification can never reach the network.
struct TxtCache {
    records: HashMap<Box<str>, TxtRecord>,
}

impl ResolverCache<Box<str>, TxtRecord> for TxtCache {
    fn get<Q>(&self, name: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(self.records.get(name).cloned().unwrap_or_else(|| {
            TxtRecord::Error(mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(
                mail_auth::hickory_resolver::proto::op::ResponseCode::NXDomain,
            )))
        }))
    }

    fn remove<Q>(&self, _: &Q) -> Option<TxtRecord>
    where
        Box<str>: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        None
    }

    fn insert(&self, _: Box<str>, _: TxtRecord, _: Instant) {}
}

struct Caches(TxtCache);

impl DnsCache for Caches {
    type Txt = TxtCache;
    type Mx = NoCache;
    type Ipv4 = NoCache;
    type Ipv6 = NoCache;
    type Ptr = NoCache;

    fn txt(&self) -> Option<&Self::Txt> {
        Some(&self.0)
    }
    fn mx(&self) -> Option<&Self::Mx> {
        None
    }
    fn ipv4(&self) -> Option<&Self::Ipv4> {
        None
    }
    fn ipv6(&self) -> Option<&Self::Ipv6> {
        None
    }
    fn ptr(&self) -> Option<&Self::Ptr> {
        None
    }
}

fn rules() -> RuleSet {
    RuleSet::from_json(include_bytes!("fixtures/rules.json")).unwrap()
}

fn attributes() -> Attributes {
    let mut attributes = Attributes::default();
    attributes.insert("name", "Ada Lovelace");
    attributes.insert("title", "Engineer");
    attributes.insert("company", "ACME");
    attributes
}

fn base_message() -> Vec<u8> {
    let mut out = Vec::new();
    MessageBuilder::new()
        .from(("Alice Example", "alice@acme.example"))
        .to(("Bob Remote", "bob@remote.example"))
        .subject("Ordering proof")
        .message_id("<ordering-proof@acme.example>")
        .text_body("The body the renderer will extend.\n")
        .serialize(&mut out);
    out
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) as usize & 63] as char);
        out.push(TABLE[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

struct Key {
    signer: DkimSigner<RsaKey<Sha256>, Ready>,
    cache: Caches,
}

fn key() -> Key {
    let pair = DkimKeyPair::generate_rsa(2048).expect("a test key is generated");
    let record = format!("v=DKIM1; k=rsa; p={}", base64(pair.public_key()));
    let record_name = format!("{SELECTOR}._domainkey.{DOMAIN}").to_ascii_lowercase();
    let mut records = HashMap::new();
    for name in [format!("{record_name}."), record_name] {
        let domain_key = DomainKey::parse(record.as_bytes()).expect("the record parses");
        records.insert(name.into_boxed_str(), TxtRecord::from(domain_key));
    }

    let private = PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(pair.private_key()));
    let rsa = RsaKey::<Sha256>::from_key_der(private).expect("the generated key loads");
    let signer = DkimSigner::from_key(rsa)
        .domain(DOMAIN)
        .selector(SELECTOR)
        .headers([
            "From",
            "To",
            "Subject",
            "Date",
            "Message-ID",
            "MIME-Version",
            "Content-Type",
        ]);

    Key {
        signer,
        cache: Caches(TxtCache { records }),
    }
}

fn sign(key: &Key, message: &[u8]) -> Vec<u8> {
    let signature = key.signer.sign(message).expect("the message signs");
    let mut out = signature.to_header().into_bytes();
    out.extend_from_slice(message);
    out
}

async fn verifies(key: &Key, message: &[u8]) -> Vec<DkimResult> {
    let authenticator = MessageAuthenticator::new_system_conf().expect("a resolver is built");
    let parsed = AuthenticatedMessage::parse(message).expect("the signed message parses");
    authenticator
        .verify_dkim(Parameters::new(&parsed).with_cache(&key.cache))
        .await
        .iter()
        .map(|signature| signature.result().clone())
        .collect()
}

#[tokio::test]
async fn render_then_sign_verifies() {
    let key = key();
    let rendered = render(
        &base_message(),
        &rules(),
        &attributes(),
        &AuthVerdict::default(),
        &RenderOptions {
            now: 1_700_000_000,
            region: None,
            direction: talon_mail_branding::Direction::Inbound,
        },
    )
    .expect("the message renders");
    let signed = sign(&key, &rendered.message);
    let results = verifies(&key, &signed).await;
    assert!(!results.is_empty(), "a DKIM signature is present");
    assert!(
        results.iter().all(|result| result == &DkimResult::Pass),
        "{results:?}"
    );
}

#[tokio::test]
async fn sign_then_render_fails_verification() {
    let key = key();
    let signed = sign(&key, &base_message());
    let rendered = render(
        &signed,
        &rules(),
        &attributes(),
        &AuthVerdict::default(),
        &RenderOptions {
            now: 1_700_000_000,
            region: None,
            direction: talon_mail_branding::Direction::Inbound,
        },
    )
    .expect("the signed message renders");
    let results = verifies(&key, &rendered.message).await;
    // The inbound render keeps the original DKIM-Signature header, so there
    // is a signature to evaluate - and it must fail on the changed body, not
    // vanish from the list.
    assert!(
        !results.is_empty(),
        "the original signature header must be kept on inbound mail"
    );
    assert!(
        results
            .iter()
            .any(|result| matches!(result, DkimResult::Neutral(_) | DkimResult::Fail(_))),
        "signing before rendering must yield a body-hash or crypto failure: {results:?}"
    );
}
