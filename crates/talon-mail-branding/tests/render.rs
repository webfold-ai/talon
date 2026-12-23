//! The renderer against the fixtures: plain, HTML, alternative, signed, UTF-8,
//! inline images and the rule selection.

use mail_parser::MessageParser;
use talon_mail_branding::{
    render, Attributes, AuthResult, AuthVerdict, BrandingError, Note, RenderOptions, RuleSet,
};

const RULES: &[u8] = include_bytes!("fixtures/rules.json");

fn rules() -> RuleSet {
    RuleSet::from_json(RULES).expect("the fixture rule set is valid")
}

fn attributes(pairs: &[(&str, &str)]) -> Attributes {
    let mut attributes = Attributes::default();
    for (name, value) in pairs {
        attributes.insert(*name, *value);
    }
    attributes
}

fn default_attributes() -> Attributes {
    attributes(&[
        ("name", "Ada Lovelace"),
        ("title", "Engineer"),
        ("company", "ACME"),
        ("pronouns", "she/her"),
        ("group", "engineering"),
    ])
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("the fixture exists")
}

fn options() -> RenderOptions {
    RenderOptions {
        // 2023-11-14: outside the December campaign window.
        now: 1_700_000_000,
        region: None,
        direction: talon_mail_branding::Direction::Inbound,
    }
}

fn branded(
    name: &str,
    attributes: &Attributes,
    verdict: &AuthVerdict,
    options: &RenderOptions,
) -> talon_mail_branding::Rendered {
    render(&fixture(name), &rules(), attributes, verdict, options).expect("the fixture renders")
}

fn text_of(message: &[u8]) -> String {
    MessageParser::new()
        .parse(message)
        .expect("the rendered message parses")
        .text_bodies()
        .collect::<Vec<_>>()
        .join("\n")
}

fn html_of(message: &[u8]) -> String {
    MessageParser::new()
        .parse(message)
        .expect("the rendered message parses")
        .html_bodies()
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn plain_message_gets_banner_signature_and_disclaimer() {
    let rendered = branded(
        "plain.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    );
    assert_eq!(rendered.selection.signature.as_deref(), Some("default"));
    assert_eq!(
        rendered.selection.banner.as_deref(),
        Some("external-unauth")
    );
    assert_eq!(
        rendered.selection.disclaimer.as_deref(),
        Some("disc-default")
    );

    let text = text_of(&rendered.message);
    assert!(
        text.contains("This is a plain message with a é accent."),
        "{text}"
    );
    assert!(
        text.contains("[EXTERNAL] This message came from outside acme.example."),
        "{text}"
    );
    assert!(text.contains("Ada Lovelace | Engineer"), "{text}");
    assert!(text.contains("ACME. Confidential."), "{text}");
    // The banner is first and the signature before the disclaimer.
    let banner = text.find("[EXTERNAL]").unwrap();
    let original = text.find("This is a plain message").unwrap();
    let signature = text.find("Ada Lovelace | Engineer").unwrap();
    let disclaimer = text.find("ACME. Confidential.").unwrap();
    assert!(banner < original && original < signature && signature < disclaimer);
}

#[test]
fn html_message_is_modified_in_html() {
    let rendered = branded(
        "html.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    );
    let html = html_of(&rendered.message);
    assert!(html.contains("class=\"talon-mail-banner\""), "{html}");
    assert!(html.contains("<b>Ada Lovelace</b> | Engineer"), "{html}");
    assert!(html.contains("Grüße"), "{html}");
    assert!(html.contains("talon-mail-disclaimer"), "{html}");
    assert!(rendered.notes.contains(&Note::NoTextBody));
}

#[test]
fn alternative_message_gets_both_parts() {
    let rendered = branded(
        "alternative.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    );
    let text = text_of(&rendered.message);
    let html = html_of(&rendered.message);
    assert!(text.contains("Plain alternative body."), "{text}");
    assert!(text.contains("Ada Lovelace | Engineer"), "{text}");
    assert!(
        html.contains("HTML alternative body, with an é accent."),
        "{html}"
    );
    assert!(html.contains("<b>Ada Lovelace</b> | Engineer"), "{html}");
    // An internal sender gets no external banner.
    assert_eq!(rendered.selection.banner, None);
    assert!(rendered.notes.contains(&Note::NoBannerRule));
}

#[test]
fn signed_message_is_wrapped_and_the_signed_entity_is_byte_identical() {
    for (fixture_name, scheme) in [
        ("signed.eml", "S/MIME signed"),
        ("pgp-signed.eml", "PGP/MIME signed"),
    ] {
        let original = fixture(fixture_name);
        let rendered = branded(
            fixture_name,
            &default_attributes(),
            &AuthVerdict::default(),
            &options(),
        );
        assert!(
            rendered.notes.iter().any(
                |note| matches!(note, Note::SignedMessageNewPart { scheme: found } if found == scheme)
            ),
            "{fixture_name}: {:?}",
            rendered.notes
        );

        // The original message appears verbatim as the first part.
        assert!(
            contains(&rendered.message, &original),
            "{fixture_name}: the original bytes are not preserved"
        );

        // The root is multipart/mixed: the signed entity plus the branding.
        let parsed = MessageParser::new()
            .parse(&rendered.message)
            .expect("the wrapped message parses");
        let root = parsed.root_part();
        assert!(root.is_content_type("multipart", "mixed"), "{fixture_name}");
        let mut children = root.children();
        let first = children.next().expect("a first part");
        assert!(
            first.is_content_type("multipart", "signed"),
            "{fixture_name}: the first part is not the signed entity"
        );
        assert_eq!(
            first.children().count(),
            2,
            "{fixture_name}: multipart/signed must have exactly two parts"
        );
        assert_eq!(children.count(), 1, "{fixture_name}: one branding part");
    }
}

#[test]
fn encrypted_messages_are_unchanged_and_correctly_labelled() {
    let rendered = branded(
        "pgp-encrypted.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    );
    assert_eq!(rendered.message, fixture("pgp-encrypted.eml"));
    assert!(
        rendered.notes.iter().any(|note| matches!(
            note,
            Note::EncryptedMessageUnchanged { scheme } if scheme.contains("PGP")
        )),
        "{:?}",
        rendered.notes
    );

    let rendered = branded(
        "smime-enveloped.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    );
    assert_eq!(rendered.message, fixture("smime-enveloped.eml"));
    assert!(
        rendered.notes.iter().any(|note| matches!(
            note,
            Note::EncryptedMessageUnchanged { scheme } if scheme.contains("S/MIME enveloped")
        )),
        "the S/MIME note must not say PGP: {:?}",
        rendered.notes
    );
}

#[test]
fn inbound_keeps_evidence_headers_and_submission_drops_them() {
    let inbound = branded(
        "evidence.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    );
    let raw = String::from_utf8_lossy(&inbound.message).into_owned();
    assert!(raw.contains("Received:"), "{raw}");
    assert!(raw.contains("DKIM-Signature:"), "{raw}");
    assert!(raw.contains("Authentication-Results:"), "{raw}");

    let submission = RenderOptions {
        direction: talon_mail_branding::Direction::Submission,
        ..options()
    };
    let out = branded(
        "evidence.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &submission,
    );
    let raw = String::from_utf8_lossy(&out.message).into_owned();
    assert!(!raw.contains("Received:"), "{raw}");
    assert!(!raw.contains("DKIM-Signature:"), "{raw}");
    assert!(!raw.contains("Authentication-Results:"), "{raw}");
}

#[test]
fn disclaimer_images_are_kept() {
    let mut document: serde_json::Value = serde_json::from_slice(RULES).unwrap();
    for template in document["templates"].as_array_mut().unwrap() {
        if template["id"] == "disc-default" {
            template["images"] = serde_json::json!([{
                "content_type": "image/gif",
                "cid": "disc-logo",
                "data_base64": "R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=="
            }]);
        }
    }
    let rules = RuleSet::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    let rendered = render(
        &fixture("plain.eml"),
        &rules,
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    )
    .unwrap();
    assert!(contains(&rendered.message, b"Content-ID: <disc-logo>"));
    assert!(rendered.notes.contains(&Note::InlineImagesAdded(1)));
}

#[test]
fn utf8_message_survives() {
    let rendered = branded(
        "utf8.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    );
    let text = text_of(&rendered.message);
    assert!(
        text.contains("Grüße aus Wien – 日本語のテキスト。Ñandú."),
        "{text}"
    );
}

#[test]
fn sales_group_gets_the_logo_signature_with_a_cid_part() {
    let attributes = attributes(&[
        ("name", "Ada Lovelace"),
        ("title", "Engineer"),
        ("group", "sales"),
    ]);
    let rendered = branded(
        "plain.eml",
        &attributes,
        &AuthVerdict::default(),
        &options(),
    );
    assert_eq!(rendered.selection.signature.as_deref(), Some("group-sales"));
    assert!(contains(&rendered.message, b"Content-ID: <logo>"));
    assert!(rendered.notes.contains(&Note::InlineImagesAdded(1)));
}

#[test]
fn authenticated_external_sender_gets_no_banner() {
    let verdict = AuthVerdict {
        spf: AuthResult::Pass,
        dkim: AuthResult::Pass,
        dmarc: AuthResult::Pass,
    };
    let rendered = branded("plain.eml", &default_attributes(), &verdict, &options());
    assert_eq!(rendered.selection.banner, None);
}

#[test]
fn allowlisted_sender_gets_no_banner() {
    let attributes = attributes(&[("name", "Ada"), ("title", "Engineer")]);
    let rendered = branded(
        "allowlisted.eml",
        &attributes,
        &AuthVerdict::default(),
        &options(),
    );
    assert_eq!(rendered.selection.banner, None);
}

#[test]
fn region_selects_the_disclaimer() {
    let options = RenderOptions {
        region: Some("AU".into()),
        ..options()
    };
    let rendered = branded(
        "plain.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options,
    );
    assert_eq!(rendered.selection.disclaimer.as_deref(), Some("disc-au"));
    assert!(text_of(&rendered.message).contains("ACME Pty Ltd, Australia."));
}

#[test]
fn campaign_window_selects_the_campaign() {
    let options = RenderOptions {
        now: talon_mail_branding::rules::parse_date("2026-12-15").unwrap(),
        region: None,
        direction: talon_mail_branding::Direction::Inbound,
    };
    let rendered = branded(
        "plain.eml",
        &default_attributes(),
        &AuthVerdict::default(),
        &options,
    );
    assert_eq!(
        rendered.selection.signature.as_deref(),
        Some("campaign-xmas")
    );
}

#[test]
fn unknown_placeholder_is_refused() {
    let mut document: serde_json::Value = serde_json::from_slice(RULES).unwrap();
    document["templates"][0]["text"] = serde_json::json!("{{secret}}");
    let rules = RuleSet::from_json(&serde_json::to_vec(&document).unwrap()).unwrap();
    let err = render(
        &fixture("plain.eml"),
        &rules,
        &default_attributes(),
        &AuthVerdict::default(),
        &options(),
    )
    .unwrap_err();
    assert_eq!(err, BrandingError::UnknownAttribute("secret".into()));
}

#[test]
fn cli_renders_a_message() {
    let out_dir = format!("{}/target/cli-test", env!("CARGO_MANIFEST_DIR"));
    std::fs::create_dir_all(&out_dir).unwrap();
    let out = format!("{out_dir}/plain.out.eml");
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_talon-mail-branding"))
        .args([
            "render",
            "--message",
            &format!("{}/tests/fixtures/plain.eml", env!("CARGO_MANIFEST_DIR")),
            "--rules",
            &format!("{}/tests/fixtures/rules.json", env!("CARGO_MANIFEST_DIR")),
            "--attributes",
            &format!(
                "{}/tests/fixtures/attributes.json",
                env!("CARGO_MANIFEST_DIR")
            ),
            "--out",
            &out,
            "--now",
            "1700000000",
        ])
        .status()
        .expect("the binary runs");
    assert!(status.success());
    let text = text_of(&std::fs::read(&out).unwrap());
    assert!(text.contains("Ada Lovelace | Engineer"), "{text}");
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
