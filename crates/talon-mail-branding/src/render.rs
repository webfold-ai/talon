//! The renderer: one raw MIME message in, one branded MIME message out.
//!
//! The renderer never touches a signed payload. A message that is S/MIME or
//! PGP signed (or encrypted) keeps its signed part byte for byte and receives
//! the branding as a new MIME part, and the result carries a [`Note`] saying
//! so. Every other message is rebuilt with mail-builder: quoted-printable and
//! base64 bodies are decoded by mail-parser and re-encoded on output, so the
//! result is always UTF-8 clean.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use mail_builder::headers::text::Text;
use mail_builder::MessageBuilder;
use mail_parser::{Message, MessageParser};

use crate::rules::{Attributes, BrandingError, MatchContext, RuleSet, Selection, TemplateImage};
use crate::verdict::AuthVerdict;

/// What the renderer did, or could not do, to one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// The message was signed: the original message was wrapped in a new
    /// multipart/mixed and the branding went into a following part, so the
    /// signed entity stays a valid two-part multipart/signed.
    SignedMessageNewPart { scheme: String },
    /// An encrypted message: its content cannot be read, so it was left
    /// unchanged.
    EncryptedMessageUnchanged { scheme: String },
    /// The message carried no text/plain body.
    NoTextBody,
    /// The message carried no text/html body.
    NoHtmlBody,
    /// Inline images were added as cid parts.
    InlineImagesAdded(usize),
    /// No signature rule matched.
    NoSignatureRule,
    /// No banner rule matched.
    NoBannerRule,
    /// No disclaimer rule matched.
    NoDisclaimerRule,
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SignedMessageNewPart { scheme } => write!(
                f,
                "{scheme} signed message: wrapped in multipart/mixed, the signed entity is byte-identical and still has two parts"
            ),
            Self::EncryptedMessageUnchanged { scheme } => {
                write!(f, "{scheme} encrypted message: left unchanged, its content cannot be read")
            }
            Self::NoTextBody => write!(f, "no text/plain body"),
            Self::NoHtmlBody => write!(f, "no text/html body"),
            Self::InlineImagesAdded(count) => write!(f, "{count} inline image(s) added as cid parts"),
            Self::NoSignatureRule => write!(f, "no signature rule matched"),
            Self::NoBannerRule => write!(f, "no banner rule matched"),
            Self::NoDisclaimerRule => write!(f, "no disclaimer rule matched"),
        }
    }
}

/// Which way the message is going. It decides whether the trace and
/// authentication headers are evidence to keep (inbound) or stale state to
/// drop (submission, where the MTA signs after us).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Direction {
    /// Relayed mail from another server: Received, Authentication-Results,
    /// DKIM-Signature and ARC headers are evidence and are kept.
    #[default]
    Inbound,
    /// Authenticated submission: the old trace and signature headers are
    /// dropped, because the MTA signs the branded message.
    Submission,
}

/// The renderer's settings.
#[derive(Debug, Clone)]
pub struct RenderOptions {
    /// Rendering time in unix seconds, for campaign windows on messages that
    /// carry no date of their own.
    pub now: i64,
    /// The region that selects a disclaimer.
    pub region: Option<String>,
    /// Inbound (keep the evidence headers) or submission (drop them).
    pub direction: Direction,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            now: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            region: None,
            direction: Direction::Inbound,
        }
    }
}

/// One rendered message and the record of what happened to it.
#[derive(Debug, Clone)]
pub struct Rendered {
    pub message: Vec<u8>,
    pub notes: Vec<Note>,
    pub selection: Selection,
}

/// Brand one message.
pub fn render(
    raw: &[u8],
    rules: &RuleSet,
    attributes: &Attributes,
    verdict: &AuthVerdict,
    options: &RenderOptions,
) -> Result<Rendered, BrandingError> {
    let message = MessageParser::new()
        .parse(raw)
        .ok_or_else(|| BrandingError::Parse("not a MIME message".into()))?;

    let from = message
        .from()
        .and_then(|list| list.first())
        .and_then(|mailbox| mailbox.address().map(str::to_string))
        .unwrap_or_default();

    // The tenant name and the sender address are always usable attributes.
    let mut attributes = attributes.clone();
    attributes
        .0
        .entry("tenant".to_string())
        .or_insert_with(|| rules.tenant.clone());
    if !from.is_empty() {
        attributes
            .0
            .entry("email".to_string())
            .or_insert_with(|| from.clone());
    }

    let original_text = collect_text(&message);
    let original_html = collect_html(&message);
    let subject = message.subject().unwrap_or_default().to_string();
    let message_time = message.date().map(|date| date.to_timestamp()).unwrap_or(0);

    let context = MatchContext {
        attributes: &attributes,
        subject: &subject,
        body_text: &original_text,
        message_time,
        now: options.now,
    };

    let signature = rules.select_signature(&context);
    let banner = rules.select_banner(rules.is_external(&from), verdict, &from);
    let disclaimer = rules.select_disclaimer(options.region.as_deref());

    let selection = Selection {
        signature: signature.map(|rule| rule.id.clone()),
        banner: banner.map(|rule| rule.id.clone()),
        disclaimer: disclaimer.map(|rule| rule.id.clone()),
    };

    let mut notes = Vec::new();
    if signature.is_none() {
        notes.push(Note::NoSignatureRule);
    }
    if banner.is_none() {
        notes.push(Note::NoBannerRule);
    }
    if disclaimer.is_none() {
        notes.push(Note::NoDisclaimerRule);
    }

    let mut images = Vec::new();
    let mut signature_text = String::new();
    let mut signature_html = String::new();
    if let Some(rule) = signature {
        let template = rules.template(&rule.template)?;
        signature_text = rules.expand(&template.text, &attributes)?;
        signature_html = rules.expand(&template.html, &attributes)?;
        images.extend(template.images.iter().cloned());
    }
    let mut banner_text = String::new();
    let mut banner_html = String::new();
    if let Some(rule) = banner {
        let template = rules.template(&rule.template)?;
        banner_text = rules.expand(&template.text, &attributes)?;
        banner_html = rules.expand(&template.html, &attributes)?;
        images.extend(template.images.iter().cloned());
    }
    let mut disclaimer_text = String::new();
    let mut disclaimer_html = String::new();
    if let Some(rule) = disclaimer {
        let template = rules.template(&rule.template)?;
        disclaimer_text = rules.expand(&template.text, &attributes)?;
        disclaimer_html = rules.expand(&template.html, &attributes)?;
        images.extend(template.images.iter().cloned());
    }

    let new_text = join_blocks(
        &[
            banner_text.as_str(),
            original_text.as_str(),
            signature_text.as_str(),
            disclaimer_text.as_str(),
        ],
        "\n\n",
    );
    let new_html = join_html(&[
        banner_html.as_str(),
        original_html.as_str(),
        signature_html.as_str(),
        disclaimer_html.as_str(),
    ]);

    // A signed or encrypted message is never rewritten in place.
    match secured_kind(&message) {
        Some(Secured::Encrypted(scheme)) => {
            notes.push(Note::EncryptedMessageUnchanged { scheme });
            return Ok(Rendered {
                message: raw.to_vec(),
                notes,
                selection,
            });
        }
        Some(Secured::Signed(scheme)) => {
            // RFC 1847 and RFC 3156: multipart/signed has exactly two parts,
            // the second is the signature. So the whole original message is
            // wrapped as the first part of a new multipart/mixed, and the
            // branding is the second part.
            let branded = wrap_secured(raw, &new_text, &new_html, &images)?;
            notes.push(Note::SignedMessageNewPart { scheme });
            if !images.is_empty() {
                notes.push(Note::InlineImagesAdded(images.len()));
            }
            return Ok(Rendered {
                message: branded,
                notes,
                selection,
            });
        }
        None => {}
    }

    let mut builder = MessageBuilder::new();
    if let Some(list) = message.from() {
        if let Some(mailbox) = list.first() {
            builder = builder.from((
                mailbox.name().unwrap_or_default().to_string(),
                mailbox.address().unwrap_or_default().to_string(),
            ));
        }
    }
    if let Some(list) = message.to() {
        let addresses: Vec<(String, String)> = mailboxes(list);
        if !addresses.is_empty() {
            builder = builder.to(addresses);
        }
    }
    if let Some(list) = message.cc() {
        let addresses: Vec<(String, String)> = mailboxes(list);
        if !addresses.is_empty() {
            builder = builder.cc(addresses);
        }
    }
    if let Some(list) = message.reply_to() {
        let addresses: Vec<(String, String)> = mailboxes(list);
        if !addresses.is_empty() {
            builder = builder.reply_to(addresses);
        }
    }
    builder = builder.subject(subject);
    if let Some(date) = message.date() {
        builder = builder.header("Date", Text::new(date.to_rfc822()));
    }
    if let Some(id) = message.message_id() {
        builder = builder.header("Message-ID", Text::new(id));
    }
    if let Some(ids) = message.in_reply_to() {
        builder = builder.in_reply_to(ids.iter().map(str::to_string).collect::<Vec<_>>());
    }
    if let Some(ids) = message.references() {
        builder = builder.references(ids.iter().map(str::to_string).collect::<Vec<_>>());
    }

    // Every other header passes through. On inbound mail the trace and
    // authentication headers are evidence and are kept; on submission they
    // describe the pre-branding message and are dropped, because the MTA
    // signs after us.
    let submission = options.direction == Direction::Submission;
    for header in message.headers().iter() {
        let header_name = header.name();
        let name = header_name.as_str().to_string();
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "from"
                | "to"
                | "cc"
                | "bcc"
                | "reply-to"
                | "sender"
                | "subject"
                | "date"
                | "message-id"
                | "in-reply-to"
                | "references"
                | "mime-version"
        ) || lower.starts_with("content-")
        {
            continue;
        }
        let stale = matches!(
            lower.as_str(),
            "return-path"
                | "received"
                | "authentication-results"
                | "dkim-signature"
                | "x-spam-status"
                | "x-spam-score"
                | "x-spam-result"
        ) || lower.starts_with("arc-");
        if submission && stale {
            continue;
        }
        let value = String::from_utf8_lossy(header.raw_value()).into_owned();
        builder = builder.header(name, Text::new(value));
    }

    if original_text.is_empty() {
        notes.push(Note::NoTextBody);
    } else {
        builder = builder.text_body(new_text.clone());
    }
    if original_html.is_empty() {
        notes.push(Note::NoHtmlBody);
    } else {
        builder = builder.html_body(new_html.clone());
    }

    // Original attachments and inline parts keep their bytes and names.
    for part in message.attachments() {
        let content_type = content_type_string(&part);
        let filename = part.attachment_name().unwrap_or("attachment").to_string();
        builder = builder.attachment(content_type, filename, part.decoded().into_owned());
    }
    for part in message.parts() {
        if part.is_inline() && !part.is_attachment() {
            if let Some(cid) = part.content_id() {
                builder = builder.inline(
                    content_type_string(&part),
                    cid.to_string(),
                    part.decoded().into_owned(),
                );
            }
        }
    }

    // The signature's own cid images.
    for image in &images {
        if let Ok(data) = base64_decode(&image.data_base64) {
            builder = builder.inline(image.content_type.clone(), image.cid.clone(), data);
        }
    }
    if !images.is_empty() {
        notes.push(Note::InlineImagesAdded(images.len()));
    }

    let mut out = Vec::new();
    builder.serialize(&mut out);
    Ok(Rendered {
        message: out,
        notes,
        selection,
    })
}

/// A message that must not be rewritten in place.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Secured {
    /// The label the operator sees.
    Signed(String),
    Encrypted(String),
}

/// Classify a message by its security wrapper, from its root Content-Type.
fn secured_kind(message: &Message<'_>) -> Option<Secured> {
    let root = message.root_part();
    let content_type = root.content_type();
    let protocol = content_type
        .as_ref()
        .and_then(|content_type| content_type.attribute("protocol"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    let smime_type = content_type
        .as_ref()
        .and_then(|content_type| content_type.attribute("smime-type"))
        .unwrap_or_default()
        .to_ascii_lowercase();

    if root.is_content_type("multipart", "signed") {
        if protocol.contains("pgp") {
            Some(Secured::Signed("PGP/MIME signed".into()))
        } else {
            Some(Secured::Signed("S/MIME signed".into()))
        }
    } else if root.is_content_type("multipart", "encrypted") {
        if protocol.contains("pgp") {
            Some(Secured::Encrypted("PGP/MIME encrypted".into()))
        } else if protocol.contains("pkcs7") {
            Some(Secured::Encrypted("S/MIME encrypted".into()))
        } else {
            Some(Secured::Encrypted("encrypted (unknown scheme)".into()))
        }
    } else if root.is_content_type("application", "pkcs7-mime") {
        match smime_type.as_str() {
            "signed-data" => Some(Secured::Signed("S/MIME opaquely signed".into())),
            "enveloped-data" => Some(Secured::Encrypted("S/MIME enveloped".into())),
            other => Some(Secured::Encrypted(format!(
                "S/MIME opaque{}",
                if other.is_empty() {
                    " (signed or enveloped, smime-type absent)"
                } else {
                    ""
                }
            ))),
        }
    } else if root.is_content_type("application", "pgp-encrypted") {
        Some(Secured::Encrypted("PGP encrypted".into()))
    } else if root.is_content_type("application", "pgp-signature") {
        Some(Secured::Signed("PGP signed".into()))
    } else {
        None
    }
}

/// Wrap the whole original message as the first part of a new multipart/mixed,
/// then add the branding part. The original bytes appear verbatim.
fn wrap_secured(
    raw: &[u8],
    text: &str,
    html: &str,
    images: &[TemplateImage],
) -> Result<Vec<u8>, BrandingError> {
    let (headers, _body) = split_headers(raw)
        .ok_or_else(|| BrandingError::Parse("message has no header block".into()))?;
    let outer = unique_boundary(raw, "_talon_mail_mixed");
    let inner = unique_boundary(raw, "_talon_mail_alt");

    let mut out = Vec::with_capacity(raw.len() + 1024);
    out.extend_from_slice(&without_mime_headers(headers));
    if !out.ends_with(b"\r\n") && !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(
        format!("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{outer}\"\r\n\r\n")
            .as_bytes(),
    );
    out.extend_from_slice(format!("--{outer}\r\n").as_bytes());
    out.extend_from_slice(raw);
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }

    out.extend_from_slice(format!("--{outer}\r\n").as_bytes());
    out.extend_from_slice(
        format!("Content-Type: multipart/alternative; boundary=\"{inner}\"\r\n\r\n").as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "--{inner}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        )
        .as_bytes(),
    );
    write_base64_lines(&mut out, text.as_bytes());
    out.extend_from_slice(
        format!(
            "--{inner}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        )
        .as_bytes(),
    );
    write_base64_lines(&mut out, html.as_bytes());
    out.extend_from_slice(format!("--{inner}--\r\n").as_bytes());
    for image in images {
        if let Ok(data) = base64_decode(&image.data_base64) {
            out.extend_from_slice(
                format!(
                    "--{outer}\r\nContent-Type: {}\r\nContent-ID: <{}>\r\nContent-Transfer-Encoding: base64\r\n\r\n",
                    image.content_type, image.cid
                )
                .as_bytes(),
            );
            write_base64_lines(&mut out, &data);
        }
    }
    out.extend_from_slice(format!("--{outer}--\r\n").as_bytes());
    Ok(out)
}

/// Split a message into its header block and its body.
fn split_headers(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(position) = find_bytes(raw, b"\r\n\r\n") {
        Some((&raw[..position], &raw[position + 4..]))
    } else {
        find_bytes(raw, b"\n\n").map(|position| (&raw[..position], &raw[position + 2..]))
    }
}

/// A header block without its Content-Type, MIME-Version and
/// Content-Transfer-Encoding fields (with their folded lines).
fn without_mime_headers(headers: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(headers.len());
    let mut skipping = false;
    for line in headers.split_inclusive(|byte| *byte == b'\n') {
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            if !skipping {
                out.extend_from_slice(line);
            }
            continue;
        }
        let name = line
            .iter()
            .position(|byte| *byte == b':')
            .map(|end| line[..end].to_ascii_lowercase());
        skipping = matches!(
            name.as_deref(),
            Some(b"content-type") | Some(b"mime-version") | Some(b"content-transfer-encoding")
        );
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out
}

fn unique_boundary(raw: &[u8], prefix: &str) -> String {
    for suffix in 0..1000u32 {
        let candidate = format!("{prefix}_{suffix}");
        if find_bytes(raw, candidate.as_bytes()).is_none() {
            return candidate;
        }
    }
    format!("{prefix}_fallback")
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn collect_text(message: &Message<'_>) -> String {
    let parts: Vec<String> = message
        .text_body()
        .filter(|part| part.is_content_type("text", "plain"))
        .filter_map(|part| part.text().map(|text| text.into_owned()))
        .collect();
    parts.join("\n")
}

fn collect_html(message: &Message<'_>) -> String {
    let parts: Vec<String> = message
        .html_body()
        .filter(|part| part.is_content_type("text", "html"))
        .filter_map(|part| part.html_utf8().map(|text| text.into_owned()))
        .collect();
    parts.join("\n")
}

fn mailboxes(list: mail_parser::AddressList<'_>) -> Vec<(String, String)> {
    list.mailboxes()
        .map(|mailbox| {
            (
                mailbox.name().unwrap_or_default().to_string(),
                mailbox.address().unwrap_or_default().to_string(),
            )
        })
        .filter(|(_, address)| !address.is_empty())
        .collect()
}

fn content_type_string(part: &mail_parser::MessagePart<'_>) -> String {
    part.content_type()
        .map(|content_type| {
            format!(
                "{}/{}",
                content_type.ctype(),
                content_type.subtype().unwrap_or("octet-stream")
            )
        })
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

fn join_blocks(blocks: &[&str], separator: &str) -> String {
    blocks
        .iter()
        .map(|block| block.trim())
        .filter(|block| !block.is_empty())
        .collect::<Vec<_>>()
        .join(separator)
}

fn join_html(blocks: &[&str]) -> String {
    blocks
        .iter()
        .map(|block| block.trim())
        .filter(|block| !block.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_TABLE[(triple >> 18) as usize & 63] as char);
        out.push(BASE64_TABLE[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            BASE64_TABLE[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            BASE64_TABLE[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, BrandingError> {
    let mut values = Vec::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' => values.push(byte - b'A'),
            b'a'..=b'z' => values.push(byte - b'a' + 26),
            b'0'..=b'9' => values.push(byte - b'0' + 52),
            b'+' => values.push(62),
            b'/' => values.push(63),
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => {}
            other => {
                return Err(BrandingError::BadRules(format!(
                    "invalid base64 byte {other}"
                )))
            }
        }
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        match chunk.len() {
            4 => {
                let triple = ((chunk[0] as u32) << 18)
                    | ((chunk[1] as u32) << 12)
                    | ((chunk[2] as u32) << 6)
                    | chunk[3] as u32;
                out.push((triple >> 16) as u8);
                out.push((triple >> 8) as u8);
                out.push(triple as u8);
            }
            3 => {
                let triple = ((chunk[0] as u32) << 18)
                    | ((chunk[1] as u32) << 12)
                    | ((chunk[2] as u32) << 6);
                out.push((triple >> 16) as u8);
                out.push((triple >> 8) as u8);
            }
            2 => {
                let triple = ((chunk[0] as u32) << 18) | ((chunk[1] as u32) << 12);
                out.push((triple >> 16) as u8);
            }
            _ => return Err(BrandingError::BadRules("truncated base64".into())),
        }
    }
    Ok(out)
}

fn write_base64_lines(out: &mut Vec<u8>, data: &[u8]) {
    let encoded = base64_encode(data);
    for line in encoded.as_bytes().chunks(76) {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip() {
        for value in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            "Grüße".as_bytes(),
        ] {
            let encoded = base64_encode(value);
            assert_eq!(base64_decode(&encoded).unwrap(), value);
        }
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }
}
