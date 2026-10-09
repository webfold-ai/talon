//! The normalised record every web adapter produces and every web rule consumes.
//!
//! One captured HTTP exchange becomes one [`WebRecord`]: URL, status, request and response
//! headers, the `Set-Cookie` list, content type, a bounded body, and a `source` string that says
//! where the exchange came from (`har:<file>#<entry>`, `warc:<file>#<record>`, `html:<file>`).
//!
//! Two normalisation decisions matter for honesty and for secrecy:
//!
//! * `headers_captured` is `false` when the source format did not record response headers (a
//!   directory of saved HTML, or a WARC written by webfold, whose response records hold only the
//!   body). Header-based rules are skipped for such records rather than reporting every header
//!   as "missing".
//! * Credentials are scrubbed at the boundary: cookie *values* are replaced with `[redacted]`,
//!   and the values of `Authorization`/`Cookie`-style request headers are dropped, so nothing
//!   downstream (findings, SARIF, JUnit, logs) can leak them.

use super::util::{parse_url, UrlParts};

/// Placeholder written in place of a scrubbed credential value.
pub const REDACTED: &str = "[redacted]";

/// Request headers whose values are replaced by [`REDACTED`] on ingest.
const SECRET_REQUEST_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// One captured HTTP exchange, normalised across HAR, WARC and saved-HTML sources.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WebRecord {
    pub url: String,
    /// Request method; `GET` when the source does not say.
    pub method: String,
    /// Response status; `0` when unknown (for example webfold WARC records).
    pub status: u16,
    pub request_headers: Vec<(String, String)>,
    /// Response headers excluding `Set-Cookie` (those live in `set_cookies`).
    pub response_headers: Vec<(String, String)>,
    /// Whether the source recorded response headers at all. See the module docs.
    pub headers_captured: bool,
    /// Each `Set-Cookie` as `name=[redacted]; attr; attr` (value scrubbed, attributes kept).
    pub set_cookies: Vec<String>,
    /// Lower-cased `Content-Type` header value as sent (may include parameters).
    pub content_type: String,
    /// Response body decoded as lossy UTF-8; empty for non-text content types. Bounded.
    pub body: String,
    /// Original body length in bytes when known (`0` when unknown).
    pub body_len: u64,
    /// True when `body` was cut at the configured limit.
    pub body_truncated: bool,
    /// Provenance string, e.g. `har:crawl.har#entries[12]`.
    pub source: String,
    /// The file the record was read from (for the report's `file` field).
    pub file: String,
}

impl WebRecord {
    /// A fresh record with defaults (`GET`, status unknown, no headers captured).
    pub fn new(url: impl Into<String>, source: impl Into<String>) -> Self {
        WebRecord {
            url: url.into(),
            method: "GET".to_string(),
            source: source.into(),
            ..Default::default()
        }
    }

    /// First response header with this (case-insensitive) name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.response_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every response header with this (case-insensitive) name, in capture order.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.response_headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// First request header with this (case-insensitive) name.
    pub fn request_header(&self, name: &str) -> Option<&str> {
        self.request_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Media type of `content_type` without parameters, lower-cased.
    pub fn media_type(&self) -> &str {
        self.content_type.split(';').next().unwrap_or("").trim()
    }

    /// An HTML document (`text/html`, `application/xhtml+xml`).
    pub fn is_html(&self) -> bool {
        matches!(self.media_type(), "text/html" | "application/xhtml+xml")
    }

    /// JavaScript, by media type or by a `.js`/`.mjs` URL path.
    pub fn is_script(&self) -> bool {
        let mt = self.media_type();
        mt.contains("javascript")
            || mt.contains("ecmascript")
            || (mt.is_empty() || mt == "text/plain" || mt == "application/octet-stream")
                && self.path_ends_with(&[".js", ".mjs"])
    }

    /// CSS, by media type or a `.css` URL path.
    pub fn is_stylesheet(&self) -> bool {
        self.media_type() == "text/css"
            || (self.media_type().is_empty() && self.path_ends_with(&[".css"]))
    }

    /// JSON, by media type.
    pub fn is_json(&self) -> bool {
        let mt = self.media_type();
        mt == "application/json" || mt.ends_with("+json")
    }

    /// Document types browsers will sniff or execute: HTML, script, stylesheet, JSON.
    pub fn is_active_content(&self) -> bool {
        self.is_html() || self.is_script() || self.is_stylesheet() || self.is_json()
    }

    /// Final path component test, ignoring the query string. Case-insensitive.
    pub fn path_ends_with(&self, suffixes: &[&str]) -> bool {
        let path = self.url_parts().map(|u| u.path).unwrap_or_default();
        let lower = path.to_ascii_lowercase();
        suffixes.iter().any(|s| lower.ends_with(s))
    }

    /// Parsed URL, if absolute.
    pub fn url_parts(&self) -> Option<UrlParts> {
        parse_url(&self.url)
    }

    /// `https` URL.
    pub fn is_https(&self) -> bool {
        self.url_parts().is_some_and(|u| u.scheme == "https")
    }

    /// Plain `http` URL.
    pub fn is_http(&self) -> bool {
        self.url_parts().is_some_and(|u| u.scheme == "http")
    }

    /// Status in `200..=299`.
    pub fn is_2xx(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Status in `300..=399`.
    pub fn is_3xx(&self) -> bool {
        (300..400).contains(&self.status)
    }

    /// Replace a response-header list with its normalised form: `Set-Cookie` lines are moved to
    /// `set_cookies` (values scrubbed) and `content_type` is derived.
    pub fn set_response_headers(&mut self, headers: Vec<(String, String)>) {
        let mut kept = Vec::with_capacity(headers.len());
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                self.set_cookies.push(scrub_set_cookie(&v));
            } else {
                if k.eq_ignore_ascii_case("content-type") && self.content_type.is_empty() {
                    self.content_type = v.trim().to_ascii_lowercase();
                }
                kept.push((k, v));
            }
        }
        self.response_headers = kept;
        self.headers_captured = true;
    }

    /// Store request headers with credential values scrubbed.
    pub fn set_request_headers(&mut self, headers: Vec<(String, String)>) {
        self.request_headers = headers
            .into_iter()
            .map(|(k, v)| {
                if SECRET_REQUEST_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
                    (k, REDACTED.to_string())
                } else {
                    (k, v)
                }
            })
            .collect();
    }
}

/// Keep a `Set-Cookie` line's name and attributes but scrub its value.
pub fn scrub_set_cookie(line: &str) -> String {
    let mut parts = line.splitn(2, ';');
    let first = parts.next().unwrap_or("").trim();
    let rest = parts.next();
    let name = first.split_once('=').map_or(first, |(n, _)| n.trim());
    match rest {
        Some(attrs) => format!("{name}={REDACTED};{attrs}"),
        None => format!("{name}={REDACTED}"),
    }
}

/// True for media types whose body is worth decoding as text for content rules.
pub fn is_text_media_type(content_type: &str) -> bool {
    let mt = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mt.is_empty() {
        return true; // unknown: treat as text (saved files, bodies with no header)
    }
    mt.starts_with("text/")
        || mt.contains("json")
        || mt.contains("xml")
        || mt.contains("javascript")
        || mt.contains("ecmascript")
        || mt == "application/x-www-form-urlencoded"
        || mt == "application/x-httpd-php"
}

/// Decode body bytes as lossy UTF-8, enforcing `max` bytes. Returns `(text, truncated)`.
pub fn bounded_text(bytes: &[u8], max: usize) -> (String, bool) {
    let truncated = bytes.len() > max;
    let slice = if truncated { &bytes[..max] } else { bytes };
    (String::from_utf8_lossy(slice).into_owned(), truncated)
}

/// Parsed `Set-Cookie` attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub path: Option<String>,
    pub domain: Option<String>,
}

impl Cookie {
    /// Parse a (scrubbed or raw) `Set-Cookie` header value.
    pub fn parse(line: &str) -> Cookie {
        let mut it = line.split(';');
        let first = it.next().unwrap_or("").trim();
        let mut c = Cookie {
            name: first
                .split_once('=')
                .map_or(first, |(n, _)| n)
                .trim()
                .to_string(),
            ..Default::default()
        };
        for attr in it {
            let attr = attr.trim();
            let (k, v) = match attr.split_once('=') {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
                None => (attr.to_ascii_lowercase(), String::new()),
            };
            match k.as_str() {
                "secure" => c.secure = true,
                "httponly" => c.http_only = true,
                "samesite" => c.same_site = Some(v.to_ascii_lowercase()),
                "path" => c.path = Some(v),
                "domain" => c.domain = Some(v),
                _ => {}
            }
        }
        c
    }

    /// Does the cookie name look like it carries a session or credential? Anti-CSRF cookies are
    /// excluded: double-submit tokens are intentionally readable by script.
    pub fn is_session_like(&self) -> bool {
        let n = self.name.to_ascii_lowercase();
        if n.contains("csrf") || n.contains("xsrf") {
            return false;
        }
        let words: Vec<&str> = n.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        n.contains("sess")
            || n.contains("auth")
            || n.contains("token")
            || n.contains("jwt")
            || n.contains("login")
            || n.contains("remember")
            || n.contains("sso")
            || words.contains(&"sid")
            || n.ends_with("sid")
            || n.starts_with("sid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_keeps_attributes_only() {
        assert_eq!(
            scrub_set_cookie("sid=SECRETVALUE; Path=/; Secure; HttpOnly"),
            "sid=[redacted]; Path=/; Secure; HttpOnly"
        );
        assert_eq!(scrub_set_cookie("a=b"), "a=[redacted]");
    }

    #[test]
    fn cookie_parse() {
        let c = Cookie::parse("__Host-id=[redacted]; Path=/; Secure; HttpOnly; SameSite=Lax");
        assert_eq!(c.name, "__Host-id");
        assert!(c.secure && c.http_only);
        assert_eq!(c.same_site.as_deref(), Some("lax"));
        assert_eq!(c.path.as_deref(), Some("/"));
        assert!(c.domain.is_none());
    }

    #[test]
    fn session_like_names() {
        for n in [
            "PHPSESSID",
            "connect.sid",
            "auth_token",
            "JSESSIONID",
            "sid",
            "jwt",
        ] {
            assert!(Cookie::parse(&format!("{n}=x")).is_session_like(), "{n}");
        }
        for n in ["theme", "csrftoken", "XSRF-TOKEN", "lang", "inside"] {
            assert!(!Cookie::parse(&format!("{n}=x")).is_session_like(), "{n}");
        }
    }

    #[test]
    fn request_secrets_are_scrubbed() {
        let mut r = WebRecord::new("https://a.test/", "t");
        r.set_request_headers(vec![
            ("Authorization".into(), "Bearer abc".into()),
            ("Origin".into(), "https://b.test".into()),
        ]);
        assert_eq!(r.request_header("authorization"), Some(REDACTED));
        assert_eq!(r.request_header("origin"), Some("https://b.test"));
    }

    #[test]
    fn response_headers_split_cookies() {
        let mut r = WebRecord::new("https://a.test/", "t");
        r.set_response_headers(vec![
            ("Content-Type".into(), "Text/HTML; charset=utf-8".into()),
            ("Set-Cookie".into(), "a=b; Secure".into()),
        ]);
        assert!(r.is_html());
        assert_eq!(r.set_cookies, vec!["a=[redacted]; Secure"]);
        assert!(r.header("set-cookie").is_none());
        assert!(r.headers_captured);
    }

    #[test]
    fn text_types() {
        assert!(is_text_media_type("text/html; charset=utf-8"));
        assert!(is_text_media_type("application/ld+json"));
        assert!(is_text_media_type(""));
        assert!(!is_text_media_type("image/png"));
        assert!(!is_text_media_type("application/octet-stream"));
    }
}
