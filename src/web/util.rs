//! Small dependency-free helpers shared by the web adapters and checks: URL splitting,
//! percent-decoding, base64, Shannon entropy, glob matching and civil-date arithmetic.
//!
//! None of this is a general-purpose implementation. Each helper does exactly what the web
//! scanner needs, never panics on malformed input, and is bounded in the memory it allocates.

/// A URL split into the few parts the scanner reasons about. Not a full RFC 3986 parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts {
    pub scheme: String,
    /// Lower-cased host, without port or userinfo. IPv6 literals keep their brackets.
    pub host: String,
    pub port: Option<u16>,
    /// Path, always starting with `/` (empty path normalised to `/`).
    pub path: String,
    /// Query string without the leading `?` (empty when absent). Fragment is dropped.
    pub query: String,
}

/// Split an absolute `scheme://authority/path?query#fragment` URL. Returns `None` for relative
/// references, `data:`/`mailto:`-style URLs without an authority, and empty hosts.
pub fn parse_url(url: &str) -> Option<UrlParts> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or("");
    let (authority, path_query) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let authority = authority.rsplit('@').next().unwrap_or("");
    let (host, port) = split_host_port(authority);
    if host.is_empty() {
        return None;
    }
    let (path, query) = match path_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_query, ""),
    };
    let path = if path.is_empty() { "/" } else { path };
    Some(UrlParts {
        scheme: scheme.to_ascii_lowercase(),
        host: host.to_ascii_lowercase(),
        port,
        path: path.to_string(),
        query: query.to_string(),
    })
}

fn split_host_port(authority: &str) -> (&str, Option<u16>) {
    if authority.starts_with('[') {
        // IPv6 literal: `[::1]:8080`
        if let Some(end) = authority.find(']') {
            let host = &authority[..=end];
            let port = authority[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse().ok());
            return (host, port);
        }
        return (authority, None);
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => (h, p.parse().ok()),
        _ => (authority, None),
    }
}

/// Decode `%XX` escapes and `+` (as space) in a query component. Invalid escapes are kept
/// literally; the result is lossily UTF-8 decoded.
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hi = b.get(i + 1).and_then(|c| hex_val(*c));
                let lo = b.get(i + 2).and_then(|c| hex_val(*c));
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push(h * 16 + l);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parse a query string into decoded `(name, value)` pairs.
pub fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(p), String::new()),
        })
        .collect()
}

/// Query parameter names whose values must never be echoed into a finding.
const SENSITIVE_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "code",
    "auth",
    "session",
    "sessionid",
    "sid",
    "jwt",
];

/// Remove URL userinfo and mask the values of credential-looking query parameters, so a URL can
/// be placed in a finding or report without leaking a token that was in the capture.
pub fn redact_url(url: &str) -> String {
    let no_frag = url.split('#').next().unwrap_or("");
    let (base, query) = match no_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (no_frag, None),
    };
    let base = match base.split_once("://") {
        Some((scheme, rest)) => {
            let (auth, tail) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, ""),
            };
            let auth = auth.rsplit('@').next().unwrap_or(auth);
            format!("{scheme}://{auth}{tail}")
        }
        None => base.to_string(),
    };
    let mut out = base;
    if let Some(q) = query {
        out.push('?');
        let parts: Vec<String> = q
            .split('&')
            .map(|p| match p.split_once('=') {
                Some((k, _))
                    if SENSITIVE_PARAMS.contains(&percent_decode(k).to_lowercase().as_str()) =>
                {
                    format!("{k}=[REDACTED]")
                }
                _ => p.to_string(),
            })
            .collect();
        out.push_str(&parts.join("&"));
    }
    // The fragment is dropped on purpose: it routinely carries OAuth implicit-flow tokens.
    out
}

/// Heuristic "same site" test without a public-suffix list: equal hosts, or hosts sharing the
/// same last two labels (three when the second-level label is a common generic SLD under a
/// two-letter ccTLD, e.g. `example.co.uk`). Documented as approximate in SCANNING.md.
pub fn same_site(a: &str, b: &str) -> bool {
    a == b || registrable(a) == registrable(b)
}

fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host.trim_matches(['[', ']']).split('.').collect();
    if labels.len() <= 2 || labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return host.to_string();
    }
    let n = labels.len();
    let tld = labels[n - 1];
    let sld = labels[n - 2];
    let take =
        if tld.len() == 2 && matches!(sld, "co" | "com" | "org" | "net" | "gov" | "ac" | "edu") {
            3
        } else {
            2
        };
    labels[n.saturating_sub(take)..].join(".")
}

/// Shannon entropy in bits per character over the bytes of `s` (0.0 for the empty string).
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode standard or URL-safe base64 (padding optional, ASCII whitespace ignored), producing at
/// most `max_out` bytes. Returns the bytes and whether the input held more than was decoded.
/// `None` when the input contains a character outside the base64 alphabets.
pub fn base64_decode_bounded(input: &str, max_out: usize) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::with_capacity(max_out.min(input.len() / 4 * 3 + 3));
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let mut truncated = false;
    for c in input.bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            break;
        }
        let v = b64_val(c)?;
        if out.len() >= max_out {
            truncated = true;
            break;
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some((out, truncated))
}

/// `*`-glob match (`*` matches any run of characters, including none); everything else literal.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A calendar date, ordered chronologically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

impl Date {
    /// Parse a strict `YYYY-MM-DD` date, validating month length and leap years.
    pub fn parse(s: &str) -> Option<Date> {
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let year: i32 = s.get(0..4)?.parse().ok()?;
        let month: u32 = s.get(5..7)?.parse().ok()?;
        let day: u32 = s.get(8..10)?.parse().ok()?;
        if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
            return None;
        }
        Some(Date { year, month, day })
    }

    /// Today's date in UTC, from the system clock.
    pub fn today_utc() -> Date {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Date::from_unix_days((secs / 86_400) as i64)
    }

    /// Civil date from days since 1970-01-01 (Howard Hinnant's `civil_from_days`).
    pub fn from_unix_days(z: i64) -> Date {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        Date {
            year: (if m <= 2 { y + 1 } else { y }) as i32,
            month: m,
            day: d,
        }
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

/// FNV-1a 64-bit, rendered as 16 hex digits. A stable, non-cryptographic fingerprint used for
/// SARIF `partialFingerprints`; it is not a security primitive.
pub fn fnv1a_hex(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for b in part.bytes().chain(std::iter::once(0u8)) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

/// Truncate to at most `max` characters, appending an ellipsis marker when cut.
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parts() {
        let u = parse_url("HTTPS://User:pw@Example.COM:8443/a/b?x=1&y=2#frag").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, Some(8443));
        assert_eq!(u.path, "/a/b");
        assert_eq!(u.query, "x=1&y=2");
        assert_eq!(parse_url("http://h").unwrap().path, "/");
        assert!(parse_url("/relative").is_none());
        assert!(parse_url("data:text/html,hi").is_none());
        assert_eq!(parse_url("http://[::1]:80/").unwrap().host, "[::1]");
    }

    #[test]
    fn redaction_masks_credentials() {
        assert_eq!(
            redact_url("https://u:p@h.test/x?token=abc&q=1#access_token=zzz"),
            "https://h.test/x?token=[REDACTED]&q=1"
        );
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%20b+c%2Fd%zz%"), "a b c/d%zz%");
    }

    #[test]
    fn site_heuristic() {
        assert!(same_site("a.example.com", "b.example.com"));
        assert!(!same_site("example.com", "cdn.other.net"));
        assert!(same_site("a.example.co.uk", "b.example.co.uk"));
        assert!(!same_site("a.example.co.uk", "a.other.co.uk"));
    }

    #[test]
    fn entropy_orders_sensibly() {
        assert!(shannon_entropy("aaaaaaaaaaaa") < 0.01);
        assert!(shannon_entropy("wJalrXUtnFEMIK7MDENGbPxRfiCY") > 4.0);
    }

    #[test]
    fn base64_bounded_and_urlsafe() {
        assert_eq!(base64_decode_bounded("aGVsbG8=", 100).unwrap().0, b"hello");
        assert_eq!(base64_decode_bounded("aGVsbG8", 100).unwrap().0, b"hello");
        assert_eq!(
            base64_decode_bounded("aGVs\nbG8=", 100).unwrap().0,
            b"hello"
        );
        let (v, t) = base64_decode_bounded("aGVsbG8=", 3).unwrap();
        assert_eq!(v, b"hel");
        assert!(t);
        assert!(base64_decode_bounded("a$b", 10).is_none());
        // url-safe alphabet
        assert_eq!(
            base64_decode_bounded("_-8", 10).unwrap().0,
            vec![0xff, 0xef]
        );
    }

    #[test]
    fn globbing() {
        assert!(glob_match("https://a.test/*", "https://a.test/x/y"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*c*e", "abcde"));
        assert!(!glob_match("a*c", "abd"));
        assert!(!glob_match("https://a.test/", "https://a.test/x"));
    }

    #[test]
    fn dates() {
        assert_eq!(Date::parse("2026-02-29"), None);
        assert_eq!(Date::parse("2028-02-29").unwrap().to_string(), "2028-02-29");
        assert!(Date::parse("2026-01-31").unwrap() < Date::parse("2026-02-01").unwrap());
        assert_eq!(Date::from_unix_days(0).to_string(), "1970-01-01");
        assert_eq!(Date::from_unix_days(20_000).to_string(), "2024-10-04");
        assert_eq!(Date::parse("2026-1-01"), None);
    }

    #[test]
    fn fingerprint_is_stable() {
        assert_eq!(fnv1a_hex(&["a", "b"]), fnv1a_hex(&["a", "b"]));
        assert_ne!(fnv1a_hex(&["ab", ""]), fnv1a_hex(&["a", "b"]));
    }
}
