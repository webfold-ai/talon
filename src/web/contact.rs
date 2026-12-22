//! Where a finding gets reported: the disclosure contact for every host a scan touched.
//!
//! The lookup itself is not done here. Item 780's disclosure-lookup CLI resolves hosts to their
//! owner and reporting routes (`route_class`, `status`) and writes one JSON object per line;
//! this module reads that output and joins it to the scanned hosts. Nothing is sent anywhere:
//! the JSON Lines come from a file the operator names (`--disclosure-contacts`).
//!
//! The wire shape follows 780's contract as stated and is read leniently: the host is `domain`,
//! `input` or `host`; the owner is `owner` or `organization`; the status is `status`; the routes
//! are `routes`, `contacts` or `contactGroups` (a group's own `contacts` are read too), each
//! with `value` and optionally `type`, `route_class`/`routeClass`, `relation` and `confidence`.
//! Keys this module does not name stay in [`Disclosure::raw`], which echoes the whole line
//! verbatim: the report section is 780's line, lightly normalised, not a fixed shape.
//!
//! Lines are decoded one at a time, so a line that is not UTF-8 is a bad line (`line N: not
//! UTF-8`), never a failed read; a UTF-8 BOM at the start of the file is dropped so a
//! Windows-edited side-file keeps its first line. Two lines covering the same host both parse,
//! and [`join`] gives a scanned host the later one.

use serde::Serialize;
use serde_json::Value;

/// One reporting route, as the lookup CLI named it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Route {
    /// The CLI's route class (`first_party`, `authorized_agent`, `related_party`, …), if given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_class: Option<String>,
    /// The route's kind (`security_txt`, `email`, `url`, …), if given.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
}

/// One line of the lookup CLI's output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Disclosure {
    /// The host the lookup was for, normalised (lower case, no port, no path).
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// The CLI's status (`complete`, `partial`, `not_found`, …), if given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    pub routes: Vec<Route>,
    /// The line as written, for everything this module does not name.
    pub raw: Value,
}

/// A scanned host joined to the disclosure that covers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Contact {
    pub host: String,
    /// `None` when no line of the lookup output covers this host: nothing is known, which is
    /// not the same as "no program".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure: Option<Disclosure>,
}

/// The host part of whatever the lookup CLI wrote for a host: a bare host, `host:port` or a URL.
fn host_key(s: &str) -> String {
    let s = s.trim();
    let rest = s.split_once("://").map_or(s, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if authority.starts_with('[') {
        authority.split_once(']').map_or(authority, |(h, _)| h)
    } else if authority.bytes().filter(|b| *b == b':').count() == 1 {
        authority.split_once(':').map_or(authority, |(h, _)| h)
    } else {
        authority
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// True when `host` is `domain` or a subdomain of it (a label boundary, never a string suffix).
pub fn under(host: &str, domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn first_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .filter(|s| !s.trim().is_empty())
}

fn route_from(v: &Value) -> Option<Route> {
    let obj = v.as_object()?;
    let value = obj.get("value").and_then(Value::as_str)?.trim();
    if value.is_empty() {
        return None;
    }
    Some(Route {
        route_class: first_str(obj, &["route_class", "routeClass", "class"]).map(str::to_string),
        kind: first_str(obj, &["type", "kind"]).map(str::to_string),
        value: value.to_string(),
        relation: first_str(obj, &["relation", "relationship"]).map(str::to_string),
        confidence: first_str(obj, &["confidence"]).map(str::to_string),
    })
}

/// Parse JSON Lines in the lookup CLI's shape. Blank lines are skipped; a line that is not
/// UTF-8, not a JSON object, or names no host comes back as an error string carrying its line
/// number and is left out of the result. A UTF-8 BOM at the start of the file is dropped. Two
/// lines covering the same host both parse; [`join`] resolves the scanned host to the later one.
///
/// O(lines) time over the input and O(lines) space for the result; the unit is one line.
pub fn parse_jsonl(bytes: &[u8]) -> (Vec<Disclosure>, Vec<String>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let bytes = bytes.strip_prefix("\u{feff}".as_bytes()).unwrap_or(bytes);
    for (i, raw) in bytes.split(|b| *b == b'\n').enumerate() {
        let n = i + 1;
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        let Ok(text) = std::str::from_utf8(raw) else {
            errors.push(format!("line {n}: not UTF-8"));
            continue;
        };
        let line = text.trim();
        if line.is_empty() {
            continue;
        }
        let obj = match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(o)) => o,
            Ok(_) => {
                errors.push(format!("line {n}: not a JSON object"));
                continue;
            }
            Err(e) => {
                errors.push(format!("line {n}: not JSON ({e})"));
                continue;
            }
        };
        let host = first_str(&obj, &["domain", "input", "host"])
            .map(host_key)
            .filter(|h| !h.is_empty());
        let Some(host) = host else {
            errors.push(format!("line {n}: no domain, input or host"));
            continue;
        };
        let mut routes: Vec<Route> = Vec::new();
        for key in ["routes", "contacts", "contactGroups", "contact_groups"] {
            let Some(Value::Array(items)) = obj.get(key) else {
                continue;
            };
            for item in items {
                match item.get("contacts") {
                    Some(Value::Array(inner)) => {
                        for c in inner {
                            if let Some(r) = route_from(c) {
                                routes.push(r);
                            }
                        }
                    }
                    _ => {
                        if let Some(r) = route_from(item) {
                            routes.push(r);
                        }
                    }
                }
            }
        }
        routes.dedup_by(|a, b| a.kind == b.kind && a.value == b.value);
        out.push(Disclosure {
            host,
            owner: first_str(&obj, &["owner", "organization", "organisation"]).map(str::to_string),
            status: first_str(&obj, &["status"]).map(str::to_string),
            routes,
            raw: Value::Object(obj.clone()),
        });
    }
    (out, errors)
}

/// [`parse_jsonl`] over text already decoded as UTF-8.
pub fn parse_jsonl_str(text: &str) -> (Vec<Disclosure>, Vec<String>) {
    parse_jsonl(text.as_bytes())
}

/// Join scanned hosts to disclosures: each host takes the disclosure with the longest domain it
/// falls under, so `www.mozilla.org` takes the `mozilla.org` line. A host no line covers gets
/// `disclosure: None`. Order follows `hosts`.
///
/// O(hosts × disclosures) time, O(hosts) space; the unit is one host.
pub fn join(hosts: &[String], disclosures: &[Disclosure]) -> Vec<Contact> {
    hosts
        .iter()
        .map(|h| {
            let key = host_key(h);
            let best = disclosures
                .iter()
                .filter(|d| under(&key, &d.host))
                .max_by_key(|d| d.host.len());
            Contact {
                host: h.clone(),
                disclosure: best.cloned(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const LINES: &str = concat!(
        "{\"domain\":\"mozilla.org\",\"owner\":\"Mozilla\",\"status\":\"complete\",\"routes\":[",
        "{\"route_class\":\"first_party\",\"type\":\"security_txt\",\"value\":\"https://www.mozilla.org/.well-known/security.txt\",\"confidence\":\"high\"},",
        "{\"route_class\":\"first_party\",\"type\":\"email\",\"value\":\"security@mozilla.org\"}]}\n",
        "{\"input\":\"github.com\",\"organization\":\"GitHub\",\"status\":\"complete\",\"contacts\":[{\"type\":\"url\",\"value\":\"https://hackerone.com/github\"}]}\n",
        "{\"host\":\"CloudFlare.com:443\",\"owner\":\"CloudFlare\",\"contactGroups\":[{\"entity\":\"CloudFlare\",\"contacts\":[{\"routeClass\":\"authorized_agent\",\"type\":\"url\",\"value\":\"https://hackerone.com/cloudflare/reports/new\"}]}]}\n",
        "{\"status\":\"not_found\",\"routes\":[]}\n",
        "not json\n\n"
    );

    #[test]
    fn parses_the_contract_shape_and_its_spellings() {
        let (found, errors) = parse_jsonl_str(LINES);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].contains("line 4") && errors[0].contains("no domain"));
        assert!(errors[1].contains("line 5") && errors[1].contains("not JSON"));
        let hosts: Vec<&str> = found.iter().map(|d| d.host.as_str()).collect();
        assert_eq!(hosts, ["mozilla.org", "github.com", "cloudflare.com"]);
        let moz = &found[0];
        assert_eq!(moz.owner.as_deref(), Some("Mozilla"));
        assert_eq!(moz.status.as_deref(), Some("complete"));
        assert_eq!(moz.routes.len(), 2);
        assert_eq!(moz.routes[1].kind.as_deref(), Some("email"));
        assert_eq!(moz.routes[1].route_class, Some("first_party".into()));
        assert_eq!(moz.raw["domain"], "mozilla.org");
        assert_eq!(found[1].routes[0].value, "https://hackerone.com/github");
        assert_eq!(
            found[2].routes[0].route_class.as_deref(),
            Some("authorized_agent")
        );
    }

    #[test]
    fn dedups_repeated_routes() {
        let (found, _) = parse_jsonl_str(
            &json!({"domain":"a.example","routes":[{"type":"email","value":"x@a.example"},{"type":"email","value":"x@a.example"}]})
                .to_string(),
        );
        assert_eq!(found[0].routes.len(), 1);
    }

    #[test]
    fn under_is_a_label_boundary() {
        assert!(under("www.mozilla.org", "mozilla.org"));
        assert!(under("mozilla.org", "mozilla.org"));
        assert!(!under("notmozilla.org", "mozilla.org"));
        assert!(!under("mozilla.org.evil.test", "mozilla.org"));
        assert!(!under("a.b", ""));
    }

    #[test]
    fn join_takes_the_longest_covering_domain_and_leaves_the_rest_empty() {
        let (found, _) = parse_jsonl_str(LINES);
        let hosts: Vec<String> = ["WWW.Mozilla.Org", "shop.example.test", "a.b.mozilla.org"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let joined = join(&hosts, &found);
        assert_eq!(joined[0].host, "WWW.Mozilla.Org");
        assert_eq!(
            joined[0].disclosure.as_ref().map(|d| d.host.as_str()),
            Some("mozilla.org")
        );
        assert!(joined[1].disclosure.is_none());
        assert_eq!(
            joined[2]
                .disclosure
                .as_ref()
                .and_then(|d| d.owner.as_deref()),
            Some("Mozilla")
        );
        let v = serde_json::to_value(&joined[1]).unwrap();
        assert!(v.get("disclosure").is_none(), "{v}");
    }

    #[test]
    fn host_key_strips_url_port_and_dot() {
        assert_eq!(host_key("https://Example.COM:8443/a?b#c"), "example.com");
        assert_eq!(host_key("example.com."), "example.com");
        assert_eq!(host_key("[::1]:443"), "[::1");
    }

    // The reviewer's cases (PR 56 review, finding 2 and 7): one bad byte must cost its line,
    // never the scan.

    #[test]
    fn a_non_utf8_byte_mid_line_is_a_bad_line_not_a_failed_read() {
        let bytes: &[u8] = b"{\"domain\":\"a.example\",\"owner\":\"A\"}\n{\"domain\":\"b.example\",\"owner\":\"x\xFFy\"}\n{\"domain\":\"c.example\"}\n";
        let (found, errors) = parse_jsonl(bytes);
        assert_eq!(errors, ["line 2: not UTF-8"]);
        let hosts: Vec<&str> = found.iter().map(|d| d.host.as_str()).collect();
        assert_eq!(hosts, ["a.example", "c.example"]);
    }

    #[test]
    fn a_non_utf8_byte_at_end_of_file_is_a_bad_line() {
        let mut bytes = b"{\"domain\":\"a.example\"}\n".to_vec();
        bytes.push(0xFF);
        let (found, errors) = parse_jsonl(&bytes);
        assert_eq!(errors, ["line 2: not UTF-8"]);
        assert_eq!(found.len(), 1);
        // a lone bad byte on its own last line, with no trailing newline: still line 2
        let mut bytes = b"{\"domain\":\"a.example\"}".to_vec();
        bytes.extend_from_slice(b"\n\xFF");
        let (found, errors) = parse_jsonl(&bytes);
        assert_eq!(errors, ["line 2: not UTF-8"]);
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn a_leading_bom_and_crlf_keep_the_first_line() {
        let bytes: &[u8] =
            b"\xEF\xBB\xBF{\"domain\":\"a.example\"}\r\n{\"domain\":\"b.example\"}\r\n";
        let (found, errors) = parse_jsonl(bytes);
        assert!(errors.is_empty(), "{errors:?}");
        let hosts: Vec<&str> = found.iter().map(|d| d.host.as_str()).collect();
        assert_eq!(hosts, ["a.example", "b.example"]);
        // a BOM on a later line is part of that line's JSON, so that line is bad and the rest joins
        let bytes: &[u8] = b"{\"domain\":\"a.example\"}\n\xEF\xBB\xBF{\"domain\":\"b.example\"}\n";
        let (found, errors) = parse_jsonl(bytes);
        assert_eq!(found.len(), 1);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].starts_with("line 2: not JSON"), "{errors:?}");
    }

    #[test]
    fn duplicate_host_lines_the_later_one_wins() {
        let bytes: &[u8] = b"{\"domain\":\"dup.example\",\"owner\":\"First\"}\n{\"domain\":\"dup.example\",\"owner\":\"Second\"}\n";
        let (found, errors) = parse_jsonl(bytes);
        assert!(errors.is_empty());
        assert_eq!(found.len(), 2);
        let joined = join(&["dup.example".to_string()], &found);
        assert_eq!(
            joined[0]
                .disclosure
                .as_ref()
                .and_then(|d| d.owner.as_deref()),
            Some("Second")
        );
    }
}
