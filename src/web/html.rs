//! A tolerant, allocation-bounded HTML tag tokenizer.
//!
//! The web rules need tags and attributes (script/link/img/form/input/meta), not a DOM. This
//! scans a document once and yields start and end tags with their attributes. It is not an HTML5
//! parser: it ignores comments, treats `<script>`/`<style>`/`<textarea>`/`<title>` content as
//! raw text, and gives up gracefully on truncated input. It never panics.

/// Upper bound on tags yielded per document (a hostile body cannot make rules do unbounded work).
pub const MAX_TAGS: usize = 200_000;

/// One start or end tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// Lower-cased tag name.
    pub name: String,
    /// Attributes in source order; names lower-cased, values with surrounding quotes removed.
    pub attrs: Vec<(String, String)>,
    /// True for `</name>`.
    pub closing: bool,
    /// Byte offset of the `<` in the document.
    pub offset: usize,
}

impl Tag {
    /// Value of the first attribute with this (lower-case) name.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Whether an attribute is present (value may be empty).
    pub fn has_attr(&self, name: &str) -> bool {
        self.attrs.iter().any(|(k, _)| k == name)
    }

    /// Does the whitespace-separated attribute value contain this token (case-insensitive)?
    pub fn attr_has_token(&self, name: &str, token: &str) -> bool {
        self.attr(name).is_some_and(|v| {
            v.split_ascii_whitespace()
                .any(|t| t.eq_ignore_ascii_case(token))
        })
    }
}

/// Tag names whose content is raw text up to the matching end tag.
const RAW_TEXT: &[&str] = &["script", "style", "textarea", "title"];

/// Tokenize `html` into tags. See the module docs for the (deliberate) limits.
pub fn tags(html: &str) -> Vec<Tag> {
    let b = html.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() && out.len() < MAX_TAGS {
        let Some(rel) = b[i..].iter().position(|&c| c == b'<') else {
            break;
        };
        i += rel;
        if b[i..].starts_with(b"<!--") {
            i = find_bytes(b, i + 4, b"-->").map_or(b.len(), |e| e + 3);
            continue;
        }
        let closing = b.get(i + 1) == Some(&b'/');
        let name_start = if closing { i + 2 } else { i + 1 };
        match b.get(name_start) {
            Some(c) if c.is_ascii_alphabetic() => {}
            _ => {
                i += 1;
                continue;
            }
        }
        let mut j = name_start;
        while j < b.len() && !is_name_end(b[j]) {
            j += 1;
        }
        let name = html[name_start..j].to_ascii_lowercase();
        let (attrs, end) = if closing {
            (Vec::new(), skip_to_gt(b, j))
        } else {
            parse_attrs(html, j)
        };
        let raw = !closing && RAW_TEXT.contains(&name.as_str());
        out.push(Tag {
            name: name.clone(),
            attrs,
            closing,
            offset: i,
        });
        i = end;
        if raw {
            let close = format!("</{name}");
            i = find_ci(b, i, close.as_bytes()).unwrap_or(b.len());
        }
    }
    out
}

fn is_name_end(c: u8) -> bool {
    c.is_ascii_whitespace() || c == b'/' || c == b'>'
}

fn skip_to_gt(b: &[u8], from: usize) -> usize {
    b[from.min(b.len())..]
        .iter()
        .position(|&c| c == b'>')
        .map_or(b.len(), |p| from + p + 1)
}

fn find_bytes(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= b.len() || needle.is_empty() {
        return None;
    }
    b[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

fn find_ci(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if from >= b.len() || needle.is_empty() {
        return None;
    }
    b[from..]
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|p| from + p)
}

/// Parse attributes starting at `from` (just after the tag name). Returns the attributes and the
/// offset just past the closing `>`.
fn parse_attrs(html: &str, from: usize) -> (Vec<(String, String)>, usize) {
    let b = html.as_bytes();
    let mut attrs = Vec::new();
    let mut i = from;
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() {
            return (attrs, b.len());
        }
        if b[i] == b'>' {
            return (attrs, i + 1);
        }
        let ns = i;
        while i < b.len() && !(b[i].is_ascii_whitespace() || matches!(b[i], b'=' | b'>' | b'/')) {
            i += 1;
        }
        if i == ns {
            // Stray `=` or similar: skip one byte to guarantee progress.
            i += 1;
            continue;
        }
        let name = html[ns..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            match b.get(i) {
                Some(&q) if q == b'"' || q == b'\'' => {
                    let vs = i + 1;
                    let ve = b[vs.min(b.len())..]
                        .iter()
                        .position(|&c| c == q)
                        .map_or(b.len(), |p| vs + p);
                    value = html[vs.min(b.len())..ve].to_string();
                    i = (ve + 1).min(b.len());
                }
                Some(_) => {
                    let vs = i;
                    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                        i += 1;
                    }
                    value = html[vs..i].to_string();
                }
                None => {}
            }
        }
        attrs.push((name, value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_attributes_quoted_and_bare() {
        let t = tags(r#"<script src="https://cdn.test/a.js" async integrity='sha384-x' data-k=v>"#);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].name, "script");
        assert_eq!(t[0].attr("src"), Some("https://cdn.test/a.js"));
        assert!(t[0].has_attr("async"));
        assert_eq!(t[0].attr("integrity"), Some("sha384-x"));
        assert_eq!(t[0].attr("data-k"), Some("v"));
    }

    #[test]
    fn skips_comments_and_script_bodies() {
        let t =
            tags("<!-- <img src=x> --><script>var a='<img src=http://evil>';</script><img src=y>");
        let names: Vec<_> = t.iter().map(|t| (t.name.as_str(), t.closing)).collect();
        assert_eq!(
            names,
            vec![("script", false), ("script", true), ("img", false)]
        );
    }

    #[test]
    fn tolerates_truncated_and_garbage() {
        assert!(tags("<").is_empty());
        assert!(tags("a < b > c").is_empty());
        let t = tags("<img src=\"unterminated");
        assert_eq!(t.len(), 1);
        let _ = tags("<<<<<<<<<<<<");
        let _ = tags("<a =>");
    }

    #[test]
    fn token_attrs() {
        let t = tags(r#"<link rel="Stylesheet preload" href=/x.css>"#);
        assert!(t[0].attr_has_token("rel", "stylesheet"));
        assert!(!t[0].attr_has_token("rel", "icon"));
    }

    #[test]
    fn closing_tags_and_offsets() {
        let t = tags("<form></form>");
        assert!(!t[0].closing && t[1].closing);
        assert_eq!(t[1].offset, 6);
    }
}
