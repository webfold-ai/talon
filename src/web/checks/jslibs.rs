//! Known-vulnerable JavaScript library detection from the file name / URL and the file banner.
//!
//! The library table (`rules/web/jslibs.json`) is intentionally small and curated, not a
//! vulnerability database. A library is reported when its detected version is below the fixed
//! version for the same major line (or below every listed line), or when the table marks the
//! whole branch as end-of-life.

use super::{Ctx, Hit};
use crate::web::rules::Severity;
use serde_json::Value;
use std::sync::OnceLock;

const TABLE: &str = include_str!("../../../rules/web/jslibs.json");

/// One entry of the curated table.
#[derive(Debug, Clone)]
pub struct Library {
    pub id: String,
    pub name: String,
    pub file_tokens: Vec<String>,
    pub banners: Vec<String>,
    pub banner_requires: Option<String>,
    pub fixed: Vec<Vec<u64>>,
    pub all_versions_vulnerable: bool,
    pub severity: Severity,
    pub advisories: Vec<String>,
    pub summary: String,
}

/// The parsed table. Parse failures yield an empty table; the unit tests assert it parses.
pub fn table() -> &'static [Library] {
    static T: OnceLock<Vec<Library>> = OnceLock::new();
    T.get_or_init(|| parse_table(TABLE).unwrap_or_default())
}

/// Parse the table JSON. Public for the catalogue and tests.
pub fn parse_table(src: &str) -> Result<Vec<Library>, String> {
    let v: Value = serde_json::from_str(src).map_err(|e| e.to_string())?;
    let libs = v
        .get("libraries")
        .and_then(Value::as_array)
        .ok_or("jslibs.json: missing `libraries` array")?;
    let strs = |x: &Value, k: &str| -> Vec<String> {
        x.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for l in libs {
        let id = l
            .get("id")
            .and_then(Value::as_str)
            .ok_or("library without id")?;
        let severity = l
            .get("severity")
            .and_then(Value::as_str)
            .and_then(Severity::parse)
            .ok_or_else(|| format!("library {id}: bad severity"))?;
        let mut fixed = Vec::new();
        for f in strs(l, "fixed") {
            fixed.push(
                parse_version(&f).ok_or_else(|| format!("library {id}: bad fixed version {f}"))?,
            );
        }
        out.push(Library {
            id: id.to_string(),
            name: l
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(id)
                .to_string(),
            file_tokens: strs(l, "file_tokens"),
            banners: strs(l, "banners"),
            banner_requires: l
                .get("banner_requires")
                .and_then(Value::as_str)
                .map(str::to_string),
            fixed,
            all_versions_vulnerable: l
                .get("all_versions_vulnerable")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            severity,
            advisories: strs(l, "advisories"),
            summary: l
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(out)
}

/// `"3.4.1"` -> `[3, 4, 1]`. Stops at the first non-numeric component (`3.4.1-beta` -> `[3,4,1]`).
pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    let mut parts = Vec::new();
    for seg in s.split('.') {
        let digits: String = seg.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            break;
        }
        parts.push(digits.parse().ok()?);
        if digits.len() != seg.len() {
            break;
        }
    }
    (!parts.is_empty()).then_some(parts)
}

/// Compare versions numerically, padding with zeros.
pub fn cmp_version(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

impl Library {
    /// Is this version affected according to the table?
    pub fn is_vulnerable(&self, v: &[u64]) -> bool {
        if self.all_versions_vulnerable {
            return true;
        }
        let major = v.first().copied().unwrap_or(0);
        let min_major = self.fixed.iter().filter_map(|f| f.first().copied()).min();
        if let Some(f) = self
            .fixed
            .iter()
            .find(|f| f.first().copied() == Some(major))
        {
            return cmp_version(v, f).is_lt();
        }
        // A major line older than every listed fixed line never received the fix.
        min_major.is_some_and(|m| major < m)
    }

    fn fixed_label(&self) -> String {
        if self.all_versions_vulnerable {
            return "no fixed release (end-of-life)".to_string();
        }
        let list: Vec<String> = self
            .fixed
            .iter()
            .map(|f| f.iter().map(u64::to_string).collect::<Vec<_>>().join("."))
            .collect();
        format!("fixed in {}", list.join(" / "))
    }
}

/// Find `<token><sep><version>` in `hay` (already lower-cased). `sep` is one of `-`, `@`, `/`, `.`,
/// `_`, optionally followed by `v`.
fn version_after_token(hay: &str, token: &str) -> Option<Vec<u64>> {
    let mut from = 0;
    while let Some(rel) = hay[from..].find(token) {
        let start = from + rel;
        let after = &hay[start + token.len()..];
        let rest = after.strip_prefix(['-', '@', '/', '.', '_']).unwrap_or("");
        if rest.len() != after.len() {
            let rest = rest.strip_prefix('v').unwrap_or(rest);
            if rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                if let Some(v) = parse_version(rest) {
                    if v.len() >= 2 {
                        return Some(v);
                    }
                }
            }
        }
        from = start + token.len();
    }
    None
}

fn version_after_banner(head: &str, banner: &str) -> Option<Vec<u64>> {
    let idx = head.find(banner)?;
    let rest = head[idx + banner.len()..].trim_start();
    let rest = rest.strip_prefix('v').unwrap_or(rest);
    parse_version(rest).filter(|v| v.len() >= 2)
}

fn detect(lib: &Library, ctx: &Ctx<'_>) -> Option<(Vec<u64>, &'static str)> {
    let rec = ctx.rec;
    // 1. URL path (file name or versioned CDN directory).
    if let Some(u) = rec.url_parts() {
        let path = crate::web::util::percent_decode(&u.path).to_ascii_lowercase();
        for t in &lib.file_tokens {
            if let Some(v) = version_after_token(&path, t) {
                return Some((v, "file name"));
            }
        }
        // WordPress-style `jquery.min.js?ver=3.5.1`: only when the file itself is the library.
        let file = path.rsplit('/').next().unwrap_or("");
        if lib.file_tokens.iter().any(|t| file.starts_with(t.as_str())) {
            for (k, v) in crate::web::util::query_pairs(&u.query) {
                if k == "ver" || k == "v" || k == "version" {
                    if let Some(ver) = parse_version(&v).filter(|x| x.len() >= 2) {
                        return Some((ver, "file name"));
                    }
                }
            }
        }
    }
    // 2. Banner comment in the first 2 KiB of a script.
    if rec.is_script() && !lib.banners.is_empty() {
        let head: String = rec
            .body
            .chars()
            .take(2048)
            .collect::<String>()
            .to_ascii_lowercase();
        if lib
            .banner_requires
            .as_deref()
            .is_none_or(|r| head.contains(r))
        {
            for b in &lib.banners {
                if let Some(v) = version_after_banner(&head, b) {
                    return Some((v, "banner"));
                }
            }
        }
    }
    None
}

pub fn vulnerable_js_library(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let mut hits = Vec::new();
    for lib in table() {
        let Some((ver, how)) = detect(lib, ctx) else {
            continue;
        };
        if !lib.is_vulnerable(&ver) {
            continue;
        }
        let vs: Vec<String> = ver.iter().map(u64::to_string).collect();
        hits.push(Hit {
            evidence: format!(
                "{} {} (from {how}), {}: {} ({})",
                lib.name,
                vs.join("."),
                lib.fixed_label(),
                lib.advisories.join(", "),
                lib.summary
            ),
            severity: Some(lib.severity),
        });
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::record::WebRecord;

    fn script(url: &str, body: &str) -> WebRecord {
        let mut r = WebRecord::new(url, "t");
        r.status = 200;
        r.content_type = "application/javascript".into();
        r.body = body.into();
        r
    }

    fn run(r: &WebRecord) -> Vec<Hit> {
        vulnerable_js_library(&Ctx::new(r), &Value::Null)
    }

    #[test]
    fn table_parses_and_is_small() {
        let t = table();
        assert!(
            (5..=15).contains(&t.len()),
            "curated list should stay small: {}",
            t.len()
        );
        assert!(t.iter().all(|l| !l.advisories.is_empty()));
    }

    #[test]
    fn version_ordering() {
        assert!(cmp_version(&[3, 4, 1], &[3, 5, 0]).is_lt());
        assert!(cmp_version(&[3, 5], &[3, 5, 0]).is_eq());
        assert_eq!(parse_version("4.17.21-beta.1"), Some(vec![4, 17, 21]));
        assert_eq!(parse_version("x"), None);
    }

    #[test]
    fn detects_by_filename_cdn_path_and_banner() {
        assert_eq!(
            run(&script("https://x.test/js/jquery-3.4.1.min.js", "")).len(),
            1
        );
        assert_eq!(
            run(&script(
                "https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js",
                ""
            ))
            .len(),
            1
        );
        let r = script(
            "https://x.test/vendor.js",
            "/*! jQuery v3.3.1 | (c) JS Foundation */",
        );
        let h = run(&r);
        assert_eq!(h.len(), 1);
        assert!(h[0].evidence.contains("banner"));
        assert_eq!(h[0].severity, Some(Severity::Medium));
    }

    #[test]
    fn fixed_and_newer_versions_are_clean() {
        assert!(run(&script("https://x.test/jquery-3.5.0.min.js", "")).is_empty());
        assert!(run(&script("https://x.test/jquery-3.7.1.min.js", "")).is_empty());
        assert!(run(&script("https://x.test/lodash-4.17.21.js", "")).is_empty());
        assert!(run(&script("https://x.test/bootstrap-4.3.1.min.js", "")).is_empty());
        assert!(run(&script("https://x.test/bootstrap-5.3.0.min.js", "")).is_empty());
    }

    #[test]
    fn major_lines_are_judged_independently() {
        // 3.x line is fixed at 3.4.1, 4.x at 4.3.1.
        assert_eq!(
            run(&script("https://x.test/bootstrap-3.3.7.min.js", "")).len(),
            1
        );
        assert!(run(&script("https://x.test/bootstrap-3.4.1.min.js", "")).is_empty());
        assert_eq!(
            run(&script("https://x.test/bootstrap-4.1.0.min.js", "")).len(),
            1
        );
        assert_eq!(
            run(&script("https://x.test/bootstrap-2.3.2.min.js", "")).len(),
            1
        );
    }

    #[test]
    fn name_prefix_collisions_do_not_match() {
        // `jquery-ui-1.12.1` must not be read as jQuery 1.12.1 ... and `jquery.min.js` has no version.
        let h = run(&script("https://x.test/jquery-ui-1.13.2.min.js", ""));
        assert!(h.is_empty(), "{h:?}");
        assert!(run(&script("https://x.test/jquery.min.js", "")).is_empty());
        let h = run(&script("https://x.test/jquery-ui-1.12.1.min.js", ""));
        assert_eq!(h.len(), 1);
        assert!(h[0].evidence.starts_with("jQuery UI"));
    }

    #[test]
    fn wordpress_ver_query() {
        let r = script(
            "https://x.test/wp-includes/js/jquery/jquery.min.js?ver=3.3.1",
            "",
        );
        assert_eq!(run(&r).len(), 1);
        let r = script("https://x.test/wp-content/plugins/foo/foo.js?ver=3.3.1", "");
        assert!(run(&r).is_empty());
    }

    #[test]
    fn angularjs_is_flagged_for_all_versions() {
        assert_eq!(
            run(&script("https://x.test/angular-1.8.3.min.js", "")).len(),
            1
        );
    }
}
