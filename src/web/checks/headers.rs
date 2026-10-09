//! Security-header checks: CSP, framing, HSTS, X-Content-Type-Options, Referrer-Policy,
//! Permissions-Policy.
//!
//! All of these only run on records whose source captured response headers (the rule's
//! `requires` list includes `headers`), so an absent header really means "the server did not
//! send it", never "the capture format dropped it".

use super::{param_u64, Ctx, Hit};
use serde_json::Value;

/// One parsed Content-Security-Policy.
#[derive(Debug, Clone)]
pub struct Csp {
    /// `(directive-name lower-cased, source expressions as written)`.
    pub directives: Vec<(String, Vec<String>)>,
    /// Delivered by `<meta http-equiv>` rather than a header (cannot carry `frame-ancestors`).
    pub from_meta: bool,
}

impl Csp {
    pub fn parse(value: &str, from_meta: bool) -> Csp {
        let mut directives: Vec<(String, Vec<String>)> = Vec::new();
        for part in value.split(';') {
            let mut it = part.split_whitespace();
            let Some(name) = it.next() else { continue };
            let name = name.to_ascii_lowercase();
            // The first occurrence of a directive wins; later duplicates are ignored by browsers.
            if directives.iter().any(|(n, _)| *n == name) {
                continue;
            }
            directives.push((name, it.map(str::to_string).collect()));
        }
        Csp {
            directives,
            from_meta,
        }
    }

    pub fn directive(&self, name: &str) -> Option<&[String]> {
        self.directives
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }

    /// The directive governing script execution: `script-src`, else `default-src`.
    pub fn script_directive(&self) -> Option<(&str, &[String])> {
        for name in ["script-src", "default-src"] {
            if let Some(v) = self.directive(name) {
                return Some((name, v));
            }
        }
        None
    }

    fn render(name: &str, srcs: &[String]) -> String {
        if srcs.is_empty() {
            name.to_string()
        } else {
            format!("{name} {}", srcs.join(" "))
        }
    }
}

fn has_token(srcs: &[String], token: &str) -> bool {
    srcs.iter().any(|s| s.eq_ignore_ascii_case(token))
}

/// All *enforced* CSPs for the record: every `Content-Security-Policy` header plus any
/// `<meta http-equiv="Content-Security-Policy">`.
pub fn enforced_policies(ctx: &Ctx<'_>) -> Vec<Csp> {
    let mut out: Vec<Csp> = ctx
        .rec
        .headers_named("content-security-policy")
        .map(|v| Csp::parse(v, false))
        .collect();
    for t in ctx.tags() {
        if t.name == "meta"
            && t.attr("http-equiv")
                .is_some_and(|h| h.eq_ignore_ascii_case("content-security-policy"))
        {
            if let Some(c) = t.attr("content") {
                out.push(Csp::parse(c, true));
            }
        }
    }
    out
}

/// Run `issue` over each enforced policy; report only when *every* policy has the problem (a
/// second, stricter policy makes the combined policy at least as strict).
fn all_policies_have<F>(ctx: &Ctx<'_>, issue: F) -> Vec<Hit>
where
    F: Fn(&Csp) -> Option<String>,
{
    let policies = enforced_policies(ctx);
    if policies.is_empty() {
        return Vec::new();
    }
    let issues: Vec<Option<String>> = policies.iter().map(&issue).collect();
    if issues.iter().all(Option::is_some) {
        issues.into_iter().flatten().take(1).map(Hit::new).collect()
    } else {
        Vec::new()
    }
}

pub fn csp_missing(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    if !enforced_policies(ctx).is_empty() {
        return Vec::new();
    }
    if ctx
        .rec
        .header("content-security-policy-report-only")
        .is_some()
    {
        return vec![Hit::new(
            "only Content-Security-Policy-Report-Only is sent; nothing is enforced",
        )];
    }
    vec![Hit::new("Content-Security-Policy header absent")]
}

pub fn csp_unsafe_inline(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    all_policies_have(ctx, |c| {
        let (name, srcs) = c.script_directive()?;
        let neutralised = srcs.iter().any(|s| {
            let l = s.to_ascii_lowercase();
            l.starts_with("'nonce-")
                || l.starts_with("'sha256-")
                || l.starts_with("'sha384-")
                || l.starts_with("'sha512-")
                || l == "'strict-dynamic'"
        });
        (has_token(srcs, "'unsafe-inline'") && !neutralised).then(|| Csp::render(name, srcs))
    })
}

pub fn csp_unsafe_eval(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    all_policies_have(ctx, |c| {
        let (name, srcs) = c.script_directive()?;
        has_token(srcs, "'unsafe-eval'").then(|| Csp::render(name, srcs))
    })
}

pub fn csp_wildcard(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    const BAD: &[&str] = &["*", "http:", "https:", "data:"];
    all_policies_have(ctx, |c| {
        for name in ["script-src", "default-src", "object-src"] {
            // `default-src` only governs scripts when `script-src` is absent, and objects when
            // `object-src` is absent; keep the check to the directive that actually applies.
            if name == "default-src" && c.directive("script-src").is_some() {
                continue;
            }
            let Some(srcs) = c.directive(name) else {
                continue;
            };
            if name != "object-src" && has_token(srcs, "'strict-dynamic'") {
                continue; // host/scheme sources are ignored under strict-dynamic
            }
            if srcs
                .iter()
                .any(|s| BAD.contains(&s.to_ascii_lowercase().as_str()))
            {
                return Some(Csp::render(name, srcs));
            }
        }
        None
    })
}

fn frame_ancestors_present(ctx: &Ctx<'_>) -> bool {
    enforced_policies(ctx)
        .iter()
        .any(|c| !c.from_meta && c.directive("frame-ancestors").is_some())
}

pub fn framing_unprotected(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    if ctx.rec.header("x-frame-options").is_some() || frame_ancestors_present(ctx) {
        return Vec::new();
    }
    vec![Hit::new(
        "neither X-Frame-Options nor CSP frame-ancestors is set; the page can be framed",
    )]
}

pub fn xfo_weak(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let Some(v) = ctx.rec.header("x-frame-options") else {
        return Vec::new();
    };
    if frame_ancestors_present(ctx) {
        return Vec::new();
    }
    let norm = v.trim().to_ascii_uppercase();
    if norm == "DENY" || norm == "SAMEORIGIN" {
        Vec::new()
    } else {
        vec![Hit::new(format!(
            "X-Frame-Options: {} (only DENY and SAMEORIGIN are honoured)",
            v.trim()
        ))]
    }
}

pub fn hsts_missing(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    if ctx.rec.header("strict-transport-security").is_some() {
        Vec::new()
    } else {
        vec![Hit::new(
            "Strict-Transport-Security header absent on an HTTPS response",
        )]
    }
}

/// `max-age` from an HSTS header value (`None` if absent or unparsable).
pub fn hsts_max_age(value: &str) -> Option<u64> {
    value.split(';').find_map(|d| {
        let (k, v) = d.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("max-age") {
            v.trim().trim_matches('"').parse().ok()
        } else {
            None
        }
    })
}

pub fn hsts_short(ctx: &Ctx<'_>, p: &Value) -> Vec<Hit> {
    let min = param_u64(p, "min_age", 15_552_000);
    let Some(v) = ctx.rec.header("strict-transport-security") else {
        return Vec::new();
    };
    match hsts_max_age(v) {
        Some(age) if age >= min => Vec::new(),
        Some(age) => vec![Hit::new(format!(
            "Strict-Transport-Security max-age={age} is below {min} seconds"
        ))],
        None => vec![Hit::new(format!(
            "Strict-Transport-Security has no valid max-age: {}",
            v.trim()
        ))],
    }
}

pub fn xcto_missing(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    match ctx.rec.header("x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => Vec::new(),
        Some(v) => vec![Hit::new(format!(
            "X-Content-Type-Options: {} (expected nosniff)",
            v.trim()
        ))],
        None => vec![Hit::new("X-Content-Type-Options header absent")],
    }
}

pub fn referrer_policy_missing(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    if ctx.rec.header("referrer-policy").is_some() {
        return Vec::new();
    }
    let meta = ctx.tags().iter().any(|t| {
        t.name == "meta"
            && t.attr("name")
                .is_some_and(|n| n.eq_ignore_ascii_case("referrer"))
    });
    if meta {
        Vec::new()
    } else {
        vec![Hit::new("Referrer-Policy header absent")]
    }
}

pub fn referrer_policy_weak(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let Some(v) = ctx.rec.header("referrer-policy") else {
        return Vec::new();
    };
    // The last recognised token wins.
    const KNOWN: &[&str] = &[
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    ];
    let effective = v
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .rfind(|t| KNOWN.contains(&t.as_str()));
    match effective.as_deref() {
        Some("unsafe-url") | Some("no-referrer-when-downgrade") => vec![Hit::new(format!(
            "Referrer-Policy: {} leaks full URLs to other origins",
            v.trim()
        ))],
        _ => Vec::new(),
    }
}

pub fn permissions_policy_missing(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    if ctx.rec.header("permissions-policy").is_some() || ctx.rec.header("feature-policy").is_some()
    {
        Vec::new()
    } else {
        vec![Hit::new("Permissions-Policy header absent")]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::record::WebRecord;

    fn html_rec(headers: &[(&str, &str)], body: &str) -> WebRecord {
        let mut r = WebRecord::new("https://a.test/", "t");
        r.status = 200;
        let mut hs = vec![("Content-Type".to_string(), "text/html".to_string())];
        hs.extend(headers.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        r.set_response_headers(hs);
        r.body = body.to_string();
        r
    }

    fn run(f: super::super::CheckFn, r: &WebRecord) -> Vec<Hit> {
        f(&Ctx::new(r), &Value::Null)
    }

    #[test]
    fn csp_parse_first_directive_wins() {
        let c = Csp::parse("script-src 'self'; script-src *; img-src data:", false);
        assert_eq!(c.directive("script-src").unwrap(), ["'self'"]);
    }

    #[test]
    fn unsafe_inline_neutralised_by_nonce() {
        let r = html_rec(
            &[(
                "Content-Security-Policy",
                "script-src 'unsafe-inline' 'nonce-abc'",
            )],
            "",
        );
        assert!(run(csp_unsafe_inline, &r).is_empty());
        let r = html_rec(
            &[(
                "Content-Security-Policy",
                "script-src 'self' 'unsafe-inline'",
            )],
            "",
        );
        assert_eq!(run(csp_unsafe_inline, &r).len(), 1);
    }

    #[test]
    fn default_src_applies_only_without_script_src() {
        let r = html_rec(
            &[(
                "Content-Security-Policy",
                "default-src *; script-src 'self'",
            )],
            "",
        );
        assert!(run(csp_wildcard, &r).is_empty());
        let r = html_rec(&[("Content-Security-Policy", "default-src *")], "");
        assert_eq!(run(csp_wildcard, &r).len(), 1);
    }

    #[test]
    fn stricter_second_policy_wins() {
        let mut r = html_rec(
            &[("Content-Security-Policy", "script-src 'unsafe-eval'")],
            "",
        );
        r.response_headers
            .push(("Content-Security-Policy".into(), "script-src 'self'".into()));
        assert!(run(csp_unsafe_eval, &r).is_empty());
    }

    #[test]
    fn meta_csp_counts_but_cannot_frame() {
        let r = html_rec(
            &[],
            r#"<meta http-equiv="Content-Security-Policy" content="frame-ancestors 'none'">"#,
        );
        assert!(run(csp_missing, &r).is_empty());
        assert_eq!(run(framing_unprotected, &r).len(), 1);
    }

    #[test]
    fn report_only_is_not_enforcement() {
        let r = html_rec(
            &[("Content-Security-Policy-Report-Only", "default-src 'self'")],
            "",
        );
        let h = run(csp_missing, &r);
        assert_eq!(h.len(), 1);
        assert!(h[0].evidence.contains("Report-Only"));
    }

    #[test]
    fn hsts_parsing() {
        assert_eq!(
            hsts_max_age("max-age=31536000; includeSubDomains"),
            Some(31_536_000)
        );
        assert_eq!(hsts_max_age("includeSubDomains"), None);
        assert_eq!(hsts_max_age("MAX-AGE=\"60\""), Some(60));
        let r = html_rec(&[("Strict-Transport-Security", "max-age=15552000")], "");
        assert!(run(hsts_short, &r).is_empty(), "threshold is inclusive");
        let r = html_rec(&[("Strict-Transport-Security", "max-age=15551999")], "");
        assert_eq!(run(hsts_short, &r).len(), 1);
    }

    #[test]
    fn referrer_policy_last_token_wins() {
        let r = html_rec(&[("Referrer-Policy", "unsafe-url, strict-origin")], "");
        assert!(run(referrer_policy_weak, &r).is_empty());
        let r = html_rec(&[("Referrer-Policy", "strict-origin, unsafe-url")], "");
        assert_eq!(run(referrer_policy_weak, &r).len(), 1);
    }

    #[test]
    fn referrer_policy_weak_values() {
        for (v, bad) in [
            ("unsafe-url", true),
            ("no-referrer-when-downgrade", true),
            ("strict-origin", false),
            ("same-origin", false),
            ("bogus-token", false),
        ] {
            let r = html_rec(&[("Referrer-Policy", v)], "");
            assert_eq!(!run(referrer_policy_weak, &r).is_empty(), bad, "{v}");
        }
    }

    #[test]
    fn xfo_variants() {
        for (v, bad) in [
            ("DENY", false),
            ("sameorigin", false),
            ("ALLOW-FROM https://x.test", true),
        ] {
            let r = html_rec(&[("X-Frame-Options", v)], "");
            assert_eq!(!run(xfo_weak, &r).is_empty(), bad, "{v}");
        }
    }
}
