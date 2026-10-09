//! Information-disclosure and exposure checks: version-bearing headers, source maps, and
//! user-controlled redirects.

use super::{param_strs, Ctx, Hit};
use crate::web::util::{parse_url, query_pairs, redact_url, same_site, truncate_chars};
use serde_json::Value;

/// True if a header value contains a `product/version` token, e.g. `Apache/2.4.41 (Ubuntu)`.
fn has_product_version(v: &str) -> bool {
    v.split_whitespace().any(|tok| {
        tok.split_once('/').is_some_and(|(name, ver)| {
            !name.is_empty() && ver.bytes().next().is_some_and(|b| b.is_ascii_digit())
        })
    })
}

pub fn server_version(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    ctx.rec
        .headers_named("server")
        .filter(|v| has_product_version(v))
        .map(|v| Hit::new(format!("Server: {}", truncate_chars(v.trim(), 100))))
        .collect()
}

pub fn x_powered_by(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    ctx.rec
        .headers_named("x-powered-by")
        .map(|v| Hit::new(format!("X-Powered-By: {}", truncate_chars(v.trim(), 100))))
        .collect()
}

pub fn framework_version_headers(ctx: &Ctx<'_>, p: &Value) -> Vec<Hit> {
    param_strs(p, "headers")
        .into_iter()
        .flat_map(|name| {
            ctx.rec
                .headers_named(name)
                .map(|v| Hit::new(format!("{name}: {}", truncate_chars(v.trim(), 100))))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Value following a `sourceMappingURL=` marker (the last one in the file wins, as in browsers).
fn source_mapping_url(body: &str) -> Option<&str> {
    let idx = body.rfind("sourceMappingURL=")?;
    // Must sit in a comment: `//# `, `//@ ` or `/*# ` immediately before the marker.
    let before = body[..idx].trim_end_matches([' ', '\t']);
    let in_comment = before.ends_with("//#") || before.ends_with("//@") || before.ends_with("/*#");
    if !in_comment {
        return None;
    }
    let rest = &body[idx + "sourceMappingURL=".len()..];
    let end = rest
        .find(|c: char| c.is_whitespace() || c == '*')
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

pub fn sourcemap_reference(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let mut hits = Vec::new();
    for h in ["sourcemap", "x-sourcemap"] {
        for v in ctx.rec.headers_named(h) {
            hits.push(Hit::new(format!(
                "{h} header points to {}",
                redact_url(v.trim())
            )));
        }
    }
    if let Some(u) = source_mapping_url(&ctx.rec.body) {
        if u.starts_with("data:") {
            hits.push(Hit::new("inline (data:) source map embedded in the file"));
        } else if !u.is_empty() {
            hits.push(Hit::new(format!(
                "sourceMappingURL={}",
                truncate_chars(&redact_url(u), 120)
            )));
        }
    }
    hits
}

pub fn sourcemap_served(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let rec = ctx.rec;
    let looks_json =
        rec.is_json() || rec.media_type().is_empty() || rec.media_type() == "text/plain";
    if !(rec.path_ends_with(&[".map"]) || looks_json) {
        return Vec::new();
    }
    let body = rec.body.trim_start();
    if !body.starts_with('{') || !body.contains("\"mappings\"") || !body.contains("\"version\"") {
        return Vec::new();
    }
    if !body.contains("\"sources\"") {
        return Vec::new();
    }
    if !rec.body_truncated {
        if let Ok(v) = serde_json::from_str::<Value>(&rec.body) {
            let n = v
                .get("sources")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let with_content = v
                .get("sourcesContent")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|s| s.as_str().is_some_and(|t| !t.is_empty())));
            return vec![Hit::new(format!(
                "source map served: {n} source file(s), original source {}",
                if with_content {
                    "embedded (sourcesContent)"
                } else {
                    "paths only"
                }
            ))];
        }
    }
    vec![Hit::new(
        "source map served (body truncated or not strict JSON; not fully parsed)",
    )]
}

fn host_of_ref(v: &str) -> Option<String> {
    let v = v.trim();
    let abs = if v.starts_with("//") {
        format!("https:{v}")
    } else {
        v.to_string()
    };
    parse_url(&abs).map(|u| u.host)
}

pub fn open_redirect(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let rec = ctx.rec;
    let Some(location) = rec.header("location").map(str::trim) else {
        return Vec::new();
    };
    let Some(own) = rec.url_parts() else {
        return Vec::new();
    };
    let Some(target_host) = host_of_ref(location) else {
        return Vec::new(); // relative redirect: stays on this origin
    };
    if same_site(&target_host, &own.host) {
        return Vec::new();
    }
    let loc_lower = location.to_ascii_lowercase();
    for (k, v) in query_pairs(&own.query) {
        let v = v.trim();
        if v.len() < 4 {
            continue;
        }
        let vl = v.to_ascii_lowercase();
        let host_match = host_of_ref(v)
            .or_else(|| host_of_ref(&format!("//{v}")))
            .is_some_and(|h| h == target_host);
        if loc_lower == vl || (vl.len() >= 8 && loc_lower.contains(&vl)) || host_match {
            return vec![Hit::new(format!(
                "query parameter `{k}` controls the redirect target: Location {}",
                truncate_chars(&redact_url(location), 120)
            ))];
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::record::WebRecord;

    fn run(f: super::super::CheckFn, r: &WebRecord, p: &Value) -> Vec<Hit> {
        f(&Ctx::new(r), p)
    }

    #[test]
    fn server_header_needs_a_version() {
        for (v, bad) in [
            ("nginx/1.18.0", true),
            ("Apache/2.4.41 (Ubuntu)", true),
            ("nginx", false),
            ("cloudflare", false),
            ("Microsoft-IIS/10.0", true),
        ] {
            let mut r = WebRecord::new("https://a.test/", "t");
            r.set_response_headers(vec![("Server".into(), v.into())]);
            assert_eq!(
                !run(server_version, &r, &Value::Null).is_empty(),
                bad,
                "{v}"
            );
        }
    }

    #[test]
    fn sourcemap_marker_must_be_a_comment() {
        assert_eq!(
            source_mapping_url("x\n//# sourceMappingURL=app.js.map\n"),
            Some("app.js.map")
        );
        assert_eq!(
            source_mapping_url("/*# sourceMappingURL=a.css.map */"),
            Some("a.css.map")
        );
        assert_eq!(source_mapping_url("var s = 'sourceMappingURL=x';"), None);
    }

    #[test]
    fn map_file_detection_and_content_flag() {
        let mut r = WebRecord::new("https://a.test/app.js.map", "t");
        r.status = 200;
        r.content_type = "application/json".into();
        r.body =
            r#"{"version":3,"sources":["a.ts"],"sourcesContent":["let a=1"],"mappings":"AAAA"}"#
                .into();
        let h = run(sourcemap_served, &r, &Value::Null);
        assert_eq!(h.len(), 1);
        assert!(h[0].evidence.contains("embedded"));
        r.body = r#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#.into();
        assert!(run(sourcemap_served, &r, &Value::Null)[0]
            .evidence
            .contains("paths only"));
        r.body = r#"{"name":"not a map"}"#.into();
        assert!(run(sourcemap_served, &r, &Value::Null).is_empty());
    }

    #[test]
    fn open_redirect_requires_reflection_and_external_target() {
        let mut r = WebRecord::new(
            "https://a.test/go?next=https%3A%2F%2Fevil.test%2Fx&other=1",
            "t",
        );
        r.status = 302;
        r.set_response_headers(vec![("Location".into(), "https://evil.test/x".into())]);
        assert_eq!(run(open_redirect, &r, &Value::Null).len(), 1);
        // internal redirect
        r.set_response_headers(vec![("Location".into(), "/home".into())]);
        assert!(run(open_redirect, &r, &Value::Null).is_empty());
        // external but not user-controlled
        let mut r = WebRecord::new("https://a.test/login", "t");
        r.status = 302;
        r.set_response_headers(vec![(
            "Location".into(),
            "https://sso.other.test/auth".into(),
        )]);
        assert!(run(open_redirect, &r, &Value::Null).is_empty());
        // host-only parameter
        let mut r = WebRecord::new("https://a.test/go?u=evil.test", "t");
        r.status = 301;
        r.set_response_headers(vec![("Location".into(), "//evil.test/".into())]);
        assert_eq!(run(open_redirect, &r, &Value::Null).len(), 1);
    }
}
