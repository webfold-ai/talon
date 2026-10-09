//! Checks over the HTML body: mixed content, forms, subresource integrity, generator banners.
//!
//! They work on the tag stream from [`crate::web::html`]; they do not execute scripts, so
//! content injected at runtime by JavaScript is invisible to them (see "Limitations").

use super::{Ctx, Hit};
use crate::web::html::Tag;
use crate::web::util::{redact_url, same_site, truncate_chars};
use serde_json::Value;

fn is_insecure_url(v: &str) -> bool {
    let v = v.trim_start();
    v.len() >= 7 && v[..7].eq_ignore_ascii_case("http://")
}

fn describe(tag: &Tag, attr: &str, value: &str) -> String {
    truncate_chars(
        &format!("<{} {attr}={}>", tag.name, redact_url(value.trim())),
        200,
    )
}

/// `(attribute holding the URL, tag)` pairs that are *active* mixed content: the browser blocks
/// them on an HTTPS page, so the page is visibly broken or depends on an upgrade.
fn active_refs(t: &Tag) -> Vec<(&'static str, &str)> {
    if t.closing {
        return Vec::new();
    }
    let mut out = Vec::new();
    match t.name.as_str() {
        "script" | "iframe" | "frame" | "embed" => {
            if let Some(v) = t.attr("src") {
                out.push(("src", v));
            }
        }
        "object" => {
            if let Some(v) = t.attr("data") {
                out.push(("data", v));
            }
        }
        "link" => {
            let active_rel = t.attr_has_token("rel", "stylesheet")
                || t.attr_has_token("rel", "modulepreload")
                || t.attr_has_token("rel", "import");
            if active_rel {
                if let Some(v) = t.attr("href") {
                    out.push(("href", v));
                }
            }
        }
        _ => {}
    }
    out
}

fn passive_refs(t: &Tag) -> Vec<(&'static str, String)> {
    if t.closing {
        return Vec::new();
    }
    let mut out = Vec::new();
    match t.name.as_str() {
        "img" | "audio" | "video" | "source" | "track" => {
            if let Some(v) = t.attr("src") {
                out.push(("src", v.to_string()));
            }
            if let Some(ss) = t.attr("srcset") {
                for cand in ss.split(',') {
                    if let Some(u) = cand.split_whitespace().next() {
                        out.push(("srcset", u.to_string()));
                    }
                }
            }
            if t.name == "video" {
                if let Some(v) = t.attr("poster") {
                    out.push(("poster", v.to_string()));
                }
            }
        }
        "link" => {
            let icon = t.attr_has_token("rel", "icon")
                || t.attr_has_token("rel", "apple-touch-icon")
                || t.attr_has_token("rel", "shortcut");
            if icon {
                if let Some(v) = t.attr("href") {
                    out.push(("href", v.to_string()));
                }
            }
        }
        _ => {}
    }
    out
}

pub fn mixed_active(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    ctx.tags()
        .iter()
        .flat_map(|t| {
            active_refs(t)
                .into_iter()
                .filter(|(_, v)| is_insecure_url(v))
                .map(|(a, v)| Hit::new(describe(t, a, v)))
                .collect::<Vec<_>>()
        })
        .collect()
}

pub fn mixed_passive(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    ctx.tags()
        .iter()
        .flat_map(|t| {
            passive_refs(t)
                .into_iter()
                .filter(|(_, v)| is_insecure_url(v))
                .map(|(a, v)| Hit::new(describe(t, a, &v)))
                .collect::<Vec<_>>()
        })
        .collect()
}

pub fn form_insecure_action(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    ctx.tags()
        .iter()
        .filter(|t| t.name == "form" && !t.closing)
        .filter_map(|t| {
            let a = t.attr("action")?;
            is_insecure_url(a).then(|| Hit::new(describe(t, "action", a)))
        })
        .collect()
}

fn is_local_host(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host.starts_with("127.")
}

pub fn password_over_http(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let Some(u) = ctx.rec.url_parts() else {
        return Vec::new();
    };
    if u.scheme != "http" || is_local_host(&u.host) {
        return Vec::new();
    }
    let n = ctx
        .tags()
        .iter()
        .filter(|t| {
            t.name == "input"
                && !t.closing
                && t.attr("type")
                    .is_some_and(|ty| ty.trim().eq_ignore_ascii_case("password"))
        })
        .count();
    if n > 0 {
        vec![Hit::new(format!(
            "{n} password field(s) on a page served over plain HTTP"
        ))]
    } else {
        Vec::new()
    }
}

fn looks_like_csrf_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("csrf")
        || n.contains("xsrf")
        || n.contains("token")
        || n.contains("nonce")
        || n.contains("antiforgery")
        || n.contains("anti-forgery")
}

pub fn form_csrf_missing(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let tags = ctx.tags();
    // A page-level CSRF token (Rails/Laravel-style meta tag) is read by script for every request.
    let page_token = tags.iter().any(|t| {
        t.name == "meta"
            && t.attr("name").is_some_and(|n| {
                let n = n.to_ascii_lowercase();
                n == "csrf-token" || n == "csrf-param" || n == "xsrf-token" || n == "_csrf"
            })
    });
    if page_token {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut open: Option<(&Tag, bool)> = None; // (form tag, has token field)
    let finish = |form: Option<(&Tag, bool)>, hits: &mut Vec<Hit>| {
        if let Some((f, has_token)) = form {
            let post = f
                .attr("method")
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("post"));
            if post && !has_token {
                let action = f.attr("action").map(str::trim).filter(|a| !a.is_empty());
                hits.push(Hit::new(format!(
                    "POST form (action={}) has no anti-CSRF token field",
                    action.map_or("(current page)".to_string(), redact_url)
                )));
            }
        }
    };
    for t in tags {
        match (t.name.as_str(), t.closing) {
            ("form", false) => {
                finish(open.take(), &mut hits);
                open = Some((t, false));
            }
            ("form", true) => finish(open.take(), &mut hits),
            ("input", false) | ("button", false) | ("select", false) | ("textarea", false) => {
                if let Some((_, has)) = open.as_mut() {
                    if t.attr("name").is_some_and(looks_like_csrf_name) {
                        *has = true;
                    }
                }
            }
            _ => {}
        }
    }
    finish(open.take(), &mut hits);
    hits
}

fn is_absolute_or_protocol_relative(v: &str) -> bool {
    let v = v.trim_start();
    let l = v.get(..8).unwrap_or(v).to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://") || l.starts_with("//")
}

fn host_of(v: &str) -> Option<String> {
    let v = v.trim();
    let abs = if v.starts_with("//") {
        format!("https:{v}")
    } else {
        v.to_string()
    };
    crate::web::util::parse_url(&abs).map(|u| u.host)
}

pub fn sri_missing(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let Some(page) = ctx.rec.url_parts() else {
        return Vec::new();
    };
    ctx.tags()
        .iter()
        .filter(|t| !t.closing)
        .filter_map(|t| {
            let (attr, url) = match t.name.as_str() {
                "script" => ("src", t.attr("src")?),
                "link" if t.attr_has_token("rel", "stylesheet") => ("href", t.attr("href")?),
                _ => return None,
            };
            if !is_absolute_or_protocol_relative(url) || t.has_attr("integrity") {
                return None;
            }
            let host = host_of(url)?;
            if same_site(&host, &page.host) {
                return None;
            }
            Some(Hit::new(
                describe(t, attr, url) + " has no integrity attribute",
            ))
        })
        .collect()
}

pub fn generator_meta(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    ctx.tags()
        .iter()
        .filter(|t| {
            t.name == "meta"
                && t.attr("name")
                    .is_some_and(|n| n.eq_ignore_ascii_case("generator"))
        })
        .filter_map(|t| {
            let c = t.attr("content")?.trim();
            c.bytes().any(|b| b.is_ascii_digit()).then(|| {
                Hit::new(format!(
                    "meta generator discloses `{}`",
                    truncate_chars(c, 80)
                ))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::record::WebRecord;

    fn page(url: &str, body: &str) -> WebRecord {
        let mut r = WebRecord::new(url, "t");
        r.status = 200;
        r.content_type = "text/html".into();
        r.body = body.into();
        r
    }

    fn run(f: super::super::CheckFn, r: &WebRecord) -> Vec<Hit> {
        f(&Ctx::new(r), &Value::Null)
    }

    #[test]
    fn mixed_content_split_active_passive() {
        let r = page(
            "https://a.test/",
            r#"<script src="http://x.test/a.js"></script><img src="http://x.test/i.png"><img src="//x.test/ok.png"><link rel="stylesheet" href="HTTP://x.test/s.css">"#,
        );
        assert_eq!(run(mixed_active, &r).len(), 2);
        assert_eq!(run(mixed_passive, &r).len(), 1);
    }

    #[test]
    fn srcset_candidates_are_checked() {
        let r = page(
            "https://a.test/",
            r#"<img srcset="/a.png 1x, http://x.test/b.png 2x">"#,
        );
        assert_eq!(run(mixed_passive, &r).len(), 1);
    }

    #[test]
    fn password_field_only_flags_non_local_http() {
        let body = r#"<form><input type="PASSWORD" name="p"></form>"#;
        assert_eq!(
            run(password_over_http, &page("http://a.test/login", body)).len(),
            1
        );
        assert!(run(
            password_over_http,
            &page("http://localhost:3000/login", body)
        )
        .is_empty());
        assert!(run(password_over_http, &page("https://a.test/login", body)).is_empty());
    }

    #[test]
    fn csrf_form_logic() {
        let bad = page(
            "https://a.test/",
            r#"<form method="POST" action="/x"><input name="q"></form>"#,
        );
        assert_eq!(run(form_csrf_missing, &bad).len(), 1);
        let good = page(
            "https://a.test/",
            r#"<form method=post><input type=hidden name="csrfmiddlewaretoken" value=x></form>"#,
        );
        assert!(run(form_csrf_missing, &good).is_empty());
        let get = page(
            "https://a.test/",
            r#"<form action="/s"><input name="q"></form>"#,
        );
        assert!(run(form_csrf_missing, &get).is_empty());
        let meta = page(
            "https://a.test/",
            r#"<meta name="csrf-token" content="x"><form method=post><input name=q></form>"#,
        );
        assert!(run(form_csrf_missing, &meta).is_empty());
        let two = page(
            "https://a.test/",
            r#"<form method=post><input name=a><form method=post><input name=_token></form>"#,
        );
        assert_eq!(
            run(form_csrf_missing, &two).len(),
            1,
            "unclosed first form is evaluated alone"
        );
    }

    #[test]
    fn sri_first_party_and_hashed_are_fine() {
        let r = page(
            "https://www.example.com/",
            r#"<script src="https://static.example.com/a.js"></script>
               <script src="https://cdn.other.test/a.js" integrity="sha384-abc" crossorigin></script>
               <script src="/local.js"></script>
               <script src="https://cdn.other.test/b.js"></script>
               <link rel="stylesheet" href="//fonts.other.test/c.css">"#,
        );
        let hits = run(sri_missing, &r);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits[0].evidence.contains("b.js"));
    }

    #[test]
    fn generator_needs_a_version() {
        let r = page(
            "https://a.test/",
            r#"<meta name="generator" content="WordPress 6.1.1">"#,
        );
        assert_eq!(run(generator_meta, &r).len(), 1);
        let r = page(
            "https://a.test/",
            r#"<meta name="generator" content="Hugo">"#,
        );
        assert!(run(generator_meta, &r).is_empty());
    }
}
