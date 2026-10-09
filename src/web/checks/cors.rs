//! CORS misconfiguration checks.
//!
//! These are *passive*: they look at one captured exchange. A reflected-origin finding therefore
//! requires that the capture itself contains a cross-origin `Origin` request header that the
//! server echoed back; an allow-list that reflects only trusted origins looks identical to a
//! reflect-anything server unless the capture includes a hostile origin probe (see SCANNING.md).

use super::{Ctx, Hit};
use crate::web::util::parse_url;
use serde_json::Value;

fn acao(ctx: &Ctx<'_>) -> Option<String> {
    ctx.rec
        .header("access-control-allow-origin")
        .map(|v| v.trim().to_string())
}

fn allows_credentials(ctx: &Ctx<'_>) -> bool {
    ctx.rec
        .header("access-control-allow-credentials")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

pub fn wildcard_credentials(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    if acao(ctx).as_deref() == Some("*") && allows_credentials(ctx) {
        vec![Hit::new(
            "Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true",
        )]
    } else {
        Vec::new()
    }
}

pub fn reflected_credentials(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    let (Some(allowed), Some(origin)) = (acao(ctx), ctx.rec.request_header("origin")) else {
        return Vec::new();
    };
    let origin = origin.trim();
    if allowed != origin || origin.eq_ignore_ascii_case("null") || !allows_credentials(ctx) {
        return Vec::new();
    }
    // Same-origin requests legitimately echo their own origin.
    let own = ctx.rec.url_parts();
    let theirs = parse_url(origin);
    if let (Some(own), Some(theirs)) = (own, theirs) {
        if own.host == theirs.host && own.scheme == theirs.scheme {
            return Vec::new();
        }
    }
    vec![Hit::new(format!(
        "request Origin {origin} is reflected in Access-Control-Allow-Origin with credentials allowed"
    ))]
}

pub fn null_credentials(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    if acao(ctx).is_some_and(|v| v.eq_ignore_ascii_case("null")) && allows_credentials(ctx) {
        vec![Hit::new(
            "Access-Control-Allow-Origin: null with Access-Control-Allow-Credentials: true",
        )]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::record::WebRecord;

    fn rec(origin: Option<&str>, headers: &[(&str, &str)]) -> WebRecord {
        let mut r = WebRecord::new("https://api.a.test/v1", "t");
        r.status = 200;
        r.set_response_headers(
            headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        if let Some(o) = origin {
            r.set_request_headers(vec![("Origin".into(), o.into())]);
        }
        r
    }

    #[test]
    fn same_origin_echo_is_fine() {
        let r = rec(
            Some("https://api.a.test"),
            &[
                ("Access-Control-Allow-Origin", "https://api.a.test"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        );
        assert!(reflected_credentials(&Ctx::new(&r), &Value::Null).is_empty());
    }

    #[test]
    fn cross_origin_echo_with_credentials_flags() {
        let r = rec(
            Some("https://evil.test"),
            &[
                ("Access-Control-Allow-Origin", "https://evil.test"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        );
        assert_eq!(reflected_credentials(&Ctx::new(&r), &Value::Null).len(), 1);
        let r = rec(
            Some("https://evil.test"),
            &[("Access-Control-Allow-Origin", "https://evil.test")],
        );
        assert!(reflected_credentials(&Ctx::new(&r), &Value::Null).is_empty());
    }

    #[test]
    fn null_origin_handled_by_its_own_rule() {
        let r = rec(
            Some("null"),
            &[
                ("Access-Control-Allow-Origin", "null"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        );
        assert!(reflected_credentials(&Ctx::new(&r), &Value::Null).is_empty());
        assert_eq!(null_credentials(&Ctx::new(&r), &Value::Null).len(), 1);
    }
}
