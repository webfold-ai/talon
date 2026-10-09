//! `Set-Cookie` attribute checks. Cookie *values* never reach this code: they are scrubbed when
//! the record is normalised, so evidence can only ever contain a cookie name and its attributes.

use super::{Ctx, Hit};
use crate::web::record::Cookie;
use serde_json::Value;

fn cookies(ctx: &Ctx<'_>) -> Vec<Cookie> {
    ctx.rec
        .set_cookies
        .iter()
        .map(|c| Cookie::parse(c))
        .collect()
}

pub fn missing_secure(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    cookies(ctx)
        .into_iter()
        .filter(|c| !c.secure)
        .map(|c| {
            Hit::new(format!(
                "cookie `{}` set over HTTPS without the Secure attribute",
                c.name
            ))
        })
        .collect()
}

pub fn missing_httponly(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    cookies(ctx)
        .into_iter()
        .filter(|c| c.is_session_like() && !c.http_only)
        .map(|c| Hit::new(format!("session-like cookie `{}` lacks HttpOnly", c.name)))
        .collect()
}

pub fn missing_samesite(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    cookies(ctx)
        .into_iter()
        .filter(|c| c.is_session_like() && c.same_site.is_none())
        .map(|c| {
            Hit::new(format!(
                "session-like cookie `{}` has no SameSite attribute",
                c.name
            ))
        })
        .collect()
}

pub fn samesite_none_insecure(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    cookies(ctx)
        .into_iter()
        .filter(|c| c.same_site.as_deref() == Some("none") && !c.secure)
        .map(|c| {
            Hit::new(format!(
                "cookie `{}` is SameSite=None without Secure (browsers reject it)",
                c.name
            ))
        })
        .collect()
}

pub fn host_prefix_misuse(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    cookies(ctx)
        .into_iter()
        .filter(|c| c.name.starts_with("__Host-"))
        .filter_map(|c| {
            let mut why = Vec::new();
            if !c.secure {
                why.push("missing Secure");
            }
            if c.path.as_deref() != Some("/") {
                why.push("Path is not /");
            }
            if c.domain.is_some() {
                why.push("has a Domain attribute");
            }
            (!why.is_empty()).then(|| {
                Hit::new(format!(
                    "cookie `{}` violates the __Host- prefix rules: {}",
                    c.name,
                    why.join(", ")
                ))
            })
        })
        .collect()
}

pub fn secure_prefix_misuse(ctx: &Ctx<'_>, _p: &Value) -> Vec<Hit> {
    cookies(ctx)
        .into_iter()
        .filter(|c| c.name.starts_with("__Secure-") && !c.secure)
        .map(|c| {
            Hit::new(format!(
                "cookie `{}` uses the __Secure- prefix without the Secure attribute",
                c.name
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::record::WebRecord;

    fn rec(cookies: &[&str]) -> WebRecord {
        let mut r = WebRecord::new("https://a.test/", "t");
        r.status = 200;
        r.set_response_headers(
            cookies
                .iter()
                .map(|c| ("Set-Cookie".into(), (*c).into()))
                .collect(),
        );
        r
    }

    #[test]
    fn host_prefix_rules() {
        let ok = rec(&["__Host-s=1; Secure; Path=/; HttpOnly; SameSite=Lax"]);
        assert!(host_prefix_misuse(&Ctx::new(&ok), &Value::Null).is_empty());
        let bad = rec(&["__Host-s=1; Secure; Path=/; Domain=a.test"]);
        assert_eq!(host_prefix_misuse(&Ctx::new(&bad), &Value::Null).len(), 1);
        let bad = rec(&["__Host-s=1; Secure; Path=/app"]);
        assert_eq!(host_prefix_misuse(&Ctx::new(&bad), &Value::Null).len(), 1);
    }

    #[test]
    fn non_session_cookies_skip_httponly_and_samesite() {
        let r = rec(&["theme=dark; Secure"]);
        assert!(missing_httponly(&Ctx::new(&r), &Value::Null).is_empty());
        assert!(missing_samesite(&Ctx::new(&r), &Value::Null).is_empty());
        let r = rec(&["sessionid=abc; Secure"]);
        assert_eq!(missing_httponly(&Ctx::new(&r), &Value::Null).len(), 1);
    }

    #[test]
    fn evidence_never_contains_the_value() {
        let r = rec(&["sessionid=SUPERSECRETVALUE"]);
        for h in missing_secure(&Ctx::new(&r), &Value::Null) {
            assert!(!h.evidence.contains("SUPERSECRET"));
        }
    }
}
