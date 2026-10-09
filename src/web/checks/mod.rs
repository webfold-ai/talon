//! Native predicates over the normalised [`WebRecord`].
//!
//! Each check is a plain function `fn(&Ctx, &serde_json::Value) -> Vec<Hit>` registered by name in
//! [`NATIVE`]. The rule data (`rules/web/rules.json`) refers to checks by that name and passes
//! tunables (for example the HSTS minimum age) as the `params` object, so thresholds live in
//! data, not code. A test asserts that every registered check is used by exactly one rule and
//! every rule names a registered check.

use super::html::{self, Tag};
use super::record::WebRecord;
use super::rules::Severity;
use serde_json::Value;
use std::cell::OnceCell;

pub mod cookies;
pub mod cors;
pub mod disclosure;
pub mod headers;
pub mod jslibs;
pub mod markup;

/// One thing a check found in a record.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    /// Short, already-redacted description of what was found.
    pub evidence: String,
    /// Overrides the rule's default severity (used by the vulnerable-library table).
    pub severity: Option<Severity>,
}

impl Hit {
    pub fn new(evidence: impl Into<String>) -> Hit {
        Hit {
            evidence: evidence.into(),
            severity: None,
        }
    }
}

/// A record plus lazily computed, shared derived data.
pub struct Ctx<'a> {
    pub rec: &'a WebRecord,
    tags: OnceCell<Vec<Tag>>,
}

impl<'a> Ctx<'a> {
    pub fn new(rec: &'a WebRecord) -> Ctx<'a> {
        Ctx {
            rec,
            tags: OnceCell::new(),
        }
    }

    /// Tags of the body, tokenized once per record. Empty for non-HTML records.
    pub fn tags(&self) -> &[Tag] {
        self.tags.get_or_init(|| {
            if self.rec.is_html() || self.rec.media_type().is_empty() {
                html::tags(&self.rec.body)
            } else {
                Vec::new()
            }
        })
    }
}

/// Signature every native check implements.
pub type CheckFn = fn(&Ctx<'_>, &Value) -> Vec<Hit>;

/// Registry of native checks: name used in `rules.json` -> function.
pub const NATIVE: &[(&str, CheckFn)] = &[
    ("csp_missing", headers::csp_missing),
    ("csp_unsafe_inline", headers::csp_unsafe_inline),
    ("csp_unsafe_eval", headers::csp_unsafe_eval),
    ("csp_wildcard", headers::csp_wildcard),
    ("framing_unprotected", headers::framing_unprotected),
    ("xfo_weak", headers::xfo_weak),
    ("hsts_missing", headers::hsts_missing),
    ("hsts_short", headers::hsts_short),
    ("xcto_missing", headers::xcto_missing),
    ("referrer_policy_missing", headers::referrer_policy_missing),
    ("referrer_policy_weak", headers::referrer_policy_weak),
    (
        "permissions_policy_missing",
        headers::permissions_policy_missing,
    ),
    ("cors_wildcard_credentials", cors::wildcard_credentials),
    ("cors_reflected_credentials", cors::reflected_credentials),
    ("cors_null_credentials", cors::null_credentials),
    ("cookie_missing_secure", cookies::missing_secure),
    ("cookie_missing_httponly", cookies::missing_httponly),
    ("cookie_missing_samesite", cookies::missing_samesite),
    (
        "cookie_samesite_none_insecure",
        cookies::samesite_none_insecure,
    ),
    ("cookie_host_prefix", cookies::host_prefix_misuse),
    ("cookie_secure_prefix", cookies::secure_prefix_misuse),
    ("mixed_active", markup::mixed_active),
    ("mixed_passive", markup::mixed_passive),
    ("form_insecure_action", markup::form_insecure_action),
    ("password_over_http", markup::password_over_http),
    ("form_csrf_missing", markup::form_csrf_missing),
    ("sri_missing", markup::sri_missing),
    ("generator_meta", markup::generator_meta),
    ("server_version", disclosure::server_version),
    ("x_powered_by", disclosure::x_powered_by),
    (
        "framework_version_headers",
        disclosure::framework_version_headers,
    ),
    ("sourcemap_reference", disclosure::sourcemap_reference),
    ("sourcemap_served", disclosure::sourcemap_served),
    ("open_redirect", disclosure::open_redirect),
    ("vulnerable_js_library", jslibs::vulnerable_js_library),
];

/// Look a native check up by name.
pub fn lookup(name: &str) -> Option<CheckFn> {
    NATIVE.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
}

/// Read a numeric parameter from a rule's `params` object.
pub fn param_u64(params: &Value, key: &str, default: u64) -> u64 {
    params.get(key).and_then(Value::as_u64).unwrap_or(default)
}

/// Read a string-array parameter from a rule's `params` object.
pub fn param_strs<'a>(params: &'a Value, key: &str) -> Vec<&'a str> {
    params
        .get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}
