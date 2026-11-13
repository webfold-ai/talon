//! The web rule pack: data model, loader and evaluation engine.
//!
//! Rules ship as data in `rules/web/rules.json` (embedded at compile time) and take one of three
//! shapes:
//!
//! * `native` — a named predicate from [`super::checks`] with tunable `params`.
//! * `secrule` — patterns written directly in sangsec's one rule form ([`crate::SecRule`]): a
//!   list of literal / `/regex/` / `(?i)` patterns plus an any/all condition, decided by
//!   [`crate::fires`].
//! * `lift` — a rule *lifted* from a YARA, Sigma, Semgrep or ZAP-list source file shipped next to
//!   the pack (`rules/web/*.yar`, `*.txt`) with [`crate::lift`].
//!
//! Pattern rules may add post-filters (entropy, JWT structure, ...) and a redaction mode so the
//! evidence never contains a live secret.

use super::checks::{self, CheckFn, Ctx, Hit};
use super::record::WebRecord;
use super::util::{base64_decode_bounded, redact_url, shannon_entropy, truncate_chars};
use crate::{fires, lean_to_lower, lift, Cond, SecRule};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

const RULES_JSON: &str = include_str!("../../rules/web/rules.json");

/// Files shipped beside `rules.json` that `lift` rules may reference by name.
const EMBEDDED_SOURCES: &[(&str, &str)] = &[
    (
        "web-errors.yar",
        include_str!("../../rules/web/web-errors.yar"),
    ),
    (
        "sql-errors.txt",
        include_str!("../../rules/web/sql-errors.txt"),
    ),
];

/// Finding severity, ordered `Info < Low < Medium < High < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Severity; 5] = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// SARIF `level`.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Low => "note",
            Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }

    /// GitHub code-scanning `security-severity` (CVSS-like 0-10 bucket midpoint).
    pub fn security_score(self) -> &'static str {
        match self {
            Severity::Info => "0.5",
            Severity::Low => "3.0",
            Severity::Medium => "5.5",
            Severity::High => "8.0",
            Severity::Critical => "9.5",
        }
    }
}

/// Preconditions a record must meet before a rule runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Req {
    /// The source captured response headers.
    Headers,
    /// The response is an HTML document.
    Html,
    /// HTTPS URL.
    Https,
    /// HTTP (non-TLS) URL.
    Http,
    /// Status 2xx (or unknown).
    Status2xx,
    /// Status 3xx.
    Status3xx,
    /// Non-empty text body.
    Body,
    /// JavaScript or CSS.
    ScriptOrStyle,
    /// HTML, JavaScript, CSS or JSON.
    ActiveContent,
    /// At least one `Set-Cookie`.
    Cookies,
    /// Neither JavaScript nor CSS (HTML, JSON, XML, plain text, ...).
    Document,
}

impl Req {
    fn parse(s: &str) -> Option<Req> {
        Some(match s {
            "headers" => Req::Headers,
            "html" => Req::Html,
            "https" => Req::Https,
            "http" => Req::Http,
            "2xx" => Req::Status2xx,
            "3xx" => Req::Status3xx,
            "body" => Req::Body,
            "script_or_style" => Req::ScriptOrStyle,
            "active_content" => Req::ActiveContent,
            "cookies" => Req::Cookies,
            "document" => Req::Document,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Req::Headers => "headers",
            Req::Html => "html",
            Req::Https => "https",
            Req::Http => "http",
            Req::Status2xx => "2xx",
            Req::Status3xx => "3xx",
            Req::Body => "body",
            Req::ScriptOrStyle => "script_or_style",
            Req::ActiveContent => "active_content",
            Req::Cookies => "cookies",
            Req::Document => "document",
        }
    }

    fn holds(self, r: &WebRecord) -> bool {
        match self {
            Req::Headers => r.headers_captured,
            Req::Html => r.is_html(),
            Req::Https => r.is_https(),
            Req::Http => r.is_http(),
            // Status 0 means the source did not record one (webfold WARC without its .cdx
            // sidecar); treat it as success rather than silently skipping content rules.
            Req::Status2xx => r.status == 0 || r.is_2xx(),
            Req::Status3xx => r.is_3xx(),
            Req::Body => !r.body.is_empty(),
            Req::ScriptOrStyle => r.is_script() || r.is_stylesheet(),
            Req::ActiveContent => r.is_active_content(),
            Req::Cookies => !r.set_cookies.is_empty(),
            Req::Document => !r.is_script() && !r.is_stylesheet(),
        }
    }
}

/// Post-filter applied to each pattern match.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Validator {
    None,
    /// Shannon entropy of the secret-bearing part must be at least this many bits/char.
    Entropy(f64),
    /// Structurally valid JWT whose `alg` is not `none`.
    JwtSigned,
    /// Structurally valid JWT whose `alg` is `none`.
    JwtAlgNone,
    /// Plausible e-mail address (not an `image@2x.png` style asset name).
    Email,
    /// 10 to 15 digits.
    Phone,
}

/// How the evidence for a match is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redact {
    /// Show the match (truncated).
    None,
    /// First four characters of the secret then a length marker.
    Token,
    /// `a***@domain`.
    Email,
    /// `eyJ…[JWT alg=..]`.
    Jwt,
    /// Mask all but the last two digits.
    Phone,
}

/// A pattern-based check (`secrule` or `lift`).
#[derive(Debug, Clone)]
pub struct PatternCheck {
    pub rules: Vec<SecRule>,
    pub validator: Validator,
    pub deny: Vec<String>,
    pub redact: Redact,
    /// One finding per record (with a count) instead of one per distinct match.
    pub aggregate: bool,
}

/// What a rule runs.
#[derive(Debug, Clone)]
pub enum Check {
    Native {
        name: String,
        func: CheckFn,
        params: Value,
    },
    Patterns(PatternCheck),
}

/// One rule of the pack.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub category: String,
    pub advisory: bool,
    pub reference: String,
    pub cwe: Option<String>,
    pub description: String,
    pub remediation: String,
    pub requires: Vec<Req>,
    pub check: Check,
    /// `native:<name>`, `secrule` or `lift:<dialect>:<file>` — shown in the catalogue.
    pub engine: String,
}

/// A finding before baseline suppression.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub rule: String,
    /// `None` only for findings from user-supplied `--rules` (SecRule has no severity).
    pub severity: Option<Severity>,
    pub advisory: bool,
    pub url: String,
    pub source: String,
    pub file: String,
    pub evidence: String,
}

/// The loaded pack plus any user-supplied extra rules.
#[derive(Debug, Clone)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    /// User rules from `--rules` (lifted dialects), matched against response bodies.
    pub custom: Vec<SecRule>,
}

impl RuleSet {
    /// The built-in web pack.
    pub fn builtin() -> Result<RuleSet> {
        Self::from_json(RULES_JSON)
    }

    /// A pack with no built-in rules (only `--rules` content).
    pub fn empty() -> RuleSet {
        RuleSet {
            rules: Vec::new(),
            custom: Vec::new(),
        }
    }

    /// Parse a `rules.json` document. Public so tests can load a deliberately mutated pack.
    pub fn from_json(src: &str) -> Result<RuleSet> {
        let doc: Value = serde_json::from_str(src).context("rules.json is not valid JSON")?;
        let arr = doc
            .get("rules")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("rules.json: missing `rules` array"))?;
        let mut rules = Vec::new();
        for (i, r) in arr.iter().enumerate() {
            rules.push(parse_rule(r).with_context(|| format!("rules.json: rule #{i}"))?);
        }
        let mut seen = std::collections::HashSet::new();
        for r in &rules {
            if !seen.insert(r.id.clone()) {
                bail!("rules.json: duplicate rule id {}", r.id);
            }
        }
        Ok(RuleSet {
            rules,
            custom: Vec::new(),
        })
    }

    /// Add user rules (lifted from YARA / semgrep dialects).
    pub fn add_custom(&mut self, rules: Vec<SecRule>) {
        self.custom.extend(rules);
    }

    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Run every applicable rule over one record, appending findings to `out`.
    pub fn evaluate(&self, rec: &WebRecord, out: &mut Vec<Finding>) {
        let ctx = Ctx::new(rec);
        let url = redact_url(&rec.url);
        for rule in &self.rules {
            if !rule.requires.iter().all(|r| r.holds(rec)) {
                continue;
            }
            let hits: Vec<Hit> = match &rule.check {
                Check::Native { func, params, .. } => func(&ctx, params),
                Check::Patterns(pc) => run_patterns(pc, &rec.body),
            };
            let mut seen = std::collections::HashSet::new();
            for h in hits {
                if !seen.insert(h.evidence.clone()) {
                    continue;
                }
                out.push(Finding {
                    rule: rule.id.clone(),
                    severity: Some(h.severity.unwrap_or(rule.severity)),
                    advisory: rule.advisory,
                    url: url.clone(),
                    source: rec.source.clone(),
                    file: rec.file.clone(),
                    evidence: h.evidence,
                });
            }
        }
        if !self.custom.is_empty() && !rec.body.is_empty() {
            for r in &self.custom {
                if !fires(r, &rec.body) {
                    continue;
                }
                let evidence = r
                    .patterns
                    .iter()
                    .find_map(|p| {
                        find_spans(&rec.body, p, 1)
                            .first()
                            .and_then(|&(s, e)| rec.body.get(s..e))
                            .map(|m| truncate_chars(m, 120))
                    })
                    .unwrap_or_else(|| "pattern matched".to_string());
                out.push(Finding {
                    rule: r.name.clone(),
                    severity: None,
                    advisory: false,
                    url: url.clone(),
                    source: rec.source.clone(),
                    file: rec.file.clone(),
                    evidence,
                });
            }
        }
    }
}

fn parse_rule(r: &Value) -> Result<Rule> {
    let s = |k: &str| -> Result<String> {
        r.get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| anyhow!("missing string field `{k}`"))
    };
    let id = s("id")?;
    let severity = Severity::parse(&s("severity")?).ok_or_else(|| anyhow!("{id}: bad severity"))?;
    let advisory = r.get("advisory").and_then(Value::as_bool).unwrap_or(false);
    if advisory && severity != Severity::Info {
        bail!("{id}: advisory rules must have severity info");
    }
    let mut requires = Vec::new();
    for q in r
        .get("requires")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let name = q
            .as_str()
            .ok_or_else(|| anyhow!("{id}: requires must be strings"))?;
        requires
            .push(Req::parse(name).ok_or_else(|| anyhow!("{id}: unknown requirement `{name}`"))?);
    }
    let check_v = r
        .get("check")
        .ok_or_else(|| anyhow!("{id}: missing `check`"))?;
    let kind = check_v
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("{id}: check.kind missing"))?;
    let (check, engine) = match kind {
        "native" => {
            let name = check_v
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("{id}: native check without name"))?;
            let func = checks::lookup(name)
                .ok_or_else(|| anyhow!("{id}: unknown native check `{name}`"))?;
            (
                Check::Native {
                    name: name.to_string(),
                    func,
                    params: check_v.get("params").cloned().unwrap_or(Value::Null),
                },
                format!("native:{name}"),
            )
        }
        "secrule" => {
            let patterns: Vec<String> = check_v
                .get("patterns")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("{id}: secrule check without patterns"))?
                .iter()
                .filter_map(|p| p.as_str().map(str::to_string))
                .collect();
            if patterns.is_empty() {
                bail!("{id}: secrule check has no patterns");
            }
            let cond = match check_v.get("cond").and_then(Value::as_str).unwrap_or("any") {
                "any" => Cond::AnyOf,
                "all" => Cond::AllOf,
                other => bail!("{id}: unknown cond `{other}`"),
            };
            (
                Check::Patterns(pattern_check(
                    check_v,
                    // `SecRule::new`, not a struct literal: a literal breaks every time the struct gains a
                    // field (it did: `severity`, `severity_unmapped`). A hand-written secrule check
                    // declares no severity, which is what `new` records.
                    vec![SecRule::new(id.clone(), patterns, cond)],
                    &id,
                )?),
                "secrule".to_string(),
            )
        }
        "lift" => {
            let dialect = check_v
                .get("dialect")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("{id}: lift check without dialect"))?;
            let file = check_v
                .get("source")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("{id}: lift check without source"))?;
            let src = EMBEDDED_SOURCES
                .iter()
                .find(|(n, _)| *n == file)
                .map(|(_, s)| *s)
                .ok_or_else(|| anyhow!("{id}: unknown embedded source `{file}`"))?;
            let mut lifted = lift(dialect, src);
            if let Some(want) = check_v.get("rule").and_then(Value::as_str) {
                lifted.retain(|r| r.name == want);
            }
            if lifted.is_empty() || lifted.iter().all(|r| r.patterns.is_empty()) {
                bail!("{id}: lifting `{file}` as {dialect} produced no patterns");
            }
            (
                Check::Patterns(pattern_check(check_v, lifted, &id)?),
                format!("lift:{dialect}:{file}"),
            )
        }
        other => bail!("{id}: unknown check kind `{other}`"),
    };
    let reference = s("reference")?;
    if !reference.starts_with("https://") {
        bail!("{id}: reference must be an https:// URL");
    }
    Ok(Rule {
        id,
        title: s("title")?,
        severity,
        category: s("category")?,
        advisory,
        reference,
        cwe: r.get("cwe").and_then(Value::as_str).map(str::to_string),
        description: s("description")?,
        remediation: s("remediation")?,
        requires,
        check,
        engine,
    })
}

fn pattern_check(c: &Value, rules: Vec<SecRule>, id: &str) -> Result<PatternCheck> {
    let validator = match c.get("validator").and_then(Value::as_str) {
        None => Validator::None,
        Some("entropy") => Validator::Entropy(
            c.get("entropy_min")
                .and_then(Value::as_f64)
                .ok_or_else(|| anyhow!("{id}: entropy validator needs entropy_min"))?,
        ),
        Some("jwt_signed") => Validator::JwtSigned,
        Some("jwt_alg_none") => Validator::JwtAlgNone,
        Some("email") => Validator::Email,
        Some("phone") => Validator::Phone,
        Some(o) => bail!("{id}: unknown validator `{o}`"),
    };
    let redact = match c.get("redact").and_then(Value::as_str).unwrap_or("none") {
        "none" => Redact::None,
        "token" => Redact::Token,
        "email" => Redact::Email,
        "jwt" => Redact::Jwt,
        "phone" => Redact::Phone,
        o => bail!("{id}: unknown redact mode `{o}`"),
    };
    Ok(PatternCheck {
        rules,
        validator,
        deny: c
            .get("deny")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_ascii_lowercase))
                    .collect()
            })
            .unwrap_or_default(),
        redact,
        aggregate: c.get("aggregate").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// All non-overlapping spans of `pat` in `target`, with exactly the matching semantics of
/// [`crate::hit`] (`(?i)` prefix, `/regex/` delimiters, otherwise a literal substring).
pub fn find_spans(target: &str, pat: &str, limit: usize) -> Vec<(usize, usize)> {
    if pat.is_empty() || limit == 0 {
        return Vec::new();
    }
    let (p, insensitive) = match pat.strip_prefix("(?i)") {
        Some(rest) => (rest, true),
        None => (pat, false),
    };
    let lowered;
    let hay: &str = if insensitive {
        lowered = lean_to_lower(target);
        &lowered
    } else {
        target
    };
    if let Some(body) = p.strip_prefix('/').and_then(|s| s.strip_suffix('/')) {
        let body = if insensitive {
            lean_to_lower(body)
        } else {
            body.to_string()
        };
        return match apeiron::map::hashtrinity::tregex::Regex::new(&body) {
            Ok(re) => re
                .find_iter(hay.as_bytes())
                .into_iter()
                .take(limit)
                .map(|m| (m.start(), m.end()))
                .collect(),
            Err(_) => Vec::new(),
        };
    }
    let needle = if insensitive {
        lean_to_lower(p)
    } else {
        p.to_string()
    };
    hay.match_indices(&needle)
        .take(limit)
        .map(|(i, s)| (i, i + s.len()))
        .collect()
}

/// The secret-bearing tail of a match: after the last `=`, `:`, quote or space, ignoring
/// trailing `=` padding. Used for entropy measurement and redaction.
fn secret_part(span: &str) -> (&str, &str) {
    let trimmed = span.trim_end_matches(['=', '"', '\'']);
    let cut = trimmed
        .rfind(['=', ':', '"', '\'', ' ', '\t'])
        .map_or(0, |i| i + 1);
    let end = trimmed.len();
    (&span[..cut], &span[cut..end])
}

fn decode_jwt_header(span: &str) -> Option<Value> {
    let mut parts = span.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let (h, _) = base64_decode_bounded(header, 4096)?;
    let (p, _) = base64_decode_bounded(payload, 65_536)?;
    let hv: Value = serde_json::from_slice(&h).ok()?;
    let pv: Value = serde_json::from_slice(&p).ok()?;
    if !hv.is_object() || !pv.is_object() {
        return None;
    }
    hv.get("alg")?.as_str()?;
    Some(hv)
}

fn email_ok(span: &str) -> bool {
    const ASSET_TLDS: &[&str] = &[
        "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "map", "woff", "woff2",
        "ttf", "eot", "avif", "mp4",
    ];
    let Some((local, domain)) = span.rsplit_once('@') else {
        return false;
    };
    let tld = domain.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    !local.is_empty() && !local.contains("..") && !ASSET_TLDS.contains(&tld.as_str())
}

fn phone_ok(span: &str) -> bool {
    let digits: Vec<u8> = span.bytes().filter(u8::is_ascii_digit).collect();
    (10..=15).contains(&digits.len()) && digits.iter().any(|&d| d != digits[0])
}

fn passes(v: Validator, span: &str) -> bool {
    match v {
        Validator::None => true,
        Validator::Entropy(min) => shannon_entropy(secret_part(span).1) >= min,
        Validator::JwtSigned => decode_jwt_header(span).is_some_and(|h| {
            h.get("alg")
                .and_then(Value::as_str)
                .is_some_and(|a| !a.eq_ignore_ascii_case("none"))
        }),
        Validator::JwtAlgNone => decode_jwt_header(span).is_some_and(|h| {
            h.get("alg")
                .and_then(Value::as_str)
                .is_some_and(|a| a.eq_ignore_ascii_case("none"))
        }),
        Validator::Email => email_ok(span),
        Validator::Phone => phone_ok(span),
    }
}

fn render(redact: Redact, span: &str) -> String {
    match redact {
        Redact::None => truncate_chars(span, 120),
        Redact::Token => {
            let (prefix, secret) = secret_part(span);
            let shown: String = secret.chars().take(4).collect();
            let hidden = secret.chars().count().saturating_sub(4);
            format!(
                "{}{shown}…[{hidden} more chars redacted]",
                truncate_chars(prefix, 60)
            )
        }
        Redact::Email => match span.rsplit_once('@') {
            Some((local, domain)) => {
                let first: String = local.chars().take(1).collect();
                format!("{first}***@{domain}")
            }
            None => "***".to_string(),
        },
        Redact::Jwt => {
            let alg = decode_jwt_header(span)
                .and_then(|h| h.get("alg").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| "?".to_string());
            format!(
                "eyJ…[JWT alg={alg}, {} chars redacted]",
                span.chars().count()
            )
        }
        Redact::Phone => {
            let total = span.bytes().filter(u8::is_ascii_digit).count();
            let mut seen = 0usize;
            span.chars()
                .map(|c| {
                    if c.is_ascii_digit() {
                        seen += 1;
                        if seen + 2 > total {
                            c
                        } else {
                            '*'
                        }
                    } else {
                        c
                    }
                })
                .collect()
        }
    }
}

const MAX_SPANS_PER_PATTERN: usize = 200;
const MAX_HITS_PER_RECORD: usize = 5;

fn run_patterns(pc: &PatternCheck, body: &str) -> Vec<Hit> {
    let mut evidences: Vec<String> = Vec::new();
    let mut total = 0usize;
    for rule in &pc.rules {
        if !fires(rule, body) {
            continue;
        }
        for pat in &rule.patterns {
            for (s, e) in find_spans(body, pat, MAX_SPANS_PER_PATTERN) {
                let Some(span) = body.get(s..e) else { continue };
                let lower = span.to_ascii_lowercase();
                if pc.deny.iter().any(|d| lower.contains(d.as_str())) {
                    continue;
                }
                if !passes(pc.validator, span) {
                    continue;
                }
                total += 1;
                let ev = render(pc.redact, span);
                if !evidences.contains(&ev) {
                    evidences.push(ev);
                }
            }
        }
    }
    if evidences.is_empty() {
        return Vec::new();
    }
    if pc.aggregate {
        let first = evidences.swap_remove(0);
        let more = total - 1;
        let ev = if more > 0 {
            format!("{first} (+{more} more in this response)")
        } else {
            first
        };
        return vec![Hit::new(ev)];
    }
    evidences
        .into_iter()
        .take(MAX_HITS_PER_RECORD)
        .map(Hit::new)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_order_and_parse() {
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
        for s in Severity::ALL {
            assert_eq!(Severity::parse(s.as_str()), Some(s));
        }
        assert_eq!(Severity::parse("bogus"), None);
    }

    #[test]
    fn find_spans_matches_hit_semantics() {
        assert_eq!(
            find_spans(
                &format!("xx {}{} yy", "AK", "IAABCDEFGHIJKLMNOP"),
                "/AKIA[0-9A-Z]{16}/",
                5
            ),
            vec![(3, 23)]
        );
        assert_eq!(
            find_spans("Hello hello", "(?i)hello", 5),
            vec![(0, 5), (6, 11)]
        );
        assert_eq!(find_spans("abc", "b", 5), vec![(1, 2)]);
        assert!(
            find_spans("abc", "/(/", 5).is_empty(),
            "malformed regex never matches"
        );
        assert!(find_spans("abc", "", 5).is_empty());
    }

    #[test]
    fn secret_part_splits_on_assignment() {
        assert_eq!(
            secret_part("aws_secret_access_key = \"abcd\""),
            ("aws_secret_access_key = \"", "abcd")
        );
        assert_eq!(secret_part("AccountKey=QUJD=="), ("AccountKey=", "QUJD"));
        assert_eq!(secret_part("ghp_abc"), ("", "ghp_abc"));
    }

    #[test]
    fn token_redaction_never_reveals_more_than_four_chars() {
        let r = render(
            Redact::Token,
            &format!("{}{}", "gh", "p_abcdefghijklmnopqrstuvwxyz0123456789"),
        );
        assert!(r.starts_with("ghp_…"), "{r}");
        assert!(!r.contains("abcdef"), "{r}");
        let r = render(
            Redact::Token,
            "aws_secret_access_key = \"wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY\"",
        );
        assert!(r.contains("wJal…") && !r.contains("rXUtn"), "{r}");
    }

    #[test]
    fn email_and_phone_masks() {
        assert_eq!(
            render(Redact::Email, "jane.doe@example.com"),
            "j***@example.com"
        );
        assert_eq!(render(Redact::Phone, "415-555-0132"), "***-***-**32");
        assert!(!email_ok("logo@2x.png"));
        assert!(email_ok("a@b.io"));
        assert!(!phone_ok("000-000-0000"));
        assert!(phone_ok("415-555-0132"));
    }

    #[test]
    fn builtin_pack_loads_with_unique_ids() {
        let rs = RuleSet::builtin().expect("builtin pack");
        assert!(rs.rules.len() >= 50, "{} rules", rs.rules.len());
    }

    #[test]
    fn bad_rule_data_is_rejected() {
        let mk = |extra: &str| {
            format!(
                r#"{{"rules":[{{"id":"X","title":"t","severity":"high","category":"c","reference":"https://e.test","description":"d","remediation":"r",{extra}}}]}}"#
            )
        };
        assert!(RuleSet::from_json(&mk(r#""check":{"kind":"native","name":"nope"}"#)).is_err());
        assert!(RuleSet::from_json(&mk(r#""check":{"kind":"secrule","patterns":[]}"#)).is_err());
        assert!(RuleSet::from_json(&mk(
            r#""requires":["bogus"],"check":{"kind":"native","name":"csp_missing"}"#
        ))
        .is_err());
        assert!(RuleSet::from_json(&mk(r#""check":{"kind":"mystery"}"#)).is_err());
        assert!(
            RuleSet::from_json(&mk(r#""check":{"kind":"native","name":"csp_missing"}"#)).is_ok()
        );
        let dup = r#"{"rules":[]}"#;
        assert!(RuleSet::from_json(dup).is_ok());
    }
}
