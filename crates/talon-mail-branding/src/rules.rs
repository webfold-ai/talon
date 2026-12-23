//! The tenant rule set: a versioned document, its templates and its rules.
//!
//! One document per tenant is the whole policy surface: signature rules,
//! banner rules, disclaimer rules and the templates they render. Every
//! placeholder is checked against a strict allow list before it is expanded,
//! so a template cannot reach an attribute the tenant was not given.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::verdict::AuthVerdict;

/// The document version this crate understands.
pub const RULE_SET_VERSION: u32 = 1;

/// Attributes every tenant may use, whatever its rule set declares.
pub const BASE_ATTRIBUTES: &[&str] = &[
    "name",
    "title",
    "phone",
    "office",
    "company",
    "email",
    "department",
    "group",
    "tenant",
];

/// What can go wrong while loading, validating or rendering a rule set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrandingError {
    /// The message is not parseable MIME.
    Parse(String),
    /// A template names a placeholder that is not on the allow list.
    UnknownAttribute(String),
    /// The rule set is invalid (version, duplicate id, a rule without a template).
    BadRules(String),
    /// A rule names a template that does not exist.
    TemplateMissing(String),
    /// A file could not be read or written by the CLI.
    Io(String),
}

impl fmt::Display for BrandingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(reason) => write!(f, "message parse error: {reason}"),
            Self::UnknownAttribute(name) => write!(f, "placeholder {{{{{name}}}}} is not allowed"),
            Self::BadRules(reason) => write!(f, "rule set error: {reason}"),
            Self::TemplateMissing(id) => write!(f, "template {id} does not exist"),
            Self::Io(reason) => write!(f, "io error: {reason}"),
        }
    }
}

impl std::error::Error for BrandingError {}

/// Signature attributes for one sender, keyed by placeholder name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Attributes(pub BTreeMap<String, String>);

impl Attributes {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.insert(name.into(), value.into());
    }
}

/// An image the template's HTML references as `cid:<cid>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TemplateImage {
    pub content_type: String,
    pub cid: String,
    /// The image bytes, base64 encoded in the rule document.
    #[serde(default)]
    pub data_base64: String,
}

/// A text and HTML template pair, with its optional inline images.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Template {
    pub id: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub html: String,
    #[serde(default)]
    pub images: Vec<TemplateImage>,
}

/// One signature rule: when it matches, its template is appended.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignatureRule {
    pub id: String,
    pub template: String,
    /// Higher wins; ties go to the rule declared later.
    #[serde(default)]
    pub priority: i32,
    /// Match when the sender's group (or department) attribute equals this.
    #[serde(default)]
    pub sender_group: Option<String>,
    /// Match one attribute exactly.
    #[serde(default)]
    pub attribute: Option<AttributeMatch>,
    /// Match when any keyword appears (case-insensitive) in the subject.
    #[serde(default)]
    pub subject_keywords: Vec<String>,
    /// Match when any keyword appears (case-insensitive) in the text body.
    #[serde(default)]
    pub body_keywords: Vec<String>,
    /// Campaign window, `YYYY-MM-DD`, inclusive.
    #[serde(default)]
    pub active_from: Option<String>,
    #[serde(default)]
    pub active_until: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AttributeMatch {
    pub name: String,
    pub value: String,
}

/// What a signature rule is matched against.
pub struct MatchContext<'a> {
    pub attributes: &'a Attributes,
    pub subject: &'a str,
    pub body_text: &'a str,
    /// The message date in unix seconds, or 0 when the message carries none.
    /// Kept for context; campaign windows are judged against `now`, because a
    /// sender controls the Date header.
    pub message_time: i64,
    /// The rendering time in unix seconds.
    pub now: i64,
}

impl SignatureRule {
    pub fn matches(&self, ctx: &MatchContext<'_>) -> bool {
        if let Some(group) = &self.sender_group {
            let actual = ctx
                .attributes
                .get("group")
                .or_else(|| ctx.attributes.get("department"))
                .unwrap_or_default();
            if !actual.eq_ignore_ascii_case(group) {
                return false;
            }
        }
        if let Some(attribute) = &self.attribute {
            let actual = ctx.attributes.get(&attribute.name).unwrap_or_default();
            if !actual.eq_ignore_ascii_case(&attribute.value) {
                return false;
            }
        }
        if !self.subject_keywords.is_empty() {
            let subject = ctx.subject.to_lowercase();
            if !self
                .subject_keywords
                .iter()
                .any(|keyword| subject.contains(&keyword.to_lowercase()))
            {
                return false;
            }
        }
        if !self.body_keywords.is_empty() {
            let body = ctx.body_text.to_lowercase();
            if !self
                .body_keywords
                .iter()
                .any(|keyword| body.contains(&keyword.to_lowercase()))
            {
                return false;
            }
        }
        if self.active_from.is_some() || self.active_until.is_some() {
            let when = ctx.now;
            if let Some(from) = self.active_from.as_deref().and_then(parse_date) {
                if when < from {
                    return false;
                }
            }
            if let Some(until) = self.active_until.as_deref().and_then(parse_date) {
                // The window is inclusive of the whole end day.
                if when >= until + 86_400 {
                    return false;
                }
            }
        }
        true
    }
}

/// One external-sender banner rule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BannerRule {
    pub id: String,
    pub template: String,
    #[serde(default)]
    pub priority: i32,
    /// Only for senders outside the tenant's domains (the default posture).
    #[serde(default = "default_true")]
    pub external_only: bool,
    /// Show when the authentication verdict is not authenticated.
    #[serde(default)]
    pub on_auth_failure: bool,
    /// Show whatever the verdict.
    #[serde(default)]
    pub always: bool,
    /// Sender addresses or domains that never get the banner.
    #[serde(default)]
    pub allow_senders: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl BannerRule {
    pub fn applies(&self, external: bool, verdict: &AuthVerdict, from: &str) -> bool {
        if self.external_only && !external {
            return false;
        }
        let from = from.to_lowercase();
        let from_domain = from.rsplit_once('@').map(|(_, d)| d).unwrap_or(&from);
        if self.allow_senders.iter().any(|allowed| {
            let allowed = allowed.to_lowercase();
            allowed == from || allowed == from_domain
        }) {
            return false;
        }
        if self.always {
            return true;
        }
        self.on_auth_failure && !verdict.is_authenticated()
    }
}

/// One disclaimer rule, selected by region or as the tenant default.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DisclaimerRule {
    pub id: String,
    pub template: String,
    /// Match the render region (for example `AU`, `EU`, `US`).
    #[serde(default)]
    pub region: Option<String>,
    /// The fallback when no region matches.
    #[serde(default)]
    pub tenant_default: bool,
}

/// The versioned per-tenant document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSet {
    pub version: u32,
    pub tenant: String,
    /// The tenant's own mail domains: a sender outside them is external.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Extra placeholders this tenant may use, on top of [`BASE_ATTRIBUTES`].
    #[serde(default)]
    pub attributes: Vec<String>,
    #[serde(default)]
    pub templates: Vec<Template>,
    #[serde(default)]
    pub signatures: Vec<SignatureRule>,
    #[serde(default)]
    pub banners: Vec<BannerRule>,
    #[serde(default)]
    pub disclaimers: Vec<DisclaimerRule>,
}

/// The rules that matched one message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    pub signature: Option<String>,
    pub banner: Option<String>,
    pub disclaimer: Option<String>,
}

impl RuleSet {
    pub fn from_json(raw: &[u8]) -> Result<Self, BrandingError> {
        let rules: Self =
            serde_json::from_slice(raw).map_err(|err| BrandingError::BadRules(err.to_string()))?;
        rules.validate()?;
        Ok(rules)
    }

    pub fn validate(&self) -> Result<(), BrandingError> {
        if self.version != RULE_SET_VERSION {
            return Err(BrandingError::BadRules(format!(
                "version {} is not {RULE_SET_VERSION}",
                self.version
            )));
        }
        if self.tenant.trim().is_empty() {
            return Err(BrandingError::BadRules("tenant is empty".into()));
        }
        let mut seen = BTreeSet::new();
        for template in &self.templates {
            if !seen.insert(template.id.as_str()) {
                return Err(BrandingError::BadRules(format!(
                    "duplicate template id {}",
                    template.id
                )));
            }
        }
        let check = |id: &str, template: &str| {
            if seen.contains(template) {
                Ok(())
            } else {
                Err(BrandingError::TemplateMissing(format!(
                    "{id} -> {template}"
                )))
            }
        };
        for rule in &self.signatures {
            check(&rule.id, &rule.template)?;
        }
        for rule in &self.banners {
            check(&rule.id, &rule.template)?;
        }
        for rule in &self.disclaimers {
            check(&rule.id, &rule.template)?;
        }
        Ok(())
    }

    pub fn template(&self, id: &str) -> Result<&Template, BrandingError> {
        self.templates
            .iter()
            .find(|template| template.id == id)
            .ok_or_else(|| BrandingError::TemplateMissing(id.to_string()))
    }

    /// The allowed placeholder names: the base list plus the tenant's extras.
    pub fn allowed_attributes(&self) -> BTreeSet<&str> {
        let mut allowed: BTreeSet<&str> = BASE_ATTRIBUTES.iter().copied().collect();
        allowed.extend(self.attributes.iter().map(String::as_str));
        allowed
    }

    /// Expand `{{attribute}}` placeholders, refusing every name off the list.
    pub fn expand(&self, template: &str, attributes: &Attributes) -> Result<String, BrandingError> {
        let allowed = self.allowed_attributes();
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else {
                // An unclosed placeholder is literal text.
                out.push_str(&rest[start..]);
                return Ok(out);
            };
            let name = after[..end].trim();
            if !allowed.contains(name) {
                return Err(BrandingError::UnknownAttribute(name.to_string()));
            }
            out.push_str(attributes.get(name).unwrap_or_default());
            rest = &after[end + 2..];
        }
        out.push_str(rest);
        Ok(out)
    }

    /// The highest-priority matching signature rule.
    pub fn select_signature(&self, ctx: &MatchContext<'_>) -> Option<&SignatureRule> {
        self.signatures
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.matches(ctx))
            .max_by_key(|(index, rule)| (rule.priority, *index))
            .map(|(_, rule)| rule)
    }

    /// The highest-priority banner rule that applies.
    pub fn select_banner(
        &self,
        external: bool,
        verdict: &AuthVerdict,
        from: &str,
    ) -> Option<&BannerRule> {
        self.banners
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.applies(external, verdict, from))
            .max_by_key(|(index, rule)| (rule.priority, *index))
            .map(|(_, rule)| rule)
    }

    /// The region-specific disclaimer, else the tenant default.
    pub fn select_disclaimer(&self, region: Option<&str>) -> Option<&DisclaimerRule> {
        if let Some(region) = region {
            if let Some(rule) = self.disclaimers.iter().find(|rule| {
                rule.region
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case(region))
            }) {
                return Some(rule);
            }
        }
        self.disclaimers.iter().find(|rule| rule.tenant_default)
    }

    /// Is `from` outside every domain of the tenant?
    pub fn is_external(&self, from: &str) -> bool {
        let Some((_, domain)) = from.rsplit_once('@') else {
            return true;
        };
        !self
            .domains
            .iter()
            .any(|own| own.eq_ignore_ascii_case(domain))
    }
}

/// Parse `YYYY-MM-DD` (UTC midnight) into unix seconds.
pub fn parse_date(value: &str) -> Option<i64> {
    let value = value.trim();
    let mut parts = value.splitn(3, '-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.get(..2)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

/// Howard Hinnant's days-from-civil, the days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> RuleSet {
        RuleSet {
            version: 1,
            tenant: "acme".into(),
            domains: vec!["acme.example".into()],
            attributes: vec!["pronouns".into()],
            templates: vec![Template {
                id: "sig".into(),
                text: "{{name}} ({{pronouns}})".into(),
                html: "<b>{{name}}</b>".into(),
                images: vec![],
            }],
            signatures: vec![SignatureRule {
                id: "all".into(),
                template: "sig".into(),
                ..Default::default()
            }],
            banners: vec![],
            disclaimers: vec![],
        }
    }

    #[test]
    fn expands_allowed_attributes() {
        let mut attributes = Attributes::default();
        attributes.insert("name", "Ada");
        attributes.insert("pronouns", "she/her");
        let rules = rules();
        assert_eq!(
            rules
                .expand("{{name}} ({{ pronouns }})", &attributes)
                .unwrap(),
            "Ada (she/her)"
        );
    }

    #[test]
    fn refuses_unknown_attribute() {
        let rules = rules();
        let err = rules
            .expand("{{secret}}", &Attributes::default())
            .unwrap_err();
        assert_eq!(err, BrandingError::UnknownAttribute("secret".into()));
    }

    #[test]
    fn missing_value_is_empty() {
        let rules = rules();
        assert_eq!(
            rules.expand("[{{title}}]", &Attributes::default()).unwrap(),
            "[]"
        );
    }

    #[test]
    fn parses_dates() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2024-01-01"), Some(1_704_067_200));
        assert_eq!(parse_date("not-a-date"), None);
    }

    #[test]
    fn external_against_tenant_domains() {
        let rules = rules();
        assert!(!rules.is_external("a@acme.example"));
        assert!(rules.is_external("a@elsewhere.example"));
    }
}
