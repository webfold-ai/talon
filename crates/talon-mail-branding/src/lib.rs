//! talon-mail-branding: server-side signatures, disclaimers and external-sender
//! banners, rendered into MIME before the MTA signs the message.
//!
//! The entry point is [`render::render`]: one raw MIME message, one tenant
//! rule set, one attribute map and one authentication verdict in; one
//! branded message and a record of what was done to it out.

pub mod render;
pub mod rules;
pub mod verdict;

pub use render::{render, Direction, Note, RenderOptions, Rendered};
pub use rules::{
    AttributeMatch, Attributes, BannerRule, BrandingError, DisclaimerRule, MatchContext, RuleSet,
    SignatureRule, Template, TemplateImage, BASE_ATTRIBUTES, RULE_SET_VERSION,
};
pub use verdict::{AuthResult, AuthVerdict};
