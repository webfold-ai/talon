//! The authentication verdict a banner rule reads.
//!
//! These are the SPF, DKIM and DMARC results the MTA already computes with
//! mail-auth; Talon Mail does not re-evaluate them on this path.

use serde::{Deserialize, Serialize};

/// One authentication result, in the RFC 8601 vocabulary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthResult {
    /// The mechanism was not evaluated.
    #[default]
    None,
    Pass,
    Fail,
    SoftFail,
    Neutral,
    TempError,
    PermError,
}

/// The verdict for one message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthVerdict {
    #[serde(default)]
    pub spf: AuthResult,
    #[serde(default)]
    pub dkim: AuthResult,
    #[serde(default)]
    pub dmarc: AuthResult,
}

impl AuthVerdict {
    /// DMARC passes, or both SPF and DKIM pass. This is the threshold a
    /// banner rule's `on_auth_failure` is compared against.
    pub fn is_authenticated(&self) -> bool {
        self.dmarc == AuthResult::Pass
            || (self.spf == AuthResult::Pass && self.dkim == AuthResult::Pass)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmarc_pass_is_authenticated() {
        let verdict = AuthVerdict {
            dmarc: AuthResult::Pass,
            ..Default::default()
        };
        assert!(verdict.is_authenticated());
    }

    #[test]
    fn spf_and_dkim_pass_is_authenticated() {
        let verdict = AuthVerdict {
            spf: AuthResult::Pass,
            dkim: AuthResult::Pass,
            dmarc: AuthResult::None,
        };
        assert!(verdict.is_authenticated());
    }

    #[test]
    fn one_pass_is_not() {
        let verdict = AuthVerdict {
            spf: AuthResult::Pass,
            dkim: AuthResult::Fail,
            dmarc: AuthResult::Fail,
        };
        assert!(!verdict.is_authenticated());
    }
}
