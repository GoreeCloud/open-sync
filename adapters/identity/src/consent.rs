//! Whether the person behind a call agreed that an app's data is synchronized.
//!
//! GoreeShield keeps that choice. Open Sync asks it on the person's behalf with
//! a token that Identity exchanges for the person's own, following Identity's
//! profile for calling another service. Nothing is kept: the next call asks
//! again, so a withdrawal counts at once.
use crate::token::Rules;
use crate::{ConfigError, Outage, Policy};
use serde_json::Value;
use std::collections::BTreeMap;

const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The one question asked of GoreeShield. The body is untrusted JSON.
pub trait ConsentProvider {
    fn ask(&mut self, token: &str, purpose: &str) -> Result<Vec<u8>, Outage>;
}

/// What to ask, and whom.
pub struct Consent {
    /// How GoreeShield will check the exchanged token.
    pub(crate) rules: Rules,
    pub(crate) audience: String,
    pub(crate) scope: String,
    purposes: BTreeMap<String, String>,
    pub(crate) provider: Box<dyn ConsentProvider + Send>,
}
impl Consent {
    /// `purposes` names GoreeShield's purpose for each app. Data of an app that
    /// is not in it is never synchronized.
    pub fn new(
        policy: &Policy,
        audience: &str,
        scope: &str,
        purposes: BTreeMap<String, String>,
        provider: Box<dyn ConsentProvider + Send>,
    ) -> Result<Self, ConfigError> {
        let us = &policy.rules;
        let rules = Rules::new(&us.issuer, audience, &[scope], &[&us.audience])?;
        if audience == us.audience {
            return Err(ConfigError("consent must be asked of another service"));
        }
        if !scope.ends_with(".read") {
            return Err(ConfigError("only a read scope may be forwarded"));
        }
        if purposes.is_empty()
            || purposes
                .iter()
                .any(|(a, p)| [a, p].iter().any(|t| blank(t)))
        {
            return Err(ConfigError("each app needs a named purpose"));
        }
        Ok(Self {
            rules,
            audience: audience.into(),
            scope: scope.into(),
            purposes,
            provider,
        })
    }
    pub(crate) fn purpose(&self, app: &str) -> Option<&str> {
        self.purposes.get(app).map(String::as_str)
    }
}
pub(crate) fn blank(text: &str) -> bool {
    text.trim().is_empty()
}

/// The new access token of an exchange, if the answer holds that and no other.
pub(crate) fn exchanged(answer: &[u8]) -> Option<String> {
    let token = single_token(answer)?;
    let answer: Value = serde_json::from_slice(answer).ok()?;
    (answer.get("issued_token_type")?.as_str()? == ACCESS_TOKEN).then_some(token)
}
/// One bearer token to use now, without any that would last longer.
pub(crate) fn single_token(answer: &[u8]) -> Option<String> {
    let answer: Value = serde_json::from_slice(answer).ok()?;
    let text = |name| answer.get(name).and_then(Value::as_str);
    let only = ["refresh_token", "id_token"]
        .iter()
        .all(|other| answer.get(*other).is_none());
    let bearer = text("token_type").is_some_and(|t| t.eq_ignore_ascii_case("Bearer"));
    (only && bearer)
        .then(|| text("access_token").map(str::to_owned))
        .flatten()
}

/// Exactly `{"allowed": true}` or `{"allowed": false}`.
pub(crate) fn allowed(answer: &[u8]) -> Option<bool> {
    let answer: Value = serde_json::from_slice(answer).ok()?;
    let fields = answer.as_object().filter(|f| f.len() == 1)?;
    fields.get("allowed")?.as_bool()
}
