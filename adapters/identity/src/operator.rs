//! Who may approve and remove devices.
//!
//! An operator is a person whom the owner named, who signed in moments ago
//! through an app for operators. A device's own sign-in is never enough.
use crate::token::Rules;
use crate::{rejected, Checks, Clock, ConfigError, IdentityProvider, Refusal, SystemClock};
use std::collections::BTreeSet;

/// A stolen token is worth little when the sign-in behind it must be this new.
const MAX_SIGN_IN_AGE_SECONDS: i64 = 300;
const CLOCK_TOLERANCE_SECONDS: i64 = 5;

pub struct OperatorCheck<P: IdentityProvider, C: Clock = SystemClock> {
    rules: Rules,
    scope: String,
    people: BTreeSet<String>,
    checks: Checks<P, C>,
}
impl<P: IdentityProvider, C: Clock> OperatorCheck<P, C> {
    /// `people` are Identity subjects, never names or email addresses.
    pub fn new(
        issuer: &str,
        audience: &str,
        scope: &str,
        clients: &[&str],
        people: &[&str],
        provider: P,
        clock: C,
    ) -> Result<Self, ConfigError> {
        let rules = Rules::new(issuer, audience, &[scope], clients)?;
        if people.is_empty() || people.iter().any(|p| p.trim().is_empty()) {
            return Err(ConfigError("at least one named operator is required"));
        }
        Ok(Self {
            rules,
            scope: scope.into(),
            people: people.iter().map(|p| (*p).into()).collect(),
            checks: Checks::new(provider, clock),
        })
    }
    /// The operator's Identity subject.
    pub fn check(&mut self, token: &str) -> Result<String, Refusal> {
        let verified = self.checks.offline(&self.rules, token, &self.scope)?;
        let age = self
            .checks
            .clock
            .unix_seconds()
            .saturating_sub(verified.signed_in);
        if !(-CLOCK_TOLERANCE_SECONDS..=MAX_SIGN_IN_AGE_SECONDS).contains(&age) {
            return Err(rejected("sign_in_age"));
        }
        if !self.people.contains(&verified.subject) {
            return Err(rejected("operator"));
        }
        self.checks
            .online(&self.rules, token, &verified, &self.scope)?;
        Ok(verified.subject)
    }
}
