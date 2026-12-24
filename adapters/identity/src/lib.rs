//! GoreeCloud Identity access-token checks for the Open Sync gateway.
//!
//! Every call needs two things: a live access token issued for this service,
//! and the secret of a device enrolled for that token's person. Offline checks
//! run first, then the device check, then Identity is asked whether the token
//! is still live. A token that fails here is never sent anywhere. Before any
//! data moves, GoreeShield is asked whether that person agreed to it.
//!
//! `jsonwebtoken` parses tokens and verifies signatures. The claim rules are
//! those of GoreeCloud Identity's service access-token profile.
mod client_key;
mod consent;
mod enrollment;
mod https;
mod keys;
mod operator;
mod sign_in;
mod token;
mod withdrawal;

pub use consent::{Consent, ConsentProvider};
pub use enrollment::{DeviceDigest, DeviceSecret, Enrollment, Enrollments};
pub use https::{ConnectError, HttpsConsent, HttpsIdentity};
pub use operator::OperatorCheck;
pub use sign_in::{random_text, Attempt, Session, SignIn, SignInError};
pub use token::Policy;
pub use withdrawal::{Asking, NoAnswer, ProgramSignIn, WithdrawalProvider, Withdrawals, WAIT_DAYS};

use open_sync_core::auth::{Access, AuthError, Authenticator, Caller};
use open_sync_core::Collection;
use serde_json::Value;
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_TOKEN_BYTES: usize = 8192;

/// A configuration mistake. The text never contains configured values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigError(pub &'static str);
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for ConfigError {}

/// Identity gave no usable answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Outage;

/// What is asked of Identity. Bodies are untrusted JSON.
pub trait IdentityProvider {
    fn fetch_keys(&mut self) -> Result<Vec<u8>, Outage>;
    fn introspect(&mut self, token: &str) -> Result<Vec<u8>, Outage>;
    /// Swaps a caller's token for one that only `audience` accepts.
    fn exchange(&mut self, token: &str, audience: &str, scope: &str) -> Result<Vec<u8>, Outage>;
}

pub trait Clock {
    fn unix_seconds(&self) -> i64;
    /// Never goes backwards; used only for the key cache.
    fn monotonic(&self) -> Duration;
}
pub struct SystemClock(Instant);
impl Default for SystemClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl Clock for SystemClock {
    fn unix_seconds(&self) -> i64 {
        // A clock before 1970 makes every token look issued in the future.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }
    fn monotonic(&self) -> Duration {
        self.0.elapsed()
    }
}

/// What one request presents. Deliberately has no `Debug` or `Clone`.
pub struct Credentials {
    pub access_token: String,
    pub device: String,
    pub device_secret: DeviceSecret,
}

/// Why a call was refused, with a fixed reason that is safe to log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refusal {
    pub error: AuthError,
    pub reason: &'static str,
}
pub(crate) fn rejected(reason: &'static str) -> Refusal {
    Refusal {
        error: AuthError::Rejected,
        reason,
    }
}
pub(crate) fn unavailable(reason: &'static str) -> Refusal {
    Refusal {
        error: AuthError::Unavailable,
        reason,
    }
}

/// Both halves of checking a token. What the caller still has to check goes in
/// between, so that Identity is only asked about tokens that could be accepted.
pub(crate) struct Checks<P: IdentityProvider, C: Clock> {
    provider: P,
    clock: C,
    keys: keys::KeyCache,
}
impl<P: IdentityProvider, C: Clock> Checks<P, C> {
    pub(crate) fn new(provider: P, clock: C) -> Self {
        Self {
            provider,
            clock,
            keys: keys::KeyCache::default(),
        }
    }
    pub(crate) fn offline(
        &mut self,
        rules: &token::Rules,
        raw: &str,
        scope: &str,
    ) -> Result<token::Verified, Refusal> {
        let kid = token::key_id(raw)?;
        let key = self
            .keys
            .get(&kid, &mut self.provider, self.clock.monotonic())?;
        rules.verify(raw, &key, self.clock.unix_seconds(), scope)
    }
    pub(crate) fn online(
        &mut self,
        rules: &token::Rules,
        raw: &str,
        verified: &token::Verified,
        scope: &str,
    ) -> Result<(), Refusal> {
        let answer = self
            .provider
            .introspect(raw)
            .map_err(|Outage| unavailable("introspection"))?;
        let answer: Value =
            serde_json::from_slice(&answer).map_err(|_| unavailable("introspection"))?;
        rules.confirm_live(&answer, verified, scope)
    }
}

pub struct IdentityAuthenticator<P: IdentityProvider, C: Clock = SystemClock> {
    policy: Policy,
    checks: Checks<P, C>,
    consent: Consent,
    enrollments: Enrollments,
    last_refusal: Option<Refusal>,
}
impl<P: IdentityProvider, C: Clock> IdentityAuthenticator<P, C> {
    /// Nobody can call until enrollments are supplied.
    pub fn new(policy: Policy, consent: Consent, provider: P, clock: C) -> Self {
        Self {
            policy,
            checks: Checks::new(provider, clock),
            consent,
            enrollments: Enrollments::default(),
            last_refusal: None,
        }
    }
    /// Replaces the complete set. A device left out can no longer call.
    pub fn replace_enrollments(&mut self, enrollments: Enrollments) {
        self.enrollments = enrollments;
    }
    /// The outcome of the most recent call; `None` when it was accepted.
    pub fn last_refusal(&self) -> Option<Refusal> {
        self.last_refusal
    }

    fn check(&mut self, given: &Credentials, access: Access) -> Result<Caller, Refusal> {
        let scope = self.policy.scope(access);
        let raw = &given.access_token;
        let rules = &self.policy.rules;
        let verified = self.checks.offline(rules, raw, scope)?;
        let account = self
            .enrollments
            .account(&verified.subject, &given.device, &given.device_secret)
            .ok_or(rejected("device"))?;
        self.checks.online(rules, raw, &verified, scope)?;
        Ok(Caller {
            account: account.to_owned(),
            device: given.device.clone(),
        })
    }

    fn check_consent(
        &mut self,
        given: &Credentials,
        access: Access,
        c: &Collection,
    ) -> Result<(), Refusal> {
        let refuse = |error, reason| Refusal { error, reason };
        let unknown = |reason| refuse(AuthError::ConsentUnavailable, reason);
        let consent = &mut self.consent;
        let purpose = consent
            .purpose(&c.app)
            .ok_or(refuse(AuthError::NoConsent, "no_purpose"))?
            .to_owned();
        let (raw, scope) = (&given.access_token, self.policy.scope(access));
        let rules = &self.policy.rules;
        let own = self.checks.offline(rules, raw, scope)?;

        let swapped = self
            .checks
            .provider
            .exchange(raw, &consent.audience, &consent.scope)
            .map_err(|Outage| unknown("exchange"))?;
        let swapped = consent::exchanged(&swapped).ok_or(unknown("exchange"))?;
        // Check it as GoreeShield will, so that a wrong token is never sent.
        let theirs = self
            .checks
            .offline(&consent.rules, &swapped, &consent.scope)
            .map_err(|_| unknown("exchange_mismatch"))?;
        if theirs.subject != own.subject || theirs.scopes != 1 || theirs.expires > own.expires {
            return Err(unknown("exchange_mismatch"));
        }
        let answer = consent
            .provider
            .ask(&swapped, &purpose)
            .map_err(|Outage| unknown("consent"))?;
        if !consent::allowed(&answer).ok_or(unknown("consent"))? {
            return Err(refuse(AuthError::NoConsent, "no_consent"));
        }
        // Ending the person's own token does not end the exchanged one.
        self.checks.online(rules, raw, &own, scope)
    }
}
impl<P: IdentityProvider, C: Clock> Authenticator for IdentityAuthenticator<P, C> {
    type Credentials = Credentials;
    fn authenticate(&mut self, given: &Credentials, access: Access) -> Result<Caller, AuthError> {
        let result = self.check(given, access);
        self.last_refusal = result.as_ref().err().copied();
        result.map_err(|r| r.error)
    }
    fn consent(
        &mut self,
        given: &Credentials,
        access: Access,
        c: &Collection,
    ) -> Result<(), AuthError> {
        let result = self.check_consent(given, access, c);
        self.last_refusal = result.err();
        result.map_err(|r| r.error)
    }
}
