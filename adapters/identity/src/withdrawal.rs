//! Since when a person has withdrawn consent, so that their data can be deleted.
//!
//! Nobody is signed in then, so a program asks as itself. It has a client and a
//! key of its own that open nothing else: the service that serves devices can
//! never act for itself. GoreeShield answers with one date or none, and only a
//! date is a reason to delete anything.
use crate::consent::{blank, single_token};
use crate::token::Rules;
use crate::{Checks, Clock, ConfigError, IdentityProvider, Outage};
use serde_json::Value;
use std::collections::BTreeMap;

/// Decided by the founder on December 24, 2026.
pub const WAIT_DAYS: i64 = 30;
const WAIT_SECONDS: i64 = WAIT_DAYS * 24 * 60 * 60;
/// January 1, 2026, before GoreeShield kept any choice. Anything earlier is a
/// mistake, such as a missing date read as zero.
const EARLIEST: i64 = 1_767_225_600;
const CLOCK_TOLERANCE_SECONDS: i64 = 5;

/// Signs this program in to Identity as itself.
pub trait ProgramSignIn {
    fn own_token(&mut self, scope: &str) -> Result<Vec<u8>, Outage>;
}
/// The one question asked of GoreeShield. The body is untrusted JSON.
pub trait WithdrawalProvider {
    fn since(&mut self, token: &str, purpose: &str, person: &str) -> Result<Vec<u8>, Outage>;
}

/// Why there is no answer. A fixed text that is safe to log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoAnswer(pub &'static str);

/// What to ask, and as whom.
pub struct Asking {
    rules: Rules,
    scope: String,
    purposes: BTreeMap<String, String>,
    shield: Box<dyn WithdrawalProvider + Send>,
}
impl Asking {
    /// `client` is the program's own, and is allowed nothing but `scope` at
    /// `audience`. `purposes` names GoreeShield's purpose for each app.
    pub fn new(
        issuer: &str,
        audience: &str,
        scope: &str,
        client: &str,
        purposes: BTreeMap<String, String>,
        shield: Box<dyn WithdrawalProvider + Send>,
    ) -> Result<Self, ConfigError> {
        let rules = Rules::program(issuer, audience, scope, client)?;
        if client.ends_with("-api") {
            return Err(ConfigError("a receiving service cannot ask for itself"));
        }
        if purposes.is_empty() || purposes.iter().any(|(a, p)| blank(a) || blank(p)) {
            return Err(ConfigError("each app needs a named purpose"));
        }
        Ok(Self {
            rules,
            scope: scope.into(),
            purposes,
            shield,
        })
    }
}

pub struct Withdrawals<P: IdentityProvider + ProgramSignIn, C: Clock> {
    checks: Checks<P, C>,
    asking: Asking,
}
impl<P: IdentityProvider + ProgramSignIn, C: Clock> Withdrawals<P, C> {
    pub fn new(asking: Asking, provider: P, clock: C) -> Self {
        Self {
            checks: Checks::new(provider, clock),
            asking,
        }
    }
    /// The apps whose data can be asked about.
    pub fn apps(&self) -> impl Iterator<Item = &str> {
        self.asking.purposes.keys().map(String::as_str)
    }

    /// Whether this person withdrew consent for this app at least
    /// [`WAIT_DAYS`] ago and has not agreed since. An error never means yes.
    pub fn due(&mut self, app: &str, person: &str) -> Result<bool, NoAnswer> {
        let asking = &mut self.asking;
        let purpose = asking.purposes.get(app).ok_or(NoAnswer("no_purpose"))?;
        let answer = self
            .checks
            .provider
            .own_token(&asking.scope)
            .map_err(|Outage| NoAnswer("program_sign_in"))?;
        let token = single_token(&answer).ok_or(NoAnswer("program_sign_in"))?;
        // Check it as GoreeShield will, so that a wrong token is never sent.
        // It also proves that this clock and Identity's agree.
        let own = self
            .checks
            .offline(&asking.rules, &token, &asking.scope)
            .map_err(|_| NoAnswer("program_token"))?;
        if own.scopes != 1 {
            return Err(NoAnswer("program_token"));
        }
        let answer = asking
            .shield
            .since(&token, purpose, person)
            .map_err(|Outage| NoAnswer("withdrawals"))?;
        let now = self.checks.clock.unix_seconds();
        match withdrawn_at(&answer).ok_or(NoAnswer("withdrawals"))? {
            None => Ok(false),
            Some(at) if at < EARLIEST || at > now.saturating_add(CLOCK_TOLERANCE_SECONDS) => {
                Err(NoAnswer("impossible_date"))
            }
            Some(at) => Ok(now - at >= WAIT_SECONDS),
        }
    }
}

/// Exactly `{"withdrawn_at": null}` or `{"withdrawn_at": <Unix seconds>}`.
fn withdrawn_at(answer: &[u8]) -> Option<Option<i64>> {
    let answer: Value = serde_json::from_slice(answer).ok()?;
    let fields = answer.as_object().filter(|f| f.len() == 1)?;
    match fields.get("withdrawn_at")? {
        Value::Null => Some(None),
        date => date.as_i64().map(Some),
    }
}
