//! Claim rules of the GoreeCloud Identity service access-token profile.
use crate::{rejected, ConfigError, Refusal, MAX_TOKEN_BYTES};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use open_sync_core::auth::{Access, AuthError};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

const TOKEN_TYPE: &str = "at+jwt";
const MAX_LIFETIME_SECONDS: i64 = 300;
const CLOCK_TOLERANCE_SECONDS: i64 = 5;

/// Whose tokens a service accepts, and for whom. Nothing here is ever read
/// from a token.
pub(crate) struct Rules {
    pub(crate) issuer: String,
    pub(crate) audience: String,
    clients: BTreeSet<String>,
    /// People sign in to these clients. Otherwise they are programs that act
    /// for themselves. One client is never both.
    people: bool,
}
/// What devices need to read and write.
pub struct Policy {
    pub(crate) rules: Rules,
    read_scope: String,
    write_scope: String,
}
pub(crate) struct Verified {
    pub subject: String,
    /// When the person last signed in, not when the token was issued. 0 for a
    /// program.
    pub signed_in: i64,
    pub expires: i64,
    pub scopes: usize,
    client: String,
    token_id: String,
}

impl Policy {
    /// `person_clients` lists the applications people sign in to. Service
    /// accounts and intermediaries are not supported.
    pub fn new(
        issuer: &str,
        audience: &str,
        read_scope: &str,
        write_scope: &str,
        person_clients: &[&str],
    ) -> Result<Self, ConfigError> {
        let rules = Rules::new(issuer, audience, &[read_scope, write_scope], person_clients)?;
        if read_scope == write_scope {
            return Err(ConfigError("read and write need different scopes"));
        }
        Ok(Self {
            rules,
            read_scope: read_scope.into(),
            write_scope: write_scope.into(),
        })
    }
    pub(crate) fn scope(&self, access: Access) -> &str {
        match access {
            Access::Read => &self.read_scope,
            Access::Write => &self.write_scope,
        }
    }
}

impl Rules {
    pub(crate) fn new(
        issuer: &str,
        audience: &str,
        scopes: &[&str],
        person_clients: &[&str],
    ) -> Result<Self, ConfigError> {
        check_issuer(issuer)?;
        let service = audience
            .strip_suffix("-api")
            .filter(|s| (2..=32).contains(&s.len()) && word(s))
            .ok_or(ConfigError("audience must be <service>-api"))?;
        for scope in scopes {
            let parts: Vec<_> = scope.split('.').collect();
            if parts.len() != 3 || parts[0] != service || !parts.iter().all(|p| word(p)) {
                return Err(ConfigError("scope must be <service>.<resource>.<action>"));
            }
        }
        if person_clients.is_empty() || person_clients.iter().any(|c| c.trim().is_empty()) {
            return Err(ConfigError("at least one named client is required"));
        }
        Ok(Self {
            issuer: issuer.into(),
            audience: audience.into(),
            clients: person_clients.iter().map(|c| (*c).into()).collect(),
            people: true,
        })
    }
    /// For the token of one program that acts for itself.
    pub(crate) fn program(
        issuer: &str,
        audience: &str,
        scope: &str,
        client: &str,
    ) -> Result<Self, ConfigError> {
        let rules = Self::new(issuer, audience, &[scope], &[client])?;
        Ok(Self {
            people: false,
            ..rules
        })
    }

    pub(crate) fn verify(
        &self,
        raw: &str,
        key: &DecodingKey,
        now: i64,
        scope: &str,
    ) -> Result<Verified, Refusal> {
        // The library checks the signature and algorithm. Every claim is
        // checked below, where the rules are stricter and the clock is ours.
        let mut signature_only = Validation::new(Algorithm::RS256);
        signature_only.required_spec_claims.clear();
        signature_only.validate_exp = false;
        signature_only.validate_aud = false;
        let claims = decode::<Map<String, Value>>(raw, key, &signature_only)
            .map_err(|_| rejected("signature"))?
            .claims;

        if text(&claims, "iss") != Some(&self.issuer) {
            return Err(rejected("issuer"));
        }
        let audience = match claims.get("aud") {
            Some(Value::Array(list)) if list.len() == 1 => list[0].as_str(),
            Some(Value::String(one)) => Some(one.as_str()),
            _ => None,
        };
        if audience != Some(&self.audience) {
            return Err(rejected("audience"));
        }
        let integer = |name| claims.get(name).and_then(Value::as_i64);
        let (Some(issued), Some(expires)) = (integer("iat"), integer("exp")) else {
            return Err(rejected("times"));
        };
        if !(0..=MAX_LIFETIME_SECONDS).contains(&expires.saturating_sub(issued)) {
            return Err(rejected("lifetime"));
        }
        if expires <= now.saturating_sub(CLOCK_TOLERANCE_SECONDS) {
            return Err(rejected("expired"));
        }
        let latest = now.saturating_add(CLOCK_TOLERANCE_SECONDS);
        if issued > latest
            || (claims.contains_key("nbf") && integer("nbf").is_none_or(|n| n > latest))
        {
            return Err(rejected("not_yet_valid"));
        }
        let required = |name| text(&claims, name).ok_or(rejected("claims"));
        let subject = required("sub")?;
        let token_id = required("jti")?;
        let client = required("client_id")?;
        let granted = required("scope")?;
        // Sender-bound and delegated tokens need checks the profile lacks.
        if ["cnf", "act", "may_act"]
            .iter()
            .any(|c| claims.contains_key(*c))
        {
            return Err(rejected("bound_or_delegated"));
        }
        if required("azp")? != client {
            return Err(rejected("client_mismatch"));
        }
        if !self.clients.contains(client) {
            return Err(rejected("unregistered_client"));
        }
        // Only a person's sign-in has an authentication time.
        let signed_in = match (self.people, claims.get("auth_time")) {
            (true, Some(time)) => time.as_i64().ok_or(rejected("caller_type"))?,
            (false, None) => 0,
            _ => return Err(rejected("caller_type")),
        };
        require_scope(Some(granted), scope)?;
        Ok(Verified {
            subject: subject.into(),
            signed_in,
            expires,
            scopes: granted.split(' ').count(),
            client: client.into(),
            token_id: token_id.into(),
        })
    }

    /// Identity must describe the same token, still active and still allowed.
    pub(crate) fn confirm_live(
        &self,
        answer: &Value,
        token: &Verified,
        scope: &str,
    ) -> Result<(), Refusal> {
        if answer.get("active") != Some(&Value::Bool(true)) {
            return Err(rejected("inactive"));
        }
        let same =
            |name: &str, expected: &str| answer.get(name).and_then(Value::as_str) == Some(expected);
        if !(same("iss", &self.issuer)
            && same("sub", &token.subject)
            && same("client_id", &token.client)
            && same("jti", &token.token_id))
        {
            return Err(rejected("introspection_mismatch"));
        }
        require_scope(answer.get("scope").and_then(Value::as_str), scope)
    }
}

/// Checks everything that needs no key and returns which key to use.
pub(crate) fn key_id(raw: &str) -> Result<String, Refusal> {
    if raw.is_empty() || raw.len() > MAX_TOKEN_BYTES {
        return Err(rejected("size"));
    }
    let header = decode_header(raw).map_err(|_| rejected("header"))?;
    if header.alg != Algorithm::RS256 {
        return Err(rejected("algorithm"));
    }
    if header.typ.as_deref() != Some(TOKEN_TYPE) {
        return Err(rejected("type"));
    }
    if header.crit.is_some() {
        return Err(rejected("critical_header"));
    }
    header
        .kid
        .filter(|k| !k.is_empty())
        .ok_or(rejected("key_id"))
}

pub(crate) fn check_issuer(issuer: &str) -> Result<(), ConfigError> {
    let rest = issuer
        .strip_prefix("https://")
        .ok_or(ConfigError("issuer must use https"))?;
    let plain = rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._:/".contains(&b));
    if !plain
        || rest.starts_with([':', '/'])
        || rest.split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(ConfigError("issuer must be a plain URL with no final /"));
    }
    Ok(())
}
fn word(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}
fn text<'a>(claims: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}
fn require_scope(granted: Option<&str>, needed: &str) -> Result<(), Refusal> {
    if granted.is_some_and(|g| g.split(' ').any(|s| s == needed)) {
        return Ok(());
    }
    Err(Refusal {
        error: AuthError::InsufficientScope,
        reason: "scope",
    })
}
