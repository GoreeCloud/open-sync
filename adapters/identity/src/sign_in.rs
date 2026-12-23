//! Signing a person in through their own browser (RFC 8252, with PKCE).
//!
//! The browser goes to Identity and comes back to a page on this machine with
//! a code. Only this process can turn the code into a token, and only once.
//! The person's password never comes here.
use crate::https::{agent, body, discover, endpoint};
use crate::{ConfigError, ConnectError, Outage};
use aws_lc_rs::{digest, rand};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::Value;
use std::path::Path;
use ureq::Agent;

/// Why no token was given.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignInError {
    /// Identity did not accept this sign-in.
    Refused,
    Unavailable,
}

/// One app that people sign in to, with no secret of its own.
pub struct SignIn {
    agent: Agent,
    authorization_url: String,
    token_url: String,
    revocation_url: String,
    client: String,
    redirect: String,
    scope: String,
}
/// One attempt. Deliberately has no `Debug` or `Clone`.
pub struct Attempt {
    /// Where the browser goes.
    pub address: String,
    /// What it must bring back.
    pub state: String,
    verifier: String,
}
/// What Identity gave for one sign-in. Deliberately has no `Debug` or `Clone`.
pub struct Session {
    pub access_token: String,
    refresh_token: Option<String>,
}

impl SignIn {
    /// `port` is on this machine only. Identity must know exactly
    /// `http://127.0.0.1:PORT/callback` as the app's return address.
    pub fn connect(
        issuer: &str,
        client: &str,
        scope: &str,
        port: u16,
        roots_file: &Path,
    ) -> Result<Self, ConnectError> {
        if client.trim().is_empty() || port < 1024 {
            return Err(ConfigError("sign-in needs an app and a port from 1024").into());
        }
        let agent = agent(roots_file)?;
        let found = discover(&agent, issuer)?;
        Ok(Self {
            authorization_url: endpoint(&found, issuer, "authorization_endpoint")?,
            token_url: endpoint(&found, issuer, "token_endpoint")?,
            revocation_url: endpoint(&found, issuer, "revocation_endpoint")?,
            client: client.into(),
            redirect: format!("http://127.0.0.1:{port}/callback"),
            scope: scope.into(),
            agent,
        })
    }

    /// Always asks for a new sign-in, even from someone who is signed in.
    pub fn begin(&self) -> Option<Attempt> {
        let (state, verifier) = (random_text()?, random_text()?);
        let challenge = digest::digest(&digest::SHA256, verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(challenge);
        let query = [
            ("client_id", self.client.as_str()),
            ("response_type", "code"),
            ("redirect_uri", &self.redirect),
            ("scope", &format!("openid {}", self.scope)),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "login"),
            ("max_age", "0"),
        ]
        .map(|(name, value)| format!("{name}={}", escape(value)))
        .join("&");
        Some(Attempt {
            address: format!("{}?{query}", self.authorization_url),
            state,
            verifier,
        })
    }

    /// Takes the attempt, so a code is never tried twice.
    pub fn finish(&self, attempt: Attempt, code: &str) -> Result<Session, SignInError> {
        let response = self
            .agent
            .post(&self.token_url)
            .header("Accept", "application/json")
            .send_form([
                ("grant_type", "authorization_code"),
                ("client_id", &self.client),
                ("redirect_uri", &self.redirect),
                ("code", code),
                ("code_verifier", &attempt.verifier),
            ])
            .map_err(|_| SignInError::Unavailable)?;
        if response.status() == 400 {
            return Err(SignInError::Refused);
        }
        let answer = body(response)
            .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|_| Outage))
            .map_err(|Outage| SignInError::Unavailable)?;
        let text = |name| answer.get(name).and_then(Value::as_str);
        let access_token = text("access_token")
            .filter(|_| text("token_type").is_some_and(|t| t.eq_ignore_ascii_case("Bearer")))
            .ok_or(SignInError::Unavailable)?;
        Ok(Session {
            access_token: access_token.into(),
            refresh_token: text("refresh_token").map(str::to_owned),
        })
    }

    /// Ends the session at Identity, so that it was good for one change only.
    /// `false` when Identity did not confirm it; the session then runs out.
    pub fn end(&self, session: Session) -> bool {
        let (token, kind) = match &session.refresh_token {
            Some(token) => (token, "refresh_token"),
            None => (&session.access_token, "access_token"),
        };
        self.agent
            .post(&self.revocation_url)
            .send_form([
                ("client_id", self.client.as_str()),
                ("token", token),
                ("token_type_hint", kind),
            ])
            .is_ok_and(|r| r.status() == 200)
    }
}

/// 256 random bits as text.
pub fn random_text() -> Option<String> {
    let mut bytes = [0; 32];
    rand::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}
fn escape(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
