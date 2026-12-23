//! Asking GoreeShield before anything moves, against synthetic services.
mod common;
use common::*;
use open_sync_core::auth::{Access, AuthError, Authenticator};
use open_sync_core::Collection;
use open_sync_identity::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct State {
    /// Every question, in order.
    asked: Vec<String>,
    /// How the exchanged token differs from a good one.
    change: Box<dyn Fn(Value) -> Value + Send>,
    signer: usize,
    typ: &'static str,
    /// Replaces Identity's answer to an exchange; `None` inside is an outage.
    exchange: Option<Option<String>>,
    answer: Option<String>,
    live: Option<String>,
}
type Shared = Arc<Mutex<State>>;

struct Identity(Shared);
impl IdentityProvider for Identity {
    fn fetch_keys(&mut self) -> Result<Vec<u8>, Outage> {
        let keys = json!({"keys": [jwk(0, "current")]});
        Ok(keys.to_string().into_bytes())
    }
    fn introspect(&mut self, token: &str) -> Result<Vec<u8>, Outage> {
        let mut s = self.0.lock().unwrap();
        s.asked.push(format!("live {}", payload(token)["jti"]));
        s.live.clone().map(String::into_bytes).ok_or(Outage)
    }
    fn exchange(&mut self, token: &str, audience: &str, scope: &str) -> Result<Vec<u8>, Outage> {
        let mut s = self.0.lock().unwrap();
        let own = payload(token);
        s.asked
            .push(format!("exchange {} {audience} {scope}", own["jti"]));
        if let Some(instead) = &s.exchange {
            return instead.clone().map(String::into_bytes).ok_or(Outage);
        }
        let claims = (s.change)(exchanged(&own));
        let header = with(header(), "typ", json!(s.typ));
        let answer = exchange_answer(&sign(s.signer, &header, &claims));
        Ok(answer.to_string().into_bytes())
    }
}
struct Shield(Shared);
impl ConsentProvider for Shield {
    fn ask(&mut self, token: &str, purpose: &str) -> Result<Vec<u8>, Outage> {
        let mut s = self.0.lock().unwrap();
        s.asked
            .push(format!("consent {} {purpose}", payload(token)["jti"]));
        s.answer.clone().map(String::into_bytes).ok_or(Outage)
    }
}
struct Fixed;
impl Clock for Fixed {
    fn unix_seconds(&self) -> i64 {
        NOW
    }
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
}

struct Setup {
    auth: IdentityAuthenticator<Identity, Fixed>,
    state: Shared,
}
fn setup() -> Setup {
    let state = Arc::new(Mutex::new(State {
        asked: Vec::new(),
        change: Box::new(|claims| claims),
        signer: 0,
        typ: "at+jwt",
        exchange: None,
        answer: Some(r#"{"allowed":true}"#.into()),
        live: Some(live(&claims(ISSUER, NOW)).to_string()),
    }));
    let policy = policy(ISSUER);
    let consent = consent(&policy, Shield(state.clone()));
    let auth = IdentityAuthenticator::new(policy, consent, Identity(state.clone()), Fixed);
    Setup { auth, state }
}
fn collection(app: &str) -> Collection {
    Collection {
        app: app.into(),
        profile: "default".into(),
        name: "settings".into(),
    }
}
impl Setup {
    fn ask(&mut self, access: Access, app: &str) -> Result<(), (AuthError, &'static str)> {
        let given = Credentials {
            access_token: sign(0, &header(), &claims(ISSUER, NOW)),
            device: "d1".into(),
            device_secret: secret(1),
        };
        self.state.lock().unwrap().asked.clear();
        let result = self.auth.consent(&given, access, &collection(app));
        let refusal = self.auth.last_refusal();
        assert_eq!(result.err(), refusal.map(|r| r.error));
        refusal.map_or(Ok(()), |r| Err((r.error, r.reason)))
    }
    fn read(&mut self) -> Result<(), (AuthError, &'static str)> {
        self.ask(Access::Read, "browser")
    }
    fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
    }
    fn asked(&self) -> Vec<String> {
        self.state.lock().unwrap().asked.clone()
    }
}
fn unknown(reason: &'static str) -> Result<(), (AuthError, &'static str)> {
    Err((AuthError::ConsentUnavailable, reason))
}

#[test]
fn every_read_and_write_asks_the_one_question_again() {
    let mut s = setup();
    for access in [Access::Read, Access::Write, Access::Read] {
        assert_eq!(s.ask(access, "browser"), Ok(()));
        assert_eq!(
            s.asked(),
            [
                format!("exchange \"token-1\" {SHIELD} {CONSENT}"),
                format!("consent \"exchanged\" {PURPOSE}"),
                // The person's own token is still good.
                "live \"token-1\"".into(),
            ]
        );
    }
    // A withdrawal counts at the next question.
    s.set(|s| s.answer = Some(r#"{"allowed":false}"#.into()));
    let refused = Err((AuthError::NoConsent, "no_consent"));
    assert_eq!(s.ask(Access::Read, "browser"), refused);
    assert_eq!(s.ask(Access::Write, "browser"), refused);
    s.set(|s| s.answer = Some(r#"{"allowed":true}"#.into()));
    assert_eq!(s.read(), Ok(()));
}

#[test]
fn an_app_without_a_purpose_is_never_synchronized() {
    let mut s = setup();
    for app in ["photos", "Browser", "browser ", ""] {
        let refused = Err((AuthError::NoConsent, "no_purpose"));
        assert_eq!(s.ask(Access::Read, app), refused);
        assert!(s.asked().is_empty());
    }
}

#[test]
fn no_clear_answer_is_never_consent() {
    let mut s = setup();
    s.set(|s| s.answer = None);
    assert_eq!(s.read(), unknown("consent"));
    for answer in [
        "",
        "true",
        "{}",
        "[true]",
        "null",
        r#"{"allowed":"true"}"#,
        r#"{"allowed":1}"#,
        r#"{"allowed":null}"#,
        r#"{"Allowed":true}"#,
        r#"{"allowed":true,"until":1}"#,
        r#"{"allowed":true}{}"#,
    ] {
        s.set(|s| s.answer = Some(answer.into()));
        assert_eq!(s.read(), unknown("consent"), "{answer}");
        assert_eq!(s.asked().len(), 2);
    }
    let good = exchange_answer("x.y.z");
    let mut answers = vec![None, Some(String::new()), Some("[]".into())];
    for (name, value) in [
        ("access_token", Value::Null),
        ("token_type", json!("DPoP")),
        ("token_type", Value::Null),
        ("issued_token_type", json!("urn:x")),
        ("issued_token_type", Value::Null),
        ("refresh_token", json!("r")),
        ("id_token", json!("i")),
    ] {
        answers.push(Some(with(good.clone(), name, value).to_string()));
    }
    for answer in answers {
        let shown = format!("{answer:?}");
        s.set(|s| s.exchange = Some(answer));
        assert_eq!(s.read(), unknown("exchange"), "{shown}");
        assert_eq!(s.asked().len(), 1, "GoreeShield was asked: {shown}");
    }
    s.set(|s| s.exchange = Some(Some(good.to_string())));
    assert_eq!(s.read(), unknown("exchange_mismatch"));
}

#[test]
fn a_token_for_anyone_or_anything_else_is_not_sent_on() {
    let mut s = setup();
    for (name, value) in [
        ("sub", json!("subject-2")),
        ("aud", json!(AUDIENCE)),
        ("aud", json!([SHIELD, AUDIENCE])),
        ("client_id", json!(CLIENT)),
        ("azp", json!(CLIENT)),
        (
            "iss",
            json!("https://identity.example.invalid/realms/other"),
        ),
        ("scope", json!("shield.choices.read")),
        ("scope", json!(format!("{CONSENT} shield.choices.write"))),
        ("scope", json!(format!("openid {CONSENT}"))),
        ("auth_time", Value::Null),
        ("act", json!({"sub": "x"})),
        ("exp", json!(NOW - 6)),
    ] {
        let shown = format!("{name} {value}");
        s.set(|s| s.change = Box::new(move |c| with(c, name, value.clone())));
        assert_eq!(s.read(), unknown("exchange_mismatch"), "{shown}");
        assert_eq!(s.asked().len(), 1, "{shown}");
    }
    // It may not outlive the person's own token.
    s.set(|s| {
        s.change = Box::new(|c| with(with(c, "exp", json!(NOW + 301)), "iat", json!(NOW + 1)));
    });
    assert_eq!(s.read(), unknown("exchange_mismatch"));
    s.set(|s| s.change = Box::new(|c| with(c, "exp", json!(NOW + 60))));
    assert_eq!(s.read(), Ok(()));
    s.set(|s| s.signer = 1);
    assert_eq!(s.read(), unknown("exchange_mismatch"));
    s.set(|s| (s.signer, s.typ) = (0, "JWT"));
    assert_eq!(s.read(), unknown("exchange_mismatch"));
}

#[test]
fn a_sign_in_that_ends_meanwhile_stops_the_call() {
    let mut s = setup();
    s.set(|s| s.live = Some(r#"{"active":false}"#.into()));
    assert_eq!(s.read(), Err((AuthError::Rejected, "inactive")));
    s.set(|s| s.live = None);
    assert_eq!(s.read(), Err((AuthError::Unavailable, "introspection")));
}

#[test]
fn incomplete_or_unsafe_settings_are_refused() {
    let policy = policy(ISSUER);
    let make = |audience: &str, scope: &str, purposes: &[(&str, &str)]| {
        let purposes = purposes
            .iter()
            .map(|(a, p)| ((*a).into(), (*p).into()))
            .collect();
        Consent::new(&policy, audience, scope, purposes, Box::new(Agreed)).is_ok()
    };
    let one = [("browser", PURPOSE)];
    assert!(make(SHIELD, CONSENT, &one));
    for (audience, scope) in [
        ("shield", CONSENT),
        ("", CONSENT),
        (AUDIENCE, READ),
        (SHIELD, READ),
        (SHIELD, "shield.consent.write"),
        (SHIELD, "shield.consent"),
        (SHIELD, ""),
    ] {
        assert!(!make(audience, scope, &one), "{audience} {scope}");
    }
    for purposes in [
        &[][..],
        &[("browser", "")],
        &[(" ", PURPOSE)],
        &[("browser", PURPOSE), ("photos", " ")],
    ] {
        assert!(!make(SHIELD, CONSENT, purposes), "{purposes:?}");
    }
}
