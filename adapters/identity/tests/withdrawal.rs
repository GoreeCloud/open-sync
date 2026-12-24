//! Asking GoreeShield since when somebody has withdrawn, as a program.
mod common;
use common::*;
use open_sync_identity::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DAY: i64 = 24 * 60 * 60;

struct State {
    asked: Vec<String>,
    change: Box<dyn Fn(Value) -> Value + Send>,
    header: Value,
    signer: usize,
    /// Replaces Identity's answer; `None` inside is an outage.
    sign_in: Option<Option<String>>,
    answer: Option<String>,
}
type Shared = Arc<Mutex<State>>;

struct Identity(Shared);
impl IdentityProvider for Identity {
    fn fetch_keys(&mut self) -> Result<Vec<u8>, Outage> {
        let keys = json!({"keys": [jwk(0, "current")]});
        Ok(keys.to_string().into_bytes())
    }
    fn introspect(&mut self, _: &str) -> Result<Vec<u8>, Outage> {
        panic!("a program has no reason to ask this")
    }
    fn exchange(&mut self, _: &str, _: &str, _: &str) -> Result<Vec<u8>, Outage> {
        panic!("a program acts for nobody")
    }
}
impl ProgramSignIn for Identity {
    fn own_token(&mut self, scope: &str) -> Result<Vec<u8>, Outage> {
        let mut s = self.0.lock().unwrap();
        s.asked.push(format!("token {scope}"));
        if let Some(instead) = &s.sign_in {
            return instead.clone().map(String::into_bytes).ok_or(Outage);
        }
        let token = sign(
            s.signer,
            &s.header,
            &(s.change)(program_claims(ISSUER, NOW)),
        );
        Ok(program_answer(&token).to_string().into_bytes())
    }
}
struct Shield(Shared);
impl WithdrawalProvider for Shield {
    fn since(&mut self, token: &str, purpose: &str, person: &str) -> Result<Vec<u8>, Outage> {
        let mut s = self.0.lock().unwrap();
        s.asked.push(format!(
            "since {} {purpose} {person}",
            payload(token)["jti"]
        ));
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
    withdrawals: Withdrawals<Identity, Fixed>,
    state: Shared,
}
fn asking(
    client: &str,
    audience: &str,
    scope: &str,
    purposes: &[(&str, &str)],
) -> Result<Asking, ConfigError> {
    let state = state();
    let purposes = purposes.iter().map(|(a, p)| ((*a).into(), (*p).into()));
    let shield = Box::new(Shield(state));
    Asking::new(ISSUER, audience, scope, client, purposes.collect(), shield)
}
fn state() -> Shared {
    Arc::new(Mutex::new(State {
        asked: Vec::new(),
        change: Box::new(|claims| claims),
        header: header(),
        signer: 0,
        sign_in: None,
        answer: Some(r#"{"withdrawn_at":null}"#.into()),
    }))
}
fn setup() -> Setup {
    let state = state();
    let purposes = [("browser".into(), PURPOSE.into())].into();
    let shield = Box::new(Shield(state.clone()));
    let asking = Asking::new(ISSUER, SHIELD, WITHDRAWALS, CLEANER, purposes, shield).unwrap();
    Setup {
        withdrawals: Withdrawals::new(asking, Identity(state.clone()), Fixed),
        state,
    }
}
impl Setup {
    fn due(&mut self) -> Result<bool, &'static str> {
        self.withdrawals
            .due("browser", "subject-1")
            .map_err(|NoAnswer(why)| why)
    }
    fn set(&self, change: impl FnOnce(&mut State)) {
        change(&mut self.state.lock().unwrap());
    }
    fn answer(&mut self, text: &str) -> Result<bool, &'static str> {
        self.set(|s| s.answer = Some(text.into()));
        self.due()
    }
    fn since(&mut self, at: i64) -> Result<bool, &'static str> {
        self.answer(&json!({ "withdrawn_at": at }).to_string())
    }
}

#[test]
fn only_a_date_thirty_days_ago_is_a_reason_to_delete() {
    let mut s = setup();
    assert_eq!(s.due(), Ok(false));
    assert_eq!(
        s.state.lock().unwrap().asked,
        [
            format!("token {WITHDRAWALS}"),
            format!("since \"program-1\" {PURPOSE} subject-1"),
        ]
    );
    assert_eq!(WAIT_DAYS, 30);
    for (at, due) in [
        (NOW, false),
        (NOW + 5, false),
        (NOW - 29 * DAY, false),
        (NOW - 30 * DAY + 1, false),
        (NOW - 30 * DAY, true),
        (NOW - 300 * DAY, true),
    ] {
        assert_eq!(s.since(at), Ok(due), "{at}");
    }
    // Agreeing again counts, however long ago the withdrawal was.
    assert_eq!(s.answer(r#"{"withdrawn_at":null}"#), Ok(false));
    // A date that cannot be right is not a date.
    for at in [0, 1, -NOW, NOW - 400 * DAY, NOW + 6, i64::MAX, i64::MIN] {
        assert_eq!(s.since(at), Err("impossible_date"), "{at}");
    }
}

#[test]
fn no_clear_answer_is_never_a_reason_to_delete() {
    let mut s = setup();
    for text in [
        "",
        "null",
        "[]",
        "{}",
        r#"{"withdrawn_at":"1700000000"}"#,
        r#"{"withdrawn_at":1770000000.5}"#,
        r#"{"withdrawn_at":true}"#,
        r#"{"withdrawn_at":1770000000,"allowed":false}"#,
        r#"{"allowed":false}"#,
    ] {
        assert_eq!(s.answer(text), Err("withdrawals"), "{text}");
    }
    s.set(|s| s.answer = None);
    assert_eq!(s.due(), Err("withdrawals"));
    let before = s.state.lock().unwrap().asked.len();
    let none = s.withdrawals.due("keyboard", "subject-1");
    assert_eq!(none, Err(NoAnswer("no_purpose")));
    assert_eq!(s.state.lock().unwrap().asked.len(), before);
}

#[test]
fn a_wrong_token_is_never_sent_on() {
    let mut s = setup();
    s.set(|s| s.answer = Some(json!({"withdrawn_at": NOW - 40 * DAY}).to_string()));
    assert_eq!(s.due(), Ok(true));
    let refused = |s: &mut Setup, why: &'static str| {
        s.set(|s| s.asked.clear());
        assert_eq!(s.due(), Err(why));
        assert_eq!(s.state.lock().unwrap().asked.len(), 1);
    };
    for (name, value) in [
        ("auth_time", json!(NOW - 60)),
        ("aud", json!(AUDIENCE)),
        ("iss", json!("https://elsewhere.example.invalid/a")),
        ("client_id", json!("other")),
        ("azp", json!("other")),
        ("scope", json!(CONSENT)),
        ("scope", json!(format!("{WITHDRAWALS} openid"))),
        // This clock and Identity's do not agree.
        ("iat", json!(NOW + 6)),
        ("exp", json!(NOW - 6)),
        ("exp", json!(NOW + 301)),
        ("act", json!({"sub": "x"})),
        ("jti", Value::Null),
    ] {
        let given = value.clone();
        s.set(|s| s.change = Box::new(move |c| with(c, name, given.clone())));
        refused(&mut s, "program_token");
    }
    s.set(|s| s.change = Box::new(|c| c));
    s.set(|s| s.signer = 1);
    refused(&mut s, "program_token");
    s.set(|s| (s.signer, s.header) = (0, with(header(), "typ", json!("JWT"))));
    refused(&mut s, "program_token");
    s.set(|s| s.header = header());

    let good = sign(0, &header(), &program_claims(ISSUER, NOW));
    let answers = [
        with(program_answer(&good), "refresh_token", json!("r")),
        with(program_answer(&good), "id_token", json!("i")),
        with(program_answer(&good), "token_type", json!("DPoP")),
        with(program_answer(&good), "access_token", Value::Null),
    ];
    for answer in answers {
        s.set(|s| s.sign_in = Some(Some(answer.to_string())));
        refused(&mut s, "program_sign_in");
    }
    s.set(|s| s.sign_in = Some(None));
    refused(&mut s, "program_sign_in");
}

#[test]
fn incomplete_or_mixed_settings_are_refused() {
    let one = [("browser", PURPOSE)];
    assert!(asking(CLEANER, SHIELD, WITHDRAWALS, &one).is_ok());
    for (client, audience, scope, purposes) in [
        ("", SHIELD, WITHDRAWALS, &one[..]),
        // The service that serves devices can never act for itself.
        (AUDIENCE, SHIELD, WITHDRAWALS, &one),
        (CLEANER, "shield", WITHDRAWALS, &one),
        (CLEANER, AUDIENCE, WITHDRAWALS, &one),
        (CLEANER, SHIELD, "withdrawals", &one),
        (CLEANER, SHIELD, WITHDRAWALS, &[]),
        (CLEANER, SHIELD, WITHDRAWALS, &[("browser", " ")]),
        (CLEANER, SHIELD, WITHDRAWALS, &[("", PURPOSE)]),
    ] {
        assert!(
            asking(client, audience, scope, purposes).is_err(),
            "{client} {audience} {scope}"
        );
    }
}
