//! The rules for operators, against a synthetic Identity.
mod common;
use common::*;
use open_sync_core::auth::AuthError;
use open_sync_identity::{Clock, IdentityProvider, OperatorCheck, Outage};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

#[derive(Default)]
struct State {
    down: bool,
    answer: Option<Value>,
    asked: usize,
}
struct Fake(Rc<RefCell<State>>);
impl IdentityProvider for Fake {
    fn fetch_keys(&mut self) -> Result<Vec<u8>, Outage> {
        Ok(json!({"keys": [jwk(0, "current")]})
            .to_string()
            .into_bytes())
    }
    fn introspect(&mut self, token: &str) -> Result<Vec<u8>, Outage> {
        let mut state = self.0.borrow_mut();
        state.asked += 1;
        if state.down {
            return Err(Outage);
        }
        let claims = serde_json::from_slice(&unb64(token.split('.').nth(1).unwrap())).unwrap();
        let answer = state.answer.clone().unwrap_or_else(|| live(&claims));
        Ok(answer.to_string().into_bytes())
    }
    fn exchange(&mut self, _: &str, _: &str, _: &str) -> Result<Vec<u8>, Outage> {
        panic!("an operator's token is never exchanged")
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
fn check(people: &[&str]) -> (OperatorCheck<Fake, Fixed>, Rc<RefCell<State>>) {
    let state = Rc::new(RefCell::new(State::default()));
    let check = OperatorCheck::new(
        ISSUER,
        AUDIENCE,
        MANAGE,
        &[ADMIN_CLIENT],
        people,
        Fake(state.clone()),
        Fixed,
    )
    .unwrap();
    (check, state)
}
fn token(claims: &Value) -> String {
    sign(0, &header(), claims)
}

#[test]
fn a_named_person_who_just_signed_in_is_an_operator() {
    let (mut check, state) = check(&["operator-1", "operator-2"]);
    let good = operator_claims(ISSUER, NOW);
    assert_eq!(check.check(&token(&good)).unwrap(), "operator-1");
    let other = with(good.clone(), "sub", json!("operator-2"));
    assert_eq!(check.check(&token(&other)).unwrap(), "operator-2");
    for signed_in in [NOW - 300, NOW, NOW + 5] {
        let edge = with(good.clone(), "auth_time", json!(signed_in));
        assert!(check.check(&token(&edge)).is_ok(), "{signed_in}");
    }
    assert_eq!(state.borrow().asked, 5);
}

#[test]
fn everyone_else_is_refused_before_identity_is_asked() {
    let (mut check, state) = check(&["operator-1"]);
    let good = operator_claims(ISSUER, NOW);
    let mut refused = |claims: Value, reason: &str| {
        let refusal = check.check(&token(&claims)).unwrap_err();
        assert_eq!(refusal.reason, reason);
        assert_ne!(refusal.error, AuthError::Unavailable);
    };
    // A device's own sign-in, even one of the operator.
    refused(claims(ISSUER, NOW), "unregistered_client");
    let everyday = with(claims(ISSUER, NOW), "sub", json!("operator-1"));
    refused(everyday, "unregistered_client");
    let scope = format!("openid {READ} {WRITE}");
    refused(with(good.clone(), "scope", json!(scope)), "scope");
    let near = format!("openid {MANAGE}r");
    refused(with(good.clone(), "scope", json!(near)), "scope");
    refused(with(good.clone(), "sub", json!("subject-1")), "operator");
    refused(with(good.clone(), "sub", json!("OPERATOR-1")), "operator");
    refused(
        with(good.clone(), "auth_time", json!(NOW - 301)),
        "sign_in_age",
    );
    refused(
        with(good.clone(), "auth_time", json!(NOW + 6)),
        "sign_in_age",
    );
    refused(
        with(good.clone(), "auth_time", json!(i64::MIN)),
        "sign_in_age",
    );
    refused(with(good.clone(), "auth_time", Value::Null), "caller_type");
    let old = with(good.clone(), "iat", json!(NOW - 300));
    refused(with(old, "exp", json!(NOW - 5)), "expired");
    refused(with(good, "aud", json!("mesh-api")), "audience");
    assert_eq!(state.borrow().asked, 0);
}

#[test]
fn a_revoked_sign_in_or_an_outage_names_nobody() {
    let (mut check, state) = check(&["operator-1"]);
    let raw = token(&operator_claims(ISSUER, NOW));
    state.borrow_mut().answer = Some(json!({"active": false}));
    let refusal = check.check(&raw).unwrap_err();
    assert_eq!(
        (refusal.error, refusal.reason),
        (AuthError::Rejected, "inactive")
    );
    let narrowed = with(
        live(&operator_claims(ISSUER, NOW)),
        "scope",
        json!("openid"),
    );
    state.borrow_mut().answer = Some(narrowed);
    assert_eq!(check.check(&raw).unwrap_err().reason, "scope");
    state.borrow_mut().answer = None;
    state.borrow_mut().down = true;
    assert_eq!(check.check(&raw).unwrap_err().error, AuthError::Unavailable);
    state.borrow_mut().down = false;
    assert!(check.check(&raw).is_ok());
}

#[test]
fn configuration_names_people_apps_and_one_scope() {
    let build = |scope: &str, clients: &[&str], people: &[&str]| {
        let fake = Fake(Rc::default());
        OperatorCheck::new(ISSUER, AUDIENCE, scope, clients, people, fake, Fixed).is_ok()
    };
    assert!(build(MANAGE, &["a"], &["p"]));
    assert!(!build(MANAGE, &["a"], &[]));
    assert!(!build(MANAGE, &["a"], &["p", " "]));
    assert!(!build(MANAGE, &[], &["p"]));
    assert!(!build("mesh.devices.manage", &["a"], &["p"]));
    assert!(!build("opensync.manage", &["a"], &["p"]));
}
