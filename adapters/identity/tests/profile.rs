//! The refusal cases of Identity's reference verifier, plus devices, key
//! rotation, outages and the complete gateway. No network.
mod common;
use common::*;
use open_sync_core::auth::{Access, AuthError, AuthenticatedGateway, Authenticator, RequestError};
use open_sync_core::gateway::{Gateway, GatewayError};
use open_sync_core::{Collection, Engine, Mutation, Operation, Principal};
use open_sync_identity::*;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

struct State {
    keys: Option<Vec<u8>>,
    answer: Option<Vec<u8>>,
    key_calls: usize,
    live_calls: usize,
}
struct Fake(Rc<RefCell<State>>);
impl IdentityProvider for Fake {
    fn fetch_keys(&mut self) -> Result<Vec<u8>, Outage> {
        let mut s = self.0.borrow_mut();
        s.key_calls += 1;
        s.keys.clone().ok_or(Outage)
    }
    fn introspect(&mut self, _: &str) -> Result<Vec<u8>, Outage> {
        let mut s = self.0.borrow_mut();
        s.live_calls += 1;
        s.answer.clone().ok_or(Outage)
    }
    fn exchange(&mut self, token: &str, _: &str, _: &str) -> Result<Vec<u8>, Outage> {
        let token = sign(0, &header(), &exchanged(&payload(token)));
        Ok(exchange_answer(&token).to_string().into_bytes())
    }
}
#[derive(Clone)]
struct Time(Rc<Cell<i64>>);
impl Clock for Time {
    fn unix_seconds(&self) -> i64 {
        self.0.get()
    }
    fn monotonic(&self) -> Duration {
        Duration::from_secs((self.0.get() - NOW + 1000) as u64)
    }
}
struct Setup {
    auth: IdentityAuthenticator<Fake, Time>,
    state: Rc<RefCell<State>>,
    time: Time,
}
fn setup() -> Setup {
    let state = Rc::new(RefCell::new(State {
        keys: Some(jwks(&[jwk(0, "current")])),
        answer: Some(live(&good()).to_string().into_bytes()),
        key_calls: 0,
        live_calls: 0,
    }));
    let time = Time(Rc::new(Cell::new(NOW)));
    let policy = policy(ISSUER);
    let consent = consent(&policy, Agreed);
    let mut auth = IdentityAuthenticator::new(policy, consent, Fake(state.clone()), time.clone());
    auth.replace_enrollments(people());
    Setup { auth, state, time }
}
fn people() -> Enrollments {
    Enrollments::new(vec![
        enrollment("subject-1", "a", "d1", 1),
        enrollment("subject-1", "a", "d2", 2),
        enrollment("subject-2", "b", "d1", 3),
    ])
    .unwrap()
}
fn good() -> Value {
    claims(ISSUER, NOW)
}
fn jwks(keys: &[Value]) -> Vec<u8> {
    json!({ "keys": keys }).to_string().into_bytes()
}
fn give(token: String) -> Credentials {
    Credentials {
        access_token: token,
        device: "d1".into(),
        device_secret: secret(1),
    }
}
impl Setup {
    fn ask(&mut self, given: &Credentials, access: Access) -> Result<(String, String), Refusal> {
        match self.auth.authenticate(given, access) {
            Ok(caller) => {
                assert_eq!(self.auth.last_refusal(), None);
                Ok((caller.account, caller.device))
            }
            Err(error) => {
                let refusal = self.auth.last_refusal().unwrap();
                assert_eq!(refusal.error, error);
                Err(refusal)
            }
        }
    }
    fn token(&mut self, token: String) -> Result<(String, String), Refusal> {
        self.ask(&give(token), Access::Read)
    }
    fn calls(&self) -> (usize, usize) {
        let s = self.state.borrow();
        (s.key_calls, s.live_calls)
    }
}
fn caller() -> Result<(String, String), Refusal> {
    Ok(("a".into(), "d1".into()))
}
fn no(reason: &'static str) -> Result<(String, String), Refusal> {
    Err(Refusal {
        error: AuthError::Rejected,
        reason,
    })
}
fn scope() -> Result<(String, String), Refusal> {
    Err(Refusal {
        error: AuthError::InsufficientScope,
        reason: "scope",
    })
}
fn down(reason: &'static str) -> Result<(String, String), Refusal> {
    Err(Refusal {
        error: AuthError::Unavailable,
        reason,
    })
}

#[test]
fn accepts_a_persons_enrolled_device_and_asks_identity_every_time() {
    let mut s = setup();
    let token = sign(0, &header(), &good());
    for access in [Access::Read, Access::Write, Access::Read] {
        assert_eq!(s.ask(&give(token.clone()), access), caller());
    }
    assert_eq!(s.calls(), (1, 3));
    let list = with(good(), "aud", json!([AUDIENCE]));
    assert_eq!(s.token(sign(0, &header(), &list)), caller());
}

#[test]
fn refuses_each_single_change_without_sending_the_token_anywhere() {
    let cases: &[(&str, Value, &'static str)] = &[
        (
            "iss",
            json!("https://identity.example.invalid/realms/restricted"),
            "issuer",
        ),
        ("iss", json!(format!("{ISSUER}/")), "issuer"),
        ("iss", json!([ISSUER]), "issuer"),
        ("iss", Value::Null, "issuer"),
        ("aud", json!("relay-api"), "audience"),
        ("aud", Value::Null, "audience"),
        ("aud", json!([]), "audience"),
        ("aud", json!([AUDIENCE, "relay-api"]), "audience"),
        ("exp", Value::Null, "times"),
        ("exp", json!("1800000300"), "times"),
        ("exp", json!(NOW as f64 + 100.5), "times"),
        ("iat", Value::Null, "times"),
        ("exp", json!(NOW + 301), "lifetime"),
        ("exp", json!(NOW - 1), "lifetime"),
        ("exp", json!(i64::MAX), "lifetime"),
        ("iat", json!(i64::MIN), "lifetime"),
        ("iat", json!(NOW + 6), "not_yet_valid"),
        ("nbf", json!(NOW + 6), "not_yet_valid"),
        ("nbf", json!("soon"), "not_yet_valid"),
        ("sub", json!(""), "claims"),
        ("sub", json!(7), "claims"),
        ("sub", Value::Null, "claims"),
        ("jti", json!(""), "claims"),
        ("jti", Value::Null, "claims"),
        ("client_id", Value::Null, "claims"),
        ("azp", Value::Null, "claims"),
        ("scope", json!(""), "claims"),
        ("scope", json!([READ]), "claims"),
        ("cnf", json!({"jkt": "thumbprint"}), "bound_or_delegated"),
        ("act", json!({"sub": "someone-else"}), "bound_or_delegated"),
        ("may_act", json!({"sub": "x"}), "bound_or_delegated"),
        ("azp", json!("relay-worker"), "client_mismatch"),
        ("auth_time", Value::Null, "caller_type"),
        ("auth_time", json!("yesterday"), "caller_type"),
        ("sub", json!("subject-9"), "device"),
    ];
    let mut s = setup();
    for (name, value, reason) in cases {
        let changed = with(good(), name, value.clone());
        let result = s.token(sign(0, &header(), &changed));
        assert_eq!(result, no(reason), "{name} = {value}");
    }
    let other = with(good(), "client_id", json!("other-app"));
    let other = with(other, "azp", json!("other-app"));
    assert_eq!(
        s.token(sign(0, &header(), &other)),
        no("unregistered_client")
    );
    let old = with(with(good(), "iat", json!(NOW - 206)), "exp", json!(NOW - 6));
    assert_eq!(s.token(sign(0, &header(), &old)), no("expired"));
    assert_eq!(s.calls().1, 0, "a refused token reached Identity");
}

#[test]
fn refuses_other_headers_algorithms_and_malformed_input_before_fetching_keys() {
    let mut s = setup();
    let cases: &[(&str, Value, &'static str)] = &[
        ("typ", json!("JWT"), "type"),
        ("typ", json!("application/at+jwt"), "type"),
        ("typ", Value::Null, "type"),
        ("alg", json!("RS512"), "algorithm"),
        ("alg", json!("PS256"), "algorithm"),
        ("alg", json!("HS256"), "algorithm"),
        ("alg", json!("none"), "header"),
        ("alg", Value::Null, "header"),
        ("kid", Value::Null, "key_id"),
        ("kid", json!(""), "key_id"),
    ];
    for (name, value, reason) in cases {
        let changed = with(header(), name, value.clone());
        assert_eq!(
            s.token(sign(0, &changed, &good())),
            no(reason),
            "{name} = {value}"
        );
    }
    let critical = with(header(), "crit", json!(["exp"]));
    assert!(s.token(sign(0, &critical, &good())).is_err());
    for text in ["not-a-token", "a.b", "..", "a.b.c.d", "\u{e9}.b.c"] {
        assert_eq!(s.token(text.into()), no("header"), "{text}");
    }
    assert_eq!(s.token(String::new()), no("size"));
    assert_eq!(s.token("x".repeat(MAX_TOKEN_BYTES + 1)), no("size"));
    assert_eq!(s.calls(), (0, 0));
}

#[test]
fn refuses_a_foreign_signature_tampering_and_the_public_key_as_a_shared_secret() {
    let mut s = setup();
    assert_eq!(s.token(sign(1, &header(), &good())), no("signature"));
    let token = sign(0, &header(), &good());
    let parts: Vec<_> = token.split('.').collect();
    let forged = b64(with(good(), "sub", json!("subject-2")).to_string());
    assert_eq!(
        s.token(format!("{}.{forged}.{}", parts[0], parts[2])),
        no("signature")
    );
    assert_eq!(
        s.token(format!("{}.{}.", parts[0], parts[1])),
        no("signature")
    );
    // An RS256 header over an HMAC made from the public key.
    let modulus = jwk(0, "x")["n"].as_str().unwrap().to_owned();
    let hmac = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, modulus.as_bytes());
    let message = format!("{}.{}", parts[0], parts[1]);
    let tag = aws_lc_rs::hmac::sign(&hmac, message.as_bytes());
    assert_eq!(s.token(format!("{message}.{}", b64(tag))), no("signature"));
    assert_eq!(s.calls().1, 0);
}

#[test]
fn requires_the_exact_scope_for_the_kind_of_access() {
    let mut s = setup();
    for granted in [
        "openid",
        "opensync.state",
        "opensync.state.read.all",
        "xopensync.state.read",
        "OPENSYNC.STATE.READ",
    ] {
        let token = sign(0, &header(), &with(good(), "scope", json!(granted)));
        assert_eq!(s.token(token), scope(), "{granted}");
    }
    let reader = with(good(), "scope", json!(READ));
    let writer = with(good(), "scope", json!(WRITE));
    let read = give(sign(0, &header(), &reader));
    let write = give(sign(0, &header(), &writer));
    assert_eq!(s.ask(&read, Access::Write), scope());
    assert_eq!(s.ask(&write, Access::Read), scope());
    assert_eq!(s.calls().1, 0);
    // Permission withdrawn after the token was issued.
    s.state.borrow_mut().answer = Some(live(&reader).to_string().into_bytes());
    let both = give(sign(0, &header(), &good()));
    assert_eq!(s.ask(&both, Access::Read), caller());
    assert_eq!(s.ask(&both, Access::Write), scope());
}

#[test]
fn allows_five_seconds_of_clock_difference_and_no_more() {
    let token = sign(0, &header(), &good());
    for (offset, accepted) in [(-6, false), (-5, true), (304, true), (305, false)] {
        let mut s = setup();
        s.time.0.set(NOW + offset);
        assert_eq!(s.token(token.clone()).is_ok(), accepted, "{offset}");
    }
}

#[test]
fn online_answers_must_be_active_and_describe_the_same_token() {
    let mut s = setup();
    let token = sign(0, &header(), &good());
    let answer = live(&good());
    let cases = [
        (json!({"active": false}), no("inactive")),
        (
            with(answer.clone(), "active", json!("true")),
            no("inactive"),
        ),
        (with(answer.clone(), "active", Value::Null), no("inactive")),
        (json!([]), no("inactive")),
        (
            with(
                answer.clone(),
                "iss",
                json!("https://other.example.invalid"),
            ),
            no("introspection_mismatch"),
        ),
        (
            with(answer.clone(), "sub", json!("subject-2")),
            no("introspection_mismatch"),
        ),
        (
            with(answer.clone(), "client_id", json!("relay-worker")),
            no("introspection_mismatch"),
        ),
        (
            with(answer.clone(), "jti", json!("token-2")),
            no("introspection_mismatch"),
        ),
        (
            with(answer.clone(), "jti", Value::Null),
            no("introspection_mismatch"),
        ),
        (with(answer.clone(), "scope", json!("openid")), scope()),
        (with(answer.clone(), "scope", Value::Null), scope()),
    ];
    for (body, expected) in cases {
        s.state.borrow_mut().answer = Some(body.to_string().into_bytes());
        assert_eq!(s.token(token.clone()), expected, "{body}");
    }
    for body in [None, Some(b"<html>".to_vec()), Some(vec![])] {
        s.state.borrow_mut().answer = body;
        assert_eq!(s.token(token.clone()), down("introspection"));
    }
    s.state.borrow_mut().answer = Some(answer.to_string().into_bytes());
    assert_eq!(s.token(token), caller());
}

#[test]
fn a_valid_sign_in_is_not_enough_without_the_devices_own_secret() {
    let mut s = setup();
    let token = sign(0, &header(), &good());
    let mut attempt = |device: &str, byte| {
        s.ask(
            &Credentials {
                access_token: token.clone(),
                device: device.into(),
                device_secret: secret(byte),
            },
            Access::Read,
        )
    };
    assert_eq!(attempt("d2", 2), Ok(("a".into(), "d2".into())));
    // Another device's secret, another person's device, unknown device.
    for (device, byte) in [("d1", 2), ("d2", 1), ("d1", 3), ("d3", 1), ("", 1)] {
        assert_eq!(attempt(device, byte), no("device"), "{device} {byte}");
    }
    // Removing one device stops it at once and leaves the other alone.
    let rest = Enrollments::new(vec![enrollment("subject-1", "a", "d2", 2)]).unwrap();
    s.auth.replace_enrollments(rest);
    assert_eq!(s.token(token.clone()), no("device"));
    let other = Credentials {
        access_token: token.clone(),
        device: "d2".into(),
        device_secret: secret(2),
    };
    assert_eq!(s.ask(&other, Access::Read), Ok(("a".into(), "d2".into())));
    s.auth.replace_enrollments(Enrollments::default());
    assert_eq!(s.ask(&other, Access::Read), no("device"));
}

#[test]
fn keys_rotate_expire_and_fail_without_flooding_identity() {
    let mut s = setup();
    let old = sign(0, &header(), &good());
    let next_header = with(header(), "kid", json!("next"));
    let new = sign(1, &next_header, &good());
    assert_eq!(s.token(old.clone()), caller());
    // Unknown key IDs cause at most one download per 30 seconds.
    for _ in 0..5 {
        assert_eq!(s.token(new.clone()), no("unknown_key"));
    }
    assert_eq!(s.calls().0, 1);
    s.state.borrow_mut().keys = Some(jwks(&[jwk(1, "next")]));
    s.time.0.set(NOW + 29);
    assert_eq!(s.token(new.clone()), no("unknown_key"));
    s.time.0.set(NOW + 30);
    assert_eq!(s.token(new.clone()), caller());
    assert_eq!(s.calls().0, 2);
    // The withdrawn key stopped working with the same download.
    assert_eq!(s.token(old.clone()), no("unknown_key"));

    // A failed download is an outage, never "unknown key", and is spaced out.
    s.state.borrow_mut().keys = None;
    s.time.0.set(NOW + 60);
    assert_eq!(s.token(old.clone()), down("keys"));
    assert_eq!(s.token(old.clone()), down("keys"));
    assert_eq!(s.calls().0, 3);
    // Meanwhile the cached key still works, but not past five minutes.
    assert_eq!(s.token(new.clone()), caller());
    s.time.0.set(NOW + 65);
    assert_eq!(s.token(old), down("keys"));
    assert_eq!(s.calls().0, 4);
    let later = claims(ISSUER, NOW + 300);
    let later = sign(1, &next_header, &later);
    s.time.0.set(NOW + 329);
    assert_eq!(s.token(later.clone()), caller());
    s.time.0.set(NOW + 330);
    assert_eq!(s.token(later.clone()), down("keys"));
    s.state.borrow_mut().keys = Some(jwks(&[jwk(1, "next")]));
    s.time.0.set(NOW + 335);
    assert_eq!(s.token(later), caller());
}

#[test]
fn unusable_or_ambiguous_key_sets_are_an_outage() {
    let good_key = jwk(0, "current");
    let short = with(good_key.clone(), "n", json!(b64([0xff; 128])));
    let cases = [
        b"not json".to_vec(),
        b"{}".to_vec(),
        jwks(&[]),
        jwks(&[good_key.clone(), jwk(1, "current")]),
        jwks(&[with(good_key.clone(), "use", json!("enc"))]),
        jwks(&[with(good_key.clone(), "alg", json!("RS512"))]),
        jwks(&[with(good_key.clone(), "key_ops", json!(["encrypt"]))]),
        jwks(&[with(good_key.clone(), "kid", Value::Null)]),
        jwks(&[json!({"kty": "oct", "kid": "current", "k": b64([1; 32])})]),
        jwks(&[good_key.clone(), with(short, "kid", json!("short"))]),
        jwks(&[with(good_key.clone(), "n", json!("!"))]),
    ];
    for body in cases {
        let mut s = setup();
        s.state.borrow_mut().keys = Some(body.clone());
        let result = s.token(sign(0, &header(), &good()));
        assert_eq!(result, down("keys"), "{}", String::from_utf8_lossy(&body));
        assert_eq!(s.calls().1, 0);
    }
    // Keys for other purposes beside a good one are ignored.
    let mut s = setup();
    let other = with(jwk(1, "encryption"), "use", json!("enc"));
    let unknown = json!({"kty": "FUTURE", "kid": "z"});
    s.state.borrow_mut().keys = Some(jwks(&[other, unknown, good_key]));
    assert_eq!(s.token(sign(0, &header(), &good())), caller());
}

#[test]
fn unsafe_configuration_and_enrollments_are_refused() {
    let make = |issuer, audience, read, write, clients: &[&str]| {
        Policy::new(issuer, audience, read, write, clients).is_ok()
    };
    assert!(make(ISSUER, AUDIENCE, READ, WRITE, &[CLIENT]));
    for issuer in [
        "",
        "http://identity.example.invalid/realms/personal",
        "https://",
        "https:///realms",
        "https://identity.example.invalid/",
        "https://identity.example.invalid/a/../b",
        "https://user@identity.example.invalid/a",
        "https://identity.example.invalid/a?b",
        "https://identity.example.invalid/a#b",
        "https://identity.example.invalid/%2e%2e/b",
        "https://identity.example.invalid/a b",
    ] {
        assert!(!make(issuer, AUDIENCE, READ, WRITE, &[CLIENT]), "{issuer}");
    }
    for audience in ["", "opensync", "open-sync-api", "Opensync-api", "x-api"] {
        assert!(
            !make(ISSUER, audience, READ, WRITE, &[CLIENT]),
            "{audience}"
        );
    }
    for wrong in ["", "opensync.read", "mesh.state.read", "opensync.*.read"] {
        assert!(!make(ISSUER, AUDIENCE, wrong, WRITE, &[CLIENT]), "{wrong}");
        assert!(!make(ISSUER, AUDIENCE, READ, wrong, &[CLIENT]), "{wrong}");
    }
    assert!(!make(ISSUER, AUDIENCE, READ, READ, &[CLIENT]));
    assert!(!make(ISSUER, AUDIENCE, READ, WRITE, &[]));
    assert!(!make(ISSUER, AUDIENCE, READ, WRITE, &[CLIENT, " "]));

    let one = || enrollment("subject-1", "a", "d1", 1);
    for second in [
        enrollment("subject-1", "a", "d1", 2), // same device twice
        enrollment("subject-1", "b", "d2", 2), // one person, two accounts
        enrollment("subject-2", "a", "d2", 2), // two people, one account
        enrollment("subject-1", "a", "d2", 1), // shared secret
        enrollment("", "b", "d2", 2),
        enrollment("subject-2", " ", "d2", 2),
        enrollment("subject-2", "b", "", 2),
        enrollment("subject-2", "b", &"d".repeat(257), 2),
    ] {
        let text = format!("{second:?}");
        assert!(Enrollments::new(vec![one(), second]).is_err(), "{text}");
    }
    let (a, b) = (
        DeviceSecret::generate().unwrap(),
        DeviceSecret::generate().unwrap(),
    );
    assert_ne!(a.expose(), b.expose());
    assert_eq!(DeviceSecret::from_bytes(*a.expose()).digest(), a.digest());
}

#[test]
fn enrollments_come_from_the_recovery_authoritys_document_or_not_at_all() {
    // Written byte for byte by storage/sqlite/recovery_authority.py.
    let document = include_str!("enrollments.json");
    let load = |text: &str, instance: &str, epoch| {
        Enrollments::from_document(text.as_bytes(), instance, epoch)
    };
    let mut s = setup();
    s.auth.replace_enrollments(Enrollments::default());
    let token = sign(0, &header(), &good());
    assert_eq!(s.token(token.clone()), no("device"));
    s.auth
        .replace_enrollments(load(document, "fixture-instance", 1).unwrap());
    assert_eq!(s.token(token), caller());

    let digest = secret(1).digest().to_hex();
    assert!(document.contains(&digest));
    assert_eq!(DeviceDigest::from_hex(&digest), Some(secret(1).digest()));
    let changed = |from: &str, to: &str| {
        assert!(document.contains(from), "{from}");
        document.replacen(from, to, 1)
    };
    for text in [
        String::new(),
        "[]".into(),
        document[..document.len() - 1].into(),
        format!("{document}x"),
        changed("\"version\":1", "\"version\":2"),
        changed("\"version\":1,", ""),
        changed("{", "{\"extra\":0,"),
        changed("\"devices\"", "\"device\""),
        changed(&digest, &digest.to_uppercase()),
        changed(&digest, &digest[1..]),
        changed(&digest, &secret(2).digest().to_hex()),
        changed("\"subject-1\",", ""),
        changed("\"subject-1\"", "null"),
        changed("\"subject-1\"", "\"subject-3\""),
        changed("\"d2\"", "\"d1\""),
        format!("{document}{}", " ".repeat(128 * 1024)),
    ] {
        assert!(load(&text, "fixture-instance", 1).is_err(), "{text:.200}");
    }
    // A document from before a recovery, or for another instance.
    assert!(load(document, "fixture-instance", 2).is_err());
    assert!(load(document, "other-instance", 1).is_err());
}

#[test]
fn the_gateway_admits_only_live_enrolled_granted_callers() {
    let s = setup();
    let c = Collection {
        app: "browser".into(),
        profile: "default".into(),
        name: "settings".into(),
    };
    let m = |id: &str| Mutation {
        id: id.into(),
        record: id.into(),
        base_revision: 0,
        schema_version: 1,
        operation: Operation::Put(vec![1]),
    };
    let gateway = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
    let mut g = AuthenticatedGateway::new(gateway, s.auth);
    let me = give(sign(0, &header(), &good()));
    // Signing in does not open a gateway that has not been reconciled.
    let closed = RequestError::Gateway(GatewayError::Closed);
    assert_eq!(g.epoch(&me), Err(closed));
    let grant = |device| Principal::synthetic("a", device, vec![c.clone()]).unwrap();
    g.reconcile(1, vec![grant("d1")]).unwrap();
    let page = g.pull(&me, &c, None, 10).unwrap();
    g.acknowledge_bootstrap(&me, &c, &page.next).unwrap();
    assert_eq!(g.push(&me, 1, &c, vec![m("one")]).unwrap()[0].cursor, 1);

    // Enrolled with a valid sign-in, but not granted.
    let ungranted = Credentials {
        access_token: me.access_token.clone(),
        device: "d2".into(),
        device_secret: secret(2),
    };
    let denied = RequestError::Gateway(GatewayError::Denied);
    assert_eq!(g.epoch(&ungranted), Err(denied));

    // Signed out at Identity: the same unexpired token stops working at once.
    let answer = s
        .state
        .borrow_mut()
        .answer
        .replace(b"{\"active\":false}".to_vec());
    assert_eq!(
        g.push(&me, 1, &c, vec![m("two")]),
        Err(RequestError::Unauthenticated)
    );
    s.state.borrow_mut().answer = None;
    assert_eq!(
        g.push(&me, 1, &c, vec![m("two")]),
        Err(RequestError::IdentityUnavailable)
    );
    s.state.borrow_mut().answer = answer;
    assert_eq!(g.push(&me, 1, &c, vec![m("two")]).unwrap()[0].cursor, 2);

    // After recovery the device needs a new grant and the new epoch.
    g.begin_recovery();
    g.reconcile(2, vec![grant("d1")]).unwrap();
    assert_eq!(g.epoch(&me), Ok(2));
    assert!(g.push(&me, 1, &c, vec![m("three")]).is_err());
}
