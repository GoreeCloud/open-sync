//! Synthetic Identity: throwaway keys, tokens and answers made per test run.
#![allow(dead_code)]
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{KeyPair, RsaKeyPair, RSA_PKCS1_SHA256};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use open_sync_identity::{Consent, ConsentProvider, DeviceSecret, Enrollment, Outage, Policy};
use serde_json::{json, Value};
use std::sync::OnceLock;

pub const NOW: i64 = 1_800_000_000;
pub const ISSUER: &str = "https://identity.example.invalid/realms/personal";
pub const AUDIENCE: &str = "opensync-api";
pub const READ: &str = "opensync.state.read";
pub const WRITE: &str = "opensync.state.write";
pub const CLIENT: &str = "sync-desktop";
pub const MANAGE: &str = "opensync.devices.manage";
pub const ADMIN_CLIENT: &str = "sync-admin";
pub const SHIELD: &str = "shield-api";
pub const CONSENT: &str = "shield.consent.read";
pub const PURPOSE: &str = "demo-app-sync";
pub const CLEANER: &str = "opensync-cleanup";
pub const WITHDRAWALS: &str = "shield.withdrawals.read";

pub fn key(index: usize) -> &'static RsaKeyPair {
    static KEYS: OnceLock<Vec<RsaKeyPair>> = OnceLock::new();
    &KEYS.get_or_init(|| {
        (0..2)
            .map(|_| RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
            .collect()
    })[index]
}
pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn unb64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}
pub fn jwk(index: usize, kid: &str) -> Value {
    let public = key(index).public_key();
    json!({
        "kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
        "n": b64(public.modulus().big_endian_without_leading_zero()),
        "e": b64(public.exponent().big_endian_without_leading_zero()),
    })
}
pub fn header() -> Value {
    json!({"alg": "RS256", "typ": "at+jwt", "kid": "current"})
}
pub fn claims(issuer: &str, now: i64) -> Value {
    json!({
        "iss": issuer, "aud": AUDIENCE, "sub": "subject-1",
        "client_id": CLIENT, "azp": CLIENT, "jti": "token-1",
        "scope": format!("openid {READ} {WRITE}"),
        "iat": now, "exp": now + 300, "auth_time": now - 60,
    })
}
/// An operator's token. Never good for reading or writing anyone's data.
pub fn operator_claims(issuer: &str, now: i64) -> Value {
    let mut claims = claims(issuer, now);
    for (name, value) in [
        ("sub", "operator-1".into()),
        ("client_id", ADMIN_CLIENT.into()),
        ("azp", ADMIN_CLIENT.into()),
        ("scope", format!("openid {MANAGE}")),
    ] {
        claims = with(claims, name, json!(value));
    }
    claims
}
/// Sets a field, or removes it when the value is null.
pub fn with(mut base: Value, name: &str, value: Value) -> Value {
    let map = base.as_object_mut().unwrap();
    if value.is_null() {
        map.remove(name);
    } else {
        map.insert(name.into(), value);
    }
    base
}
pub fn sign(index: usize, header: &Value, claims: &Value) -> String {
    let message = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
    let pair = key(index);
    let mut signature = vec![0; pair.public_modulus_len()];
    let random = aws_lc_rs::rand::SystemRandom::new();
    pair.sign(
        &RSA_PKCS1_SHA256,
        &random,
        message.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{message}.{}", b64(signature))
}
pub fn live(claims: &Value) -> Value {
    json!({
        "active": true, "iss": claims["iss"], "sub": claims["sub"],
        "client_id": claims["client_id"], "jti": claims["jti"], "scope": claims["scope"],
    })
}
pub fn policy(issuer: &str) -> Policy {
    Policy::new(issuer, AUDIENCE, READ, WRITE, &[CLIENT]).unwrap()
}
/// What Identity gives this service in return for a person's token.
pub fn exchanged(person: &Value) -> Value {
    let mut claims = person.clone();
    for (name, value) in [
        ("aud", SHIELD),
        ("client_id", AUDIENCE),
        ("azp", AUDIENCE),
        ("scope", CONSENT),
        ("jti", "exchanged"),
    ] {
        claims = with(claims, name, json!(value));
    }
    claims
}
/// A program's token for itself: nobody signed in.
pub fn program_claims(issuer: &str, now: i64) -> Value {
    json!({
        "iss": issuer, "aud": SHIELD, "sub": "service-account-1",
        "client_id": CLEANER, "azp": CLEANER, "jti": "program-1",
        "scope": WITHDRAWALS, "iat": now, "exp": now + 300,
    })
}
pub fn program_answer(token: &str) -> Value {
    json!({"access_token": token, "token_type": "Bearer", "expires_in": 300})
}
pub fn exchange_answer(token: &str) -> Value {
    json!({
        "access_token": token, "token_type": "Bearer", "expires_in": 300,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    })
}
pub fn payload(token: &str) -> Value {
    serde_json::from_slice(&unb64(token.split('.').nth(1).unwrap())).unwrap()
}
/// GoreeShield when the person agreed to everything.
pub struct Agreed;
impl ConsentProvider for Agreed {
    fn ask(&mut self, _: &str, _: &str) -> Result<Vec<u8>, Outage> {
        Ok(br#"{"allowed":true}"#.to_vec())
    }
}
pub fn consent(policy: &Policy, provider: impl ConsentProvider + Send + 'static) -> Consent {
    let purposes = [("browser".into(), PURPOSE.into())].into();
    Consent::new(policy, SHIELD, CONSENT, purposes, Box::new(provider)).unwrap()
}
pub fn secret(byte: u8) -> DeviceSecret {
    DeviceSecret::from_bytes([byte; 32])
}
pub fn enrollment(subject: &str, account: &str, device: &str, byte: u8) -> Enrollment {
    Enrollment {
        subject: subject.into(),
        account: account.into(),
        device: device.into(),
        digest: secret(byte).digest(),
    }
}
