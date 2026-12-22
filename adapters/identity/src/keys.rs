//! Identity's public signing keys, cached for at most five minutes.
use crate::{rejected, unavailable, IdentityProvider, Outage, Refusal};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse};
use jsonwebtoken::DecodingKey;
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

const KEEP: Duration = Duration::from_secs(300);
/// Shortest gap between downloads caused by unknown key IDs, so that invented
/// key IDs cannot be used to flood Identity.
const UNKNOWN_KEY_GAP: Duration = Duration::from_secs(30);
/// Shortest gap after a failed download.
const FAILURE_GAP: Duration = Duration::from_secs(5);
const MIN_MODULUS_BYTES: usize = 256;

type Keys = BTreeMap<String, DecodingKey>;

#[derive(Default)]
pub(crate) struct KeyCache {
    keys: Option<(Keys, Duration)>,
    last_attempt: Option<(Duration, bool)>,
}
impl KeyCache {
    pub fn get(
        &mut self,
        kid: &str,
        provider: &mut impl IdentityProvider,
        now: Duration,
    ) -> Result<DecodingKey, Refusal> {
        let fresh = match &self.keys {
            Some((keys, fetched)) if now.saturating_sub(*fetched) < KEEP => {
                if let Some(key) = keys.get(kid) {
                    return Ok(key.clone());
                }
                true
            }
            _ => false,
        };
        match self.last_attempt {
            Some((at, false)) if now.saturating_sub(at) < FAILURE_GAP => {
                return Err(unavailable("keys"));
            }
            Some((at, true)) if fresh && now.saturating_sub(at) < UNKNOWN_KEY_GAP => {
                return Err(rejected("unknown_key"));
            }
            _ => {}
        }
        let fetched = provider.fetch_keys().and_then(|body| parse(&body));
        self.last_attempt = Some((now, fetched.is_ok()));
        let keys = fetched.map_err(|Outage| unavailable("keys"))?;
        let found = keys.get(kid).cloned();
        self.keys = Some((keys, now));
        found.ok_or(rejected("unknown_key"))
    }
}

/// Keeps RSA signing keys only. A set that is malformed, has no usable key, has a
/// short signing key or repeats a key ID is treated as an outage, never as a partial answer.
fn parse(body: &[u8]) -> Result<Keys, Outage> {
    let set: Value = serde_json::from_slice(body).map_err(|_| Outage)?;
    let list = set.get("keys").and_then(Value::as_array).ok_or(Outage)?;
    let mut keys = Keys::new();
    for value in list {
        // Key types this library does not know are not ours to use.
        let Ok(jwk) = serde_json::from_value::<Jwk>(value.clone()) else {
            continue;
        };
        let common = &jwk.common;
        let AlgorithmParameters::RSA(rsa) = &jwk.algorithm else {
            continue;
        };
        let usable = common
            .public_key_use
            .as_ref()
            .is_none_or(|u| *u == PublicKeyUse::Signature)
            && common
                .key_algorithm
                .as_ref()
                .is_none_or(|a| *a == KeyAlgorithm::RS256)
            && common
                .key_operations
                .as_ref()
                .is_none_or(|o| o.contains(&KeyOperations::Verify));
        let Some(kid) = common.key_id.clone().filter(|k| usable && !k.is_empty()) else {
            continue;
        };
        let modulus = URL_SAFE_NO_PAD.decode(&rsa.n).map_err(|_| Outage)?;
        if modulus.len() < MIN_MODULUS_BYTES || modulus[0] == 0 {
            return Err(Outage);
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| Outage)?;
        if keys.insert(kid, key).is_some() {
            return Err(Outage);
        }
    }
    if keys.is_empty() {
        return Err(Outage);
    }
    Ok(keys)
}
