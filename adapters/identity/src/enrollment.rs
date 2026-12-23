//! Which devices belong to which person.
//!
//! Identity tokens say who signed in, not which device is calling. Each
//! enrolled device therefore has its own random secret, and the gateway keeps
//! only its SHA-256 digest. The secret is 256 random bits, so no slow password
//! hash is needed.
use crate::ConfigError;
use aws_lc_rs::{constant_time, digest, rand};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_ID_BYTES: usize = 256;
const MAX_DEVICES: usize = 128;
const MAX_DOCUMENT_BYTES: usize = 128 * 1024;

/// Held by the device. Deliberately has no `Debug` or `Clone`.
pub struct DeviceSecret([u8; 32]);
impl DeviceSecret {
    pub fn generate() -> Result<Self, ConfigError> {
        let mut bytes = [0; 32];
        rand::fill(&mut bytes).map_err(|_| ConfigError("no secure random source"))?;
        Ok(Self(bytes))
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// For handing the secret to its device once. Do not log or store it here.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn digest(&self) -> DeviceDigest {
        let mut out = [0; 32];
        out.copy_from_slice(digest::digest(&digest::SHA256, &self.0).as_ref());
        DeviceDigest(out)
    }
}

/// Held by the gateway.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DeviceDigest(pub [u8; 32]);
impl DeviceDigest {
    /// Exactly 64 lowercase hexadecimal digits, as shown to the operator.
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let value = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let mut out = [0; 32];
        for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = value(pair[0])? << 4 | value(pair[1])?;
        }
        Some(Self(out))
    }
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Debug)]
pub struct Enrollment {
    /// Identity's `sub` value under the configured issuer. Never an email.
    pub subject: String,
    pub account: String,
    pub device: String,
    pub digest: DeviceDigest,
}

/// The complete, checked set. The default is empty and admits nobody.
#[derive(Clone, Default)]
pub struct Enrollments(BTreeMap<(String, String), (String, DeviceDigest)>);
impl Enrollments {
    /// One person owns one account, and no secret is shared between devices.
    pub fn new(list: Vec<Enrollment>) -> Result<Self, ConfigError> {
        let mut devices = BTreeMap::new();
        let mut account_of = BTreeMap::new();
        let mut subject_of = BTreeMap::new();
        let mut digests = BTreeSet::new();
        for e in list {
            if [&e.subject, &e.account, &e.device]
                .iter()
                .any(|v| v.trim().is_empty() || v.len() > MAX_ID_BYTES)
            {
                return Err(ConfigError("enrollment identifier is empty or too long"));
            }
            if *account_of
                .entry(e.subject.clone())
                .or_insert(e.account.clone())
                != e.account
                || *subject_of
                    .entry(e.account.clone())
                    .or_insert(e.subject.clone())
                    != e.subject
            {
                return Err(ConfigError("one person must have exactly one account"));
            }
            if !digests.insert(e.digest.clone()) {
                return Err(ConfigError("two devices share a secret"));
            }
            if devices
                .insert((e.subject, e.device), (e.account, e.digest))
                .is_some()
            {
                return Err(ConfigError("a device is enrolled twice"));
            }
        }
        Ok(Self(devices))
    }
    /// Reads the recovery authority's document for exactly this instance and
    /// epoch. Anything missing, damaged, unknown or from another epoch refuses
    /// the whole set.
    pub fn from_document(body: &[u8], instance: &str, epoch: u64) -> Result<Self, ConfigError> {
        let damaged = ConfigError("enrollment document is damaged");
        if body.len() > MAX_DOCUMENT_BYTES {
            return Err(damaged);
        }
        let document: Value = serde_json::from_slice(body).map_err(|_| damaged)?;
        let fields = document
            .as_object()
            .filter(|f| f.len() == 4)
            .ok_or(damaged)?;
        if fields.get("version").and_then(Value::as_u64) != Some(1) {
            return Err(damaged);
        }
        if fields.get("instance").and_then(Value::as_str) != Some(instance)
            || fields.get("epoch").and_then(Value::as_u64) != Some(epoch)
        {
            return Err(ConfigError("enrollments are for another instance or epoch"));
        }
        let rows = fields.get("devices").and_then(Value::as_array);
        let list = rows
            .filter(|r| r.len() <= MAX_DEVICES)
            .ok_or(damaged)?
            .iter()
            .map(|row| {
                let row: Option<Vec<&str>> = row.as_array()?.iter().map(Value::as_str).collect();
                let [account, device, subject, digest] = row?[..] else {
                    return None;
                };
                Some(Enrollment {
                    subject: subject.into(),
                    account: account.into(),
                    device: device.into(),
                    digest: DeviceDigest::from_hex(digest)?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(damaged)?;
        Self::new(list)
    }
    /// Whose device holds this secret. Enough to decide who waits for whom, but
    /// not who is calling: that also needs a live sign-in.
    pub fn owner(&self, device: &str, secret: &DeviceSecret) -> Option<&str> {
        let given = secret.digest();
        self.0
            .iter()
            .filter(|((_, name), _)| name == device)
            .find(|(_, (_, digest))| {
                constant_time::verify_slices_are_equal(&given.0, &digest.0).is_ok()
            })
            .map(|(_, (account, _))| account.as_str())
    }
    pub(crate) fn account(
        &self,
        subject: &str,
        device: &str,
        secret: &DeviceSecret,
    ) -> Option<&str> {
        let (account, expected) = self.0.get(&(subject.to_owned(), device.to_owned()))?;
        constant_time::verify_slices_are_equal(&secret.digest().0, &expected.0)
            .ok()
            .map(|()| account.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_names_its_owner_only_together_with_its_device() {
        let secret = |n: u8| DeviceSecret::from_bytes([n; 32]);
        let enrolled = |person: &str, device: &str, n| Enrollment {
            subject: format!("subject-{person}"),
            account: person.into(),
            device: device.into(),
            digest: secret(n).digest(),
        };
        let all = Enrollments::new(vec![
            enrolled("alex", "phone", 1),
            enrolled("alex", "laptop", 2),
            enrolled("blair", "phone", 3),
        ])
        .unwrap();
        assert_eq!(all.owner("phone", &secret(1)), Some("alex"));
        assert_eq!(all.owner("phone", &secret(3)), Some("blair"));
        assert_eq!(all.owner("laptop", &secret(2)), Some("alex"));
        for (device, n) in [("laptop", 1), ("phone", 2), ("phone", 4), ("tablet", 1)] {
            assert_eq!(all.owner(device, &secret(n)), None, "{device} {n}");
        }
    }
}
