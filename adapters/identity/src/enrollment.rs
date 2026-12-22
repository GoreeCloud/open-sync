//! Which devices belong to which person.
//!
//! Identity tokens say who signed in, not which device is calling. Each
//! enrolled device therefore has its own random secret, and the gateway keeps
//! only its SHA-256 digest. The secret is 256 random bits, so no slow password
//! hash is needed.
use crate::ConfigError;
use aws_lc_rs::{constant_time, digest, rand};
use std::collections::{BTreeMap, BTreeSet};

const MAX_ID_BYTES: usize = 256;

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

#[derive(Clone, Debug)]
pub struct Enrollment {
    /// Identity's `sub` value under the configured issuer. Never an email.
    pub subject: String,
    pub account: String,
    pub device: String,
    pub digest: DeviceDigest,
}

/// The complete, checked set. The default is empty and admits nobody.
#[derive(Default)]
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
