//! This service's own key for signing in to Identity (RFC 7523, ES256).
//!
//! Identity holds only the public half. The file is made by Identity's
//! `client-key` tool. `jsonwebtoken` signs; nothing here is a new format.
use crate::ConfigError;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use aws_lc_rs::{digest, rand};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rustls::pki_types::{pem::PemObject, PrivatePkcs8KeyDer};
use serde_json::json;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const BEGIN: &[u8] = b"-----BEGIN ";
const LIFETIME_SECONDS: u64 = 60;
const MAX_FILE_BYTES: u64 = 4096;

/// Deliberately has no `Debug` or `Clone`.
pub(crate) struct ClientKey {
    signer: EncodingKey,
    id: String,
}
impl ClientKey {
    /// One PKCS #8 P-256 key in a file that only its owner can read.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let pem = read_private(path)?;
        let wrong = ConfigError("client key must be one PKCS #8 P-256 key");
        if pem.windows(BEGIN.len()).filter(|w| *w == BEGIN).count() != 1 {
            return Err(wrong);
        }
        let key = PrivatePkcs8KeyDer::from_pem_slice(&pem).map_err(|_| wrong)?;
        let der = key.secret_pkcs8_der();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der).map_err(|_| wrong)?;
        // An uncompressed point: one marker byte, then 32 bytes each of x and y.
        let point = pair.public_key().as_ref();
        let [x, y] = [&point[1..33], &point[33..65]].map(|v| URL_SAFE_NO_PAD.encode(v));
        // RFC 7638: the key ID is the digest of exactly these members.
        let named = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let id = URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, named.as_bytes()));
        Ok(Self {
            signer: EncodingKey::from_ec_der(der),
            id,
        })
    }

    /// A new proof for one request. It names one issuer, so another refuses it.
    pub fn assertion(&self, client_id: &str, issuer: &str, now: u64) -> Option<String> {
        let mut unique = [0; 24];
        rand::fill(&mut unique).ok()?;
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.id.clone());
        let claims = json!({
            "iss": client_id, "sub": client_id, "aud": issuer,
            "jti": URL_SAFE_NO_PAD.encode(unique),
            "iat": now, "exp": now + LIFETIME_SECONDS,
        });
        encode(&header, &claims, &self.signer).ok()
    }
}

/// A regular file, not a link, that nobody but its owner can read.
fn read_private(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let unreadable = |_| ConfigError("cannot read the client key file");
    let link = fs::symlink_metadata(path).map_err(unreadable)?;
    if !link.is_file() {
        return Err(ConfigError("client key must be a regular file"));
    }
    let file = File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if (meta.dev(), meta.ino()) != (link.dev(), link.ino()) || !meta.is_file() {
        return Err(ConfigError("client key file changed while opening"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(ConfigError("client key file is open to other users"));
    }
    let mut data = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(unreadable)?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(ConfigError("client key file is too large"));
    }
    Ok(data)
}
