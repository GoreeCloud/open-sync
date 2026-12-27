//! Locks what an app synchronizes before it leaves the device.
//!
//! Each person has one [`SyncCode`]. An app turns it into its own [`Keys`] and
//! forgets the code. The server never sees either, so it stores what it
//! cannot read. The format is described in the README.
//!
//! This library does no cryptography of its own. It uses XChaCha20-Poly1305
//! and BLAKE2b from RustCrypto. It is experimental: made-up data only.
#![forbid(unsafe_code)]

#[cfg(feature = "keys")]
mod change;
#[cfg(feature = "keys")]
mod code;
mod form;
#[cfg(feature = "keys")]
mod value;

#[cfg(feature = "keys")]
pub use change::{ChangeError, Found, Held, Keys, Sender};
#[cfg(feature = "keys")]
pub use code::{NoRandomness, SyncCode};
pub use form::{is_sealed, KeyName, MAX_CONTENT, MAX_SEALED};
#[cfg(feature = "keys")]
pub use value::{OpenError, Place, SealError};
