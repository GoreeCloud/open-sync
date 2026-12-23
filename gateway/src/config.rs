//! Operator configuration. Nothing has a default and nothing here is secret;
//! the one secret, Identity's client key, stays in its own file.
use crate::Stop;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub instance: String,
    /// Absolute path of the client socket, in a private directory.
    pub listen: PathBuf,
    pub postgres: Postgres,
    pub identity: Identity,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Postgres {
    pub socket: PathBuf,
    pub port: u16,
    pub database: String,
    pub login: String,
    pub deadline_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub issuer: String,
    pub audience: String,
    pub read_scope: String,
    pub write_scope: String,
    pub clients: Vec<String>,
    pub key_file: PathBuf,
    pub roots_file: PathBuf,
}
impl Config {
    /// The file decides whom to trust, so nobody else may be able to change it.
    pub fn load(path: &Path) -> Result<Self, Stop> {
        let bad = |_| Stop::Configuration("cannot read the configuration file");
        let link = fs::symlink_metadata(path).map_err(bad)?;
        let file = File::open(path).map_err(bad)?;
        let meta = file.metadata().map_err(bad)?;
        if !link.is_file()
            || (meta.dev(), meta.ino()) != (link.dev(), link.ino())
            || meta.mode() & 0o022 != 0
        {
            return Err(Stop::Configuration(
                "configuration must be a regular file that only its owner can change",
            ));
        }
        let mut text = String::new();
        file.take(MAX_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(bad)?;
        if text.len() as u64 > MAX_BYTES {
            return Err(Stop::Configuration("configuration file is too large"));
        }
        serde_json::from_str(&text)
            .map_err(|_| Stop::Configuration("configuration has a missing or unknown setting"))
    }
}
