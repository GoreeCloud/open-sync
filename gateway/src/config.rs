//! Operator configuration. Nothing has a default and nothing here is secret;
//! the one secret, Identity's client key, stays in its own file.
use crate::Stop;
use serde::Deserialize;
use std::path::{Path, PathBuf};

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
        crate::private_json::load(path).map_err(Stop::Configuration)
    }
}
