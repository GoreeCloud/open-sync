//! Operator configuration. Nothing has a default and nothing here is secret;
//! the secrets, two client keys for Identity, stay in files of their own.
use crate::Stop;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub instance: String,
    /// Absolute path of the client socket, in a private directory.
    pub listen: PathBuf,
    pub postgres: Postgres,
    pub identity: Identity,
    pub consent: Consent,
    pub withdrawals: Withdrawals,
    /// Apps that lock their content in a form of their own, such as a vault.
    pub locked_by_app: BTreeSet<String>,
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
/// GoreeShield, and its purpose for each app.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub address: String,
    pub audience: String,
    pub scope: String,
    pub purposes: BTreeMap<String, String>,
    pub roots_file: PathBuf,
}
/// The program that deletes data after a withdrawal. It asks GoreeShield as
/// itself, so it has its own client and key at Identity.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawals {
    pub client: String,
    pub scope: String,
    pub key_file: PathBuf,
}
impl Config {
    /// The file decides whom to trust, so nobody else may be able to change it.
    pub fn load(path: &Path) -> Result<Self, Stop> {
        crate::private_json::load(path).map_err(Stop::Configuration)
    }
}
