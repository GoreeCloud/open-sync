//! `open-sync-operator`: says which operator an access token belongs to.
//!
//! Reads one token from standard input and prints one JSON object. Changes
//! nothing and keeps nothing. `storage/sqlite/recovery_supervisor.py` runs it
//! before every change that needs an operator.
//!
//! Exit codes: 2 configuration; 3 Identity is unavailable; 4 not an operator
//! who signed in within the last five minutes.
#[path = "../private_json.rs"]
mod private_json;

use open_sync_core::auth::AuthError;
use open_sync_identity::{
    ConnectError, HttpsIdentity, OperatorCheck, SystemClock, MAX_TOKEN_BYTES,
};
use serde::Deserialize;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer: String,
    audience: String,
    scope: String,
    clients: Vec<String>,
    operators: Vec<String>,
    key_file: PathBuf,
    roots_file: PathBuf,
}

/// Exit code and a fixed text that is safe to log.
type Stop = (u8, &'static str);

fn run() -> Result<String, Stop> {
    let given: Vec<_> = std::env::args_os().skip(1).collect();
    let path = match given.as_slice() {
        [flag, path] if flag == "--config" => PathBuf::from(path),
        _ => return Err((2, "usage: open-sync-operator --config FILE < TOKEN")),
    };
    let c: Config = private_json::load(&path).map_err(|e| (2, e))?;
    let clients: Vec<_> = c.clients.iter().map(String::as_str).collect();
    let operators: Vec<_> = c.operators.iter().map(String::as_str).collect();
    let mut token = String::new();
    std::io::stdin()
        .take(MAX_TOKEN_BYTES as u64 + 1)
        .read_to_string(&mut token)
        .map_err(|_| (4, "unreadable token"))?;
    let identity = HttpsIdentity::connect(&c.issuer, &c.audience, &c.key_file, &c.roots_file)
        .map_err(|e| match e {
            ConnectError::Configuration(e) => (2, e.0),
            ConnectError::Unavailable => (3, "Identity is unavailable"),
        })?;
    OperatorCheck::new(
        &c.issuer,
        &c.audience,
        &c.scope,
        &clients,
        &operators,
        identity,
        SystemClock::default(),
    )
    .map_err(|e| (2, e.0))?
    .check(&token)
    .map_err(|refused| match refused.error {
        AuthError::Unavailable => (3, "Identity is unavailable"),
        _ => (4, refused.reason),
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(operator) => {
            println!(
                "{}",
                serde_json::json!({"version": 1, "operator": operator})
            );
            ExitCode::SUCCESS
        }
        Err((code, why)) => {
            eprintln!("open-sync-operator: {why}");
            ExitCode::from(code)
        }
    }
}
