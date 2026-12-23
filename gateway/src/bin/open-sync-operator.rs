//! `open-sync-operator`: says which operator is signed in, for one change.
//!
//! With `--sign-in` it reads the change as JSON from standard input, shows it
//! on a page of this machine and lets the operator sign in with the browser.
//! Without it, it reads one access token from standard input. Either way it
//! prints one JSON object, changes nothing and keeps nothing.
//! `storage/sqlite/recovery_supervisor.py` runs it before every change that
//! needs an operator.
//!
//! Exit codes: 2 configuration; 3 Identity is unavailable; 4 not an operator
//! who signed in within the last five minutes; 5 something else uses the port.
#[path = "../sign_in_page.rs"]
mod page;
#[path = "../private_json.rs"]
mod private_json;
#[path = "../sign_in_server.rs"]
mod server;

use open_sync_core::auth::AuthError;
use open_sync_identity::{
    random_text, ConnectError, HttpsIdentity, OperatorCheck, SignIn, SignInError, SystemClock,
    MAX_TOKEN_BYTES,
};
use page::{Change, Ending};
use serde::Deserialize;
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;

const MAX_CHANGE: u64 = 64 * 1024;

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
    /// The app and the port for signing in with the browser.
    sign_in: Option<Browser>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Browser {
    client: String,
    port: u16,
}

/// Exit code and a fixed text that is safe to log.
type Stop = (u8, &'static str);
const DOWN: Stop = (3, "Identity is unavailable");

fn connected<T>(result: Result<T, ConnectError>) -> Result<T, Stop> {
    result.map_err(|e| match e {
        ConnectError::Configuration(e) => (2, e.0),
        ConnectError::Unavailable => DOWN,
    })
}

fn run() -> Result<String, Stop> {
    let given: Vec<_> = std::env::args_os().skip(1).collect();
    let (path, browser) = match given.as_slice() {
        [flag, path] if flag == "--config" => (PathBuf::from(path), false),
        [flag, path, how] if flag == "--config" && how == "--sign-in" => (path.into(), true),
        _ => {
            return Err((
                2,
                "usage: open-sync-operator --config FILE [--sign-in] < TOKEN OR CHANGE",
            ))
        }
    };
    let c: Config = private_json::load(&path).map_err(|e| (2, e))?;
    let clients: Vec<_> = c.clients.iter().map(String::as_str).collect();
    let operators: Vec<_> = c.operators.iter().map(String::as_str).collect();
    let identity = connected(HttpsIdentity::connect(
        &c.issuer,
        &c.audience,
        &c.key_file,
        &c.roots_file,
    ))?;
    let mut check = OperatorCheck::new(
        &c.issuer,
        &c.audience,
        &c.scope,
        &clients,
        &operators,
        identity,
        SystemClock::default(),
    )
    .map_err(|e| (2, e.0))?;
    if browser {
        return sign_in(&c, check);
    }
    let mut token = String::new();
    std::io::stdin()
        .take(MAX_TOKEN_BYTES as u64 + 1)
        .read_to_string(&mut token)
        .map_err(|_| (4, "unreadable token"))?;
    check.check(&token).map_err(|refused| match refused.error {
        AuthError::Unavailable => DOWN,
        _ => (4, refused.reason),
    })
}

fn sign_in(
    c: &Config,
    mut check: OperatorCheck<HttpsIdentity, SystemClock>,
) -> Result<String, Stop> {
    let app = c.sign_in.as_ref().ok_or((2, "sign-in is not set up"))?;
    if !c.clients.contains(&app.client) {
        return Err((2, "the sign-in app must be one of the accepted apps"));
    }
    let mut text = Vec::new();
    std::io::stdin()
        .take(MAX_CHANGE)
        .read_to_end(&mut text)
        .map_err(|_| (2, "unreadable change"))?;
    let change: Change = serde_json::from_slice(&text).map_err(|_| (2, "unreadable change"))?;
    let app = connected(SignIn::connect(
        &c.issuer,
        &app.client,
        &c.scope,
        app.port,
        &c.roots_file,
    ))?;
    let port = c.sign_in.as_ref().map_or(0, |b| b.port);
    let listener = server::listen(port).map_err(|_| (5, "the sign-in port is in use"))?;
    let random = (2, "no random numbers");
    let (attempt, key) = (app.begin().ok_or(random)?, random_text().ok_or(random)?);

    // Ended after the browser has its answer, so that nobody waits for it.
    let (keep, sessions) = mpsc::channel();
    let app = std::sync::Arc::new(app);
    let asker = app.clone();
    let finish = Box::new(move |attempt, code: String| {
        let session = asker.finish(attempt, &code).map_err(|e| match e {
            SignInError::Refused => Ending::NotFinished,
            SignInError::Unavailable => Ending::Unavailable,
        })?;
        let checked = check.check(&session.access_token);
        let _ = keep.send(session);
        checked.map_err(|refused| match refused.error {
            AuthError::Unavailable => Ending::Unavailable,
            _ => Ending::NotAnOperator,
        })
    });
    let outcome = server::wait(
        listener,
        server::Visit {
            issuer: &c.issuer,
            change: &change,
            key: &key,
            attempt,
            finish,
        },
        |address| {
            eprintln!(
                "To sign in, open this link in a browser on this computer:\n\n  {address}\n\n\
                 From another computer, first run: ssh -N -L {port}:127.0.0.1:{port} THIS-COMPUTER\n\
                 It works once, for five minutes. Ctrl+C stops, and nothing changes."
            );
        },
        server::PATIENCE,
    );
    if let Ok(session) = sessions.try_recv() {
        app.end(session);
    }
    outcome.map_err(|ending| match ending {
        Ending::Unavailable => DOWN,
        Ending::NotAnOperator => (4, "this account is not an operator"),
        _ => (4, "nobody signed in"),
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
