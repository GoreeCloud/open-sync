//! `open-sync-gateway`: serves devices on a private local socket.
//!
//! Started only by `storage/sqlite/gateway_launcher.py`, which talks to it over
//! standard input and output. It stays closed until the launcher hands over a
//! new epoch, and it stops as soon as the launcher goes away.
mod config;
mod door;
mod private_json;
mod server;
mod service;
mod turns;
mod visitors;
mod wire;

use config::Config;
use door::Door;
use open_sync_identity::{
    Asking, ConnectError, Consent, HttpsConsent, HttpsIdentity, IdentityAuthenticator, Policy,
    SystemClock, Withdrawals,
};
use open_sync_postgres::{AdmissionError, PostgresBackend};
use serde::Deserialize;
use serde_json::{json, Value};
use server::Endpoint;
use service::{Handover, Service};
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use visitors::Caller;

/// The launcher gives up after 30 seconds without an answer, and it may have to
/// wait for one request: six answers from Identity and GoreeShield, with three
/// seconds each, and the database.
const MAX_DATABASE_SECONDS: u64 = 10;
/// More than the largest ledger state: grants, devices and escaping.
const MAX_ORDER: u64 = 8 * 1024 * 1024;

/// Between two looks for withdrawals that are old enough, and after one that got
/// no answer. The first look is right after the start.
const CLEANUP: Duration = Duration::from_secs(6 * 60 * 60);
const CLEANUP_RETRY: Duration = Duration::from_secs(10 * 60);

/// Why the program ended. The texts are fixed and safe to log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    Configuration(&'static str),
    Unavailable(&'static str),
    AlreadyRunning,
    Launcher(&'static str),
}
impl Stop {
    fn code(self) -> u8 {
        match self {
            Self::Configuration(_) => 2,
            Self::Unavailable(_) => 3,
            Self::AlreadyRunning => 4,
            Self::Launcher(_) => 5,
        }
    }
    fn text(self) -> &'static str {
        match self {
            Self::Configuration(why) | Self::Unavailable(why) | Self::Launcher(why) => why,
            Self::AlreadyRunning => "another gateway already serves this socket",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Order {
    Open(Handover),
    Update(Handover),
    Status,
}

fn arguments() -> Result<(PathBuf, u64), Stop> {
    let given: Vec<_> = std::env::args_os().skip(1).collect();
    match given.as_slice() {
        [a, config, b, floor] if a == "--config" && b == "--floor" => floor
            .to_str()
            .and_then(|f| f.parse().ok())
            .map(|floor| (config.into(), floor)),
        _ => None,
    }
    .ok_or(Stop::Configuration(
        "usage: open-sync-gateway --config FILE --floor EPOCH",
    ))
}

type Running = Service<PostgresBackend, HttpsIdentity, SystemClock>;

/// Everything that can fail without touching the recovery epoch.
fn prepare() -> Result<(Endpoint, Running), Stop> {
    let (path, floor) = arguments()?;
    let config = Config::load(&path)?;
    let endpoint = Endpoint::claim(&config.listen)?;
    let wrong = Stop::Configuration;

    let i = &config.identity;
    let clients: Vec<_> = i.clients.iter().map(String::as_str).collect();
    let policy = Policy::new(
        &i.issuer,
        &i.audience,
        &i.read_scope,
        &i.write_scope,
        &clients,
    )
    .map_err(|e| wrong(e.0))?;
    let (c, w) = (config.consent, config.withdrawals);
    let shield = HttpsConsent::new(&c.address, &c.roots_file).map_err(|e| wrong(e.0))?;
    let asking = Asking::new(
        &i.issuer,
        &c.audience,
        &w.scope,
        &w.client,
        c.purposes.clone(),
        Box::new(shield.clone()),
    )
    .map_err(|e| wrong(e.0))?;
    let consent = Consent::new(&policy, &c.audience, &c.scope, c.purposes, Box::new(shield))
        .map_err(|e| wrong(e.0))?;
    let connect = |client: &str, key_file: &PathBuf| {
        HttpsIdentity::connect(&i.issuer, client, key_file, &i.roots_file).map_err(|e| match e {
            ConnectError::Configuration(e) => wrong(e.0),
            ConnectError::Unavailable => Stop::Unavailable("Identity is unavailable"),
        })
    };
    let (devices, cleaner) = (
        connect(&i.audience, &i.key_file)?,
        connect(&w.client, &w.key_file)?,
    );
    let checks = IdentityAuthenticator::new(policy, consent, devices, SystemClock::default());
    let withdrawals = Withdrawals::new(asking, cleaner, SystemClock::default());

    let p = &config.postgres;
    if p.deadline_seconds > MAX_DATABASE_SECONDS {
        return Err(wrong("the database deadline may be at most 10 seconds"));
    }
    let database = open_sync_postgres::Config::new(
        &p.socket,
        p.port,
        &p.database,
        &p.login,
        Duration::from_secs(p.deadline_seconds),
    )
    .and_then(PostgresBackend::connect)
    .map_err(|e| match e {
        AdmissionError::Unavailable => Stop::Unavailable("the database is unavailable"),
        AdmissionError::InvalidConfig => wrong("invalid database settings"),
        AdmissionError::UnsafeSocketDirectory => wrong("unsafe database socket directory"),
        AdmissionError::PrivilegedLogin => wrong("the database login is over-privileged"),
        AdmissionError::UnqualifiedServer => wrong("the database server is not qualified"),
    })?;
    let service = Service::new(
        database,
        checks,
        withdrawals,
        config.locked_by_app,
        &config.instance,
        floor,
    )
    .map_err(|_| wrong("invalid instance"))?;
    Ok((endpoint, service))
}

fn tell(value: &Value) -> Result<(), Stop> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value}")
        .and_then(|()| out.flush())
        .map_err(|_| Stop::Launcher("the launcher stopped listening"))
}

/// Obeys the launcher until it closes standard input.
fn run(endpoint: Endpoint, service: Running) -> Result<(), Stop> {
    let path = endpoint.path().to_owned();
    let mut endpoint = Some(endpoint);
    let result = obey(&mut endpoint, service);
    if endpoint.is_none() {
        // The serving thread holds the lock until the process ends.
        let _ = std::fs::remove_file(path);
    }
    result
}
fn obey(endpoint: &mut Option<Endpoint>, service: Running) -> Result<(), Stop> {
    let door = Arc::new(Door::new(service));
    let mut orders = std::io::stdin().lock();
    tell(&json!({"ready": true}))?;
    loop {
        let mut line = Vec::new();
        let n = (&mut orders)
            .take(MAX_ORDER)
            .read_until(b'\n', &mut line)
            .map_err(|_| Stop::Launcher("cannot read from the launcher"))?;
        if n == 0 {
            return Ok(());
        }
        let order = serde_json::from_slice(&line)
            .map_err(|_| Stop::Launcher("unreadable order from the launcher"))?;
        let broken = |_| Stop::Launcher("a request failed unexpectedly");
        let done = match (order, &mut *endpoint) {
            (Order::Status, _) => {
                tell(&door.status().map_err(broken)?)?;
                continue;
            }
            (Order::Open(from), waiting @ Some(_)) => {
                let done = door.open(&from).map_err(broken)?;
                if done.is_ok() {
                    let cleaner = door.clone();
                    std::thread::spawn(move || loop {
                        let answered = cleaner
                            .clean_up()
                            .unwrap_or_else(|_| std::process::exit(70));
                        if !answered {
                            eprintln!("open-sync-gateway: withdrawals could not be checked; nothing was deleted, trying again in 10 minutes");
                        }
                        std::thread::sleep(if answered { CLEANUP } else { CLEANUP_RETRY });
                    });
                    let (endpoint, door) = (waiting.take(), door.clone());
                    std::thread::spawn(move || {
                        if let Some(endpoint) = endpoint {
                            endpoint.serve(move |body| {
                                let Some(request) = wire::parse(body) else {
                                    return (None, Caller::Stranger);
                                };
                                let done = door.ask(request);
                                let (answer, caller) =
                                    done.unwrap_or_else(|_| std::process::exit(70));
                                (Some(answer), caller)
                            });
                        }
                    });
                }
                done
            }
            (Order::Update(from), None) => door.update(&from).map_err(broken)?,
            _ => return Err(Stop::Launcher("order out of sequence")),
        };
        match done {
            Ok(()) => tell(&json!({"done": true}))?,
            Err(refused) => {
                tell(&json!({"refused": refused.0}))?;
                return Err(Stop::Launcher(refused.0));
            }
        }
    }
}

fn main() -> ExitCode {
    match prepare().and_then(|(endpoint, service)| run(endpoint, service)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(stop) => {
            eprintln!("open-sync-gateway: {}", stop.text());
            ExitCode::from(stop.code())
        }
    }
}
