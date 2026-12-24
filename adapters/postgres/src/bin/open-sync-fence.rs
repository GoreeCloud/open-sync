//! Inspect or advance one database's recovery fence, set the grants of its
//! current epoch, or list and repeat deletions, over a private local socket.
//!
//! `grant` reads the complete grants from standard input, as a JSON list of
//! `[account, device, app, profile, collection]`. `restore-deletions` reads the
//! known deletions, as a JSON list of `[account, app, profile, collection, start]`,
//! and like `deletions` prints the complete list.
//!
//! Prints one JSON object on success. Exit codes: 2 configuration, login or
//! server refused; 3 the database is at another epoch;
//! 4 unavailable or uncertain, repeat the exact call; 5 another instance.
use open_sync_postgres::{
    AdmissionError, Config, Deletion, FenceError, FenceStatus, Grant, RecoveryFence,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: open-sync-fence --socket DIR --port N --database NAME --login NAME \
--deadline SECONDS (status | (advance | deletions) --instance ID --epoch N | \
(grant | restore-deletions) --instance ID --epoch N < LIST)";
/// 4096 rows of five 96-byte names fit within this bound.
const MAX_LIST: u64 = 2 * 1024 * 1024;

enum Failure {
    Usage,
    Admission(AdmissionError),
    Fence(FenceError),
}

enum Change {
    Advance,
    Grant(Vec<Grant>),
    Deletions,
    Restore(Vec<Deletion>),
}

fn given() -> Result<String, Failure> {
    let mut text = String::new();
    let mut input = std::io::stdin().lock().take(MAX_LIST + 1);
    if input.read_to_string(&mut text).is_err() || text.len() as u64 > MAX_LIST {
        return Err(Failure::Usage);
    }
    Ok(text)
}
fn state(s: FenceStatus) -> Value {
    json!({"version": 2, "instance": s.instance, "epoch": s.epoch,
        "open_here": s.open_here, "granted": s.granted})
}
fn deleted(found: Vec<Deletion>) -> Value {
    json!({"version": 1, "deletions": found})
}

fn run(args: &[String]) -> Result<Value, Failure> {
    let mut options = BTreeMap::new();
    let mut command = None;
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if let Some(name) = arg.strip_prefix("--") {
            let value = rest.next().ok_or(Failure::Usage)?;
            if options.insert(name, value.as_str()).is_some() {
                return Err(Failure::Usage);
            }
        } else if command.replace(arg.as_str()).is_some() {
            return Err(Failure::Usage);
        }
    }
    let mut take = |name: &str| options.remove(name).ok_or(Failure::Usage);
    let config = Config::new(
        Path::new(take("socket")?),
        take("port")?.parse().map_err(|_| Failure::Usage)?,
        take("database")?,
        take("login")?,
        Duration::from_secs(take("deadline")?.parse().map_err(|_| Failure::Usage)?),
    )
    .map_err(Failure::Admission)?;
    let change = match command {
        Some("status") => None,
        Some("advance") => Some(Change::Advance),
        Some("grant") => Some(Change::Grant(
            serde_json::from_str(&given()?).map_err(|_| Failure::Usage)?,
        )),
        Some("deletions") => Some(Change::Deletions),
        Some("restore-deletions") => Some(Change::Restore(
            serde_json::from_str(&given()?).map_err(|_| Failure::Usage)?,
        )),
        _ => return Err(Failure::Usage),
    };
    let target = match &change {
        None => None,
        Some(_) => Some((
            take("instance")?,
            take("epoch")?.parse::<u64>().map_err(|_| Failure::Usage)?,
        )),
    };
    if !options.is_empty() {
        return Err(Failure::Usage);
    }
    let mut fence = RecoveryFence::connect(config).map_err(Failure::Admission)?;
    match (change, target) {
        (Some(change), Some((instance, epoch))) => match change {
            Change::Advance => fence.advance(instance, epoch).map(state),
            Change::Grant(grants) => fence.grant(instance, epoch, &grants).map(state),
            Change::Deletions => fence.deletions(instance, epoch).map(deleted),
            Change::Restore(known) => fence
                .restore_deletions(instance, epoch, &known)
                .map(deleted),
        },
        _ => fence.status().map(state),
    }
    .map_err(Failure::Fence)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, message) = match run(&args) {
        Ok(out) => {
            println!("{out}");
            return ExitCode::SUCCESS;
        }
        Err(Failure::Usage) => (2, USAGE.into()),
        Err(Failure::Admission(AdmissionError::Unavailable)) => (4, "database unavailable".into()),
        Err(Failure::Admission(e)) => (2, e.to_string()),
        Err(Failure::Fence(FenceError::Invalid)) => (2, "invalid instance, epoch or list".into()),
        Err(Failure::Fence(FenceError::Refused)) => {
            (3, "database is not at this epoch, or is past it".into())
        }
        Err(Failure::Fence(FenceError::Uncertain)) => {
            (4, "outcome uncertain; repeat the exact call".into())
        }
        Err(Failure::Fence(FenceError::WrongInstance)) => {
            (5, "database belongs to another instance".into())
        }
    };
    eprintln!("{message}");
    ExitCode::from(code)
}
