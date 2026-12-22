//! Inspect or advance one database's recovery fence over a private local socket.
//!
//! Prints one JSON object on success. Exit codes: 2 configuration, login or
//! server refused; 3 the database is already at this or a newer epoch;
//! 4 unavailable or uncertain, repeat the exact call; 5 another instance.
use open_sync_postgres::{AdmissionError, Config, FenceError, FenceStatus, RecoveryFence};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: open-sync-fence --socket DIR --port N --database NAME --login NAME \
--deadline SECONDS (status | advance --instance ID --epoch N)";

enum Failure {
    Usage,
    Admission(AdmissionError),
    Fence(FenceError),
}

fn run(args: &[String]) -> Result<FenceStatus, Failure> {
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
    let advance = match command {
        Some("status") => None,
        Some("advance") => Some((
            take("instance")?,
            take("epoch")?.parse::<u64>().map_err(|_| Failure::Usage)?,
        )),
        _ => return Err(Failure::Usage),
    };
    if !options.is_empty() {
        return Err(Failure::Usage);
    }
    let mut fence = RecoveryFence::connect(config).map_err(Failure::Admission)?;
    match advance {
        None => fence.status(),
        Some((instance, epoch)) => fence.advance(instance, epoch),
    }
    .map_err(Failure::Fence)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, message) = match run(&args) {
        Ok(s) => {
            let out = serde_json::json!({"version": 1, "instance": s.instance,
                "epoch": s.epoch, "open_here": s.open_here});
            println!("{out}");
            return ExitCode::SUCCESS;
        }
        Err(Failure::Usage) => (2, USAGE.into()),
        Err(Failure::Admission(AdmissionError::Unavailable)) => (4, "database unavailable".into()),
        Err(Failure::Admission(e)) => (2, e.to_string()),
        Err(Failure::Fence(FenceError::Invalid)) => (2, "invalid instance or epoch".into()),
        Err(Failure::Fence(FenceError::Refused)) => {
            (3, "database is at this or a newer epoch".into())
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
