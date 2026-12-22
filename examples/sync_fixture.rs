//! Local synthetic integration harness, never a production transport.
use open_sync_core::Engine;
use std::io;

#[path = "support/postgres.rs"]
mod postgres;
#[path = "support/session.rs"]
mod session;
use postgres::FixtureBackend;
use session::{authority_floor, run, synthetic_account, Fixture};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (floor, backend_args) = authority_floor(&args)?;
    match backend_args {
        [] => run(Fixture::new(Engine::default(), "account".into(), floor)),
        [mode, cid, account] if mode == "--postgres-fixture" && synthetic_account(account) => run(
            Fixture::new(FixtureBackend { cid: cid.clone() }, account.clone(), floor),
        ),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid synthetic fixture arguments",
        )),
    }
}
