//! The existing synthetic session harness over the native adapter.
//! Run only through ../test.sh against its disposable database.
use open_sync_postgres::{Config, PostgresBackend};
use std::{io, path::Path, time::Duration};

// Shared with the Rust 1.85 core, where the suggested as_chunks is unavailable.
#[allow(clippy::chunks_exact_to_as_chunks)]
#[path = "../../../examples/support/session.rs"]
mod session;
use session::{authority_floor, run, synthetic_account, Fixture};

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (floor, backend_args) = authority_floor(&args)?;
    match backend_args {
        [mode, socket, account] if mode == "--postgres-native" && synthetic_account(account) => {
            let config = Config::new(
                Path::new(socket),
                5432,
                "opensync_fixture",
                "open_sync_native",
                Duration::from_secs(15),
            )
            .map_err(io::Error::other)?;
            let backend = PostgresBackend::connect(config).map_err(io::Error::other)?;
            run(Fixture::new(backend, account.clone(), floor))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid synthetic fixture arguments",
        )),
    }
}
