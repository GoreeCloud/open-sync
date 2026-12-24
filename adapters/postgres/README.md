# Native PostgreSQL adapter

**Internal document revision:** rev.6

**Last edited:** 2026-12-24T12:55:40+00:00

Experimental native `StorageBackend` for the Open Sync recovery gateway. It speaks the PostgreSQL protocol through [tokio-postgres](https://github.com/rust-postgres/rust-postgres) and calls only the three fenced gateway routines in [`storage/postgres/schema.sql`](../../storage/postgres/schema.sql). It is tested with synthetic data against disposable databases. It is not deployed, and it is not an authentication, consent or encryption layer.

## Boundary

- **Local socket only.** The endpoint is a private Unix-domain socket directory. There is no TCP, TLS, password or token option, so the adapter cannot send credentials or data across a network. Remote databases need a separately qualified TLS and credential design.
- **No default endpoint.** Every operator supplies their own socket directory, database and login. Missing or ambiguous configuration is refused.
- **Socket checks.** The directory must not be a symlink or world-writable, and the socket must belong to the directory owner. This stops another local user from planting a listener. It does not protect against the same user or root.
- **Least privilege.** Every new session must be able to become `open_sync_gateway`. A superuser, a login with an administrative attribute, or a login that can become `open_sync_owner` or `open_sync_recovery` is refused, as are servers older than PostgreSQL 16 or running with `fsync` or `full_page_writes` disabled. `synchronous_commit` is set on for the session.
- **Recovery fence.** The backend must be bound to an instance and epoch that the database confirms, and every statement presents it again. A superseded backend can neither read nor write. See the [fence rules](../../docs/RECOVERY-GATEWAY.md#database-recovery-fence).
- **Trusted principals.** Account and device values come from the gateway. The database checks its own grants as well, but neither check proves who a caller is.

Example login for an operator-controlled database:

```sql
CREATE ROLE open_sync_native LOGIN NOINHERIT;
GRANT open_sync_gateway TO open_sync_native;
```

## Recovery fence program

`open-sync-fence` lets the recovery authority inspect or advance the fence, set the grants of its epoch, and list and repeat deletions, over the same kind of private local socket. It uses its own login, which must belong to `open_sync_recovery` and to no other Open Sync role.

```sql
CREATE ROLE open_sync_recoverer LOGIN NOINHERIT;
GRANT open_sync_recovery TO open_sync_recoverer;
```

```sh
open-sync-fence --socket DIR --port 5432 --database NAME --login open_sync_recoverer --deadline 10 status
open-sync-fence ... advance --instance ID --epoch N
open-sync-fence ... grant --instance ID --epoch N < GRANTS
open-sync-fence ... deletions --instance ID --epoch N
open-sync-fence ... restore-deletions --instance ID --epoch N < DELETIONS
```

`grant` reads the complete list from standard input, as JSON rows of `[account, device, app, profile, collection]`. Nobody can connect after an `advance` until it has run. Within one epoch it can be repeated and can only add.

`deletions` prints what people [deleted](../../docs/PROTOCOL.md#deleting-an-apps-data), as rows of `[account, app, profile, collection, start]` without content. `restore-deletions` reads such rows, repeats those that the database does not know, and prints the complete list. It works only between `advance` and `grant`.

It prints one JSON object on success. Exit codes: 2 configuration, login or server refused; 3 the database is at another epoch; 4 unavailable or uncertain, so repeat the exact call; 5 the database belongs to another instance. Use it through the [recovery supervisor](../../docs/RECOVERY-GATEWAY.md#recovery-supervisor), which reserves the epoch first. Advancing by hand with a number the ledger never reserved leaves the ledger behind the database.

## Outcomes

| Result | Meaning | Caller action |
| --- | --- | --- |
| Receipts | PostgreSQL confirmed the commit | Record the receipts |
| `Conflict`, `ReplayMismatch`, `Denied`, `Invalid`, `InvalidCursor`, `Capacity` | The whole statement rolled back | Resolve; do not blindly retry |
| `RetryTransaction` | Serialization failure, deadlock or lock timeout; rolled back | Retry the exact batch |
| `StaleEpoch` | A newer recovery owns this database, or it is still closed | Stop this gateway; never retry from it |
| `BackendUncertain` | Lost connection, expired deadline, or a response that failed validation | Retry the exact batch; it may already be committed |

The adapter never retries a write. One deadline covers the liveness probe, any reconnection and the statement. When it expires the client drops the session, and the server cancels the abandoned statement about one second later. A commit can still land in between; retrying the same mutation IDs then returns the original receipts. Error values never carry server text, payloads or identifiers beyond the documented conflict fields.

`PostgresBackend` is one serialized session and blocks its thread. Do not call it from inside an async runtime.

## Toolchain and dependencies

This crate is standalone. The core crate keeps Rust 1.85, no dependencies and an offline build.

The adapter is pinned to Rust 1.99.1 and declares 1.88 as its minimum. On December 22, 2026, no driver set that builds on Rust 1.85 was free of known advisories:

| Candidate on Rust 1.85 | Advisories |
| --- | --- |
| tokio-postgres 0.7.19, postgres-protocol 0.6.13 | RUSTSEC-2026-0385, because `ctutils` stops at 0.4.2 |
| tokio-postgres 0.7.16, postgres-protocol 0.6.10 | RUSTSEC-2026-0178, RUSTSEC-2026-0179, RUSTSEC-2026-0180 |

The committed lockfile resolves `ctutils` 0.4.9 and had no OSV or RustSec match on that date. All locked packages offer MIT, Apache-2.0, Zlib, Unlicense, BSL-1.0 or Unicode-3.0 terms. Nothing third-party is bundled in this repository. Recheck both before any release.

## Test

Docker, Python 3 and the pinned PostgreSQL image are required. The harness refuses to run as root, creates one container with no network and no published port, and removes it with its volume and socket directory. Never point it at a live database.

```sh
cd adapters/postgres
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --bins --examples
bash test.sh
```

`test.sh` runs the live adapter contract, then the same persistent client scenarios that qualify the process-bridge fixture, this time through the native driver. The live contract covers commit, replay, conflict and paging; the largest batch; database-side denial; refused logins; competing writers; a terminated session; a killed server; a frozen server; a commit that lands after the client's deadline; a superseded backend; a fence advanced while an abandoned write is still running; separate gateway and recovery logins; and the recovery supervisor killed between its steps.

## Not qualified

TLS or remote databases, production credentials, connection pooling, load, fencing across several databases, encrypted payloads, schema migration, production backup and restore, and authenticated Identity or consent. These remain open release gates; see the [roadmap](../../docs/ROADMAP.md) and [issue #27](https://github.com/GoreeCloud/open-sync/issues/27).
