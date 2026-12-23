# Open Sync gateway program

**Internal document revision:** rev.1

**Last edited:** 2026-12-23

`open-sync-gateway` joins the [PostgreSQL adapter](../adapters/postgres/README.md), the [Identity adapter](../adapters/identity/README.md) and the core gateway into one program. Devices reach it through a private Unix socket on the same machine. It is experimental, tested with synthetic people and disposable services, and not deployed.

## Start and stop

Start it only through the launcher, as the owner of the recovery ledger and witness:

```sh
python3 -B storage/sqlite/gateway_launcher.py \
  --ledger LEDGER --witness WITNESS --instance ID --fence-program PATH \
  --socket DIR --database NAME --login open_sync_recoverer \
  --gateway-program PATH --config FILE
```

1. The launcher compares the ledger, the witness and the database. If recovery is not allowed, it stops here.
2. It starts the program, which claims its socket and connects to Identity and the database. If any of that fails, the launcher stops and **nothing has changed**: an older gateway keeps running.
3. It runs a [recovery](../docs/RECOVERY-GATEWAY.md#recovery-supervisor): a new epoch, older gateways locked out, and the grants and [approved devices](../docs/RECOVERY-GATEWAY.md#approved-devices) handed over. Only then does the program answer devices.
4. It looks at the ledger every few seconds. A newly approved device can join without a restart. After a removal, a lock-out or any other newer epoch, it stops.

The launcher does not start again by itself, because a lock-out must stay a lock-out. If the launcher ends for any reason, even by force, the program ends too.

It prints one JSON object per line.

| State | Exit code | Meaning |
| --- | --- | --- |
| `serving` | | Devices can connect |
| `stopped` | 0 | Interrupted by the operator |
| `superseded` | 1 | A newer epoch exists. Start again unless the lock-out was intended |
| `gateway-failed`, `authority-unusable` | 1 | The program or the ledger failed. Look into it first |
| Any [recovery state](../docs/RECOVERY-GATEWAY.md#recovery-supervisor) | 1 | Recovery was not allowed |
| `not-started` | 3 | `configuration`, `unavailable`, `already-running` or `gateway`. The program's fixed error text is on standard error |

`already-running`, `unavailable` and `configuration` come before the recovery, so they change nothing.

## Configuration

One JSON file that only its owner can change. Every setting is required, and an unknown one is refused.

```json
{
  "instance": "ID",
  "listen": "/private/directory/gateway.sock",
  "postgres": {"socket": "DIR", "port": 5432, "database": "NAME", "login": "open_sync_native", "deadline_seconds": 5},
  "identity": {
    "issuer": "https://identity.example.invalid/realms/personal", "audience": "opensync-api",
    "read_scope": "opensync.state.read", "write_scope": "opensync.state.write",
    "clients": ["APP"], "key_file": "FILE", "roots_file": "FILE"
  }
}
```

The socket's directory must be private to one user. That user's programs can connect, but each request still needs a sign-in and a device secret.

## Requests

One connection carries one request and one answer, each a line of JSON.

```json
{"token": "ACCESS TOKEN", "device": "ID", "secret": "64 HEX DIGITS", "ask": "epoch"}
```

| `ask` | Answer in `ok` |
| --- | --- |
| `"epoch"` | `epoch`, to label new offline work |
| `{"begin": {"collection": C}}` | Empty. Start catching up again |
| `{"pull": {"collection": C, "from": P, "limit": 1-100}}` | `changes`, `next` and `more`. Leave out `from` to start at the beginning |
| `{"acknowledge": {"collection": C, "at": P}}` | Empty. Confirms that everything up to the end was stored |
| `{"push": {"collection": C, "epoch": N, "changes": [...]}}` | `receipts`, in order. Send at most 32 changes, with the epoch they were made in |

- **C** is `{"app", "profile", "name"}`.
- **P** is the `next` value of the last answer, unchanged. It only works for the same device, collection and epoch.
- **A change** is `{"id", "record", "base", "schema": 1, "op"}`, where `op` is `{"put": "BASE64"}` or `"delete"`.

| `error` | What the device should do |
| --- | --- |
| `unauthenticated` | Sign in again. If that does not help, the device is not approved |
| `insufficient_scope`, `denied` | Ask the operator |
| `identity_unavailable`, `busy`, `retry` | Try the same request again later |
| `uncertain` | Send exactly the same changes again. They may already be stored |
| `conflict` | Resolve it. The answer names the change and the revisions |
| `replay_mismatch`, `invalid`, `malformed` | Fix the request. Do not repeat it |
| `catch_up_first`, `invalid_position` | Begin, pull to the end and acknowledge |
| `stale_batch`, `stale_epoch`, `closed` | A recovery happened. Get the epoch and catch up; queued work needs review |
| `capacity` | The collection is full |

## Limits

- **Requests are served one at a time**, and each waits for Identity and the database. At most eight connections are open; a request must arrive within ten seconds.
- **PostgreSQL has its own grants.** Approving a device in the ledger does not add them. Until both agree, the device gets `denied`.
- **Local only.** There is no network listener, TLS for clients, rate limit per person or consent check.
- **The operator is not authenticated.** Issuing and admitting a recovery happen in one process here, so the signature between them adds no protection.
- Linux only. No service unit or installer.
- Reviewed only by its author.

## Test

Rust 1.99.1, declaring 1.89 as its minimum, with its own lockfile. On December 23, 2026 none of the 153 locked packages had a known advisory in OSV.

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --bins --examples
(cd ../adapters/postgres && cargo build --locked --bins)
bash test.sh
```

`test.sh` needs Docker and the pinned PostgreSQL image. It runs the real launcher, program and operator commands against a disposable database and a stand-in Identity server.
