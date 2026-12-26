# Open Sync gateway program

**Internal document revision:** rev.12

**Last edited:** 2026-12-26T17:04:20+00:00

`open-sync-gateway` joins the [PostgreSQL adapter](../adapters/postgres/README.md), the [Identity adapter](../adapters/identity/README.md) and the core gateway into one program. It speaks HTTP on a private Unix socket. Devices elsewhere reach it through an [HTTPS proxy](#https-proxy). It is experimental, tested with synthetic people and disposable services, and not deployed.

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
4. It looks at the ledger every few seconds. A newly approved device is added to the database's grants and can join without a restart. After a removal, a lock-out or any other newer epoch, it stops.

The launcher does not start again by itself. A service manager may restart it: a [lock-out](../docs/RECOVERY-GATEWAY.md#operators) stays one until an operator releases it. If the launcher ends for any reason, even by force, the program ends too.

It prints one JSON object per line.

| State | Exit code | Meaning |
| --- | --- | --- |
| `serving` | | Devices can connect |
| `stopped` | 0 | Interrupted by the operator |
| `superseded` | 1 | A newer epoch exists, for example after a device was removed. Start again |
| `locked-out`, `restored-database`, `new-database` | 1 | A person has to decide. An operator's `release` allows the next start |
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
  },
  "consent": {
    "address": "https://privacy.example.invalid", "audience": "shield-api", "scope": "shield.consent.read",
    "purposes": {"browser": "PURPOSE"}, "roots_file": "FILE"
  },
  "withdrawals": {"client": "opensync-cleanup", "scope": "shield.withdrawals.read", "key_file": "FILE"},
  "locked_by_app": []
}
```

`consent` names GoreeShield and its purpose for each app. An app that is missing there is never synchronized. The gateway starts without GoreeShield, and refuses every read and write until it answers. See [consent](../adapters/identity/README.md#consent).

`withdrawals` is the program's second sign-in at Identity, used only to ask GoreeShield [since when someone has withdrawn](../docs/PROTOCOL.md#deleting-30-days-after-a-withdrawal). It needs a client and a key of its own, because the client that serves devices can never act for itself. In Identity, register it with `service_access.py service-client --client-id opensync-cleanup --scope shield.withdrawals.read --public-keys FILE`. In GoreeShield, list it under `deleters`.

`locked_by_app` lists apps that lock their content in a form of their own, such as `vault`. For every other app, the gateway refuses content that does not have the form of the [sealing library](../sealing/README.md), so that a mistake in an app cannot leave readable data here. It checks the form only: it has no key and cannot tell whether something is really locked.

The socket's directory must be private to one user. That user's programs can connect, but each request still needs a sign-in and a device secret.

## Operator check

`open-sync-operator --config FILE --sign-in` reads one planned change as JSON from standard input, shows it on a page of this computer and lets an [operator](../docs/RECOVERY-GATEWAY.md#operators) sign in with the browser. It prints who that was. The recovery commands run it; it changes nothing itself. Without `--sign-in` it reads one access token from standard input, for tests.

```json
{
  "issuer": "https://identity.example.invalid/realms/personal", "audience": "opensync-api",
  "scope": "opensync.devices.manage", "clients": ["OPERATOR APP"], "operators": ["IDENTITY SUBJECT"],
  "key_file": "FILE", "roots_file": "FILE",
  "sign_in": {"client": "OPERATOR APP", "port": 18776}
}
```

- **In Identity,** register the operator app as a native app with exactly one return address: `http://127.0.0.1:18776/callback`, with the same port.
- **The page** listens on 127.0.0.1 only. Its address has a random part, and it closes when the command ends. It uses no script and loads nothing from elsewhere.
- **Protection:** PKCE, a new random `state`, a new sign-in each time, and one use. A wrong or repeated answer changes nothing and does not end the sign-in.
- **Afterwards** the session at Identity is ended, so it was good for one change.

Only its owner may be able to change the file, because it names the operators. Exit codes: 2 configuration, 3 Identity is unavailable, 4 not an operator with a recent sign-in, 5 something else uses the port. Standard error gives the link or a fixed reason, and never the token.

## Requests

Send `POST /v1` with `Content-Type: application/json`. One connection carries one request.

```json
{"token": "ACCESS TOKEN", "device": "ID", "secret": "64 HEX DIGITS", "ask": "epoch"}
```

The token and the secret belong in the body only, because proxies log addresses and headers. A request with anything after `/v1` is refused.

**Status 200** means that the gateway answered. The answer holds `ok` or `error`. **Any other status**, or none, means that the request was not understood or did not arrive. If the connection ends while a large request is still being sent, wait and try again in the same way:

| Status | Meaning |
| --- | --- |
| 400, 404, 405, 413, 415, 431 | Wrong address, method, type, size or content. Do not repeat it |
| 429, 503 with `Retry-After` | [Too crowded](#strangers). The request was not read. Wait that many seconds and send it again |
| 408, 502, 503, 504 | Too slow, or the gateway is not running. Try again later. Treat a `push` like `uncertain` |

| `ask` | Answer in `ok` |
| --- | --- |
| `"epoch"` | `epoch`, to label new offline work |
| `{"begin": {"collection": C}}` | Empty. Start catching up again |
| `{"pull": {"collection": C, "from": P, "limit": 1-100}}` | `changes`, `next`, `more` and `start`. Leave out `from` to start at the beginning. A higher `start` than before means that the collection was [deleted](#delete-an-apps-data) |
| `{"acknowledge": {"collection": C, "at": P}}` | Empty. Confirms that everything up to the end was stored |
| `{"push": {"collection": C, "epoch": N, "changes": [...]}}` | `receipts`, in order. Send at most 32 changes, with the epoch they were made in |
| `{"forget": {"app": "APP"}}` | Empty. Everything this person keeps for the app is [deleted](#delete-an-apps-data) |

- **C** is `{"app", "profile", "name"}`.
- **P** is the `next` value of the last answer, unchanged. It only works for the same device, collection and epoch.
- **A change** is `{"id", "record", "base", "schema": 1, "op"}`, where `op` is `{"put": "BASE64"}` or `"delete"`.

| `error` | What the device should do |
| --- | --- |
| `unauthenticated` | Sign in again. If that does not help, the device is not approved |
| `insufficient_scope`, `denied` | Ask the operator |
| `not_locked` | The app sent content that was not [locked](../sealing/README.md) first. Nothing was stored. Correct the app |
| `consent_required` | The person has not agreed to sync this app, or withdrew. Stop, keep the local data, and point to the Privacy Center |
| `identity_unavailable`, `consent_unavailable`, `retry` | Try the same request again later |
| `busy` | This device or person has enough requests waiting already. Nothing changed. Ask again after `retry_after` seconds |
| `uncertain` | Send exactly the same request again. It may already have worked |
| `conflict` | Resolve it. The answer names the change and the revisions |
| `replay_mismatch`, `invalid` | Fix the request. Do not repeat it |
| `catch_up_first`, `invalid_position` | Begin, pull to the end and acknowledge |
| `stale_batch`, `stale_epoch`, `closed` | A recovery happened. Get the epoch and catch up; queued work needs review |
| `capacity` | The collection is full |

## Delete an app's data

`forget` deletes everything one person keeps for one app, in every collection and for all of that person's devices, for good. Ask the person a clear question first. It works after a withdrawal of consent and when GoreeShield is down.

- **Afterwards** every device gets `catch_up_first` or `invalid_position` and has to catch up. Then `start` is higher than before: drop the synchronized copy, and do not send old changes again without asking.
- **Other apps and other people** are not affected.
- **After a withdrawal** the program deletes the data by itself, 30 days later. It looks right after each start and every six hours. If it gets no answer, it deletes nothing, writes one line without names to standard error and tries again in ten minutes.
- **Backups:** the launcher copies each deletion into the recovery ledger, so an older database backup cannot bring the data back. The backup files still hold it until they expire. See the [rules and limits](../docs/PROTOCOL.md#deleting-an-apps-data).

## Fair turns

Requests are served one at a time, and people take turns.

- **Whose turn:** the person served longest ago is next, with their device served longest ago. So a request waits for the launcher, the request being served, and at most one request of each other person who is waiting. Looking for old withdrawals takes turns like one more person.
- **How many can wait:** two requests for each device and four for each person, counting the one being served. More are refused as `busy`.
- **Strangers:** a request without the secret of an approved device is refused at once. It takes no turn, and Identity is not asked about it.

There is no limit on requests per minute, so a device that is catching up is never slowed down while nobody else is waiting. These rules protect people from each other's devices. The next ones protect everyone from strangers.

## Strangers

Whoever has no approved device can still send requests. So the program first looks at the address a request comes from, before it reads anything. An address never lets anyone in; it only decides who waits when it gets crowded.

| Address | Places for requests at the same time | Time to send one |
| --- | --- | --- |
| Known: somebody signed in from it within the last seven days | 24 for each, 40 together | 60 seconds |
| New | 4 for each, 8 together | 20 seconds |

- **Known addresses keep their places.** Strangers elsewhere cannot take them, however many they are.
- **Wasted requests:** a new address has 30 tries, and one more every two seconds. A request that makes no sense, or comes without an approved device, uses one up. An approved device uses up none, not even with an old sign-in.
- **What counts as one address:** one IPv4 address, or one IPv6 network (/64), which is what one home usually has.
- **Memory only.** Addresses are never written down, and a restart forgets them.

**What this cannot do**

- People at the same address share its places. A stranger in the same home, or behind the same mobile provider address, can slow them down.
- During a flood from many addresses, a device at a new address may have to try for a while. After a restart, every address is new.
- Connections that send nothing stay at the proxy. It has no limit for them here.

## HTTPS proxy

Devices on other machines need a proxy that ends HTTPS and runs as the socket's owner. [`open-sync.caddy`](open-sync.caddy) holds the settings for [Caddy](https://caddyserver.com/), tested with 2.11.9:

```caddyfile
{
    servers {
        timeouts {
            read_header 5s
            read_body 60s
        }
    }
}
sync.example.invalid {
    import /etc/caddy/open-sync.caddy /run/open-sync/gateway.sock
}
```

- **The proxy must name the address** a request comes from, as the last entry of `X-Forwarded-For`. Caddy does. Without it, everyone counts as one local program, and strangers can take the places of the family.
- **Requests are passed on as they arrive.** Do not collect them in the proxy: a stranger could then fill its memory before the gateway has seen anything. Answers are collected, so that a slow reader never holds a place in the gateway.
- **Keep the timeouts.** Caddy itself waits for slow senders without a limit.
- **Logs:** the settings write nothing for each request, not even while the gateway is stopped, so a flood cannot fill the disk. If you switch on Caddy's access log, it shows addresses, headers and sizes, never tokens or content. Limit its size then.
- **Not deployed.** These rules were tested on one computer with made-up addresses. Before anything is reachable from the internet, the server itself needs a limit for open connections.

## Limits

- **Requests are served one at a time**, and each waits for Identity, GoreeShield and the database. If GoreeShield is down, nobody can sync. Sixteen are prepared at the same time, and together they use at most about 140 MB. An answer must be read within ten seconds.
- **Local only.** There is no network listener. HTTPS needs the proxy.
- **The 30 days need every part to work.** If Identity or GoreeShield is unreachable for longer, the data stays that much longer. An app that is no longer in `purposes` cannot be asked about, so delete its data before removing it there.
- **One process issues and admits a recovery,** so the signature between them adds no protection here.
- Linux only. No service unit or installer.
- Reviewed only by its author.

## Test

Rust 1.99.1, declaring 1.89 as its minimum, with its own lockfile. On December 23, 2026 none of the 160 locked packages had a known advisory in OSV.

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --bins --examples
(cd ../adapters/postgres && cargo build --locked --bins)
(cd ../sealing && cargo build --locked --example exchange)
bash test.sh
```

`test.sh` needs Docker, OpenSSL and the pinned PostgreSQL and Caddy images. It runs the real launcher, program and operator commands against a disposable database, a stand-in for Identity and GoreeShield, and a disposable proxy without a network.
