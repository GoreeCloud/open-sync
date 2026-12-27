# Change log

**Internal document revision:** rev.10

**Last edited:** 2026-12-27T05:45:01+00:00

There is no release yet, so changes are listed by the day they were merged, newest first. No version numbers, no upgrade path: every database and ledger so far was disposable.

## Breaking changes

- **Changing the code, December 27, 2026:** apps use `Keys` of the sealing library in place of `AppKey`, which is no longer public, and need its `Sender` to lock anything. Stored app keys of the earlier version cannot be read. The format of locked values is unchanged.
- **Locked content, December 26, 2026:** the gateway refuses content that is not locked with the [sealing library](../sealing/README.md). Its configuration needs `locked_by_app`, a list of apps that lock their content in another way. A record holds at most 65,279 bytes of content.
- **Limits for strangers, December 24, 2026:** `open-sync.caddy` no longer collects requests, and a proxy must name the address of each request in `X-Forwarded-For`. A client must handle the statuses 429 and 503 with `Retry-After`.
- **Deletion after a withdrawal, December 24, 2026:** the gateway's configuration needs a `withdrawals` section with its own Identity client, and GoreeShield must list that client. The recovery ledger and its witness have format 5; there is no upgrade.
- **Deletion, December 24, 2026:** the database, the recovery ledger with its witness (format 4) and the client queue (version 7) keep where a collection was deleted. Only the client queue upgrades by itself. A client must read `start` in every `pull` answer.
- **Operator sign-in, December 23, 2026:** `approve-device`, `remove-device` and `release` open a sign-in page instead of reading a token. Standard input is read only with `--operator-token-stdin`. The operator configuration needs a `sign_in` section.
- **Consent, December 23, 2026:** the gateway's configuration needs a `consent` section, and nothing syncs without GoreeShield. A client must handle `consent_required` and `consent_unavailable`.
- **Operators, December 23, 2026:** the recovery ledger and its witness have format 3, and older ones are refused. Approving, removing and releasing need an operator's sign-in. A lock-out no longer ends with the next start.
- **HTTP interface, December 23, 2026:** the gateway speaks HTTP instead of one JSON line for each connection. The JSON itself is unchanged.
- **Database grants, December 23, 2026:** the recovery fence table and the answer of `open-sync-fence` have a new format. There is no migration.

## 2026-12-27

- Let a person change their sync code without losing anything

## 2026-12-26

- Refuse content that is not locked, so that an app cannot leave readable data on the server by mistake ([#55](https://github.com/GoreeCloud/open-sync/pull/55))
- Add a library that locks an app's content on the device ([#54](https://github.com/GoreeCloud/open-sync/pull/54))

## 2026-12-24

- Keep strangers from using up the gateway's places, by address and before a request is read ([#53](https://github.com/GoreeCloud/open-sync/pull/53))
- Keep a stopped gateway from filling the proxy's log ([#53](https://github.com/GoreeCloud/open-sync/pull/53))
- Delete a person's data for an app 30 days after they withdrew consent ([#52](https://github.com/GoreeCloud/open-sync/pull/52))
- Let a person delete everything they keep for an app, on every device, so that no old backup brings it back ([#51](https://github.com/GoreeCloud/open-sync/pull/51))
- Record conflicts of records that were changed more than 2,048 times ([#51](https://github.com/GoreeCloud/open-sync/pull/51))

## 2026-12-23

- Let operators sign in with their browser ([#50](https://github.com/GoreeCloud/open-sync/pull/50))
- Ask GoreeShield for the person's consent before every read and write ([#49](https://github.com/GoreeCloud/open-sync/pull/49))
- Require a signed-in operator to approve or remove a device or end a lock-out ([#48](https://github.com/GoreeCloud/open-sync/pull/48))
- Give every document a revision and a full timestamp ([#47](https://github.com/GoreeCloud/open-sync/pull/47))
- Let people take turns at the gateway, with limits for each person and device ([#46](https://github.com/GoreeCloud/open-sync/pull/46))
- Keep the six files every GoreeCloud repository has ([#45](https://github.com/GoreeCloud/open-sync/pull/45))
- Serve devices over HTTP behind a private socket ([#44](https://github.com/GoreeCloud/open-sync/pull/44))
- Set database grants from the recovery ledger ([#43](https://github.com/GoreeCloud/open-sync/pull/43))
- Run storage, sign-in and approved devices as one local gateway ([#42](https://github.com/GoreeCloud/open-sync/pull/42))

## 2026-12-22

- Forget replaced versions of a record ([#41](https://github.com/GoreeCloud/open-sync/pull/41))
- Sign in to Identity with a key instead of a shared secret ([#40](https://github.com/GoreeCloud/open-sync/pull/40))
- Keep approved devices in the witnessed recovery ledger ([#39](https://github.com/GoreeCloud/open-sync/pull/39))
- Record the approved Identity names ([#38](https://github.com/GoreeCloud/open-sync/pull/38))
- Authenticate every gateway call with GoreeCloud Identity ([#37](https://github.com/GoreeCloud/open-sync/pull/37))
- Remove a tracked Python cache file and refuse generated files in CI ([#36](https://github.com/GoreeCloud/open-sync/pull/36))
- Join the recovery authority and database fence in one supervised recovery ([#35](https://github.com/GoreeCloud/open-sync/pull/35))
- Enforce the recovery epoch inside PostgreSQL ([#34](https://github.com/GoreeCloud/open-sync/pull/34))
- Add an experimental native PostgreSQL adapter over a private local socket ([#33](https://github.com/GoreeCloud/open-sync/pull/33))
- Refuse one enqueue instead of stopping the broker on storage contention ([#32](https://github.com/GoreeCloud/open-sync/pull/32))
- Bound recovery ledger decoding and qualify cross-process admission exclusion ([#31](https://github.com/GoreeCloud/open-sync/pull/31))
- Introduce Family Continuity Snapshot ([#30](https://github.com/GoreeCloud/open-sync/pull/30))
- Qualify enqueue-only Unix socket storage process boundary ([#29](https://github.com/GoreeCloud/open-sync/pull/29))
- Qualify private queue confinement with repeatable crash and restore fixture ([#28](https://github.com/GoreeCloud/open-sync/pull/28))
- Require challenge-bound witnessed recovery admission ([#26](https://github.com/GoreeCloud/open-sync/pull/26))
- Witness recovery ledger epochs and grant snapshots independently ([#25](https://github.com/GoreeCloud/open-sync/pull/25))

## 2026-12-14

- Reserve recovery epochs in a separate durable grant ledger ([#24](https://github.com/GoreeCloud/open-sync/pull/24))
- Fail closed on missing or inconsistent durable queue state ([#23](https://github.com/GoreeCloud/open-sync/pull/23))
- Bind synchronization replies to durable dispatch attempts ([#22](https://github.com/GoreeCloud/open-sync/pull/22))
- Coordinate trusted local dispatchers with exclusive advisory ownership ([#21](https://github.com/GoreeCloud/open-sync/pull/21))
- Persist exact rejected-batch conflict details and gate review ([#20](https://github.com/GoreeCloud/open-sync/pull/20))
- Fence exact offline dispatch and require full issued receipts ([#19](https://github.com/GoreeCloud/open-sync/pull/19))
- Require explicit source scope for inbound SQLite state and receipts ([#18](https://github.com/GoreeCloud/open-sync/pull/18))
- Bind recovery sessions cursors and offline queues to explicit instances ([#17](https://github.com/GoreeCloud/open-sync/pull/17))
- Reject unsafe SQLite queue and sidecar aliases ([#15](https://github.com/GoreeCloud/open-sync/pull/15))

## 2026-12-08

- Recognize Open Sync as sixth mandatory integrated platform ([#16](https://github.com/GoreeCloud/open-sync/pull/16))

## 2026-12-07

- Qualify persistent SQLite client to PostgreSQL synchronization ([#14](https://github.com/GoreeCloud/open-sync/pull/14))
- Connect Rust recovery gateway to isolated PostgreSQL storage fixture ([#13](https://github.com/GoreeCloud/open-sync/pull/13))
- Align PostgreSQL conflict diagnostics and event schema with Rust reference ([#12](https://github.com/GoreeCloud/open-sync/pull/12))
- Apply incremental replica pages and report exact mutation conflicts ([#11](https://github.com/GoreeCloud/open-sync/pull/11))
- Persist validated client bootstrap replicas before write admission ([#10](https://github.com/GoreeCloud/open-sync/pull/10))
- Qualify integrated SQLite client and Rust recovery gateway ([#9](https://github.com/GoreeCloud/open-sync/pull/9))
- Implement durable synthetic SQLite offline mutation queue ([#8](https://github.com/GoreeCloud/open-sync/pull/8))
- Require scoped bootstrap acknowledgment and epoch-bound queued mutations ([#7](https://github.com/GoreeCloud/open-sync/pull/7))
- Implement synthetic recovery gateway and storage backend contract ([#6](https://github.com/GoreeCloud/open-sync/pull/6))
- Qualify independent PostgreSQL backup and restoration ([#5](https://github.com/GoreeCloud/open-sync/pull/5))
- Qualify database role boundaries and concurrent sync transactions ([#4](https://github.com/GoreeCloud/open-sync/pull/4))
- Add isolated PostgreSQL transaction and recovery fixture ([#3](https://github.com/GoreeCloud/open-sync/pull/3))
- Implement synthetic sync protocol reference core ([#2](https://github.com/GoreeCloud/open-sync/pull/2))
- Establish Open Sync foundation and license ([#1](https://github.com/GoreeCloud/open-sync/pull/1))
