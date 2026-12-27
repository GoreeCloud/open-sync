# Implemented features

**Internal document revision:** rev.10

**Last edited:** 2026-12-27T05:45:01+00:00

Everything here is an experimental reference, tested on Linux with synthetic people and disposable services. Nothing is released or deployed, and no real data should be used. Evidence is in the pull requests listed in the [change log](CHANGELOGS.md).

## Server side

**Authenticated gateway sessions (experimental):** [`adapters/identity`](../adapters/identity/README.md) checks a GoreeCloud Identity access token and the calling device's own secret on every read and write, and asks Identity each time whether the token is still active. Sign-in never replaces the grant, epoch and bootstrap rules. An Identity outage refuses everyone rather than admitting anyone. Open Sync signs in to Identity with its own key; there is no shared secret. Tested with synthetic tokens, a local TLS server and a disposable Identity engine; a live Identity server and a network listener are not qualified.

**Approved devices (experimental):** the recovery ledger and its witness keep the list of approved devices. Approving one does not disturb the others. Removing one uses a new recovery epoch, so restoring an old backup cannot bring it back. Only a digest of the device's secret is stored, and every change leaves a record. See the [rules and commands](RECOVERY-GATEWAY.md#approved-devices).

**Operators (experimental):** approving a device, removing one and ending a lock-out need a person whom the owner named, with the permission `opensync.devices.manage` and a sign-in from the last five minutes. The ledger records who made each change. They sign in with their browser, on a page that shows the change; no token is shown, typed or stored. Locking out needs no sign-in and survives restarts. See the [rules](RECOVERY-GATEWAY.md#operators).

**Consent (experimental):** nothing in a collection is read or written unless its owner currently agrees to it in GoreeShield. The gateway asks before every request and keeps no answer, so a withdrawal counts at once. No answer means no. Tested with GoreeShield's own Privacy Center. See the [rules and limits](../adapters/identity/README.md#consent).

**Deleting an app's data (experimental):** one request from any of a person's approved devices deletes everything they keep for that app on the server, also after they withdrew consent. Every device learns of it before it can send anything, drops its copy and never sends old changes again by itself. The recovery ledger remembers the deletion, so restoring an older backup repeats it before anyone can connect. See the [rules and limits](PROTOCOL.md#deleting-an-apps-data).

**Deleting after a withdrawal (experimental):** 30 days after someone withdrew consent for an app, the service deletes what it still holds, even if none of their devices connects or none is left. GoreeShield keeps the date and is asked again right before the deletion, so agreeing again in time keeps everything. Without a clear answer nothing is deleted. See the [rules](PROTOCOL.md#deleting-30-days-after-a-withdrawal).

**Forgetting replaced versions (experimental):** a collection keeps only the newest change of each record, so replacing the same records never fills it. A device that was away for any length of time still gets the current state, deletions included. Retry receipts are limited to each device's newest 256 and hold no content in PostgreSQL. A client notices when a current record is left out. See the [rules and limits](PROTOCOL.md#forgetting-replaced-versions).

**Gateway program (experimental):** [`open-sync-gateway`](../gateway/README.md) joins storage, sign-in and approved devices, and serves devices over HTTP on a private local socket. People take turns, so one person's devices cannot hold up another's; see [fair turns](../gateway/README.md#fair-turns). Its launcher recovers first, hands over a new epoch, passes on new approvals to the database and the program, and stops the program when it is superseded. Tested end to end with the real client queue, a disposable database, a stand-in for Identity and GoreeShield, and a disposable HTTPS proxy, and with the disposable GoreeCloud Identity engine. Not deployed, and not ready for the public internet.

**Limits for strangers (experimental):** the gateway decides by address, before it reads a request, who has to wait when it gets crowded. Addresses where somebody signed in lately keep places that strangers cannot take, and a new address has a limited number of tries. Tested with floods from one and from many addresses through a real HTTPS proxy on one computer. See the [rules and what they cannot do](../gateway/README.md#strangers).

**Locking on the device (experimental library):** [`sealing`](../sealing/README.md) locks a value for exactly one app, record and version with a key that comes from the person's sync code. The server never sees code or key. A second implementation with another library gives exactly the same results. The gateway refuses content without this form, except from apps that are listed because they lock it in another way. An end-to-end test found nothing readable in the database. No app uses the library yet.

**Changing the sync code (experimental library):** after a loss, a person can make a new code without losing anything, also when a device stops half-way or was away. The library lets nothing be sent under an ended code and keeps changes under it apart until the person decides. Tested with 4,000 random histories, with a dishonest server that helps a thief, and once from loss to end through the real gateway and client queue. There are no screens for it yet. See the [rules](../sealing/README.md#changing-the-code).

**Native PostgreSQL adapter (experimental):** [`adapters/postgres`](../adapters/postgres/README.md) implements the gateway storage contract through a native driver over a private local Unix-domain socket. It refuses over-privileged logins and non-durable servers, bounds every operation with one deadline, validates every response and never retries a write. The live contract and the persistent client scenarios run against a disposable database in the required postgres-contract check. Remote databases, TLS, production credentials, pooling, load and distributed fencing are not qualified.

**Database recovery fence:** PostgreSQL admits only the exact current recovery epoch, starts closed, and refuses a superseded gateway's reads and writes even while it keeps running. A separate recovery role advances the epoch, and advancing waits for writes already admitted. A logical restore into another database starts closed. See the [rules and limits](RECOVERY-GATEWAY.md#database-recovery-fence).

**Recovery supervisor:** one ordered recovery that compares the ledger, witness and database, reserves a new epoch, locks out older gateways and admits a new one. A database belongs to one instance permanently. Any interruption is handled by running it again, except a torn ledger and witness, which is reported and left alone. It detects a ledger and witness that were rolled back together. See the [states and limits](RECOVERY-GATEWAY.md#recovery-supervisor).

## Protocol reference

Experimental in-memory reference semantics: account/collection isolation, atomic staged batches, revision conflicts, exact retry receipts, tombstones and bounded change pages. A separate PostgreSQL SQL fixture verifies transactional state/events/receipts, rollback, device grant checks and crash/restart recovery with synthetic data. No authenticated service, production database adapter, encryption or integration is implemented.

## Tested building blocks

These notes describe each part as it was when it was added. "Candidate" means a tested reference, not a release. Where a note says that something is missing, the sections above are newer.

The PostgreSQL fixture also verifies restricted gateway privileges, concurrent same-record conflict handling, exact concurrent retries, rollback handoff and revocation races. This remains synthetic qualification, not production identity enforcement or load testing.

Synthetic independent PostgreSQL logical restore verifies checksum comparison, all five tables, replay receipts, recorded revocation, restricted privileges, and continued writes. Production recovery and authorization reconciliation are not implemented.

The synthetic Rust gateway now implements a storage-backend trait, closed-by-default recovery, strictly newer epoch reconciliation, per-operation grant validation, revocation of existing sessions and account/device/collection/epoch-bound local cursors. No native database driver or real authentication.

Recovery write admission now requires a completed sequential pull and explicit final cursor acknowledgment for each device/collection. Epoch- and scope-bound queued batches reject stale epochs; revocation and recovery clear readiness. No durable client queue or authenticated client acknowledgment.

A Python standard-library SQLite offline queue fixture persists scoped mutations, acknowledgment state and recovery quarantine; validates receipts and requires explicit reviewed replacement with a fresh mutation ID. Twelve synthetic tests cover reopen, rollback, conflict, epoch and bounds. Native SDK and integration remain planned.

Five cross-language integration tests connect the SQLite queue reference to the Rust memory gateway, demonstrating lost-ACK retry, recovery quarantine, explicit rebase, atomic failure, tombstone protection and revocation. The fixture has no network service, native client, durable server backend or authenticated receipts.

Schema v2 adds durable snapshot staging, validated per-page checkpoint transactions, atomic publication, version-1 queue migration and epoch/cursor-bound local readiness. Integrated tests apply real synthetic gateway events before acknowledgment. Actual application-state integration, authenticated transport and encryption remain planned.

Incremental replica application validates each page, atomically advances the durable cursor, preserves pending mutations and rejects stale/out-of-order input. Local cross-device integration tests exercise lost-page retry. Reference Rust conflict details identify the failing mutation/record and staged versus committed revisions.

PostgreSQL conflict parity: GC001 structured mutation/record and staged/pre-batch revision details, GC002 replay mismatch, explicit schema 1 in pulled events. Exact diagnostics and transaction rollback tested alongside existing restart, role, concurrency and restore fixtures. No native adapter.

Rust/PostgreSQL integration: fixture-only StorageBackend using restricted SQL routines, validated receipt/page/diagnostic mapping, retryable versus uncertain backend failures, durable write/replay, rollback and gateway recreation. No native driver or real data.

Full synthetic SQLite-to-PostgreSQL conformance: shared generic client harness runs 13 persistent scenarios (10 existing scenarios on PostgreSQL and three database-specific cases), including actual abrupt database restart after a committed but locally unacknowledged mutation, unavailable backend preserving queue/checkpoint, and database-level revocation. Native driver, authenticated transport and production clients remain planned.

Candidate queue hardening validates the directory ancestor chain without following symbolic links, refuses unsafe writable ancestors or traversal, and preserves legitimate private nested directories and journal recovery. The candidate remains synthetic and does not establish same-owner concurrent path-swap protection.

Candidate durable dispatch fencing: exact ordered issuance persists across reopen and new enqueue, full-batch receipt admission, explicit conflict release, epoch quarantine and migration preserving mutation identifiers. Shared memory and PostgreSQL conformance exercises lost-receipt retry with new queued work. No exclusive lease or authenticated delivery proof.

Candidate precise conflict recovery: durable actual-failure diagnostics, conservative dependent-work quarantine, invalid-report rollback, conflict-first review gate and migration preserving outstanding dispatch.

Candidate local dispatcher ownership: nonexpiring advisory lock, separate-process contention, ownership transfer preserving issued work, abrupt process-exit recovery and unsafe lock alias refusal.

Candidate dispatch-attempt correlation: durable random attempt identifier, explicit original-response binding, stale-owner/retry/bootstrap rejection, preserved dispatch across schema migration, and synthetic end-to-end correlation regression tests.

Candidate fail-closed queue recovery: validate existing schema/version, checkpoint/replica prefix, dispatch and attempt relationships before migration or synchronization; refuse missing state, unexpected schema objects and unsupported journal mode. No automatic repair or authenticated integrity claim.

Candidate independent recovery ledger: explicitly provisioned instance-bound epoch and complete scoped grant snapshot, transactional compare-and-swap reservation, explicit reviewed grant replacement, restart/abrupt-exit persistence and concurrent reservation denial. Synthetic gateway receives independent minimum floor and explicit current grants; no production authority, distributed fencing or protection from rollback of the ledger itself.

Candidate independent recovery witness: distinct store for epoch and canonical snapshot digest, exact matching admission, real stale-copy and same-epoch substitution rejection, concurrent reservation serialization and crash-between-commits fail-closed behavior. Separate local paths are a synthetic reference, not independent production failure domains or coordinated rollback protection.

Candidate challenge-bound recovery admission: fresh instance/floor/nonce, authenticated canonical snapshot, one-use correlation, current witnessed-state verification and fail-closed supervisor reconciliation. Synthetic shared in-memory key only; no production signing authority or remote protocol.

Candidate repeatable confinement qualification: isolated distinct-UID negative tests for queue, lock, hot rollback journal and private SQLite backup; abrupt transaction interruption, exact frozen-batch recovery, old-attempt refusal and recovery-epoch quarantine. Integrated into existing PostgreSQL contract CI. Synthetic test evidence only, not an independently admitted production storage boundary.

Candidate enqueue-only local storage broker: bounded strict JSON over Linux Unix sockets, kernel peer UID admission, supervisor-pinned queue/epoch, generic insertion/replay/refusal results, separate process and client identity qualification, restart persistence and denial of direct storage access. Synthetic reference only; no deployed service identity, remote authorization or privileged dispatcher IPC.

Candidate broker admission budgets: constant-space monotonic request and body token buckets, charge before parsing/receipt, bounded owner-supervised idle polling and endpoint cleanup; unit and separate-UID fixture evidence. Not durable or distributed limits, a complete DoS defense, or deployed service supervision.

Candidate bounded multiplexed local broker: up to eight active frames, incremental nonblocking socket reads, fixed deadlines, strict EOF and serialized owner-thread commits; full-slot refusal, stalled-peer isolation, slot reuse and controlled shutdown tested. Kernel backlog and synchronous storage latency remain availability boundaries.

Candidate dedicated service identity fixture: distinct non-root storage UID, private data volume absent from read-only socket-only clients, actual runtime mount/identity inspection, signal-driven graceful shutdown, retained-volume restart and owner-only exact replay/dispatch audit. Reuses pinned Python fixture image; no production deployment.

Candidate cooperative service lease and explicit stale-endpoint recovery: stable private flock, inode/owner checks, refusal of live or unsafe sockets, trusted supervisor recovery after actual abrupt container exit, exact retained-queue replay. Ordinary startup never auto-removes stale sockets. Not a distributed fence or automated production restart.
