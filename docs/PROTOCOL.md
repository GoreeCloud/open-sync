# Experimental v1 protocol model

**Internal document revision:** rev.5

**Last edited:** 2026-12-27T05:45:01+00:00

This repository contains an in-memory synthetic reference engine, not a production sync service. The trusted synthetic principal is a test input; it is not an identity or authentication mechanism.

The model validates account, app, profile, collection and device scope, bounds IDs and payload sizes, uses atomic staged batches, per-record revisions, exact device-scoped retry receipts, tombstones and bounded ordered change pages. Payload bytes are opaque but NOT encrypted by this model. The cursor is a numeric position scoped by the authenticated request, not a signed token. State is lost when the process exits; memory cloning and event caps are deliberately unsuitable for production. Never pass real user data.

Next: design actual authentication/consent and revocation contracts, durable PostgreSQL transactions and restart/recovery tests, scoped epoch cursor tokens, byte/tenant quotas, schema migration and reviewed client-side cryptography. No server listener, deployment, SDK or user-data integration is implemented.

The separate [PostgreSQL synthetic fixture](../storage/postgres/README.md) implements transactional storage semantics and crash/restart checks, but is not connected to the Rust engine. Production authentication, scoped tokens, role separation, encryption and adapter qualification remain open.

The fixture now restricts routine execution to a dedicated gateway role and tests multi-session locking and revocation races. Trusted principal arguments remain synthetic; a production gateway must derive these exclusively from qualified identity and consent contracts.

Recovery must fail closed until post-backup grant/revocation changes have been reconciled against qualified Identity/consent authorities and stale cursors and sessions invalidated. The independent synthetic backup test only preserves captured state; it is not an authorization recovery implementation.

The [recovery gateway reference](RECOVERY-GATEWAY.md) tests the in-process epoch and grant boundary over the memory backend. Production requires independently durable monotonic epochs, authenticated complete grant snapshots, signed cursor/session tokens and enforced client rebootstrap before writes. No native PostgreSQL adapter exists.

Reference bootstrap flow: pull from zero, continue sequentially to final page, acknowledge final cursor, submit epoch/scope-bound queued batch. Reject earlier-epoch batches, cross-scope cursors and writes before readiness. Acknowledgment is synthetic; production still needs authenticated durable client application, stale queue quarantine and explicit rebase.

The separate SQLite client queue reference retains original epoch/scope/IDs, quarantines older pending work on recovery, gates dispatch on bootstrap acknowledgment, and uses transactional validated receipt handling. Production needs authenticated transport, local application-state transaction, dispatcher coordination, encrypted storage and explicit user review.

The local conformance fixture uses actual queue and gateway contracts over private test pipes with fixed synthetic scope. It retains original batch epochs, checks ordered receipt correspondence and tests recovery, conflict and revocation. The test line format is not a public wire protocol; production must authenticate all requests/receipts and atomically apply bootstrap state.

Reference durable bootstrap: close readiness, stage zero-origin sequential pages with cursor/revision validation, atomically publish final snapshot, reopen/verify checkpoint, acknowledge gateway, then mark local ready. Interrupted staging remains hidden; v1 migration requires fresh bootstrap without losing the queue. A trusted test caller is not authenticated; production needs independent epoch authority, authenticated pages and receipts, stable snapshots and application-owned transactions.

Incremental reference flow requires completed current-epoch bootstrap and exact local checkpoint; page events and cursor commit atomically. A lost response is retried from the durable cursor, not an assumed server cursor. A rejected mutation batch reports mutation ID, record, staged current revision and pre-batch committed revision; staged revisions must not be used as committed state. SQL error contract remains separate. No authenticated wire protocol or persistent server cursor authority.

PostgreSQL reference conflict parity: SQLSTATE GC001 with JSON DETAIL {mutation_id, record, current_revision, committed_revision}; GC002 for altered replay. The pre-batch revision is relative to transaction-visible state, not proof of commit in an enclosing transaction. SQLSTATE 40001 remains a database serialization failure, not a revision conflict. Pull events include schema=1. Future adapters must validate diagnostics, preserve commit/receipt semantics, and redact scoped identifiers from routine logs. No native driver or authenticated transport.

The Rust/PostgreSQL fixture maps dedicated SQL diagnostics through a validated local test-only response format. RetryTransaction means a known transaction failure; BackendUncertain means unavailable or malformed response and possibly unknown write outcome. No automatic retry, external transport, authenticated principal or native database driver.

Persistent conformance now runs the actual SQLite queue/replica and Rust Gateway<FixtureBackend> over isolated PostgreSQL. Lost local ACK after confirmed commit survives database restart; unavailable backend does not acknowledge queue or advance checkpoint. SQL revocation independently denies a stale gateway grant. No arbitrary in-flight crash injection or native transport; exact idempotent retry remains required.

The schema-v3 candidate freezes a durable, ordered dispatch before exposing pending work. New receipts must match the entire issued batch; additional work waits, unknown outcomes retain the original batch, epoch advance quarantines it, and same-epoch bootstrap preserves it. The trusted reference does not authenticate delivery or provide exclusive dispatch ownership. Conflict release requires known atomic rejection and explicit review. Never infer rejection from a timeout or uncertain backend result.

The schema-v4 candidate requires actual failing mutation, record and staged/pre-batch revisions on known atomic rejection. Validate the report against the exact issued batch; persist diagnostics, quarantine other pending work and mark the actual conflict in one transaction. Review the actual conflict first with a fresh ID; no automatic rebase against a stale or staged revision. An uncertain result is not a conflict. Synthetic metadata is not authenticated provenance.

The local ownership candidate requires a nonblocking exclusive advisory dispatcher lock before issue, receipt admission, conflict marking or resolution. Preserve the durable batch when ownership ends; reacquire ownership and retry exactly after uncertain outcomes. Hold ownership throughout dispatch/response admission, do not unlink the lock path, and do not treat local coordination as authenticated network or distributed fencing.

Schema v5 draft: issue_attempt returns an explicit attempt identifier and unchanged frozen batch. A nonempty retry rotates correlation, and receipt/conflict admission requires exact attempt, ownership, epoch, scope and batch association. Never relabel delayed responses. Rebootstrap invalidates attempt authority; ownership transfer requires fresh issuance. Duplicate full ACK permitted only for the current completed attempt under the same ownership. The fixture echo is not authenticated provenance or a wire standard.

Structural queue admission candidate: existing files with missing required state or inconsistent checkpoint, frozen dispatch or attempt relationships fail closed before recovery transitions. Only exclusive creation initializes a new queue. Supported version migrations require their actual schema layout. Preserve invalid queue/journal evidence and use trusted recovery; do not infer missing state from the requested epoch. No change to wire format or schema version.

Recovery ledger candidate: stop old writers, read independent current floor, construct closed gateway, atomically reserve next epoch with carried-forward current grants or a trusted complete replacement, and reconcile only the committed snapshot. Failed/lost reservation results consume the epoch; do not reopen on restored application grants. The fixture tests a persistent database retaining an outdated grant while a recreated gateway uses the separate ledger. This is a trusted single-supervisor reference and not a signed identity, revocation, consent or remote fencing protocol.

Witnessed recovery candidate: explicitly provision a separate epoch/snapshot-digest witness; require exact ledger and witness agreement before reading or reserving. Commit witness before final ledger commit under ordered transactions. Any mismatch, missing state or interrupted cross-store commit closes recovery; never auto-repair. The witness digest is an unkeyed integrity comparison against a separately retained trusted reference, not authenticated provenance. Both stores rolling back together cannot be detected by this reference.

Synthetic recovery admission candidate: issue fresh instance/floor-bound challenge, authenticate current witnessed snapshot with domain-separated HMAC-SHA-256, consume challenge on admission attempt, verify exact current witnessed state under ordered locks, consume admitted epoch before local reconciliation and close gateway on failure. An obsolete authenticated snapshot is not sufficient. This is an in-process reference with injected synthetic key, not a network protocol, Rust verifier, production identity/consent assertion or distributed fence.

## Locked content

The server is meant to store only what it cannot read. An app locks each value on the device with the [sealing library](../sealing/README.md), before it is put into the queue.

- **The server checks the form,** not the content, and refuses anything else as `not_locked`. Apps that lock in another way, such as a vault, are listed in the gateway's configuration.
- **A value belongs to one revision,** the one after its `base`. After a conflict, the app locks the content again.
- **A retry** sends exactly the same bytes, so the queue keeps the locked value.
- **Deletions** and all names stay visible to the server.
- **A new sync code** changes nothing on the server. The devices lock every value again as an ordinary new revision. See [changing the code](../sealing/README.md#changing-the-code).

## Forgetting replaced versions

A collection keeps the newest change of each record and forgets the one it replaced. Replacing or deleting a record therefore never needs room; only a new record does.

- **Positions** rise by one with every change and are never reused. A forgotten version leaves a gap, so a client accepts any higher position, not only the next one. The last possible position is 2^52 - 1.
- **Records:** a collection holds at most 2,048, deleted ones included. A deletion is kept for good, because a device that was away has no other way to learn of it. Reusing a collection for ever-new record names still fills it.
- **Absent devices** continue from their old position, however old, and get the newest version of everything that changed since. They never see the versions in between.
- **Reading while others write** is safe. A record replaced between two pages comes back later at its new position.
- **Nothing current is missing:** each change raises exactly one record's revision by one, so all revisions add up to the position, counted from the last [deletion](#deleting-an-apps-data). A client checks this on the last page and refuses the page if a record was left out. It finds mistakes, not a server that lies about both.
- **Retries:** each device's newest 256 receipts are kept, also after the version they acknowledged is gone. That covers the largest batch eight times over, and a client sends only one batch at a time. A later retry meets a newer revision and is refused as a conflict. It can never be applied twice. An old mutation ID with different content is recognized only while its receipt is kept.
- **Content:** PostgreSQL receipts hold a SHA-256 digest of the request, not its content. A digest can confirm a guess at short, unencrypted content. Forgetting is not secure erasure: database files, logs and backups can hold old content for longer.
- **History:** an application that wants earlier versions must store them as records of its own.

## Deleting an app's data

One request deletes everything a person keeps for one app: every profile and collection, for every device. It is different from deleting a record, which leaves a note for other devices.

- **Who:** any approved device of that person that may use the app, with a live sign-in. No consent is needed, so it also works after a withdrawal. An app must ask a clear question first.
- **After a withdrawal:** when someone withdraws consent, the exchange stops at once. Thirty days later the service deletes the data itself, whether or not a device connects. Agreeing again before then keeps it. See [who decides that](#deleting-30-days-after-a-withdrawal).
- **All or nothing:** records, changes and receipts go in one transaction. If the answer is lost, send the request again; repeating it changes nothing.
- **Start:** each collection has a start, which is 0 at first. A deletion uses up one position and makes it the new start. Every pull reports it, and revisions add up to the position minus the start. Positions are still never reused.
- **Every device learns of it before it can send anything.** Its old position no longer works, and it must catch up from the beginning. There it sees the higher start.
- **On the device** the client then drops its copy, the content of changes that were already stored, and its receipts. Changes that it had not sent stay for review. They are never sent again without a decision and a new ID.
- **Going back is refused:** a client does not accept a lower start than one it has seen. If that ever happens, a deletion was lost on the server, and someone has to look into it.
- **Old backups:** the recovery ledger remembers each deletion and repeats it before anyone can connect to a restored database. See the [recovery supervisor](RECOVERY-GATEWAY.md#deletions).
- **Not secure erasure:** the backups themselves still hold the content until they expire, and so may the database's files and logs for a while. The app's own copy on each device belongs to the app.

A client from before this rule refuses the gaps and stops; it does not lose data. A client with this rule also accepts a complete history.

### Deleting 30 days after a withdrawal

The founder decided the 30 days on December 24, 2026. GoreeShield keeps the date, not Open Sync. A date of our own could start late, because a withdrawal is only noticed while a device connects, and it could miss that someone agreed again.

1. The service looks right after each start and then every six hours. It asks only about people whose data it still holds.
2. It signs in to Identity as a separate program that can do nothing else, and asks GoreeShield since when that person has turned that app's purpose off.
3. It deletes only if the answer is a date at least 30 days ago. No answer, an odd answer, or a date before 2026 or in the future deletes nothing, and it tries again ten minutes later.

- **Not a withdrawal:** never having decided, a changed notice, and a restored GoreeShield backup that turned everything off.
- **People without devices:** the recovery ledger remembers which person an account belongs to after the last device is removed, so that their data can still be deleted. An account never passes to another person.
- **It cannot be undone.** The ledger repeats every deletion after a restore. Someone who controls GoreeShield, or its answers, could therefore have data deleted.
