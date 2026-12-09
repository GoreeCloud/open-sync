# Experimental v1 protocol model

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
