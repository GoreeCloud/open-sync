# Synthetic SQLite offline mutation queue

**Internal document revision:** rev.4

**Last edited:** 2026-12-27T05:45:01+00:00

This dependency-free Python 3 standard-library reference implements the planned client queue semantics using SQLite. One private database per instance/account/device/app/profile/collection. It retains original mutation identifiers, content and epochs; reopening preserves pending work. SQLite immediate transactions and FULL synchronous mode protect state transitions. A new epoch atomically quarantines old pending/conflict entries and clears bootstrap readiness. Only a current-epoch acknowledged bootstrap admits batches. Receipt handling checks the ordered pending prefix, mutation identity, revision, cursor uniqueness and exact duplicate acknowledgments. Conflicts block later writes; explicit reviewed replacements require a fresh mutation ID and matching record and quarantine other pending work rather than silently reordering dependencies.

Run from a reviewed repository checkout:
    python3 -B -m unittest discover -s storage/sqlite -v

Only synthetic data in owner-only temporary directories. Limits: 256 retained entries, 64 KiB per payload, 8 MiB logical serialized body bytes; acknowledged/superseded rows are retained to avoid mutation ID reuse, and capacity fails closed. No compaction or physical disk quota. File permissions are not encryption; directory ownership and path trust are assumptions. No network transport, native SQLite SDK, Rust gateway connection, local application-state transaction, authenticated receipt, actual user review UI, or durable external epoch authority. Caller-supplied bootstrap acknowledgment and replacement are synthetic trusted assertions. Concurrent external sending must be coordinated by a future single dispatcher; the fixture does not implement leases or protect an already extracted batch against a later recovery. Gateway must independently reject stale epochs. No production data or credentials. No custom crypto.

## Durable replica and bootstrap checkpoint (schema v2)

The reference queue now stages downloaded records and tombstones in the same SQLite database. A zero-origin bootstrap clears readiness, validates sequential cursor positions and per-record revision increments, and commits each page and checkpoint atomically. Partial snapshots cannot be read through the replica API. On the final page, staging is published atomically. A separate acknowledgment of the exact completed epoch/cursor enables dispatch. The local integration fixture reopens the SQLite database and verifies the committed checkpoint before acknowledging the Rust gateway.

The v1 migration preserves queued rows but invalidates readiness, requiring a new bootstrap; advancing the epoch clears the old replica and quarantines old pending/conflict entries. Repeating bootstrap in the same epoch discards partial staging, preserves the queue, and closes both reference write gates. This reference maintains a full synthetic snapshot, not an incremental live replica or a real application's data model. Limits: 2048 events per bootstrap, 100 per page and 8 MiB staged decoded payload bytes; this is not a physical disk quota. No encryption or hostile local filesystem guarantees. A trusted caller can still assert receipt of a synthetic page or acknowledgment; production must authenticate pages, bind cursors to scope and independently verify authorization. The actual application must commit its own state transaction and coordinate dispatcher concurrency.

## Incremental replica

After current-epoch bootstrap acknowledgment, apply_delta validates the exact checkpoint and contiguous revisions, applies events directly to the replica, and advances its cursor in a single transaction. Pending work is not altered. A malformed page rolls back all changes. The replica is a committed prefix, not proof of full catch-up; incremental pages retain readiness, and stale outgoing mutations still require server revision checks. The local fixture supports retry from previously issued in-memory cursors while its process survives. Server restart, durable cursor tokens, authenticated pages, stable high-water marks, actual application state and encryption remain outside this synthetic contract.

## Queue ancestor validation candidate

The queue now walks the absolute directory ancestry with directory file descriptors and O_NOFOLLOW. It refuses parent traversal, symlink ancestors, ancestors owned by unrelated users, and group/world-writable ancestors other than root-owned sticky directories such as /tmp. The immediate parent must still be private and owner-controlled. Existing database and SQLite sidecar files must be private, regular, single-link files; legitimate rollback journals are retained for recovery. Regression tests cover ancestor aliases, writable ancestors, traversal and a legitimate private nested directory.

This is Linux synthetic-reference hardening, not a confined SQLite VFS. SQLite still opens its database and journals by pathname after validation; same-UID/root concurrent replacement and hostile filesystem behavior are not qualified. The caller must exclusively control the private directory tree; these checks do not substitute for application sandboxing, separate OS identities, encryption, or production SDK qualification. Never claim concurrent path-swap protection from this validation.

## Explicit inbound source scope

All inbound page, delta, bootstrap acknowledgment, mutation receipt and conflict methods require the full source scope as the first argument. It must come from the separately verified source/session, not be inferred from the local queue or an untrusted response field. Exact matching with the opened scope and durable metadata is required inside the same transaction as the operation; foreign or absent scope cannot alter records, readiness, cursor or acknowledgment state. Existing integration fixtures pass their fixed synthetic source scope explicitly. This is a reference-level metadata check, not cryptographic authentication, real transport, or production authorization. Outbound leases, authenticated receipts, trusted recovery provenance and protected dispatcher integration remain required.

## Durable exact-batch dispatch fence (schema v3 candidate)

The queue persists a singleton dispatch row containing the current epoch and ordered mutation IDs before next_batch returns a nonempty batch. Retry reconstructs only that issued prefix from the immutable queued bodies; subsequent enqueues do not extend it. A retry limit smaller than the issued batch is rejected rather than silently truncating it. New acknowledgments must cover the entire issued batch, in order, with the existing exact source scope and revision/cursor checks. Duplicate already-committed receipts remain harmless. Receipt commit and dispatch release are atomic. The reference only accepts a conflict for the issued head after a known atomic batch rejection; explicit resolution cannot rewrite work while a dispatch is outstanding. Unknown outcomes retain the fence. Same-epoch rebootstrap preserves the fence; epoch advance clears it and quarantines old pending work. Schema v1/v2 migration preserves IDs and bodies, resets readiness and requires bootstrap before reissuing work. Legacy five-field scopes remain refused.

This is a durable issuance boundary, not proof of network transmission or authenticated receipt provenance. It does not provide an exclusive sender lease; two trusted local callers may obtain the same idempotent batch. No automatic conflict resolution, retention/compaction, production transport or migration approval. A real dispatcher must bind responses to authenticated session, scope and epoch and handle uncertain outcomes without treating them as known rejection.

## Exact conflict recovery (schema v4 candidate)

A known atomic rejection must name the actual failing issued mutation, its record, the staged revision at failure and pre-batch committed revision. The queue checks scope, epoch, exact issued prefix, record/base mismatch, revision bounds and plausible staged advancement relative to earlier same-record operations. It records the detail transactionally, quarantines all other pending work, marks the actual failure and clears the dispatch. New dispatch and review of unrelated quarantined work are blocked until the actual conflict is reviewed. Details remain queryable for the current epoch after explicit resolution; replacement requires a fresh ID. Unknown outcomes must retain the dispatch. Migration from v3 preserves the outstanding fence; older migrations retain their existing readiness reset and scope restrictions. Historical conflicts from earlier schemas may lack detailed diagnostics.

The synthetic caller remains responsible for verifying source and known atomic rejection. Detail validation cannot authenticate a remote response, prove the committed revision is current, or provide an exclusive sender lease. Production review, retention and authenticated provenance remain open.

## Local dispatcher ownership candidate

Call claim_dispatch() before issuing work, admitting receipts, marking conflicts or resolving quarantined mutations. Keep ownership continuously during dispatch and response admission; release_dispatch() only after stopping the sender, or close the queue. A private regular single-link lock file with reserved suffix -dispatch-lock uses nonblocking exclusive Linux flock; it is never unlinked by the implementation. Claim checks the open descriptor against the named inode, and each protected transition checks ownership, process identity and lock-file identity within its database transaction. Abrupt process exit releases the advisory lock when its last descriptor closes. A new owner retries the same durable issued batch; no timer-based lease, no mutation loss on transfer. Other connections may enqueue or advance epochs, and stale epoch admission remains rejected.

This is advisory coordination for cooperating callers on a trusted local filesystem. It does not fence external network requests, authenticate receipts, prove continuous ownership between separate claims, prevent same-owner path replacement or malicious direct SQLite access, or provide distributed locking. Forked/inherited SQLite connections are unsupported; inherited lock descriptors can delay release until closed. Do not remove or replace a live lock file. No new database schema version, third-party package, production data or deployment.

## Dispatch-attempt correlation (schema v5 candidate)

The reference replaces next_batch with issue_attempt(epoch, limit), returning (attempt, batch) or (None, []) when no work is ready. Each nonempty issuance preserves the frozen mutation bodies and IDs but durably rotates a random 256-bit correlation identifier bound to the current local ownership claim and epoch. Call acknowledge or mark_conflict with the original response's explicit keyword-only attempt value. Do not derive the attempt from current queue state or label an old result with a new attempt. Duplicate full receipts are harmless only for the same completed attempt under the same owner/epoch, before a newer issuance or bootstrap. On restart or ownership transfer the previous response is inadmissible; reissue the original batch and reconcile the fresh response. Same-epoch rebootstrap invalidates attempt authority while preserving the frozen batch; epoch advance quarantines pending work. Version 3/4 migration preserves the dispatch boundary without inventing attempt authority; older migration behavior remains. The fixture pipe echoes the attempt on each correlated push response. No authenticated network transport, cryptographic receipt signature, remote distributed fence, or production migration qualification. The token is a correlation value, not a credential or authorization proof.

## Fail-closed structural queue recovery (candidate)

A new queue is initialized only when the implementation creates the file exclusively. An existing empty or incomplete file is not a new queue. Before migration or epoch advancement, validate the actual expected table roster for the declared schema version (v1 through v5), singleton metadata, scope and epoch, checkpoint and active replica/staging prefix, frozen dispatch, foreign keys and retained attempt association. Unexpected triggers/views and non-DELETE journal mode are refused rather than silently rewritten. Checks also run before enqueue, bootstrap, delta/page admission, replica snapshot, epoch advance and protected dispatch transitions. A missing table or required row must not be synthesized from caller arguments. Supported legacy migrations preserve their existing readiness and scope restrictions.

This is structural admission for a trusted private SQLite file, not authenticated storage integrity, protection from coordinated tampering, a confined VFS, or a repair utility. Some missing optional state or coordinated changes cannot be detected; SQLite may perform normal journal recovery on open. Do not delete evidence or initialize over an existing invalid file. Preserve the queue and associated journals privately, stop dispatch, and qualify recovery from a trusted backup and independent authority before returning to service. No new schema version, package dependency or real-data migration.

## Independent recovery ledger (synthetic candidate)

recovery_authority.py provides a separate owner-private SQLite reference ledger for one instance, explicitly provisioned using an initial complete scoped grant snapshot. Normal recovery opens an existing ledger and reserves a strictly newer signed-64-bit epoch with a compare-and-swap expected floor, atomically carrying forward the stored grants. A trusted supervisor may replace the entire snapshot and reserve a new epoch in one transaction; omitted grants are denied. An empty snapshot denies everyone. A consumed epoch is never reused after process loss. The ledger uses synchronous FULL transactions, explicit provisioning, mode=rw reopen, known schema and private unaliased file checks. Concurrent reservations of the same expected epoch admit only one writer. Keep this ledger separate from sync/client restore sets.

The test-only supervisor must stop old gateway writers, load the current ledger floor, construct a closed gateway, reserve the next epoch, and then apply only the committed complete grant snapshot; if reconciliation fails, keep the gateway closed and consume another epoch before trying again. The synthetic fixture accepts a floor and explicit device list for tests only. The local ledger does not independently authenticate a supervisor, authorize consent or revocation, prove that the running gateway is current, fence distributed writers, or protect against restoring the ledger itself to an older valid copy. Physical separation, authenticated GoreeCloud Identity and GoreeShield policy, durable independently protected authority, disaster recovery and Wardveil qualification remain required. No production authority or enrollment.

The ledger also keeps the approved devices and one record for each change. See [approved devices](../../docs/RECOVERY-GATEWAY.md#approved-devices).

## Independent recovery witness candidate

recovery_witness.py adds an opt-in synthetic witnessed recovery path; the integrated authority tests now require it. Explicit provisioning creates the ledger and a second private SQLite witness in separate, nonnested directories. The witness stores instance, epoch and a SHA-256 digest of the canonical complete grant snapshot. Every witnessed read or reservation verifies exact agreement. Reservations serialize on the ledger, stage the next ledger state, commit the witness independently, then commit the ledger. If the process dies between commits, the mismatch fails closed. There is deliberately no automatic repair or acceptance of an epoch merely because it is larger. Missing witness or stale copies cannot be implicitly reprovisioned. Stop old writers before opening the pair; only matching, independently qualified state may reopen a gateway.

This tests rollback of one store while the other remains current, including actual older SQLite bytes and same-epoch grant substitution. It is not a cryptographic signature, protection from coordinated rollback of both stores, a hardware monotonic counter or an authenticated identity decision. Separate directories in a synthetic fixture do not establish independent hardware, failure domains, permissions or backup retention. The bare reference ledger remains available for isolated tests; it must not bypass the witnessed path in an admitted recovery deployment. A partial commit sacrifices availability rather than silently trusting stale grants. Preserve both stores and journals and require independently reviewed recovery, not an automatic resynchronization. Production external witness, authentication, rollback protection, distributed fencing and confinement remain open.

## Challenge-bound recovery admission (synthetic candidate)

recovery_admission.py adds a test-supervisor HMAC-SHA-256 envelope for a current witnessed recovery snapshot. A fresh random 256-bit challenge binds the instance and independent floor. The issuer reads a matching witnessed snapshot; the verifier consumes its one outstanding challenge, validates the domain-separated canonical snapshot MAC using an injected 32-byte synthetic key, requires a strictly newer epoch and rechecks exact agreement with current witnessed state. Both stores remain locked during the bounded local reconciliation callback. The admitted epoch is consumed before invoking the callback; failed reconciliation closes the gateway and requires another reservation. Wrong key, altered content, old challenge, superseded grants and mismatch fail closed. No key is persisted or included in the envelope.

This is a trusted single-supervisor reference, not a production signed identity assertion, interoperable wire protocol or remote authentication service. The symmetric issuer/verifier share a synthetic in-memory key. Existing bare fixture commands remain available for isolated legacy tests and must not be exposed as an admitted recovery API. The Python supervisor is the admission boundary, not a Rust cryptographic verifier. A supervisor must stop old writers before recovery, serialize admission, protect keys and floors, and close the gateway on any failure. No distributed fence, authenticated key enrollment, key rotation, external witness or protection against coordinated store rollback. Do not substitute this for GoreeCloud Identity, GoreeShield consent policy or independently qualified production recovery.

## Repeatable OS-identity confinement qualification

Run `python3 -B storage/sqlite/confinement_fixture.py` on an authorized non-root Linux test host with a trusted local Docker daemon and the existing pinned PostgreSQL fixture image cached. The existing postgres-contract CI job runs this test after pulling that exact image. The image is used solely as a short-lived, network-disabled, capability-dropped shell under a distinct numeric OS identity. No real queue path can be passed: the harness generates and cleans its own disposable synthetic fixture, uses no credentials or production mounts, and does not create permanent accounts or containers.

The fixture verifies outsider control-directory write success and refusal of primary database read/write, journal creation, dispatcher-lock unlink, owner-directory rename and database hardlink. It then forces a real SQLite hot rollback journal by spilling dirty pages in a subprocess and terminating before commit; the separate identity cannot read, modify or delete that journal. Reopening under the owner must recover the exact frozen batch and pending work. SQLite's backup API creates a separate private backup; outsider read/write/removal must fail, previous-owner receipts are rejected on reopening, and advancing the recovery epoch quarantines pending work. Synthetic owner file hashes remain unchanged by each outsider test.

This is repeatable local discretionary-access-control evidence for distinct OS identities, including crash and restore behavior. It is not a production storage broker or sandbox, qualification against same-UID/root pathname replacement, a hostile filesystem, independent security approval, or production backup/restore authorization. Use a dedicated storage process identity and separately enforce admission and filesystem boundaries in any deployment. Never remove a real rollback journal or copy a live database without qualified backup tooling. Release gate #27 remains open.

## Enqueue-only local storage broker (reference candidate)

`enqueue_broker.py` is a Linux Unix-domain-socket reference boundary between a trusted queue-owning process and a separately running application identity. The supervisor chooses a single queue, fixed epoch and distinct admitted numeric UID. The endpoint lives under an owner-controlled traversable directory; socket mode permits connections, while kernel SO_PEERCRED admits only the configured peer UID. The caller cannot choose a database path, scope, epoch or privileged operation. One length-prefixed bounded JSON enqueue request per connection, strict field and duplicate-key validation, request deadline and generic one-byte responses (I inserted, R exact replay, N refused). A lost response can be reconciled by retrying the same immutable mutation ID. No direct queue reads, receipt admission, dispatch, conflict resolution, recovery or SQL interface is exposed.

Run `python3 -B storage/sqlite/broker_fixture.py` on an authorized non-root Linux test host with the pinned official Python fixture image already cached and a trusted Docker daemon. It starts a dedicated owner subprocess and uses two separate container UIDs to exercise denied peer, admitted enqueue, replay, forbidden operation/epoch, altered duplicate, malformed/oversized/truncated/duplicate-field frames, private database access refusal, endpoint protection, process restart and owner-side exact dispatch. It accepts no external fixture paths, mounts only disposable synthetic data, and uses no network, capabilities or permanent account changes. The existing postgres-contract CI job pulls the digest-pinned client image and runs the fixture.

This is not a production storage daemon or SDK. The fixture owner runs under the test host account; no separately provisioned production service identity or authentication/consent enrollment exists. The peer UID is a local discretionary authorization boundary, not GoreeCloud Identity or GoreeShield. The trusted supervisor must control process lifecycle and epoch, ensure only the intended application identity can reach the endpoint, and protect owner files from same-UID/root writers. Sequential sockets can be abused for denial of service; production needs admission limits, service supervision, authenticated response paths and independent security review. No network listener or production deployment.

### Broker storage faults

A busy, locked or full queue database rolls back and refuses only the current request; the caller retries the same mutation ID. SQLite may wait for its five-second busy timeout first, and the single owner thread serves nobody else during that wait. Every other storage fault, including I/O errors and corruption, still stops the broker and removes its endpoint so that the owner can review the database. The broker never repairs or recreates a queue.

### Broker framing and resource lifecycle qualification

A request must end with write EOF (client calls shutdown(SHUT_WR)) after exactly one length-prefixed frame, within the original request deadline. Trailing bytes or missing EOF are refused before enqueue. Response writing is separately bounded; repeated broker close consumes the recorded endpoint identity before unlinking, preventing a repeated close from removing a later endpoint. The isolated fixture now exercises trailing-data and stalled-peer refusal using a new mutation ID and verifies no unintended mutation was queued. This bounds individual requests, not aggregate denial-of-service.

Run `python3 -B storage/sqlite/check_resources.py` to execute the same SQLite unit suite with recorded ResourceWarnings and final garbage collection. The runner fails if an in-process ResourceWarning is observed, rather than relying on destructor exceptions that unittest may not count as failures. CPython 3.13+ reports unclosed SQLite connections; older runtimes do not necessarily report them. The previously observed warnings were traced to synthetic test connections whose transaction context did not close the connection. These tests now use explicit closing plus the transaction context. This is not exhaustive descriptor-leak detection or subprocess warning capture. CI uses the warning-sensitive runner without duplicating the unit suite.

### Bounded admission and owner-supervised shutdown

The reference broker uses constant-space monotonic token buckets for its one admitted UID. Defaults allow an initial burst of 32 request attempts with refill at 8 attempts/second, and four maximum-size frames of body credit with refill at one maximum-size frame/second. Every admitted-UID connection consumes an attempt credit before header receipt; valid declared body lengths consume byte credit before body receipt. Malformed, abandoned, replayed and interrupted requests are not refunded. Excess attempts or bytes are refused without enqueue; a caller may see the generic refusal or connection closure and must not treat either as a successful receipt. A trusted supervisor may supply a bounded AdmissionBudget; caller data cannot configure it. Counters are in memory, reset on process restart unless the same trusted owner retains the budget, and do not provide a durable global or distributed quota.

The optional serve_until(stop_requested) loop polls an idle socket every 250 ms and checks the trusted stop decision between requests. An accepted request can finish before stop takes effect; database lock and I/O latency are separate from the socket deadline. The loop closes its owned endpoint on exit or callback failure. It does not install signal handlers, restart a crashed process, remove stale endpoints, or create a production service account. Never unlink an endpoint merely because a new bind fails. Distinct peer UID denial does not spend the authorized caller's credits. The kernel accept backlog and serial handler remain susceptible to local connection floods and head-of-line delay; these budgets limit admitted request/body work, not total denial of service. Production supervision, endpoint permissions/namespace, per-application authorization and independent acceptance remain required.

Qualification covers deterministic refill, exhaustion, invalid budget configuration and monotonic clock regression, idle shutdown and callback failure. The real separate-UID fixture uses a synthetic fixed clock and small budget to verify a permitted replay followed by byte- and attempt-budget denial, no new mutation, and denial of a foreign UID without spending the permitted caller's credits.

### Multiplexed local request admission

The owner-supervised serve_until loop now uses a Linux nonblocking selector and a maximum of eight active admitted connections (supervisor-configurable from one to eight). It incrementally reads only the bounded header and declared body, at most 8192 bytes per ready connection per selector event, charges request/body budgets before reading their respective content, and requires exact write EOF before parsing and enqueue. Each accepted frame has its original three-second deadline. Excess connections receive a generic best-effort refusal or closure. No worker threads or concurrent SQLite writers: complete authorized requests commit serially on the owner thread. Response delivery is best effort; retry the identical mutation ID after uncertain delivery. A stop request abandons incomplete frames, closes their sockets and removes only the owned endpoint. An executing SQLite transaction can finish before stop; idle poll remains 250 ms. The legacy single-request method remains for isolated callers; do not mix the two loops.

All broker fixture phases exercise the multiplexed owner loop, including admitted insertion, replay, invalid frame, budget exhaustion and restart. The additional two-slot phase demonstrates a valid replay finishing while a peer remains stalled, full-slot refusal, invalid trailing-frame denial, slot reuse and deadline expiration. No unintended mutation persists. This bounds active application buffers and avoids one incomplete peer monopolizing socket reads, but does not eliminate kernel backlog saturation, multiple stalled peers occupying all slots, blocking SQLite I/O or total host-level DoS. No new dependencies or production service identity.

### Dedicated container service identity qualification

Run `python3 -B storage/sqlite/dedicated_service_fixture.py` on an authorized non-root Linux host with the existing pinned Python fixture image and trusted Docker daemon. The harness generates two randomly named disposable local volumes. A short-lived setup container with only CHOWN added to its otherwise dropped capabilities initializes the empty volume ownership and private modes; no host account or real data is modified. A separate unprivileged storage service runs as numeric UID/GID 65532 with all capabilities dropped, no network, read-only root, resource limits and read-only reviewed source. Its private data volume is mounted only in the owner service/audit container. Client UIDs 65534 and 65533 receive only the read-only socket volume, never the data or source mount. Docker inspection verifies the actual identity, network, root filesystem, capabilities and mount separation. Kernel peer credentials distinguish the allowed and denied client.

The fixture explicitly provisions a new synthetic queue, verifies enqueue/replay and forbidden operations with the existing client checks, stops on SIGTERM with owned endpoint cleanup, then starts a new service container against the same retained private volume. Restart requires an existing database rather than silently provisioning a missing one. An owner-only audit verifies the original pending mutation and exact dispatch body. All generated containers and volumes are removed by exact fixture name. The existing postgres-contract CI job runs this fixture with the already pinned client image. No extra package or image is needed.

This qualifies a dedicated numeric container identity and socket-only volume boundary, not deployment of a production service. It assumes a trusted Docker daemon/host, ordinary local-volume permissions, distinct unmapped UIDs, and no privileged or same-owner attacker. No production provisioning, automatic crash restart or stale-socket repair, identity enrollment, consent policy, external witness, global denial-of-service guarantee or independent release approval.

### Cooperative service lease and explicit crash recovery

The dedicated container reference uses `service_lease.ServiceLease` around the complete queue and broker lifetime. It exclusively acquires a nonblocking Linux flock on the stable owner-private broker-service.lock file in the private data volume, verifies regular-file ownership, mode, single link and named inode, and holds the descriptor until the broker and queue close. Never unlink the lock file to recover it. All cooperating owners must share the same stable lease directory and endpoint. The lease is not a distributed or malicious same-owner fence.

Ordinary startup never removes an existing endpoint. After the trusted supervisor confirms the previous process is stopped, explicit recovery under the held lease accepts only an owner-owned single-link socket, requires a bounded connection probe returning ECONNREFUSED (not a timeout, arbitrary connection error or live listener), rechecks the lease and endpoint inode, and removes that specific stale socket before bind. Non-socket files, aliases, live listeners and replaced lease paths are refused. The reference assumes a trusted host/daemon, dedicated storage identity and local filesystem; noncooperating same-UID processes may still race pathname checks. Do not expose recovery as application IPC or automatically unlink after a failed bind. A missing queue is not recreated by restart.

The existing dedicated service fixture now tests a competing cooperative owner while the first service is live, actual SIGKILL after durable replay, ordinary startup refusing the retained stale endpoint, explicit recovery and exact replay against the retained private data volume. The recovered service stops gracefully, and the owner-only audit verifies the original mutation. No production service, automatic orchestration or host account changes. The separate hot-journal fixture continues to qualify interrupted transactions; the dedicated service kill occurs after a known committed mutation, not during an unknown commit.

## GoreeCloud signature capability — Family Continuity Snapshot

Owner-side synthetic diagnostic on an existing Queue connection:
continuity_snapshot(source_scope, epoch). Reuses scope, schema and epoch
checks in a single SQLite read transaction. No constructor, migration,
enqueue, dispatch, acknowledgement, recovery reservation or repair is
performed by the method. Reports bounded aggregate queue status counts,
bootstrap checkpoint state, frozen mutation count and incomplete attempt
presence. Explicit review (conflict or quarantine) takes precedence over
unresolved receipts, incomplete bootstrap and pending local changes.
Locally settled means an acknowledged local checkpoint and no unresolved
local queued work, not remote convergence. No mutation IDs, record IDs,
payloads, attempt tokens, scope identifiers or paths in the receipt.
The owner must not expose this method as application IPC or infer consent
from a receipt. No per-family aggregate, authenticated Identity or privacy
policy, remote durability, actual application restoration, cryptographic
custody or production authorization. Normal SQLite connection lifecycle
and filesystem metadata effects are separate from logical read-only
observation. Existing owner-private storage threat model and independent
acceptance gates apply. No new dependency or schema migration.

### Retained receipt consistency

The snapshot rejects malformed retained mutation bodies, mismatched mutation
identifiers, bodies exceeding the existing aggregate byte budget, missing or
invalid acknowledged receipt metadata, duplicate receipt cursors within an
epoch, and receipt fields attached to unacknowledged rows. Cursor reuse in a
different recovery epoch remains legitimate. These checks run inside the same
read transaction and never repair or erase an inconsistent queue. This is
structural validation only, not authenticated receipts, cryptographic
integrity, or proof of remote durability.

Regression: the previous snapshot could report locally settled after a
synthetic acknowledged row lost its receipt cursor. Tests also reproduce
incorrect revision, duplicate cursor and status/receipt disagreement. The
diagnostic now refuses those inventories without modifying the database.
Preserve inconsistent files privately and investigate using the existing
recovery authority; do not fabricate receipts.

## Bounded recovery ledger admission and cross-process lock qualification

RecoveryAuthority validates the SQLite storage type and serialized grant
snapshot byte length (maximum 2 MiB) before returning it to the Python
decoder, and fetches at most two singleton rows. Malformed JSON, excessive
nesting and invalid grants are rejected using generic errors. The maximum
valid 128-principal, 32-collection-per-principal inventory still round-trips
with full-length identifiers. This bounds Python decoding input, not total
SQLite engine I/O, disk size or hostile-file resource use.

Regression evidence: oversized synthetic text and BLOB grant values reached
the decoder in the earlier reference before being rejected. They now fail
before decoding; failed reads leave both the damaged value and transaction
state unchanged. Preserve such evidence and do not automatically reprovision.

The recovery admission suite also uses an independent process to attempt
BEGIN IMMEDIATE on each actual synthetic database. Both stores are writable
before admission, reject competing write transactions while the trusted
reconciliation callback is running, and allow writes after admission ends.
A subsequent witnessed revocation is admitted using a fresh challenge.
This qualifies local SQLite transaction exclusion, not a distributed writer
fence, independent physical custody, or the lifetime of an external gateway.

### Receipt history bounds

Each change increases exactly one record revision by one, so a valid receipt
satisfies 1 <= revision <= cursor <= 2^52 - 1, the last possible position.
A collection holds at most 2,048 records and forgets replaced versions; see
the [rules](../../docs/PROTOCOL.md#forgetting-replaced-versions). The SQLite ACK
admission and continuity snapshot now share this check. A malformed batch is
refused before receipt persistence; its exact pending dispatch remains
available for retry. An impossible retained receipt prevents a locally-settled
observation and is not repaired automatically. Exact duplicate ACKs and
nonmonotonic cursor order in mixed replay/new batches remain supported.
This is reference protocol consistency, not authenticated receipt provenance
or proof of convergence. Production history retention and cursor formats
require a separately qualified contract.

### Changes held (schema v6)

Positions can skip versions that the server has forgotten, so between two
pages a client may hold fewer changes than its position. Version 6 stores the
number it does hold. The revisions of all stored records must add up to it at
any time, so a lost or altered record is still noticed at once. On the last
page the number must equal the position. A version 1-5 file is upgraded only
if it passes its own older check, where both were always equal. Older code
refuses a version 6 file.

### Durable replica and staging shape validation

Before reopening, publishing, dispatching, exposing a snapshot or advancing
recovery state, the reference validates both record tables inside the same
transaction. Record identifiers must be nonempty ASCII protocol identifiers;
each live row must contain a nonempty BLOB of at most 65,536 bytes, and a
tombstone must contain NULL. Revisions remain bounded by the last possible
position; duplicate records, oversized aggregate payloads (8 MiB per table)
and unexpected inactive staging rows fail closed. The previous complete
replica may remain hidden during a new bootstrap, while only the active
prefix must match the changes held. Valid maximum-sized snapshots and
tombstones remain supported.

The checks use SQLite metadata, predicates and aggregates without returning
payload contents to Python. A malformed retained row is not automatically
deleted, repaired or published. Preserve the inconsistent file and use a
reviewed recovery procedure. This validates structural consistency for the
trusted private-file reference, not cryptographic content integrity,
hostile-file containment, authenticated source provenance or convergence.

## Recovery supervisor

`recovery_supervisor.py` joins this ledger and witness to the PostgreSQL recovery fence. States, commands and limits are in the [recovery gateway documentation](../../docs/RECOVERY-GATEWAY.md#recovery-supervisor). Its unit tests use a file-backed copy of the fence rules; the native adapter's `test.sh` runs it against a real database and real gateways.

## Deleted collections (schema v7)

`apply_page` and `apply_delta` take the server's `start`. A higher one on the first page of a bootstrap means that the collection was [deleted for good](../../docs/PROTOCOL.md#deleting-an-apps-data). In one transaction the queue drops its replica, settled changes with their content and any issued batch, and quarantines unsent changes for an explicit `resolve`. SQLite overwrites the deleted content in the queue file. A lower start is refused, in every epoch. Version 6 files upgrade in place.

The recovery ledger has format 5: it also keeps every deletion, and which person each account belongs to, both covered by the witness. See [deletions](../../docs/RECOVERY-GATEWAY.md#deletions).

## Changing the sync code

`hold(epoch)` keeps everything that is queued and sends nothing of it as it is. In one transaction it drops the issued batch, quarantines pending and conflicting changes and asks for a new bootstrap. An app calls it before it keeps the keys of a new [sync code](../../sealing/README.md#changing-the-code), so that no crash leaves something queued that is locked with an ended code.

After the bootstrap, the app compares what it had queued with what the server has, because an issued batch may have arrived although its answer was lost. The rest it locks again and queues with `resolve`, one after another, each after the one before was sent.
