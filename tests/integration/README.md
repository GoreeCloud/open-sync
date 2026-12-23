# Local client/gateway conformance fixture

**Internal document revision:** rev.1

**Last edited:** 2026-12-23T13:00:53+00:00

This harness uses the actual Python SQLite Queue and Rust Gateway<Engine> in separate local processes communicating over private stdin/stdout pipes. It is synthetic test infrastructure, not a production wire protocol, CLI, RPC endpoint or deployment. The Rust example has fixed synthetic account, devices and collection, and stores only in-memory data. Python creates owner-only temporary queue databases. No credentials, sockets, services, real payloads or external dependencies.

Run in a reviewed checkout:

    cargo build --locked --offline --example sync_fixture
    python3 -B -m unittest discover -s tests/integration -v

Seven tests demonstrate lost-ACK retry with durable client reopen, original-epoch in-flight rejection and explicit rebase after recovery, conflicting devices with quarantined dependent mutations, atomic rejected batches and tombstone revision protection, and revocation retaining unsent work without acknowledgment. Device d1 uses the real sequential pull path to stage record payloads and tombstones in SQLite, reopens the database and verifies the committed checkpoint, then acknowledges the gateway and enables local dispatch. Device d2 is a synthetic competing writer using the older convenience bootstrap. Added tests verify actual downloaded records/tombstones after reopening and rebootstrap closing both write gates. This does not durably apply an actual application's state. Receipt IDs are associated by ordered synthetic response; the local queue validates receipt revision, cursor and pending prefix. On a failed batch, mark its head conservatively for review; a production protocol must identify the actual conflicting record(s). No automatic retry on conflict. The fixture's simple local line format assumes trusted test inputs and is not hardened for untrusted network input. It is not a supported public command interface or distributable executable. The PostgreSQL fixture remains separate; server restart durability, signed identity/receipts, encrypted local data, multi-client dispatch leases, application-state transactions, and native drivers remain unqualified.

## Incremental conformance

Ten tests now include three additional scenarios: cross-device incremental updates with lost-page retry and durable local checkpoints, revocation/recovery denial, and exact failing mutation with staged versus committed revision. The test pipe uses a process-local cache of issued cursor objects, cleared on recovery/rebootstrap/revocation. No durable server cursor service. Conflict detail is Rust reference only; conservative explicit queue review still applies.

## Persistent backend conformance

Run from the reviewed checkout via cargo build --locked --offline --examples followed by OPEN_SYNC_GATEWAY_FIXTURE="$PWD/target/debug/examples/postgres_gateway" bash storage/postgres/test.sh. The harness runs the ten existing client scenarios against a fresh synthetic PostgreSQL account scope for each case, plus three persistent-specific cases. The generic Rust fixture shares one PostgreSQL adapter. Database crashes are limited to the harness-owned isolated container. The standard memory suite remains independent. No production endpoints or data.

## Exact batch retry qualification

The shared client scenario commits two mutations, withholds the receipt, enqueues another mutation, reopens SQLite, rejects a partial receipt and retries exactly the original two mutations. The new mutation is issued only after full acknowledgment. The memory and PostgreSQL backend suites both exercise this scenario.

The synthetic fixture emits explicit structured Conflict fields (mutation ID, record, staged and pre-batch revision) instead of parsing Rust Debug output. Both backend suites verify a failure in the second mutation of an atomic batch is durably attributed to that mutation, not the first, and dependent work remains quarantined.

The v5 reference test pipe echoes a per-attempt correlation identifier on push replies. The harness carries the returned identifier in the response envelope and does not derive it from the queue at acknowledgment. Both backends test delayed committed receipt rejection after client reopen, followed by a fresh exact retry and successful reconciliation. The existing lost-receipt scenario also rejects the old response and partial current receipt. No cryptographic source authentication.

The independent authority cases provision a separate synthetic recovery ledger, reserve epochs and commit explicit grant replacement before gateway recovery. Both reference backends exercise stale floor denial, revoked device denial after ledger/gateway reopen, queued mutation quarantine and empty grant snapshots. The PostgreSQL-specific case restarts the database and recreates the gateway while PostgreSQL still contains an active old device grant and committed data; the new gateway admits only the current external ledger grant. This is not a physical backup rollback test or production authorization authority.

The independent authority integration tests now use the witnessed ledger. A shared scenario stops the gateway, restores older ledger bytes while preserving the current witness, verifies recovery refusal, then restores the known current synthetic copy explicitly and admits a fresh epoch. Both backends exercise revoked-device denial. No live backup or automatic repair.

Witnessed recovery cases now use the synthetic challenge-bound Python admission supervisor before forwarding grants over the private fixture pipe. Both backends exercise a validly authenticated snapshot superseded by revocation before reconciliation; the supervisor closes the gateway and only a newer current snapshot is applied. The Rust pipe still supports legacy synthetic commands and is not a cryptographic admission endpoint.

The existing PostgreSQL contract CI job also runs `python3 -B storage/sqlite/confinement_fixture.py` before starting database contract tests. The harness accepts no external data paths, uses the pinned cached fixture image only as a capability-dropped distinct-UID shell, tests private primary/journal/lock/backup access refusal, and verifies a real hot journal rollback plus independent SQLite backup reopen. It does not establish protection against the same OS identity.

The existing postgres-contract job also runs the isolated `storage/sqlite/broker_fixture.py` with a digest-pinned Python client image. The owner subprocess admits only a fixed peer UID and enqueue operation; the separate container identities test refusal, idempotent replay, malformed requests, private database access denial and endpoint protection, then restart the broker and verify the exact queued mutation under the trusted owner. No production data or persistent service.

Broker qualification also rejects a valid frame followed by trailing data or a peer that fails to half-close its write side before the deadline; neither may enqueue the proposed new mutation. The SQLite unit suite is run by the warning-sensitive check_resources.py runner in CI.

Broker fixture adds a deterministic small-budget phase across actual separate UIDs: foreign UID denied, existing mutation replay admitted, next declared body exceeds credit and is refused before body read, then attempt budget exhausted. Owner confirms exact original queued mutation. Unit tests exercise refill and shutdown; no aggregate host-level flood guarantee.

All broker fixture phases now exercise the selector-driven serve_until loop. A separate-UID two-slot phase verifies a complete replay succeeds while a peer remains incomplete, a full connection set refuses additional work, invalid trailing data releases a slot, and the stalled request expires without enqueue. Supervisor closes the loop via trusted stdin EOF, with endpoint cleanup checked.

The existing postgres-contract job also runs `storage/sqlite/dedicated_service_fixture.py`. It provisions fresh isolated volumes with a bounded setup helper, starts a dedicated non-root storage container and two distinct client identities with only the read-only socket volume, inspects actual runtime confinement, verifies SIGTERM shutdown and restart with durable replay, then audits the exact mutation as the owner and removes only generated resources. No external data paths or production deployment.

Dedicated-service qualification now holds a stable private service lease across queue and broker lifetimes. A competing owner is denied while the existing service remains live. The fixture kills a restarted container after durable replay, verifies normal startup refuses the stale socket, then explicitly recovers under the lease and verifies exact replay and owner audit. All generated resources are cleaned. This is controlled synthetic crash restart, not production orchestration or a crash during an unknown commit.
