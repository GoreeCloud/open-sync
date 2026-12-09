# GoreeCloud Open Sync

**Internal document revision:** rev.2  
**Last edited:** 2026-12-09T10:33:36-06:00

Open Sync is the mandatory platform for cloud-based application-state synchronization across the GoreeCloud ecosystem. Effective December 8, 2026, it is officially the sixth Mandatory Integrated Platform System (MIPS), alongside GoreeCloud UI, GoreeCloud Mesh, GoreeCloud Identity, Wardveil, and GoreeShield. Applicable consumers must establish verified integration or document an evidence-backed non-applicability determination before Anchor eligibility; this designation does not certify production readiness. I am building it as a native, open-source, self-hostable service with a web control center, first-party SDKs, and a CLI.

## Scope

Applications that offer cloud-based application-state synchronization must integrate Open Sync instead of creating independent competing synchronization backends. User enrollment and individual data categories remain consent-controlled; local/offline use remains available wherever feasible. Open Sync is separate from GoreeCloud Sync, whose planned domain is general file and directory synchronization.

Initial integration targets are Browser (bookmarks, settings, extensions), Launcher (portable layouts, preferences and profiles), and Keyboard (layouts, settings, and explicitly opted-in clipboard history). Credentials belong to an approved vault/identity authority rather than ordinary sync collections.

## Status

Experimental synthetic in-memory reference core under development. A separate PostgreSQL synthetic transaction fixture demonstrates database persistence, crash/restart semantics, restricted database roles and deterministic concurrent transaction behavior; it is not wired into the Rust core. No authenticated service, production storage adapter, encryption, native SDK, or application integration is implemented. Do not use real user data. See [protocol model](docs/PROTOCOL.md).

- [Roadmap](docs/ROADMAP.md)
- [Features](docs/FEATURES.md)
- [Objectives](docs/OBJECTIVES.md)

## License

Apache-2.0; see [LICENSE](LICENSE). Third-party components require independent provenance and compatibility review before inclusion.

See the [PostgreSQL fixture](storage/postgres/README.md) for isolated contract tests.

The PostgreSQL fixture also tests a logical backup restored to an independent disposable database, including full row comparison, recorded revocations, restricted roles, and continued writes. Production recovery is not qualified.

The [synthetic Rust recovery gateway](docs/RECOVERY-GATEWAY.md) adds an internal storage-backend contract, closed-by-default recovery, current-grant checks and epoch-bound local sessions/cursors. The only Rust backend is still in-memory; the PostgreSQL fixture remains separate.

The recovery gateway now requires a complete sequential bootstrap and final cursor acknowledgment before scoped writes; epoch-bound queued batches from older recovery epochs are rejected. Synthetic in-process enforcement only.

The separate [SQLite offline queue reference](storage/sqlite/README.md) tests durable local mutation retention, epoch quarantine, exact ACK retries and explicit conflict replacement with synthetic data. It is not wired to the Rust gateway.

The [local client/gateway conformance harness](tests/integration/README.md) exercises the actual SQLite queue and Rust gateway over private local pipes: lost receipts, stale in-flight epochs, conflicts, atomic rollback, tombstones and revocation. This is synthetic integration testing, not a production transport. PostgreSQL is still a separate fixture.

The SQLite reference now persists staged downloaded records/tombstones and the exact bootstrap checkpoint atomically (schema v2); the local integration harness verifies durable commit before acknowledging the gateway. Seven integration tests, 17 SQLite tests and 18 Rust tests cover this reference. No production client or database adapter.

The SQLite replica supports transactional incremental pages from the durable checkpoint. The Rust reference engine reports the failing mutation/record and both staged and committed revisions on conflict. 48 Rust/Python tests cover the reference; no production transport or native PostgreSQL adapter.

The PostgreSQL fixture now matches the Rust reference conflict fields and includes explicit event schema version 1. Dedicated application SQLSTATEs distinguish revision conflict and replay mismatch from retryable database errors. The fixture remains independent of the Rust gateway.

The [PostgreSQL gateway integration fixture](storage/postgres/README.md) now connects the actual Rust StorageBackend interface to isolated PostgreSQL routines through a local test-only process bridge. Native driver and production authentication remain planned.

The same SQLite client conformance harness now exercises the real PostgreSQL-backed gateway in isolated tests, including database restart, unavailable backend and database revocation. 13 persistent client cases pass in addition to the original 49 distinct Rust/Python cases; no native driver or production deployment.


**Instance-bound recovery candidate:** the synthetic Rust gateway requires an explicit trusted instance identifier and binds sessions, cursors and queued batches to it. SQLite queue scope now requires instance/account/device/app/profile/collection; existing five-field queues are rejected without automatic migration or deletion. A separate trusted backend per instance remains mandatory; shared storage, authenticated transport, restore provenance and real deployment remain unqualified. See [instance isolation](docs/INSTANCE-ISOLATION.md).


**Inbound source-scope safeguard:** the SQLite reference requires explicit source scope on inbound pages, delta, bootstrap ACK, mutation receipts and conflict reports. Exact scope is checked inside the mutation transaction. Trusted authenticated source resolution remains a prerequisite, not supplied by this reference.
