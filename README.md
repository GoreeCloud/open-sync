# GoreeCloud Open Sync

**Internal document revision:** rev.6

**Last edited:** 2026-12-23T13:00:53+00:00

Open Sync is the mandatory platform for cloud-based application-state synchronization across the GoreeCloud ecosystem. Effective December 8, 2026, it is officially the sixth Mandatory Integrated Platform System (MIPS), alongside GoreeCloud UI, GoreeCloud Mesh, GoreeCloud Identity, Wardveil, and GoreeShield. Applicable consumers must establish verified integration or document an evidence-backed non-applicability determination before Anchor eligibility; this designation does not certify production readiness. I am building it as a native, open-source, self-hostable service with a web control center, first-party SDKs, and a CLI.

## Scope

Applications that offer cloud-based application-state synchronization must integrate Open Sync instead of creating independent competing synchronization backends. User enrollment and individual data categories remain consent-controlled; local/offline use remains available wherever feasible. Open Sync is separate from GoreeCloud Sync, whose planned domain is general file and directory synchronization.

Initial integration targets are Browser (bookmarks, settings, extensions), Launcher (portable layouts, preferences and profiles), and Keyboard (layouts, settings, and explicitly opted-in clipboard history). Credentials belong to an approved vault/identity authority rather than ordinary sync collections. One exception is allowed: an approved vault may keep copies there that it has already encrypted itself, as long as Open Sync never holds the keys and cannot read them. Open Sync gives such copies no special treatment.

## Current reference status

This repository contains experimental synthetic reference implementations,
not a production service. The Rust in-memory core and recovery gateway are
exercised with a Python SQLite offline queue and replica through private
local test pipes. A separate disposable PostgreSQL contract is also exercised
through a fixture-only Rust process bridge. There is no application SDK. Experimental
[PostgreSQL](adapters/postgres/README.md) and
[Identity sign-in](adapters/identity/README.md) adapters are joined in one
[gateway program](gateway/README.md) that speaks HTTP on a private local socket.

The integrated reference includes instance/scope-bound state,
epoch-bound bootstrap and dispatch, exact receipt/retry and conflict handling,
local ownership, witnessed recovery admission, a bounded enqueue-only local
broker, a dedicated storage-identity fixture, controlled crash recovery and
structural continuity/replica validation. See the reviewed source revision
and [qualification issue #27](https://github.com/GoreeCloud/open-sync/issues/27)
for integration evidence. Integrated means merged and tested as a reference,
not released or deployed.

Production identity/consent, encryption, distributed fencing, independently
protected recovery custody, native SDKs, operational deployment and real
application integration are not qualified. Do not use real user data.
External operators must independently provision and authorize their own
infrastructure; source access grants no access to GoreeCloud services.

- [Engineering guidance and verification commands](AGENTS.md)
- [Protocol model](docs/PROTOCOL.md)
- [Implemented features](docs/IMPLEMENTED%20FEATURES.md)
- [Planned features](docs/PLANNED%20FEATURES.md)
- [Roadmap](docs/ROADMAP.md)
- [Integrations](docs/INTEGRATIONS.md)
- [Competitive objectives](docs/COMPETITIVE-OBJECTIVES.md)
- [Change log](docs/CHANGELOGS.md)
- [Instance isolation](docs/INSTANCE-ISOLATION.md)
- [Recovery gateway](docs/RECOVERY-GATEWAY.md)
- [SQLite reference](storage/sqlite/README.md)
- [PostgreSQL contract](storage/postgres/README.md)
- [Client/gateway conformance](tests/integration/README.md)

## License

Apache-2.0; see [LICENSE](LICENSE). Third-party components require independent provenance and compatibility review before inclusion.
