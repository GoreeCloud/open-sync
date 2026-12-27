# Open Sync repository engineering guidance

**Internal document revision:** rev.4

**Last edited:** 2026-12-27T05:45:01+00:00

## Scope and ownership

This guidance applies throughout this repository. Open Sync is the GoreeCloud
application-state synchronization platform, not the general file-sync service.
The founder retains final engineering and release authority. Follow any more
specific repository instructions and applicable shared GoreeCloud engineering
guidance in the authorized workspace; this public file does not reproduce
private governance, infrastructure or credentials.

## Architecture and status

- `src/lib.rs`: synthetic in-memory reference semantics.
- `src/gateway.rs`: scoped recovery, bootstrap, session and storage contract.
- `src/auth.rs`: authenticated front door; every call is authenticated before
  the gateway sees it. Never expose the inner gateway or a session through it.
- `storage/postgres/`, `examples/support/postgres.rs`: disposable PostgreSQL
  contract and test-only process bridge; not a native production driver.
- `adapters/postgres/`: experimental native PostgreSQL adapter over a private
  local socket and the `open-sync-fence` recovery program, with their own
  toolchain pin and lockfile. Do not add their dependencies to the core crate.
- `adapters/identity/`: experimental GoreeCloud Identity token and device checks,
  with their own toolchain pin and lockfile. Keep the claim rules aligned with
  Identity's service access-token profile.
- `gateway/`: experimental program that joins both adapters and speaks HTTP on a
  private local socket, with settings for an HTTPS proxy, run by `storage/sqlite/gateway_launcher.py`. Own toolchain pin and
  lockfile. It must stay closed until a recovery hands over a new epoch.
  `open-sync-operator` checks who may change the approved devices.
- `sealing/`: experimental library that locks content on the device. Own toolchain
  pin and lockfile. Its format may only change with a new version number, and
  `second.py` must stay independent of it. `Keys::ready` must stay the only way
  to lock anything.
- `storage/sqlite/`: private offline queue, replica, recovery authority/witness,
  continuity observation, broker and local ownership reference.
- `tests/integration/`: synthetic cross-language client/gateway conformance.
- `docs/`: public protocol, instance isolation and recovery, and the six files that
  every GoreeCloud repository keeps: `CHANGELOGS.md`, `IMPLEMENTED FEATURES.md`,
  `PLANNED FEATURES.md`, `ROADMAP.md`, `COMPETITIVE-OBJECTIVES.md` and
  `INTEGRATIONS.md`. Update the affected ones in the same pull request.
- Every Markdown document has an internal revision and a last-edited time with
  seconds and time zone. Change both with every saved change.

All current implementations are experimental fixtures. Do not confuse a
candidate branch, passing tests or a synthetic control with deployment,
authenticated identity, consent, cryptographic content integrity, distributed
fencing, independent recovery custody, a production SDK or release approval.

## Safe development boundaries

Use a verified isolated checkout, preserve existing work and pin the baseline
revision. Review the relevant protocol and storage contracts before edits.
Maintain exact scope and epoch checks, transactional batch/receipt semantics,
idempotent retry, explicit conflict review, revocation and fail-closed recovery.
Use synthetic data and disposable databases only. Never connect fixtures to
production, expose private endpoints, include credentials or family content,
relax authorization, fabricate receipts or silently repair inconsistent state.
Do not invent security protocols or cryptography. Review dependencies,
licenses, provenance, compatibility and security before adding them.
Use only the fixture-owned Docker resources; never remove unrelated volumes
or containers. External installations must configure their own infrastructure
and credentials; no fallback to owner infrastructure.

## Verification commands

Run from the reviewed repository root. Rust 1.85.0, Python 3 standard library
and the pinned CI fixture images are the current reference toolchain.
Match [core CI](.github/workflows/core.yml); use authorized isolated runners.

```sh
cargo +1.85.0 fmt --check
cargo +1.85.0 clippy --locked --offline --all-targets -- -D warnings
cargo +1.85.0 test --locked --offline --all-targets
python3 -B storage/sqlite/check_resources.py
cargo +1.85.0 build --locked --offline --example sync_fixture
python3 -B -m unittest discover -s tests/integration -v
```

For the full isolated PostgreSQL and process-confinement contract, follow the
digest-pinned image preparation in CI and the
[PostgreSQL fixture instructions](storage/postgres/README.md).
These commands require Docker access and must not run against live data.

```sh
python3 -B storage/sqlite/confinement_fixture.py
python3 -B storage/sqlite/broker_fixture.py
python3 -B storage/sqlite/dedicated_service_fixture.py
cargo +1.85.0 build --locked --offline --examples
OPEN_SYNC_GATEWAY_FIXTURE="$PWD/target/debug/examples/postgres_gateway" bash storage/postgres/test.sh
```

For the native adapter, follow [its test instructions](adapters/postgres/README.md#test).
For the Identity adapter, follow [its test instructions](adapters/identity/README.md#test).
For the gateway program, follow [its test instructions](gateway/README.md#test).

## Review and definition of done

Reproduce defects using disposable fixtures; add positive and negative
regressions, run relevant checks, and inspect the exact diff. Preserve the
required test and postgres-contract checks, branch protections and release
gates. A separate reviewer is not required: the author or operator documents
their own review and never describes it as independent. Use scoped commits and
pull requests; do not merge stacked changes before their dependencies.
Record the exact revision, actual local/hosted checks, failures, limitations,
rollback and unresolved risks. No test weakening, unsupported readiness claims
or credentials in public evidence. Assess all six applicable platform systems
(UI, Mesh, Identity, Open Sync, Wardveil, GoreeShield); missing or undetermined
integration blocks Anchor eligibility.

GitHub owns source and implementation evidence; canonical project records
and task management remain in the authorized GoreeCloud workspace. Do not
publish private records here. See [README](README.md),
[protocol](docs/PROTOCOL.md), [roadmap](docs/ROADMAP.md),
[SQLite reference](storage/sqlite/README.md) and
[qualification issue #27](https://github.com/GoreeCloud/open-sync/issues/27).
