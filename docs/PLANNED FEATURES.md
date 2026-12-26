# Planned features

**Internal document revision:** rev.9

**Last edited:** 2026-12-26T17:04:20+00:00

Nothing here is finished. Parts of the later list exist as tested references; see [implemented features](IMPLEMENTED%20FEATURES.md).

## Next, in order

| Feature | Needs first | Done when |
| --- | --- | --- |
| Changing the sync code | The [sealing library](../sealing/README.md), which exists | A person can change their code without losing anything, also after an interruption and with devices that were away, shown by tests |
| First client library | The items above | A real app passes the shared conformance tests offline and online |

## Later

- Mandatory common cloud application-state interface; local-only mode remains available.
- Account/app/profile/collection/device scoped authorization and versioned manifests.
- End-to-end encrypted private payloads with client-held keys and explicit recovery policy; metadata leakage documented. No custom cryptography.
- Durable offline mutation queue, idempotent writes, incremental cursors, snapshots, bounded retries, tombstones, schema migration, quota and integrity checks.
- Collection-specific merge policies: per-field settings, stable ordered layouts, set semantics, CRDTs where justified, explicit conflicts for ambiguous changes.
- Selective sync, enrollment and revocation, device groups, restore preview, user export, deletion and audit receipts.
- Browser extension inventory and preferences (no silent installation); Launcher portable profiles with device-specific mapping; Keyboard explicit clipboard opt-in, expiry and exclusions.
- Web console, first-party native SDKs, documented REST API, CLI, constrained MCP via approved Mesh interfaces.
- Self-hosted container deployment, health checks, metrics without sensitive contents, security tests and synthetic fixtures.
