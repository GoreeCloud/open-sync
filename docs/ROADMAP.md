# Roadmap

**Internal document revision:** rev.2

**Last edited:** 2026-12-23T19:08:10+00:00

No delivery dates or readiness claims. Work is under way on steps 1, 2 and 6; the order of the next pieces is in [planned features](PLANNED%20FEATURES.md).

| Step | State |
| --- | --- |
| 1 | Protocol, Identity contract and consent tested; app registry and threat model open |
| 2 | Tested as a reference on one machine, with an HTTPS proxy; deployment open |
| 3, 4, 5, 7 | Not started, apart from the offline queue reference in Python |
| 6 | Isolation, offline recovery and restore tested with disposable services; the rest open |

**Before any release:** a vulnerability check of the exact release, all applicable platform integrations, and recovery proven outside a test.

1. Specify application registry, data classification, identity contracts, consent, threat model, versioned protocol, and reference test vectors.
2. Build a native self-hosted sync service and transactional persistence, authenticated app-scoped namespaces, durable mutation receipts, cursor-based pull, tombstones and replay prevention.
3. Implement first-party client SDKs, encrypted local queues, selective sync, deterministic conflict handling, migrations and recovery.
4. Deliver web control center and CLI for enrollment, device revocation, category selection, status, export and deletion. Keep operational logs free of synchronized content.
5. Integrate Browser, Launcher and Keyboard using synthetic data and explicit opt-in for sensitive categories.
6. Qualify isolation, offline recovery, network faults, upgrade compatibility, key rotation, deletion, restore, and integration across the six MIPS platforms (GoreeCloud UI, GoreeCloud Mesh, GoreeCloud Identity, Open Sync, Wardveil, GoreeShield); verify applicable integrations and evidence-backed non-applicability decisions before Anchor designation.
7. Expand platform SDKs and developer conformance tools; migrate other applicable applications only with consent, reversible migration and evidence.
