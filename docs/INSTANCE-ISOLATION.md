# Independent instance state isolation

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| Last edited | 2026-12-09T09:39:32-06:00 |
| Status | Synthetic reference, not production |

Open Sync owns application-state synchronization and recovery. The Rust reference gateway now requires a trusted explicit deployment identifier and binds session, cursor and queued batch metadata to that deployment. Cross-instance requests, acknowledgments and batches are denied even when account, device, collection, epoch and cursor positions otherwise match. Existing recovery and bootstrap checks remain intact. The SQLite queue's stored scope includes an explicit deployment field; old five-field scope records are rejected without rebinding or erasing queued data. No automatic migration: retain the old private queue and qualify a user-reviewed, source-bound recovery path before any transfer.

The caller must provision stable unique instance IDs and exclusively bound backends. A different identifier alone does not isolate a shared backend or authenticate the source of a restored database. The local integration fixtures use a fixed fictional identifier; this is not an owner server address or a production fallback. Real synchronization requires authenticated instance/subject/device and consent, source-bound durable checkpoint/receipt provenance, backend binding and recovery fences, encrypted data, and independently qualified transport. The fixture has no authority to move real data.

Use existing reference tests: `cargo +1.85.0 test --locked --offline --all-targets`, `python3 -B -m unittest discover -s storage/sqlite -v`, and the documented private local integration harness. Tests use only synthetic records.
