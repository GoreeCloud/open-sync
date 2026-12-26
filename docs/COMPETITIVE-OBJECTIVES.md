# Competitive objectives

**Internal document revision:** rev.2

**Last edited:** 2026-12-26T17:04:20+00:00

I am establishing Open Sync as the mandatory cloud-based application-state synchronization platform for the GoreeCloud ecosystem, distinct from GoreeCloud Sync. It is the sixth MIPS platform under the founder's December 8, 2026 mandate.

- Preserve data ownership, local-first behavior, and informed user choice.
- Provide one interoperable and reusable sync engine instead of fragmented per-app backends.
- Prevent cross-account and cross-app access; preserve application ownership of schemas and content.
- Coordinate applicable GoreeCloud UI, GoreeShield, Wardveil, Identity and Mesh contracts without assuming they are already qualified.
- Enforce mandatory adoption for cloud app-state features through versioned manifests, contract tests and release evidence; do not force users to enable cloud sync.
- Keep credentials, secret material, private clipboard and other sensitive data protected by explicit policy; never silently upload them.
- Provide verifiable recovery, conflict resolution, deletion and portability, with no claims of implementation before evidence.

## Comparable projects

Checked at their own repositories and documentation on December 23, 2026. This is a first comparison, not a source audit.

| Project | License | What it does well | What Open Sync aims to add |
| --- | --- | --- | --- |
| [Mozilla Sync Storage](https://github.com/mozilla-services/syncstorage-rs) | MPL-2.0 | Stores browser data that [only the user's devices can read](https://mozilla-services.github.io/syncstorage-rs/sync-client/overview.html), and can be self-hosted | One service for many kinds of apps, and approval of each device |
| [PowerSync](https://github.com/powersync-ja/powersync-service) | Apache-2.0 | Keeps a local SQLite database in step with an existing server database, with client libraries for many platforms | App settings without a separate database for each app, and recovery that never brings back a removed device |
| [Automerge](https://github.com/automerge/automerge) | MIT | Merges changes made at the same time by several people | A service with sign-in, approved devices and recovery around such merge rules |

## Where Open Sync is behind

- **Encryption:** Mozilla's servers cannot read what they store. Open Sync's gateway refuses content that is not [locked on the device](../sealing/README.md), but no app uses that yet.
- **Client libraries:** there are none yet.
- **Merging:** Open Sync reports a conflict and lets the app decide. It has no automatic merge.
- **Proof in use:** no real people, load tests or production operation.

## Measurable objectives

1. A removed device is refused on its next request and stays out after any restore. **Met in tests.**
2. An exact retry after a lost answer never applies a change twice. **Met in tests.**
3. A device that was offline for any length of time gets the current state, including deletions. **Met in tests.**
4. The server cannot read synchronized content. **Not met.**
5. A new app can sync through a shared library without its own server. **Not met.**

## License

Apache-2.0 was selected for broad reuse across native applications, SDKs and self-hosted services, with express patent terms. No imported code in this planning baseline; evaluate every future dependency independently.
