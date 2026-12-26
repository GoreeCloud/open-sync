# Integrations

**Internal document revision:** rev.8

**Last edited:** 2026-12-26T16:35:51+00:00

What Open Sync connects to, and how far each connection is proven. "Tested" means disposable services and synthetic people only.

## GoreeCloud platform systems

| System | Role for Open Sync | State |
| --- | --- | --- |
| GoreeCloud Identity | Signs people and operators in | **Tested.** The whole gateway program runs with tokens from the built Identity engine, and operators sign in there with a browser. No live server or registered app. See the [adapter](../adapters/identity/README.md) |
| Open Sync | Keeps app state | **Tested reference.** See [implemented features](IMPLEMENTED%20FEATURES.md) |
| GoreeShield | Keeps each person's choice whether an app's data is synchronized | **Tested.** Asked before every read and write, and for the date of a withdrawal before deleting, with GoreeShield's own Privacy Center. No live server. See [consent](../adapters/identity/README.md#consent) |
| Wardveil | Security events | **Missing.** The gateway only counts refusals |
| GoreeCloud Mesh | Connects services | **Missing** |
| GoreeCloud UI | Management screen | **Missing.** There is no user interface yet |

The missing integrations block Anchor status.

## Third-party components

| Component | Used for | State |
| --- | --- | --- |
| PostgreSQL | Stores synchronized state | Tested over a private local socket. Remote databases are not. See the [adapter](../adapters/postgres/README.md) |
| Caddy 2.11.9 | HTTPS in front of the gateway | Tested with the [settings provided](../gateway/README.md#https-proxy). Any proxy that names each request's address and collects whole answers should work, but only Caddy was tested |
| RustCrypto | Locks content on the device | In the [sealing library](../sealing/README.md#libraries), in the versions that GoreeCloud Vault uses. Compared with libsodium in tests |
| SQLite | Offline queue on a device, recovery ledger and witness | Tested through Python's standard library. See the [reference](../storage/sqlite/README.md) |

Rust libraries are pinned in the lockfile of each crate. The core crate has none.

## Boundaries

- Sign-in belongs to Identity. Open Sync stores no passwords, and only a digest of each device's secret.
- Files belong to GoreeCloud Sync. Open Sync carries app settings and state.
- An app can reach only the collections its device was granted, and only while the person agrees.
- The choice and its date belong to GoreeShield. Open Sync asks each time and stores no copy.
- Credentials do not belong in ordinary collections. An approved vault may store copies that it has already encrypted itself.
