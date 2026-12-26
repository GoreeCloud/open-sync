# Open Sync sealing library

**Internal document revision:** rev.1

**Last edited:** 2026-12-26T16:35:51+00:00

`open-sync-sealing` locks what an app synchronizes before it leaves the device. The server then stores what it cannot read. It is experimental and only for made-up data. No app uses it yet, and nobody outside has reviewed it.

The founder approved the design on December 26, 2026.

## For a person

- Each person has one **sync code**: 32 letters and digits, made on their first device. It is typed or scanned once in each app on each further device.
- **A lost device** costs nothing, because the others have everything. Remove it, and make a new code.
- **All devices lost:** the written code brings everything back.
- **All devices and the code lost:** the data is gone for good. Nobody can open it, not even the person who runs the server. An app must say so before it locks anything.

## For an app

```rust
let code = SyncCode::parse(typed).ok_or("typing mistake")?;
let key = code.app_key("browser").ok_or("unknown app name")?; // Then forget the code.
let place = Place { profile: "default", collection: "settings", record: "theme", revision: 3, schema: 1 };
let value = key.seal(&place, content)?;
let content = key.open(&place, &value)?;
```

- **Keep only the app key,** in the protected storage of the device: `to_stored` and `from_stored`. Never keep, send or log the code.
- **`revision`** is the one that the change makes, so one more than its `base`. After a conflict, lock the content again.
- **Names are not hidden.** Name a record with random letters or a fixed word such as `theme`, never with content such as a web address.
- **`OtherKey`** means that the code may have been changed. Ask the person, and send nothing until that is settled. The key name in a value is not proven, so never decide anything by it alone.
- **`Unreadable`** means that the value was changed, moved or replaced by an older one. Tell the person. Do not overwrite it silently.

## The format

| Bytes | Content |
| --- | --- |
| 0 to 7 | `GCSYNC`, version 1, method 1 |
| 8 to 23 | Name of the key |
| 24 to 47 | Random number, new for each value |
| 48 to the end | The content and its filling, locked, with a check of 16 bytes at the end |

- **Method 1** is XChaCha20-Poly1305.
- **Filling:** one byte 128, then zeros up to a multiple of 256 bytes. The largest content is 65,279 bytes.
- **Also covered by the check, but not stored:** the first 48 bytes, then app, profile, collection and record, each after its length in two bytes, then the revision in eight bytes and the schema in four. Numbers start with the highest byte.
- **App key:** BLAKE2b with the 16 bytes of the code as key, `GCSYNC-app-key-1` as personalization, and the app's name as input. The first 32 of 48 bytes are the key, the other 16 its name.
- **Written code:** the 16 bytes and the first four of BLAKE2b-512 over `GCSYNCOD` and the code, in Crockford's Base32. [GoreeCloud Vault](https://github.com/GoreeCloud/vault) writes its recovery keys the same way with another word, so neither is taken for the other.

[`examples.json`](examples.json) holds 16 fixed values. Every implementation must reproduce them exactly.

## What it does not do

- It does not stop a server from holding back or deleting records. A device that saw a newer version can notice, a new device cannot.
- The server still sees who syncs which app, when, roughly how much, the names of records, and which ones are deleted.
- After everything was deleted, a dishonest server could show an old value to a new device, as long as the code is the same.
- It does not protect a device that is unlocked or has harmful software on it.
- Changing the code is not built yet, and neither are the screens for it.
- Memory is cleared where the library controls it. Copies made by the system or the app are not.

## Libraries

| Library | Used for | Notes |
| --- | --- | --- |
| `chacha20poly1305` 0.11.0 | Locking and opening | RustCrypto. An earlier version was [reviewed by NCC Group](https://www.nccgroup.com/research/public-report-rustcrypto-aesgcm-and-chacha20pluspoly1305-implementation-review/) in 2020 |
| `blake2` 0.11.0 | App keys, check of the written code | RustCrypto |
| `getrandom` 0.4.4 | Random numbers of the system | |
| `zeroize` 1.9.2 | Clearing memory | |

These are the exact versions that GoreeCloud Vault uses. Vault's own code is under another license, so nothing was copied. On December 26, 2026, OSV listed no advisory for any of the 32 locked packages. A server can use the crate without the `keys` feature: then it has no dependencies and only recognizes the form of a locked value.

## Test

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --no-default-features --lib -- -D warnings
cargo test --locked
cargo test --locked --no-default-features --lib
cargo build --locked --example exchange
python3 -B second.py target/debug/examples/exchange
```

`second.py` is a second implementation with libsodium and Python's own hashlib. It shares no code with the library. It must write the same fixed examples, open what the library locks and the other way round, and refuse the same changes. It needs `libsodium23`.
