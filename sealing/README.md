# Open Sync sealing library

**Internal document revision:** rev.2

**Last edited:** 2026-12-27T05:45:01+00:00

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
let keys = Keys::new(&code, "browser").ok_or("unknown app name")?; // Then forget the code.
let place = Place { profile: "default", collection: "settings", record: "theme", revision: 3, schema: 1 };
let sender = keys.ready(all_values)?; // Every value that the server has, as far as this device knows.
let value = sender.seal(&place, content)?;
let found = keys.open(&place, &value, held)?; // `held` is what this device had for the record.
```

- **Keep only the keys,** in the protected storage of the device: `to_stored` and `from_stored`. Never keep, send or log the code.
- **Keep what the device goes by,** each value with its revision. That is `held`.
- **`revision`** is the one that the change makes, so one more than its `base`. After a conflict, lock the content again.
- **Names are not hidden.** Name a record with random letters or a fixed word such as `theme`, never with content such as a web address.
- **`Unreadable`** means that the value was changed, moved or replaced by an older one. Tell the person. Do not overwrite it silently.

## Changing the code

The person makes a new code on one device and types it on the others. Until every device has it, values under both codes lie side by side.

| What a value turns out to be | What the app does |
| --- | --- |
| `Current` | Takes it |
| `Before`: this device already had it when the new code was made on it | Locks it again with `again` and sends it as the next revision |
| `Waiting`: this device already had it, but the code was made elsewhere | Goes on using it. The other device locks it again. If that device is gone, the app shows the value and locks it again only if the person agrees |
| `Late`: under an earlier code and new to this device | Shows it. What was there before stays, unless the person takes it |
| `OtherKey`: under a key that this device does not know | Asks the person for the newer code. Until then, `ready` gives no sender, so nothing can be sent |

**On the device that makes the new code:**

1. Remove the lost device in Open Sync first. Otherwise it goes on reading and writing.
2. Get everything that is new.
3. Call `hold` on the [queue](../storage/sqlite/README.md#changing-the-sync-code), then `start`, then store the keys. In this order, a crash at any point leaves nothing queued that is locked with an ended code.
4. Lock every value that is `Before` again, one after another. The app can stop anywhere and go on later. What is done is `Current`, the rest is still `Before`.

**On every other device:** `hold`, then `join`, then store the keys, then catch up from the beginning. Changes that were not sent are locked again. One may have arrived although its answer was lost, so compare what comes back with what was sent.

- **An ended code never comes back.** Somebody else may have it.
- **Two devices that each made a new code:** make a third one and type it on both. If the person types the code of one on the other, that works as well, as long as they do not do it the other way round too.
- **If a key is really unknown,** for example because a server made it up, the person can say so with `settle`. Then the app may send again, and the value stays closed.

## What a thief with the old code can do

If the server helps, whoever has a lost device can still write under the old code. A device with the new code never takes that by itself.

A device that does not have the new code yet cannot tell the thief from the person, so it may show what the thief wrote. That ends when the person types the new code, and nothing of it is locked with the new code unless the person agrees. So type the new code on every device soon.

What the thief could read before stays read. A new code protects what is written after it.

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
- The screens for making, typing and changing the code are not built yet.
- It does not know by itself that the code was changed. A server can hide that from a device until the person types the new code.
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

`second.py` is a second implementation with libsodium and Python's own hashlib. It shares no code with the library. It must write the same fixed examples, open what the library locks and the other way round, and refuse the same changes. It needs `libsodium23`. It knows nothing about changing the code, because that is not part of the format.

`tests/histories.rs` plays 4,000 random histories of three devices that are away, stop half-way and change the code, sometimes two at once. In half of them the server lies and a thief with the first code writes. In the end all devices must agree under the last code. With an honest server, the last change that arrived must still be there for every record. With a dishonest one, nothing of the thief may be locked with a later code.
