# GoreeCloud Identity adapter

**Internal document revision:** rev.3

**Last edited:** 2026-12-22

Experimental authentication for the Open Sync gateway. It implements the core crate's `Authenticator` with access tokens from GoreeCloud Identity, following Identity's [service access-token profile](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md). It is tested with synthetic keys, tokens and a local TLS server. It is not deployed, and it has not been tested against a running Identity server.

`AuthenticatedGateway` in the core crate owns the gateway and authenticates every single call. It keeps no session between calls, and a caller cannot reach the synthetic session API through it.

## What a call needs

1. **A live access token.** The person signed in to a listed application, and the token was issued by the one configured issuer for this service and this kind of access.
2. **The device's own secret.** Identity tokens say who signed in, not which device is calling. Each enrolled device has 256 random bits; the gateway keeps only the SHA-256 digest.
3. **A current grant.** The gateway's grant snapshot still decides which collections the device may use. Signing in never adds access.

Checks run in this order: token form, signature and claims; enrolled device; then Identity is asked whether the token is still active. A token refused locally is never sent to Identity. Identity is asked on every read and write, so signing out takes effect on the next call.

| Outcome | Meaning | Matching HTTP status |
| --- | --- | --- |
| `Unauthenticated` | Bad, expired, revoked or misdirected token, or a device that is unknown or has the wrong secret | 401 |
| `InsufficientScope` | The token does not allow this kind of access | 403 |
| `IdentityUnavailable` | The answer could not be checked | 503 |

An outage is never treated as acceptance. While Identity is down nobody can sync; clients keep their queued work and try again. `last_refusal` gives the operator a fixed reason that contains no token data.

## Configuration

There are no defaults. An operator supplies the issuer, the service's audience, one read and one write scope, the list of client applications, a client secret file and a certificate roots file.

- GoreeCloud's own names are audience `opensync-api` and scopes `opensync.state.read` and `opensync.state.write`, approved by the founder on December 22, 2026. No client is registered on a running Identity server yet.
- The secret file must be a regular file that only its owner can read.
- Only the certificates in the roots file are trusted. For a public certificate, point it at the system bundle.
- Redirects, proxy environment variables, plain HTTP and endpoints outside the issuer are refused. Each request has a five-second limit and a 64 KiB answer limit.

Signing keys are cached for five minutes. An unknown key ID causes at most one download every 30 seconds, and a failed download is retried after five.

## Enrollments

`Enrollments::from_document` reads the list kept by the [recovery ledger](../../docs/RECOVERY-GATEWAY.md#approved-devices), for exactly one instance and epoch. A damaged list, or one from before a recovery, is refused whole. `replace_enrollments` takes the complete list and replaces the old one. One person has exactly one account, and no two devices may share a secret. A device left out of the list stops working on its next call, even while its owner is still signed in.

## Limits

- Devices are approved with an operator command. There is no enrollment screen, and nothing passes a new list to a running gateway yet.
- A device secret is a bearer secret: anyone who copies it and also has a live token can act as that device. It stands in until Identity defines sender-bound tokens.
- Secrets are not wiped from memory after use.
- Shared accounts, service accounts, intermediaries and sender-bound tokens are refused.
- There is no network listener, request rate limit or consent check here. Every call waits for Identity, one at a time.
- An installed `log` logger set to trace level may record HTTP details from the client library. Do not enable that in production.
- Reviewed only by its author.

## Test

The crate is standalone, like the [PostgreSQL adapter](../postgres/README.md#toolchain-and-dependencies): pinned to Rust 1.99.1, declaring 1.88 as its minimum, with its own lockfile. The core crate keeps Rust 1.85 and no dependencies. On December 22, 2026 none of the 100 locked packages had a known advisory in OSV.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The tests cover the refusal cases of Identity's reference verifier that apply to person clients, plus devices, enrollment, key rotation, outages, TLS trust, redirects and discovery.
