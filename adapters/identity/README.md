# GoreeCloud Identity adapter

**Internal document revision:** rev.12

**Last edited:** 2026-12-24T18:26:10+00:00

Experimental authentication for the Open Sync gateway. It implements the core crate's `Authenticator` with access tokens from GoreeCloud Identity, following Identity's [service access-token profile](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md). It is tested with synthetic keys, tokens and a local TLS server, and with a [disposable Identity engine](#test-with-the-identity-engine). It is not deployed and uses no live Identity server.

`AuthenticatedGateway` in the core crate owns the gateway and authenticates every single call. It keeps no session between calls, and a caller cannot reach the synthetic session API through it.

## What a call needs

1. **A live access token.** The person signed in to a listed application, and the token was issued by the one configured issuer for this service and this kind of access.
2. **The device's own secret.** Identity tokens say who signed in, not which device is calling. Each enrolled device has 256 random bits; the gateway keeps only the SHA-256 digest.
3. **A current grant.** The gateway's grant snapshot still decides which collections the device may use. Signing in never adds access.
4. **The person's consent,** for everything except the epoch. See [consent](#consent).

Checks run in this order: token form, signature and claims; enrolled device; then Identity is asked whether the token is still active. A token refused locally is never sent to Identity. Identity is asked on every read and write, so signing out takes effect on the next call.

| Outcome | Meaning | Matching HTTP status |
| --- | --- | --- |
| `Unauthenticated` | Bad, expired, revoked or misdirected token, or a device that is unknown or has the wrong secret | 401 |
| `InsufficientScope` | The token does not allow this kind of access | 403 |
| `IdentityUnavailable` | The answer could not be checked | 503 |
| `ConsentRequired` | The person did not agree that this app's data is synchronized, or withdrew | 403 |
| `ConsentUnavailable` | Nobody could say whether the person agrees | 503 |

An outage is never treated as acceptance. While Identity is down nobody can sync; clients keep their queued work and try again. `last_refusal` gives the operator a fixed reason that contains no token data.

## Configuration

There are no defaults. An operator supplies the issuer, the service's audience, one read and one write scope, the list of client applications, a key file and a certificate roots file.

- GoreeCloud's own names are audience `opensync-api` and scopes `opensync.state.read` and `opensync.state.write`, approved by the founder on December 22, 2026. No client is registered on a running Identity server yet.
- **Key file.** Open Sync signs in to Identity with its own P-256 key, so no shared secret exists. Identity's `client-key` tool makes the file and prints only the public half to register. See [signing in with a key](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md#signing-in-with-a-key). It must be a regular file that only its owner can read. Each request carries a new proof that lasts 60 seconds and names one issuer.
- Only the certificates in the roots file are trusted. For a public certificate, point it at the system bundle. A self-signed server certificate that is marked as a CA is refused, so give the server a certificate of its own.
- Redirects, proxy environment variables, plain HTTP and endpoints outside the issuer are refused. Each request has a three-second limit and a 64 KiB answer limit.

Signing keys are cached for five minutes. An unknown key ID causes at most one download every 30 seconds, and a failed download is retried after five.

## Consent

GoreeShield keeps each person's privacy choices. Open Sync asks it before every read and write, and never keeps the answer, so a withdrawal counts at the next request.

1. Identity exchanges the person's token for one that only GoreeShield accepts, following its profile for [calling another service](https://github.com/GoreeCloud/identity/blob/main/docs/SERVICE-ACCESS-TOKENS.md#calling-another-service-for-a-caller). It names the same person and allows one question.
2. Open Sync checks that token as GoreeShield will: the same person, one permission, not valid for longer than the original.
3. It sends GoreeShield the token and one purpose. Only `{"allowed": true}` counts as consent. An error, an outage or any other answer stops the request.
4. It asks Identity again whether the person's own token is still live, because ending that one does not end the exchanged one.

The operator names a purpose for each app. An app without one is never synchronized. The founder approved the permission `shield.consent.read` on December 23, 2026.

Withdrawing stops the exchange of data. It does not delete what the server already holds; the person can [delete that](../../gateway/README.md#delete-an-apps-data) at any time, also after withdrawing.

## Withdrawals

`Withdrawals` answers one question: did this person withdraw consent for this app at least 30 days ago, and not agree since? Nobody is signed in then, so it asks as a program with its own client and key, and the permission `shield.withdrawals.read`, which the founder approved on December 24, 2026.

1. Identity gives the program a token for itself. It is checked before use: the right issuer, audience, client and times, exactly one permission, and no person. That also proves that this computer's clock agrees with Identity's.
2. GoreeShield gets the purpose and the person's Identity ID, and answers with one date or none.
3. Only `{"withdrawn_at": <date>}` with a possible date counts. Everything else is no answer, and no answer never means yes.

The rules for what happens next are in the [protocol](../../docs/PROTOCOL.md#deleting-30-days-after-a-withdrawal).

## Operators

`OperatorCheck` applies the same token rules to the people who may change the approved devices, with a permission, an app and a list of people of their own, and a sign-in from the last five minutes. `SignIn` is the browser half of it: the address to open, the exchange of the one-time code, and ending the session. See [operators](../../docs/RECOVERY-GATEWAY.md#operators).

## Enrollments

`Enrollments::from_document` reads the list kept by the [recovery ledger](../../docs/RECOVERY-GATEWAY.md#approved-devices), for exactly one instance and epoch. A damaged list, or one from before a recovery, is refused whole. `replace_enrollments` takes the complete list and replaces the old one. One person has exactly one account, and no two devices may share a secret. A device left out of the list stops working on its next call, even while its owner is still signed in.

## Limits

- Devices are approved with an operator command. There is no enrollment screen. The [gateway program](../../gateway/README.md) receives new approvals while it runs.
- A device secret is a bearer secret: anyone who copies it and also has a live token can act as that device. It stands in until Identity defines sender-bound tokens.
- Keys and secrets are not wiped from memory after use. A new key file is read only at a restart.
- Shared accounts, service accounts, intermediaries and sender-bound tokens are refused.
- There is no network listener or request rate limit here. Every call waits for Identity and GoreeShield, one at a time: four questions for a read or write.
- An installed `log` logger set to trace level may record HTTP details from the client library. Do not enable that in production.
- Reviewed only by its author.

## Test

The crate is standalone, like the [PostgreSQL adapter](../postgres/README.md#toolchain-and-dependencies): pinned to Rust 1.99.1, declaring 1.88 as its minimum, with its own lockfile. The core crate keeps Rust 1.85 and no dependencies. On December 22, 2026 none of the 100 locked packages had a known advisory in OSV.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

The tests cover the refusal cases of Identity's reference verifier that apply to person clients, plus devices, enrollment, consent, key rotation, outages, TLS trust, redirects and discovery.

### Test with the Identity engine

`examples/identity_check.rs` puts the complete gateway behind a line-based test interface. The Identity repository builds it at a pinned revision and drives it with real engine tokens for synthetic people, in `tools/open_sync_fixture.py`. That covers sharing between one person's devices, separation between people and Spaces, wrong and removed devices, scopes, revocation, sign-out, disabled accounts and apps, and signing-key rotation. Results for an exact revision are in that repository's hosted runs. The example is for tests only and keeps data in memory.
