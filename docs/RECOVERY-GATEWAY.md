# Synthetic recovery gateway and storage contract

The Rust gateway owns a StorageBackend and begins closed. Its dependency-free interface accepts scoped push/pull calls with the existing core's atomicity and receipt contract. Engine implements this interface in memory; a native PostgreSQL driver and adapter are NOT implemented. The SQL fixture remains separate.

A trusted synthetic supervisor provides an independently sourced minimum epoch and a complete current grant snapshot. Reconciliation while closed requires a strictly newer epoch and rejects duplicate device principals and oversized snapshots. Begin recovery discards all grants before reopening. Each operation checks the session epoch, current device and collection grant before invoking storage. Device revocation removes the grant and rejects already issued sessions. Local cursors bind epoch, account, device, collection and position; foreign or previous-epoch cursors are rejected. A new session and a fresh pull are necessary to consume recovered history.

This is not an authenticated control plane. Session issuance, grant reconciliation and revocation are synthetic trusted calls, not user APIs. Epochs and grant snapshots are not externally verified or durable here; the caller must obtain a globally monotonic epoch from an independent qualified authority and the full current grant set from Identity and GoreeShield. Separate gateway instances with the same epoch are not isolated by cryptographic tokens. The cursor is an in-process typed value, not a signed or encrypted wire token. No production SQL gateway or network listener is connected. A fresh session does not prove that a client has applied restored state. The reference gateway now requires sequential pull through the final page and an explicit acknowledgment of that cursor before admitting writes for each account/device/collection. QueuedBatch retains its original epoch and scope; old epoch and wrong-scope batches are denied, even after a new bootstrap. Recovery and revocation clear readiness. An acknowledgment is a trusted client assertion, not proof of durable local application. A synthetic caller can relabel old content using a new batch; production must persist epoch-tagged queues, quarantine old work, require explicit rebase/conflict review, and bind authenticated requests and durable authority state across instances. The existing Engine methods are still independently callable for reference tests; the wrapper is not an enforced production boundary.

Tests demonstrate deny-before-storage, backend error propagation, restored stale grant exclusion, stale session/cursor rejection, cursor scope binding, live revocation and duplicate snapshot failure. No secrets, real accounts, or payload encryption.

## Bootstrap protocol

1. Obtain a new synthetic session after reconciliation.
2. Pull from position zero, continuing with the exact previously returned cursor until has_more is false.
3. Acknowledge the final cursor for that collection.
4. Submit epoch- and scope-bound QueuedBatch values.

The gateway rejects incorrect or out-of-order cursors while bootstrapping and structurally inconsistent backend pages. Readiness is device/collection/epoch scoped, not an authenticated client proof. Existing revision conflict and receipt semantics still apply if changes arrive after bootstrap. No snapshot high-water mark, signed token, durable local queue or production authorization is supplied.

## Bootstrap generation

Each successful zero-origin pull while not ready assigns a fresh process-local monotonic generation. Continuation and acknowledgment require the matching generation as well as the existing scope, epoch and cursor position. A restarted bootstrap therefore cannot acknowledge an old same-position cursor. Ready-state pulls retain the admitted generation. Overflow fails closed; recovery still requires a separately held strictly newer epoch. This is an in-memory synthetic capability, not a signed token, network authentication, proof of local application, or cross-instance uniqueness guarantee.
