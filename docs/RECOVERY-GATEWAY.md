# Synthetic recovery gateway and storage contract

**Internal document revision:** rev.5

**Last edited:** 2026-12-24T18:26:10+00:00

The Rust gateway owns a StorageBackend and begins closed. Its dependency-free interface accepts scoped push/pull calls with the existing core's atomicity and receipt contract. Engine implements this interface in memory; the test-only process bridge and the experimental [native adapter](../adapters/postgres/README.md) implement it over PostgreSQL.

A trusted synthetic supervisor provides an independently sourced minimum epoch and a complete current grant snapshot. Reconciliation while closed requires a strictly newer epoch and rejects duplicate device principals and oversized snapshots. Begin recovery discards all grants before reopening. Each operation checks the session epoch, current device and collection grant before invoking storage. Device revocation removes the grant and rejects already issued sessions. Local cursors bind epoch, account, device, collection and position; foreign or previous-epoch cursors are rejected. A new session and a fresh pull are necessary to consume recovered history.

`AuthenticatedGateway` puts authentication in front of this gateway: it owns the gateway, checks every caller operation first and builds the internal session itself. See the [Identity adapter](../adapters/identity/README.md). Recovery, reconciliation and revocation remain trusted supervisor calls.

The bare gateway is not an authenticated control plane. Session issuance, grant reconciliation and revocation are synthetic trusted calls, not user APIs. Epochs and grant snapshots are not externally verified or durable here; the caller must obtain a globally monotonic epoch from an independent qualified authority and the full current grant set from Identity and GoreeShield. Separate gateway instances with the same epoch are not isolated by cryptographic tokens. The cursor is an in-process typed value, not a signed or encrypted wire token. No production SQL gateway or network listener is connected. A fresh session does not prove that a client has applied restored state. The reference gateway now requires sequential pull through the final page and an explicit acknowledgment of that cursor before admitting writes for each account/device/collection. QueuedBatch retains its original epoch and scope; old epoch and wrong-scope batches are denied, even after a new bootstrap. Recovery and revocation clear readiness. An acknowledgment is a trusted client assertion, not proof of durable local application. A synthetic caller can relabel old content using a new batch; production must persist epoch-tagged queues, quarantine old work, require explicit rebase/conflict review, and bind authenticated requests and durable authority state across instances. The existing Engine methods are still independently callable for reference tests; the wrapper is not an enforced production boundary.

Tests demonstrate deny-before-storage, backend error propagation, restored stale grant exclusion, stale session/cursor rejection, cursor scope binding, live revocation and duplicate snapshot failure. No secrets, real accounts, or payload encryption.

## Bootstrap protocol

1. Obtain a new synthetic session after reconciliation.
2. Pull from position zero, continuing with the exact previously returned cursor until has_more is false.
3. Acknowledge the final cursor for that collection.
4. Submit epoch- and scope-bound QueuedBatch values.

The gateway rejects incorrect or out-of-order cursors while bootstrapping and structurally inconsistent backend pages. Readiness is device/collection/epoch scoped, not an authenticated client proof. Existing revision conflict and receipt semantics still apply if changes arrive after bootstrap. No snapshot high-water mark, signed token, durable local queue or production authorization is supplied.

## Bootstrap generation

Each successful zero-origin pull while not ready assigns a fresh process-local monotonic generation. Continuation and acknowledgment require the matching generation as well as the existing scope, epoch and cursor position. A restarted bootstrap therefore cannot acknowledge an old same-position cursor. Ready-state pulls retain the admitted generation. Overflow fails closed; recovery still requires a separately held strictly newer epoch. This is an in-memory synthetic capability, not a signed token, network authentication, proof of local application, or cross-instance uniqueness guarantee.

## Database recovery fence

A gateway checks its own epoch, but that cannot stop an older gateway that is still running against the same database. PostgreSQL therefore keeps one recovery fence, and every gateway read and write must present its exact epoch.

| Rule | Effect |
| --- | --- |
| A new database is at epoch 0 | It admits nobody until the recovery authority opens it |
| The first advance claims the database for one instance, permanently | A recovery or gateway for another instance is refused, even with a matching or newer epoch |
| Only `open_sync_recovery` can advance the fence | A gateway cannot open or re-open itself; the native adapter refuses logins that also hold this role |
| The fence only moves forward | An older epoch can never be restored; repeating the current one is a harmless retry |
| Advancing waits for admitted transactions and queues later ones | Once it returns, no write from an older epoch can commit, including one whose client already gave up |
| The fence records the server and database it was opened on | A logical restore elsewhere starts closed, even for the epoch in the backup |
| A new epoch admits nobody until its complete grants are set with `set_grants` | A lock-out really closes the database, and a recovery that stops halfway admits nobody |
| Within one epoch, `set_grants` can only add | Taking access away always locks out running gateways first |
| Gateways can call only `confirm_epoch`, `fenced_push`, `fenced_pull`, `fenced_forget`, `fenced_holds` and `fenced_expire` | The unfenced routines are not reachable with a gateway login |

Use the [recovery supervisor](#recovery-supervisor) rather than calling these routines by hand.

A gateway that the database refuses with `StaleEpoch` closes itself. Its offline clients keep their queued work and must bootstrap again at the new epoch.

**Limits.** The fence does not detect a file-level copy, a physical standby or a point-in-time recovery of the same cluster, or a restore over the same database; advance the epoch before any gateway credential can connect. It trusts the database owner and superusers, does not authenticate the recovery authority, and is one database's fence, not distributed consensus. Use one database per Open Sync instance.

## Recovery supervisor

[`recovery_supervisor.py`](../storage/sqlite/recovery_supervisor.py) runs a recovery in a fixed order: compare the ledger, the witness and the database; reserve a new epoch; lock out older gateways; repeat [deletions](#deletions) that the database lost; set the database's grants from the same snapshot; admit one new gateway. It reaches the database through [`open-sync-fence`](../adapters/postgres/README.md#recovery-fence-program), whose login can move the fence, set grants and see where collections were deleted, but cannot read synchronized data.

`status` changes nothing and reports one state:

| State | Meaning | Recovery allowed |
| --- | --- | --- |
| `open` | All three agree | Yes |
| `never-opened` | New ledger and new database | Yes |
| `interrupted-recovery` | An epoch was reserved but never reached the database, or an older database is in place | Yes |
| `closed` | A device was removed, a lock-out was released, or a recovery stopped before its grants were set | Yes |
| `locked-out` | Closed on purpose | After `release` |
| `restored-database` | Logical restore on another server or database | After `release` |
| `new-database` | An empty database under a ledger that was already in use | After `release` |
| `authority-unusable` | Ledger or witness is missing, unsafe or disagrees with the other | No |
| `authority-behind` | The database is ahead: the ledger and witness were rolled back or replaced | No |
| `wrong-database` | The database belongs to another instance | No |
| `database-unavailable`, `database-unqualified` | Unreachable, or the login or server was refused | No |

A refused state changes nothing and is never repaired automatically. `authority-behind` matters most: a ledger and witness restored together agree with each other, so the database is the only store that can reveal a forgotten revocation.

**Interruptions.** Every run uses a new epoch, so the answer to any crash is to run recovery again. Before the lock-out step the previous gateway is still the owner; after it, nobody can use the database until a recovery completes. The one exception is a crash between the ledger and witness commits, which leaves `authority-unusable` for a person to resolve.

**Commands.** `status`, `devices` and `lock-out` need no sign-in. `lock-out` stops every gateway, and it lasts: no restart ends it, only an operator's `release`. `release` also accepts a restored or new database, because a person has to decide which data is right. Neither opens a gateway; that is the launcher's job.

**Launcher.** [`gateway_launcher.py`](../gateway/README.md) runs the recovery and then one gateway program, and stops it when a newer epoch appears.

**Limits.** The witness and ledger use format 5, which adds [deletions](#deletions) and the people behind each account. Older formats are refused; none was ever deployed. Trusted local supervisor only, without production deployment or key custody.

## Deletions

A person can [delete an app's data](PROTOCOL.md#deleting-an-apps-data) from the server. A database backup from before that still holds it, so the ledger remembers every deletion: account, app, profile, collection and the last deleted position. It never holds content.

1. The gateway deletes at once and counts the request.
2. The launcher notices within seconds and copies the list from the database into the ledger and its witness.
3. Every recovery repeats what the database does not know, before it sets any grants. Deletions that only the database knows are added to the ledger.

This needs no operator, because the person already decided and the entries can only grow. The same happens when the service deletes data [30 days after a withdrawal](PROTOCOL.md#deleting-30-days-after-a-withdrawal). `devices` lists the deletions. There can be 4,096; one more is refused with nothing deleted.

**Limits.** If the database is lost within those few seconds, before the ledger has the deletion, an older backup brings the data back. Devices that saw the deletion then refuse to sync with it. Stop the gateway before restoring a database, and let the launcher start the next one.

## Operators

An operator is a person whom the owner named. Approving a device, removing one and `release` each need that person to sign in with a browser:

1. Run the command. It checks what you typed, then prints a link that works once, for five minutes.
2. Open the link in a browser on the same computer. The page says exactly what will change.
3. Press **Sign in with Identity** and sign in there. Someone who is already signed in has to do it again.
4. The page says that you can go back. The terminal shows the result.

**On a server without a screen,** open the link on your own computer, after running this there. `PORT` is the number in the link:

```sh
ssh -N -L PORT:127.0.0.1:PORT SERVER
```

No token is shown, typed or stored, and none is passed to another program. [`open-sync-operator`](../gateway/README.md#operator-check) receives it from Identity, checks it, ends that session again and reports only who it was. These rules apply:

- **Permission:** `opensync.devices.manage`, through an app for operators. An ordinary sync sign-in is refused, also the operator's own.
- **Recent:** the person signed in within the last five minutes.
- **Still valid:** Identity confirms the token at that moment.
- **Recorded:** the ledger keeps the operator's Identity subject with each change, never the token.

| Action | Needs an operator | Why |
| --- | --- | --- |
| Approve or remove a device, end a lock-out, accept a restored or new database | Yes | It decides who may sync, or which data counts |
| Lock out | No | It only takes access away, and must work when Identity does not |
| Ordinary restart | No | It changes nothing about who may sync, so the family is back after a power cut |

**When Identity is down,** nobody can be checked, so none of these changes is possible. There is no way around it. Devices cannot sync then either, so nothing is lost by waiting. If a device must be stopped at once, use `lock-out`, then remove the device and `release` when Identity is back.

**Limits.** Someone who can write the ledger's files on the server does not need these commands. The sign-in decides who may use them and says who did; it does not protect the files. Someone who controls your account on that computer can watch or replace what you see there.

## Approved devices

The recovery ledger keeps the list of approved devices beside the grants, and the witness covers both. Each entry names an account, a device, the person's Identity subject and the SHA-256 digest of the device's own secret. The device creates that secret itself and shows only the digest, so the secret never travels.

| Action | Effect on the epoch | Why |
| --- | --- | --- |
| Approve a device | None. The [gateway launcher](../gateway/README.md) adds it to the database and the running gateway within seconds. Other devices are not disturbed | It only adds. If it were rolled back, the device would have to be approved again |
| Remove a device | A new epoch. Every gateway is locked out until recovery completes | A later rollback of the ledger and witness is then behind the database, so it is refused |

The ledger also keeps which person each account belongs to, and does not forget that when the last device is removed. Otherwise nobody could ask whether that person withdrew consent, and their data would stay for good. The account can never be given to another person. `devices` lists these people.

Removing a device also removes its grants. After any new epoch the remaining devices must bootstrap again, and work they had queued earlier waits for review. To stop a device at once in a running gateway, call `revoke` first; it cannot return in that epoch.

A call needs both a listed device and a current grant. A damaged, incomplete or out-of-date list is refused whole and admits nobody. `enrollment_document` writes the list and the [Identity adapter](../adapters/identity/README.md#enrollments) reads it for exactly one instance and epoch.

```sh
python3 -B storage/sqlite/recovery_supervisor.py approve-device OPTIONS OPERATOR --subject ID --account ID --device ID --digest HEX --collection APP/PROFILE/NAME
python3 -B storage/sqlite/recovery_supervisor.py remove-device OPTIONS OPERATOR --account ID --device ID
python3 -B storage/sqlite/recovery_supervisor.py release OPTIONS OPERATOR
python3 -B storage/sqlite/recovery_supervisor.py devices OPTIONS
```

`OPTIONS` are the same as for `status`. `OPERATOR` is `--operator-program PATH --operator-config FILE`. `--operator-token-stdin` is for tests: it reads an access token from standard input instead of opening a page. Exit code 3 means that nobody was signed in and nothing changed. `devices` prints the list and one record for every change ever made, with its operator. `remove-device` leaves the database closed until a full recovery runs. If a removal is interrupted after it was recorded, run recovery without repeating it.

**Limits.** The operator must check the digest with the device's owner. The change record is for people; it is not tamper evidence. There is no enrollment screen.
