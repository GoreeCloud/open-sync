# Local client/gateway conformance fixture

This harness uses the actual Python SQLite Queue and Rust Gateway<Engine> in separate local processes communicating over private stdin/stdout pipes. It is synthetic test infrastructure, not a production wire protocol, CLI, RPC endpoint or deployment. The Rust example has fixed synthetic account, devices and collection, and stores only in-memory data. Python creates owner-only temporary queue databases. No credentials, sockets, services, real payloads or external dependencies.

Run in a reviewed checkout:

    cargo build --locked --offline --example sync_fixture
    python3 -B -m unittest discover -s tests/integration -v

Five tests demonstrate lost-ACK retry with durable client reopen, original-epoch in-flight rejection and explicit rebase after recovery, conflicting devices with quarantined dependent mutations, atomic rejected batches and tombstone revision protection, and revocation retaining unsent work without acknowledgment. Bootstrap uses the gateway's real sequential pull/ack admission path; the harness only counts events and does not durably apply application state. Receipt IDs are associated by ordered synthetic response; the local queue validates receipt revision, cursor and pending prefix. On a failed batch, mark its head conservatively for review; a production protocol must identify the actual conflicting record(s). No automatic retry on conflict. The fixture's simple local line format assumes trusted test inputs and is not hardened for untrusted network input. It is not a supported public command interface or distributable executable. The PostgreSQL fixture remains separate; server restart durability, signed identity/receipts, encrypted local data, multi-client dispatch leases, application-state transactions, and native drivers remain unqualified.
