#!/usr/bin/env bash
# Native adapter contract against one disposable PostgreSQL container.
# Build first: cargo build --locked --bins --examples && cargo test --locked --no-run
set -euo pipefail
cd "$(dirname "$0")"
fixture="${CARGO_TARGET_DIR:-$PWD/target}/debug/examples/native_sync_fixture"
fence="${CARGO_TARGET_DIR:-$PWD/target}/debug/open-sync-fence"
test -x "$fixture"
test -x "$fence"
. ./disposable.sh
export OPEN_SYNC_NATIVE_CID="$cid" OPEN_SYNC_NATIVE_SOCKET="$socket"
cargo test --locked --test live -- --ignored
# The supervisor refuses a fence program that others could replace.
install -m 700 "$fence" "$root/open-sync-fence"
OPEN_SYNC_CLIENT_FIXTURE="$fixture" OPEN_SYNC_FENCE_PROGRAM="$root/open-sync-fence" \
    python3 -B ../../tests/integration/postgres_client.py "$cid" "$socket"
echo 'Native PostgreSQL adapter contract passed'
