#!/usr/bin/env bash
# The whole gateway against one disposable PostgreSQL and a stand-in Identity.
# Build first: cargo build --locked --bins --examples here, and
# cargo build --locked --bins in adapters/postgres.
set -euo pipefail
cd "$(dirname "$0")"
program="${CARGO_TARGET_DIR:-$PWD/target}/debug"
fence="${OPEN_SYNC_FENCE_BUILD:-$PWD/../adapters/postgres/target}/debug/open-sync-fence"
test -x "$program/open-sync-gateway"
test -x "$program/examples/fixture_identity"
test -x "$fence"
. ../adapters/postgres/disposable.sh
# The launcher refuses programs that others could replace.
install -m 700 "$fence" "$program/open-sync-gateway" "$root/"
python3 -B ../tests/integration/gateway_program.py "$cid" "$socket" "$root" \
    "$program/examples/fixture_identity"
echo 'Open Sync gateway program passed'
