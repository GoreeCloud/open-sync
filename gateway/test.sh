#!/usr/bin/env bash
# The whole gateway against one disposable PostgreSQL, a stand-in Identity and
# a disposable Caddy as HTTPS proxy.
# Build first: cargo build --locked --bins --examples here, and
# cargo build --locked --bins in adapters/postgres.
set -euo pipefail
cd "$(dirname "$0")"
program="${CARGO_TARGET_DIR:-$PWD/target}/debug"
fence="${OPEN_SYNC_FENCE_BUILD:-$PWD/../adapters/postgres/target}/debug/open-sync-fence"
test -x "$program/open-sync-gateway"
test -x "$program/open-sync-operator"
test -x "$program/examples/fixture_identity"
test -x "$fence"
caddy=caddy@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b
docker image inspect "$caddy" >/dev/null
. ../adapters/postgres/disposable.sh
# The launcher refuses programs that others could replace.
install -m 700 "$fence" "$program/open-sync-gateway" "$program/open-sync-operator" "$root/"
python3 -B ../tests/integration/gateway_program.py "$cid" "$socket" "$root" \
    "$program/examples/fixture_identity" "$caddy"
echo 'Open Sync gateway program passed'
