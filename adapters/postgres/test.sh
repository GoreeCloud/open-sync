#!/usr/bin/env bash
# Native adapter contract against one disposable PostgreSQL container.
# Build first: cargo build --locked --bins --examples && cargo test --locked --no-run
set -euo pipefail
cd "$(dirname "$0")"
image='postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d'
fixture="${CARGO_TARGET_DIR:-$PWD/target}/debug/examples/native_sync_fixture"
fence="${CARGO_TARGET_DIR:-$PWD/target}/debug/open-sync-fence"
test -x "$fixture"
test -x "$fence"
test "$(id -u)" -ne 0
docker image inspect "$image" >/dev/null
root=$(mktemp -d "${TMPDIR:-/tmp}/open-sync-native.XXXXXX")
socket="$root/run"
mkdir -m 700 "$socket"
name="open-sync-fixture-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
cid=
cleanup() {
    if [[ -n "$cid" ]]; then docker rm -f -v "$cid" >/dev/null; fi
    rm -rf -- "$root"
}
trap cleanup EXIT
# The server runs as the invoking user so that the only shared path, a private
# socket directory, stays owned by one identity. No network, no published port.
cid=$(docker run -d --pull never --name "$name" --network none --memory 512m --cpus 1 \
    --pids-limit 128 --cap-drop ALL --security-opt no-new-privileges \
    --user "$(id -u):$(id -g)" -v "$socket:/var/run/postgresql" \
    --env POSTGRES_HOST_AUTH_METHOD=trust --env POSTGRES_DB=opensync_fixture \
    --env PGDATA=/var/lib/postgresql/data/fixture \
    "$image" -c listen_addresses='')
# PID 1 becomes postgres only after the temporary initialization server exits.
ready=
for _ in {1..60}; do
    if [[ "$(docker inspect -f '{{.State.Running}}' "$cid")" != true ]]; then
        echo 'isolated PostgreSQL stopped during initialization' >&2; exit 1
    fi
    if [[ "$(docker exec "$cid" cat /proc/1/comm 2>/dev/null)" == postgres ]] &&
        docker exec "$cid" psql -X -U postgres -d opensync_fixture -qAtc 'SELECT 1' >/dev/null 2>&1; then
        ready=1; break
    fi
    sleep 1
done
if [[ -z "$ready" ]]; then echo 'isolated PostgreSQL not ready' >&2; exit 1; fi
sql() { docker exec -i "$cid" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d opensync_fixture; }
sql < ../../storage/postgres/schema.sql
sql <<'SQL'
CREATE ROLE open_sync_native LOGIN NOINHERIT;
GRANT open_sync_gateway TO open_sync_native;
CREATE ROLE open_sync_recoverer LOGIN NOINHERIT;
GRANT open_sync_recovery TO open_sync_recoverer;
SQL
export OPEN_SYNC_NATIVE_CID="$cid" OPEN_SYNC_NATIVE_SOCKET="$socket"
cargo test --locked --test live -- --ignored
# The supervisor refuses a fence program that others could replace.
install -m 700 "$fence" "$root/open-sync-fence"
OPEN_SYNC_CLIENT_FIXTURE="$fixture" OPEN_SYNC_FENCE_PROGRAM="$root/open-sync-fence" \
    python3 -B ../../tests/integration/postgres_client.py "$cid" "$socket"
echo 'Native PostgreSQL adapter contract passed'
