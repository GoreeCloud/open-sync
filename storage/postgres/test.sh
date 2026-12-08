#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
image='postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d'
docker image inspect "$image" >/dev/null
name="open-sync-fixture-$(python3 -c 'import uuid; print(uuid.uuid4().hex)')"
cid=
cleanup() {
    if [[ -n "$cid" ]]; then docker rm -f -v "$cid" >/dev/null; fi
}
trap cleanup EXIT
cid=$(docker run -d --pull never --name "$name" --network none --memory 512m --cpus 1 --pids-limit 128 --security-opt no-new-privileges --env POSTGRES_HOST_AUTH_METHOD=trust --env POSTGRES_DB=opensync_fixture "$image" -c listen_addresses='')
ready() {
    for _ in {1..60}; do
        if docker exec "$cid" pg_isready -q -U postgres -d opensync_fixture && docker exec "$cid" psql -X -U postgres -d opensync_fixture -Atqc "SELECT 1" >/dev/null 2>&1; then return; fi
        sleep 1
    done
    echo 'isolated PostgreSQL not ready' >&2; return 1
}
# Wait until official entrypoint has exec'd the permanent server, not its temporary init server.
for _ in {1..60}; do
    if docker exec "$cid" sh -c 'test "$(cat /proc/1/comm)" = postgres'; then break; fi
    sleep 1
done
docker exec "$cid" sh -c 'test "$(cat /proc/1/comm)" = postgres'
ready
run_sql() { docker exec -i "$cid" psql -X -v ON_ERROR_STOP=1 -U postgres -d opensync_fixture < "$1"; }
run_sql schema.sql
run_sql contract.sql
# Simulate abrupt stop, then restart the same isolated container and anonymous volume.
docker kill --signal KILL "$cid" >/dev/null
docker start "$cid" >/dev/null
ready
run_sql restart.sql
run_sql roles.sql
python3 concurrency.py "$cid"
python3 backup_restore.py "$cid"
if [[ -n "${OPEN_SYNC_GATEWAY_FIXTURE:-}" ]]; then
    run_sql bridge.sql
    "$OPEN_SYNC_GATEWAY_FIXTURE" "$cid"
    python3 -B ../../tests/integration/postgres_client.py "$cid"
fi
echo 'PostgreSQL synthetic contract fixture passed'
