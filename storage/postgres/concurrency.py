#!/usr/bin/env python3
"""Deterministic multi-connection tests; only called by disposable container harness."""
import json
import subprocess
import sys
import time

cid = sys.argv[1]
BASE = ["docker", "exec", "-i", cid, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1",
        "-U", "postgres", "-d", "opensync_fixture"]
TIMEOUT = 20

def sql(query):
    p = subprocess.run(BASE, input=query, text=True, capture_output=True, timeout=TIMEOUT)
    if p.returncode:
        raise AssertionError("fixture administration failed: " + p.stderr[-1000:])
    return p.stdout.strip()

def mutation(mid, record, base, payload):
    return json.dumps([{"id": mid, "record": record, "base": base, "schema": 1,
                        "op": "put", "payload": payload}], separators=(",", ":"))

def push(device, body):
    # All parameters are fixed synthetic literals constructed here, not user input.
    return f"SELECT open_sync.push('race','{device}','browser','default','settings','{body}'::jsonb);"

def launch(query, name):
    p = subprocess.Popen(BASE, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True)
    p.stdin.write("\\set VERBOSITY verbose\nSET application_name='" + name + "';\n"
                  "SET statement_timeout='15s';\nSET ROLE open_sync_gateway;\n" + query + "\n")
    p.stdin.flush()
    return p

def wait_locked(name, proc):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError("second session exited before waiting for lock")
        if sql("SELECT count(*) FROM pg_stat_activity WHERE application_name='" + name
               + "' AND wait_event_type='Lock';") == "1":
            return
        time.sleep(0.1)
    raise AssertionError("second session never observed waiting for a database lock")

def finish(p, more="", expect=None):
    if more:
        p.stdin.write(more + "\n")
        p.stdin.flush()
    out, err = p.communicate(timeout=TIMEOUT)
    if expect is None:
        assert p.returncode == 0, err[-1000:]
    else:
        assert p.returncode != 0 and expect in err, (p.returncode, err[-1000:])
    return out.strip()

def race(first, second, name, expected, first_commit="COMMIT;"):
    a = b = None
    try:
        a = launch("BEGIN;\n" + first + "\nSELECT 'held';", name + "-a")
        # Wait for marker after first mutation executes, while transaction stays open.
        # stdout line is bounded by statement timeout, and outer harness is time-limited.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            # Use server-side state rather than buffered stdout availability.
            if sql("SELECT count(*) FROM pg_stat_activity WHERE application_name='" + name
                   + "-a' AND state='idle in transaction';") == "1":
                break
            if a.poll() is not None:
                raise AssertionError("first session exited")
            time.sleep(0.1)
        else:
            raise AssertionError("first session did not hold transaction")
        b = launch(second + "\n\\q", name + "-b")
        wait_locked(name + "-b", b)
        left = finish(a, first_commit + "\n\\q")
        right = finish(b, expect=expected)
        return left, right
    finally:
        for p in (a, b):
            if p is not None and p.poll() is None:
                p.kill()
                p.communicate(timeout=5)

def main():
    sql("""INSERT INTO open_sync.scopes(account,app,profile,collection)
           VALUES('race','browser','default','settings');
           INSERT INTO open_sync.grants(scope_id,device)
           SELECT id,'d1' FROM open_sync.scopes WHERE account='race';
           INSERT INTO open_sync.grants(scope_id,device)
           SELECT id,'d2' FROM open_sync.scopes WHERE account='race';""")
    # Same record/base, different device: one accepted and one conflicts.
    race(push("d1", mutation("m1", "r", 0, "01")),
         push("d2", mutation("m2", "r", 0, "02")), "conflict", "GC001")
    assert sql("SELECT cursor FROM open_sync.scopes WHERE account='race';") == "1"
    # Same device and exact mutation: concurrent retry returns the same durable receipt.
    query = push("d1", mutation("m3", "r", 1, "03"))
    a, b = race(query, query, "retry", None)
    assert json.loads(a.splitlines()[0]) == json.loads(b) == [{"cursor": 2, "revision": 2}]
    # First transaction rolls back; waiting writer succeeds without phantom receipt.
    a, b = race(push("d1", mutation("m4", "r", 2, "04")),
                push("d2", mutation("m5", "r", 2, "05")), "rollback", None, "ROLLBACK;")
    assert json.loads(b) == [{"cursor": 3, "revision": 3}]
    assert sql("SELECT count(*) FROM open_sync.receipts WHERE mutation_id='m4';") == "0"
    assert sql("SELECT count(*) FROM open_sync.events e JOIN open_sync.scopes s ON s.id=e.scope_id WHERE s.account='race';") == "3"
    # Revocation committed before a waiting push: lock grant row explicitly.
    admin = contender = None
    try:
        admin = subprocess.Popen(BASE, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        admin.stdin.write("SET application_name='revoke-a'; BEGIN; UPDATE open_sync.grants SET active=false WHERE device='d2' AND scope_id=(SELECT id FROM open_sync.scopes WHERE account='race');\n")
        admin.stdin.flush()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if sql("SELECT count(*) FROM pg_stat_activity WHERE application_name='revoke-a' AND state='idle in transaction';") == "1":
                break
            if admin.poll() is not None:
                raise AssertionError("revocation session exited")
            time.sleep(0.1)
        else:
            raise AssertionError("revocation did not acquire grant lock")
        contender = launch(push("d2", mutation("m6", "r", 3, "06")) + "\n\\q", "revoke-b")
        wait_locked("revoke-b", contender)
        finish(admin, "COMMIT;\n\\q")
        finish(contender, expect="42501")
    finally:
        for p in (admin, contender):
            if p is not None and p.poll() is None:
                p.kill()
                p.communicate(timeout=5)
    assert sql("SELECT cursor FROM open_sync.scopes WHERE account='race';") == "3"
    print("PASS: observed lock contention, stale writer, concurrent exact retry, rollback handoff, revocation race")

if __name__ == "__main__":
    main()
