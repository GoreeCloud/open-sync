//! Disposable PostgreSQL contract tests. Run only through ../test.sh, which
//! creates and removes the isolated container these tests stop and pause.
use open_sync_core::gateway::StorageBackend;
use open_sync_core::{Collection, Error, Mutation, Operation, Principal, Receipt, MAX_PAYLOAD};
use open_sync_postgres::{AdmissionError, Config, PostgresBackend};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const DB: &str = "opensync_fixture";
const LOGIN: &str = "open_sync_native";
// Tests share one server, and some of them stop it.
static SERVER: Mutex<()> = Mutex::new(());

struct Fixture {
    cid: String,
    socket: PathBuf,
    _lock: MutexGuard<'static, ()>,
}
impl Fixture {
    fn new() -> Self {
        let lock = SERVER.lock().unwrap_or_else(|e| e.into_inner());
        let cid = std::env::var("OPEN_SYNC_NATIVE_CID").expect("run through test.sh");
        assert!(cid.len() == 64 && cid.bytes().all(|b| b.is_ascii_hexdigit()));
        let name = docker(&["inspect", "-f", "{{.Name}}", &cid]);
        assert!(name.starts_with("/open-sync-fixture-"), "not a fixture");
        Self {
            cid,
            socket: std::env::var_os("OPEN_SYNC_NATIVE_SOCKET")
                .expect("run through test.sh")
                .into(),
            _lock: lock,
        }
    }
    fn config(&self, login: &str, deadline: u64) -> Config {
        Config::new(&self.socket, 5432, DB, login, Duration::from_secs(deadline)).unwrap()
    }
    fn backend(&self) -> PostgresBackend {
        PostgresBackend::connect(self.config(LOGIN, 10)).unwrap()
    }
    fn sql(&self, query: &str) -> String {
        let mut child = Command::new("docker")
            .args(["exec", "-i", &self.cid, "psql", "-X", "-qAt"])
            .args(["-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", DB])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(query.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "fixture SQL failed");
        String::from_utf8(out.stdout).unwrap().trim().into()
    }
    /// A fresh synthetic account whose devices d1 and d2 are both granted.
    fn account(&self, name: &str) -> (Principal, Principal, Collection) {
        self.sql(&format!(
            "INSERT INTO open_sync.scopes(account,app,profile,collection)
             VALUES ('{name}','browser','default','settings');
             INSERT INTO open_sync.grants(scope_id,device) SELECT id,d FROM open_sync.scopes
             CROSS JOIN (VALUES ('d1'),('d2')) AS v(d) WHERE account='{name}';"
        ));
        let c = Collection {
            app: "browser".into(),
            profile: "default".into(),
            name: "settings".into(),
        };
        let p = |d| Principal::synthetic(name, d, vec![c.clone()]).unwrap();
        (p("d1"), p("d2"), c.clone())
    }
    fn events(&self, name: &str) -> String {
        self.sql(&format!(
            "SELECT count(*) FROM open_sync.events e JOIN open_sync.scopes s
             ON s.id=e.scope_id WHERE s.account='{name}';"
        ))
    }
    fn start(&self) {
        docker(&["start", &self.cid]);
        let limit = Instant::now() + Duration::from_secs(30);
        while Instant::now() < limit {
            let ready = Command::new("docker")
                .args(["exec", &self.cid, "psql", "-X", "-U", "postgres", "-d", DB])
                .args(["-qAtc", "SELECT 1"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success();
            if ready {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("fixture did not restart");
    }
}
fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().unwrap();
    assert!(out.status.success(), "docker {} failed", args[0]);
    String::from_utf8(out.stdout).unwrap().trim().into()
}
fn m(id: &str, record: &str, base: u64, op: Operation) -> Mutation {
    Mutation {
        id: id.into(),
        record: record.into(),
        base_revision: base,
        schema_version: 1,
        operation: op,
    }
}
fn put(id: &str, base: u64, byte: u8) -> Mutation {
    m(id, "r", base, Operation::Put(vec![byte]))
}
fn receipt(cursor: u64, revision: u64) -> Receipt {
    Receipt { cursor, revision }
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn commits_replays_conflicts_and_pages_match_the_contract() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-contract");
    let mut b = f.backend();
    let empty = b.pull(&p, &c, 0, 100).unwrap();
    assert!(empty.events.is_empty() && !empty.has_more && empty.next_cursor == 0);

    let first = [put("one", 0, 1)];
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 9)]),
        Err(Error::ReplayMismatch)
    );
    // The second mutation fails, so the first must not survive either.
    assert_eq!(
        b.push(&p, &c, &[put("two", 1, 2), put("three", 1, 3)]),
        Err(Error::Conflict {
            mutation_id: "three".into(),
            record: "r".into(),
            current_revision: 2,
            committed_revision: 1,
        })
    );
    assert_eq!(f.events("native-contract"), "1");
    // An expected refusal must leave the same session usable.
    let more = [
        put("two", 1, 2),
        m("four", "r", 2, Operation::Delete),
        m("five", "other", 0, Operation::Put(vec![7; 3])),
    ];
    assert_eq!(
        b.push(&q, &c, &more).unwrap(),
        vec![receipt(2, 2), receipt(3, 3), receipt(4, 1)]
    );
    let page = b.pull(&p, &c, 1, 2).unwrap();
    assert!(page.has_more && page.next_cursor == 3 && page.events.len() == 2);
    assert_eq!(page.events[1].operation, Operation::Delete);
    let last = b.pull(&p, &c, 3, 2).unwrap();
    assert!(!last.has_more && last.next_cursor == 4);
    assert_eq!(last.events[0].operation, Operation::Put(vec![7; 3]));
    assert_eq!(b.pull(&p, &c, 5, 1), Err(Error::InvalidCursor));
    assert_eq!(b.pull(&p, &c, 0, 101), Err(Error::Invalid));
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn largest_batch_and_page_round_trip() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-largest");
    let mut b = f.backend();
    let batch: Vec<_> = (0..32u8)
        .map(|i| {
            m(
                &format!("m{i}"),
                &format!("r{i}"),
                0,
                Operation::Put(vec![i; MAX_PAYLOAD]),
            )
        })
        .collect();
    let receipts = b.push(&p, &c, &batch).unwrap();
    assert_eq!(receipts.last(), Some(&receipt(32, 1)));
    let page = b.pull(&p, &c, 0, 100).unwrap();
    assert!(page.events.len() == 32 && !page.has_more);
    for (event, sent) in page.events.iter().zip(&batch) {
        assert_eq!(event.operation, sent.operation);
    }
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn grants_and_scopes_are_enforced_by_the_database() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-grants");
    let mut b = f.backend();
    b.push(&p, &c, &[put("one", 0, 1)]).unwrap();
    // The gateway may be stale or wrong; the database must still refuse.
    let ghost = Principal::synthetic("native-grants", "d3", vec![c.clone()]).unwrap();
    assert_eq!(b.push(&ghost, &c, &[put("x", 1, 1)]), Err(Error::Denied));
    assert_eq!(b.pull(&ghost, &c, 0, 1), Err(Error::Denied));
    let other = Collection {
        name: "bookmarks".into(),
        ..c.clone()
    };
    assert_eq!(b.pull(&p, &other, 0, 1), Err(Error::Denied));
    f.sql(
        "UPDATE open_sync.grants SET active=false WHERE device='d1' AND scope_id=
         (SELECT id FROM open_sync.scopes WHERE account='native-grants');",
    );
    assert_eq!(b.push(&p, &c, &[put("one", 0, 1)]), Err(Error::Denied));
    assert_eq!(b.pull(&p, &c, 0, 1), Err(Error::Denied));
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn over_privileged_or_unknown_logins_are_refused() {
    let f = Fixture::new();
    f.sql(
        "CREATE ROLE native_owner LOGIN NOINHERIT;
         GRANT open_sync_gateway, open_sync_owner TO native_owner;
         CREATE ROLE native_admin LOGIN NOINHERIT CREATEROLE;
         GRANT open_sync_gateway TO native_admin;
         CREATE ROLE native_stranger LOGIN;",
    );
    let refused = |login| PostgresBackend::connect(f.config(login, 10)).err();
    for login in ["postgres", "native_owner", "native_admin"] {
        assert_eq!(refused(login), Some(AdmissionError::PrivilegedLogin));
    }
    // No gateway membership: SET ROLE itself is refused.
    assert_eq!(
        refused("native_stranger"),
        Some(AdmissionError::UnqualifiedServer)
    );
    assert_eq!(refused("native_absent"), Some(AdmissionError::Unavailable));
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn concurrent_writers_commit_exactly_one_revision() {
    let f = Fixture::new();
    let (p, q, c) = f.account("native-race");
    let barrier = Arc::new(Barrier::new(2));
    let writers: Vec<_> = [(p, "left"), (q, "right")]
        .into_iter()
        .map(|(who, id)| {
            let (mut b, c, gate) = (f.backend(), c.clone(), barrier.clone());
            std::thread::spawn(move || {
                gate.wait();
                b.push(&who, &c, &[put(id, 0, 1)])
            })
        })
        .collect();
    let results: Vec<_> = writers.into_iter().map(|w| w.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.iter().any(|r| matches!(
        r,
        Err(Error::Conflict {
            current_revision: 1,
            committed_revision: 1,
            ..
        })
    )));
    assert_eq!(f.events("native-race"), "1");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn terminated_idle_session_is_replaced_and_requalified() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-terminated");
    let mut b = f.backend();
    let batch = [put("one", 0, 1)];
    b.push(&p, &c, &batch).unwrap();
    assert_eq!(
        f.sql(&format!(
            "SELECT bool_and(pg_terminate_backend(pid)) FROM pg_stat_activity
             WHERE usename='{LOGIN}';"
        )),
        "t"
    );
    // Nothing was in flight, so the replacement session is not an uncertainty.
    assert_eq!(b.push(&p, &c, &batch).unwrap(), vec![receipt(1, 1)]);
    // A session that lost its qualification must not be re-admitted.
    f.sql(&format!(
        "ALTER ROLE {LOGIN} CREATEDB; SELECT pg_terminate_backend(pid)
         FROM pg_stat_activity WHERE usename='{LOGIN}';"
    ));
    for _ in 0..2 {
        assert_eq!(b.pull(&p, &c, 0, 1), Err(Error::BackendUncertain));
    }
    f.sql(&format!("ALTER ROLE {LOGIN} NOCREATEDB;"));
    assert_eq!(b.pull(&p, &c, 0, 1).unwrap().next_cursor, 1);
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn server_crash_is_uncertain_and_exact_retry_is_idempotent() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-crash");
    let mut b = f.backend();
    let first = [put("one", 0, 1)];
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    docker(&["kill", "--signal", "KILL", &f.cid]);
    let second = [put("two", 1, 2)];
    for _ in 0..2 {
        assert_eq!(b.push(&p, &c, &second), Err(Error::BackendUncertain));
    }
    f.start();
    assert_eq!(b.push(&p, &c, &first).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(b.push(&p, &c, &second).unwrap(), vec![receipt(2, 2)]);
    assert_eq!(f.events("native-crash"), "2");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn frozen_server_hits_one_overall_deadline() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-frozen");
    let mut b = PostgresBackend::connect(f.config(LOGIN, 2)).unwrap();
    let batch = [put("one", 0, 1)];
    docker(&["pause", &f.cid]);
    let started = Instant::now();
    let outcome = b.push(&p, &c, &batch);
    let elapsed = started.elapsed();
    docker(&["unpause", &f.cid]);
    assert_eq!(outcome, Err(Error::BackendUncertain));
    assert!(elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(4));
    assert_eq!(b.push(&p, &c, &batch).unwrap(), vec![receipt(1, 1)]);
    assert_eq!(f.events("native-frozen"), "1");
}

#[test]
#[ignore = "needs the disposable database from test.sh"]
fn commit_after_the_deadline_is_resolved_by_exact_retry() {
    let f = Fixture::new();
    let (p, _, c) = f.account("native-blocked");
    let mut b = PostgresBackend::connect(f.config(LOGIN, 2)).unwrap();
    let mut holder = Command::new("docker")
        .args(["exec", "-i", &f.cid, "psql", "-X", "-qAt"])
        .args(["-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", DB])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = holder.stdin.take().unwrap();
    input
        .write_all(
            b"BEGIN; SELECT id FROM open_sync.scopes WHERE account='native-blocked' FOR UPDATE;\n",
        )
        .unwrap();
    let limit = Instant::now() + Duration::from_secs(10);
    while f.sql("SELECT count(*) FROM pg_stat_activity WHERE state='idle in transaction';") != "1" {
        assert!(Instant::now() < limit, "lock holder did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 1)]),
        Err(Error::BackendUncertain)
    );
    assert_eq!(f.events("native-blocked"), "0");
    // The server is still executing the abandoned request. Releasing the lock
    // before its own later timeout lets it commit although the client gave up.
    input.write_all(b"ROLLBACK;\n").unwrap();
    drop(input);
    assert!(holder.wait().unwrap().success());
    let limit = Instant::now() + Duration::from_secs(5);
    while f.events("native-blocked") != "1" {
        assert!(Instant::now() < limit, "abandoned request did not commit");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        b.push(&p, &c, &[put("one", 0, 1)]).unwrap(),
        vec![receipt(1, 1)]
    );
    assert_eq!(f.events("native-blocked"), "1");
}
