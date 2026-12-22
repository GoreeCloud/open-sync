//! Disposable PostgreSQL gateway scenario.
#[path = "support/postgres.rs"]
mod postgres;
use open_sync_core::gateway::{Gateway, GatewayError, QueuedBatch};
use open_sync_core::{Collection, Error, Mutation, Operation, Principal, Receipt};
use postgres::FixtureBackend;
fn m(id: &str, base: u64, op: Operation) -> Mutation {
    Mutation {
        id: id.into(),
        record: "r".into(),
        base_revision: base,
        schema_version: 1,
        operation: op,
    }
}
fn main() {
    let cid = std::env::args()
        .nth(1)
        .expect("disposable fixture container id");
    let c = Collection {
        app: "browser".into(),
        profile: "default".into(),
        name: "settings".into(),
    };
    let p = Principal::synthetic("bridge", "d1", vec![c.clone()]).unwrap();
    let q = Principal::synthetic("bridge", "d2", vec![c.clone()]).unwrap();
    let authority = FixtureBackend::new(cid.clone());
    let mut g = Gateway::new(FixtureBackend::new(cid.clone()), "fixture-instance", 0).unwrap();
    // The database starts closed: the gateway cannot open itself.
    assert_eq!(
        g.reconcile(1, vec![p.clone(), q.clone()]),
        Err(GatewayError::Backend(Error::StaleEpoch))
    );
    authority.advance_fixture_fence(1);
    let mut foreign =
        Gateway::new(FixtureBackend::new(cid.clone()), "another-instance", 0).unwrap();
    assert_eq!(
        foreign.reconcile(1, vec![p.clone()]),
        Err(GatewayError::Backend(Error::Denied))
    );
    g.reconcile(1, vec![p.clone(), q.clone()]).unwrap();
    let s = g.synthetic_session("bridge", "d1").unwrap();
    let old = QueuedBatch::synthetic(&s, &c, vec![m("one", 0, Operation::Put(vec![1]))]).unwrap();
    assert_eq!(g.push(&s, &c, &old), Err(GatewayError::BootstrapRequired));
    let empty = g.pull(&s, &c, None, 1).unwrap();
    assert!(empty.page.events.is_empty());
    g.acknowledge_bootstrap(&s, &c, &empty.next).unwrap();
    let first = g.push(&s, &c, &old).unwrap();
    assert_eq!(
        first,
        vec![Receipt {
            cursor: 1,
            revision: 1
        }]
    );
    assert_eq!(g.push(&s, &c, &old).unwrap(), first);
    let bad = QueuedBatch::synthetic(
        &s,
        &c,
        vec![
            m("two", 1, Operation::Put(vec![2])),
            m("three", 1, Operation::Delete),
        ],
    )
    .unwrap();
    assert_eq!(
        g.push(&s, &c, &bad),
        Err(GatewayError::Backend(Error::Conflict {
            mutation_id: "three".into(),
            record: "r".into(),
            current_revision: 2,
            committed_revision: 1
        }))
    );
    let p1 = g.pull(&s, &c, Some(&empty.next), 1).unwrap();
    assert_eq!(p1.page.events[0].operation, Operation::Put(vec![1]));
    assert!(!p1.page.has_more);
    let changed =
        QueuedBatch::synthetic(&s, &c, vec![m("one", 0, Operation::Put(vec![3]))]).unwrap();
    assert_eq!(
        g.push(&s, &c, &changed),
        Err(GatewayError::Backend(Error::ReplayMismatch))
    );
    // Recover into a second gateway while the first one is still running.
    let mut superseded = g;
    authority.advance_fixture_fence(2);
    let mut g = Gateway::new(FixtureBackend::new(cid), "fixture-instance", 1).unwrap();
    g.reconcile(2, vec![p, q]).unwrap();
    // Even an exact replay, which would not change data, is refused.
    assert_eq!(
        superseded.push(&s, &c, &old),
        Err(GatewayError::Backend(Error::StaleEpoch))
    );
    assert_eq!(
        superseded.pull(&s, &c, Some(&empty.next), 1),
        Err(GatewayError::Closed)
    );
    let fresh = g.synthetic_session("bridge", "d1").unwrap();
    assert_eq!(g.push(&fresh, &c, &old), Err(GatewayError::StaleBatch));
    let page = g.pull(&fresh, &c, None, 1).unwrap();
    assert_eq!(page.page.events[0].operation, Operation::Put(vec![1]));
    g.acknowledge_bootstrap(&fresh, &c, &page.next).unwrap();
    let delete = QueuedBatch::synthetic(&fresh, &c, vec![m("two", 1, Operation::Delete)]).unwrap();
    assert_eq!(
        g.push(&fresh, &c, &delete).unwrap(),
        vec![Receipt {
            cursor: 2,
            revision: 2
        }]
    );
    let next = g.pull(&fresh, &c, Some(&page.next), 1).unwrap();
    assert_eq!(next.page.events[0].operation, Operation::Delete);
    let d2 = g.synthetic_session("bridge", "d2").unwrap();
    g.revoke("bridge", "d2").unwrap();
    assert_eq!(g.pull(&d2, &c, None, 1), Err(GatewayError::Denied));
    println!("PASS: Rust gateway over PostgreSQL, durable commit/retry, exact conflicts, rollback, recovery fence, superseded gateway, stale epoch, tombstone and revocation");
}
