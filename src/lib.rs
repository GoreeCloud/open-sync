//! Experimental, bounded in-memory sync semantics; synthetic fixtures only.
//! No authentication, encryption, durable storage, network API or production guarantee.
use std::collections::{BTreeMap, BTreeSet};

pub mod auth;
pub mod gateway;

pub const MAX_BATCH: usize = 32;
pub const MAX_PAYLOAD: usize = 64 * 1024;
pub const MAX_PAGE: usize = 100;
/// Kept changes in one collection. Only the newest change of a record is kept, so
/// this is also the number of records, deleted ones included.
pub const MAX_COLLECTION_EVENTS: usize = 2048;
/// Last position a collection can reach. Positions are never reused. The bound
/// keeps them exact in JSON, and the sum over a full collection within an `i64`.
pub const MAX_POSITION: u64 = (1 << 52) - 1;
/// Receipts kept for each device in one collection, newest first.
pub const MAX_DEVICE_RECEIPTS: usize = 256;
/// A device's whole last batch must stay retryable.
const _: () = assert!(MAX_DEVICE_RECEIPTS >= MAX_BATCH);
pub const MAX_SCOPES: usize = 32;

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Collection {
    pub app: String,
    pub profile: String,
    pub name: String,
}
impl Collection {
    fn valid(&self) -> bool {
        [&self.app, &self.profile, &self.name]
            .iter()
            .all(|s| valid_id(s))
    }
}
/// This value is a trusted test harness input, NOT an authentication mechanism.
/// Production code must construct it only after server-side authentication and consent checks.
#[derive(Clone)]
pub struct Principal {
    account: String,
    device: String,
    allowed: BTreeSet<Collection>,
}
impl Principal {
    pub fn account_id(&self) -> &str {
        &self.account
    }
    pub fn device_id(&self) -> &str {
        &self.device
    }
    pub fn allows(&self, c: &Collection) -> bool {
        c.valid() && self.allowed.contains(c)
    }
    /// Whether the device may use any collection of this application.
    pub fn uses(&self, app: &str) -> bool {
        self.allowed.iter().any(|c| c.app == app)
    }

    pub fn synthetic(account: &str, device: &str, allowed: Vec<Collection>) -> Result<Self, Error> {
        if !valid_id(account)
            || !valid_id(device)
            || allowed.len() > MAX_SCOPES
            || allowed.iter().any(|c| !c.valid())
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            account: account.into(),
            device: device.into(),
            allowed: allowed.into_iter().collect(),
        })
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Operation {
    Put(Vec<u8>),
    Delete,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mutation {
    pub id: String,
    pub record: String,
    pub base_revision: u64,
    pub schema_version: u32,
    pub operation: Operation,
}
impl Mutation {
    fn valid(&self) -> bool {
        valid_id(&self.id)
            && valid_id(&self.record)
            && self.schema_version == 1
            && match &self.operation {
                Operation::Put(p) => !p.is_empty() && p.len() <= MAX_PAYLOAD,
                Operation::Delete => true,
            }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub cursor: u64,
    pub record: String,
    pub revision: u64,
    pub schema_version: u32,
    pub operation: Operation,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub cursor: u64,
    pub revision: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub events: Vec<Event>,
    pub next_cursor: u64,
    pub has_more: bool,
    /// Where the current data begins. Everything up to here was deleted for
    /// good, and all revisions add up to the position minus this.
    pub start: u64,
}
impl Page {
    /// Whether this page can be the answer to a pull from `after`: rising
    /// positions, possible revisions, and progress whenever more is promised.
    /// Only a pull from zero may cross a deletion.
    pub fn follows(&self, after: u64, limit: usize) -> bool {
        let mut last = after.max(self.start);
        (after == 0 || after >= self.start)
            && self.events.len() <= limit
            && self.events.iter().all(|e| {
                let rises = e.cursor > last;
                last = e.cursor;
                rises && (1..=e.cursor - self.start).contains(&e.revision)
            })
            && self.next_cursor == last
            && last <= MAX_POSITION
            && !(self.has_more && (self.events.is_empty() || last == MAX_POSITION))
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Invalid,
    ReplayMismatch,
    Conflict {
        mutation_id: String,
        record: String,
        current_revision: u64,
        committed_revision: u64,
    },
    InvalidCursor,
    Capacity,
    /// A newer recovery epoch owns the storage. Never retry from this gateway.
    StaleEpoch,
    /// Transaction rolled back; retry only the exact original request.
    RetryTransaction,
    /// Backend unavailable or malformed response; a write outcome may be unknown.
    BackendUncertain,
}
#[derive(Clone, Default)]
struct State {
    /// Everything up to this position was deleted for good.
    start: u64,
    /// Newest revision of each record and the position that recorded it.
    heads: BTreeMap<String, Receipt>,
    receipts: BTreeMap<(String, String), (Mutation, Receipt)>,
    /// Newest change of each record by position. Replaced ones leave gaps.
    events: BTreeMap<u64, Event>,
}
impl State {
    /// The newest change of all is always kept, so it marks the position.
    fn position(&self) -> u64 {
        self.events
            .last_key_value()
            .map_or(self.start, |(cursor, _)| *cursor)
    }
    fn revision(&self, record: &str) -> u64 {
        self.heads.get(record).map_or(0, |head| head.revision)
    }
    /// A retry whose receipt is gone meets a newer revision and conflicts. It
    /// can never be applied twice.
    fn forget_old_receipts(&mut self, device: &str) {
        let mut cursors: Vec<_> = self
            .receipts
            .iter()
            .filter(|((owner, _), _)| owner == device)
            .map(|(_, (_, receipt))| receipt.cursor)
            .collect();
        if cursors.len() > MAX_DEVICE_RECEIPTS {
            cursors.sort_unstable();
            let oldest = cursors[cursors.len() - MAX_DEVICE_RECEIPTS];
            self.receipts
                .retain(|(owner, _), (_, receipt)| owner != device || receipt.cursor >= oldest);
        }
    }
}
#[derive(Default)]
pub struct Engine {
    instance: Option<String>,
    epoch: u64,
    scopes: BTreeMap<(String, Collection), State>,
}
impl Engine {
    fn scope(p: &Principal, c: &Collection) -> Result<(String, Collection), Error> {
        if !c.valid() || !p.allowed.contains(c) {
            return Err(Error::Denied);
        }
        Ok((p.account.clone(), c.clone()))
    }

    /// All-or-nothing in-memory reference batch. Exact retries yield original receipts.
    /// Different content with the same device-scoped mutation ID fails the entire batch.
    /// Both hold while the receipt is kept; see [`MAX_DEVICE_RECEIPTS`].
    /// A new change replaces the record's previous one, which is then forgotten.
    pub fn push(
        &mut self,
        p: &Principal,
        c: &Collection,
        batch: &[Mutation],
    ) -> Result<Vec<Receipt>, Error> {
        let scope = Self::scope(p, c)?;
        if batch.is_empty() || batch.len() > MAX_BATCH || batch.iter().any(|m| !m.valid()) {
            return Err(Error::Invalid);
        }
        if !self.scopes.contains_key(&scope) && self.scopes.len() >= MAX_SCOPES {
            return Err(Error::Capacity);
        }
        // Staged clone is deliberately simple; replace with bounded durable DB transaction.
        let mut stage = self.scopes.get(&scope).cloned().unwrap_or_default();
        let mut result = Vec::with_capacity(batch.len());
        for m in batch {
            let key = (p.device.clone(), m.id.clone());
            if let Some((original, receipt)) = stage.receipts.get(&key) {
                if original != m {
                    return Err(Error::ReplayMismatch);
                }
                result.push(receipt.clone());
                continue;
            }
            let current = stage.revision(&m.record);
            if current != m.base_revision {
                return Err(Error::Conflict {
                    mutation_id: m.id.clone(),
                    record: m.record.clone(),
                    current_revision: current,
                    committed_revision: self
                        .scopes
                        .get(&scope)
                        .map_or(0, |state| state.revision(&m.record)),
                });
            }
            let position = stage.position();
            let new_record = current == 0;
            if position >= MAX_POSITION
                || (new_record && stage.heads.len() >= MAX_COLLECTION_EVENTS)
            {
                return Err(Error::Capacity);
            }
            let receipt = Receipt {
                cursor: position + 1,
                revision: current + 1,
            };
            if let Some(replaced) = stage.heads.insert(m.record.clone(), receipt.clone()) {
                stage.events.remove(&replaced.cursor);
            }
            stage.events.insert(
                receipt.cursor,
                Event {
                    cursor: receipt.cursor,
                    record: m.record.clone(),
                    revision: receipt.revision,
                    schema_version: m.schema_version,
                    operation: m.operation.clone(),
                },
            );
            stage.receipts.insert(key, (m.clone(), receipt.clone()));
            result.push(receipt);
        }
        stage.forget_old_receipts(&p.device);
        self.scopes.insert(scope, stage);
        Ok(result)
    }
    /// Cursors are positions within one authenticated scope. Clients must persist scope
    /// with cursor; production protocol must bind cursor tokens to scope and history epoch.
    /// Positions rise but may skip: a skipped one held a version that was replaced.
    pub fn pull(
        &self,
        p: &Principal,
        c: &Collection,
        after: u64,
        limit: usize,
    ) -> Result<Page, Error> {
        let scope = Self::scope(p, c)?;
        if limit == 0 || limit > MAX_PAGE {
            return Err(Error::Invalid);
        }
        let state = self.scopes.get(&scope);
        let position = state.map_or(0, State::position);
        let start = state.map_or(0, |s| s.start);
        if after > position || (after > 0 && after < start) {
            return Err(Error::InvalidCursor);
        }
        let events: Vec<_> = state
            .into_iter()
            .flat_map(|s| s.events.range(after + 1..))
            .take(limit)
            .map(|(_, event)| event.clone())
            .collect();
        let next_cursor = events.last().map_or(after.max(start), |event| event.cursor);
        Ok(Page {
            events,
            next_cursor,
            has_more: next_cursor < position,
            start,
        })
    }
    /// Delete everything this account keeps for one application, for good, in
    /// every collection and for every device. Repeating it changes nothing.
    pub fn forget(&mut self, p: &Principal, app: &str) -> Result<(), Error> {
        if !p.uses(app) {
            return Err(Error::Denied);
        }
        self.expire(&p.account, app);
        Ok(())
    }
    /// Whether an account still keeps anything for one application.
    pub fn holds(&self, account: &str, app: &str) -> bool {
        self.scopes
            .iter()
            .any(|((a, c), state)| a == account && c.app == app && state.position() > state.start)
    }
    /// Like [`Self::forget`], decided by the service instead of a device.
    pub fn expire(&mut self, account: &str, app: &str) {
        for ((a, c), state) in &mut self.scopes {
            if a == account && c.app == app && state.position() > state.start {
                // Uses up one position, so that every earlier one is outdated.
                *state = State {
                    start: (state.position() + 1).min(MAX_POSITION),
                    ..State::default()
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn collection(app: &str) -> Collection {
        Collection {
            app: app.into(),
            profile: "default".into(),
            name: "settings".into(),
        }
    }
    fn principal(a: &str, d: &str, c: &Collection) -> Principal {
        Principal::synthetic(a, d, vec![c.clone()]).unwrap()
    }
    fn put(id: &str, record: &str, base: u64, value: u8) -> Mutation {
        Mutation {
            id: id.into(),
            record: record.into(),
            base_revision: base,
            schema_version: 1,
            operation: Operation::Put(vec![value]),
        }
    }
    #[test]
    fn retry_and_replay_mismatch() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        let m = put("one", "r", 0, 1);
        let first = e.push(&p, &c, &[m.clone()]).unwrap();
        assert_eq!(e.push(&p, &c, &[m]).unwrap(), first);
        assert_eq!(
            e.push(&p, &c, &[put("one", "r", 0, 2)]),
            Err(Error::ReplayMismatch)
        );
        assert_eq!(e.pull(&p, &c, 0, 10).unwrap().events.len(), 1);
    }
    #[test]
    fn batch_is_atomic_on_conflict() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        assert_eq!(
            e.push(&p, &c, &[put("one", "r", 0, 1), put("two", "r", 0, 2)]),
            Err(Error::Conflict {
                mutation_id: "two".into(),
                record: "r".into(),
                current_revision: 1,
                committed_revision: 0
            })
        );
        assert!(e.pull(&p, &c, 0, 10).unwrap().events.is_empty());
        assert_eq!(
            e.push(&p, &c, &[put("one", "r", 0, 3)]).unwrap()[0].revision,
            1
        );
    }
    #[test]
    fn account_and_collection_isolation() {
        let c = collection("browser");
        let other = collection("keyboard");
        let p = principal("a", "d", &c);
        let b = principal("b", "d", &c);
        let k = principal("a", "d", &other);
        let mut e = Engine::default();
        e.push(&p, &c, &[put("one", "r", 0, 1)]).unwrap();
        assert_eq!(e.pull(&p, &other, 0, 10), Err(Error::Denied));
        assert_eq!(
            e.push(&p, &other, &[put("one", "r", 0, 1)]),
            Err(Error::Denied)
        );
        assert!(e.pull(&b, &c, 0, 10).unwrap().events.is_empty());
        assert!(e.pull(&k, &other, 0, 10).unwrap().events.is_empty());
    }
    #[test]
    fn tombstone_prevents_stale_resurrection() {
        let c = collection("launcher");
        let p = principal("a", "d", &c);
        let q = principal("a", "other", &c);
        let mut e = Engine::default();
        e.push(&p, &c, &[put("one", "r", 0, 1)]).unwrap();
        let d = Mutation {
            id: "two".into(),
            record: "r".into(),
            base_revision: 1,
            schema_version: 1,
            operation: Operation::Delete,
        };
        e.push(&p, &c, &[d]).unwrap();
        assert_eq!(
            e.push(&q, &c, &[put("one", "r", 1, 2)]),
            Err(Error::Conflict {
                mutation_id: "one".into(),
                record: "r".into(),
                current_revision: 2,
                committed_revision: 2
            })
        );
        assert_eq!(
            e.pull(&q, &c, 1, 10).unwrap().events[0].operation,
            Operation::Delete
        );
    }
    #[test]
    fn pagination_and_invalid_cursor() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        e.push(&p, &c, &[put("one", "r", 0, 1), put("two", "s", 0, 2)])
            .unwrap();
        let page = e.pull(&p, &c, 0, 1).unwrap();
        assert_eq!(page.next_cursor, 1);
        assert!(page.has_more);
        let page = e.pull(&p, &c, page.next_cursor, 1).unwrap();
        assert_eq!(page.next_cursor, 2);
        assert!(!page.has_more);
        assert_eq!(e.pull(&p, &c, 3, 1), Err(Error::InvalidCursor));
        assert_eq!(e.pull(&p, &c, 0, 0), Err(Error::Invalid));
    }
    #[test]
    fn invalid_and_oversize_rejected() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        let mut m = put("one", "r", 0, 1);
        m.operation = Operation::Put(vec![0; MAX_PAYLOAD + 1]);
        assert_eq!(e.push(&p, &c, &[m]), Err(Error::Invalid));
        assert_eq!(e.push(&p, &c, &[]), Err(Error::Invalid));
        assert_eq!(
            e.push(&p, &c, &[put("bad id", "r", 0, 1)]),
            Err(Error::Invalid)
        );
        assert!(e.pull(&p, &c, 0, 1).unwrap().events.is_empty());
    }
    #[test]
    fn device_mutation_ids_independent() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let q = principal("a", "q", &c);
        let mut e = Engine::default();
        e.push(&p, &c, &[put("one", "r", 0, 1)]).unwrap();
        assert_eq!(
            e.push(&q, &c, &[put("one", "r", 1, 2)]).unwrap()[0].revision,
            2
        );
    }
    #[test]
    fn mixed_replay_and_new_event() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        let m = put("one", "r", 0, 1);
        let first = e.push(&p, &c, &[m.clone()]).unwrap()[0].clone();
        let receipts = e.push(&p, &c, &[m, put("two", "r", 1, 2)]).unwrap();
        assert_eq!(receipts[0], first);
        assert_eq!(receipts[1].cursor, 2);
    }
    #[test]
    fn replacing_a_record_never_fills_up_the_collection() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        e.push(&p, &c, &[put("other", "s", 0, 7)]).unwrap();
        for i in 0..5000 {
            let receipt = e.push(&p, &c, &[put(&format!("m{i}"), "r", i, i as u8)]);
            let (cursor, revision) = (i + 2, i + 1);
            assert_eq!(receipt.unwrap(), [Receipt { cursor, revision }]);
        }
        let page = e.pull(&p, &c, 0, 100).unwrap();
        assert_eq!(page.next_cursor, 5001);
        assert!(!page.has_more && page.events.len() == 2);
        assert_eq!(
            page.events[1].operation,
            Operation::Put(vec![4999u64 as u8])
        );
        // Any position in between is still a valid place to go on from.
        for after in [1, 2, 2048, 5000] {
            assert_eq!(e.pull(&p, &c, after, 1).unwrap().events, page.events[1..]);
        }
        assert!(e.pull(&p, &c, 5001, 1).unwrap().events.is_empty());
        assert_eq!(e.pull(&p, &c, 5002, 1), Err(Error::InvalidCursor));
    }
    #[test]
    fn a_full_collection_refuses_only_new_records() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        for n in 0..MAX_COLLECTION_EVENTS / MAX_BATCH {
            let batch: Vec<_> = (n * MAX_BATCH..(n + 1) * MAX_BATCH)
                .map(|i| put(&format!("m{i}"), &format!("r{i}"), 0, 1))
                .collect();
            e.push(&p, &c, &batch).unwrap();
        }
        let extra = put("extra", "extra", 0, 1);
        let replace = |base| put(&format!("x{base}"), "r1", base, 2);
        assert_eq!(
            e.push(&p, &c, &[replace(1), extra.clone()]),
            Err(Error::Capacity)
        );
        assert_eq!(e.push(&p, &c, &[replace(1)]).unwrap()[0].revision, 2);
        let mut delete = replace(2);
        delete.operation = Operation::Delete;
        assert_eq!(e.push(&p, &c, &[delete]).unwrap()[0].revision, 3);
        // A deleted record keeps its place, or an absent device would never know.
        assert_eq!(e.push(&p, &c, &[extra]), Err(Error::Capacity));
        assert_eq!(e.push(&p, &c, &[replace(3)]).unwrap()[0].cursor, 2051);
    }
    #[test]
    fn receipts_outlive_versions_and_a_very_late_retry_conflicts() {
        let c = collection("browser");
        let (p, q) = (principal("a", "d", &c), principal("a", "q", &c));
        let mut e = Engine::default();
        let first = put("one", "r", 0, 1);
        let receipt = e.push(&p, &c, &[first.clone()]).unwrap();
        let quiet = put("one", "s", 0, 1);
        let quiet_receipt = e.push(&q, &c, &[quiet.clone()]).unwrap();
        // Names fall while positions rise, so age cannot be read off the name.
        let later = |i: u64| put(&format!("m{}", 999 - i), "r", i, 2);
        for i in 1..MAX_DEVICE_RECEIPTS as u64 {
            e.push(&p, &c, &[later(i)]).unwrap();
        }
        // Forgotten long ago, yet still answered exactly and still unchangeable.
        assert_eq!(e.push(&p, &c, &[first.clone()]).unwrap(), receipt);
        assert_eq!(
            e.push(&p, &c, &[put("one", "r", 0, 9)]),
            Err(Error::ReplayMismatch)
        );
        let revision = MAX_DEVICE_RECEIPTS as u64 + 1;
        e.push(&p, &c, &[put("last", "r", revision - 1, 3)])
            .unwrap();
        let before = e.pull(&p, &c, 0, 10).unwrap();
        assert_eq!(
            e.push(&p, &c, &[first]),
            Err(Error::Conflict {
                mutation_id: "one".into(),
                record: "r".into(),
                current_revision: revision,
                committed_revision: revision
            })
        );
        assert_eq!(e.pull(&p, &c, 0, 10).unwrap(), before);
        // Only the oldest receipt made room.
        let (cursor, revision) = (3, 2);
        assert_eq!(
            e.push(&p, &c, &[later(1)]).unwrap(),
            [Receipt { cursor, revision }]
        );
        // One busy device does not push out another device's receipts.
        assert_eq!(e.push(&q, &c, &[quiet]).unwrap(), quiet_receipt);
    }
    #[test]
    fn a_refused_batch_forgets_nothing() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        e.push(&p, &c, &[put("one", "r", 0, 1)]).unwrap();
        let before = e.pull(&p, &c, 0, 10).unwrap();
        assert_eq!(
            e.push(
                &p,
                &c,
                &[
                    put("two", "r", 1, 2),
                    put("three", "r", 2, 3),
                    put("four", "r", 1, 4)
                ]
            ),
            Err(Error::Conflict {
                mutation_id: "four".into(),
                record: "r".into(),
                current_revision: 3,
                committed_revision: 1
            })
        );
        assert_eq!(e.pull(&p, &c, 0, 10).unwrap(), before);
    }
    /// Readers that stop and go on between any two pages end with the newest
    /// version of every record, and the revisions add up to the position.
    #[test]
    fn readers_catch_up_through_any_history() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut seed = 1u64;
        let mut random = |n: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        for _ in 0..200 {
            let mut e = Engine::default();
            let mut truth = BTreeMap::<String, (u64, Operation)>::new();
            let mut readers = vec![(0u64, BTreeMap::new()); 3];
            for step in 0..60 {
                let record = format!("r{}", random(6));
                let base = truth.get(&record).map_or(0, |t| t.0);
                let mut change = put(&format!("m{step}"), &record, base, step);
                if random(4) == 0 {
                    change.operation = Operation::Delete;
                }
                truth.insert(record, (base + 1, change.operation.clone()));
                e.push(&p, &c, &[change]).unwrap();
                let who = random(4) as usize;
                let last = step == 59;
                for (n, (position, held)) in readers.iter_mut().enumerate() {
                    if !last && n != who {
                        continue;
                    }
                    loop {
                        let page = e.pull(&p, &c, *position, 1 + random(3) as usize).unwrap();
                        assert!(page.follows(*position, 3));
                        for event in page.events {
                            let old = held.insert(event.record, (event.revision, event.operation));
                            assert!(old.is_none_or(|old: (u64, _)| old.0 < event.revision));
                        }
                        *position = page.next_cursor;
                        if !page.has_more {
                            assert_eq!(*held, truth);
                            assert_eq!(held.values().map(|v| v.0).sum::<u64>(), *position);
                        }
                        if !last || !page.has_more {
                            break;
                        }
                    }
                }
            }
        }
    }
    #[test]
    fn impossible_pages_do_not_follow() {
        let event = |cursor, revision| Event {
            cursor,
            record: "r".into(),
            revision,
            schema_version: 1,
            operation: Operation::Delete,
        };
        let from = |start, events: &[(u64, u64)], next_cursor, has_more| Page {
            start,
            events: events.iter().map(|(c, r)| event(*c, *r)).collect(),
            next_cursor,
            has_more,
        };
        let page = |events: &[(u64, u64)], next_cursor, more| from(0, events, next_cursor, more);
        // After a deletion up to position 4, only a pull from zero may cross it.
        for (good, after) in [
            (from(4, &[], 4, false), 0),
            (from(4, &[], 4, false), 4),
            (from(4, &[(5, 1), (7, 3)], 7, false), 0),
            (from(4, &[(6, 1)], 6, false), 5),
        ] {
            assert!(good.follows(after, 2), "{good:?}");
        }
        for (bad, after) in [
            (from(4, &[], 4, false), 3),
            (from(4, &[(5, 1)], 5, false), 1),
            (from(4, &[(4, 1)], 4, false), 0),
            (from(4, &[(3, 1)], 3, false), 0),
            (from(4, &[(6, 3)], 6, false), 0),
            (from(4, &[], 0, false), 0),
        ] {
            assert!(!bad.follows(after, 2), "{bad:?}");
        }
        assert!(page(&[], 3, false).follows(3, 1));
        assert!(page(&[(5, 1), (9, 9)], 9, true).follows(3, 2));
        assert!(page(&[(MAX_POSITION, 1)], MAX_POSITION, false).follows(3, 1));
        for (bad, limit) in [
            (page(&[(5, 1), (9, 9)], 9, true), 1),
            (page(&[(3, 1)], 3, false), 1),
            (page(&[(5, 1), (5, 2)], 5, false), 2),
            (page(&[(6, 1), (5, 2)], 5, false), 2),
            (page(&[(5, 0)], 5, false), 1),
            (page(&[(5, 6)], 5, false), 1),
            (page(&[(5, 1)], 6, false), 1),
            (page(&[(5, 1)], 4, true), 1),
            (page(&[], 4, false), 1),
            (page(&[], 3, true), 1),
            (page(&[(MAX_POSITION, 1)], MAX_POSITION, true), 1),
            (page(&[(MAX_POSITION + 1, 1)], MAX_POSITION + 1, false), 1),
        ] {
            assert!(!bad.follows(3, limit), "{bad:?}");
        }
    }
    #[test]
    fn the_last_position_is_never_passed() {
        let c = collection("browser");
        let p = principal("a", "d", &c);
        let mut e = Engine::default();
        e.push(&p, &c, &[put("one", "r", 0, 1)]).unwrap();
        let state = e.scopes.values_mut().next().unwrap();
        let mut event = state.events.remove(&1).unwrap();
        event.cursor = MAX_POSITION - 1;
        state.heads.get_mut("r").unwrap().cursor = event.cursor;
        state.events.insert(event.cursor, event);
        let last = e.push(&p, &c, &[put("two", "r", 1, 2)]).unwrap();
        assert_eq!(last[0].cursor, MAX_POSITION);
        assert_eq!(
            e.push(&p, &c, &[put("three", "r", 2, 3)]),
            Err(Error::Capacity)
        );
        assert_eq!(e.pull(&p, &c, 0, 9).unwrap().next_cursor, MAX_POSITION);
    }

    #[test]
    fn forgetting_an_application_starts_again_after_every_old_position() {
        let mut e = Engine::default();
        let (c, other) = (collection("browser"), collection("keyboard"));
        let all = vec![c.clone(), other.clone()];
        let p = Principal::synthetic("a", "d1", all.clone()).unwrap();
        let q = Principal::synthetic("b", "d1", all).unwrap();
        for (who, c) in [(&p, &c), (&p, &other), (&q, &c)] {
            e.push(who, c, &[put("one", "r", 0, 1), put("two", "r", 1, 2)])
                .unwrap();
        }
        assert!(e.holds("a", "browser") && !e.holds("c", "browser"));
        let narrow = principal("a", "d2", &other);
        assert_eq!(e.forget(&narrow, "browser"), Err(Error::Denied));
        assert_eq!(e.pull(&p, &c, 0, 9).unwrap().events.len(), 1);
        // Repeating it changes nothing.
        for _ in 0..2 {
            e.forget(&p, "browser").unwrap();
            let empty = e.pull(&p, &c, 0, 9).unwrap();
            assert!(empty.events.is_empty() && !empty.has_more);
            assert_eq!((empty.start, empty.next_cursor), (3, 3));
            assert_eq!(e.pull(&p, &c, 3, 9).unwrap(), empty);
            assert!(!e.holds("a", "browser") && e.holds("a", "keyboard"));
        }
        for outdated in [1, 2, 4] {
            assert_eq!(e.pull(&p, &c, outdated, 9), Err(Error::InvalidCursor));
        }
        for (who, c) in [(&p, &other), (&q, &c)] {
            let page = e.pull(who, c, 0, 9).unwrap();
            assert_eq!((page.start, page.next_cursor), (0, 2));
        }
        // Receipts are gone as well, so an old change is new or conflicts.
        assert!(matches!(
            e.push(&p, &c, &[put("two", "r", 1, 2)]),
            Err(Error::Conflict {
                current_revision: 0,
                ..
            })
        ));
        let receipt = e.push(&p, &c, &[put("one", "r", 0, 9)]).unwrap();
        assert_eq!((receipt[0].cursor, receipt[0].revision), (4, 1));
        let page = e.pull(&p, &c, 0, 9).unwrap();
        assert!(page.follows(0, 9) && page.follows(3, 9) && !page.follows(2, 9));
        e.expire("a", "browser");
        assert_eq!(e.pull(&p, &c, 0, 9).unwrap().start, 5);
        assert!(e.holds("b", "browser") && e.holds("a", "keyboard"));
    }
}
