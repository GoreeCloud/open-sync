//! Experimental, bounded in-memory sync semantics; synthetic fixtures only.
//! No authentication, encryption, durable storage, network API or production guarantee.
use std::collections::{BTreeMap, BTreeSet};

pub mod auth;
pub mod gateway;

pub const MAX_BATCH: usize = 32;
pub const MAX_PAYLOAD: usize = 64 * 1024;
pub const MAX_PAGE: usize = 100;
pub const MAX_COLLECTION_EVENTS: usize = 2048;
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
    revisions: BTreeMap<String, u64>,
    receipts: BTreeMap<(String, String), (Mutation, Receipt)>,
    events: Vec<Event>,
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
            let current = stage.revisions.get(&m.record).copied().unwrap_or(0);
            if current != m.base_revision {
                return Err(Error::Conflict {
                    mutation_id: m.id.clone(),
                    record: m.record.clone(),
                    current_revision: current,
                    committed_revision: self
                        .scopes
                        .get(&scope)
                        .and_then(|state| state.revisions.get(&m.record))
                        .copied()
                        .unwrap_or(0),
                });
            }
            if stage.events.len() >= MAX_COLLECTION_EVENTS {
                return Err(Error::Capacity);
            }
            let revision = current.checked_add(1).ok_or(Error::Capacity)?;
            let cursor = (stage.events.len() as u64)
                .checked_add(1)
                .ok_or(Error::Capacity)?;
            stage.events.push(Event {
                cursor,
                record: m.record.clone(),
                revision,
                schema_version: m.schema_version,
                operation: m.operation.clone(),
            });
            stage.revisions.insert(m.record.clone(), revision);
            let receipt = Receipt { cursor, revision };
            stage.receipts.insert(key, (m.clone(), receipt.clone()));
            result.push(receipt);
        }
        self.scopes.insert(scope, stage);
        Ok(result)
    }
    /// Cursors are positions within one authenticated scope. Clients must persist scope
    /// with cursor; production protocol must bind cursor tokens to scope and history epoch.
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
        let events: &[Event] = self
            .scopes
            .get(&scope)
            .map(|s| s.events.as_slice())
            .unwrap_or(&[]);
        let start = usize::try_from(after).map_err(|_| Error::InvalidCursor)?;
        if start > events.len() {
            return Err(Error::InvalidCursor);
        }
        let end = start.saturating_add(limit).min(events.len());
        Ok(Page {
            events: events[start..end].to_vec(),
            next_cursor: end as u64,
            has_more: end < events.len(),
        })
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
        e.push(&p, &c, &[put("one", "r", 0, 1), put("two", "r", 1, 2)])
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
}
