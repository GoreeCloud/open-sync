//! Synthetic storage and recovery gateway. No network authentication or signed tokens.
//! The recovery epoch and current grant snapshot must come from an independent,
//! trusted authority in a future production implementation.
use crate::{Collection, Engine, Error, Mutation, Page, Principal, Receipt, MAX_BATCH, MAX_PAGE};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PRINCIPALS: usize = 128;

/// An adapter must preserve atomic mutations and receipt semantics.
/// Implementations receive only the current, gateway-validated principal.
/// This is an internal contract, not a production database driver.
pub trait StorageBackend {
    /// Confirm that storage belongs to this instance, refusing with
    /// [`Error::Denied`] otherwise, and that it is open at exactly this
    /// recovery epoch. Use that epoch for every later call. Storage that already moved on must refuse, here
    /// and on each push and pull, with [`Error::StaleEpoch`].
    fn bind_epoch(&mut self, instance: &str, epoch: u64) -> Result<(), Error>;
    fn push(
        &mut self,
        principal: &Principal,
        collection: &Collection,
        batch: &[Mutation],
    ) -> Result<Vec<Receipt>, Error>;
    fn pull(
        &mut self,
        principal: &Principal,
        collection: &Collection,
        after: u64,
        limit: usize,
    ) -> Result<Page, Error>;
    /// Delete everything the principal's account keeps for one application, in
    /// every collection and for every device, in one step. Positions are not
    /// reused, and the next pull from zero reports the new [`Page::start`].
    /// Repeating it must be harmless.
    fn forget(&mut self, principal: &Principal, app: &str) -> Result<(), Error>;
    /// Whether an account still keeps anything for one application.
    fn holds(&mut self, account: &str, app: &str) -> Result<bool, Error>;
    /// Like [`Self::forget`], decided by the service and not by a device.
    fn expire(&mut self, account: &str, app: &str) -> Result<(), Error>;
}
impl StorageBackend for Engine {
    /// The gateway owns this memory exclusively, so only ordering can be wrong.
    fn bind_epoch(&mut self, instance: &str, epoch: u64) -> Result<(), Error> {
        if self.instance.as_deref().is_some_and(|i| i != instance) {
            return Err(Error::Denied);
        }
        if epoch < self.epoch {
            return Err(Error::StaleEpoch);
        }
        self.instance = Some(instance.into());
        self.epoch = epoch;
        Ok(())
    }
    fn push(
        &mut self,
        p: &Principal,
        c: &Collection,
        b: &[Mutation],
    ) -> Result<Vec<Receipt>, Error> {
        Engine::push(self, p, c, b)
    }
    fn pull(&mut self, p: &Principal, c: &Collection, a: u64, l: usize) -> Result<Page, Error> {
        Engine::pull(self, p, c, a, l)
    }
    fn forget(&mut self, p: &Principal, app: &str) -> Result<(), Error> {
        Engine::forget(self, p, app)
    }
    fn holds(&mut self, account: &str, app: &str) -> Result<bool, Error> {
        Ok(Engine::holds(self, account, app))
    }
    fn expire(&mut self, account: &str, app: &str) -> Result<(), Error> {
        Engine::expire(self, account, app);
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum GatewayError {
    InvalidInstance,
    Closed,
    AlreadyOpen,
    StaleEpoch,
    InvalidGrants,
    Denied,
    InvalidCursor,
    BootstrapRequired,
    StaleBatch,
    Backend(Error),
}

/// Local test capability only. Private fields prevent accidental construction in
/// other modules; they do not provide cryptographic protection.
#[derive(Clone)]
pub struct Session {
    instance: String,
    account: String,
    device: String,
    epoch: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cursor {
    instance: String,
    account: String,
    device: String,
    collection: Collection,
    epoch: u64,
    position: u64,
    generation: u64,
}

/// The part of a cursor that a client keeps between calls. It carries no scope
/// and grants nothing: it is only ever applied to the caller's own device and
/// collection, where the epoch and generation must still match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Position {
    pub epoch: u64,
    pub generation: u64,
    pub position: u64,
}
impl Cursor {
    pub(crate) fn position(&self) -> Position {
        Position {
            epoch: self.epoch,
            generation: self.generation,
            position: self.position,
        }
    }
    pub(crate) fn resume(s: &Session, c: &Collection, at: &Position) -> Self {
        Self {
            instance: s.instance.clone(),
            account: s.account.clone(),
            device: s.device.clone(),
            collection: c.clone(),
            epoch: at.epoch,
            position: at.position,
            generation: at.generation,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct ScopedPage {
    pub page: Page,
    pub next: Cursor,
}

/// A queued mutation batch retains the epoch and scope from when it was created.
#[derive(Clone)]
pub struct QueuedBatch {
    instance: String,
    epoch: u64,
    account: String,
    device: String,
    collection: Collection,
    mutations: Vec<Mutation>,
}
impl QueuedBatch {
    pub fn synthetic(
        session: &Session,
        collection: &Collection,
        mutations: Vec<Mutation>,
    ) -> Result<Self, GatewayError> {
        Self::for_epoch(session, session.epoch, collection, mutations)
    }
    /// The epoch comes from the client's own queue and is checked on push.
    pub(crate) fn for_epoch(
        session: &Session,
        epoch: u64,
        collection: &Collection,
        mutations: Vec<Mutation>,
    ) -> Result<Self, GatewayError> {
        if mutations.is_empty()
            || mutations.len() > MAX_BATCH
            || mutations.iter().any(|m| !m.valid())
        {
            return Err(GatewayError::Backend(Error::Invalid));
        }
        Ok(Self {
            instance: session.instance.clone(),
            epoch,
            account: session.account.clone(),
            device: session.device.clone(),
            collection: collection.clone(),
            mutations,
        })
    }
}

impl Session {
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
}

type BootstrapKey = (String, String, Collection);
#[derive(Clone, Copy)]
enum Bootstrap {
    Reading {
        position: u64,
        complete: bool,
        generation: u64,
    },
    Ready {
        generation: u64,
    },
}

/// Starts closed, even if the provided storage was restored from an open backup.
/// The floor is supplied by an independent authority, not restored storage.
pub struct Gateway<B: StorageBackend> {
    backend: B,
    instance: String,
    floor: u64,
    active: bool,
    grants: BTreeMap<(String, String), Principal>,
    bootstrap: BTreeMap<BootstrapKey, Bootstrap>,
    generation: u64,
    /// Devices revoked since the current epoch was opened.
    revoked: BTreeSet<(String, String)>,
}

impl<B: StorageBackend> Gateway<B> {
    /// The trusted supervisor must supply a stable, independently provisioned
    /// instance identifier and a backend exclusively bound to that instance.
    pub fn new(backend: B, instance: &str, minimum_epoch: u64) -> Result<Self, GatewayError> {
        if !crate::valid_id(instance) || instance == "." || instance == ".." {
            return Err(GatewayError::InvalidInstance);
        }
        Ok(Self {
            backend,
            instance: instance.into(),
            floor: minimum_epoch,
            active: false,
            grants: BTreeMap::new(),
            bootstrap: BTreeMap::new(),
            generation: 0,
            revoked: BTreeSet::new(),
        })
    }

    /// False before the first reconciliation, during a recovery, and for good
    /// once storage reports that a newer epoch owns it.
    pub fn is_open(&self) -> bool {
        self.active
    }

    /// Close first and discard old grants. Only a strictly newer epoch may reopen.
    pub fn begin_recovery(&mut self) {
        self.active = false;
        self.grants.clear();
        self.bootstrap.clear();
    }

    /// Synthetic supervisor API. Snapshot completeness, authority authenticity and
    /// epoch durability are external prerequisites and NOT supplied by this model.
    /// An empty snapshot is valid and denies every device.
    pub fn reconcile(
        &mut self,
        epoch: u64,
        principals: Vec<Principal>,
    ) -> Result<(), GatewayError> {
        if self.active {
            return Err(GatewayError::AlreadyOpen);
        }
        if epoch <= self.floor {
            return Err(GatewayError::StaleEpoch);
        }
        if principals.len() > MAX_PRINCIPALS {
            return Err(GatewayError::InvalidGrants);
        }
        let mut grants = BTreeMap::new();
        for p in principals {
            let key = (p.account_id().to_owned(), p.device_id().to_owned());
            if grants.insert(key, p).is_some() {
                return Err(GatewayError::InvalidGrants);
            }
        }
        // Stay closed unless storage itself is open at this exact epoch.
        self.backend
            .bind_epoch(&self.instance, epoch)
            .map_err(GatewayError::Backend)?;
        self.grants = grants;
        self.revoked.clear();
        self.floor = epoch;
        self.active = true;
        Ok(())
    }

    /// Synthetic enrollment/session issuance, NOT authentication. The real service
    /// must establish identity and consent independently before calling this.
    pub fn synthetic_session(&self, account: &str, device: &str) -> Result<Session, GatewayError> {
        if !self.active {
            return Err(GatewayError::Closed);
        }
        if !self
            .grants
            .contains_key(&(account.to_owned(), device.to_owned()))
        {
            return Err(GatewayError::Denied);
        }
        Ok(Session {
            instance: self.instance.clone(),
            account: account.into(),
            device: device.into(),
            epoch: self.floor,
        })
    }

    /// Trusted supervisor call: add one newly approved device without a recovery.
    /// It must bootstrap like any other. A device revoked in this epoch stays
    /// out until a newer complete snapshot is reconciled.
    pub fn admit(&mut self, principal: Principal) -> Result<(), GatewayError> {
        if !self.active {
            return Err(GatewayError::Closed);
        }
        let key = (
            principal.account_id().to_owned(),
            principal.device_id().to_owned(),
        );
        if self.revoked.contains(&key) {
            return Err(GatewayError::Denied);
        }
        if self.grants.contains_key(&key) || self.grants.len() >= MAX_PRINCIPALS {
            return Err(GatewayError::InvalidGrants);
        }
        self.grants.insert(key, principal);
        Ok(())
    }

    /// Trusted local supervisor revocation; existing sessions are checked on every operation.
    /// Regrant requires closing and reconciling a strictly newer complete snapshot.
    pub fn revoke(&mut self, account: &str, device: &str) -> Result<(), GatewayError> {
        if !self.active {
            return Err(GatewayError::Closed);
        }
        let key = (account.to_owned(), device.to_owned());
        self.grants.remove(&key);
        self.revoked.insert(key);
        self.bootstrap
            .retain(|(a, d, _), _| a != account || d != device);
        Ok(())
    }

    fn current(&self, s: &Session) -> Result<&Principal, GatewayError> {
        if !self.active {
            return Err(GatewayError::Closed);
        }
        if s.instance != self.instance {
            return Err(GatewayError::Denied);
        }
        if s.epoch != self.floor {
            return Err(GatewayError::StaleEpoch);
        }
        self.grants
            .get(&(s.account.clone(), s.device.clone()))
            .ok_or(GatewayError::Denied)
    }

    pub(crate) fn authorize(&self, s: &Session, c: &Collection) -> Result<Principal, GatewayError> {
        let p = self.current(s)?;
        if !p.allows(c) {
            return Err(GatewayError::Denied);
        }
        // Pass a collection-specific principal rather than the caller's original snapshot.
        Principal::synthetic(p.account_id(), p.device_id(), vec![c.clone()])
            .map_err(GatewayError::Backend)
    }

    /// Storage that refuses this epoch belongs to a newer gateway for good.
    fn backend_error(&mut self, e: Error) -> GatewayError {
        if e == Error::StaleEpoch {
            self.begin_recovery();
        }
        GatewayError::Backend(e)
    }

    fn key(s: &Session, c: &Collection) -> BootstrapKey {
        (s.account.clone(), s.device.clone(), c.clone())
    }

    /// Revoke readiness and restart zero-origin bootstrap for this scope.
    pub fn begin_bootstrap(&mut self, s: &Session, c: &Collection) -> Result<(), GatewayError> {
        self.authorize(s, c)?;
        self.bootstrap.remove(&Self::key(s, c));
        Ok(())
    }

    /// Acknowledge a complete sequential pull. This is a client assertion,
    /// not cryptographic evidence that local state was applied.
    pub fn acknowledge_bootstrap(
        &mut self,
        s: &Session,
        c: &Collection,
        cursor: &Cursor,
    ) -> Result<(), GatewayError> {
        self.authorize(s, c)?;
        if cursor.instance != self.instance {
            return Err(GatewayError::InvalidCursor);
        }
        if cursor.epoch != self.floor {
            return Err(GatewayError::StaleEpoch);
        }
        if cursor.account != s.account || cursor.device != s.device || &cursor.collection != c {
            return Err(GatewayError::InvalidCursor);
        }
        let key = Self::key(s, c);
        match self.bootstrap.get(&key) {
            Some(Bootstrap::Reading {
                position,
                complete: true,
                generation,
            }) if *position == cursor.position && *generation == cursor.generation => {
                self.bootstrap.insert(
                    key,
                    Bootstrap::Ready {
                        generation: cursor.generation,
                    },
                );
                Ok(())
            }
            _ => Err(GatewayError::BootstrapRequired),
        }
    }

    pub fn push(
        &mut self,
        s: &Session,
        c: &Collection,
        batch: &QueuedBatch,
    ) -> Result<Vec<Receipt>, GatewayError> {
        let p = self.authorize(s, c)?;
        if batch.instance != self.instance {
            return Err(GatewayError::Denied);
        }
        if batch.epoch != self.floor {
            return Err(GatewayError::StaleBatch);
        }
        if batch.account != s.account || batch.device != s.device || &batch.collection != c {
            return Err(GatewayError::Denied);
        }
        if !matches!(
            self.bootstrap.get(&Self::key(s, c)),
            Some(Bootstrap::Ready { .. })
        ) {
            return Err(GatewayError::BootstrapRequired);
        }
        self.backend
            .push(&p, c, &batch.mutations)
            .map_err(|e| self.backend_error(e))
    }

    /// Delete everything the session's account keeps for one application. Every
    /// device, this one included, must then catch up from zero before it can
    /// read or write there again, and so learns of it before it could send
    /// anything.
    pub fn forget(&mut self, s: &Session, app: &str) -> Result<(), GatewayError> {
        let p = self.current(s)?.clone();
        if !p.uses(app) {
            return Err(GatewayError::Denied);
        }
        self.start_over(&s.account, app);
        self.backend
            .forget(&p, app)
            .map_err(|e| self.backend_error(e))
    }
    /// Every device has to catch up from zero. Called before a deletion: the
    /// data may be gone even if its answer is lost.
    fn start_over(&mut self, account: &str, app: &str) {
        self.bootstrap
            .retain(|(a, _, c), _| a != account || c.app != app);
    }

    /// Trusted service calls: whether an account still keeps anything for one
    /// application, and deleting it because its owner withdrew consent.
    pub fn holds(&mut self, account: &str, app: &str) -> Result<bool, GatewayError> {
        if !self.active {
            return Err(GatewayError::Closed);
        }
        self.backend
            .holds(account, app)
            .map_err(|e| self.backend_error(e))
    }
    pub fn expire(&mut self, account: &str, app: &str) -> Result<(), GatewayError> {
        if !self.active {
            return Err(GatewayError::Closed);
        }
        self.start_over(account, app);
        self.backend
            .expire(account, app)
            .map_err(|e| self.backend_error(e))
    }

    pub fn pull(
        &mut self,
        s: &Session,
        c: &Collection,
        cursor: Option<&Cursor>,
        limit: usize,
    ) -> Result<ScopedPage, GatewayError> {
        let p = self.authorize(s, c)?;
        if limit == 0 || limit > MAX_PAGE {
            return Err(GatewayError::Backend(Error::Invalid));
        }
        let after = match cursor {
            None => 0,
            Some(cur) if cur.instance != self.instance => return Err(GatewayError::InvalidCursor),
            Some(cur) if cur.epoch != self.floor => return Err(GatewayError::StaleEpoch),
            Some(cur)
                if cur.account != s.account || cur.device != s.device || &cur.collection != c =>
            {
                return Err(GatewayError::InvalidCursor)
            }
            Some(cur) => cur.position,
        };
        let key = Self::key(s, c);
        // While bootstrapping, only the exact sequential continuation may advance.
        // A new zero-origin pull restarts an incomplete bootstrap.
        let current = self.bootstrap.get(&key).copied();
        let ready = matches!(current, Some(Bootstrap::Ready { .. }));
        let generation = match (current, cursor) {
            (Some(Bootstrap::Ready { generation }), None) => generation,
            (Some(Bootstrap::Ready { generation }), Some(cur)) if generation == cur.generation => {
                generation
            }
            (
                Some(Bootstrap::Reading {
                    position,
                    generation,
                    ..
                }),
                Some(cur),
            ) if position == after && generation == cur.generation => generation,
            (_, None) => self
                .generation
                .checked_add(1)
                .ok_or(GatewayError::InvalidCursor)?,
            _ => return Err(GatewayError::InvalidCursor),
        };
        let page = self
            .backend
            .pull(&p, c, after, limit)
            .map_err(|e| self.backend_error(e))?;
        // A faulty backend must not manufacture readiness or go back. Positions may
        // skip replaced versions, so only the client, which holds every record, can
        // prove that nothing current was left out.
        if !page.follows(after, limit) {
            return Err(GatewayError::InvalidCursor);
        }
        if !ready {
            self.generation = self.generation.max(generation);
            self.bootstrap.insert(
                key,
                Bootstrap::Reading {
                    position: page.next_cursor,
                    complete: !page.has_more,
                    generation,
                },
            );
        }
        let next = Cursor {
            instance: self.instance.clone(),
            account: s.account.clone(),
            device: s.device.clone(),
            collection: c.clone(),
            epoch: self.floor,
            position: page.next_cursor,
            generation,
        };
        Ok(ScopedPage { page, next })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Operation;

    fn c(app: &str) -> Collection {
        Collection {
            app: app.into(),
            profile: "default".into(),
            name: "settings".into(),
        }
    }
    fn p(a: &str, d: &str, cols: Vec<Collection>) -> Principal {
        Principal::synthetic(a, d, cols).unwrap()
    }
    fn m() -> Mutation {
        Mutation {
            id: "one".into(),
            record: "r".into(),
            base_revision: 0,
            schema_version: 1,
            operation: Operation::Put(vec![1]),
        }
    }

    #[test]
    fn recovered_backend_starts_closed_and_rejects_revoked_device() {
        let c = c("browser");
        let old = p("a", "old", vec![c.clone()]);
        let mut store = Engine::default();
        store.push(&old, &c, &[m()]).unwrap();
        let mut g = Gateway::new(store, "fixture-instance", 9).unwrap();
        assert!(matches!(
            g.synthetic_session("a", "old"),
            Err(GatewayError::Closed)
        ));
        assert_eq!(g.reconcile(9, vec![old]), Err(GatewayError::StaleEpoch));
        g.reconcile(10, vec![p("a", "new", vec![c.clone()])])
            .unwrap();
        assert!(matches!(
            g.synthetic_session("a", "old"),
            Err(GatewayError::Denied)
        ));
        let s = g.synthetic_session("a", "new").unwrap();
        assert_eq!(g.pull(&s, &c, None, 10).unwrap().page.events.len(), 1);
    }

    #[test]
    fn sessions_and_cursors_invalidated_on_recovery() {
        let c = c("browser");
        let principal = p("a", "d", vec![c.clone()]);
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![principal.clone()]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let initial = g.pull(&s, &c, None, 10).unwrap();
        g.acknowledge_bootstrap(&s, &c, &initial.next).unwrap();
        let batch = QueuedBatch::synthetic(&s, &c, vec![m()]).unwrap();
        g.push(&s, &c, &batch).unwrap();
        let page = g.pull(&s, &c, None, 10).unwrap();
        g.begin_recovery();
        assert_eq!(g.push(&s, &c, &batch), Err(GatewayError::Closed));
        assert_eq!(
            g.reconcile(1, vec![principal.clone()]),
            Err(GatewayError::StaleEpoch)
        );
        g.reconcile(2, vec![principal]).unwrap();
        assert_eq!(g.push(&s, &c, &batch), Err(GatewayError::StaleEpoch));
        let fresh = g.synthetic_session("a", "d").unwrap();
        assert_eq!(
            g.pull(&fresh, &c, Some(&page.next), 10),
            Err(GatewayError::StaleEpoch)
        );
        assert_eq!(g.pull(&fresh, &c, None, 10).unwrap().page.events.len(), 1);
    }

    #[test]
    fn cursor_cannot_cross_account_device_or_collection() {
        let c1 = c("browser");
        let c2 = c("keyboard");
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        g.reconcile(
            1,
            vec![
                p("a", "d", vec![c1.clone(), c2.clone()]),
                p("a", "e", vec![c1.clone()]),
                p("b", "d", vec![c1.clone()]),
            ],
        )
        .unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let e = g.synthetic_session("a", "e").unwrap();
        let b = g.synthetic_session("b", "d").unwrap();
        let page = g.pull(&s, &c1, None, 1).unwrap();
        assert_eq!(
            g.pull(&s, &c2, Some(&page.next), 1),
            Err(GatewayError::InvalidCursor)
        );
        assert_eq!(
            g.pull(&e, &c1, Some(&page.next), 1),
            Err(GatewayError::InvalidCursor)
        );
        assert_eq!(
            g.pull(&b, &c1, Some(&page.next), 1),
            Err(GatewayError::InvalidCursor)
        );
        assert!(g.pull(&s, &c1, Some(&page.next), 1).is_ok());
    }

    #[test]
    fn revocation_denies_existing_session_and_stale_grant_replay() {
        let c = c("browser");
        let principal = p("a", "d", vec![c.clone()]);
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        g.reconcile(5, vec![principal.clone()]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let batch = QueuedBatch::synthetic(&s, &c, vec![m()]).unwrap();
        g.revoke("a", "d").unwrap();
        assert_eq!(g.push(&s, &c, &batch), Err(GatewayError::Denied));
        assert_eq!(g.pull(&s, &c, None, 1), Err(GatewayError::Denied));
        assert_eq!(
            g.reconcile(6, vec![principal.clone()]),
            Err(GatewayError::AlreadyOpen)
        );
        g.begin_recovery();
        assert_eq!(
            g.reconcile(5, vec![principal]),
            Err(GatewayError::StaleEpoch)
        );
        g.reconcile(6, vec![]).unwrap();
        assert!(matches!(
            g.synthetic_session("a", "d"),
            Err(GatewayError::Denied)
        ));
    }

    #[test]
    fn duplicate_snapshot_leaves_gateway_closed() {
        let c = c("browser");
        let principal = p("a", "d", vec![c]);
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 2).unwrap();
        assert_eq!(
            g.reconcile(3, vec![principal.clone(), principal]),
            Err(GatewayError::InvalidGrants)
        );
        assert!(matches!(
            g.synthetic_session("a", "d"),
            Err(GatewayError::Closed)
        ));
        assert!(g.reconcile(3, vec![]).is_ok());
    }

    #[derive(Default)]
    struct Spy {
        calls: usize,
        bound: Vec<u64>,
        fail: Option<Error>,
    }
    impl StorageBackend for Spy {
        fn bind_epoch(&mut self, _: &str, epoch: u64) -> Result<(), Error> {
            self.bound.push(epoch);
            self.fail.clone().map_or(Ok(()), Err)
        }
        fn push(
            &mut self,
            _: &Principal,
            _: &Collection,
            _: &[Mutation],
        ) -> Result<Vec<Receipt>, Error> {
            self.calls += 1;
            Err(self.fail.clone().unwrap_or(Error::Capacity))
        }
        fn pull(&mut self, _: &Principal, _: &Collection, _: u64, _: usize) -> Result<Page, Error> {
            self.calls += 1;
            Err(self.fail.clone().unwrap_or(Error::Capacity))
        }
        fn forget(&mut self, _: &Principal, _: &str) -> Result<(), Error> {
            self.calls += 1;
            self.fail.clone().map_or(Ok(()), Err)
        }
        fn holds(&mut self, _: &str, _: &str) -> Result<bool, Error> {
            self.calls += 1;
            self.fail.clone().map_or(Ok(true), Err)
        }
        fn expire(&mut self, _: &str, _: &str) -> Result<(), Error> {
            self.calls += 1;
            self.fail.clone().map_or(Ok(()), Err)
        }
    }

    #[test]
    fn storage_must_confirm_the_epoch_before_the_gateway_opens() {
        let principal = p("a", "d", vec![c("browser")]);
        let mut g = Gateway::new(Spy::default(), "fixture-instance", 1).unwrap();
        // A locally invalid recovery must not reach storage at all.
        assert_eq!(g.reconcile(1, vec![]), Err(GatewayError::StaleEpoch));
        assert!(g.backend.bound.is_empty());
        for e in [Error::StaleEpoch, Error::BackendUncertain] {
            g.backend.fail = Some(e.clone());
            assert_eq!(
                g.reconcile(2, vec![principal.clone()]),
                Err(GatewayError::Backend(e))
            );
            assert!(matches!(
                g.synthetic_session("a", "d"),
                Err(GatewayError::Closed)
            ));
        }
        // An unresolved attempt did not consume the epoch.
        g.backend.fail = None;
        g.reconcile(2, vec![principal]).unwrap();
        assert_eq!(g.backend.bound, [2, 2, 2]);
    }

    #[test]
    fn superseded_gateway_closes_itself_but_other_errors_do_not() {
        let c = c("browser");
        let mut g = Gateway::new(Spy::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![p("a", "d", vec![c.clone()])]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        assert_eq!(
            g.pull(&s, &c, None, 1),
            Err(GatewayError::Backend(Error::Capacity))
        );
        g.backend.fail = Some(Error::StaleEpoch);
        assert_eq!(
            g.pull(&s, &c, None, 1),
            Err(GatewayError::Backend(Error::StaleEpoch))
        );
        g.backend.fail = None;
        assert_eq!(g.pull(&s, &c, None, 1), Err(GatewayError::Closed));
        assert_eq!(g.backend.calls, 2);
    }

    #[test]
    fn in_memory_storage_keeps_its_instance_and_never_goes_back() {
        let mut engine = Engine::default();
        StorageBackend::bind_epoch(&mut engine, "a", 3).unwrap();
        StorageBackend::bind_epoch(&mut engine, "a", 3).unwrap();
        assert_eq!(
            StorageBackend::bind_epoch(&mut engine, "a", 2),
            Err(Error::StaleEpoch)
        );
        assert_eq!(
            StorageBackend::bind_epoch(&mut engine, "b", 4),
            Err(Error::Denied)
        );
    }

    #[test]
    fn authorization_and_validation_precede_backend_and_errors_propagate() {
        let c1 = c("browser");
        let c2 = c("keyboard");
        let mut g = Gateway::new(Spy::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![p("a", "d", vec![c1.clone()])]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let batch = QueuedBatch::synthetic(&s, &c1, vec![m()]).unwrap();
        assert_eq!(g.push(&s, &c2, &batch), Err(GatewayError::Denied));
        assert_eq!(
            QueuedBatch::synthetic(&s, &c1, vec![]).map(|_| Vec::<Receipt>::new()),
            Err(GatewayError::Backend(Error::Invalid))
        );
        assert_eq!(
            g.pull(&s, &c1, None, 0),
            Err(GatewayError::Backend(Error::Invalid))
        );
        assert_eq!(g.backend.calls, 0);
        assert_eq!(
            g.push(&s, &c1, &batch),
            Err(GatewayError::BootstrapRequired)
        );
        assert_eq!(
            g.pull(&s, &c1, None, 1),
            Err(GatewayError::Backend(Error::Capacity))
        );
        assert_eq!(g.backend.calls, 1);
        g.begin_recovery();
        assert_eq!(g.pull(&s, &c1, None, 1), Err(GatewayError::Closed));
        assert_eq!(g.backend.calls, 1);
    }

    #[test]
    fn sequential_bootstrap_and_acknowledgment_gate_writes() {
        let c = c("browser");
        let principal = p("a", "d", vec![c.clone()]);
        let mut engine = Engine::default();
        let mut second = m();
        second.id = "two".into();
        second.record = "other".into();
        engine.push(&principal, &c, &[m(), second]).unwrap();
        let mut g = Gateway::new(engine, "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![principal]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let mut fresh = m();
        fresh.id = "three".into();
        fresh.base_revision = 1;
        let batch = QueuedBatch::synthetic(&s, &c, vec![fresh]).unwrap();
        assert_eq!(g.push(&s, &c, &batch), Err(GatewayError::BootstrapRequired));
        let first = g.pull(&s, &c, None, 1).unwrap();
        assert!(first.page.has_more);
        assert_eq!(
            g.acknowledge_bootstrap(&s, &c, &first.next),
            Err(GatewayError::BootstrapRequired)
        );
        let last = g.pull(&s, &c, Some(&first.next), 1).unwrap();
        assert!(!last.page.has_more);
        assert_eq!(g.push(&s, &c, &batch), Err(GatewayError::BootstrapRequired));
        assert_eq!(
            g.acknowledge_bootstrap(&s, &c, &first.next),
            Err(GatewayError::BootstrapRequired)
        );
        g.acknowledge_bootstrap(&s, &c, &last.next).unwrap();
        assert_eq!(g.push(&s, &c, &batch).unwrap()[0].cursor, 3);
    }

    #[test]
    fn stale_queue_rejected_even_after_fresh_bootstrap() {
        let c = c("browser");
        let principal = p("a", "d", vec![c.clone()]);
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![principal.clone()]).unwrap();
        let old = g.synthetic_session("a", "d").unwrap();
        let queued = QueuedBatch::synthetic(&old, &c, vec![m()]).unwrap();
        g.begin_recovery();
        g.reconcile(2, vec![principal]).unwrap();
        let fresh = g.synthetic_session("a", "d").unwrap();
        let page = g.pull(&fresh, &c, None, 1).unwrap();
        g.acknowledge_bootstrap(&fresh, &c, &page.next).unwrap();
        assert_eq!(g.push(&fresh, &c, &queued), Err(GatewayError::StaleBatch));
        let new = QueuedBatch::synthetic(&fresh, &c, vec![m()]).unwrap();
        assert!(g.push(&fresh, &c, &new).is_ok());
    }

    #[test]
    fn bootstrap_is_scope_specific_and_revocation_clears_it() {
        let a = c("browser");
        let b = c("keyboard");
        let principal = p("a", "d", vec![a.clone(), b.clone()]);
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![principal]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let page = g.pull(&s, &a, None, 1).unwrap();
        g.acknowledge_bootstrap(&s, &a, &page.next).unwrap();
        let batch = QueuedBatch::synthetic(&s, &b, vec![m()]).unwrap();
        assert_eq!(g.push(&s, &b, &batch), Err(GatewayError::BootstrapRequired));
        assert_eq!(
            g.acknowledge_bootstrap(&s, &b, &page.next),
            Err(GatewayError::InvalidCursor)
        );
        g.revoke("a", "d").unwrap();
        assert!(g.bootstrap.is_empty());
    }

    #[test]
    fn restarted_bootstrap_refuses_same_position_old_cursor() {
        let c = c("browser");
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![p("a", "d", vec![c.clone()])]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let old = g.pull(&s, &c, None, 1).unwrap();
        g.begin_bootstrap(&s, &c).unwrap();
        let fresh = g.pull(&s, &c, None, 1).unwrap();
        assert_eq!(old.next.position, fresh.next.position);
        assert_eq!(
            g.acknowledge_bootstrap(&s, &c, &old.next),
            Err(GatewayError::BootstrapRequired)
        );
        assert_eq!(
            g.pull(&s, &c, Some(&old.next), 1),
            Err(GatewayError::InvalidCursor)
        );
        g.acknowledge_bootstrap(&s, &c, &fresh.next).unwrap();
        assert_eq!(
            g.pull(&s, &c, Some(&old.next), 1),
            Err(GatewayError::InvalidCursor)
        );
        assert!(g.pull(&s, &c, Some(&fresh.next), 1).is_ok());
    }

    #[test]
    fn out_of_sequence_cursor_is_rejected() {
        let c = c("browser");
        let principal = p("a", "d", vec![c.clone()]);
        let mut store = Engine::default();
        let mut second = m();
        second.id = "two".into();
        second.record = "other".into();
        store.push(&principal, &c, &[m(), second]).unwrap();
        let mut g = Gateway::new(store, "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![principal]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let first = g.pull(&s, &c, None, 1).unwrap();
        let last = g.pull(&s, &c, Some(&first.next), 1).unwrap();
        g.pull(&s, &c, None, 1).unwrap();
        assert_eq!(
            g.pull(&s, &c, Some(&last.next), 1),
            Err(GatewayError::InvalidCursor)
        );
    }

    #[test]
    fn foreign_instance_sessions_cursors_and_batches_are_denied() {
        let collection = c("browser");
        let principal = p("account", "device", vec![collection.clone()]);
        let mut a = Gateway::new(Engine::default(), "fixture-a", 0).unwrap();
        let mut b = Gateway::new(Engine::default(), "fixture-b", 0).unwrap();
        a.reconcile(1, vec![principal.clone()]).unwrap();
        b.reconcile(1, vec![principal]).unwrap();
        let sa = a.synthetic_session("account", "device").unwrap();
        let sb = b.synthetic_session("account", "device").unwrap();
        let pa = a.pull(&sa, &collection, None, 10).unwrap();
        let pb = b.pull(&sb, &collection, None, 10).unwrap();
        assert_eq!(
            b.pull(&sa, &collection, None, 10),
            Err(GatewayError::Denied)
        );
        assert_eq!(
            b.pull(&sb, &collection, Some(&pa.next), 10),
            Err(GatewayError::InvalidCursor)
        );
        assert_eq!(
            b.acknowledge_bootstrap(&sb, &collection, &pa.next),
            Err(GatewayError::InvalidCursor)
        );
        a.acknowledge_bootstrap(&sa, &collection, &pa.next).unwrap();
        b.acknowledge_bootstrap(&sb, &collection, &pb.next).unwrap();
        let batch = QueuedBatch::synthetic(&sa, &collection, vec![m()]).unwrap();
        assert_eq!(b.push(&sb, &collection, &batch), Err(GatewayError::Denied));
        assert!(a.push(&sa, &collection, &batch).is_ok());
        assert!(b
            .pull(&sb, &collection, Some(&pb.next), 10)
            .unwrap()
            .page
            .events
            .is_empty());
        assert!(matches!(
            Gateway::new(Engine::default(), "", 0),
            Err(GatewayError::InvalidInstance)
        ));
    }

    /// Storage that answers every pull with one prepared page.
    struct Scripted(crate::Page);
    impl StorageBackend for Scripted {
        fn bind_epoch(&mut self, _: &str, _: u64) -> Result<(), Error> {
            Ok(())
        }
        fn push(
            &mut self,
            _: &Principal,
            _: &Collection,
            _: &[Mutation],
        ) -> Result<Vec<Receipt>, Error> {
            Err(Error::BackendUncertain)
        }
        fn pull(
            &mut self,
            _: &Principal,
            _: &Collection,
            _: u64,
            _: usize,
        ) -> Result<crate::Page, Error> {
            Ok(self.0.clone())
        }
        fn forget(&mut self, _: &Principal, _: &str) -> Result<(), Error> {
            Err(Error::BackendUncertain)
        }
        fn holds(&mut self, _: &str, _: &str) -> Result<bool, Error> {
            Err(Error::BackendUncertain)
        }
        fn expire(&mut self, _: &str, _: &str) -> Result<(), Error> {
            Err(Error::BackendUncertain)
        }
    }

    #[test]
    fn after_a_deletion_every_device_catches_up_before_it_can_send() {
        let (b, k) = (c("browser"), c("keyboard"));
        let both = vec![b.clone(), k.clone()];
        let people = vec![
            p("a", "d1", both.clone()),
            p("a", "d2", both.clone()),
            p("a", "d3", vec![k.clone()]),
            p("x", "d1", both),
        ];
        let mut g = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, people).unwrap();
        let sessions: Vec<_> = [("a", "d1"), ("a", "d2"), ("x", "d1")]
            .map(|(a, d)| g.synthetic_session(a, d).unwrap())
            .into();
        let ready = |g: &mut Gateway<Engine>, s: &Session, c: &Collection| {
            let at = g.pull(s, c, None, 9).unwrap();
            g.acknowledge_bootstrap(s, c, &at.next).unwrap();
            at
        };
        let mut before = Vec::new();
        for s in &sessions {
            for c in [&b, &k] {
                before.push(ready(&mut g, s, c).next);
            }
        }
        let [one, two, other] = &sessions[..] else {
            panic!()
        };
        let work = |s: &Session, c: &Collection| QueuedBatch::synthetic(s, c, vec![m()]).unwrap();
        g.push(one, &b, &work(one, &b)).unwrap();
        g.push(other, &b, &work(other, &b)).unwrap();
        // Half-way through catching up when it happens.
        g.begin_bootstrap(two, &b).unwrap();
        let halfway = g.pull(two, &b, None, 1).unwrap().next;

        let narrow = g.synthetic_session("a", "d3").unwrap();
        assert_eq!(g.forget(&narrow, "browser"), Err(GatewayError::Denied));
        assert!(g.pull(one, &b, Some(&before[0]), 9).is_ok());
        g.forget(one, "browser").unwrap();
        for (s, at) in [(one, &before[0]), (two, &before[2]), (two, &halfway)] {
            assert_eq!(g.pull(s, &b, Some(at), 9), Err(GatewayError::InvalidCursor));
            assert_eq!(
                g.push(s, &b, &work(s, &b)),
                Err(GatewayError::BootstrapRequired)
            );
        }
        // Another application and another person notice nothing.
        assert!(g.push(two, &k, &work(two, &k)).is_ok());
        assert!(g.pull(other, &b, Some(&before[4]), 9).is_ok());
        let found = ready(&mut g, two, &b);
        assert!(found.page.events.is_empty());
        assert_eq!((found.page.start, found.next.position), (2, 2));
        assert_eq!(g.push(two, &b, &work(two, &b)).unwrap()[0].cursor, 3);

        // The service's own deletion has the same effect on every device.
        assert_eq!(g.holds("a", "browser"), Ok(true));
        g.expire("a", "browser").unwrap();
        assert_eq!(g.holds("a", "browser"), Ok(false));
        assert_eq!(
            g.push(two, &b, &work(two, &b)),
            Err(GatewayError::BootstrapRequired)
        );
        assert_eq!(ready(&mut g, two, &b).page.start, 4);
        assert!(g.pull(other, &b, Some(&before[4]), 9).is_ok());
        assert_eq!(g.holds("x", "browser"), Ok(true));

        g.revoke("a", "d1").unwrap();
        assert_eq!(g.forget(one, "browser"), Err(GatewayError::Denied));
        g.begin_recovery();
        assert_eq!(g.forget(two, "browser"), Err(GatewayError::Closed));
        assert_eq!(g.holds("x", "browser"), Err(GatewayError::Closed));
        assert_eq!(g.expire("x", "browser"), Err(GatewayError::Closed));
        g.reconcile(2, vec![p("a", "d2", vec![b])]).unwrap();
        assert_eq!(g.forget(two, "browser"), Err(GatewayError::StaleEpoch));
    }

    #[test]
    fn an_unclear_deletion_still_makes_every_device_catch_up() {
        let c = c("browser");
        let mut g = Gateway::new(Spy::default(), "fixture-instance", 0).unwrap();
        g.reconcile(1, vec![p("a", "d", vec![c.clone()])]).unwrap();
        let s = g.synthetic_session("a", "d").unwrap();
        let key = Gateway::<Spy>::key(&s, &c);
        let ready = Bootstrap::Ready { generation: 1 };
        g.bootstrap.insert(key.clone(), ready);
        g.backend.fail = Some(Error::BackendUncertain);
        let unclear = Err(GatewayError::Backend(Error::BackendUncertain));
        assert_eq!(g.forget(&s, "browser"), unclear);
        assert!(g.bootstrap.is_empty() && g.is_open());
        g.bootstrap.insert(key, ready);
        assert_eq!(g.expire("a", "browser"), unclear);
        assert!(g.bootstrap.is_empty() && g.is_open());
        // A deletion can also be what tells a gateway that it was replaced.
        g.backend.fail = Some(Error::StaleEpoch);
        assert!(g.forget(&s, "browser").is_err());
        assert!(!g.is_open());
    }

    #[test]
    fn storage_that_goes_back_or_jumps_ahead_is_refused() {
        let c = c("browser");
        let event = |cursor| crate::Event {
            cursor,
            record: "r".into(),
            revision: 1,
            schema_version: 1,
            operation: Operation::Delete,
        };
        for (cursors, next_cursor, has_more, fine) in [
            (vec![7, 9], 9, true, true),
            (vec![9, 7], 7, false, false),
            (vec![7, 7], 7, false, false),
            (vec![7], 9, false, false),
            (vec![], 1, false, false),
            (vec![], 0, true, false),
        ] {
            let page = crate::Page {
                events: cursors.into_iter().map(event).collect(),
                next_cursor,
                has_more,
                start: 0,
            };
            let mut g = Gateway::new(Scripted(page), "fixture-instance", 0).unwrap();
            g.reconcile(1, vec![p("a", "d", vec![c.clone()])]).unwrap();
            let s = g.synthetic_session("a", "d").unwrap();
            let answer = g.pull(&s, &c, None, 10);
            assert_eq!(answer.is_ok(), fine, "{answer:?}");
            assert_eq!(g.bootstrap.is_empty(), !fine);
        }
    }
}
