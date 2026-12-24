//! Authenticated front door for a recovery gateway.
//!
//! [`AuthenticatedGateway`] owns the gateway, so no caller can reach storage or
//! the synthetic session API except through a method that authenticates that
//! one call first. Authentication only says who is calling: the gateway's grant
//! snapshot, epoch and bootstrap rules still decide what the caller may do, and
//! nothing in a collection moves unless its owner currently agrees to that.
//! Deleting is the one thing that needs no consent.
use crate::gateway::{
    Cursor, Gateway, GatewayError, Position, QueuedBatch, Session, StorageBackend,
};
use crate::{Collection, Mutation, Page, Principal, Receipt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read,
    Write,
}

/// One authenticated device of one account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Caller {
    pub account: String,
    pub device: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    /// Not a live, acceptable credential for a known device.
    Rejected,
    /// The caller is known but was not allowed to ask for this kind of access.
    InsufficientScope,
    /// The answer could not be checked. Never treat this as acceptance.
    Unavailable,
    /// The person has not agreed that this collection is synchronized.
    NoConsent,
    /// Nobody could say whether the person agrees. Never treat this as consent.
    ConsentUnavailable,
}

/// Decides who is calling and what they agreed to, for one operation at a time.
/// Implementations must check liveness and consent on every call and never log
/// or retain credentials or answers.
pub trait Authenticator {
    type Credentials;
    fn authenticate(
        &mut self,
        credentials: &Self::Credentials,
        access: Access,
    ) -> Result<Caller, AuthError>;
    /// Called after `authenticate` for a collection the device may use, and
    /// before anything in it is read or written.
    fn consent(
        &mut self,
        credentials: &Self::Credentials,
        access: Access,
        collection: &Collection,
    ) -> Result<(), AuthError>;
}

#[derive(Debug, Eq, PartialEq)]
pub enum RequestError {
    Unauthenticated,
    InsufficientScope,
    IdentityUnavailable,
    ConsentRequired,
    ConsentUnavailable,
    Gateway(GatewayError),
}
impl From<AuthError> for RequestError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Rejected => Self::Unauthenticated,
            AuthError::InsufficientScope => Self::InsufficientScope,
            AuthError::Unavailable => Self::IdentityUnavailable,
            AuthError::NoConsent => Self::ConsentRequired,
            AuthError::ConsentUnavailable => Self::ConsentUnavailable,
        }
    }
}
impl From<GatewayError> for RequestError {
    fn from(e: GatewayError) -> Self {
        Self::Gateway(e)
    }
}

/// A page and where the caller's next pull starts.
#[derive(Debug, Eq, PartialEq)]
pub struct CallerPage {
    pub page: Page,
    pub next: Position,
}

pub struct AuthenticatedGateway<B: StorageBackend, A: Authenticator> {
    gateway: Gateway<B>,
    authenticator: A,
}
impl<B: StorageBackend, A: Authenticator> AuthenticatedGateway<B, A> {
    pub fn new(gateway: Gateway<B>, authenticator: A) -> Self {
        Self {
            gateway,
            authenticator,
        }
    }

    // --- Trusted supervisor -------------------------------------------------
    pub fn is_open(&self) -> bool {
        self.gateway.is_open()
    }
    pub fn begin_recovery(&mut self) {
        self.gateway.begin_recovery();
    }
    pub fn reconcile(
        &mut self,
        epoch: u64,
        principals: Vec<Principal>,
    ) -> Result<(), GatewayError> {
        self.gateway.reconcile(epoch, principals)
    }
    pub fn admit(&mut self, principal: Principal) -> Result<(), GatewayError> {
        self.gateway.admit(principal)
    }
    pub fn revoke(&mut self, account: &str, device: &str) -> Result<(), GatewayError> {
        self.gateway.revoke(account, device)
    }
    /// See [`Gateway::holds`].
    pub fn holds(&mut self, account: &str, app: &str) -> Result<bool, GatewayError> {
        self.gateway.holds(account, app)
    }
    /// See [`Gateway::expire`].
    pub fn expire(&mut self, account: &str, app: &str) -> Result<(), GatewayError> {
        self.gateway.expire(account, app)
    }
    /// For replacing enrollments or reading the last refusal reason.
    pub fn authenticator_mut(&mut self) -> &mut A {
        &mut self.authenticator
    }

    // --- Callers ------------------------------------------------------------
    /// The epoch a client must tag new offline work with.
    pub fn epoch(&mut self, credentials: &A::Credentials) -> Result<u64, RequestError> {
        Ok(self.session(credentials, Access::Read)?.epoch())
    }
    pub fn begin_bootstrap(
        &mut self,
        credentials: &A::Credentials,
        c: &Collection,
    ) -> Result<(), RequestError> {
        let s = self.session_in(credentials, Access::Read, c)?;
        Ok(self.gateway.begin_bootstrap(&s, c)?)
    }
    pub fn acknowledge_bootstrap(
        &mut self,
        credentials: &A::Credentials,
        c: &Collection,
        at: &Position,
    ) -> Result<(), RequestError> {
        let s = self.session_in(credentials, Access::Read, c)?;
        let cursor = Cursor::resume(&s, c, at);
        Ok(self.gateway.acknowledge_bootstrap(&s, c, &cursor)?)
    }
    pub fn pull(
        &mut self,
        credentials: &A::Credentials,
        c: &Collection,
        from: Option<&Position>,
        limit: usize,
    ) -> Result<CallerPage, RequestError> {
        let s = self.session_in(credentials, Access::Read, c)?;
        let cursor = from.map(|at| Cursor::resume(&s, c, at));
        let found = self.gateway.pull(&s, c, cursor.as_ref(), limit)?;
        Ok(CallerPage {
            next: found.next.position(),
            page: found.page,
        })
    }
    /// `epoch` is the one the work was queued under, not the current one.
    pub fn push(
        &mut self,
        credentials: &A::Credentials,
        epoch: u64,
        c: &Collection,
        mutations: Vec<Mutation>,
    ) -> Result<Vec<Receipt>, RequestError> {
        let s = self.session_in(credentials, Access::Write, c)?;
        let batch = QueuedBatch::for_epoch(&s, epoch, c, mutations)?;
        Ok(self.gateway.push(&s, c, &batch)?)
    }

    /// Delete everything the caller's account keeps for one application, on
    /// every device. It asks for no consent: whoever withdrew it must be able
    /// to do this too.
    pub fn forget(&mut self, credentials: &A::Credentials, app: &str) -> Result<(), RequestError> {
        let s = self.session(credentials, Access::Write)?;
        Ok(self.gateway.forget(&s, app)?)
    }

    /// A session for a collection whose owner currently agrees to its use.
    fn session_in(
        &mut self,
        credentials: &A::Credentials,
        access: Access,
        c: &Collection,
    ) -> Result<Session, RequestError> {
        let s = self.session(credentials, access)?;
        self.gateway.authorize(&s, c)?;
        self.authenticator.consent(credentials, access, c)?;
        Ok(s)
    }
    /// Never returned or stored: a session lasts for exactly one call.
    fn session(
        &mut self,
        credentials: &A::Credentials,
        access: Access,
    ) -> Result<Session, RequestError> {
        let caller = self.authenticator.authenticate(credentials, access)?;
        Ok(self
            .gateway
            .synthetic_session(&caller.account, &caller.device)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Engine, Error, Operation};

    /// Credentials are "account/device"; everything else is scripted.
    #[derive(Default)]
    struct Script {
        fail: Option<AuthError>,
        asked: Vec<Access>,
        no_consent: Option<AuthError>,
        consents: Vec<(Access, String)>,
    }
    impl Authenticator for Script {
        type Credentials = &'static str;
        fn authenticate(&mut self, c: &&'static str, access: Access) -> Result<Caller, AuthError> {
            self.asked.push(access);
            if let Some(e) = self.fail {
                return Err(e);
            }
            let (account, device) = c.split_once('/').ok_or(AuthError::Rejected)?;
            Ok(Caller {
                account: account.into(),
                device: device.into(),
            })
        }
        fn consent(
            &mut self,
            _: &&'static str,
            access: Access,
            c: &Collection,
        ) -> Result<(), AuthError> {
            self.consents.push((access, c.app.clone()));
            self.no_consent.map_or(Ok(()), Err)
        }
    }
    fn c() -> Collection {
        Collection {
            app: "browser".into(),
            profile: "default".into(),
            name: "settings".into(),
        }
    }
    fn m(id: &str, base: u64) -> Mutation {
        Mutation {
            id: id.into(),
            record: "r".into(),
            base_revision: base,
            schema_version: 1,
            operation: Operation::Put(vec![1]),
        }
    }
    fn open(devices: &[&str]) -> AuthenticatedGateway<Engine, Script> {
        let gateway = Gateway::new(Engine::default(), "fixture-instance", 0).unwrap();
        let mut g = AuthenticatedGateway::new(gateway, Script::default());
        let grants = devices
            .iter()
            .map(|d| Principal::synthetic("a", d, vec![c()]).unwrap())
            .collect();
        g.reconcile(1, grants).unwrap();
        g
    }
    fn ready(g: &mut AuthenticatedGateway<Engine, Script>, who: &'static str) {
        let page = g.pull(&who, &c(), None, 10).unwrap();
        g.acknowledge_bootstrap(&who, &c(), &page.next).unwrap();
    }

    #[test]
    fn every_call_is_authenticated_with_the_right_access() {
        let mut g = open(&["d1"]);
        let who = "a/d1";
        assert_eq!(g.epoch(&who).unwrap(), 1);
        g.begin_bootstrap(&who, &c()).unwrap();
        ready(&mut g, who);
        assert_eq!(g.push(&who, 1, &c(), vec![m("one", 0)]).unwrap().len(), 1);
        let mut expected = vec![Access::Read; 4];
        expected.push(Access::Write);
        assert_eq!(g.authenticator_mut().asked, expected);
        // Everything but the epoch concerns someone's data.
        let mut agreed = vec![(Access::Read, "browser".into()); 3];
        agreed.push((Access::Write, "browser".into()));
        assert_eq!(g.authenticator_mut().consents, agreed);
    }

    #[test]
    fn without_current_consent_nothing_in_a_collection_moves() {
        let mut g = open(&["d1"]);
        let who = "a/d1";
        ready(&mut g, who);
        g.push(&who, 1, &c(), vec![m("one", 0)]).unwrap();
        let cursor = g.pull(&who, &c(), None, 10).unwrap().next;
        for (cause, seen) in [
            (AuthError::NoConsent, RequestError::ConsentRequired),
            (
                AuthError::ConsentUnavailable,
                RequestError::ConsentUnavailable,
            ),
            // The sign-in ended while consent was being looked up.
            (AuthError::Rejected, RequestError::Unauthenticated),
        ] {
            g.authenticator_mut().no_consent = Some(cause);
            assert_eq!(g.begin_bootstrap(&who, &c()).as_ref(), Err(&seen));
            assert_eq!(
                g.acknowledge_bootstrap(&who, &c(), &cursor).as_ref(),
                Err(&seen)
            );
            assert_eq!(g.pull(&who, &c(), None, 1).as_ref(), Err(&seen));
            assert_eq!(
                g.push(&who, 1, &c(), vec![m("two", 1)]).as_ref(),
                Err(&seen)
            );
            assert_eq!(g.epoch(&who).unwrap(), 1);
        }
        // Agreeing again continues where the device was.
        g.authenticator_mut().no_consent = None;
        let kept = g.pull(&who, &c(), None, 10).unwrap().page.events;
        assert_eq!(kept.len(), 1);
        assert!(g.push(&who, 1, &c(), vec![m("two", 1)]).is_ok());

        // Nobody is asked about a collection the device may not use anyway.
        let mut other = c();
        other.app = "photos".into();
        g.authenticator_mut().consents.clear();
        let denied = RequestError::Gateway(GatewayError::Denied);
        assert_eq!(g.pull(&who, &other, None, 1), Err(denied));
        assert!(g.authenticator_mut().consents.is_empty());
    }

    #[test]
    fn a_refusal_or_outage_stops_every_operation_and_changes_nothing() {
        let mut g = open(&["d1"]);
        let who = "a/d1";
        ready(&mut g, who);
        let cursor = g.pull(&who, &c(), None, 10).unwrap().next;
        for (cause, seen) in [
            (AuthError::Rejected, RequestError::Unauthenticated),
            (
                AuthError::InsufficientScope,
                RequestError::InsufficientScope,
            ),
            (AuthError::Unavailable, RequestError::IdentityUnavailable),
        ] {
            g.authenticator_mut().fail = Some(cause);
            assert_eq!(g.epoch(&who).as_ref(), Err(&seen));
            assert_eq!(g.begin_bootstrap(&who, &c()).as_ref(), Err(&seen));
            assert_eq!(
                g.acknowledge_bootstrap(&who, &c(), &cursor).as_ref(),
                Err(&seen)
            );
            assert_eq!(g.pull(&who, &c(), None, 1).as_ref(), Err(&seen));
            assert_eq!(
                g.push(&who, 1, &c(), vec![m("one", 0)]).as_ref(),
                Err(&seen)
            );
        }
        // Still bootstrapped, and nothing was written.
        g.authenticator_mut().fail = None;
        assert_eq!(
            g.push(&who, 1, &c(), vec![m("two", 0)]).unwrap()[0].cursor,
            1
        );
    }

    #[test]
    fn authentication_does_not_replace_grants_epochs_or_recovery() {
        let mut g = open(&["d1", "d2"]);
        ready(&mut g, "a/d1");
        ready(&mut g, "a/d2");
        let denied = |e| RequestError::Gateway(e);
        // Known to Identity, but not granted here.
        for who in ["a/d3", "b/d1"] {
            assert_eq!(g.epoch(&who), Err(denied(GatewayError::Denied)));
        }
        assert_eq!(
            g.push(&"a/d1", 0, &c(), vec![m("old", 0)]),
            Err(denied(GatewayError::StaleBatch))
        );
        assert_eq!(
            g.push(&"a/d1", 1, &c(), vec![]),
            Err(denied(GatewayError::Backend(Error::Invalid)))
        );
        let other = g.pull(&"a/d2", &c(), None, 1).unwrap().next;
        assert_eq!(
            g.pull(&"a/d1", &c(), Some(&other), 1),
            Err(denied(GatewayError::InvalidCursor))
        );
        g.revoke("a", "d2").unwrap();
        assert_eq!(g.epoch(&"a/d2"), Err(denied(GatewayError::Denied)));
        g.begin_recovery();
        assert_eq!(g.epoch(&"a/d1"), Err(denied(GatewayError::Closed)));
    }
    #[test]
    fn a_new_device_joins_without_a_recovery_but_a_revoked_one_does_not_return() {
        let mut g = open(&["d1"]);
        let grant = |d: &str| Principal::synthetic("a", d, vec![c()]).unwrap();
        ready(&mut g, "a/d1");
        g.admit(grant("d2")).unwrap();
        // The newcomer must catch up first; the others are not disturbed.
        assert_eq!(
            g.push(&"a/d2", 1, &c(), vec![m("early", 0)]),
            Err(RequestError::Gateway(GatewayError::BootstrapRequired))
        );
        assert!(g.push(&"a/d1", 1, &c(), vec![m("one", 0)]).is_ok());
        ready(&mut g, "a/d2");
        assert!(g.push(&"a/d2", 1, &c(), vec![m("two", 1)]).is_ok());
        assert_eq!(g.admit(grant("d2")), Err(GatewayError::InvalidGrants));

        g.revoke("a", "d2").unwrap();
        g.revoke("a", "never-seen").unwrap();
        for device in ["d2", "never-seen"] {
            assert_eq!(g.admit(grant(device)), Err(GatewayError::Denied));
        }
        assert_eq!(
            g.epoch(&"a/d2"),
            Err(RequestError::Gateway(GatewayError::Denied))
        );
        for n in 1..crate::gateway::MAX_PRINCIPALS {
            g.admit(grant(&format!("x{n}"))).unwrap();
        }
        assert_eq!(g.admit(grant("full")), Err(GatewayError::InvalidGrants));
        g.begin_recovery();
        assert_eq!(g.admit(grant("d3")), Err(GatewayError::Closed));
        g.reconcile(2, vec![grant("d1")]).unwrap();
        g.admit(grant("d2")).unwrap();
    }
    #[test]
    fn a_position_works_only_where_and_when_it_was_given() {
        let mut g = open(&["d1", "d2"]);
        let refused = |e| Err(RequestError::Gateway(e));
        assert!(g.is_open());
        ready(&mut g, "a/d1");
        g.push(&"a/d1", 1, &c(), vec![m("one", 0)]).unwrap();
        let mine = g.pull(&"a/d1", &c(), None, 1).unwrap().next;
        assert_eq!((mine.epoch, mine.position), (1, 1));
        assert!(g.pull(&"a/d1", &c(), Some(&mine), 1).is_ok());
        for wrong in [Position { epoch: 0, ..mine }, Position { epoch: 2, ..mine }] {
            let found = g.pull(&"a/d1", &c(), Some(&wrong), 1);
            assert_eq!(found, refused(GatewayError::StaleEpoch));
        }
        let guessed = Position {
            generation: mine.generation + 1,
            ..mine
        };
        let found = g.pull(&"a/d1", &c(), Some(&guessed), 1);
        assert_eq!(found, refused(GatewayError::InvalidCursor));
        // Catching up can only be confirmed at the end that was really reached.
        let half = g.pull(&"a/d2", &c(), None, 1).unwrap().next;
        for position in [0, 2] {
            assert_eq!(
                g.acknowledge_bootstrap(&"a/d2", &c(), &Position { position, ..half }),
                refused(GatewayError::BootstrapRequired).map(|_: CallerPage| ())
            );
        }
        g.acknowledge_bootstrap(&"a/d2", &c(), &half).unwrap();
        g.begin_recovery();
        assert!(!g.is_open());
    }
}
