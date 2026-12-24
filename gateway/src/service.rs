//! The joined gateway: PostgreSQL storage, Identity checks and the grants and
//! devices that the recovery launcher handed over.
use crate::wire::{Ask, Request};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use open_sync_core::auth::{AuthenticatedGateway, RequestError};
use open_sync_core::gateway::{Gateway, GatewayError, StorageBackend};
use open_sync_core::{Collection, Error, Operation, Principal};
use open_sync_identity::{Clock, Enrollments, IdentityAuthenticator, IdentityProvider};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

type Granted = BTreeMap<(String, String), BTreeSet<Collection>>;

/// The current state of the recovery ledger, from the launcher only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handover {
    pub epoch: u64,
    /// Account, device, application, profile and collection.
    pub grants: Vec<[String; 5]>,
    pub enrollments: String,
}
impl Handover {
    fn granted(&self) -> Result<Granted, Refused> {
        let mut granted = Granted::new();
        for [account, device, app, profile, name] in &self.grants {
            let collection = Collection {
                app: app.clone(),
                profile: profile.clone(),
                name: name.clone(),
            };
            let key = (account.clone(), device.clone());
            if !granted.entry(key).or_default().insert(collection) {
                return Err(Refused("repeated grant"));
            }
        }
        Ok(granted)
    }
}
fn principal(
    (account, device): &(String, String),
    to: &BTreeSet<Collection>,
) -> Result<Principal, Refused> {
    Principal::synthetic(account, device, to.iter().cloned().collect())
        .map_err(|_| Refused("invalid grant"))
}

/// Why a handover was not applied. The program stops after any of these.
#[derive(Debug, Eq, PartialEq)]
pub struct Refused(pub &'static str);

pub struct Service<B: StorageBackend, P: IdentityProvider, C: Clock> {
    gateway: AuthenticatedGateway<B, IdentityAuthenticator<P, C>>,
    instance: String,
    epoch: u64,
    granted: Granted,
    refusals: BTreeMap<&'static str, u64>,
    /// Requests that may have deleted something the ledger does not know yet.
    deletions: u64,
}
impl<B: StorageBackend, P: IdentityProvider, C: Clock> Service<B, P, C> {
    /// Closed until [`Self::open`]. `floor` is the ledger's epoch at the start.
    pub fn new(
        backend: B,
        checks: IdentityAuthenticator<P, C>,
        instance: &str,
        floor: u64,
    ) -> Result<Self, GatewayError> {
        let gateway = Gateway::new(backend, instance, floor)?;
        Ok(Self {
            gateway: AuthenticatedGateway::new(gateway, checks),
            instance: instance.into(),
            epoch: 0,
            granted: Granted::new(),
            refusals: BTreeMap::new(),
            deletions: 0,
        })
    }
    fn enrollments(&self, from: &Handover) -> Result<Enrollments, Refused> {
        Enrollments::from_document(from.enrollments.as_bytes(), &self.instance, from.epoch)
            .map_err(|_| Refused("enrollments"))
    }

    /// Both return the devices that are now approved.
    pub fn open(&mut self, from: &Handover) -> Result<Enrollments, Refused> {
        let enrollments = self.enrollments(from)?;
        let granted = from.granted()?;
        let principals = granted
            .iter()
            .map(|(who, to)| principal(who, to))
            .collect::<Result<_, _>>()?;
        self.gateway
            .reconcile(from.epoch, principals)
            .map_err(|e| match e {
                GatewayError::Backend(_) => Refused("storage"),
                _ => Refused("grants"),
            })?;
        self.gateway
            .authenticator_mut()
            .replace_enrollments(enrollments.clone());
        (self.epoch, self.granted) = (from.epoch, granted);
        Ok(enrollments)
    }

    /// Adds devices approved since. Anything taken away needs a new epoch, so
    /// a handover that removes or changes something is refused.
    pub fn update(&mut self, from: &Handover) -> Result<Enrollments, Refused> {
        if !self.gateway.is_open() || from.epoch != self.epoch {
            return Err(Refused("epoch"));
        }
        let enrollments = self.enrollments(from)?;
        let granted = from.granted()?;
        if self
            .granted
            .iter()
            .any(|(who, to)| granted.get(who) != Some(to))
        {
            return Err(Refused("grants were removed within one epoch"));
        }
        let new = granted
            .iter()
            .filter(|(who, _)| !self.granted.contains_key(*who))
            .map(|(who, to)| principal(who, to))
            .collect::<Result<Vec<_>, _>>()?;
        for device in new {
            self.gateway.admit(device).map_err(|_| Refused("grants"))?;
        }
        self.gateway
            .authenticator_mut()
            .replace_enrollments(enrollments.clone());
        self.granted = granted;
        Ok(enrollments)
    }

    /// For the launcher: fixed reasons and counts, nothing about callers.
    pub fn status(&self) -> Value {
        json!({"open": self.gateway.is_open(), "refusals": self.refusals,
            "deletions": self.deletions})
    }

    pub fn answer(&mut self, request: Request) -> Value {
        let (given, ask) = (request.credentials, request.ask);
        let g = &mut self.gateway;
        let result = match ask {
            Ask::Epoch => g.epoch(&given).map(|epoch| json!({"epoch": epoch})),
            Ask::Begin { collection } => g
                .begin_bootstrap(&given, &collection.into())
                .map(|()| json!({})),
            Ask::Acknowledge { collection, at } => g
                .acknowledge_bootstrap(&given, &collection.into(), &at.into())
                .map(|()| json!({})),
            Ask::Pull {
                collection,
                from,
                limit,
            } => {
                let from = from.map(Into::into);
                g.pull(&given, &collection.into(), from.as_ref(), limit)
                    .map(|found| {
                        let changes: Vec<_> = found
                            .page
                            .events
                            .into_iter()
                            .map(|e| {
                                let op = match e.operation {
                                    Operation::Put(body) => json!({"put": STANDARD.encode(body)}),
                                    Operation::Delete => json!("delete"),
                                };
                                json!({"position": e.cursor, "record": e.record,
                                    "revision": e.revision, "schema": e.schema_version, "op": op})
                            })
                            .collect();
                        let next = found.next;
                        json!({"changes": changes, "more": found.page.has_more,
                            "start": found.page.start,
                            "next": {"epoch": next.epoch, "generation": next.generation,
                                "position": next.position}})
                    })
            }
            Ask::Push {
                collection,
                epoch,
                changes,
            } => g
                .push(
                    &given,
                    epoch,
                    &collection.into(),
                    changes.into_iter().map(Into::into).collect(),
                )
                .map(|receipts| {
                    let receipts: Vec<_> = receipts
                        .iter()
                        .map(|r| json!({"position": r.cursor, "revision": r.revision}))
                        .collect();
                    json!({"receipts": receipts})
                }),
            Ask::Forget { app } => {
                let done = g.forget(&given, &app);
                // Only a clear answer proves that nothing was deleted.
                if matches!(
                    done,
                    Ok(())
                        | Err(RequestError::Gateway(GatewayError::Backend(
                            Error::BackendUncertain
                        )))
                ) {
                    self.deletions += 1;
                }
                done.map(|()| json!({}))
            }
        };
        result.map_or_else(|e| self.refuse(e), |ok| json!({"ok": ok}))
    }

    fn refuse(&mut self, e: RequestError) -> Value {
        let code = match e {
            RequestError::Unauthenticated => "unauthenticated",
            RequestError::InsufficientScope => "insufficient_scope",
            RequestError::IdentityUnavailable => "identity_unavailable",
            RequestError::ConsentRequired => "consent_required",
            RequestError::ConsentUnavailable => "consent_unavailable",
            RequestError::Gateway(e) => match e {
                GatewayError::Closed
                | GatewayError::AlreadyOpen
                | GatewayError::InvalidInstance
                | GatewayError::InvalidGrants => "closed",
                GatewayError::Denied | GatewayError::Backend(Error::Denied) => "denied",
                GatewayError::StaleEpoch | GatewayError::Backend(Error::StaleEpoch) => {
                    "stale_epoch"
                }
                GatewayError::InvalidCursor | GatewayError::Backend(Error::InvalidCursor) => {
                    "invalid_position"
                }
                GatewayError::BootstrapRequired => "catch_up_first",
                GatewayError::StaleBatch => "stale_batch",
                GatewayError::Backend(Error::Invalid) => "invalid",
                GatewayError::Backend(Error::ReplayMismatch) => "replay_mismatch",
                GatewayError::Backend(Error::Capacity) => "capacity",
                GatewayError::Backend(Error::RetryTransaction) => "retry",
                GatewayError::Backend(Error::BackendUncertain) => "uncertain",
                GatewayError::Backend(Error::Conflict {
                    mutation_id,
                    record,
                    current_revision,
                    committed_revision,
                }) => {
                    return json!({"error": "conflict", "id": mutation_id, "record": record,
                        "current": current_revision, "committed": committed_revision});
                }
            },
        };
        let checks = self.gateway.authenticator_mut().last_refusal();
        let reason = checks.map_or(code, |r| r.reason);
        *self.refusals.entry(reason).or_default() += 1;
        json!({"error": code})
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use open_sync_core::Engine;
    use open_sync_identity::{Consent, ConsentProvider, DeviceSecret, Outage, Policy, SystemClock};

    pub struct Nobody;
    impl IdentityProvider for Nobody {
        fn fetch_keys(&mut self) -> Result<Vec<u8>, Outage> {
            Err(Outage)
        }
        fn introspect(&mut self, _: &str) -> Result<Vec<u8>, Outage> {
            Err(Outage)
        }
        fn exchange(&mut self, _: &str, _: &str, _: &str) -> Result<Vec<u8>, Outage> {
            Err(Outage)
        }
    }
    impl ConsentProvider for Nobody {
        fn ask(&mut self, _: &str, _: &str) -> Result<Vec<u8>, Outage> {
            Err(Outage)
        }
    }
    pub fn service() -> Service<Engine, Nobody, SystemClock> {
        let policy = Policy::new(
            "https://identity.example.invalid/a",
            "opensync-api",
            "opensync.state.read",
            "opensync.state.write",
            &["app"],
        )
        .unwrap();
        let purposes = [("app".into(), "demo-app-sync".into())].into();
        let (theirs, scope) = ("shield-api", "shield.consent.read");
        let consent = Consent::new(&policy, theirs, scope, purposes, Box::new(Nobody)).unwrap();
        let checks = IdentityAuthenticator::new(policy, consent, Nobody, SystemClock::default());
        Service::new(Engine::default(), checks, "home", 4).unwrap()
    }
    pub fn handover(epoch: u64, devices: &[(&str, &str)]) -> Handover {
        let rows: Vec<_> = devices
            .iter()
            .enumerate()
            .map(|(n, (device, _))| {
                let digest = DeviceSecret::from_bytes([n as u8; 32]).digest().to_hex();
                json!(["a", device, "subject", digest])
            })
            .collect();
        let document = json!({"version": 1, "instance": "home", "epoch": epoch, "devices": rows});
        Handover {
            epoch,
            grants: devices
                .iter()
                .map(|(device, name)| ["a", device, "app", "main", name].map(Into::into))
                .collect(),
            enrollments: document.to_string(),
        }
    }

    #[test]
    fn opens_once_for_a_newer_epoch_with_matching_enrollments() {
        let mut s = service();
        assert_eq!(s.status()["open"], false);
        let early = s.update(&handover(5, &[]));
        assert_eq!(early.err(), Some(Refused("epoch")));
        let old = s.open(&handover(4, &[("d1", "x")]));
        assert_eq!(old.err(), Some(Refused("grants")));
        let mut mixed = handover(5, &[("d1", "x")]);
        mixed.enrollments = handover(6, &[("d1", "x")]).enrollments;
        assert_eq!(s.open(&mixed).err(), Some(Refused("enrollments")));
        let twice = handover(5, &[("d1", "x"), ("d1", "x")]);
        assert!(s.open(&twice).is_err());
        let mut repeated = handover(5, &[("d1", "x")]);
        repeated.grants.push(repeated.grants[0].clone());
        let refused = s.open(&repeated).err();
        assert_eq!(refused, Some(Refused("repeated grant")));
        assert_eq!(s.status()["open"], false);
        s.open(&handover(5, &[("d1", "x")])).unwrap();
        assert_eq!(s.status()["open"], true);
        assert!(s.open(&handover(6, &[("d1", "x")])).is_err());
    }

    #[test]
    fn an_update_only_ever_adds_devices() {
        let mut s = service();
        let one = [("d1", "x")];
        s.open(&handover(5, &one)).unwrap();
        s.update(&handover(5, &one)).unwrap();
        s.update(&handover(5, &[("d1", "x"), ("d2", "y")])).unwrap();
        for (epoch, devices) in [
            (6, vec![("d1", "x"), ("d2", "y")]),
            (4, vec![("d1", "x"), ("d2", "y")]),
            (5, vec![("d1", "x")]),
            (5, vec![("d1", "x"), ("d2", "z")]),
            (5, vec![("d1", "x"), ("d2", "y"), ("bad name", "y")]),
        ] {
            assert!(s.update(&handover(epoch, &devices)).is_err(), "{devices:?}");
        }
    }
}
