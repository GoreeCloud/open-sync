//! What every request passes before the service sees it.
//!
//! The device's secret alone decides whose turn a request takes. Whether the
//! caller may do anything is decided afterwards, with a live sign-in.
use crate::service::{Handover, Refused, Service};
use crate::turns::{NoTurn, Turns};
use crate::visitors::Caller;
use crate::wire::Request;
use open_sync_core::gateway::StorageBackend;
use open_sync_identity::{Clock, Enrollments, IdentityProvider, ProgramSignIn};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock};

/// Takes turns with the people, and is never one of them: names are not empty.
const CLEANER: &str = "";

/// Seconds after which a device with too many requests should ask again.
const RETRY_AFTER: u64 = 1;

pub struct Door<B: StorageBackend, P: IdentityProvider + ProgramSignIn, C: Clock> {
    turns: Turns<Service<B, P, C>>,
    known: RwLock<Enrollments>,
    strangers: AtomicU64,
    busy: AtomicU64,
}
impl<B: StorageBackend, P: IdentityProvider + ProgramSignIn, C: Clock> Door<B, P, C> {
    pub fn new(service: Service<B, P, C>) -> Self {
        Self {
            turns: Turns::new(service),
            known: RwLock::default(),
            strangers: AtomicU64::new(0),
            busy: AtomicU64::new(0),
        }
    }

    // --- Launcher -----------------------------------------------------------
    pub fn open(&self, from: &Handover) -> Result<Result<(), Refused>, NoTurn> {
        let done = self.turns.launcher()?.open(from);
        Ok(done.map(|known| self.learn(known)))
    }
    pub fn update(&self, from: &Handover) -> Result<Result<(), Refused>, NoTurn> {
        let done = self.turns.launcher()?.update(from);
        Ok(done.map(|known| self.learn(known)))
    }
    fn learn(&self, known: Enrollments) {
        *self.known.write().unwrap_or_else(PoisonError::into_inner) = known;
    }
    pub fn status(&self) -> Result<Value, NoTurn> {
        let mut status = self.turns.launcher()?.status();
        for (name, count) in [("busy", &self.busy), ("stranger", &self.strangers)] {
            let count = count.load(Ordering::Relaxed);
            if count > 0 {
                status["refusals"][name] = json!(count);
            }
        }
        Ok(status)
    }

    // --- Withdrawals --------------------------------------------------------
    /// Deletes what people withdrew long enough ago. Each question takes one
    /// turn, so nobody waits longer than for another person's request. Returns
    /// false if some question got no answer; nothing is deleted then.
    pub fn clean_up(&self) -> Result<bool, NoTurn> {
        let everyone = self.turns.client(CLEANER, CLEANER)?.kept();
        for (account, person, app) in everyone {
            let mut turn = self.turns.client(CLEANER, CLEANER)?;
            if !turn.expire(&account, &person, &app) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // --- Clients ------------------------------------------------------------
    /// The answer, and who asked. Fails only when an earlier request failed
    /// half-way.
    pub fn ask(&self, request: Request) -> Result<(Value, Caller), NoTurn> {
        let (device, secret) = (
            &request.credentials.device,
            &request.credentials.device_secret,
        );
        let account = self
            .known
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .owner(device, secret)
            .map(str::to_owned);
        // Costs strangers no one's turn and Identity no question.
        let Some(account) = account else {
            self.strangers.fetch_add(1, Ordering::Relaxed);
            return Ok((json!({"error": "unauthenticated"}), Caller::Stranger));
        };
        match self.turns.client(&account, device) {
            Ok(mut turn) => {
                let answer = turn.answer(request);
                // Only an answer that needed a valid sign-in proves a person.
                let signed_in = answer.get("ok").is_some();
                let caller = if signed_in {
                    Caller::Person
                } else {
                    Caller::Device
                };
                Ok((answer, caller))
            }
            Err(NoTurn::Busy) => {
                self.busy.fetch_add(1, Ordering::Relaxed);
                let busy = json!({"error": "busy", "retry_after": RETRY_AFTER});
                Ok((busy, Caller::Device))
            }
            Err(broken) => Err(broken),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::tests::{handover, service};
    use crate::wire::parse;
    use open_sync_identity::DeviceSecret;

    fn ask(device: &str, secret: u8) -> Request {
        let secret = DeviceSecret::from_bytes([secret; 32]).expose().map(hex);
        let line =
            json!({"token": "t", "device": device, "secret": secret.concat(), "ask": "epoch"});
        parse(line.to_string().as_bytes()).unwrap()
    }
    fn hex(byte: u8) -> String {
        format!("{byte:02x}")
    }

    #[test]
    fn only_an_approved_device_gets_a_turn() {
        let door = Door::new(service());
        let refused = (json!({"error": "unauthenticated"}), Caller::Stranger);
        let signed_out = (refused.0.clone(), Caller::Device);
        let counts = |door: &Door<_, _, _>| door.status().unwrap()["refusals"].clone();
        // Nobody is known before the launcher has handed over.
        assert_eq!(door.ask(ask("d1", 0)).unwrap(), refused);
        door.open(&handover(5, &[("d1", "x")])).unwrap().unwrap();
        for (device, secret) in [("d1", 1), ("d2", 0), ("d2", 1)] {
            assert_eq!(door.ask(ask(device, secret)).unwrap(), refused);
        }
        assert_eq!(counts(&door), json!({"stranger": 4}));
        // The device is known, so its token was looked at.
        assert_eq!(door.ask(ask("d1", 0)).unwrap(), signed_out);
        assert_eq!(counts(&door)["stranger"], 4);
        assert_eq!(counts(&door).as_object().unwrap().len(), 2);
        // A device approved later is known at once; a refused update changes nothing.
        door.update(&handover(5, &[("d1", "x"), ("d2", "y")]))
            .unwrap()
            .unwrap();
        door.ask(ask("d2", 1)).unwrap();
        assert!(door.update(&handover(5, &[("d1", "x")])).unwrap().is_err());
        door.ask(ask("d2", 1)).unwrap();
        assert_eq!(counts(&door)["stranger"], 4);
    }

    #[test]
    fn too_many_requests_are_refused_and_counted() {
        let door = Door::new(service());
        door.open(&handover(5, &[("d1", "x")])).unwrap().unwrap();
        let held = [door.turns.client("a", "d1").unwrap()];
        std::thread::scope(|scope| {
            // One more may wait. It finishes once the first turn is over.
            let waiting = scope.spawn(|| door.ask(ask("d1", 0)));
            let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let busy = (json!({"error": "busy", "retry_after": 1}), Caller::Device);
            while !waiting.is_finished() && door.turns.waiting() == 0 {
                assert!(std::time::Instant::now() < end);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert_eq!(door.ask(ask("d1", 0)).unwrap(), busy);
            assert_eq!(door.ask(ask("d1", 0)).unwrap(), busy);
            drop(held);
            assert_ne!(waiting.join().unwrap().unwrap(), busy);
        });
        assert_eq!(door.status().unwrap()["refusals"]["busy"], 2);
    }
}
