//! Client for the recovery authority. It can see and advance the fence, set the
//! grants, and see and repeat deletions, and nothing else: its role cannot read
//! synchronized data.
use crate::{cell, valid_id, AdmissionError, Config, Profile, Session};
use crate::{GATEWAY_ROLE, OWNER_ROLE, RECOVERY_ROLE};
use tokio_postgres::types::{ToSql, Type};

const RECOVERY: Profile = Profile {
    role: RECOVERY_ROLE,
    forbidden: [OWNER_ROLE, GATEWAY_ROLE],
    application: "open-sync-recovery",
};
const STATUS: &str =
    "SELECT instance, epoch, open_here, granted FROM open_sync.recovery_fence_status()";
const GRANT: &str = "SELECT open_sync.set_grants($1,$2,$3::text::jsonb)";
const ADVANCE: &str = "SELECT open_sync.advance_recovery_epoch($1,$2)";
const DELETIONS: &str = "SELECT open_sync.deletions($1,$2)::text";
const RESTORE: &str = "SELECT open_sync.restore_deletions($1,$2,$3::text::jsonb)::text";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FenceStatus {
    /// None until the first recovery claims the database.
    pub instance: Option<String>,
    pub epoch: u64,
    /// False for a new database and after a logical restore elsewhere.
    pub open_here: bool,
    /// Whether the grants for this epoch are in place, so gateways can connect.
    pub granted: bool,
}
/// Account, device, application, profile and collection.
pub type Grant = [String; 5];
/// Account, application, profile, collection and the last deleted position.
pub type Deletion = (String, String, String, String, u64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceError {
    Invalid,
    /// The database is already at this or a newer epoch.
    Refused,
    WrongInstance,
    /// Unavailable or timed out: the advance may have committed. Repeating the
    /// exact same call is safe.
    Uncertain,
}
fn fault(code: &str, _: Option<&str>) -> FenceError {
    match code {
        "GC003" => FenceError::Refused,
        "GC004" => FenceError::WrongInstance,
        "22023" => FenceError::Invalid,
        _ => FenceError::Uncertain,
    }
}

pub struct RecoveryFence {
    session: Session,
}
impl RecoveryFence {
    /// Refuses any login that is not purely a recovery login.
    pub fn connect(config: Config) -> Result<Self, AdmissionError> {
        Ok(Self {
            session: Session::connect(config, &RECOVERY)?,
        })
    }

    pub fn status(&mut self) -> Result<FenceStatus, FenceError> {
        let unknown = FenceError::Uncertain;
        let rows = self.session.query(STATUS, &[], unknown, fault)?;
        let [row] = rows.as_slice() else {
            return Err(unknown);
        };
        let instance: Option<String> = cell(row, 0).map_err(|_| unknown)?;
        let epoch: i64 = cell(row, 1).map_err(|_| unknown)?;
        let open_here: bool = cell(row, 2).map_err(|_| unknown)?;
        let granted: bool = cell(row, 3).map_err(|_| unknown)?;
        let epoch = u64::try_from(epoch).map_err(|_| unknown)?;
        let claimed = instance.as_deref().map(valid_id);
        if claimed == Some(false)
            || claimed.is_some() != (epoch > 0)
            || (epoch == 0 && (open_here || granted))
        {
            return Err(unknown);
        }
        Ok(FenceStatus {
            instance,
            epoch,
            open_here,
            granted,
        })
    }

    /// Lock out every older gateway. Waits for writes already admitted. The new
    /// epoch admits nobody until [`Self::grant`].
    pub fn advance(&mut self, instance: &str, epoch: u64) -> Result<FenceStatus, FenceError> {
        self.change(ADVANCE, instance, epoch, None)
    }

    /// Set the complete grants of the current epoch. Repeating it is safe, and
    /// within one epoch it can only add.
    pub fn grant(
        &mut self,
        instance: &str,
        epoch: u64,
        grants: &[Grant],
    ) -> Result<FenceStatus, FenceError> {
        if !grants.iter().flatten().all(|name| valid_id(name)) {
            return Err(FenceError::Invalid);
        }
        let grants = serde_json::to_string(grants).map_err(|_| FenceError::Invalid)?;
        self.change(GRANT, instance, epoch, Some(&grants))
    }

    /// What people deleted, for the recovery authority to remember.
    pub fn deletions(&mut self, instance: &str, epoch: u64) -> Result<Vec<Deletion>, FenceError> {
        self.list(DELETIONS, instance, epoch, None)
    }

    /// Repeat every known deletion that a restored database lost, before anyone
    /// is admitted. Returns the complete list. Repeating the call is safe.
    pub fn restore_deletions(
        &mut self,
        instance: &str,
        epoch: u64,
        known: &[Deletion],
    ) -> Result<Vec<Deletion>, FenceError> {
        let known = serde_json::to_string(known).map_err(|_| FenceError::Invalid)?;
        self.list(RESTORE, instance, epoch, Some(&known))
    }

    fn list(
        &mut self,
        sql: &str,
        instance: &str,
        epoch: u64,
        known: Option<&str>,
    ) -> Result<Vec<Deletion>, FenceError> {
        let value = i64::try_from(epoch).map_err(|_| FenceError::Invalid)?;
        if !valid_id(instance) || value == 0 {
            return Err(FenceError::Invalid);
        }
        let mut given: Vec<(&(dyn ToSql + Sync), Type)> =
            vec![(&instance, Type::TEXT), (&value, Type::INT8)];
        if let Some(known) = &known {
            given.push((known, Type::TEXT));
        }
        let rows = self
            .session
            .query(sql, &given, FenceError::Uncertain, fault)?;
        let [row] = rows.as_slice() else {
            return Err(FenceError::Uncertain);
        };
        let text: String = cell(row, 0).map_err(|_| FenceError::Uncertain)?;
        serde_json::from_str(&text).map_err(|_| FenceError::Uncertain)
    }

    /// Either call is confirmed by reading the state back.
    fn change(
        &mut self,
        sql: &str,
        instance: &str,
        epoch: u64,
        grants: Option<&str>,
    ) -> Result<FenceStatus, FenceError> {
        let value = i64::try_from(epoch).map_err(|_| FenceError::Invalid)?;
        if !valid_id(instance) || value == 0 {
            return Err(FenceError::Invalid);
        }
        let mut given: Vec<(&(dyn ToSql + Sync), Type)> =
            vec![(&instance, Type::TEXT), (&value, Type::INT8)];
        if let Some(grants) = &grants {
            given.push((grants, Type::TEXT));
        }
        let rows = self
            .session
            .query(sql, &given, FenceError::Uncertain, fault)?;
        if !matches!(rows.as_slice(), [row] if cell::<i64>(row, 0) == Ok(value)) {
            return Err(FenceError::Uncertain);
        }
        let now = self.status()?;
        if confirms(&now, instance, epoch, grants.is_some()) {
            Ok(now)
        } else {
            Err(FenceError::Refused)
        }
    }
}

/// Someone newer may already have moved on; that is not this caller's state.
fn confirms(now: &FenceStatus, instance: &str, epoch: u64, granting: bool) -> bool {
    now.instance.as_deref() == Some(instance)
        && now.epoch == epoch
        && now.open_here
        && (now.granted || !granting)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_documented_codes_are_definite() {
        assert_eq!(fault("GC003", None), FenceError::Refused);
        assert_eq!(fault("GC004", None), FenceError::WrongInstance);
        assert_eq!(fault("22023", None), FenceError::Invalid);
        for code in ["42501", "55P03", "57014", "57P01", "40001", ""] {
            assert_eq!(fault(code, None), FenceError::Uncertain);
        }
    }

    #[test]
    fn a_change_is_confirmed_only_by_the_state_it_asked_for() {
        let now = |instance: &str, epoch, open_here, granted| FenceStatus {
            instance: Some(instance.into()),
            epoch,
            open_here,
            granted,
        };
        assert!(confirms(&now("a", 2, true, true), "a", 2, true));
        assert!(confirms(&now("a", 2, true, false), "a", 2, false));
        assert!(!confirms(&now("a", 2, true, false), "a", 2, true));
        for other in [now("b", 2, true, true), now("a", 3, true, true)] {
            assert!(!confirms(&other, "a", 2, true));
        }
        assert!(!confirms(&now("a", 2, false, true), "a", 2, true));
    }
}
