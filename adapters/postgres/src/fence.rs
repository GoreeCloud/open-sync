//! Client for the recovery authority. It can see and advance the fence and
//! nothing else: its role has no access to synchronized data.
use crate::{cell, valid_id, AdmissionError, Config, Profile, Session};
use crate::{GATEWAY_ROLE, OWNER_ROLE, RECOVERY_ROLE};
use tokio_postgres::types::Type;

const RECOVERY: Profile = Profile {
    role: RECOVERY_ROLE,
    forbidden: [OWNER_ROLE, GATEWAY_ROLE],
    application: "open-sync-recovery",
};
const STATUS: &str = "SELECT instance, epoch, open_here FROM open_sync.recovery_fence_status()";
const ADVANCE: &str = "SELECT open_sync.advance_recovery_epoch($1,$2)";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FenceStatus {
    /// None until the first recovery claims the database.
    pub instance: Option<String>,
    pub epoch: u64,
    /// False for a new database and after a logical restore elsewhere.
    pub open_here: bool,
}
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
        let epoch = u64::try_from(epoch).map_err(|_| unknown)?;
        let claimed = instance.as_deref().map(valid_id);
        if claimed == Some(false) || claimed.is_some() != (epoch > 0) || (epoch == 0 && open_here) {
            return Err(unknown);
        }
        Ok(FenceStatus {
            instance,
            epoch,
            open_here,
        })
    }

    /// Lock out every older gateway. Waits for writes already admitted.
    pub fn advance(&mut self, instance: &str, epoch: u64) -> Result<FenceStatus, FenceError> {
        let value = i64::try_from(epoch).map_err(|_| FenceError::Invalid)?;
        if !valid_id(instance) || value == 0 {
            return Err(FenceError::Invalid);
        }
        let rows = self.session.query(
            ADVANCE,
            &[(&instance, Type::TEXT), (&value, Type::INT8)],
            FenceError::Uncertain,
            fault,
        )?;
        match rows.as_slice() {
            [row] if cell::<i64>(row, 0) == Ok(value) => Ok(FenceStatus {
                instance: Some(instance.into()),
                epoch,
                open_here: true,
            }),
            _ => Err(FenceError::Uncertain),
        }
    }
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
}
