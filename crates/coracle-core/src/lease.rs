use coracle_ports::{ApiError, Lease};

pub fn compute_lease_expiry(_renew_time_ms: u64, _lease_duration_ms: u64) -> Result<u64, ApiError> {
    Err(ApiError::Invalid {
        reason: "not yet implemented".to_owned(),
    })
}

pub fn is_lease_valid(_now_ms: u64, _lease: &Lease) -> Result<bool, ApiError> {
    Err(ApiError::Invalid {
        reason: "not yet implemented".to_owned(),
    })
}
