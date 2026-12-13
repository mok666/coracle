use coracle_ports::{ApiError, Lease};

/// Computes Lease expiration timestamp using checked arithmetic (Invariants P4 & P6).
pub fn compute_lease_expiry(renew_time_ms: u64, lease_duration_ms: u64) -> Result<u64, ApiError> {
    renew_time_ms
        .checked_add(lease_duration_ms)
        .ok_or_else(|| ApiError::Overflow {
            context: "lease expiry timestamp overflow".to_owned(),
        })
}

/// Returns `true` iff `now_ms` has not exceeded the Lease TTL expiry (`now_ms <= expiry`).
pub fn is_lease_valid(now_ms: u64, lease: &Lease) -> Result<bool, ApiError> {
    let expiry = compute_lease_expiry(lease.renew_time_ms, lease.lease_duration_ms)?;
    Ok(now_ms <= expiry)
}
