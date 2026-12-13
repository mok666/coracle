use coracle_ports::{ApiError, ObjectMeta, ResourceKind, ResourceVersion};

pub fn validate_meta(_kind: ResourceKind, _meta: &ObjectMeta) -> Result<(), ApiError> {
    Err(ApiError::Invalid {
        reason: "not yet implemented".to_owned(),
    })
}

pub fn check_cas(
    _expected_rv: ResourceVersion,
    _current_rv: ResourceVersion,
) -> Result<(), ApiError> {
    Err(ApiError::Invalid {
        reason: "not yet implemented".to_owned(),
    })
}
