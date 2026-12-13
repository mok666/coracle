use coracle_ports::{ApiError, ObjectMeta, ResourceKind, ResourceVersion};

const MAX_NAME_LEN: usize = 253;

fn is_valid_k8s_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return false;
    }
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    let Some(&last) = bytes.last() else {
        return false;
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

/// Validates Kubernetes `ObjectMeta` canonical invariants (panic-free, zero I/O).
pub fn validate_meta(kind: ResourceKind, meta: &ObjectMeta) -> Result<(), ApiError> {
    if !is_valid_k8s_name(&meta.name) {
        return Err(ApiError::Invalid {
            reason: format!("invalid metadata.name for {kind:?}"),
        });
    }

    match kind {
        ResourceKind::Namespace | ResourceKind::Node => {
            if meta.namespace.is_some() {
                return Err(ApiError::Invalid {
                    reason: format!("{kind:?} is cluster-scoped and must not specify namespace"),
                });
            }
        }
        ResourceKind::Lease => {
            if let Some(ns) = &meta.namespace {
                if !is_valid_k8s_name(ns) {
                    return Err(ApiError::Invalid {
                        reason: "invalid namespace on Lease".to_owned(),
                    });
                }
            }
        }
        ResourceKind::Pod
        | ResourceKind::Event
        | ResourceKind::ConfigMap
        | ResourceKind::Secret
        | ResourceKind::Service
        | ResourceKind::ServiceAccount => match &meta.namespace {
            Some(ns) if is_valid_k8s_name(ns) => {}
            _ => {
                return Err(ApiError::Invalid {
                    reason: format!("{kind:?} requires a valid metadata.namespace"),
                });
            }
        },
    }

    Ok(())
}

/// Enforces optimistic concurrency (CAS) on `resourceVersion` (Invariant P1).
///
/// Any mismatch fails closed with HTTP 409 Conflict.
pub fn check_cas(
    expected_rv: ResourceVersion,
    current_rv: ResourceVersion,
) -> Result<(), ApiError> {
    if expected_rv == current_rv {
        Ok(())
    } else {
        Err(ApiError::Conflict {
            message: format!(
                "resourceVersion mismatch: expected {}, current {}",
                expected_rv.value(),
                current_rv.value()
            ),
            current_rv: Some(current_rv),
        })
    }
}
