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

const MAX_LABEL_LEN: usize = 63;

/// RFC 1123 DNS label (`[a-z0-9]([-a-z0-9]*[a-z0-9])?`, at most 63 bytes): the
/// Kubernetes rule for Namespace names (and therefore every `metadata.namespace`).
#[must_use]
pub fn is_dns_label(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_LABEL_LEN {
        return false;
    }
    let bytes = name.as_bytes();
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    bytes.first().copied().is_some_and(alnum)
        && bytes.last().copied().is_some_and(alnum)
        && bytes.iter().all(|&b| alnum(b) || b == b'-')
}

/// RFC 1123 DNS subdomain (dot-separated DNS labels, at most 253 bytes): the
/// Kubernetes rule for most object names.
#[must_use]
pub fn is_dns_subdomain(name: &str) -> bool {
    is_valid_k8s_name(name) && name.split('.').all(is_dns_label)
}

/// Validates Kubernetes `ObjectMeta` canonical invariants (panic-free, zero I/O).
pub fn validate_meta(kind: ResourceKind, meta: &ObjectMeta) -> Result<(), ApiError> {
    let name_ok = if kind == ResourceKind::Namespace {
        // Namespace names become Child Facet identities (`facets/ns-<name>.sqlite`).
        is_dns_label(&meta.name)
    } else {
        is_dns_subdomain(&meta.name)
    };
    if !name_ok {
        return Err(ApiError::Invalid {
            reason: format!("invalid metadata.name for {kind:?}"),
        });
    }

    match kind {
        ResourceKind::Namespace | ResourceKind::Node | ResourceKind::CsiNode => {
            if meta.namespace.is_some() {
                return Err(ApiError::Invalid {
                    reason: format!("{kind:?} is cluster-scoped and must not specify namespace"),
                });
            }
        }
        ResourceKind::Lease => {
            if let Some(ns) = &meta.namespace {
                if !is_dns_label(ns) {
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
            Some(ns) if is_dns_label(ns) => {}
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
            message: "resourceVersion mismatch (CAS conflict)".to_owned(),
            current_rv: Some(current_rv),
        })
    }
}
