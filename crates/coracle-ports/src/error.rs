use core::fmt;
use serde::{Deserialize, Serialize};

use crate::types::{FacetId, ResourceKind, ResourceVersion};

/// Structured Kubernetes-compatible API error returned by `coracle-core`.
///
/// Invariant P6 guarantees that no error variant ever embeds raw Secret values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApiError {
    /// HTTP 409 Conflict — optimistic concurrency (CAS) mismatch on `resourceVersion`.
    Conflict {
        message: String,
        current_rv: Option<ResourceVersion>,
    },
    /// HTTP 409 Conflict — resource already exists on Create.
    AlreadyExists { kind: ResourceKind, name: String },
    /// HTTP 410 Gone — requested Watch `resourceVersion` predates compaction horizon.
    Gone {
        compacted_rv: ResourceVersion,
        requested_rv: ResourceVersion,
    },
    /// HTTP 403 Forbidden — fail-closed `NodeRestriction` or RBAC denial.
    Forbidden { reason: String },
    /// HTTP 404 Not Found — requested resource does not exist.
    NotFound { kind: ResourceKind, name: String },
    /// HTTP 422 Unprocessable Entity — malformed input, selector, or metadata.
    Invalid { reason: String },
    /// HTTP 500 Internal Server Error — checked arithmetic overflow guard (Invariant P6).
    Overflow { context: String },
    /// HTTP 503 Service Unavailable — Child Facet is currently restarting (`abort()`).
    FacetUnavailable { facet: FacetId },
    /// HTTP 504 Timeout (`ResourceVersionTooLarge`) — a LIST/Watch asked for a
    /// `resourceVersion` the store has not reached yet; the client must retry later.
    TooLargeResourceVersion {
        requested_rv: ResourceVersion,
        current_rv: ResourceVersion,
    },
}

impl ApiError {
    /// Returns the HTTP status code matching Kubernetes API server conventions.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Conflict { .. } | Self::AlreadyExists { .. } => 409,
            Self::Gone { .. } => 410,
            Self::Forbidden { .. } => 403,
            Self::NotFound { .. } => 404,
            Self::Invalid { .. } => 422,
            Self::Overflow { .. } => 500,
            Self::FacetUnavailable { .. } => 503,
            Self::TooLargeResourceVersion { .. } => 504,
        }
    }
}

impl fmt::Debug for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict {
                message,
                current_rv,
            } => f
                .debug_struct("Conflict")
                .field("message", message)
                .field("current_rv", current_rv)
                .finish(),
            Self::AlreadyExists { kind, name } => f
                .debug_struct("AlreadyExists")
                .field("kind", kind)
                .field("name", name)
                .finish(),
            Self::Gone {
                compacted_rv,
                requested_rv,
            } => f
                .debug_struct("Gone")
                .field("compacted_rv", compacted_rv)
                .field("requested_rv", requested_rv)
                .finish(),
            Self::Forbidden { reason } => {
                f.debug_struct("Forbidden").field("reason", reason).finish()
            }
            Self::NotFound { kind, name } => f
                .debug_struct("NotFound")
                .field("kind", kind)
                .field("name", name)
                .finish(),
            Self::Invalid { reason } => f.debug_struct("Invalid").field("reason", reason).finish(),
            Self::Overflow { context } => f
                .debug_struct("Overflow")
                .field("context", context)
                .finish(),
            Self::FacetUnavailable { facet } => f
                .debug_struct("FacetUnavailable")
                .field("facet", facet)
                .finish(),
            Self::TooLargeResourceVersion {
                requested_rv,
                current_rv,
            } => f
                .debug_struct("TooLargeResourceVersion")
                .field("requested_rv", requested_rv)
                .field("current_rv", current_rv)
                .finish(),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict {
                message,
                current_rv,
            } => write!(f, "409 Conflict ({current_rv:?}): {message}"),
            Self::AlreadyExists { kind, name } => {
                write!(f, "409 AlreadyExists: {kind:?} '{name}' already exists")
            }
            Self::Gone {
                compacted_rv,
                requested_rv,
            } => write!(
                f,
                "410 Gone: requested resourceVersion {} < compacted {}",
                requested_rv.value(),
                compacted_rv.value()
            ),
            Self::Forbidden { reason } => write!(f, "403 Forbidden: {reason}"),
            Self::NotFound { kind, name } => write!(f, "404 NotFound: {kind:?} '{name}'"),
            Self::Invalid { reason } => write!(f, "422 Invalid: {reason}"),
            Self::Overflow { context } => write!(f, "500 Overflow: {context}"),
            Self::FacetUnavailable { facet } => {
                write!(f, "503 FacetUnavailable: facet {facet:?} is unavailable")
            }
            Self::TooLargeResourceVersion {
                requested_rv,
                current_rv,
            } => write!(
                f,
                "504 Timeout: Too large resource version: {}, current: {}",
                requested_rv.value(),
                current_rv.value()
            ),
        }
    }
}

impl std::error::Error for ApiError {}
