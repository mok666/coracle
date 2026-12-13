use serde::{Deserialize, Serialize};

use crate::auth::CallerIdentity;
use crate::error::ApiError;
use crate::types::{FacetId, KubeObject, ResourceKey, ResourceKind, ResourceVersion, WatchEvent};

/// Deterministic logical/epoch clock port (zero OS system clock access in core).
pub trait ClockPort {
    fn now_millis(&self) -> u64;
}

/// Authentication port extracting verified caller claims from edge/transport credentials.
pub trait AuthnPort {
    fn authenticate(&self, raw_credential: &str) -> CallerIdentity;
}

/// Cluster-scoped persistent storage port (Parent Supervisor SQLite + global monotonic RV).
pub trait StateStorePort {
    fn current_rv(&self) -> ResourceVersion;
    fn allocate_rv(&mut self) -> Result<ResourceVersion, ApiError>;
    fn get(&self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError>;
    fn list(
        &self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> Result<Vec<KubeObject>, ApiError>;
    fn put(&mut self, obj: KubeObject) -> Result<(), ApiError>;
    fn delete(&mut self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError>;

    /// Durably persists the Parent Supervisor's reconciliation state (pending
    /// `FacetIntent`s and authoritative single-bind table) so that a process restart
    /// replays it instead of silently dropping accepted deletes/binds (P3, P4).
    ///
    /// The default implementation keeps state volatile (in-memory test doubles).
    fn save_supervisor_state(&mut self, _state: &SupervisorState) -> Result<(), ApiError> {
        Ok(())
    }

    /// Loads the Parent Supervisor's previously persisted reconciliation state.
    fn load_supervisor_state(&self) -> Result<Option<SupervisorState>, ApiError> {
        Ok(None)
    }
}

/// Durable Parent Supervisor reconciliation snapshot (Invariants P3 & P4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupervisorState {
    /// Pending idempotent Parent -> Child Facet intents, in enqueue order.
    pub intents: Vec<FacetIntent>,
    /// Authoritative single-bind table: `(namespace, pod name, node name)`.
    pub bindings: Vec<(String, String, String)>,
}

/// Causal Watch event log and compaction horizon port (Invariant P2).
pub trait WatchBusPort {
    fn publish(&mut self, event: WatchEvent) -> Result<(), ApiError>;
    fn compact_through(&mut self, rv: ResourceVersion) -> Result<(), ApiError>;
    fn compacted_rv(&self) -> ResourceVersion;
    /// Returns all committed events strictly newer than `from_rv`, or `Err(ApiError::Gone)`
    /// if `from_rv < compacted_rv()`.
    fn events_since(&self, from_rv: ResourceVersion) -> Result<Vec<WatchEvent>, ApiError>;
}

/// Durable, idempotent Parent Supervisor <-> Child Facet reconciliation intent (Invariant P3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FacetIntent {
    BindPod {
        namespace: String,
        name: String,
        uid: String,
        target_rv: ResourceVersion,
        node_name: String,
    },
    MarkDeleting {
        namespace: String,
        name: String,
        uid: String,
        target_rv: ResourceVersion,
        deletion_timestamp: u64,
    },
    FinalizeDelete {
        namespace: String,
        name: String,
        uid: String,
        target_rv: ResourceVersion,
    },
    /// Cascading Namespace deletion: drains every object in the Child Facet (Pods honour
    /// their Finalizers), deletes the namespace's Parent-held Leases, then removes the
    /// Child Facet with its SQLite store and finally the `Namespace` object itself.
    DeleteNamespace {
        name: String,
        uid: String,
        target_rv: ResourceVersion,
    },
}

/// Symmetric Child Facet isolation and lifecycle port shared by both:
/// - Adapter 1: Cloudflare Durable Objects `ctx.facets` (`workerd` + independent DO SQLite)
/// - Adapter 2: Standalone Isolated Runtime (`wasmtime` Store/Instance + `facets/<name>.sqlite`)
pub trait FacetSupervisorPort {
    /// Ensures the Child Facet is created and available; returns `FacetUnavailable` if aborted.
    fn get(&mut self, facet: &FacetId) -> Result<(), ApiError>;

    /// Zero-downtime abort / crash simulation: drops volatile runtime state while
    /// preserving the Child Facet's independent durable SQLite store.
    fn abort(&mut self, facet: &FacetId) -> Result<(), ApiError>;

    /// Recovers a previously aborted Child Facet from its preserved SQLite store.
    fn recover(&mut self, facet: &FacetId) -> Result<(), ApiError>;

    /// Permanently removes the Child Facet runtime and its independent SQLite store.
    fn delete(&mut self, facet: &FacetId) -> Result<(), ApiError>;

    /// Returns whether the Child Facet is currently alive and accepting RPCs.
    fn is_alive(&self, facet: &FacetId) -> bool;

    /// Reads an object from the isolated Child Facet's SQLite store.
    fn facet_get(&self, facet: &FacetId, key: &ResourceKey)
        -> Result<Option<KubeObject>, ApiError>;

    /// Lists all objects of `kind` stored in the isolated Child Facet.
    fn facet_list(&self, facet: &FacetId, kind: ResourceKind) -> Result<Vec<KubeObject>, ApiError>;

    /// Persists an object into the isolated Child Facet's SQLite store.
    fn facet_put(&mut self, facet: &FacetId, obj: KubeObject) -> Result<(), ApiError>;

    /// Physically deletes an object from the isolated Child Facet's SQLite store.
    fn facet_delete(
        &mut self,
        facet: &FacetId,
        key: &ResourceKey,
    ) -> Result<Option<KubeObject>, ApiError>;

    /// Returns how many times this Child Facet has undergone `abort()`.
    fn facet_abort_count(&self, facet: &FacetId) -> u64;

    /// Lists currently registered Child Facets.
    fn active_facets(&self) -> Vec<FacetId>;
}
