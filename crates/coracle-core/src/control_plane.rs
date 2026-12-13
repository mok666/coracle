use coracle_ports::{
    ApiError, CallerIdentity, ClockPort, DiscoveryDocument, FacetIntent, FacetSupervisorPort,
    KubeObject, Lease, ObjectList, Pod, PodPhase, ResourceKey, ResourceKind, ResourceVersion,
    RoleBinding, StateStorePort, WatchBatch, WatchBusPort, WatchOptions,
};
use std::collections::BTreeMap;

use crate::authz::Authorizer;

/// Hexagonal Kubernetes Control Plane facade over zero-I/O ports (Phase 1a stub).
#[derive(Debug)]
pub struct ControlPlane<S, W, C, F> {
    store: S,
    watch_bus: W,
    clock: C,
    facets: F,
    authorizer: Authorizer,
    authoritative_bindings: BTreeMap<(String, String), String>,
    intent_queue: Vec<FacetIntent>,
}

impl<S, W, C, F> ControlPlane<S, W, C, F>
where
    S: StateStorePort,
    W: WatchBusPort,
    C: ClockPort,
    F: FacetSupervisorPort,
{
    #[must_use]
    pub fn new(store: S, watch_bus: W, clock: C, facets: F, bindings: Vec<RoleBinding>) -> Self {
        Self {
            store,
            watch_bus,
            clock,
            facets,
            authorizer: Authorizer::new(bindings),
            authoritative_bindings: BTreeMap::new(),
            intent_queue: Vec::new(),
        }
    }

    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    #[must_use]
    pub const fn watch_bus(&self) -> &W {
        &self.watch_bus
    }

    #[must_use]
    pub const fn clock(&self) -> &C {
        &self.clock
    }

    pub fn clock_mut(&mut self) -> &mut C {
        &mut self.clock
    }

    #[must_use]
    pub const fn facets(&self) -> &F {
        &self.facets
    }

    pub fn facets_mut(&mut self) -> &mut F {
        &mut self.facets
    }

    #[must_use]
    pub const fn authorizer(&self) -> &Authorizer {
        &self.authorizer
    }

    #[must_use]
    pub fn pending_intents(&self) -> &[FacetIntent] {
        &self.intent_queue
    }

    #[must_use]
    pub fn authoritative_binding(&self, namespace: &str, name: &str) -> Option<&str> {
        self.authoritative_bindings
            .get(&(namespace.to_owned(), name.to_owned()))
            .map(String::as_str)
    }

    pub fn discovery(&self, _caller: &CallerIdentity) -> Result<DiscoveryDocument, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn create(
        &mut self,
        _caller: &CallerIdentity,
        _obj: KubeObject,
    ) -> Result<KubeObject, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn get(
        &self,
        _caller: &CallerIdentity,
        _key: &ResourceKey,
    ) -> Result<KubeObject, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn list(
        &self,
        _caller: &CallerIdentity,
        _kind: ResourceKind,
        _namespace: Option<&str>,
        _field_selector: Option<&str>,
        _label_selector: Option<&str>,
    ) -> Result<ObjectList, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn update_cas(
        &mut self,
        _caller: &CallerIdentity,
        _obj: KubeObject,
        _expected_rv: ResourceVersion,
    ) -> Result<KubeObject, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn update_pod_status(
        &mut self,
        _caller: &CallerIdentity,
        _namespace: &str,
        _name: &str,
        _phase: PodPhase,
        _expected_rv: ResourceVersion,
    ) -> Result<Pod, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn remove_pod_finalizer(
        &mut self,
        _caller: &CallerIdentity,
        _namespace: &str,
        _name: &str,
        _finalizer: &str,
        _expected_rv: ResourceVersion,
    ) -> Result<Pod, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn delete_pod(
        &mut self,
        _caller: &CallerIdentity,
        _namespace: &str,
        _name: &str,
    ) -> Result<ResourceVersion, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn renew_lease(
        &mut self,
        _caller: &CallerIdentity,
        _node_name: &str,
        _lease_duration_ms: u64,
    ) -> Result<Lease, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn reconcile_leases(&mut self) -> Result<Vec<String>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn schedule_pending_pods(&mut self) -> Result<Vec<(String, String, String)>, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn reconcile_facets(&mut self) -> Result<usize, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn watch(
        &self,
        _caller: &CallerIdentity,
        _opts: &WatchOptions,
    ) -> Result<WatchBatch, ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }

    pub fn compact_watch_history(&mut self, _through_rv: ResourceVersion) -> Result<(), ApiError> {
        Err(ApiError::Invalid {
            reason: "not yet implemented".to_owned(),
        })
    }
}
