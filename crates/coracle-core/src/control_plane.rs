use coracle_ports::{
    ApiError, AuthzRequest, CallerIdentity, ClockPort, DiscoveryDocument, FacetId, FacetIntent,
    FacetSupervisorPort, KubeObject, Lease, NodeCondition, ObjectList, ObjectMeta, Pod, PodPhase,
    ResourceKey, ResourceKind, ResourceVersion, RoleBinding, StateStorePort, SupervisorState, Verb,
    WatchBatch, WatchBusPort, WatchEvent, WatchEventKind, WatchOptions,
};
use std::collections::BTreeMap;

use crate::authz::Authorizer;
use crate::lease::{compute_lease_expiry, is_lease_valid};
use crate::meta::{check_cas, validate_meta};
use crate::selector::{FieldSelector, LabelSelector};
use crate::watch::project_watch_event;

/// Result of applying one durable Parent -> Child Facet intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntentOutcome {
    /// Converged; remove from the queue.
    Applied,
    /// No longer applicable (target gone or superseded); remove from the queue.
    Dropped,
    /// Not yet applicable (facet unavailable / finalizers remain); keep queued.
    Retain,
}

/// Hexagonal Kubernetes Control Plane core operating strictly through zero-I/O port traits.
///
/// Enforces Invariants P1-P7 across both Adapter 1 (Cloudflare DO+Facets) and
/// Adapter 2 (Standalone Isolated Runtime: Native Supervisor + Wasmtime Child Facets).
#[derive(Debug)]
pub struct ControlPlane<S, W, C, F> {
    store: S,
    watch_bus: W,
    clock: C,
    facets: F,
    authorizer: Authorizer,
    /// Parent Supervisor authoritative single-bind Pod -> Node table (Invariant P4).
    authoritative_bindings: BTreeMap<(String, String), String>,
    /// Durable Parent Supervisor -> Child Facet idempotent reconciliation queue (Invariant P3).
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

    /// Returns minimal Kubernetes Discovery document for `kubelet` and `kubectl` bootstrap.
    pub fn discovery(&self, caller: &CallerIdentity) -> Result<DiscoveryDocument, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Get,
                resource: ResourceKind::Node,
                namespace: None,
                name: None,
                subresource: None,
                field_selector: None,
                is_discovery: true,
            },
        )?;

        Ok(DiscoveryDocument {
            server_version: "v1.31.0-coracle".to_owned(),
            api_versions: vec!["v1".to_owned()],
            groups: vec!["coordination.k8s.io/v1".to_owned()],
        })
    }

    /// Creates a Kubernetes object in either the Parent Supervisor (cluster-scoped)
    /// or its namespace-isolated Child Facet with a strictly monotonic `resourceVersion` (P1).
    pub fn create(
        &mut self,
        caller: &CallerIdentity,
        mut obj: KubeObject,
    ) -> Result<KubeObject, ApiError> {
        let kind = obj.kind();
        validate_meta(kind, obj.meta())?;

        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Create,
                resource: kind,
                namespace: obj.meta().namespace.clone(),
                name: Some(obj.meta().name.clone()),
                subresource: None,
                field_selector: None,
                is_discovery: false,
            },
        )?;

        let key = obj.key();
        if self.read_object(&key)?.is_some() {
            return Err(ApiError::AlreadyExists {
                kind,
                name: key.name,
            });
        }

        let rv = self.store.allocate_rv()?;
        if obj.meta().uid.is_empty() {
            obj.meta_mut().uid = format!("uid-{}", rv.value());
        }
        obj.meta_mut().resource_version = rv;

        self.write_object(&key, obj.clone())?;
        if kind == ResourceKind::Namespace {
            let facet = FacetId::Namespace(key.name);
            let _ = self.facets.get(&facet);
        }

        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Added,
            resource_version: rv,
            resource_kind: kind,
            namespace: obj.meta().namespace.clone(),
            object: Some(obj.clone()),
            prev_object: None,
        })?;

        Ok(obj)
    }

    /// Retrieves a single object after fail-closed `NodeRestriction`/RBAC authorization (P5).
    pub fn get(&self, caller: &CallerIdentity, key: &ResourceKey) -> Result<KubeObject, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Get,
                resource: key.kind,
                namespace: key.namespace.clone(),
                name: Some(key.name.clone()),
                subresource: None,
                field_selector: None,
                is_discovery: false,
            },
        )?;

        self.read_object(key)?.ok_or_else(|| ApiError::NotFound {
            kind: key.kind,
            name: key.name.clone(),
        })
    }

    /// Lists objects with optional `fieldSelector` and `labelSelector` filtering.
    pub fn list(
        &self,
        caller: &CallerIdentity,
        kind: ResourceKind,
        namespace: Option<&str>,
        field_selector: Option<&str>,
        label_selector: Option<&str>,
    ) -> Result<ObjectList, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::List,
                resource: kind,
                namespace: namespace.map(str::to_owned),
                name: None,
                subresource: None,
                field_selector: field_selector.map(str::to_owned),
                is_discovery: false,
            },
        )?;

        let field_sel = match field_selector {
            Some(raw) => Some(FieldSelector::parse(raw)?),
            None => None,
        };
        let label_sel = match label_selector {
            Some(raw) => Some(LabelSelector::parse(raw)?),
            None => None,
        };

        let raw_items = self.read_list(kind, namespace)?;
        let items = raw_items
            .into_iter()
            .filter(|obj| {
                field_sel.as_ref().is_none_or(|fs| fs.matches(obj))
                    && label_sel.as_ref().is_none_or(|ls| ls.matches(obj))
            })
            .collect();

        Ok(ObjectList {
            items,
            resource_version: self.store.current_rv(),
        })
    }

    /// Updates an object using strict CAS optimistic locking on `expected_rv` (P1: 409 Conflict).
    pub fn update_cas(
        &mut self,
        caller: &CallerIdentity,
        mut obj: KubeObject,
        expected_rv: ResourceVersion,
    ) -> Result<KubeObject, ApiError> {
        let kind = obj.kind();
        validate_meta(kind, obj.meta())?;

        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Update,
                resource: kind,
                namespace: obj.meta().namespace.clone(),
                name: Some(obj.meta().name.clone()),
                subresource: None,
                field_selector: None,
                is_discovery: false,
            },
        )?;

        let key = obj.key();
        let current = self.read_object(&key)?.ok_or_else(|| ApiError::NotFound {
            kind,
            name: key.name.clone(),
        })?;

        check_cas(expected_rv, current.meta().resource_version)?;

        let next_rv = self.store.allocate_rv()?;
        obj.meta_mut().uid = current.meta().uid.clone();
        obj.meta_mut().resource_version = next_rv;

        self.write_object(&key, obj.clone())?;
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Modified,
            resource_version: next_rv,
            resource_kind: kind,
            namespace: obj.meta().namespace.clone(),
            object: Some(obj.clone()),
            prev_object: Some(current),
        })?;

        Ok(obj)
    }

    /// Updates `pod.status.phase` (e.g. `Pending` -> `Running`) via CAS with `NodeRestriction`.
    pub fn update_pod_status(
        &mut self,
        caller: &CallerIdentity,
        namespace: &str,
        name: &str,
        phase: PodPhase,
        expected_rv: ResourceVersion,
    ) -> Result<Pod, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Patch,
                resource: ResourceKind::Pod,
                namespace: Some(namespace.to_owned()),
                name: Some(name.to_owned()),
                subresource: Some("status".to_owned()),
                field_selector: None,
                is_discovery: false,
            },
        )?;

        let key = ResourceKey::namespaced(ResourceKind::Pod, namespace, name);
        let existing = self.read_object(&key)?.ok_or_else(|| ApiError::NotFound {
            kind: ResourceKind::Pod,
            name: name.to_owned(),
        })?;
        let KubeObject::Pod(mut pod) = existing else {
            return Err(ApiError::Invalid {
                reason: "stored object is not a Pod".to_owned(),
            });
        };

        check_cas(expected_rv, pod.meta.resource_version)?;
        let prev = KubeObject::Pod(pod.clone());
        let next_rv = self.store.allocate_rv()?;
        pod.phase = phase;
        pod.meta.resource_version = next_rv;

        let wrapped = KubeObject::Pod(pod.clone());
        self.write_object(&key, wrapped.clone())?;
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Modified,
            resource_version: next_rv,
            resource_kind: ResourceKind::Pod,
            namespace: Some(namespace.to_owned()),
            object: Some(wrapped),
            prev_object: Some(prev),
        })?;

        Ok(pod)
    }

    /// Removes a Finalizer from a Pod via CAS; if deleting and no Finalizers remain,
    /// enqueues durable `FinalizeDelete` intent for idempotent Parent <-> Facet GC (P3).
    pub fn remove_pod_finalizer(
        &mut self,
        caller: &CallerIdentity,
        namespace: &str,
        name: &str,
        finalizer: &str,
        expected_rv: ResourceVersion,
    ) -> Result<Pod, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Patch,
                resource: ResourceKind::Pod,
                namespace: Some(namespace.to_owned()),
                name: Some(name.to_owned()),
                subresource: Some("finalizers".to_owned()),
                field_selector: None,
                is_discovery: false,
            },
        )?;

        let key = ResourceKey::namespaced(ResourceKind::Pod, namespace, name);
        let existing = self.read_object(&key)?.ok_or_else(|| ApiError::NotFound {
            kind: ResourceKind::Pod,
            name: name.to_owned(),
        })?;
        let KubeObject::Pod(mut pod) = existing else {
            return Err(ApiError::Invalid {
                reason: "stored object is not a Pod".to_owned(),
            });
        };

        check_cas(expected_rv, pod.meta.resource_version)?;
        let prev = KubeObject::Pod(pod.clone());
        let next_rv = self.store.allocate_rv()?;
        pod.meta.finalizers.retain(|f| f != finalizer);
        pod.meta.resource_version = next_rv;

        let wrapped = KubeObject::Pod(pod.clone());
        self.write_object(&key, wrapped.clone())?;
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Modified,
            resource_version: next_rv,
            resource_kind: ResourceKind::Pod,
            namespace: Some(namespace.to_owned()),
            object: Some(wrapped),
            prev_object: Some(prev),
        })?;

        if pod.meta.deletion_timestamp.is_some() && pod.meta.finalizers.is_empty() {
            self.enqueue_intent(FacetIntent::FinalizeDelete {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                uid: pod.meta.uid.clone(),
                target_rv: next_rv,
            })?;
        }

        Ok(pod)
    }

    /// Accepts a Pod deletion request on the Parent Supervisor by recording a durable
    /// `MarkDeleting` GC intent, then attempts best-effort delivery to the Child Facet (P3).
    ///
    /// Even if the Child Facet is currently undergoing `abort()`, the durable intent remains
    /// queued on the Parent Supervisor until `reconcile_facets()` converges it.
    pub fn delete_pod(
        &mut self,
        caller: &CallerIdentity,
        namespace: &str,
        name: &str,
    ) -> Result<ResourceVersion, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Delete,
                resource: ResourceKind::Pod,
                namespace: Some(namespace.to_owned()),
                name: Some(name.to_owned()),
                subresource: None,
                field_selector: None,
                is_discovery: false,
            },
        )?;

        let facet = FacetId::Namespace(namespace.to_owned());
        let key = ResourceKey::namespaced(ResourceKind::Pod, namespace, name);
        let uid = match self.facets.facet_get(&facet, &key) {
            Ok(Some(obj)) => obj.meta().uid.clone(),
            Ok(None) => {
                return Err(ApiError::NotFound {
                    kind: ResourceKind::Pod,
                    name: name.to_owned(),
                });
            }
            Err(ApiError::FacetUnavailable { .. }) => {
                // Non-atomic boundary: Parent Supervisor durably records delete intent
                // even while the Child Facet is restarting via `abort()`.
                String::new()
            }
            Err(e) => return Err(e),
        };

        let target_rv = self.store.allocate_rv()?;
        let now = self.clock.now_millis();
        self.enqueue_intent(FacetIntent::MarkDeleting {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            uid,
            target_rv,
            deletion_timestamp: now,
        })?;

        let _ = self.reconcile_facets();
        Ok(target_rv)
    }

    /// Renews a Node's heartbeat Lease in `kube-node-lease` (P4, P6 checked expiry).
    pub fn renew_lease(
        &mut self,
        caller: &CallerIdentity,
        node_name: &str,
        lease_duration_ms: u64,
    ) -> Result<Lease, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Update,
                resource: ResourceKind::Lease,
                namespace: Some("kube-node-lease".to_owned()),
                name: Some(node_name.to_owned()),
                subresource: None,
                field_selector: None,
                is_discovery: false,
            },
        )?;

        let now = self.clock.now_millis();
        // Checked overflow guard (P6)
        let _ = compute_lease_expiry(now, lease_duration_ms)?;

        let rv = self.store.allocate_rv()?;
        let lease_key = ResourceKey::namespaced(ResourceKind::Lease, "kube-node-lease", node_name);
        let prev_lease = self.store.get(&lease_key)?;
        let uid = prev_lease
            .as_ref()
            .map_or_else(|| format!("uid-{}", rv.value()), |o| o.meta().uid.clone());
        let lease_event_kind = if prev_lease.is_some() {
            WatchEventKind::Modified
        } else {
            WatchEventKind::Added
        };

        let mut meta = ObjectMeta::new(node_name, Some("kube-node-lease".to_owned()));
        meta.uid = uid;
        meta.resource_version = rv;

        let lease = Lease {
            meta,
            holder_identity: node_name.to_owned(),
            renew_time_ms: now,
            lease_duration_ms,
        };
        self.store.put(KubeObject::Lease(lease.clone()))?;
        self.watch_bus.publish(WatchEvent {
            kind: lease_event_kind,
            resource_version: rv,
            resource_kind: ResourceKind::Lease,
            namespace: Some("kube-node-lease".to_owned()),
            object: Some(KubeObject::Lease(lease.clone())),
            prev_object: prev_lease,
        })?;

        // Mark Node Ready if registered
        let node_key = ResourceKey::cluster(ResourceKind::Node, node_name);
        if let Some(KubeObject::Node(mut node)) = self.store.get(&node_key)? {
            if !node.ready {
                let prev_node = KubeObject::Node(node.clone());
                let node_rv = self.store.allocate_rv()?;
                node.ready = true;
                node.meta.resource_version = node_rv;
                node.conditions = vec![NodeCondition {
                    condition_type: "Ready".to_owned(),
                    status: "True".to_owned(),
                }];
                self.store.put(KubeObject::Node(node.clone()))?;
                self.watch_bus.publish(WatchEvent {
                    kind: WatchEventKind::Modified,
                    resource_version: node_rv,
                    resource_kind: ResourceKind::Node,
                    namespace: None,
                    object: Some(KubeObject::Node(node)),
                    prev_object: Some(prev_node),
                })?;
            }
        }

        Ok(lease)
    }

    /// Scans registered Nodes and marks any Node with an expired Lease as `NotReady` (P4).
    pub fn reconcile_leases(&mut self) -> Result<Vec<String>, ApiError> {
        let now = self.clock.now_millis();
        let nodes = self.store.list(ResourceKind::Node, None)?;
        let mut newly_not_ready = Vec::new();

        for obj in nodes {
            let KubeObject::Node(mut node) = obj else {
                continue;
            };
            if !node.ready {
                continue;
            }
            let lease_key =
                ResourceKey::namespaced(ResourceKind::Lease, "kube-node-lease", &node.meta.name);
            let valid = match self.store.get(&lease_key)? {
                Some(KubeObject::Lease(lease)) => is_lease_valid(now, &lease)?,
                _ => false,
            };
            if !valid {
                let prev_node = KubeObject::Node(node.clone());
                let rv = self.store.allocate_rv()?;
                node.ready = false;
                node.meta.resource_version = rv;
                node.conditions = vec![NodeCondition {
                    condition_type: "Ready".to_owned(),
                    status: "False".to_owned(),
                }];
                newly_not_ready.push(node.meta.name.clone());
                self.store.put(KubeObject::Node(node.clone()))?;
                self.watch_bus.publish(WatchEvent {
                    kind: WatchEventKind::Modified,
                    resource_version: rv,
                    resource_kind: ResourceKind::Node,
                    namespace: None,
                    object: Some(KubeObject::Node(node)),
                    prev_object: Some(prev_node),
                })?;
            }
        }

        Ok(newly_not_ready)
    }

    /// Minimal Scheduler enforcing single-bind onto Ready, lease-valid Nodes (Invariant P4).
    pub fn schedule_pending_pods(&mut self) -> Result<Vec<(String, String, String)>, ApiError> {
        let now = self.clock.now_millis();
        let mut eligible_nodes: Vec<String> = Vec::new();
        for obj in self.store.list(ResourceKind::Node, None)? {
            let KubeObject::Node(node) = obj else {
                continue;
            };
            if !node.ready {
                continue;
            }
            let lease_key =
                ResourceKey::namespaced(ResourceKind::Lease, "kube-node-lease", &node.meta.name);
            let valid = match self.store.get(&lease_key)? {
                Some(KubeObject::Lease(lease)) => is_lease_valid(now, &lease)?,
                _ => false,
            };
            if valid {
                eligible_nodes.push(node.meta.name);
            }
        }
        eligible_nodes.sort();
        if eligible_nodes.is_empty() {
            return Ok(Vec::new());
        }

        // Count current authoritative bindings per node for deterministic load balance
        let mut load: BTreeMap<String, usize> =
            eligible_nodes.iter().map(|n| (n.clone(), 0usize)).collect();
        for bound_node in self.authoritative_bindings.values() {
            if let Some(count) = load.get_mut(bound_node) {
                *count = count.saturating_add(1);
            }
        }

        let mut scheduled = Vec::new();
        let facets = self.facets.active_facets();
        for facet in facets {
            let FacetId::Namespace(ns) = facet.clone() else {
                continue;
            };
            let Ok(objs) = self.facets.facet_list(&facet, ResourceKind::Pod) else {
                continue;
            };
            for obj in objs {
                let KubeObject::Pod(pod) = obj else {
                    continue;
                };
                let bind_key = (ns.clone(), pod.meta.name.clone());
                if pod.spec.node_name.is_some()
                    || pod.meta.deletion_timestamp.is_some()
                    || self.authoritative_bindings.contains_key(&bind_key)
                    || self.has_delete_intent(&ns, &pod.meta.name)
                {
                    continue;
                }

                // Deterministic tie-breaking: fewest bound pods, then lexicographical node name
                let Some(chosen_node) = eligible_nodes
                    .iter()
                    .min_by_key(|n| (load.get(*n).copied().unwrap_or(usize::MAX), (*n).as_str()))
                    .cloned()
                else {
                    continue;
                };

                let target_rv = self.store.allocate_rv()?;
                self.authoritative_bindings
                    .insert(bind_key, chosen_node.clone());
                if let Some(c) = load.get_mut(&chosen_node) {
                    *c = c.saturating_add(1);
                }
                self.enqueue_intent(FacetIntent::BindPod {
                    namespace: ns.clone(),
                    name: pod.meta.name.clone(),
                    uid: pod.meta.uid.clone(),
                    target_rv,
                    node_name: chosen_node.clone(),
                })?;
                scheduled.push((ns.clone(), pod.meta.name, chosen_node));
            }
        }

        let _ = self.reconcile_facets();
        Ok(scheduled)
    }

    /// Idempotently reconciles queued Parent Supervisor -> Child Facet intents (Invariant P3).
    ///
    /// Intents targeting currently aborted (`FacetUnavailable`) Child Facets remain durably
    /// queued and converge cleanly once the facet recovers. An intent whose application fails
    /// with any other error is also retained (never silently dropped) and the first error is
    /// returned after every other intent has been attempted.
    pub fn reconcile_facets(&mut self) -> Result<usize, ApiError> {
        let before = self.supervisor_state();
        let pending = core::mem::take(&mut self.intent_queue);
        let mut remaining = Vec::new();
        let mut applied = 0usize;
        let mut first_error: Option<ApiError> = None;

        for intent in pending {
            match self.apply_intent(&intent) {
                Ok(IntentOutcome::Applied) => applied = applied.saturating_add(1),
                Ok(IntentOutcome::Dropped) => {}
                Ok(IntentOutcome::Retain) => remaining.push(intent),
                Err(e) => {
                    remaining.push(intent);
                    if first_error.is_none() {
                        first_error = Some(e);
                    }
                }
            }
        }

        // Preserve any intents appended during reconciliation
        remaining.append(&mut self.intent_queue);
        self.intent_queue = remaining;
        if self.supervisor_state() != before {
            self.persist_supervisor_state()?;
        }
        match first_error {
            Some(e) => Err(e),
            None => Ok(applied),
        }
    }

    fn apply_intent(&mut self, intent: &FacetIntent) -> Result<IntentOutcome, ApiError> {
        match intent {
            FacetIntent::BindPod {
                namespace,
                name,
                node_name,
                ..
            } => {
                let facet = FacetId::Namespace(namespace.clone());
                let key = ResourceKey::namespaced(ResourceKind::Pod, namespace, name);
                match self.facets.facet_get(&facet, &key) {
                    Err(ApiError::FacetUnavailable { .. }) => Ok(IntentOutcome::Retain),
                    Err(e) => Err(e),
                    Ok(None) => {
                        self.authoritative_bindings
                            .remove(&(namespace.clone(), name.clone()));
                        Ok(IntentOutcome::Dropped)
                    }
                    Ok(Some(KubeObject::Pod(mut pod))) => {
                        if pod.spec.node_name.as_deref() == Some(node_name.as_str()) {
                            // Already reconciled (idempotent)
                            return Ok(IntentOutcome::Applied);
                        }
                        if pod.meta.deletion_timestamp.is_some() {
                            return Ok(IntentOutcome::Dropped);
                        }
                        let prev = KubeObject::Pod(pod.clone());
                        let rv = self.store.allocate_rv()?;
                        pod.spec.node_name = Some(node_name.clone());
                        pod.meta.resource_version = rv;
                        let wrapped = KubeObject::Pod(pod);
                        self.facets.facet_put(&facet, wrapped.clone())?;
                        self.watch_bus.publish(WatchEvent {
                            kind: WatchEventKind::Modified,
                            resource_version: rv,
                            resource_kind: ResourceKind::Pod,
                            namespace: Some(namespace.clone()),
                            object: Some(wrapped),
                            prev_object: Some(prev),
                        })?;
                        Ok(IntentOutcome::Applied)
                    }
                    Ok(Some(_)) => Ok(IntentOutcome::Dropped),
                }
            }
            FacetIntent::MarkDeleting {
                namespace,
                name,
                deletion_timestamp,
                ..
            } => {
                let facet = FacetId::Namespace(namespace.clone());
                let key = ResourceKey::namespaced(ResourceKind::Pod, namespace, name);
                match self.facets.facet_get(&facet, &key) {
                    Err(ApiError::FacetUnavailable { .. }) => Ok(IntentOutcome::Retain),
                    Err(e) => Err(e),
                    Ok(None) => {
                        self.authoritative_bindings
                            .remove(&(namespace.clone(), name.clone()));
                        Ok(IntentOutcome::Applied)
                    }
                    Ok(Some(KubeObject::Pod(mut pod))) => {
                        if pod.meta.deletion_timestamp.is_none() {
                            let prev = KubeObject::Pod(pod.clone());
                            let rv = self.store.allocate_rv()?;
                            pod.meta.deletion_timestamp = Some(*deletion_timestamp);
                            pod.meta.resource_version = rv;
                            let wrapped = KubeObject::Pod(pod.clone());
                            self.facets.facet_put(&facet, wrapped.clone())?;
                            self.watch_bus.publish(WatchEvent {
                                kind: WatchEventKind::Modified,
                                resource_version: rv,
                                resource_kind: ResourceKind::Pod,
                                namespace: Some(namespace.clone()),
                                object: Some(wrapped),
                                prev_object: Some(prev),
                            })?;
                        }
                        if pod.meta.finalizers.is_empty() {
                            // No finalizers left -> physically garbage collect now
                            self.physically_delete_pod(&facet, &key, pod)?;
                        }
                        Ok(IntentOutcome::Applied)
                    }
                    Ok(Some(_)) => Ok(IntentOutcome::Dropped),
                }
            }
            FacetIntent::FinalizeDelete {
                namespace, name, ..
            } => {
                let facet = FacetId::Namespace(namespace.clone());
                let key = ResourceKey::namespaced(ResourceKind::Pod, namespace, name);
                match self.facets.facet_get(&facet, &key) {
                    Err(ApiError::FacetUnavailable { .. }) => Ok(IntentOutcome::Retain),
                    Err(e) => Err(e),
                    Ok(None) => {
                        self.authoritative_bindings
                            .remove(&(namespace.clone(), name.clone()));
                        Ok(IntentOutcome::Applied)
                    }
                    Ok(Some(KubeObject::Pod(pod))) => {
                        if !pod.meta.finalizers.is_empty() {
                            // P3 Finalizer Safety: never delete while Finalizers remain
                            return Ok(IntentOutcome::Retain);
                        }
                        self.physically_delete_pod(&facet, &key, pod)?;
                        Ok(IntentOutcome::Applied)
                    }
                    Ok(Some(_)) => Ok(IntentOutcome::Dropped),
                }
            }
        }
    }

    fn physically_delete_pod(
        &mut self,
        facet: &FacetId,
        key: &ResourceKey,
        pod: Pod,
    ) -> Result<(), ApiError> {
        let del_rv = self.store.allocate_rv()?;
        let _ = self.facets.facet_delete(facet, key)?;
        let namespace = key.namespace.clone().unwrap_or_default();
        self.authoritative_bindings
            .remove(&(namespace.clone(), key.name.clone()));
        let mut last = pod;
        let prev = KubeObject::Pod(last.clone());
        last.meta.resource_version = del_rv;
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Deleted,
            resource_version: del_rv,
            resource_kind: ResourceKind::Pod,
            namespace: Some(namespace),
            object: Some(KubeObject::Pod(last)),
            prev_object: Some(prev),
        })
    }

    /// Returns a snapshot of the Parent Supervisor's durable reconciliation state.
    #[must_use]
    pub fn supervisor_state(&self) -> SupervisorState {
        SupervisorState {
            intents: self.intent_queue.clone(),
            bindings: self
                .authoritative_bindings
                .iter()
                .map(|((ns, name), node)| (ns.clone(), name.clone(), node.clone()))
                .collect(),
        }
    }

    /// Restores pending intents and the single-bind table persisted by a previous
    /// Parent Supervisor process (restart replay, Invariants P3 & P4).
    pub fn restore_supervisor_state(&mut self) -> Result<(), ApiError> {
        if let Some(state) = self.store.load_supervisor_state()? {
            for intent in state.intents {
                if !self.intent_queue.contains(&intent) {
                    self.intent_queue.push(intent);
                }
            }
            for (ns, name, node) in state.bindings {
                self.authoritative_bindings.insert((ns, name), node);
            }
        }
        Ok(())
    }

    fn persist_supervisor_state(&mut self) -> Result<(), ApiError> {
        let state = self.supervisor_state();
        self.store.save_supervisor_state(&state)
    }

    /// Streams causal Watch events from `opts.from_rv` with optional selectors and Bookmarks (P2).
    ///
    /// Fails closed with HTTP 410 Gone if `opts.from_rv < watch_bus.compacted_rv()`.
    pub fn watch(
        &self,
        caller: &CallerIdentity,
        opts: &WatchOptions,
    ) -> Result<WatchBatch, ApiError> {
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb: Verb::Watch,
                resource: opts.kind,
                namespace: opts.namespace.clone(),
                name: None,
                subresource: None,
                field_selector: opts.field_selector.clone(),
                is_discovery: false,
            },
        )?;

        let field_sel = match opts.field_selector.as_deref() {
            Some(raw) => Some(FieldSelector::parse(raw)?),
            None => None,
        };
        let label_sel = match opts.label_selector.as_deref() {
            Some(raw) => Some(LabelSelector::parse(raw)?),
            None => None,
        };

        let raw_events = self.watch_bus.events_since(opts.from_rv)?;
        let matcher = |obj: &KubeObject| {
            field_sel.as_ref().is_none_or(|fs| fs.matches(obj))
                && label_sel.as_ref().is_none_or(|ls| ls.matches(obj))
        };
        let mut events: Vec<WatchEvent> = raw_events
            .iter()
            .filter(|ev| {
                ev.resource_kind == opts.kind
                    && (opts.namespace.is_none() || ev.namespace == opts.namespace)
            })
            .filter_map(|ev| project_watch_event(ev, matcher))
            .collect();

        let latest_rv = self.store.current_rv();
        if opts.allow_bookmarks {
            // Invariant P6: Bookmarks carry ONLY metadata RV, never any Secret payload
            events.push(WatchEvent {
                kind: WatchEventKind::Bookmark,
                resource_version: latest_rv,
                resource_kind: opts.kind,
                namespace: opts.namespace.clone(),
                object: None,
                prev_object: None,
            });
        }

        Ok(WatchBatch { events, latest_rv })
    }

    /// Advances the Watch compaction horizon; subsequent resumes before `through_rv` return 410 Gone.
    pub fn compact_watch_history(&mut self, through_rv: ResourceVersion) -> Result<(), ApiError> {
        self.watch_bus.compact_through(through_rv)
    }

    fn authorize(&self, caller: &CallerIdentity, req: AuthzRequest) -> Result<(), ApiError> {
        let pods_on_node = match caller {
            CallerIdentity::Node(node_name) => self.pods_bound_to_node(node_name),
            _ => Vec::new(),
        };
        self.authorizer.authorize(&req, &pods_on_node)
    }

    fn pods_bound_to_node(&self, node_name: &str) -> Vec<Pod> {
        let mut pods = Vec::new();
        for facet in self.facets.active_facets() {
            if let Ok(objs) = self.facets.facet_list(&facet, ResourceKind::Pod) {
                for obj in objs {
                    if let KubeObject::Pod(pod) = obj {
                        if pod.spec.node_name.as_deref() == Some(node_name) {
                            pods.push(pod);
                        }
                    }
                }
            }
        }
        pods
    }

    fn read_object(&self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        match key.facet_id() {
            FacetId::Cluster => self.store.get(key),
            facet @ FacetId::Namespace(_) => self.facets.facet_get(&facet, key),
        }
    }

    fn write_object(&mut self, key: &ResourceKey, obj: KubeObject) -> Result<(), ApiError> {
        match key.facet_id() {
            FacetId::Cluster => self.store.put(obj),
            facet @ FacetId::Namespace(_) => {
                self.facets.get(&facet)?;
                self.facets.facet_put(&facet, obj)
            }
        }
    }

    fn read_list(
        &self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> Result<Vec<KubeObject>, ApiError> {
        if kind.is_cluster_scoped() {
            return self.store.list(kind, namespace);
        }
        if let Some(ns) = namespace {
            let facet = FacetId::Namespace(ns.to_owned());
            return self.facets.facet_list(&facet, kind);
        }
        let mut all = Vec::new();
        for facet in self.facets.active_facets() {
            if matches!(facet, FacetId::Namespace(_)) {
                all.extend(self.facets.facet_list(&facet, kind)?);
            }
        }
        Ok(all)
    }

    /// Enqueues an intent and durably persists it before the caller acknowledges (P3).
    fn enqueue_intent(&mut self, intent: FacetIntent) -> Result<(), ApiError> {
        if !self.intent_queue.contains(&intent) {
            self.intent_queue.push(intent);
        }
        self.persist_supervisor_state()
    }

    fn has_delete_intent(&self, namespace: &str, name: &str) -> bool {
        self.intent_queue.iter().any(|intent| match intent {
            FacetIntent::MarkDeleting {
                namespace: ns,
                name: n,
                ..
            }
            | FacetIntent::FinalizeDelete {
                namespace: ns,
                name: n,
                ..
            } => ns == namespace && n == name,
            FacetIntent::BindPod { .. } => false,
        })
    }
}
