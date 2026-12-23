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

/// Namespace holding every Node heartbeat Lease (Parent Supervisor scope).
const NODE_LEASE_NAMESPACE: &str = "kube-node-lease";

/// Server-assigned `metadata.uid`, encoding the RV at which the object was created.
fn uid_for_rv(rv: ResourceVersion) -> String {
    format!("uid-{}", rv.value())
}

/// Creation RV encoded in a server-assigned uid (`None` for foreign/legacy uids).
fn creation_rv_of_uid(uid: &str) -> Option<u64> {
    uid.strip_prefix("uid-")?.parse::<u64>().ok()
}

/// Rejects a Lease whose expiry (`renewTime + leaseDurationSeconds`) cannot be computed,
/// *before* it is stored: a stored overflowing Lease would otherwise make every later
/// expiry check fail (P4, P6). Untrusted input, so this is a 422, not an internal error.
fn validate_lease_expiry(lease: &Lease) -> Result<(), ApiError> {
    compute_lease_expiry(lease.renew_time_ms, lease.lease_duration_ms)
        .map(|_| ())
        .map_err(|_| ApiError::Invalid {
            reason: "spec.renewTime + spec.leaseDurationSeconds overflows".to_owned(),
        })
}

/// Only the Node itself (or a cluster admin) can make its heartbeat mark the Node
/// `Ready`: a principal merely delegated Lease update/patch rights must not flip a Node
/// it has no authority over (P4, P5).
fn heartbeat_may_mark_ready(caller: &CallerIdentity, node_name: &str) -> bool {
    match caller {
        CallerIdentity::ClusterAdmin => true,
        CallerIdentity::Node(n) => n == node_name,
        _ => false,
    }
}

/// Whether a durable intent recorded for `intent_uid` (at `target_rv`) targets the
/// object incarnation `actual_uid` (Invariant P3 identity check).
///
/// A non-empty intent uid must match exactly. An empty uid is recorded only when the
/// DELETE was accepted while the Child Facet was unavailable; it then targets the
/// incarnation that already existed at that time, i.e. one created *before* `target_rv`.
/// A same-named object re-created afterwards is never touched.
fn intent_targets(intent_uid: &str, target_rv: ResourceVersion, actual_uid: &str) -> bool {
    if !intent_uid.is_empty() {
        return intent_uid == actual_uid;
    }
    creation_rv_of_uid(actual_uid).is_some_and(|created| created < target_rv.value())
}

/// Kubernetes `DeleteOptions.preconditions`: the caller's view of the object it means
/// to delete. A mismatch is a `409 Conflict` and nothing is deleted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeletePreconditions {
    /// Required `metadata.uid` of the targeted incarnation.
    pub uid: Option<String>,
    /// Required current `metadata.resourceVersion`.
    pub resource_version: Option<ResourceVersion>,
}

impl DeletePreconditions {
    /// Rejects malformed preconditions before anything (including a durable intent) is
    /// recorded: an explicit empty uid is not "no uid" — treating it so would let a
    /// queued delete hit whatever incarnation exists once the facet recovers.
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.uid.as_deref() == Some("") {
            return Err(ApiError::Invalid {
                reason: "preconditions.uid must not be empty".to_owned(),
            });
        }
        Ok(())
    }

    /// Checks the preconditions against the object currently stored under the name.
    fn check(&self, current: &KubeObject) -> Result<(), ApiError> {
        if let Some(uid) = &self.uid {
            if *uid != current.meta().uid {
                return Err(ApiError::Conflict {
                    message: "Precondition failed: UID in precondition does not match the \
                              UID of the stored object"
                        .to_owned(),
                    current_rv: Some(current.meta().resource_version),
                });
            }
        }
        if let Some(rv) = self.resource_version {
            check_cas(rv, current.meta().resource_version)?;
        }
        Ok(())
    }
}

/// Result of a Kubernetes DELETE request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// The object was removed (`DELETED` published); carries its final state when known.
    Deleted(Option<KubeObject>),
    /// Deletion is in progress: `deletionTimestamp` is set and Finalizers (or a
    /// cascading Namespace drain) must complete first. Carries the current state.
    Terminating(KubeObject),
    /// The durable delete intent was accepted while the Child Facet is restarting.
    Accepted(ResourceVersion),
}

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
    /// Last reconciliation state that reached durable storage (`None` = never saved).
    /// Persistence is retried until the live state equals it, so a failed save is
    /// never mistaken for "nothing changed" by a later idle reconciliation.
    last_saved_state: Option<SupervisorState>,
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
            last_saved_state: None,
        }
    }

    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Mutable access for an adapter that drains its store's write journal (Adapter 1's
    /// Cluster DO). Writing objects through it would bypass every core invariant.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    #[must_use]
    pub const fn watch_bus(&self) -> &W {
        &self.watch_bus
    }

    /// Mutable access for an adapter that fans fresh events out to its own streams.
    pub fn watch_bus_mut(&mut self) -> &mut W {
        &mut self.watch_bus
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
        if let KubeObject::Lease(lease) = &obj {
            validate_lease_expiry(lease)?;
        }
        if let Some(ns) = obj.meta().namespace.clone() {
            self.ensure_namespace_not_terminating(&ns)?;
        }
        if self.read_object(&key)?.is_some() {
            return Err(ApiError::AlreadyExists {
                kind,
                name: key.name,
            });
        }

        let rv = self.store.allocate_rv()?;
        // `metadata.uid` is always server-assigned and encodes the creation RV, so a
        // durable intent can tell a re-created object apart from the one it targeted (P3).
        obj.meta_mut().uid = uid_for_rv(rv);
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

        // A kubelet's first heartbeat *creates* its `kube-node-lease` Lease (later ones
        // update it). A fresh heartbeat Lease marks the Node Ready exactly like a renewal,
        // so a Node the Lease controller marked NotReady before its Lease existed is not
        // left unschedulable until the next renewal (P4).
        if let KubeObject::Lease(lease) = &obj {
            if lease.meta.namespace.as_deref() == Some(NODE_LEASE_NAMESPACE)
                && heartbeat_may_mark_ready(caller, &lease.meta.name)
                && is_lease_valid(self.clock.now_millis(), lease).unwrap_or(false)
            {
                self.mark_node_ready_after_heartbeat(&lease.meta.name);
            }
        }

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

    /// Authorizes `verb` (the write the caller is about to perform: `Update` for PUT,
    /// `Patch` for PATCH, `Delete` for DELETE) on one object and returns its current
    /// state through an *internal* read.
    ///
    /// The returned object is the CAS / patch base for that write, so — exactly like
    /// kube-apiserver — no additional `get` permission is required (P5 still fails closed:
    /// the write verb itself must be granted, including `NodeRestriction`).
    pub fn read_for_write(
        &self,
        caller: &CallerIdentity,
        verb: Verb,
        key: &ResourceKey,
        subresource: Option<&str>,
    ) -> Result<KubeObject, ApiError> {
        if !matches!(verb, Verb::Update | Verb::Patch | Verb::Delete) {
            return Err(ApiError::Invalid {
                reason: "read_for_write requires a write verb".to_owned(),
            });
        }
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb,
                resource: key.kind,
                namespace: key.namespace.clone(),
                name: Some(key.name.clone()),
                subresource: subresource.map(str::to_owned),
                field_selector: None,
                is_discovery: false,
            },
        )?;
        self.read_object(key)?.ok_or_else(|| ApiError::NotFound {
            kind: key.kind,
            name: key.name.clone(),
        })
    }

    /// Updates an object using strict CAS optimistic locking on `expected_rv` (P1: 409 Conflict).
    pub fn update_cas(
        &mut self,
        caller: &CallerIdentity,
        obj: KubeObject,
        expected_rv: ResourceVersion,
    ) -> Result<KubeObject, ApiError> {
        self.update_cas_as(caller, Verb::Update, None, obj, expected_rv)
    }

    /// [`Self::update_cas`] authorized as `verb` (`Update` for PUT, `Patch` for PATCH) on
    /// the optional `subresource`, so PATCH is governed by `patch` permission alone.
    ///
    /// If the object is terminating (`deletionTimestamp` set) and the update removes its
    /// last Finalizer, the object is garbage collected and `DELETED` is published.
    pub fn update_cas_as(
        &mut self,
        caller: &CallerIdentity,
        verb: Verb,
        subresource: Option<&str>,
        mut obj: KubeObject,
        expected_rv: ResourceVersion,
    ) -> Result<KubeObject, ApiError> {
        let kind = obj.kind();
        validate_meta(kind, obj.meta())?;
        if !matches!(verb, Verb::Update | Verb::Patch) {
            return Err(ApiError::Invalid {
                reason: "update_cas_as requires the update or patch verb".to_owned(),
            });
        }

        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb,
                resource: kind,
                namespace: obj.meta().namespace.clone(),
                name: Some(obj.meta().name.clone()),
                subresource: subresource.map(str::to_owned),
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
        if let KubeObject::Lease(lease) = &obj {
            validate_lease_expiry(lease)?;
        }

        let next_rv = self.store.allocate_rv()?;
        obj.meta_mut().uid = current.meta().uid.clone();
        obj.meta_mut().deletion_timestamp = current.meta().deletion_timestamp;
        obj.meta_mut().resource_version = next_rv;
        if let KubeObject::Namespace(ns) = &mut obj {
            if ns.meta.deletion_timestamp.is_some() {
                // A terminating Namespace stays `Terminating`; its deletion is finished
                // only by the durable `DeleteNamespace` cascade (P3).
                "Terminating".clone_into(&mut ns.phase);
            }
        }

        if kind != ResourceKind::Pod
            && kind != ResourceKind::Namespace
            && obj.meta().deletion_timestamp.is_some()
            && obj.meta().finalizers.is_empty()
        {
            // Last Finalizer released on a terminating object: garbage collect it now.
            // The DELETED event carries the last *stored* state (stamped with the
            // deletion RV), so selector-filtered watches project it from the state they
            // actually observed rather than from never-stored request fields.
            self.erase_object(&key)?;
            let mut last = current.clone();
            last.meta_mut().resource_version = next_rv;
            last.meta_mut().finalizers.clear();
            self.watch_bus.publish(WatchEvent {
                kind: WatchEventKind::Deleted,
                resource_version: next_rv,
                resource_kind: kind,
                namespace: last.meta().namespace.clone(),
                object: Some(last.clone()),
                prev_object: Some(current),
            })?;
            return Ok(last);
        }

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
        self.update_pod_status_as(caller, Verb::Patch, namespace, name, phase, expected_rv)
    }

    /// [`Self::update_pod_status`] authorized as `verb` (`Update` for PUT, `Patch` for PATCH).
    pub fn update_pod_status_as(
        &mut self,
        caller: &CallerIdentity,
        verb: Verb,
        namespace: &str,
        name: &str,
        phase: PodPhase,
        expected_rv: ResourceVersion,
    ) -> Result<Pod, ApiError> {
        if !matches!(verb, Verb::Update | Verb::Patch) {
            return Err(ApiError::Invalid {
                reason: "status updates require the update or patch verb".to_owned(),
            });
        }
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb,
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
        self.remove_pod_finalizer_as(caller, Verb::Patch, namespace, name, finalizer, expected_rv)
    }

    /// [`Self::remove_pod_finalizer`] authorized as `verb` (`Update` for PUT, `Patch` for PATCH).
    pub fn remove_pod_finalizer_as(
        &mut self,
        caller: &CallerIdentity,
        verb: Verb,
        namespace: &str,
        name: &str,
        finalizer: &str,
        expected_rv: ResourceVersion,
    ) -> Result<Pod, ApiError> {
        self.remove_pod_finalizers_as(
            caller,
            verb,
            namespace,
            name,
            &[finalizer.to_owned()],
            expected_rv,
        )
    }

    /// Removes several Finalizers from a Pod in **one** CAS write (one RV, one
    /// `MODIFIED`), so a multi-finalizer edit is atomic: either every removal is stored
    /// or none is. Removing the last Finalizer of a terminating Pod enqueues the durable
    /// `FinalizeDelete` intent (P3).
    pub fn remove_pod_finalizers_as(
        &mut self,
        caller: &CallerIdentity,
        verb: Verb,
        namespace: &str,
        name: &str,
        finalizers: &[String],
        expected_rv: ResourceVersion,
    ) -> Result<Pod, ApiError> {
        if !matches!(verb, Verb::Update | Verb::Patch) {
            return Err(ApiError::Invalid {
                reason: "finalizer removal requires the update or patch verb".to_owned(),
            });
        }
        self.authorize(
            caller,
            AuthzRequest {
                caller: caller.clone(),
                verb,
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
        let removing: std::collections::BTreeSet<&str> =
            finalizers.iter().map(String::as_str).collect();
        pod.meta
            .finalizers
            .retain(|f| !removing.contains(f.as_str()));
        pod.meta.resource_version = next_rv;

        // Releasing the last Finalizer of a terminating Pod needs a durable intent that
        // collects it afterwards (P3). Without one, the recovery path is secured *before*
        // the Pod changes: a failed save then leaves the Pod exactly as it was, and an
        // early `FinalizeDelete` is harmless because it is retained while Finalizers remain.
        let finalize = (pod.meta.deletion_timestamp.is_some() && pod.meta.finalizers.is_empty())
            .then(|| FacetIntent::FinalizeDelete {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                uid: pod.meta.uid.clone(),
                target_rv: next_rv,
            });
        let covered = finalize.is_some() && self.pod_delete_is_durable(&pod)?;
        if let (Some(intent), false) = (&finalize, covered) {
            self.enqueue_intent(intent.clone())?;
        }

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

        if let (Some(intent), true) = (finalize, covered) {
            // The removal is stored and the queued delete already collects the Pod, so
            // failing to save this auxiliary intent does not fail the update.
            let _ = self.enqueue_intent(intent);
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
        self.delete_pod_with(caller, namespace, name, &DeletePreconditions::default())
    }

    /// [`Self::delete_pod`] honouring `DeleteOptions.preconditions`.
    ///
    /// The preconditions are checked against the stored Pod before any intent is
    /// recorded. While the Child Facet is unavailable a `uid` precondition is recorded
    /// *as the intent's identity* (so only that incarnation can ever be deleted), and a
    /// `resourceVersion` precondition, which cannot be verified, fails with `503`.
    pub fn delete_pod_with(
        &mut self,
        caller: &CallerIdentity,
        namespace: &str,
        name: &str,
        preconditions: &DeletePreconditions,
    ) -> Result<ResourceVersion, ApiError> {
        preconditions.validate()?;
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
            Ok(Some(obj)) => {
                preconditions.check(&obj)?;
                obj.meta().uid.clone()
            }
            Ok(None) => {
                return Err(ApiError::NotFound {
                    kind: ResourceKind::Pod,
                    name: name.to_owned(),
                });
            }
            Err(e @ ApiError::FacetUnavailable { .. }) => {
                // Non-atomic boundary: Parent Supervisor durably records delete intent
                // even while the Child Facet is restarting via `abort()`.
                if preconditions.resource_version.is_some() {
                    return Err(e);
                }
                preconditions.uid.clone().unwrap_or_default()
            }
            Err(e) => return Err(e),
        };

        // A repeated DELETE of the same Pod incarnation re-uses the queued intent instead
        // of growing the durable queue (MarkDeleting is retained until physical deletion).
        let existing = self.intent_queue.iter().find_map(|intent| match intent {
            FacetIntent::MarkDeleting {
                namespace: ns,
                name: n,
                uid: u,
                target_rv,
                ..
            } if ns == namespace && n == name && *u == uid => Some(*target_rv),
            _ => None,
        });
        let target_rv = if let Some(rv) = existing {
            // Queue membership is not proof of durability: make sure the re-used intent
            // reached storage before this DELETE is acknowledged.
            self.ensure_state_persisted()?;
            rv
        } else {
            let target_rv = self.store.allocate_rv()?;
            let now = self.clock.now_millis();
            self.enqueue_intent(FacetIntent::MarkDeleting {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                uid,
                target_rv,
                deletion_timestamp: now,
            })?;
            target_rv
        };

        let _ = self.reconcile_facets();
        Ok(target_rv)
    }

    /// Kubernetes DELETE for any resource kind, authorized as `delete` (P5).
    ///
    /// - `Pod`: durable `MarkDeleting` GC intent (see [`Self::delete_pod`]).
    /// - `Namespace`: marks it `Terminating` and enqueues a durable `DeleteNamespace`
    ///   intent that drains the Child Facet and then deletes it (see
    ///   [`Self::reconcile_facets`]).
    /// - Everything else: objects with Finalizers only get `deletionTimestamp`
    ///   (`MODIFIED`); otherwise they are removed and `DELETED` is published.
    pub fn delete_object(
        &mut self,
        caller: &CallerIdentity,
        key: &ResourceKey,
    ) -> Result<DeleteOutcome, ApiError> {
        self.delete_object_with(caller, key, &DeletePreconditions::default())
    }

    /// [`Self::delete_object`] honouring `DeleteOptions.preconditions` (`uid`,
    /// `resourceVersion`): they are checked against the stored object before any
    /// delete effect, and a mismatch is a `409 Conflict` that leaves it untouched.
    pub fn delete_object_with(
        &mut self,
        caller: &CallerIdentity,
        key: &ResourceKey,
        preconditions: &DeletePreconditions,
    ) -> Result<DeleteOutcome, ApiError> {
        preconditions.validate()?;
        match key.kind {
            ResourceKind::Pod => {
                let namespace = key.namespace.clone().unwrap_or_default();
                let rv = self.delete_pod_with(caller, &namespace, &key.name, preconditions)?;
                match self.read_object(key) {
                    // Only a Pod that really carries `deletionTimestamp` is reported as
                    // terminating; an unapplied (but durable) intent is "accepted".
                    Ok(Some(obj)) if obj.meta().deletion_timestamp.is_some() => {
                        Ok(DeleteOutcome::Terminating(obj))
                    }
                    Ok(Some(_)) | Err(ApiError::FacetUnavailable { .. }) => {
                        Ok(DeleteOutcome::Accepted(rv))
                    }
                    Ok(None) => Ok(DeleteOutcome::Deleted(None)),
                    Err(e) => Err(e),
                }
            }
            ResourceKind::Namespace => self.delete_namespace(caller, &key.name, preconditions),
            kind => {
                let current = self.read_for_write(caller, Verb::Delete, key, None)?;
                preconditions.check(&current)?;
                let rv = self.store.allocate_rv()?;
                let mut next = current.clone();
                next.meta_mut().resource_version = rv;
                if !current.meta().finalizers.is_empty() {
                    if current.meta().deletion_timestamp.is_some() {
                        return Ok(DeleteOutcome::Terminating(current));
                    }
                    next.meta_mut().deletion_timestamp = Some(self.clock.now_millis());
                    self.write_object(key, next.clone())?;
                    self.watch_bus.publish(WatchEvent {
                        kind: WatchEventKind::Modified,
                        resource_version: rv,
                        resource_kind: kind,
                        namespace: key.namespace.clone(),
                        object: Some(next.clone()),
                        prev_object: Some(current),
                    })?;
                    return Ok(DeleteOutcome::Terminating(next));
                }
                self.erase_object(key)?;
                self.watch_bus.publish(WatchEvent {
                    kind: WatchEventKind::Deleted,
                    resource_version: rv,
                    resource_kind: kind,
                    namespace: key.namespace.clone(),
                    object: Some(next.clone()),
                    prev_object: Some(current),
                })?;
                Ok(DeleteOutcome::Deleted(Some(next)))
            }
        }
    }

    fn delete_namespace(
        &mut self,
        caller: &CallerIdentity,
        name: &str,
        preconditions: &DeletePreconditions,
    ) -> Result<DeleteOutcome, ApiError> {
        let key = ResourceKey::cluster(ResourceKind::Namespace, name);
        let current = self.read_for_write(caller, Verb::Delete, &key, None)?;
        preconditions.check(&current)?;
        let KubeObject::Namespace(ns) = current else {
            return Err(ApiError::Invalid {
                reason: "stored object is not a Namespace".to_owned(),
            });
        };
        // The durable intent is recorded *before* the Namespace turns Terminating, so a
        // crash between the two writes can never leave a Terminating Namespace without
        // cleanup work; the intent itself marks the Namespace terminating when applied
        // (and a repeated DELETE re-creates a missing intent for the same uid).
        if !self.has_namespace_delete_intent(name, &ns.meta.uid) {
            let target_rv = self.store.allocate_rv()?;
            self.enqueue_intent(FacetIntent::DeleteNamespace {
                name: name.to_owned(),
                uid: ns.meta.uid.clone(),
                target_rv,
            })?;
        } else {
            self.ensure_state_persisted()?;
        }
        let _ = self.reconcile_facets();
        match self.store.get(&key)? {
            Some(obj) if obj.meta().deletion_timestamp.is_some() => {
                Ok(DeleteOutcome::Terminating(obj))
            }
            Some(_) => Ok(DeleteOutcome::Accepted(self.store.current_rv())),
            // Fully removed: the final state was published as `DELETED` at a newer RV,
            // so report success without returning a stale (pre-delete RV) object.
            None => Ok(DeleteOutcome::Deleted(None)),
        }
    }

    /// Marks a Namespace `Terminating` (first step of its cascading deletion).
    fn mark_namespace_terminating(&mut self, ns_obj: &KubeObject) -> Result<KubeObject, ApiError> {
        let KubeObject::Namespace(mut ns) = ns_obj.clone() else {
            return Err(ApiError::Invalid {
                reason: "stored object is not a Namespace".to_owned(),
            });
        };
        let rv = self.store.allocate_rv()?;
        ns.meta.deletion_timestamp = Some(self.clock.now_millis());
        ns.meta.resource_version = rv;
        "Terminating".clone_into(&mut ns.phase);
        let next = KubeObject::Namespace(ns);
        self.store.put(next.clone())?;
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Modified,
            resource_version: rv,
            resource_kind: ResourceKind::Namespace,
            namespace: None,
            object: Some(next.clone()),
            prev_object: Some(ns_obj.clone()),
        })?;
        Ok(next)
    }

    fn has_namespace_delete_intent(&self, name: &str, uid: &str) -> bool {
        self.intent_queue.iter().any(|intent| {
            matches!(intent, FacetIntent::DeleteNamespace { name: n, uid: u, .. }
                if n == name && u == uid)
        })
    }

    /// Re-creates the durable `DeleteNamespace` intent of every Terminating Namespace
    /// that has none (e.g. persisted by an older process, or lost with a failed save),
    /// so cleanup always resumes after a restart (P3).
    pub fn recover_namespace_deletions(&mut self) -> Result<usize, ApiError> {
        let mut recreated = 0usize;
        for obj in self.store.list(ResourceKind::Namespace, None)? {
            if obj.meta().deletion_timestamp.is_none()
                || self.has_namespace_delete_intent(&obj.meta().name, &obj.meta().uid)
            {
                continue;
            }
            let target_rv = self.store.allocate_rv()?;
            self.enqueue_intent(FacetIntent::DeleteNamespace {
                name: obj.meta().name.clone(),
                uid: obj.meta().uid.clone(),
                target_rv,
            })?;
            recreated = recreated.saturating_add(1);
        }
        Ok(recreated)
    }

    /// Creating objects inside a `Terminating` Namespace is forbidden (Kubernetes
    /// `NamespaceLifecycle`), so a cascading delete always drains to empty.
    fn ensure_namespace_not_terminating(&self, namespace: &str) -> Result<(), ApiError> {
        let key = ResourceKey::cluster(ResourceKind::Namespace, namespace);
        let terminating = match self.store.get(&key)? {
            Some(obj) => {
                obj.meta().deletion_timestamp.is_some()
                    || self.has_namespace_delete_intent(namespace, &obj.meta().uid)
            }
            None => false,
        };
        if terminating {
            return Err(ApiError::Forbidden {
                reason: "namespace is terminating: new objects cannot be created in it".to_owned(),
            });
        }
        Ok(())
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
        let lease_event_kind = if prev_lease.is_some() {
            WatchEventKind::Modified
        } else {
            WatchEventKind::Added
        };

        // A bare heartbeat only advances renewTime/duration: existing Lease metadata
        // (labels, annotations, finalizers) and holderIdentity are preserved.
        let lease = match &prev_lease {
            Some(KubeObject::Lease(prev)) => {
                let mut l = prev.clone();
                l.meta.resource_version = rv;
                l.renew_time_ms = now;
                l.lease_duration_ms = lease_duration_ms;
                if l.holder_identity.is_empty() {
                    node_name.clone_into(&mut l.holder_identity);
                }
                l
            }
            _ => {
                let mut meta = ObjectMeta::new(node_name, Some(NODE_LEASE_NAMESPACE.to_owned()));
                meta.uid = uid_for_rv(rv);
                meta.resource_version = rv;
                Lease {
                    meta,
                    holder_identity: node_name.to_owned(),
                    renew_time_ms: now,
                    lease_duration_ms,
                }
            }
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

        if heartbeat_may_mark_ready(caller, node_name) {
            self.mark_node_ready_after_heartbeat(node_name);
        }
        Ok(lease)
    }

    /// Kubelet heartbeat PUT/PATCH of its `kube-node-lease` Lease (P4, P6).
    ///
    /// Unlike [`Self::renew_lease`] (a bare heartbeat), this keeps the request's Lease
    /// metadata (labels, annotations, finalizers) and spec (`holderIdentity`,
    /// `leaseDurationSeconds`) while `renewTime` is always stamped by the server clock
    /// (a node can never pre-date or post-date its own renewal) and the Node is marked
    /// `Ready`. Authorized as `verb` (`Update` for PUT, `Patch` for PATCH) under CAS.
    pub fn update_node_lease(
        &mut self,
        caller: &CallerIdentity,
        verb: Verb,
        mut lease: Lease,
        expected_rv: ResourceVersion,
    ) -> Result<Lease, ApiError> {
        validate_meta(ResourceKind::Lease, &lease.meta)?;
        if lease.meta.namespace.as_deref() != Some(NODE_LEASE_NAMESPACE) {
            return Err(ApiError::Invalid {
                reason: "update_node_lease only handles kube-node-lease Leases".to_owned(),
            });
        }
        if !matches!(verb, Verb::Update | Verb::Patch) {
            return Err(ApiError::Invalid {
                reason: "lease updates require the update or patch verb".to_owned(),
            });
        }
        let key =
            ResourceKey::namespaced(ResourceKind::Lease, NODE_LEASE_NAMESPACE, &lease.meta.name);
        let current = self.read_for_write(caller, verb, &key, None)?;
        let KubeObject::Lease(cur) = &current else {
            return Err(ApiError::Invalid {
                reason: "stored object is not a Lease".to_owned(),
            });
        };
        check_cas(expected_rv, cur.meta.resource_version)?;
        if cur.meta.deletion_timestamp.is_some() && lease.meta.finalizers.is_empty() {
            // The edit releases the last Finalizer of a terminating Lease: finish its
            // deletion (exactly like the generic CAS path) instead of storing a
            // finalizer-less terminating Lease that nothing would ever remove. This is
            // not a heartbeat, so the Node is not marked Ready.
            let rv = self.store.allocate_rv()?;
            let _ = self.store.delete(&key)?;
            let mut last = cur.clone();
            last.meta.resource_version = rv;
            last.meta.finalizers.clear();
            self.watch_bus.publish(WatchEvent {
                kind: WatchEventKind::Deleted,
                resource_version: rv,
                resource_kind: ResourceKind::Lease,
                namespace: Some(NODE_LEASE_NAMESPACE.to_owned()),
                object: Some(KubeObject::Lease(last.clone())),
                prev_object: Some(current),
            })?;
            return Ok(last);
        }
        if lease.lease_duration_ms == 0 {
            lease.lease_duration_ms = cur.lease_duration_ms;
        }
        let now = self.clock.now_millis();
        // Checked overflow guard (P6)
        let _ = compute_lease_expiry(now, lease.lease_duration_ms)?;

        let rv = self.store.allocate_rv()?;
        lease.meta.uid.clone_from(&cur.meta.uid);
        lease.meta.deletion_timestamp = cur.meta.deletion_timestamp;
        lease.meta.resource_version = rv;
        lease.renew_time_ms = now;
        self.store.put(KubeObject::Lease(lease.clone()))?;
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Modified,
            resource_version: rv,
            resource_kind: ResourceKind::Lease,
            namespace: Some(NODE_LEASE_NAMESPACE.to_owned()),
            object: Some(KubeObject::Lease(lease.clone())),
            prev_object: Some(current),
        })?;
        let node_name = lease.meta.name.clone();
        if heartbeat_may_mark_ready(caller, &node_name) {
            self.mark_node_ready_after_heartbeat(&node_name);
        }
        Ok(lease)
    }

    /// Follow-up of a heartbeat whose Lease is already stored and published.
    ///
    /// A failure here is not a failure of the heartbeat: reporting one would make the
    /// client retry a create that now answers `409 AlreadyExists` (or an update whose
    /// `resourceVersion` has moved on). The Node simply stays `NotReady`, which is the safe
    /// side (P4), until the next renewal retries the transition.
    fn mark_node_ready_after_heartbeat(&mut self, node_name: &str) {
        let _ = self.mark_node_ready(node_name);
    }

    /// Marks a registered Node `Ready` after a successful Lease heartbeat.
    fn mark_node_ready(&mut self, node_name: &str) -> Result<(), ApiError> {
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
        Ok(())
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
                // An expiry that cannot be computed is treated as expired (fail-closed)
                // instead of aborting the scan for every other Node (P4, P6).
                Some(KubeObject::Lease(lease)) => is_lease_valid(now, &lease).unwrap_or(false),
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

    /// Whether `node_name` may receive Pods right now: registered, `Ready`, and holding
    /// an unexpired heartbeat Lease (Invariant P4).
    fn node_is_eligible(&self, node_name: &str) -> Result<bool, ApiError> {
        let node_key = ResourceKey::cluster(ResourceKind::Node, node_name);
        match self.store.get(&node_key)? {
            Some(KubeObject::Node(node))
                if node.ready && node.meta.deletion_timestamp.is_none() => {}
            _ => return Ok(false),
        }
        let lease_key =
            ResourceKey::namespaced(ResourceKind::Lease, NODE_LEASE_NAMESPACE, node_name);
        match self.store.get(&lease_key)? {
            Some(KubeObject::Lease(lease)) => {
                Ok(is_lease_valid(self.clock.now_millis(), &lease).unwrap_or(false))
            }
            _ => Ok(false),
        }
    }

    /// Minimal Scheduler enforcing single-bind onto Ready, lease-valid Nodes (Invariant P4).
    ///
    /// Returns the placements that hold when the pass ends: bound, or still reserved with
    /// a durable `BindPod` waiting for its Child Facet. A placement discarded while it was
    /// applied (e.g. the Node's Lease expired in between) is not reported.
    pub fn schedule_pending_pods(&mut self) -> Result<Vec<(String, String, String)>, ApiError> {
        let mut eligible_nodes: Vec<String> = Vec::new();
        for obj in self.store.list(ResourceKind::Node, None)? {
            let KubeObject::Node(node) = obj else {
                continue;
            };
            if self.node_is_eligible(&node.meta.name)? {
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
        let mut batch: Vec<((String, String), FacetIntent)> = Vec::new();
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
                    .insert(bind_key.clone(), chosen_node.clone());
                if let Some(c) = load.get_mut(&chosen_node) {
                    *c = c.saturating_add(1);
                }
                let intent = FacetIntent::BindPod {
                    namespace: ns.clone(),
                    name: pod.meta.name.clone(),
                    uid: pod.meta.uid.clone(),
                    target_rv,
                    node_name: chosen_node.clone(),
                };
                self.intent_queue.push(intent.clone());
                batch.push((bind_key, intent));
                scheduled.push((ns.clone(), pod.meta.name, chosen_node));
            }
        }

        // The reservations and their BindPod intents are one state transition (P4):
        // persist the whole placement batch once, and on failure roll back both so the
        // scheduler retries those Pods on its next pass instead of skipping them behind
        // a reservation with nothing left to apply it.
        if !batch.is_empty() {
            if let Err(e) = self.persist_supervisor_state() {
                for (bind_key, intent) in &batch {
                    self.authoritative_bindings.remove(bind_key);
                    if let Some(pos) = self.intent_queue.iter().rposition(|i| i == intent) {
                        self.intent_queue.remove(pos);
                    }
                }
                return Err(e);
            }
        }

        let _ = self.reconcile_facets();
        scheduled.retain(|(ns, name, node)| self.placement_holds(ns, name, node));
        Ok(scheduled)
    }

    /// Whether the Pod is bound to `node`, or its durable `BindPod` is still queued.
    fn placement_holds(&self, namespace: &str, name: &str, node: &str) -> bool {
        let queued = self.intent_queue.iter().any(|intent| {
            matches!(intent, FacetIntent::BindPod { namespace: ns, name: n, node_name, .. }
                if ns == namespace && n == name && node_name == node)
        });
        if queued {
            return true;
        }
        let facet = FacetId::Namespace(namespace.to_owned());
        let key = ResourceKey::namespaced(ResourceKind::Pod, namespace, name);
        match self.facets.facet_get(&facet, &key) {
            Ok(Some(KubeObject::Pod(pod))) => pod.spec.node_name.as_deref() == Some(node),
            Ok(_) => false,
            // Applied, but the facet stopped answering since: the single-bind table knows.
            Err(_) => self.authoritative_binding(namespace, name) == Some(node),
        }
    }

    /// Idempotently reconciles queued Parent Supervisor -> Child Facet intents (Invariant P3).
    ///
    /// Intents targeting currently aborted (`FacetUnavailable`) Child Facets remain durably
    /// queued and converge cleanly once the facet recovers. An intent whose application fails
    /// with any other error is also retained (never silently dropped) and the first error is
    /// returned after every other intent has been attempted.
    pub fn reconcile_facets(&mut self) -> Result<usize, ApiError> {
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
        // Compare against the last state that actually reached storage (not the state
        // at the start of this call), so a failed save is retried by the next pass.
        self.ensure_state_persisted()?;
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
                uid,
                target_rv,
                node_name,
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
                    Ok(Some(KubeObject::Pod(pod)))
                        if !intent_targets(uid, *target_rv, &pod.meta.uid) =>
                    {
                        // The Pod was deleted and re-created under the same name: this
                        // bind belonged to the old incarnation. Release its reservation
                        // so the new (unbound) Pod is scheduled on its own.
                        if pod.spec.node_name.is_none() {
                            self.authoritative_bindings
                                .remove(&(namespace.clone(), name.clone()));
                        }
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
                        if pod.spec.node_name.is_some() || !self.node_is_eligible(node_name)? {
                            // The reservation outlived its Node's eligibility (e.g. replayed
                            // after a restart once the Lease had expired), or the Pod is bound
                            // elsewhere: release it so the scheduler can place the Pod again.
                            let bind_key = (namespace.clone(), name.clone());
                            match pod.spec.node_name.clone() {
                                Some(actual) => {
                                    self.authoritative_bindings.insert(bind_key, actual);
                                }
                                None => {
                                    self.authoritative_bindings.remove(&bind_key);
                                }
                            }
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
                uid,
                target_rv,
                deletion_timestamp,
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
                    Ok(Some(KubeObject::Pod(pod)))
                        if !intent_targets(uid, *target_rv, &pod.meta.uid) =>
                    {
                        // Targeted incarnation is already gone; never touch a re-created Pod.
                        Ok(IntentOutcome::Dropped)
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
                            Ok(IntentOutcome::Applied)
                        } else {
                            // P3: the delete stays durably queued until the Pod is
                            // physically removed, so a crash between the last Finalizer
                            // removal and `FinalizeDelete` persistence cannot strand it.
                            Ok(IntentOutcome::Retain)
                        }
                    }
                    Ok(Some(_)) => Ok(IntentOutcome::Dropped),
                }
            }
            FacetIntent::FinalizeDelete {
                namespace,
                name,
                uid,
                target_rv,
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
                    Ok(Some(KubeObject::Pod(pod)))
                        if !intent_targets(uid, *target_rv, &pod.meta.uid) =>
                    {
                        Ok(IntentOutcome::Dropped)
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
            FacetIntent::DeleteNamespace {
                name,
                uid,
                target_rv,
            } => self.apply_namespace_delete(name, uid, *target_rv),
        }
    }

    /// One idempotent step of a cascading Namespace deletion (P3).
    ///
    /// 1. The Namespace is marked `Terminating` (if the crash window left it active).
    /// 2. Every object of the Child Facet and every Parent-held Lease of the Namespace
    ///    without Finalizers is removed (`DELETED`); objects *with* Finalizers only get
    ///    `deletionTimestamp` (`MODIFIED`) and keep the intent queued until their
    ///    Finalizer owners release them — exactly like a direct DELETE.
    /// 3. Once empty, the Child Facet and its SQLite store are deleted. This is retried
    ///    on every pass (idempotent, independent of whether a runtime slot is loaded),
    ///    so a failed unlink is never mistaken for a completed one.
    /// 4. The `Namespace` itself is removed only when its own Finalizers are released.
    fn apply_namespace_delete(
        &mut self,
        name: &str,
        uid: &str,
        target_rv: ResourceVersion,
    ) -> Result<IntentOutcome, ApiError> {
        let ns_key = ResourceKey::cluster(ResourceKind::Namespace, name);
        let Some(mut ns_obj) = self.store.get(&ns_key)? else {
            return Ok(IntentOutcome::Dropped);
        };
        if !intent_targets(uid, target_rv, &ns_obj.meta().uid) {
            return Ok(IntentOutcome::Dropped);
        }
        if ns_obj.meta().deletion_timestamp.is_none() {
            ns_obj = self.mark_namespace_terminating(&ns_obj)?;
        }
        let deletion_timestamp = ns_obj
            .meta()
            .deletion_timestamp
            .unwrap_or_else(|| self.clock.now_millis());
        let facet = FacetId::Namespace(name.to_owned());
        let has_facet = self.facets.active_facets().contains(&facet);
        let mut held = false;
        if has_facet {
            match self.facets.get(&facet) {
                Err(ApiError::FacetUnavailable { .. }) => return Ok(IntentOutcome::Retain),
                Err(e) => return Err(e),
                Ok(()) => {}
            }
            for kind in [
                ResourceKind::Event,
                ResourceKind::ConfigMap,
                ResourceKind::Secret,
                ResourceKind::Service,
                ResourceKind::ServiceAccount,
            ] {
                for obj in self.facets.facet_list(&facet, kind)? {
                    held |= self.drain_object(&facet, obj, deletion_timestamp)?;
                }
            }
            for obj in self.facets.facet_list(&facet, ResourceKind::Pod)? {
                let KubeObject::Pod(mut pod) = obj else {
                    continue;
                };
                let key = ResourceKey::namespaced(ResourceKind::Pod, name, &pod.meta.name);
                if pod.meta.deletion_timestamp.is_none() {
                    let prev = KubeObject::Pod(pod.clone());
                    let rv = self.store.allocate_rv()?;
                    pod.meta.deletion_timestamp = Some(deletion_timestamp);
                    pod.meta.resource_version = rv;
                    let wrapped = KubeObject::Pod(pod.clone());
                    self.facets.facet_put(&facet, wrapped.clone())?;
                    self.watch_bus.publish(WatchEvent {
                        kind: WatchEventKind::Modified,
                        resource_version: rv,
                        resource_kind: ResourceKind::Pod,
                        namespace: Some(name.to_owned()),
                        object: Some(wrapped),
                        prev_object: Some(prev),
                    })?;
                }
                if pod.meta.finalizers.is_empty() {
                    self.physically_delete_pod(&facet, &key, pod)?;
                } else {
                    held = true;
                }
            }
        }
        for obj in self.store.list(ResourceKind::Lease, Some(name))? {
            held |= self.drain_object(&FacetId::Cluster, obj, deletion_timestamp)?;
        }
        if held {
            return Ok(IntentOutcome::Retain);
        }

        // Idempotent: removes any surviving SQLite store even if no slot is loaded.
        self.facets.delete(&facet)?;
        self.authoritative_bindings.retain(|(ns, _), _| ns != name);
        if !ns_obj.meta().finalizers.is_empty() {
            // P3 Finalizer Safety: the Namespace's own Finalizers hold its name.
            return Ok(IntentOutcome::Retain);
        }
        let rv = self.store.allocate_rv()?;
        let _ = self.store.delete(&ns_key)?;
        let mut last = ns_obj.clone();
        last.meta_mut().resource_version = rv;
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Deleted,
            resource_version: rv,
            resource_kind: ResourceKind::Namespace,
            namespace: None,
            object: Some(last),
            prev_object: Some(ns_obj),
        })?;
        Ok(IntentOutcome::Applied)
    }

    /// Cascade step for one non-Pod object of a terminating Namespace. Returns `true`
    /// while the object is held by Finalizers (it then only gets `deletionTimestamp`).
    fn drain_object(
        &mut self,
        owner: &FacetId,
        obj: KubeObject,
        deletion_timestamp: u64,
    ) -> Result<bool, ApiError> {
        let key = obj.key();
        let kind = obj.kind();
        let rv_needed = obj.meta().finalizers.is_empty() || obj.meta().deletion_timestamp.is_none();
        if !rv_needed {
            return Ok(true);
        }
        let rv = self.store.allocate_rv()?;
        let mut next = obj.clone();
        next.meta_mut().resource_version = rv;
        if !obj.meta().finalizers.is_empty() {
            next.meta_mut().deletion_timestamp = Some(deletion_timestamp);
            match owner {
                FacetId::Cluster => self.store.put(next.clone())?,
                facet @ FacetId::Namespace(_) => self.facets.facet_put(facet, next.clone())?,
            }
            self.watch_bus.publish(WatchEvent {
                kind: WatchEventKind::Modified,
                resource_version: rv,
                resource_kind: kind,
                namespace: key.namespace.clone(),
                object: Some(next),
                prev_object: Some(obj),
            })?;
            return Ok(true);
        }
        match owner {
            FacetId::Cluster => {
                let _ = self.store.delete(&key)?;
            }
            facet @ FacetId::Namespace(_) => {
                let _ = self.facets.facet_delete(facet, &key)?;
            }
        }
        self.watch_bus.publish(WatchEvent {
            kind: WatchEventKind::Deleted,
            resource_version: rv,
            resource_kind: kind,
            namespace: key.namespace.clone(),
            object: Some(next),
            prev_object: Some(obj),
        })?;
        Ok(false)
    }

    /// Removes an object from its owning store (Parent SQLite or Child Facet).
    fn erase_object(&mut self, key: &ResourceKey) -> Result<(), ApiError> {
        match key.facet_id() {
            FacetId::Cluster => self.store.delete(key).map(|_| ()),
            facet @ FacetId::Namespace(_) => self.facets.facet_delete(&facet, key).map(|_| ()),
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
            self.last_saved_state = Some(self.supervisor_state());
        }
        self.recover_namespace_deletions()?;
        Ok(())
    }

    fn persist_supervisor_state(&mut self) -> Result<(), ApiError> {
        let state = self.supervisor_state();
        self.store.save_supervisor_state(&state)?;
        self.last_saved_state = Some(state);
        Ok(())
    }

    /// Persists the reconciliation state unless it is already exactly what storage holds.
    fn ensure_state_persisted(&mut self) -> Result<(), ApiError> {
        if self.last_saved_state.as_ref() == Some(&self.supervisor_state()) {
            return Ok(());
        }
        self.persist_supervisor_state()
    }

    /// Whether the in-memory reconciliation state has changes not yet durably saved.
    #[must_use]
    pub fn has_unsaved_state(&self) -> bool {
        self.last_saved_state.as_ref() != Some(&self.supervisor_state())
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

        let current_rv = self.store.current_rv();
        if opts.from_rv > current_rv {
            // Never resume (or bookmark) at a resourceVersion the store has not reached.
            return Err(ApiError::TooLargeResourceVersion {
                requested_rv: opts.from_rv,
                current_rv,
            });
        }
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

    /// Initial state for a Watch that starts "at the most recent" RV (unset or `0`).
    ///
    /// Authorized as `watch` on exactly the same scope and selectors as the stream itself
    /// (no extra `list` permission, as in kube-apiserver where the synthetic `ADDED`
    /// events are part of the Watch). Returns the matching objects and the RV of the
    /// snapshot, from which the live stream continues.
    pub fn watch_snapshot(
        &self,
        caller: &CallerIdentity,
        opts: &WatchOptions,
    ) -> Result<ObjectList, ApiError> {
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
        let mut items: Vec<KubeObject> = self
            .read_list(opts.kind, opts.namespace.as_deref())?
            .into_iter()
            .filter(|obj| {
                field_sel.as_ref().is_none_or(|fs| fs.matches(obj))
                    && label_sel.as_ref().is_none_or(|ls| ls.matches(obj))
            })
            .collect();
        // Synthetic initial `ADDED` events must be in increasing RV order (P2).
        items.sort_by_key(|obj| obj.meta().resource_version);
        Ok(ObjectList {
            items,
            resource_version: self.store.current_rv(),
        })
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
    ///
    /// If the save fails a newly added intent is rolled back, so an intent present in
    /// the queue was always durable at some point (it is never acknowledged otherwise).
    fn enqueue_intent(&mut self, intent: FacetIntent) -> Result<(), ApiError> {
        let added = !self.intent_queue.contains(&intent);
        if added {
            self.intent_queue.push(intent.clone());
        }
        if let Err(e) = self.persist_supervisor_state() {
            if added {
                if let Some(pos) = self.intent_queue.iter().rposition(|i| *i == intent) {
                    self.intent_queue.remove(pos);
                }
            }
            return Err(e);
        }
        Ok(())
    }

    /// Whether a queued (hence durable, see [`Self::enqueue_intent`]) intent already
    /// deletes this incarnation of `pod` once its Finalizers are released.
    fn pod_delete_is_durable(&self, pod: &Pod) -> Result<bool, ApiError> {
        let namespace = pod.meta.namespace.as_deref().unwrap_or_default();
        let queued = self.intent_queue.iter().any(|intent| match intent {
            FacetIntent::MarkDeleting {
                namespace: ns,
                name,
                uid,
                target_rv,
                ..
            }
            | FacetIntent::FinalizeDelete {
                namespace: ns,
                name,
                uid,
                target_rv,
            } => {
                ns == namespace
                    && *name == pod.meta.name
                    && intent_targets(uid, *target_rv, &pod.meta.uid)
            }
            FacetIntent::BindPod { .. } | FacetIntent::DeleteNamespace { .. } => false,
        });
        if queued {
            return Ok(true);
        }
        let ns_key = ResourceKey::cluster(ResourceKind::Namespace, namespace);
        Ok(self
            .store
            .get(&ns_key)?
            .is_some_and(|ns| self.has_namespace_delete_intent(namespace, &ns.meta().uid)))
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
            FacetIntent::DeleteNamespace { name: ns, .. } => ns == namespace,
            FacetIntent::BindPod { .. } => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{creation_rv_of_uid, intent_targets, uid_for_rv};
    use coracle_ports::ResourceVersion;

    #[test]
    fn intent_identity_matches_only_the_targeted_incarnation() {
        let rv = |v| ResourceVersion::new(v);
        assert_eq!(uid_for_rv(rv(42)), "uid-42");
        assert_eq!(creation_rv_of_uid("uid-42"), Some(42));
        assert_eq!(creation_rv_of_uid("foreign"), None);
        // Known uid: exact match only.
        assert!(intent_targets("uid-5", rv(9), "uid-5"));
        assert!(!intent_targets("uid-5", rv(9), "uid-12"));
        // Unknown uid (delete accepted while the facet was down): only incarnations that
        // already existed when the intent was recorded.
        assert!(intent_targets("", rv(9), "uid-5"));
        assert!(!intent_targets("", rv(9), "uid-9"));
        assert!(!intent_targets("", rv(9), "uid-12"));
        assert!(!intent_targets("", rv(9), "foreign"));
    }
}
