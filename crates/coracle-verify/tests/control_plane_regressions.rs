#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Core regressions for the CodeRabbit review of PR #3 (round 3), pinned against
//! `coracle-core` with in-memory ports: DeleteOptions preconditions, Finalizer holds in
//! the Namespace cascade (child objects, Leases and the Namespace itself), crash-safe
//! Namespace deletion, retried supervisor-state persistence, re-checked Node eligibility
//! for replayed binds, finalizer-triggered DELETED projection, Watch RV bounds and
//! heartbeat-Lease creation marking the Node Ready.

use coracle_core::{
    AdapterProfile, ControlPlane, DeleteOutcome, DeletePreconditions, InMemoryStateStore,
    InMemoryWatchBus, ManualClock, SimulatedFacetSupervisor,
};
use coracle_ports::{
    ApiError, CallerIdentity, ClockPort, ConfigMap, FacetId, FacetIntent, FacetSupervisorPort,
    KubeObject, Lease, Namespace, Node, ObjectMeta, Pod, PodPhase, PodSpec, RbacRule, ResourceKey,
    ResourceKind, ResourceVersion, RoleBinding, StateStorePort, SupervisorState, Verb,
    WatchEventKind, WatchOptions,
};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

/// Shared, inspectable persistence state of [`FlakyStore`].
#[derive(Debug, Default)]
struct Persisted {
    /// Remaining `save_supervisor_state` calls that fail.
    fail_saves: u32,
    /// Remaining writes of a Node object that fail.
    fail_node_puts: u32,
    saves: u32,
    saved: Option<SupervisorState>,
    /// Number of `BindPod` intents in each successful save, in order.
    bind_counts: Vec<usize>,
}

/// In-memory store whose supervisor-state saves can be made to fail.
#[derive(Debug, Clone, Default)]
struct FlakyStore {
    inner: InMemoryStateStore,
    persisted: Rc<RefCell<Persisted>>,
}

impl StateStorePort for FlakyStore {
    fn current_rv(&self) -> ResourceVersion {
        self.inner.current_rv()
    }
    fn allocate_rv(&mut self) -> Result<ResourceVersion, ApiError> {
        self.inner.allocate_rv()
    }
    fn get(&self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        self.inner.get(key)
    }
    fn list(
        &self,
        kind: ResourceKind,
        namespace: Option<&str>,
    ) -> Result<Vec<KubeObject>, ApiError> {
        self.inner.list(kind, namespace)
    }
    fn put(&mut self, obj: KubeObject) -> Result<(), ApiError> {
        if obj.kind() == ResourceKind::Node {
            let mut p = self.persisted.borrow_mut();
            if p.fail_node_puts > 0 {
                p.fail_node_puts -= 1;
                return Err(ApiError::Invalid {
                    reason: "injected Node write failure".to_owned(),
                });
            }
        }
        self.inner.put(obj)
    }
    fn delete(&mut self, key: &ResourceKey) -> Result<Option<KubeObject>, ApiError> {
        self.inner.delete(key)
    }
    fn save_supervisor_state(&mut self, state: &SupervisorState) -> Result<(), ApiError> {
        let mut p = self.persisted.borrow_mut();
        if p.fail_saves > 0 {
            p.fail_saves -= 1;
            return Err(ApiError::Invalid {
                reason: "injected supervisor-state save failure".to_owned(),
            });
        }
        p.saves += 1;
        let binds = state
            .intents
            .iter()
            .filter(|i| matches!(i, FacetIntent::BindPod { .. }))
            .count();
        p.bind_counts.push(binds);
        p.saved = Some(state.clone());
        Ok(())
    }
    fn load_supervisor_state(&self) -> Result<Option<SupervisorState>, ApiError> {
        Ok(self.persisted.borrow().saved.clone())
    }
}

type Cp = ControlPlane<FlakyStore, InMemoryWatchBus, ManualClock, SimulatedFacetSupervisor>;

fn make_cp() -> (Cp, Rc<RefCell<Persisted>>) {
    let store = FlakyStore::default();
    let persisted = Rc::clone(&store.persisted);
    (
        ControlPlane::new(
            store,
            InMemoryWatchBus::new(),
            ManualClock::new(1_000),
            SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
            Vec::new(),
        ),
        persisted,
    )
}

const ADMIN: CallerIdentity = CallerIdentity::ClusterAdmin;
const NODE_LEASES: &str = "kube-node-lease";

fn ns(name: &str, finalizers: &[&str]) -> KubeObject {
    let mut meta = ObjectMeta::new(name, None);
    meta.finalizers = finalizers.iter().map(|f| (*f).to_owned()).collect();
    KubeObject::Namespace(Namespace {
        meta,
        phase: "Active".to_owned(),
    })
}

fn cm(ns: &str, name: &str, finalizers: &[&str], labels: &[(&str, &str)]) -> KubeObject {
    let mut meta = ObjectMeta::new(name, Some(ns.to_owned()));
    meta.finalizers = finalizers.iter().map(|f| (*f).to_owned()).collect();
    meta.labels = labels
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    KubeObject::ConfigMap(ConfigMap {
        meta,
        data: BTreeMap::new(),
    })
}

fn lease(ns: &str, name: &str, finalizers: &[&str]) -> KubeObject {
    let mut meta = ObjectMeta::new(name, Some(ns.to_owned()));
    meta.finalizers = finalizers.iter().map(|f| (*f).to_owned()).collect();
    KubeObject::Lease(Lease {
        meta,
        holder_identity: name.to_owned(),
        renew_time_ms: 0,
        lease_duration_ms: 40_000,
    })
}

fn pod(ns: &str, name: &str) -> KubeObject {
    KubeObject::Pod(Pod {
        meta: ObjectMeta::new(name, Some(ns.to_owned())),
        spec: PodSpec {
            node_name: None,
            service_account_name: "default".to_owned(),
            referenced_secrets: Vec::new(),
            referenced_config_maps: Vec::new(),
            containers: vec!["app".to_owned()],
            wire_spec_json: String::new(),
        },
        phase: PodPhase::Pending,
    })
}

fn node(name: &str) -> KubeObject {
    KubeObject::Node(Node {
        meta: ObjectMeta::new(name, None),
        ready: true,
        conditions: Vec::new(),
        wire_status_json: String::new(),
    })
}

fn key_ns(name: &str) -> ResourceKey {
    ResourceKey::cluster(ResourceKind::Namespace, name)
}

fn key_cm(ns: &str, name: &str) -> ResourceKey {
    ResourceKey::namespaced(ResourceKind::ConfigMap, ns, name)
}

fn remove_finalizers(cp: &mut Cp, key: &ResourceKey) -> KubeObject {
    let mut obj = cp.get(&ADMIN, key).unwrap();
    let rv = obj.meta().resource_version;
    obj.meta_mut().finalizers.clear();
    cp.update_cas(&ADMIN, obj, rv).unwrap()
}

/// DeleteOptions preconditions: a stale uid or resourceVersion is a 409 and nothing is
/// deleted (ConfigMap, Namespace and Pod); matching preconditions delete normally.
#[test]
fn delete_preconditions_protect_a_replacement_object() {
    let (mut cp, _) = make_cp();
    cp.create(&ADMIN, ns("team", &[])).unwrap();
    let old = cp.create(&ADMIN, cm("team", "c", &[], &[])).unwrap();
    let old_uid = old.meta().uid.clone();
    cp.delete_object(&ADMIN, &key_cm("team", "c")).unwrap();
    let replacement = cp.create(&ADMIN, cm("team", "c", &[], &[])).unwrap();

    let stale_uid = DeletePreconditions {
        uid: Some(old_uid),
        resource_version: None,
    };
    let err = cp
        .delete_object_with(&ADMIN, &key_cm("team", "c"), &stale_uid)
        .unwrap_err();
    assert_eq!(err.status_code(), 409);
    let stale_rv = DeletePreconditions {
        uid: None,
        resource_version: Some(old.meta().resource_version),
    };
    assert_eq!(
        cp.delete_object_with(&ADMIN, &key_cm("team", "c"), &stale_rv)
            .unwrap_err()
            .status_code(),
        409
    );
    assert_eq!(
        cp.get(&ADMIN, &key_cm("team", "c")).unwrap().meta().uid,
        replacement.meta().uid,
        "the replacement must survive stale preconditions"
    );

    // Namespace: a stale uid never starts the cascade of the replacement's facet.
    let ns_uid = cp.get(&ADMIN, &key_ns("team")).unwrap().meta().uid.clone();
    let wrong = DeletePreconditions {
        uid: Some("uid-0".to_owned()),
        resource_version: None,
    };
    assert_eq!(
        cp.delete_object_with(&ADMIN, &key_ns("team"), &wrong)
            .unwrap_err()
            .status_code(),
        409
    );
    assert!(cp.pending_intents().is_empty());
    assert!(cp.get(&ADMIN, &key_cm("team", "c")).is_ok());

    // Pod: stale uid -> 409, no MarkDeleting recorded.
    cp.create(&ADMIN, pod("team", "p")).unwrap();
    let pod_key = ResourceKey::namespaced(ResourceKind::Pod, "team", "p");
    assert_eq!(
        cp.delete_object_with(&ADMIN, &pod_key, &wrong)
            .unwrap_err()
            .status_code(),
        409
    );
    assert!(cp.pending_intents().is_empty());

    // Matching preconditions delete.
    let ok = DeletePreconditions {
        uid: Some(replacement.meta().uid.clone()),
        resource_version: Some(replacement.meta().resource_version),
    };
    assert!(matches!(
        cp.delete_object_with(&ADMIN, &key_cm("team", "c"), &ok)
            .unwrap(),
        DeleteOutcome::Deleted(_)
    ));
    let ok_ns = DeletePreconditions {
        uid: Some(ns_uid),
        resource_version: None,
    };
    assert!(cp
        .delete_object_with(&ADMIN, &key_ns("team"), &ok_ns)
        .is_ok());
}

/// The Namespace cascade honours every Finalizer hold: child objects and Leases with
/// Finalizers only get `deletionTimestamp`; the Namespace itself waits for its own
/// Finalizers; each release lets the same durable intent progress.
#[test]
fn namespace_cascade_honours_child_lease_and_namespace_finalizers() {
    let (mut cp, _) = make_cp();
    cp.create(&ADMIN, ns("team", &["example.com/ns-hold"]))
        .unwrap();
    cp.create(&ADMIN, cm("team", "held", &["example.com/cm-hold"], &[]))
        .unwrap();
    cp.create(&ADMIN, cm("team", "free", &[], &[])).unwrap();
    cp.create(&ADMIN, lease("team", "l", &["example.com/lease-hold"]))
        .unwrap();

    let out = cp.delete_object(&ADMIN, &key_ns("team")).unwrap();
    assert!(matches!(out, DeleteOutcome::Terminating(_)));
    // Free object gone, held objects terminating (not erased).
    assert_eq!(
        cp.get(&ADMIN, &key_cm("team", "free"))
            .unwrap_err()
            .status_code(),
        404
    );
    let held = cp.get(&ADMIN, &key_cm("team", "held")).unwrap();
    assert!(held.meta().deletion_timestamp.is_some());
    let lease_key = ResourceKey::namespaced(ResourceKind::Lease, "team", "l");
    assert!(cp
        .get(&ADMIN, &lease_key)
        .unwrap()
        .meta()
        .deletion_timestamp
        .is_some());
    assert_eq!(cp.pending_intents().len(), 1);

    // Repeated reconciliation never bypasses a hold.
    for _ in 0..3 {
        let _ = cp.reconcile_facets();
    }
    assert!(cp.get(&ADMIN, &key_cm("team", "held")).is_ok());
    assert!(cp.get(&ADMIN, &lease_key).is_ok());

    // Release the child holds: the objects go, the Namespace still waits for its own.
    remove_finalizers(&mut cp, &key_cm("team", "held"));
    remove_finalizers(&mut cp, &lease_key);
    cp.reconcile_facets().unwrap();
    assert_eq!(
        cp.get(&ADMIN, &key_cm("team", "held"))
            .unwrap_err()
            .status_code(),
        404
    );
    assert_eq!(cp.get(&ADMIN, &lease_key).unwrap_err().status_code(), 404);
    let ns_obj = cp.get(&ADMIN, &key_ns("team")).unwrap();
    let KubeObject::Namespace(n) = &ns_obj else {
        unreachable!()
    };
    assert_eq!(n.phase, "Terminating");
    assert_eq!(cp.pending_intents().len(), 1);
    // Storage is released already (nothing may be created while it is Terminating).
    assert!(!cp
        .facets()
        .active_facets()
        .contains(&FacetId::Namespace("team".to_owned())));

    // Release the Namespace's own Finalizer: the same intent completes.
    let updated = remove_finalizers(&mut cp, &key_ns("team"));
    let KubeObject::Namespace(n) = &updated else {
        unreachable!()
    };
    assert_eq!(n.phase, "Terminating", "an update never re-activates it");
    cp.reconcile_facets().unwrap();
    assert_eq!(
        cp.get(&ADMIN, &key_ns("team")).unwrap_err().status_code(),
        404
    );
    assert!(cp.pending_intents().is_empty());
}

/// Deleting an empty Namespace reports success without echoing the stale pre-delete RV.
#[test]
fn completed_namespace_delete_does_not_return_a_stale_object() {
    let (mut cp, _) = make_cp();
    cp.create(&ADMIN, ns("empty", &[])).unwrap();
    assert_eq!(
        cp.delete_object(&ADMIN, &key_ns("empty")).unwrap(),
        DeleteOutcome::Deleted(None)
    );
}

/// A Terminating Namespace whose intent never reached storage (crash window of an older
/// process) gets its cleanup re-created on restart, and a repeated DELETE re-creates it.
#[test]
fn terminating_namespace_without_intent_resumes_cleanup() {
    // State left behind by a crashed process: Terminating Namespaces, no intents.
    let mut store = FlakyStore::default();
    let persisted = Rc::clone(&store.persisted);
    for (name, finalizers, rv) in [("team", vec![], 1u64), ("other", vec!["hold"], 2)] {
        let KubeObject::Namespace(mut n) = ns(name, &finalizers) else {
            unreachable!()
        };
        n.meta.uid = format!("uid-{rv}");
        n.meta.resource_version = store.allocate_rv().unwrap();
        n.meta.deletion_timestamp = Some(5);
        "Terminating".clone_into(&mut n.phase);
        store.put(KubeObject::Namespace(n)).unwrap();
    }
    let mut cp: Cp = ControlPlane::new(
        store,
        InMemoryWatchBus::new(),
        ManualClock::new(1_000),
        SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
        Vec::new(),
    );
    let facet = FacetId::Namespace("team".to_owned());
    cp.facets_mut().get(&facet).unwrap();
    let KubeObject::ConfigMap(mut c) = cm("team", "c", &[], &[]) else {
        unreachable!()
    };
    c.meta.uid = "uid-3".to_owned();
    c.meta.resource_version = ResourceVersion::new(2);
    cp.facets_mut()
        .facet_put(&facet, KubeObject::ConfigMap(c))
        .unwrap();
    // New objects are refused while Terminating.
    assert_eq!(
        cp.create(&ADMIN, cm("team", "late", &[], &[]))
            .unwrap_err()
            .status_code(),
        403
    );

    // Restart replay re-creates the missing intents; the free Namespace completes.
    cp.restore_supervisor_state().unwrap();
    assert_eq!(cp.pending_intents().len(), 2);
    assert_eq!(persisted.borrow().saved.as_ref().unwrap().intents.len(), 2);
    cp.reconcile_facets().unwrap();
    assert_eq!(
        cp.get(&ADMIN, &key_ns("team")).unwrap_err().status_code(),
        404
    );
    assert_eq!(
        cp.get(&ADMIN, &key_cm("team", "c"))
            .unwrap_err()
            .status_code(),
        404
    );
    // "other" waits for its own Finalizer.
    assert!(matches!(
        cp.pending_intents(),
        [FacetIntent::DeleteNamespace { name, .. }] if name == "other"
    ));
}

/// A repeated DELETE of a Terminating Namespace re-creates a missing intent.
#[test]
fn repeated_namespace_delete_recreates_a_missing_intent() {
    let mut store = FlakyStore::default();
    let KubeObject::Namespace(mut n) = ns("other", &["hold"]) else {
        unreachable!()
    };
    n.meta.uid = "uid-1".to_owned();
    n.meta.resource_version = store.allocate_rv().unwrap();
    n.meta.deletion_timestamp = Some(5);
    store.put(KubeObject::Namespace(n)).unwrap();
    let mut cp: Cp = ControlPlane::new(
        store,
        InMemoryWatchBus::new(),
        ManualClock::new(1_000),
        SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
        Vec::new(),
    );
    assert!(cp.pending_intents().is_empty());
    assert!(matches!(
        cp.delete_object(&ADMIN, &key_ns("other")).unwrap(),
        DeleteOutcome::Terminating(_)
    ));
    assert!(matches!(
        cp.pending_intents(),
        [FacetIntent::DeleteNamespace { name, .. }] if name == "other"
    ));
}

/// A failed supervisor-state save is retried by the next (idle) reconciliation, and an
/// enqueue whose save failed is rolled back instead of being acknowledged later.
#[test]
fn failed_supervisor_state_saves_are_retried_and_never_acknowledged() {
    let (mut cp, persisted) = make_cp();
    cp.create(&ADMIN, ns("default", &[])).unwrap();
    cp.create(
        &ADMIN,
        KubeObject::Pod({
            let KubeObject::Pod(mut p) = pod("default", "p") else {
                unreachable!()
            };
            p.meta.finalizers = vec!["hold".to_owned()];
            p
        }),
    )
    .unwrap();

    // The DELETE's intent cannot be saved: it is rolled back and the DELETE fails.
    persisted.borrow_mut().fail_saves = 1;
    assert!(cp.delete_pod(&ADMIN, "default", "p").is_err());
    assert!(
        cp.pending_intents().is_empty(),
        "never acknowledged, never queued"
    );

    // Saves work again: the DELETE is accepted and durable.
    let rv = cp.delete_pod(&ADMIN, "default", "p").unwrap();
    assert_eq!(persisted.borrow().saved.as_ref().unwrap().intents.len(), 1);
    // A repeated DELETE re-uses it with the same RV.
    assert_eq!(cp.delete_pod(&ADMIN, "default", "p").unwrap(), rv);

    // Release the Finalizer; the completing reconciliation's save fails...
    let pod_key = ResourceKey::namespaced(ResourceKind::Pod, "default", "p");
    let cur = cp.get(&ADMIN, &pod_key).unwrap();
    persisted.borrow_mut().fail_saves = 2;
    // The removal itself is stored and the queued MarkDeleting covers the rest, so only
    // the reconciliation reports its failed save to the caller.
    cp.remove_pod_finalizer(&ADMIN, "default", "p", "hold", cur.meta().resource_version)
        .unwrap();
    let err = cp.reconcile_facets().unwrap_err();
    assert!(
        err.to_string()
            .contains("injected supervisor-state save failure"),
        "{err}"
    );
    assert_eq!(persisted.borrow().fail_saves, 0, "both failures were used");
    assert!(cp.has_unsaved_state());
    // ...and the next idle reconciliation (nothing changes in memory) retries it.
    cp.reconcile_facets().unwrap();
    assert!(!cp.has_unsaved_state());
    assert!(persisted
        .borrow()
        .saved
        .as_ref()
        .unwrap()
        .intents
        .is_empty());
    assert!(persisted
        .borrow()
        .saved
        .as_ref()
        .unwrap()
        .bindings
        .is_empty());
}

/// Releasing the last Finalizer of a terminating Pod that no queued intent covers (e.g.
/// written by an older process) secures the `FinalizeDelete` first: if that cannot be
/// saved the request fails and the Pod is untouched, so it can simply be retried.
#[test]
fn uncovered_finalizer_release_is_all_or_nothing() {
    let (mut cp, persisted) = make_cp();
    cp.create(&ADMIN, ns("default", &[])).unwrap();
    let key = ResourceKey::namespaced(ResourceKind::Pod, "default", "p");
    let created = cp.create(&ADMIN, pod("default", "p")).unwrap();
    let KubeObject::Pod(mut p) = created else {
        unreachable!()
    };
    p.meta.finalizers = vec!["hold".to_owned()];
    p.meta.deletion_timestamp = Some(5);
    let rv = p.meta.resource_version;
    cp.facets_mut()
        .facet_put(
            &FacetId::Namespace("default".to_owned()),
            KubeObject::Pod(p.clone()),
        )
        .unwrap();
    assert!(cp.pending_intents().is_empty());

    persisted.borrow_mut().fail_saves = 1;
    assert!(cp
        .remove_pod_finalizer(&ADMIN, "default", "p", "hold", rv)
        .is_err());
    assert_eq!(cp.get(&ADMIN, &key).unwrap(), KubeObject::Pod(p));
    assert!(cp.pending_intents().is_empty());

    // The same request succeeds once storage does, and the Pod is collected.
    cp.remove_pod_finalizer(&ADMIN, "default", "p", "hold", rv)
        .unwrap();
    assert!(matches!(
        persisted.borrow().saved.as_ref().unwrap().intents.as_slice(),
        [FacetIntent::FinalizeDelete { name, .. }] if name == "p"
    ));
    cp.reconcile_facets().unwrap();
    assert_eq!(cp.get(&ADMIN, &key).unwrap_err().status_code(), 404);
}

/// The heartbeat Lease is stored before its Node turns Ready. If that second write fails
/// the heartbeat still succeeds (the Lease exists), and the next renewal catches up.
#[test]
fn heartbeat_succeeds_even_if_marking_the_node_ready_fails() {
    let (mut cp, persisted) = make_cp();
    let node_caller = CallerIdentity::Node("n1".to_owned());
    let node_ready = |cp: &Cp| match cp
        .get(&ADMIN, &ResourceKey::cluster(ResourceKind::Node, "n1"))
        .unwrap()
    {
        KubeObject::Node(n) => n.ready,
        _ => unreachable!(),
    };
    cp.create(&node_caller, node("n1")).unwrap();
    assert_eq!(cp.reconcile_leases().unwrap(), vec!["n1".to_owned()]);

    let KubeObject::Lease(mut l) = lease(NODE_LEASES, "n1", &[]) else {
        unreachable!()
    };
    l.renew_time_ms = 1_000;
    persisted.borrow_mut().fail_node_puts = 1;
    let created = cp.create(&node_caller, KubeObject::Lease(l)).unwrap();
    assert_eq!(cp.get(&node_caller, &created.key()).unwrap(), created);
    assert!(!node_ready(&cp), "the failed write left the Node NotReady");

    // PUT heartbeat: the same rule, then a renewal that reaches the Node.
    let KubeObject::Lease(l) = created else {
        unreachable!()
    };
    persisted.borrow_mut().fail_node_puts = 1;
    let rv = l.meta.resource_version;
    let l = cp
        .update_node_lease(&node_caller, Verb::Update, l, rv)
        .unwrap();
    assert!(!node_ready(&cp));
    let rv = l.meta.resource_version;
    cp.update_node_lease(&node_caller, Verb::Update, l, rv)
        .unwrap();
    assert!(node_ready(&cp));
}

/// Clock that jumps past every Lease after a set number of reads.
#[derive(Debug, Default)]
struct JumpingClock {
    /// Reads left before the jump (`None` = never jumps).
    reads_left: Cell<Option<u32>>,
}

impl ClockPort for JumpingClock {
    fn now_millis(&self) -> u64 {
        match self.reads_left.get() {
            Some(0) => 1_000_000,
            Some(n) => {
                self.reads_left.set(Some(n - 1));
                1_000
            }
            None => 1_000,
        }
    }
}

/// A placement discarded while it is applied (the Node's Lease expires between the
/// eligibility scan and the bind) is not reported as scheduled; one that is only waiting
/// for its Child Facet is.
#[test]
fn schedule_reports_only_placements_that_hold() {
    let node_caller = CallerIdentity::Node("n1".to_owned());
    for expires_in_between in [true, false] {
        let mut cp = ControlPlane::new(
            InMemoryStateStore::new(),
            InMemoryWatchBus::new(),
            JumpingClock::default(),
            SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
            Vec::new(),
        );
        cp.create(&ADMIN, ns("default", &[])).unwrap();
        cp.create(&node_caller, node("n1")).unwrap();
        cp.renew_lease(&node_caller, "n1", 40_000).unwrap();
        cp.create(&ADMIN, pod("default", "p")).unwrap();
        if expires_in_between {
            // One read for the eligibility scan; the bind's own re-check reads later.
            cp.clock_mut().reads_left.set(Some(1));
        }
        let scheduled = cp.schedule_pending_pods().unwrap();
        let bound = cp.authoritative_binding("default", "p");
        if expires_in_between {
            assert!(scheduled.is_empty(), "{scheduled:?}");
            assert_eq!(bound, None);
        } else {
            let want = ("default".to_owned(), "p".to_owned(), "n1".to_owned());
            assert_eq!(scheduled, vec![want]);
            assert_eq!(bound, Some("n1"));
        }
        assert!(cp.pending_intents().is_empty());
    }
}

/// A durable BindPod replayed after the Node's Lease expired does not bind the Pod: the
/// reservation is released so the scheduler can place it again. A valid Node still binds.
#[test]
fn replayed_bind_rechecks_node_eligibility() {
    for lease_still_valid in [false, true] {
        let (mut cp, persisted) = make_cp();
        let node_caller = CallerIdentity::Node("n1".to_owned());
        cp.create(&ADMIN, ns("default", &[])).unwrap();
        cp.create(&node_caller, node("n1")).unwrap();
        cp.renew_lease(&node_caller, "n1", 40_000).unwrap();
        let created = cp.create(&ADMIN, pod("default", "p")).unwrap();
        // A previous process persisted the bind but stopped before applying it.
        persisted.borrow_mut().saved = Some(SupervisorState {
            intents: vec![FacetIntent::BindPod {
                namespace: "default".to_owned(),
                name: "p".to_owned(),
                uid: created.meta().uid.clone(),
                target_rv: cp.store().current_rv(),
                node_name: "n1".to_owned(),
            }],
            bindings: vec![("default".to_owned(), "p".to_owned(), "n1".to_owned())],
        });
        if !lease_still_valid {
            cp.clock_mut().advance(60_000).unwrap();
        }
        cp.restore_supervisor_state().unwrap();
        let _ = cp.reconcile_facets();
        let KubeObject::Pod(p) = cp
            .get(
                &ADMIN,
                &ResourceKey::namespaced(ResourceKind::Pod, "default", "p"),
            )
            .unwrap()
        else {
            unreachable!()
        };
        if lease_still_valid {
            assert_eq!(p.spec.node_name.as_deref(), Some("n1"));
            assert_eq!(cp.authoritative_binding("default", "p"), Some("n1"));
        } else {
            assert_eq!(p.spec.node_name, None, "never bound to an expired Node");
            assert_eq!(cp.authoritative_binding("default", "p"), None);
        }
        assert!(cp.pending_intents().is_empty());
    }
}

/// A kubelet's first heartbeat *creates* its Lease. If the Lease controller marked the
/// Node NotReady before that Lease existed, the creation must make it Ready again (so the
/// Pod is scheduled now, not one renewal later); an already-expired Lease must not.
#[test]
fn heartbeat_lease_creation_marks_the_node_ready() {
    for fresh in [true, false] {
        let (mut cp, _) = make_cp();
        let node_caller = CallerIdentity::Node("n1".to_owned());
        cp.create(&ADMIN, ns("default", &[])).unwrap();
        cp.create(&ADMIN, ns("kube-node-lease", &[])).unwrap();
        cp.create(&node_caller, node("n1")).unwrap();
        // The controller ticks between Node registration and the first heartbeat.
        assert_eq!(cp.reconcile_leases().unwrap(), vec!["n1".to_owned()]);
        cp.create(&ADMIN, pod("default", "p")).unwrap();
        cp.clock_mut().advance(100_000).unwrap();
        let KubeObject::Lease(mut l) = lease("kube-node-lease", "n1", &[]) else {
            unreachable!()
        };
        l.renew_time_ms = if fresh { cp.clock().now_millis() } else { 0 };
        cp.create(&node_caller, KubeObject::Lease(l)).unwrap();
        let KubeObject::Node(n) = cp
            .get(&ADMIN, &ResourceKey::cluster(ResourceKind::Node, "n1"))
            .unwrap()
        else {
            unreachable!()
        };
        assert_eq!(n.ready, fresh, "fresh={fresh}");
        let scheduled = cp.schedule_pending_pods().unwrap();
        assert_eq!(scheduled.len(), usize::from(fresh), "fresh={fresh}");
    }
}

/// A Lease whose `renewTime + duration` overflows is refused (422) before it is stored,
/// on create and on update; and a stored one (written by an older version) is treated as
/// expired instead of aborting the Lease scan for every other Node.
#[test]
fn overflowing_lease_expiry_is_rejected_and_never_stalls_the_scan() {
    let (mut cp, _) = make_cp();
    let node_caller = CallerIdentity::Node("n1".to_owned());
    cp.create(&ADMIN, ns("kube-node-lease", &[])).unwrap();
    cp.create(&node_caller, node("n1")).unwrap();
    let KubeObject::Lease(mut l) = lease("kube-node-lease", "n1", &[]) else {
        unreachable!()
    };
    l.renew_time_ms = 1_000;
    l.lease_duration_ms = u64::MAX;
    let err = cp
        .create(&node_caller, KubeObject::Lease(l.clone()))
        .unwrap_err();
    assert_eq!(err.status_code(), 422, "{err:?}");
    l.lease_duration_ms = 40_000;
    let created = cp
        .create(&node_caller, KubeObject::Lease(l.clone()))
        .unwrap();
    let mut evil = l.clone();
    evil.lease_duration_ms = u64::MAX;
    let err = cp
        .update_cas(
            &ADMIN,
            KubeObject::Lease(evil),
            created.meta().resource_version,
        )
        .unwrap_err();
    assert_eq!(err.status_code(), 422, "{err:?}");

    // Pre-existing poisoned data: two Ready Nodes, one with an overflowing Lease.
    let mut store = FlakyStore::default();
    for name in ["bad", "good"] {
        store.inner.put(node(name)).unwrap();
    }
    let KubeObject::Lease(mut poisoned) = lease("kube-node-lease", "bad", &[]) else {
        unreachable!()
    };
    poisoned.renew_time_ms = u64::MAX;
    poisoned.lease_duration_ms = 1;
    store.inner.put(KubeObject::Lease(poisoned)).unwrap();
    let mut cp: Cp = ControlPlane::new(
        store,
        InMemoryWatchBus::new(),
        ManualClock::new(1_000),
        SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
        Vec::new(),
    );
    let mut not_ready = cp.reconcile_leases().unwrap();
    not_ready.sort();
    assert_eq!(not_ready, vec!["bad".to_owned(), "good".to_owned()]);
    assert!(cp.schedule_pending_pods().unwrap().is_empty());
}

/// A principal that was only delegated Lease update/patch rights cannot make a Node
/// Ready through its `kube-node-lease` Lease; the Node's own heartbeat still can.
#[test]
fn delegated_lease_writer_cannot_mark_a_node_ready() {
    let operator = CallerIdentity::User {
        username: "lease-operator".to_owned(),
        groups: Vec::new(),
    };
    let store = FlakyStore::default();
    let mut cp: Cp = ControlPlane::new(
        store,
        InMemoryWatchBus::new(),
        ManualClock::new(1_000),
        SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
        vec![RoleBinding {
            subject: operator.clone(),
            rules: vec![RbacRule {
                verbs: vec![Verb::Get, Verb::Create, Verb::Update, Verb::Patch],
                resources: vec![ResourceKind::Lease],
                namespaces: Some(vec!["kube-node-lease".to_owned()]),
            }],
        }],
    );
    let node_caller = CallerIdentity::Node("n1".to_owned());
    cp.create(&ADMIN, ns("kube-node-lease", &[])).unwrap();
    cp.create(&node_caller, node("n1")).unwrap();
    assert_eq!(cp.reconcile_leases().unwrap(), vec!["n1".to_owned()]);
    let is_ready = |cp: &Cp| {
        let KubeObject::Node(n) = cp
            .get(&ADMIN, &ResourceKey::cluster(ResourceKind::Node, "n1"))
            .unwrap()
        else {
            unreachable!()
        };
        n.ready
    };
    let KubeObject::Lease(mut l) = lease("kube-node-lease", "n1", &[]) else {
        unreachable!()
    };
    l.renew_time_ms = 1_000;
    let created = cp.create(&operator, KubeObject::Lease(l.clone())).unwrap();
    assert!(
        !is_ready(&cp),
        "a delegated Lease create must not mark the Node Ready"
    );
    let KubeObject::Lease(cur) = created else {
        unreachable!()
    };
    let updated = cp
        .update_node_lease(
            &operator,
            Verb::Patch,
            cur.clone(),
            cur.meta.resource_version,
        )
        .unwrap();
    assert!(
        !is_ready(&cp),
        "a delegated Lease patch must not mark the Node Ready"
    );
    cp.update_node_lease(
        &node_caller,
        Verb::Update,
        updated.clone(),
        updated.meta.resource_version,
    )
    .unwrap();
    assert!(is_ready(&cp), "the Node's own heartbeat marks it Ready");
}

/// Removing the last Finalizer while changing labels projects the DELETED event from the
/// last *stored* state: only the watch that saw the object gets it.
#[test]
fn finalizer_triggered_delete_is_projected_from_the_stored_state() {
    let (mut cp, _) = make_cp();
    cp.create(&ADMIN, ns("default", &[])).unwrap();
    cp.create(&ADMIN, cm("default", "c", &["hold"], &[("env", "prod")]))
        .unwrap();
    cp.delete_object(&ADMIN, &key_cm("default", "c")).unwrap();
    let from = cp.store().current_rv();
    let mut edited = cp.get(&ADMIN, &key_cm("default", "c")).unwrap();
    let rv = edited.meta().resource_version;
    edited.meta_mut().finalizers.clear();
    edited
        .meta_mut()
        .labels
        .insert("env".to_owned(), "dev".to_owned());
    cp.update_cas(&ADMIN, edited, rv).unwrap();
    assert_eq!(
        cp.get(&ADMIN, &key_cm("default", "c"))
            .unwrap_err()
            .status_code(),
        404
    );
    let watch = |sel: &str| {
        cp.watch(
            &ADMIN,
            &WatchOptions {
                kind: ResourceKind::ConfigMap,
                namespace: Some("default".to_owned()),
                from_rv: from,
                field_selector: None,
                label_selector: Some(sel.to_owned()),
                allow_bookmarks: false,
            },
        )
        .unwrap()
        .events
    };
    let prod = watch("env=prod");
    assert_eq!(prod.len(), 1);
    assert_eq!(prod[0].kind, WatchEventKind::Deleted);
    let obj = prod[0].object.as_ref().unwrap();
    assert_eq!(
        obj.meta().labels.get("env").map(String::as_str),
        Some("prod")
    );
    assert!(
        watch("env=dev").is_empty(),
        "dev never contained the object"
    );
}

/// A Watch can never start (or bookmark) at a resourceVersion the store has not reached;
/// initial snapshots are ordered by RV.
#[test]
fn watch_rejects_future_rv_and_orders_initial_snapshot() {
    let (mut cp, _) = make_cp();
    cp.create(&ADMIN, ns("default", &[])).unwrap();
    cp.create(&ADMIN, cm("default", "z", &[], &[])).unwrap();
    cp.create(&ADMIN, cm("default", "a", &[], &[])).unwrap();
    let mut opts = WatchOptions {
        kind: ResourceKind::ConfigMap,
        namespace: Some("default".to_owned()),
        from_rv: ResourceVersion::new(cp.store().current_rv().value() + 10),
        field_selector: None,
        label_selector: None,
        allow_bookmarks: true,
    };
    let err = cp.watch(&ADMIN, &opts).unwrap_err();
    assert_eq!(err.status_code(), 504);
    opts.from_rv = ResourceVersion::ZERO;
    let snap = cp.watch_snapshot(&ADMIN, &opts).unwrap();
    let names: Vec<&str> = snap.items.iter().map(|o| o.meta().name.as_str()).collect();
    assert_eq!(names, ["z", "a"], "increasing RV, not name order");
}

/// Cluster with one Ready node `n1` (fresh heartbeat Lease) and `pods` Pending Pods.
fn cluster_with_pending_pods(pods: usize) -> (Cp, Rc<RefCell<Persisted>>) {
    let (mut cp, persisted) = make_cp();
    let node_caller = CallerIdentity::Node("n1".to_owned());
    cp.create(&ADMIN, ns("default", &[])).unwrap();
    cp.create(&ADMIN, ns("kube-node-lease", &[])).unwrap();
    cp.create(&node_caller, node("n1")).unwrap();
    let KubeObject::Lease(mut l) = lease("kube-node-lease", "n1", &[]) else {
        unreachable!()
    };
    l.renew_time_ms = cp.clock().now_millis();
    cp.create(&node_caller, KubeObject::Lease(l)).unwrap();
    for i in 0..pods {
        cp.create(&ADMIN, pod("default", &format!("p{i}"))).unwrap();
    }
    (cp, persisted)
}

/// A placement batch is one durable transition: the reservations and their BindPod
/// intents are persisted together, once per pass, not once per Pod.
#[test]
fn placement_batch_is_persisted_once_per_pass() {
    let mut per_pass = Vec::new();
    for pods in [1usize, 8] {
        let (mut cp, persisted) = cluster_with_pending_pods(pods);
        let before = persisted.borrow().bind_counts.len();
        assert_eq!(cp.schedule_pending_pods().unwrap().len(), pods);
        // Saves that grew the set of durable BindPod intents (the scheduler's); the
        // facet reconciler's later saves only shrink it as binds are applied.
        let p = persisted.borrow();
        let mut prev = p
            .bind_counts
            .get(before.wrapping_sub(1))
            .copied()
            .unwrap_or(0);
        let mut growing = Vec::new();
        for &c in &p.bind_counts[before..] {
            if c > prev {
                growing.push(c);
            }
            prev = c;
        }
        assert_eq!(
            growing,
            vec![pods],
            "all {pods} binds become durable in one save"
        );
        per_pass.push(growing.len());
    }
    assert_eq!(
        per_pass[0], per_pass[1],
        "saves do not scale with the batch size"
    );
}

/// If persisting the batch fails, both halves are rolled back: no Pod is left reserved
/// without a BindPod to apply it, and the next pass schedules every Pod again.
#[test]
fn failed_placement_persist_rolls_back_reservations_and_intents() {
    let (mut cp, persisted) = cluster_with_pending_pods(3);
    persisted.borrow_mut().fail_saves = 1;
    assert!(cp.schedule_pending_pods().is_err());
    for i in 0..3 {
        let name = format!("p{i}");
        assert_eq!(cp.authoritative_binding("default", &name), None, "{name}");
        let KubeObject::Pod(p) = cp
            .get(
                &ADMIN,
                &ResourceKey::namespaced(ResourceKind::Pod, "default", &name),
            )
            .unwrap()
        else {
            unreachable!()
        };
        assert_eq!(p.spec.node_name, None);
    }
    assert!(!cp
        .pending_intents()
        .iter()
        .any(|i| matches!(i, FacetIntent::BindPod { .. })));

    let scheduled = cp.schedule_pending_pods().unwrap();
    assert_eq!(scheduled.len(), 3, "the next pass retries every Pod");
    for i in 0..3 {
        assert_eq!(
            cp.authoritative_binding("default", &format!("p{i}")),
            Some("n1")
        );
    }
}

/// An explicitly empty `preconditions.uid` is invalid (422) in the core itself, not
/// "no precondition": nothing is deleted.
#[test]
fn empty_uid_precondition_is_rejected_by_the_core() {
    let (mut cp, _) = make_cp();
    cp.create(&ADMIN, ns("team", &[])).unwrap();
    cp.create(&ADMIN, cm("team", "c", &[], &[])).unwrap();
    cp.create(&ADMIN, pod("team", "p")).unwrap();
    let empty = DeletePreconditions {
        uid: Some(String::new()),
        resource_version: None,
    };
    let err = cp
        .delete_object_with(&ADMIN, &key_cm("team", "c"), &empty)
        .unwrap_err();
    assert_eq!(err.status_code(), 422);
    assert!(cp.get(&ADMIN, &key_cm("team", "c")).is_ok());
    let pod_key = ResourceKey::namespaced(ResourceKind::Pod, "team", "p");
    assert_eq!(
        cp.delete_object_with(&ADMIN, &pod_key, &empty)
            .unwrap_err()
            .status_code(),
        422
    );
    assert!(cp.get(&ADMIN, &pod_key).is_ok());
}
