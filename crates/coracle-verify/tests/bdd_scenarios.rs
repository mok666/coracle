#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! BDD Scenarios 1-6 (Plan 0001) written tests-first against `coracle-core`.

use coracle_core::{
    AdapterProfile, ControlPlane, InMemoryStateStore, InMemoryWatchBus, ManualClock,
    SimulatedFacetSupervisor,
};
use coracle_ports::{
    CallerIdentity, FacetId, FacetIntent, FacetSupervisorPort, KubeObject, Namespace, Node,
    ObjectMeta, Pod, PodPhase, PodSpec, RbacRule, ResourceKey, ResourceKind, ResourceVersion,
    RoleBinding, Secret, SecretData, StateStorePort, Verb, WatchEventKind, WatchOptions,
};

type TestControlPlane =
    ControlPlane<InMemoryStateStore, InMemoryWatchBus, ManualClock, SimulatedFacetSupervisor>;

fn make_cp(profile: AdapterProfile) -> TestControlPlane {
    ControlPlane::new(
        InMemoryStateStore::new(),
        InMemoryWatchBus::new(),
        ManualClock::new(1_000),
        SimulatedFacetSupervisor::new(profile),
        Vec::new(),
    )
}

fn make_node(name: &str) -> KubeObject {
    KubeObject::Node(Node {
        meta: ObjectMeta::new(name, None),
        ready: true,
        conditions: Vec::new(),
        wire_status_json: String::new(),
    })
}

fn make_namespace(name: &str) -> KubeObject {
    KubeObject::Namespace(Namespace {
        meta: ObjectMeta::new(name, None),
        phase: "Active".to_owned(),
    })
}

fn make_pod(ns: &str, name: &str, finalizers: Vec<&str>, secrets: Vec<&str>) -> KubeObject {
    let mut meta = ObjectMeta::new(name, Some(ns.to_owned()));
    meta.finalizers = finalizers.into_iter().map(str::to_owned).collect();
    KubeObject::Pod(Pod {
        meta,
        spec: PodSpec {
            node_name: None,
            service_account_name: "default".to_owned(),
            referenced_secrets: secrets.into_iter().map(str::to_owned).collect(),
            referenced_config_maps: Vec::new(),
            containers: vec!["app".to_owned()],
            wire_spec_json: String::new(),
        },
        phase: PodPhase::Pending,
    })
}

/// Scenario 1: Real kubelet Outbound HTTPS Discovery, Node registration, Lease renewal,
/// and TTL expiry -> NotReady convergence (P1, P4).
#[test]
fn bdd_scenario_1_discovery_node_registration_and_lease_expiry_convergence() {
    let mut cp = make_cp(AdapterProfile::StandaloneWasmtime);
    let node_caller = CallerIdentity::Node("worker-1".to_owned());

    // Given a worker kubelet connecting over Outbound HTTPS
    let discovery = cp.discovery(&node_caller).expect("discovery must succeed");
    assert!(discovery.api_versions.iter().any(|v| v == "v1"));
    assert!(discovery
        .groups
        .iter()
        .any(|g| g == "coordination.k8s.io/v1"));

    // When kubelet registers its Node and renews its Lease with 40s TTL
    let registered = cp
        .create(&node_caller, make_node("worker-1"))
        .expect("node registration must succeed");
    let reg_rv = registered.meta().resource_version;
    assert!(reg_rv > ResourceVersion::ZERO);

    let lease = cp
        .renew_lease(&node_caller, "worker-1", 40_000)
        .expect("lease renew must succeed");
    assert!(lease.meta.resource_version > reg_rv);

    // Before expiry, reconcile keeps Node Ready
    cp.clock_mut().advance(30_000).unwrap();
    let expired_early = cp.reconcile_leases().unwrap();
    assert!(expired_early.is_empty());

    // After TTL expiry, reconcile converges Node to NotReady (P4)
    cp.clock_mut().advance(15_000).unwrap();
    let expired = cp.reconcile_leases().unwrap();
    assert_eq!(expired, vec!["worker-1".to_owned()]);

    let node = cp
        .get(
            &node_caller,
            &ResourceKey::cluster(ResourceKind::Node, "worker-1"),
        )
        .unwrap();
    let KubeObject::Node(n) = node else {
        panic!("expected Node");
    };
    assert!(!n.ready);
}

/// Scenario 2: Pod creation -> minimal Scheduler single-bind -> fieldSelector=spec.nodeName
/// Watch delivery -> Running convergence (P1, P2, P4).
#[test]
fn bdd_scenario_2_pod_schedule_watch_and_running_convergence() {
    let mut cp = make_cp(AdapterProfile::StandaloneWasmtime);
    let admin = CallerIdentity::ClusterAdmin;
    let node1 = CallerIdentity::Node("worker-1".to_owned());

    cp.create(&admin, make_namespace("default")).unwrap();
    cp.create(&node1, make_node("worker-1")).unwrap();
    cp.renew_lease(&node1, "worker-1", 40_000).unwrap();

    // Create pending Pod in default namespace
    let created = cp
        .create(&admin, make_pod("default", "nginx", vec![], vec![]))
        .unwrap();
    let watch_cursor = created.meta().resource_version;

    // Minimal Scheduler single-binds Pod to worker-1 and reconciles into Child Facet
    let scheduled = cp.schedule_pending_pods().unwrap();
    assert_eq!(
        scheduled,
        vec![(
            "default".to_owned(),
            "nginx".to_owned(),
            "worker-1".to_owned()
        )]
    );
    assert_eq!(
        cp.authoritative_binding("default", "nginx"),
        Some("worker-1")
    );

    // Calling scheduler again must NOT double-bind (P4)
    let scheduled_again = cp.schedule_pending_pods().unwrap();
    assert!(scheduled_again.is_empty());

    // Kubelet watches Pods with fieldSelector=spec.nodeName=worker-1
    let watch_batch = cp
        .watch(
            &node1,
            &WatchOptions {
                kind: ResourceKind::Pod,
                namespace: Some("default".to_owned()),
                from_rv: watch_cursor,
                field_selector: Some("spec.nodeName=worker-1".to_owned()),
                label_selector: None,
                allow_bookmarks: true,
            },
        )
        .unwrap();

    // Binding moves the Pod INTO the `spec.nodeName=worker-1` selection, so a
    // selector-filtered Watch delivers it as ADDED (Kubernetes watch-cache semantics).
    let bound_pod_ev = watch_batch
        .events
        .iter()
        .find(|e| e.kind == WatchEventKind::Added)
        .expect("kubelet must receive scheduled Pod event");
    let Some(KubeObject::Pod(bound_pod)) = &bound_pod_ev.object else {
        panic!("expected Pod object in watch event");
    };
    assert_eq!(bound_pod.spec.node_name.as_deref(), Some("worker-1"));

    // Kubelet reports Pod Running status via CAS
    let running = cp
        .update_pod_status(
            &node1,
            "default",
            "nginx",
            PodPhase::Running,
            bound_pod.meta.resource_version,
        )
        .unwrap();
    assert_eq!(running.phase, PodPhase::Running);
    assert!(running.meta.resource_version > bound_pod.meta.resource_version);
}

/// Scenario 3: Pod deletion, Finalizer enforcement, and idempotent GC convergence across
/// non-atomic Parent Supervisor <-> Child Facet `abort()` restart (P3).
#[test]
fn bdd_scenario_3_finalizer_and_non_atomic_facet_abort_gc_convergence() {
    let mut cp = make_cp(AdapterProfile::StandaloneWasmtime);
    let admin = CallerIdentity::ClusterAdmin;
    let node1 = CallerIdentity::Node("worker-1".to_owned());
    let default_facet = FacetId::Namespace("default".to_owned());

    cp.create(&admin, make_namespace("default")).unwrap();
    cp.create(&node1, make_node("worker-1")).unwrap();
    cp.renew_lease(&node1, "worker-1", 40_000).unwrap();

    cp.create(
        &admin,
        make_pod("default", "app-1", vec!["coracle.io/cleanup"], vec![]),
    )
    .unwrap();
    cp.schedule_pending_pods().unwrap();

    // Inject Child Facet crash (abort()) BEFORE delete request!
    // Durable SQLite is preserved, volatile instance is down.
    cp.facets_mut().abort(&default_facet).unwrap();
    assert!(!cp.facets().is_alive(&default_facet));
    assert_eq!(cp.facets().facet_abort_count(&default_facet), 1);

    // Delete succeeds on Parent Supervisor by recording durable GC intent even while facet is aborted
    cp.delete_pod(&admin, "default", "app-1").unwrap();
    assert!(!cp.pending_intents().is_empty());

    // Recover Child Facet and run idempotent reconciler -> marks DeletionTimestamp on preserved SQLite
    cp.facets_mut().recover(&default_facet).unwrap();
    cp.reconcile_facets().unwrap();
    // P3: MarkDeleting stays durably queued while Finalizers remain (it is only retired
    // by physical deletion), so a crash at any later point can never strand the Pod.
    assert!(cp
        .pending_intents()
        .iter()
        .any(|i| matches!(i, FacetIntent::MarkDeleting { name, .. } if name == "app-1")));

    // Pod must STILL exist because Finalizer is still present (P3 Finalizer Safety)
    let KubeObject::Pod(terminating) = cp
        .get(
            &admin,
            &ResourceKey::namespaced(ResourceKind::Pod, "default", "app-1"),
        )
        .unwrap()
    else {
        panic!("expected Pod");
    };
    assert!(terminating.meta.deletion_timestamp.is_some());
    assert_eq!(terminating.meta.finalizers, vec!["coracle.io/cleanup"]);

    // Kubelet finishes teardown and removes Finalizer
    let after_fin = cp
        .remove_pod_finalizer(
            &node1,
            "default",
            "app-1",
            "coracle.io/cleanup",
            terminating.meta.resource_version,
        )
        .unwrap();
    assert!(after_fin.meta.finalizers.is_empty());

    // Inject a SECOND Child Facet abort() right before GC physical deletion!
    cp.facets_mut().abort(&default_facet).unwrap();
    let _ = cp.reconcile_facets(); // Non-atomic transient failure must not drop GC intent
    assert!(!cp.pending_intents().is_empty());

    // Recover and reconcile again -> converges cleanly to physical deletion + empty GC queue
    cp.facets_mut().recover(&default_facet).unwrap();
    cp.reconcile_facets().unwrap();
    assert!(cp.pending_intents().is_empty());
    assert_eq!(cp.authoritative_binding("default", "app-1"), None);

    let err = cp
        .get(
            &admin,
            &ResourceKey::namespaced(ResourceKind::Pod, "default", "app-1"),
        )
        .unwrap_err();
    assert_eq!(err.status_code(), 404);
}

/// Scenario 4: Fail-closed NodeRestriction / RBAC (403 Forbidden) and Secret non-leakage (P5, P6).
#[test]
fn bdd_scenario_4_node_restriction_rbac_fail_closed_and_secret_non_leakage() {
    let mut cp = ControlPlane::new(
        InMemoryStateStore::new(),
        InMemoryWatchBus::new(),
        ManualClock::new(1_000),
        SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
        vec![RoleBinding {
            subject: CallerIdentity::User {
                username: "viewer".to_owned(),
                groups: vec!["readers".to_owned()],
            },
            rules: vec![RbacRule {
                verbs: vec![Verb::Get, Verb::List],
                resources: vec![ResourceKind::Pod],
                namespaces: Some(vec!["default".to_owned()]),
            }],
        }],
    );

    let admin = CallerIdentity::ClusterAdmin;
    let node_a = CallerIdentity::Node("node-a".to_owned());
    let node_b = CallerIdentity::Node("node-b".to_owned());
    let anon = CallerIdentity::Anonymous;
    let viewer = CallerIdentity::User {
        username: "viewer".to_owned(),
        groups: vec!["readers".to_owned()],
    };

    cp.create(&admin, make_namespace("default")).unwrap();
    cp.create(&node_a, make_node("node-a")).unwrap();
    cp.create(&node_b, make_node("node-b")).unwrap();
    cp.renew_lease(&node_a, "node-a", 40_000).unwrap();
    cp.renew_lease(&node_b, "node-b", 40_000).unwrap();

    // Create two Secrets: one referenced by a Pod on node-a, one unreferenced
    let mut s_ref_data = SecretData::new();
    s_ref_data.insert("api_key", b"SUPER_SECRET_REF_VALUE".to_vec());
    let ref_secret = KubeObject::Secret(Secret {
        meta: ObjectMeta::new("allowed-secret", Some("default".to_owned())),
        data: s_ref_data,
    });
    let mut s_unref_data = SecretData::new();
    s_unref_data.insert("root_pw", b"SUPER_SECRET_UNREF_VALUE".to_vec());
    let unref_secret = KubeObject::Secret(Secret {
        meta: ObjectMeta::new("forbidden-secret", Some("default".to_owned())),
        data: s_unref_data,
    });
    cp.create(&admin, ref_secret.clone()).unwrap();
    cp.create(&admin, unref_secret.clone()).unwrap();

    // P6: Debug formatting must NEVER leak raw secret bytes
    let debug_dump = format!("{ref_secret:?} {unref_secret:?}");
    assert!(!debug_dump.contains("SUPER_SECRET_REF_VALUE"));
    assert!(!debug_dump.contains("SUPER_SECRET_UNREF_VALUE"));

    // Schedule pod referencing allowed-secret onto node-a (lexicographically first Ready node)
    cp.create(
        &admin,
        make_pod("default", "pod-on-a", vec![], vec!["allowed-secret"]),
    )
    .unwrap();
    cp.schedule_pending_pods().unwrap();
    assert_eq!(
        cp.authoritative_binding("default", "pod-on-a"),
        Some("node-a")
    );

    // Anonymous is denied fail-closed everywhere
    assert_eq!(cp.discovery(&anon).unwrap_err().status_code(), 403);

    // node-a CAN read allowed-secret, CANNOT read forbidden-secret
    cp.get(
        &node_a,
        &ResourceKey::namespaced(ResourceKind::Secret, "default", "allowed-secret"),
    )
    .expect("node-a should read Secret referenced by its own bound Pod");

    let denied_secret = cp
        .get(
            &node_a,
            &ResourceKey::namespaced(ResourceKind::Secret, "default", "forbidden-secret"),
        )
        .unwrap_err();
    assert_eq!(denied_secret.status_code(), 403);

    // node-b CANNOT read allowed-secret, CANNOT renew node-a's Lease, CANNOT watch node-a's Pods
    assert_eq!(
        cp.get(
            &node_b,
            &ResourceKey::namespaced(ResourceKind::Secret, "default", "allowed-secret"),
        )
        .unwrap_err()
        .status_code(),
        403
    );
    assert_eq!(
        cp.renew_lease(&node_b, "node-a", 40_000)
            .unwrap_err()
            .status_code(),
        403
    );
    assert_eq!(
        cp.watch(
            &node_b,
            &WatchOptions {
                kind: ResourceKind::Pod,
                namespace: Some("default".to_owned()),
                from_rv: ResourceVersion::ZERO,
                field_selector: Some("spec.nodeName=node-a".to_owned()),
                label_selector: None,
                allow_bookmarks: false,
            },
        )
        .unwrap_err()
        .status_code(),
        403
    );

    // RBAC viewer can list Pods in default, CANNOT delete Pods or read Secrets
    assert_eq!(
        cp.list(&viewer, ResourceKind::Pod, Some("default"), None, None)
            .unwrap()
            .items
            .len(),
        1
    );
    assert_eq!(
        cp.delete_pod(&viewer, "default", "pod-on-a")
            .unwrap_err()
            .status_code(),
        403
    );
    assert_eq!(
        cp.get(
            &viewer,
            &ResourceKey::namespaced(ResourceKind::Secret, "default", "allowed-secret"),
        )
        .unwrap_err()
        .status_code(),
        403
    );
}

/// Scenario 5: resourceVersion CAS conflict (409), Watch resume with strict causal order
/// & zero gaps, and compacted history returning 410 Gone (P1, P2).
#[test]
fn bdd_scenario_5_cas_conflict_watch_resume_and_410_gone() {
    let mut cp = make_cp(AdapterProfile::StandaloneWasmtime);
    let admin = CallerIdentity::ClusterAdmin;

    cp.create(&admin, make_namespace("default")).unwrap();
    let created = cp
        .create(&admin, make_pod("default", "web", vec![], vec![]))
        .unwrap();
    let rv1 = created.meta().resource_version;

    // Valid CAS update advances RV strictly
    let mut updated_obj = created.clone();
    updated_obj
        .meta_mut()
        .labels
        .insert("env".to_owned(), "prod".to_owned());
    let v2 = cp.update_cas(&admin, updated_obj, rv1).unwrap();
    let rv2 = v2.meta().resource_version;
    assert!(rv2 > rv1);

    // Stale CAS update with rv1 MUST fail with 409 Conflict
    let mut stale_obj = v2.clone();
    stale_obj
        .meta_mut()
        .labels
        .insert("env".to_owned(), "stale".to_owned());
    let conflict = cp.update_cas(&admin, stale_obj, rv1).unwrap_err();
    assert_eq!(conflict.status_code(), 409);

    // Watch resume from rv1 sees rv2 in strict order + bookmark with no Secret payload
    let batch = cp
        .watch(
            &admin,
            &WatchOptions {
                kind: ResourceKind::Pod,
                namespace: Some("default".to_owned()),
                from_rv: rv1,
                field_selector: None,
                label_selector: Some("env=prod".to_owned()),
                allow_bookmarks: true,
            },
        )
        .unwrap();
    // rv2 adds `env=prod`: the Pod enters the label selection -> ADDED.
    assert!(batch
        .events
        .iter()
        .any(|e| e.kind == WatchEventKind::Added && e.resource_version == rv2));
    assert!(batch
        .events
        .iter()
        .any(|e| e.kind == WatchEventKind::Bookmark && e.object.is_none()));

    // Compact watch history through rv2 -> resuming from rv1 MUST return 410 Gone (P2)
    cp.compact_watch_history(rv2).unwrap();
    let gone = cp
        .watch(
            &admin,
            &WatchOptions {
                kind: ResourceKind::Pod,
                namespace: Some("default".to_owned()),
                from_rv: rv1,
                field_selector: None,
                label_selector: None,
                allow_bookmarks: false,
            },
        )
        .unwrap_err();
    assert_eq!(gone.status_code(), 410);
}

/// Scenario 6: Symmetric dual-adapter equivalence between Adapter 1 (Cloudflare DO+Facets)
/// and Adapter 2 (Standalone Wasmtime+Per-Facet SQLite) under identical command sequences
/// and Child Facet `abort()` fault injections (P7).
#[test]
fn bdd_scenario_6_dual_adapter_symmetric_equivalence() {
    let mut cf_cp = make_cp(AdapterProfile::CloudflareDoFacets);
    let mut standalone_cp = make_cp(AdapterProfile::StandaloneWasmtime);

    let admin = CallerIdentity::ClusterAdmin;
    let node1 = CallerIdentity::Node("edge-1".to_owned());
    let ns_facet = FacetId::Namespace("default".to_owned());

    for cp in [&mut cf_cp, &mut standalone_cp] {
        cp.create(&admin, make_namespace("default")).unwrap();
        cp.create(&node1, make_node("edge-1")).unwrap();
        cp.renew_lease(&node1, "edge-1", 30_000).unwrap();
        cp.create(
            &admin,
            make_pod("default", "svc-pod", vec!["k8s.io/cleanup"], vec![]),
        )
        .unwrap();
        cp.schedule_pending_pods().unwrap();
        cp.facets_mut().abort(&ns_facet).unwrap();
        cp.delete_pod(&admin, "default", "svc-pod").unwrap();
        cp.facets_mut().recover(&ns_facet).unwrap();
        cp.reconcile_facets().unwrap();

        let KubeObject::Pod(p) = cp
            .get(
                &admin,
                &ResourceKey::namespaced(ResourceKind::Pod, "default", "svc-pod"),
            )
            .unwrap()
        else {
            panic!("expected Pod");
        };
        cp.remove_pod_finalizer(
            &node1,
            "default",
            "svc-pod",
            "k8s.io/cleanup",
            p.meta.resource_version,
        )
        .unwrap();
        cp.reconcile_facets().unwrap();
    }

    assert_eq!(
        cf_cp.store().current_rv(),
        standalone_cp.store().current_rv()
    );
    assert_eq!(
        cf_cp
            .list(&admin, ResourceKind::Pod, Some("default"), None, None)
            .unwrap(),
        standalone_cp
            .list(&admin, ResourceKind::Pod, Some("default"), None, None)
            .unwrap()
    );
    assert_eq!(
        cf_cp
            .watch(
                &admin,
                &WatchOptions {
                    kind: ResourceKind::Pod,
                    namespace: Some("default".to_owned()),
                    from_rv: ResourceVersion::ZERO,
                    field_selector: None,
                    label_selector: None,
                    allow_bookmarks: false,
                },
            )
            .unwrap(),
        standalone_cp
            .watch(
                &admin,
                &WatchOptions {
                    kind: ResourceKind::Pod,
                    namespace: Some("default".to_owned()),
                    from_rv: ResourceVersion::ZERO,
                    field_selector: None,
                    label_selector: None,
                    allow_bookmarks: false,
                },
            )
            .unwrap()
    );
}
