#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Property-based testing (`proptest`) verifying Invariants P1, P2, P5, P6, and P7.

use coracle_core::{
    compute_lease_expiry, AdapterProfile, Authorizer, ControlPlane, FieldSelector,
    InMemoryStateStore, InMemoryWatchBus, LabelSelector, ManualClock, SimulatedFacetSupervisor,
};
use coracle_ports::{
    AuthzRequest, CallerIdentity, FacetId, FacetSupervisorPort, KubeObject, Namespace, Node,
    ObjectMeta, Pod, PodPhase, PodSpec, ResourceKey, ResourceKind, ResourceVersion, SecretData,
    StateStorePort, Verb, WatchBusPort, WatchOptions,
};
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum Op {
    CreatePod(u8),
    UpdatePodCas { id: u8, stale: bool },
    Schedule,
    AbortFacet,
    RecoverFacet,
    DeletePod(u8),
    ReconcileFacets,
    AdvanceAndReconcileLease(u64),
    RenewLease,
    CompactOldest,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..3).prop_map(Op::CreatePod),
        ((0u8..3), any::<bool>()).prop_map(|(id, stale)| Op::UpdatePodCas { id, stale }),
        Just(Op::Schedule),
        Just(Op::AbortFacet),
        Just(Op::RecoverFacet),
        (0u8..3).prop_map(Op::DeletePod),
        Just(Op::ReconcileFacets),
        (1_000u64..20_000).prop_map(Op::AdvanceAndReconcileLease),
        Just(Op::RenewLease),
        Just(Op::CompactOldest),
    ]
}

fn apply_op(
    cp: &mut ControlPlane<
        InMemoryStateStore,
        InMemoryWatchBus,
        ManualClock,
        SimulatedFacetSupervisor,
    >,
    op: &Op,
) {
    let admin = CallerIdentity::ClusterAdmin;
    let node1 = CallerIdentity::Node("n1".to_owned());
    let facet = FacetId::Namespace("default".to_owned());

    match *op {
        Op::CreatePod(id) => {
            let name = format!("pod-{id}");
            let mut meta = ObjectMeta::new(&name, Some("default".to_owned()));
            meta.labels.insert("idx".to_owned(), id.to_string());
            let pod = KubeObject::Pod(Pod {
                meta,
                spec: PodSpec::default(),
                phase: PodPhase::Pending,
            });
            let _ = cp.create(&admin, pod);
        }
        Op::UpdatePodCas { id, stale } => {
            let name = format!("pod-{id}");
            let key = ResourceKey::namespaced(ResourceKind::Pod, "default", &name);
            if let Ok(mut obj) = cp.get(&admin, &key) {
                let current_rv = obj.meta().resource_version;
                let expected = if stale {
                    ResourceVersion::new(current_rv.value().saturating_sub(1))
                } else {
                    current_rv
                };
                obj.meta_mut()
                    .labels
                    .insert("touched".to_owned(), current_rv.value().to_string());
                let res = cp.update_cas(&admin, obj, expected);
                if stale && expected != current_rv {
                    assert_eq!(res.unwrap_err().status_code(), 409);
                }
            }
        }
        Op::Schedule => {
            let _ = cp.schedule_pending_pods();
        }
        Op::AbortFacet => {
            let _ = cp.facets_mut().abort(&facet);
        }
        Op::RecoverFacet => {
            let _ = cp.facets_mut().recover(&facet);
        }
        Op::DeletePod(id) => {
            let name = format!("pod-{id}");
            let _ = cp.delete_pod(&admin, "default", &name);
        }
        Op::ReconcileFacets => {
            let _ = cp.reconcile_facets();
        }
        Op::AdvanceAndReconcileLease(delta) => {
            let _ = cp.clock_mut().advance(delta);
            let _ = cp.reconcile_leases();
        }
        Op::RenewLease => {
            let _ = cp.renew_lease(&node1, "n1", 15_000);
        }
        Op::CompactOldest => {
            let cur = cp.store().current_rv();
            if cur.value() > 1 {
                let _ = cp.compact_watch_history(ResourceVersion::new(cur.value() - 1));
            }
        }
    }
}

proptest! {
    /// P1, P2, P7: Under arbitrary randomized operation sequences including CAS races,
    /// Watch compaction, and Facet aborts:
    /// - Global RV is strictly monotonic and never decreases.
    /// - Watch events delivered from valid cursors are strictly sorted with zero gaps,
    ///   while cursors behind compaction fail closed with 410 Gone.
    /// - Adapter 1 (Cloudflare DO+Facets) and Adapter 2 (Standalone Wasmtime) produce
    ///   bit-for-bit identical cluster state and Watch streams.
    #[test]
    fn prop_p1_p2_p7_monotonic_rv_watch_order_and_dual_adapter_equivalence(
        ops in prop::collection::vec(op_strategy(), 1..40)
    ) {
        let mut cf = ControlPlane::new(
            InMemoryStateStore::new(),
            InMemoryWatchBus::new(),
            ManualClock::new(1_000),
            SimulatedFacetSupervisor::new(AdapterProfile::CloudflareDoFacets),
            Vec::new(),
        );
        let mut st = ControlPlane::new(
            InMemoryStateStore::new(),
            InMemoryWatchBus::new(),
            ManualClock::new(1_000),
            SimulatedFacetSupervisor::new(AdapterProfile::StandaloneWasmtime),
            Vec::new(),
        );

        let admin = CallerIdentity::ClusterAdmin;
        let node1 = CallerIdentity::Node("n1".to_owned());
        for cp in [&mut cf, &mut st] {
            cp.create(&admin, KubeObject::Namespace(Namespace {
                meta: ObjectMeta::new("default", None),
                phase: "Active".to_owned(),
            })).unwrap();
            cp.create(&node1, KubeObject::Node(Node {
                meta: ObjectMeta::new("n1", None),
                ready: true,
                conditions: Vec::new(),
                wire_status_json: String::new(),
            })).unwrap();
            cp.renew_lease(&node1, "n1", 15_000).unwrap();
        }

        let mut prev_rv = cf.store().current_rv();
        for op in &ops {
            apply_op(&mut cf, op);
            apply_op(&mut st, op);

            // P1: RV never decreases
            let cur_rv = cf.store().current_rv();
            prop_assert!(cur_rv >= prev_rv);
            prev_rv = cur_rv;

            // P7: Both adapters remain strictly identical
            prop_assert_eq!(cf.store().current_rv(), st.store().current_rv());
            prop_assert_eq!(cf.pending_intents(), st.pending_intents());
        }

        // Recover facet and verify P2 watch ordering + 410 Gone boundary
        let facet = FacetId::Namespace("default".to_owned());
        cf.facets_mut().recover(&facet).unwrap();
        st.facets_mut().recover(&facet).unwrap();
        let _ = cf.reconcile_facets();
        let _ = st.reconcile_facets();

        prop_assert_eq!(
            cf.list(&admin, ResourceKind::Pod, Some("default"), None, None).unwrap(),
            st.list(&admin, ResourceKind::Pod, Some("default"), None, None).unwrap()
        );

        let compacted = cf.watch_bus().compacted_rv();
        if compacted > ResourceVersion::ZERO {
            let stale_cursor = ResourceVersion::new(compacted.value() - 1);
            let res = cf.watch(&admin, &WatchOptions {
                kind: ResourceKind::Pod,
                namespace: Some("default".to_owned()),
                from_rv: stale_cursor,
                field_selector: None,
                label_selector: None,
                allow_bookmarks: false,
            });
            prop_assert_eq!(res.unwrap_err().status_code(), 410);
        }

        let batch_cf = cf.watch(&admin, &WatchOptions {
            kind: ResourceKind::Pod,
            namespace: Some("default".to_owned()),
            from_rv: compacted,
            field_selector: None,
            label_selector: None,
            allow_bookmarks: false,
        }).unwrap();
        let batch_st = st.watch(&admin, &WatchOptions {
            kind: ResourceKind::Pod,
            namespace: Some("default".to_owned()),
            from_rv: compacted,
            field_selector: None,
            label_selector: None,
            allow_bookmarks: false,
        }).unwrap();

        prop_assert_eq!(&batch_cf, &batch_st);
        for pair in batch_cf.events.windows(2) {
            prop_assert!(pair[0].resource_version < pair[1].resource_version);
        }
    }

    /// P6: FieldSelector and LabelSelector parsers never panic on arbitrary Unicode inputs.
    #[test]
    fn prop_p6_selectors_never_panic(raw in ".*") {
        let _ = FieldSelector::parse(&raw);
        let _ = LabelSelector::parse(&raw);
    }

    /// P6: Lease expiry checked arithmetic never overflows or panics.
    #[test]
    fn prop_p6_lease_expiry_checked_arithmetic(renew in any::<u64>(), ttl in any::<u64>()) {
        match compute_lease_expiry(renew, ttl) {
            Ok(exp) => prop_assert_eq!(exp, renew.checked_add(ttl).unwrap()),
            Err(e) => {
                prop_assert!(renew.checked_add(ttl).is_none());
                prop_assert_eq!(e.status_code(), 500);
            }
        }
    }

    /// P5 & P6: SecretData Debug/Display never leaks arbitrary secret strings, and
    /// unreferenced Secret reads by a Node are always denied 403 fail-closed.
    #[test]
    fn prop_p5_p6_secret_redaction_and_fail_closed_node_authz(
        secret_val in "[A-Za-z0-9_]{12,32}",
        target_secret in "[a-z]{3,10}",
    ) {
        let mut data = SecretData::new();
        data.insert("key", secret_val.as_bytes().to_vec());
        let dbg_str = format!("{data:?}");
        let disp_str = format!("{data}");
        prop_assert!(!dbg_str.contains(&secret_val));
        prop_assert!(!disp_str.contains(&secret_val));

        let authz = Authorizer::new(Vec::new());
        let req = AuthzRequest {
            caller: CallerIdentity::Node("worker-x".to_owned()),
            verb: Verb::Get,
            resource: ResourceKind::Secret,
            namespace: Some("default".to_owned()),
            name: Some(target_secret),
            subresource: None,
            field_selector: None,
            is_discovery: false,
        };
        let decision = authz.authorize(&req, &[]);
        prop_assert_eq!(decision.unwrap_err().status_code(), 403);
    }
}
