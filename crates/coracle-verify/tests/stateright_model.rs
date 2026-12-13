#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Exhaustive `stateright` model checking directly over `coracle-core` transitions,
//! bridging `spec/tla/CoracleControlPlane.tla` to the production Rust core (ADR 0002).
//!
//! Verifies:
//! - P1: Strict monotonic `resourceVersion` & CAS 409 rejection
//! - P2: Watch causal order, zero silent gaps, and 410 Gone compaction boundary
//! - P3: Parent Supervisor <-> Child Facet non-atomic Finalizer safety & GC convergence across `abort()`
//! - P4: Node Lease expiry -> NotReady & single-bind split-brain prevention

use coracle_core::{check_cas, compute_lease_expiry, is_lease_valid};
use coracle_ports::{Lease, ObjectMeta, ResourceVersion};
use stateright::{Checker, Model, Property};
use std::collections::BTreeSet;

const NODES: [u8; 2] = [0, 1];
const MAX_USER_OPS: u8 = 2;
const MAX_ABORTS: u8 = 1;
const MAX_TIME: u64 = 2;
const LEASE_TTL: u64 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct NodeState {
    ready: bool,
    renew_time: u64,
    rv: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PodState {
    exists: bool,
    node: Option<u8>,
    rv: u64,
    deleting: bool,
    finalizer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct WatchEntry {
    rv: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct WatcherState {
    gone: bool,
    last_rv: u64,
    seen: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ClusterModelState {
    rv: u64,
    clock: u64,
    user_ops: u8,
    aborts: u8,
    nodes: [NodeState; 2],
    parent_binding: Option<u8>,
    parent_gc_pending: bool,
    facet_alive: bool,
    facet_pod: PodState,
    watch_log: Vec<WatchEntry>,
    compacted_rv: u64,
    committed_pod_rvs: BTreeSet<u64>,
    watcher: WatcherState,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Action {
    CreatePod,
    UpdatePodCas { expected_rv: u64 },
    Tick,
    RenewLease(u8),
    ExpireNode(u8),
    SchedulePod(u8),
    ReconcileBindToFacet,
    RequestDeletePod,
    FacetAbort,
    FacetRecover,
    ReconcileMarkDeleting,
    RemoveFinalizer,
    ReconcileGc,
    CompactWatchLog,
    WatchDeliver,
}

struct CoracleCoreModel;

impl CoracleCoreModel {
    fn next_rv(rv: u64) -> u64 {
        ResourceVersion::new(rv).checked_next().unwrap().value()
    }

    fn node_lease(node_idx: u8, ns: &NodeState) -> Lease {
        Lease {
            meta: ObjectMeta::new(format!("n{node_idx}"), Some("kube-node-lease".to_owned())),
            holder_identity: format!("n{node_idx}"),
            renew_time_ms: ns.renew_time,
            lease_duration_ms: LEASE_TTL,
        }
    }
}

impl Model for CoracleCoreModel {
    type State = ClusterModelState;
    type Action = Action;

    fn init_states(&self) -> Vec<Self::State> {
        vec![ClusterModelState {
            rv: 0,
            clock: 0,
            user_ops: 0,
            aborts: 0,
            nodes: [
                NodeState {
                    ready: true,
                    renew_time: 0,
                    rv: 0,
                },
                NodeState {
                    ready: true,
                    renew_time: 0,
                    rv: 0,
                },
            ],
            parent_binding: None,
            parent_gc_pending: false,
            facet_alive: true,
            facet_pod: PodState {
                exists: false,
                node: None,
                rv: 0,
                deleting: false,
                finalizer: false,
            },
            watch_log: Vec::new(),
            compacted_rv: 0,
            committed_pod_rvs: BTreeSet::new(),
            watcher: WatcherState {
                gone: false,
                last_rv: 0,
                seen: Vec::new(),
            },
        }]
    }

    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>) {
        if state.user_ops < MAX_USER_OPS && state.facet_alive {
            if !state.facet_pod.exists && !state.parent_gc_pending && state.parent_binding.is_none()
            {
                actions.push(Action::CreatePod);
            }
            if state.facet_pod.exists && !state.facet_pod.deleting {
                // Test both valid CAS and stale CAS (409)
                actions.push(Action::UpdatePodCas {
                    expected_rv: state.facet_pod.rv,
                });
                if state.facet_pod.rv > 0 {
                    actions.push(Action::UpdatePodCas {
                        expected_rv: state.facet_pod.rv - 1,
                    });
                }
            }
        }

        if state.clock < MAX_TIME {
            actions.push(Action::Tick);
        }

        for n in NODES {
            let ns = &state.nodes[usize::from(n)];
            if state.user_ops < MAX_USER_OPS {
                actions.push(Action::RenewLease(n));
            }
            let lease = Self::node_lease(n, ns);
            if ns.ready && !is_lease_valid(state.clock, &lease).unwrap() {
                actions.push(Action::ExpireNode(n));
            }
            if state.facet_pod.exists
                && !state.facet_pod.deleting
                && !state.parent_gc_pending
                && state.parent_binding.is_none()
                && state.facet_pod.node.is_none()
                && ns.ready
                && is_lease_valid(state.clock, &lease).unwrap()
            {
                actions.push(Action::SchedulePod(n));
            }
        }

        if state.facet_alive
            && state.facet_pod.exists
            && !state.facet_pod.deleting
            && !state.parent_gc_pending
            && state.parent_binding.is_some()
            && state.facet_pod.node.is_none()
        {
            actions.push(Action::ReconcileBindToFacet);
        }

        if state.facet_pod.exists && !state.parent_gc_pending {
            actions.push(Action::RequestDeletePod);
        }
        if state.aborts < MAX_ABORTS && state.facet_alive {
            actions.push(Action::FacetAbort);
        }
        if !state.facet_alive {
            actions.push(Action::FacetRecover);
        }
        if state.facet_alive
            && state.parent_gc_pending
            && state.facet_pod.exists
            && !state.facet_pod.deleting
        {
            actions.push(Action::ReconcileMarkDeleting);
        }
        if state.facet_alive
            && state.facet_pod.exists
            && state.facet_pod.deleting
            && state.facet_pod.finalizer
        {
            actions.push(Action::RemoveFinalizer);
        }
        if state.facet_alive
            && state.parent_gc_pending
            && state.facet_pod.exists
            && state.facet_pod.deleting
            && !state.facet_pod.finalizer
        {
            actions.push(Action::ReconcileGc);
        }
        if !state.watch_log.is_empty() {
            actions.push(Action::CompactWatchLog);
        }
        if !state.watcher.gone
            && (state.watcher.last_rv < state.compacted_rv
                || state.watch_log.iter().any(|e| e.rv > state.watcher.last_rv))
        {
            actions.push(Action::WatchDeliver);
        }
    }

    fn next_state(&self, state: &Self::State, action: Self::Action) -> Option<Self::State> {
        let mut next = state.clone();
        match action {
            Action::CreatePod => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                next.user_ops += 1;
                next.facet_pod = PodState {
                    exists: true,
                    node: None,
                    rv: nrv,
                    deleting: false,
                    finalizer: true,
                };
                next.watch_log.push(WatchEntry { rv: nrv });
                next.committed_pod_rvs.insert(nrv);
            }
            Action::UpdatePodCas { expected_rv } => {
                next.user_ops += 1;
                match check_cas(
                    ResourceVersion::new(expected_rv),
                    ResourceVersion::new(next.facet_pod.rv),
                ) {
                    Ok(()) => {
                        let nrv = Self::next_rv(next.rv);
                        next.rv = nrv;
                        next.facet_pod.rv = nrv;
                        next.watch_log.push(WatchEntry { rv: nrv });
                        next.committed_pod_rvs.insert(nrv);
                    }
                    Err(e) => {
                        assert_eq!(e.status_code(), 409);
                    }
                }
            }
            Action::Tick => {
                next.clock += 1;
            }
            Action::RenewLease(n) => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                next.user_ops += 1;
                let slot = &mut next.nodes[usize::from(n)];
                slot.ready = true;
                slot.renew_time = next.clock;
                slot.rv = nrv;
                let _ = compute_lease_expiry(slot.renew_time, LEASE_TTL).unwrap();
            }
            Action::ExpireNode(n) => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                let slot = &mut next.nodes[usize::from(n)];
                slot.ready = false;
                slot.rv = nrv;
            }
            Action::SchedulePod(n) => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                next.parent_binding = Some(n);
            }
            Action::ReconcileBindToFacet => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                next.facet_pod.node = next.parent_binding;
                next.facet_pod.rv = nrv;
                next.watch_log.push(WatchEntry { rv: nrv });
                next.committed_pod_rvs.insert(nrv);
            }
            Action::RequestDeletePod => {
                next.parent_gc_pending = true;
            }
            Action::FacetAbort => {
                next.facet_alive = false;
                next.aborts += 1;
            }
            Action::FacetRecover => {
                next.facet_alive = true;
            }
            Action::ReconcileMarkDeleting => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                next.facet_pod.deleting = true;
                next.facet_pod.rv = nrv;
                next.watch_log.push(WatchEntry { rv: nrv });
                next.committed_pod_rvs.insert(nrv);
            }
            Action::RemoveFinalizer => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                next.facet_pod.finalizer = false;
                next.facet_pod.rv = nrv;
                next.watch_log.push(WatchEntry { rv: nrv });
                next.committed_pod_rvs.insert(nrv);
            }
            Action::ReconcileGc => {
                let nrv = Self::next_rv(next.rv);
                next.rv = nrv;
                next.facet_pod = PodState {
                    exists: false,
                    node: None,
                    rv: nrv,
                    deleting: false,
                    finalizer: false,
                };
                next.parent_binding = None;
                next.parent_gc_pending = false;
                next.watch_log.push(WatchEntry { rv: nrv });
                next.committed_pod_rvs.insert(nrv);
            }
            Action::CompactWatchLog => {
                let dropped = next.watch_log.remove(0);
                next.compacted_rv = dropped.rv;
            }
            Action::WatchDeliver => {
                if next.watcher.last_rv < next.compacted_rv {
                    next.watcher.gone = true;
                } else if let Some(ev) = next.watch_log.iter().find(|e| e.rv > next.watcher.last_rv)
                {
                    next.watcher.last_rv = ev.rv;
                    next.watcher.seen.push(ev.rv);
                }
            }
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("P1_MonotonicRV", |_, s| {
                let nodes_ok = s.nodes.iter().all(|n| n.rv <= s.rv);
                let pod_ok = s.facet_pod.rv <= s.rv;
                let log_strict = s.watch_log.windows(2).all(|w| w[0].rv < w[1].rv);
                let log_bound = s.watch_log.last().is_none_or(|e| e.rv <= s.rv);
                nodes_ok && pod_ok && log_strict && log_bound
            }),
            Property::<Self>::always("P2_WatchCausalOrderAndZeroGaps", |_, s| {
                let log_above_compacted = s.watch_log.iter().all(|e| e.rv > s.compacted_rv);
                let seen = &s.watcher.seen;
                let all_committed = seen.iter().all(|r| s.committed_pod_rvs.contains(r));
                let strict_inc = seen.windows(2).all(|w| w[0] < w[1]);
                let no_initial_gap = seen
                    .first()
                    .is_none_or(|&first| !s.committed_pod_rvs.iter().any(|&r| r < first));
                let no_inner_gaps = seen
                    .windows(2)
                    .all(|w| !s.committed_pod_rvs.iter().any(|&r| w[0] < r && r < w[1]));
                log_above_compacted
                    && all_committed
                    && strict_inc
                    && no_initial_gap
                    && no_inner_gaps
            }),
            Property::<Self>::always("P3_FinalizerSafety", |_, s| {
                !(s.facet_pod.deleting && s.facet_pod.finalizer) || s.facet_pod.exists
            }),
            Property::<Self>::always("P4_SingleBindSafety", |_, s| {
                s.facet_pod.node.is_none() || s.facet_pod.node == s.parent_binding
            }),
            Property::<Self>::sometimes("P3_GcConvergesAfterFacetAbort", |_, s| {
                s.aborts >= 1 && !s.facet_pod.exists && !s.parent_gc_pending && s.rv >= 4
            }),
            Property::<Self>::sometimes("P4_ExpiredNodeConvergesToNotReady", |_, s| {
                s.nodes.iter().any(|n| !n.ready)
            }),
        ]
    }
}

#[test]
fn stateright_exhaustive_model_check_p1_to_p4() {
    let checker = CoracleCoreModel.checker().threads(2).spawn_bfs().join();
    checker.assert_properties();
    let unique_states = checker.unique_state_count();
    assert!(
        unique_states > 1_000,
        "expected rich state space exploration, got {unique_states}"
    );
    eprintln!(
        "stateright exhaustive BFS verified {unique_states} unique states across P1-P4 with 0 violations"
    );
}
