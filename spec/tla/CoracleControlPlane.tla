---------------------------- MODULE CoracleControlPlane ----------------------------
(***************************************************************************)
(* Formal protocol specification for Coracle Phase 1 MVP Control Plane.    *)
(*                                                                         *)
(* Models and verifies the four protocol-level invariants defined in       *)
(* docs/plans/0001-coracle-mvp-control-plane.md and ADR 0002:              *)
(*   - P1: Strict monotonic resourceVersion (RV) & CAS optimistic locking  *)
(*   - P2: Watch causal order, zero silent gaps, and 410 Gone compaction   *)
(*   - P3: Parent Cluster DO <-> Child Facet non-atomic Finalizer/GC       *)
(*         safety and eventual convergence across abort() restarts         *)
(*   - P4: Node Lease expiration -> NotReady & single-bind split-brain     *)
(*         prevention                                                      *)
(***************************************************************************)

EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    Nodes,          \* Set of worker nodes (e.g., {n1, n2})
    Pods,           \* Set of pod identities (e.g., {p1})
    Watchers,       \* Set of watch clients (e.g., {w1})
    MaxUserOps,     \* Bound on client-initiated ops (keeps state space finite without starving GC)
    MaxAborts,      \* Bound on Child Facet abort() restarts
    MaxTime,        \* Bound on logical clock ticks
    LeaseTTL,       \* Lease duration in logical ticks
    NONE            \* Sentinel model value representing "no node bound"

VARIABLES
    rv,                 \* Global monotonic cluster resourceVersion (owned by Parent Cluster DO)
    clock,              \* Deterministic logical clock (ClockPort)
    userOps,            \* Count of client-initiated mutations (for finite model checking)
    aborts,             \* Count of Child Facet abort() crashes
    nodes,              \* Parent Cluster DO: [Nodes -> [status, leaseExpiry, rv]]
    parentBindings,     \* Parent Cluster DO: authoritative Pod -> Node \cup {NONE} mapping
    parentGcQueue,      \* Parent Cluster DO: durable set of Pods with pending delete/GC intent
    facetAlive,         \* Child Facet (ctx.facets) liveness flag (FALSE during abort() restart)
    facetPods,          \* Child Facet SQLite: [Pods -> [exists, node, rv, deleting, finalizer]]
    podWatchLog,        \* Retained Pod watch event buffer: Seq([rv, kind, pod])
    compactedRv,        \* Highest RV compacted out of podWatchLog (resume < compactedRv => 410 Gone)
    committedPodRvs,    \* Ghost history set of all committed Pod watch RVs (for P2 gap-freedom proof)
    watchers            \* [Watchers -> [state \in {"Active", "Gone"}, lastRv, seen]]

vars == <<
    rv, clock, userOps, aborts, nodes, parentBindings, parentGcQueue,
    facetAlive, facetPods, podWatchLog, compactedRv, committedPodRvs, watchers
>>

NodeStatuses == {"Ready", "NotReady"}
WatchStates  == {"Active", "Gone"}
EventKinds   == {"ADDED", "MODIFIED", "DELETED"}

\* Helper: append a Pod watch event at newRv
AppendWatchEvent(newRv, kind, p) ==
    /\ podWatchLog' = Append(podWatchLog, [rv |-> newRv, kind |-> kind, pod |-> p])
    /\ committedPodRvs' = committedPodRvs \cup {newRv}

\* Helper: smallest index in podWatchLog with event.rv > lastRv
HasNextEvent(lastRv) ==
    \E i \in 1..Len(podWatchLog) : podWatchLog[i].rv > lastRv

NextEventIndex(lastRv) ==
    CHOOSE i \in 1..Len(podWatchLog) :
        /\ podWatchLog[i].rv > lastRv
        /\ \A j \in 1..(i - 1) : podWatchLog[j].rv <= lastRv

----------------------------------------------------------------------------
(* Initial State *)
----------------------------------------------------------------------------

Init ==
    /\ rv = 0
    /\ clock = 0
    /\ userOps = 0
    /\ aborts = 0
    /\ nodes = [n \in Nodes |-> [status |-> "Ready", leaseExpiry |-> LeaseTTL, rv |-> 0]]
    /\ parentBindings = [p \in Pods |-> NONE]
    /\ parentGcQueue = {}
    /\ facetAlive = TRUE
    /\ facetPods = [p \in Pods |-> [
           exists    |-> FALSE,
           node      |-> NONE,
           rv        |-> 0,
           deleting  |-> FALSE,
           finalizer |-> FALSE
       ]]
    /\ podWatchLog = <<>>
    /\ compactedRv = 0
    /\ committedPodRvs = {}
    /\ watchers = [w \in Watchers |-> [state |-> "Active", lastRv |-> 0, seen |-> <<>>]]

----------------------------------------------------------------------------
(* Type Invariant *)
----------------------------------------------------------------------------

TypeOK ==
    /\ rv \in Nat
    /\ clock \in 0..MaxTime
    /\ userOps \in 0..MaxUserOps
    /\ aborts \in 0..MaxAborts
    /\ \A n \in Nodes :
           /\ nodes[n].status \in NodeStatuses
           /\ nodes[n].leaseExpiry \in 0..(MaxTime + LeaseTTL)
           /\ nodes[n].rv \in 0..rv
    /\ \A p \in Pods : parentBindings[p] \in Nodes \cup {NONE}
    /\ parentGcQueue \subseteq Pods
    /\ facetAlive \in BOOLEAN
    /\ \A p \in Pods :
           /\ facetPods[p].exists \in BOOLEAN
           /\ facetPods[p].node \in Nodes \cup {NONE}
           /\ facetPods[p].rv \in 0..rv
           /\ facetPods[p].deleting \in BOOLEAN
           /\ facetPods[p].finalizer \in BOOLEAN
    /\ \A i \in 1..Len(podWatchLog) :
           /\ podWatchLog[i].rv \in 1..rv
           /\ podWatchLog[i].kind \in EventKinds
           /\ podWatchLog[i].pod \in Pods
    /\ compactedRv \in 0..rv
    /\ committedPodRvs \subseteq 1..rv
    /\ \A w \in Watchers :
           /\ watchers[w].state \in WatchStates
           /\ watchers[w].lastRv \in 0..rv
           /\ \A i \in 1..Len(watchers[w].seen) : watchers[w].seen[i] \in 1..rv

----------------------------------------------------------------------------
(* Actions: Pod CRUD & CAS Optimistic Locking (P1) *)
----------------------------------------------------------------------------

\* Create a new Pod in the Child Facet with a Finalizer and fresh global RV
CreatePod(p) ==
    /\ userOps < MaxUserOps
    /\ facetAlive
    /\ ~facetPods[p].exists
    /\ p \notin parentGcQueue
    /\ parentBindings[p] = NONE
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ userOps' = userOps + 1
          /\ facetPods' = [facetPods EXCEPT ![p] = [
                 exists    |-> TRUE,
                 node      |-> NONE,
                 rv        |-> newRv,
                 deleting  |-> FALSE,
                 finalizer |-> TRUE
             ]]
          /\ AppendWatchEvent(newRv, "ADDED", p)
          /\ UNCHANGED <<clock, aborts, nodes, parentBindings, parentGcQueue,
                         facetAlive, compactedRv, watchers>>

\* CAS Update (P1): succeeds iff expectedRv matches current facetPods[p].rv.
\* Stale CAS attempts (expectedRv # facetPods[p].rv) return 409 Conflict (no-op).
UpdatePodCAS(p, expectedRv) ==
    /\ userOps < MaxUserOps
    /\ facetAlive
    /\ facetPods[p].exists
    /\ ~facetPods[p].deleting
    /\ IF expectedRv = facetPods[p].rv
       THEN LET newRv == rv + 1
            IN /\ rv' = newRv
               /\ userOps' = userOps + 1
               /\ facetPods' = [facetPods EXCEPT ![p].rv = newRv]
               /\ AppendWatchEvent(newRv, "MODIFIED", p)
               /\ UNCHANGED <<clock, aborts, nodes, parentBindings, parentGcQueue,
                              facetAlive, compactedRv, watchers>>
       ELSE /\ userOps' = userOps + 1
            /\ UNCHANGED <<rv, clock, aborts, nodes, parentBindings, parentGcQueue,
                           facetAlive, facetPods, podWatchLog, compactedRv,
                           committedPodRvs, watchers>>

----------------------------------------------------------------------------
(* Actions: Lease Liveness & Minimal Scheduler (P4) *)
----------------------------------------------------------------------------

\* Advance logical clock up to MaxTime
Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<rv, userOps, aborts, nodes, parentBindings, parentGcQueue,
                   facetAlive, facetPods, podWatchLog, compactedRv,
                   committedPodRvs, watchers>>

\* Worker kubelet renews its Lease before expiry (or recovers from NotReady)
RenewLease(n) ==
    /\ userOps < MaxUserOps
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ userOps' = userOps + 1
          /\ nodes' = [nodes EXCEPT ![n] = [
                 status      |-> "Ready",
                 leaseExpiry |-> clock + LeaseTTL,
                 rv          |-> newRv
             ]]
          /\ UNCHANGED <<clock, aborts, parentBindings, parentGcQueue,
                         facetAlive, facetPods, podWatchLog, compactedRv,
                         committedPodRvs, watchers>>

\* Control plane marks Node NotReady once its Lease TTL has expired
ExpireNode(n) ==
    /\ clock > nodes[n].leaseExpiry
    /\ nodes[n].status = "Ready"
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ nodes' = [nodes EXCEPT ![n].status = "NotReady", ![n].rv = newRv]
          /\ UNCHANGED <<clock, userOps, aborts, parentBindings, parentGcQueue,
                         facetAlive, facetPods, podWatchLog, compactedRv,
                         committedPodRvs, watchers>>

\* Minimal Scheduler (Parent Cluster DO): single-bind an unbound, non-deleting Pod
\* to a Ready node whose Lease is strictly valid (prevents split-brain scheduling)
SchedulePod(p, n) ==
    /\ facetPods[p].exists
    /\ ~facetPods[p].deleting
    /\ p \notin parentGcQueue
    /\ parentBindings[p] = NONE
    /\ facetPods[p].node = NONE
    /\ nodes[n].status = "Ready"
    /\ clock <= nodes[n].leaseExpiry
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ parentBindings' = [parentBindings EXCEPT ![p] = n]
          /\ UNCHANGED <<clock, userOps, aborts, nodes, parentGcQueue,
                         facetAlive, facetPods, podWatchLog, compactedRv,
                         committedPodRvs, watchers>>

\* Idempotent Parent DO -> Child Facet sync of spec.nodeName
ReconcileBindToFacet(p) ==
    /\ facetAlive
    /\ facetPods[p].exists
    /\ ~facetPods[p].deleting
    /\ p \notin parentGcQueue
    /\ parentBindings[p] # NONE
    /\ facetPods[p].node = NONE
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ facetPods' = [facetPods EXCEPT ![p].node = parentBindings[p],
                                             ![p].rv   = newRv]
          /\ AppendWatchEvent(newRv, "MODIFIED", p)
          /\ UNCHANGED <<clock, userOps, aborts, nodes, parentBindings, parentGcQueue,
                         facetAlive, compactedRv, watchers>>

----------------------------------------------------------------------------
(* Actions: Non-Atomic Parent DO <-> Child Facet Delete, abort(), GC (P3) *)
----------------------------------------------------------------------------

\* Client requests Pod deletion: Parent DO durably records GC intent first
\* (works even if Child Facet is currently restarting via abort())
RequestDeletePod(p) ==
    /\ facetPods[p].exists
    /\ p \notin parentGcQueue
    /\ parentGcQueue' = parentGcQueue \cup {p}
    /\ UNCHANGED <<rv, clock, userOps, aborts, nodes, parentBindings,
                   facetAlive, facetPods, podWatchLog, compactedRv,
                   committedPodRvs, watchers>>

\* Child Facet undergoes zero-downtime abort() swap:
\* volatile execution stops, independent SQLite (facetPods) is preserved intact
FacetAbort ==
    /\ aborts < MaxAborts
    /\ facetAlive
    /\ facetAlive' = FALSE
    /\ aborts' = aborts + 1
    /\ UNCHANGED <<rv, clock, userOps, nodes, parentBindings, parentGcQueue,
                   facetPods, podWatchLog, compactedRv, committedPodRvs, watchers>>

\* Child Facet restarts and resumes serving from preserved SQLite
FacetRecover ==
    /\ ~facetAlive
    /\ facetAlive' = TRUE
    /\ UNCHANGED <<rv, clock, userOps, aborts, nodes, parentBindings, parentGcQueue,
                   facetPods, podWatchLog, compactedRv, committedPodRvs, watchers>>

\* Idempotent Parent DO -> Child Facet RPC: set DeletionTimestamp (deleting = TRUE)
ReconcileMarkDeleting(p) ==
    /\ facetAlive
    /\ p \in parentGcQueue
    /\ facetPods[p].exists
    /\ ~facetPods[p].deleting
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ facetPods' = [facetPods EXCEPT ![p].deleting = TRUE,
                                             ![p].rv       = newRv]
          /\ AppendWatchEvent(newRv, "MODIFIED", p)
          /\ UNCHANGED <<clock, userOps, aborts, nodes, parentBindings, parentGcQueue,
                         facetAlive, compactedRv, watchers>>

\* kubelet / controller completes cleanup and removes Finalizer
RemoveFinalizer(p) ==
    /\ facetAlive
    /\ facetPods[p].exists
    /\ facetPods[p].deleting
    /\ facetPods[p].finalizer
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ facetPods' = [facetPods EXCEPT ![p].finalizer = FALSE,
                                             ![p].rv        = newRv]
          /\ AppendWatchEvent(newRv, "MODIFIED", p)
          /\ UNCHANGED <<clock, userOps, aborts, nodes, parentBindings, parentGcQueue,
                         facetAlive, compactedRv, watchers>>

\* Idempotent GC completion once Finalizer is removed:
\* deletes Pod from Child Facet SQLite, emits DELETED watch event, clears Parent state
ReconcileGC(p) ==
    /\ facetAlive
    /\ p \in parentGcQueue
    /\ facetPods[p].exists
    /\ facetPods[p].deleting
    /\ ~facetPods[p].finalizer
    /\ LET newRv == rv + 1
       IN /\ rv' = newRv
          /\ facetPods' = [facetPods EXCEPT ![p] = [
                 exists    |-> FALSE,
                 node      |-> NONE,
                 rv        |-> newRv,
                 deleting  |-> FALSE,
                 finalizer |-> FALSE
             ]]
          /\ parentBindings' = [parentBindings EXCEPT ![p] = NONE]
          /\ parentGcQueue' = parentGcQueue \ {p}
          /\ AppendWatchEvent(newRv, "DELETED", p)
          /\ UNCHANGED <<clock, userOps, aborts, nodes, facetAlive,
                         compactedRv, watchers>>

----------------------------------------------------------------------------
(* Actions: Watch Delivery & History Compaction (P2) *)
----------------------------------------------------------------------------

\* Compact the oldest event from podWatchLog and advance compactedRv
CompactWatchLog ==
    /\ Len(podWatchLog) > 0
    /\ compactedRv' = podWatchLog[1].rv
    /\ podWatchLog' = Tail(podWatchLog)
    /\ UNCHANGED <<rv, clock, userOps, aborts, nodes, parentBindings, parentGcQueue,
                   facetAlive, facetPods, committedPodRvs, watchers>>

\* Deliver next causal watch event to an Active watcher, or fail closed with 410 Gone
\* if the watcher's bookmark predates the compaction horizon
WatchDeliver(w) ==
    /\ watchers[w].state = "Active"
    /\ IF watchers[w].lastRv < compactedRv
       THEN /\ watchers' = [watchers EXCEPT ![w].state = "Gone"]
            /\ UNCHANGED <<rv, clock, userOps, aborts, nodes, parentBindings,
                           parentGcQueue, facetAlive, facetPods, podWatchLog,
                           compactedRv, committedPodRvs>>
       ELSE /\ HasNextEvent(watchers[w].lastRv)
            /\ LET idx == NextEventIndex(watchers[w].lastRv)
                   ev  == podWatchLog[idx]
               IN /\ watchers' = [watchers EXCEPT
                         ![w].lastRv = ev.rv,
                         ![w].seen   = Append(watchers[w].seen, ev.rv)
                     ]
                  /\ UNCHANGED <<rv, clock, userOps, aborts, nodes, parentBindings,
                                 parentGcQueue, facetAlive, facetPods, podWatchLog,
                                 compactedRv, committedPodRvs>>

----------------------------------------------------------------------------
(* Next-State Relation & Specification *)
----------------------------------------------------------------------------

Next ==
    \/ \E p \in Pods : CreatePod(p)
    \/ \E p \in Pods, expectedRv \in 0..rv : UpdatePodCAS(p, expectedRv)
    \/ Tick
    \/ \E n \in Nodes : RenewLease(n)
    \/ \E n \in Nodes : ExpireNode(n)
    \/ \E p \in Pods, n \in Nodes : SchedulePod(p, n)
    \/ \E p \in Pods : ReconcileBindToFacet(p)
    \/ \E p \in Pods : RequestDeletePod(p)
    \/ FacetAbort
    \/ FacetRecover
    \/ \E p \in Pods : ReconcileMarkDeleting(p)
    \/ \E p \in Pods : RemoveFinalizer(p)
    \/ \E p \in Pods : ReconcileGC(p)
    \/ CompactWatchLog
    \/ \E w \in Watchers : WatchDeliver(w)

Fairness ==
    /\ WF_vars(FacetRecover)
    /\ \A p \in Pods : WF_vars(ReconcileMarkDeleting(p))
    /\ \A p \in Pods : WF_vars(RemoveFinalizer(p))
    /\ \A p \in Pods : WF_vars(ReconcileGC(p))
    /\ \A n \in Nodes : WF_vars(ExpireNode(n))

Spec == Init /\ [][Next]_vars /\ Fairness

----------------------------------------------------------------------------
(* Safety Invariants (P1, P2, P3, P4) *)
----------------------------------------------------------------------------

\* P1: Global RV strictly bounds all stored object RVs and watch log is strictly monotonic
P1_MonotonicRV ==
    /\ \A n \in Nodes : nodes[n].rv <= rv
    /\ \A p \in Pods : facetPods[p].rv <= rv
    /\ \A i \in 1..(Len(podWatchLog) - 1) : podWatchLog[i].rv < podWatchLog[i + 1].rv
    /\ (Len(podWatchLog) > 0) => (podWatchLog[Len(podWatchLog)].rv <= rv)

\* P2: Watch stream is strictly causal with zero silent gaps (compaction forces 410 Gone)
P2_WatchOrderAndNoGaps ==
    /\ \A i \in 1..Len(podWatchLog) : podWatchLog[i].rv > compactedRv
    /\ \A w \in Watchers :
           LET s == watchers[w].seen
           IN /\ \A i \in 1..Len(s) : s[i] \in committedPodRvs
              /\ \A i \in 1..(Len(s) - 1) : s[i] < s[i + 1]
              /\ (Len(s) > 0) => ~(\E r \in committedPodRvs : r < s[1])
              /\ \A i \in 1..(Len(s) - 1) :
                     ~(\E r \in committedPodRvs : s[i] < r /\ r < s[i + 1])

\* P3 (Safety): A Pod with an active Finalizer is never garbage-collected prematurely
P3_FinalizerSafety ==
    \A p \in Pods :
        (facetPods[p].deleting /\ facetPods[p].finalizer) => facetPods[p].exists

\* P4 (Safety): Parent Cluster DO and Child Facet never disagree on two distinct Nodes
\* (no dual-binding / split-brain assignment)
P4_SingleBindSafety ==
    \A p \in Pods :
        (facetPods[p].node # NONE) => (facetPods[p].node = parentBindings[p])

----------------------------------------------------------------------------
(* Liveness Properties (P3, P4) *)
----------------------------------------------------------------------------

\* P3 (Liveness): Every Pod deletion intent eventually converges to GC completion
\* despite non-atomic Parent DO <-> Child Facet boundaries and abort() restarts
P3_EventualGCConvergence ==
    \A p \in Pods :
        (p \in parentGcQueue) ~> (~facetPods[p].exists /\ p \notin parentGcQueue /\ parentBindings[p] = NONE)

\* P4 (Liveness): Any Node whose Lease expires eventually converges to NotReady
\* unless its Lease is renewed
P4_ExpiredLeaseConvergesToNotReady ==
    \A n \in Nodes :
        (clock > nodes[n].leaseExpiry) ~> (nodes[n].status = "NotReady" \/ clock <= nodes[n].leaseExpiry)

============================================================================
