# ADR 0002: Layered Formal Verification and Quality Gate Stack

- **Status**: Accepted
- **Date**: 2026-12-13
- **Deciders**: `@mok666`
- **Related**: [Plan 0001](../plans/0001-coracle-mvp-control-plane.md), [ADR 0001](0001-functional-core-and-dual-adapters.md), [CoracleControlPlane.tla](../../spec/tla/CoracleControlPlane.tla)

## Context

A Kubernetes control plane is a concurrent, stateful distributed system where subtle edge cases cause severe security or reliability failures:

- Non-monotonic `resourceVersion` or broken CAS races corrupt client caches and informer state.
- Watch stream gaps, out-of-order events, or missing `410 Gone` signals cause `kubelet` and controllers to stall silently.
- Non-atomic failures between the Parent Cluster DO and Child Facets (`ctx.facets`) can strand pods in `Terminating` or orphan namespace resources.
- Lease expiration races can cause node split-brain or double-binding a Pod to two nodes.
- Any flaw in `NodeRestriction` or RBAC turns a compromised worker node into a full cluster takeover.

Conventional unit tests alone cannot exhaustively explore distributed crash interleavings or prove fail-closed properties across all inputs.

## Decision

Coracle adopts a **5-layer Formal Verification and Quality Gate Stack** mapped explicitly to seven system invariants (**P1–P7**) and six real-`kubelet` BDD scenarios (**Scenarios 1–6**):

| Layer | Tool | Scope & Role | Covered Invariants / Scenarios | CI Gate Cadence |
| --- | --- | --- | --- | --- |
| 1. Protocol Model | **TLA+ / TLC** (`spec/tla/`) | Abstract distributed protocol safety & liveness (Parent DO <-> Child Facet crashes, RV linearity, Watch compaction, Lease split-brain) | **P1, P2, P3, P4** | Required on any spec or protocol PR |
| 2. Implementation Model Checking | **`stateright`** (Rust) | Exhaustive state-space exploration directly over `coracle-core` transition functions | **P1, P2, P3, P4** | Required on every core PR |
| 3. Bounded Model Checking | **Kani** (Rust) | Bit-precise symbolic proofs of panic-freedom, overflow-freedom, fail-closed `NodeRestriction`/RBAC, and Secret non-leakage | **P5, P6** | Required on every core PR (fast harnesses) + nightly deep bounds |
| 4. Property-Based Testing | **`proptest`** (Rust) | Randomized operation sequences testing CAS conflict handling, Watch resume/410, and dual-adapter state equivalence | **P1, P2, P7** | Required on every PR |
| 5. Behavior-Driven E2E | **BDD + Real `kubelet`** | End-to-end verification with real `kubelet` over Outbound HTTPS against both Standalone Isolated Runtime (`wasmtime` + per-facet SQLite + deterministic `abort()` fault injection) and Cloudflare DO/Facets (`workerd`/edge) running the same `wasm32` binary | **Scenarios 1–6** | Standalone Wasmtime on every PR; Cloudflare adapter on adapter/release PRs |

### Invariant Ownership Rules

- **TLA+ is the protocol contract, not documentation after the fact**: Before implementing distributed state transitions in Rust (especially Parent DO <-> Child Facet GC and Watch compaction), the protocol must be specified and model-checked in `spec/tla/CoracleControlPlane.tla`.
- **`stateright` bridges TLA+ to Rust**: Every TLA+ action has a corresponding deterministic transition tested in `coracle-verify` using `stateright`, preventing spec-to-code drift.
- **Kani guards security and memory boundaries**: All `NodeRestriction`/RBAC evaluation paths, RV arithmetic, and error/log redaction helpers must have Kani proof harnesses confirming zero panics, zero integer overflows, and fail-closed `403` defaults.
- **No tool replaces another**: TLA+ catches protocol flaws before coding; `stateright` catches concurrency bugs in Rust state machines; Kani catches bit-level panics and auth bypasses; `proptest` stresses serialization and adapter parity; real-`kubelet` BDD catches Kubernetes wire-protocol mismatches.

## Consequences

### Positive

- **Defense-in-depth assurance**: Protocol, implementation, bit-level safety, randomized state parity, and real-`kubelet` wire compatibility are all continuously verified.
- **High confidence in non-atomic DO/Facet boundaries**: Partial failures and `abort()` restarts are proven convergent rather than patched reactively.
- **Strong CNCF differentiation**: Machine-checked invariants provide transparent, auditable evidence of correctness and security for CNCF reviewers and operators.

### Negative / Trade-offs

- **Upfront specification effort**: Adding a new Kubernetes resource lifecycle or cross-facet interaction requires updating TLA+ specs and verification harnesses alongside Rust code.
- **CI runtime budget**: Kani and `stateright` checks require bounded state parameters to keep PR latency fast (mitigated by splitting fast PR bounds from nightly deeper bounds).

## Alternatives Considered

1. **Unit + integration tests only**:
   - *Rejected*: Insufficient to catch rare crash interleavings between Parent DO and Child Facets or prove fail-closed `NodeRestriction` over arbitrary inputs.
2. **TLA+ only (without Rust-level `stateright` and Kani)**:
   - *Rejected*: Leaves a verification gap between the abstract TLA+ specification and the actual Rust implementation.
3. **Full theorem proving (e.g., Coq/Lean extraction)**:
   - *Rejected*: High contributor barrier and slow iteration velocity for a CNCF open-source project targeting real `kubelet` compatibility; the TLA+ + `stateright` + Kani + `proptest` stack delivers strong guarantees directly on idiomatic Rust.
