# ADR 0001: Pure Rust Functional Core and Dual-Adapter Architecture

- **Status**: Accepted
- **Date**: 2026-12-13
- **Deciders**: `@mok666`
- **Related**: [Plan 0001](../plans/0001-coracle-mvp-control-plane.md), [ADR 0002](0002-formal-verification-stack.md)

## Context

Coracle aims to replace VPS-hosted Kubernetes control planes (which require OS patching, SSH hardening, and etcd cluster maintenance) with a serverless, formally verified Kubernetes Control Plane suitable for **CNCF Sandbox** adoption.

Two competing pressures shape the architecture:

1. **Production serverless edge target**: Cloudflare Workers + Durable Objects (DO) + colocated Child Facets (`ctx.facets`) provide globally routable HTTPS termination, per-DO/per-Facet SQLite persistence, WebSocket Hibernation, Cloudflare Access/mTLS, and zero-downtime replacement of child facets via `abort()` without data loss.
2. **CNCF vendor neutrality, fast local E2E, and formal verification**: A Kubernetes control plane written directly against proprietary Cloudflare TypeScript APIs would lock the project into a single cloud vendor, complicate Kubernetes Conformance testing, and make bounded model checking (`stateright`, Kani) impractical.

## Decision

We adopt a **Hexagonal Functional Core + Dual-Adapter** architecture:

1. **Pure Rust Functional Core (`coracle-core`)**:
   - All Kubernetes control plane semantics—`ObjectMeta` validation, strict monotonic `resourceVersion` assignment, CAS optimistic locking (`409 Conflict`), List/Watch/Bookmark streaming and compaction (`410 Gone`), fail-closed `NodeRestriction`/RBAC (`403 Forbidden`), `Lease` TTL tracking, minimal Pod scheduling, and idempotent `Finalizer`/GC reconciliation—are implemented in pure Rust with **zero OS, network, clock, or cloud I/O**.
   - Side effects cross five narrow abstract port traits (`StateStorePort`, `WatchBusPort`, `AuthnPort`, `ClockPort`, `FacetSupervisorPort`) defined in `coracle-ports`. `FacetSupervisorPort` standardizes the exact child-facet lifecycle (`get()`, `abort()`, `delete()`) across both adapters.
   - `coracle-core` enforces `#![forbid(unsafe_code)]`, checked arithmetic, and dual compilation to both `wasm32-unknown-unknown` and native targets (Invariant **P6**, **P7**).

2. **Adapter 1 — Cloudflare Workers + Durable Objects + Facets (`coracle-wasm` + `adapters/cloudflare`)**:
   - A thin TypeScript shell handles only HTTP/Watch termination, Cloudflare Access/mTLS identity extraction, WebSocket Hibernation, Workflows, and invoking the Wasm-compiled Rust core.
   - A **Parent Cluster DO (Supervisor)** owns global monotonic `resourceVersion` sequencing, cluster-scoped resources (`Nodes`, `Leases`, `Namespaces`), scheduling decisions, and GC reconciliation queues.
   - Colocated **Child Facets (`ctx.facets`)** isolate namespace-scoped resources (`Pods`, `ConfigMaps`, `Secrets`, `Events`, `Services`, `ServiceAccounts`) in independent SQLite databases that survive zero-downtime `abort()` restarts (`get()` / `abort()` / `delete()`).
   - Non-atomic boundaries between Parent DO and Child Facets are reconciled idempotently (Invariant **P3**).

3. **Adapter 2 — Standalone Isolated Runtime (`coracle-local`: Native Rust Supervisor + `wasmtime` Child Facets + Per-Facet SQLite)**:
   - Mirrors Adapter 1's exact Supervisor + Isolated Child Facet topology without a single shared SQLite database or Cloudflare dependency:
     - **Parent Supervisor (Pure Rust native, `tokio` + `axum`)** owns cluster-scoped SQLite (`cluster.sqlite`: `Nodes`, `Leases`, `Namespaces`, global monotonic `resourceVersion`), scheduling, and GC reconciliation.
     - **Isolated Child Facets (`ns/default`, `ns/kube-system`, controllers, etc.)** run the **exact same `wasm32` binary** (`coracle-wasm`) inside per-facet **`wasmtime` sandboxes** (dedicated Wasmtime `Store`/`Instance` per facet: strict linear memory isolation, CPU fuel caps, and zero OS I/O capability) backed by independent per-facet SQLite files (`facets/<name>.sqlite`).
     - Implements the identical `FacetSupervisorPort` lifecycle (`get()`, `abort()` replacing the Wasm instance while preserving its SQLite file, `delete()`) plus deterministic fault injection (terminating any child facet at arbitrary protocol boundaries to verify **P3** convergence).
   - Proves that both adapters execute the **exact same Wasm binary, identical isolation boundary, and identical `FacetSupervisorPort` contract**, delivering fast local real-`kubelet` E2E, Kubernetes Conformance, and rigorous CNCF vendor neutrality (BDD **Scenario 6**).

## Consequences

### Positive

- **True CNCF vendor neutrality with symmetric isolation**: Any user or CI pipeline can run a real `kubelet` locally against Coracle's Standalone Isolated Runtime using the **exact same `wasm32` binary, per-facet isolation model (`wasmtime` + `facets/<name>.sqlite`), and `FacetSupervisorPort` (`get()`/`abort()`/`delete()`)** as Cloudflare DO/Facets, with zero cloud account required.
- **High-assurance verification & deterministic fault injection**: Keeping all control plane logic in pure Rust enables `stateright`, Kani, and `proptest` directly on production code, while `wasmtime` fuel limits and deterministic `abort()` fault injection let local CI prove **P3** crash convergence before edge deployment.
- **Edge operability without logic drift**: Both adapters execute the same compiled `wasm32` child-facet artifact and the same `FacetSupervisorPort` contract, eliminating drift between edge and standalone behavior.
- **Fault isolation & zero-downtime upgrades**: Per-namespace `ctx.facets` (Adapter 1) and per-facet `wasmtime` sandboxes + SQLite files (Adapter 2) limit blast radius and allow safe `abort()` swaps while preserving SQLite storage.

### Negative / Trade-offs

- **Wasm ABI boundary overhead**: Serializing requests and storage effects across the Wasm host/guest boundary (`workerd` and `wasmtime`) adds minor glue code and marshaling latency compared to direct in-process Rust calls.
- **Non-atomic Parent Supervisor <-> Child Facet writes**: Splitting global metadata and namespace data across separate SQLite databases requires explicit idempotent reconciliation and durable intent queues (modeled formally in `spec/tla/CoracleControlPlane.tla`).
- **Dual-adapter CI maintenance**: Every API feature must pass equivalence tests across both symmetric adapters (Scenario 6).

## Alternatives Considered

1. **TypeScript-only Cloudflare Workers + DO implementation**:
   - *Rejected*: Violates CNCF vendor neutrality, prevents Kani/`stateright` verification of production code, and slows real-`kubelet` local E2E.
2. **Single-process shared SQLite for Adapter 2 (without Wasmtime facet isolation)**:
   - *Rejected*: Hides non-atomic Parent <-> Child Facet failure modes, fails to test the actual `wasm32` binary locally, and weakens parity between Adapter 2 and Cloudflare `ctx.facets`.
3. **Single monolithic Durable Object (no Child Facets)**:
   - *Rejected*: Concentrates all namespace write contention into one SQLite instance and loses independent per-namespace isolation and `abort()` upgrade granularity.
4. **Etcd-compatible shim over external distributed KV**:
   - *Rejected*: Reintroduces etcd wire complexity and unnecessary network hops instead of leveraging colocated DO/Facet SQLite and direct Kubernetes API semantics.
