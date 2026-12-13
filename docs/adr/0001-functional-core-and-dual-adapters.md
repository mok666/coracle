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
   - Side effects cross five narrow abstract port traits (`StateStorePort`, `WatchBusPort`, `AuthnPort`, `ClockPort`, `FacetSupervisorPort`) defined in `coracle-ports`.
   - `coracle-core` enforces `#![forbid(unsafe_code)]`, checked arithmetic, and dual compilation to both `wasm32-unknown-unknown` and native targets (Invariant **P6**, **P7**).

2. **Adapter 1 — Cloudflare Workers + Durable Objects + Facets (`coracle-wasm` + `adapters/cloudflare`)**:
   - A thin TypeScript shell handles only HTTP/Watch termination, Cloudflare Access/mTLS identity extraction, WebSocket Hibernation, Workflows, and invoking the Wasm-compiled Rust core.
   - A **Parent Cluster DO (Supervisor)** owns global monotonic `resourceVersion` sequencing, cluster-scoped resources (`Nodes`, `Leases`, `Namespaces`), scheduling decisions, and GC reconciliation queues.
   - Colocated **Child Facets (`ctx.facets`)** isolate namespace-scoped resources (`Pods`, `ConfigMaps`, `Secrets`, `Events`, `Services`, `ServiceAccounts`) in independent SQLite databases that survive zero-downtime `abort()` restarts.
   - Non-atomic boundaries between Parent DO and Child Facets are reconciled idempotently (Invariant **P3**).

3. **Adapter 2 — Local SQLite Native Server (`coracle-local`)**:
   - A pure Rust server (`tokio` + `axum` + `rusqlite` in WAL mode) executes the exact same `coracle-core` natively with zero Cloudflare dependencies.
   - Serves as the fast local testbed for real-`kubelet` E2E, deterministic fault injection, Kubernetes Conformance suites, and dual-adapter equivalence testing (BDD **Scenario 6**).

## Consequences

### Positive

- **True CNCF vendor neutrality**: Any user or CI pipeline can run a real `kubelet` against Coracle locally with a single native binary and SQLite file, with no cloud account required.
- **High-assurance verification**: Keeping all control plane logic in pure, deterministic Rust enables `stateright`, Kani, and `proptest` directly on production code rather than simplified mocks.
- **Edge operability without logic drift**: The Cloudflare TypeScript shell remains tiny and declarative, preventing business logic divergence between edge and local adapters.
- **Fault isolation & zero-downtime upgrades**: Per-namespace `ctx.facets` limit blast radius and allow safe `abort()` swaps while preserving SQLite storage.

### Negative / Trade-offs

- **Wasm ABI boundary overhead**: Serializing requests and storage effects across the TypeScript-to-Wasm boundary adds minor glue code and marshaling latency compared to native TypeScript.
- **Non-atomic Parent DO <-> Child Facet writes**: Splitting global metadata and namespace data across separate SQLite databases requires explicit idempotent reconciliation and durable intent queues (modeled formally in `spec/tla/CoracleControlPlane.tla`).
- **Dual-adapter CI maintenance**: Every API feature must pass equivalence tests across both adapters (Scenario 6).

## Alternatives Considered

1. **TypeScript-only Cloudflare Workers + DO implementation**:
   - *Rejected*: Violates CNCF vendor neutrality, prevents Kani/`stateright` verification of production code, and slows real-`kubelet` local E2E.
2. **Single monolithic Durable Object (no Child Facets)**:
   - *Rejected*: Concentrates all namespace write contention into one SQLite instance and loses independent per-namespace isolation and `abort()` upgrade granularity.
3. **Etcd-compatible shim over external distributed KV**:
   - *Rejected*: Reintroduces etcd wire complexity and unnecessary network hops instead of leveraging colocated DO/Facet SQLite and direct Kubernetes API semantics.
