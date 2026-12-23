# Coracle

**A serverless, formally verified Kubernetes Control Plane built on a pure Rust functional core.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![DCO](https://img.shields.io/badge/DCO-Signed--off--by%20required-informational.svg)](CONTRIBUTING.md#developer-certificate-of-origin-dco)
[![Status: Phase 0](https://img.shields.io/badge/Status-Phase%200%20Architecture%20%26%20Spec-purple.svg)](docs/plans/0001-coracle-mvp-control-plane.md)

Coracle replaces traditional VPS-hosted Kubernetes control planes (OS patching, SSH hardening, etcd quorum operations, and static API server fleets) with a **vendor-neutral, serverless Kubernetes Control Plane** backed by machine-checked formal specifications and bounded model checking. Coracle is designed from day one to align with **CNCF Sandbox** standards (Apache-2.0, DCO, vendor neutrality, open governance).

## Motivation

Running a Kubernetes control plane on self-managed VMs imposes disproportionate security and operational overhead for small-to-medium fleets, edge nodes, and homelab/platform clusters:

- **High operational toil**: Operating etcd clusters, snapshots, Raft quorums, OS upgrades, and control plane TLS rotation.
- **Broad attack surface**: Exposing SSH or control plane infrastructure on long-lived VMs.
- **Unverified edge cases**: Subtle bugs in `resourceVersion` ordering, Watch stream compaction (`410 Gone`), `NodeRestriction` authorization, Lease expiration, and distributed garbage collection.

Coracle addresses these challenges with two core principles:

1. **Pure Rust Functional Core + Dual Adapters**: All Kubernetes API semantics, optimistic concurrency, Watch ordering, authorization, scheduling, and reconciliation live inside a zero-I/O Rust core (`coracle-core`) that compiles cleanly to both `wasm32-unknown-unknown` and native targets.
2. **Continuous Formal Verification**: Critical safety and liveness properties are specified in TLA+ and continuously checked against the Rust implementation using `stateright`, Kani, `proptest`, and real-`kubelet` BDD suites.

## Architecture

![Coracle Architecture](docs/artifact/coracle-architecture.png)

*Editable vector source: [docs/artifact/coracle-architecture.drawio.svg](docs/artifact/coracle-architecture.drawio.svg)*

### Symmetric Facet-Isolated Dual-Adapter Design

Both adapters execute the **exact same compiled `wasm32` binary**, the **same isolation boundaries**, and the **same `FacetSupervisorPort` lifecycle (`get()` / `abort()` / `delete()`)**:

| Layer | Component | Responsibility |
| --- | --- | --- |
| **Functional Core** | `coracle-core` (Pure Rust, Zero I/O) | `ObjectMeta`, strict monotonic `resourceVersion` & CAS (`409`), List/Watch/Bookmark (`410`), fail-closed `NodeRestriction`/RBAC (`403`), Lease liveness, minimal Scheduler, idempotent Finalizer/GC. Compiles to `wasm32-unknown-unknown` and native. |
| **Adapter 1 (Serverless Edge)** | Cloudflare Workers + Durable Objects + Facets | Thin TypeScript shell handling HTTPS/Watch termination, Cloudflare Access/mTLS, WebSocket Hibernation, and Workflows. A **Parent Cluster DO (Supervisor)** manages global `resourceVersion`, `Nodes`, `Leases`, and `Namespaces`, while colocated **Child Facets (`ctx.facets`)** run the `wasm32` core against independent SQLite databases with `get()` / `abort()` (zero-downtime swap preserving SQLite) / `delete()`. |
| **Adapter 2 (Standalone Isolated Runtime)** | Pure Rust Supervisor (`tokio` + `axum`) + `wasmtime` Child Facets + Per-Facet SQLite | Mirrors Adapter 1 with zero cloud lock-in: a native **Parent Supervisor** manages cluster-scoped SQLite (`cluster.sqlite`), while each **Child Facet** (`ns/default`, `ns/kube-system`, controllers) runs the **exact same `wasm32` binary** inside an isolated `wasmtime` Store/Instance (isolated linear memory, CPU fuel cap, zero OS I/O) backed by its own SQLite file (`facets/<name>.sqlite`). Exposes identical `get()` / `abort()` / `delete()` lifecycle operations plus deterministic fault injection for local real-`kubelet` E2E and Kubernetes Conformance. |

## Formal Verification & Quality Gate Stack

Coracle enforces seven core invariants (**P1–P7**) across five complementary verification layers:

| Layer | Tool | Verified Properties |
| --- | --- | --- |
| **Protocol Specification** | TLA+ (`spec/tla/CoracleControlPlane.tla`) | **P1** (`resourceVersion` strict monotonicity & linearizability), **P2** (Watch causal order, no gaps, `410 Gone`), **P3** (Parent DO <-> Child Facet non-atomic crash convergence), **P4** (Lease & single-bind split-brain prevention) |
| **Implementation Model Checking** | `stateright` (Rust) | Exhaustive state-space exploration over `coracle-core` state transitions |
| **Bounded Model Checking** | Kani (Rust) | **P5** (fail-closed `NodeRestriction`/RBAC), **P6** (panic-freedom, no integer overflow, Secret non-leakage) |
| **Property-Based Testing** | `proptest` (Rust) | Randomized CAS races, Watch resume/compaction, and **P7** (dual-adapter behavioral equivalence & zero I/O in core) |
| **Behavior-Driven E2E** | Real `kubelet` BDD (Scenarios 1–6) | Real `kubelet` outbound HTTPS connection, Node registration, Lease heartbeat, Pod scheduling & Running convergence, Finalizer/GC deletion with deterministic facet `abort()` injection, and DO/Facets <-> Standalone Wasmtime parity |

## Roadmap

- **Phase 0 (Current)**: OSS/CNCF foundation, architecture diagrams, thin-map Plan (`0001`), initial ADRs (`0001`, `0002`), and TLA+ protocol specification.
- **Phase 1a**: `coracle-core` & `coracle-wasm` pure Rust workspace (`wasm32` + native), `stateright` models, Kani harnesses, and `proptest` invariants.
- **Phase 1b**: Standalone Isolated Runtime adapter (`coracle-local`: native Parent Supervisor + `wasmtime` Child Facets + `facets/<name>.sqlite` + deterministic `abort()` fault injection) + real `kubelet` single-node E2E (Scenarios 1–5).
- **Phase 1c**: Cloudflare Workers + Durable Objects + Facets adapter (`adapters/cloudflare`) running the exact same `wasm32` binary + `workerd` E2E + Dual-Adapter equivalence (Scenario 6).
- **Phase 2a**: Hardening of the reviewed core, security, Standalone, verification and E2E findings, plus the design decisions for Node incarnations and `Ready` ownership (ADR `0004`) and for vClusters and regional clusters (ADR `0005`).
- **Phase 2b**: Per-Namespace isolation of Child Facet load failures, Pod deletion grace deadlines, Node incarnations, vClusters & regional clusters, and the live edge real-`kubelet` E2E.
- **Phase 2c**: Outbound reverse tunnel for `kubectl logs` / `exec` / `port-forward`, CRDs, Deployment/ReplicaSet controllers, and dogfooding in `lab v2`.

## Documentation

- [Plan 0001: Coracle MVP Control Plane (Japanese)](docs/plans/0001-coracle-mvp-control-plane.md)
- [Plan 0002: Kubernetes Conformance, phased adoption and measured baseline (Japanese)](docs/plans/0002-kubernetes-conformance.md)
- [ADR 0001: Functional Core and Dual Adapters](docs/adr/0001-functional-core-and-dual-adapters.md)
- [ADR 0002: Formal Verification Stack](docs/adr/0002-formal-verification-stack.md)
- [TLA+ Specification: CoracleControlPlane.tla](spec/tla/CoracleControlPlane.tla)
- [Agent & Contributor Engineering Rules](AGENTS.md)

## Community & Governance

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md). All commits require a DCO sign-off (`git commit -s`).
- **Governance**: See [GOVERNANCE.md](GOVERNANCE.md).
- **Code of Conduct**: Coracle follows the [CNCF Community Code of Conduct](CODE_OF_CONDUCT.md).
- **Security**: Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Coracle is licensed under the [Apache License, Version 2.0](LICENSE).
