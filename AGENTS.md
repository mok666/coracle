# AGENTS.md — Coracle Engineering & Verification Rules

This file defines mandatory rules for AI coding agents and human contributors working on `mok666/coracle`.

## 1. Repository Mission & Non-Negotiable Architecture

Coracle is a **serverless, formally verified Kubernetes Control Plane** targeting **CNCF Sandbox** adoption (Apache-2.0, DCO required).

- **Pure Rust Functional Core (`coracle-core`)**:
  - Contains all Kubernetes API semantics (`ObjectMeta`, monotonic `resourceVersion`, CAS `409 Conflict`, List/Watch/Bookmark/`410 Gone`, fail-closed `NodeRestriction`/RBAC, `Lease`, minimal Scheduler, idempotent `Finalizer`/GC).
  - **Zero I/O**: Must NOT depend on Cloudflare SDKs, Tokio runtime, OS filesystem, system clock, or network crates. All side effects cross hexagonal port traits (`StateStorePort`, `WatchBusPort`, `AuthnPort`, `ClockPort`, `FacetSupervisorPort`).
  - **Dual compilation**: Must compile cleanly for both `wasm32-unknown-unknown` and native targets.
  - **Safety**: `#![forbid(unsafe_code)]`, checked arithmetic (no silent integer overflow), panic-free on untrusted input, and zero Secret value leakage in logs, errors, or Watch bookmarks.
- **Symmetric Dual-Adapter Parity (CNCF Vendor Neutrality)**:
  - **Adapter 1 (Cloudflare Workers + Durable Objects + Facets)**: Thin TypeScript shell + Wasm-compiled `coracle-core`. Parent Cluster DO (Supervisor) coordinates global state (`Nodes`, `Leases`, `Namespaces`, global RV); colocated Child Facets (`ctx.facets`) hold namespace-scoped SQLite stores managed via `get()` / `abort()` (zero-downtime replacement preserving SQLite) / `delete()`.
  - **Adapter 2 (Standalone Isolated Runtime — Native Rust + `wasmtime` + Per-Facet SQLite)**: Mirrors Adapter 1 symmetrically—a native Rust Parent Supervisor (`tokio` + `axum`) manages cluster-scoped SQLite (`cluster.sqlite`), while each Child Facet (`ns/*`, controllers) runs the **exact same `wasm32` binary** inside an isolated `wasmtime` Store/Instance (isolated linear memory, CPU fuel cap, zero OS I/O) backed by an independent SQLite file (`facets/<name>.sqlite`), exposing the identical `FacetSupervisorPort` (`get()` / `abort()` / `delete()`) plus deterministic fault injection.
  - Never implement Kubernetes domain logic only inside the TypeScript shell or only inside one adapter, and never collapse Adapter 2 back into a single shared SQLite database.

## 2. Mandatory Workflow

1. **Read Design Docs First**: Always read `docs/plans/0001-coracle-mvp-control-plane.md` and relevant `docs/adr/` files before proposing or implementing changes.
2. **Draft PR First**: On the first commit of any feature branch, open a Draft PR immediately and accumulate commits there. Update the PR progress checklist as work advances.
3. **DCO Required on Every Commit**: Always commit with `git commit -s` (`Signed-off-by: Name <email>`).
4. **BDD & Invariants First**: Define or update BDD scenarios (Scenarios 1–6) and invariants (P1–P7) before writing implementation code.
5. **No Unapproved Merge**: Do not merge to `main` without explicit owner approval and green deterministic gates.

## 3. Formal Verification & Quality Gates

Every change to core protocol or state transitions must keep the 5-layer stack coherent:

1. **TLA+ (`spec/tla/CoracleControlPlane.tla`)**: Protocol-level invariants **P1** (monotonic RV), **P2** (Watch causal order & `410 Gone`), **P3** (Parent DO <-> Child Facet non-atomic GC convergence), **P4** (Lease & single-bind split-brain prevention).
2. **`stateright` (Rust)**: Exhaustive model checking of `coracle-core` transitions.
3. **Kani (Rust)**: Bounded model checking for **P5** (fail-closed `NodeRestriction`/RBAC) and **P6** (panic-freedom, overflow-freedom, Secret non-leakage).
4. **`proptest` (Rust)**: Randomized property-based testing of CAS, Watch resume, and **P7** (dual-adapter equivalence).
5. **BDD E2E (Scenarios 1–6)**: Real `kubelet` outbound HTTPS lifecycle and DO/Facets <-> Standalone Wasmtime (`wasmtime` + per-facet SQLite) parity.

## 4. Documentation, PR Language & Diagram Conventions

- **PR / Comment / Design Doc / Report Language (Owner Rule)**: All Pull Request titles, PR descriptions, PR review comments, design documents (`docs/plans/` and `docs/adr/`), and coordinator completion reports for `mok666/coracle` MUST be written in **Japanese**.
- **Japanese Design Docs (`docs/plans/`)**: Follow structured technical writing (clear h1 document type, 1–2 sentence purpose right under h1, `[toc]`, YAML frontmatter, visual/table balance, natural readable Japanese).
- **ADRs (`docs/adr/`)**: Record architectural trade-offs and rejected alternatives concisely in Japanese (existing Phase 0 English ADRs remain valid; all new ADRs and updates use Japanese).
- **Diagrams (`docs/artifact/`)**: Author draw.io embedded SVGs (`*.drawio.svg`, valid XML/mxfile, no embedded rasters) AND always export a high-resolution PNG (`--scale 2 --border 16`) for GitHub PR and README rendering. Visually inspect exported PNGs for clipping or overlap before committing.
