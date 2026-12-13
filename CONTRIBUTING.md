# Contributing to Coracle

Thank you for your interest in contributing to **Coracle**! This guide covers our contribution workflow, Developer Certificate of Origin (DCO) requirement, and verification standards.

## Code of Conduct

All contributors and participants must abide by the [CNCF Community Code of Conduct](CODE_OF_CONDUCT.md).

## Developer Certificate of Origin (DCO)

Every commit in this repository **must** include a `Signed-off-by` trailer certifying that you have the right to submit the work under the Apache-2.0 license (see [developercertificate.org](https://developercertificate.org/)).

Add the sign-off automatically with `-s`:

```sh
git commit -s -m "feat(core): enforce strict monotonic resourceVersion"
```

This appends:

```text
Signed-off-by: Your Name <your.email@example.com>
```

Pull requests containing commits without a valid `Signed-off-by` line cannot be merged.

## Development Workflow

Coracle follows a specification-first, verifiable workflow:

1. **Read the design first**: Before proposing changes, read the relevant Plan in `docs/plans/` and Architecture Decision Records in `docs/adr/`.
2. **Open a Draft PR early**: Create a feature branch and open a **Draft Pull Request** on your first commit so progress is visible and traceable on GitHub from the start.
3. **Preserve architectural boundaries**:
   - All Kubernetes control plane semantics belong in the pure Rust functional core (`coracle-core`) with zero OS/network/cloud I/O.
   - Cloud-specific code (Cloudflare Workers, Durable Objects, Facets) stays in thin adapter shells.
   - Any new API behavior must preserve dual-adapter parity between Adapter 1 (Cloudflare DO/Facets) and Adapter 2 (Standalone Isolated Runtime: native Rust Supervisor + `wasmtime` Child Facets + per-facet SQLite).
4. **Add or update formal checks and tests**:
   - Protocol/state-machine changes must update `spec/tla/CoracleControlPlane.tla` and `stateright` models as applicable.
   - Core logic must pass Kani proofs (panic-freedom, overflow checks, fail-closed authz) and `proptest` properties.
   - End-to-end changes must maintain passing BDD Scenarios 1–6.
5. **Mark Ready for Review**: Once deterministic gates pass and documentation is updated, mark the PR ready for maintainer review.

## Architecture Decisions (ADRs)

Significant design decisions (storage layout, protocol semantics, dependency boundaries, verification tooling) must be recorded as an ADR under `docs/adr/NNNN-title.md` before or alongside implementation.

## Architecture Diagrams

When updating `docs/artifact/*.drawio.svg`, always export a matching high-resolution PNG (`--scale 2 --border 16`) and embed the PNG directly in the PR description so reviewers can inspect visual changes cleanly on GitHub.

## Pull Request Checklist

- [ ] Every commit is signed off with `git commit -s` (DCO).
- [ ] Pure Rust core remains free of cloud/OS I/O and compiles for both `wasm32-unknown-unknown` and native targets (once Rust workspace is introduced).
- [ ] Relevant Plans, ADRs, or TLA+ specs are updated alongside behavior changes.
- [ ] All verification gates pass with zero blockers.
