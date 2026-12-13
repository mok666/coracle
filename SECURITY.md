# Security Policy

Security is a foundational design goal of **Coracle**. Replacing VPS-managed Kubernetes control planes only succeeds if our serverless control plane enforces strict fail-closed boundaries and minimizes the attack surface of both the control plane and worker nodes.

## Supported Versions

Coracle is currently in **Phase 0 (Architecture & Formal Specification)** prior to its first stable release. Security fixes apply to the `main` branch.

| Version | Supported |
| --- | --- |
| `main` (pre-1.0) | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues, pull requests, or discussions.**

Instead, report vulnerabilities privately through **GitHub Security Advisories** ("Report a vulnerability" under the repository's **Security** tab at `https://github.com/mok666/coracle/security/advisories/new`).

Please include:

- Affected component or specification (e.g., `coracle-core`, Cloudflare adapter, Standalone Wasmtime adapter, TLA+ spec)
- Reproduction steps, proof-of-concept, or violated invariant (e.g., P5 `NodeRestriction` bypass, P6 Secret leakage)
- Potential impact and any suggested mitigation

### Response Timeline

- **Acknowledgment**: Within 72 hours of receiving the report.
- **Triage & Assessment**: Within 7 days, including severity assessment and affected versions.
- **Fix & Coordinated Disclosure**: Patches are developed privately, accompanied by regression tests (including Kani/`stateright` harnesses where applicable), and disclosed once users can safely upgrade.

## Security Design Invariants

Coracle enforces the following baseline security invariants (detailed in [Plan 0001](docs/plans/0001-coracle-mvp-control-plane.md)):

- **Outbound-Only Worker Connectivity (Phase 1)**: Real `kubelet` nodes initiate outbound HTTPS connections to the control plane; no inbound SSH or kubelet API port needs to be exposed on worker nodes.
- **Fail-Closed Authorization (Invariant P5)**: `NodeRestriction` and RBAC deny by default (`403 Forbidden`). A `kubelet` cannot read or mutate other nodes, pods scheduled to other nodes, or unreferenced Secrets.
- **Memory & Panic Safety / Secret Non-Leakage (Invariant P6)**: The pure Rust core enforces safe Rust (`#![forbid(unsafe_code)]`), checked arithmetic, panic-freedom under adversarial input, and zero Secret material in logs, errors, or Watch bookmarks.
- **Transport & Identity**: Production edge deployments terminate mTLS / Cloudflare Access at the boundary and propagate verified caller claims through `AuthnPort`.
