# Coracle Governance

This document defines the lightweight, open governance model for **Coracle**, structured to meet **CNCF Sandbox** expectations from project inception.

## Principles

- **Open and Vendor-Neutral**: Coracle is licensed under Apache-2.0 and must remain runnable without proprietary cloud lock-in via its symmetric dual-adapter architecture (Cloudflare DO/Facets and Standalone Isolated Runtime with `wasmtime` + per-facet SQLite).
- **Meritocratic and Transparent**: Technical decisions are documented publicly in `docs/plans/` and `docs/adr/` and discussed via GitHub Issues and Pull Requests.
- **Verification-Driven**: Core design decisions prioritize formal verifiability, deterministic testing, and security invariants over ad-hoc shortcuts.

## Roles

### Contributors

Anyone who submits a DCO-signed pull request, opens an issue, improves documentation or formal specifications, or participates constructively in design discussions.

### Reviewers

Contributors who have demonstrated sustained, high-quality participation and understanding of Coracle's architecture and invariants. Reviewers triage issues, review PRs, and provide non-binding approvals.

### Maintainers

Maintainers hold write access to the repository, merge approved pull requests, cut releases, and uphold the project's technical direction, security policy, and Code of Conduct.

#### Current Maintainers

| GitHub Handle | Role | Affiliation |
| --- | --- | --- |
| `@mok666` | Founder & Lead Maintainer | Independent |

## Decision Making

- **Routine changes** (bug fixes, tests, documentation improvements): Lazy consensus via Pull Request review.
- **Architectural changes** (core port traits, storage/consistency semantics, formal verification gates, CNCF compliance): Require a documented ADR in `docs/adr/` and explicit Maintainer approval.
- **Disputes**: Resolved through public discussion in the relevant Issue or PR. If consensus cannot be reached, Maintainers hold a simple majority vote (with tie-breaking by the Lead Maintainer while the maintainer group has fewer than three members).

## Becoming a Maintainer

Contributors with a track record of substantial, sustained contributions (code, formal specs, reviews, or operational validation) may be nominated by an existing Maintainer. Approval requires unanimous consent of current Maintainers when there are fewer than three Maintainers, or a two-thirds majority thereafter.

## Stepping Down & Emeritus Status

Maintainers may step down at any time by opening a PR updating this file. Maintainers who are inactive for more than six months may be moved to Emeritus status after reasonable outreach, and may return via standard nomination.

## Changes to Governance

Amendments to this document require a Pull Request approved by a two-thirds majority of active Maintainers.
