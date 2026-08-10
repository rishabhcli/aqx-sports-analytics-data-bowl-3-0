# ADR-0001: Reproducible two-language monorepo and production-shaped boundaries

- **Status:** Accepted
- **Decision date:** 2026-08-09
- **Scope:** Repository toolchain, command surface, ownership layout, build artifacts, and local/CI support targets
- **Supersedes:** No earlier ADR

## Context

The repository must turn football event and freeze-frame inputs into immutable,
versioned analysis artifacts, serve those artifacts without silently recomputing
features, and render the served geometry exactly in a browser. The statistical
core needs a mature Python numerical ecosystem; the viewer needs strict browser
contracts, accessibility, and deterministic rendering. Both stacks must be
reproducible from one repository and one public command surface.

The governing documents also contain two literal layout/implementation tensions
that require a recorded resolution:

1. `WINNING_IDEA.md:150` says, in its historical Day-1 build sketch, “Ugly is
   fine, hardcoded is fine. You now have a shippable artifact.” In contrast,
   `AGENTS.md:28-40` prohibits an MVP path, hardcoded success, static hero data
   presented as live, and merged spikes; `README.md:199-211` prohibits hardcoded
   demo results and throwaway implementation. These instructions cannot both be
   shipping criteria.
2. `README.md` depicts ADRs beneath `docs/`, while `GOAL.md:298` explicitly
   requires a root `adr/` register. `GOAL.md:299` also calls for the ownership
   layout in Tier 0, while `README.md` says not to create empty directories and
   present them as progress.

No external hackathon requirement depends on using hardcoded output, a specific
language version, or either ADR location.

## Decision

### 1. Toolchain pins

The repository uses the following exact foundation. A version is a support
target until a clean-checkout command and evidence prove it; this ADR does not
claim that verification has already occurred.

| Surface | Exact selection | Pin and verification owner |
|---|---:|---|
| Python | `3.13.15` | `.python-version`; repository bootstrap must select and verify it |
| Python project/dependency manager | `uv 0.12.3` | `pyproject.toml`, `uv.lock`, and bootstrap version check |
| Node.js | `24.19.0` LTS | `.node-version`, exact manifest engine, and bootstrap version check |
| JavaScript package manager | `pnpm 11.9.0` | integrity-pinned `packageManager`, root lockfile, and bootstrap version check |
| Local task runner | GNU Make compatible with macOS GNU Make `3.81` | root `Makefile` |

The root `uv.lock` is the sole Python resolution and the root
`pnpm-lock.yaml` is the sole JavaScript resolution. Direct requirements use
exact pins. Frozen installation is mandatory. Mutable ranges, implicit global
tools, and CI-runner defaults are not accepted sources of truth.

### 2. Canonical command graph

The root `Makefile` is the only public command surface. Language-specific
scripts may implement targets, but users and CI invoke them through Make.

`make verify-all` is canonical. `make full-verify` is a strict alias of the
same dependency graph; it may not omit, add, suppress, or reinterpret a check.
The documented surface is:

- `bootstrap`, `build`, `test`, `test-integration`, `test-e2e`, `eval`;
- `lint`, `format`, `format-check`, `typecheck`, `check`;
- `verify-all`, `full-verify`, `release-check`, `run-local`;
- `dev:preflight`, `dev:up`, `dev:down`, `dev:health`; and
- internal `dev:e2e-server` plus the dependency-register command
  `dependency-audit`.

Targets fail closed. An absent suite, warning, missing tool, stale generated
contract, unlocked resolution, or undocumented required environment value is a
failure, not a successful no-op. `format-check` is the non-mutating CI gate;
`format` is the explicit local write operation.

### 3. Monorepo ownership and dependency direction

Python owns provider normalization, phases, geometry, aggregation, validation,
immutable artifact creation, and the FastAPI artifact service. React with
strict TypeScript owns the pitch/timeline viewer. The browser consumes a
versioned runtime-validated wire contract and never refits the line, reclassifies
a phase, or computes a substitute metric.

Dependency direction is inward:

```text
external provider -> packages/data -> typed domain packages
                                       ^
batch application ---------------------|
FastAPI service -> immutable artifact contract
React viewer ----> immutable artifact contract
```

- `packages/data` alone adapts external provider types.
- `packages/phases`, `packages/geometry`, `packages/aggregation`, and
  `packages/validation` depend only on typed domain contracts and declared
  lower-level domain owners.
- `services/api` and `apps/web` orchestrate or present domain outputs; domain
  packages do not import them, FastAPI, React, transport, or cloud SDK state.
- Boundary enforcement must reject forbidden imports and cycles, including a
  negative test that proves the rule can fail.

An ownership directory is created only when it contains a real boundary-bearing
implementation, contract, test, or documentation owner. Empty directory markers
do not satisfy `GOAL.md:299`. This resolves the physical-layout tension without
weakening either requirement.

### 4. Build artifacts and execution environments

`make build` produces two reviewable release inputs:

1. a Python wheel containing the Python-owned packages and service entrypoints;
2. the React production `dist/` tree.

Development source trees, dependency caches, browser profiles, and local logs
are not build artifacts. Containers, deployment bundles, SBOMs, and release
manifests may wrap the wheel and `dist/`, but may not rebuild different source
or hide a second analytics implementation.

GitHub Actions on Linux is the CI target. Local macOS on arm64 is the initial
developer target. Neither target becomes **supported** in
`SUPPORT_MATRIX.md` until its named clean-checkout evidence exists. Other
operating systems and architectures fail with an explicit unsupported-toolchain
message rather than silently selecting different versions.

### 5. Local service allocation

All development listeners bind explicitly to `127.0.0.1` and never select a
fallback port:

| Port | Owner |
|---:|---|
| `4130` | FastAPI immutable-artifact service |
| `4131` | React/Vite development viewer |
| `4132` | Playwright production-build test harness |
| `4133` | Read-only generated-evidence server |

Ports `4134-4139` remain reserved. Process ownership, readiness, input trust,
and the Playwright lifecycle are decided in ADR-0002.

### 6. Resolution of the hardcoded Day-1 conflict

The production posture in `AGENTS.md` and `README.md` controls implementation
and shipping. The Day-1 paragraph in `WINNING_IDEA.md` remains useful only as
historical sequencing advice and a description of the early risk question. It
does **not** authorize any of the following in the working release path:

- hardcoded analytical output, success, hero frames, metrics, or readiness;
- a static result presented as live or as evidence of a computed result;
- a naive OLS result described as the product's validated estimator; or
- a disposable spike merged into the release branch.

Hardcoded values may appear in test fixtures that model both success and
failure. A spike may exist only on an explicitly disposable, unmerged branch.
An OLS implementation may exist as a labeled deterministic baseline when a
committed evaluation command compares it with the selected robust estimator.
The first mergeable vertical slice must already use the production contracts,
refusal states, provenance, telemetry, and tests required by `AGENTS.md`.

### 7. Documentation locations

Root `adr/` is the authoritative ADR register because `GOAL.md` names it
explicitly. Root truth registers remain `PROGRESS.md`, `ASSUMPTIONS.md`,
`BLOCKED.md`, and `SUPPORT_MATRIX.md`. Non-decision engineering documents,
including canonical `docs/DEPENDENCY_REGISTER.md`,
`docs/evidence-protocol.md`, and the threat analysis, live under `docs/`.
Regenerable output alone lives under `evidence/`.

## Alternatives considered

### Python-only viewer or notebook application

Rejected. It weakens the declared React ownership boundary and makes browser
accessibility, deterministic overlay behavior, and API contract testing harder.
Notebooks may regenerate evidence; they are not the shipped interface or an
executable evidence server.

### Full TypeScript/Node.js system

Rejected. It contradicts the approved Python analytics direction and provides
no compensating benefit for numerical geometry, censoring, and held-out
evaluation. A shared language would not remove the need for runtime trust
boundaries.

### Framework-specific commands as the public interface

Rejected. Separate `uv`, `pnpm`, Vite, pytest, and deployment instructions
would drift between local development and CI. Make remains a thin, inspectable
orchestrator rather than an alternative dependency manager.

### On-request computation in FastAPI or in the browser

Rejected. It could differ from batch evaluation, make published reports
mutable, and permit the UI to show geometry that no immutable artifact proves.

### Containers as the only local toolchain

Rejected for the initial local target because they add daemon and shared-name
collision risk on the sixteen-repository host. Containers remain required for
the reproducible pipeline and deployment path, using the repository namespace.

### PyTorch or Pandas in the foundation by default

Rejected until a measured need exists. A later addition requires dependency
review; PyTorch also requires an ADR covering determinism, model evaluation,
hardware support, artifact size, and operational cost.

## Consequences

### Benefits

- Tool and dependency drift become visible at bootstrap rather than during a
  release.
- Batch evaluation, API serving, and browser rendering have explicit owners.
- The browser cannot silently produce a metric different from the published
  evaluation.
- One command graph reduces CI/local divergence.
- The repository records, rather than conceals, why a fast hardcoded hackathon
  path was rejected.

### Costs and risks

- Two dependency graphs and two type systems require contract drift checks.
- Scientific wheels and browser binaries add platform, size, and advisory
  review obligations.
- Supporting macOS arm64 and Linux CI requires both to produce compatible
  contracts and build artifacts.
- A wheel and static viewer are not themselves a deployable production system;
  packaging, authentication, operations, and rollback remain separate gates.

## Reversal strategy

A replacement analytics runtime must consume the same immutable inputs and
reproduce the correctness oracle before Python is removed. A replacement
viewer must pass the same wire-contract, exact-geometry, accessibility, and
end-to-end suites before React is removed. A task-runner change must preserve
every Make target through a deprecation window and prove clean-checkout parity.
Each reversal requires a superseding ADR and a tested rollback; it may not
rewrite an already-published metric definition or artifact.

## Verification obligations

Acceptance of this decision does not prove its implementation. Evidence must
include:

- exact version checks during `make bootstrap` on each supported platform;
- frozen lock installation and `make verify-all` from a clean checkout;
- a successful GitHub Actions Linux run tied to the tested commit;
- `make dependency-audit` output plus reviewed dependency records;
- boundary-negative and contract-drift tests;
- a Python wheel and React `dist/` whose contents are recorded in a release
  manifest; and
- lifecycle/readiness evidence for ports `4130-4133` under ADR-0002.
