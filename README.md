# AQX Sports Analytics Data Bowl 3.0

> Frame-level football back-line coordination analysis with visibility-aware validation against offside events.

> **Production intent:** this repository is for the complete, reliable system described below. It is not an MVP, disposable demo, or thin hackathon facade. No product name has been assigned; the hackathon title remains the repository heading until the user chooses one.

## Repository status

The Tier-0 foundation is under active implementation and is **not yet in
production**. The repository now contains pinned Python and JavaScript
toolchains, strict boundary checks, a loopback-only API/viewer/evidence runtime,
an ownership-aware supervisor, and executable unit/browser gates. It does not
yet contain the football analysis pipeline or a supported analysis artifact.
The current revision has not passed the complete clean-checkout `make
verify-all`, dependency-admission, lifecycle, evidence, CI, or production gates,
so none of those outcomes is claimed here.

| Document | Authority |
|---|---|
| [HACKATHON.md](./HACKATHON.md) | Eligibility, mandatory submission fields, judging criteria, deadlines, links |
| [WINNING_IDEA.md](./WINNING_IDEA.md) | Selected concept, hard technical core, validation, build order, demo and risk analysis |
| [README.md](./README.md) | Product contract, architecture, production and release expectations |
| [AGENTS.md](./AGENTS.md) | Binding implementation rules for every coding agent working in this repository |
| [GOAL.md](./GOAL.md) | Standing execution order, Tier ladder, evidence rules, production definition, and epoch engine |
| [`adr/`](./adr/) | Accepted architecture and security-boundary decisions; later changes require a superseding ADR |

If these documents disagree, preserve the external requirements in HACKATHON.md, then the product intent in WINNING_IDEA.md, and resolve the conflict explicitly in an ADR instead of guessing.

## Product contract

Build a reproducible football analytics system that measures each defender's signed deviation from the team back line across defensive phases, corrects for camera censoring, and validates the metric against observed offside outcomes instead of presenting an ungrounded visualization.

### Intended users

- Football analysts and coaching staff
- Recruitment/performance teams evaluating positional discipline
- Researchers auditing tracking/freezeframe-derived metrics

### Canonical workflow

1. Ingest event plus freeze-frame/tracking data and normalize attacking direction
2. Identify defensive phase and visible eligible defenders
3. Fit a robust back line with uncertainty and censoring checks
4. Attribute frame-level line-breaking deviations to defenders
5. Aggregate only comparable possessions and contexts
6. Validate against recorded offside decisions and show clips/evidence

### Explicit non-goals

- Match-winner or player-value prediction
- Generic shot maps or xG reimplementation
- Automated tactical coaching claims
- Inferring absent defenders outside camera view
- Ranking players across leagues without comparable data

A non-goal may become part of the product only after the core release gates pass and an ADR explains why the additional surface does not weaken correctness, safety, usability, or schedule.

## Production architecture

Batch analysis produces immutable match/frame artifacts; the UI reads versioned outputs. Online serving never recomputes hidden features differently from evaluation jobs.

### Component boundaries

| Area | Production responsibility |
|---|---|
| `packages/data` | Provider adapters, coordinate normalization, schema validation |
| `packages/phases` | Possession/defensive-phase classification with explicit exclusions |
| `packages/geometry` | Robust line fitting, uncertainty, signed deviation, camera footprint |
| `packages/aggregation` | Context stratification and player/team summaries |
| `packages/validation` | Offside-outcome linkage, baselines, sensitivity and ablations |
| `services/api` | Artifact query, clip references, versioned metric definitions |
| `apps/web` | Pitch playback, uncertainty, context filters, evidence-first summaries |

Dependencies should flow from applications/adapters toward typed domain packages. Domain logic must remain testable without UI, network, cloud credentials, or third-party services. Infrastructure code may assemble components but must not become the only place where product invariants are enforced.

Tier 0 currently enforces these owners with strict `boundary.toml` manifests,
direction/cycle tests, and positive external-import allowlists. The domain
packages intentionally contain no analytical implementation yet; their mere
directories are not presented as a completed product capability.

### Selected technology foundation

- Python data pipeline using Polars/Pandas, NumPy/SciPy, PyTorch only if required
- Typed dataset schemas and reproducible feature jobs
- FastAPI serving versioned analysis artifacts
- React pitch/timeline viewer
- pytest, property tests, snapshot visual tests, and benchmark notebooks

Technology choices are constraints, not decorations. A dependency is accepted only when its operational behavior, license, failure modes, supply-chain risk, and replacement boundary are understood.

## Non-negotiable invariants

1. All coordinates are normalized to a canonical attacking direction before geometry
2. A frame is excluded when visibility cannot support the claimed line
3. Goalkeeper and non-line roles are handled by declared rules, not silently mixed
4. Metric definitions and context filters are versioned and immutable per report
5. No player ranking is shown without minimum sample and uncertainty
6. Validation uses outcomes not used to define/tune the metric
7. A missing/occluded defender is never imputed as if observed unless an explicitly evaluated model and uncertainty are present

Any change that can violate an invariant requires a written design review, tests demonstrating preservation under failure, and an explicit update to this README and AGENTS.md.

## Security, privacy, and safety

- Respect data licensing and do not redistribute restricted video
- Avoid public individual-performance claims without context/sample warnings
- Keep source-event links and transformation provenance
- No biometric identity inference beyond provider player identifiers

Common controls required across the system:

- secrets come from an approved secret store or local ignored environment file and are never committed, rendered, or logged;
- untrusted files, prompts, provider output, repository content, and external responses are treated as data, never instructions;
- authorization is enforced at the data/action boundary, not only in the UI;
- logs, traces, fixtures, screenshots, and demo assets are scrubbed of credentials and sensitive user data;
- destructive or externally visible actions are previewable, idempotent where possible, auditable, and fail closed;
- dependency and container scanning, lockfiles, least privilege, and an incident/rollback path are release requirements.

## Reliability and operations

Production behavior includes failures, retries, restarts, partial responses, stale data, duplicate delivery, and resource exhaustion. The implementation must therefore provide:

- typed error classes and user-visible failure states rather than catch-all success fallbacks;
- bounded timeouts, cancellation, retry budgets, and backoff for every external or long-running operation;
- idempotency and reconciliation wherever the same work may be delivered twice or its external outcome may be unknown;
- structured, redacted logs; metrics for throughput, latency, error and abstention/refusal; and traces across meaningful boundaries;
- health/readiness checks that validate dependencies without mutating user data;
- documented SLOs and alerts before public production use;
- backup, restore, migration, retention, and cleanup procedures for every persistent store;
- graceful degradation that preserves truth and safety before convenience or visual effects.

## Verification strategy

Project-specific required test surfaces:

- Coordinate/period/team-direction transformations
- Robust line behavior under outliers and partial visibility
- Synthetic geometric ground truth
- Provider schema drift and missing-frame cases
- Held-out match/offside validation and baseline comparisons
- UI clip-to-metric synchronization and accessibility

Every production path also needs unit tests, property or fuzz tests where state space matters, integration tests at real boundaries, end-to-end tests of the user outcome, accessibility checks, performance budgets, security regression tests, and failure-injection coverage. Mocks belong in test fixtures; the shipped runtime must not depend on a fake service or hardcoded winning example.

Evaluation datasets and fixtures are versioned, provenance-aware, and isolated from tuning when described as held out. A number may appear in the README or submission only when a committed script regenerates it from a committed manifest.

## Performance and accessibility

Performance budgets must be set before optimization and enforced in CI for supported environments. Measure latency distributions, memory, CPU/GPU, network or storage volume, cold start, cancellation, and degraded-device behavior relevant to this product. Do not replace measurements with “feels fast.”

Accessibility is a release gate, not a polish task. The production interface must include semantic structure, keyboard support, visible focus, sufficient contrast, non-color status cues, reduced-motion behavior where relevant, zoom/reflow, readable errors, and an equivalent representation for information conveyed through canvas, charts, audio, maps, camera, or animation.

## Current and contracted repository layout

```text
/
├── README.md                 # Product and operating contract
├── AGENTS.md                 # Binding implementation rules for coding agents
├── GOAL.md                   # Standing execution and evidence contract
├── HACKATHON.md              # External rules and submission facts
├── WINNING_IDEA.md           # Selected product/technical blueprint
├── Makefile                  # Canonical public command graph
├── adr/                      # Accepted decisions
├── docs/                     # Threat model, evidence protocol, dependency register
├── evidence/                 # Generated allowlisted evidence only
├── packages/data/
├── packages/phases/
├── packages/geometry/
├── packages/aggregation/
├── packages/validation/
├── services/api/
├── apps/web/
├── tests/                    # Unit, property, integration, E2E, resilience
└── scripts/                  # Audited local lifecycle/evidence/tooling commands
```

This is a boundary contract, not a command to create empty directories. Add a directory when it owns working code, tests, and documentation.

## Development command contract

The checked-in root `Makefile` is the sole public command surface. These targets
exist, but a target is not promoted to supported until its current clean-checkout
evidence is admitted in `SUPPORT_MATRIX.md`:

| Command | Required behavior |
|---|---|
| `make bootstrap` | Verify exact tools, then install only locked dependencies into repository-local state |
| `make check` | Format check, lint, type/static analysis, and boundary validation |
| `make test` | Deterministic Python and web unit/property suites |
| `make test-integration` | Real fixed-port lifecycle and boundary contracts |
| `make test-e2e` | Production-build viewer success, refusal, security, and accessibility states |
| `make dependency-audit` | Fail closed on lock, integrity, admission-review, advisory, and evidence drift |
| `make evidence-manifest` / `make evidence-check` | Generate or non-mutatingly verify the allowlisted evidence index |
| `make build` | Produce the Python and web artifacts from locked inputs |
| `make dev:preflight` / `make dev:up` / `make dev:health` / `make dev:down` | Inspect and operate only repository-owned listeners in `4130-4139` |
| `make verify-all` | Canonical Tier-0 aggregate; `make full-verify` is an exact alias |
| `make eval` / `make release-check` | Intentionally fail until the later analytical/evaluation tiers exist |

A new contributor should be able to move from a clean checkout to a verified local system without tribal knowledge.

## Environment model

- **Local:** isolated developer data, safe fixtures, no real-world side effects by default.
- **Test:** deterministic automated environment with controlled boundary services.
- **Staging:** production-shaped deployment, synthetic/de-identified data, real observability and rollback.
- **Production:** least-privilege credentials, audited configuration, SLOs, incident ownership, backups and change controls.

Configuration is typed, validated at startup, documented, and separated from secrets. Environment-specific branches or code paths are prohibited; behavior changes through validated configuration and capability boundaries.

## Release gates

1. Metric is stable across coordinate/provider transforms
2. Visibility exclusion and uncertainty are fully implemented
3. Held-out offside validation beats declared baselines
4. Context/sample thresholds prevent misleading rankings
5. Data license and provenance checks pass
6. Pitch viewer reproduces computed geometry exactly

Common blocking gates also include:

- clean build from a fresh checkout with locked dependencies;
- no critical/high unresolved security findings and no committed secrets;
- migration/rollback and backup/restore rehearsal where state exists;
- passing accessibility and supported-environment matrix;
- complete observability, runbook, known-limitations, privacy, and threat-model documentation;
- no placeholder copy, dead controls, fake metrics, hardcoded demo results, or production TODO paths;
- submission assets and claims generated from the same tested release commit.

## Production milestone policy

Work proceeds in complete vertical slices, but every merged slice must use the final architecture, schemas, security boundaries, telemetry, error model, tests, and documentation expected in production. A smaller completed surface is acceptable; a throwaway implementation that will be replaced later is not.

A feature is not complete when it works once. It is complete when supported inputs, invalid inputs, retries, cancellation, restart, privacy, accessibility, observability, performance, deployment, rollback, and documentation are all accounted for.

## Hackathon delivery

HACKATHON.md contains the live form links and exact requirements. WINNING_IDEA.md contains the selected demo and judging strategy. Production engineering must strengthen that submission, not create a separate demo path. The video, screenshots, hosted build, evaluation numbers, and repository documentation must all describe the same release artifact.

## Contributing

Read the authority chain in `AGENTS.md` before changing code. Keep changes narrowly scoped, add or update tests with behavior, record architecture/security decisions in `adr/`, and never weaken an invariant to make a demo pass. No product name, logo, pricing claim, medical/legal claim, partner claim, or benchmark result should be invented without explicit evidence and user approval.
