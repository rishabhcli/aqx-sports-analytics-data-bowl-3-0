# Progress journal

This file is append-only. Add one dated entry per work item with the behavior
delivered, commands run, evidence produced, risks, migrations, rollback story,
blocked items, and the next item selected by `GOAL.md` §10. Do not revise or
delete earlier entries; append a correction when prior information changes.


## 2026-08-09 — Tier-0 governance and truth surfaces

- **Behavior delivered:** recorded the exact toolchain, two-language monorepo,
  ownership boundaries, canonical Make command graph, Python-wheel/React-dist
  build outputs, initial support targets, fixed loopback services, Playwright
  `4132` lifecycle, read-only evidence-server posture, and the explicit
  resolution of `WINNING_IDEA.md:150` in favor of the `AGENTS.md`/`README.md`
  production contract. Added ADR-0002, the Tier-0 threat analysis, dependency
  review schema, evidence protocol, assumptions, blocker status, and an
  evidence-addressable support matrix.
- **Commands run:** authoritative documents and the current working tree were
  inspected with read-only `cat`, `nl`, `find`, `rg`, `stat`, and `git status`
  commands. No build, test, lint, format, typecheck, dependency audit, CI,
  `verify-all`, development lifecycle, readiness, metric, or deployment command
  was run as part of this documentation-only work item; no pass is claimed.
- **Evidence produced:** none. The new Markdown files are governance and
  protocols, not proof that a runtime or gate works. `evidence/README.md`
  explicitly initializes the evidence directory with no passing artifact.
- **Risks:** implementation and lockfiles were changing concurrently and were
  deliberately not treated as verified by this lane. The dependency inventory
  remains not accepted until the committed audit command generates and checks
  it. Loopback controls remain design requirements until negative tests and
  listener/readiness evidence exist. No production or support claim was
  promoted.
- **Migrations:** no data, schema, runtime, or deployment migration. The ADRs are
  reversed only through a superseding ADR; append-only registers receive dated
  corrections rather than rewritten history.
- **Rollback:** remove non-append-only documentation before it is relied upon, or
  supersede an accepted decision explicitly. Do not delete the journal,
  assumption, or blocker entries; append a correction.
- **Blocked items:** none recorded.
- **Next item selected by `GOAL.md` §10:** continue the lowest incomplete Tier 0
  work: reconcile manifests and locks to ADR-0001, implement
  `make dependency-audit`, generate its reviewed inventory, then run the
  executable clean-checkout and lifecycle gates before making any positive
  support claim.

## 2026-08-09 — Correction: evidence protocol authority

- **Correction:** the preceding entry named `evidence/README.md`. Under
  `GOAL.md` §11, `evidence/` admits regenerable artifacts only, so the
  hand-authored protocol is canonically `docs/evidence-protocol.md` and
  `evidence/` remains empty until a committed producer emits proof. No evidence
  or pass claim changes; none exists.

## 2026-08-09 — Correction: generated empty evidence index

- **Correction:** after the evidence-path correction, repository tooling created
  `evidence/manifest.json` as a generated zero-entry allowlist with producer
  metadata. The documentation lane did not invoke that producer. The directory
  is therefore no longer literally empty, but it still contains no gate result
  and proves no pass. `docs/evidence-protocol.md` now distinguishes the empty
  generated index from an admitted proof artifact.

## 2026-08-10 — Repository-wide implementation audit and next-agent handoff

### Snapshot and milestone

- **Audit base:** commit `d58ea18` (`origin/main` at
  `2026-08-10T15:30:50Z`). The worktree was clean before and after the audit.
- **End goal:** the production state defined by `GOAL.md` §1 and §5: a
  reproducible, deployed football analysis system that measures signed
  defender deviation from a visibility-supported back line and validates the
  metric on held-out offside outcomes.
- **Current milestone:** **Tier 0 is in progress and its exit gate is red.** The
  repository has substantial production-oriented foundation code, but its
  canonical clean-checkout, CI, dependency, and local-lifecycle contracts do
  not pass. DoD-0 has therefore not been reached. No later tier is complete.
- **Truth boundary:** there is no football-data ingestion, coordinate
  normalization, phase classification, back-line estimator, visibility or
  censoring model, signed-deviation metric, aggregation, offside validation,
  immutable analysis artifact, pitch/timeline viewer, deployment, or
  production usage. The product remains **not yet in production** and has no
  assigned name.

### What is implemented now

| Surface | Verified repository state | Important limitation |
|---|---|---|
| Governance | `HACKATHON.md`, `WINNING_IDEA.md`, `README.md`, `AGENTS.md`, and `GOAL.md` define the external requirements, selected concept, product contract, engineering rules, and tier order. ADR-0001 and ADR-0002 record the foundation and loopback-boundary decisions. | These are contracts, not evidence that the product exists. |
| Toolchains and locks | Python `3.13.15`, uv `0.12.3`, Node `24.19.0`, and pnpm `11.9.0` are pinned. Python and JavaScript transitive locks are committed. The local bootstrap path selected those exact versions during this audit. | A nested pnpm invocation escapes the selected version and breaks `make verify-all`; CI bootstrap also fails before verification begins. |
| Ownership boundaries | All seven contracted ownership roots exist. The five domain packages contain strict `boundary.toml` manifests and architecture tests. | `packages/data`, `packages/phases`, `packages/geometry`, `packages/aggregation`, and `packages/validation` contain **zero implementation files** beyond boundary manifests. |
| API foundation | FastAPI has strict health, readiness, and truthful empty-repository status contracts; typed fail-closed configuration; exact loopback/Host checks; structured request logs; and artifact-store directory safety checks. | It exposes only `/health/live`, `/health/ready`, and `/api/v1/system/status`. It cannot serve an analysis artifact, and the supervised launch currently fails while parsing `AQX_PORT`. |
| Web foundation | React renders loading, truthful empty/not-production, and failure states from a bounded, runtime-validated status response. Unit tests cover malformed, oversized, stalled, non-JSON, and cancelled responses. | It is a repository-status page, not the contracted pitch/timeline viewer. It renders no football data or geometry. |
| Evidence boundary | A deterministic manifest generator and read-only evidence server implement allowlisting, hashes, size/deadline limits, safe path handling, immutable snapshots, Host/method refusal, and tests. | `evidence/manifest.json` contains zero artifacts. It proves only that the empty index is internally valid; it proves no product or release gate. |
| Dependency boundary | The dependency auditor inventories 44 direct pins, validates locks, workflow SHAs, browser archives, reviews, closure, and safe evidence transactions. `docs/DEPENDENCY_REGISTER.md` contains conditional reviews expiring `2026-08-17`. | `make dependency-audit` fails because its required generated dependency evidence was not committed. Historical-security, cost, SBOM, and release obligations remain open. |
| Local runtime | `scripts/dev.py` implements repository-owned PID/process-group tracking, port isolation for `4130-4139`, semantic readiness, ownership tokens, source fingerprints, bounded teardown, and extensive unit tests. | The public `make dev:up` target is a no-op on the required GNU Make 3.81 grammar, and the direct lifecycle path cannot keep the API running because of the port parsing defect. |
| Browser test foundation | Playwright configuration, pinned Chromium/FFmpeg archive metadata, a hardened installer, a foreground web-server bridge, ten declared E2E cases, accessibility checks, and refusal/security scenarios are committed. | No E2E pass was established in this audit because the API lifecycle fails first. No browser/support-matrix row may be promoted. |
| CI | `.github/workflows/verify-all.yml` runs the canonical command on Ubuntu from immutable action SHAs. | The latest `main` run is red before dependency installation because `.dev` has unsafe permissions. |

### Progress against the `GOAL.md` ladder

| Tier | State | Evidence-based assessment |
|---|---|---|
| 0 — executable contract and foundation | **In progress; blocking** | Most intended machinery exists, but `make verify-all`, `make dependency-audit`, `make dev:up`, integration, E2E, and CI are not green. Tier 0 cannot exit. |
| 1 — machine-enforced domain invariants | **Not started** | The seven invariants exist only in governance text; no domain types, schemas, boundary assertions, property tests, alerts, or runbooks encode them. |
| 2 — hard technical core | **Not started** | No coordinate transform, robust line fit, role rule, visibility model, uncertainty propagation, phase classifier, censoring model, offside linkage, ranking threshold, metric version, or kill-test artifact exists. |
| 3 — ingestion and provider boundaries | **Not started for football data** | General boundary hardening exists, but there is no StatsBomb adapter, admitted input manifest, schema/quarantine flow, provider fixture, provenance record, or data threat analysis. |
| 4 — first complete vertical slice | **Not started** | The UI reaches a live empty-status outcome only; no canonical football-analysis workflow runs end to end. |
| 5 — domain refusal and abstention | **Not started for the metric** | Infrastructure refusals are well tested. The required insufficient-visibility, minimum-sample, provider-drift, and empty-context domain outcomes cannot exist until the domain contracts do. |
| 6 — ownership-area build-out | **Foundation only** | API/web/runtime foundations are partial. All five domain areas are manifest-only, artifact serving is absent, and the pitch viewer is absent. |
| 7 — verification lattice | **Partial foundation coverage** | Direct Python and web unit/static checks pass, but canonical integration, E2E, clean-checkout, CI, evaluation, performance, and release verification do not. |
| 8 — evaluation and regenerable claims | **Not started** | No input/evaluation manifest, baseline, held-out result, sensitivity study, ablation, confidence interval, or admitted evidence artifact exists. |
| 9 — performance, resilience, and chaos | **Partial infrastructure hardening only** | Boundary sizes, deadlines, cancellation, and fault-path unit tests exist. No declared product budgets, load-to-failure result, chaos matrix, pipeline benchmark, or cost result exists. |
| 10 — security, privacy, and supply chain | **Partial foundation review** | A Tier-0 threat model and dependency controls exist. Authorization, redaction matrix, SBOM, release manifest, data licence/provenance gate, and product-boundary security evidence do not. |
| 11 — operational readiness | **Partial local foundation** | Typed local API configuration, health semantics, structured local logs, and an unverified support matrix exist. Deployment, SLOs, telemetry destination/dashboard, backup/restore, rollback, emergency disable, and incident runbooks do not. |
| 12 — production cutover and real usage | **Not started** | No addressable deployment, tagged CI artifact, reproducibility drill, soak, real-user session, incident exercise, dependency upgrade, or rollback drill exists. |
| 13 — submission artifact | **Draft shell only** | Devpost draft `1131626` exists. The user-approved product name, evidence-backed copy, deployment/repository links, assets, demo, final checks, and submission are outstanding. |

### Commands run and current evidence

This audit intentionally distinguishes component evidence from the canonical
gate. Passing a component command below does not promote a support claim.

| Command | Result at the audit base |
|---|---|
| `git fetch origin main --prune` | Passed; `origin/main` remained `d58ea18`. |
| `make dev:preflight` | Passed locally: the exclusive port block was free and `.dev/` was local and ignored. |
| `make dev:up` | Returned success without starting anything because the escaped-colon prerequisite is a separate empty target under GNU Make 3.81. |
| `make dev:health` | Failed: `.dev/pids/api.json` was missing because `dev:up` had been a no-op. |
| `make verify-all` | Failed at the web format step. The root script re-entered pnpm `11.21.0` instead of the pinned `11.9.0`, and the engine guard refused it. |
| Direct `ruff check` and strict `mypy .` through `scripts/toolchain.sh` | Passed; mypy checked 26 source files. |
| Direct seeded Python `pytest -q` | Passed: **354 tests** in 38.78 seconds. These are foundation/API/tooling tests, not football-domain tests. |
| Direct web format, ESLint, TypeScript, Vitest, and build commands through `scripts/toolchain.sh` | Passed: **14 unit tests**; 98.52% statement and 95.65% branch coverage for `App.tsx`; production bundle built. This is not an E2E or pitch-viewer pass. |
| `make dependency-audit` | Failed: required `evidence/dependencies/dependency-audit.json` was absent. |
| `make evidence-check` | Passed with **0 registered artifacts**. No gate evidence was produced. |
| `make test-integration` | Failed after starting four services: the API exited because `ApiSettings.port: Literal[4130]` rejected environment string `"4130"`; owned web/evidence processes were then cleaned up. |
| `gh run view 31402731132 --log-failed` | Confirmed latest `main` CI failure: dependency preflight rejected `.dev` because its mode was not `0700`. Run: <https://github.com/rishabhcli/aqx-sports-analytics-data-bowl-3-0/actions/runs/31402731132>. |

No output from this audit was admitted under `evidence/`; the command results
above are a dated handoff record, not release proof.

### Blocking defects to fix before Tier 1

1. **Create every private runtime ancestor with mode `0700` before dependency
   preflight.** On the clean Ubuntu runner, tooling creates `.dev` with a
   default mode before the auditor validates it. Add a tested, race-safe
   initialization path and rerun the exact CI workflow.
2. **Keep pnpm `11.9.0` selected across nested package scripts.** The top-level
   wrapper selects the pin, but root scripts invoke bare `pnpm`, which resolves
   to `11.21.0` on this machine. Make every public Make target use one exact
   process/toolchain contract, and add a regression test that changes the host
   pnpm to prove it cannot leak in.
3. **Repair colon-target prerequisites for GNU Make 3.81.** Definitions such as
   `dev\:up: dev\:e2e-server` create a real `dev:up` rule whose prerequisite is
   the different literal target `dev\:e2e-server`. The latter has no recipe, so
   Make reports success without starting services. Preserve the documented
   `make dev:...` interface and add command-contract tests proving that each
   public target performs its recipe rather than merely returning zero.
4. **Parse the supervised API port without weakening the exact-port rule.** An
   environment variable is a string, while `Literal[4130]` currently refuses
   `"4130"`. Coerce through a strict validator or an equivalent typed design,
   then keep rejecting every value other than `4130`; test valid string input,
   malformed input, and foreign/reserved ports.
5. **Generate and admit dependency evidence only after the source fixes are
   committed and clean.** Run the explicit audited update path, review the
   exact staged evidence and register block, regenerate the evidence manifest,
   and ensure non-mutating `make dependency-audit` passes. Do not convert the
   current conditional reviews into release acceptance.

### Next-agent execution queue

Follow this order; it is the first non-empty path returned by `GOAL.md` §10:

1. Fix defects 1-4 together as the smallest Tier-0 executable-contract slice,
   including regression tests for CI permissions, nested pnpm selection,
   colon-target execution, API configuration, startup failure, and cleanup.
2. From a clean worktree, generate/review the dependency evidence, run
   `make evidence-manifest`, and run the non-mutating dependency/evidence gates.
3. Run `make dev:preflight`, `make dev:up`, `make dev:health`, and
   `make dev:down`; inspect listeners and prove only owned PIDs on
   `127.0.0.1:4130-4133` were affected.
4. Run the full local `make verify-all` from a clean checkout, push, and require
   the GitHub Actions run for that exact revision to pass. Only then promote
   exact rows in `SUPPORT_MATRIX.md` and admit the transcripts as evidence.
5. Begin Tier 1 with versioned domain contracts that make invalid coordinate
   direction, visibility, role, report-version, sample/uncertainty,
   held-out-split, and occlusion states unrepresentable. Add property tests for
   all seven invariants before implementing the estimator.
6. Select and run the Tier-2 kill test against an admitted StatsBomb 360 input
   manifest before building UI polish: verify that a line fitted from the
   preceding pass frame can discriminate recorded offside outcomes without
   using those outcomes for tuning. Record failure honestly and keep changes
   inside the selected product scope.

### Required handoff fields

- **Behavior delivered:** a repository-wide, evidence-grounded progress map now
  distinguishes implemented foundation, verified component behavior, failed
  gates, absent football capabilities, and the exact next execution queue.
- **Evidence produced:** none admitted. The existing evidence manifest remains
  a valid zero-artifact index.
- **Risks:** the deadline is August 15, 2026 at 11:45 PM PT, while the project
  has not exited Tier 0 and the concept's riskiest assumption has not been
  tested. Foundation complexity is high relative to domain progress; do not add
  more generic infrastructure unless it directly clears a red gate or protects
  a domain invariant.
- **Migrations:** none. No runtime, schema, provider, artifact, or deployment
  format changed during this documentation audit.
- **Rollback:** revert only this appended journal entry if it is proven
  inaccurate, or preferably append a dated correction to preserve the journal
  contract. No application behavior depends on it.
- **Blocked items:** the only recorded external blocker remains the future
  Tier-13 user-approved product name in `BLOCKED.md`; all failures above are
  engineering work, not external blockers.
- **Next item selected by `GOAL.md` §10:** restore the failing Tier-0 gates,
  starting with clean-runner `.dev` initialization and the public local
  lifecycle contract, before beginning football-domain implementation.
