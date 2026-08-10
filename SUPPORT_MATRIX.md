# Support matrix and claim-evidence register

> **Current status: not yet in production.** Every positive support claim needs
> current evidence from the named committed command and exact source revision.
> A declared target is not advertised as supported until that evidence exists.

## Status vocabulary

| Status | Meaning |
|---|---|
| **Supported** | Exact scope has a named passing command, current conforming evidence, and no expired conditions |
| **Target — unverified** | Selected implementation/support target; no positive support claim may be made yet |
| **Unsupported** | Boundary must refuse or fail with the stated behavior; silent fallback is prohibited |
| **Out of scope** | Product contract excludes the capability; adding it requires an approved scope/architecture change |
| **Blocked** | A qualifying external blocker is recorded in `BLOCKED.md`; absence of implementation is not itself a blocker |

The **Supported** status requires all three of command, evidence path, and exact
verified revision/time. Installation success, compilation, a screenshot, an old
CI badge, or a document describing intended behavior does not qualify.

## Toolchain and execution environments

| Claim ID | Surface | Exact scope | Status | Behavior outside the scope | Proof command | Current evidence |
|---|---|---|---|---|---|---|
| SM-TOOL-001 | Python | CPython `3.13.15`, selected and verified through uv-managed repository tooling | **Target — unverified** | Refuse bootstrap; do not select a nearby interpreter | `make bootstrap && make verify-all` | No conforming clean-checkout evidence recorded |
| SM-TOOL-002 | uv | `0.12.3` with the root frozen `uv.lock` | **Target — unverified** | Refuse bootstrap/install on version or lock drift | `make bootstrap && make dependency-audit` | No conforming dependency-audit evidence recorded |
| SM-TOOL-003 | Node.js | `24.19.0` LTS exactly | **Target — unverified** | Refuse bootstrap; do not use the machine default or a compatible range | `make bootstrap && make verify-all` | No conforming clean-checkout evidence recorded |
| SM-TOOL-004 | pnpm | `11.9.0` with integrity-pinned package-manager metadata and root frozen lock | **Target — unverified** | Refuse install on version, integrity, peer, or lock drift | `make bootstrap && make dependency-audit` | No conforming dependency-audit evidence recorded |
| SM-ENV-001 | Local development | macOS on arm64; exact OS versions are admitted only after matrix runs | **Target — unverified** | Emit an explicit unsupported-environment error before dependency installation or startup | `make bootstrap && make verify-all` | No conforming macOS arm64 matrix evidence recorded |
| SM-ENV-002 | CI | GitHub Actions Linux from the checked-out revision | **Target — unverified** | No claim for another CI provider/runner image | workflow invocation of `make verify-all` | No successful run URL/log tied to a reviewed commit recorded |
| SM-ENV-003 | Windows/local Linux/x86 local development | No target declared in Tier 0 | **Unsupported** | Refuse rather than silently vary tools; support expansion requires matrix evidence | Not applicable until selected | No positive claim |

## Command and build surfaces

| Claim ID | Surface | Exact scope | Status | Behavior outside the scope | Proof command | Current evidence |
|---|---|---|---|---|---|---|
| SM-CMD-001 | Canonical task runner | GNU-Make-3.81-compatible root `Makefile`; `make verify-all` is canonical and `make full-verify` is an exact alias | **Target — unverified** | Framework-specific commands are internal and confer no support claim | `make verify-all` plus command-contract negative tests | No conforming clean-checkout evidence recorded |
| SM-BUILD-001 | Python build artifact | Python wheel built from the checked-out revision and recorded in the release manifest | **Target — unverified** | Source import, editable install, cache, or virtual environment is not a release artifact | `make build` | No conforming wheel/release-manifest evidence recorded |
| SM-BUILD-002 | Web build artifact | React production `dist/` built from the checked-out revision and recorded in the release manifest | **Target — unverified** | Vite development output, cache, or source tree is not a release artifact | `make build` | No conforming `dist/`/release-manifest evidence recorded |
| SM-DEPS-001 | Dependency graph | Exact direct pins, frozen transitive locks, reviewed register, immutable CI actions, SBOM/release manifest | **Target — unverified** | Refuse release on missing review, mutable dependency, advisory, licence, or register drift | `make dependency-audit && make release-check` | `docs/DEPENDENCY_REGISTER.md` has no accepted generated inventory |

## Local runtime and network surfaces

| Claim ID | Surface | Exact scope | Status | Behavior outside the scope | Proof command | Current evidence |
|---|---|---|---|---|---|---|
| SM-LOCAL-001 | FastAPI local service | `127.0.0.1:4130`, typed read-only status/immutable-artifact contract | **Target — unverified** | Refuse other host/port, invalid config, unknown contract, or unsupported artifact; no fallback | `make dev:preflight && make dev:up && make dev:health` plus integration tests | No conforming runtime evidence recorded |
| SM-LOCAL-002 | React/Vite viewer | `127.0.0.1:4131`, runtime-validated served artifact, no client metric recomputation | **Target — unverified** | Show explicit unsupported/failed state; never render unvalidated or substitute geometry | `make test-e2e` and exact-overlay contract test | No conforming browser evidence recorded |
| SM-LOCAL-003 | Playwright harness | `127.0.0.1:4132`, production React build, ADR-0002 ownership-aware lifecycle | **Target — unverified** | Refuse foreign/stale listener; never fall back to Vite or another port | `make test-e2e` plus lifecycle matrix | No conforming harness evidence recorded |
| SM-LOCAL-004 | Evidence server | `127.0.0.1:4133`, read-only allowlisted generated artifacts, no notebook execution | **Target — unverified** | Reject writes, arbitrary paths, directory listing, symlinks, kernels, and invalid manifest | `make dev:health` plus evidence-server refusal tests | No conforming evidence-server proof recorded |
| SM-LOCAL-005 | Ports `4134-4139` | Reserved for later repository-owned services only | **Unsupported** | Do not bind unless an ADR, `ports.env`, threat review, lifecycle, and evidence add a declared owner | Listener inspection | No positive claim |
| SM-NET-001 | Public/non-loopback access | No public boundary selected | **Unsupported** | Startup must fail rather than enable public access through a host override | Deployment/refusal test required before selection | No positive claim; production conditions are unmet |

## Inputs and analytical scope

| Claim ID | Input or use | Exact scope | Status | Required refusal/outside behavior | Proof command | Current evidence |
|---|---|---|---|---|---|---|
| SM-DATA-001 | StatsBomb open-data events and 360 freeze frames | Intended provider; exact competitions, schema versions, licence, and input digests not yet admitted | **Target — unverified** | Reject/quarantine until schema, licence, provenance, units, direction, visibility, size, and digest pass | provider contract suite and `make eval` | No admitted provider manifest or evaluation evidence recorded |
| SM-DATA-002 | Other event/tracking/freeze-frame providers | No adapter admitted | **Unsupported** | Return explicit unsupported-provider refusal; never coerce into the StatsBomb contract | provider refusal test | No positive claim |
| SM-DATA-003 | Restricted match video redistribution | No redistribution permission admitted | **Unsupported** | Preserve permitted references only; never copy restricted media into evidence/build/release | licence/provenance gate and artifact scan | No positive claim |
| SM-DATA-004 | User uploads, archives, compressed input, remote URL fetches | No boundary admitted in Tier 0 | **Unsupported** | Refuse before parsing/fetching; implementation requires refreshed threat analysis | boundary refusal tests before selection | No positive claim |
| SM-METRIC-001 | Frames with insufficient camera visibility | A line claim is unsupported | **Unsupported** | Abstain with stable machine-readable reason; never impute an absent defender as observed | named invariant/property/refusal tests | No Tier-1 evidence recorded |
| SM-METRIC-002 | Set pieces or phases where a back line is undefined | Metric is unsupported | **Unsupported** | Exclude through a versioned phase rule; never return a numeric deviation | named phase/refusal tests | No Tier-1 evidence recorded |
| SM-METRIC-003 | Player ranking below sample/uncertainty threshold | Ranking is unsupported | **Unsupported** | Return insufficient-evidence outcome and no rank; make limitation visible | named ranking-refusal tests | No Tier-1/Tier-5 evidence recorded |
| SM-METRIC-004 | Cross-league ranking without comparable contexts | Contract excludes it | **Out of scope** | Refuse rather than normalize away incompatible contexts | scope/refusal test if a ranking endpoint exists | No positive claim |
| SM-METRIC-005 | Match-winner, player-value, xG, pitch-control, offside adjudication, automated coaching | Contract excludes these outputs | **Out of scope** | Do not expose them as modes, fallbacks, implications, or marketing claims | claim/surface audit | No positive claim |

## Browser and accessibility matrix

No browser engine/version, viewport, input device, screen reader, zoom level,
reduced-motion setting, color-vision condition, or assistive technology is
currently **Supported**. The target browser matrix must be declared before
claims are made, then proven by automated and manual evidence tied to the exact
React artifact. Unsupported clients receive an explicit compatibility outcome
where detection is reliable; they do not receive a falsely successful but
misrendered geometry view.

## Product and deployment claims

| Claim ID | Claim | Status | Requirement before promotion | Current evidence |
|---|---|---|---|---|
| SM-PROD-001 | Batch analysis pipeline produces validated metrics | **Target — unverified** | Immutable input manifest, all invariant/core/evaluation gates, and regenerable artifact | None recorded |
| SM-PROD-002 | API serves versioned immutable analysis artifacts | **Target — unverified** | Artifact contract/integration/security evidence and CI-built deployment | None recorded |
| SM-PROD-003 | Viewer reproduces computed geometry exactly | **Target — unverified** | Served-artifact overlay oracle across declared browser/accessibility matrix | None recorded |
| SM-PROD-004 | Production deployment | **Unsupported** | Every clause of `GOAL.md` §5 simultaneously and independently verified | §5 evidence does not exist; accurate state is **not yet in production** |
| SM-PROD-005 | Product name or marketing identity | No name assigned | Explicit user decision plus truthful release/submission update | No name is claimed |

## Promotion and withdrawal policy

1. Add or change implementation, tests, limitations, and this matrix in the same
   slice.
2. Run the named command from a clean checkout with the exact toolchain.
3. Store conforming evidence under `evidence/` using
   `docs/evidence-protocol.md` and
   record the exact commit and UTC verification time in the row.
4. Promote only the exact tested scope to **Supported**. Broader versions,
   platforms, providers, inputs, and clients remain unverified or unsupported.
5. On drift, expiry, failed rerun, incident, or withdrawn dependency/provider,
   immediately withdraw the positive claim. Record the historical correction in
   append-only `PROGRESS.md`; do not rewrite or fabricate evidence.

A supported row is a live operational claim and must be reverified on the
repository's ratchet/epoch cadence. This initialization contains no supported
row and makes no command-pass, CI-pass, readiness, metric, or production claim.
