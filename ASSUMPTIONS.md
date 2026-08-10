# Assumption register

This file is append-only. Record every decision made without the user, why it
is the safest interpretation of the repository contracts, and the cheapest
way to verify or invalidate it. Do not rewrite earlier entries; append a dated
superseding entry when an assumption changes.


## 2026-08-09 — A-0001: exact two-language toolchain

- **Decision:** select CPython `3.13.15`, uv `0.12.3`, Node.js `24.19.0`
  LTS, and pnpm `11.9.0` exactly. Nearby versions and compatible ranges do not
  satisfy the executable contract.
- **Source/reasoning:** these values are the final frozen local-tooling choices
  for this goal. Exact selection is safer than accepting the machine default
  because CI/local numerical and build behavior must be reproducible.
- **Cheapest validation:** `make bootstrap` must print and verify all four exact
  values; a clean-checkout `make verify-all` must use the same values on the
  declared support matrix.
- **Current evidence:** target recorded; no pass is asserted by this entry.

## 2026-08-09 — A-0002: root Makefile and release inputs

- **Decision:** the GNU-Make-3.81-compatible root `Makefile` is the canonical
  public command surface. `make verify-all` is canonical and
  `make full-verify` is an exact alias. The primary build outputs are a Python
  wheel and a React production `dist/` tree.
- **Reasoning:** a single command graph prevents local/CI drift. Declared build
  outputs make it possible to inspect, digest, wrap, and deploy the same inputs
  rather than rebuilding hidden variants.
- **Cheapest validation:** command-contract negative tests, followed by
  clean-checkout `make build`, `make verify-all`, and a release-manifest digest
  check for both outputs.
- **Current evidence:** target recorded; no command result is asserted.

## 2026-08-09 — A-0003: initial environment targets

- **Decision:** GitHub Actions on Linux is the CI target and macOS on arm64 is
  the initial local-development target. No other operating system,
  architecture, CI provider, browser, or assistive-technology support is
  inferred.
- **Reasoning:** these are the available initial execution surfaces. Narrow,
  evidence-backed support is safer than an untested cross-platform claim.
- **Cheapest validation:** a successful clean-checkout workflow tied to the
  reviewed commit plus a conforming local macOS-arm64 clean-checkout run; record
  both in `SUPPORT_MATRIX.md` before promotion.
- **Current evidence:** both remain targets marked unverified.

## 2026-08-09 — A-0004: fixed local services and Playwright ownership

- **Decision:** bind only `127.0.0.1`: FastAPI `4130`, Vite viewer `4131`,
  Playwright production-build harness `4132`, and read-only evidence server
  `4133`. Port `4132` is distinct from Vite. `dev:up` and Playwright share one
  ownership-aware `dev:e2e-server` contract; the caller that starts the harness
  owns teardown.
- **Reasoning:** fixed listeners satisfy repository isolation; a distinct E2E
  harness tests the production React artifact and avoids a race between
  Playwright and the persistent development stack.
- **Cheapest validation:** lifecycle tests for absent, repository-owned,
  foreign, and stale holders plus listener inspection and `make dev:health`.
- **Current evidence:** contract recorded in ADR-0002; no lifecycle result is
  asserted.

## 2026-08-09 — A-0005: physical documentation and ownership layout

- **Decision:** root `adr/` is the authoritative ADR register; `docs/` owns
  non-decision engineering documents; `evidence/` owns only regenerable output.
  An ownership directory is created only with a real boundary-bearing
  implementation, contract, test, or documentation owner, never as an empty
  marker.
- **Reasoning:** this resolves `GOAL.md`'s explicit root paths and Tier-0 layout
  requirement against `README.md`'s prohibition on empty scaffolding without
  silently weakening either instruction.
- **Cheapest validation:** repository-layout and boundary tests plus a
  clean-checkout audit that rejects empty marker-only ownership roots.
- **Current evidence:** decision recorded in ADR-0001; enforcement is not claimed.

## 2026-08-09 — A-0006: hardcoded Day-1 language is not shipping authority

- **Decision:** `WINNING_IDEA.md:150` is historical sequencing advice only.
  Hardcoded analytical results, static hero data presented as live, naive OLS
  presented as the validated product, and merged disposable spikes remain
  prohibited. OLS may be a labeled evaluated baseline; fixed data may be a
  failure-capable test fixture.
- **Reasoning:** this is the safest reconciliation with the binding production
  posture in `AGENTS.md` and `README.md` and does not weaken any hackathon rule.
- **Cheapest validation:** claim/static-data audit, source scan, and an
  end-to-end test proving the viewer consumes a served immutable artifact.
- **Current evidence:** conflict resolved in ADR-0001; implementation compliance
  is not asserted.

## 2026-08-09 — A-0007: dependency admission is generated, then reviewed

- **Decision:** `docs/DEPENDENCY_REGISTER.md` is canonical for direct-dependency
  admission. Exact dependency rows come from the committed
  `make dependency-audit` command after manifests/locks settle; manually guessed
  versions do not enter the register.
- **Reasoning:** concurrent manifest work can make copied values stale. The lock
  graph should generate inventory while humans review licence, maintenance,
  security, binary, cost, and replacement-boundary evidence.
- **Cheapest validation:** run `make dependency-audit` from a clean checkout and
  fail `make verify-all` on any manifest/lock/register mismatch or incomplete
  review field.
- **Current evidence:** register schema exists; no accepted generated inventory
  or dependency audit result is asserted.

## 2026-08-09 — A-0008: no repository licence is inferred

- **Decision:** do not infer a project licence from the hackathon's
  “open-source” wording or from dependency licences. Withhold any public-source
  licence-compliance claim until an explicit repository licence and complete
  data/dependency licence register exist.
- **Reasoning:** source visibility and permission to copy, modify, or distribute
  are different claims. Inventing a licence would exceed this documentation
  slice and could conflict with data obligations.
- **Cheapest validation:** inspect the user-approved root licence, run the
  dependency/data licence gate, and bind the result to the release manifest.
- **Current evidence:** no positive licence-compliance claim is made; this is not
  an external blocker for non-licensing Tier-0 work.

## 2026-08-09 — A-0009: MIT foundation licence (supersedes A-0008)

- **Decision:** adopt the root MIT `LICENSE` for repository material that its
  contributors have authority to license, pending an explicit user override.
  This supersedes A-0008's temporary choice to withhold a repository licence.
- **Reasoning:** `HACKATHON.md` requires a public open-source submission, and
  `GOAL.md` directs agents to choose the safest reversible interpretation of a
  non-blocking ambiguity. MIT provides a clear permissive default without
  inventing a product name or a partnership claim.
- **Boundary:** the repository licence does not relicense third-party source,
  dependency code, provider data, freeze frames, video, fonts, images, or other
  assets. Each retains its own licence/provenance and can enter a release only
  through the applicable licence gate. No ownership or legal-compliance claim is
  inferred from adding the file.
- **Cheapest validation:** user review of the root `LICENSE`, followed by the
  generated dependency/data licence registers and a release-content scan that
  maps every shipped file to a compatible licence/provenance record.
- **Current evidence:** the root `LICENSE` records the reversible selection;
  release-wide licence compatibility remains unverified.
