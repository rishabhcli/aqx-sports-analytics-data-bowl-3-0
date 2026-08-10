# Tier 0 threat analysis: loopback runtime and untrusted inputs

- **Assessment date:** 2026-08-09
- **Architecture decision:** `adr/ADR-0002-loopback-services-and-untrusted-boundaries.md`
- **Current posture:** design accepted; control verification has not been run or recorded by this documentation slice
- **Production status:** not yet in production

## Scope

This analysis covers the local runtime introduced by the executable repository
contract:

- FastAPI artifact/status service on `127.0.0.1:4130`;
- React/Vite viewer on `127.0.0.1:4131`;
- Playwright production-build harness on `127.0.0.1:4132`;
- read-only generated-evidence server on `127.0.0.1:4133`;
- `ports.env`, `.dev/` lifecycle state, subprocess supervision, logs, caches,
  and browser profile;
- future provider JSON and immutable analysis-artifact file boundaries; and
- browser/API runtime contracts and cross-origin traffic.

This document does not authorize a public endpoint, production credentials,
restricted video, arbitrary uploads, archives, executable notebooks, a database,
or an external side effect. Adding one is a threat-model refresh trigger before
implementation.

## Security objectives

1. A local or remote caller cannot make an unverified analytical claim appear
   valid, current, supported, or immutable.
2. Provider input cannot bypass schema, provenance, unit, visibility, or size
   validation and reach domain geometry as trusted state.
3. The browser renders exactly the validated served artifact and cannot execute
   provider-controlled content or recompute a substitute metric.
4. Lifecycle commands never bind outside the allocation, kill an unrelated
   process, trust a foreign listener, or leave a partial success hidden.
5. Evidence is regenerable, read-only when served, content-addressed, and free
   of credentials, restricted media, and private local paths.
6. Failure is bounded, observable, and represented as refusal/degraded state,
   never as green readiness or fabricated output.

## Assets and data classification

| Asset | Security property | Classification and handling |
|---|---|---|
| Metric definitions, context filters, schemas | Integrity, immutability, version traceability | Repository/release data; changes require version and tests |
| Analysis artifacts and digests | Integrity, provenance, availability | Potentially publishable only when source licence allows; never mutable in place |
| Provider events and freeze frames | Integrity, licence provenance, bounded retention | Untrusted input even if publicly downloadable; do not redistribute beyond licence |
| Restricted video or clip references | Confidentiality/licence control | References only unless redistribution is explicitly permitted; raw restricted media is excluded from evidence |
| Held-out manifests and outcomes | Integrity, separation from tuning | Immutable evaluation input; overlap invalidates the claim |
| PID/owner records and ports | Integrity and freshness | Local authority-bearing control data; private to the repository |
| Logs, traces, screenshots, reports | Confidentiality and integrity | Sanitized evidence only; no secrets, raw records, full environment, or private paths |
| Credentials | Confidentiality and least privilege | Not required for Tier 0 local runtime; never stored in repository or evidence |

## Actors and capabilities

- **Expected developer/CI process:** can read the checkout and invoke Make
  targets; is still capable of passing malformed input accidentally.
- **Sibling repository process:** can bind loopback ports and reuse common
  process/container/cache namespaces; must never be killed or trusted.
- **Malicious local process:** can race port/PID state, issue HTTP requests, and
  attempt symlink or path attacks within the developer account's access.
- **Malicious web page or browser extension:** can attempt cross-origin or
  loopback requests and inject content into browser-visible data.
- **Malformed or adversarial provider file:** controls nested JSON values,
  counts, strings, coordinates, timestamps, and missing fields.
- **Compromised dependency/install source:** can alter transitive code, native
  binaries, install scripts, browser downloads, or CI action behavior.
- **Curious evidence viewer:** may request arbitrary paths or HTTP methods from
  `4133` and must receive only allowlisted generated files.

## Trust boundaries and data flows

```mermaid
flowchart LR
  P["Provider files (untrusted)"] --> D["packages/data validation boundary"]
  D --> B["Batch-owned typed domain"]
  B --> A["Immutable content-addressed artifact"]
  A --> API["FastAPI :4130"]
  API --> W["Runtime decoder in viewer"]
  W --> UI["React renderer :4131 or :4132"]
  C["Make lifecycle and ports.env"] --> S["Supervisor and .dev ownership state"]
  S --> API
  S --> UI
  E["Committed evidence generator"] --> R["Allowlisted evidence files"]
  R --> ES["Read-only evidence server :4133"]
```

Trust changes only at the named validators. Network location, a public-data
label, a file extension, a content-type header, a digest-shaped filename, or a
previously successful run does not confer trust.

## Threat and control register

Status vocabulary:

- **Required:** design requirement with no pass claimed here.
- **Deferred boundary:** capability is not permitted until the listed design and
  tests exist.

| ID | Threat and impact | Required structural control | Required verification | Status |
|---|---|---|---|---|
| T0-01 | Framework default exposes a listener on the LAN or a forbidden port | Explicit `127.0.0.1` and fixed port in every start path; startup rejects overrides/fallback | Inspect listeners; negative host/port tests | Required |
| T0-02 | Foreign listener is mistaken for this repository and health passes | Preflight identifies holder; readiness validates exact service/schema/port plus per-run instance identity; foreign process is never reused | Foreign-listener test for every allocated port and wrong-identity readiness corpus | Required |
| T0-03 | PID reuse or stale file makes shutdown signal an unrelated process | Atomic owner record includes PID, group/session, high-resolution kernel start identity, normalized command, and per-run nonce; revalidate immediately before signaling | PID-reuse, argv/nonce mismatch, stale-record, and unrelated-process survival tests | Required |
| T0-04 | Port race occurs after preflight | Bind failure is terminal; no kill/fallback; partial startup rolls back only owned children | Race injection and partial-startup cleanup test | Required |
| T0-05 | Child/process group survives shutdown or forks during termination | Track owned private process group; re-enumerate after TERM; identity-checked escalation; require no group member and no listener before deleting record | Repeated up/down, TERM-fork, leader-exit, SIGKILL, and orphan detection | Required |
| T0-06 | Malicious `ports.env` or PID content executes shell or selects cleanup paths | Strict parsing; no shell evaluation; numeric/range/schema checks; fixed `.dev` roots | Injection, malformed value, and path escape tests | Required |
| T0-07 | Symlink beneath `.dev/` redirects writes/deletion outside repository | Refuse symlinked control directories/files; safe creation modes; fixed allowlisted cleanup paths | Symlink race/path tests | Required |
| T0-08 | TCP accept, generic JSON, or static health file creates false readiness | Side-effect-free dynamic readiness validates service/schema/port, per-run instance identity, capability, config, and required dependencies; degraded is non-ready | Dependency-failure, wrong-service/schema/instance, and malformed-readiness tests | Required |
| T0-09 | Loopback is treated as caller authentication | Host/origin allowlists, non-credentialed local CORS, safe methods, no sensitive local data; production requires real authn/authz | Cross-origin/Host tests and public-deployment gate | Required |
| T0-10 | Oversized, deeply nested, or high-cardinality HTTP input exhausts resources | Byte/header/depth/item/time/concurrency/rate budgets before domain logic; bounded error response | Boundary limit and slow/cancelled request tests | Required |
| T0-11 | Path traversal, encoding tricks, or symlink lets API read arbitrary files | Digest-only artifact IDs; canonical allowlisted root; no user path joins; reject symlinks and malformed encodings | Traversal matrix including encoded separators and symlinks | Required |
| T0-12 | Malformed provider schema is coerced and changes geometry | Strict versioned ingestion schema; explicit quarantine/refusal; unknown fields/version policy; no permissive fallback | Contract fixtures for missing, extra, wrong-type, drifted, and huge inputs | Required |
| T0-13 | Coordinates, units, direction, role, or missingness enter geometry ambiguously | Domain-tagged types and invariant assertions; validate before conversion; preserve observed/missing states | Named property tests and malformed-boundary tests in Tier 1 | Deferred boundary |
| T0-14 | Partial/cancelled analysis is published as immutable success | Write temporary output, validate complete manifest/digest, then atomic promotion; idempotent cleanup/restart | Cancellation and kill-at-stage tests | Deferred boundary |
| T0-15 | Browser accepts wrong schema or recomputes a plausible line | Runtime decoder rejects unsupported artifact; viewer consumes served geometry; no client domain algorithm | Contract drift and exact overlay E2E tests | Required |
| T0-16 | Provider strings execute as HTML/script or unsafe URL | Text rendering, URL allowlist, restrictive CSP, no raw HTML interpretation | XSS/URL corpus and CSP test | Required |
| T0-17 | Wildcard CORS or DNS/Host confusion enables drive-by access | Exact scheme/host/port origin allowlist; exact Host validation; no wildcard credentials | Browser-origin, preflight, and Host-header matrix | Required |
| T0-18 | Playwright races `dev:up`, reuses a foreign `4132`, or leaves a harness alive | Single ownership-aware `dev:e2e-server` contract and caller-owned teardown per ADR-0002 | No-holder, owned-holder, foreign-holder, stale-holder, and teardown tests | Required |
| T0-19 | Evidence server lists repository, executes active content/notebooks, follows a raced symlink, or accepts writes | Fixed `evidence/` root and static manifest; root-relative descriptor open with no-follow and post-open validation; bounded streaming/concurrency; GET/HEAD only; forced safe handling of HTML/SVG; no listing, kernels, upload, or delete | Method/path/listing/symlink-race/active-content/notebook/concurrency refusal tests | Required |
| T0-20 | Evidence or logs leak secrets, raw provider data, private paths, or injected control characters | Structured allowlisted fields; sanitization and secret scan before atomic evidence promotion | Redaction corpus, log injection, and evidence scan | Required |
| T0-21 | Mutable or compromised dependency differs between local and CI | Exact pins/integrity, frozen locks, SHA-pinned actions, audited native/browser payloads, SBOM | `make dependency-audit`, frozen clean install, provenance check | Required |
| T0-22 | Empty tests, ignored warnings, or no-op targets report green | Strict zero-test/warning/error policy; canonical Make graph; no ignored failure status | Mutation/negative command-contract tests | Required |
| T0-23 | Clean-checkout claim actually uses dirty uncommitted input | Evidence metadata records source commit and clean state; release evidence generated in isolated checkout/CI | Dirty-tree rejection and evidence provenance check | Required |
| T0-24 | Public individual-performance claim lacks sample/uncertainty context | Ranking refusal schema; UI/API cannot serialize rank without threshold and uncertainty evidence | Refusal tests and claim audit | Deferred boundary |
| T0-25 | Open-data label is mistaken for redistribution permission | Per-source licence/provenance record and release allowlist; restricted video excluded | Licence gate and artifact-content scan | Deferred boundary |
| T0-26 | Public deployment enables loopback assumptions via configuration only | Deployment is a separate typed capability requiring authn/authz, TLS, rate policy, secret store, and refreshed threat model | Startup refusal and deployment review evidence | Deferred boundary |

## Boundary-specific requirements

### `4130` FastAPI artifact service

- Initially expose only typed health/readiness/status and read-only immutable
  artifact retrieval that has a declared schema and content digest.
- Do not ingest provider files, compute hidden features, mutate artifacts, or
  accept arbitrary filesystem paths from a request handler.
- Stable safe error codes cross the wire; stack traces and sensitive context do
  not.
- Authentication and authorization are mandatory before any non-loopback or
  non-public artifact deployment.

### `4131` React/Vite viewer

- Use only the exact local API origin and runtime-decode every response.
- Treat stale, partial, empty, unsupported, permission-denied, and failed state
  as distinct non-success outcomes.
- Render geometry from the artifact, not a browser reimplementation.
- Development tooling and source maps are not production artifacts.

### `4132` Playwright harness

- Serve the production React build under test, not the Vite dev transformation
  path.
- Follow ADR-0002's ownership-aware reuse and caller-owned teardown rules.
- Store the browser profile only at `.dev/pw-profile/`; never reuse a personal or
  sibling profile.
- Tests use synthetic/de-identified inputs and no saved account credentials.

### `4133` evidence server

- Serve only files admitted by an explicit generated-evidence manifest.
- Use read-only methods and response headers that prevent script execution and
  MIME sniffing where the artifact is data.
- Never run notebooks, render arbitrary Markdown/HTML with active content,
  browse parent directories, follow symlinks, or expose hidden files.
- Open root-relative file descriptors with no-follow semantics and validate the
  opened object to close check-then-open symlink races; bound index size,
  response bytes, request time, and concurrent streams.
- A missing or invalid manifest makes the server non-ready; it does not widen
  access to make the UI work.

### Provider and artifact files

- Apply byte, record, nesting, string-length, coordinate, time, and memory
  budgets before expensive conversion.
- Retain source URL/identifier, licence, retrieval time, raw digest, provider
  schema version, units, timezone, transformation version, and quarantine
  reason.
- Do not support archives, remote URLs, user uploads, or automatic schema
  coercion until a refreshed analysis and contract tests exist.

## Verification evidence matrix

The paths below are evidence requirements, not claims that results exist.

| Evidence class | Producer | Expected evidence location |
|---|---|---|
| Listener/interface and readiness matrix | committed dev lifecycle tests plus `make dev:health` | `evidence/tier-0/runtime/` |
| Lifecycle adversary matrix | integration tests for ports, PID identity, races, and cleanup | `evidence/tier-0/lifecycle/` |
| HTTP/file refusal matrix | API/contract/security tests | `evidence/tier-0/boundaries/` |
| Browser origin/XSS/contract results | Playwright and browser unit tests | `evidence/tier-0/browser/` |
| Evidence-server refusal results | service integration tests | `evidence/tier-0/evidence-server/` |
| Dependency/provenance scan | `make dependency-audit` and release checks | `evidence/dependencies/` |
| Sanitized full verification | clean-checkout `make verify-all` | `evidence/tier-0/verify-all/` |

Each artifact follows `docs/evidence-protocol.md`; a source path alone is not a
passing result.

## Residual risk and prohibited promotion

The design cannot prevent a malicious process running as the same macOS user
from reading every file that user can read. Tier 0 therefore keeps credentials,
restricted data, and real side effects out of the local runtime. Loopback-only
controls are not adequate for hostile multi-user hosting or the public internet.

No runtime, platform, API, viewer, input provider, metric, security control, or
deployment may be promoted to **supported** or **production** on the strength of
this analysis. Promotion requires the named tests, current regenerable evidence,
and the complete support/release gates.

## Refresh triggers

Re-run and version this analysis before adding or changing any:

- public/non-loopback listener, authentication, authorization, TLS, credential,
  cookie, or cross-origin policy;
- upload, archive, decompression, remote fetch, redirect, webhook, parser, or
  writable endpoint;
- database, cache, queue, object store, container, cloud target, background job,
  or other persistent/side-effecting owner;
- provider/schema, artifact contract, metric definition, model, executable
  notebook, or restricted media path;
- port, process supervisor, evidence format/server, logging field, dependency,
  build artifact, or supported platform; and
- security incident, failed control test, new adversary, or epoch threat-model
  pass.
