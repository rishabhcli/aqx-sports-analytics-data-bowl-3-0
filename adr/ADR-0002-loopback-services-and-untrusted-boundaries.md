# ADR-0002: Fail-closed loopback services and untrusted input boundaries

- **Status:** Accepted
- **Decision date:** 2026-08-09
- **Scope:** Local listeners, process lifecycle, HTTP/file trust boundaries, Playwright ownership, and the evidence server
- **Related analysis:** `docs/threat-model-tier0-runtime.md`

## Context

Tier 0 introduces four loopback HTTP services, parses configuration and PID
files, and establishes future provider/artifact inputs. Loopback reduces network
reachability; it does not authenticate callers. A malicious page, browser
extension, local process, malformed file, stale PID, or sibling repository can
still attack these boundaries. The host simultaneously runs fifteen sibling
repositories, so a permissive fallback or broad shutdown can destroy unrelated
work.

The port table also needs one lifecycle interpretation. `4131` is the live Vite
viewer, while `4132` is named as Playwright's `webServer`. They are not two names
for the same listener, and Playwright must not race `dev:up` for ownership.

## Decision

### Trust posture

Every HTTP request, header, path, query, JSON document, artifact, provider file,
environment value, `ports.env` value, PID record, browser payload, and generated
evidence path is untrusted until validated at its owning boundary. Binding to
`127.0.0.1` never substitutes for schema validation, authorization where data
requires it, resource limits, or output encoding.

The local surface is production-shaped but contains only synthetic,
de-identified, or licence-permitted data. It has no real-world side effects and
no production credentials. Public deployment requires a refreshed threat model,
server-side authentication/authorization design, TLS, origin policy, rate
policy, and deployment-specific secrets review.

### Fixed listeners

| Port | Local capability | Required posture |
|---:|---|---|
| `4130` | FastAPI artifact/status service | Read-only versioned contract; no hidden metric recomputation; bounded requests; safe error codes |
| `4131` | Vite viewer | Development assets only; strict API origin; runtime payload decoding; no analytics authority |
| `4132` | Playwright E2E harness | Serves the production React build under test; no dev fallback; repository-owned lifecycle |
| `4133` | Evidence server | Static, read-only allowlist of generated evidence; no notebook kernel, upload, write, directory listing, or arbitrary repository browsing |

Every listener binds only `127.0.0.1`, validates `Host`, and fails rather than
falling back to another interface or port. Browser cross-origin access is an
explicit least-privilege allowlist; wildcard origins and credentialed wildcard
CORS are prohibited.

### Process and port ownership

- `dev:preflight` validates the entire `4130-4139` block and reports every
  holder. It never terminates a process.
- `dev:up` creates repository-private runtime directories, starts only the four
  declared services, records PID, process-group/session identity, kernel start
  identity, normalized command, and a per-run nonce atomically, and rolls back
  every spawned child after any post-spawn or partial-startup failure.
- `dev:down` proves the complete live identity and ownership before signaling,
  handles stale records and PID reuse without broad matching, re-enumerates the
  owned process group after each signal so newly forked children cannot escape,
  and is idempotent.
- `dev:health` uses bounded application-level readiness contracts that validate
  exact service name, contract/schema version, expected port, per-run instance
  identity, and required capability/dependencies. A TCP accept, generic JSON,
  static file, or unconditional `200` is not readiness.
- No lifecycle path uses a broad process match, shared browser profile, shared
  cache, or unprefixed container/storage namespace.

Runtime files live beneath `.dev/`. Scripts reject symlinked control paths,
strictly parse values instead of evaluating shell content, use atomic writes,
and do not follow user-controlled paths for cleanup.

### Playwright `4132` lifecycle

Port `4132` is a production-build harness, distinct from Vite on `4131`.
`dev:up` and Playwright both call the same internal `make dev:e2e-server`
contract; there is never a second implementation or alternate port.

The internal contract is ownership-aware and idempotent:

1. If no process owns `4132`, the caller starts the harness and records who owns
   its lifetime.
2. If a healthy repository-owned harness already exists, Playwright may reuse
   it without starting another process.
3. If the listener is foreign, stale, or fails the exact readiness contract,
   startup fails. It is never killed or reused.
4. The caller that started a process is the caller responsible for stopping it.
   A Playwright-started child is torn down by Playwright; a `dev:up` child is
   stopped only by `dev:down`.

The Playwright configuration points explicitly at
`http://127.0.0.1:4132`, uses the repository-local browser profile, and may not
reuse an arbitrary server merely because the port answers.

### HTTP and file controls

- Runtime schemas reject unknown versions, unexpected fields where practical,
  invalid units, invalid state combinations, and oversized or deeply nested
  input before domain logic.
- Artifact identifiers are content digests with strict length/character rules;
  request paths are mapped through an allowlist and cannot select arbitrary
  filesystem paths.
- File ingestion opens only declared roots, rejects symlink/path traversal, and
  applies byte, record, depth, time, memory, and concurrency budgets. Archive or
  compression support requires a threat-model update before implementation.
- API timeouts and cancellation propagate to owned work. Partial work never
  becomes a successful immutable artifact.
- Structured logs use stable event names and safe fields. Raw bodies, provider
  records, credentials, complete environment values, private filesystem paths,
  and unvalidated correlation identifiers are not logged.
- Browser rendering treats strings as text, applies a restrictive content
  security policy, validates artifact contracts at runtime, and never converts
  provider content into executable markup.
- Readiness is capability-specific, identity-bound, and side-effect-free. It
  reports degraded or not-yet-supported state without implying analytics have
  run.
- File-serving code opens root-relative descriptors without following symlinks,
  validates the opened descriptor rather than a pre-open path, streams within
  byte/time/concurrency limits, and forces potentially active HTML/SVG content
  into a non-executable download/sandbox policy.

## Alternatives considered

### Treat loopback as trusted

Rejected. Local malware, extensions, drive-by web pages, and sibling processes
can reach or interfere with loopback services. It would also allow unsafe local
assumptions to leak into deployment.

### Bind all interfaces for easier device testing

Rejected. It violates `GOAL.md` §0A and exposes unfinished local services on the
LAN. Device testing requires a separate, explicitly approved boundary and port
policy within the repository allocation.

### Reuse the Vite listener for Playwright

Rejected. It tests a dev transformation path instead of the production React
artifact and leaves `4132` semantically undefined. The distinct harness makes
artifact-under-test and lifecycle ownership explicit.

### Executable notebook server on `4133`

Rejected. Kernel execution, arbitrary file browsing, token management, and
write APIs are unnecessary for reviewing generated evidence and create a much
larger remote-code and data-exposure surface.

### Kill any process holding a reserved port

Rejected. Port allocation is not proof of process ownership. A foreign holder
causes a clear failure and diagnostic, never termination.

## Consequences

- Local setup is more explicit and may refuse to start when a foreign process
  occupies any reserved port.
- Lifecycle implementation needs ownership metadata, race handling, and
  negative tests rather than simple PID files alone.
- The evidence server cannot run or edit notebooks; generation happens through
  committed commands before serving.
- Authentication remains required before any non-loopback deployment; this ADR
  does not promote loopback controls into a production security claim.
- Input limits may reject unusual but valid files. Limits are versioned and can
  be widened only with measured memory/time evidence.

## Reversal strategy

A service, port, or lifecycle change requires a superseding ADR, an update to
`ports.env`, namespace and threat-model review, and tests proving that unrelated
processes survive. A public deployment boundary requires a new security ADR and
cannot be enabled by changing only a host environment variable.

## Verification obligations

The controls are not considered implemented until committed tests prove:

- loopback-only binding and rejection of invalid host/origin values;
- foreign listener, stale PID, PID reuse, partial startup, repeated up/down,
  post-spawn failure, TERM-time child fork, readiness identity/timeout, and
  unrelated-process survival cases;
- exact `4132` ownership/reuse/teardown behavior;
- traversal, symlink, oversized input, malformed schema, log injection,
  cancellation, and unknown-version refusals;
- evidence-server write, directory-listing, notebook-execution, and non-allowlist
  path refusals; and
- redacted logs and a no-secret scan of generated evidence.

No such test result is asserted by this ADR. Results belong in regenerable
evidence and the append-only progress journal.
