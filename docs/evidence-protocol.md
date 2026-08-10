# Evidence protocol

> The repository's `evidence/` directory contains regenerable proof, not
> narrative claims, hand-edited results, or source fixtures. Its presence does
> not mean a gate has passed. This hand-authored protocol lives under `docs/`
> and is not itself evidence.

## Admission rule

An evidence artifact is admissible only when a committed, noninteractive
command regenerates it from declared immutable inputs with the exact repository
revision and toolchain recorded. A screenshot, copied console excerpt, remote
badge, or manually calculated number is not evidence on its own.

Every published metric, benchmark, support claim, release gate, and submission
claim must have:

1. a stable claim ID in the relevant claim/support register;
2. an immutable input manifest with digests and licence/provenance references;
3. a committed producer command;
4. the output plus machine-verifiable digest;
5. metadata binding output to source commit, clean-checkout state, toolchain,
   seed, environment, and producer outcome; and
6. a current verifier that fails if the result is missing, stale, malformed, or
   outside its declared threshold.

Unknown, partial, canceled, timed-out, unsupported, and failed generation are
terminal non-success outcomes. They are recorded as such and never promoted to
a successful artifact.

## Directory convention

```text
evidence/
  tier-0/<gate-or-surface>/<run-id>/
  evaluations/<metric-definition-version>/<run-id>/
  performance/<budget-version>/<run-id>/
  security/<assessment-version>/<run-id>/
  accessibility/<matrix-version>/<run-id>/
  dependencies/<run-id>/
  releases/<tag-or-commit>/<run-id>/
```

`run-id` is deterministic when the same immutable inputs can produce identical
bytes; otherwise it includes a UTC timestamp plus the source commit while the
metadata explains the nondeterministic field. Directory names contain no user
names, home paths, branch-only authority, credentials, player names, or secret
values.

## Required metadata

Tier 0 uses one representation only: every primary artifact, including JSON and
text, has a sibling `<artifact>.meta.json`. This avoids the impossible
self-digest cycle created by embedding a full-file digest inside the file being
digested. A sidecar is itself manifest-served and hashed, but does not require a
recursive sidecar; its typed contents bind exactly one primary artifact.

The sidecar is UTF-8 JSON with no duplicate, unknown, or missing fields and
exactly this `evidence-metadata/v1` shape. Duplicate object keys at any nesting
depth are invalid rather than being interpreted with last-key-wins semantics:

```json
{
  "schema_version": "evidence-metadata/v1",
  "claim_ids": ["<stable-claim-id>"],
  "producer_command": "<exact repository-root command>",
  "producer_exit_code": 0,
  "source_commit": "<40 lowercase hexadecimal characters>",
  "source_tree": "clean",
  "generated_at_utc": "<YYYY-MM-DDTHH:MM:SSZ>",
  "environment": {
    "support_matrix_id": "<claim ID or matrix revision>",
    "os": "<normalized name and version>",
    "architecture": "<normalized architecture>"
  },
  "toolchain": {
    "python": "<exact version or not-used>",
    "uv": "<exact version or not-used>",
    "node": "<exact version or not-used>",
    "pnpm": "<exact version or not-used>"
  },
  "seed": {
    "value": "none",
    "reason_if_none": "<why randomness is absent>"
  },
  "inputs": [
    {
      "path": "<repository-relative immutable input>",
      "sha256": "<64 lowercase hexadecimal characters>"
    }
  ],
  "outputs": [
    {
      "path": "<evidence-root-relative primary artifact path>",
      "media_type": "<safe IANA media type>",
      "sha256": "<64 lowercase hexadecimal characters>",
      "bytes": 123
    }
  ],
  "threshold_or_oracle": "<versioned criterion and result>",
  "sanitization": {
    "command": "<committed scan command>",
    "result": "passed"
  }
}
```

An artifact using randomness records a nonnegative integer seed and JSON `null`
for `reason_if_none`. A value of `"none"` is valid only with a nonempty reason
showing the producer is deterministic and consumes no random source. `inputs`
contains 1–128 unique entries in canonical path order. Every input path is
opened repository-relative without following symlinks and every digest is
recalculated. Inputs cannot name generated `evidence/`, Git-administration
`.git/`, or runtime-scratch `.dev/` state. Output path, media type, byte count,
and digest must exactly match the primary artifact. The declared source
revision must still reproduce the current non-`evidence/` tree, and that tree
must have no staged, unstaged, or untracked changes; a later commit containing
only generated evidence therefore does not create an impossible commit-hash
cycle. `generated_at_utc` is stable run metadata, not check-invocation time;
deterministic producers derive or preserve it from their immutable run inputs
rather than reading the wall clock during regeneration.

## Producer contract

Every producer:

- runs from the repository root in a clean checkout and refuses a dirty source
  tree for release/published evidence;
- selects the exact supported toolchain and frozen dependency graph;
- reads only inputs named by an immutable manifest and verifies their digests
  before computation;
- writes into a repository-local temporary directory, validates all outputs,
  scans them for prohibited content, and atomically promotes the complete set;
- uses bounded time, memory, disk, network, concurrency, and output size;
- propagates cancellation and removes incomplete temporary output
  idempotently;
- records stable safe errors without credentials, raw restricted data, or full
  private paths; and
- exits nonzero if the oracle fails, a required artifact is absent, metadata
  disagrees, or sanitization fails.

A producer may use downloaded public inputs only when a committed manifest pins
the source URL/identifier, retrieval policy, licence/provenance record, and
content digest. “Latest” and mutable URLs are not immutable inputs.

## Review and immutability

- Generated artifacts are never edited by hand. Change the producer or input,
  generate a new run, and preserve the superseded artifact when a published
  claim cites it.
- A current pointer, when used, is generated from a claim registry and resolves
  to an immutable run. It is not evidence by itself.
- Verification recalculates hashes, validates metadata and source revision,
  checks the declared oracle/threshold, and confirms that the claim text does
  not exceed what the artifact proves.
- Remote CI/deployment URLs are recorded in `PROGRESS.md` and release metadata.
  A remote URL alone is not locally regenerable evidence; the local artifact
  still records the command and checked revision.
- Evidence generated from a working tree, an unpinned dependency, an expired
  review, or a different commit is marked stale and cannot support a current
  claim.

## Prohibited content

Do not place any of the following beneath `evidence/`:

- API keys, passwords, cookies, authorization headers, credentials, private
  environment values, or secret-bearing logs;
- absolute home-directory paths, account identifiers, private browser profiles,
  or unrelated sibling-repository state;
- restricted match video, unlicensed assets, or provider data whose licence
  does not permit redistribution;
- raw user content, full provider records, private locations, or sensitive
  identifiers not required by an approved evidence-retention policy;
- hand-authored metric output, fabricated results, static hero data presented
  as live, or screenshots implying functionality not implemented in the source
  commit;
- caches, virtual environments, build intermediates, PID files, or dependency
  stores; or
- notebooks with untrusted executable output or hidden state. A notebook used
  as a producer must execute cleanly from immutable inputs and export a
  sanitized static result; the served evidence surface never starts a kernel.

## Read-only evidence server

The service on `127.0.0.1:4133` is a reviewer convenience, not an evidence
generator. It:

- serves only paths and digests admitted by a generated allowlist manifest;
- supports read-only `GET`/`HEAD` behavior required by the viewer and rejects
  every other method with the same security-header-bearing JSON `405`, and
  rejects writes, uploads, deletes, arbitrary query-to-path mapping, directory
  listing, symlink traversal, dotfiles, and files outside `evidence/`;
- requires exactly one `Host: 127.0.0.1:4133` field and rejects duplicate Host
  fields even when the first value is valid;
- opens allowlisted files root-relative with no-follow semantics, validates the
  opened descriptor rather than a pre-open path, and bounds index size,
  concurrent streams, response bytes, and request duration with both an idle
  socket timeout and an absolute per-request deadline that slow-drip bytes
  cannot refresh; Tier 0 fixes both deadlines at five seconds and admits at
  most eight concurrent request handlers;
- does not execute notebooks, templates, Markdown scripts, shell commands, or
  server-side code selected by a request;
- applies safe content types, `nosniff`, a restrictive content security policy,
  attachment/sandbox handling for potentially active HTML/SVG, and non-success
  readiness when the allowlist is invalid;
  and
- binds only to the ADR-0002 loopback/port contract.

The Tier 0 `evidence-manifest/v1` resource budget is 1 MiB for the encoded
manifest, 1,000 entries, 10 MiB for any one artifact, and **64 MiB
(67,108,864 bytes) for the sum of all declared artifact bytes**. The aggregate
includes metadata sidecars and every other manifest entry. Both manifest
parsing and generation reject an over-budget tree; the limit is not deferred
until a reviewer requests a file. This cap keeps a complete readiness digest
pass finite while allowing several maximum-sized diagnostic artifacts. Raising
it requires a threat-model refresh and measured evidence rather than a local
configuration override.

The manifest likewise rejects duplicate JSON object keys at every nesting
depth. Readiness proves that the private scratch boundary can create an
exclusive file, unlink its name, and `fsync` its still-open descriptor; merely
opening the scratch directory is insufficient. An absent path in an otherwise
valid manifest is a nonretryable `404`. Invalid manifest, artifact, or scratch
state before response headers is retryable `503`; failure after response
headers closes the connection rather than appending a contradictory error
body.

Manifest discovery additionally permits at most 512 directories including the
root, 2,048 discovered filesystem nodes, 12 relative path components, and 512
decoded characters per relative path. Empty directories count toward both the
directory and node budgets. Enumeration is streaming and stops at the node
budget before sorting, while the component cap bounds recursion. These are
deterministic work units rather than a machine-speed-dependent timeout.
Across all sidecars, validation additionally caps input references at 4,096,
unique repository inputs at 256, total uniquely hashed input bytes at 64 MiB,
and distinct source revisions at 32; repeated inputs reuse the verified digest.

`python scripts/generate_evidence_manifest.py --check` is non-mutating: it
revalidates every strict sidecar and input/output digest, deterministically
recomputes the canonical manifest bytes, and byte-compares them with the
committed `manifest.json`. Missing, handwritten, stale, differently formatted,
or drifted manifests fail. Server validation is required after this producer
check and cannot replace it.

For an artifact `GET` or `HEAD`, the server opens the source path once through
descriptor-relative no-follow traversal, then copies it into a bounded,
private, unlinked scratch descriptor while calculating the declared SHA-256.
It rejects a source whose identity or mutation-sensitive metadata changes
during that copy and verifies the completed snapshot before responding. `GET`
streams the digest-admitted snapshot in chunks of at most 64 KiB and rechecks
its digest as it streams; `HEAD` performs the same snapshot validation but
sends no body. The source pathname is never reopened between validation and
delivery, and a same-size in-place source mutation after admission cannot alter
the response bytes.

Serving an artifact does not make its claim true. The viewer must show the
artifact's metadata, source revision, current/stale state, and relevant
limitation where a user acts on the result.

## Initial state

At initialization, `evidence/manifest.json` may exist as the generated,
zero-entry allowlist for the read-only server. An empty index is not proof that
a gate ran or passed. This protocol remains governance under `docs/` and is not
a generated proof artifact. No build, test, CI, dependency, readiness, metric,
support, security, accessibility, performance, or production pass is claimed
until a producer creates a conforming run and the corresponding verifier
accepts it.
