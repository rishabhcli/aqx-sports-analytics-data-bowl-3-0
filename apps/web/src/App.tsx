import { useEffect, useState } from "react";

export interface RepositoryStatus {
  schema_version: "1.0.0";
  service: "artifact-api";
  production_status: "not_yet_in_production";
  artifact_state: "empty";
  analysis_artifact_count: 0;
  detail: "No versioned analysis artifacts have been published.";
}

type LoadState =
  | { kind: "loading" }
  | { kind: "ready"; status: RepositoryStatus }
  | { kind: "failed"; detail: string };

const STATUS_ENDPOINT = "/api/v1/system/status";
const STATUS_TIMEOUT_MS = 5_000;
const MAX_STATUS_BYTES = 16 * 1024;

class StatusBoundaryError extends Error {}

function parseRepositoryStatus(value: unknown): RepositoryStatus {
  if (typeof value !== "object" || value === null) {
    throw new StatusBoundaryError(
      "status endpoint returned an unsupported contract",
    );
  }
  const payload = value as Record<string, unknown>;
  if (
    Object.keys(payload).length !== 6 ||
    payload.schema_version !== "1.0.0" ||
    payload.service !== "artifact-api" ||
    payload.production_status !== "not_yet_in_production" ||
    payload.artifact_state !== "empty" ||
    payload.analysis_artifact_count !== 0 ||
    payload.detail !== "No versioned analysis artifacts have been published."
  ) {
    throw new StatusBoundaryError(
      "status endpoint returned an unsupported contract",
    );
  }
  return {
    schema_version: "1.0.0",
    service: "artifact-api",
    production_status: "not_yet_in_production",
    artifact_state: "empty",
    analysis_artifact_count: 0,
    detail: "No versioned analysis artifacts have been published.",
  };
}

async function readBoundedJson(response: Response): Promise<unknown> {
  const mediaType = response.headers
    .get("Content-Type")
    ?.split(";", 1)[0]
    ?.trim()
    .toLowerCase();
  if (mediaType !== "application/json" && !mediaType?.endsWith("+json")) {
    throw new StatusBoundaryError(
      "status endpoint returned a non-JSON response",
    );
  }
  const rawLength = response.headers.get("Content-Length");
  if (rawLength !== null) {
    const declaredLength = Number(rawLength);
    if (
      !Number.isSafeInteger(declaredLength) ||
      declaredLength < 0 ||
      declaredLength > MAX_STATUS_BYTES
    ) {
      throw new StatusBoundaryError(
        "status endpoint response exceeded the size limit",
      );
    }
  }
  if (response.body === null) {
    throw new StatusBoundaryError("status endpoint returned an empty response");
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let result = await reader.read();
  while (!result.done) {
    totalBytes += result.value.byteLength;
    if (totalBytes > MAX_STATUS_BYTES) {
      await reader.cancel();
      throw new StatusBoundaryError(
        "status endpoint response exceeded the size limit",
      );
    }
    chunks.push(result.value);
    result = await reader.read();
  }

  const payload = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    payload.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(payload),
    ) as unknown;
  } catch (error: unknown) {
    if (error instanceof SyntaxError || error instanceof TypeError) {
      throw new StatusBoundaryError(
        "status endpoint returned invalid UTF-8 JSON",
        {
          cause: error,
        },
      );
    }
    throw error;
  }
}

export function App(): React.JSX.Element {
  const [loadState, setLoadState] = useState<LoadState>({ kind: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    let mounted = true;
    let timedOut = false;
    const timeout = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, STATUS_TIMEOUT_MS);

    async function loadStatus(): Promise<void> {
      try {
        const response = await fetch(STATUS_ENDPOINT, {
          headers: { Accept: "application/json" },
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error(
            `status endpoint returned HTTP ${String(response.status)}`,
          );
        }
        const payload = parseRepositoryStatus(await readBoundedJson(response));
        setLoadState({ kind: "ready", status: payload });
      } catch (error: unknown) {
        if (!mounted) return;
        if (timedOut) {
          setLoadState({ kind: "failed", detail: "status request timed out" });
          return;
        }
        const detail =
          error instanceof StatusBoundaryError
            ? error.message
            : "status request failed";
        setLoadState({ kind: "failed", detail });
      } finally {
        window.clearTimeout(timeout);
      }
    }

    void loadStatus();
    return () => {
      mounted = false;
      window.clearTimeout(timeout);
      controller.abort();
    };
  }, []);

  return (
    <main>
      <header className="masthead">
        <p className="eyebrow">AQX Sports Analytics Data Bowl 3.0</p>
        <h1>Football back-line analysis</h1>
        <p className="lede">
          Signed defender deviation, camera-visibility exclusions, and
          offside-outcome validation&mdash;with evidence attached to every
          supported result.
        </p>
      </header>

      <section aria-labelledby="system-state-heading" className="status-panel">
        <div>
          <p className="section-index">SYSTEM / 00</p>
          <h2 id="system-state-heading">Current evidence state</h2>
        </div>

        {loadState.kind === "loading" ? (
          <p aria-live="polite" className="state state-loading">
            Checking the artifact service&hellip;
          </p>
        ) : null}

        {loadState.kind === "failed" ? (
          <div
            aria-live="assertive"
            className="state state-failed"
            role="alert"
          >
            <strong>Artifact service unavailable</strong>
            <span>
              No analytical result is shown while its evidence source is
              unreachable.
            </span>
            <code>{loadState.detail}</code>
          </div>
        ) : null}

        {loadState.kind === "ready" ? (
          <div aria-live="polite" className="state state-neutral">
            <strong>Not yet in production</strong>
            <span>{loadState.status.detail}</span>
            <dl>
              <div>
                <dt>Served analysis artifacts</dt>
                <dd>{loadState.status.analysis_artifact_count}</dd>
              </div>
              <div>
                <dt>Contract</dt>
                <dd>{loadState.status.schema_version}</dd>
              </div>
            </dl>
          </div>
        ) : null}
      </section>

      <section aria-labelledby="limitations-heading" className="limitations">
        <p className="section-index">LIMITS / 01</p>
        <h2 id="limitations-heading">
          Results remain unavailable until supported
        </h2>
        <p>
          The viewer refuses to rank players, draw a fitted line, or publish a
          validation number until versioned analysis artifacts pass visibility,
          sample-size, provenance, and held-out evaluation gates.
        </p>
      </section>
    </main>
  );
}
