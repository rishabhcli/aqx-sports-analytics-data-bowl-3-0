import type { Connect, Plugin, PreviewServer, ViteDevServer } from "vite";
import { execFileSync } from "node:child_process";
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
} from "node:fs";
import { resolve } from "node:path";

const loopbackHost = "127.0.0.1";
const repositoryName = "aqx-sports-analytics-data-bowl-3-0";
const configuredPlaywrightProfile = process.env.AQX_PLAYWRIGHT_PROFILE;
const repositoryRoot =
  configuredPlaywrightProfile === undefined
    ? resolve(import.meta.dirname, "../..")
    : resolve(configuredPlaywrightProfile, "../..");
const playwrightHealthPrefix = "/health/playwright/";
const playwrightMarkerOwner = "playwright-webserver";
const playwrightMarkerMode = 0o600;
const privateDirectoryMode = 0o700;
const maximumMarkerBytes = 4 * 1024;
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const uuidV4Pattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type RuntimeMode = "development" | "production-build";
type RuntimeServer = PreviewServer | ViteDevServer;

interface RuntimeIdentity {
  instanceId: string;
  mode: RuntimeMode;
  port: number;
}

interface PlaywrightSessionMarker {
  bridge_pid: number;
  bridge_start_token: string;
  mode: "production-build";
  owner: typeof playwrightMarkerOwner;
  repository: typeof repositoryName;
  repository_root: string;
  schema_version: 1;
  service_instance_id: string;
  session_id: string;
}

function hasStableSnapshot(
  before: ReturnType<typeof fstatSync>,
  after: ReturnType<typeof fstatSync>,
): boolean {
  return (
    before.dev === after.dev &&
    before.ino === after.ino &&
    before.size === after.size &&
    before.mtimeMs === after.mtimeMs &&
    before.ctimeMs === after.ctimeMs
  );
}

function privatePlaywrightProfile(): string | undefined {
  const configuredProfile = process.env.AQX_PLAYWRIGHT_PROFILE;
  const expectedProfile = resolve(repositoryRoot, ".dev/pw-profile");
  const currentUid = process.getuid?.();
  if (
    configuredProfile === undefined ||
    currentUid === undefined ||
    resolve(configuredProfile) !== expectedProfile
  ) {
    return undefined;
  }
  try {
    if (realpathSync(configuredProfile) !== expectedProfile) {
      return undefined;
    }
    const profileStat = statSync(configuredProfile);
    if (
      !profileStat.isDirectory() ||
      profileStat.uid !== currentUid ||
      (profileStat.mode & 0o777) !== privateDirectoryMode
    ) {
      return undefined;
    }
  } catch {
    return undefined;
  }
  return expectedProfile;
}

function processStartToken(pid: number): string | undefined {
  if (process.platform === "linux") {
    try {
      const raw = readFileSync(`/proc/${String(pid)}/stat`, "utf8");
      const fieldsAfterName = raw.slice(raw.lastIndexOf(")") + 2).split(/\s+/);
      const startTicks = fieldsAfterName.at(19);
      const bootId = readFileSync(
        "/proc/sys/kernel/random/boot_id",
        "ascii",
      ).trim();
      if (
        startTicks === undefined ||
        !/^\d+$/.test(startTicks) ||
        bootId.length === 0
      ) {
        return undefined;
      }
      return `linux:${bootId}:${startTicks}`;
    } catch {
      return undefined;
    }
  }
  if (process.platform === "darwin") {
    try {
      const startedAt = execFileSync(
        "/bin/ps",
        ["-o", "lstart=", "-p", String(pid)],
        {
          encoding: "utf8",
          env: { ...process.env, LC_ALL: "C" },
          timeout: 1_000,
        },
      ).trim();
      if (startedAt.length === 0 || startedAt.length > 128) {
        return undefined;
      }
      return `darwin:${startedAt}`;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

function bridgeIsLive(marker: PlaywrightSessionMarker): boolean {
  if (marker.bridge_pid <= 1 || marker.bridge_pid === process.pid) {
    return false;
  }
  try {
    process.kill(marker.bridge_pid, 0);
  } catch {
    return false;
  }
  return processStartToken(marker.bridge_pid) === marker.bridge_start_token;
}

function parsePlaywrightMarker(
  raw: string,
  identity: RuntimeIdentity,
  sessionId: string,
): PlaywrightSessionMarker | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return undefined;
  }
  const record = parsed as Record<string, unknown>;
  const expectedFields = [
    "bridge_pid",
    "bridge_start_token",
    "mode",
    "owner",
    "repository",
    "repository_root",
    "schema_version",
    "service_instance_id",
    "session_id",
  ];
  if (
    JSON.stringify(Object.keys(record).sort()) !==
    JSON.stringify(expectedFields)
  ) {
    return undefined;
  }
  if (
    !Number.isSafeInteger(record.bridge_pid) ||
    typeof record.bridge_start_token !== "string" ||
    record.bridge_start_token.length === 0 ||
    record.bridge_start_token.length > 256 ||
    record.mode !== "production-build" ||
    record.owner !== playwrightMarkerOwner ||
    record.repository !== repositoryName ||
    record.repository_root !== repositoryRoot ||
    record.schema_version !== 1 ||
    record.service_instance_id !== identity.instanceId ||
    record.session_id !== sessionId
  ) {
    return undefined;
  }
  const marker: PlaywrightSessionMarker = {
    bridge_pid: record.bridge_pid as number,
    bridge_start_token: record.bridge_start_token,
    mode: "production-build",
    owner: playwrightMarkerOwner,
    repository: repositoryName,
    repository_root: repositoryRoot,
    schema_version: 1,
    service_instance_id: identity.instanceId,
    session_id: sessionId,
  };
  // The bridge emits one canonical document. Requiring the exact bytes also
  // rejects duplicate JSON keys, alternate encodings, and appended content.
  if (raw !== `${JSON.stringify(marker)}\n` || !bridgeIsLive(marker)) {
    return undefined;
  }
  return marker;
}

function loadPlaywrightMarker(
  identity: RuntimeIdentity,
  sessionId: string,
): PlaywrightSessionMarker | undefined {
  const profile = privatePlaywrightProfile();
  if (profile === undefined) {
    return undefined;
  }
  const markerPath = resolve(profile, `playwright-session-${sessionId}.json`);
  let descriptor = -1;
  try {
    descriptor = openSync(
      markerPath,
      constants.O_RDONLY | constants.O_NOFOLLOW,
    );
    const before = fstatSync(descriptor);
    const currentUid = process.getuid?.();
    if (
      currentUid === undefined ||
      !before.isFile() ||
      before.uid !== currentUid ||
      (before.mode & 0o777) !== playwrightMarkerMode ||
      before.nlink !== 1 ||
      before.size <= 0 ||
      before.size > maximumMarkerBytes
    ) {
      return undefined;
    }
    const buffer = Buffer.alloc(maximumMarkerBytes + 1);
    let bytesRead = 0;
    while (bytesRead < buffer.length) {
      const count = readSync(
        descriptor,
        buffer,
        bytesRead,
        buffer.length - bytesRead,
        null,
      );
      if (count === 0) {
        break;
      }
      bytesRead += count;
    }
    const after = fstatSync(descriptor);
    if (
      bytesRead > maximumMarkerBytes ||
      bytesRead !== before.size ||
      !hasStableSnapshot(before, after)
    ) {
      return undefined;
    }
    return parsePlaywrightMarker(
      buffer.subarray(0, bytesRead).toString("utf8"),
      identity,
      sessionId,
    );
  } catch {
    return undefined;
  } finally {
    if (descriptor >= 0) {
      closeSync(descriptor);
    }
  }
}

function contentSecurityPolicy(mode: RuntimeMode): string {
  const developmentScriptPolicy =
    mode === "development"
      ? "script-src 'self' 'unsafe-inline';"
      : "script-src 'self';";
  const developmentStylePolicy =
    mode === "development"
      ? "style-src 'self' 'unsafe-inline';"
      : "style-src 'self';";
  const connectPolicy =
    mode === "development"
      ? "connect-src 'self' ws://127.0.0.1:4131;"
      : "connect-src 'self';";
  return [
    "default-src 'self';",
    "base-uri 'none';",
    connectPolicy,
    "font-src 'self';",
    "form-action 'none';",
    "frame-ancestors 'none';",
    "img-src 'self' data:;",
    "object-src 'none';",
    developmentScriptPolicy,
    developmentStylePolicy,
    "worker-src 'none';",
  ].join(" ");
}

function loadRuntimeIdentity(mode: RuntimeMode): RuntimeIdentity {
  const expectedPort = mode === "development" ? 4131 : 4132;
  const rawPort = process.env.AQX_PORT;
  const instanceId = process.env.AQX_DEV_INSTANCE_ID ?? "";
  const service = process.env.AQX_DEV_SERVICE;
  const expectedService = mode === "development" ? "web" : "playwright";

  if (rawPort !== String(expectedPort)) {
    throw new Error(`AQX_PORT must equal ${String(expectedPort)} for ${mode}`);
  }
  if (service !== expectedService) {
    throw new Error(
      `AQX_DEV_SERVICE must equal ${expectedService} for ${mode}`,
    );
  }
  if (!uuidPattern.test(instanceId)) {
    throw new Error("AQX_DEV_INSTANCE_ID must be a canonical UUID");
  }
  return { instanceId, mode, port: expectedPort };
}

function hasExactHostHeader(
  rawHeaders: readonly string[],
  expectedHost: string,
): boolean {
  if (rawHeaders.length % 2 !== 0) {
    return false;
  }

  let matched = false;
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = rawHeaders.at(index);
    const value = rawHeaders.at(index + 1);
    if (name === undefined || value === undefined) {
      return false;
    }
    if (name.toLowerCase() !== "host") {
      continue;
    }
    if (matched || value !== expectedHost) {
      return false;
    }
    matched = true;
  }
  return matched;
}

export function runtimeReadiness(
  identity: RuntimeIdentity,
): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    service: "viewer",
    status: "ready",
    mode: identity.mode,
    port: identity.port,
    instance_id: identity.instanceId,
  };
}

function playwrightReadiness(
  identity: RuntimeIdentity,
  marker: PlaywrightSessionMarker,
): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    service: "playwright-webserver",
    status: "ready",
    mode: identity.mode,
    port: identity.port,
    instance_id: identity.instanceId,
    session_id: marker.session_id,
    bridge_pid: marker.bridge_pid,
  };
}

function sendJson(
  response: Parameters<Connect.NextHandleFunction>[1],
  statusCode: number,
  payload: Record<string, unknown>,
): void {
  const body = JSON.stringify(payload);
  response.statusCode = statusCode;
  response.setHeader("Content-Type", "application/json; charset=utf-8");
  response.setHeader("Content-Length", String(Buffer.byteLength(body)));
  response.end(body);
}

function installBoundary(server: RuntimeServer, mode: RuntimeMode): void {
  const identity = loadRuntimeIdentity(mode);
  const expectedHost = `${loopbackHost}:${String(identity.port)}`;

  const boundary: Connect.NextHandleFunction = (request, response, next) => {
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Referrer-Policy", "no-referrer");
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Content-Security-Policy", contentSecurityPolicy(mode));

    if (!hasExactHostHeader(request.rawHeaders, expectedHost)) {
      sendJson(response, 400, {
        error: { code: "INVALID_HOST", retryable: false },
      });
      return;
    }

    if (request.url?.startsWith(playwrightHealthPrefix) === true) {
      const sessionId = request.url.slice(playwrightHealthPrefix.length);
      if (
        mode !== "production-build" ||
        request.method !== "GET" ||
        !uuidV4Pattern.test(sessionId)
      ) {
        sendJson(response, 404, {
          error: { code: "PLAYWRIGHT_SESSION_NOT_FOUND", retryable: false },
        });
        return;
      }
      const marker = loadPlaywrightMarker(identity, sessionId);
      if (marker === undefined) {
        sendJson(response, 503, {
          error: { code: "PLAYWRIGHT_SESSION_UNAVAILABLE", retryable: true },
        });
        return;
      }
      sendJson(response, 200, playwrightReadiness(identity, marker));
      return;
    }

    if (request.url === "/health/ready") {
      sendJson(response, 200, runtimeReadiness(identity));
      return;
    }
    next();
  };

  // Vite's own host check precedes plugin hooks and collapses duplicate Host
  // fields. Put the stricter raw-header boundary first so every HTTP request
  // receives the same fail-closed response without disabling Vite's fallback.
  server.middlewares.stack.unshift({ handle: boundary, route: "" });
}

export function runtimeBoundaryPlugin(): Plugin {
  return {
    name: "aqx-runtime-boundary",
    enforce: "pre",
    configureServer(server) {
      installBoundary(server, "development");
    },
    configurePreviewServer(server) {
      installBoundary(server, "production-build");
    },
  };
}
