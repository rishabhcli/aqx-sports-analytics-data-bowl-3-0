import { readFile, rm, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { resolve } from "node:path";

import { expect, test } from "./fixtures";

const repositoryName = "aqx-sports-analytics-data-bowl-3-0";
const repositoryRoot = resolve(import.meta.dirname, "../../../..");
const profilePath = resolve(repositoryRoot, ".dev/pw-profile");
const createdMarkerPaths = new Set<string>();

function markerPath(sessionId: string): string {
  return resolve(profilePath, `playwright-session-${sessionId}.json`);
}

async function writeTestMarker(sessionId: string, raw: string): Promise<void> {
  const path = markerPath(sessionId);
  await writeFile(path, raw, { encoding: "utf8", flag: "wx", mode: 0o600 });
  createdMarkerPaths.add(path);
}

test.afterEach(async () => {
  await Promise.all(
    [...createdMarkerPaths].map(async (path) => {
      await rm(path, { force: true });
      createdMarkerPaths.delete(path);
    }),
  );
});

test("foreground bridge exposes only its exact session readiness", async ({
  baseURL,
  request,
}) => {
  if (baseURL === undefined) {
    throw new Error("The fixed Playwright baseURL is required");
  }
  const sessionId = process.env.AQX_PLAYWRIGHT_SESSION_ID;
  if (sessionId === undefined) {
    throw new Error("The Playwright session identity is required");
  }
  const regularResponse = await request.get(`${baseURL}/health/ready`);
  const regularReadiness = (await regularResponse.json()) as Record<
    string,
    unknown
  >;
  const rawMarker = await readFile(markerPath(sessionId), "utf8");
  const marker = JSON.parse(rawMarker) as Record<string, unknown>;

  const response = await request.get(
    `${baseURL}/health/playwright/${sessionId}`,
  );

  expect(response.status()).toBe(200);
  expect(await response.json()).toEqual({
    schema_version: "1.0.0",
    service: "playwright-webserver",
    status: "ready",
    mode: "production-build",
    port: 4132,
    instance_id: regularReadiness.instance_id,
    session_id: sessionId,
    bridge_pid: marker.bridge_pid,
  });
});

test("missing, wrong, and duplicate markers never authorize readiness", async ({
  baseURL,
  request,
}) => {
  if (baseURL === undefined) {
    throw new Error("The fixed Playwright baseURL is required");
  }
  const regularResponse = await request.get(`${baseURL}/health/ready`);
  const regularReadiness = (await regularResponse.json()) as Record<
    string,
    unknown
  >;
  if (typeof regularReadiness.instance_id !== "string") {
    throw new Error("The viewer instance identity is required");
  }

  const missingSessionId = randomUUID();
  const missingResponse = await request.get(
    `${baseURL}/health/playwright/${missingSessionId}`,
  );
  expect(missingResponse.status()).toBe(503);

  const wrongSessionId = randomUUID();
  const wrongMarker = {
    bridge_pid: process.pid,
    bridge_start_token: "wrong-test-token",
    mode: "production-build",
    owner: "playwright-webserver",
    repository: repositoryName,
    repository_root: repositoryRoot,
    schema_version: 1,
    service_instance_id: regularReadiness.instance_id,
    session_id: randomUUID(),
  };
  await writeTestMarker(wrongSessionId, `${JSON.stringify(wrongMarker)}\n`);
  const wrongResponse = await request.get(
    `${baseURL}/health/playwright/${wrongSessionId}`,
  );
  expect(wrongResponse.status()).toBe(503);

  const duplicateSessionId = randomUUID();
  const duplicateMarker =
    `{"bridge_pid":${String(process.pid)},` +
    '"bridge_start_token":"duplicate-test-token",' +
    '"mode":"production-build","owner":"playwright-webserver",' +
    `"repository":"${repositoryName}",` +
    `"repository_root":${JSON.stringify(repositoryRoot)},` +
    '"schema_version":1,' +
    `"service_instance_id":"${regularReadiness.instance_id}",` +
    `"session_id":"${duplicateSessionId}",` +
    `"session_id":"${duplicateSessionId}"}\n`;
  await writeTestMarker(duplicateSessionId, duplicateMarker);
  const duplicateResponse = await request.get(
    `${baseURL}/health/playwright/${duplicateSessionId}`,
  );
  expect(duplicateResponse.status()).toBe(503);
});
