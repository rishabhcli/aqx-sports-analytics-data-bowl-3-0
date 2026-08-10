import { defineConfig } from "@playwright/test";
import { resolve } from "node:path";

const webPort = "4132";
const repositoryRoot = resolve(import.meta.dirname, "../..");

// This file is evaluated once per process: by the runner and again by every
// worker. Minting the identity here would give the worker a different value
// from the one the foreground bridge published, so the run identity is supplied
// by the invoking command and only read here.
const SESSION_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const playwrightSessionId = process.env.AQX_PLAYWRIGHT_SESSION_ID;
if (
  playwrightSessionId === undefined ||
  !SESSION_ID_PATTERN.test(playwrightSessionId)
) {
  throw new Error(
    "AQX_PLAYWRIGHT_SESSION_ID must be a version 4 UUID supplied by the invoking command",
  );
}

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  workers: 1,
  outputDir: resolve(repositoryRoot, ".dev/tmp/playwright-results"),
  reporter: [
    ["list"],
    [
      "html",
      {
        open: "never",
        outputFolder: resolve(repositoryRoot, ".dev/tmp/playwright-report"),
      },
    ],
  ],
  webServer: {
    command:
      "exec ./.venv/bin/python scripts/playwright_webserver.py serve " +
      `--session-id ${playwrightSessionId}`,
    cwd: repositoryRoot,
    url: `http://127.0.0.1:${webPort}/health/playwright/${playwrightSessionId}`,
    reuseExistingServer: false,
    timeout: 180_000,
    gracefulShutdown: { signal: "SIGTERM", timeout: 180_000 },
  },
  use: {
    baseURL: `http://127.0.0.1:${webPort}`,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
});
