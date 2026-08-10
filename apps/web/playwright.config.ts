import { defineConfig } from "@playwright/test";
import { randomUUID } from "node:crypto";
import { resolve } from "node:path";

const webPort = "4132";
const repositoryRoot = resolve(import.meta.dirname, "../..");
const playwrightSessionId = randomUUID();

// The worker inherits this non-secret correlation identity so boundary tests can
// prove that only this config invocation's foreground bridge opened readiness.
process.env.AQX_PLAYWRIGHT_SESSION_ID = playwrightSessionId;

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
