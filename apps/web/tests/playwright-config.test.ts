// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";

const CONFIG_MODULE = "../playwright.config.ts";
const SESSION_ID = "1e0f2b64-4c39-4a1e-9f3a-2b7c5d8e6a04";

async function loadConfig(): Promise<{
  webServer?: { command: string; url: string };
}> {
  vi.resetModules();
  const loaded = (await import(CONFIG_MODULE)) as {
    default: { webServer?: { command: string; url: string } };
  };
  return loaded.default;
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("the Playwright run identity", () => {
  it("is identical in every process that evaluates the config", async () => {
    // Playwright loads this file once in the runner and again in each worker.
    // A locally minted identity would make the worker read a session the
    // foreground bridge never published, and the readiness marker would appear
    // to be missing.
    vi.stubEnv("AQX_PLAYWRIGHT_SESSION_ID", SESSION_ID);

    const runner = await loadConfig();
    const worker = await loadConfig();

    expect(runner.webServer?.url).toBe(worker.webServer?.url);
    expect(runner.webServer?.url).toContain(SESSION_ID);
    expect(runner.webServer?.command).toContain(`--session-id ${SESSION_ID}`);
  });

  it("refuses to run without an identity from the invoking command", async () => {
    vi.stubEnv("AQX_PLAYWRIGHT_SESSION_ID", undefined);

    await expect(loadConfig()).rejects.toThrow(
      "AQX_PLAYWRIGHT_SESSION_ID must be a version 4 UUID",
    );
  });

  it("refuses an identity that is not a version 4 UUID", async () => {
    vi.stubEnv("AQX_PLAYWRIGHT_SESSION_ID", "not-a-uuid");

    await expect(loadConfig()).rejects.toThrow(
      "AQX_PLAYWRIGHT_SESSION_ID must be a version 4 UUID",
    );
  });
});
