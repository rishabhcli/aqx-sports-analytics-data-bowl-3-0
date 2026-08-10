import { chromium, test as base } from "@playwright/test";
import { resolve } from "node:path";

const repositoryRoot = resolve(import.meta.dirname, "../../../..");
const profilePath = resolve(repositoryRoot, ".dev/pw-profile");

export const test = base.extend({
  context: async ({ baseURL, browserName }, use) => {
    if (browserName !== "chromium") {
      throw new Error("Only the isolated Chromium profile is supported");
    }
    if (baseURL === undefined) {
      throw new Error("The fixed Playwright baseURL is required");
    }
    const context = await chromium.launchPersistentContext(profilePath, {
      baseURL,
      // The reviewed browser lock admits exactly the `chromium` and `ffmpeg`
      // archives. Selecting this channel keeps headless runs on that build
      // instead of the separately distributed headless shell, which is not
      // admitted and would not be integrity-checked.
      channel: "chromium",
      headless: true,
      serviceWorkers: "block",
    });
    await use(context);
    await context.close();
  },
});

export { expect } from "@playwright/test";
