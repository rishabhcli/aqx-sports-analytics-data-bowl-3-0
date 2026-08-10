import AxeBuilder from "@axe-core/playwright";
import { connect } from "node:net";

import { expect, test } from "./fixtures";

const rawRequestTimeoutMilliseconds = 2_000;

function sendRawRequest(port: number, request: string): Promise<string> {
  return new Promise((resolve, reject) => {
    let response = "";
    const socket = connect({ host: "127.0.0.1", port }, () => {
      socket.end(request);
    });
    socket.setEncoding("utf8");
    socket.setTimeout(rawRequestTimeoutMilliseconds, () => {
      socket.destroy(new Error("raw viewer request timed out"));
    });
    socket.on("data", (chunk: string) => {
      response += chunk;
    });
    socket.on("end", () => {
      resolve(response);
    });
    socket.on("error", reject);
  });
}

function parseRawJsonResponse(response: string): {
  body: unknown;
  headers: string;
  statusLine: string;
} {
  const separator = response.indexOf("\r\n\r\n");
  if (separator < 0) {
    throw new Error("raw viewer response has no header terminator");
  }
  const headers = response.slice(0, separator);
  const bodyText = response.slice(separator + 4);
  const statusLine = headers.split("\r\n", 1)[0];
  const body: unknown = JSON.parse(bodyText);
  return { body, headers, statusLine };
}

test("production harness rejects a foreign Host header", async ({
  baseURL,
  request,
}) => {
  if (baseURL === undefined) {
    throw new Error("The fixed Playwright baseURL is required");
  }
  const response = await request.get(`${baseURL}/health/ready`, {
    headers: { Host: "foreign.invalid" },
  });

  expect(response.status()).toBe(400);
  expect(await response.json()).toEqual({
    error: { code: "INVALID_HOST", retryable: false },
  });
});

test("viewer servers reject missing, foreign, and duplicate raw Host fields", async () => {
  for (const port of [4131, 4132]) {
    const expectedHost = `127.0.0.1:${String(port)}`;
    const cases = [
      {
        name: "missing",
        request: "GET /health/ready HTTP/1.0\r\nConnection: close\r\n\r\n",
      },
      {
        name: "foreign",
        request:
          "GET /health/ready HTTP/1.1\r\n" +
          `Host: foreign.invalid:${String(port)}\r\n` +
          "Connection: close\r\n\r\n",
      },
      {
        name: "duplicate",
        request:
          "GET /health/ready HTTP/1.1\r\n" +
          `Host: ${expectedHost}\r\n` +
          `Host: foreign.invalid:${String(port)}\r\n` +
          "Connection: close\r\n\r\n",
      },
    ];

    for (const testCase of cases) {
      const response = parseRawJsonResponse(
        await sendRawRequest(port, testCase.request),
      );
      expect(
        response.statusLine,
        `${testCase.name} Host on ${String(port)}`,
      ).toContain(" 400 ");
      expect(response.headers.toLowerCase()).toContain(
        "x-content-type-options: nosniff",
      );
      expect(response.body).toEqual({
        error: { code: "INVALID_HOST", retryable: false },
      });
    }
  }
});

test("production harness applies a restrictive browser policy", async ({
  baseURL,
  request,
}) => {
  if (baseURL === undefined) {
    throw new Error("The fixed Playwright baseURL is required");
  }
  const response = await request.get(baseURL);
  const policy = response.headers()["content-security-policy"];

  expect(policy).toContain("base-uri 'none'");
  expect(policy).toContain("frame-ancestors 'none'");
  expect(policy).toContain("object-src 'none'");
  expect(policy).toContain("script-src 'self'");
  expect(policy).not.toContain("unsafe-inline");
});

test("viewer servers do not grant cross-origin reads", async ({ request }) => {
  for (const port of [4131, 4132]) {
    const url = `http://127.0.0.1:${String(port)}/health/ready`;
    const hostileOrigin = "http://localhost:4139";
    const getResponse = await request.get(url, {
      headers: { Origin: hostileOrigin },
    });
    const preflightResponse = await request.fetch(url, {
      method: "OPTIONS",
      headers: {
        Origin: hostileOrigin,
        "Access-Control-Request-Method": "GET",
      },
    });

    expect(
      getResponse.headers()["access-control-allow-origin"],
    ).toBeUndefined();
    expect(
      preflightResponse.headers()["access-control-allow-origin"],
    ).toBeUndefined();
  }
});

test("shows the truthful empty repository state from the live API", async ({
  page,
}) => {
  await page.goto("/");

  await expect(
    page.getByRole("heading", { name: "Football back-line analysis" }),
  ).toBeVisible();
  await expect(page.getByText("Not yet in production")).toBeVisible();
  await expect(page.getByText("Served analysis artifacts")).toBeVisible();
  await expect(page.locator("dd").filter({ hasText: /^0$/ })).toBeVisible();
});

test("fails closed when the artifact API is unavailable", async ({ page }) => {
  await page.route("**/api/v1/system/status", async (route) => {
    await route.abort("connectionfailed");
  });
  await page.goto("/");

  await expect(page.getByRole("alert")).toContainText(
    "Artifact service unavailable",
  );
  await expect(page.getByText("No analytical result is shown")).toBeVisible();
});

test("has a semantic main landmark and visible limitation", async ({
  page,
}) => {
  await page.goto("/");

  await expect(page.locator("main")).toHaveCount(1);
  await expect(
    page.getByRole("heading", {
      name: "Results remain unavailable until supported",
    }),
  ).toBeVisible();
});

test("has no detectable WCAG A or AA violations", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("Not yet in production")).toBeVisible();

  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();

  expect(results.violations).toEqual([]);
});
