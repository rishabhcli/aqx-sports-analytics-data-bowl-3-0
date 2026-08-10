import "@testing-library/jest-dom/vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App, type RepositoryStatus } from "./App";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("App evidence state", () => {
  it("shows the live non-production status without inventing analysis", async () => {
    const status: RepositoryStatus = {
      schema_version: "1.0.0",
      service: "artifact-api",
      production_status: "not_yet_in_production",
      artifact_state: "empty",
      analysis_artifact_count: 0,
      detail: "No versioned analysis artifacts have been published.",
    };
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify(status), {
          headers: { "Content-Type": "application/json" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(
      screen.getByText(/checking the artifact service/i),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("Not yet in production"),
    ).toBeInTheDocument();
    expect(screen.getByText("0")).toBeInTheDocument();
  });

  it("fails closed when the evidence source is unavailable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new TypeError("network offline")),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "No analytical result is shown while its evidence source is unreachable.",
    );
  });

  it("rejects an unsupported response contract", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ status: "ready" }), {
          headers: { "Content-Type": "application/json" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(
        "unsupported contract",
      );
    });
  });

  it("rejects a non-object status payload", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response("null", {
          headers: { "Content-Type": "application/json" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "unsupported contract",
    );
  });

  it.each([
    {
      schema_version: "1.0.0",
      service: "artifact-api",
      production_status: "not_yet_in_production",
      artifact_state: "published",
      analysis_artifact_count: 1,
      detail: "Validated artifacts exist.",
    },
    {
      schema_version: "1.0.0",
      service: "artifact-api",
      production_status: "not_yet_in_production",
      artifact_state: "empty",
      analysis_artifact_count: 0,
      detail: "No versioned analysis artifacts have been published.",
      unexpected: true,
    },
  ])("refuses unsupported positive or drifted status %#", async (payload) => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify(payload), {
          headers: { "Content-Type": "application/json" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "unsupported contract",
    );
  });

  it("times out a stalled status request", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(
        (_input: RequestInfo | URL, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () => {
              reject(new DOMException("aborted", "AbortError"));
            });
          }),
      ),
    );

    render(<App />);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });

    expect(screen.getByRole("alert")).toHaveTextContent(
      "status request timed out",
    );
  });

  it("refuses a non-JSON status response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response("not json", {
          headers: { "Content-Type": "text/plain" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "non-JSON response",
    );
  });

  it("refuses a response whose declared size exceeds the boundary", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response("{}", {
          headers: {
            "Content-Length": String(16 * 1024 + 1),
            "Content-Type": "application/json",
          },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent("size limit");
  });

  it("refuses an HTTP error before reading its body", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response("upstream unavailable", {
          headers: { "Content-Type": "text/plain" },
          status: 503,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "status request failed",
    );
  });

  it("refuses an empty JSON response body", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(null, {
          headers: { "Content-Type": "application/json" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "empty response",
    );
  });

  it("cancels and refuses an undeclared oversized response stream", async () => {
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({
      cancel,
      start(controller) {
        controller.enqueue(new Uint8Array(16 * 1024 + 1));
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(body, {
          headers: { "Content-Type": "application/json" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent("size limit");
    expect(cancel).toHaveBeenCalledOnce();
  });

  it("refuses invalid UTF-8 JSON", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(new Uint8Array([0xff]), {
          headers: { "Content-Type": "application/json" },
          status: 200,
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "invalid UTF-8 JSON",
    );
  });

  it("does not publish a failure after unmount cancellation", async () => {
    const fetchMock = vi.fn().mockImplementation(
      (_input: RequestInfo | URL, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          });
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const rendered = render(<App />);
    rendered.unmount();
    await act(async () => {
      await Promise.resolve();
    });

    expect(fetchMock).toHaveBeenCalledOnce();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
