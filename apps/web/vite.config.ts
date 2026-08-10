import react from "@vitejs/plugin-react";
import { resolve } from "node:path";
import { defineConfig } from "vitest/config";

import { runtimeBoundaryPlugin } from "./runtime-boundary.ts";

export default defineConfig({
  plugins: [runtimeBoundaryPlugin(), react()],
  server: {
    host: "127.0.0.1",
    port: 4131,
    strictPort: true,
    cors: false,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:4130",
        changeOrigin: true,
      },
    },
  },
  preview: {
    host: "127.0.0.1",
    port: 4132,
    strictPort: true,
    cors: false,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:4130",
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: "jsdom",
    exclude: ["tests/e2e/**", "node_modules/**"],
    coverage: {
      reportsDirectory: resolve(
        import.meta.dirname,
        "../../.dev/tmp/web-coverage",
      ),
      provider: "v8",
      reporter: ["text", "json-summary"],
      thresholds: {
        lines: 90,
        functions: 90,
        branches: 80,
        statements: 90,
      },
    },
  },
});
