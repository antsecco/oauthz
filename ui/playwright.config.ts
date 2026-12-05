import { defineConfig } from "@playwright/test";

// Browser tests against a running server (see scripts/e2e.sh, which starts
// one on a fresh database and sets E2E_BASE_URL, E2E_PAT_FILE, E2E_LOG).
export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  workers: 1,
  reporter: process.env.CI ? [["list"], ["html", { open: "never", outputFolder: "e2e-report" }]] : "list",
  use: {
    baseURL: process.env.E2E_BASE_URL ?? "http://localhost:8091",
    trace: "retain-on-failure",
  },
});
