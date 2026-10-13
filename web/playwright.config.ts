import { defineConfig, devices } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PORT = Number(process.env.E2E_PORT ?? 8123);
const IDP_PORT = Number(process.env.E2E_IDP_PORT ?? 8125);
const DATA = join(tmpdir(), `securescan-e2e-${Date.now()}`);

export default defineConfig({
  testDir: "./e2e",
  testMatch: /.*\.spec\.ts/,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : [["list"]],
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: "retain-on-failure", screenshot: "only-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: "node e2e/fake-idp.mjs",
      url: `http://127.0.0.1:${IDP_PORT}/health`,
      reuseExistingServer: !process.env.CI,
      timeout: 20_000,
      env: { E2E_IDP_PORT: String(IDP_PORT) },
    },
    {
      // Serves the production build of the SPA and the API from one process, with a throw-away database.
      command: `${process.env.E2E_PYTHON ?? "python"} -m uvicorn securescan_server.main:app_factory --factory --host 127.0.0.1 --port ${PORT}`,
      cwd: "..",
      url: `http://127.0.0.1:${PORT}/healthz`,
      reuseExistingServer: !process.env.CI,
      timeout: 60_000,
      env: {
        SECURESCAN_WEB_DIST: "web/dist",
        SECURESCAN_DATA_DIR: DATA,
        SECURESCAN_DATABASE_URL: `sqlite:///${DATA.replace(/\\/g, "/")}/e2e.db`,
        SECURESCAN_LOG_LEVEL: "WARNING",
        SECURESCAN_LOG_JSON: "false",
        SECURESCAN_LOGIN_RATE_LIMIT: "500",
        // alert channels may point at a closed local port, so the tests can add one without any network
        SECURESCAN_NOTIFY_ALLOW_PRIVATE_HOSTS: "true",
        SECURESCAN_NOTIFY_ALLOW_INSECURE_HTTP: "true",
        SECURESCAN_NOTIFY_RETRY_DELAY_SECONDS: "0",
        // single sign-on against the fake provider in e2e/fake-idp.mjs
        SECURESCAN_OIDC_ISSUER: `http://127.0.0.1:${IDP_PORT}`,
        SECURESCAN_OIDC_CLIENT_ID: "e2e-client",
        SECURESCAN_OIDC_CLIENT_SECRET: "e2e-client-secret-that-is-long-enough-0123456789",
        SECURESCAN_OIDC_ALLOW_INSECURE_HTTP: "true",
        SECURESCAN_OIDC_BUTTON_LABEL: "Sign in with E2E IdP",
        SECURESCAN_PUBLIC_BASE_URL: `http://127.0.0.1:${PORT}`,
      },
    },
  ],
});
