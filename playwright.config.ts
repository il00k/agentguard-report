import { defineConfig } from "@playwright/test";

const port = 4173;

export default defineConfig({
  testDir: "tests/e2e",
  timeout: 30_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    permissions: ["clipboard-read", "clipboard-write"],
  },
  webServer: {
    command: `PORT=${String(port)} AGENTGUARD_DISABLE_GROK=1 AGENTGUARD_ENABLE_DEMO=1 AGENTGUARD_DATA=data/e2e TRIVY_CACHE_DIR=data/trivy-cache pnpm start`,
    url: `http://127.0.0.1:${port}/`,
    reuseExistingServer: !process.env.CI,
    timeout: 300_000,
  },
});
