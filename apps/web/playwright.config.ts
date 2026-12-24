import { defineConfig, devices } from "@playwright/test";

const baseURL = process.env.BASE_URL || "https://localhost:28080";

export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: [["list"]],
  use: {
    baseURL,
    ignoreHTTPSErrors: true,
    trace: "on-first-retry",
    ...devices["Desktop Chrome"],
  },
});
