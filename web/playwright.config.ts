import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./tests",
  workers: 1,
  use: {
    baseURL: process.env.POC_URL || "https://localhost:8443",
    ignoreHTTPSErrors: true,
  },
  reporter: "list",
});
