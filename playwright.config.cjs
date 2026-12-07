const { defineConfig } = require("@playwright/test");

module.exports = defineConfig({
    testDir: "./extension/e2e",
    projects: [
        { name: "mock", testIgnore: /(?:real_stack|passkey_flow)\.spec\.cjs$/ },
        { name: "real", testMatch: /(?:real_stack|passkey_flow)\.spec\.cjs$/ }
    ],
    fullyParallel: false,
    // Each file owns isolated browser profiles, vaults, ports, and coverage files.
    workers: process.env.CI ? 4 : 2,
    retries: process.env.CI ? 1 : 0,
    timeout: 30_000,
    use: {
        trace: "retain-on-failure",
        screenshot: "only-on-failure"
    },
    reporter: process.env.CI ? [["line"], ["html", { open: "never" }]] : "line"
});
