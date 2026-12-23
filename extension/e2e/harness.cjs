const { chromium, expect } = require("@playwright/test");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createHash } = require("node:crypto");

const PROJECT_ROOT = path.resolve(__dirname, "../..");
const EXTENSION_PATH = path.join(PROJECT_ROOT, "extension");
const MOCK_HOST = path.join(__dirname, "native_host_mock.cjs");
const HOST_NAME = "com.myproject.password_manager";
const COVERAGE_DIR = process.env.PM_E2E_COVERAGE_DIR
    ? path.resolve(PROJECT_ROOT, process.env.PM_E2E_COVERAGE_DIR)
    : null;

function installNativeManifest(testHome, profile, extensionId, hostPath) {
    const manifest = JSON.stringify({
        name: HOST_NAME,
        description: "Password Manager end-to-end test host",
        path: hostPath,
        type: "stdio",
        allowed_origins: [`chrome-extension://${extensionId}/`]
    }, null, 2);
    const directories = [
        path.join(profile, "NativeMessagingHosts"),
        path.join(testHome, ".config", "chromium", "NativeMessagingHosts"),
        path.join(testHome, ".config", "google-chrome", "NativeMessagingHosts")
    ];
    for (const directory of directories) {
        fs.mkdirSync(directory, { recursive: true });
        fs.writeFileSync(path.join(directory, `${HOST_NAME}.json`), manifest);
    }
}

async function launchExtension(options = {}) {
    const temporaryRoot = fs.mkdtempSync(path.join(os.tmpdir(), "pm-browser-e2e-"));
    let context;
    try {
        const testExtensionPath = path.join(temporaryRoot, "extension");
        fs.cpSync(EXTENSION_PATH, testExtensionPath, { recursive: true });
        const testManifestPath = path.join(testExtensionPath, "manifest.json");
        const testManifest = JSON.parse(fs.readFileSync(testManifestPath, "utf8"));
        // Most local fixtures deliberately use HTTP. Tests can opt into the exact
        // production manifest to verify downgrade protection.
        if (options.allowHttp !== false) {
            testManifest.content_scripts[0].matches.push("http://*/*");
        }
        // In-page controls use closed shadow roots, which Playwright cannot reach.
        // A test-only content script runs first in the extension's isolated world
        // and opts the copied extension into open roots; page scripts cannot set
        // content-script globals, and the production manifest has no such script.
        fs.writeFileSync(
            path.join(testExtensionPath, "e2e_test_hooks.js"),
            "globalThis.__pmTestOpenShadowRoots = true;\n"
        );
        testManifest.content_scripts[0].js.unshift("e2e_test_hooks.js");
        fs.writeFileSync(testManifestPath, JSON.stringify(testManifest, null, 2));
        // Benchmarks may change the copy further (scripts/benchmark_extension_ui.cjs).
        options.prepare?.(testExtensionPath);
        const testHome = path.join(temporaryRoot, "home");
        const profile = path.join(temporaryRoot, "profile");
        const nativeLog = path.join(temporaryRoot, "native-messages.jsonl");
        fs.mkdirSync(testHome, { recursive: true });
        // Chrome derives the fixed ID from the manifest's public key. Register
        // the fixture before launch: the worker checks status during startup,
        // so installing after its event can cache "host not found" for 10 s.
        const expectedExtensionId = createHash("sha256")
            .update(Buffer.from(testManifest.key, "base64")).digest("hex").slice(0, 32)
            .replace(/[0-9a-f]/g, digit => String.fromCharCode(97 + parseInt(digit, 16)));
        if (options.installHost !== false) {
            const hostPath = options.hostPath || MOCK_HOST;
            fs.chmodSync(hostPath, 0o755);
            fs.mkdirSync(profile, { recursive: true, mode: 0o700 });
            installNativeManifest(testHome, profile, expectedExtensionId, hostPath);
        }
        context = await chromium.launchPersistentContext(profile, {
            // The Chromium channel supports extensions in headless mode, keeping
            // test windows and focus changes off the user's desktop.
            channel: "chromium",
            headless: process.env.PM_E2E_HEADED !== "1",
            env: {
                ...process.env,
                HOME: testHome,
                XDG_CONFIG_HOME: path.join(testHome, ".config"),
                XDG_DATA_HOME: path.join(testHome, ".local", "share"),
                PM_E2E_NATIVE_LOG: nativeLog,
                PM_E2E_NATIVE_MODE: options.mode || "normal",
                PM_E2E_NATIVE_ACCOUNTS: JSON.stringify(options.accounts || []),
                ...(options.env || {})
            },
            ignoreHTTPSErrors: options.ignoreHTTPSErrors === true,
            args: [
                `--disable-extensions-except=${testExtensionPath}`,
                `--load-extension=${testExtensionPath}`,
                ...(options.args || [])
            ]
        });
        const coveredPages = new Map();
        const completedCoverage = [];
        async function coverPage(page, restart = false) {
            if (!COVERAGE_DIR) return false;
            if (coveredPages.has(page)) {
                if (!restart) return coveredPages.get(page);
                if (await coveredPages.get(page)) {
                    completedCoverage.push(...await page.coverage.stopJSCoverage().catch(() => []));
                }
            }
            const started = page.coverage.startJSCoverage({ resetOnNavigation: false })
                .then(() => true, () => false);
            coveredPages.set(page, started);
            return started;
        }
        context.on("page", page => void coverPage(page));
        await Promise.all(context.pages().map(coverPage));
        let worker = context.serviceWorkers()[0];
        if (!worker) worker = await context.waitForEvent("serviceworker");
        const extensionId = new URL(worker.url()).host;
        if (extensionId !== expectedExtensionId) throw new Error("Fixture extension ID does not match its public key");
        return {
            context, extensionId, nativeLog, profile, temporaryRoot, testHome, coverPage,
            async close() {
                try {
                    if (COVERAGE_DIR) {
                        const coverage = [...completedCoverage];
                        for (const [page, started] of coveredPages) {
                            if (await started && !page.isClosed()) {
                                coverage.push(...await page.coverage.stopJSCoverage().catch(() => []));
                            }
                        }
                        fs.mkdirSync(COVERAGE_DIR, { recursive: true });
                        const name = `coverage-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.json`;
                        fs.writeFileSync(path.join(COVERAGE_DIR, name), JSON.stringify(coverage));
                    }
                } finally {
                    try { await context.close(); }
                    finally { fs.rmSync(temporaryRoot, { recursive: true, force: true }); }
                }
            }
        };
    } catch (error) {
        try { await context?.close(); }
        finally { fs.rmSync(temporaryRoot, { recursive: true, force: true }); }
        throw error;
    }
}

async function withExtension(options, run) {
    const browser = await launchExtension(options);
    try { return await run(browser); }
    finally { await browser.close(); }
}

function readNativeRequests(logPath) {
    if (!fs.existsSync(logPath)) return [];
    return fs.readFileSync(logPath, "utf8").trim().split("\n")
        .filter(Boolean).map(line => JSON.parse(line));
}

async function waitForNativeRequest(logPath, predicate) {
    let match = null;
    await expect.poll(() => {
        match = readNativeRequests(logPath).find(predicate) || null;
        return match;
    }).not.toBeNull();
    return match;
}

module.exports = {
    EXTENSION_PATH,
    HOST_NAME,
    installNativeManifest,
    launchExtension,
    withExtension,
    readNativeRequests,
    waitForNativeRequest
};
