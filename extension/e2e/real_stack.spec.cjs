const { test: base, expect } = require("@playwright/test");
const childProcess = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { installNativeManifest, launchExtension } = require("./harness.cjs");

const PM_BINARY = path.resolve(__dirname, "../../target/debug/pm");
// The browser starts the bridge, which finds the service through pm's data directory.
const BRIDGE_BINARY = path.resolve(__dirname, "../../target/debug/pm-bridge");

function startFixture() {
    const server = http.createServer((_request, response) => {
        response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        response.end(`<!doctype html><html><body>
            <form id="login"><input id="username" autocomplete="username">
            <input id="password" type="password" autocomplete="current-password">
            <button type="submit">Sign in</button></form>
            <script>login.onsubmit = event => {
                event.preventDefault(); document.body.dataset.submitted = "yes";
            };</script>
        </body></html>`);
    });
    return new Promise(resolve => server.listen(0, "127.0.0.1", () => resolve(server)));
}

function runPm(environment, ...args) {
    return childProcess.execFileSync(PM_BINARY, args, {
        cwd: path.dirname(PM_BINARY),
        env: environment,
        encoding: "utf8",
        timeout: 15_000
    });
}

// Each test gets an isolated browser, native registration, server, and key vault.
// Teardown also runs if setup or an assertion fails.
const test = base.extend({
    realVault: async ({}, use) => {
        base.skip(process.platform !== "linux", "Real native-host integration runs on Linux");
        base.skip(!fs.existsSync(PM_BINARY) || !fs.existsSync(BRIDGE_BINARY), "Build target/debug/pm and pm-bridge first");
        const fixture = await startFixture();
        let browser, environment, started = false;
        try {
            const origin = `http://127.0.0.1:${fixture.address().port}`;
            browser = await launchExtension({ installHost: false });
            environment = {
                ...process.env,
                HOME: browser.testHome,
                XDG_CONFIG_HOME: path.join(browser.testHome, ".config"),
                XDG_DATA_HOME: path.join(browser.testHome, ".local", "share")
            };
            const keyPath = path.join(browser.temporaryRoot, "vault.key");
            const hostPath = path.join(browser.temporaryRoot, "pm-bridge");
            runPm(environment, "start"); started = true;
            runPm(environment, "new", "--locked", "--key", keyPath);
            fs.symlinkSync(BRIDGE_BINARY, hostPath);
            installNativeManifest(browser.testHome, browser.profile, browser.extensionId, hostPath);
            const stop = () => { runPm(environment, "kill"); started = false; };
            await use({ browser, environment, origin, keyPath, stop });
        } finally {
            if (started) { try { runPm(environment, "kill"); } catch (_) {} }
            try { await browser?.close(); }
            finally { await new Promise(resolve => fixture.close(resolve)); }
        }
    }
});

test("the extension saves through the real native host into a temporary vault", async ({ realVault }) => {
    test.setTimeout(90_000);
    const { browser, environment, origin, keyPath, stop } = realVault;
    runPm(environment, "unlock", "--key", keyPath, "--timeout", "0");
    const page = browser.context.pages()[0] || await browser.context.newPage();
    await page.goto(origin);
    await expect(page.getByRole("button", { name: "Choose saved credentials" }).first())
        .toBeVisible();
    await page.locator("#username").fill("real@example.com");
    await page.locator("#password").fill("real-native-password");
    const opened = browser.context.waitForEvent(
        "page", popup => popup.url().includes("credential_prompt.html")
    );
    await page.getByRole("button", { name: "Sign in" }).click();
    const prompt = await opened;
    await expect(prompt.locator("#credentials")).toBeVisible();
    await prompt.locator("#name").fill("Real Native Entry");
    await prompt.locator("#add").click();
    await expect.poll(() => prompt.isClosed()).toBe(true);

    const result = JSON.parse(runPm(
        environment, "--json", "get", "Real Native Entry"
    ));
    expect(result.ok).toBe(true);
    expect(result.data).toMatchObject({ username: "real@example.com", urls: expect.arrayContaining([origin]) });
    const secret = JSON.parse(runPm(
        environment, "--json", "get", "Real Native Entry",
        "--password-only"
    ));
    expect(secret).toMatchObject({ ok: true, data: "real-native-password" });

    await page.locator("#username").fill("");
    await page.locator("#password").fill("");
    const pickerOpened = browser.context.waitForEvent(
        "page", popup => popup.url().includes("picker.html")
    );
    await page.getByRole("button", { name: "Choose saved credentials" }).first().click();
    const picker = await pickerOpened;
    await expect(picker.locator("#destination")).toHaveText(`Fill on: ${origin}`);
    await picker.getByRole("option", { name: /Real Native Entry/ }).click();
    await expect(page.locator("#username")).toHaveValue("real@example.com");
    await expect(page.locator("#password")).toHaveValue("real-native-password");

    // Updating a password through the browser preserves the original URL,
    // including its path, and all additional URLs saved by the desktop/CLI.
    const savedUrl = `${origin}/saved-login`;
    runPm(environment, "update", "Real Native Entry",
        "--url", savedUrl, "--add-url", "https://alternate.example");
    await page.reload();
    await page.locator("#username").fill("real@example.com");
    await page.locator("#password").fill("real-updated-password");
    const updateOpened = browser.context.waitForEvent(
        "page", popup => popup.url().includes("credential_prompt.html")
    );
    await page.getByRole("button", { name: "Sign in" }).click();
    const update = await updateOpened;
    await update.locator("#update").click();
    await expect.poll(() => update.isClosed()).toBe(true);
    const updated = JSON.parse(runPm(environment, "--json", "get", "Real Native Entry"));
    expect(updated.data.urls).toEqual(expect.arrayContaining([savedUrl, "https://alternate.example"]));
    expect(JSON.parse(runPm(environment, "--json", "get", "Real Native Entry", "--password-only")))
        .toMatchObject({ ok: true, data: "real-updated-password" });

    const secondPickerOpened = browser.context.waitForEvent(
        "page", popup => popup.url().includes("picker.html")
    );
    await page.getByRole("button", { name: "Choose saved credentials" }).first().click();
    const secondPicker = await secondPickerOpened;
    await expect(secondPicker.getByRole("option", { name: /Real Native Entry/ })).toBeVisible();
    runPm(environment, "lock");
    await expect.poll(() => secondPicker.isClosed()).toBe(true);

    stop();
    await page.goto(origin);
    await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
    await page.locator("#username").fill("stopped@example.com");
    await page.locator("#password").fill("stopped-server-password");
    const automaticPrompts = [];
    browser.context.on("page", popup => automaticPrompts.push(popup));
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.locator("body")).toHaveAttribute("data-submitted", "yes");
    expect(automaticPrompts).toHaveLength(0);
});

test("a new password can update a login saved for another address, adding this site", async ({ realVault }) => {
    test.setTimeout(90_000);
    const { browser, environment, origin, keyPath } = realVault;
    runPm(environment, "unlock", "--key", keyPath, "--timeout", "0");
    // Saved earlier for a different address than the one the site now uses.
    childProcess.execFileSync(PM_BINARY, [
        "--password-stdin", "add", "--no-copy", "--name", "Old Address Login",
        "--username", "moved@example.com", "--url", "https://old.example.org/login"
    ], { cwd: path.dirname(PM_BINARY), env: environment, input: "old-password\n", timeout: 15_000 });

    const page = browser.context.pages()[0] || await browser.context.newPage();
    await page.goto(origin);
    await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
    await page.locator("#username").fill("moved@example.com");
    await page.locator("#password").fill("moved-new-password");
    const opened = browser.context.waitForEvent("page", popup => popup.url().includes("credential_prompt.html"));
    await page.getByRole("button", { name: "Sign in" }).click();
    const prompt = await opened;
    await expect(prompt.locator("#credentials")).toBeVisible();
    // Nothing is saved for this address, so only "save new" is offered at first.
    await expect(prompt.locator("#update")).toBeHidden();

    await prompt.getByRole("button", { name: "Update a different saved login…" }).click();
    await prompt.getByLabel("Find the saved login").fill("old address");
    await prompt.getByRole("button", { name: /Old Address Login/ }).click();
    await expect(prompt.locator("#update")).toHaveText("Update “Old Address Login”");
    await expect(prompt.locator("#updateNote")).toContainText("address will be added");
    await prompt.locator("#update").click();
    await expect.poll(() => prompt.isClosed()).toBe(true);

    const updated = JSON.parse(runPm(environment, "--json", "get", "Old Address Login"));
    expect(updated.data.urls).toEqual(expect.arrayContaining(["https://old.example.org/login", origin]));
    expect(updated.data.username).toBe("moved@example.com");
    expect(JSON.parse(runPm(environment, "--json", "get", "Old Address Login", "--password-only")))
        .toMatchObject({ ok: true, data: "moved-new-password" });
    const list = JSON.parse(runPm(environment, "--json", "list"));
    expect(list.data.length ?? list.data.items?.length).toBe(1);

    // The site now offers the login it was added to.
    await page.locator("#username").fill("");
    await page.locator("#password").fill("");
    const pickerOpened = browser.context.waitForEvent("page", popup => popup.url().includes("picker.html"));
    await page.getByRole("button", { name: "Choose saved credentials" }).first().click();
    const picker = await pickerOpened;
    await expect(picker.getByRole("option", { name: /Old Address Login/ })).toBeVisible();
});
