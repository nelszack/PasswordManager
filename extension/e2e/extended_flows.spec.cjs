const { test: base, expect } = require("@playwright/test");
const http = require("node:http");
const { launchExtension, withExtension, readNativeRequests, waitForNativeRequest } = require("./harness.cjs");

function html(body, script = "") {
    return `<!doctype html><html><head><meta charset="utf-8"></head><body>${body}<script>${script}</script></body></html>`;
}

function fixture(pathname, port) {
    if (pathname === "/identity-names") return html(`
        <form><label>First name <input id="f1"></label>
        <label>Last name <input id="f2"></label></form>`);
    if (pathname === "/identity") return html(`
        <form><input id="fullName" autocomplete="name">
        <input id="email" autocomplete="email">
        <input id="address" autocomplete="address-line1"></form>`);
    if (pathname === "/iframe-card") return html(`<form><input id="card" autocomplete="cc-number"></form>`);
    if (pathname === "/iframe-card-cross") return html(
        `<iframe id="cardFrame" src="http://localhost:${port}/iframe-card" width="500" height="200"></iframe>`
    );
    if (pathname === "/spa") return html(`
        <main><label>Username <input id="username" autocomplete="username"></label>
        <button id="next" type="button">Next</button></main>`, `
        next.onclick = () => { document.querySelector("main").innerHTML =
            '<label>Password <input id="password" type="password" autocomplete="current-password"></label><button id="passwordNext" type="button">Next</button>';
            passwordNext.onclick = () => { document.querySelector("main").innerHTML =
                '<label>Authenticator code <input id="totp" autocomplete="one-time-code"></label>'; };
        };`);
    if (pathname === "/picker-username") return html(`
        <form><input id="username" autocomplete="username">
        <button id="next" type="button">Next</button></form>`, `
        next.onclick = () => location.assign('/picker-password');`);
    if (pathname === "/picker-password") return html(`
        <form><input id="password" type="password" autocomplete="current-password">
        <button id="next" type="button">Next</button></form>`, `
        next.onclick = () => location.assign('/totp');`);
    if (pathname === "/registration") return html(`
        <form id="register"><input id="email" type="email" autocomplete="username">
        <input id="newPassword" type="password" autocomplete="new-password">
        <input id="confirmPassword" type="password" autocomplete="new-password" aria-label="Confirm password">
        <button type="submit">Register</button></form>`, `register.onsubmit = event => event.preventDefault();`);
    if (pathname === "/duplicate") return html(`
        <form id="login"><input id="username" autocomplete="username">
        <input id="password" type="password" autocomplete="current-password">
        <button id="next" type="submit">Next</button></form>`, `
        login.addEventListener("submit", event => { event.preventDefault();
            login.dispatchEvent(new Event("duplicate-attempt")); });`);
    if (pathname === "/totp") return html(`<input id="totp" autocomplete="one-time-code">`);
    if (pathname === "/eye-toggle") return html(`
        <form id="login"><input id="username" autocomplete="username">
        <input id="password" type="password" autocomplete="current-password">
        <button id="eye" type="button" aria-label="Show password">&#128065;</button>
        <button id="plainToggle" type="button">&#9680;</button>
        <button id="submit" type="submit">Sign in</button></form>`, `
        const toggle = () => { password.type = password.type === "password" ? "text" : "password"; };
        eye.onclick = toggle;
        plainToggle.onclick = toggle;
        login.addEventListener("submit", event => { event.preventDefault(); document.body.dataset.submitted = "yes"; });`);
    if (pathname === "/div-signin") return html(`
        <main><label>Email <input id="username" autocomplete="username"></label>
        <label>Password <input id="password" type="password" autocomplete="current-password"></label>
        <div id="signin" tabindex="0">Sign in</div></main>`, `
        signin.onclick = () => location.assign("/totp");`);
    if (pathname === "/changing-role") return html(`
        <form><label>Address <input id="changing" autocomplete="street-address"></label></form>`, `
        window.changeToLogin = () => {
            changing.autocomplete = "username";
            changing.setAttribute("aria-label", "Username");
            document.querySelector("form").insertAdjacentHTML(
                "beforeend", '<input type="password" autocomplete="current-password">'
            );
        };`);
    if (pathname === "/dynamic-controls") return html(`
        <form id="dynamicForm" hidden>
          <input id="dynamicUsername" autocomplete="username">
          <input id="dynamicPassword" type="password" autocomplete="current-password">
          <input id="newPassword" type="password" autocomplete="new-password">
          <input id="confirmPassword" type="password" autocomplete="new-password">
        </form>`);
    if (pathname === "/iframe-login") return html(`
        <form><input id="username" autocomplete="username">
        <input id="password" type="password" autocomplete="current-password"></form>`);
    if (pathname === "/iframe-same") return html(
        `<iframe id="loginFrame" src="/iframe-login" width="500" height="200"></iframe>`
    );
    if (pathname === "/iframe-cross") return html(
        `<iframe id="loginFrame" src="http://localhost:${port}/iframe-login" width="500" height="200"></iframe>`
    );
    if (pathname === "/dynamic-shadow") return html(`<div id="mount"></div>`, `
        setTimeout(() => {
            const host = document.createElement("section");
            host.id = "shadowHost";
            const root = host.attachShadow({ mode: "open" });
            const nested = document.createElement("article");
            const inner = nested.attachShadow({ mode: "open" });
            inner.innerHTML = '<form><input id="shadowUser" autocomplete="username"><input id="shadowPassword" type="password" autocomplete="current-password"><button type="submit">Sign in</button></form>';
            inner.querySelector("form").addEventListener("submit", event => event.preventDefault());
            root.append(nested);
            mount.appendChild(host);
        }, 100);
    `);
    return html(`
        <form id="login"><input id="username" autocomplete="username">
        <input id="password" type="password" autocomplete="current-password">
        <button id="submit" type="submit">Sign in</button></form>`, `
        login.addEventListener("submit", event => { event.preventDefault(); document.body.dataset.submitted = "yes"; });`);
}

function startServer() {
    const server = http.createServer((request, response) => {
        const port = server.address().port;
        response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        response.end(fixture(new URL(request.url, "http://fixture").pathname, port));
    });
    return new Promise(resolve => server.listen(0, "127.0.0.1", () => resolve(server)));
}

const test = base.extend({
    extensionOptions: [{}, { option: true }],
    isolatedExtension: async ({ extensionOptions }, use) => {
        base.skip(process.platform !== "linux");
        const server = await startServer();
        try {
            await withExtension(extensionOptions, async browser => {
                const origin = `http://127.0.0.1:${server.address().port}`;
                const page = browser.context.pages()[0] || await browser.context.newPage();
                await use({ browser, origin, page });
            });
        } finally {
            await new Promise(resolve => server.close(resolve));
        }
    }
});

async function openPicker(context, button) {
    const opened = context.waitForEvent("page", page => page.url().includes("picker.html"));
    await button.click();
    return opened;
}

async function openPrompt(context, button) {
    const opened = context.waitForEvent("page", page => page.url().includes("credential_prompt.html"));
    await button.click();
    return opened;
}

async function observeAutomaticPrompts(context) {
    const worker = context.serviceWorkers()[0];
    await worker.evaluate(() => {
        const { prompts } = globalThis.passwordManagerWorker;
        const open = prompts.open;
        prompts.open = async (...args) => {
            const result = await open(...args);
            globalThis.lastAutomaticPromptResult = result;
            return result;
        };
    });
    return worker;
}

// Each domain owns a worker fixture, including its native log and browser profile.
// Tests within a domain remain serial; independent domains can use other workers.
test.describe.configure({ mode: "parallel" });
// `env` adds native host settings; `moreAccounts(origin)` adds saved logins.
function extendedTests({ env = {}, moreAccounts = () => [] } = {}) {
    return test.extend({
        extendedFlow: [async ({}, use) => {
            const server = await startServer();
            const origin = `http://127.0.0.1:${server.address().port}`;
            let browser;
            try {
                browser = await launchExtension({ env: {
                    PM_E2E_NATIVE_AUTOFILL_ITEMS: JSON.stringify([
                        // The native host sends values the vault computed for each field role.
                        { id: 9, name: "Test Visa", kind: "payment-card", values: { "cc-number": "4111111111111111" } },
                        { id: 10, name: "Home identity", kind: "identity", username: "Alice Example", values: {
                            name: "Alice Example",
                            "given-name": "Alice",
                            "family-name": "Example",
                            email: "alice@example.com",
                            "address-line1": "123 Example Street"
                        } }
                    ]),
                    ...env
                }, accounts: [
                    { id: 7, name: "Alice", username: "alice@example.com", password: "saved-password", has_totp: true, domain: origin },
                    { id: 8, name: "Bob", username: "bob@example.com", password: "bob-password", has_totp: false, domain: origin },
                    // Saved under an older address, so lookups for this site never return it.
                    { id: 11, name: "Dana", username: "dana@example.com", password: "dana-old-password", has_totp: false,
                      domain: "https://old.example.org" },
                    ...moreAccounts(origin)
                ] });
                const page = browser.context.pages()[0] || await browser.context.newPage();
                await observeAutomaticPrompts(browser.context);
                await use({ server, origin, browser, page });
            } finally {
                try { await browser?.close(); }
                finally { await new Promise(resolve => server.close(resolve)); }
            }
        }, { scope: "worker" }]
    });
}
async function recordExtendedCoverage({ extendedFlow }) {
    const { browser, page } = extendedFlow;
    // Save content-script coverage before the next navigation discards its context.
    if (page && !page.isClosed()) await browser.coverPage(page, true);
}

test.describe("login selection", () => {
    const domainTest = extendedTests();
    domainTest.describe.configure({ mode: "serial", timeout: 90_000 });
    domainTest.skip(process.platform !== "linux");
    domainTest.afterEach(recordExtendedCoverage);
    domainTest("a changing input role replaces its picker instead of stacking controls", async ({ extendedFlow }) => {
        const { origin, page } = extendedFlow;
        await page.goto(`${origin}/changing-role`);
        await expect(page.getByRole("button", { name: "Choose identity" })).toHaveCount(1);
        await page.evaluate(() => window.changeToLogin());
        await expect(page.getByRole("button", { name: "Choose identity" })).toHaveCount(0);
        await expect(page.getByRole("button", { name: "Choose saved credentials" })).toHaveCount(2);
    });

    domainTest("submitting unchanged saved credentials proceeds without a save prompt", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/login`);
        const loginPicker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }).first());
        await loginPicker.getByRole("option", { name: /Alice/ }).click();
        await expect(page.locator("#username")).toHaveValue("alice@example.com");
        await expect(page.locator("#password")).toHaveValue("saved-password");
        await browser.context.serviceWorkers()[0].evaluate(() => { globalThis.lastAutomaticPromptResult = null; });
        await page.locator("#submit").click();
        await expect(page.locator("body")).toHaveAttribute("data-submitted", "yes");
        // Wait for the background request to finish before asserting no window.
        await expect.poll(() => browser.context.serviceWorkers()[0].evaluate(() =>
            globalThis.lastAutomaticPromptResult
        )).toEqual({ success: true, skipped: true });
        expect(browser.context.pages().filter(p => p.url().includes("credential_prompt.html") && !p.isClosed())).toHaveLength(0);
    });

    domainTest("selection fills the current password field after username handlers replace inputs", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/login`);
        await page.evaluate(() => {
            document.querySelector("#username").addEventListener("input", () => {
                const oldPassword = document.querySelector("#password");
                oldPassword.replaceWith(oldPassword.cloneNode());
            });
        });
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }).first());
        await picker.getByRole("option", { name: /Alice/ }).click();
        await expect(page.locator("#username")).toHaveValue("alice@example.com");
        await expect(page.locator("#password")).toHaveValue("saved-password");
    });

    domainTest("selection fills replacement inputs within the original form while the picker is open", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/login`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }).first());
        await page.evaluate(() => {
            for (const input of document.querySelectorAll("#login input")) {
                input.replaceWith(input.cloneNode());
            }
        });
        await picker.getByRole("option", { name: /Alice/ }).click();
        await expect(page.locator("#username")).toHaveValue("alice@example.com");
        await expect(page.locator("#password")).toHaveValue("saved-password");
    });

    domainTest("selection does not follow a removed form into another login form", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/login`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }).first());
        await page.evaluate(() => {
            const form = document.querySelector("#login");
            form.replaceWith(form.cloneNode(true));
        });
        await picker.getByRole("option", { name: /Alice/ }).click();
        await expect.poll(() => picker.isClosed()).toBe(true);
        await expect(page.locator("#username")).toHaveValue("");
        await expect(page.locator("#password")).toHaveValue("");
    });

    domainTest("login selection pairs the nearest username and password in a shared form", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/login`);
        await page.evaluate(() => {
            document.querySelector("form").insertAdjacentHTML("beforeend", `
                <input id="secondUsername" autocomplete="username">
                <input id="secondPassword" type="password" autocomplete="current-password">`);
        });
        const picker = await openPicker(browser.context, page.locator("#secondUsername + pm-field-control").getByRole("button"));
        await picker.getByRole("option", { name: /Alice/ }).click();
        await expect(page.locator("#secondUsername")).toHaveValue("alice@example.com");
        await expect(page.locator("#secondPassword")).toHaveValue("saved-password");
        await expect(page.locator("#username")).toHaveValue("");
        await expect(page.locator("#password")).toHaveValue("");
        const second = await openPicker(browser.context, page.locator("#secondPassword + pm-field-control").getByRole("button"));
        await second.getByRole("option", { name: /Bob/ }).click();
        await expect(page.locator("#secondUsername")).toHaveValue("bob@example.com");
        await expect(page.locator("#secondPassword")).toHaveValue("bob-password");
        await expect(page.locator("#username")).toHaveValue("");
        await page.locator("#secondPassword").fill("updated-second-password");
        const prompt = await openPrompt(browser.context, page.locator("#submit"));
        await expect(prompt.locator("#username")).toHaveValue("bob@example.com");
        await prompt.locator("#cancel").click();
    });

    domainTest("edited autofilled passwords still offer an update", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/login`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }).first());
        await picker.getByRole("option", { name: /Alice/ }).click();
        await expect(page.locator("#password")).toHaveValue("saved-password");
        await page.locator("#password").fill("edited-autofilled-password");
        const prompt = await openPrompt(browser.context, page.locator("#submit"));
        await expect(page.locator("body")).toHaveAttribute("data-submitted", "yes");
        await expect(prompt.locator("#status")).toContainText("already exists");
        await prompt.locator("#cancel").click();
    });

    domainTest("a selected login survives navigation to a password-only step without prompting", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/picker-username`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }));
        await picker.getByRole("option", { name: /Alice/ }).click();
        await expect(page.locator("#username")).toHaveValue("alice@example.com");
        await page.locator("#next").click();
        await expect(page).toHaveURL(`${origin}/picker-password`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" })).toBeVisible();
        await page.locator("#password").fill("saved-password");
        await browser.context.serviceWorkers()[0].evaluate(() => { globalThis.lastAutomaticPromptResult = null; });
        await page.locator("#next").click();
        await expect(page).toHaveURL(`${origin}/totp`);
        await expect(page.locator("#totp")).toBeVisible();
        await expect.poll(() => browser.context.serviceWorkers()[0].evaluate(() =>
            globalThis.lastAutomaticPromptResult
        )).toEqual({ success: true, skipped: true });
        expect(browser.context.pages().filter(p => p.url().includes("credential_prompt.html") && !p.isClosed())).toHaveLength(0);
    });

    domainTest("script-driven submits cannot trigger vault lookups or block the page", async ({ extendedFlow }) => {
        let { origin, browser, page } = extendedFlow;
        const previousPage = page;
        page = extendedFlow.page = await browser.context.newPage();
        await previousPage.close();
        const session = await browser.context.newCDPSession(page);
        for (const password of ["saved-password", "wrong-password"]) {
            await page.goto(`${origin}/login`);
            await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
            await session.send("Runtime.evaluate", {
                expression: `new Promise(resolve => {
                    const timer = setInterval(() => {
                        if (!navigator.userActivation.isActive) {
                            clearInterval(timer);
                            resolve();
                        }
                    }, 50);
                })`,
                userGesture: false,
                awaitPromise: true,
                timeout: 10_000
            });
            const readLookups = () => readNativeRequests(browser.nativeLog)
                .filter(request => request.action !== "status");
            const before = readLookups().length;
            const submitGuess = guess => {
                const active = navigator.userActivation.isActive;
                document.querySelector("#username").value = "alice@example.com";
                document.querySelector("#password").value = guess;
                document.querySelector("form").requestSubmit();
                window.dispatchEvent(new PageTransitionEvent("pagehide"));
                return { active, submitted: document.body.dataset.submitted };
            };
            // Playwright's page.evaluate grants a user gesture. Execute with
            // that flag disabled to reproduce an ordinary page script.
            const submitted = await session.send("Runtime.evaluate", {
                expression: `(${submitGuess.toString()})(${JSON.stringify(password)})`,
                userGesture: false,
                returnByValue: true
            });
            expect(submitted.result.value).toEqual({ active: false, submitted: "yes" });
            await browser.context.serviceWorkers()[0].evaluate(() => globalThis.passwordManagerWorker.status.refresh());
            expect(readLookups()).toHaveLength(before);
            expect(browser.context.pages().filter(p => p.url().includes("credential_prompt.html") && !p.isClosed())).toHaveLength(0);
        }
        await session.detach();
    });

});

test.describe("credential capture", () => {
    const domainTest = extendedTests();
    domainTest.describe.configure({ mode: "serial", timeout: 90_000 });
    domainTest.skip(process.platform !== "linux");
    domainTest.afterEach(recordExtendedCoverage);
    domainTest("a submitted username selects the matching update target", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/simple`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
        await page.locator("#username").fill("alice@example.com");
        await page.locator("#password").fill("alice-updated-password");
        const accountUpdate = await openPrompt(browser.context, page.locator("#submit"));
        await expect(accountUpdate.locator("#update")).toHaveText("Update “Alice”");
        await accountUpdate.locator("#update").click();
        const updateRequest = await waitForNativeRequest(browser.nativeLog, request =>
            request.action === "updateCredentials" && request.password === "alice-updated-password"
        );
        expect(updateRequest.entryId).toBe(7);
    });

    domainTest("updating another account from an unmatched username keeps that account's username", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/simple`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
        await page.locator("#username").fill("carol@example.com");
        await page.locator("#password").fill("carol-password");
        const prompt = await openPrompt(browser.context, page.locator("#submit"));
        await expect(prompt.locator("#status")).toContainText("No saved account has this username");
        await expect(prompt.locator("#update")).toHaveText("Update “Alice”");
        await expect(prompt.locator("#updateNote")).toHaveText(
            "Updating “Alice” changes only its password and keeps the username “alice@example.com”."
        );
        await prompt.locator("#update").click();
        const update = await waitForNativeRequest(browser.nativeLog, request =>
            request.action === "updateCredentials" && request.password === "carol-password"
        );
        expect(update).toMatchObject({ entryId: 7, username: "alice@example.com" });
    });

    domainTest("a new password can update a login saved for another site, which gains this site", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/simple`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
        await page.locator("#username").fill("dana@example.com");
        await page.locator("#password").fill("dana-new-password");
        const prompt = await openPrompt(browser.context, page.locator("#submit"));
        await expect(prompt.locator("#credentials")).toBeVisible();

        const choose = prompt.getByRole("button", { name: "Update a different saved login…" });
        const search = prompt.getByLabel("Find the saved login");
        await choose.click();
        await search.fill("nothing-matches");
        await expect(prompt.locator("#targetResults")).toContainText("No saved login matches.");
        // Escape closes the search, not the prompt; Enter never saves a new login.
        await search.press("Enter");
        await search.press("Escape");
        await expect(prompt.locator("#chooser")).toBeHidden();
        expect(prompt.isClosed()).toBe(false);

        await choose.click();
        await search.fill("dana");
        await prompt.getByRole("button", { name: /Dana/ }).click();
        await expect(prompt.locator("#update")).toHaveText("Update “Dana”");
        await expect(prompt.locator("#updateNote")).toContainText("address will be added to “Dana”");
        // The prompt closes itself after saving; record its coverage first.
        await browser.coverPage(prompt, true);
        await prompt.locator("#update").click();
        const update = await waitForNativeRequest(browser.nativeLog, request =>
            request.action === "updateCredentials" && request.password === "dana-new-password"
        );
        expect(update).toMatchObject({ entryId: 11, addDomain: true, username: "dana@example.com", domain: origin });
        expect(readNativeRequests(browser.nativeLog).some(request => request.action === "saveCredentials" && request.password === "dana-new-password"))
            .toBe(false);
    });

    domainTest("TOTP is fetched only after secure picker selection", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/totp`);
        const totpPicker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose one-time code" }));
        await totpPicker.getByRole("option", { name: /Alice/ }).click();
        await expect(page.locator("#totp")).toHaveValue("123456");
    });

    domainTest("SPA credential transitions retain the captured username", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/spa`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" })).toBeVisible();
        await page.locator("#username").fill("spa@example.com");
        await page.locator("#next").click();
        await expect(page.locator("#password")).toBeVisible();
        await page.locator("#password").fill("spa-password");
        const spaPrompt = await openPrompt(browser.context, page.locator("#passwordNext"));
        await expect(page.locator("#totp")).toBeVisible();
        await expect(spaPrompt.locator("#username")).toHaveValue("spa@example.com");
        await spaPrompt.locator("#cancel").click();
    });

    domainTest("show-password toggles do not open the save prompt before the real submit", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/eye-toggle`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
        await browser.context.serviceWorkers()[0].evaluate(() => { globalThis.lastAutomaticPromptResult = null; });
        await page.locator("#username").fill("eve@example.com");
        await page.locator("#password").fill("half-typ");
        // A labelled eye toggle is excluded outright; an unlabelled one is never
        // confirmed because the password field stays on the page.
        for (const toggle of ["#eye", "#eye", "#plainToggle", "#plainToggle"]) await page.locator(toggle).click();
        await expect(page.locator("#password")).toHaveAttribute("type", "password");
        await page.waitForTimeout(1000);
        expect(await browser.context.serviceWorkers()[0].evaluate(() => globalThis.lastAutomaticPromptResult)).toBeNull();
        expect(browser.context.pages().filter(p => p.url().includes("credential_prompt.html") && !p.isClosed())).toHaveLength(0);
        await page.locator("#password").fill("half-typed-then-finished");
        const prompt = await openPrompt(browser.context, page.locator("#submit"));
        await expect(prompt.locator("#credentials")).toBeVisible();
        await expect(prompt.locator("#username")).toHaveValue("eve@example.com");
        await prompt.locator("#cancel").click();
    });

    domainTest("a login that navigates from a scripted div is captured on real page hide", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/div-signin`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
        await page.locator("#username").fill("dana@example.com");
        await page.locator("#password").fill("div-password");
        // The browser dispatches a trusted pagehide; no submit or button click happens.
        const prompt = await openPrompt(browser.context, page.locator("#signin"));
        await expect(page).toHaveURL(`${origin}/totp`);
        await expect(prompt.locator("#credentials")).toBeVisible();
        await expect(prompt.locator("#username")).toHaveValue("dana@example.com");
        await prompt.locator("#cancel").click();
    });

});

test.describe("registration and frames", () => {
    const domainTest = extendedTests();
    domainTest.describe.configure({ mode: "serial", timeout: 90_000 });
    domainTest.skip(process.platform !== "linux");
    domainTest.afterEach(recordExtendedCoverage);
    domainTest("registration captures the primary password once", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/registration`);
        await page.locator("#email").fill("new@example.com");
        await page.locator("#newPassword").fill("registration-password");
        await page.locator("#confirmPassword").fill("registration-password");
        const registrationPrompt = await openPrompt(browser.context, page.getByRole("button", { name: "Register" }));
        await expect(registrationPrompt.locator("#username")).toHaveValue("new@example.com");
        await registrationPrompt.locator("#name").fill("Registration");
        await registrationPrompt.locator("#add").click();
        await waitForNativeRequest(browser.nativeLog, request =>
            request.action === "saveCredentials" && request.password === "registration-password"
        );
    });

    domainTest("password generation fills matching registration fields", async ({ extendedFlow }) => {
        const { origin, page } = extendedFlow;
        await page.goto(`${origin}/registration`);
        await page.getByRole("button", { name: "Generate a strong password" }).first().click();
        const generated = await page.locator("#newPassword").inputValue();
        expect(generated).toHaveLength(20);
        await expect(page.locator("#confirmPassword")).toHaveValue(generated);
        await page.locator("#newPassword").fill("");
        await page.locator("#confirmPassword").fill("");
    });

    domainTest("click and submit handling creates one prompt", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/duplicate`);
        await page.locator("#username").fill("duplicate@example.com");
        await page.locator("#password").fill("duplicate-password");
        const duplicatePrompt = await openPrompt(browser.context, page.locator("#next"));
        await expect(duplicatePrompt.locator("#credentials")).toBeVisible();
        expect(browser.context.pages().filter(candidate =>
            candidate.url().includes("credential_prompt.html") && !candidate.isClosed()
        )).toHaveLength(1);
        await duplicatePrompt.locator("#cancel").click();
    });

    domainTest("same-origin frames fill their own fields", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/iframe-same`);
        const sameFrame = page.frameLocator("#loginFrame");
        const framePicker = await openPicker(browser.context,
            sameFrame.getByRole("button", { name: "Choose saved credentials" }).first());
        await framePicker.getByRole("option", { name: /Alice/ }).click();
        await expect(sameFrame.locator("#username")).toHaveValue("alice@example.com");
    });

    domainTest("cross-origin frames cannot reuse top-origin authorization", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/iframe-cross`);
        const crossFrame = page.frameLocator("#loginFrame");
        const crossPicker = await openPicker(browser.context,
            crossFrame.getByRole("button", { name: "Choose saved credentials" }).first());
        // The embedded origin has nothing saved: an empty list, not an error.
        await expect(crossPicker.locator("#status")).toContainText("No saved login matches this site yet");
        await expect(crossPicker.getByRole("option")).toHaveCount(0);
        await crossPicker.locator("#cancel").click();
    });

    domainTest("navigating to another origin expires a reviewed picker before a secret is fetched", async ({ extendedFlow }) => {
        const { server, origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/simple`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }).first());
        const selection = picker.getByRole("option", { name: /Bob/ });
        await expect(selection).toBeVisible();
        const before = readNativeRequests(browser.nativeLog).filter(request => request.action === "getLoginItem").length;
        await page.goto(`http://localhost:${server.address().port}/simple`);
        await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
        await selection.click();
        await expect.poll(() => picker.isClosed()).toBe(true);
        expect(readNativeRequests(browser.nativeLog).filter(request => request.action === "getLoginItem")).toHaveLength(before);
        await expect(page.locator("#username")).toHaveValue("");
        await expect(page.locator("#password")).toHaveValue("");
    });

    domainTest("nested open shadow forms fill selected credentials and capture a changed-password save", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/dynamic-shadow`);
        await expect(page.locator("#shadowHost")).toBeAttached();
        const picker = await openPicker(browser.context, page.getByRole("button", { name: "Choose saved credentials" }).first());
        await picker.getByRole("option", { name: /Bob/ }).click();
        await expect(page.locator("#shadowUser")).toHaveValue("bob@example.com");
        await expect(page.locator("#shadowPassword")).toHaveValue("bob-password");
        await page.locator("#shadowPassword").fill("shadow-new-password");
        const prompt = await openPrompt(browser.context, page.getByRole("button", { name: "Sign in", exact: true }));
        await expect(prompt.locator("#credentials")).toBeVisible();
        await expect(prompt.locator("#username")).toHaveValue("bob@example.com");
        await prompt.locator("#update").click();
        const save = await waitForNativeRequest(browser.nativeLog, request => request.action === "updateCredentials" && request.password === "shadow-new-password");
        expect(save.domain).toBe(origin); expect(save.expectedRevision).toBeGreaterThan(0);
    });

    domainTest("hidden forms and reinserted inputs regain picker and generator controls", async ({ extendedFlow }) => {
        const { origin, page } = extendedFlow;
        await page.goto(`${origin}/dynamic-controls`);
        const pickers = page.getByRole("button", { name: "Choose saved credentials" });
        const generators = page.getByRole("button", { name: "Generate a strong password" });
        await expect(pickers).toHaveCount(0);
        await expect(generators).toHaveCount(0);
        await page.evaluate(() => { document.querySelector("#dynamicForm").hidden = false; });
        await expect(pickers).toHaveCount(2);
        await expect(generators).toHaveCount(2);
        await expect(pickers.first()).toBeVisible();
        await page.evaluate(() => { document.querySelector("#dynamicForm").style.display = "none"; });
        await expect(pickers.first()).toBeHidden();
        await page.evaluate(() => { document.querySelector("#dynamicForm").style.display = ""; });
        await expect(pickers.first()).toBeVisible();
        await expect(generators.first()).toBeVisible();
        await page.evaluate(() => {
            window.detachedForm = document.querySelector("#dynamicForm");
            window.detachedForm.remove();
        });
        await expect(pickers).toHaveCount(0);
        await expect(generators).toHaveCount(0);
        await page.evaluate(() => document.body.appendChild(window.detachedForm));
        await expect(pickers).toHaveCount(2);
        await expect(generators).toHaveCount(2);
        await generators.first().click();
        await expect(page.locator("#newPassword")).toHaveValue(/.{20}/);
        await expect(page.locator("#confirmPassword")).toHaveValue(await page.locator("#newPassword").inputValue());
        await page.evaluate(() => {
            const input = document.querySelector("#confirmPassword");
            input.type = "text";
            input.autocomplete = "username";
        });
        await expect(generators).toHaveCount(1);
        await expect(pickers).toHaveCount(3);
    });

});

test.describe("identity and card filling", () => {
    const domainTest = extendedTests();
    domainTest.describe.configure({ mode: "serial", timeout: 90_000 });
    domainTest.skip(process.platform !== "linux");
    domainTest.afterEach(recordExtendedCoverage);
    domainTest("identity selection recognizes first and last name labels", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/identity-names`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose identity" }).first());
        await picker.getByRole("option", { name: "Home identity" }).click();
        await expect(page.locator("#f1")).toHaveValue("Alice");
        await expect(page.locator("#f2")).toHaveValue("Example");
    });

    domainTest("identity fields fill only after secure picker selection, even when inputs are replaced", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/identity`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose identity" }).first());
        await expect(picker.locator("#destination")).toHaveText(`Fill on: ${origin}`);
        await expect(page.locator("#fullName")).toHaveValue("");
        await expect(page.getByText("Home identity")).toHaveCount(0);
        // Replace inputs before selection, and again while the first field fills.
        await page.evaluate(() => {
            for (const input of document.querySelectorAll("input")) input.replaceWith(input.cloneNode());
            document.querySelector("#fullName").addEventListener("input", () => {
                document.querySelector("#fullName").insertAdjacentHTML("afterend", '<input id="unrelated">');
                for (const id of ["email", "address"]) {
                    const input = document.getElementById(id);
                    input.replaceWith(input.cloneNode());
                }
            });
        });
        await picker.getByRole("option", { name: "Home identity" }).click();
        await expect(page.locator("#fullName")).toHaveValue("Alice Example");
        await expect(page.locator("#email")).toHaveValue("alice@example.com");
        await expect(page.locator("#address")).toHaveValue("123 Example Street");
    });

    domainTest("identity filling respects sections and leaves credentials, codes and unmatched selects alone", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/identity`);
        await page.evaluate(() => {
            document.querySelector("form").innerHTML = `
                <input id="shipName" autocomplete="section-delivery shipping given-name">
                <input id="shipLast" autocomplete="section-delivery shipping family-name">
                <input id="billName" autocomplete="section-billing billing given-name" value="Other">
                <input id="loginEmail" name="email" autocomplete="username" value="login@example.com">
                <input id="emailPassword" type="password" value="keep-password">
                <input id="emailCode" autocomplete="one-time-code" value="123456">
                <select id="address" autocomplete="section-delivery shipping address-line1">
                    <option value="keep">Keep selection</option><option value="else">Elsewhere</option>
                </select>`;
        });
        const picker = await openPicker(browser.context,
            page.locator("#shipName + pm-field-control").getByRole("button"));
        await picker.getByRole("option", { name: "Home identity" }).click();
        await expect(page.locator("#shipName")).toHaveValue("Alice");
        await expect(page.locator("#shipLast")).toHaveValue("Example");
        await expect(page.locator("#billName")).toHaveValue("Other");
        await expect(page.locator("#loginEmail")).toHaveValue("login@example.com");
        await expect(page.locator("#emailPassword")).toHaveValue("keep-password");
        await expect(page.locator("#emailCode")).toHaveValue("123456");
        await expect(page.locator("#address")).toHaveValue("keep");
    });

    domainTest("profile filling never overwrites credentials or codes in the same unsectioned form", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/identity`);
        await page.evaluate(() => {
            document.querySelector("form").insertAdjacentHTML("beforeend", `
                <input id="loginEmail" name="email" autocomplete="username" value="login@example.com">
                <input id="emailPassword" type="password" value="keep-password">
                <input id="emailCode" autocomplete="one-time-code" value="123456">
                <select id="unmatched" autocomplete="country"><option value="keep">Keep selection</option></select>`);
        });
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose identity" }).first());
        await picker.getByRole("option", { name: "Home identity" }).click();
        await expect(page.locator("#loginEmail")).toHaveValue("login@example.com");
        await expect(page.locator("#emailPassword")).toHaveValue("keep-password");
        await expect(page.locator("#emailCode")).toHaveValue("123456");
    });

    domainTest("identity pickers work on textareas and selects and preserve unmatched options", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/identity`);
        await page.evaluate(() => {
            document.querySelector("form").innerHTML = `
                <textarea id="address" autocomplete="street-address"></textarea>
                <input id="firstName" autocomplete="given-name">
                <select id="nameSelect" autocomplete="family-name">
                    <option value="keep">Keep</option><option value="example">Example</option>
                </select>
                <select id="unmatched" autocomplete="address-line1"><option value="keep">Keep</option></select>`;
        });
        const picker = await openPicker(browser.context, page.locator("#address + pm-field-control").getByRole("button"));
        await picker.getByRole("option", { name: "Home identity" }).click();
        await expect(page.locator("#firstName")).toHaveValue("Alice");
        await expect(page.locator("#nameSelect")).toHaveValue("example");
        await expect(page.locator("#unmatched")).toHaveValue("keep");
        const next = await openPicker(browser.context, page.locator("#nameSelect + pm-field-control").getByRole("button"));
        await next.getByRole("option", { name: "Home identity" }).click();
        await expect(page.locator("#nameSelect")).toHaveValue("example");
    });

    domainTest("cross-origin card autofill displays both sites and requires confirmation", async ({ extendedFlow }) => {
        const { server, origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/iframe-card-cross`);
        const frame = page.frameLocator("#cardFrame");
        const picker = await openPicker(browser.context,
            frame.getByRole("button", { name: "Choose payment card" }));
        const embeddedOrigin = `http://localhost:${server.address().port}`;
        await expect(picker.locator("#destination")).toHaveText(`Fill on: ${embeddedOrigin}`);
        await expect(picker.locator("#crossOriginText")).toContainText(origin);
        await picker.getByRole("option", { name: "Test Visa" }).click();
        await expect(picker.locator("#status")).toContainText("Confirm");
        await expect(frame.locator("#card")).toHaveValue("");
        await picker.locator("#confirmCrossOrigin").check();
        await picker.getByRole("option", { name: "Test Visa" }).click();
        await expect(frame.locator("#card")).toHaveValue("4111111111111111");
    });

});

test.describe("paged picker listings", () => {
    // Two items a page, so a site's six logins take three pages.
    const domainTest = extendedTests({
        env: { PM_E2E_NATIVE_PAGE_ITEMS: "2" },
        moreAccounts: origin => [
            ...["Carol", "Erin", "Frank"].map((name, index) => ({
                id: 20 + index, name, username: `${name.toLowerCase()}@example.com`, password: `${name}-password`, domain: origin
            })),
            // Found only by its saved address.
            { id: 30, name: "Team", username: "team@example.com", password: "team-password", domain: origin,
              urls: [`${origin}/quokka`] }
        ]
    });
    domainTest.describe.configure({ mode: "serial", timeout: 90_000 });
    domainTest.skip(process.platform !== "linux");
    domainTest.afterEach(recordExtendedCoverage);
    domainTest("a long listing loads more on request and searches every match on the server", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/simple`);
        const picker = await openPicker(browser.context,
            page.getByRole("button", { name: "Choose saved credentials" }).first());
        await browser.coverPage(picker);
        const options = picker.getByRole("option");
        await expect(options).toHaveCount(2);
        await expect(picker.locator("#status")).toHaveText(/^Showing 2 of 6\./);
        await picker.getByRole("button", { name: "Load more" }).click();
        await expect(options).toHaveCount(4);
        await expect(picker.locator("#status")).toHaveText(/^Showing 4 of 6\./);

        // Not loaded yet, and matching only by address: the server finds it.
        await picker.locator("#search").fill("quokka");
        await expect(options).toHaveCount(1);
        await expect(options.first()).toContainText("Team");
        await expect(picker.getByRole("button", { name: "Load more" })).toBeHidden();
        await picker.locator("#search").fill("");
        await expect(options).toHaveCount(2);

        await picker.locator("#search").fill("frank");
        await expect(options).toHaveCount(1);
        await picker.locator("#search").press("Enter");
        await expect(page.locator("#username")).toHaveValue("frank@example.com");
        await expect(page.locator("#password")).toHaveValue("Frank-password");
        const listings = readNativeRequests(browser.nativeLog).filter(request => request.action === "getLoginItems");
        // The picker asks for names and usernames only, follows the cursor, and searches on the server.
        expect(listings.every(request => request.fields?.join() === "username")).toBe(true);
        expect(listings.some(request => request.cursor)).toBe(true);
        expect(listings.some(request => request.query === "quokka")).toBe(true);
    });
});

test.describe("decision pages", () => {
    const domainTest = extendedTests();
    domainTest.describe.configure({ mode: "serial", timeout: 90_000 });
    domainTest.skip(process.platform !== "linux");
    domainTest.afterEach(recordExtendedCoverage);
    domainTest("popup and picker entry points render without leaking page state", async ({ extendedFlow }) => {
        const { browser } = extendedFlow;
        const popup = await browser.context.newPage();
        await browser.coverPage(popup);
        await popup.goto(`chrome-extension://${browser.extensionId}/popup.html`);
        await expect(popup.locator("#statusText")).not.toBeEmpty();

        const picker = await browser.context.newPage();
        await browser.coverPage(picker);
        await picker.goto(`chrome-extension://${browser.extensionId}/picker.html`);
        await expect(picker.locator("#status")).toHaveText("Missing picker token");

        const prompt = await browser.context.newPage();
        await prompt.goto(`chrome-extension://${browser.extensionId}/credential_prompt.html`);
        await expect(prompt.locator("#status")).toHaveText("Missing credential prompt token");
        await browser.coverPage(prompt, true);
        await prompt.reload();
        await expect(prompt.locator("#status")).toHaveText("Missing credential prompt token");
        await expect(prompt.locator("#credentials")).toBeHidden();
    });

    domainTest("a save prompt retains its metadata across reloading", async ({ extendedFlow }) => {
        const { origin, browser, page } = extendedFlow;
        await page.goto(`${origin}/simple`);
        await page.locator("#username").fill("reload@example.com");
        await page.locator("#password").fill("reload-password");
        const prompt = await openPrompt(browser.context, page.locator("#submit"));
        await expect(prompt.locator("#credentials")).toBeVisible();
        // A native popup may change renderer while its first profiler attaches.
        // Restart recording in the loaded extension document before the reload.
        await browser.coverPage(prompt, true);
        await prompt.reload();
        await expect(prompt.locator("#credentials")).toBeVisible();
        await expect(prompt.locator("#site")).toHaveText(origin);
        await expect(prompt.locator("#username")).toHaveValue("reload@example.com");
    });
});


const productionTest = test.extend({ extensionOptions: { allowHttp: false } });
productionTest("production manifest does not inject credential controls after an HTTP downgrade", async ({ isolatedExtension }) => {
    const { page, origin } = isolatedExtension;
    await page.goto(`${origin}/simple`);
    await expect(page.locator("#username")).toBeVisible();
    await expect(page.getByRole("button", { name: "Choose saved credentials" })).toHaveCount(0);
});

test.describe("native-host failures", () => {
    const cases = [
        { mode: "missing", installHost: false },
        { mode: "locked" },
        { mode: "timeout" }
    ];

    for (const scenario of cases) {
        const failureTest = test.extend({ extensionOptions: scenario });
        failureTest(`${scenario.mode} does not open an automatic save prompt`, async ({ isolatedExtension }) => {
            test.setTimeout(30_000);
            const { browser, page, origin } = isolatedExtension;
            const worker = await observeAutomaticPrompts(browser.context);
            await page.goto(`${origin}/simple`);
            await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
            await page.locator("#username").fill("failure@example.com");
            await page.locator("#password").fill("failure-password");
            const prompts = [];
            browser.context.on("page", popup => prompts.push(popup));
            await page.locator("#submit").click();
            await expect(page.locator("body")).toHaveAttribute("data-submitted", "yes", { timeout: 20_000 });
            await expect.poll(() => worker.evaluate(() => globalThis.lastAutomaticPromptResult), {
                timeout: 20_000
            }).toEqual({ success: true, skipped: true });
            expect(prompts).toHaveLength(0);
        });
    }
});

const mismatchTest = test.extend({ extensionOptions: { mode: "protocol-mismatch" } });
mismatchTest("a host from another release shows Update needed, not Not connected", async ({ isolatedExtension }) => {
    const { browser } = isolatedExtension;
    const popup = await browser.context.newPage();
    await popup.goto(`chrome-extension://${browser.extensionId}/popup.html`);
    await expect(popup.locator("#statusText")).toHaveText("Update needed");
    await expect(popup.locator("#nativeHint")).toContainText("versions match");
    // The setup steps are for a missing host; this one is installed.
    await expect(popup.locator("#setupCard")).toBeHidden();
    await expect(popup.locator("#lockBtn")).toBeDisabled();
});

// Popup actions accept only the action popup itself, not popup.html in a tab.
// Playwright cannot reach the action popup's page, so the popup's opening
// listing request is what shows it was accepted.
test("the action popup lists the active tab's logins; popup.html in a tab may not", async () => {
    const site = "https://popup.example.test";
    await withExtension({ accounts: [{ id: 1, name: "Example", username: "alice", password: "synthetic", domain: site }] }, async browser => {
        await browser.context.route(`${site}/**`, route => route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Sign in</title>" }));
        const page = browser.context.pages()[0] || await browser.context.newPage();
        await page.goto(`${site}/login`);
        await page.bringToFront();
        const [worker] = browser.context.serviceWorkers();
        await worker.evaluate(() => chrome.action.openPopup());
        await waitForNativeRequest(browser.nativeLog, request => request.action === "getLoginItems" && request.domain === site);

        const tab = await browser.context.newPage();
        await tab.goto(`chrome-extension://${browser.extensionId}/popup.html`);
        const answer = await tab.evaluate(() => chrome.runtime.sendMessage({ action: "popupOpen", instance: "tab", sequence: 1 }));
        expect(answer).toEqual({ success: false, error: "Invalid popup request" });
    });
});

const lostSaveTest = test.extend({ extensionOptions: { mode: "lost-save" } });
lostSaveTest("a save with a lost native reply is reconciled by operation ID without a second write", async ({ isolatedExtension }) => {
    test.setTimeout(45_000);
    const { browser, page, origin } = isolatedExtension;
    await page.goto(`${origin}/simple`);
    await expect(page.getByRole("button", { name: "Choose saved credentials" }).first()).toBeVisible();
    await page.locator("#username").fill("reconcile@example.com");
    await page.locator("#password").fill("accepted-before-reply-loss");
    const prompt = await openPrompt(browser.context, page.locator("#submit"));
    await expect(prompt.locator("#credentials")).toBeVisible();
    await prompt.locator("#add").click();
    await expect(prompt.locator("#reviewOutcome")).toBeVisible({ timeout: 20_000 });
    await expect(prompt.locator("#add")).toBeDisabled();
    await prompt.locator("#reviewOutcome").click();
    await expect.poll(() => prompt.isClosed()).toBe(true);
    const requests = readNativeRequests(browser.nativeLog);
    const writes = requests.filter(request => request.action === "saveCredentials");
    expect(writes).toHaveLength(1);
    expect(requests.find(request => request.action === "operationStatus").operationId).toBe(writes[0].operationId);
});

test("stopping the extension worker closes orphan secret decisions on its next start", async () => {
    test.skip(process.platform !== "linux");
    const server = await startServer();
    const origin = `http://127.0.0.1:${server.address().port}`;
    try {
        await withExtension({ accounts: [{ id: 1, name: "Example", username: "alice", password: "synthetic", domain: origin }] }, async browser => {
            const page = browser.context.pages()[0] || await browser.context.newPage();
            await page.goto(`${origin}/simple`);
            const picker = await openPicker(browser.context, page.getByRole("button", { name: "Choose saved credentials" }).first());
            await expect(picker.getByRole("option", { name: /Example/ })).toBeVisible();
            const cdp = await browser.context.newCDPSession(page);
            await cdp.send("ServiceWorker.enable");
            await cdp.send("ServiceWorker.stopAllWorkers");
            const popup = await browser.context.newPage();
            await popup.goto(`chrome-extension://${browser.extensionId}/popup.html`);
            await expect.poll(() => picker.isClosed()).toBe(true);
            expect(readNativeRequests(browser.nativeLog).filter(request => request.action === "getLoginItem")).toHaveLength(0);
        });
    } finally {
        await new Promise(resolve => server.close(resolve));
    }
});
