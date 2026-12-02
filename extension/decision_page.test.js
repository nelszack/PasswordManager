const test = require("node:test");
const assert = require("node:assert/strict");
const { loadModule } = require("./test_harness.cjs");

function page({ search = "?token=t1", responses = {} } = {}) {
    const status = { textContent: "" };
    const listeners = {};
    const messages = [];
    let statusListener = null;
    const context = {
        location: { search },
        URLSearchParams,
        Error,
        Promise,
        Object,
        document: { getElementById: id => (id === "status" ? status : null) },
        chrome: {
            runtime: {
                lastError: null,
                onMessage: { addListener(listener) { statusListener = listener; } },
                sendMessage(message, callback) {
                    messages.push(message);
                    callback(responses[message.action]);
                },
            },
        },
    };
    const decision = loadModule("decision_page.js", context, { "./ui_session.js": {} }).create({
        fallback: "Window unavailable",
        missing: "Missing window token",
    });
    const button = { addEventListener(type, listener) { listeners[type] = listener; } };
    return { decision, status, messages, button, listeners, status_: () => statusListener };
}

const settle = () => new Promise(resolve => setImmediate(resolve));

test("requests carry the window's token and fail with the worker's message", async () => {
    const env = page({ responses: { data: { success: true, value: 1 }, fail: { success: false, error: "Expired", uncertain: true }, silent: { success: false } } });
    assert.equal(env.decision.token, "t1");
    assert.equal((await env.decision.request({ action: "data", extra: 2 })).value, 1);
    assert.equal(JSON.stringify(env.messages.at(-1)), JSON.stringify({ action: "data", extra: 2, token: "t1" }));
    await assert.rejects(env.decision.request({ action: "fail" }), error => error.message === "Expired" && error.response.uncertain);
    await assert.rejects(env.decision.request({ action: "silent" }), /Window unavailable/);
    env.decision.showError(new Error("Shown"));
    assert.equal(env.status.textContent, "Shown");
    env.decision.showError();
    assert.equal(env.status.textContent, "Window unavailable");

    const missing = page({ search: "" });
    await assert.rejects(missing.decision.request({ action: "data" }), /Missing window token/);
    assert.equal(missing.messages.length, 0);
});

test("status changes report unlocking and locking, and Open desktop app reports failures", async () => {
    const env = page({ responses: { openDesktop: { success: false, error: "Not installed" } } });
    const seen = [];
    env.decision.followStatus({ onUnlocked: () => seen.push("unlocked"), onUnavailable: () => seen.push("unavailable") });
    const notify = env.status_();
    notify({ action: "other" });
    notify({ action: "statusChanged", status: { native: true, running: true, locked: false } });
    notify({ action: "statusChanged", status: { native: true, running: true, locked: true } });
    notify({ action: "statusChanged", status: { native: false } });
    notify({ action: "statusChanged" });
    assert.equal(seen.join(), "unlocked,unavailable,unavailable,unavailable");
    env.decision.followStatus({});
    env.status_()({ action: "statusChanged", status: { native: true, running: true, locked: false } });

    let opened = 0;
    env.decision.openDesktopButton(env.button, { onOpened: () => opened++ });
    env.listeners.click({ isTrusted: false });
    assert.equal(env.messages.length, 0, "a synthetic click launches nothing");
    env.listeners.click({ isTrusted: true });
    await settle();
    assert.equal(JSON.stringify(env.messages.at(-1)), JSON.stringify({ action: "openDesktop" }));
    assert.equal(env.status.textContent, "Not installed");
    assert.equal(opened, 0);

    const ok = page({ responses: { openDesktop: { success: true } } });
    ok.decision.openDesktopButton(ok.button, { onOpened: () => opened++ });
    ok.listeners.click({ isTrusted: true });
    await settle();
    assert.equal(opened, 1);
    ok.decision.openDesktopButton(ok.button);
    ok.listeners.click({ isTrusted: true });
    await settle();
    ok.decision.openDesktopButton(null);
});
