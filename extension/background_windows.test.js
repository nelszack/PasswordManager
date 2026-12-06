const test = require("node:test");
const assert = require("node:assert/strict");
const windows = require("./background_windows.js");
const security = require("./background_security.js");

function environment(result, options = {}) {
    const created = [],
        removed = [],
        timers = new Map(),
        ended = [];
    let next = 0;
    const clock = { now: 1_000 };
    const chrome = {
        runtime: { lastError: null, getURL: path => `chrome-extension://id/${path}` },
        windows: {
            create(options, callback) {
                created.push(options);
                chrome.runtime.lastError = result.error ? { message: result.error } : null;
                result.before?.();
                callback(result.window);
                chrome.runtime.lastError = null;
            },
            remove(id, callback) {
                removed.push(id);
                callback();
            },
        },
    };
    const service = windows.create({
        chrome,
        security,
        page: "picker.html",
        setTimeout: (callback, delay) => (timers.set(++next, { callback, delay }), next),
        clearTimeout: id => timers.delete(id),
        unavailable: "Could not open secure picker",
        onEnd: (value, outcome, token) => ended.push([value, outcome, token]),
        now: () => clock.now,
        ...options,
    });
    return { service, created, removed, timers, ended, clock };
}

test("a decision registers its window and ends once, at expiry, closing that window", async () => {
    const env = environment({ window: { id: 42 } });
    const value = { name: "picker" };
    env.service.add("to ken", value, { expiresAt: 61_000 });
    assert.equal(env.service.current("to ken"), value);
    assert.equal(env.service.windowOf("to ken"), null);
    // Expiry is armed on registration, before any window opens.
    assert.equal(env.timers.size, 1);
    assert.equal(await env.service.show("to ken"), 42);
    assert.deepEqual(env.created, [
        {
            url: "chrome-extension://id/picker.html?token=to%20ken",
            type: "popup",
            width: 380,
            height: 480,
            focused: true,
        },
    ]);
    assert.equal(env.service.windowOf("to ken"), 42);
    const [[id, timer]] = env.timers.entries();
    assert.equal(timer.delay, 60_000);
    // Past its expiry, a decision is no longer current, but still known until it ends.
    env.clock.now = 61_000;
    assert.equal(env.service.current("to ken"), null);
    assert.equal(env.service.get("to ken"), value);
    timer.callback();
    assert.deepEqual(env.ended, [[value, "expired", "to ken"]]);
    assert.deepEqual(env.removed, [42]);
    assert.equal(env.timers.has(id), false, "the timer is cleared when the decision ends");
    assert.equal(env.service.get("to ken"), null);
    assert.equal(env.service.end("to ken", "again"), null, "a decision ends once");
    assert.equal(env.service.windowRemoved(42), false, "its window is no longer tracked");
    assert.equal(env.ended.length, 1);
});

test("ending early clears the expiry timer, and the browser closing a window ends its decision", async () => {
    const env = environment({ window: { id: 7 } });
    env.service.add("a", "A", { expiresAt: 10_000 });
    await env.service.show("a");
    assert.equal(env.timers.size, 1);
    assert.equal(env.service.end("a", "done", { closeWindow: false }), "A");
    assert.equal(env.timers.size, 0);
    assert.deepEqual(env.removed, [], "a window that closes itself is not closed again");

    env.service.add("b", "B");
    await env.service.show("b");
    assert.equal(env.timers.size, 0, "a decision without an expiry has no timer");
    assert.equal(env.service.windowRemoved(7), true);
    assert.deepEqual(env.ended.at(-1), ["B", "closed", "b"]);
    assert.deepEqual(env.removed, []);
    assert.equal(env.service.windowRemoved(7), false);
});

test("a service can keep a decision whose window closed", async () => {
    const kept = [];
    const env = environment({ window: { id: 9 } }, { onWindowRemoved: (value, token) => kept.push([value, token]) });
    env.service.add("t", "V");
    await env.service.show("t");
    assert.equal(env.service.windowRemoved(9), true);
    assert.deepEqual(kept, [["V", "t"]]);
    assert.equal(env.service.get("t"), "V");
    assert.equal(env.service.windowOf("t"), null);
    env.service.end("t", "later");
    assert.deepEqual(env.removed, [], "no window left to close");
});

test("invalidation ends every decision a service does not keep", () => {
    const env = environment({ window: { id: 1 } });
    for (const token of ["a", "b", "c"]) env.service.add(token, token.toUpperCase());
    env.service.invalidate(value => value === "B", "skipped");
    assert.deepEqual(env.ended, [["A", "skipped", "a"], ["C", "skipped", "c"]]);
    assert.equal(env.service.get("b"), "B");
    env.service.invalidate();
    assert.deepEqual(env.ended.at(-1), ["B", "invalidated", "b"]);
});

test("a decision that ends or expires while its window opens closes that window", async () => {
    const env = environment({ window: { id: 7 }, before: () => env.service.end("token", "cancelled") });
    env.service.add("token", "value");
    assert.equal(await env.service.show("token"), null);
    assert.deepEqual(env.removed, [7]);
    assert.equal(env.timers.size, 0);
    const expiring = environment({ window: { id: 8 }, before: () => (expiring.clock.now = 5_000) });
    expiring.service.add("token", "value", { expiresAt: 2_000 });
    assert.equal(await expiring.service.show("token"), null);
    assert.deepEqual(expiring.removed, [8]);
    // Found expired (its timer late), it ends as "expired" rather than staying registered.
    assert.deepEqual(expiring.ended, [["value", "expired", "token"]]);
    assert.equal(expiring.service.get("token"), null);
    assert.equal(expiring.timers.size, 0);
    // A token that was never registered opens nothing either.
    const unknown = environment({ window: { id: 3 } });
    assert.equal(await unknown.service.show("unknown"), null);
    assert.equal(unknown.created.length, 0);
});

test("a decision expires on schedule even if its window never opened", async () => {
    // Its service is still looking things up when the deadline passes.
    const env = environment({ window: { id: 5 } });
    env.service.add("slow", "S", { expiresAt: 31_000 });
    const [[, timer]] = env.timers.entries();
    assert.equal(timer.delay, 30_000);
    env.clock.now = 31_000;
    timer.callback();
    assert.deepEqual(env.ended, [["S", "expired", "slow"]]);
    assert.equal(env.timers.size, 0);
    assert.equal(await env.service.show("slow"), null, "nothing opens for an ended decision");
    assert.equal(env.created.length, 0);

    // Its timer is late (a throttled worker): showing it ends it instead of opening a window.
    const late = environment({ window: { id: 6 } });
    late.service.add("late", "L", { expiresAt: 2_000 });
    late.clock.now = 2_000;
    assert.equal(await late.service.show("late"), null);
    assert.deepEqual(late.ended, [["L", "expired", "late"]]);
    assert.equal(late.created.length, 0);
    assert.equal(late.timers.size, 0);
});

test("window creation failures reject with the browser's or the caller's message", async () => {
    const failing = environment({ error: "Too many windows" });
    failing.service.add("t", "v");
    await assert.rejects(failing.service.show("t"), /Too many windows/);
    const empty = environment({ window: {} });
    empty.service.add("t", "v");
    await assert.rejects(empty.service.show("t"), /Could not open secure picker/);
});

test("one page registry names every extension page's contract role and window size", () => {
    const chrome = { runtime: { id: "ext", getURL: path => `chrome-extension://ext/${path}` } };
    const deps = { chrome, security };
    assert.deepEqual(windows.DECISION_PAGES, ["picker.html", "passkey_prompt.html", "credential_prompt.html", "duo_prompt.html"]);
    for (const [page, role] of [
        ["popup.html", "popup"],
        ["picker.html", "picker"],
        ["passkey_prompt.html", "picker"],
        ["credential_prompt.html", "prompt"],
        ["duo_prompt.html", "duoPrompt"],
    ]) {
        const sender = { id: "ext", url: `chrome-extension://ext/${page}?token=t` };
        assert.equal(windows.pageOf(sender, deps), page);
        assert.equal(windows.roleOf(sender, deps), role, page);
    }
    for (const sender of [
        { id: "other", url: "chrome-extension://ext/popup.html" },
        { id: "ext", url: "chrome-extension://ext/help.html" },
        { url: "https://example.com", origin: "https://example.com" },
        undefined,
    ]) {
        assert.equal(windows.pageOf(sender, deps), null);
        assert.equal(windows.roleOf(sender, deps), null);
    }
});

test("a decision window service recognises only its own page", () => {
    const chrome = {
        runtime: { id: "ext", getURL: path => `chrome-extension://ext/${path}` },
        windows: {},
    };
    const service = windows.create({ chrome, security, page: "duo_prompt.html", setTimeout });
    assert.equal(service.owns({ id: "ext", url: "chrome-extension://ext/duo_prompt.html?token=t" }), true);
    assert.equal(service.owns({ id: "ext", url: "chrome-extension://ext/picker.html?token=t" }), false);
    assert.equal(service.owns({ id: "other", url: "chrome-extension://ext/duo_prompt.html" }), false);
});
