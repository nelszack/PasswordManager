const test = require("node:test");
const assert = require("node:assert/strict");
const status = require("./background_status.js");
const state = require("./background_state.js");

test("idle browsers use alarms; overlapping extension views share a live monitor and release it", async () => {
    let onConnect, onAlarm, refreshes = 0, closes = 0, cleanups = 0;
    const intervals = new Map(), timers = [];
    const event = capture => ({ addListener: capture || (() => {}) });
    const service = status.create({ chrome: {
        runtime: { onInstalled: event(), onStartup: event(), onConnect: event(fn => onConnect = fn), sendMessage() {} },
        alarms: { create() {}, onAlarm: event(fn => onAlarm = fn) },
        action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} }, storage: { local: { set() {} } }
    }, nativeRequest: async () => { refreshes++; return { success: true, nativeVersion: "0.1.0", protocolVersion: 1, data: { locked: true, version: "0.1.0", warning: null } }; },
        state, version: "0.1.0", protocolVersion: 1, invalidate() {}, cleanupExpired() { cleanups++; }, closeIdle() { closes++; },
        setInterval(fn, ms) { assert.equal(ms, 2000); intervals.set(1, fn); return 1; }, clearInterval(id) { intervals.delete(id); },
        setTimeout(fn, ms) { timers.push({ fn, ms }); return timers.length; }, clearTimeout(id) { if (timers[id - 1]) timers[id - 1].fn = () => {}; }
    });
    service.start(); await service.refresh();
    assert.equal(intervals.size, 0);
    const port = () => { let disconnect; return { name: "pm-ui", onDisconnect: event(fn => disconnect = fn), close() { disconnect(); } }; };
    const first = port(), second = port(); onConnect(first); onConnect(second);
    assert.equal(intervals.size, 1);
    first.close(); assert.equal(intervals.size, 1);
    second.close(); assert.equal(intervals.size, 0);
    // Native lanes stay warm for a short grace period after the last view closes.
    assert.equal(closes, 0);
    assert.equal(timers.at(-1).ms, 10_000);
    // A view that opens within the grace period keeps them.
    const third = port(); onConnect(third); timers.at(-1).fn();
    assert.equal(closes, 0);
    third.close(); timers.at(-1).fn();
    assert.equal(closes, 1);
    onAlarm({ name: "status-poll" }); await service.refresh();
    assert.equal(cleanups, 1); assert.ok(refreshes >= 2);
});

test("an unlocked-to-unlocked session change invalidates old decisions and publishes new status", async () => {
    let sessionId = "a".repeat(64), invalidations = 0;
    const messages = [];
    const event = { addListener() {} };
    const service = status.create({ chrome: {
        runtime: { onInstalled: event, onStartup: event, onConnect: event, sendMessage(message) { messages.push(message); } },
        alarms: { create() {}, onAlarm: event },
        action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} }, storage: { local: { set() {} } }
    }, nativeRequest: async () => ({ success: true, sessionId, nativeVersion: "0.1.0", protocolVersion: 2, data: { locked: false, version: "0.1.0", warning: null } }),
        state, version: "0.1.0", protocolVersion: 2, invalidate() { invalidations++; }, cleanupExpired() {}, setInterval() {} });
    await service.refresh();
    assert.equal(invalidations, 0);
    sessionId = "b".repeat(64);
    await service.refresh();
    assert.equal(invalidations, 1);
    assert.equal(messages.at(-1).status.sessionId, sessionId);
    assert.equal(messages.length, 2);
});

function statusService({ alarm = null, responses, now = () => 0 } = {}) {
    const calls = { invalidations: 0, badges: 0, alarmsCreated: [], messages: [], requests: 0 };
    const event = { addListener() {} };
    let index = 0;
    const service = status.create({
        chrome: {
            runtime: {
                onInstalled: event,
                onStartup: event,
                onConnect: event,
                sendMessage(message) {
                    calls.messages.push(message);
                },
            },
            alarms: {
                get(name, callback) {
                    assert.equal(name, "status-poll");
                    callback(alarm);
                },
                create(name, options) {
                    calls.alarmsCreated.push([name, options]);
                },
                onAlarm: event,
            },
            action: {
                setBadgeText() {
                    calls.badges++;
                },
                setBadgeBackgroundColor() {},
                setTitle() {},
            },
            storage: { local: { set() {} } },
        },
        nativeRequest: async () => {
            calls.requests++;
            const response = responses[Math.min(index++, responses.length - 1)];
            if (response instanceof Error) throw response;
            return response;
        },
        state,
        version: "0.1.0",
        protocolVersion: 2,
        invalidate() {
            calls.invalidations++;
        },
        cleanupExpired() {},
        setInterval() {},
        now,
    });
    return { service, calls };
}
const statusResponse = (locked, sessionId = locked ? null : "a".repeat(64)) => ({
    success: true,
    sessionId,
    nativeVersion: "0.1.0",
    protocolVersion: 2,
    data: { locked, version: "0.1.0", warning: null },
});

test("decisions are invalidated only when the vault becomes unavailable, not on every locked refresh", async () => {
    const { service, calls } = statusService({
        responses: [
            statusResponse(true),
            statusResponse(true),
            statusResponse(true),
            statusResponse(false),
            statusResponse(false),
            statusResponse(true),
            statusResponse(true),
            { success: false, error: "Server not running" },
        ],
    });
    await service.refresh();
    assert.equal(calls.invalidations, 1, "a worker that starts locked clears anything it inherited");
    await service.refresh();
    await service.refresh();
    assert.equal(calls.invalidations, 1, "repeated locked refreshes leave an open picker's unlock guidance visible");
    await service.refresh();
    await service.refresh();
    assert.equal(calls.invalidations, 1, "unlocking does not invalidate");
    await service.refresh();
    assert.equal(calls.invalidations, 2, "locking invalidates");
    await service.refresh();
    await service.refresh();
    assert.equal(calls.invalidations, 2, "locked to not-running stays unavailable");
});

test("badge updates and status broadcasts happen only when status changes", async () => {
    const { service, calls } = statusService({
        responses: [statusResponse(false), statusResponse(false), statusResponse(true)],
    });
    await service.refresh();
    await service.refresh();
    assert.equal(calls.badges, 1);
    assert.equal(calls.messages.length, 1);
    await service.refresh();
    assert.equal(calls.badges, 2);
    assert.equal(calls.messages.length, 2);
});

test("a host of another protocol version is reported as needing an update, not as missing", async () => {
    const mismatch = Object.assign(new Error("Incompatible native protocol. Update the native host and extension together."), {
        code: "protocol_mismatch", protocolVersion: 1, nativeVersion: "0.0.9",
    });
    const { service } = statusService({ responses: [mismatch, new Error("Specified native messaging host not found.")] });
    const status = await service.refresh();
    assert.equal(status.native, true);
    assert.equal(status.running, false);
    assert.equal(status.nativeVersion, "0.0.9");
    assert.equal(status.state, "incompatible");
    assert.equal(state.badge(status).text, "!");
    assert.match(state.badge(status).title, /Update the native host/);
    const popup = require("./popup_state.js");
    assert.equal(popup.presentation(status).text, "Update needed");
    assert.match(popup.hint(status), /versions match/);
    // A host that is not installed at all is still "not connected".
    const missing = await service.refresh();
    assert.equal(missing.native, false);
    assert.equal(missing.state, "missing");
});

test("worker restarts keep an existing status alarm instead of restarting its period", () => {
    const existing = statusService({ alarm: { name: "status-poll", periodInMinutes: 1 }, responses: [statusResponse(true)] });
    existing.service.start();
    assert.deepEqual(existing.calls.alarmsCreated, []);
    for (const alarm of [null, undefined, { name: "status-poll", periodInMinutes: 5 }]) {
        const missing = statusService({ alarm, responses: [statusResponse(true)] });
        missing.service.start();
        assert.deepEqual(missing.calls.alarmsCreated, [["status-poll", { periodInMinutes: 1 }]]);
    }
});

test("recent status reuses a fresh result and refreshes a stale one", async () => {
    let time = 1000;
    const { service, calls } = statusService({ responses: [statusResponse(false)], now: () => time });
    const first = await service.recent(10_000);
    assert.equal(calls.requests, 1);
    time += 9_999;
    assert.equal(await service.recent(10_000), first);
    assert.equal(calls.requests, 1);
    time += 1;
    await service.recent(10_000);
    assert.equal(calls.requests, 2);
});

test("open views follow pushed status, fall back to polling, and retry a failed stream later", async () => {
    let onConnect, clock = 0, polled = 0, locked = true, subscriptions = [];
    const intervals = new Map(), messages = [];
    const event = capture => ({ addListener: capture || (() => {}) });
    const service = status.create({ chrome: {
        runtime: { onInstalled: event(), onStartup: event(), onConnect: event(fn => onConnect = fn), sendMessage(m) { messages.push(m); } },
        alarms: { create() {}, onAlarm: event() },
        action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} }, storage: { local: { set() {} } }
    }, nativeRequest: async () => { polled++; return { success: true, nativeVersion: "0.1.0", protocolVersion: 1, data: { locked, version: "0.1.0", warning: null } }; },
        subscribeStatus(handlers) { const s = { ...handlers, closed: false, close() { s.closed = true; } }; subscriptions.push(s); return s; },
        state, version: "0.1.0", protocolVersion: 1, now: () => clock, invalidate() {}, cleanupExpired() {},
        setInterval(fn) { intervals.set(1, fn); return 1; }, clearInterval(id) { intervals.delete(id); },
        setTimeout(fn) { grace = fn; return 1; }, clearTimeout() {}
    });
    let grace;
    const pushed = locked => ({ success: true, nativeVersion: "0.1.0", protocolVersion: 1, data: { locked, version: "0.1.0", warning: null } });
    let disconnect;
    onConnect({ name: "pm-ui", onDisconnect: event(fn => disconnect = fn) });
    assert.equal(subscriptions.length, 1);
    assert.equal(intervals.size, 0, "a live stream needs no polling");
    // A push that lands while the opening poll is in flight wins over it.
    subscriptions[0].onStatus(pushed(false));
    await new Promise(setImmediate);
    assert.equal(messages.at(-1).status.locked, false);
    assert.equal(polled, 0, "the subscription's first record replaces the opening status request");
    // A stream that ends after delivering falls back to polling and resubscribes once running.
    subscriptions[0].onEnd({ error: "stopped", received: 1 });
    assert.equal(intervals.size, 1);
    await intervals.get(1)(); await new Promise(setImmediate);
    assert.equal(subscriptions.length, 2);
    assert.equal(intervals.size, 0);
    // A stream that never delivers (an older host) waits before the next attempt.
    subscriptions[1].onEnd({ error: "unsupported", received: 0 });
    await intervals.get(1)(); await new Promise(setImmediate);
    assert.equal(subscriptions.length, 2, "no immediate retry");
    clock = 30_000;
    await intervals.get(1)(); await new Promise(setImmediate);
    assert.equal(subscriptions.length, 3);
    disconnect();
    assert.equal(intervals.size, 0);
    assert.ok(!subscriptions[2].closed, "kept for the grace period");
    grace();
    assert.ok(subscriptions[2].closed);
});

test("a live subscription answers status and alarms without asking the service again", async () => {
    let onConnect, onAlarm, requests = 0, cleanups = 0;
    const subscriptions = [], messages = [];
    const event = capture => ({ addListener: capture || (() => {}) });
    let operations = [];
    const response = (locked, extra = {}) => ({
        success: true, sessionId: locked ? null : "a".repeat(64), nativeVersion: "0.1.0", protocolVersion: 1,
        data: { locked, version: "0.1.0", warning: null, ...extra },
    });
    const service = status.create({ chrome: {
        runtime: { onInstalled: event(), onStartup: event(), onConnect: event(fn => onConnect = fn), sendMessage(m) { messages.push(m); } },
        alarms: { create() {}, onAlarm: event(fn => onAlarm = fn) },
        action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} }, storage: { local: { set() {} } }
    }, nativeRequest: async () => { requests++; return response(true); },
        subscribeStatus(handlers) { const s = { ...handlers, close() {} }; subscriptions.push(s); return s; },
        pendingOperations: () => operations,
        state, version: "0.1.0", protocolVersion: 1, invalidate() {}, cleanupExpired() { cleanups++; },
        setInterval() { return 1; }, clearInterval() {},
        setTimeout(fn) { timers.push(fn); return timers.length; }, clearTimeout() {}
    });
    const timers = [];
    // No view, no stream: status asks the service, and so does the alarm.
    await service.current();
    assert.equal(requests, 1);
    onAlarm({ name: "status-poll" }); await new Promise(setImmediate);
    assert.equal(requests, 2);
    let disconnect;
    onConnect({ name: "pm-ui", onDisconnect: event(fn => disconnect = fn) });
    await new Promise(setImmediate);
    const asked = requests;
    // Subscribed but nothing delivered yet: status waits for the first record.
    const waiting = service.current();
    subscriptions[0].onStatus(response(false, { passkey_verification: true }));
    assert.equal((await waiting).state, "unlocked");
    assert.equal(requests, asked);
    const current = await service.current();
    assert.equal(current.state, "unlocked");
    assert.equal(current.passkeyVerification, true, "passkey confirmation is part of the status record");
    assert.equal(await service.recent(0), current);
    onAlarm({ name: "status-poll" }); await new Promise(setImmediate);
    assert.equal(requests, asked, "the pushed record answers; no native status request");
    assert.equal(cleanups, 2, "the alarm still expires stored credentials");
    // Broadcasts carry the operations to review, and a change to them is broadcast too.
    assert.deepEqual(messages.at(-1).status.pendingOperations, []);
    operations = [{ operationId: "op-1", action: "saveCredentials" }];
    service.operationsChanged();
    assert.equal(messages.at(-1).action, "statusChanged");
    assert.equal(messages.at(-1).status.state, "unlocked");
    assert.deepEqual(messages.at(-1).status.pendingOperations, operations);
    // The stream ends: status asks the service again.
    subscriptions[0].onEnd({ error: "stopped", received: 1 });
    await new Promise(setImmediate);
    const ended = requests;
    await service.current();
    assert.equal(requests, ended + 1);
    disconnect();
    // A record that cannot be parsed makes the stream not live.
    onConnect({ name: "pm-ui", onDisconnect: event(fn => disconnect = fn) });
    await new Promise(setImmediate);
    subscriptions.at(-1).onStatus(response(false));
    subscriptions.at(-1).onStatus({ success: true, data: { locked: "no" } });
    await new Promise(setImmediate);
    const broken = requests;
    await service.current();
    assert.equal(requests, broken + 1);
    disconnect();
    timers.at(-1)();
    // A new stream that stays silent: status asks the service after a deadline,
    // and a stream that ends first answers through the service at once.
    onConnect({ name: "pm-ui", onDisconnect: event(fn => disconnect = fn) });
    const silent = service.current();
    timers.at(-1)();
    await silent;
    assert.equal(requests, broken + 2);
    subscriptions.at(-1).onEnd({ error: "stopped", received: 0 });
    disconnect();
    timers.at(-1)();
    onConnect({ name: "pm-ui", onDisconnect: event(fn => disconnect = fn) });
    await new Promise(setImmediate);
    assert.equal(subscriptions.length, 3, "a refused stream is retried later, not on every view");
});

test("operation changes before any status are not broadcast", () => {
    const messages = [];
    const event = { addListener() {} };
    const service = status.create({ chrome: {
        runtime: { onInstalled: event, onStartup: event, onConnect: event, sendMessage(m) { messages.push(m); } },
        alarms: { create() {}, onAlarm: event },
        action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} }, storage: { local: { set() {} } }
    }, nativeRequest: async () => ({ success: false, error: "x" }), state, version: "0.1.0", protocolVersion: 1,
        invalidate() {}, cleanupExpired() {}, setInterval() {} });
    service.operationsChanged();
    assert.equal(messages.length, 0);
});
