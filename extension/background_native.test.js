const test = require("node:test");
const assert = require("node:assert/strict");
const native = require("./background_native.js");
const protocol = require("./native_protocol.js");
const { nativeFields, nativeData } = require("./test_fixtures.cjs");

function environment(options = {}) {
    const ports = [], timers = new Map();
    let timerId = 0, invalidations = 0, connectError, postError;
    const chrome = { ...(options.storage ? { storage: options.storage } : {}), runtime: { connectNative() {
        if (connectError) throw new Error(connectError);
        const port = { requests: [],
            onMessage: { addListener(fn) { port.receive = fn; } },
            onDisconnect: { addListener(fn) { port.disconnect = fn; } },
            postMessage(request) { if (postError) throw new Error(postError); port.requests.push(request); }
        };
        ports.push(port); return port;
    } } };
    const bridge = native.create({ chrome, protocol, contract: require("./command_contract.js"), crypto: require("node:crypto").webcrypto, idleTimeoutMs: 0, ...options,
        onDisconnect() { invalidations++; },
        setTimeout(fn, ms) { timers.set(++timerId, { fn, ms }); return timerId; },
        clearTimeout(id) { timers.delete(id); }
    });
    const request = bridge.request;
    bridge.request = (action, fields = {}) => {
        const defaults = nativeFields(action);
        return request(action, { ...defaults, ...fields });
    };
    function answer(port, index = -1, extra = {}) {
        const request = port.requests.at(index);
        const data = nativeData(request.action);
        if (request.action === "operationStatus" && extra.data) extra = { ...extra, data: { revision: null, ...extra.data } };
        const response = { id: request.id, protocolVersion: require("./command_contract.js").protocolVersion, success: true, data, ...extra };
        if (request.operationId && response.success) response.operation = { operationId: request.operationId, state: "committed", revision: null };
        port.receive(response);
    }
    return { bridge, ports, timers, chrome, answer,
        expire(id) { const timer = timers.get(id); timers.delete(id); timer.fn(); },
        failConnect(message) { connectError = message; },
        failPost(message) { postError = message; },
        invalidations: () => invalidations
    };
}

test("lock and status have a control host independent of ordinary work and Duo", async () => {
    const env = environment();
    const save = env.bridge.request("updateCredentials", { password: "synthetic" });
    const duo = env.bridge.request("duoRequests");
    assert.equal(env.timers.get(2).ms, 65_000);
    const lock = env.bridge.request("lock");
    assert.equal(env.timers.get(3).ms, 15000);
    assert.equal(env.ports.length, 3);
    env.answer(env.ports[2]); await lock;
    const status = env.bridge.request("status");
    env.answer(env.ports[2]); await status;
    assert.equal(env.ports.length, 3);
    env.answer(env.ports[0]); await save;
    env.answer(env.ports[1]); await duo;
    assert.equal(env.timers.size, 0);
});

test("a host of another protocol version rejects with its versions, for an Update needed status", async () => {
    const env = environment();
    const status = env.bridge.request("status");
    env.answer(env.ports[0], -1, { protocolVersion: 1, nativeVersion: "0.0.9" });
    await assert.rejects(status, error =>
        error.code === "protocol_mismatch" && error.protocolVersion === 1 && error.nativeVersion === "0.0.9"
            && /Incompatible native protocol/.test(error.message));
    // Any other malformed reply stays a generic failure.
    const other = env.bridge.request("status");
    env.answer(env.ports[0], -1, { success: "yes" });
    await assert.rejects(other, error => error.code === undefined && /Invalid native host response/.test(error.message));
});

test("a queued mutation expires without ever reaching the native host", async () => {
    const env = environment();
    const first = env.bridge.request("getLoginItems");
    const queued = env.bridge.request("updateCredentials", { entryId: 1 });
    const rejected = assert.rejects(queued, error => !error.uncertain && /before it was sent/.test(error.message));
    env.expire(2); await rejected;
    assert.equal(env.ports[0].requests.length, 1);
    env.answer(env.ports[0]); await first;
    assert.equal(env.ports[0].requests.length, 1);
    assert.equal(env.timers.size, 0);
});

test("a timed-out sent mutation stays ordered before review and never resolves from a late reply", async () => {
    const env = environment();
    const save = env.bridge.request("saveCredentials");
    const rejected = assert.rejects(save, error => error.uncertain && /may still complete/.test(error.message));
    env.expire(1); await rejected;
    const review = env.bridge.request("getLoginItems");
    assert.equal(env.ports[0].requests.length, 1);
    env.answer(env.ports[0], 0);
    assert.equal(env.ports[0].requests[1].action, "getLoginItems");
    // A duplicate old reply cannot settle the review.
    env.answer(env.ports[0], 0);
    assert.equal(env.timers.size, 1);
    env.answer(env.ports[0], 1); await review;
    assert.equal(env.timers.size, 0);
});

test("disconnect isolates item and Duo hosts and distinguishes sent mutations from queued work", async t => {
    for (const action of ["saveCredentials", "duoRequests"]) {
        await t.test(action, async () => {
            const env = environment();
            const invalidations = action === "saveCredentials" ? 1 : 0;
            const queuedAction = action === "duoRequests" ? action : "getLoginItems";
            const active = env.bridge.request(action);
            const read = env.bridge.request(queuedAction);
            const status = env.bridge.request("status");
            const sentRejected = assert.rejects(active, error => error.uncertain === (action === "saveCredentials") && /disconnected/.test(error.message));
            const queuedRejected = assert.rejects(read, error => error.uncertain === false);
            env.ports[0].disconnect();
            await Promise.all([sentRejected, queuedRejected]);
            env.answer(env.ports[1]); await status;
            assert.equal(env.invalidations(), invalidations);
            const reconnected = env.bridge.request(queuedAction);
            assert.equal(env.ports.length, 3);
            env.ports[0].disconnect();
            env.ports[0].receive({ id: env.ports[2].requests[0].id, success: true, data: "stale" });
            assert.equal(env.invalidations(), invalidations);
            env.answer(env.ports[2]); await reconnected;
            assert.equal(env.timers.size, 0);
        });
    }
});

test("malformed and cross-channel replies cannot confirm a mutation", async () => {
    const env = environment();
    const save = env.bridge.request("updateCredentials");
    const status = env.bridge.request("status");
    const rejected = assert.rejects(save, error => error.uncertain && /Invalid native/.test(error.message));
    env.ports[0].receive({ id: env.ports[1].requests[0].id, success: true, data: {} });
    assert.equal(env.timers.size, 2);
    env.answer(env.ports[0], 0, { success: "yes" }); await rejected;
    env.answer(env.ports[1]); await status;
});

test("a lost native reply reports uncertainty even before the browser deadline", async () => {
    const env = environment();
    const save = env.bridge.request("updateCredentials");
    env.answer(env.ports[0], 0, { success: false, error: "Reply lost", uncertain: true });
    assert.equal((await save).uncertain, true);
    assert.equal(env.bridge.unresolved().length, 1);
});

test("read timeouts and failures before sending are safe to retry", async () => {
    const env = environment();
    const read = env.bridge.request("getLoginItems");
    const rejected = assert.rejects(read, error => !error.uncertain && /timed out/.test(error.message));
    env.expire(1); await rejected;
    env.ports[0].disconnect();
    env.failConnect("Host not installed");
    await assert.rejects(env.bridge.request("saveCredentials"), error => !error.uncertain && /not installed/.test(error.message));
    env.failConnect(null); env.failPost("Port closed");
    await assert.rejects(env.bridge.request("saveCredentials"), error => !error.uncertain && /Port closed/.test(error.message));
    assert.equal(env.timers.size, 0);
});

test("native queues are bounded and request metadata cannot be overridden", async () => {
    const env = environment();
    const active = env.bridge.request("getLoginItems", { id: 999, action: "updateCredentials" });
    assert.equal(env.ports[0].requests[0].action, "getLoginItems");
    assert.equal(env.ports[0].requests[0].id, 1);
    const queued = Array.from({ length: 32 }, () => env.bridge.request("getLoginItems"));
    const rejections = queued.map(call => assert.rejects(call, /disconnected/));
    await assert.rejects(env.bridge.request("saveCredentials"), /Too many/);
    const activeRejection = assert.rejects(active, /disconnected/);
    env.ports[0].disconnect();
    await Promise.all([activeRejection, ...rejections]);
    assert.equal(env.timers.size, 0);
});

test("a silent live host is disconnected at a bounded recovery deadline without replaying its mutation", async () => {
    const env = environment();
    const mutation = env.bridge.request("saveCredentials", { name: "Example" });
    const rejected = assert.rejects(mutation, error => error.uncertain && typeof error.operationId === "string");
    const operationId = env.ports[0].requests[0].operationId;
    env.expire(1); await rejected;
    const queued = env.bridge.request("getLoginItems");
    const queuedRejected = assert.rejects(queued, /recovery deadline/);
    env.expire(2); await queuedRejected;
    assert.equal(env.ports[0].requests.length, 1);
    assert.deepEqual(env.bridge.unresolved(), [{ operationId, action: "saveCredentials" }]);
    const review = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], 0, { data: { state: "pending", operationId } });
    await review;
    await assert.rejects(env.bridge.request("updateCredentials", { entryId: 1 }), error => error.uncertain && error.operationId === operationId);
    const finished = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], 1, { data: { state: "committed", operationId, revision: 1 } });
    await finished;
    const next = env.bridge.request("updateCredentials", { entryId: 1 });
    assert.equal(env.ports.length, 3);
    env.answer(env.ports[2]); await next;
    assert.equal(env.bridge.unresolved().length, 0);
});

test("idle native connections close without invalidating current decisions and reopen on demand", async () => {
    const env = environment({ idleTimeoutMs: 20_000 });
    const read = env.bridge.request("getLoginItems"); env.answer(env.ports[0]); await read;
    assert.equal(env.timers.get(2).ms, 20_000);
    env.expire(2);
    assert.equal(env.invalidations(), 0);
    const next = env.bridge.request("getLoginItems");
    assert.equal(env.ports.length, 2); env.answer(env.ports[1]); await next;
});

test("worker restart preserves retired operation identities and requires review without replay", async () => {
    const stored = { pmUnresolvedOperations: [null, { operationId: {}, action: "saveCredentials" }, { operationId: "invalid-action", action: "" }, { operationId: "save-before-crash", action: "managerUpdate", password: "must-not-persist" }] };
    const session = {
        get(key, callback) { callback({ [key]: structuredClone(stored[key]) }); },
        set(value, callback) { Object.assign(stored, structuredClone(value)); callback(); }
    };
    const env = environment();
    // Instantiate a fresh bridge against browser-owned session storage.
    const bridge = native.create({ chrome: { ...env.chrome, storage: { session } }, protocol,
        contract: require("./command_contract.js"), crypto: require("node:crypto").webcrypto,
        onDisconnect() {}, setTimeout, clearTimeout, idleTimeoutMs: 0 });
    await assert.rejects(bridge.request("saveCredentials", { ...nativeFields("saveCredentials"), name: "Another" }), /reconciled/);
    assert.equal(env.ports.length, 0);
    assert.deepEqual(bridge.unresolved(), [{ operationId: "save-before-crash", action: "managerUpdate" }]);
    const review = bridge.reconcile("save-before-crash");
    const request = env.ports[0].requests[0];
    env.ports[0].receive({ id: request.id, protocolVersion: require("./command_contract.js").protocolVersion, success: true, data: { state: "failed", operationId: "save-before-crash", revision: null } });
    await review;
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(stored.pmUnresolvedOperations, []);
});

test("a committed HOTP result with a full-width counter returns its code without entering recovery", async () => {
    const env = environment();
    const code = env.bridge.request("getTotp", { entryId: 1 });
    env.answer(env.ports[0], 0, { data: { mode: "hotp", code: "123456", expires_in: null, counter: "18446744073709551614" } });
    const response = await code;
    assert.equal(response.data.counter, "18446744073709551614");
    assert.equal(response.data.code, "123456");
    assert.deepEqual(env.bridge.unresolved(), []);
});

test("unknown operation outcomes require an explicit acknowledgement and pending operations cannot be acknowledged", async () => {
    const env = environment();
    const mutation = env.bridge.request("saveCredentials", { name: "Example" });
    const rejected = assert.rejects(mutation, error => error.uncertain);
    const operationId = env.ports[0].requests[0].operationId;
    env.expire(1); await rejected;
    assert.throws(() => env.bridge.acknowledgeUnknown(operationId), /reviewed unknown/);
    let review = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], 0, { data: { state: "pending", operationId } }); await review;
    assert.throws(() => env.bridge.acknowledgeUnknown(operationId), /reviewed unknown/);
    review = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], 1, { data: { state: "unknown", operationId } }); await review;
    assert.equal(env.bridge.acknowledgeUnknown(operationId).success, true);
    assert.equal(env.bridge.unresolved().length, 0);
    assert.equal(env.ports[0].requests.length, 1, "acknowledgement does not replay the original mutation");
});

test("pushed status uses its own port, validates each record and reports why it ended", async () => {
    const env = environment();
    const version = require("./command_contract.js").protocolVersion;
    const records = [], ends = [];
    const listen = () => env.bridge.subscribeStatus({ onStatus: r => records.push(r), onEnd: e => ends.push(e) });
    await assert.rejects(env.bridge.request("statusEvents"), /Unsupported native operation/);
    listen();
    const [port] = env.ports;
    const { id, action } = port.requests[0];
    assert.equal(action, "statusEvents");
    const status = { locked: false, version: "0.1.0", warning: null };
    port.receive({ id, protocolVersion: version, success: true, data: status });
    port.receive({ id, protocolVersion: version, success: true, data: { ...status, locked: true } });
    assert.deepEqual(records.map(r => r.data.locked), [false, true]);
    port.disconnect();
    assert.deepEqual(ends, [{ error: "Status subscription ended", received: 2 }]);
    // An older host cannot parse the action and answers with ID 0.
    listen();
    env.ports[1].receive({ id: 0, protocolVersion: version, success: false, error: "invalid request" });
    assert.deepEqual(ends[1], { error: "Native host does not support status events", received: 0 });
    // A server that refuses the subscription ends it with its reason.
    listen();
    const refused = env.ports[2].requests[0].id;
    env.ports[2].receive({ id: refused, protocolVersion: version, success: false, error: "Too many status subscribers" });
    assert.deepEqual(ends[2], { error: "Too many status subscribers", received: 0 });
    // Closing on purpose is not an unexpected end.
    const handle = listen();
    handle.close();
    env.ports[3].disconnect();
    assert.equal(ends.length, 3);
    assert.equal(records.length, 2);
    assert.equal(env.invalidations(), 0);
});

test("a late reply to a timed-out mutation keeps it listed for the review the caller was sent to", async () => {
  // With session storage the identity is listed before sending; the change
  // must still be announced when the operation becomes uncertain.
  for (const stored of [false, true]) {
    let changes = 0;
    const session = { get(key, callback) { callback({}); }, set(value, callback) { callback(); } };
    const env = environment({ onUnresolvedChange: () => changes++, ...(stored ? { storage: { session } } : {}) });
    const save = env.bridge.request("saveCredentials");
    await new Promise(resolve => setImmediate(resolve));
    const rejected = assert.rejects(save, error => error.uncertain && /Review its outcome/.test(error.message));
    env.expire(1); await rejected;
    const [{ operationId }] = env.bridge.unresolved();
    assert.equal(changes, 1, "an operation needing review is announced");
    // The reply arrives within the recovery grace period: before this fix it
    // silently removed the entry the person had been told to review.
    env.answer(env.ports[0], 0);
    assert.deepEqual(env.bridge.unresolved().map(record => record.operationId), [operationId]);
    assert.equal(changes, 1);
    // A further change still waits for that review.
    await assert.rejects(env.bridge.request("updateCredentials", { password: "synthetic" }), /must be reconciled/);
    // Reviewing it settles and removes it, which is announced too.
    const review = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], -1, { data: { operationId, state: "committed" } });
    assert.equal((await review).data.state, "committed");
    assert.deepEqual(env.bridge.unresolved(), []);
    assert.equal(changes, 2);
  }
});
