const test = require("node:test");
const assert = require("node:assert/strict");
const native = require("./background_native.js");
const protocol = require("./native_protocol.js");
const contract = require("./command_contract.js");
const { nativeFields, nativeData } = require("./test_fixtures.cjs");

const GRACE = 5000;
const deadline = action => contract.operations[action].timeoutMs;

function environment(options = {}) {
    const ports = [], timers = new Map();
    let timerId = 0, invalidations = 0, connectError, postError;
    const chrome = { ...(options.storage ? { storage: options.storage } : {}), runtime: { connectNative() {
        if (connectError) throw new Error(connectError);
        const port = { requests: [], closed: false,
            onMessage: { addListener(fn) { port.receive = fn; } },
            onDisconnect: { addListener(fn) { port.drop = fn; } },
            postMessage(request) { if (postError) throw new Error(postError); port.requests.push(request); },
            disconnect() { port.closed = true; }
        };
        ports.push(port); return port;
    } } };
    const bridge = native.create({ chrome, protocol, contract, crypto: require("node:crypto").webcrypto, idleTimeoutMs: 0, ...options,
        onDisconnect() { invalidations++; },
        setTimeout(fn, ms) { timers.set(++timerId, { fn, ms }); return timerId; },
        clearTimeout(id) { timers.delete(id); }
    });
    const request = bridge.request;
    bridge.request = (action, fields = {}) => request(action, { ...nativeFields(action), ...fields });
    function sent(port, action) {
        const found = port.requests.filter(request => request.action === action).at(-1);
        assert.ok(found, `${action} was sent`);
        return found;
    }
    // Answer the last `action` sent on `port`, as the bridge would.
    function answer(port, action, extra = {}) {
        const request = sent(port, action);
        if (action === "operationStatus" && extra.data) extra = { ...extra, data: { revision: null, ...extra.data } };
        const response = { id: request.id, protocolVersion: contract.protocolVersion, success: true, data: nativeData(action), ...extra };
        if (request.operationId && response.success) response.operation = { operationId: request.operationId, state: "committed", revision: null };
        port.receive(response);
    }
    // Fire the newest timer of `ms`.
    function expire(ms) {
        const id = [...timers].filter(([, timer]) => timer.ms === ms).map(([id]) => id).at(-1);
        assert.ok(id, `a ${ms} ms timer`);
        const { fn } = timers.get(id);
        timers.delete(id);
        fn();
    }
    return { bridge, ports, timers, chrome, answer, sent, expire,
        failConnect(message) { connectError = message; },
        failPost(message) { postError = message; },
        invalidations: () => invalidations
    };
}
const settled = () => new Promise(resolve => setImmediate(resolve));

test("every request shares one port and answers arrive in any order", async () => {
    const env = environment();
    const save = env.bridge.request("updateCredentials", { password: "synthetic" });
    const duo = env.bridge.request("duoRequests");
    const lock = env.bridge.request("lock");
    const status = env.bridge.request("status");
    assert.equal(env.ports.length, 1);
    assert.deepEqual(env.ports[0].requests.map(r => r.action), ["updateCredentials", "duoRequests", "lock", "status"]);
    assert.deepEqual(new Set(env.ports[0].requests.map(r => r.id)).size, 4);
    // Each sent request waits for the bridge's deadline plus a grace period.
    assert.ok([...env.timers.values()].some(timer => timer.ms === deadline("duoRequests") + GRACE));
    env.answer(env.ports[0], "status"); await status;
    env.answer(env.ports[0], "lock"); await lock;
    env.answer(env.ports[0], "duoRequests"); await duo;
    env.answer(env.ports[0], "updateCredentials"); await save;
    assert.equal(env.timers.size, 0);
});

test("mutations other than lock run one at a time, after the last settles", async () => {
    const env = environment();
    const first = env.bridge.request("saveCredentials");
    const second = env.bridge.request("updateCredentials", { entryId: 1 });
    const lock = env.bridge.request("lock");
    assert.deepEqual(env.ports[0].requests.map(r => r.action), ["saveCredentials", "lock"]);
    env.answer(env.ports[0], "saveCredentials"); await first;
    assert.equal(env.ports[0].requests.at(-1).action, "updateCredentials");
    env.answer(env.ports[0], "updateCredentials"); await second;
    env.answer(env.ports[0], "lock"); await lock;
    assert.equal(env.timers.size, 0);
});

test("a host of another protocol version rejects with its versions, for an Update needed status", async () => {
    const env = environment();
    const status = env.bridge.request("status");
    env.answer(env.ports[0], "status", { protocolVersion: 1, nativeVersion: "0.0.9" });
    await assert.rejects(status, error =>
        error.code === "protocol_mismatch" && error.protocolVersion === 1 && error.nativeVersion === "0.0.9"
            && /Incompatible native protocol/.test(error.message));
    // Any other malformed reply stays a generic failure.
    const other = env.bridge.request("status");
    env.answer(env.ports[0], "status", { success: "yes" });
    await assert.rejects(other, error => error.code === undefined && /Invalid native host response/.test(error.message));
});

test("a mutation waiting behind another expires without ever reaching the bridge", async () => {
    const env = environment();
    const first = env.bridge.request("saveCredentials");
    const queued = env.bridge.request("updateCredentials", { entryId: 1 });
    const rejected = assert.rejects(queued, error => !error.uncertain && /before it was sent/.test(error.message));
    env.expire(deadline("updateCredentials")); await rejected;
    env.answer(env.ports[0], "saveCredentials"); await first;
    assert.deepEqual(env.ports[0].requests.map(r => r.action), ["saveCredentials"]);
    assert.equal(env.timers.size, 0);
});

test("the bridge's deadline answer marks a sent mutation for review", async () => {
    const env = environment();
    const save = env.bridge.request("updateCredentials");
    const { operationId } = env.sent(env.ports[0], "updateCredentials");
    env.answer(env.ports[0], "updateCredentials", { success: false, error: "The password manager did not answer in time.", uncertain: true, operationId, data: undefined });
    const response = await save;
    assert.equal(response.uncertain, true);
    assert.equal(response.operationId, operationId);
    assert.deepEqual(env.bridge.unresolved(), [{ operationId, action: "updateCredentials" }]);
    await assert.rejects(env.bridge.request("saveCredentials"), /must be reconciled/);
});

test("a silent port is closed past deadline and grace without replaying its mutation", async () => {
    const env = environment();
    const mutation = env.bridge.request("saveCredentials", { name: "Example" });
    const read = env.bridge.request("getLoginItems");
    const mutationRejected = assert.rejects(mutation, error => error.uncertain && /recovery deadline/.test(error.message));
    const readRejected = assert.rejects(read, error => !error.uncertain && /recovery deadline/.test(error.message));
    const { operationId } = env.sent(env.ports[0], "saveCredentials");
    env.expire(deadline("saveCredentials") + GRACE);
    await Promise.all([mutationRejected, readRejected]);
    assert.equal(env.ports[0].closed, true);
    assert.equal(env.invalidations(), 1);
    // A reply arriving after the close cannot settle anything.
    env.answer(env.ports[0], "saveCredentials");
    assert.deepEqual(env.bridge.unresolved(), [{ operationId, action: "saveCredentials" }]);
    const review = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], "operationStatus", { data: { state: "pending", operationId } });
    await review;
    await assert.rejects(env.bridge.request("updateCredentials", { entryId: 1 }), error => error.uncertain && error.operationId === operationId);
    const finished = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], "operationStatus", { data: { state: "committed", operationId, revision: 1 } });
    await finished;
    const next = env.bridge.request("updateCredentials", { entryId: 1 });
    env.answer(env.ports[1], "updateCredentials"); await next;
    assert.equal(env.ports.length, 2);
    assert.equal(env.bridge.unresolved().length, 0);
    assert.equal(env.sent(env.ports[0], "saveCredentials").operationId, operationId, "never sent again");
    assert.equal(env.ports[0].requests.length, 2);
});

test("unknown, duplicate and cross-request replies cannot settle a request", async () => {
    const env = environment();
    const save = env.bridge.request("updateCredentials");
    const status = env.bridge.request("status");
    const rejected = assert.rejects(save, error => error.uncertain && /Invalid native/.test(error.message));
    env.ports[0].receive({ id: 999, protocolVersion: contract.protocolVersion, success: true, data: "stale" });
    env.ports[0].receive({ id: 0, protocolVersion: contract.protocolVersion, success: false, error: "invalid request" });
    // The status reply's shape cannot confirm the mutation.
    env.answer(env.ports[0], "updateCredentials", { success: "yes" }); await rejected;
    env.answer(env.ports[0], "status"); await status;
    // A second answer for a settled ID is ignored.
    env.answer(env.ports[0], "status");
    assert.equal(env.timers.size, 0);
});

test("disconnect settles everything: sent mutations are uncertain, the rest safe to retry", async () => {
    const env = environment();
    const active = env.bridge.request("saveCredentials");
    const read = env.bridge.request("getLoginItems");
    const waiting = env.bridge.request("updateCredentials", { entryId: 1 });
    const sentRejected = assert.rejects(active, error => error.uncertain && /disconnected/.test(error.message));
    const readRejected = assert.rejects(read, error => error.uncertain === false);
    const waitingRejected = assert.rejects(waiting, error => error.uncertain === false);
    env.ports[0].drop();
    await Promise.all([sentRejected, readRejected, waitingRejected]);
    assert.equal(env.invalidations(), 1);
    assert.equal(env.ports.length, 1, "nothing waiting starts on a new port");
    const reconnected = env.bridge.request("getLoginItems");
    assert.equal(env.ports.length, 2);
    env.ports[0].receive({ id: env.sent(env.ports[1], "getLoginItems").id, success: true, data: "stale" });
    env.answer(env.ports[1], "getLoginItems"); await reconnected;
    assert.equal(env.timers.size, 0);
});

test("failures before sending are safe to retry", async () => {
    const env = environment();
    env.failConnect("Host not installed");
    await assert.rejects(env.bridge.request("saveCredentials"), error => !error.uncertain && /not installed/.test(error.message));
    env.failConnect(null); env.failPost("Port closed");
    await assert.rejects(env.bridge.request("saveCredentials"), error => !error.uncertain && /Port closed/.test(error.message));
    assert.equal(env.bridge.unresolved().length, 0);
    assert.equal(env.timers.size, 0);
});

test("pending requests are bounded and request metadata cannot be overridden", async () => {
    const env = environment();
    const first = env.bridge.request("getLoginItems", { id: 999, action: "updateCredentials" });
    assert.equal(env.ports[0].requests[0].action, "getLoginItems");
    assert.equal(env.ports[0].requests[0].id, 1);
    const more = Array.from({ length: 63 }, () => env.bridge.request("getLoginItems"));
    const rejections = [first, ...more].map(call => assert.rejects(call, /disconnected/));
    await assert.rejects(env.bridge.request("status"), /Too many/);
    await assert.rejects(env.bridge.request("cancel", { target: 1 }), /Unsupported/);
    env.ports[0].drop();
    await Promise.all(rejections);
    assert.equal(env.timers.size, 0);
});

test("an idle port closes without invalidating decisions and reopens on demand", async () => {
    const env = environment({ idleTimeoutMs: 20_000 });
    const read = env.bridge.request("getLoginItems"); env.answer(env.ports[0], "getLoginItems"); await read;
    env.expire(20_000);
    assert.equal(env.ports[0].closed, true);
    assert.equal(env.invalidations(), 0);
    const next = env.bridge.request("getLoginItems");
    assert.equal(env.ports.length, 2); env.answer(env.ports[1], "getLoginItems"); await next;
    // A status subscription keeps the port open; closing it lets it idle.
    const subscription = env.bridge.subscribeStatus({ onStatus() {}, onEnd() {} });
    assert.ok(![...env.timers.values()].some(timer => timer.ms === 20_000));
    env.bridge.closeIdle();
    assert.equal(env.ports[1].closed, false);
    subscription.close();
    env.bridge.closeIdle();
    assert.equal(env.ports[1].closed, true);
    assert.equal(env.invalidations(), 0);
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
        contract, crypto: require("node:crypto").webcrypto,
        onDisconnect() {}, setTimeout, clearTimeout, idleTimeoutMs: 0 });
    await assert.rejects(bridge.request("saveCredentials", { ...nativeFields("saveCredentials"), name: "Another" }), /reconciled/);
    assert.equal(env.ports.length, 0);
    assert.deepEqual(bridge.unresolved(), [{ operationId: "save-before-crash", action: "managerUpdate" }]);
    const review = bridge.reconcile("save-before-crash");
    await settled();
    const request = env.ports[0].requests[0];
    env.ports[0].receive({ id: request.id, protocolVersion: contract.protocolVersion, success: true, data: { state: "failed", operationId: "save-before-crash", revision: null } });
    await review;
    await settled();
    assert.deepEqual(stored.pmUnresolvedOperations, []);
});

test("mutation identities are saved before they are sent", async () => {
    let release;
    const writes = [];
    const session = {
        get(key, callback) { callback({}); },
        set(value, callback) { writes.push(structuredClone(value)); release = callback; }
    };
    const env = environment({ storage: { session } });
    const save = env.bridge.request("saveCredentials");
    await settled();
    assert.equal(env.ports.length, 0);
    const [{ pmUnresolvedOperations: [{ operationId }] }] = writes;
    release();
    await settled();
    assert.equal(env.sent(env.ports[0], "saveCredentials").operationId, operationId);
    env.answer(env.ports[0], "saveCredentials"); await save;
    release();
    await settled();
    assert.deepEqual(writes.at(-1).pmUnresolvedOperations, []);
});

test("a committed HOTP result with a full-width counter returns its code without entering recovery", async () => {
    const env = environment();
    const code = env.bridge.request("getTotp", { entryId: 1 });
    env.answer(env.ports[0], "getTotp", { data: { mode: "hotp", code: "123456", expires_in: null, counter: "18446744073709551614" } });
    const response = await code;
    assert.equal(response.data.counter, "18446744073709551614");
    assert.equal(response.data.code, "123456");
    assert.deepEqual(env.bridge.unresolved(), []);
});

test("unknown operation outcomes require an explicit acknowledgement and pending operations cannot be acknowledged", async () => {
    const env = environment();
    const mutation = env.bridge.request("saveCredentials", { name: "Example" });
    const rejected = assert.rejects(mutation, error => error.uncertain);
    const { operationId } = env.sent(env.ports[0], "saveCredentials");
    env.ports[0].drop(); await rejected;
    assert.throws(() => env.bridge.acknowledgeUnknown(operationId), /reviewed unknown/);
    let review = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], "operationStatus", { data: { state: "pending", operationId } }); await review;
    assert.throws(() => env.bridge.acknowledgeUnknown(operationId), /reviewed unknown/);
    review = env.bridge.reconcile(operationId);
    env.answer(env.ports[1], "operationStatus", { data: { state: "unknown", operationId } }); await review;
    assert.equal(env.bridge.acknowledgeUnknown(operationId).success, true);
    assert.equal(env.bridge.unresolved().length, 0);
    assert.equal(env.ports[0].requests.length, 1, "acknowledgement does not replay the original mutation");
});

test("pushed status shares the port, validates each record, is cancelled on close and reports why it ended", async () => {
    const env = environment();
    const version = contract.protocolVersion;
    const records = [], ends = [];
    const listen = () => env.bridge.subscribeStatus({ onStatus: r => records.push(r), onEnd: e => ends.push(e) });
    await assert.rejects(env.bridge.request("statusEvents"), /Unsupported native operation/);
    const first = listen();
    const [port] = env.ports;
    const { id } = env.sent(port, "statusEvents");
    const status = { locked: false, version: "0.1.0", warning: null };
    port.receive({ id, protocolVersion: version, success: true, data: status });
    // Requests are answered on the same port while the stream is open.
    const asked = env.bridge.request("status");
    assert.equal(env.ports.length, 1);
    env.answer(port, "status"); await asked;
    port.receive({ id, protocolVersion: version, success: true, data: { ...status, locked: true } });
    assert.deepEqual(records.map(r => r.data.locked), [false, true]);
    // Closing on purpose withdraws it at the bridge and is not an end.
    first.close();
    assert.deepEqual(env.sent(port, "cancel").target, id);
    port.receive({ id, protocolVersion: version, success: true, data: status });
    assert.equal(records.length, 2);
    assert.equal(ends.length, 0);
    // A refusal under its ID ends it with the reason.
    listen();
    const refused = env.sent(port, "statusEvents").id;
    port.receive({ id: refused, protocolVersion: version, success: false, error: "Too many status subscribers" });
    assert.deepEqual(ends[0], { error: "Too many status subscribers", received: 0 });
    // An invalid record ends it and withdraws it.
    listen();
    const invalid = env.sent(port, "statusEvents").id;
    port.receive({ id: invalid, protocolVersion: version, success: true, data: { locked: "no" } });
    assert.equal(ends.length, 2);
    assert.equal(env.sent(port, "cancel").target, invalid);
    // The port closing ends the rest.
    listen();
    port.drop();
    assert.deepEqual(ends[2], { error: "Native messaging host disconnected", received: 0 });
    assert.equal(records.length, 2);
});
