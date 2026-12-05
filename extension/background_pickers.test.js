const test = require("node:test");
const assert = require("node:assert/strict");
const pickers = require("./background_pickers.js");
const security = require("./background_security.js");
const protocol = require("./native_protocol.js");
const flush = () => new Promise(resolve => setImmediate(resolve));

function environment(username = "alice", kind = "login") {
    const deliveries = [], removed = [], timers = [], cleared = new Set(), calls = [], logins = [], requests = [];
    let sessionId = "a".repeat(64), revision = 1, omitSession = false;
    let heldTab, releaseTab, heldWindow, releaseWindow, heldDelivery, releaseDelivery, heldNative, releaseNative, heldList, releaseList;
    let topUrl = "https://example.com", closed = false, destinationRead = 0, invalidateAtRead;
    let delivered;
    const delivery = new Promise(resolve => { delivered = resolve; });
    const chrome = {
        runtime: { id: "abcdefghijklmnopabcdefghijklmnop", getURL: path => `chrome-extension://abcdefghijklmnopabcdefghijklmnop/${path}` },
        tabs: {
            async get() {
                if (heldTab) await new Promise(resolve => { releaseTab = resolve; });
                if (closed) throw new Error("Tab not found");
                return { get url() {
                    destinationRead++;
                    if (destinationRead === invalidateAtRead) queueMicrotask(() => service.invalidate());
                    return topUrl;
                } };
            },
            async sendMessage(tab, message, options) {
                deliveries.push({ tab, message, options });
                delivered();
                if (heldDelivery) await new Promise(resolve => { releaseDelivery = resolve; });
            }
        },
        windows: {
            create(options, callback) { if (heldWindow) releaseWindow = () => callback({ id: 42 }); else callback({ id: 42 }); },
            remove(id, callback) { removed.push(id); callback?.(); }
        }
    };
    const service = pickers.create({ chrome, security, protocol, crypto: require("node:crypto").webcrypto,
        setTimeout(fn) { return timers.push(fn); }, clearTimeout(id) { cleared.add(id); },
        onLoginSelected(login) { logins.push(login); },
        async nativeRequest(action, fields) {
            calls.push(action); requests.push({ action, ...fields });
            if (["getLoginItem", "getAutofillItem", "getTotp"].includes(action)) {
                if (heldNative) await new Promise(resolve => { releaseNative = resolve; });
                if (fields.expectedSession !== sessionId) return { success: false, error: "Unlock session changed" };
                if (fields.expectedRevision !== revision) return { success: false, error: "Item changed" };
                return { success: true, sessionId, data: action === "getTotp" ? { code: "123456" } : { username, password: "synthetic-secret" } };
            }
            if (heldList) await new Promise(resolve => { releaseList = resolve; });
            return { success: true, sessionId: omitSession ? undefined : sessionId, data: [{id:1,revision,name:"Example",kind,has_totp:true}] };
        }
    });
    const sender = { tab: { id: 1 }, frameId: 3, documentId: "original-document", url: "https://example.com", origin: "https://example.com" };
    const popup = { id: chrome.runtime.id, url: chrome.runtime.getURL("picker.html") };
    return { service, sender, popup, deliveries, removed, timers, liveTimers: () => timers.filter((_, i) => !cleared.has(i + 1)), calls, logins, delivery,
        open: () => service.open({ kind }, sender),
        requests, switchSession() { sessionId = "b".repeat(64); }, changeItem() { revision++; }, omitSession() { omitSession = true; },
        holdTab() { heldTab = true; }, releaseTab() { releaseTab(); },
        holdWindow() { heldWindow = true; }, releaseWindow() { releaseWindow(); },
        holdDelivery() { heldDelivery = true; }, releaseDelivery() { releaseDelivery(); },
        navigate(url) { topUrl = url; },
        closeTab() { closed = true; },
        invalidateAtDestinationRead(number) { invalidateAtRead = number; },
        holdNative() { heldNative = true; }, releaseNative() { releaseNative(); },
        holdList() { heldList = true; }, releaseList() { releaseList(); }
    };
}

test("invalidation while opening a picker cancels tab lookup and delayed window creation", async t => {
    for (const stage of ["Tab", "Window"]) {
        await t.test(stage, async () => {
            const env = environment(); env[`hold${stage}`]();
            const opening = env.open();
            const rejected = assert.rejects(opening, /expired/);
            await flush(); env.service.invalidate(); env[`release${stage}`](); await rejected;
            // Account summaries load alongside window creation; no secret is requested.
            assert.deepEqual(env.calls, stage === "Window" ? ["getLoginItems"] : []);
            assert.equal(env.liveTimers().length, 0, "no expiry timer outlives the decision");
            assert.deepEqual(env.removed, stage === "Window" ? [42] : []);
        });
    }
});

test("navigation before or during selection prevents releasing every kind of secret", async t => {
    for (const kind of ["login", "totp", "payment-card", "identity"]) {
        for (const stage of ["before", "during"]) await t.test(`${kind}: ${stage}`, async () => {
            const env = environment("alice", kind), { token } = await env.open(); await flush();
            if (stage === "before") env.navigate("https://other.example");
            else env.holdNative();
            const completion = env.service.complete({ token, id: 1 }, env.popup);
            const rejected = assert.rejects(completion, /destination changed/);
            if (stage === "during") {
                await flush(); env.navigate("https://other.example"); env.releaseNative();
            }
            await rejected;
            assert.equal(env.deliveries.length, 1);
            assert.equal(env.deliveries[0].message.payload, null);
            assert.equal(env.service.data({ token }, env.popup).success, false);
            assert.equal(env.logins.length, 0);
            if (stage === "before") assert.equal(env.calls.length, 1, "no secret fetch before destination validation");
        });
    }
});

test("a closed destination discards its picker without fetching a secret", async () => {
    const env = environment(), { token } = await env.open(); await flush();
    env.closeTab();
    await assert.rejects(env.service.complete({ token, id: 1 }, env.popup), /destination is unavailable/);
    assert.equal(env.calls.length, 1);
    assert.equal(env.deliveries.at(-1).message.payload, null);
    assert.equal(env.service.data({ token }, env.popup).success, false);
});

test("invalidation between destination validation and its continuation cannot fetch or release a secret", async t => {
    for (const stage of ["before fetch", "before release"]) await t.test(stage, async () => {
        const env = environment(), { token } = await env.open(); await flush();
        env.invalidateAtDestinationRead(stage === "before fetch" ? 2 : 3);
        await assert.rejects(env.service.complete({ token, id: 1 }, env.popup), /expired/);
        assert.equal(env.deliveries.length, 1);
        assert.equal(env.deliveries[0].message.payload, null);
        assert.equal(env.logins.length, 0);
        assert.equal(await env.service.matchesFilledLogin(env.sender, "alice", "synthetic-secret"), false);
        if (stage === "before fetch") assert.equal(env.calls.length, 1);
    });
});

test("structured usernames remain eligible for filled-login prompt suppression", async t => {
    for (const username of ["None", null, ""]) {
        await t.test(JSON.stringify(username), async () => {
            const env = environment(username); const { token } = await env.open(); await flush();
            await env.service.complete({ token, id: 1 }, env.popup);
            assert.equal(env.deliveries[0].message.payload.username, username);
            assert.equal(await env.service.matchesFilledLogin(env.sender, username || "", "synthetic-secret"), true);
            assert.equal(await env.service.matchesFilledLogin(env.sender, "", "synthetic-secret"), true);
        });
    }
});

test("a delayed delivery acknowledgement cannot recreate login context after locking", { timeout: 5000 }, async () => {
    const env = environment(); const { token } = await env.open(); await flush();
    env.holdDelivery();
    const completion = env.service.complete({ token, id: 1 }, env.popup);
    await env.delivery;
    env.service.invalidate(); env.releaseDelivery();
    assert.equal((await completion).success, true);
    assert.equal(env.logins.length, 0);
    assert.equal(await env.service.matchesFilledLogin(env.sender, "alice", "synthetic-secret"), false);
});

test("closing, canceling, expiring and invalidating a picker cancel its original document once", async t => {
    for (const action of ["close", "cancel", "expire", "invalidate"]) {
        await t.test(action, async () => {
            const env = environment(); const { token } = await env.open(); await flush();
            if (action === "close") env.service.windowRemoved(42);
            if (action === "cancel") await env.service.complete({ token, cancel: true }, env.popup);
            if (action === "expire") env.timers[0]();
            if (action === "invalidate") env.service.invalidate();
            assert.equal(env.service.data({ token }, env.popup).success, false);
            assert.equal(env.deliveries.length, 1);
            assert.equal(env.deliveries[0].message.token, token);
            assert.equal(env.deliveries[0].message.payload, null);
            assert.equal(env.deliveries[0].options.documentId, "original-document");
            const removed = env.removed.length;
            env.service.windowRemoved(42); env.service.invalidate(); env.timers[0]();
            assert.equal(env.deliveries.length, 1);
            assert.equal(env.removed.length, removed);
        });
    }
});

test("every picker retains its reviewed session and revision across a quick vault switch or item edit", async t => {
    for (const kind of ["login", "totp", "payment-card", "identity"]) {
        for (const change of ["switchSession", "changeItem"]) await t.test(`${kind}: ${change}`, async () => {
            const env = environment("alice", kind);
            const { token } = await env.open(); await flush();
            env[change]();
            await assert.rejects(env.service.complete({ token, id: 1 }, env.popup), /session changed|Item changed/);
            assert.equal(env.deliveries.length, 0);
            const request = env.requests.at(-1);
            assert.equal(request.expectedSession, "a".repeat(64));
            assert.equal(request.expectedRevision, 1);
            if (kind === "login" || kind === "totp") assert.equal(request.domain, "https://example.com");
        });
    }
});

test("a lookup without a valid unlock session cannot authorize a picker", async () => {
    const env = environment(); env.omitSession();
    const { token } = await env.open(); await flush();
    assert.match(env.service.data({ token }, env.popup).error, /Unlock session unavailable/);
    await assert.rejects(env.service.complete({ token, id: 1 }, env.popup), /Unlock session unavailable/);
    assert.deepEqual(env.calls, ["getLoginItems"]);
});


test("summaries load while the picker window opens and the view gets them in one response", async () => {
    const env = environment(); env.holdWindow();
    const opening = env.open(); await flush();
    assert.deepEqual(env.calls, ["getLoginItems"], "the lookup does not wait for the window");
    env.releaseWindow();
    const { token } = await opening;
    assert.equal(env.calls.length, 1);
    const data = await env.service.dataWhenLoaded({ token }, env.popup);
    assert.equal(data.loading, false);
    assert.deepEqual(data.items.map(item => item.name), ["Example"]);
    assert.equal((await env.service.dataWhenLoaded({ token }, env.sender)).success, false);
});

test("a picker view waiting for summaries sees expiry instead of stale items", async () => {
    const env = environment(); env.holdList();
    const { token } = await env.open(); await flush();
    const waiting = env.service.dataWhenLoaded({ token }, env.popup);
    await flush();
    env.service.invalidate(); env.releaseList();
    assert.equal((await waiting).success, false);
});

test("picker retry reloads summaries only and rejects untrusted requests", async () => {
    const env = environment(); const {token} = await env.open(); await flush();
    const before = env.calls.length;
    assert.equal(env.service.data({token,retry:true}, env.sender).success, false);
    assert.equal(env.calls.length, before);
    const retry = env.service.data({token,retry:true}, env.popup);
    assert.equal(retry.loading, true);
    await flush();
    assert.equal(env.service.data({token}, env.popup).loading, false);
    assert.equal(env.calls.filter(action => action === "getLoginItems").length, 2);
    assert.equal(env.calls.includes("getLoginItem"), false);
    env.service.invalidate();
    assert.equal(env.service.data({token,retry:true}, env.popup).success, false);
});
