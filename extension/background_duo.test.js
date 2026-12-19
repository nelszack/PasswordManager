const test = require("node:test");
const assert = require("node:assert/strict");
const service = require("./background_duo.js");
const detection = require("./duo_detection.js");

function environment({ sessionStore = null, deferRead = null, storageError = null, throwOnSet = 0 } = {}) {
    const sender = { url: "https://login.example/duo", origin: "https://login.example", tab: { id: 7 }, frameId: 0, documentId: "doc-one" };
    const popup = { id: "extension", url: "chrome-extension://extension/duo_prompt.html" };
    const created = [], removed = [], calls = [], timers = [], arms = [], tabEvents = { replaced: [], removed: [] };
    let armAnswer = { success: true };
    const pushed = [];
    // Calls back as the browser does, with runtime.lastError set during the call on failure.
    const withError = callback => {
        chrome.runtime.lastError = storageError ? { message: storageError } : null;
        try { callback(); } finally { chrome.runtime.lastError = null; }
    };
    let active = true, origin = "https://login.example", locked = false, holdPoll, holdDecision, decisionError, holdTab;
    let items = [{ id: 1, name: "Work", has_duo: true }];
    let issuerItems = [];
    let pending = [{ id: "request-one", application: "Example VPN", username: "alice", location: "Example City",
        summary: "Login", expires_at: Math.floor(Date.now() / 1000) + 300,
        code_digits: null, unsupported: null, fingerprint: "a".repeat(128) }];
    const chrome = { runtime: { id: "extension", getURL: path => `chrome-extension://extension/${path}`, lastError: null },
        // A session storage area shared by successive workers of one browser session.
        ...(sessionStore ? { storage: { session: {
            get(key, callback) {
                const read = () => withError(() => callback({ [key]: sessionStore[key] && JSON.parse(JSON.stringify(sessionStore[key])) }));
                if (deferRead) deferRead.push(read); else read();
            },
            set(value, callback) { if (throwOnSet-- > 0) throw new Error("storage unavailable"); if (!storageError) Object.assign(sessionStore, JSON.parse(JSON.stringify(value))); withError(() => callback?.()); },
        } } } : {}),
        tabs: { get: async () => { if (holdTab) await holdTab; return { url: origin }; }, sendMessage: async (tab, message, options) => {
            if (message.action === "pmDuoArm") {
                arms.push(tab);
                pushed.push(message);
                if (armAnswer instanceof Error) throw armAnswer;
                return armAnswer;
            }
            assert.equal(options.documentId, sender.documentId);
            return { active };
        }, onReplaced: { addListener: fn => tabEvents.replaced.push(fn) }, onRemoved: { addListener: fn => tabEvents.removed.push(fn) } }, windows: {
            create: (options, callback) => { created.push(options); callback({ id: 42 }); },
            remove: (id, callback) => { removed.push(id); callback?.(); }
        } };
    const duo = service.create({ chrome, security: require("./background_security.js"), detection,
        protocol: require("./native_protocol.js"), crypto: require("node:crypto").webcrypto,
        setTimeout: (callback, delay) => timers.push({ callback, delay }),
        refreshStatus: async () => { calls.push({ action: "status" }); return { native: true, running: true, locked }; },
        nativeRequest: async (action, fields) => {
            calls.push({ action, ...fields });
            if (action === "getLoginItems") return { success: true, sessionId: "a".repeat(64), data: items };
            if (action === "getDuoItems") return { success: true, sessionId: "a".repeat(64), data: issuerItems };
            if (action === "duoRequests") {
                if (holdPoll) await holdPoll;
                return { success: true, data: pending };
            }
            if (action === "duoRespond") {
                if (holdDecision) await holdDecision;
                if (decisionError) return { success: false, error: decisionError };
                pending = []; return { success: true, data: "Answered" };
            }
            throw new Error("unexpected native action");
        }
    });
    return { duo, sender, popup, calls, created, removed, timers, arms, tabEvents,
        setArmAnswer: value => armAnswer = value,
        tabReplaced: (added, removedId) => { for (const fn of tabEvents.replaced) fn(added, removedId); },
        tabRemoved: tabId => { for (const fn of tabEvents.removed) fn(tabId); },
        // What a top-level document of the tab hears when it starts and asks.
        asks: (tabId, origin = "https://login.example") =>
            duo.armState({}, { tab: { id: tabId }, frameId: 0, documentId: "next-document", origin }),
        pushes: () => pushed,
        setPending: value => pending = value, setItems: value => items = value,
        setIssuerItems: value => issuerItems = value,
        setActive: value => active = value, setOrigin: value => origin = value, setLocked: value => locked = value,
        setDecisionError: value => decisionError = value,
        holdPoll: () => { let release; holdPoll = new Promise(resolve => release = resolve); return release; },
        holdTab: () => { let release; holdTab = new Promise(resolve => release = resolve); return release; },
        holdDecision: () => { let release; holdDecision = new Promise(resolve => release = resolve); return release; },
        token: () => new URL(created.at(-1).url).searchParams.get("token"),
        async open() { await duo.observe({}, sender); return this.token(); },
        decision(r, approve, code = "") { return { token: this.token(), entryId: r.entryId, requestId: r.id,
            fingerprint: r.fingerprint, approve, verificationCode: code }; }
    };
}
const flush = () => new Promise(resolve => setImmediate(resolve));

test("Duo windows require both a site enrollment and a live request; pages get no request data", async () => {
    for (const scenario of ["none", "unrelated", "no request", "locked", "inactive"]) {
        const env = environment();
        if (scenario === "none") env.setItems([]);
        if (scenario === "unrelated") env.setItems([{ id: 2, has_duo: false }]);
        if (scenario === "no request") env.setPending([]);
        if (scenario === "locked") env.setLocked(true);
        if (scenario === "inactive") env.setActive(false);
        await env.duo.observe({}, env.sender).catch(() => {});
        assert.equal(env.created.length, 0, scenario);
        assert.equal(env.calls.some(r => r.action === "duoRespond"), false);
    }
    const env = environment();
    const response = await env.duo.observe({ entryId: 999, domain: "https://evil.example" }, env.sender);
    assert.deepEqual(response, { success: true });
    assert.equal(env.calls.find(call => call.action === "getLoginItems").domain, "https://login.example");
    assert.equal(env.created.length, 1);
    assert.equal(env.created[0].type, "popup");
    assert.equal(env.calls.some(r => r.action === "duoRespond"), false);
});

test("concurrent detections and dismissing a pending request cannot stack or reopen windows", async () => {
    const env = environment();
    const release = env.holdPoll();
    const opening = [env.duo.observe({}, env.sender), env.duo.observe({}, env.sender)];
    await flush(); release(); await Promise.all(opening);
    assert.equal(env.created.length, 1);
    await env.duo.observe({}, env.sender);
    assert.equal(env.created.length, 1);
    env.duo.windowRemoved(42);
    await env.duo.observe({}, env.sender);
    assert.equal(env.created.length, 1);
    env.setPending([{ id: "new-request", expires_at: Math.floor(Date.now() / 1000) + 300, fingerprint: "b".repeat(128) }]);
    await env.duo.observe({}, env.sender);
    assert.equal(env.created.length, 2);
});

test("only the token-bearing Duo extension window can read or decide requests", async () => {
    const env = environment(), token = await env.open();
    for (const sender of [env.sender, { ...env.popup, id: "other" }, { ...env.popup, url: env.popup.url + ".evil" },
        { ...env.popup, url: env.popup.url.replace("duo_prompt", "manager") }]) {
        await assert.rejects(env.duo.data({ token }, sender), /sender/);
        await assert.rejects(env.duo.complete({ token, cancel: true }, sender), /sender/);
    }
    await assert.rejects(env.duo.data({ token: "forged" }, env.popup), /expired/);
    const data = await env.duo.data({ token }, env.popup);
    const r = data.requests[0];
    await assert.rejects(env.duo.complete({ ...env.decision(r, true), entryId: 999 }, env.popup), /changed/);
    await assert.rejects(env.duo.complete({ ...env.decision(r, true), fingerprint: "old" }, env.popup), /changed/);
    await assert.rejects(env.duo.complete({ ...env.decision(r, true), approve: "yes" }, env.popup), /approve or deny/);
    await env.duo.complete(env.decision(r, true), env.popup);
    const decisions = env.calls.filter(r => r.action === "duoRespond");
    assert.equal(decisions.length, 1); assert.equal(decisions[0].approve, true);
    assert.equal(decisions[0].fingerprint, r.fingerprint);
    assert.equal(decisions[0].expectedSession, "a".repeat(64));
    assert.equal(env.calls.find(call => call.action === "duoRequests").expectedSession, "a".repeat(64));
    await assert.rejects(env.duo.complete(env.decision(r, true), env.popup), /expired/);
});

test("Verified Push needs the typed login-page code; denial and unsupported requests need none", async () => {
    for (const unsupported of [null, "Requires proximity"]) {
        const env = environment();
        env.setPending([{ id: "verified", expires_at: Math.floor(Date.now() / 1000) + 300,
            fingerprint: "c".repeat(128), code_digits: 3, unsupported }]);
        const token = await env.open();
        const r = (await env.duo.data({ token }, env.popup)).requests[0];
        await assert.rejects(env.duo.complete(env.decision(r, true), env.popup), unsupported ? /proximity/ : /verification code/);
        await assert.rejects(env.duo.complete(env.decision(r, true, "12"), env.popup), unsupported ? /proximity/ : /verification code/);
        const approve = !unsupported;
        await env.duo.complete(env.decision(r, approve, "012"), env.popup);
        const decision = env.calls.find(r => r.action === "duoRespond");
        assert.equal(decision.verificationCode, approve ? "012" : "");
        assert.equal(decision.approve, approve);
    }
});

test("navigation, locking and late poll results cannot create or answer a stale window", async () => {
    for (const scenario of ["lock", "navigation", "closed document", "timeout"]) {
        const env = environment();
        const token = await env.open();
        const r = (await env.duo.data({ token }, env.popup)).requests[0];
        if (scenario === "lock") env.duo.invalidate();
        if (scenario === "navigation") env.setOrigin("https://other.example");
        if (scenario === "closed document") env.setActive(false);
        if (scenario === "timeout") env.timers.find(timer => timer.delay === 5 * 60_000).callback();
        await assert.rejects(env.duo.complete(env.decision(r, true), env.popup));
        assert.equal(env.calls.some(call => call.action === "duoRespond"), false);
        assert.ok(env.removed.includes(42));
    }
    const env = environment(), release = env.holdPoll();
    const pending = env.duo.observe({}, env.sender);
    await flush(); env.duo.invalidate(); release();
    await pending.catch(() => {});
    assert.equal(env.created.length, 0);
});

test("duplicate decisions cannot send twice while the first response is pending", async () => {
    const env = environment(), token = await env.open();
    const r = (await env.duo.data({ token }, env.popup)).requests[0];
    const release = env.holdDecision();
    const first = env.duo.complete(env.decision(r, false), env.popup);
    await flush();
    await assert.rejects(env.duo.complete(env.decision(r, false), env.popup), /already in progress/);
    release(); await first;
    assert.equal(env.calls.filter(r => r.action === "duoRespond").length, 1);
});

test("locking during tab lookup cannot recreate a Duo session after invalidation", async () => {
    const env = environment(), release = env.holdTab();
    const opening = env.duo.observe({}, env.sender);
    await flush(); env.duo.invalidate(); release();
    assert.deepEqual(await opening, { success: true });
    assert.equal(env.created.length, 0);
    assert.deepEqual(env.calls, [{ action: "status" }]);
    assert.equal(env.timers.length, 0);
});

test("a new login without Duo clears a previous account's redirect context", async () => {
    const env = environment();
    env.duo.rememberLogin({ sender: env.sender, accounts: [{ id: 1, name: "", hasDuo: true, sessionId: "a".repeat(64) }] });
    env.duo.rememberLogin({ sender: env.sender, accounts: [{ id: 2, has_duo: false }] });
    env.setItems([]); env.setOrigin("https://api-test.duosecurity.com"); env.sender.url = env.sender.origin = "https://api-test.duosecurity.com";
    await env.duo.observe({}, env.sender);
    assert.equal(env.created.length, 0);
    assert.equal(env.calls.some(call => call.action === "duoRequests"), false);
});

const duoLogin = (env, tabId = 7, sessionId = "a".repeat(64)) =>
    env.duo.rememberLogin({ sender: { ...env.sender, tab: { id: tabId } }, accounts: [{ id: 1, name: "Work", hasDuo: true, sessionId }] });

test("a Duo-enrolled login arms its tab's documents until it expires", async () => {
    const env = environment();
    assert.equal(env.tabEvents.replaced.length + env.tabEvents.removed.length, 2, "tab events are heard from worker start");
    env.duo.rememberLogin({ sender: env.sender, accounts: [{ id: 2, has_duo: false }] });
    await flush();
    assert.deepEqual(env.arms, [], "a login without Duo arms nothing");
    assert.deepEqual(await env.asks(7), { armed: false });
    duoLogin(env);
    await flush();
    assert.deepEqual(env.arms, [7], "the current document is armed for a step without a page load");
    const state = await env.asks(7);
    assert.equal(state.armed, true, "a later document of the tab is told it is armed");
    assert.ok(state.remainingMs > 0 && state.remainingMs <= 5 * 60_000);
    assert.deepEqual(await env.asks(8), { armed: false }, "other tabs are not");
    assert.deepEqual(await env.duo.armState({}, { tab: { id: 7 }, frameId: 3 }), { armed: false }, "nor are subframes");
    assert.deepEqual(await env.duo.armState({}, {}), { armed: false });
    for (const origin of ["https://unrelated.example", "null"])
        assert.deepEqual(await env.asks(7, origin), { armed: false }, `a ${origin} document in the armed tab is not armed`);
    assert.deepEqual(await env.duo.armState({}, { tab: { id: 7 }, frameId: 0 }), { armed: false }, "nor one without an origin");
    assert.deepEqual(JSON.parse(JSON.stringify(env.pushes()[0])), { action: "pmDuoArm" },
        "a push is only a notice; the document asks back and is checked like any other");
    // Origins are compared as the browser reports them, normalized: a trailing dot is the same site.
    assert.equal((await env.asks(7, "https://login.example.")).armed, true);
    // A document that is going away is retried a few times, then left to ask for itself.
    env.setArmAnswer(new Error("Receiving end does not exist"));
    duoLogin(env);
    await flush();
    for (let i = 0; i < 4; i++) {
        const retry = env.timers.findLast(timer => timer.delay === 500);
        env.timers.splice(env.timers.indexOf(retry), 1);
        retry.callback(); await flush();
    }
    assert.equal(env.arms.length, 6);
    assert.equal(env.timers.some(timer => timer.delay === 500), false, "retries are bounded");
    // Expiry ends it, and so does locking.
    env.setArmAnswer({ success: true });
    for (const timer of env.timers.filter(timer => timer.delay === 5 * 60_000)) timer.callback();
    assert.deepEqual(await env.asks(7), { armed: false });
    duoLogin(env);
    await flush();
    env.duo.invalidate();
    assert.deepEqual(await env.asks(7), { armed: false }, "locking forgets armed tabs");
});

test("a sign-in at a trailing-dot host arms the document that asks back", async () => {
    const env = environment();
    env.duo.rememberLogin({ sender: { ...env.sender, origin: "https://login.example." },
        accounts: [{ id: 1, name: "Work", hasDuo: true, sessionId: "a".repeat(64) }] });
    await flush();
    assert.deepEqual(env.arms, [7]);
    // The notified document asks with the browser-reported origin it really has.
    assert.equal((await env.asks(7, "https://login.example.")).armed, true);
    assert.deepEqual(await env.asks(7, "null"), { armed: false }, "an opaque sender in that tab is refused");
});

test("replaced and closed tabs carry or drop their arming", async () => {
    const store = {};
    const env = environment({ sessionStore: store });
    duoLogin(env);
    await flush();
    const before = (await env.asks(7)).remainingMs;
    env.tabReplaced(17, 7);
    await flush();
    assert.deepEqual(env.arms, [7, 17], "the replacement document is armed at once");
    assert.deepEqual(await env.asks(7), { armed: false });
    assert.ok((await env.asks(17)).remainingMs <= before, "with the original expiry");
    assert.deepEqual(JSON.parse(JSON.stringify(env.pushes().at(-1))), { action: "pmDuoArm" });
    assert.deepEqual(Object.keys(store.pmDuoArmedTabs), ["17"]);
    env.tabReplaced(18, 99);
    await flush();
    assert.equal(env.arms.length, 2, "replacing an unarmed tab arms nothing");
    env.tabRemoved(17);
    await flush();
    assert.deepEqual(await env.asks(17), { armed: false });
    assert.deepEqual(store.pmDuoArmedTabs, {}, "a closed tab's arming does not outlive it in storage");
});

test("a worker restarted between the sign-in and the Duo step still arms the tab", async () => {
    const store = {};
    const first = environment({ sessionStore: store });
    duoLogin(first);
    await flush();
    assert.deepEqual(Object.keys(store.pmDuoArmedTabs), ["7"], "the armed tab is kept in session storage");
    // The browser stops the worker; the next document's question starts a new one.
    const restarted = environment({ sessionStore: store });
    assert.equal((await restarted.asks(7)).armed, true);
    assert.equal(restarted.timers.some(timer => timer.delay > 0 && timer.delay <= 5 * 60_000), true, "the restored arming still expires");
    // A Duo-hosted redirect in the restarted worker still finds the remembered login.
    restarted.setItems([]); restarted.setOrigin("https://api-test.duosecurity.com");
    restarted.sender.url = restarted.sender.origin = "https://api-test.duosecurity.com";
    await restarted.duo.observe({}, restarted.sender);
    assert.equal(restarted.created.length, 1);
    assert.equal((await restarted.duo.data({ token: restarted.token() }, restarted.popup)).sourceOrigin, "https://login.example");
    // Locking clears it for later workers too; expired or malformed records are ignored.
    restarted.duo.invalidate();
    assert.deepEqual(store.pmDuoArmedTabs, {});
    store.pmDuoArmedTabs = {
        7: { origin: "https://login.example", items: [{ id: 1, name: "Work", sessionId: null }], expiresAt: Date.now() - 1 },
        8: { origin: "https://login.example", items: [{ id: "1", name: "Work" }], expiresAt: Date.now() + 60_000 },
        x: { origin: "https://login.example", items: [{ id: 1, name: "Work" }], expiresAt: Date.now() + 60_000 },
    };
    const later = environment({ sessionStore: store });
    assert.deepEqual(await later.asks(7), { armed: false });
    assert.deepEqual(await later.asks(8), { armed: false });
});

test("changes made before the stored arming is read apply to the full set", async () => {
    const stored = () => ({
        7: { origin: "https://login.example", items: [{ id: 1, name: "Work", sessionId: "a".repeat(64) }], sessionId: "a".repeat(64), expiresAt: Date.now() + 60_000 },
        8: { origin: "https://login.example", items: [{ id: 1, name: "Work", sessionId: "a".repeat(64) }], sessionId: "a".repeat(64), expiresAt: Date.now() + 60_000 },
    });
    // A login without Duo in an armed tab, before the read, ends that tab's arming.
    let store = { pmDuoArmedTabs: stored() }, reads = [];
    let env = environment({ sessionStore: store, deferRead: reads });
    env.duo.rememberLogin({ sender: env.sender, accounts: [{ id: 2, has_duo: false }] });
    reads.shift()(); await flush();
    assert.deepEqual(await env.asks(7), { armed: false }, "the earlier arming is not revived");
    assert.deepEqual(Object.keys(store.pmDuoArmedTabs), ["8"]);
    // A new tab armed before the read is saved together with the stored tabs.
    store = { pmDuoArmedTabs: stored() }; reads = [];
    env = environment({ sessionStore: store, deferRead: reads });
    duoLogin(env, 9);
    assert.deepEqual(Object.keys(store.pmDuoArmedTabs), ["7", "8"], "nothing is written before the read");
    reads.shift()(); await flush();
    assert.deepEqual(Object.keys(store.pmDuoArmedTabs).sort(), ["7", "8", "9"]);
    const restarted = environment({ sessionStore: store });
    for (const tabId of [7, 8, 9]) assert.equal((await restarted.asks(tabId)).armed, true, `tab ${tabId} survives the next restart`);
    // A lock before the read discards both the stored tabs and a pending change.
    store = { pmDuoArmedTabs: stored() }; reads = [];
    env = environment({ sessionStore: store, deferRead: reads });
    duoLogin(env, 9);
    env.duo.invalidate();
    reads.shift()(); await flush();
    assert.deepEqual(store.pmDuoArmedTabs, {});
    for (const tabId of [7, 8, 9]) assert.deepEqual(await env.asks(tabId), { armed: false });
});

test("arming from another unlock session ends at the first status naming the current one", async () => {
    const store = {};
    const env = environment({ sessionStore: store });
    duoLogin(env, 7, "a".repeat(64));
    duoLogin(env, 8, "b".repeat(64));
    await flush();
    env.duo.statusChanged({ locked: true, sessionId: null });
    assert.equal((await env.asks(7)).armed, true, "a status without a session changes nothing");
    env.duo.statusChanged({ sessionId: "b".repeat(64) });
    await flush();
    assert.deepEqual(await env.asks(7), { armed: false });
    assert.equal((await env.asks(8)).armed, true);
    assert.deepEqual(Object.keys(store.pmDuoArmedTabs), ["8"]);
});

test("a failing change to the armed tabs is logged and does not stop later changes", async t => {
    const errors = [];
    t.mock.method(console, "error", (...args) => errors.push(args.join(" ")));
    const reads = [];
    const env = environment({ sessionStore: {}, deferRead: reads, throwOnSet: 1 });
    duoLogin(env, 7);
    duoLogin(env, 8);
    reads.shift()(); await flush();
    assert.equal(errors.length, 1);
    assert.match(errors[0], /Duo sign-in state change failed/);
    assert.equal((await env.asks(8)).armed, true, "the next queued change still runs");
});

test("session storage failures are logged, not hidden", async t => {
    const warnings = [];
    t.mock.method(console, "warn", (...args) => warnings.push(args.join(" ")));
    const env = environment({ sessionStore: {}, storageError: "QUOTA_BYTES quota exceeded" });
    duoLogin(env);
    await flush();
    assert.equal(warnings.length, 2);
    assert.match(warnings[0], /could not read Duo sign-in state: QUOTA_BYTES/);
    assert.match(warnings[1], /could not save Duo sign-in state: QUOTA_BYTES/);
});

test("an uncertain decision preserves an error window and blocks retries until a fresh page review", async () => {
    const env = environment(), token = await env.open();
    const r = (await env.duo.data({ token }, env.popup)).requests[0];
    env.setDecisionError("Duo decision timed out");
    await assert.rejects(env.duo.complete(env.decision(r, true), env.popup), /Check the login before retrying/);
    await assert.rejects(env.duo.complete(env.decision(r, true), env.popup), /Check the login before retrying/);
    await assert.rejects(env.duo.data({ token }, env.popup), /Check the login before retrying/);
    await env.duo.observe({}, env.sender);
    assert.equal(env.created.length, 1);
    assert.equal(env.calls.filter(r => r.action === "duoRespond").length, 1);
    assert.equal(env.removed.length, 0);
    await env.duo.complete({ token, cancel: true }, env.popup);
    assert.ok(env.removed.includes(42));
});

test("selected logins follow a same-tab Duo redirect, but never an unrelated host or tab", async () => {
    for (const allowed of [true, false]) {
        const env = environment();
        env.duo.rememberLogin({ sender: env.sender, accounts: [{ id: 1, name: "Work", hasDuo: true, sessionId: "a".repeat(64) }] });
        env.setItems([]);
        const url = allowed ? "https://api-test.duosecurity.com" : "https://other.example";
        env.setOrigin(url); env.sender.url = env.sender.origin = url;
        await env.duo.observe({}, env.sender);
        assert.equal(env.created.length, allowed ? 1 : 0);
        if (allowed) assert.equal((await env.duo.data({ token: env.token() }, env.popup)).sourceOrigin, "https://login.example");
    }
    const env = environment();
    env.duo.rememberLogin({ sender: { ...env.sender, tab: { id: 99 } }, accounts: [{ id: 1, name: "", hasDuo: true, sessionId: "a".repeat(64) }] });
    env.setItems([]); env.setOrigin("https://api-test.duosecurity.com"); env.sender.url = env.sender.origin = "https://api-test.duosecurity.com";
    await env.duo.observe({}, env.sender); assert.equal(env.created.length, 0);
});

test("Duo-hosted challenges can find their enrolled issuer without a remembered SSO login", async () => {
    for (const url of ["https://api-test.duosecurity.com", "https://unrelated.example", "http://api-test.duosecurity.com"]) {
        const env = environment();
        env.setItems([{ id: 2, has_duo: false }]);
        env.setIssuerItems([{ id: 1, name: "Example University", has_duo: true }]);
        env.setOrigin(url); env.sender.url = env.sender.origin = url;
        await env.duo.observe({}, env.sender);
        const allowed = url === "https://api-test.duosecurity.com";
        assert.equal(env.created.length, allowed ? 1 : 0, url);
        assert.equal(env.calls.some(call => call.action === "getDuoItems"), allowed, url);
        if (allowed) {
            assert.equal(env.calls.find(call => call.action === "getDuoItems").domain, url);
            assert.equal((await env.duo.data({ token: env.token() }, env.popup)).requests[0].entryId, 1);
        }
        assert.equal(env.calls.some(call => call.action === "duoRespond"), false);
    }
});

test("an open Duo window polls alone; the page loop stops calling the vault and Duo", async () => {
    const env = environment(), token = await env.open();
    const before = env.calls.length;
    for (let i = 0; i < 3; i++) assert.deepEqual(await env.duo.observe({}, env.sender), { success: true });
    assert.equal(env.calls.length, before, "page reports make no status, lookup or Duo request calls");
    await env.duo.data({ token }, env.popup);
    assert.equal(env.calls.slice(before).filter(call => call.action === "duoRequests").length, 1);
    await env.duo.complete({ token, cancel: true }, env.popup);
    await env.duo.observe({}, env.sender);
    assert.equal(env.calls.slice(before).filter(call => call.action === "duoRequests").length, 2,
        "a dismissed window resumes page-driven polling");
});

test("documents without a Duo-enrolled login skip repeated lookups until a new login context or lock", async () => {
    const env = environment();
    env.setItems([]);
    await env.duo.observe({}, env.sender);
    const lookups = () => env.calls.filter(call => call.action === "getLoginItems").length;
    assert.equal(lookups(), 1);
    for (let i = 0; i < 3; i++) await env.duo.observe({}, env.sender);
    assert.equal(lookups(), 1);
    assert.equal(env.calls.filter(call => call.action === "status").length, 1);
    env.sender.documentId = "doc-two";
    await env.duo.observe({}, env.sender);
    assert.equal(lookups(), 2, "another document looks up again");
    env.setItems([{ id: 1, name: "Work", has_duo: true }]);
    env.duo.rememberLogin({ sender: env.sender, accounts: [] });
    await env.duo.observe({}, env.sender);
    assert.equal(lookups(), 3, "a new login context in the tab clears the cache");
    assert.equal(env.created.length, 1);
    env.duo.invalidate();
    env.setItems([]);
    await env.duo.observe({}, env.sender);
    await env.duo.observe({}, env.sender);
    assert.equal(lookups(), 4);
    env.duo.invalidate();
    await env.duo.observe({}, env.sender);
    assert.equal(lookups(), 5, "locking clears the cache");
});

test("Duo challenge detection distinguishes sign-in prompts from informational text", () => {
    for (const text of ["Duo Push — Push sent. Check your phone.", "Duo Push: Send me a push", "Duo Push: Verify your identity"]) {
        assert.equal(detection.challenge(text, "https://login.example"), true);
    }
    for (const text of ["Duo Push documentation", "Get started with Duo Push", "Your OTP verification code", "An ordinary login"]) {
        assert.equal(detection.challenge(text, "https://login.example"), false);
    }
    assert.equal(detection.challenge("Check your device", "https://api-test.duosecurity.com"), true);
    // The Universal Prompt can omit the older "Push sent" wording.
    const universal = 'Check for a Duo Push Verify it\'s you by approving the notification... Sent to "Password Manager" Other options Need help? Secured by Duo';
    for (const url of ["https://sso.example.edu/cas/login", "https://api-test.duosecurity.com/frame/prompt"]) {
        assert.equal(detection.challenge(universal, url), true, url);
    }
    for (const url of ["http://api-test.duosecurity.com", "https://api-test.duosecurity.com.evil.example", "https://duosecurity.com", "https://api-test.duosecurity.com:8443", "invalid"]) {
        assert.equal(detection.duoOrigin(url), false);
    }
});
