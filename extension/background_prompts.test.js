const test = require("node:test");
const assert = require("node:assert/strict");
const prompts = require("./background_prompts.js");
const security = require("./background_security.js");
const promptState = require("./credential_prompt_state.js");
const records = require("./pending_credentials.js");

function environment(stored) {
    const calls = [], deliveries = [], destinations = [], removed = [], timers = [], cleared = new Set(), contexts = [];
    let saveError, lookupError, windowError, remembered, held, resolveSave, matched = false, saved, review;
    let holdLookup, resolveLookup, holdMatch, resolveMatch, holdWindow, createWindow, searchResponse;
    const chrome = { runtime: { id: "abcdefghijklmnopabcdefghijklmnop", getURL: path => `chrome-extension://abcdefghijklmnopabcdefghijklmnop/${path}` },
        tabs: { sendMessage(tab, message, options, callback) { deliveries.push(message); destinations.push(options); callback(); } },
        windows: { create(options, callback) {
            if (holdWindow) { createWindow = () => callback({ id: 42 }); return; }
            if (windowError) { chrome.runtime.lastError = { message: windowError }; callback(); delete chrome.runtime.lastError; }
            else callback({ id: 42 });
        }, remove(id, callback) { removed.push(id); callback(); } },
        ...(stored ? { storage: { local: {
            get(_key, callback) { callback({ ...stored }); },
            set(values) { Object.assign(stored, values); }
        } } } : {})
    };
    const service = prompts.create({ chrome, security, promptState,
        // As background_pending.js: only a usable record (pending_credentials.js) comes back.
        pendingCredentials: { takeRemembered(sender) {
            const value = remembered; remembered = null;
            return records.usable(value, security.senderOrigin(sender)) ? value : null;
        } },
        matchesFilledLogin: async () => holdMatch ? new Promise(resolve => { resolveMatch = resolve; }) : matched,
        refreshStatus() {}, crypto: require("node:crypto").webcrypto,
        setTimeout(fn) { return timers.push(fn); }, clearTimeout(id) { cleared.add(id); }, onLoginContext(context) { contexts.push(context); },
        async nativeRequest(action, fields) {
            calls.push({ action, fields });
            if (action === "reviewLoginSave") {
                if (lookupError) throw new Error(lookupError);
                if (holdLookup) await new Promise(resolve => { resolveLookup = resolve; });
                if (review) return review;
                const login = { revision: 1, id: 7, name: "Example", username: "alice" };
                return { success: true, sessionId: "a".repeat(64), data: {
                    alreadySaved: saved || null, candidates: [login], usernameMatches: [7], target: login, preferUpdate: false
                } };
            }
            if (action === "searchItems") return searchResponse;
            if (held) return new Promise(resolve => { resolveSave = resolve; });
            if (saveError) throw saveError;
            return { success: true, data: "Saved" };
        }
    });
    const sender = { tab: { id: 1 }, frameId: 0, documentId: "original-document", url: "https://example.com/login", origin: "https://example.com" };
    const popup = { id: chrome.runtime.id, url: chrome.runtime.getURL("credential_prompt.html") };
    const open = (request = {}) => service.open({ username: "alice", password: "synthetic", ...request }, sender);
    const complete = (token, action = "add") => service.complete({ token, selection: { action, name: "Example" } }, popup);
    return { service, sender, popup, calls, contexts, deliveries, destinations, removed, timers, liveTimers: () => timers.filter((_, i) => !cleared.has(i + 1)), open, complete,
        failSave(error) { saveError = error; }, failLookup(error) { lookupError = error; },
        failWindow(error) { windowError = error; }, remember(record) { remembered = record; }, match() { matched = true; },
        saved(summary) { saved = summary; }, review(response) { review = response; },
        searchReturns(response) { searchResponse = response; },
        hold() { held = true; }, release(response) { resolveSave(response); },
        holdLookup() { holdLookup = true; }, releaseLookup() { resolveLookup(); },
        holdMatch() { holdMatch = true; }, releaseMatch() { resolveMatch(false); },
        holdWindow() { holdWindow = true; }, releaseWindow() { createWindow(); }
    };
}

test("uncertain save errors and native responses block retries and allow document-bound dismissal", async t => {
    for (const transport of ["error", "response"]) await t.test(transport, async () => {
        const env = environment(); const { token } = await env.open();
        const message = "Save may still complete; review the vault";
        if (transport === "error") env.failSave(Object.assign(new Error(message), { uncertain: true }));
        else env.hold();
        const completion = env.complete(token);
        const rejected = assert.rejects(completion, error => error.uncertain === true);
        if (transport === "response") env.release({ success: false, error: message, uncertain: true });
        await rejected;
        assert.match(env.service.data({ token }, env.popup).error, /may still complete/);
        await assert.rejects(env.complete(token), /review the vault/);
        assert.equal(env.calls.filter(call => call.action === "saveCredentials").length, 1);
        assert.equal((await env.complete(token, "cancel")).success, true);
        assert.equal(env.service.data({ token }, env.popup).success, false);
        assert.equal(env.deliveries.at(-1).result.action, "cancel");
        assert.deepEqual(env.destinations.at(-1), { documentId: "original-document" });
    });
});

test("invalidation while opening a save prompt cancels lookup, comparison, and window creation", async t => {
    for (const stage of ["Lookup", "Match", "Window"]) {
        await t.test(stage, async () => {
            const env = environment(); env[`hold${stage}`]();
            const opening = env.open();
            await new Promise(resolve => setImmediate(resolve));
            env.service.invalidate(); env[`release${stage}`]();
            assert.equal((await opening).skipped, true);
            assert.equal(env.liveTimers().length, 0, "no expiry timer outlives the decision");
            assert.deepEqual(env.removed, stage === "Window" ? [42] : []);
        });
    }
});

test("a failed save cannot revive a prompt invalidated while the write was pending", async () => {
    const env = environment(); const { token } = await env.open(); env.hold();
    const saving = env.complete(token);
    const rejected = assert.rejects(saving, /Vault locked/);
    env.service.invalidate();
    env.release({ success: false, error: "Vault locked" }); await rejected;
    assert.equal(env.service.data({ token }, env.popup).success, false);
    await assert.rejects(env.complete(token), /expired/);
    assert.equal(env.calls.filter(call => call.action === "saveCredentials").length, 1);
});

test("a definite validation error permits correcting the decision and retrying", async () => {
    const definite = environment(); const opened = await definite.open();
    definite.failSave(new Error("Name already exists"));
    await assert.rejects(definite.complete(opened.token), /already exists/);
    definite.failSave(null);
    assert.equal((await definite.complete(opened.token, "update")).success, true);
});

test("duplicate decisions cannot save twice and a closing window cannot cancel an accepted save", async () => {
    const env = environment(); const { token } = await env.open(); env.hold();
    const completion = env.complete(token);
    await assert.rejects(env.complete(token), /already in progress/);
    assert.equal(env.service.windowRemoved(42), true);
    assert.equal(env.service.windowRemoved(99), false);
    env.service.invalidate();
    env.release({ success: true, data: "Saved" }); await completion;
    assert.equal(env.calls.filter(call => call.action === "saveCredentials").length, 1);
    assert.equal(env.deliveries.at(-1).result.action, "add");
});

test("untrusted, expired and invalid prompts cannot write to the vault", async () => {
    const env = environment(); const { token } = await env.open();
    assert.equal(env.service.data({ token }, env.sender).success, false);
    assert.equal(env.service.reveal({ token }, env.sender).success, false, "pages cannot read the capture");
    assert.ok(env.service.data({ token }, env.popup).data.passwordLength > 0);
    assert.equal(typeof env.service.reveal({ token }, env.popup).password, "string");
    assert.equal(env.service.reveal({ token: "other" }, env.popup).success, false);
    await assert.rejects(env.service.complete({ token }, env.sender), /Invalid credential prompt sender/);
    env.timers[0]();
    await assert.rejects(env.complete(token), /expired/);
    assert.equal(env.service.data({ token }, env.popup).success, false);
    assert.deepEqual(env.removed, [42]);
    await assert.rejects(env.open({ password: "" }), /Invalid credential/);
    await assert.rejects(env.open({ password: "bad\nsecret" }), /Invalid credential/);
});

test("lookup failures, matched credentials and failed windows leave no prompt behind", async () => {
    const unavailable = environment(); unavailable.failLookup("Disconnected");
    assert.equal((await unavailable.open()).skipped, true);
    const matched = environment(); matched.match();
    assert.equal((await matched.open()).skipped, true);
    const failed = environment(); failed.failWindow("Window unavailable");
    await assert.rejects(failed.open(), /Window unavailable/);
    assert.equal(failed.deliveries.length, 0);
});

test("only a current same-origin remembered username is used across navigation", async () => {
    const env = environment(); env.remember({ domain: "https://example.com", time: Date.now(), username: "alice" });
    const { token } = await env.open({ username: "" });
    assert.equal(env.service.data({ token }, env.popup).data.username, "alice");
    env.service.windowRemoved(42);
    assert.equal(env.deliveries.at(-1).result.action, "cancel");
    const stale = environment(); stale.remember({ domain: "https://example.com", time: Date.now() - 60001, username: "alice" });
    const opened = await stale.open({ username: "" });
    assert.equal(stale.service.data({ token: opened.token }, stale.popup).data.askForUsername, true);
});

test("save and update prompts send the session captured by their lookup", async () => {
    for (const action of ["add", "update"]) {
        const env = environment(); const { token } = await env.open();
        await env.complete(token, action);
        const write = env.calls.at(-1);
        assert.equal(write.fields.expectedSession, "a".repeat(64));
        if (action === "update") assert.equal(write.fields.expectedRevision, 1);
    }
});

test("never-save sites skip prompts, and choosing Never records the site once", async () => {
    const stored = { pmNeverSave: ["https://other.test"] };
    const env = environment(stored);
    const { token } = await env.open();
    assert.ok(token);
    assert.equal((await env.complete(token, "never")).success, true);
    assert.deepEqual(stored.pmNeverSave, ["https://other.test", "https://example.com"]);
    assert.equal(env.deliveries.at(-1).result.action, "cancel");
    assert.equal((await env.open()).skipped, true);
    assert.equal(env.calls.filter(call => call.action === "reviewLoginSave").length, 1, "no vault lookup");
    stored.pmNeverSave = "corrupt";
    const again = await env.open();
    assert.ok(again.token);
    stored.pmNeverSave = ["https://example.com"];
    assert.equal((await env.complete(again.token, "never")).success, true);
    assert.deepEqual(stored.pmNeverSave, ["https://example.com"]);
});

test("an unchanged sign-in the vault already holds never prompts", async () => {
    const env = environment();
    env.saved({ id: 7, revision: 1, name: "Example", username: "alice" });
    assert.deepEqual({ ...(await env.open()) }, { success: true, skipped: true });
    // One request decides from one vault snapshot; no saved secret is fetched.
    assert.deepEqual(env.calls.map(call => call.action), ["reviewLoginSave"]);
    assert.deepEqual(env.calls[0].fields, { domain: "https://example.com", username: "alice", password: "synthetic" });

    // A changed password still prompts.
    assert.equal(typeof (await environment().open()).token, "string");
    // A host that cannot review the save answers with an error: no prompt opens.
    const unsupported = environment();
    unsupported.review({ success: false, error: "Unsupported native operation" });
    assert.equal((await unsupported.open()).skipped, true);
});

test("the service's review decides the update target and the Duo login context", async () => {
    const env = environment();
    const logins = [
        { id: 7, revision: 1, name: "Home", username: "bob", kind: "login", urls: [], has_totp: false, has_duo: false },
        { id: 8, revision: 4, name: "Work", username: "Alice@Example.com", kind: "login", urls: [], has_totp: false, has_duo: true }
    ];
    // The vault matched the captured "alice@example.com" to "Alice@Example.com".
    env.review({ success: true, sessionId: "a".repeat(64), data: {
        alreadySaved: null, candidates: logins, usernameMatches: [8], target: logins[1], preferUpdate: false
    } });
    const { token } = await env.open({ username: "alice@example.com" });
    assert.deepEqual(env.contexts.at(-1).accounts.map(account => [account.id, account.sessionId]), [[8, "a".repeat(64)]]);
    const { data } = env.service.data({ token }, env.popup);
    assert.equal(data.updateTarget.id, 8);
    assert.match(data.message, /already exists/);
    await env.service.complete({ token, selection: { action: "update", name: "Work", username: "alice@example.com" } }, env.popup);
    const update = env.calls.at(-1);
    assert.equal(update.action, "updateCredentials");
    assert.deepEqual([update.fields.entryId, update.fields.expectedRevision, update.fields.username], [8, 4, "Alice@Example.com"],
        "updating keeps the saved username");

    // Without a captured username every site login is context.
    const anonymous = environment();
    anonymous.review({ success: true, sessionId: "a".repeat(64), data: {
        alreadySaved: null, candidates: logins, usernameMatches: [], target: logins[0], preferUpdate: false
    } });
    await anonymous.open({ username: "" });
    assert.deepEqual(anonymous.contexts.at(-1).accounts.map(account => account.id), [7, 8]);
});

test("a prompt can search the vault and update a login saved for another site", async () => {
    const env = environment();
    const { token } = await env.open();
    const search = query => env.service.search({ token, query }, env.popup);
    const choose = entryId => env.service.choose({ token, entryId }, env.popup);
    const item = { id: 9, revision: 2, name: "Example (old domain)", username: "alice", kind: "login", urls: ["https://old.example.org"] };
    env.searchReturns({ success: true, sessionId: "a".repeat(64), data: { items: [
        item, { id: 10, revision: 1, name: "Example card", kind: "payment-card", urls: [] }
    ] } });

    await assert.rejects(env.service.search({ token, query: "exam" }, env.sender), /Invalid credential prompt sender/);
    assert.deepEqual(await search("  "), { success: true, items: [] }, "empty queries do not reach the vault");
    const found = await search("exam");
    assert.deepEqual(found.items, [{ id: 9, name: "Example (old domain)", username: "alice", site: "https://old.example.org" }]);
    assert.deepEqual(
        env.calls.filter(call => call.action === "searchItems").map(call => call.fields),
        [{ query: "exam", logins: true }],
        "the vault filters to logins before limiting results"
    );
    assert.throws(() => choose(10), /Search for the login again/, "only logins from the search can be chosen");

    const chosen = choose(9);
    assert.equal(chosen.data.updateTarget.id, 9);
    assert.equal(chosen.data.updateTarget.addSite, true);
    await env.complete(token, "update");
    const update = env.calls.at(-1);
    assert.equal(update.action, "updateCredentials");
    assert.deepEqual(
        { entryId: update.fields.entryId, expectedRevision: update.fields.expectedRevision, addDomain: update.fields.addDomain,
          domain: update.fields.domain, password: update.fields.password, expectedSession: update.fields.expectedSession },
        { entryId: 9, expectedRevision: 2, addDomain: true, domain: "https://example.com", password: "synthetic",
          expectedSession: "a".repeat(64) }
    );

    // Results from another unlock session cannot be chosen.
    const other = environment();
    const second = await other.open();
    other.searchReturns({ success: true, sessionId: "b".repeat(64), data: { items: [item] } });
    await assert.rejects(other.service.search({ token: second.token, query: "exam" }, other.popup), /locked or switched/);
});
