const test = require("node:test");
const assert = require("node:assert/strict");
const popupService = require("./background_popup.js");
const security = require("./background_security.js");
const protocol = require("./native_protocol.js");

const EXTENSION = "abcdefghijklmnopabcdefghijklmnop";
const SESSION = "a".repeat(64);

function environment({ url = "https://example.com/login", answer = { success: true }, failing = [], status = {}, logins } = {}) {
    const requests = [];
    const remembered = [];
    const timers = [];
    const tab = { id: 7, url };
    let fillAnswer = answer;
    const chrome = {
        runtime: { id: EXTENSION, getURL: path => `chrome-extension://${EXTENSION}/${path}` },
        tabs: {
            async query() {
                return [tab];
            },
            async get(id) {
                if (id !== tab.id) throw new Error("No tab");
                return tab;
            },
            async sendMessage(id, message, options) {
                requests.push({ action: "tabs.sendMessage", id, message, options });
                if (fillAnswer instanceof Error) throw fillAnswer;
                return typeof fillAnswer === "function" ? fillAnswer(message, options) : fillAnswer;
            },
        },
    };
    const service = popupService.create({
        chrome,
        security,
        protocol,
        crypto: { randomUUID: () => "token-1" },
        setTimeout(fn) {
            timers.push(fn);
        },
        rememberFilled(...args) {
            remembered.push(args);
        },
        ...status,
        async nativeRequest(action, fields) {
            requests.push({ action, ...fields });
            if (failing.includes(action)) return { success: false };
            if (action === "getLoginItems" && logins) return logins(fields);
            if (action === "getLoginItems")
                return {
                    success: true,
                    sessionId: SESSION,
                    data: [
                        { id: 4, revision: 2, name: "Work", username: "w@corp", kind: "login", urls: [], has_totp: true, has_duo: false },
                        { id: 0, revision: 1, name: "Bad", username: null, kind: "login", urls: [], has_totp: false, has_duo: false },
                    ],
                };
            if (action === "getLoginItem") return { success: true, data: { username: " w@corp ", password: "synthetic" } };
            if (action === "saveCredentials") return { success: true, data: "Saved" };
            if (action === "searchItems")
                return {
                    success: true,
                    sessionId: SESSION,
                    data: {
                        total: 2,
                        items: [
                            { id: 9, revision: 3, name: "Bank", username: "me", kind: "login", urls: ["https://bank.example"], has_totp: false, has_duo: false },
                            { id: -1, revision: 0, name: "Bad", username: null, kind: "login", urls: [], has_totp: false, has_duo: false },
                        ],
                    },
                };
            return { success: true, data: `${action} done` };
        },
    });
    const popup = { id: EXTENSION, url: chrome.runtime.getURL("popup.html") };
    const page = { id: EXTENSION, tab: { id: 7 }, frameId: 0, origin: "https://example.com" };
    return {
        service,
        popup,
        page,
        tab,
        requests,
        remembered,
        timers,
        setAnswer(value) {
            fillAnswer = value;
        },
    };
}

test("popup requests need the popup page as sender", async () => {
    const env = environment();
    const outsider = { id: EXTENSION, url: `chrome-extension://${EXTENSION}/picker.html` };
    for (const method of ["open", "logins", "siteSearch", "search", "copyItem", "copy", "copyGenerated", "save", "fill", "duoCheck"]) {
        await assert.rejects(env.service[method]({ id: 4, field: "password" }, outsider), /Invalid popup request/);
    }
    assert.deepEqual(env.requests, []);
});

test("logins are listed for the active https origin only", async () => {
    const env = environment();
    const result = await env.service.logins({}, env.popup);
    assert.equal(result.site, "https://example.com");
    assert.deepEqual(JSON.parse(JSON.stringify(result.items)), [{ id: 4, name: "Work", username: "w@corp", hasTotp: true, hasDuo: false }]);
    assert.equal(env.requests[0].domain, "https://example.com");

    const insecure = environment({ url: "http://router.local/" });
    const http = await insecure.service.logins({}, insecure.popup);
    assert.equal(http.site, null);
    assert.equal(http.reason, "insecure");
    assert.equal(http.host, "http://router.local");
    const other = environment({ url: "chrome://settings" });
    assert.equal((await other.service.logins({}, other.popup)).reason, "unsupported");
    assert.deepEqual(insecure.requests, []);
});

test("a site listing of previews is searched on the server, over whole values", async () => {
    const summary = (id, name) => ({ id, revision: 1, name, username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    let session = SESSION;
    const env = environment({
        logins: fields => ({
            success: true,
            sessionId: session,
            data: fields.query
                ? { items: [summary(5, "Long…")], total: 1, truncated: true }
                : { items: [summary(4, "Work"), summary(5, "Long…")], total: 2, truncated: true },
        }),
    });
    await assert.rejects(env.service.siteSearch({ query: "x" }, env.popup), /Open the popup/);
    const listed = await env.service.logins({}, env.popup);
    assert.equal(listed.searchable, false, "previews cannot be searched in the popup");
    const found = await env.service.siteSearch({ query: " unique-suffix " }, env.popup);
    assert.deepEqual([found.query, found.items.map(item => item.id)], ["unique-suffix", [5]]);
    assert.deepEqual(env.requests.at(-1), {
        action: "getLoginItems", domain: "https://example.com", fields: ["username"], query: "unique-suffix",
    });
    assert.deepEqual((await env.service.siteSearch({ query: "  " }, env.popup)).items, []);
    await assert.rejects(env.service.siteSearch({ query: "x".repeat(257) }, env.popup), /too long/);
    // Results from another unlock session do not belong to this listing.
    session = "b".repeat(64);
    await assert.rejects(env.service.siteSearch({ query: "unique" }, env.popup), /vault changed/);
    session = SESSION;
    // A listing of whole values stays searchable in the popup.
    const whole = environment();
    assert.equal((await whole.service.logins({}, whole.popup)).searchable, true);
});

test("logins a site search found may be filled and copied at the revision it read", async () => {
    const summary = (id, revision, name) => ({ id, revision, name, username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    let found = [summary(4, 2, "Work"), summary(6, 1, "Added")];
    const env = environment({
        logins: fields => ({
            success: true,
            sessionId: SESSION,
            data: fields.query
                ? { items: found, total: found.length, truncated: true }
                : { items: [summary(4, 1, "Work")], total: 1, truncated: true },
        }),
    });
    await env.service.logins({}, env.popup);
    await assert.rejects(env.service.copy({ id: 6, field: "password" }, env.popup), /no longer available/);
    await env.service.siteSearch({ query: "a" }, env.popup);
    // A login added since the listing, and one changed since, at its new revision.
    for (const [id, revision] of [[6, 1], [4, 2]]) {
        await env.service.copy({ id, field: "password" }, env.popup);
        const sent = env.requests.at(-1);
        assert.deepEqual([sent.action, sent.entryId, sent.expectedRevision, sent.expectedSession], ["copyLoginValue", id, revision, SESSION]);
        assert.equal(sent.domain, "https://example.com", "still this tab's site");
    }
    await env.service.fill({ id: 6 }, env.popup);
    await env.service.claim({ token: "token-1" }, env.page);
    const fetched = env.requests.find(request => request.action === "getLoginItem");
    assert.deepEqual([fetched.entryId, fetched.expectedRevision], [6, 1]);
    // A new listing starts over: earlier search results are not carried into it.
    found = [];
    await env.service.logins({}, env.popup);
    await assert.rejects(env.service.copy({ id: 6, field: "password" }, env.popup), /no longer available/);
});

test("a superseded site search records nothing over the latest one's revisions", async () => {
    const summary = (id, revision) => ({ id, revision, name: "Work", username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    const page = items => ({ success: true, sessionId: SESSION, data: { items, total: items.length, truncated: true } });
    let releaseFirst;
    const env = environment({
        logins: fields => {
            if (!fields.query) return page([summary(4, 1)]);
            // The first search read revision 1 and answers last.
            if (fields.query === "first") return new Promise(resolve => { releaseFirst = () => resolve(page([summary(4, 1), summary(6, 1)])); });
            return page([summary(4, 2)]);
        },
    });
    await env.service.logins({}, env.popup);
    const first = env.service.siteSearch({ query: "first" }, env.popup);
    await new Promise(resolve => setImmediate(resolve));
    const second = await env.service.siteSearch({ query: "second" }, env.popup);
    assert.deepEqual(second.items.map(item => item.id), [4]);
    releaseFirst();
    await assert.rejects(first, /newer search/);
    await env.service.copy({ id: 4, field: "password" }, env.popup);
    assert.equal(env.requests.at(-1).expectedRevision, 2, "the revision the shown result was read at");
    // What only the superseded search found was never recorded.
    await assert.rejects(env.service.copy({ id: 6, field: "password" }, env.popup), /no longer available/);
});

test("two open popups keep their own listings, searches and results", async () => {
    const summary = (id, revision) => ({ id, revision, name: "Work", username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    const page = items => ({ success: true, sessionId: SESSION, data: { items, total: items.length, truncated: true } });
    let releaseFirst;
    const env = environment({
        logins: fields => {
            if (!fields.query) return page([summary(4, 1)]);
            if (fields.query === "only-a") return new Promise(resolve => { releaseFirst = () => resolve(page([summary(6, 1)])); });
            return page([summary(7, 1)]);
        },
    });
    const a = { instance: "popup-a" };
    const b = { instance: "popup-b" };
    await env.service.logins(a, env.popup);
    await env.service.logins(b, env.popup);
    // Popup A starts its only search; popup B searches and finishes first.
    const first = env.service.siteSearch({ ...a, query: "only-a" }, env.popup);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual((await env.service.siteSearch({ ...b, query: "only-b" }, env.popup)).items.map(item => item.id), [7]);
    releaseFirst();
    assert.deepEqual((await first).items.map(item => item.id), [6], "B's search does not replace A's");
    // Each popup may use what it shows, and only that.
    await env.service.copy({ ...a, id: 6, field: "password" }, env.popup);
    assert.equal(env.requests.at(-1).entryId, 6);
    await assert.rejects(env.service.copy({ ...a, id: 7, field: "password" }, env.popup), /no longer available/);
    await env.service.copy({ ...b, id: 7, field: "password" }, env.popup);
    await assert.rejects(env.service.copy({ ...b, id: 6, field: "password" }, env.popup), /no longer available/);
    // Locking ends every popup's state.
    env.service.invalidate();
    await assert.rejects(env.service.copy({ ...a, id: 6, field: "password" }, env.popup), /Reopen the popup/);
});

test("copies go through the desktop service, bound to the listed revision and session", async () => {
    const env = environment();
    await assert.rejects(env.service.copy({ id: 4, field: "password" }, env.popup), /Reopen the popup/);
    await env.service.logins({}, env.popup);
    await assert.rejects(env.service.copy({ id: 4, field: "notes" }, env.popup), /Invalid copy request/);
    await assert.rejects(env.service.copy({ id: 9, field: "password" }, env.popup), /no longer available/);
    const copied = await env.service.copy({ id: 4, field: "totp" }, env.popup);
    assert.equal(copied.data, "copyLoginValue done");
    assert.deepEqual(env.requests.at(-1), {
        action: "copyLoginValue",
        domain: "https://example.com",
        entryId: 4,
        field: "totp",
        expectedRevision: 2,
        expectedSession: SESSION,
    });
    env.tab.url = "https://elsewhere.example/";
    await assert.rejects(env.service.copy({ id: 4, field: "password" }, env.popup), /page changed/);
});

test("generated passwords and new logins are validated before reaching the host", async () => {
    const env = environment();
    // Lengths are the command contract's, enforced on every native request.
    for (const value of ["", 5]) {
        await assert.rejects(env.service.copyGenerated({ value }, env.popup), /Invalid copy request/);
    }
    assert.equal((await env.service.copyGenerated({ value: "generated" }, env.popup)).data, "copyGenerated done");
    assert.equal(env.requests.at(-1).password, "generated");

    await assert.rejects(env.service.save({ name: "A", password: "p" }, env.popup), /Reopen the popup/);
    await env.service.logins({}, env.popup);
    await assert.rejects(env.service.save({ name: " ", password: "p" }, env.popup), /Enter a name/);
    await assert.rejects(env.service.save({ name: "A", password: "" }, env.popup), /Enter or generate a password/);
    // Each limit names its own field (credential_fields.js asks the contract).
    for (const [fields, message] of [
        [{ name: "A", username: "u".repeat(4097), password: "p" }, /username is too long/],
        [{ name: "é".repeat(2049), password: "p" }, /name is too long/],
        [{ name: "A", password: "p".repeat(65537) }, /password is too long/],
        [{ name: "A", password: "line\nbreak" }, /password is too long or has a line break/],
    ]) {
        await assert.rejects(env.service.save(fields, env.popup), message);
    }
    assert.equal(env.requests.some(request => request.action === "saveCredentials"), false);
    const saved = await env.service.save({ name: " New ", username: " me ", password: "p" }, env.popup);
    assert.equal(saved.data, "Saved");
    assert.deepEqual(env.requests.at(-1), {
        action: "saveCredentials",
        domain: "https://example.com",
        name: "New",
        username: "me",
        password: "p",
        expectedSession: SESSION,
    });
    env.tab.url = "https://elsewhere.example/";
    await assert.rejects(env.service.save({ name: "A", password: "p" }, env.popup), /page changed/);
});

test("a popup fill is claimed once by a frame of the same tab and origin", async () => {
    const env = environment();
    await env.service.logins({}, env.popup);
    await env.service.fill({ id: 4 }, env.popup);
    const delivered = env.requests.find(request => request.action === "tabs.sendMessage");
    assert.deepEqual(delivered.message, { action: "pmPopupFill", token: "token-1" });
    assert.deepEqual(delivered.options, { frameId: 0 });
    for (const sender of [
        { ...env.page, frameId: undefined },
        { ...env.page, tab: { id: 8 } },
        { ...env.page, origin: "https://evil.example" },
    ]) {
        await env.service.fill({ id: 4 }, env.popup);
        await assert.rejects(env.service.claim({ token: "token-1" }, sender), /expired/);
    }
    await env.service.fill({ id: 4 }, env.popup);
    const claimed = await env.service.claim({ token: "token-1" }, env.page);
    assert.equal(claimed.payload.password, "synthetic");
    assert.deepEqual(env.remembered[0], [{ tabId: 7, frameId: 0, domain: "https://example.com" }, "w@corp", "synthetic"]);
    const again = await env.service.claim({ token: "token-1" }, { ...env.page, frameId: 3 });
    assert.deepEqual({ ...again }, { success: false, duplicate: true, error: "Already filled" }, "a token is single-use");
    assert.equal(env.requests.filter(request => request.action === "getLoginItem").length, 1);

    // A same-origin embedded frame may claim; it is remembered as that frame.
    await env.service.fill({ id: 4 }, env.popup);
    await env.service.claim({ token: "token-1" }, { ...env.page, frameId: 2 });
    assert.deepEqual(env.remembered[1][0], { tabId: 7, frameId: 2, domain: "https://example.com" });

    // Locking invalidates fills that were handed to the page.
    await env.service.fill({ id: 4 }, env.popup);
    env.service.invalidate();
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /expired/);
    // Timers drop unclaimed fills.
    await env.service.logins({}, env.popup);
    await env.service.fill({ id: 4 }, env.popup);
    env.timers.at(-1)();
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /expired/);
});

test("a top frame without a form hands the fill to same-origin embedded frames", async () => {
    const noForm = { success: false, noForm: true, error: "No sign-in form was found on this page." };
    const env = environment({ answer: (message, options) => (options ? noForm : { success: true }) });
    await env.service.logins({}, env.popup);
    assert.deepEqual(JSON.parse(JSON.stringify(await env.service.fill({ id: 4 }, env.popup))), { success: true });
    const sent = env.requests.filter(request => request.action === "tabs.sendMessage");
    assert.deepEqual(sent.map(request => request.options), [{ frameId: 0 }, undefined]);
    assert.deepEqual(sent[1].message, {
        action: "pmPopupFill",
        token: "token-1",
        embedded: true,
        origin: "https://example.com",
    });

    // No embedded frame answers: the top frame's reason is reported.
    env.setAnswer((message, options) => {
        if (options) return noForm;
        throw new Error("Could not establish connection. Receiving end does not exist.");
    });
    await assert.rejects(env.service.fill({ id: 4 }, env.popup), /No sign-in form/);
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /expired/, "a failed fill drops its token");
});

test("fills report pages without a form or content script", async () => {
    const env = environment({ answer: { success: false, error: "No sign-in form was found on this page." } });
    await env.service.logins({}, env.popup);
    await assert.rejects(env.service.fill({ id: 4 }, env.popup), /No sign-in form/);
    env.setAnswer(new Error("Receiving end does not exist"));
    await assert.rejects(env.service.fill({ id: 4 }, env.popup), /not ready for filling/);
    env.setAnswer(undefined);
    await assert.rejects(env.service.fill({ id: 4 }, env.popup), /not ready for filling/);
});

test("a manual Duo check arms the active https page and reports pages it cannot reach", async () => {
    const env = environment();
    assert.equal((await env.service.duoCheck({}, env.popup)).success, true);
    assert.deepEqual(JSON.parse(JSON.stringify(env.requests)), [
        { action: "tabs.sendMessage", id: 7, message: { action: "pmDuoArm", manual: true } },
    ], "no vault request: the page's own report starts the usual Duo checks");
    for (const answer of [new Error("Receiving end does not exist"), undefined, { success: false }]) {
        env.setAnswer(answer);
        await assert.rejects(env.service.duoCheck({}, env.popup), /cannot be checked/);
    }
    const insecure = environment({ url: "http://router.local/" });
    await assert.rejects(insecure.service.duoCheck({}, insecure.popup), /HTTPS pages only/);
    assert.deepEqual(insecure.requests, []);
});

test("vault-wide search returns metadata only and copies only listed results", async () => {
    const env = environment();
    const original = env.service;
    void original;
    assert.deepEqual(JSON.parse(JSON.stringify(await env.service.search({ query: "   " }, env.popup))), {
        success: true,
        items: [],
        total: 0,
    });
    await assert.rejects(env.service.search({ query: "bank" }, { id: EXTENSION, url: "https://evil.example" }), /Invalid popup/);
    await assert.rejects(env.service.copyItem({ id: 4 }, env.popup), /Search again/);
    const found = await env.service.search({ query: "bank" }, env.popup);
    assert.equal(found.total, 2);
    assert.deepEqual(JSON.parse(JSON.stringify(found.items)), [
        { id: 9, name: "Bank", username: "me", kind: "login", site: "https://bank.example", hasTotp: false },
    ]);
    assert.equal(JSON.stringify(found).includes("revision"), false);
    await env.service.copyItem({ id: 9 }, env.popup);
    assert.deepEqual(env.requests.at(-1), {
        action: "copyItem",
        entryId: 9,
        field: "password",
        expectedRevision: 3,
        expectedSession: SESSION,
    });
    env.service.invalidate();
    await assert.rejects(env.service.copyItem({ id: 9 }, env.popup), /Search again/, "locking forgets results");
});

test("native refusals become readable errors for every popup action", async () => {
    const env = environment({
        failing: ["copyLoginValue", "copyGenerated", "saveCredentials", "getLoginItem", "copyItem"],
    });
    await env.service.logins({}, env.popup);
    await assert.rejects(env.service.copy({ id: 4, field: "password" }, env.popup), /Could not copy/);
    await assert.rejects(env.service.copyGenerated({ value: "x" }, env.popup), /Could not copy/);
    await assert.rejects(env.service.save({ name: "A", password: "p" }, env.popup), /Could not save/);
    await env.service.fill({ id: 4 }, env.popup);
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /Login unavailable/);
    await env.service.search({ query: "bank" }, env.popup);
    await assert.rejects(env.service.copyItem({ id: 9 }, env.popup), /Could not copy/);

    const searchFails = environment({ failing: ["searchItems"] });
    await assert.rejects(searchFails.service.search({ query: "bank" }, searchFails.popup), /Search failed/);
    const listFails = environment({ failing: ["getLoginItems"] });
    const listed = await listFails.service.logins({}, listFails.popup).catch(error => error);
    assert.ok(listed);
});

test("popupOpen returns status and, while unlocked, this tab's logins in one answer", async () => {
    const unlocked = { native: true, running: true, locked: false, sessionId: SESSION };
    const order = [];
    let answerStatus;
    const env = environment({
        status: {
            currentStatus: () => new Promise(resolve => { answerStatus = resolve; order.push("status"); }),
            knownStatus: () => null,
            pendingOperations: () => [{ operationId: "op-1", action: "saveCredentials" }],
        },
    });
    const opening = env.service.open({}, env.popup);
    await new Promise(setImmediate);
    // Unknown status: the listing starts alongside the status request.
    assert.deepEqual(order, ["status"]);
    assert.equal(env.requests[0].action, "getLoginItems");
    answerStatus(unlocked);
    const result = await opening;
    assert.equal(result.status.locked, false);
    assert.deepEqual(result.status.pendingOperations, [{ operationId: "op-1", action: "saveCredentials" }]);
    assert.equal(result.site.site, "https://example.com");
    assert.equal(result.site.items[0].id, 4);
    // The listing it returned is the one copies bind to.
    await env.service.copy({ id: 4, field: "password" }, env.popup);
    assert.equal(env.requests.at(-1).expectedSession, SESSION);

    // Known to be locked: no listing at all.
    const locked = environment({ status: {
        currentStatus: async () => ({ native: true, running: true, locked: true }),
        knownStatus: () => ({ native: true, running: true, locked: true }),
    } });
    const closed = await locked.service.open({}, locked.popup);
    assert.equal(closed.site, null);
    assert.equal(closed.status.locked, true);
    assert.deepEqual(locked.requests, []);

    // Known locked but unlocked by now: listed after the status answer.
    const reopened = environment({ status: {
        currentStatus: async () => unlocked,
        knownStatus: () => ({ native: true, running: true, locked: true }),
    } });
    assert.equal((await reopened.service.open({}, reopened.popup)).site.items.length, 1);

    // Unknown, then locked: the speculative listing is not shown; failures are data.
    const stale = environment({ failing: ["getLoginItems"], status: {
        currentStatus: async () => ({ native: true, running: true, locked: true }),
    } });
    assert.equal((await stale.service.open({}, stale.popup)).site, null);
    const failed = environment({ failing: ["getLoginItems"], status: { currentStatus: async () => unlocked } });
    const answer = await failed.service.open({}, failed.popup);
    assert.equal(answer.site.success, false);
    const broken = environment({ status: { currentStatus: async () => { throw new Error("worker gone"); } } });
    const lost = await broken.service.open({}, broken.popup);
    assert.equal(lost.status.native, false);
    assert.equal(lost.status.error, "worker gone");
    assert.deepEqual(lost.status.pendingOperations, []);
    // Defaults without status wiring: an empty status, nothing listed.
    const bare = environment();
    assert.equal((await bare.service.open({}, bare.popup)).site, null);
});
