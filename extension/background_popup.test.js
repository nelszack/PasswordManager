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
    // One popup document's requests, numbered from one counter as popup.js
    // numbers them; `shown` holds the number of each set it shows.
    let number = 0;
    function client(instance = "popup-a") {
        const shown = {};
        const send = (method, fields = {}) => service[method]({ instance, ...fields }, popup);
        const showing = (kind, sequence) => answer => {
            if (answer.success) shown[kind] = sequence;
            return answer;
        };
        return {
            instance,
            shown,
            send,
            open(sequence = ++number) {
                return send("open", { sequence }).then(answer => {
                    if (answer.site?.success) shown.listing = sequence;
                    return answer;
                });
            },
            logins(sequence = ++number) {
                return send("logins", { sequence }).then(showing("listing", sequence));
            },
            siteSearch(query, sequence = ++number) {
                return send("siteSearch", { query, sequence, listing: shown.listing }).then(showing("site", sequence));
            },
            search(query, sequence = ++number) {
                return send("search", { query, sequence }).then(showing("vault", sequence));
            },
            reset(kind, sequence = ++number) {
                return send("reset", { kind, sequence });
            },
            // The site rows rendered: `ids` of the listing or the site search.
            async show(set, ids, sequence = ++number) {
                await send("view", { sequence, set, of: shown[set], ids });
                shown.view = sequence;
            },
            // Fill and Copy render their row first, as the popup does.
            async copy(id, field = "password", set = "listing") {
                await this.show(set, [id]);
                return send("copy", { id, field, view: shown.view });
            },
            async fill(id, set = "listing") {
                await this.show(set, [id]);
                return send("fill", { id, view: shown.view });
            },
            copyItem(id, field) {
                return send("copyItem", { id, field, sequence: shown.vault });
            },
            save(fields) {
                return send("save", { ...fields, listing: shown.listing });
            },
        };
    }
    return {
        service,
        client,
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

const stale = answer => answer.success === false && answer.stale === true;

test("popup requests need the action popup itself as sender", async () => {
    const env = environment();
    const page = `chrome-extension://${EXTENSION}/popup.html`;
    const methods = ["open", "logins", "siteSearch", "reset", "view", "search", "copyItem", "copy", "copyGenerated", "save", "fill", "duoCheck"];
    for (const outsider of [
        { id: EXTENSION, url: `chrome-extension://${EXTENSION}/picker.html` },
        // The popup page opened in a tab, or with anything added to its address.
        { id: EXTENSION, url: page, tab: { id: 3 }, frameId: 0 },
        { id: EXTENSION, url: `${page}?extra=1` },
        { id: EXTENSION, url: `${page}#x` },
        { id: "other", url: page },
    ]) {
        for (const method of methods) {
            await assert.rejects(env.service[method]({ instance: "popup-a", sequence: 1, id: 4, field: "password", kind: "site" }, outsider), /Invalid popup request/);
        }
    }
    assert.deepEqual(env.requests, []);
    // Each popup document names itself.
    for (const instance of [undefined, "", 7, "x".repeat(65)]) {
        await assert.rejects(env.service.logins({ instance, sequence: 1 }, env.popup), /Invalid popup request/);
    }
    assert.equal((await env.service.logins({ instance: "x".repeat(64), sequence: 1 }, env.popup)).success, true);
});

test("logins are listed for the active https origin only", async () => {
    const env = environment();
    const result = await env.client().logins();
    assert.equal(result.site, "https://example.com");
    assert.deepEqual(JSON.parse(JSON.stringify(result.items)), [{ id: 4, name: "Work", username: "w@corp", hasTotp: true, hasDuo: false }]);
    assert.equal(env.requests[0].domain, "https://example.com");

    const insecure = environment({ url: "http://router.local/" });
    const http = await insecure.client().logins();
    assert.equal(http.site, null);
    assert.equal(http.reason, "insecure");
    assert.equal(http.host, "http://router.local");
    const other = environment({ url: "chrome://settings" });
    assert.equal((await other.client().logins()).reason, "unsupported");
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
    const popup = env.client();
    assert.ok(stale(await popup.siteSearch("x")), "no listing to search yet");
    const listed = await popup.logins();
    assert.equal(listed.searchable, false, "previews cannot be searched in the popup");
    const found = await popup.siteSearch(" unique-suffix ");
    assert.deepEqual([found.query, found.items.map(item => item.id)], ["unique-suffix", [5]]);
    assert.deepEqual(env.requests.at(-1), {
        action: "getLoginItems", domain: "https://example.com", fields: ["username"], query: "unique-suffix",
    });
    assert.deepEqual((await popup.siteSearch("  ")).items, []);
    await assert.rejects(popup.siteSearch("x".repeat(257)), /too long/);
    // A search names the listing the popup shows.
    assert.ok(stale(await popup.send("siteSearch", { query: "x", sequence: 99, listing: popup.shown.listing - 1 })));
    // Results from another unlock session do not belong to this listing.
    session = "b".repeat(64);
    assert.ok(stale(await popup.siteSearch("unique")));
    session = SESSION;
    // A listing of whole values stays searchable in the popup.
    const whole = environment();
    assert.equal((await whole.client().logins()).searchable, true);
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
    const popup = env.client();
    await popup.logins();
    await assert.rejects(popup.copy(6), /no longer available/, "not in the listing");
    await popup.siteSearch("a");
    await assert.rejects(popup.copy(6), /no longer available/, "the listing does not hold search results");
    // A login added since the listing, and one changed since, at its new revision.
    for (const [id, revision] of [[6, 1], [4, 2]]) {
        await popup.copy(id, "password", "site");
        const sent = env.requests.at(-1);
        assert.deepEqual([sent.action, sent.entryId, sent.expectedRevision, sent.expectedSession], ["copyLoginValue", id, revision, SESSION]);
        assert.equal(sent.domain, "https://example.com", "still this tab's site");
    }
    await popup.fill(6, "site");
    await env.service.claim({ token: "token-1" }, env.page);
    const fetched = env.requests.find(request => request.action === "getLoginItem");
    assert.deepEqual([fetched.entryId, fetched.expectedRevision], [6, 1]);
    // A new listing starts over: earlier search results are not carried into it.
    found = [];
    await popup.logins();
    assert.ok(stale(await popup.copy(6, "password", "site")));
    assert.equal((await popup.copy(4)).success, true);
    assert.ok(stale(await popup.send("copy", { id: 4, field: "password", view: popup.shown.view - 1 })), "an older view");
});

test("only the site rows the popup renders may be filled or copied", async () => {
    const summary = id => ({ id, revision: 1, name: `Login ${id}`, username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    const listing = Array.from({ length: 60 }, (_, index) => summary(index + 1));
    const env = environment({
        logins: fields => ({
            success: true,
            sessionId: SESSION,
            data: { items: fields.query ? [summary(1)] : listing, total: 60, truncated: true },
        }),
    });
    const popup = env.client();
    await popup.logins();
    const copy = id => popup.send("copy", { id, field: "password", view: popup.shown.view });
    // The first 50 rendered: the rest of the listing is not usable.
    await popup.show("listing", listing.slice(0, 50).map(item => item.id));
    assert.equal((await copy(50)).success, true);
    await assert.rejects(copy(55), /no longer available/);
    await assert.rejects(popup.send("fill", { id: 55, view: popup.shown.view }), /no longer available/);
    // A search shows login 1 only: the listing rows it hides are not usable.
    await popup.siteSearch("one");
    await popup.show("site", [1]);
    assert.equal((await copy(1)).success, true);
    await assert.rejects(copy(2), /no longer available/);
    assert.ok(stale(await popup.send("copy", { id: 2, field: "password", view: popup.shown.view - 2 })), "the earlier listing view");
    // A view names only rows its set holds, of the set the worker holds.
    await popup.show("listing", [999]);
    await assert.rejects(copy(999), /no longer available/);
    await popup.send("view", { sequence: 10_000, set: "site", of: popup.shown.site - 1, ids: [1] });
    assert.ok(stale(await popup.send("copy", { id: 1, field: "password", view: 10_000 })));
    assert.deepEqual({ ...(await env.client("unknown").send("view", { sequence: 1, set: "listing", of: 1, ids: [1] })) }, { success: true });
});

test("searches and resets: only the latest number counts, and a reset drops what was shown", async () => {
    const summary = (id, revision) => ({ id, revision, name: "Work", username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    const page = items => ({ success: true, sessionId: SESSION, data: { items, total: items.length, truncated: true } });
    const held = {};
    const later = (key, items) => new Promise(resolve => { held[key] = () => resolve(page(items)); });
    const env = environment({
        logins: fields => {
            if (!fields.query) return page([summary(4, 1)]);
            // The first search read revision 1 and answers last.
            if (fields.query === "first") return later("first", [summary(4, 1), summary(6, 1)]);
            if (fields.query === "fails") return { success: false, error: "Search failed" };
            return page([summary(4, 2), summary(6, 2)]);
        },
    });
    const popup = env.client();
    await popup.logins();
    const first = popup.siteSearch("first");
    await new Promise(resolve => setImmediate(resolve));
    const second = await popup.siteSearch("second");
    assert.deepEqual(second.items.map(item => item.id), [4, 6]);
    held.first();
    assert.ok(stale(await first), "superseded");
    await popup.copy(4, "password", "site");
    assert.equal(env.requests.at(-1).expectedRevision, 2, "the revision the shown result was read at");
    // A number already used, or older, is refused.
    assert.ok(stale(await popup.siteSearch("again", popup.shown.site)));
    // The popup cleared the box: nothing it showed for it may be used.
    await popup.reset("site");
    assert.ok(stale(await popup.copy(6, "password", "site")));
    // A failed search leaves nothing usable either.
    await popup.siteSearch("second");
    await assert.rejects(popup.siteSearch("fails"), /Search failed/);
    assert.ok(stale(await popup.copy(6, "password", "site")));
    // An older reset changes nothing; an unknown kind is refused.
    const shown = await popup.siteSearch("second");
    assert.equal(shown.success, true);
    await popup.reset("site", 1);
    assert.equal((await popup.copy(6, "password", "site")).success, true);
    await assert.rejects(popup.reset("everything"), /Invalid popup request/);
    // A listing reset drops the listing and its search results.
    await popup.reset("listing");
    assert.ok(stale(await popup.copy(4)));
    assert.ok(stale(await popup.copy(6, "password", "site")));
    assert.ok(stale(await popup.save({ name: "A", password: "p" })));
    // A popup the worker never heard of resets nothing.
    assert.deepEqual({ ...(await env.client("unknown").reset("vault")) }, { success: true });
});

test("a late vault search cannot replace the results shown for a newer one", async () => {
    const held = [];
    const env = environment();
    const item = (id, revision) => ({ id, revision, name: `Item ${id}`, username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    // Every native request answers when the test says so.
    const service = popupService.create({
        chrome: { runtime: { id: EXTENSION, getURL: path => `chrome-extension://${EXTENSION}/${path}` } },
        security,
        protocol,
        crypto: { randomUUID: () => "token" },
        setTimeout() {},
        nativeRequest: (action, fields) => new Promise(resolve => held.push({ fields, answer: items => resolve({ success: true, sessionId: SESSION, data: { total: items.length, items } }) })),
    });
    const send = (method, fields) => service[method]({ instance: "popup-a", ...fields }, env.popup);
    const a = send("search", { query: "aa", sequence: 1 });
    const b = send("search", { query: "bb", sequence: 2 });
    await new Promise(resolve => setImmediate(resolve));
    held[1].answer([item(7, 1)]);
    assert.deepEqual((await b).items.map(found => found.id), [7]);
    held[0].answer([item(5, 1)]);
    assert.ok(stale(await a), "A finished after B and records nothing");
    const copying = send("copyItem", { id: 7, sequence: 2 });
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(held[2].fields, { entryId: 7, field: "password", expectedRevision: 1, expectedSession: SESSION });
    held[2].answer([]);
    await copying;
    assert.ok(stale(await send("copyItem", { id: 5, sequence: 1 })), "A's results were never shown");
    // Typing again resets the shown results.
    await send("reset", { kind: "vault", sequence: 3 });
    assert.ok(stale(await send("copyItem", { id: 7, sequence: 2 })));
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
    const a = env.client("popup-a");
    const b = env.client("popup-b");
    await a.logins();
    await b.logins();
    // Popup A starts its only search; popup B searches and finishes first.
    const first = a.siteSearch("only-a");
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual((await b.siteSearch("only-b")).items.map(item => item.id), [7]);
    releaseFirst();
    assert.deepEqual((await first).items.map(item => item.id), [6], "B's search does not replace A's");
    // Each popup may use what it shows, and only that.
    await a.copy(6, "password", "site");
    assert.equal(env.requests.at(-1).entryId, 6);
    await assert.rejects(a.copy(7, "password", "site"), /no longer available/);
    await b.copy(7, "password", "site");
    await assert.rejects(b.copy(6, "password", "site"), /no longer available/);
    // Locking ends every popup's state.
    env.service.invalidate();
    assert.ok(stale(await a.copy(6, "password", "site")));
});

test("a popup the worker has forgotten is told its results are stale", async () => {
    const env = environment();
    const a = env.client("popup-a");
    await a.logins();
    await a.search("bank");
    // Eight other popups open since: the oldest state goes.
    for (let index = 0; index < 8; index++) await env.client(`popup-${index}`).logins();
    for (const answer of [await a.copy(4), await a.fill(4), await a.copyItem(9), await a.siteSearch("w"), await a.save({ name: "A", password: "p" })]) {
        assert.deepEqual({ ...answer }, { success: false, stale: true, error: answer.error });
    }
    // Listing again makes it usable; nothing was copied or filled meanwhile.
    await a.logins();
    assert.equal((await a.copy(4)).success, true);
    assert.equal(env.requests.filter(request => request.action !== "getLoginItems" && request.action !== "searchItems").length, 1);
});

test("copies go through the desktop service, bound to the listed revision and session", async () => {
    const env = environment();
    const popup = env.client();
    assert.ok(stale(await popup.copy(4)));
    await popup.logins();
    await assert.rejects(popup.copy(4, "notes"), /Invalid copy request/);
    await assert.rejects(popup.copy(9), /no longer available/);
    const copied = await popup.copy(4, "totp");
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
    const moved = await popup.copy(4);
    assert.ok(stale(moved));
    assert.match(moved.error, /page changed/);
    env.tab.url = "https://example.com/login";
    assert.ok(stale(await popup.copy(4)), "the listing for the old page is gone");
});

test("generated passwords and new logins are validated before reaching the host", async () => {
    const env = environment();
    const popup = env.client();
    // Lengths are the command contract's, enforced on every native request.
    for (const value of ["", 5]) {
        await assert.rejects(popup.send("copyGenerated", { value }), /Invalid copy request/);
    }
    assert.equal((await popup.send("copyGenerated", { value: "generated" })).data, "copyGenerated done");
    assert.equal(env.requests.at(-1).password, "generated");

    assert.ok(stale(await popup.save({ name: "A", password: "p" })));
    await popup.logins();
    await assert.rejects(popup.save({ name: " ", password: "p" }), /Enter a name/);
    await assert.rejects(popup.save({ name: "A", password: "" }), /Enter or generate a password/);
    // Each limit names its own field (credential_fields.js asks the contract).
    for (const [fields, message] of [
        [{ name: "A", username: "u".repeat(4097), password: "p" }, /username is too long/],
        [{ name: "é".repeat(2049), password: "p" }, /name is too long/],
        [{ name: "A", password: "p".repeat(65537) }, /password is too long/],
        [{ name: "A", password: "line\nbreak" }, /password is too long or has a line break/],
    ]) {
        await assert.rejects(popup.save(fields), message);
    }
    assert.equal(env.requests.some(request => request.action === "saveCredentials"), false);
    const saved = await popup.save({ name: " New ", username: " me ", password: "p" });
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
    assert.match((await popup.save({ name: "A", password: "p" })).error, /page changed/);
});

test("a popup fill is claimed once by a frame of the same tab and origin", async () => {
    const env = environment();
    const popup = env.client();
    await popup.logins();
    await popup.fill(4);
    const delivered = env.requests.find(request => request.action === "tabs.sendMessage");
    assert.deepEqual(delivered.message, { action: "pmPopupFill", token: "token-1" });
    assert.deepEqual(delivered.options, { frameId: 0 });
    for (const sender of [
        { ...env.page, frameId: undefined },
        { ...env.page, tab: { id: 8 } },
        { ...env.page, origin: "https://evil.example" },
    ]) {
        await popup.fill(4);
        await assert.rejects(env.service.claim({ token: "token-1" }, sender), /expired/);
    }
    await popup.fill(4);
    const claimed = await env.service.claim({ token: "token-1" }, env.page);
    assert.equal(claimed.payload.password, "synthetic");
    assert.deepEqual(env.remembered[0], [{ tabId: 7, frameId: 0, domain: "https://example.com" }, "w@corp", "synthetic"]);
    const again = await env.service.claim({ token: "token-1" }, { ...env.page, frameId: 3 });
    assert.deepEqual({ ...again }, { success: false, duplicate: true, error: "Already filled" }, "a token is single-use");
    assert.equal(env.requests.filter(request => request.action === "getLoginItem").length, 1);

    // A same-origin embedded frame may claim; it is remembered as that frame.
    await popup.fill(4);
    await env.service.claim({ token: "token-1" }, { ...env.page, frameId: 2 });
    assert.deepEqual(env.remembered[1][0], { tabId: 7, frameId: 2, domain: "https://example.com" });

    // Locking invalidates fills that were handed to the page.
    await popup.fill(4);
    env.service.invalidate();
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /expired/);
    // Timers drop unclaimed fills.
    await popup.logins();
    await popup.fill(4);
    env.timers.at(-1)();
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /expired/);
});

test("a top frame without a form hands the fill to same-origin embedded frames", async () => {
    const noForm = { success: false, noForm: true, error: "No sign-in form was found on this page." };
    const env = environment({ answer: (message, options) => (options ? noForm : { success: true }) });
    const popup = env.client();
    await popup.logins();
    assert.deepEqual(JSON.parse(JSON.stringify(await popup.fill(4))), { success: true });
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
    await assert.rejects(popup.fill(4), /No sign-in form/);
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /expired/, "a failed fill drops its token");
});

test("fills report pages without a form or content script", async () => {
    const env = environment({ answer: { success: false, error: "No sign-in form was found on this page." } });
    const popup = env.client();
    await popup.logins();
    await assert.rejects(popup.fill(4), /No sign-in form/);
    env.setAnswer(new Error("Receiving end does not exist"));
    await assert.rejects(popup.fill(4), /not ready for filling/);
    env.setAnswer(undefined);
    await assert.rejects(popup.fill(4), /not ready for filling/);
});

test("a manual Duo check arms the active https page and reports pages it cannot reach", async () => {
    const env = environment();
    const popup = env.client();
    assert.equal((await popup.send("duoCheck")).success, true);
    assert.deepEqual(JSON.parse(JSON.stringify(env.requests)), [
        { action: "tabs.sendMessage", id: 7, message: { action: "pmDuoArm", manual: true } },
    ], "no vault request: the page's own report starts the usual Duo checks");
    for (const answer of [new Error("Receiving end does not exist"), undefined, { success: false }]) {
        env.setAnswer(answer);
        await assert.rejects(popup.send("duoCheck"), /cannot be checked/);
    }
    const insecure = environment({ url: "http://router.local/" });
    await assert.rejects(insecure.client().send("duoCheck"), /HTTPS pages only/);
    assert.deepEqual(insecure.requests, []);
});

test("vault-wide search returns metadata only and copies only shown results", async () => {
    const env = environment();
    const popup = env.client();
    assert.deepEqual(JSON.parse(JSON.stringify(await popup.search("   "))), {
        success: true,
        items: [],
        total: 0,
    });
    assert.ok(stale(await popup.copyItem(4)), "an empty search shows nothing");
    const found = await popup.search("bank");
    assert.equal(found.total, 2);
    assert.deepEqual(JSON.parse(JSON.stringify(found.items)), [
        { id: 9, name: "Bank", username: "me", kind: "login", site: "https://bank.example", hasTotp: false },
    ]);
    assert.equal(JSON.stringify(found).includes("revision"), false);
    await assert.rejects(popup.copyItem(4), /Search again/);
    await assert.rejects(popup.copyItem(9, "notes"), /Invalid copy request/);
    await popup.copyItem(9);
    assert.deepEqual(env.requests.at(-1), {
        action: "copyItem",
        entryId: 9,
        field: "password",
        expectedRevision: 3,
        expectedSession: SESSION,
    });
    env.service.invalidate();
    assert.ok(stale(await popup.copyItem(9)), "locking forgets results");
});

test("native refusals become readable errors for every popup action", async () => {
    const env = environment({
        failing: ["copyLoginValue", "copyGenerated", "saveCredentials", "getLoginItem", "copyItem"],
    });
    const popup = env.client();
    await popup.logins();
    await assert.rejects(popup.copy(4), /Could not copy/);
    await assert.rejects(popup.send("copyGenerated", { value: "x" }), /Could not copy/);
    await assert.rejects(popup.save({ name: "A", password: "p" }), /Could not save/);
    await popup.fill(4);
    await assert.rejects(env.service.claim({ token: "token-1" }, env.page), /Login unavailable/);
    await popup.search("bank");
    await assert.rejects(popup.copyItem(9), /Could not copy/);

    const searchFails = environment({ failing: ["searchItems"] });
    await assert.rejects(searchFails.client().search("bank"), /Search failed/);
    const listFails = environment({ failing: ["getLoginItems"] });
    const listed = await listFails.client().logins().catch(error => error);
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
    const popup = env.client();
    const opening = popup.open();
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
    await popup.copy(4);
    assert.equal(env.requests.at(-1).expectedSession, SESSION);

    // Known to be locked: no listing at all.
    const locked = environment({ status: {
        currentStatus: async () => ({ native: true, running: true, locked: true }),
        knownStatus: () => ({ native: true, running: true, locked: true }),
    } });
    const closed = await locked.client().open();
    assert.equal(closed.site, null);
    assert.equal(closed.status.locked, true);
    assert.deepEqual(locked.requests, []);

    // Known locked but unlocked by now: listed after the status answer.
    const reopened = environment({ status: {
        currentStatus: async () => unlocked,
        knownStatus: () => ({ native: true, running: true, locked: true }),
    } });
    assert.equal((await reopened.client().open()).site.items.length, 1);

    // Unknown, then locked: the speculative listing is not shown; failures are data.
    const lockedMeanwhile = environment({ failing: ["getLoginItems"], status: {
        currentStatus: async () => ({ native: true, running: true, locked: true }),
    } });
    assert.equal((await lockedMeanwhile.client().open()).site, null);
    const failed = environment({ failing: ["getLoginItems"], status: { currentStatus: async () => unlocked } });
    const answer = await failed.client().open();
    assert.equal(answer.site.success, false);
    const broken = environment({ status: { currentStatus: async () => { throw new Error("worker gone"); } } });
    const lost = await broken.client().open();
    assert.equal(lost.status.native, false);
    assert.equal(lost.status.error, "worker gone");
    assert.deepEqual(lost.status.pendingOperations, []);
    // Defaults without status wiring: an empty status, nothing listed.
    const bare = environment();
    assert.equal((await bare.client().open()).site, null);
});
