const test = require("node:test");
const assert = require("node:assert/strict");
const items = require("./vault_items.js");

const native = (fields = {}) => ({
    id: 3, revision: 2, name: "Bank", username: "me", kind: "login", urls: ["https://bank.example"],
    has_totp: true, has_duo: false, ...fields,
});

test("one summary shape for every page, without secrets or revisions on the page side", () => {
    assert.deepEqual(items.summary(native()), {
        id: 3, revision: 2, name: "Bank", username: "me", kind: "login", site: "https://bank.example", hasTotp: true, hasDuo: false,
    });
    assert.deepEqual(items.summary({ id: 4, revision: 0, name: null, username: null, urls: [] }), {
        id: 4, revision: 0, name: "", username: "", kind: "login", site: "", hasTotp: false, hasDuo: false,
    });
    assert.equal("revision" in items.forPage(items.summary(native())), false);
    assert.deepEqual(items.list({ success: true, data: [native(), native({ id: 0 }), { id: -1 }, null] }).map(item => item.id), [3]);
    assert.deepEqual(items.list({ success: true, data: [] }), [], "an empty site is a normal answer");
    assert.throws(() => items.list({ success: false, error: "Vault is locked" }), /locked/);
});

test("search asks the vault once, filters logins when asked and limits results", async () => {
    const calls = [];
    const request = async (action, fields) => {
        calls.push({ action, fields });
        return { success: true, sessionId: "s", data: { items: [native(), native({ id: 5, kind: "payment-card" }), native({ id: 6 })], total: 9 } };
    };
    assert.equal(await items.search(request, "   "), null, "an empty query asks nothing");
    assert.equal(await items.search(request, 7), null);
    assert.equal(calls.length, 0);
    const all = await items.search(request, " bank ", { limit: 2 });
    assert.deepEqual(calls.at(-1), { action: "searchItems", fields: { query: "bank" } });
    assert.deepEqual(all.items.map(item => item.id), [3, 5]);
    assert.equal(all.total, 9);
    assert.equal(all.sessionId, "s");
    const logins = await items.search(request, "bank", { logins: true });
    assert.deepEqual(calls.at(-1).fields, { query: "bank", logins: true });
    assert.deepEqual(logins.items.map(item => item.id), [3, 6]);
    const odd = await items.search(async () => ({ success: true, data: {} }), "bank");
    assert.deepEqual({ items: odd.items, total: odd.total }, { items: [], total: 0 });
    const sparse = await items.search(async () => ({ success: true }), "bank");
    assert.deepEqual(sparse.items, []);
    await assert.rejects(items.search(async () => ({ success: false, error: "Vault is locked" }), "bank"), /locked/);
    await assert.rejects(items.search(async () => null, "bank"), /Search failed/);
});

test("a listing page reports its total and cursor, and a whole listing follows every cursor", async () => {
    const session = "a".repeat(64);
    const cursor = `2.${"0".repeat(32)}`;
    const first = { success: true, sessionId: session, data: { items: [native(), native({ id: 4 })], total: 3, cursor } };
    assert.deepEqual(items.page(first), {
        items: [items.summary(native()), items.summary(native({ id: 4 }))], total: 3, cursor, truncated: false, sessionId: session,
    });
    assert.equal(items.page({ ...first, data: { ...first.data, truncated: true } }).truncated, true);
    assert.deepEqual(items.page({ success: true, sessionId: session, data: [native()] }).cursor, null, "a whole list has no cursor");
    assert.equal(items.page({ success: true, sessionId: session, data: { items: [], total: "x" } }).total, 0);
    assert.throws(() => items.page({ success: true, data: { items: [], total: 0 } }), /Unlock session/);

    // Pages of 2, offsets as cursors; scripted failures come first.
    const pages = (count, script = []) => {
        const calls = [];
        const request = async (action, fields) => {
            calls.push({ action, ...fields });
            const scripted = fields.cursor && script.shift();
            if (scripted) return scripted;
            const offset = fields.cursor ? parseInt(fields.cursor, 16) : 0;
            const all = Array.from({ length: count }, (_, i) => native({ id: i + 1 }));
            const end = Math.min(offset + 2, count);
            return { success: true, sessionId: session, data: {
                items: all.slice(offset, end), total: count, ...(end < count ? { cursor: `${end.toString(16)}.${"0".repeat(32)}` } : {}),
            } };
        };
        return { calls, request };
    };
    const whole = pages(5);
    const listed = await items.listAll(whole.request, "getLoginItems", { domain: "https://bank.example" });
    assert.deepEqual(listed.items.map(item => item.id), [1, 2, 3, 4, 5]);
    assert.deepEqual([listed.total, listed.truncated, listed.sessionId], [5, false, session]);
    // One page of previews makes the whole listing unsearchable locally.
    const second = async (action, fields) => {
        const response = await pages(5).request(action, fields);
        if (fields.cursor === `2.${"0".repeat(32)}`) response.data.truncated = true;
        return response;
    };
    assert.equal((await items.listAll(second, "getLoginItems", {})).truncated, true);
    assert.deepEqual(whole.calls.map(call => call.cursor ?? null), [null, `2.${"0".repeat(32)}`, `4.${"0".repeat(32)}`]);
    assert.ok(whole.calls.every(call => call.domain === "https://bank.example"));

    const changed = { success: false, code: 4, error: "The vault changed since this list was loaded; load it again" };
    const otherSession = { success: true, sessionId: "b".repeat(64), data: { items: [native()], total: 5 } };
    const restarted = pages(3, [changed, otherSession]);
    assert.deepEqual((await items.listAll(restarted.request, "getLoginItems", {})).items.map(item => item.id), [1, 2, 3]);
    assert.equal(restarted.calls.filter(call => !call.cursor).length, 3, "a stale cursor and another session start again");
    await assert.rejects(items.listAll(pages(3, [changed, changed, changed]).request, "getLoginItems", {}), /kept changing/);
    await assert.rejects(
        items.listAll(pages(3, [{ success: false, error: "Vault is locked" }]).request, "getLoginItems", {}),
        /locked/,
        "other failures are not retried"
    );
    assert.equal(items.listingChanged(changed), true);
    assert.equal(items.listingChanged({ success: false, code: 3, error: "x" }), false);
});
