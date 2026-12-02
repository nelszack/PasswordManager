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
