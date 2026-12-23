const test = require("node:test");
const assert = require("node:assert/strict");
const contract = require("./command_contract.js");
const { summary, nativeFields } = require("./test_fixtures.cjs");

test("generated native request policy rejects cross-operation fields, missing revisions and malformed nested values", () => {
    const mutation = { ...nativeFields("updateCredentials"), operationId: "reviewed-save" };
    assert.equal(contract.validateRequest("updateCredentials", mutation), mutation);
    for (const invalid of [
        { ...mutation, expectedRevision: undefined },
        { ...mutation, expectedRevision: -1 },
        { ...mutation, entryId: "1" },
        { ...mutation, operationId: "" },
        { ...mutation, action: "lock" },
        { ...mutation, password: {} }
    ]) assert.throws(() => contract.validateRequest("updateCredentials", invalid));
    assert.throws(() => contract.validateRequest("getLoginItems", { password: "secret" }));
    // Listings: a filter by kind or one-time code, a search, a projection and a cursor.
    const cursor = `1f.${"0".repeat(32)}`;
    const listing = { domain: "https://example.com", query: "bank", fields: ["username", "urls"], cursor, authenticator: true };
    assert.equal(contract.validateRequest("getLoginItems", listing), listing);
    assert.ok(contract.validateRequest("getAutofillItems", { kind: "identity", query: "home", fields: ["tags"], cursor }));
    for (const [action, invalid] of [
        ["getAutofillItems", {}],
        ["getAutofillItems", { kind: "login" }],
        ["getAutofillItems", { kind: "identity", authenticator: true }],
        ["getLoginItems", { ...listing, authenticator: "yes" }],
        ["getLoginItems", { ...listing, fields: ["password"] }],
        ["getLoginItems", { ...listing, fields: ["urls", "urls"] }],
        ["getLoginItems", { ...listing, fields: "username" }],
        ["getLoginItems", { ...listing, cursor: "1f" }],
        ["getLoginItems", { ...listing, cursor: `1F.${"0".repeat(32)}` }],
    ]) assert.throws(() => contract.validateRequest(action, invalid), JSON.stringify(invalid));
    assert.throws(() => contract.validateRequest("managerUnlock", { operationId: "unlock", password: "master", keyPath: "/tmp/key" }));
    // Passkey operations carry only a desktop-issued verification token,
    // never a password.
    const passkey = { domain: "https://example.com", passkeyRequest: "{}", expectedSession: "a".repeat(64) };
    const verificationToken = "b".repeat(64);
    assert.ok(contract.validateRequest("createPasskey", { ...passkey, operationId: "op", verificationToken }));
    assert.ok(contract.validateRequest("getPasskeyAssertion", { ...passkey, entryId: 1, expectedRevision: 0, verificationToken }));
    assert.throws(() => contract.validateRequest("createPasskey", { ...passkey, operationId: "op", password: "master" }));
    assert.throws(() => contract.validateRequest("createPasskey", { ...passkey, operationId: "op", verificationToken: "B".repeat(64) }));
    assert.ok(contract.validateRequest("verifyPasskeyUser", { domain: "https://example.com", expectedSession: "a".repeat(64) }));
    assert.equal(contract.operations.verifyPasskeyUser.lane, "approval");
    for (const removed of ["unlock", "vaults", "switchVault"]) assert.equal(contract.operations[removed], undefined);
    assert.deepEqual(contract.operations.saveCredentials.allowedSenders, ["background"]);
    assert.deepEqual(contract.operations.updateCredentials.allowedSenders, ["background"]);
});

test("generated result decoders distinguish summaries, details, authenticator modes and identified receipts", () => {
    assert.equal(contract.validateResult("getDuoItems", [summary()]).length, 1);
    const page = { items: [summary()], total: 3, revision: 4, cursor: `1.${"a".repeat(32)}` };
    assert.equal(contract.validateResult("getLoginItems", page), page);
    assert.ok(contract.validateResult("getAutofillItems", { items: [], total: 0 }));
    for (const invalid of [
        [summary()],
        { items: [summary({ revision: undefined })], total: 1 },
        { items: [{ id: 1, password: "wrong-shaped-data" }], total: 1 },
        { items: [summary()] },
        { ...page, cursor: 7 },
    ]) {
        assert.throws(() => contract.validateResult("getLoginItems", invalid));
    }
    for (const invalid of ["[]", [summary({ revision: undefined })], [{ id: 1, password: "wrong-shaped-data" }]]) {
        assert.throws(() => contract.validateResult("getDuoItems", invalid));
    }
    const review = { alreadySaved: null, candidates: [summary()], usernameMatches: [1], target: summary(), preferUpdate: false };
    assert.equal(contract.validateResult("reviewLoginSave", review), review);
    assert.ok(contract.validateResult("reviewLoginSave", { ...review, alreadySaved: summary(), target: null, usernameMatches: [] }));
    for (const invalid of [
        [summary()],
        { ...review, candidates: undefined },
        { ...review, target: undefined },
        { ...review, alreadySaved: { id: 1, password: "wrong-shaped-data" } },
        { ...review, usernameMatches: [0] },
        { ...review, preferUpdate: "yes" }
    ]) assert.throws(() => contract.validateResult("reviewLoginSave", invalid));
    assert.ok(contract.validateRequest("reviewLoginSave", { domain: "https://example.com", username: "", password: "p" }));
    assert.throws(() => contract.validateRequest("reviewLoginSave", { domain: "https://example.com", username: "a" }));
    assert.equal(contract.operations.checkSavedLogin, undefined);
    assert.throws(() => contract.validateResult("getTotp", { mode: "hotp", code: "123456", expires_in: 24, counter: 1 }));
    assert.equal(contract.validateResult("getTotp", { mode: "totp", code: "123456", expires_in: 24, counter: null }).mode, "totp");
    assert.throws(() => contract.validateResult("operationStatus", { state: "committed", revision: 1 }));
    assert.equal(contract.validateResult("operationStatus", { state: "unknown", operationId: "save-id", revision: null }).state, "unknown");
});

test("HOTP results preserve the full unsigned 64-bit counter as canonical decimal text", () => {
    const result = { mode: "hotp", code: "123456", expires_in: null };
    for (const counter of ["0", "9007199254740991", "9007199254740992", "18446744073709551615"]) {
        assert.equal(contract.validateResult("getTotp", { ...result, counter }).counter, counter);
    }
    for (const counter of [0, 9007199254740992, "", "00", "+1", "-1", " 1", "1.0", "1e3", "18446744073709551616"]) {
        assert.throws(() => contract.validateResult("getTotp", { ...result, counter }));
    }
});
