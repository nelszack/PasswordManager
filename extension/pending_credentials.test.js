const test = require("node:test");
const assert = require("node:assert/strict");
const pending = require("./pending_credentials.js");

test("pending usernames expire and malformed timestamps fail closed", () => {
    const stored = pending.create({ username: "alice" }, "https://example.com", 1000);
    assert.equal(pending.usable(stored, "https://example.com", 1000 + pending.MAX_AGE_MS - 1), true);
    assert.equal(pending.usable(stored, "https://example.com", 1000 + pending.MAX_AGE_MS), false);
    assert.equal(pending.usable({ ...stored, time: "1000" }, "https://example.com", 2000), false);
    assert.equal(pending.usable(stored, "https://example.com", 999), false);
    assert.throws(() => pending.create({}, "https://example.com"));
});
