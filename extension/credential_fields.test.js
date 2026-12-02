const test = require("node:test");
const assert = require("node:assert/strict");
const fields = require("./credential_fields.js");

test("credential limits come from the command contract and name the field that breaks them", () => {
    assert.equal(fields.problem({ name: "Bank", username: "me", password: "secret" }), "");
    assert.equal(fields.problem({ name: "n".repeat(4096), username: "u".repeat(4096), password: "p".repeat(65536) }), "");
    assert.equal(fields.problem({}), "");
    // Byte limits, not character counts: "é" is two UTF-8 bytes.
    assert.match(fields.problem({ name: "é".repeat(2049) }), /name is too long/);
    assert.match(fields.problem({ name: "two\nlines" }), /name/);
    assert.match(fields.problem({ username: "u".repeat(4097) }), /username is too long/);
    assert.match(fields.problem({ username: "a\rb" }), /username/);
    assert.match(fields.problem({ password: "p".repeat(65537) }), /password is too long/);
    // Browser password inputs are single-line.
    assert.match(fields.problem({ password: "a\nb" }), /password/);
    assert.match(fields.problem({ username: 5 }), /username/);
});
