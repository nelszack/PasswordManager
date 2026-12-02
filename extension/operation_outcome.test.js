const test = require("node:test");
const assert = require("node:assert/strict");
const outcome = require("./operation_outcome.js");
const contract = require("./command_contract.js");

test("every contract outcome state has one meaning and one plain sentence", () => {
    // The states are the contract's: a receipt with any of them validates.
    for (const state of outcome.STATES) {
        assert.ok(contract.validateResult("operationStatus", { operationId: "op", state, revision: null }), state);
    }
    assert.deepEqual(outcome.STATES.filter(outcome.settled), ["committed", "committed_durability_unknown", "failed"]);
    assert.deepEqual(outcome.STATES.filter(outcome.committed), ["committed", "committed_durability_unknown"]);
    assert.match(outcome.describe("pending", { noun: "save" }), /The save is still running/);
    assert.match(outcome.describe("committed"), /The change finished\./);
    assert.match(outcome.describe("committed_durability_unknown"), /durability is uncertain/);
    assert.match(outcome.describe("failed"), /did not happen/);
    assert.match(outcome.describe("unknown"), /outcome is unknown.*in the extension popup/);
    assert.match(outcome.describe("unknown", { acknowledge: "below" }), /acknowledge it below\./);
    for (const state of outcome.STATES) assert.doesNotMatch(outcome.describe(state), /_/, "no raw state names");
});
