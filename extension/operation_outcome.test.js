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
    assert.deepEqual(outcome.STATES.filter(outcome.needsReview), ["committed_durability_unknown", "unknown"]);
    // Extension policy: only an unsettled unknown waits for acknowledgement;
    // uncertain durability is a warning (the desktop app blocks on both).
    assert.deepEqual(outcome.STATES.filter(outcome.awaitsAcknowledgement), ["unknown"]);
    assert.deepEqual(outcome.STATES.filter(outcome.clean), ["committed", "failed"]);
    assert.match(outcome.describe("pending", { noun: "save" }), /The save is still running/);
    assert.match(outcome.describe("committed"), /The change finished\./);
    assert.match(outcome.describe("committed_durability_unknown"), /durability is uncertain/);
    assert.match(outcome.describe("failed"), /did not happen/);
    assert.match(outcome.describe("unknown"), /outcome is unknown.*in the extension popup/);
    assert.match(outcome.describe("unknown", { acknowledge: "below" }), /acknowledge it below\./);
    for (const state of outcome.STATES) assert.doesNotMatch(outcome.describe(state), /_/, "no raw state names");
});

test("the predicates mirror the Rust OperationState classification", () => {
    // operationStates is generated from pm-contracts protocol.rs.
    assert.deepEqual([...outcome.STATES].sort(), Object.keys(contract.operationStates).sort());
    for (const [state, rust] of Object.entries(contract.operationStates)) {
        assert.deepEqual(
            { settled: outcome.settled(state), needsReview: outcome.needsReview(state), committed: outcome.committed(state) },
            rust,
            state
        );
    }
});
