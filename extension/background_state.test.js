const test = require("node:test");
const assert = require("node:assert/strict");
const state = require("./background_state.js");

test("every status record has one state, and every question about it is answered from that state", () => {
    const cases = [
        [{ native: false, running: false, locked: false, error: "host not found" }, "missing", false, false, false],
        [{ native: true, running: false, locked: false, error: "Server not running" }, "stopped", false, false, false],
        [{ native: true, running: true, locked: true, error: "Automatic lock failed" }, "attention", true, false, true],
        [{ native: true, running: true, locked: false, error: "Automatic lock failed" }, "attention", true, true, false],
        [{ native: true, running: true, locked: true }, "locked", true, false, true],
        [{ native: true, running: true, locked: false }, "unlocked", true, true, false],
    ];
    for (const [record, expected, serving, unlocked, locked] of cases) {
        const status = state.withState(record);
        assert.equal(status.state, expected);
        assert.equal(state.stateOf(status), expected);
        // Records without a state (older versions, or built by hand) are classified.
        assert.equal(state.stateOf(record), expected);
        assert.equal(state.serving(status), serving, expected);
        assert.equal(state.unlocked(status), unlocked, expected);
        assert.equal(state.locked(status), locked, expected);
    }
    // A protocol mismatch is only known where it was caught, which names the state.
    const incompatible = { native: true, running: false, locked: false, state: "incompatible" };
    assert.equal(state.stateOf(incompatible), "incompatible");
    assert.equal(state.serving(incompatible), false);
    assert.equal(state.unlocked(incompatible), false);
    assert.equal(state.stateOf({ native: true, running: true, state: "bogus" }), "unlocked");
    assert.equal(state.stateOf(undefined), "missing");
    assert.equal(state.unlocked(undefined), false);
});
