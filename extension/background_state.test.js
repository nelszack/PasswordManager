const test = require("node:test");
const assert = require("node:assert/strict");
const state = require("./background_state.js");

test("structured server status preserves explicit lock state and warnings", () => {
    // structured status uses explicit fields even when warning text mentions locks
    {
        assert.deepEqual(state.parseServerStatus({ locked: false, version: "0.1.0", warning: "Previous lock failed" }),
            { locked: false, serverVersion: "0.1.0", passkeyVerification: false, error: "Previous lock failed" });
        assert.deepEqual(state.parseServerStatus({ locked: true, version: "0.1.0", warning: null }),
            { locked: true, serverVersion: "0.1.0", passkeyVerification: false });
        assert.deepEqual(state.parseServerStatus({ locked: true, version: "0.1.0", warning: "" }),
            { locked: true, serverVersion: "0.1.0", passkeyVerification: false });
        // Whether the desktop app can confirm a passkey request travels with status.
        assert.equal(state.parseServerStatus({ locked: false, version: "0.1.0", passkey_verification: true }).passkeyVerification, true);
        assert.equal(state.parseServerStatus({ locked: false, version: "0.1.0", passkey_verification: "yes" }).passkeyVerification, false);
        for (const value of [null, [], 1, {}, { locked: "false", version: "0.1.0" },
            { locked: false, version: "" }, { locked: false, version: 1 },
            { locked: false, version: "0.1.0", warning: 1 }, "unlocked", "Status: Locked\nVersion: 0.1.0"]) {
            assert.throws(() => state.parseServerStatus(value), /Invalid server status/);
        }
    }
});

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

test("every server state has stable badge semantics", () => {
    assert.deepEqual(state.badge({ native: false }), {
        text: "?", color: "#f59e0b", title: "Password Manager: native messaging host not installed"
    });
    assert.equal(state.badge({ native: true, running: false }).text, "N");
    assert.equal(state.badge({ native: true, running: true, locked: true }).text, "L");
    assert.equal(state.badge({ native: true, running: true, locked: false }).text, "U");
    assert.deepEqual(
        state.badge({ native: true, running: true, locked: false, error: "Automatic lock failed" }),
        { text: "!", color: "#f59e0b", title: "Password Manager: Automatic lock failed" }
    );
    assert.deepEqual(state.badge({ native: true, running: false, state: "incompatible" }), {
        text: "!", color: "#f59e0b", title: `Password Manager: ${state.INCOMPATIBLE}`
    });
});

test("status equality includes user-visible errors, the state and passkey confirmation", () => {
    const status = { native: true, running: false, locked: false, error: "offline" };
    assert.equal(state.equal(status, { ...status }), true);
    assert.equal(state.equal(status, { ...status, error: "missing host" }), false);
    assert.equal(state.equal(status, { ...status, state: "incompatible" }), false);
    const unlocked = { native: true, running: true, locked: false, passkeyVerification: false };
    assert.equal(state.equal(unlocked, { ...unlocked, passkeyVerification: true }), false);
    assert.equal(state.equal(null, null), true);
});
