// One classification of the worker's status record, shared by the worker
// (badge, invalidation, Duo, passkeys) and every extension page (popup,
// decision windows); parsing, the badge and change detection stay in the
// worker (background_status.js). The record keeps its version fields and
// `error` as data; what to show and allow follows `state`:
//   missing       no native messaging host (not installed or not reachable)
//   incompatible  a host of another native protocol answered
//   stopped       the host answered but the desktop service did not
//   attention     the service runs and reports a warning (`error`); the vault
//                 may be locked or unlocked (`locked`)
//   locked        the service runs with the vault locked
//   unlocked      the service runs with the vault unlocked
var PasswordManagerBackgroundState = (() => {
    const STATES = Object.freeze(["missing", "incompatible", "stopped", "attention", "locked", "unlocked"]);
    const INCOMPATIBLE = "Incompatible native protocol. Update the native host and extension together.";

    // The state of a record without one. A protocol mismatch is only known where
    // it was caught (background_status.js), which sets "incompatible" itself.
    function classify(status = {}) {
        if (!status?.native) return "missing";
        if (!status.running) return "stopped";
        if (status.error) return "attention";
        return status.locked ? "locked" : "unlocked";
    }

    // The record with its state.
    function withState(status) {
        return { ...status, state: classify(status) };
    }

    // The record's state; records from older versions, or built by hand, are classified.
    function stateOf(status) {
        return STATES.includes(status?.state) ? status.state : classify(status || {});
    }

    // The service answers requests (with or without a warning).
    function serving(status) {
        return ["attention", "locked", "unlocked"].includes(stateOf(status));
    }

    // Vault actions are possible: unlocked, or unlocked with a warning.
    function unlocked(status) {
        const current = stateOf(status);
        return current === "unlocked" || (current === "attention" && !status.locked);
    }

    // Locked, with or without a warning: unlocking in the desktop app is the next step.
    function locked(status) {
        return serving(status) && Boolean(status.locked);
    }

    return {
        STATES,
        INCOMPATIBLE,
        classify,
        withState,
        stateOf,
        serving,
        unlocked,
        locked,
    };
})();

module.exports = PasswordManagerBackgroundState;
