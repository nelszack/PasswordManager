// One classification of the worker's status record, shared by the worker
// (badge, invalidation, Duo, passkeys) and every extension page (popup,
// decision windows). The record keeps its version fields and `error` as data;
// what to show and allow follows `state`:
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

    function parseServerStatus(value) {
        if (value && typeof value === "object" && !Array.isArray(value)) {
            if (
                typeof value.locked !== "boolean" ||
                typeof value.version !== "string" ||
                !value.version ||
                (value.warning != null && typeof value.warning !== "string")
            ) {
                throw new Error("Invalid server status");
            }
            return {
                locked: value.locked,
                serverVersion: value.version,
                // The unlocked vault can confirm a passkey request in the desktop
                // app (master password or passkey PIN). Always false while locked.
                passkeyVerification: value.passkey_verification === true,
                ...(value.warning ? { error: value.warning } : {}),
            };
        }
        throw new Error("Invalid server status");
    }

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

    function badge(status) {
        switch (stateOf(status)) {
            case "missing":
                return { text: "?", color: "#f59e0b", title: "Password Manager: native messaging host not installed" };
            case "incompatible":
                return { text: "!", color: "#f59e0b", title: `Password Manager: ${INCOMPATIBLE}` };
            case "stopped":
                return { text: "N", color: "#6b7280", title: "Password Manager: server not running" };
            case "attention":
                return { text: "!", color: "#f59e0b", title: `Password Manager: ${status.error}` };
            case "locked":
                return { text: "L", color: "#ef4444", title: "Password Manager: vault locked" };
            default:
                return { text: "U", color: "#22c55e", title: "Password Manager: vault unlocked" };
        }
    }

    function equal(left, right) {
        return (
            stateOf(left) === stateOf(right) &&
            left?.native === right?.native &&
            left?.running === right?.running &&
            left?.locked === right?.locked &&
            left?.sessionId === right?.sessionId &&
            left?.error === right?.error &&
            left?.passkeyVerification === right?.passkeyVerification &&
            left?.extensionVersion === right?.extensionVersion &&
            left?.nativeVersion === right?.nativeVersion &&
            left?.protocolVersion === right?.protocolVersion &&
            left?.serverVersion === right?.serverVersion
        );
    }

    return {
        STATES,
        INCOMPATIBLE,
        parseServerStatus,
        classify,
        withState,
        stateOf,
        serving,
        unlocked,
        locked,
        badge,
        equal,
    };
})();

module.exports = PasswordManagerBackgroundState;
