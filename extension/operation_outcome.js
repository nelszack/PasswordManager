// The one reading of a native operation receipt's state (OperationState in
// command_contract.d.ts), shared by the worker's reconciliation and the pages
// that show an outcome, so each state means the same thing everywhere.
const STATES = Object.freeze(["pending", "committed", "committed_durability_unknown", "failed", "unknown"]);

// The operation reached a final state: nothing is left to reconcile.
function settled(state) {
    return state === "committed" || state === "committed_durability_unknown" || state === "failed";
}

// The change is in the vault (perhaps not yet durably stored).
function committed(state) {
    return state === "committed" || state === "committed_durability_unknown";
}

// One plain-language sentence for a state. `noun` names the change ("save");
// `acknowledge` says where an unknown outcome is acknowledged.
function describe(state, { noun = "change", acknowledge = "in the extension popup" } = {}) {
    switch (state) {
        case "pending":
            return `The ${noun} is still running. Check again shortly.`;
        case "committed":
            return `The ${noun} finished.`;
        case "committed_durability_unknown":
            return `The ${noun} finished, but storage durability is uncertain. Inspect your storage before closing the vault.`;
        case "failed":
            return `The ${noun} did not happen; nothing changed.`;
        default:
            return `The ${noun} outcome is unknown. Inspect the vault in the desktop app, then acknowledge it ${acknowledge}.`;
    }
}

module.exports = { STATES, settled, committed, describe };
