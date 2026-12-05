// Extension-owned pages, registered once: the command-contract sender role each
// page has (command_contract.js allowedSenders) and, for decision windows
// (pickers, save prompts, Duo, passkeys), the window size. The router, the
// worker's startup cleanup, the services and scripts/build_extension.cjs all
// read this table instead of naming pages themselves.
const PAGES = Object.freeze({
    "popup.html": { role: "popup" },
    "picker.html": { role: "picker", window: { width: 380, height: 480 } },
    // Choosing a saved passkey is a picker decision for the contract.
    "passkey_prompt.html": { role: "picker", window: { width: 400, height: 440 } },
    "credential_prompt.html": { role: "prompt", window: { width: 400, height: 500 } },
    "duo_prompt.html": { role: "duoPrompt", window: { width: 440, height: 590 } },
});
const DECISION_PAGES = Object.freeze(Object.keys(PAGES).filter(page => PAGES[page].window));

// The registered extension page that sent a message, or null (content scripts,
// other extensions, unknown pages).
function pageOf(sender, { chrome, security }) {
    return (
        Object.keys(PAGES).find(page =>
            security.extensionPageSender(sender, chrome.runtime.id, chrome.runtime.getURL(page))
        ) || null
    );
}

// The sender's contract role, compared with command_contract.js allowedSenders.
function roleOf(sender, deps) {
    return PAGES[pageOf(sender, deps)]?.role || null;
}

// The decisions one page shows (pickers, save prompts, Duo, passkeys), each
// identified by a token. This registry owns what the services share: the
// token map, expiry, the decision's window and its expiry timer, ending a
// decision (closing its window, clearing its timer), invalidation and the
// browser closing a window. Each service owns its decision's contents and says
// what ending means through `onEnd(value, outcome, token)`; `onWindowRemoved`
// replaces the default (end with outcome "closed") when a closed window must not
// end the decision.
function create({
    chrome,
    security,
    page,
    setTimeout,
    clearTimeout = globalThis.clearTimeout,
    unavailable = "Could not open window",
    onEnd = () => {},
    onWindowRemoved = null,
    now = () => Date.now(),
}) {
    const { width, height } = PAGES[page].window;
    // token -> { value, expiresAt, windowId, timer }
    const decisions = new Map();
    // windowId -> token
    const windows = new Map();

    function close(windowId) {
        if (Number.isInteger(windowId)) chrome.windows.remove(windowId, () => void chrome.runtime.lastError);
    }

    // Register a decision; it is current until it ends or expiresAt passes.
    function add(token, value, { expiresAt = Infinity } = {}) {
        decisions.set(token, { value, expiresAt, windowId: null, timer: null });
        return value;
    }

    // The decision, whether or not it has expired (null once it ended).
    function get(token) {
        return decisions.get(token)?.value ?? null;
    }

    // The decision while it is current: registered and not expired.
    function current(token) {
        const entry = decisions.get(token);
        return entry && entry.expiresAt > now() ? entry.value : null;
    }

    function detach(entry, closeWindow) {
        if (!Number.isInteger(entry.windowId)) return;
        windows.delete(entry.windowId);
        if (closeWindow) close(entry.windowId);
        entry.windowId = null;
    }

    // End a decision: forget it, stop its expiry timer, close its window (unless
    // the browser already did) and tell the service. Returns the decision, or
    // null when it had already ended.
    function end(token, outcome, { closeWindow = true } = {}) {
        const entry = decisions.get(token);
        if (!entry) return null;
        decisions.delete(token);
        clearTimeout(entry.timer);
        entry.timer = null;
        detach(entry, closeWindow);
        onEnd(entry.value, outcome, token);
        return entry.value;
    }

    // End every decision except those `keep(value, token)` keeps (lock,
    // disconnect, a lost session or an unavailable vault).
    function invalidate(keep = () => false, outcome = "invalidated") {
        for (const [token, entry] of [...decisions]) if (!keep(entry.value, token)) end(token, outcome);
    }

    // Open the decision's window. Resolves with the window's ID once it is
    // registered, or with null when the decision ended (or expired) while the
    // browser opened it (that window is closed). Rejects when no window opened.
    // A decision with an expiry ends with outcome "expired" at expiresAt.
    function show(token) {
        const entry = decisions.get(token);
        return new Promise((resolve, reject) => {
            chrome.windows.create(
                {
                    url: chrome.runtime.getURL(`${page}?token=${encodeURIComponent(token)}`),
                    type: "popup",
                    width,
                    height,
                    focused: true,
                },
                window => {
                    const error = chrome.runtime.lastError?.message;
                    if (error || !Number.isInteger(window?.id)) {
                        reject(new Error(error || unavailable));
                        return;
                    }
                    if (!entry || decisions.get(token) !== entry || entry.expiresAt <= now()) {
                        close(window.id);
                        resolve(null);
                        return;
                    }
                    entry.windowId = window.id;
                    windows.set(window.id, token);
                    if (Number.isFinite(entry.expiresAt))
                        entry.timer = setTimeout(() => end(token, "expired"), Math.max(0, entry.expiresAt - now()));
                    resolve(window.id);
                }
            );
        });
    }

    // The window showing a decision, or null.
    function windowOf(token) {
        return decisions.get(token)?.windowId ?? null;
    }

    // The browser closed a window. Returns whether it showed one of these decisions.
    function windowRemoved(windowId) {
        const token = windows.get(windowId);
        if (token === undefined) return false;
        windows.delete(windowId);
        const entry = decisions.get(token);
        entry.windowId = null;
        if (onWindowRemoved) onWindowRemoved(entry.value, token);
        else end(token, "closed", { closeWindow: false });
        return true;
    }

    // Whether a message came from this decision page (any of its windows).
    function owns(sender) {
        return security.extensionPageSender(sender, chrome.runtime.id, chrome.runtime.getURL(page));
    }

    return {
        add,
        get,
        current,
        end,
        invalidate,
        show,
        windowOf,
        windowRemoved,
        owns,
    };
}

module.exports = { PAGES, DECISION_PAGES, pageOf, roleOf, create };
