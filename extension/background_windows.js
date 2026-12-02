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

// Each decision window shows one pending decision identified by a token. This
// owns opening the window, the window-to-decision registry and the expiry
// timer; services own their state.
function create({ chrome, security, page, setTimeout, unavailable = "Could not open window" }) {
    const { width, height } = PAGES[page].window;
    const registry = new Map();

    function close(windowId) {
        if (Number.isInteger(windowId)) chrome.windows.remove(windowId, () => void chrome.runtime.lastError);
    }

    // Resolves with the new window's ID once it is registered for `value`, or
    // with null when isCurrent() reports that the decision ended while the
    // browser opened it (that window is closed). Rejects when no window opened.
    // onExpire runs at expiresAt.
    function open(token, value, { isCurrent, expiresAt, onExpire }) {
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
                    if (!isCurrent()) {
                        close(window.id);
                        resolve(null);
                        return;
                    }
                    registry.set(window.id, value);
                    if (onExpire) setTimeout(onExpire, Math.max(0, expiresAt - Date.now()));
                    resolve(window.id);
                }
            );
        });
    }

    // Stop tracking a window; returns the decision it showed, if any.
    function release(windowId) {
        const value = registry.get(windowId);
        registry.delete(windowId);
        return value;
    }

    // Whether a message came from this decision page (any of its windows).
    function owns(sender) {
        return security.extensionPageSender(sender, chrome.runtime.id, chrome.runtime.getURL(page));
    }

    return { open, close, release, owns, has: windowId => registry.has(windowId) };
}

module.exports = { PAGES, DECISION_PAGES, pageOf, roleOf, create };
