"use strict";
// What every decision window (picker, save prompt, Duo, passkey) shares: its
// decision token, one request and error style, following vault status changes
// made elsewhere, and the "Open desktop app" button. Each page keeps only its
// own decision. The worker lease comes from ui_session.js.
const PasswordManagerUiTransport = require("./ui_transport.js");
require("./ui_session.js");

// `fallback` is the error shown when the worker gives no message; `missing`
// when the window was opened without a token.
function create({ fallback, missing }) {
    const token = new URLSearchParams(location.search).get("token");

    // Every request names this window's decision. A failure throws an Error with
    // the worker's message; its response stays available as error.response.
    function request(message) {
        if (!token) return Promise.reject(new Error(missing));
        return PasswordManagerUiTransport.request({ ...message, token }, fallback);
    }

    // Errors always appear in the page's #status line.
    function showError(error) {
        document.getElementById("status").textContent = error?.message || fallback;
    }

    // React to the worker's statusChanged broadcasts: `onUnlocked` once the vault
    // is usable again, `onUnavailable` when it locks or the service goes away.
    function followStatus({ onUnlocked, onUnavailable }) {
        chrome.runtime.onMessage?.addListener?.(message => {
            if (message?.action !== "statusChanged") return;
            const status = message.status;
            if (status?.native && status.running && !status.locked) onUnlocked?.();
            else onUnavailable?.();
        });
    }

    // The "Open desktop app" button, offered where unlocking there lets this
    // window continue. `onOpened` runs after a successful launch request.
    function openDesktopButton(button, { onOpened } = {}) {
        button?.addEventListener("click", event => {
            if (!event.isTrusted) return;
            PasswordManagerUiTransport.request({ action: "openDesktop" }, "Could not open the desktop app").then(
                () => onOpened?.(),
                showError
            );
        });
    }

    return { token, request, showError, followStatus, openDesktopButton };
}

module.exports = { create };
