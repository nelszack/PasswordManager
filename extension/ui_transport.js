"use strict";
var PasswordManagerUiTransport = (() => {
    // Transport failures are data so every view can present its own recovery UI.
    // Never retry: a disconnected mutation may already have committed.
    function send(message) {
        return new Promise(resolve => {
            try {
                chrome.runtime.sendMessage(message, response => {
                    const error = chrome.runtime.lastError;
                    resolve(
                        error
                            ? { success: false, error: error.message }
                            : response || { success: false, error: "Could not contact the extension worker" }
                    );
                });
            } catch (error) {
                resolve({ success: false, error: error.message });
            }
        });
    }
    // The throwing form: a failure becomes an Error with the worker's message,
    // keeping the response (for example `uncertain`) as error.response.
    async function request(message, fallback) {
        const response = await send(message);
        if (!response.success) throw Object.assign(new Error(response.error || fallback), { response });
        return response;
    }
    return { send, request };
})();
module.exports = PasswordManagerUiTransport;
