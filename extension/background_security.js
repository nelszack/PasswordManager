const PasswordManagerSecurity = (() => {
    // Normalized HTTP(S) origin of a URL the browser reported, such as a tab URL.
    function urlOrigin(value) {
        try {
            const url = new URL(typeof value === "string" ? value : "");
            if (url.protocol !== "https:" && url.protocol !== "http:") return null;
            const host = url.hostname.toLowerCase().replace(/\.$/, "");
            return `${url.protocol}//${host}${url.port ? `:${url.port}` : ""}`;
        } catch (_) {
            return null;
        }
    }

    // A message sender's security origin. Use the browser-computed origin, not the
    // document URL: a CSP-sandboxed document keeps its site's URL but has an opaque
    // ("null") origin, and a frame must never inherit its top-level tab's URL.
    function senderOrigin(sender) {
        const origin = sender?.origin;
        if (typeof origin !== "string" || origin === "null") return null;
        return urlOrigin(origin);
    }

    // The document a content-script message came from: its origin, tab, frame and
    // browser document ID, or null unless all four are present and well formed.
    function senderDocument(sender) {
        const origin = senderOrigin(sender);
        const tabId = sender?.tab?.id;
        const frameId = sender?.frameId;
        const documentId = sender?.documentId;
        if (
            !origin ||
            !Number.isInteger(tabId) ||
            !Number.isInteger(frameId) ||
            typeof documentId !== "string" ||
            !documentId
        )
            return null;
        return { origin, tabId, frameId, documentId };
    }

    // Session-storage key prefix for a tab's remembered username step.
    const PENDING_PREFIX = "pmPopupPending:";
    function pendingStorageKey(sender) {
        return Number.isInteger(sender?.tab?.id) ? `${PENDING_PREFIX}${sender.tab.id}` : null;
    }

    // Whether a message came from this extension's own page at pageUrl.
    function extensionPageSender(sender, extensionId, pageUrl) {
        try {
            const senderUrl = new URL(sender?.url || "");
            const expected = new URL(pageUrl);
            return (
                sender?.id === extensionId &&
                // Extension URLs have an opaque ("null") WHATWG origin. Compare
                // their scheme and authority rather than accepting any opaque URL.
                senderUrl.protocol === expected.protocol &&
                senderUrl.host === expected.host &&
                senderUrl.pathname === expected.pathname
            );
        } catch (_) {
            return false;
        }
    }

    return { senderOrigin, senderDocument, urlOrigin, PENDING_PREFIX, pendingStorageKey, extensionPageSender };
})();

module.exports = PasswordManagerSecurity;
