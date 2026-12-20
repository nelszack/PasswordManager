// Own state per worker instance; browser services are supplied by background.js.
const vaultItems = require("./vault_items.js");
module.exports.create = function create({ chrome, security, protocol, nativeRequest, crypto, setTimeout, clearTimeout, onLoginSelected }) {
    // Pending pickers by token; a picker ends by completing (its fill is
    // delivered), failing to open, or being discarded, which tells the page.
    const pickers = require("./background_windows.js").create({
        chrome,
        security,
        page: "picker.html",
        setTimeout,
        clearTimeout,
        unavailable: "Could not open secure picker",
        onEnd: (pending, outcome, token) => {
            if (outcome === "completed" || outcome === "failed") return;
            chrome.tabs
                .sendMessage(
                    pending.tabId,
                    { action: "securePickerResult", token, payload: null },
                    { documentId: pending.documentId }
                )
                .catch(() => {});
        },
    });
    const filledLogins = new Map();
    const filledLoginLifetime = 10 * 60_000;
    let generation = 0;

    function filledLoginKey({ tabId, frameId, domain }) {
        return JSON.stringify([tabId, frameId, domain]);
    }

    async function loginFingerprint(username, password) {
        const bytes = new TextEncoder().encode(JSON.stringify([username, password]));
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
    }

    async function matchesFilledLogin(sender, username, password) {
        const key = filledLoginKey({
            tabId: sender?.tab?.id,
            frameId: sender?.frameId,
            domain: security.senderOrigin(sender),
        });
        const record = filledLogins.get(key);
        if (!record || record.expiresAt <= Date.now()) return false;
        // A password-only step can omit the username selected in the picker.
        const fingerprint = await loginFingerprint(username || record.username, password);
        return (
            filledLogins.get(key) === record && record.expiresAt > Date.now() && record.fingerprint === fingerprint
        );
    }

    // Remember a fingerprint of a login filled outside the picker (the popup).
    async function rememberFilled(destination, username, password) {
        const key = filledLoginKey(destination);
        const record = {
            username,
            fingerprint: await loginFingerprint(username, password),
            expiresAt: Date.now() + filledLoginLifetime,
        };
        filledLogins.set(key, record);
        setTimeout(() => {
            if (filledLogins.get(key) === record) filledLogins.delete(key);
        }, filledLoginLifetime);
    }

    const pickerSenderAllowed = pickers.owns;

    // The search text the command contract allows in a listing request.
    const SEARCH_BYTES = 256;

    // One page of the picker's listing, filtered by the server: the site's
    // logins (with a one-time code for "totp"), or cards or identities. The
    // picker shows names and usernames only.
    function listingPage(pending, query, cursor) {
        const fields = { fields: ["username"], ...(query ? { query } : {}), ...(cursor ? { cursor } : {}) };
        if (pending.kind === "login" || pending.kind === "totp") {
            const authenticator = pending.kind === "totp" ? { authenticator: true } : {};
            return nativeRequest("getLoginItems", { domain: pending.domain, ...authenticator, ...fields });
        }
        return nativeRequest("getAutofillItems", { kind: pending.kind, ...fields });
    }

    // The first page for `query`, or with `more` the next page of the current
    // listing. A next page the vault changed under starts the listing again.
    async function loadSecurePickerItems(pending, query = "", more = false) {
        let response = await listingPage(pending, query, more ? pending.cursor : null);
        if (more && vaultItems.listingChanged(response)) {
            more = false;
            response = await listingPage(pending, query, null);
        }
        const page = vaultItems.page(response);
        // Pages of one listing share its unlock session; revisions bind to it.
        const append = more && page.sessionId === pending.sessionId;
        return {
            items: append ? pending.items.concat(page.items) : page.items,
            total: page.total,
            cursor: page.cursor,
            truncated: (append && pending.truncated) || page.truncated,
            query,
            sessionId: page.sessionId,
        };
    }

    // Fetch account metadata into the pending picker. The returned promise
    // always settles without rejecting, and a result for a picker that was
    // discarded or replaced in the meantime is ignored.
    function startLoading(token, pending, before = Promise.resolve()) {
        const listing = (pending.listing = (pending.listing || 0) + 1);
        Object.assign(pending, {
            loading: true,
            error: null,
            items: [],
            sessionId: null,
            cursor: null,
            truncated: false,
            query: "",
        });
        const current = () => pickers.current(token) === pending && pending.listing === listing;
        pending.load = before
            .then(() => loadSecurePickerItems(pending))
            .then(
                result => {
                    if (current()) Object.assign(pending, result, { loading: false });
                },
                error => {
                    if (pickers.get(token) !== pending || pending.listing !== listing) return;
                    pending.loading = false;
                    pending.error = error.message || "Vault items unavailable";
                }
            );
        return pending.load;
    }

    // Search the whole matching set on the server, or load the next page of
    // the current search. Results replace the listing only while they are the
    // latest request, so a slow search cannot overwrite a newer one. The items
    // shown stay selectable while a search runs.
    async function searchSecurePicker(request, sender) {
        if (!pickerSenderAllowed(sender)) return { success: false, error: "Invalid picker sender" };
        const pending = pickers.current(request?.token);
        if (!pending) return { success: false, error: "Secure picker expired" };
        if (pending.loading) await pending.load;
        if (pickers.current(request.token) !== pending) return { success: false, error: "Secure picker expired" };
        if (pending.error) return data({ token: request.token }, sender);
        const query = typeof request.query === "string" ? request.query.trim() : "";
        if (new TextEncoder().encode(query).length > SEARCH_BYTES) return { success: false, error: "Search is too long" };
        const more = request.more === true;
        // Nothing to add: the listing is complete, or belongs to another search.
        if (more && (!pending.cursor || pending.query !== query)) return data({ token: request.token }, sender);
        const listing = (pending.listing = (pending.listing || 0) + 1);
        let result;
        try {
            result = await loadSecurePickerItems(pending, query, more);
        } catch (error) {
            return { success: false, error: error.message || "Search failed" };
        }
        if (pickers.current(request.token) !== pending) return { success: false, error: "Secure picker expired" };
        if (pending.listing === listing) Object.assign(pending, result);
        return data({ token: request.token }, sender);
    }

    function discardPicker(token) {
        pickers.end(token, "discarded");
    }

    function invalidateSecurePickers() {
        generation++;
        pickers.invalidate();
        filledLogins.clear();
    }

    function requirePendingPicker(token, pending) {
        if (pickers.current(token) !== pending) {
            discardPicker(token);
            throw new Error("Secure picker expired");
        }
    }

    async function requireCurrentDestination(token, pending) {
        let tab;
        try {
            tab = await chrome.tabs.get(pending.tabId);
        } catch (_) {
            discardPicker(token);
            throw new Error("Secure picker expired; the destination is unavailable");
        }
        if (pickers.current(token) !== pending || security.urlOrigin(tab.url) !== pending.topOrigin) {
            discardPicker(token);
            throw new Error("Secure picker expired; the destination changed");
        }
    }

    async function openSecurePicker(request, sender) {
        const epoch = generation;
        const source = security.senderDocument(sender);
        const kind = request?.kind;
        if (!source || !["login", "totp", "payment-card", "identity"].includes(kind)) {
            throw new Error("Invalid secure picker request");
        }
        const { origin: domain, tabId, frameId, documentId } = source;
        const tab = await chrome.tabs.get(tabId);
        if (epoch !== generation) throw new Error("Secure picker expired");
        const topOrigin = security.urlOrigin(tab.url);
        if (!topOrigin) throw new Error("Invalid top-level page origin");

        const token = crypto.randomUUID();
        const pending = {
            tabId,
            frameId,
            documentId,
            kind,
            domain,
            topOrigin,
            crossOrigin: domain !== topOrigin,
            expiresAt: Date.now() + 60_000,
        };
        pickers.add(token, pending, { expiresAt: pending.expiresAt });
        // Load accounts while the browser opens the window rather than after.
        startLoading(token, pending);

        let windowId;
        try {
            windowId = await pickers.show(token);
        } catch (error) {
            pickers.end(token, "failed");
            throw error;
        }
        if (windowId === null) {
            discardPicker(token);
            throw new Error("Secure picker expired");
        }
        return { success: true, token };
    }

    async function completeSecurePicker(request, sender) {
        if (!pickerSenderAllowed(sender)) throw new Error("Invalid picker sender");
        const pending = pickers.current(request?.token);
        if (!pending) {
            discardPicker(request?.token);
            throw new Error("Secure picker expired");
        }
        if (request.cancel === true) {
            discardPicker(request.token);
            return { success: true };
        }
        if (pending.loading) throw new Error("Secure picker is still loading");
        if (pending.error) throw new Error(pending.error);
        if (pending.completing) throw new Error("Selection is already in progress");
        if (pending.crossOrigin && request.confirmCrossOrigin !== true) {
            throw new Error("Confirm filling the embedded site's origin");
        }
        if (!Number.isSafeInteger(request.id) || request.id <= 0) {
            throw new Error("Invalid picker selection");
        }
        const selected = pending.items.find(item => item?.id === request.id);
        if (!selected) throw new Error("Picker selection is unavailable");

        pending.completing = true;
        const epoch = generation;
        // Lock/disconnect invalidation also cancels selections awaiting native I/O.
        let payload;
        let filledLogin;
        const binding = { expectedSession: pending.sessionId, expectedRevision: selected.revision };
        try {
            await requireCurrentDestination(request.token, pending);
            requirePendingPicker(request.token, pending);
            if (pending.kind === "login") {
                const response = await nativeRequest("getLoginItem", {
                    domain: pending.domain,
                    entryId: selected.id,
                    ...binding,
                });
                if (!response.success) throw new Error(response.error || "Login unavailable");
                payload = response.data;
                const username = payload.username ? String(payload.username).trim() : "";
                filledLogin = {
                    username,
                    fingerprint: await loginFingerprint(username, payload.password),
                    expiresAt: Date.now() + filledLoginLifetime,
                };
            } else if (pending.kind === "totp") {
                const response = await nativeRequest("getTotp", {
                    domain: pending.domain,
                    entryId: selected.id,
                    ...binding,
                });
                if (!response.success) throw new Error(response.error || "TOTP unavailable");
                payload = response.data;
            } else {
                const response = await nativeRequest("getAutofillItem", { entryId: selected.id, ...binding });
                if (!response.success) throw new Error(response.error || "Autofill item unavailable");
                payload = response.data;
            }
            // Recheck after native I/O as well: confirmation belongs to the
            // top-level origin shown in the picker, even for an embedded frame.
            await requireCurrentDestination(request.token, pending);
            // Keep this guard in the continuation that releases the secret;
            // cancellation can run between an async check and its caller.
            requirePendingPicker(request.token, pending);
            // The picker page closes its own window once the fill is delivered.
            pickers.end(request.token, "completed", { closeWindow: false });
            const key = filledLoginKey(pending);
            if (filledLogin) {
                // Remember only a fingerprint of the explicitly selected secret,
                // before delivery so an immediate submit can recognize it.
                filledLogins.set(key, filledLogin);
                setTimeout(() => {
                    if (filledLogins.get(key) === filledLogin) filledLogins.delete(key);
                }, filledLoginLifetime);
            }
            try {
                await chrome.tabs.sendMessage(
                    pending.tabId,
                    { action: "securePickerResult", token: request.token, payload },
                    { documentId: pending.documentId }
                );
                if (filledLogin && epoch === generation)
                    onLoginSelected?.({
                        sender: { tab: { id: pending.tabId }, origin: pending.domain },
                        accounts: [{ ...selected, sessionId: pending.sessionId }],
                    });
            } catch (error) {
                if (filledLogin && filledLogins.get(key) === filledLogin) filledLogins.delete(key);
                throw error;
            }
            return { success: true };
        } finally {
            pending.completing = false;
        }
    }

    function data(request, sender) {
        if (!pickerSenderAllowed(sender)) return { success: false, error: "Invalid picker sender" };
        const pending = pickers.current(request.token);
        if (request.retry === true && pending && !pending.loading && !pending.completing) {
            startLoading(request.token, pending, requireCurrentDestination(request.token, pending));
        }
        return pending
            ? {
                  success: true,
                  kind: pending.kind,
                  origin: pending.domain,
                  topOrigin: pending.topOrigin,
                  crossOrigin: pending.crossOrigin,
                  items: pending.items.map(vaultItems.forPage),
                  // The items are all of `total` matches once nothing is left to load.
                  total: pending.total ?? pending.items.length,
                  complete: !pending.cursor,
                  // Previews cannot be searched here: the page asks the worker.
                  searchable: !pending.truncated,
                  query: pending.query || "",
                  loading: pending.loading,
                  error: pending.error,
              }
            : { success: false, error: "Secure picker expired" };
    }
    // Answer once the accounts are available instead of making the picker poll.
    async function dataWhenLoaded(request, sender) {
        const response = data(request, sender);
        const pending = pickers.get(request?.token);
        if (!response.loading || !pending?.load) return response;
        await pending.load;
        return data({ token: request.token }, sender);
    }
    // A closed picker window discards its picker (default registry behaviour).
    const windowRemoved = pickers.windowRemoved;

    return {
        open: openSecurePicker,
        complete: completeSecurePicker,
        invalidate: invalidateSecurePickers,
        data,
        dataWhenLoaded,
        search: searchSecurePicker,
        windowRemoved,
        matchesFilledLogin,
        rememberFilled,
    };
};
