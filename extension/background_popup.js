// Popup vault access for the active tab: list logins saved for the tab's
// origin, fill one into the page, and copy values through the desktop service's
// timed clipboard so secrets never reach the browser for a copy.
const vaultItems = require("./vault_items.js");
const credentialFields = require("./credential_fields.js");
const vaultState = require("./background_state.js");
module.exports.create = function create({
    chrome,
    security,
    protocol,
    nativeRequest,
    crypto,
    setTimeout,
    rememberFilled = () => {},
    // Status for popupOpen (background_status.js): current, and last known.
    currentStatus = async () => ({}),
    knownStatus = () => null,
    pendingOperations = () => [],
}) {
    const FILL_LIFETIME = 15_000;
    const FIELDS = new Set(["username", "password", "totp"]);
    const pendingFills = new Map();
    // Each open popup document has its own state, keyed by the instance ID it
    // sends (only this extension's popup page can send popup actions): its
    // listing (with the latest site search's results) and the latest
    // vault-wide search, so a copy names one of its results. Two popups never
    // replace each other's. Bounded; cleared on lock.
    const MAX_POPUPS = 8;
    const popups = new Map();
    let generation = 0;

    function popupOf(request) {
        const instance = typeof request?.instance === "string" ? request.instance.slice(0, 64) : "";
        let state = popups.get(instance);
        if (state) popups.delete(instance);
        else state = { listing: null, found: null };
        // The most recently used last; the oldest goes first.
        popups.set(instance, state);
        while (popups.size > MAX_POPUPS) popups.delete(popups.keys().next().value);
        return state;
    }

    // Every popup action must come from this extension's own popup page.
    const fromPopup =
        action =>
        async (request, sender) => {
            if (!security.extensionPageSender(sender, chrome.runtime.id, chrome.runtime.getURL("popup.html")))
                throw new Error("Invalid popup request");
            return action(request, sender);
        };

    // The listing's tab must still show the listed origin.
    async function checkListing(popup) {
        const listing = popup.listing;
        const tab = await chrome.tabs.get(listing.tabId).catch(() => null);
        if (!tab || security.urlOrigin(tab.url) !== listing.origin) {
            if (popup.listing === listing) popup.listing = null;
            throw new Error("The page changed; reopen the popup");
        }
    }

    // A desktop-service reply as the popup's answer.
    function reply(response, fallback) {
        if (!response.success) throw new Error(response.error || fallback);
        return { success: true, data: response.data };
    }

    async function activeTab() {
        const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        return tab;
    }

    // Only https pages receive the content script, so only they can be filled.
    function siteOf(tab) {
        const origin = security.urlOrigin(tab?.url);
        if (!origin) return { origin: null, reason: "unsupported" };
        if (!origin.startsWith("https://")) return { origin: null, reason: "insecure", host: origin };
        return { origin, reason: null };
    }

    async function logins(request) {
        const epoch = generation;
        const popup = popupOf(request);
        const tab = await activeTab();
        const site = siteOf(tab);
        if (!site.origin) {
            popup.listing = null;
            return { success: true, site: null, reason: site.reason, host: site.host || null, items: [] };
        }
        // Every login for the site, however many pages; the popup shows no addresses.
        const { items, sessionId, truncated } = await vaultItems.listAll(nativeRequest, "getLoginItems", {
            domain: site.origin,
            fields: ["username"],
        });
        if (epoch !== generation) throw new Error("The vault locked; try again");
        popup.listing = { tabId: tab.id, origin: site.origin, items, sessionId, found: new Map(), searches: 0 };
        return {
            success: true,
            site: site.origin,
            items: items.map(siteLogin),
            // A name or username is only a preview: the popup searches with siteSearch.
            searchable: !truncated,
        };
    }

    function siteLogin({ id, name, username, hasTotp, hasDuo }) {
        return { id, name, username, hasTotp, hasDuo };
    }

    // Search this site's listed logins on the server, over whole names and
    // usernames, for a listing whose summaries are previews.
    async function siteSearch(request) {
        const epoch = generation;
        const popup = popupOf(request);
        const current = popup.listing;
        if (!current) throw new Error("Open the popup on a site first");
        const query = typeof request?.query === "string" ? request.query.trim() : "";
        if (!query) return { success: true, query, items: [] };
        if (new TextEncoder().encode(query).length > 256) throw new Error("Search is too long");
        const search = ++current.searches;
        const { items, sessionId } = await vaultItems.listAll(nativeRequest, "getLoginItems", {
            domain: current.origin,
            fields: ["username"],
            query,
        });
        if (epoch !== generation || popup.listing !== current || sessionId !== current.sessionId)
            throw new Error("The vault changed; reopen the popup");
        // A newer search started meanwhile: the popup shows its results, so
        // this one must not record older revisions over them.
        if (search !== current.searches) throw new Error("A newer search replaced this one");
        // What the latest search shows may be filled and copied: the same
        // site, tab and unlock session as the listing, at the revisions just
        // read (a login added or changed since the listing included).
        current.found = new Map(items.map(item => [item.id, item]));
        return { success: true, query, items: items.map(siteLogin) };
    }

    // Everything the popup shows first, in one message: status and, while
    // unlocked, this tab's logins. The tab lookup and listing start with the
    // status request unless the vault is already known to be unavailable;
    // the listing still binds to the session that answered it.
    async function open(request) {
        const known = knownStatus();
        const listingFor = () =>
            logins(request).catch(error => ({ success: false, error: error.message, items: [] }));
        let site = known && !vaultState.unlocked(known) ? null : listingFor();
        const status = await currentStatus().catch(error => ({
            native: false,
            running: false,
            locked: false,
            error: error.message,
        }));
        const unlocked = vaultState.unlocked(status);
        // Unlocked meanwhile: list now. No longer unlocked: the listing is not shown.
        if (unlocked && !site) site = listingFor();
        return {
            success: true,
            status: { ...status, pendingOperations: pendingOperations() },
            site: unlocked ? await site : null,
        };
    }

    // The selection must come from the latest listing for the same tab and origin.
    async function selected(request) {
        const popup = popupOf(request);
        const listing = popup.listing;
        if (!listing) throw new Error("Reopen the popup to see this site's logins");
        const item =
            listing.found.get(request?.id) ?? listing.items.find(candidate => candidate.id === request?.id);
        if (!item) throw new Error("That login is no longer available");
        await checkListing(popup);
        return { item, origin: listing.origin, tabId: listing.tabId, sessionId: listing.sessionId };
    }

    async function copy(request) {
        if (!FIELDS.has(request?.field)) throw new Error("Invalid copy request");
        const choice = await selected(request);
        return reply(
            await nativeRequest("copyLoginValue", {
                domain: choice.origin,
                entryId: choice.item.id,
                field: request.field,
                expectedRevision: choice.item.revision,
                expectedSession: choice.sessionId,
            }),
            "Could not copy"
        );
    }

    // Vault-wide search over names, usernames, and addresses; no secrets.
    async function search(request) {
        const epoch = generation;
        const result = await vaultItems.search(nativeRequest, request?.query, { limit: 50 });
        if (epoch !== generation) throw new Error("The vault locked; try again");
        if (!result) return { success: true, items: [], total: 0 };
        popupOf(request).found = { items: result.items, sessionId: protocol.sessionId(result) };
        return {
            success: true,
            total: result.total,
            items: result.items.map(({ id, name, username, kind, site, hasTotp }) => ({
                id,
                name,
                username,
                kind,
                site,
                hasTotp,
            })),
        };
    }

    // Copy a search result's main secret through the desktop service.
    async function copyItem(request) {
        const found = popupOf(request).found;
        const item = found?.items.find(candidate => candidate.id === request?.id);
        if (!item) throw new Error("Search again to copy this item");
        const field = request?.field || "password";
        if (!FIELDS.has(field)) throw new Error("Invalid copy request");
        return reply(
            await nativeRequest("copyItem", {
                entryId: item.id,
                field,
                expectedRevision: item.revision,
                expectedSession: found.sessionId,
            }),
            "Could not copy"
        );
    }

    async function copyGenerated(request) {
        const value = request?.value;
        // The command contract bounds the value.
        if (typeof value !== "string" || !value) throw new Error("Invalid copy request");
        return reply(await nativeRequest("copyGenerated", { password: value }), "Could not copy");
    }

    // Save a new login for the listed site with a password generated in the popup.
    async function save(request) {
        const name = typeof request?.name === "string" ? request.name.trim() : "";
        const username = typeof request?.username === "string" ? request.username.trim() : "";
        const password = request?.password;
        if (!name) throw new Error("Enter a name for the login");
        if (typeof password !== "string" || !password) throw new Error("Enter or generate a password");
        // Limits are the command contract's; say which field breaks them.
        const problem = credentialFields.problem({ name, username, password });
        if (problem) throw new Error(problem);
        const popup = popupOf(request);
        const listing = popup.listing;
        if (!listing) throw new Error("Reopen the popup to add a login for this site");
        await checkListing(popup);
        return reply(
            await nativeRequest("saveCredentials", {
                domain: listing.origin,
                name,
                username,
                password,
                expectedSession: listing.sessionId,
            }),
            "Could not save"
        );
    }

    async function fill(request) {
        const choice = await selected(request);
        const token = crypto.randomUUID();
        const pending = { ...choice, expiresAt: Date.now() + FILL_LIFETIME, generation };
        pendingFills.set(token, pending);
        setTimeout(() => {
            if (pendingFills.get(token) === pending) pendingFills.delete(token);
        }, FILL_LIFETIME);
        let answer;
        try {
            answer = await chrome.tabs.sendMessage(choice.tabId, { action: "pmPopupFill", token }, { frameId: 0 });
            // Sign-in forms are often in an iframe. Same-origin frames with a
            // login form answer; the claim still checks each frame's origin.
            if (answer?.noForm) {
                answer =
                    (await chrome.tabs
                        .sendMessage(choice.tabId, {
                            action: "pmPopupFill",
                            token,
                            embedded: true,
                            origin: choice.origin,
                        })
                        .catch(() => null)) || answer;
            }
        } catch (_) {
            answer = null;
        }
        if (!answer?.success) {
            pendingFills.delete(token);
            throw new Error(
                answer?.error ||
                    "This page is not ready for filling. Reload it, or use the key button in the login field."
            );
        }
        return { success: true };
    }

    // The page frame that holds the login form claims the fill it was asked
    // to perform. Only one frame may claim it.
    async function claim(request, sender) {
        const pending = pendingFills.get(request?.token);
        if (
            !pending ||
            pending.expiresAt <= Date.now() ||
            pending.generation !== generation ||
            sender?.tab?.id !== pending.tabId ||
            !Number.isInteger(sender?.frameId) ||
            security.senderOrigin(sender) !== pending.origin
        ) {
            throw new Error("Fill request expired");
        }
        if (pending.claimed) return { success: false, duplicate: true, error: "Already filled" };
        pending.claimed = true;
        const response = await nativeRequest("getLoginItem", {
            domain: pending.origin,
            entryId: pending.item.id,
            expectedRevision: pending.item.revision,
            expectedSession: pending.sessionId,
        });
        if (!response.success) throw new Error(response.error || "Login unavailable");
        if (pending.generation !== generation) throw new Error("Fill request expired");
        const payload = response.data;
        await rememberFilled(
            { tabId: pending.tabId, frameId: sender.frameId, domain: pending.origin },
            payload.username ? String(payload.username).trim() : "",
            payload.password
        );
        return { success: true, payload };
    }

    // The manual Duo fallback: the active page counts as showing a Duo challenge
    // for two minutes (content_duo.js), for custom integrations the automatic
    // detection misses. The background still requires a Duo-enrolled login for
    // the page and shows each request for review.
    async function duoCheck() {
        const tab = await activeTab();
        if (!siteOf(tab).origin) throw new Error("Duo requests can be checked on HTTPS pages only");
        const answer = await chrome.tabs.sendMessage(tab.id, { action: "pmDuoArm", manual: true }).catch(() => null);
        if (answer?.success !== true) throw new Error("This page cannot be checked; reload it and try again");
        return { success: true };
    }

    function invalidate() {
        generation++;
        pendingFills.clear();
        popups.clear();
    }

    return {
        open: fromPopup(open),
        logins: fromPopup(logins),
        siteSearch: fromPopup(siteSearch),
        search: fromPopup(search),
        copyItem: fromPopup(copyItem),
        copy: fromPopup(copy),
        copyGenerated: fromPopup(copyGenerated),
        save: fromPopup(save),
        fill: fromPopup(fill),
        duoCheck: fromPopup(duoCheck),
        claim,
        invalidate,
    };
};
