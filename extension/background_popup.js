// Popup vault access for the active tab: list logins saved for the tab's
// origin, fill one into the page, and copy values through the desktop service's
// timed clipboard so secrets never reach the browser for a copy.
const vaultItems = require("./vault_items.js");
const credentialFields = require("./credential_fields.js");
const vaultState = require("./background_state.js");
const { SITE_ROWS } = require("./popup_state.js");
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
    // What each open popup document shows, keyed by the instance ID it sends
    // (only this extension's action popup can send popup actions). The popup
    // numbers every listing load, search and reset from one counter that only
    // grows. Per kind (the site listing, the site search, the vault search)
    // the worker keeps the latest number it has heard and the result set shown
    // for it: a newer number empties the set, an older one is refused, and an
    // answer is recorded only while its number is still the latest. The popup
    // also reports, numbered the same way, which site rows it renders (after
    // filtering, searching and its row limit): Fill and Copy of a site login
    // name that view and act only on its rows, Copy of a vault result names
    // the vault set, so what may be filled or copied is what the popup shows. A popup the worker
    // no longer knows (forgotten here, or after a lock), or a number that no
    // longer matches, gets a `stale` answer: the popup lists and searches
    // again and the user repeats the action. Two popups never share a set.
    const MAX_POPUPS = 8;
    const KINDS = new Set(["listing", "site", "vault"]);
    const popups = new Map();
    let generation = 0;

    // A refusal the popup answers by listing and searching again.
    function stale(message) {
        return Object.assign(new Error(message), { stale: true });
    }

    function instanceOf(request) {
        const instance = request?.instance;
        if (typeof instance !== "string" || !instance || instance.length > 64) throw new Error("Invalid popup request");
        return instance;
    }

    // This popup's state: created by a listing load or a search, only looked
    // up by everything else. The most recently used last; the oldest goes first.
    function stateOf(request, create = false) {
        const instance = instanceOf(request);
        let state = popups.get(instance);
        if (state) popups.delete(instance);
        else if (!create) return null;
        else {
            const kind = () => ({ sequence: 0, shown: null });
            state = { instance, listing: kind(), site: kind(), vault: kind(), view: kind() };
        }
        popups.set(instance, state);
        while (popups.size > MAX_POPUPS) popups.delete(popups.keys().next().value);
        return state;
    }

    function numberOf(request) {
        const sequence = request?.sequence;
        return Number.isSafeInteger(sequence) && sequence > 0 ? sequence : null;
    }

    // A newer number for one kind: what it showed is gone. Older numbers are refused.
    function begin(state, kind, sequence) {
        if (sequence === null || sequence <= state[kind].sequence) return false;
        state[kind].sequence = sequence;
        if (kind !== "listing") state[kind].shown = null;
        return true;
    }

    // Whether an answer may still be recorded: the popup is still known (not
    // forgotten, no lock since) and nothing newer of its kind started.
    function latest(state, kind, sequence) {
        return popups.get(state.instance) === state && state[kind].sequence === sequence;
    }

    // A new listing (or none): the site search's results belonged to the old one.
    function showListing(state, shown) {
        state.listing.shown = shown;
        state.site.shown = null;
    }

    // The popup no longer shows a kind's set (its text changed or was cleared,
    // its search failed, its listing could not load): drop it, and refuse
    // answers to anything it sent before.
    function reset(request) {
        if (!KINDS.has(request?.kind)) throw new Error("Invalid popup request");
        const state = stateOf(request);
        if (state && begin(state, request.kind, numberOf(request)) && request.kind === "listing") showListing(state, null);
        return { success: true };
    }

    // The site rows the popup renders: from the listing or the site search's
    // results (`set`, with that set's number in `of`), by ID. Nothing else in
    // either set may be filled or copied. A view of a set the worker no longer
    // holds shows nothing usable.
    function view(request) {
        const state = stateOf(request);
        if (!state || !begin(state, "view", numberOf(request))) return { success: true };
        const set = request.set === "site" ? "site" : "listing";
        const listing = state.listing.shown;
        const source = state[set].shown;
        const ids = Array.isArray(request.ids) ? request.ids.slice(0, SITE_ROWS) : [];
        if (listing && source && source.sequence === request.of) {
            const items = new Map(ids.filter(id => source.items.has(id)).map(id => [id, source.items.get(id)]));
            state.view.shown = { sequence: state.view.sequence, set, listing, source, items };
        }
        return { success: true };
    }

    // Every popup action must come from this extension's action popup: exactly
    // its page, not in a tab (a popup.html opened in a tab, with or without a
    // query, has `sender.tab`). Stale refusals are answers the popup recognizes.
    const popupUrl = () => chrome.runtime.getURL("popup.html");
    const fromPopup =
        action =>
        async (request, sender) => {
            if (
                sender?.tab ||
                sender?.url !== popupUrl() ||
                !security.extensionPageSender(sender, chrome.runtime.id, popupUrl())
            )
                throw new Error("Invalid popup request");
            try {
                return await action(request, sender);
            } catch (error) {
                if (error.stale) return { success: false, stale: true, error: error.message };
                throw error;
            }
        };

    // The listing's tab must still show the listed origin.
    async function checkListing(state, listing) {
        const tab = await chrome.tabs.get(listing.tabId).catch(() => null);
        if (!tab || security.urlOrigin(tab.url) !== listing.origin) {
            if (state.listing.shown === listing) showListing(state, null);
            throw stale("The page changed");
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

    const byId = items => new Map(items.map(item => [item.id, item]));

    async function logins(request) {
        const epoch = generation;
        const state = stateOf(request, true);
        const sequence = numberOf(request);
        if (!begin(state, "listing", sequence)) throw stale("A newer listing replaced this one");
        const tab = await activeTab();
        const site = siteOf(tab);
        if (!site.origin) {
            if (latest(state, "listing", sequence)) showListing(state, null);
            return { success: true, site: null, reason: site.reason, host: site.host || null, items: [] };
        }
        // Every login for the site, however many pages; the popup shows no addresses.
        const { items, sessionId, truncated } = await vaultItems.listAll(nativeRequest, "getLoginItems", {
            domain: site.origin,
            fields: ["username"],
        });
        if (epoch !== generation) throw new Error("The vault locked; try again");
        if (!latest(state, "listing", sequence)) throw stale("A newer listing replaced this one");
        showListing(state, { sequence, tabId: tab.id, origin: site.origin, items: byId(items), sessionId });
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

    // The listing the popup shows, by its number.
    function shownListing(state, request) {
        const listing = state?.listing.shown;
        if (!listing || listing.sequence !== request?.listing) throw stale("This popup's logins are out of date");
        return listing;
    }

    // Search this site's listed logins on the server, over whole names and
    // usernames, for a listing whose summaries are previews.
    async function siteSearch(request) {
        const epoch = generation;
        const state = stateOf(request);
        const listing = shownListing(state, request);
        const query = typeof request?.query === "string" ? request.query.trim() : "";
        if (new TextEncoder().encode(query).length > 256) throw new Error("Search is too long");
        const sequence = numberOf(request);
        if (!begin(state, "site", sequence)) throw stale("A newer search replaced this one");
        if (!query) return { success: true, query, items: [] };
        const { items, sessionId } = await vaultItems.listAll(nativeRequest, "getLoginItems", {
            domain: listing.origin,
            fields: ["username"],
            query,
        });
        if (epoch !== generation) throw new Error("The vault locked; try again");
        if (state.listing.shown !== listing || sessionId !== listing.sessionId)
            throw stale("This popup's logins are out of date");
        if (!latest(state, "site", sequence)) throw stale("A newer search replaced this one");
        // The same site, tab and unlock session as the listing, at the
        // revisions just read (a login added or changed since the listing included).
        state.site.shown = { sequence, listing, items: byId(items) };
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

    // A site login row the popup renders, named by its view's number.
    async function selected(request) {
        const state = stateOf(request);
        const listing = state?.listing.shown;
        const view = state?.view.shown;
        if (
            !listing ||
            !view ||
            view.sequence !== request?.view ||
            view.listing !== listing ||
            state[view.set].shown !== view.source
        )
            throw stale("This popup's logins are out of date");
        const item = view.items.get(request?.id);
        if (!item) throw new Error("That login is no longer available");
        await checkListing(state, listing);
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
        const state = stateOf(request, true);
        const sequence = numberOf(request);
        if (!begin(state, "vault", sequence)) throw stale("A newer search replaced this one");
        const result = await vaultItems.search(nativeRequest, request?.query, { limit: 50 });
        if (epoch !== generation) throw new Error("The vault locked; try again");
        if (!latest(state, "vault", sequence)) throw stale("A newer search replaced this one");
        if (!result) return { success: true, items: [], total: 0 };
        state.vault.shown = { sequence, items: byId(result.items), sessionId: protocol.sessionId(result) };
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

    // Copy a shown vault search result's main secret through the desktop service.
    async function copyItem(request) {
        const field = request?.field || "password";
        if (!FIELDS.has(field)) throw new Error("Invalid copy request");
        const shown = stateOf(request)?.vault.shown;
        if (!shown || shown.sequence !== request?.sequence) throw stale("These search results are out of date");
        const item = shown.items.get(request?.id);
        if (!item) throw new Error("Search again to copy this item");
        return reply(
            await nativeRequest("copyItem", {
                entryId: item.id,
                field,
                expectedRevision: item.revision,
                expectedSession: shown.sessionId,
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
        // For the site of the listing the popup shows.
        const state = stateOf(request);
        const listing = shownListing(state, request);
        await checkListing(state, listing);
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
        reset: fromPopup(reset),
        view: fromPopup(view),
        claim,
        invalidate,
    };
};
