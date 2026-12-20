// Vault item summaries as the worker hands them to extension pages. This is the
// one mapping from the native summary shape (ItemSummary in command_contract.d.ts)
// and the one vault search, so the popup, pickers, save prompt and Duo name,
// filter and limit items alike. Summaries never carry secrets.
const protocol = require("./native_protocol.js");

function summary(item) {
    return {
        id: item.id,
        revision: item.revision,
        name: String(item.name || ""),
        username: String(item.username || ""),
        kind: String(item.kind || "login"),
        site: String(item.urls?.[0] || ""),
        hasTotp: item.has_totp === true,
        hasDuo: item.has_duo === true,
    };
}

function valid(item) {
    return Number.isSafeInteger(item?.id) && item.id > 0;
}

// Summaries from a getLoginItems/getDuoItems/getAutofillItems response. An empty
// list is the normal answer for a site with nothing saved.
function list(response) {
    return protocol.parseItems(response).filter(valid).map(summary);
}

// ResponseCode::Conflict. For a listing it means the cursor no longer applies:
// the vault changed, or was unlocked again, since the listing's first page.
const LISTING_CHANGED = 4;

// One listing page (getLoginItems/getAutofillItems): its summaries, how many
// items match in all, the cursor of the next page (null on the last one), and
// whether a summary shows only a preview (then searching them can miss, so
// searches go to the server).
function page(response) {
    const items = list(response);
    const data = Array.isArray(response.data) ? {} : response.data;
    return {
        items,
        total: Number.isSafeInteger(data.total) ? data.total : items.length,
        cursor: typeof data.cursor === "string" ? data.cursor : null,
        truncated: data.truncated === true,
        sessionId: protocol.sessionId(response),
    };
}

// Whether a failed page request should start its listing again.
function listingChanged(response) {
    return response?.success === false && response.code === LISTING_CHANGED;
}

// Every matching summary, following cursors to the last page. A listing the
// vault changed under starts again, so the items are one revision's. Each page
// holds at least one item, so a listing ends; a vault that keeps changing fails.
async function listAll(nativeRequest, action, fields) {
    for (let attempt = 0; attempt < 3; attempt++) {
        const items = [];
        let cursor = null;
        let first = null;
        let truncated = false;
        for (;;) {
            const response = await nativeRequest(action, cursor ? { ...fields, cursor } : fields);
            if (cursor && listingChanged(response)) break;
            const current = page(response);
            first ??= current;
            // A cursor is bound to its unlock session; another session starts again.
            if (current.sessionId !== first.sessionId) break;
            items.push(...current.items);
            truncated ||= current.truncated;
            cursor = current.cursor;
            if (!cursor) return { items, total: first.total, truncated, sessionId: first.sessionId };
        }
    }
    throw new Error("The vault kept changing while it was listed; try again");
}

// What a page may see: revisions bind later requests and stay in the worker.
function forPage({ revision, ...item }) {
    return item;
}

// Vault-wide search over names, usernames and addresses. The command contract
// bounds the query; an empty one asks nothing and resolves null.
async function search(nativeRequest, query, { logins = false, limit } = {}) {
    const text = typeof query === "string" ? query.trim() : "";
    if (!text) return null;
    const response = await nativeRequest("searchItems", logins ? { query: text, logins: true } : { query: text });
    if (!response?.success) throw new Error(response?.error || "Search failed");
    const page = response.data || {};
    const items = (Array.isArray(page.items) ? page.items : [])
        .filter(valid)
        .map(summary)
        .filter(item => !logins || item.kind === "login")
        .slice(0, limit);
    return {
        items,
        total: Number.isSafeInteger(page.total) ? page.total : items.length,
        sessionId: response.sessionId,
    };
}

module.exports = { summary, list, page, listAll, listingChanged, forPage, search };
