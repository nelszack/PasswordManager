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

module.exports = { summary, list, forPage, search };
