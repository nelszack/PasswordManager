const { lockedError } = require("./native_protocol.js");
const TITLES = {
    login: "Choose a login",
    totp: "Choose an authenticator",
    "payment-card": "Choose a payment card",
    identity: "Choose an identity",
};
function title(kind) {
    return TITLES[kind] || "Password Manager";
}
function itemLabel(item = {}) {
    return item.name || item.username || "Unnamed item";
}
function initial(item = {}) {
    const match = itemLabel(item).match(/[\p{L}\p{N}]/u);
    return match ? match[0].toUpperCase() : "•";
}
const EMPTY = {
    login: "No saved login matches this site yet. Save it when you sign in, or add it from the toolbar popup.",
    totp: "No login for this site has a one-time code. Add the code's setup key to the login in the desktop app.",
    "payment-card": "No payment cards are saved yet. Add one in the desktop app (Add item → Payment card).",
    identity: "No identities are saved yet. Add one in the desktop app (Add item → Identity).",
};
function status(items, kind = "login") {
    return Array.isArray(items) && items.length
        ? "Use ↑ ↓ and Enter, or click an item to fill it"
        : EMPTY[kind] || EMPTY.login;
}
// Which recovery a failure needs: unlock, reconnect, or reopen from the page.
function failure(message = "") {
    if (lockedError(message)) return "locked";
    if (/expired/i.test(message)) return "expired";
    if (/native|connect|host|not running|worker/i.test(message)) return "disconnected";
    return "other";
}
// Lowercase search keys, computed once per listing instead of per keystroke.
// `key` is the item's position in the listing: stable across searches.
function prepare(items = []) {
    return (Array.isArray(items) ? items : []).map((item, key) => ({
        item,
        key,
        name: itemLabel(item).toLowerCase(),
        username: String(item?.username || "").toLowerCase(),
    }));
}
// Filter by query, then rank: name prefix, name substring, username match.
// Three buckets filled in listing order keep the ranking stable without sorting.
// With `keepAll` (the server's results for this query, which also match by
// address) the entries no bucket holds follow in listing order.
function rankPrepared(entries = [], query = "", { keepAll = false } = {}) {
    const needle = query.trim().toLowerCase();
    if (!needle) return entries.slice();
    const prefix = [];
    const inName = [];
    const inUsername = [];
    for (const entry of entries) {
        const at = entry.name.indexOf(needle);
        if (at === 0) prefix.push(entry);
        else if (at > 0) inName.push(entry);
        else if (entry.username.includes(needle)) inUsername.push(entry);
    }
    const ranked = prefix.concat(inName, inUsername);
    if (!keepAll) return ranked;
    const placed = new Set(ranked);
    return ranked.concat(entries.filter(entry => !placed.has(entry)));
}
// A listing that holds only some of its matches says so.
function progress(shown, total) {
    return `Showing ${shown} of ${total}. Search to narrow the list, or load more.`;
}
function rank(items = [], query = "") {
    return rankPrepared(prepare(items), query).map(entry => entry.item);
}
// Virtual list geometry. offsets[i] is row i's top; offsets[count] is one
// gap past the last row's bottom, so the list is offsets[count] - gap + pad tall.
function layout(count, heightOf, gap, pad) {
    const offsets = new Float64Array(count + 1);
    offsets[0] = pad;
    for (let index = 0; index < count; index++) offsets[index + 1] = offsets[index] + heightOf(index) + gap;
    return offsets;
}
// The rows [start, end) that intersect the pixel band [from, to).
function windowRange(offsets, count, from, to) {
    const firstAtOrAfter = (value, low) => {
        let high = count;
        while (low < high) {
            const middle = (low + high) >> 1;
            if (offsets[middle] < value) low = middle + 1;
            else high = middle;
        }
        return low;
    };
    // A row starting before `from` still shows while its bottom is below it.
    const start = Math.max(0, firstAtOrAfter(from, 0) - 1);
    return { start, end: Math.max(start, firstAtOrAfter(to, start)) };
}
// Arrow-key movement that wraps; -1 means nothing is highlighted.
function move(index, count, key) {
    if (!count) return -1;
    if (key === "ArrowDown") return index < 0 ? 0 : (index + 1) % count;
    if (key === "ArrowUp") return index <= 0 ? count - 1 : index - 1;
    if (key === "Home") return 0;
    if (key === "End") return count - 1;
    return index;
}
module.exports = {
    failure, title, itemLabel, initial, status, progress, prepare, rankPrepared, rank, move, layout, windowRange };
