"use strict";
// Page entry; scripts/build_extension.cjs bundles it into picker_runtime.js.
const PasswordManagerPickerState = require("./picker_state.js");
const page = require("./decision_page.js").create({ fallback: "Picker unavailable", missing: "Missing picker token" });
const items = document.getElementById("items");
const status = document.getElementById("status");
const title = document.getElementById("title");
const confirmation = document.getElementById("confirmCrossOrigin");
let crossOrigin = false;
let pickerKind = "login";
let savedItems = [];
// What the worker's listing holds: every match of `query`, or with
// `complete` false only the first pages of `total`.
let listing = { total: 0, complete: true, query: "" };
// Search keys for savedItems, prepared once per listing.
let prepared = [];
// The ranked matches for the current search, as prepared entries.
let visibleItems = [];
let activeIndex = -1;
// Selections are ignored briefly after items appear, so a double-click or held
// key that opened this window cannot also choose an account in it.
const INPUT_GUARD_MS = 500;
let readyAt = Infinity;
const search = document.getElementById("search");
const recovery = document.getElementById("recovery");
const more = document.getElementById("more");
// A listing the worker holds completely is searched here; otherwise each
// search, after a pause in typing, asks the worker to search every match.
const SEARCH_DELAY_MS = 150;
let searchTimer = null;
let searchTicket = 0;

// Long listings render only the rows near the visible part of the list (plus
// the highlighted one), positioned over a list as tall as all of them. Rows are
// keyed by their listing position and reused across searches and scrolling.
const ROW_GAP = 6;
const LIST_PADDING = 2;
// The list's CSS max-height, used when layout is unavailable.
const FALLBACK_VIEWPORT = 280;
const FALLBACK_HEIGHTS = { plain: 40, detailed: 56 };
const rows = new Map();
const rowEntries = new WeakMap();
const rowIndexes = new Map();
let rowHeights = null;
let offsets = new Float64Array(1);

async function complete(id) {
    if (Date.now() < readyAt) return;
    if (crossOrigin && !confirmation.checked) {
        status.textContent = "Confirm the embedded site's origin before filling";
        return;
    }
    await page.request({
        action: "completeSecurePicker",
        id,
        confirmCrossOrigin: crossOrigin && confirmation.checked,
    });
    window.close();
}

async function load(retry = false) {
    const response = await page.request({ action: "getSecurePickerData", ...(retry ? { retry: true } : {}) });
    // The picker exists but its items could not be loaded (for example, locked).
    if (response.error) throw new Error(response.error);
    title.textContent = PasswordManagerPickerState.title(response.kind);
    document.getElementById("destination").textContent = `Fill on: ${response.origin}`;
    crossOrigin = response.crossOrigin === true;
    document.getElementById("crossOriginWarning").hidden = !crossOrigin;
    document.getElementById("crossOriginText").textContent =
        `Allow filling ${response.origin}, embedded in ${response.topOrigin}`;
    apply(response);
    // Zero matches is a normal state; the unlock card is only for errors (shown by showError).
    recovery.hidden = true;
    search.hidden = listing.total < 2;
    readyAt = Date.now() + INPUT_GUARD_MS;
    pickerKind = response.kind;
    renderItems();
    setTimeout(() => {
        for (const button of rows.values()) button.disabled = false;
    }, INPUT_GUARD_MS);
    // Focus search only; never pre-focus an account, so no single key fills one.
    if (!search.hidden) search.focus();
}

function apply(response) {
    savedItems = response.items;
    listing = {
        total: Number.isSafeInteger(response.total) ? response.total : savedItems.length,
        complete: response.complete !== false,
        // Some name or username is only a preview: a search here can miss.
        searchable: response.searchable !== false,
        query: response.query || "",
    };
    prepared = PasswordManagerPickerState.prepare(savedItems);
    clearRows();
}

// Whether this page can search: every item is here, whole.
function searchesHere() {
    return listing.complete && listing.searchable && !listing.query;
}

// Ask the worker for this search's first page, or with `next` the next page
// of the listing shown. Only the latest answer for the current search applies,
// a failure included: a stale search must not clear a newer one's results.
async function searchWorker(next = false) {
    clearTimeout(searchTimer);
    const query = search.value.trim();
    const ticket = ++searchTicket;
    const current = () => ticket === searchTicket && query === search.value.trim();
    let response;
    try {
        response = await page.request({ action: "searchSecurePicker", query, ...(next ? { more: true } : {}) });
    } catch (error) {
        if (current()) throw error;
        return;
    }
    if (!current()) return;
    if (response.error) throw new Error(response.error);
    if (response.query !== query) return;
    apply(response);
    renderItems(next);
}

function searchChanged() {
    renderItems();
    if (searchesHere()) return;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => searchWorker().catch(showError), SEARCH_DELAY_MS);
}

function detailed(item) {
    return Boolean(item.username && item.username !== item.name);
}

function createRow(entry) {
    const { item, key } = entry;
    const button = document.createElement("button");
    button.type = "button";
    button.id = `pm-option-${key}`;
    button.setAttribute("role", "option");
    const avatar = document.createElement("span");
    avatar.className = "avatar";
    avatar.setAttribute("aria-hidden", "true");
    avatar.textContent = PasswordManagerPickerState.initial(item);
    const text = document.createElement("span");
    text.className = "text";
    const name = document.createElement("span");
    name.textContent = PasswordManagerPickerState.itemLabel(item);
    text.appendChild(name);
    if (detailed(item)) {
        const username = document.createElement("small");
        username.textContent = item.username;
        text.appendChild(username);
    }
    button.appendChild(avatar);
    button.appendChild(text);
    button.disabled = Date.now() < readyAt;
    rowEntries.set(button, entry);
    return button;
}

function clearRows() {
    rows.clear();
    rowIndexes.clear();
    items.replaceChildren();
}

function mark(button, selected) {
    button.className = selected ? "active" : "";
    button.setAttribute("aria-selected", String(selected));
    if (selected) button.setAttribute("aria-current", "true");
    else button.removeAttribute?.("aria-current");
}

// Both row shapes are measured once (again after a zoom), so offsets match CSS.
function measure() {
    const probe = (item, fallback) => {
        const button = createRow({ item, key: "probe" });
        items.appendChild(button);
        const height = button.offsetHeight;
        button.remove?.();
        return height > 0 ? height : fallback;
    };
    rowHeights = {
        plain: probe({ name: "M" }, FALLBACK_HEIGHTS.plain),
        detailed: probe({ name: "M", username: "m" }, FALLBACK_HEIGHTS.detailed),
    };
}

function relayout() {
    if (!rowHeights) measure();
    offsets = PasswordManagerPickerState.layout(
        visibleItems.length,
        index => (detailed(visibleItems[index].item) ? rowHeights.detailed : rowHeights.plain),
        ROW_GAP,
        LIST_PADDING
    );
    // The sizer fills the content box; the list's own padding surrounds it.
    const height = visibleItems.length ? offsets[visibleItems.length] - ROW_GAP - LIST_PADDING : 0;
    items.style.setProperty?.("--pm-list-height", `${height}px`);
}

// Render the rows within a viewport above and below the visible part, plus the
// highlighted row so aria-activedescendant and focus always have a target.
// Rows that stay keep their element (and focus); rows are in display order.
function renderWindow() {
    const viewport = items.clientHeight || FALLBACK_VIEWPORT;
    const top = items.scrollTop || 0;
    const { start, end } = PasswordManagerPickerState.windowRange(
        offsets,
        visibleItems.length,
        top - viewport,
        top + 2 * viewport
    );
    const wanted = [];
    if (activeIndex >= 0 && activeIndex < start) wanted.push(activeIndex);
    for (let index = start; index < end; index++) wanted.push(index);
    if (activeIndex >= end && activeIndex < visibleItems.length) wanted.push(activeIndex);
    const keys = new Set(wanted.map(index => visibleItems[index].key));
    for (const [key, button] of rows) {
        if (keys.has(key)) continue;
        button.remove();
        rows.delete(key);
        rowIndexes.delete(button);
    }
    const focused = document.activeElement;
    let cursor = items.firstChild ?? null;
    for (const index of wanted) {
        const entry = visibleItems[index];
        let button = rows.get(entry.key);
        if (!button) {
            button = createRow(entry);
            rows.set(entry.key, button);
        }
        if (button === cursor) cursor = cursor.nextSibling ?? null;
        else items.insertBefore(button, cursor);
        if (rowIndexes.get(button) !== index) {
            rowIndexes.set(button, index);
            button.style.top = `${offsets[index]}px`;
            button.setAttribute("aria-posinset", String(index + 1));
            mark(button, index === activeIndex);
        }
        button.setAttribute("aria-setsize", String(visibleItems.length));
    }
    // Reordering after a search can move the focused row; keep its focus.
    if (focused && rowIndexes.has(focused) && document.activeElement !== focused) focused.focus?.();
}

// With `keepPosition` (more of the same listing) the scroll position and
// highlight stay; otherwise the best match is highlighted at the top.
function renderItems(keepPosition = false) {
    const query = search.value.trim();
    // The worker's results for this search all match, by address too.
    const answered = query === listing.query;
    visibleItems = PasswordManagerPickerState.rankPrepared(prepared, query, {
        keepAll: answered && !searchesHere(),
    });
    // Typing highlights the best match so Enter fills it.
    if (!keepPosition) activeIndex = query && visibleItems.length ? 0 : -1;
    else if (activeIndex >= visibleItems.length) activeIndex = visibleItems.length - 1;
    const waiting = !answered && !searchesHere();
    status.textContent =
        waiting
            ? "Searching…"
            : query && !visibleItems.length
              ? "No accounts match this search. Clear the search to show all accounts."
              : !listing.complete
                ? PasswordManagerPickerState.progress(savedItems.length, listing.total)
                : PasswordManagerPickerState.status(savedItems, pickerKind);
    more.hidden = listing.complete || waiting;
    relayout();
    if (!keepPosition) items.scrollTop = 0;
    renderWindow();
    for (const [button, index] of rowIndexes) mark(button, index === activeIndex);
    describeActive();
}

function rowAt(index) {
    return index >= 0 ? rows.get(visibleItems[index]?.key) : undefined;
}

// Screen readers announce the highlighted account while focus stays in search.
function describeActive() {
    const active = rowAt(activeIndex);
    if (active?.id) search.setAttribute("aria-activedescendant", active.id);
    else search.removeAttribute?.("aria-activedescendant");
}

// Scroll the list just enough to show a row, as scrollIntoView({block: "nearest"}).
function reveal(index) {
    const viewport = items.clientHeight;
    if (!viewport || index < 0) return;
    const top = offsets[index] - LIST_PADDING;
    const bottom = offsets[index + 1] - ROW_GAP + LIST_PADDING;
    if (top < items.scrollTop) items.scrollTop = top;
    else if (bottom > items.scrollTop + viewport) items.scrollTop = bottom - viewport;
}

// Only the previously and newly highlighted rows change.
function highlight(index) {
    const previous = rowAt(activeIndex);
    activeIndex = index;
    reveal(index);
    renderWindow();
    if (previous) mark(previous, previous === rowAt(index));
    const active = rowAt(index);
    if (active) mark(active, true);
    describeActive();
}

function rowOf(target) {
    for (let node = target; node && node !== items; node = node.parentNode) if (rowEntries.has(node)) return node;
    return null;
}

function showError(error) {
    savedItems = [];
    prepared = [];
    visibleItems = [];
    more.hidden = true;
    activeIndex = -1;
    clearRows();
    relayout();
    const message = error?.message || "Picker unavailable";
    const kind = PasswordManagerPickerState.failure(message);
    // Offer only the recovery that can help with this failure.
    recovery.hidden = kind === "expired";
    const openDesktop = document.getElementById("openDesktop");
    if (openDesktop) openDesktop.hidden = kind !== "locked" && kind !== "disconnected";
    status.textContent =
        kind === "expired" ? `${message}. Close this window and choose the field's key button again.` : message;
}

// Closing is the answer even when the worker no longer knows this picker.
async function cancel() {
    await page.request({ action: "completeSecurePicker", cancel: true }).catch(() => {});
    window.close();
}

document.getElementById("cancel").addEventListener("click", event => {
    if (event.isTrusted) cancel();
});

document.addEventListener("keydown", event => {
    if (!event.isTrusted) return;
    if (event.key === "Escape") {
        event.preventDefault();
        cancel();
        return;
    }
    if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key) && visibleItems.length) {
        if (event.target === search && ["Home", "End"].includes(event.key)) return;
        event.preventDefault();
        highlight(PasswordManagerPickerState.move(activeIndex, visibleItems.length, event.key));
        // From the list, focus follows the highlight; from search, typing stays possible.
        if (event.target !== search) rowAt(activeIndex)?.focus();
        return;
    }
    // Enter fills only an item the user highlighted by typing or with arrow keys.
    if (event.key === "Enter" && event.target === search && !event.repeat && visibleItems[activeIndex]) {
        event.preventDefault();
        complete(visibleItems[activeIndex].item.id).catch(showError);
    }
});

search.addEventListener("input", searchChanged);
more.addEventListener("click", event => {
    if (event.isTrusted) searchWorker(true).catch(showError);
});
// One listener each for every row, present or future.
items.addEventListener("click", event => {
    const row = rowOf(event.target);
    if (row && event.isTrusted) complete(rowEntries.get(row).item.id).catch(showError);
});
items.addEventListener("focusin", event => {
    const row = rowOf(event.target);
    if (row && rowIndexes.has(row) && rowIndexes.get(row) !== activeIndex) highlight(rowIndexes.get(row));
});
items.addEventListener("scroll", () => renderWindow());
// Zoom changes row heights; measure them again.
window.addEventListener?.("resize", () => {
    rowHeights = null;
    relayout();
    // Every rendered row takes its new offset.
    for (const button of rowIndexes.keys()) rowIndexes.set(button, -1);
    renderWindow();
});
page.openDesktopButton(document.getElementById("openDesktop"), {
    onOpened: () => {
        status.textContent = "Unlock your vault in the desktop app; this window will continue.";
    },
});
// Continue automatically once the vault is unlocked elsewhere.
page.followStatus({
    onUnlocked: () => {
        if (!recovery.hidden) load(true).catch(showError);
    },
});
document.getElementById("retry").addEventListener("click", event => {
    if (event.isTrusted) load(true).catch(showError);
});
load().catch(showError);
