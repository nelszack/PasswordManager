"use strict";
// Page entry; scripts/build_extension.cjs bundles it into popup_runtime.js.
const PasswordManagerUiTransport = require("./ui_transport.js");
require("./ui_session.js");
const PasswordManagerPopupState = require("./popup_state.js");
const PasswordManagerGenerator = require("./password_generator.js");
const PasswordManagerCommandContract = require("./command_contract.js");
const PasswordManagerSharedRules = require("./shared_rules.js");
const PasswordManagerOutcome = require("./operation_outcome.js");
let pendingOperations = [];
let reviewedOperationId = null;
let lastStatus = null;
// What this popup shows comes in sets the worker keeps for it: the site
// listing, the site search's results (when the listing holds only previews)
// and the vault search's results. Every listing load, search and reset takes
// the next number from one counter; only the latest number of each kind
// counts, here and in the worker. Fill and Copy name the set a row came from
// by its number, and the popup tells the worker whenever it stops showing a
// set, so the worker lets the popup act on exactly what it shows.
let sequence = 0;
const nextNumber = () => ++sequence;
// The shown listing; `site.sequence` is its number.
let site = { items: [] };
let listingLatest = 0;
// Worker results for a site search: { sequence, listing, query, items, error }.
let siteMatches = null;
let siteSearchTimer = null;
let siteSearchLatest = 0;
let vaultLatest = 0;
let localCopyArmed = 0;
// The opening popupOpen request is in flight; it brings the site's logins.
let bootPending = true;
// Long site lists show this many rows at a time.
const SITE_PAGE = 50;
let siteLimit = SITE_PAGE;
// This popup document's own listing and search results in the worker: two
// open popups never replace each other's.
const popupInstance = crypto.randomUUID();
const sendMessage = message =>
    PasswordManagerUiTransport.send(
        message.action.startsWith("popup") ? { ...message, instance: popupInstance } : message
    );
const element = id => document.getElementById(id);
const State = PasswordManagerPopupState;

// The popup no longer shows a set of this kind ("listing", "site" or
// "vault"): the worker drops it and ignores anything sent for it before.
function reset(kind) {
    const number = nextNumber();
    sendMessage({ action: "popupReset", kind, sequence: number });
    return number;
}

// The worker no longer holds what the popup shows (it forgot this popup, the
// page changed, or the vault locked and unlocked): show nothing from it, then
// list and search again. The action that found out is not repeated by itself.
function refresh() {
    site = { ...site, items: [], loading: true };
    siteMatches = null;
    renderSite();
    loadSite();
    clearTimeout(pendingVaultSearch);
    element("vaultResults")?.replaceChildren();
    if (element("vaultQuery")) searchVault();
}
// `action`: a click found out, and the user repeats it; a search reruns by itself.
function outdated(action = true) {
    say(`This popup was out of date and has been refreshed.${action ? " Try again." : ""}`, true);
    refresh();
}

function say(text, error = false) {
    const output = element("output");
    output.innerText = text;
    output.className = error ? "error" : "";
}

function renderStatus(status) {
    const lockButton = element("lockBtn");
    const wasUnlocked = lastStatus && State.usable(lastStatus);
    lastStatus = status;

    if (Array.isArray(status.pendingOperations)) pendingOperations = status.pendingOperations;
    const operations = pendingOperations;
    const recovery = element("recovery");
    if (recovery) {
        recovery.hidden = operations.length === 0;
        const select = element("operation");
        const previous = select.value;
        select.replaceChildren(
            ...operations.map(record => {
                const option = document.createElement("option");
                option.value = record.operationId;
                option.textContent = State.operationLabel(record);
                return option;
            })
        );
        if (operations.some(record => record.operationId === previous)) select.value = previous;
        if (select.value !== previous) resetReview();
    }
    const presentation = State.presentation(status);
    element("statusDot").className = `dot ${presentation.tone}`;
    element("statusText").innerText = presentation.text;
    lockButton.disabled = !presentation.canLock;
    element("nativeHint").textContent = State.hint(status);
    element("nativeHint").hidden = !element("nativeHint").textContent;
    element("openDesktopBtn").textContent = State.desktopLabel(status);
    const unlocked = State.usable(status);
    // Once connected and unlocked, the site's logins are the main content.
    element("openDesktopBtn").className = unlocked ? "" : "primary";
    const setup = element("setupCard");
    // Setup is the next step only when the worker answered without a native host.
    if (setup) setup.hidden = State.stateOf(status) !== "missing";
    const section = element("siteSection");
    if (section) {
        section.hidden = !unlocked;
        if (unlocked && !wasUnlocked && !bootPending) refresh();
        if (!unlocked) {
            site = { items: [] };
            siteMatches = null;
            // Results still in flight belong to the session that just ended;
            // the worker forgot this popup's sets when it locked. Searches
            // still waiting to start would ask for sets nobody sees.
            listingLatest = siteSearchLatest = vaultLatest = nextNumber();
            clearTimeout(siteSearchTimer);
            clearTimeout(pendingVaultSearch);
            if (wasUnlocked && clearAddDraft()) say("The unsaved login was cleared because the vault locked.");
        }
    }
    const vaultSearch = element("vaultSearch");
    if (vaultSearch) {
        vaultSearch.hidden = !unlocked;
        if (!unlocked) {
            element("vaultResults").replaceChildren();
            element("vaultEmpty").hidden = true;
        }
    }
    // Unlocked, the site's logins come first; the desktop and lock buttons follow
    // them. The DOM moves too, so keyboard and screen-reader order match the screen.
    const actions = document.querySelector?.(".actions");
    const anchor = unlocked ? element("vaultSearch") : element("setupCard");
    if (actions && anchor?.parentNode?.insertBefore && anchor.nextSibling !== actions)
        anchor.parentNode.insertBefore(actions, anchor.nextSibling);
    const reconnect = element("reconnectBtn");
    if (reconnect) reconnect.hidden = !status.transportError;
}
// ui_session.js reconnects the worker lease by itself and announces it here;
// Reconnect stays available for a check on demand.
window.addEventListener?.("pm-worker-connected", () => refreshStatus());
element("reconnectBtn")?.addEventListener("click", async () => {
    say("Reconnecting…");
    await refreshStatus();
    if (lastStatus && !lastStatus.transportError) say("Reconnected.");
});

/** Hides the Add form and erases its values; returns whether it held anything. */
function clearAddDraft() {
    const form = element("addForm");
    if (!form) return false;
    const had =
        !form.hidden &&
        Boolean(element("addUsername").value || element("addOwnPassword")?.value || element("addName").value);
    element("addName").value = "";
    element("addUsername").value = "";
    element("addPassword").textContent = "";
    if (element("addOwnPassword")) element("addOwnPassword").value = "";
    form.hidden = true;
    element("addLoginBtn").setAttribute("aria-expanded", "false");
    return had;
}

async function refreshStatus() {
    const status = await sendMessage({ action: "getStatus" });
    if (!status) return;
    // A transport failure is not the same as a missing native host.
    if (status.success === false && !("native" in status)) {
        // A failed check is authoritative: actions stay off until a fresh status arrives.
        renderStatus({ ...(lastStatus || {}), transportError: status.error || true });
        return;
    }
    renderStatus(status);
}

// One message brings what the popup shows first: status and this tab's logins.
// It is sent as the script runs, before stored settings are read.
function applyBootstrap(response) {
    if (!response?.success || !response.status) {
        bootPending = false;
        return refreshStatus();
    }
    renderStatus(response.status);
    bootPending = false;
    if (!State.usable(response.status)) return;
    listingLatest = opening;
    showSite(
        response.site?.success
            ? { ...response.site, sequence: opening }
            : { items: [], error: response.site?.error || "Could not load logins" }
    );
}
const opening = nextNumber();
const bootstrap = sendMessage({ action: "popupOpen", sequence: opening }).then(applyBootstrap);

chrome.runtime.onMessage.addListener(message => {
    if (message.action === "statusChanged" && message.status) {
        renderStatus(message.status);
    }
});

// --- Logins for the active tab -------------------------------------------------

async function loadSite() {
    const number = (listingLatest = nextNumber());
    const response = await sendMessage({ action: "popupLogins", sequence: number });
    if (number !== listingLatest) return;
    if (response?.success) showSite({ ...response, sequence: number });
    else {
        listingLatest = reset("listing");
        showSite({ items: [], error: response?.error || "Could not load logins" });
    }
}

// Show a new listing. A search still in the box runs again against it: the
// previous listing's results no longer apply.
function showSite(next) {
    site = next;
    siteLimit = SITE_PAGE;
    // Searches sent or scheduled before this listing arrived asked the old
    // one; the worker dropped their results with it.
    siteSearchLatest = nextNumber();
    siteMatches = null;
    renderSite();
    scheduleSiteSearch(0);
}

function actionButton(label, accessibleName, onClick, primary = false) {
    const button = document.createElement("button");
    button.textContent = label;
    button.className = primary ? "primary" : "";
    button.setAttribute("aria-label", accessibleName);
    button.addEventListener("click", () => onClick(button));
    return button;
}

// `from` names the view the row is in: { view }.
async function copyValue(item, from, field, label, button) {
    const response = await sendMessage({ action: "popupCopy", id: item.id, field, ...from });
    if (response?.stale) outdated();
    else if (response?.success) {
        say(response.data || `${label} copied.`);
        if (button) flash(button);
    } else say(response?.error || `Could not copy the ${label.toLowerCase()}.`, true);
}

async function fillLogin(item, from) {
    say(`Filling ${item.name}…`);
    const response = await sendMessage({ action: "popupFill", id: item.id, ...from });
    if (response?.stale) outdated();
    else if (response?.success) {
        window.close?.();
        say(`Filled ${item.name}.`);
    } else say(response?.error || "Could not fill this page.", true);
}

/** Briefly confirms on the clicked button itself, so feedback is where you look. */
function flash(button, text = "Copied ✓") {
    const original = button.textContent;
    button.textContent = text;
    setTimeout(() => {
        button.textContent = original;
    }, 1500);
}

// A list row: the item's name, an optional detail line, and its buttons.
function itemRow(item, untitled, detail, buttons) {
    const row = document.createElement("li");
    const who = document.createElement("div");
    who.className = "who";
    const name = document.createElement("strong");
    name.textContent = item.name || untitled;
    name.title = item.name || "";
    who.append(name);
    if (detail != null) {
        const line = document.createElement("span");
        line.textContent = detail;
        line.title = detail;
        who.append(line);
    }
    const actions = document.createElement("div");
    actions.className = "buttons";
    // Absent actions are left out of the list as false.
    actions.append(...buttons.filter(Boolean));
    row.append(who, actions);
    return row;
}

function loginRow(item, from) {
    const copy = (field, label) => button => copyValue(item, from, field, label, button);
    return itemRow(item, "Untitled login", item.username || null, [
        actionButton("Fill", `Fill ${item.name} on this page`, () => fillLogin(item, from), true),
        item.username && actionButton("Copy username", `Copy username for ${item.name}`, copy("username", "Username")),
        actionButton("Copy password", `Copy password for ${item.name}`, copy("password", "Password")),
        item.hasTotp && actionButton("Copy code", `Copy one-time code for ${item.name}`, copy("totp", "One-time code")),
    ]);
}

// Tell the worker which site rows are rendered (after filtering, searching and
// the row limit): only those may be filled or copied. Each change of them is a
// new view; Fill and Copy name the view their row is in.
let siteView = { key: null, number: 0 };
function showView(from, rows) {
    const ids = rows.map(item => item.id);
    const key = JSON.stringify([from.set, from.of ?? null, ids]);
    if (key !== siteView.key) {
        siteView = { key, number: nextNumber() };
        sendMessage({ action: "popupView", sequence: siteView.number, ...from, ids });
    }
    return siteView.number;
}

function renderSite() {
    const list = element("siteList");
    const search = element("siteSearch");
    if (!list) return;
    const host = site.site ? State.hostOf(site.site) : null;
    element("siteTitle").textContent = host ? `Logins for ${host}` : "Logins for this site";
    element("addLoginBtn").hidden = !site.site;
    // Search helps once a site has several accounts.
    search.hidden = (site.items || []).length < 4;
    const query = search.hidden ? "" : (search.value || "").trim();
    // Previews cannot be searched here; the worker searches whole values.
    const remote = Boolean(query) && site.searchable === false;
    const matches =
        remote && siteMatches && siteMatches.listing === site.sequence && siteMatches.query === query ? siteMatches : null;
    const shown = remote ? matches?.items || [] : State.filterLogins(site.items || [], query);
    const rows = shown.slice(0, Math.min(siteLimit, State.SITE_ROWS));
    const from = remote ? { set: "site", of: matches?.sequence } : { set: "listing", of: site.sequence };
    const view = { view: showView(from, rows) };
    list.replaceChildren(...rows.map(item => loginRow(item, view)));
    const more = element("siteMore");
    if (more) {
        const remaining = Math.min(shown.length, State.SITE_ROWS) - rows.length;
        more.hidden = remaining === 0;
        more.textContent = `Show ${Math.min(remaining, SITE_PAGE)} more (${remaining} not shown)`;
    }
    const empty = element("siteEmpty");
    empty.textContent = site.loading
        ? "Loading…"
        : remote && !matches
        ? "Searching…"
        : matches?.error ||
          (site.items?.length && !shown.length
              ? "No logins match your search."
              : rows.length === State.SITE_ROWS && shown.length > rows.length
              ? `Showing the first ${State.SITE_ROWS} logins. Refine your search to see more.`
              : State.siteMessage(site));
    empty.hidden = !empty.textContent;
    // Duo detection runs by itself on Duo's pages and after a Duo-enrolled
    // sign-in; this asks for it on a site whose own page shows the Duo step.
    const duoCheck = element("duoCheck");
    if (duoCheck) duoCheck.hidden = !(site.items || []).some(item => item.hasDuo);
}
element("duoCheck")?.addEventListener("click", async () => {
    const response = await sendMessage({ action: "popupDuoCheck" });
    if (response?.success) say("Checking this page for Duo requests for two minutes. A pending request opens a review window.");
    else say(response?.error || "Could not check this page.", true);
});
element("siteSearch")?.addEventListener("input", () => {
    siteLimit = SITE_PAGE;
    // Rows shown are only ever the latest search's: an edit drops earlier
    // results and searches, here and in the worker (only a listing of
    // previews is searched there).
    if (site.searchable === false) siteSearchLatest = reset("site");
    siteMatches = null;
    renderSite();
    scheduleSiteSearch(200);
});

// Search in the worker when the shown listing holds previews and the box
// (if shown) has text; otherwise renderSite filters locally.
function scheduleSiteSearch(delay) {
    clearTimeout(siteSearchTimer);
    const search = element("siteSearch");
    if (site.searchable === false && search && !search.hidden && search.value.trim())
        siteSearchTimer = setTimeout(searchSite, delay);
}

// Ask the worker to search this site's logins. Only the answer for the
// current listing and text applies, a failure included.
async function searchSite() {
    const query = element("siteSearch").value.trim();
    const listing = site.sequence;
    const number = (siteSearchLatest = nextNumber());
    const response = await sendMessage({ action: "popupSiteSearch", query, sequence: number, listing });
    if (number !== siteSearchLatest || listing !== site.sequence || query !== element("siteSearch").value.trim()) return;
    if (response?.stale) return outdated(false);
    if (response?.success) siteMatches = { sequence: number, listing, query, items: response.items || [] };
    else {
        // Whatever the worker kept for it is not shown.
        siteSearchLatest = reset("site");
        siteMatches = { sequence: null, listing, query, items: [], error: response?.error || "Search failed" };
    }
    renderSite();
}
element("siteMore")?.addEventListener("click", () => {
    const first = Math.min(siteLimit, element("siteList").children.length);
    siteLimit += SITE_PAGE;
    renderSite();
    // Keyboard focus continues at the first newly shown login.
    element("siteList").children[first]?.querySelector?.("button")?.focus();
});

// Adding a login uses a generated password; typing an existing one belongs to the
// site's own form, where the save prompt captures it.
function showAddForm(open) {
    element("addForm").hidden = !open;
    element("addLoginBtn").setAttribute("aria-expanded", String(open));
    if (!open) {
        // Keyboard focus returns to the button that opened the form.
        element("addPassword").textContent = "";
        if (!element("addLoginBtn").hidden) element("addLoginBtn").focus();
        return;
    }
    element("addName").value = site.site ? State.hostOf(site.site) : "";
    element("addUsername").value = "";
    element("addPassword").textContent = PasswordManagerGenerator.generate(currentGenerator());
    if (element("addOwn")) {
        element("addOwn").checked = false;
        element("addOwnPassword").value = "";
        element("addOwnRow").hidden = true;
        element("addGeneratedRow").hidden = false;
    }
    element("addName").focus();
}
element("addOwn")?.addEventListener("change", event => {
    const own = event.target.checked;
    element("addOwnRow").hidden = !own;
    element("addGeneratedRow").hidden = own;
    if (own) element("addOwnPassword").focus();
});
element("addLoginBtn")?.addEventListener("click", () => showAddForm(element("addForm").hidden));
element("addCancel")?.addEventListener("click", () => showAddForm(false));
element("addRegenerate")?.addEventListener("click", () => {
    element("addPassword").textContent = PasswordManagerGenerator.generate(currentGenerator());
});
element("addForm")?.addEventListener("submit", async event => {
    event.preventDefault();
    const name = element("addName").value.trim();
    if (!name) {
        say("Enter a name for the login.", true);
        element("addName").focus();
        return;
    }
    const own = element("addOwn")?.checked === true;
    const password = own ? element("addOwnPassword").value : element("addPassword").textContent;
    if (!password) {
        say("Enter the password for this login.", true);
        element("addOwnPassword")?.focus();
        return;
    }
    element("addSave").disabled = true;
    const response = await sendMessage({
        action: "popupSave",
        listing: site.sequence,
        name,
        username: element("addUsername").value,
        password,
    });
    if (element("addOwnPassword")) element("addOwnPassword").value = "";
    if (response?.uncertain) {
        // The save may have completed: never offer to repeat it before review.
        say(
            "The save may have completed. Check its outcome under “A previous change needs review” before trying again.",
            true
        );
        showAddForm(false);
        element("addSave").disabled = false;
        await refreshStatus();
        return;
    }
    element("addSave").disabled = false;
    if (response?.stale) outdated();
    else if (response?.success) {
        say(
            own
                ? `Saved ${name}.`
                : `Saved ${name}. Use “Copy password” to paste it into the site's sign-up form.`
        );
        showAddForm(false);
        await loadSite();
    } else say(response?.error || "Could not save the login.", true);
});

// --- Search all items -----------------------------------------------------------

/** "Card number" → "card number"; "API key" and "Wi-Fi password" keep their capitals. */
function lowerFirst(text) {
    return /^[A-Z][a-z]+(\s|$)/.test(text) ? text[0].toLowerCase() + text.slice(1) : text;
}

function resultRow(item, sequence) {
    const profile = PasswordManagerCommandContract.itemProfiles[item.kind] || {
        title: "Login",
        owner: "Username",
        secret: "Password",
    };
    const detail = [
        item.kind && item.kind !== "login" ? profile.title : "",
        item.username,
        State.hostOf(item.site) === "this site" ? "" : State.hostOf(item.site),
    ]
        .filter(Boolean)
        .join(" · ");
    const copyResult = field => async button => {
        // Every value goes through the desktop app, which clears the clipboard later.
        const response = await sendMessage({ action: "popupCopyItem", id: item.id, field, sequence });
        if (response?.stale) outdated();
        else if (response?.success) {
            say(response.data || "Copied.");
            flash(button);
        } else say(response?.error || "Could not copy.", true);
    };
    const owner = lowerFirst(profile.owner === "Username or email" ? "Username" : profile.owner);
    const secret = lowerFirst(profile.secret);
    return itemRow(item, "Untitled item", detail, [
        item.username && actionButton(`Copy ${owner}`, `Copy ${owner} for ${item.name}`, copyResult("username")),
        actionButton(`Copy ${secret}`, `Copy ${secret} for ${item.name}`, copyResult("password")),
        item.hasTotp && actionButton("Copy code", `Copy one-time code for ${item.name}`, copyResult("totp")),
        actionButton("Open", `Open ${item.name} in the desktop app`, () => openInDesktop(item)),
    ]);
}

/** Viewing, editing, and deleting happen in the desktop app, opened at this item. */
async function openInDesktop(item) {
    say(`Opening ${item.name} in the desktop app…`);
    const response = await sendMessage({ action: "openDesktop", id: item.id });
    if (response?.success) say(response.data || `Opening ${item.name} in the desktop app.`);
    else say(response?.error || "Could not open the desktop app.", true);
}

let pendingVaultSearch = null;
async function searchVault() {
    const query = element("vaultQuery").value.trim();
    const results = element("vaultResults");
    const empty = element("vaultEmpty");
    if (query.length < 2) {
        results.replaceChildren();
        empty.textContent = query ? "Type at least 2 characters to search." : "";
        empty.hidden = !query;
        return;
    }
    const number = (vaultLatest = nextNumber());
    const response = await sendMessage({ action: "popupSearch", query, sequence: number });
    if (number !== vaultLatest) return;
    results.setAttribute("aria-busy", "false");
    if (response?.stale) return outdated(false);
    if (!response?.success) {
        // Whatever the worker kept for it is not shown.
        vaultLatest = reset("vault");
        results.replaceChildren();
        empty.textContent = response?.error || "Search failed.";
        empty.hidden = false;
        return;
    }
    results.replaceChildren(...response.items.map(item => resultRow(item, number)));
    empty.textContent = response.items.length
        ? response.total > response.items.length
            ? `Showing ${response.items.length} of ${response.total}. Type more to narrow the results, or open one in the desktop app to browse.`
            : `${response.items.length} ${response.items.length === 1 ? "item" : "items"} found.`
        : `No items match “${query}”.`;
    empty.hidden = !empty.textContent;
}
element("vaultQuery")?.addEventListener("input", () => {
    clearTimeout(pendingVaultSearch);
    // Old results are no longer shown or actionable once the query changes.
    vaultLatest = reset("vault");
    const results = element("vaultResults");
    results.replaceChildren();
    const query = element("vaultQuery").value.trim();
    const empty = element("vaultEmpty");
    empty.textContent = query.length >= 2 ? "Searching…" : "";
    empty.hidden = !empty.textContent;
    results.setAttribute("aria-busy", String(query.length >= 2));
    pendingVaultSearch = setTimeout(searchVault, 200);
});

// --- Generator ------------------------------------------------------------------
// One setting, pmGenerator, used on every site by the in-page ✨ button too;
// there are no per-site generator settings.
let generatorStored = {};
function currentGenerator() {
    return PasswordManagerGenerator.stored(generatorStored);
}
function generatorView() {
    const settings = currentGenerator();
    const passphrase = settings.mode === "passphrase";
    element("genLength").value = String(passphrase ? settings.words : settings.length);
    // The shared ranges every app uses (generator.rs, via generated shared rules).
    const bounds = PasswordManagerSharedRules.generator[passphrase ? "words" : "length"];
    element("genLength").min = String(bounds.min);
    element("genLength").max = String(bounds.max);
    element("genLength").setAttribute("aria-label", passphrase ? "Number of words" : "Password length");
    element("genLengthValue").textContent = passphrase ? `${settings.words} words` : `${settings.length}`;
    element("genSymbols").checked = settings.symbols;
    element("genSymbols").disabled = passphrase;
    element("genPassphrase").checked = passphrase;
    const extra = { genUppercase: "uppercase", genDigits: "digits", genAmbiguous: "excludeAmbiguous" };
    for (const [id, key] of Object.entries(extra)) {
        const box = element(id);
        if (!box) continue;
        box.checked = settings[key];
        box.disabled = passphrase;
    }
    const separator = element("genSeparator");
    if (separator) {
        separator.value = settings.separator;
        separator.disabled = !passphrase;
    }
    element("genValue").textContent = PasswordManagerGenerator.generate(settings);
}
function saveGenerator(changes) {
    const next = State.generatorSettings(generatorStored, changes);
    try {
        PasswordManagerGenerator.validate(next);
    } catch (error) {
        say(error.message, true);
        generatorView();
        return;
    }
    generatorStored = next;
    chrome.storage.local.set({ pmGenerator: generatorStored });
    generatorView();
}
element("genNew").addEventListener("click", generatorView);
element("genLength").addEventListener("input", event => {
    const value = Number(event.target.value);
    saveGenerator(element("genPassphrase").checked ? { words: value } : { length: value });
});
element("genSymbols").addEventListener("change", event => saveGenerator({ symbols: event.target.checked }));
element("genPassphrase").addEventListener("change", event => saveGenerator({ passphrase: event.target.checked }));
element("genUppercase")?.addEventListener("change", event => saveGenerator({ uppercase: event.target.checked }));
element("genDigits")?.addEventListener("change", event => saveGenerator({ digits: event.target.checked }));
element("genAmbiguous")?.addEventListener("change", event =>
    saveGenerator({ excludeAmbiguous: event.target.checked })
);
element("genSeparator")?.addEventListener("change", event => saveGenerator({ separator: event.target.value }));
element("genCopy").addEventListener("click", async () => {
    const value = element("genValue").textContent;
    if (!value) return;
    // The desktop service copies and clears the clipboard after the configured time.
    if (!State.canCopyLocally(lastStatus || {})) {
        const response = await sendMessage({ action: "popupCopyGenerated", value });
        if (response?.success) say(response.data || "Password copied. The clipboard clears automatically.");
        // A refusal (for example, copying turned off) is respected, not bypassed.
        else say(response?.error || "Could not copy the password.", true);
        return;
    }
    // Without the desktop service nothing can clear the clipboard: ask first.
    if (Date.now() > localCopyArmed) {
        localCopyArmed = Date.now() + 10_000;
        say(
            "The desktop app isn't connected, so the clipboard can't be cleared automatically. Select Copy password again to copy anyway.",
            true
        );
        return;
    }
    localCopyArmed = 0;
    try {
        await navigator.clipboard.writeText(value);
        say("Password copied. Clear your clipboard after pasting.");
    } catch (_) {
        say("Could not copy. Select the password and copy it manually.", true);
    }
});

// --- Setup ----------------------------------------------------------------------

async function copyText(text, done) {
    try {
        await navigator.clipboard.writeText(text);
        say(done);
    } catch (_) {
        say("Could not copy. Select the text and copy it manually.", true);
    }
}
function initSetup() {
    const command = element("setupCommand");
    if (!command) return;
    command.textContent = State.setupCommand(navigator.userAgent || "");
    element("extensionId").textContent = chrome.runtime.id || "";
    element("copySetupCommand").addEventListener("click", () =>
        copyText(command.textContent, "Command copied. Run it in a terminal.")
    );
    element("copyExtensionId").addEventListener("click", () =>
        copyText(element("extensionId").textContent, "Extension ID copied.")
    );
    element("retryBtn").addEventListener("click", async () => {
        say("Checking the connection…");
        await refreshStatus();
        const connected = State.connected(lastStatus || {});
        say(connected ? "Connected." : "Still not connected. Reload the extension after setup.", !connected);
    });
}

// Sites where the user chose "Never for this site" in the save prompt.
function renderNeverSave(sites) {
    element("neverSave").hidden = sites.length === 0;
    element("neverCount").textContent = String(sites.length);
    element("neverList").replaceChildren(
        ...sites.map(site => {
            const item = document.createElement("li");
            const label = document.createElement("span");
            label.textContent = site;
            const allow = document.createElement("button");
            allow.textContent = "Allow";
            allow.setAttribute("aria-label", `Offer to save logins on ${site} again`);
            allow.addEventListener("click", () => {
                const remaining = sites.filter(value => value !== site);
                chrome.storage.local.set({ pmNeverSave: remaining });
                renderNeverSave(remaining);
            });
            item.append(label, allow);
            return item;
        })
    );
}

document.addEventListener("DOMContentLoaded", () => {
    initSetup();
    chrome.commands?.getAll?.(commands => {
        const footer = element("shortcuts");
        if (footer) footer.textContent = State.shortcutText(commands || []);
    });
    chrome.storage.local.get(["pmStatus", "pmGenerator", "pmNeverSave"], result => {
        generatorStored = result.pmGenerator && typeof result.pmGenerator === "object" ? result.pmGenerator : {};
        generatorView();
        renderNeverSave(State.neverSaveSites(result.pmNeverSave));
        // The stored status shows only until the opening request answers.
        if (result.pmStatus && !lastStatus) renderStatus(result.pmStatus);
    });
});

element("lockBtn").addEventListener("click", async () => {
    const response = await sendMessage({ action: "lockVault" });
    if (response?.success) say(response.data);
    else say(response?.error || "Could not reach the desktop app", true);
    await refreshStatus();
});

function resetReview() {
    reviewedOperationId = null;
    element("unknownReview").hidden = true;
    element("inspected").checked = false;
    element("acknowledgeOperation").disabled = true;
}
element("operation").addEventListener("change", resetReview);
element("inspected").addEventListener("change", event => {
    element("acknowledgeOperation").disabled = !event.target.checked;
});
element("reviewOperation").addEventListener("click", async () => {
    resetReview();
    const operationId = element("operation").value;
    const result = await sendMessage({ action: "reconcileOperation", operationId });
    say(
        result?.success
            ? PasswordManagerOutcome.describe(result.data.state, { acknowledge: "below" })
            : result?.error || "Outcome unavailable",
        !result?.success
    );
    if (operationId !== element("operation").value) return;
    reviewedOperationId =
        result?.success && PasswordManagerOutcome.awaitsAcknowledgement(result.data.state) ? operationId : null;
    element("unknownReview").hidden = reviewedOperationId === null;
    await refreshStatus();
});
element("acknowledgeOperation").addEventListener("click", async () => {
    if (!element("inspected").checked || reviewedOperationId !== element("operation").value) return;
    const operationId = element("operation").value;
    const result = await sendMessage({ action: "acknowledgeUnknownOperation", operationId, inspected: true });
    say(result?.success ? "Reviewed outcome acknowledged" : result?.error || "Acknowledgement failed", !result?.success);
    resetReview();
    await refreshStatus();
});

element("openDesktopBtn").addEventListener("click", async () => {
    const button = element("openDesktopBtn");
    button.disabled = true;
    say("Opening desktop app…");
    const response = await sendMessage({ action: "openDesktop" });
    if (response?.success) say("Desktop app launch requested.");
    else say(response?.error || "Could not open the desktop app", true);
    button.disabled = false;
});

// Entry points the unit tests drive directly.
module.exports = { refreshStatus, searchVault, bootstrap };
