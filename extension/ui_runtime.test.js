const test = require("node:test");
const assert = require("node:assert/strict");
const { loadModule } = require("./test_harness.cjs");

class FakeElement {
    constructor(id = "") {
        this.id = id;
        this.style = { setProperty(name, value) { this[name] = value; } };
        this.children = [];
        this.parentNode = null;
        this.attributes = new Map();
        this.textContent = "";
        this.innerText = "";
        this.value = "";
        this.hidden = false;
        this.disabled = false;
        this.listeners = new Map();
    }
    addEventListener(type, listener) { this.listeners.set(type, listener); }
    // Events bubble to ancestors, as delegated listeners expect.
    dispatch(type, event = {}) {
        const dispatched = { preventDefault() {}, target: this, ...event };
        let result;
        for (let node = this; node; node = node.parentNode) {
            const value = node.listeners.get(type)?.(dispatched);
            if (node === this) result = value;
        }
        return result;
    }
    adopt(child) { child.remove?.(); child.parentNode = this; return child; }
    appendChild(child) { this.children.push(this.adopt(child)); return child; }
    append(...children) { for (const child of children) this.appendChild(child); }
    insertBefore(child, before) {
        if (!before) return this.appendChild(child);
        this.adopt(child);
        this.children.splice(this.children.indexOf(before), 0, child);
        return child;
    }
    remove() {
        if (!this.parentNode) return;
        this.parentNode.children = this.parentNode.children.filter(child => child !== this);
        this.parentNode = null;
    }
    get firstChild() { return this.children[0] ?? null; }
    get nextSibling() {
        const siblings = this.parentNode?.children || [];
        return siblings[siblings.indexOf(this) + 1] ?? null;
    }
    replaceChildren(...children) {
        for (const child of this.children) child.parentNode = null;
        this.children = [];
        this.append(...children);
    }
    setAttribute(name, value) { this.attributes.set(name, String(value)); }
    getAttribute(name) { return this.attributes.get(name) ?? null; }
    removeAttribute(name) { this.attributes.delete(name); }
    querySelector(selector) {
        for (const child of this.children) {
            if (child.tagName === selector.toUpperCase()) return child;
            const found = child.querySelector?.(selector);
            if (found) return found;
        }
        return null;
    }
    focus() { this.focused = true; }
    reportValidity() { return true; }
}

function environment(ids, responses, search = "") {
    const elements = Object.fromEntries(ids.map(id => [id, new FakeElement(id)]));
    const documentListeners = new Map();
    const messages = [];
    const stored = { pmStatus: responses.pmStatus, ...responses.storage };
    const clock = { now: 1_000_000 };
    const document = {
        getElementById(id) { return elements[id]; },
        createElement(tag = "") {
            const element = new FakeElement();
            element.tagName = String(tag).toUpperCase();
            return element;
        },
        addEventListener(type, listener) { documentListeners.set(type, listener); }
    };
    let runtimeListener;
    const windowListeners = new Map();
    const context = {
        document,
        location: { search },
        URL,
        URLSearchParams,
        Error,
        Promise,
        setTimeout,
        clearTimeout,
        console,
        window: {
            close() { context.closed = true; },
            addEventListener(type, listener) { windowListeners.set(type, listener); },
        },
        chrome: {
            runtime: {
                onMessage: { addListener(listener) { runtimeListener = listener; } },
                sendMessage(message, callback) {
                    messages.push(message);
                    // A response may depend on the message.
                    const response = responses[message.action];
                    const value = typeof response === "function" ? response(message) : response;
                    // A promise answers later, in the order the test settles them.
                    if (typeof value?.then === "function") value.then(callback);
                    else callback(value);
                }
            },
            storage: {
                local: {
                    get(_key, callback) { callback({ ...stored }); },
                    set(values) { Object.assign(stored, values); }
                }
            }
        },
        crypto: globalThis.crypto,
        Date: { now: () => clock.now },
        navigator: { clipboard: { async writeText(value) {
            if (responses.clipboardFails) throw new Error("denied");
            context.copied = value;
        } } }
    };
    return {
        context, elements, messages, stored, documentListeners, windowListeners, runtimeListener: () => runtimeListener,
        advance(ms = 1000) { clock.now += ms; }
    };
}

// The worker lease is exercised by its own tests; pages here run without it.
function execute(name, context) {
    return loadModule(name, context, { "./ui_session.js": {} });
}

const settle = () => new Promise(resolve => setImmediate(resolve));

// `timers`, when given, replaces the page's setTimeout and clearTimeout.
async function popupEnvironment(responses, timers = null) {
    const env = environment([
        "statusDot", "statusText", "lockBtn", "openDesktopBtn", "output", "nativeHint", "recovery", "operation",
        "reviewOperation", "unknownReview", "inspected", "acknowledgeOperation", "genValue", "genNew", "genCopy",
        "genLength", "genLengthValue", "genSymbols", "genPassphrase", "neverSave", "neverCount",
        "neverList", "setupCard", "setupCommand", "copySetupCommand", "extensionId", "copyExtensionId",
        "retryBtn", "siteSection", "siteTitle", "siteSearch", "siteList", "siteEmpty", "addLoginBtn",
        "addForm", "addName", "addUsername", "addPassword", "addRegenerate", "addSave", "addCancel",
        "genUppercase", "genDigits", "genAmbiguous", "genSeparator", "shortcuts",
        "vaultSearch", "vaultQuery", "vaultResults", "vaultEmpty", "reconnectBtn",
        "addOwn", "addOwnPassword", "addOwnRow", "addGeneratedRow", "siteMore", "duoCheck"
    ], responses);
    if (timers) Object.assign(env.context, timers);
    env.page = execute("popup.js", env.context);
    env.documentListeners.get("DOMContentLoaded")();
    await settle();
    return env;
}

test("popup runtime renders cached/live status and performs an explicit lock", async () => {
    const env = await popupEnvironment({
        pmStatus: { native: true, running: true, locked: true },
        getStatus: { native: true, running: true, locked: false },
        lockVault: { success: true, data: "Vault locked." }
    });
    assert.equal(env.elements.statusText.innerText, "Unlocked");
    assert.equal(env.elements.statusDot.className, "dot success");
    assert.equal(env.elements.lockBtn.disabled, false);
    await env.elements.lockBtn.dispatch("click");
    assert.equal(env.elements.output.innerText, "Vault locked.");
    env.runtimeListener()({ action: "statusChanged", status: { native: true } });
    assert.equal(env.elements.statusText.innerText, "Service stopped");
    assert.match(env.elements.nativeHint.textContent, /desktop app/);
    assert.equal(env.elements.siteSection.hidden, true);
    env.runtimeListener()({ action: "statusChanged", status: { native: false } });
    assert.match(env.elements.nativeHint.textContent, /Connect this browser/);
    assert.equal(env.elements.setupCard.hidden, false);
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: true } });
    assert.match(env.elements.nativeHint.textContent, /Unlock/);
    assert.equal(env.elements.setupCard.hidden, true);
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: false } });
    assert.equal(env.elements.nativeHint.hidden, true);
    assert.equal(env.elements.siteSection.hidden, false);
});

// Picker data defaults to a same-origin login; tests override only what differs.
async function pickerEnvironment(items, data = {}, search = "?token=picker-token") {
    const env = environment([
        "items", "status", "title", "cancel", "destination", "crossOriginWarning", "confirmCrossOrigin",
        "crossOriginText", "search", "recovery", "retry", "openDesktop", "more"
    ], {
        getSecurePickerData: { success: true, kind: "login", origin: "https://example.com",
            topOrigin: "https://example.com", items, ...data },
        completeSecurePicker: { success: true },
        ...(data.searchSecurePicker ? { searchSecurePicker: data.searchSecurePicker } : {})
    }, search);
    execute("picker.js", env.context);
    await settle();
    return env;
}

test("picker runtime discloses destinations and requires trusted, confirmed selections", async () => {
    for (const crossOrigin of [false, true]) {
        const item = crossOrigin ? { id: 2, name: "Visa" } : { id: 7, name: "Personal", username: "alice" };
        const origin = crossOrigin ? "https://embedded.example" : "https://example.com";
        const env = await pickerEnvironment([item], crossOrigin ? {
            kind: "payment-card", origin, topOrigin: "https://shop.example", crossOrigin
        } : {}, crossOrigin ? "?token=card-token" : "?token=picker-token");
        assert.equal(env.elements.title.textContent, crossOrigin ? "Choose a payment card" : "Choose a login");
        assert.equal(env.elements.destination.textContent, `Fill on: ${origin}`);
        assert.equal(env.elements.crossOriginWarning.hidden, !crossOrigin);
        assert.equal(env.elements.items.children.length, 1);
        assert.equal(env.elements.search.hidden, true, "a single item needs no search");
        assert.notEqual(env.elements.items.children[0].focused, true, "no account is pre-focused");
        assert.equal(env.elements.items.children[0].disabled, true, "items start disabled");
        await new Promise(resolve => setTimeout(resolve, 550));
        assert.equal(env.elements.items.children[0].disabled, false, "items enable after the guard");
        env.elements.items.children[0].dispatch("click", { isTrusted: true });
        await settle();
        assert.equal(env.messages.length, 1, "a click right after opening is ignored");
        env.advance();
        env.elements.items.children[0].dispatch("click", { isTrusted: false });
        assert.equal(env.messages.length, 1, "synthetic selection is ignored");
        if (crossOrigin) {
            assert.match(env.elements.crossOriginText.textContent, /https:\/\/shop.example/);
            env.elements.items.children[0].dispatch("click", { isTrusted: true });
            await settle();
            assert.equal(env.messages.length, 1, "unconfirmed selection is ignored");
            assert.match(env.elements.status.textContent, /Confirm/);
            env.elements.confirmCrossOrigin.checked = true;
        }
        env.elements.items.children[0].dispatch("click", { isTrusted: true });
        await settle();
        assert.equal(env.messages.at(-1).id, item.id);
        if (crossOrigin) assert.equal(env.messages.at(-1).confirmCrossOrigin, true);
        assert.equal(env.context.closed, true);
    }
});

// Each view gets a fresh document, worker transport, and response map. Recovery
// scenarios replace only their response; metadata setup stays identical.
async function credentialPromptEnvironment(responses = {}) {
    Object.assign(responses, {
        getCredentialPromptData: { success: true, data: {
            site: "https://example.com", message: "Save this login?", suggestedName: "Example",
            username: "alice", askForUsername: false, hasAccounts: true, updateTarget: { name: "Personal" }
        } },
        completeCredentialPrompt: { success: true },
        ...responses
    });
    const env = environment([
        "credentials", "site", "status", "name", "username", "usernameLabel", "updateNote", "reviewOutcome", "add", "update", "cancel", "never",
        "passwordMask", "password", "revealPassword", "chooseOther", "chooser", "targetSearch", "targetResults"
    ], responses, "?token=prompt-token");
    env.elements.password.hidden = true; // as in credential_prompt.html
    env.elements.chooser.hidden = true;
    execute("credential_prompt.js", env.context);
    await settle();
    return env;
}

test("credential prompt runtime renders metadata and submits only trusted actions", async () => {
    const env = await credentialPromptEnvironment();
    assert.equal(env.elements.credentials.hidden, false);
    assert.equal(env.elements.update.textContent, "Update “Personal”");
    assert.equal(env.elements.updateNote.hidden, true);
    env.elements.update.dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(env.context.closed, true);
    assert.equal(env.messages.at(-1).selection.action, "update");
});

test("credential prompt reveals and corrects the captured password, and Escape means not now", async () => {
    const env = await credentialPromptEnvironment({
        revealCredentialPassword: { success: true, password: "captured-secret" },
    });
    env.messages.length = 0;
    await env.elements.revealPassword.dispatch("click", { isTrusted: false });
    assert.equal(env.messages.length, 0, "untrusted clicks reveal nothing");
    await env.elements.revealPassword.dispatch("click", { isTrusted: true });
    assert.equal(env.elements.password.value, "captured-secret");
    assert.equal(env.elements.password.hidden, false);
    assert.equal(env.elements.revealPassword.textContent, "Hide");
    await env.elements.revealPassword.dispatch("click", { isTrusted: true });
    assert.equal(env.elements.password.hidden, true);
    env.elements.update.dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(env.messages.at(-1).selection.password, undefined, "an unedited password is not resent");

    const edited = await credentialPromptEnvironment({
        revealCredentialPassword: { success: true, password: "captured-secret" },
    });
    await edited.elements.revealPassword.dispatch("click", { isTrusted: true });
    edited.elements.password.value = "corrected-secret";
    edited.elements.password.dispatch("input");
    assert.match(edited.elements.passwordMask.textContent, /16 characters/);
    edited.elements.add.dispatch("click", { isTrusted: true });
    edited.elements.credentials.dispatch("submit", { isTrusted: true });
    await settle();
    assert.equal(edited.messages.at(-1).selection.password, "corrected-secret");

    const escaping = await credentialPromptEnvironment();
    escaping.documentListeners.get("keydown")({ key: "Escape", isTrusted: true, repeat: false });
    await settle();
    assert.equal(escaping.messages.at(-1).selection.action, "cancel");

    const expired = await credentialPromptEnvironment({ revealCredentialPassword: { success: false } });
    await expired.elements.revealPassword.dispatch("click", { isTrusted: true });
    assert.match(expired.elements.status.textContent, /unavailable/);
});

test("credential prompt explains that updating another account keeps its username", async () => {
    const env = await credentialPromptEnvironment({
        getCredentialPromptData: { success: true, data: {
            site: "https://example.com", message: "No saved account has this username.", suggestedName: "Alice",
            username: "bob", askForUsername: false, hasAccounts: true,
            updateTarget: { name: "Alice", username: "alice" },
            updateNote: "Updating “Alice” changes only its password and keeps the username “alice”."
        } }
    });
    assert.equal(env.elements.updateNote.hidden, false);
    assert.match(env.elements.updateNote.textContent, /keeps the username “alice”/);
    assert.equal(env.elements.username.hidden, true);
});

test("credential prompt disables writes after an uncertain save and still allows dismissal", async () => {
    const responses = {
        getCredentialPromptData: { success: true, data: { site: "https://example.com", message: "Save?", suggestedName: "Example", username: "alice", hasAccounts: true } },
        completeCredentialPrompt: { success: false, error: "Save may still complete. Review the vault.", uncertain: true }
    };
    const env = await credentialPromptEnvironment(responses);
    env.elements.credentials.dispatch("submit", { isTrusted: true }); await settle();
    assert.equal(env.elements.add.disabled, true);
    assert.equal(env.elements.update.disabled, true);
    assert.match(env.elements.status.textContent, /may still complete/);
    env.elements.update.dispatch("click", { isTrusted: true }); await settle();
    assert.equal(env.messages.filter(message => message.action === "completeCredentialPrompt").length, 1);
    responses.completeCredentialPrompt = { success: true };
    env.elements.cancel.dispatch("click", { isTrusted: true }); await settle();
    assert.equal(env.messages.at(-1).selection.action, "cancel");
    assert.equal(env.context.closed, true);
});

test("credential prompt outcome review reports each save state without retrying", async () => {
    const responses = {};
    const env = await credentialPromptEnvironment(responses);
    const review = async () => {
        env.elements.reviewOutcome.dispatch("click", { isTrusted: true });
        await settle();
    };
    env.elements.reviewOutcome.dispatch("click", { isTrusted: false });
    assert.equal(env.messages.some(message => message.action === "reviewCredentialPrompt"), false);
    for (const [state, expected] of [
        ["pending", /still running/],
        ["unknown", /outcome is unknown/],
        ["committed_durability_unknown", /durability is uncertain/],
    ]) {
        responses.reviewCredentialPrompt = { success: true, data: { state } };
        await review();
        assert.match(env.elements.status.textContent, expected, state);
        assert.notEqual(env.context.closed, true, state);
    }
    assert.equal(env.elements.reviewOutcome.hidden, true);
    responses.reviewCredentialPrompt = { success: false, error: "Review unavailable" };
    await review();
    assert.match(env.elements.status.textContent, /Review unavailable/);
    responses.reviewCredentialPrompt = { success: true, data: { state: "committed" } };
    await review();
    assert.equal(env.context.closed, true);
    assert.equal(env.messages.some(message => message.action === "completeCredentialPrompt"), false);
});

test("popup requires a reviewed unknown outcome and explicit inspection without replaying a save", async () => {
    const responses = {
        getStatus: { native: true, running: true, locked: false, pendingOperations: [{ operationId: "save-one", action: "saveCredentials" }] },
        reconcileOperation: { success: true, data: { operationId: "save-one", state: "pending" } },
        acknowledgeUnknownOperation: { success: true }
    };
    const env = await popupEnvironment(responses);
    env.elements.operation.value = "save-one";
    await env.elements.reviewOperation.dispatch("click");
    assert.equal(env.elements.unknownReview.hidden, true);
    // Outcome states read as sentences (operation_outcome.js), never raw names.
    assert.match(env.elements.output.innerText, /still running/);
    env.elements.inspected.checked = true;
    await env.elements.acknowledgeOperation.dispatch("click");
    assert.equal(env.messages.some(message => message.action === "acknowledgeUnknownOperation"), false);
    responses.reconcileOperation.data.state = "unknown";
    await env.elements.reviewOperation.dispatch("click");
    assert.equal(env.elements.unknownReview.hidden, false);
    assert.match(env.elements.output.innerText, /outcome is unknown.*acknowledge it below/);
    assert.equal(env.elements.inspected.checked, false);
    env.elements.inspected.checked = true;
    await env.elements.inspected.dispatch("change", { target: env.elements.inspected });
    responses.getStatus.pendingOperations = [];
    await env.elements.acknowledgeOperation.dispatch("click");
    assert.equal(env.elements.recovery.hidden, true);
    assert.equal(env.messages.filter(message => message.action === "acknowledgeUnknownOperation").length, 1);
    assert.equal(env.messages.some(message => ["saveCredentials", "updateCredentials"].includes(message.action)), false);
});

test("the popup has no master-password field and unlocks only through the desktop app", async () => {
    const env = await popupEnvironment({ getStatus: { native: true, running: true, locked: true } });
    assert.equal(env.elements.openDesktopBtn.textContent, "Unlock in desktop app");
    assert.match(env.elements.nativeHint.textContent, /desktop app/);
    assert.equal(env.messages.some(message => ["unlockVault", "listVaults"].includes(message.action)), false);
    const html = require("node:fs").readFileSync(require("node:path").join(__dirname, "popup.html"), "utf8");
    // The only password input is for a login being added, never the master password.
    const inputs = [...html.matchAll(/<input[^>]*type="password"[^>]*>/g)].map(match => match[0]);
    assert.equal(inputs.length, 1);
    assert.match(inputs[0], /id="addOwnPassword"/);
    assert.doesNotMatch(html, /master password/i);
});

test("popup opens the desktop while disconnected and reports launch errors", async () => {
    for (const response of [{ success: true }, { success: false, error: "Native host unavailable" }, {}]) {
        const env = await popupEnvironment({ getStatus: { native: false }, openDesktop: response });
        const button = env.elements.openDesktopBtn;
        assert.equal(button.disabled, false);
        const opening = button.dispatch("click");
        assert.equal(button.disabled, true);
        await opening;
        assert.equal(button.disabled, false);
        assert.equal(env.messages.at(-1).action, "openDesktop");
        assert.equal(env.elements.output.innerText, response.success
            ? "Desktop app launch requested." : response.error || "Could not open the desktop app");
    }
});

test("credential prompt can stop offering to save on this site", async () => {
    const env = await credentialPromptEnvironment();
    env.elements.never.dispatch("click", { isTrusted: false });
    await settle();
    assert.equal(env.messages.some(message => message.selection?.action === "never"), false);
    env.elements.never.dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(env.messages.at(-1).selection.action, "never");
    assert.equal(env.context.closed, true);
});

test("a locked picker offers the desktop app and continues by itself once unlocked", async () => {
    const env = await pickerEnvironment([], { items: [], error: "Vault is locked" });
    assert.equal(env.elements.recovery.hidden, false);
    assert.equal(env.elements.openDesktop.hidden, false);
    assert.match(env.elements.status.textContent, /locked/);
    // Open desktop app goes through the shared decision page.
    env.context.chrome.runtime.sendMessage = (message, callback) => {
        env.messages.push(message);
        callback(message.action === "openDesktop" ? { success: true } : {
            success: true, kind: "login", origin: "https://example.com", topOrigin: "https://example.com",
            items: [{ id: 7, name: "Personal" }],
        });
    };
    env.elements.openDesktop.dispatch("click", { isTrusted: false });
    await settle();
    assert.equal(env.messages.some(message => message.action === "openDesktop"), false);
    env.elements.openDesktop.dispatch("click", { isTrusted: true });
    await settle();
    assert.match(env.elements.status.textContent, /this window will continue/);
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: true } });
    assert.equal(env.messages.at(-1).action, "openDesktop", "still locked: no reload");
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: false } });
    await settle();
    const reload = env.messages.at(-1);
    assert.equal(JSON.stringify(reload), JSON.stringify({ action: "getSecurePickerData", retry: true, token: "picker-token" }));
    assert.equal(env.elements.recovery.hidden, true);
    assert.equal(env.elements.items.children.length, 1);
    // A failed selection shows the worker's reason; an expired picker says how to reopen it.
    env.advance();
    env.context.chrome.runtime.sendMessage = (message, callback) => {
        env.messages.push(message);
        callback({ success: false, error: "Secure picker expired" });
    };
    await new Promise(resolve => setTimeout(resolve, 550));
    env.elements.items.children[0].dispatch("click", { isTrusted: true });
    await settle();
    assert.match(env.elements.status.textContent, /expired\. Close this window/);
    assert.equal(env.elements.recovery.hidden, true);
    env.elements.cancel.dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(env.context.closed, true, "cancel closes even when the picker is gone");
});

test("picker supports search, arrow keys, Enter, and Escape", async () => {
    const env = await pickerEnvironment([
        { id: 1, name: "Work", username: "w@corp" },
        { id: 2, name: "GitHub", username: "me" },
        { id: 3, name: "GitLab", username: "GitLab" },
    ]);
    const key = (name, target = env.elements.search, isTrusted = true, repeat = false) =>
        env.documentListeners.get("keydown")({ key: name, target, isTrusted, repeat, preventDefault() {} });
    assert.equal(env.elements.search.focused, true);
    key("Enter");
    await settle();
    assert.equal(env.messages.at(-1).action, "getSecurePickerData", "Enter without a highlight fills nothing");
    env.elements.search.value = "w";
    env.elements.search.dispatch("input");
    key("Enter");
    await settle();
    assert.equal(env.messages.at(-1).action, "getSecurePickerData", "Enter right after opening fills nothing");
    env.advance();
    key("Enter", env.elements.search, true, true);
    await settle();
    assert.equal(env.messages.at(-1).action, "getSecurePickerData", "a held Enter key fills nothing");
    env.elements.search.value = "";
    env.elements.search.dispatch("input");
    assert.equal(env.elements.items.children.length, 3);
    assert.equal(env.elements.items.children[0].children[0].textContent, "W");
    env.elements.search.value = "git";
    env.elements.search.dispatch("input");
    assert.equal(env.elements.items.children.length, 2);
    assert.equal(env.elements.items.children[0].className, "active");
    assert.equal(env.elements.items.children[1].children[1].children.length, 1, "duplicate username hidden");
    key("ArrowDown", env.elements.search, false);
    assert.equal(env.elements.items.children[0].className, "active", "synthetic keys ignored");
    key("ArrowDown");
    assert.equal(env.elements.items.children[1].className, "active");
    key("Home");
    assert.equal(env.elements.items.children[1].className, "active", "Home edits the search text");
    key("ArrowUp", env.elements.items.children[1]);
    assert.equal(env.elements.items.children[0].focused, true);
    env.elements.items.children[1].dispatch("focusin");
    key("Enter");
    await settle();
    assert.equal(env.messages.at(-1).id, 3);
    env.elements.search.value = "zzz";
    env.elements.search.dispatch("input");
    assert.match(env.elements.status.textContent, /No accounts match/);
    key("Enter");
    key("Escape");
    await settle();
    assert.equal(env.messages.at(-1).cancel, true);
});

test("a partial picker listing loads more and searches every match through the worker", async () => {
    const account = (id, name, username = "") => ({ id, name, username });
    const first = [account(1, "Alpha"), account(2, "Beta")];
    const listing = { success: true, kind: "login", origin: "https://example.com", topOrigin: "https://example.com" };
    const env = await pickerEnvironment(first, {
        total: 5, complete: false, query: "",
        searchSecurePicker: message => message.more
            ? { ...listing, items: [...first, account(3, "Gamma"), account(4, "Delta")], total: 5, complete: false, query: "" }
            // The worker matched "Team" by its saved address.
            : { ...listing, items: [account(5, "Team", "t")], total: 1, complete: true, query: message.query },
    });
    const { items, search, status, more } = env.elements;
    assert.equal(search.hidden, false, "five matches can be searched");
    assert.equal(items.children.length, 2);
    assert.match(status.textContent, /^Showing 2 of 5\./);
    assert.equal(more.hidden, false);
    more.dispatch("click");
    await settle();
    assert.equal(env.messages.length, 1, "an untrusted click loads nothing");
    more.dispatch("click", { isTrusted: true });
    await settle();
    assert.deepEqual({ ...env.messages.at(-1) }, { action: "searchSecurePicker", query: "", more: true, token: "picker-token" });
    assert.equal(items.children.length, 4);
    assert.match(status.textContent, /^Showing 4 of 5\./);

    // Not every match is here: typing narrows what is loaded, then asks the worker.
    search.value = "quokka";
    search.dispatch("input");
    assert.equal(status.textContent, "Searching…");
    assert.equal(more.hidden, true);
    assert.equal(items.children.length, 0);
    await new Promise(resolve => setTimeout(resolve, 200));
    await settle();
    assert.deepEqual({ ...env.messages.at(-1) }, { action: "searchSecurePicker", query: "quokka", token: "picker-token" });
    assert.equal(items.children.length, 1, "an address match the page cannot see is kept");
    assert.match(status.textContent, /click an item/);
    assert.equal(more.hidden, true);
    // The complete answer for one search does not make the next one local.
    search.value = "quok";
    search.dispatch("input");
    assert.equal(status.textContent, "Searching…");
});

test("a stale picker search that fails later leaves the newer search's results", async () => {
    const listing = { success: true, kind: "login", origin: "https://example.com", topOrigin: "https://example.com" };
    let failFirst;
    const env = await pickerEnvironment([{ id: 1, name: "Alpha" }, { id: 2, name: "Beta" }], {
        total: 5, complete: false, query: "",
        searchSecurePicker: message => message.query === "first"
            ? new Promise(resolve => { failFirst = resolve; })
            : { ...listing, items: [{ id: 5, name: "Second" }], total: 1, complete: true, query: message.query },
    });
    const { items, search, status, recovery } = env.elements;
    const type = async value => {
        search.value = value;
        search.dispatch("input");
        await new Promise(resolve => setTimeout(resolve, 200));
        await settle();
    };
    await type("first");
    assert.equal(typeof failFirst, "function", "the first search was sent");
    await type("second");
    assert.equal(items.children.length, 1);
    // The first search fails only now; the newer results stay.
    failFirst({ success: false, error: "The password manager did not answer in time." });
    await settle();
    assert.equal(items.children.length, 1);
    assert.doesNotMatch(status.textContent, /did not answer/);
    assert.equal(recovery.hidden, true);
});

test("a long picker renders a window of keyed rows and keeps keyboard and screen-reader state", async () => {
    const accounts = Array.from({ length: 1000 }, (_, i) => ({ id: i + 1, name: `Account ${i}`, username: i % 2 ? `user${i}` : "" }));
    const env = await pickerEnvironment(accounts);
    const { items, search } = env.elements;
    const key = (name, target = search) =>
        env.documentListeners.get("keydown")({ key: name, target, isTrusted: true, repeat: false, preventDefault() {} });
    const ids = () => items.children.map(row => row.id);
    assert.ok(items.children.length > 5 && items.children.length < 30, `rendered ${items.children.length} rows`);
    assert.equal(items.style["--pm-list-height"], `${2 + 500 * 46 + 500 * 62 - 6 - 2}px`);
    assert.equal(items.children[0].getAttribute("aria-setsize"), "1000");
    assert.equal(items.children[3].getAttribute("aria-posinset"), "4");
    assert.equal(items.children[0].disabled, true, "the selection guard covers rendered rows");
    // Keyboard movement from search scrolls the list and keeps the highlighted row rendered.
    items.clientHeight = 280;
    items.scrollTop = 0;
    key("End");
    assert.equal(search.getAttribute("aria-activedescendant"), null, "End edits the search text");
    key("ArrowUp");
    assert.equal(search.getAttribute("aria-activedescendant"), "pm-option-999", "ArrowUp wraps to the end");
    assert.ok(items.scrollTop > 50_000);
    const last = items.children.at(-1);
    assert.equal(last.id, "pm-option-999");
    assert.equal(last.className, "active");
    assert.equal(last.getAttribute("aria-posinset"), "1000");
    assert.ok(!ids().includes("pm-option-0"), "rows far from the view are removed");
    key("ArrowDown");
    assert.equal(search.getAttribute("aria-activedescendant"), "pm-option-0");
    assert.equal(items.scrollTop, 0);
    assert.equal(last.className, "", "the previous highlight is cleared");
    // In the list, Home/End move focus; the focused row stays rendered while scrolling away.
    key("End", items.children[0]);
    assert.equal(items.children.at(-1).focused, true);
    const focused = items.children.at(-1);
    items.scrollTop = 0;
    items.dispatch("scroll");
    assert.ok(items.children.includes(focused), "the highlighted row is pinned");
    assert.ok(ids().includes("pm-option-0"));
    // Focusing a row highlights it; searching keeps reusing keyed rows.
    const row = items.children.find(candidate => candidate.id === "pm-option-2");
    row.dispatch("focusin");
    assert.equal(search.getAttribute("aria-activedescendant"), "pm-option-2");
    search.value = "account 99";
    search.dispatch("input");
    assert.equal(items.children[0].id, "pm-option-99");
    assert.equal(items.children[0].getAttribute("aria-setsize"), "11");
    assert.equal(items.children[0].className, "active");
    // Zoom measures rows again and repositions the rendered ones.
    env.windowListeners.get("resize")();
    assert.equal(items.children[0].style.top, "2px");
    // After the guard, a click on any part of a row fills it.
    await new Promise(resolve => setTimeout(resolve, 550));
    env.advance();
    assert.equal(items.children[1].disabled, false);
    items.children[1].children[1].dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(env.messages.at(-1).id, 991);
});

test("popup searches a site listing of previews through the worker", async () => {
    const items = Array.from({ length: 5 }, (_, i) => ({ id: i + 1, name: `Login ${i}`, username: i === 4 ? `${"u".repeat(256)}…` : `user${i}` }));
    const unlocked = { native: true, running: true, locked: false };
    const env = await popupEnvironment({
        popupOpen: { success: true, status: unlocked, site: { success: true, site: "https://example.com", items, searchable: false } },
        // The worker matches the whole username, past the preview.
        popupSiteSearch: message => message.query === "unique-suffix"
            ? { success: true, query: message.query, items: [items[4]] }
            : { success: false, error: "The vault changed; reopen the popup" },
    });
    await env.page.bootstrap;
    const { siteSearch, siteList, siteEmpty } = env.elements;
    assert.equal(siteSearch.hidden, false);
    siteSearch.value = "unique-suffix";
    siteSearch.dispatch("input");
    assert.equal(siteList.children.length, 0, "previews are not searched here");
    assert.equal(siteEmpty.textContent, "Searching…");
    await new Promise(resolve => setTimeout(resolve, 250));
    await settle();
    const { instance, ...sent } = env.messages.findLast(message => message.action === "popupSiteSearch");
    assert.deepEqual({ ...sent }, { action: "popupSiteSearch", query: "unique-suffix", sequence: sent.sequence, listing: 1 });
    assert.match(instance, /^[0-9a-f-]{36}$/, "each popup names its own instance");
    assert.equal(siteList.children.length, 1);
    assert.equal(siteEmpty.hidden, true);
    siteSearch.value = "other";
    siteSearch.dispatch("input");
    await new Promise(resolve => setTimeout(resolve, 250));
    await settle();
    assert.equal(siteEmpty.textContent, "The vault changed; reopen the popup");
    // Clearing the search shows the listing again without searching; the
    // worker only hears that the results are gone and the listing is shown.
    const asked = env.messages.length;
    siteSearch.value = "";
    siteSearch.dispatch("input");
    assert.equal(siteList.children.length, 5);
    await new Promise(resolve => setTimeout(resolve, 250));
    assert.deepEqual(env.messages.slice(asked).map(({ action, kind, set }) => [action, kind ?? set]), [["popupReset", "site"], ["popupView", "listing"]]);
});

test("a popup search still in the box runs again when the listing reloads", async () => {
    const items = Array.from({ length: 5 }, (_, i) => ({ id: i + 1, name: `Login ${i}`, username: `user${i}` }));
    const unlocked = { native: true, running: true, locked: false };
    const listing = { success: true, site: "https://example.com", items, searchable: false };
    const answers = [[items[4]], [items[4], { id: 6, name: "Added", username: "unique-suffix" }]];
    const env = await popupEnvironment({
        popupOpen: { success: true, status: unlocked, site: listing },
        popupLogins: { ...listing, items: [...items, { id: 6, name: "Added", username: "u…" }] },
        popupSiteSearch: message => ({ success: true, query: message.query, items: answers.shift() || [] }),
    });
    await env.page.bootstrap;
    const { siteSearch, siteList, siteEmpty } = env.elements;
    siteSearch.value = "unique-suffix";
    siteSearch.dispatch("input");
    await new Promise(resolve => setTimeout(resolve, 250));
    await settle();
    assert.equal(siteList.children.length, 1);
    // The vault locks and unlocks (as after a save, the listing reloads).
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: true } });
    env.runtimeListener()({ action: "statusChanged", status: unlocked });
    await settle();
    await new Promise(resolve => setTimeout(resolve, 20));
    await settle();
    const searches = env.messages.filter(message => message.action === "popupSiteSearch");
    assert.equal(searches.length, 2, "the search ran again for the new listing");
    assert.equal(siteList.children.length, 2, "its results are shown, not Searching… forever");
    assert.notEqual(siteEmpty.textContent, "Searching…");
});

test("a popup search sent while the listing reloads cannot erase the rerun's results", async () => {
    const items = Array.from({ length: 5 }, (_, i) => ({ id: i + 1, name: `Login ${i}`, username: `user${i}` }));
    const unlocked = { native: true, running: true, locked: false };
    const listing = { success: true, site: "https://example.com", items, searchable: false };
    let releaseListing;
    let failEarly;
    let searches = 0;
    const env = await popupEnvironment({
        popupOpen: { success: true, status: unlocked, site: listing },
        popupSave: { success: true, data: "Saved" },
        popupLogins: () => new Promise(resolve => { releaseListing = () => resolve(listing); }),
        popupSiteSearch: message => ++searches === 1
            // Sent against the old listing; it fails only after the rerun answered.
            ? new Promise(resolve => { failEarly = () => resolve({ success: false, error: "The vault changed; reopen the popup" }); })
            : { success: true, query: message.query, items: [items[4]] },
    });
    await env.page.bootstrap;
    const { siteSearch, siteList, siteEmpty } = env.elements;
    siteSearch.value = "unique-suffix";
    siteSearch.dispatch("input");
    // A login is saved and the listing reloads; the typed search's delay
    // ends while it is loading.
    env.elements.addName.value = "New";
    env.elements.addPassword.textContent = "synthetic-password";
    env.elements.addForm.dispatch("submit");
    await settle();
    await new Promise(resolve => setTimeout(resolve, 250));
    await settle();
    assert.equal(searches, 1, "the delayed search went out during the reload");
    releaseListing();
    await settle();
    await new Promise(resolve => setTimeout(resolve, 20));
    await settle();
    assert.equal(searches, 2, "the new listing searched again");
    assert.equal(siteList.children.length, 1);
    failEarly();
    await settle();
    assert.equal(siteList.children.length, 1, "the earlier search's failure does not clear the rerun");
    assert.notEqual(siteEmpty.textContent, "The vault changed; reopen the popup");
});

// The worker's real popup service behind the popup page, over a fake vault.
function popupWorker(nativeRequest) {
    const id = "abcdefghijklmnopabcdefghijklmnop";
    const tab = { id: 7, url: "https://example.com/login" };
    // The page's content script claims each fill it is asked for, as content.js does.
    const page = { id, tab: { id: 7 }, frameId: 0, origin: "https://example.com", url: tab.url };
    const chrome = {
        runtime: { id, getURL: path => `chrome-extension://${id}/${path}` },
        tabs: {
            async query() { return [tab]; },
            async get() { return tab; },
            async sendMessage(_tab, message) {
                if (message.action !== "pmPopupFill") return { success: true };
                return service.claim({ token: message.token }, page).then(() => ({ success: true }), error => ({ success: false, error: error.message }));
            },
        },
    };
    let tokens = 0;
    const service = require("./background_popup.js").create({
        chrome,
        security: require("./background_security.js"),
        protocol: require("./native_protocol.js"),
        nativeRequest,
        crypto: { randomUUID: () => `token-${++tokens}` },
        setTimeout() {},
    });
    const sender = { id, url: chrome.runtime.getURL("popup.html") };
    const worker = method => message => service[method](message, sender).catch(error => ({ success: false, error: error.message }));
    return Object.assign(worker, { service });
}

test("every site search row the popup shows can be copied, after typing away and back", async () => {
    const SESSION = "a".repeat(64);
    const summary = (id, name) => ({ id, revision: 1, name, username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    const page = items => ({ success: true, sessionId: SESSION, data: { items, total: items.length, truncated: true } });
    let releaseB;
    const copied = [];
    const worker = popupWorker(async (action, fields) => {
        if (action === "copyLoginValue") {
            copied.push(fields.entryId);
            return { success: true, data: "Password copied." };
        }
        if (!fields.query) return page([1, 2, 3, 4, 5].map(id => summary(id, `Login ${id}`)));
        // Login 6 was added after the listing; only a search shows it.
        if (fields.query === "a") return page([summary(6, "Added")]);
        return new Promise(resolve => { releaseB = () => resolve(page([summary(7, "Other")])); });
    });
    const unlocked = { native: true, running: true, locked: false };
    const env = await popupEnvironment({
        popupOpen: async message => ({ success: true, status: unlocked, site: await worker("logins")(message) }),
        popupSiteSearch: worker("siteSearch"),
        popupCopy: worker("copy"),
        popupView: worker("view"),
    });
    await env.page.bootstrap;
    await settle();
    const { siteSearch, siteList, output } = env.elements;
    const type = value => {
        siteSearch.value = value;
        siteSearch.dispatch("input");
    };
    const wait = async ms => {
        await new Promise(resolve => setTimeout(resolve, ms));
        await settle();
    };
    // Whatever is shown can be copied.
    const copyEveryRow = async () => {
        for (const row of siteList.children) {
            const button = row.children[1].children.find(control => control.textContent === "Copy password");
            await button.dispatch("click");
            await settle();
            assert.notEqual(output.className, "error", output.innerText);
        }
    };
    type("a");
    await wait(250);
    assert.equal(siteList.children.length, 1);
    await copyEveryRow();
    // Search B goes out and is still running when the text goes back to A.
    type("b");
    await wait(250);
    type("a");
    releaseB();
    await settle();
    await copyEveryRow();
    // A's own search runs again and shows login 6, which copies.
    await wait(250);
    assert.equal(siteList.children.length, 1);
    await copyEveryRow();
    assert.deepEqual(copied, [6, 6]);
    assert.ok(env.messages.filter(message => message.action === "popupSiteSearch").every(message => message.instance));
});

// Two popup pages and the worker's real popup service, over a vault whose
// listings and searches answer when (and how) a script says. After every
// step, in both popups: every login or item row shown can be filled or
// copied, and no search result that is not shown can be, whatever number a
// request names. A popup the worker forgot may refuse once, and then shows
// its refreshed rows.
// `complete`: the listing holds whole values, so the popup filters it itself
// instead of asking the worker to search.
async function interleaving(script, label, complete = false) {
    const session = number => number.toString(16).padStart(64, "0");
    // Revisions differ by item, so a request naming another item's revision fails.
    const revisionOf = id => (id % 3) + 1;
    const summary = (id, name) => ({ id, revision: revisionOf(id), name, username: null, kind: "login", urls: [], has_totp: false, has_duo: false });
    const listed = ["Alpha", "Bravo", "Charlie", "Delta", "Echo"].map((name, index) => summary(index + 1, name));
    // Logins added since a listing (only a site search finds them) and other items.
    const searchOnly = [summary(6, "Alpha later"), summary(7, "Bravo later")];
    const elsewhere = [summary(101, "Alpha card"), summary(102, "Alpha note"), summary(103, "Bravo key")];
    const ids = new Map([...listed, ...searchOnly, ...elsewhere].map(item => [item.name, item.id]));
    const vault = { session: 1, plan: null, held: [], copies: [], fills: [], saved: 200 };
    const matching = (items, query) => items.filter(item => item.name.toLowerCase().includes(query.toLowerCase()));
    // Each listing or search answer is held or failed as the current step plans.
    function answer(data) {
        const sessionId = session(vault.session);
        const plan = vault.plan || {};
        const settle = fail => (fail ? { success: false, error: "Search failed" } : { success: true, sessionId, data });
        if (!plan.hold) return settle(plan.fail);
        return new Promise(resolve => vault.held.push(fail => resolve(settle(fail))));
    }
    const worker = popupWorker(async (action, fields) => {
        // As the desktop service: the item at the revision read, in this unlock session.
        if (action === "copyLoginValue" || action === "copyItem" || action === "getLoginItem") {
            if (fields.expectedSession !== session(vault.session) || fields.expectedRevision !== revisionOf(fields.entryId))
                return { success: false, error: "The item changed" };
            if (action === "getLoginItem") {
                vault.fills.push(fields.entryId);
                return { success: true, data: { username: "", password: "synthetic" } };
            }
            vault.copies.push(fields.entryId);
            return { success: true, data: "Copied." };
        }
        if (action === "saveCredentials") {
            listed.push(summary(++vault.saved, fields.name));
            ids.set(fields.name, vault.saved);
            return { success: true, data: "Saved" };
        }
        if (action === "getLoginItems") {
            const items = fields.query ? matching([...listed, ...searchOnly], fields.query) : [...listed];
            return answer({ items, total: items.length, truncated: !complete });
        }
        if (action === "searchItems") {
            const items = matching(elsewhere, fields.query);
            return answer({ items, total: items.length });
        }
        throw new Error(`unexpected ${action}`);
    });
    const unlocked = { native: true, running: true, locked: false };
    const timers = new Map();
    let timer = 0;
    const clock = {
        setTimeout(fn) { timers.set(++timer, fn); return timer; },
        clearTimeout(id) { timers.delete(id); },
    };
    const responses = {
        popupOpen: async message => ({ success: true, status: unlocked, site: await worker("logins")(message) }),
        popupLogins: worker("logins"),
        popupSiteSearch: worker("siteSearch"),
        popupReset: worker("reset"),
        popupCopy: worker("copy"),
        popupFill: worker("fill"),
        popupView: worker("view"),
        popupSearch: worker("search"),
        popupCopyItem: worker("copyItem"),
        popupSave: worker("save"),
    };
    const popups = [await popupEnvironment(responses, clock), await popupEnvironment(responses, clock)];
    const instanceOf = popup => popup.messages.find(message => message.instance).instance;
    let locked = false;
    let others = 0;
    const trace = [];
    const fail = message => assert.fail(`${label}: ${message}\n  after: ${trace.join("\n         ")}`);

    // Timers run (search delays end) only in "tick" steps.
    async function tick() {
        for (const [id, fn] of [...timers]) {
            timers.delete(id);
            fn();
        }
        await settle();
        await settle();
    }

    function shown(popup) {
        const { siteSection, siteList, vaultSearch, vaultResults } = popup.elements;
        const name = row => row.children[0].children[0].textContent;
        return {
            site: siteSection.hidden ? [] : siteList.children.map(name),
            vault: vaultSearch.hidden ? [] : vaultResults.children.map(name),
        };
    }

    // Click a row's button; true if it acted on that row's item, false if the
    // popup refreshed instead.
    async function use(popup, row, prefix, done, name) {
        const button = row.children[1].children.find(control => control.getAttribute("aria-label")?.startsWith(prefix));
        const before = done.length;
        popup.elements.output.innerText = "";
        popup.elements.output.className = "";
        await button.dispatch("click");
        await settle();
        await settle();
        if (/out of date/.test(popup.elements.output.innerText)) {
            if (!popup.forgotten) fail(`${prefix} ${name} was refused as out of date`);
            if (done.length !== before) fail("a refused action was performed");
            return false;
        }
        if (popup.elements.output.className === "error") fail(`${prefix} ${name}: ${popup.elements.output.innerText}`);
        if (done.length !== before + 1 || done.at(-1) !== ids.get(name)) fail(`${prefix} ${name} acted on ${done.slice(before)}`);
        return true;
    }

    async function check(popup, which) {
        for (let attempt = 0; attempt < 3; attempt++) {
            const { siteList, vaultResults } = popup.elements;
            const visible = shown(popup);
            let current = true;
            for (const [index, row] of (visible.site.length ? siteList.children : []).entries()) {
                const name = visible.site[index];
                current = (await use(popup, row, "Copy password for", vault.copies, name)) && (await use(popup, row, "Fill", vault.fills, name));
                if (!current) break;
            }
            for (const [index, row] of (current && visible.vault.length ? vaultResults.children : []).entries()) {
                current = await use(popup, row, "Copy password for", vault.copies, visible.vault[index]);
                if (!current) break;
            }
            if (!current) {
                // Refreshed: its old rows are gone; check what it shows now.
                popup.forgotten = false;
                await tick();
                continue;
            }
            // Nothing it does not show can be used (the listing's logins, either
            // site set's, the vault search's), by any number it sent or by none.
            const instance = instanceOf(popup);
            const numbers = [undefined, ...new Set(popup.messages.map(message => message.sequence).filter(Number.isInteger))];
            const hidden = [...listed, ...searchOnly, ...elsewhere].filter(item => !visible.site.includes(item.name) && !visible.vault.includes(item.name));
            const before = [vault.copies.length, vault.fills.length];
            for (const number of numbers) {
                for (const item of hidden) {
                    for (const [method, fields] of [
                        ["copy", { field: "password", view: number }],
                        ["fill", { view: number }],
                        ["copyItem", { sequence: number }],
                    ]) {
                        if ((await worker(method)({ instance, id: item.id, ...fields })).success)
                            fail(`popup ${which} could ${method} hidden ${item.name} with number ${number}`);
                    }
                }
            }
            if (vault.copies.length !== before[0] || vault.fills.length !== before[1]) fail("a hidden item was used");
            return;
        }
        fail(`popup ${which} kept refreshing`);
    }

    const steps = {
        async site(popup, text) {
            popup.elements.siteSearch.value = text;
            popup.elements.siteSearch.dispatch("input");
        },
        async vault(popup, text) {
            popup.elements.vaultQuery.value = text;
            popup.elements.vaultQuery.dispatch("input");
        },
        tick,
        async release(_popup, index, failed) {
            if (!vault.held.length) return;
            vault.held.splice(index % vault.held.length, 1)[0](failed);
        },
        // Saving a login reloads the listing.
        async save(popup) {
            if (locked) return;
            popup.elements.addName.value = `Saved ${vault.saved + 1}`;
            popup.elements.addPassword.textContent = "synthetic-password";
            // The listing it reloads may be held: the step does not wait for it.
            popup.elements.addForm.dispatch("submit");
        },
        async lock() {
            if (locked) return;
            locked = true;
            worker.service.invalidate();
            for (const popup of popups) {
                popup.runtimeListener()({ action: "statusChanged", status: { ...unlocked, locked: true } });
                popup.forgotten = false;
            }
        },
        async unlock() {
            if (!locked) return;
            locked = false;
            vault.session++;
            for (const popup of popups) popup.runtimeListener()({ action: "statusChanged", status: unlocked });
        },
        // Eight other popup documents open while this one stays open.
        async forget(popup) {
            const other = popups.find(candidate => candidate !== popup);
            for (let index = 0; index < 8; index++) {
                // Keeps the other popup the most recently used.
                await worker("copyItem")({ instance: instanceOf(other), id: 0, sequence: -1 });
                await worker("logins")({ instance: `other-${++others}`, sequence: 1 });
            }
            popup.forgotten = true;
        },
    };

    for (const [name, which, argument, plan] of script) {
        trace.push(`${name}(${which ?? ""}${argument === undefined ? "" : `, ${JSON.stringify(argument)}`})${plan ? ` ${JSON.stringify(plan)}` : ""}`);
        if (locked && (name === "site" || name === "vault")) continue;
        vault.plan = plan || null;
        await steps[name](popups[which], argument, plan?.failed);
        await settle();
        await settle();
        vault.plan = null;
        for (const [index, popup] of popups.entries()) await check(popup, index);
    }
    // Everything still held answers; both popups end in step.
    while (vault.held.length) {
        vault.held.shift()(false);
        await tick();
    }
    await tick();
    for (const [index, popup] of popups.entries()) await check(popup, index);
    return { popups, vault };
}

test("each popup can fill and copy exactly what it shows, in the reviewed interleavings", async () => {
    const hold = { hold: true };
    for (const [label, script] of [
        // A late vault search does not replace a newer one's results.
        ["late vault search", [["vault", 0, "alpha", null], ["tick", 0, undefined, hold], ["vault", 0, "bravo"], ["tick"], ["release", 0, 0]]],
        // A forgotten popup refreshes on the next click, then works.
        ["forgotten popup", [["vault", 0, "alpha"], ["tick"], ["forget", 0], ["vault", 1, "bravo"], ["tick"]]],
        // Typing a search hides the listing's rows, before and after it answers.
        ["search hides the listing", [["site", 0, "alpha"], ["tick", 0, undefined, hold], ["release", 0, 0], ["site", 0, ""]]],
        // A failed or cleared site search leaves nothing it found usable.
        ["failed site search", [["site", 0, "later"], ["tick"], ["site", 0, "bravo"], ["tick", 0, undefined, { fail: true }]]],
        ["cleared site search", [["site", 0, "later"], ["tick"], ["site", 0, ""], ["tick"]]],
        // A to B to A with B failing late, and a reload while A runs.
        ["A, B, A", [["site", 0, "alpha"], ["tick"], ["site", 0, "bravo"], ["tick", 0, undefined, hold], ["site", 0, "alpha"], ["tick"], ["release", 0, 0, { failed: true }]]],
        ["reload during search", [["site", 0, "later"], ["save", 0, undefined, hold], ["tick"], ["release", 0, 0], ["tick"], ["release", 0, 0], ["tick"]]],
        ["lock during searches", [["site", 0, "later"], ["vault", 1, "alpha"], ["tick", 0, undefined, hold], ["lock"], ["release", 0, 0], ["unlock"], ["tick"], ["release", 0, 0], ["tick"]]],
    ]) {
        for (const complete of [false, true]) {
            const { vault } = await interleaving(script, `${label}${complete ? ", complete listing" : ""}`, complete);
            assert.ok(vault.copies.length > 0, `${label} copied something`);
        }
    }
});

test("listing rows past the popup's row limit are usable only once shown", async () => {
    const SESSION = "a".repeat(64);
    const items = Array.from({ length: 55 }, (_, index) => ({ id: index + 1, revision: 1, name: `Login ${index + 1}`, username: null, kind: "login", urls: [], has_totp: false, has_duo: false }));
    const copied = [];
    const worker = popupWorker(async (action, fields) => {
        if (action === "copyLoginValue") {
            copied.push(fields.entryId);
            return { success: true, data: "Copied." };
        }
        return { success: true, sessionId: SESSION, data: { items, total: items.length } };
    });
    const unlocked = { native: true, running: true, locked: false };
    const env = await popupEnvironment({
        popupOpen: async message => ({ success: true, status: unlocked, site: await worker("logins")(message) }),
        popupView: worker("view"),
        popupCopy: worker("copy"),
    });
    await env.page.bootstrap;
    await settle();
    const instance = env.messages[0].instance;
    const latestView = () => env.messages.findLast(message => message.action === "popupView").sequence;
    const copy = id => worker("copy")({ instance, id, field: "password", view: latestView() });
    assert.equal(env.elements.siteList.children.length, 50);
    assert.equal((await copy(50)).success, true);
    assert.equal((await copy(51)).error, "That login is no longer available", "not rendered yet");
    env.elements.siteMore.dispatch("click");
    await settle();
    assert.equal(env.elements.siteList.children.length, 55);
    assert.equal((await copy(55)).success, true);
    assert.deepEqual(copied, [50, 55]);
});

test("the popup renders no more site rows than a view may name", async () => {
    const SESSION = "a".repeat(64);
    const { SITE_ROWS } = require("./popup_state.js");
    const items = Array.from({ length: SITE_ROWS + 1 }, (_, index) => ({ id: index + 1, revision: 1, name: `Login ${index + 1}`, username: null, kind: "login", urls: [], has_totp: false, has_duo: false }));
    const copied = [];
    const worker = popupWorker(async (action, fields) => {
        if (action === "copyLoginValue") {
            copied.push(fields.entryId);
            return { success: true, data: "Copied." };
        }
        return { success: true, sessionId: SESSION, data: { items, total: items.length } };
    });
    const unlocked = { native: true, running: true, locked: false };
    const env = await popupEnvironment({
        popupOpen: async message => ({ success: true, status: unlocked, site: await worker("logins")(message) }),
        popupView: worker("view"),
        popupCopy: worker("copy"),
    });
    await env.page.bootstrap;
    await settle();
    const { siteList, siteMore, siteEmpty } = env.elements;
    while (!siteMore.hidden) siteMore.dispatch("click");
    await settle();
    assert.equal(siteList.children.length, SITE_ROWS, "Show more stops at the bound");
    assert.equal(siteEmpty.textContent, `Showing the first ${SITE_ROWS} logins. Refine your search to see more.`);
    const last = siteList.children.at(-1);
    assert.equal(last.children[0].children[0].textContent, `Login ${SITE_ROWS}`);
    await last.children[1].children.find(button => button.textContent === "Copy password").dispatch("click");
    assert.notEqual(env.elements.output.className, "error", env.elements.output.innerText);
    assert.deepEqual(copied, [SITE_ROWS]);
});

test("each popup can fill and copy exactly what it shows, in random interleavings", async () => {
    // A seeded generator: a failure names the seed and the steps.
    const random = seed => () => {
        seed = (seed + 0x6d2b79f5) | 0;
        let value = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
        return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
    };
    // PM_INTERLEAVING_SEEDS=500 tries more.
    const seeds = Number(process.env.PM_INTERLEAVING_SEEDS) || 12;
    for (let seed = 1; seed <= seeds; seed++) {
        const next = random(seed);
        const pick = list => list[Math.floor(next() * list.length)];
        const plan = () => (next() < 0.4 ? { hold: true } : next() < 0.15 ? { fail: true } : null);
        const script = Array.from({ length: 50 }, () => {
            const which = Math.floor(next() * 2);
            switch (pick(["site", "site", "vault", "vault", "tick", "tick", "release", "release", "save", "lock", "unlock", "forget"])) {
                case "site": return ["site", which, pick(["alpha", "bravo", "later", "zz", "", "al"]), plan()];
                case "vault": return ["vault", which, pick(["alpha", "bravo", "al", "zz", "", "a"]), plan()];
                case "tick": return ["tick", which, undefined, plan()];
                case "release": return ["release", which, Math.floor(next() * 4), { failed: next() < 0.25 }];
                case "save": return ["save", which, undefined, plan()];
                case "lock": return ["lock"];
                case "unlock": return ["unlock", which, undefined, plan()];
                default: return ["forget", which];
            }
        });
        await interleaving(script, `seed ${seed}`, seed % 2 === 0);
    }
});

test("a picker listing of previews searches through the worker even when complete", async () => {
    const listing = { success: true, kind: "login", origin: "https://example.com", topOrigin: "https://example.com" };
    const env = await pickerEnvironment([{ id: 1, name: "Alpha" }, { id: 2, name: "Beta", username: `${"u".repeat(256)}…` }], {
        total: 2, complete: true, searchable: false, query: "",
        searchSecurePicker: message => ({ ...listing, items: [{ id: 2, name: "Beta" }], total: 1, complete: true, searchable: true, query: message.query }),
    });
    const { items, search, status } = env.elements;
    search.value = "unique-suffix";
    search.dispatch("input");
    assert.equal(status.textContent, "Searching…", "a preview cannot be searched here");
    await new Promise(resolve => setTimeout(resolve, 200));
    await settle();
    assert.deepEqual({ ...env.messages.at(-1) }, { action: "searchSecurePicker", query: "unique-suffix", token: "picker-token" });
    assert.equal(items.children.length, 1);
});

test("popup opens with one request for status and logins, and pages long site lists", async () => {
    const items = Array.from({ length: 120 }, (_, i) => ({ id: i + 1, name: `Login ${i}`, username: `user${i}` }));
    const unlocked = { native: true, running: true, locked: false, pendingOperations: [{ operationId: "op-123456", action: "saveCredentials" }] };
    const env = await popupEnvironment({
        // A stale stored status never replaces the opening answer.
        pmStatus: { native: true, running: true, locked: true },
        popupOpen: { success: true, status: unlocked, site: { success: true, site: "https://example.com", items } },
    });
    await env.page.bootstrap;
    // Besides telling the worker which rows it renders (popupView).
    const requests = messages => messages.map(message => message.action).filter(action => action !== "popupView");
    assert.deepEqual(requests(env.messages), ["popupOpen"]);
    assert.equal(env.elements.statusText.innerText, "Unlocked");
    assert.equal(env.elements.recovery.hidden, false);
    assert.equal(env.elements.siteList.children.length, 50);
    assert.equal(env.elements.siteMore.hidden, false);
    assert.equal(env.elements.siteMore.textContent, "Show 50 more (70 not shown)");
    env.elements.siteMore.dispatch("click");
    assert.equal(env.elements.siteList.children.length, 100);
    assert.equal(env.elements.siteList.children[50].querySelector("button").focused, true);
    env.elements.siteMore.dispatch("click");
    assert.equal(env.elements.siteList.children.length, 120);
    assert.equal(env.elements.siteMore.hidden, true);
    // Searching starts again from the first page.
    env.elements.siteSearch.value = "user1";
    env.elements.siteSearch.dispatch("input");
    assert.equal(env.elements.siteList.children.length, 31);
    // Fills use the listing the opening request returned.
    env.elements.siteList.children[0].children[1].children[0].dispatch("click");
    await settle();
    assert.equal(env.messages.at(-1).action, "popupFill");

    // Locked: status only, and no listing until it unlocks.
    const locked = await popupEnvironment({
        popupOpen: { success: true, status: { native: true, running: true, locked: true }, site: null },
        popupLogins: { success: true, site: "https://example.com", items: items.slice(0, 1) },
    });
    await locked.page.bootstrap;
    assert.equal(locked.elements.siteSection.hidden, true);
    locked.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: false } });
    await settle();
    assert.deepEqual(requests(locked.messages), ["popupOpen", "popupLogins"]);
    assert.equal(locked.elements.siteList.children.length, 1);

    // A listing failure is shown in place of the logins.
    const failed = await popupEnvironment({
        popupOpen: { success: true, status: unlocked, site: { success: false } },
    });
    await failed.page.bootstrap;
    assert.equal(failed.elements.siteEmpty.textContent, "Could not load logins");
});

test("popup generator persists settings and copies the visible password", async () => {
    const env = await popupEnvironment({
        getStatus: { native: true, running: true, locked: false },
        storage: { pmGenerator: { length: 30 }, pmNeverSave: ["https://a.test", "https://b.test"] }
    });
    assert.equal(env.elements.genValue.textContent.length, 30);
    assert.equal(env.elements.genLengthValue.textContent, "30");
    env.elements.genLength.value = "16";
    env.elements.genLength.dispatch("input", { target: env.elements.genLength });
    assert.equal(env.elements.genValue.textContent.length, 16);
    assert.equal(env.stored.pmGenerator.length, 16);
    env.elements.genSymbols.dispatch("change", { target: { checked: false } });
    assert.match(env.elements.genValue.textContent, /^[A-Za-z0-9]+$/);
    env.elements.genPassphrase.dispatch("change", { target: { checked: true } });
    env.elements.genPassphrase.checked = true;
    assert.equal(env.stored.pmGenerator.mode, "passphrase");
    assert.equal(env.elements.genSymbols.disabled, true);
    env.elements.genLength.value = "4";
    env.elements.genLength.dispatch("input", { target: env.elements.genLength });
    assert.equal(env.elements.genValue.textContent.split("-").length, 4);
    const before = env.elements.genValue.textContent;
    env.elements.genNew.dispatch("click");
    assert.notEqual(env.elements.genValue.textContent, before);
    // Connected: the desktop service copies; a refusal is shown, never bypassed.
    await env.elements.genCopy.dispatch("click");
    assert.equal(env.context.copied, undefined);
    assert.match(env.elements.output.innerText, /Could not/);
    assert.equal(env.messages.at(-1).action, "popupCopyGenerated");
    assert.equal(env.elements.neverSave.hidden, false);
    assert.equal(env.elements.neverCount.textContent, "2");
    const allow = env.elements.neverList.children[0].children[1];
    allow.dispatch("click");
    assert.deepEqual(env.stored.pmNeverSave, ["https://b.test"]);
    assert.equal(env.elements.neverCount.textContent, "1");
});

test("popup offers a manual Duo check for sites with a Duo-enrolled login", async () => {
    const responses = {
        getStatus: { native: true, running: true, locked: false },
        popupLogins: { success: true, site: "https://vpn.example", items: [{ id: 4, name: "VPN", username: "me", hasTotp: false, hasDuo: true }] },
        popupDuoCheck: { success: false, error: "This page cannot be checked; reload it and try again" },
    };
    const env = await popupEnvironment(responses);
    await settle();
    assert.equal(env.elements.duoCheck.hidden, false);
    await env.elements.duoCheck.dispatch("click");
    assert.equal(env.messages.at(-1).action, "popupDuoCheck");
    assert.match(env.elements.output.innerText, /reload it/);
    assert.equal(env.elements.output.className, "error");
    responses.popupDuoCheck = { success: true };
    await env.elements.duoCheck.dispatch("click");
    assert.match(env.elements.output.innerText, /Checking this page for Duo requests/);
});

test("popup lists this site's logins and fills, copies, and adds through the worker", async () => {
    const items = [
        { id: 4, name: "Work", username: "w@corp", hasTotp: true },
        { id: 5, name: "Spare", username: "", hasTotp: false },
    ];
    const responses = {
        getStatus: { native: true, running: true, locked: false },
        popupLogins: { success: true, site: "https://example.com", items },
        popupCopy: { success: true, data: "Password copied. The clipboard clears in 30 seconds." },
        popupFill: { success: false, error: "No sign-in form was found on this page." },
        popupSave: { success: true, data: "Saved" },
        popupCopyGenerated: { success: true, data: "Password copied. The clipboard clears in 30 seconds." },
    };
    const env = await popupEnvironment(responses);
    await settle();
    assert.equal(env.elements.siteTitle.textContent, "Logins for example.com");
    assert.equal(env.elements.siteList.children.length, 2);
    assert.equal(env.elements.siteSearch.hidden, true, "search appears only for longer lists");
    const [work, spare] = env.elements.siteList.children;
    const workButtons = work.children[1].children;
    assert.deepEqual(workButtons.map(button => button.textContent), ["Fill", "Copy username", "Copy password", "Copy code"]);
    assert.deepEqual(spare.children[1].children.map(button => button.textContent), ["Fill", "Copy password"]);
    assert.equal(env.elements.duoCheck.hidden, true, "the Duo check is offered only for a Duo-enrolled login");
    await workButtons[2].dispatch("click");
    const view = env.messages.findLast(message => message.action === "popupView");
    assert.deepEqual([view.set, view.ids], ["listing", [4, 5]], "the worker hears which rows are rendered");
    assert.equal(JSON.stringify({ ...env.messages.at(-1), instance: undefined }), JSON.stringify({ action: "popupCopy", id: 4, field: "password", view: view.sequence }));
    assert.match(env.elements.output.innerText, /clears in 30 seconds/);
    await workButtons[3].dispatch("click");
    assert.equal(env.messages.at(-1).field, "totp");
    await workButtons[0].dispatch("click");
    assert.equal(env.messages.at(-1).action, "popupFill");
    assert.equal(env.elements.output.className, "error");
    responses.popupFill = { success: true };
    await workButtons[0].dispatch("click");
    assert.equal(env.context.closed, true, "a successful fill closes the popup");

    // Adding a login uses a generated password and never a typed one.
    env.elements.addForm.hidden = true; // as in popup.html
    await env.elements.addLoginBtn.dispatch("click");
    assert.equal(env.elements.addForm.hidden, false);
    assert.equal(env.elements.addName.value, "example.com");
    assert.ok(env.elements.addPassword.textContent.length >= 8);
    env.elements.addName.value = "";
    await env.elements.addForm.dispatch("submit");
    assert.match(env.elements.output.innerText, /Enter a name/);
    env.elements.addName.value = "New account";
    env.elements.addUsername.value = "me";
    const generated = env.elements.addPassword.textContent;
    await env.elements.addForm.dispatch("submit");
    const save = env.messages.find(message => message.action === "popupSave");
    assert.equal(save.name, "New account");
    assert.equal(save.password, generated);
    assert.equal(env.elements.addForm.hidden, true);
    assert.equal(env.elements.addPassword.textContent, "", "a closed form keeps no generated password");

    // Generated passwords are copied by the desktop service when it is connected.
    await env.elements.genCopy.dispatch("click");
    assert.equal(env.context.copied, undefined);
    assert.match(env.elements.output.innerText, /clears in 30 seconds/);

    responses.popupLogins = { success: true, site: "https://example.com", items: [...items, ...items] };
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: true } });
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: false } });
    await settle();
    assert.equal(env.elements.siteSearch.hidden, false);
    env.elements.siteSearch.value = "zzz";
    env.elements.siteSearch.dispatch("input");
    assert.match(env.elements.siteEmpty.textContent, /No logins match/);
});

test("popup saves a typed password, regenerates, and reports refused settings and failures", async () => {
    const responses = {
        getStatus: { native: true, running: true, locked: false },
        popupLogins: { success: true, site: "https://example.com", items: [{ id: 4, name: "Work", username: "w@corp" }] },
        popupCopy: { success: true, data: "Username copied." },
        popupSave: { success: true, data: "Saved" },
        popupSearch: { success: true, total: 1, items: [{ id: 7, name: "Odd", username: "", kind: "future-kind", site: "" }] },
        lockVault: { success: false },
        clipboardFails: true,
    };
    const env = await popupEnvironment(responses);
    await settle();

    // Copy username is offered only for logins that have one.
    await env.elements.siteList.children[0].children[1].children[1].dispatch("click");
    const view = env.messages.findLast(message => message.action === "popupView").sequence;
    assert.equal(JSON.stringify({ ...env.messages.at(-1), instance: undefined }), JSON.stringify({ action: "popupCopy", id: 4, field: "username", view }));

    // Opening the form resets the own-password option to a generated password.
    env.elements.addForm.hidden = true;
    env.elements.addOwn.checked = true;
    env.elements.addOwnPassword.value = "left over";
    await env.elements.addLoginBtn.dispatch("click");
    assert.equal(env.elements.addOwn.checked, false);
    assert.equal(env.elements.addOwnPassword.value, "");
    assert.equal(env.elements.addOwnRow.hidden, true);
    assert.equal(env.elements.addGeneratedRow.hidden, false);
    const first = env.elements.addPassword.textContent;
    let regenerated = first;
    for (let attempt = 0; attempt < 5 && regenerated === first; attempt++) {
        env.elements.addRegenerate.dispatch("click");
        regenerated = env.elements.addPassword.textContent;
    }
    assert.notEqual(regenerated, first, "Regenerate replaces the generated password");

    // Choosing an own password swaps the rows; an empty one is refused.
    env.elements.addOwn.checked = true;
    env.elements.addOwn.dispatch("change", { target: env.elements.addOwn });
    assert.equal(env.elements.addOwnRow.hidden, false);
    assert.equal(env.elements.addGeneratedRow.hidden, true);
    assert.equal(env.elements.addOwnPassword.focused, true);
    await env.elements.addForm.dispatch("submit");
    assert.match(env.elements.output.innerText, /Enter the password/);
    assert.equal(env.messages.some(message => message.action === "popupSave"), false);
    env.elements.addOwnPassword.value = "typed secret";
    await env.elements.addForm.dispatch("submit");
    assert.equal(env.messages.find(message => message.action === "popupSave").password, "typed secret");
    env.elements.addOwn.checked = false;
    env.elements.addOwn.dispatch("change", { target: env.elements.addOwn });
    assert.equal(env.elements.addOwnRow.hidden, true);

    // Generator settings outside the allowed range are refused and not stored.
    env.elements.genLength.dispatch("input", { target: { value: "0" } });
    assert.equal(env.elements.output.className, "error");
    assert.equal(env.stored.pmGenerator, undefined);
    env.elements.genAmbiguous.dispatch("change", { target: { checked: true } });
    assert.equal(env.stored.pmGenerator.excludeAmbiguous, true);

    // Clipboard and lock failures are reported, never silent.
    await env.elements.copyExtensionId.dispatch("click");
    assert.match(env.elements.output.innerText, /Could not copy/);
    await env.elements.lockBtn.dispatch("click");
    assert.match(env.elements.output.innerText, /Could not reach the desktop app/);

    // An item type this popup does not know still gets generic labels.
    env.elements.vaultQuery.value = "odd";
    await env.page.searchVault();
    assert.equal(env.elements.vaultResults.children.length, 1);

    // Configured keyboard shortcuts are listed in the footer.
    env.context.chrome.commands = { getAll(callback) { callback([{ name: "fill-login", shortcut: "Ctrl+Shift+L" }]); } };
    env.documentListeners.get("DOMContentLoaded")();
    assert.equal(env.elements.shortcuts.textContent, "Shortcuts — Fill login: Ctrl+Shift+L");
});

test("popup searches the whole vault and copies results through the desktop service", async () => {
    const responses = {
        getStatus: { native: true, running: true, locked: false },
        popupLogins: { success: true, site: "https://example.com", items: [] },
        popupSearch: { success: true, total: 3, items: [
            { id: 9, name: "Bank", username: "me", kind: "login", site: "https://bank.example" },
            { id: 10, name: "Wi-Fi", username: "", kind: "wifi", site: "" },
        ] },
        popupCopyItem: { success: true, data: "Password copied. The clipboard clears in 15 seconds." },
    };
    const env = await popupEnvironment(responses);
    await settle();
    assert.equal(env.elements.vaultSearch.hidden, false);
    env.elements.vaultQuery.value = "b";
    await env.page.searchVault();
    assert.equal(env.messages.some(message => message.action === "popupSearch"), false, "one letter does not search");
    env.elements.vaultQuery.value = "ba";
    await env.page.searchVault();
    assert.equal(env.elements.vaultResults.children.length, 2);
    assert.match(env.elements.vaultEmpty.textContent, /Showing 2 of 3/);
    const bankButtons = env.elements.vaultResults.children[0].children[1].children;
    assert.deepEqual(bankButtons.map(button => button.textContent), ["Copy username", "Copy password", "Open"]);
    // "Open" hands the item to the desktop app for viewing and editing.
    await bankButtons[2].dispatch("click");
    assert.equal(env.messages.at(-1).action, "openDesktop");
    assert.equal(env.messages.at(-1).id, 9);
    await bankButtons[1].dispatch("click");
    assert.equal(env.messages.at(-1).action, "popupCopyItem");
    assert.equal(env.messages.at(-1).id, 9);
    assert.match(env.elements.output.innerText, /clears in 15/);
    await bankButtons[0].dispatch("click");
    assert.equal(env.context.copied, undefined, "usernames are copied by the desktop app too");
    assert.equal(env.messages.at(-1).field, "username");
    // Typed items use their own labels from the shared item profiles.
    assert.equal(env.elements.vaultResults.children[1].children[1].children[0].textContent, "Copy Wi-Fi password");
    responses.popupSearch = { success: true, total: 0, items: [] };
    await env.page.searchVault();
    assert.match(env.elements.vaultEmpty.textContent, /No items match/);
    responses.popupSearch = { success: false, error: "Search failed hard" };
    await env.page.searchVault();
    assert.match(env.elements.vaultEmpty.textContent, /Search failed hard/);
});

test("popup handles lost connections, uncertain saves, and offline copying explicitly", async () => {
    const responses = {
        getStatus: { native: true, running: true, locked: false },
        popupLogins: { success: true, site: "https://example.com", items: [] },
        popupSave: { success: false, uncertain: true, error: "timed out" },
    };
    const env = await popupEnvironment(responses);
    await settle();
    env.elements.addForm.hidden = true;
    await env.elements.addLoginBtn.dispatch("click");
    env.elements.addName.value = "New";
    await env.elements.addForm.dispatch("submit");
    assert.match(env.elements.output.innerText, /may have completed/);
    assert.equal(env.elements.addForm.hidden, true, "the form closes so the save is not repeated");

    // A failed status check turns actions off instead of trusting the cached state.
    responses.getStatus = { success: false, error: "worker gone" };
    await env.page.refreshStatus();
    assert.equal(env.elements.statusText.innerText, "Reconnecting…");
    assert.equal(env.elements.siteSection.hidden, true);
    assert.equal(env.elements.vaultSearch.hidden, true);

    // With no desktop service, copying a generated password needs a second click.
    await env.elements.genCopy.dispatch("click");
    assert.equal(env.context.copied, undefined);
    assert.match(env.elements.output.innerText, /again to copy anyway/);
    await env.elements.genCopy.dispatch("click");
    assert.equal(env.context.copied, env.elements.genValue.textContent);
});

test("popup clears an unsaved login on lock, marks stale searches, and reconnects", async () => {
    const responses = {
        getStatus: { native: true, running: true, locked: false },
        popupLogins: { success: true, site: "https://example.com", items: [] },
        popupSearch: { success: true, total: 1, items: [{ id: 1, name: "Bank", username: "me", kind: "login", site: "" }] },
    };
    const env = await popupEnvironment(responses);
    await settle();
    // Closing the form returns focus to the button that opened it.
    await env.elements.addLoginBtn.dispatch("click");
    await env.elements.addCancel.dispatch("click");
    assert.equal(env.elements.addLoginBtn.focused, true);
    // A draft left open is erased, with a notice, when the vault locks.
    await env.elements.addLoginBtn.dispatch("click");
    env.elements.addUsername.value = "me";
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: true } });
    assert.equal(env.elements.addForm.hidden, true);
    assert.equal(env.elements.addUsername.value, "");
    assert.match(env.elements.output.innerText, /cleared because the vault locked/);
    // Unlocking again: typing marks earlier results stale until the new search answers.
    env.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: false } });
    env.elements.vaultQuery.value = "ba";
    await env.page.searchVault();
    assert.equal(env.elements.vaultResults.children.length, 1);
    env.elements.vaultQuery.value = "ban";
    await env.elements.vaultQuery.dispatch("input");
    assert.equal(env.elements.vaultResults.children.length, 0);
    assert.match(env.elements.vaultEmpty.textContent, /Searching/);
    env.elements.vaultQuery.value = "b";
    await env.elements.vaultQuery.dispatch("input");
    assert.equal(env.elements.vaultEmpty.hidden, true);

    // A lost worker connection offers Reconnect, which recovers once status answers.
    const broken = await popupEnvironment({ getStatus: { success: false, error: "worker gone" } });
    assert.equal(broken.elements.reconnectBtn.hidden, false);
    Object.assign(broken.context.chrome.runtime, {
        sendMessage(message, callback) {
            broken.messages.push(message);
            callback({ native: true, running: true, locked: true });
        },
    });
    await broken.elements.reconnectBtn.dispatch("click");
    await settle();
    assert.equal(broken.elements.reconnectBtn.hidden, true);
    assert.match(broken.elements.output.innerText, /Reconnected/);

    // The worker lease announces its own reconnection; the popup then asks for
    // status once instead of retrying on a timer.
    const restarted = await popupEnvironment({ getStatus: { success: false, error: "worker gone" } });
    assert.equal(restarted.elements.statusText.innerText, "Reconnecting…");
    const asked = restarted.messages.filter(message => message.action === "getStatus").length;
    Object.assign(restarted.context.chrome.runtime, {
        sendMessage(message, callback) {
            restarted.messages.push(message);
            callback({ native: true, running: true, locked: true });
        },
    });
    restarted.windowListeners.get("pm-worker-connected")();
    await settle();
    assert.equal(restarted.messages.filter(message => message.action === "getStatus").length, asked + 1);
    assert.equal(restarted.elements.statusText.innerText, "Locked");
    assert.equal(restarted.elements.reconnectBtn.hidden, true);
});

test("popup explains insecure pages and guides setup when disconnected", async () => {
    const env = await popupEnvironment({
        getStatus: { native: true, running: true, locked: false },
        popupLogins: { success: true, site: null, reason: "insecure", host: "http://router.local", items: [] },
    });
    await settle();
    assert.match(env.elements.siteEmpty.textContent, /not encrypted/);
    assert.equal(env.elements.addLoginBtn.hidden, true);

    const setup = await popupEnvironment({ getStatus: { native: false } });
    assert.match(setup.elements.setupCommand.textContent, /pm native-host install --browser/);
    await setup.elements.copySetupCommand.dispatch("click");
    assert.equal(setup.context.copied, setup.elements.setupCommand.textContent);
    await setup.elements.retryBtn.dispatch("click");
    assert.match(setup.elements.output.innerText, /Still not connected/);

    const broken = await popupEnvironment({ getStatus: { success: false, error: "worker gone" } });
    assert.match(broken.elements.nativeHint.textContent, /reconnecting automatically/);
});

test("popup generator falls back to defaults and reports clipboard failures", async () => {
    const env = await popupEnvironment({
        getStatus: { native: true },
        clipboardFails: true,
        storage: { pmGenerator: { symbolSet: "", uppercase: false, lowercase: false, digits: false } }
    });
    assert.equal(env.elements.genValue.textContent.length, 20);
    await env.elements.genCopy.dispatch("click");
    assert.match(env.elements.output.innerText, /copy anyway/);
    await env.elements.genCopy.dispatch("click");
    assert.match(env.elements.output.innerText, /Could not copy/);
    assert.equal(env.elements.neverSave.hidden, true);
    const fresh = await popupEnvironment({ getStatus: { native: true }, storage: { pmGenerator: "x" } });
    assert.equal(fresh.elements.genValue.textContent.length, 20);
    fresh.elements.genValue.textContent = "";
    await fresh.elements.genCopy.dispatch("click");
    assert.equal(fresh.context.copied, undefined);
});

test("passkey prompt shows the browser-reported site and sends only explicit choices", async () => {
    const ids = ["title", "destination", "status", "choices", "confirm", "fallback", "cancel", "verify", "verifyHint", "confirmInDesktop", "openDesktop"];
    const prompt = async (data, completion = { success: true }, query = "?token=t1") => {
        const env = environment(ids, { getPasskeyPromptData: data, completePasskeyPrompt: completion }, query);
        env.elements.verify.hidden = true;
        execute("passkey_prompt.js", env.context);
        await settle();
        return env;
    };
    const site = { success: true, origin: "https://login.example.com", rp: "example.com", locked: false, canConfirm: true };
    for (const [data, expectedTitle] of [
        [{ ...site, kind: "get", user: "", choices: [{ id: 3, userName: "alice", displayName: "Alice" }, { id: 4, userName: "bob", displayName: "bob" }] },
            "Sign in with a passkey"],
        [{ ...site, kind: "create", user: "alice", choices: [] }, "Save a passkey"],
    ]) {
        const env = await prompt(data);
        assert.equal(env.elements.title.textContent, expectedTitle);
        assert.match(env.elements.destination.textContent, /login\.example\.com/);
        assert.equal(env.elements.confirm.disabled, false);
        if (data.kind === "get") {
            assert.equal(env.elements.choices.children.length, 2);
            const [, second] = env.elements.choices.children;
            second.children[0].dispatch("change");
            assert.equal(second.children[1].textContent, "bob");
            assert.equal(env.elements.choices.children[0].children[1].textContent, "Alice (alice)");
        }
        env.elements.confirm.dispatch("click", { isTrusted: false });
        await settle();
        assert.equal(env.messages.some(message => message.action === "completePasskeyPrompt"), false);
        // Optional proof by default; nothing is ever typed into this window.
        assert.equal(env.elements.verify.hidden, false);
        assert.equal(env.elements.confirmInDesktop.checked, false);
        assert.match(env.elements.verifyHint.textContent, /Optional/);
        env.elements.confirmInDesktop.checked = data.kind === "get";
        env.elements.confirm.dispatch("click", { isTrusted: true });
        await settle();
        const completion = env.messages.find(message => message.action === "completePasskeyPrompt");
        assert.equal(completion.selection.confirmInDesktop, data.kind === "get" ? true : undefined);
        assert.equal("password" in completion.selection, false);
        assert.equal(completion.token, "t1");
        assert.equal(completion.selection.action, "confirm");
        if (data.kind === "get") assert.equal(completion.selection.id, 4);
        assert.equal(env.context.closed, true);
    }

    const locked = await prompt({ ...site, kind: "create", origin: "not a url", user: "a", locked: true, choices: [] },
        { success: false, error: "Passkey request expired" }, "?token=t2");
    assert.match(locked.elements.status.textContent, /locked/);
    assert.equal(locked.elements.openDesktop.hidden, false);
    locked.elements.openDesktop.dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(locked.messages.at(-1).action, "openDesktop");
    assert.match(locked.elements.status.textContent, /Could not contact the extension worker/, "a failed launch is shown");
    // Unlocking elsewhere looks the request up again.
    locked.runtimeListener()({ action: "statusChanged", status: { native: true, running: true, locked: false } });
    await settle();
    assert.equal(locked.messages.at(-1).refresh, true);
    assert.equal(locked.elements.confirm.disabled, true);
    locked.elements.fallback.dispatch("click");
    await settle();
    assert.equal(locked.messages.at(-1).selection.action, "fallback");
    assert.equal(locked.elements.status.textContent, "Passkey request expired");
    assert.equal(locked.elements.cancel.disabled, false);
    locked.elements.cancel.dispatch("click");
    await settle();
    assert.equal(locked.messages.at(-1).selection.action, "cancel");

    // Required proof: the box is checked and fixed; a refusal can be retried.
    const required = await prompt({ ...site, kind: "create", user: "a", verification: "required", choices: [] },
        { success: false, error: "Refused in the desktop app." }, "?token=t4");
    assert.equal(required.elements.confirmInDesktop.checked, true);
    assert.equal(required.elements.confirmInDesktop.disabled, true);
    assert.match(required.elements.verifyHint.textContent, /requires/);
    required.elements.confirm.dispatch("click", { isTrusted: true });
    assert.match(required.elements.status.textContent, /desktop app/);
    assert.equal(required.elements.cancel.disabled, false, "cancel stays available while waiting");
    await settle();
    assert.equal(required.elements.status.textContent, "Refused in the desktop app.");
    assert.equal(required.elements.confirm.disabled, false, "the person can try again");

    const discouraged = await prompt({ ...site, kind: "create", user: "a", verification: "discouraged", choices: [] }, undefined, "?token=t5");
    assert.equal(discouraged.elements.verify.hidden, true);

    // A vault with no master password or PIN: no proof offered; required sites are explained.
    const plain = await prompt({ ...site, kind: "create", user: "a", canConfirm: false, choices: [] }, undefined, "?token=t6");
    assert.equal(plain.elements.verify.hidden, true);
    assert.equal(plain.elements.confirm.disabled, false, "presence-only registration still works");
    const strict = await prompt({ ...site, kind: "create", user: "a", canConfirm: false, verification: "required", choices: [] }, undefined, "?token=t7");
    assert.equal(strict.elements.verify.hidden, true);
    assert.match(strict.elements.status.textContent, /passkey PIN.*another passkey provider/);
    assert.equal(strict.elements.confirm.disabled, true);

    const expired = environment(ids, { getPasskeyPromptData: { success: false, error: "Passkey request expired" } }, "?token=t3");
    execute("passkey_prompt.js", expired.context);
    await settle();
    assert.equal(expired.elements.status.textContent, "Passkey request expired");
});

test("credential prompt can update a login saved for another site, adding this site", async () => {
    const env = await credentialPromptEnvironment({
        getCredentialPromptData: { success: true, data: {
            site: "https://login.example.com", message: "Would you like to save these credentials?",
            suggestedName: "login.example.com", username: "alice", askForUsername: false, hasAccounts: false,
            updateTarget: null
        } },
        searchCredentialTargets: { success: true, items: [
            { id: 7, name: "Example", username: "alice", site: "https://www.example.com" }
        ] },
        chooseCredentialTarget: { success: true, data: {
            site: "https://login.example.com", message: "Update the saved password for “Example”.",
            suggestedName: "login.example.com", username: "alice", askForUsername: false, hasAccounts: true,
            preferUpdate: true, updateTarget: { id: 7, name: "Example", username: "alice", addSite: true },
            updateNote: "This site's address will be added to “Example”."
        } }
    });
    assert.equal(env.elements.update.hidden, true, "no saved login matches this site yet");
    env.elements.chooseOther.dispatch("click", { isTrusted: true });
    assert.equal(env.elements.chooser.hidden, false);

    // Enter in the search box must never submit the save-as-new form.
    let prevented = false;
    env.elements.targetSearch.dispatch("keydown", { key: "Enter", preventDefault() { prevented = true; } });
    assert.equal(prevented, true);
    assert.equal(env.messages.some(message => message.action === "completeCredentialPrompt"), false);

    env.elements.targetSearch.value = "exam";
    env.elements.targetSearch.dispatch("input");
    await new Promise(resolve => setTimeout(resolve, 250));
    await settle();
    const search = env.messages.find(message => message.action === "searchCredentialTargets");
    assert.deepEqual({ token: search.token, query: search.query }, { token: "prompt-token", query: "exam" });
    const result = env.elements.targetResults.children[0].children[0];
    assert.match(result.children[1].textContent, /alice · https:\/\/www.example.com/);

    result.dispatch("click", { isTrusted: false });
    await settle();
    assert.equal(env.messages.some(message => message.action === "chooseCredentialTarget"), false);
    result.dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(env.messages.at(-1).action, "chooseCredentialTarget");
    assert.equal(env.messages.at(-1).entryId, 7);
    assert.equal(env.elements.update.hidden, false);
    assert.equal(env.elements.update.className, "primary");
    assert.equal(env.elements.update.textContent, "Update “Example”");
    assert.match(env.elements.updateNote.textContent, /address will be added/);
    assert.equal(env.elements.chooser.hidden, true);

    env.elements.update.dispatch("click", { isTrusted: true });
    await settle();
    assert.equal(env.messages.at(-1).selection.action, "update");
});
