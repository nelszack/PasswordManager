#!/usr/bin/env node

const fs = require("node:fs");

const logPath = process.env.PM_E2E_NATIVE_LOG;
const mode = process.env.PM_E2E_NATIVE_MODE || "normal";
let locked = mode === "locked";
let buffered = Buffer.alloc(0);
let accounts = JSON.parse(process.env.PM_E2E_NATIVE_ACCOUNTS || "[]").map(item => ({ revision: 1, kind: "login", urls: [], username: null, has_totp: false, has_duo: false, ...item }));
const autofillItems = JSON.parse(process.env.PM_E2E_NATIVE_AUTOFILL_ITEMS || "[]");
const contract = require("../command_contract.js");
const statePath = logPath ? `${logPath}.state.json` : null;
let activeRequest, outcomes = {};
// Plays pm-bridge's per-request deadline, shortened so failure tests stay quick.
const DEADLINE_MS = 1000;
let duoRequests = JSON.parse(process.env.PM_E2E_NATIVE_DUO_REQUESTS || "[]");
// Listing pages, as the bridge's ItemPage: filtered by one-time code and search
// text, then cut into pages. The real host bounds pages by bytes and signs its
// cursors; here a cursor is the next offset with a dummy signature.
const PAGE_ITEMS = Number(process.env.PM_E2E_NATIVE_PAGE_ITEMS || 500);
function listingPage(request, items) {
    const needle = String(request.query || "").trim().toLowerCase();
    const matching = items.filter(item => (!request.authenticator || item.has_totp)
        && (!needle || [item.name, item.username, ...(item.urls || [])]
            .some(value => value && String(value).toLowerCase().includes(needle))));
    const offset = request.cursor ? parseInt(request.cursor.split(".")[0], 16) : 0;
    const page = matching.slice(offset, offset + PAGE_ITEMS);
    const end = offset + page.length;
    return { items: page, total: matching.length,
        ...(end < matching.length ? { cursor: `${end.toString(16)}.${"0".repeat(32)}` } : {}) };
}

function write(response) {
    // "protocol-mismatch" plays a host from another release: reachable but incompatible.
    response.protocolVersion = contract.protocolVersion + (mode === "protocol-mismatch" ? 1 : 0);
    if (!locked) response.sessionId = "a".repeat(64);
    if (activeRequest?.operationId && contract.operations[activeRequest.action]?.mutates) {
        const operationId = activeRequest.operationId;
        const outcome = { operationId, state: response.success ? "committed" : "failed", revision: null };
        outcomes[operationId] = outcome;
        response.operation = outcome;
        if (statePath) fs.writeFileSync(statePath, JSON.stringify({ locked, accounts, duoRequests, outcomes }));
        if (mode === "lost-save" && activeRequest.action === "saveCredentials") {
            // The service committed but its reply never came: the bridge answers
            // at the deadline that the change may have completed.
            const { id } = activeRequest;
            setTimeout(() => send({ id, success: false, uncertain: true, operationId, protocolVersion: response.protocolVersion,
                error: "The password manager did not answer in time. The change may have completed; review the operation outcome before retrying." }), DEADLINE_MS);
            return;
        }
    }
    send(response);
}

function send(response) {
    const payload = Buffer.from(JSON.stringify(response));
    const length = Buffer.alloc(4);
    length.writeUInt32LE(payload.length);
    process.stdout.write(Buffer.concat([length, payload]));
}

// What the bridge answers when the service never replies.
function timedOut(request) {
    setTimeout(() => {
        activeRequest = null;
        write({ id: request.id, success: false, error: "The password manager did not answer in time." });
    }, DEADLINE_MS);
}

function handle(request) {
    activeRequest = request;
    if (statePath && fs.existsSync(statePath)) {
        ({ locked, accounts, duoRequests, outcomes } = JSON.parse(fs.readFileSync(statePath, "utf8")));
    }
    if (logPath) {
        fs.appendFileSync(logPath, `${JSON.stringify(request)}\n`);
    }
    if (request.action === "cancel") {
        write({ id: request.id, success: true, data: "Status updates stopped." });
    } else if (request.action === "operationStatus") {
        write({ id: request.id, success: true, data: outcomes[request.operationId] || { operationId: request.operationId, state: "unknown", revision: null } });
    } else if (request.action === "statusEvents" && process.env.PM_E2E_NATIVE_STATUS_EVENTS === "1") {
        // Opt-in, as a current host: the subscription's first record is the status.
        write({ id: request.id, success: true, nativeVersion: "0.1.0", data: { locked, version: "0.1.0", warning: null } });
    } else if (request.action === "status") {
        write({
            id: request.id,
            success: true,
            nativeVersion: "0.1.0",
            data: { locked, version: "0.1.0", warning: null }
        });
    } else if (["getLoginItems", "getLoginItem", "getDuoItems"].includes(request.action)) {
        if (mode === "timeout") return timedOut(request);
        if (locked) {
            write({ id: request.id, success: false, error: "Vault is locked" });
            return;
        }
        let matches = request.action === "getDuoItems"
            ? accounts.filter(account => account.has_duo === true && account.duo_origin === request.domain)
                .map(({ password, ...summary }) => summary)
            : accounts.filter(account => !account.domain || account.domain === request.domain);
        if (request.action === "getLoginItems") matches = matches.map(({ password, domain, duo_origin, ...summary }) => ({
            ...summary, urls: summary.urls?.length ? summary.urls : domain ? [domain] : [] }));
        if (request.action === "getLoginItem") {
            matches = matches.filter(account => account.id === request.entryId);
            write(matches.length ? { id: request.id, success: true, data: matches[0] }
                : { id: request.id, success: false, error: "Not found." });
        } else {
            // As the real host: a site with nothing saved is an empty list, never an error.
            write({ id: request.id, success: true,
                data: request.action === "getLoginItems" ? listingPage(request, matches) : matches });
        }
    } else if (request.action === "searchItems") {
        if (locked) {
            write({ id: request.id, success: false, error: "Vault is locked" });
            return;
        }
        const query = String(request.query).toLowerCase();
        const items = accounts
            .filter(account => [account.name, account.username, account.domain, ...(account.urls || [])]
                .some(value => value && String(value).toLowerCase().includes(query)))
            .map(({ password, domain, duo_origin, ...summary }) => ({
                ...summary,
                urls: summary.urls?.length ? summary.urls : domain ? [domain] : []
            }));
        write({ id: request.id, success: true, data: { items, total: items.length } });
    } else if (request.action === "reviewLoginSave") {
        if (mode === "timeout") return timedOut(request);
        if (locked) {
            write({ id: request.id, success: false, error: "Vault is locked" });
            return;
        }
        // As the vault's rule (crates/pm-core/src/vault/browser.rs): usernames ignore case and surrounding space.
        const username = String(request.username || "").trim().toLowerCase();
        const same = account => Boolean(username) && String(account.username || "").trim().toLowerCase() === username;
        const site = accounts.filter(account => !account.domain || account.domain === request.domain);
        const summary = ({ password, ...rest }) => rest;
        const saved = site.find(account => account.password === request.password && (!username || same(account)));
        const matches = site.filter(same);
        const target = matches[0] || site[0];
        write({ id: request.id, success: true, data: {
            alreadySaved: saved ? summary(saved) : null,
            candidates: site.map(summary),
            usernameMatches: matches.map(account => account.id),
            target: target ? summary(target) : null,
            preferUpdate: !username && site.length === 1
        } });
    } else if (request.action === "lock") {
        locked = true;
        write({ id: request.id, success: true, data: "Locked" });
    } else if (request.action === "duoRequests") {
        write({ id: request.id, success: true, data: duoRequests.filter(r => r.entryId === request.entryId) });
    } else if (request.action === "duoRespond") {
        if (process.env.PM_E2E_NATIVE_DUO_ERROR) {
            write({ id: request.id, success: false, error: process.env.PM_E2E_NATIVE_DUO_ERROR });
            return;
        }
        duoRequests = duoRequests.filter(r => r.id !== request.requestId || r.entryId !== request.entryId);
        write({ id: request.id, success: true, data: request.approve ? "Approved" : "Denied" });
    } else if (request.action === "getAutofillItems") {
        const items = autofillItems.filter(item => item.kind === request.kind)
            .map(({ id, name, kind, username }) => ({ id, revision: 1, name, kind, username: username || null, urls: [], has_totp: false, has_duo: false }));
        write({ id: request.id, success: true, data: listingPage(request, items) });
    } else if (request.action === "getAutofillItem") {
        const item = autofillItems.find(item => item.id === request.entryId);
        write(item ? { id: request.id, success: true, data: { revision: 1, username: null, values: {}, ...item } }
            : { id: request.id, success: false, error: "Not found." });
    } else if (request.action === "saveCredentials") {
        accounts.push({
            id: 7 + accounts.length, revision: 1, kind: "login", urls: [request.domain], has_duo: false,
            name: request.name,
            username: request.username,
            password: request.password,
            has_totp: false,
            domain: request.domain
        });
        write({ id: request.id, success: true, data: "Saved." });
    } else if (request.action === "updateCredentials") {
        accounts = accounts.map(account => account.id === request.entryId
            ? { ...account, revision: account.revision + 1, username: request.username, password: request.password }
            : account);
        write({ id: request.id, success: true, data: "Saved." });
    } else if (request.action === "getTotp") {
        write({
            id: request.id,
            success: true,
            data: { mode: "totp", code: "123456", expires_in: 24, counter: null }
        });
    } else {
        write({ id: request.id, success: false, error: "Unsupported test action" });
    }
}

process.stdin.on("data", chunk => {
    buffered = Buffer.concat([buffered, chunk]);
    while (buffered.length >= 4) {
        const length = buffered.readUInt32LE(0);
        if (buffered.length < length + 4) return;
        const payload = buffered.subarray(4, length + 4);
        buffered = buffered.subarray(length + 4);
        try {
            handle(JSON.parse(payload.toString("utf8")));
        } catch (error) {
            write({ id: null, success: false, error: error.message });
        }
    }
});
