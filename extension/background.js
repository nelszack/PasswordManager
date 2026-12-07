"use strict";
// Service-worker entry. scripts/build_extension.cjs bundles it with its
// dependencies into background_runtime.js, which both browsers load.
const PasswordManagerCommandContract = require("./command_contract.js");
const PasswordManagerSecurity = require("./background_security.js");
const PasswordManagerBackgroundState = require("./background_state.js");
const PasswordManagerCredentialPrompt = require("./credential_prompt_state.js");
const PasswordManagerNativeProtocol = require("./native_protocol.js");
const PasswordManagerPendingCredentials = require("./pending_credentials.js");
const PasswordManagerBackgroundNative = require("./background_native.js");
const PasswordManagerBackgroundStatus = require("./background_status.js");
const PasswordManagerBackgroundPending = require("./background_pending.js");
const PasswordManagerBackgroundPickers = require("./background_pickers.js");
const PasswordManagerBackgroundPrompts = require("./background_prompts.js");
const PasswordManagerBackgroundRouter = require("./background_router.js");
const PasswordManagerDuoDetection = require("./duo_detection.js");
const PasswordManagerBackgroundDuo = require("./background_duo.js");
const PasswordManagerBackgroundPasskeys = require("./background_passkeys.js");
const PasswordManagerBackgroundPopup = require("./background_popup.js");
const PasswordManagerPages = require("./background_windows.js");

// Wire dependencies once; each service owns its maps and lifecycle rules.
const native = PasswordManagerBackgroundNative.create({
    chrome,
    protocol: PasswordManagerNativeProtocol,
    contract: PasswordManagerCommandContract,
    crypto,
    setTimeout,
    clearTimeout,
    onDisconnect: () => invalidateAll(),
    onUnresolvedChange: () => status.operationsChanged(),
});
// The one way to end every pending decision: on lock, disconnect, a lost
// session or an unavailable vault. Each decision service keeps its decisions in
// a background_windows.js registry and says which survive (a save in flight).
function invalidateAll() {
    for (const service of [pickers, prompts, duo, passkeys, popup]) service.invalidate();
}
const pendingCredentials = PasswordManagerBackgroundPending.create({
    chrome,
    security: PasswordManagerSecurity,
    records: PasswordManagerPendingCredentials,
    setTimeout,
});
const duo = PasswordManagerBackgroundDuo.create({
    chrome,
    security: PasswordManagerSecurity,
    protocol: PasswordManagerNativeProtocol,
    detection: PasswordManagerDuoDetection,
    nativeRequest: native.request,
    // Duo pages report challenges every few seconds; reuse a recent status.
    refreshStatus: () => status.recent(10_000),
    crypto,
    setTimeout,
    clearTimeout,
});
const pickers = PasswordManagerBackgroundPickers.create({
    chrome,
    security: PasswordManagerSecurity,
    protocol: PasswordManagerNativeProtocol,
    nativeRequest: native.request,
    crypto,
    setTimeout,
    clearTimeout,
    onLoginSelected: duo.rememberLogin,
});
const prompts = PasswordManagerBackgroundPrompts.create({
    chrome,
    security: PasswordManagerSecurity,
    promptState: PasswordManagerCredentialPrompt,
    pendingCredentials,
    matchesFilledLogin: pickers.matchesFilledLogin,
    nativeRequest: native.request,
    reconcile: native.reconcile,
    refreshStatus: () => status.refresh(),
    crypto,
    setTimeout,
    clearTimeout,
    onLoginContext: duo.rememberLogin,
});
const passkeys = PasswordManagerBackgroundPasskeys.create({
    chrome,
    security: PasswordManagerSecurity,
    nativeRequest: native.request,
    currentStatus: () => status.current(),
    crypto,
    setTimeout,
    clearTimeout,
});
const popup = PasswordManagerBackgroundPopup.create({
    chrome,
    security: PasswordManagerSecurity,
    protocol: PasswordManagerNativeProtocol,
    nativeRequest: native.request,
    crypto,
    setTimeout,
    rememberFilled: pickers.rememberFilled,
    currentStatus: () => status.current(),
    knownStatus: () => status.known(),
    pendingOperations: native.unresolved,
});
const manifest = chrome.runtime.getManifest();
const status = PasswordManagerBackgroundStatus.create({
    chrome,
    nativeRequest: native.request,
    subscribeStatus: native.subscribeStatus,
    state: PasswordManagerBackgroundState,
    version: manifest.version_name || manifest.version,
    protocolVersion: PasswordManagerCommandContract.protocolVersion,
    setInterval,
    clearInterval,
    closeIdle: native.closeIdle,
    setTimeout,
    clearTimeout,
    pendingOperations: native.unresolved,
    invalidate: invalidateAll,
    cleanupExpired: () => {
        pendingCredentials.cleanup().catch(() => {});
    },
});
// Secret-bearing decisions do not survive a worker restart. Close their orphan views
// before accepting new requests; no plaintext decision data is restored from storage.
const startup = new Promise(resolve => {
    if (!chrome.windows.getAll) {
        resolve();
        return;
    }
    chrome.windows.getAll({ populate: true }, windows => {
        const promptPaths = PasswordManagerPages.DECISION_PAGES.map(path => chrome.runtime.getURL(path));
        for (const window of windows || []) {
            for (const tab of window.tabs || []) {
                if (promptPaths.some(path => tab.url?.split(/[?#]/)[0] === path)) {
                    // A restored decision can share a normal browser window with
                    // unrelated tabs. Removing its tab closes an otherwise empty popup.
                    chrome.tabs.remove(tab.id, () => void chrome.runtime.lastError);
                }
            }
        }
        resolve();
    });
});
const router = PasswordManagerBackgroundRouter.create({
    chrome,
    security: PasswordManagerSecurity,
    contract: PasswordManagerCommandContract,
    nativeRequest: native.request,
    reconcile: native.reconcile,
    pendingOperations: native.unresolved,
    acknowledgeUnknown: native.acknowledgeUnknown,
    startup,
    refreshStatus: status.refresh,
    currentStatus: status.current,
    invalidateAll,
    pickers,
    prompts,
    pendingCredentials,
    duo,
    passkeys,
    popup,
});
// A window belongs to at most one decision registry.
chrome.windows.onRemoved.addListener(windowId => {
    [duo, prompts, passkeys, pickers].some(service => service.windowRemoved(windowId));
});
status.start();
// Per-site generator settings were retired; every site uses pmGenerator. Remove
// the stale key once, when an older version is updated.
chrome.runtime.onInstalled.addListener(details => {
    if (details?.reason === "update") chrome.storage.local.remove?.("pmGeneratorsByOrigin");
});

// Browser tests reach these services from the worker console, as they did when
// the worker ran as separate scripts. Only extension code shares this global.
globalThis.passwordManagerWorker = { prompts, status };
