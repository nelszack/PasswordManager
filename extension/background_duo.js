const vaultItems = require("./vault_items.js");
const vaultStatus = require("./background_state.js");
module.exports.create = function create({ chrome, security, protocol, detection, nativeRequest, refreshStatus, crypto, setTimeout, clearTimeout }) {
    // Sessions are keyed by document (tab, frame, document); a session holds a
    // window token only while its Duo window is open. Ending that window's
    // decision leaves the session, whose requests then count as dismissed.
    const sessions = new Map(),
        windows = require("./background_windows.js").create({
            chrome,
            security,
            page: "duo_prompt.html",
            setTimeout,
            clearTimeout,
            unavailable: "Could not open Duo window",
            onEnd: session => {
                session.token = null;
            },
            onWindowRemoved: session => dismiss(session),
        }),
        recentLogins = new Map(),
        observers = new Map(),
        // Documents whose origins have no Duo-enrolled login. Their content
        // loop keeps reporting challenges; skip repeated vault lookups.
        // Short-lived: enrolling Duo in another app changes no session here.
        unenrolled = new Map();
    const unenrolledLifetime = 10_000;
    let generation = 0;
    const lifetime = 5 * 60_000;
    const keyFor = sender => JSON.stringify([sender.tab.id, sender.frameId, sender.documentId]);
    const requestKey = r => JSON.stringify([r.entryId, r.id, r.fingerprint]);
    const trusted = windows.owns;

    // Content scripts watch for a challenge only in Duo-hosted documents and in
    // documents armed here (content_duo.js). A Duo-enrolled login selected or
    // submitted in a tab arms that tab's top-level document for five minutes:
    // the current document at once ("pmDuoArm"), and every later top-level
    // document of the tab when it starts and asks (armState). Asking costs one
    // message per top-level document and no native request; it replaces a
    // tabs.onUpdated listener, which woke the worker for every title, favicon
    // and audio change in any tab, and webNavigation, which needs another
    // permission and cannot leave out subframes when it registers.
    //
    // Armed tabs are kept in storage.session (trusted extension contexts only:
    // nothing calls setAccessLevel), so a worker stopped between the sign-in and
    // the Duo step still arms the next document and still finds the login for a
    // Duo-hosted redirect. Every change to them waits for the stored ones to be
    // read, so a change made meanwhile is applied to, and saved with, the full set.
    const ARM_RETRIES = 4,
        ARM_RETRY_MS = 500,
        ARMED_KEY = "pmDuoArmedTabs";
    const session = chrome.storage?.session;
    const armed = tabId => recentLogins.get(tabId)?.expiresAt > Date.now();
    function arm(tabId, retries = ARM_RETRIES) {
        if (!armed(tabId)) return;
        Promise.resolve()
            // The document checks the login's origin itself: the tab may have
            // moved on to another site since the sign-in.
            .then(() => {
                const record = recentLogins.get(tabId);
                return chrome.tabs.sendMessage(tabId, {
                    action: "pmDuoArm",
                    origin: record.origin,
                    remainingMs: record.expiresAt - Date.now(),
                });
            })
            .then(answer => {
                if (answer?.success !== true) throw new Error("Not armed");
            })
            // The sign-in page may be giving way to the next one; if the next
            // one starts first it asks for itself.
            .catch(() => {
                if (retries > 0) setTimeout(() => arm(tabId, retries - 1), ARM_RETRY_MS);
            });
    }
    function persistArmed() {
        session?.set({ [ARMED_KEY]: Object.fromEntries(recentLogins) }, () => {
            const error = chrome.runtime.lastError;
            if (error) console.warn("Password Manager: could not save Duo sign-in state:", error.message);
        });
    }
    function expireAt(tabId, record) {
        setTimeout(() => forgetLogin(tabId, record), Math.max(0, record.expiresAt - Date.now()));
    }
    const validItem = item =>
        Number.isSafeInteger(item?.id) &&
        typeof item.name === "string" &&
        (item.sessionId == null || typeof item.sessionId === "string");
    const validRecord = record =>
        typeof record?.origin === "string" &&
        Array.isArray(record.items) &&
        record.items.length > 0 &&
        record.items.every(validItem) &&
        (record.sessionId == null || typeof record.sessionId === "string") &&
        Number.isFinite(record.expiresAt) &&
        record.expiresAt > Date.now() &&
        record.expiresAt <= Date.now() + lifetime;
    let restoring = true;
    const restoreEpoch = generation;
    const restored = !session
        ? Promise.resolve()
        : new Promise(resolve => {
              session.get(ARMED_KEY, stored => {
                  const error = chrome.runtime.lastError;
                  if (error) console.warn("Password Manager: could not read Duo sign-in state:", error.message);
                  // A lock before the read discards what a previous worker left.
                  if (generation === restoreEpoch) {
                      for (const [key, record] of Object.entries(stored?.[ARMED_KEY] || {})) {
                          const tabId = Number(key);
                          if (!Number.isSafeInteger(tabId) || !validRecord(record)) continue;
                          recentLogins.set(tabId, record);
                          expireAt(tabId, record);
                      }
                  }
                  resolve();
              });
          }).finally(() => {
              restoring = false;
          });
    // Runs a change to the armed tabs after the stored ones are read, in call
    // order, unless the vault locked in the meantime.
    function afterRestore(change) {
        const run = () => {
            try {
                change();
            } catch (error) {
                console.error("Password Manager: Duo sign-in state change failed:", error);
            }
        };
        if (!restoring) return run();
        const epoch = generation;
        return restored.then(() => {
            if (epoch === generation) run();
        });
    }
    function forgetLogin(tabId, record) {
        if (record && recentLogins.get(tabId) !== record) return;
        if (recentLogins.delete(tabId)) persistArmed();
    }
    // Registered when the worker starts, so a restarted worker hears them too.
    // A replaced tab (prerendering) keeps its arming under its new ID.
    chrome.tabs.onReplaced?.addListener((addedTabId, removedTabId) => {
        afterRestore(() => {
            const record = recentLogins.get(removedTabId);
            if (!record) return;
            recentLogins.delete(removedTabId);
            recentLogins.set(addedTabId, record);
            persistArmed();
            expireAt(addedTabId, record);
            arm(addedTabId);
        });
    });
    chrome.tabs.onRemoved?.addListener(tabId => {
        afterRestore(() => forgetLogin(tabId));
    });
    // A top-level document asks when it starts whether its tab is armed.
    // Only a document of the sign-in's own origin is armed; another site the tab
    // moved on to, or an opaque origin, is not (a Duo-hosted page watches by
    // itself). A prerendered page asks once it is shown, as frame 0.
    async function armState(_request, sender) {
        const tabId = sender?.tab?.id;
        const origin = security.senderOrigin(sender);
        if (!Number.isInteger(tabId) || sender.frameId !== 0 || !origin) return { armed: false };
        await restored;
        const record = recentLogins.get(tabId);
        if (!armed(tabId) || record.origin !== origin) return { armed: false };
        return { armed: true, remainingMs: record.expiresAt - Date.now() };
    }
    // Arming recorded in another unlock session (a previous worker's) ends at
    // the first status that names the current session; the native checks would
    // refuse its requests anyway.
    function statusChanged(status) {
        if (!status?.sessionId) return;
        afterRestore(() => {
            let changed = false;
            for (const [tabId, record] of recentLogins) {
                if (record.sessionId && record.sessionId !== status.sessionId) {
                    recentLogins.delete(tabId);
                    changed = true;
                }
            }
            if (changed) persistArmed();
        });
    }

    // Accounts are vault_items.js summaries with the session that listed them.
    function rememberLogin({ sender, accounts }) {
        const items = accounts
            .filter(item => item.hasDuo === true)
            .map(({ id, name, sessionId }) => ({ id, name, sessionId }));
        if (!Number.isInteger(sender?.tab?.id)) return;
        const tabId = sender.tab.id;
        // A new login context can enroll a Duo-hosted page in this tab.
        for (const key of unenrolled.keys()) if (JSON.parse(key)[0] === tabId) unenrolled.delete(key);
        const origin = security.senderOrigin(sender);
        afterRestore(() => {
            if (!items.length) return forgetLogin(tabId);
            const record = { origin, items, sessionId: items[0].sessionId || null, expiresAt: Date.now() + lifetime };
            recentLogins.set(tabId, record);
            persistArmed();
            expireAt(tabId, record);
            // A sign-in that shows its Duo step without a page load.
            arm(tabId);
        });
    }
    function dismiss(session) {
        for (const r of session.requests) session.dismissed.add(requestKey(r));
        if (session.token) windows.end(session.token, "dismissed");
    }
    function discard(session) {
        dismiss(session);
        if (sessions.get(session.key) === session) sessions.delete(session.key);
    }
    function invalidate() {
        generation++;
        for (const session of sessions.values()) dismiss(session);
        sessions.clear();
        // Also clears armed tabs a previous worker left and this one has not read yet.
        if (recentLogins.size || restoring) {
            recentLogins.clear();
            persistArmed();
        }
        windows.invalidate();
        unenrolled.clear();
    }
    async function current(session) {
        if (sessions.get(session.key) !== session || session.expiresAt <= Date.now()) return false;
        try {
            const tab = await chrome.tabs.get(session.tabId);
            const state = await chrome.tabs.sendMessage(
                session.tabId,
                { action: "getDuoChallengeState" },
                { documentId: session.documentId }
            );
            return (
                sessions.get(session.key) === session &&
                session.expiresAt > Date.now() &&
                security.urlOrigin(tab.url) === session.topOrigin &&
                state?.active === true
            );
        } catch (_) {
            return false;
        }
    }
    async function lookup(origin, action = "getLoginItems") {
        const response = await nativeRequest(action, { domain: origin });
        const items = vaultItems.list(response).filter(item => item.hasDuo);
        return items.map(({ id, name }) => ({ id, name, sessionId: protocol.sessionId(response) }));
    }
    // A session whose login page went away is discarded.
    async function stillCurrent(session) {
        if (await current(session)) return;
        discard(session);
        throw new Error("Duo login page is no longer active");
    }
    async function poll(session) {
        if (session.decision.phase === "failed") throw new Error(session.decision.error);
        if (session.polling) return session.polling;
        session.polling = (async () => {
            await stillCurrent(session);
            const requests = [];
            for (const item of session.items) {
                const response = await nativeRequest("duoRequests", {
                    entryId: item.id,
                    expectedSession: item.sessionId,
                });
                if (!response.success) throw new Error(response.error || "Duo requests unavailable");
                if (!Array.isArray(response.data)) throw new Error("Invalid Duo request response");
                for (const r of response.data) {
                    if (r.expires_at * 1000 > Date.now())
                        requests.push({ ...r, entryId: item.id, entryName: item.name, sessionId: item.sessionId });
                }
            }
            await stillCurrent(session);
            session.requests = requests;
            const pending = new Set(requests.map(requestKey));
            for (const key of session.dismissed) if (!pending.has(key)) session.dismissed.delete(key);
            return requests;
        })().finally(() => {
            session.polling = null;
        });
        return session.polling;
    }
    async function beginObserve(_request, sender) {
        const origin = security.senderDocument(sender)?.origin;
        if (!origin) throw new Error("Invalid Duo page request");
        // A Duo-hosted redirect can depend on a login remembered by a previous worker.
        await restored;
        const key = keyFor(sender);
        const existing = sessions.get(key);
        // While a Duo window is open it polls for itself; a failed decision
        // waits for a new page. Either way the page loop has nothing to add.
        if (existing && (existing.token || existing.decision.phase === "failed")) return { success: true };
        if (unenrolled.get(key) > Date.now()) return { success: true };
        const epoch = generation;
        const status = await refreshStatus();
        if (epoch !== generation || !vaultStatus.unlocked(status)) return { success: true };
        for (const other of sessions.values()) {
            if (
                other.tabId === sender.tab.id &&
                other.frameId === sender.frameId &&
                other.documentId !== sender.documentId
            )
                discard(other);
        }
        let session = sessions.get(key);
        if (!session) {
            // Reserve before I/O so repeated content messages cannot open duplicates.
            if (sessions.size >= 64) return { success: true };
            const tab = await chrome.tabs.get(sender.tab.id);
            if (epoch !== generation) return { success: true };
            const topOrigin = security.urlOrigin(tab.url);
            if (!topOrigin) throw new Error("Invalid top-level login page");
            session = {
                key,
                tabId: sender.tab.id,
                frameId: sender.frameId,
                documentId: sender.documentId,
                origin,
                topOrigin,
                sourceOrigin: topOrigin,
                decision: { phase: "reviewing" },
                items: [],
                requests: [],
                dismissed: new Set(),
                token: null,
                expiresAt: Date.now() + lifetime,
            };
            sessions.set(key, session);
            setTimeout(() => {
                if (sessions.get(key) === session) discard(session);
            }, lifetime);
            session.loading = (async () => {
                if (!(await current(session))) throw new Error("Duo login page is no longer active");
                session.items = await lookup(topOrigin);
                if (!session.items.length && origin !== topOrigin) session.items = await lookup(origin);
                if (!session.items.length && detection.duoOrigin(origin)) {
                    session.items = await lookup(origin, "getDuoItems");
                }
                const recent = recentLogins.get(sender.tab.id);
                if (!session.items.length && detection.duoOrigin(origin) && recent?.expiresAt > Date.now()) {
                    session.items = recent.items;
                    session.sourceOrigin = recent.origin;
                }
            })();
        }
        try {
            await session.loading;
            if (session.decision.phase === "failed") return { success: true };
            if (!(await current(session))) {
                discard(session);
                return { success: true };
            }
            if (!session.items.length) {
                discard(session);
                if (epoch === generation) {
                    if (unenrolled.size >= 256) unenrolled.delete(unenrolled.keys().next().value);
                    unenrolled.set(key, Date.now() + unenrolledLifetime);
                }
                return { success: true };
            }
            const requests = await poll(session);
            if (!session.token && requests.some(r => !session.dismissed.has(requestKey(r)))) {
                const token = crypto.randomUUID();
                session.token = token;
                windows.add(token, session);
                try {
                    await windows.show(token);
                } catch (error) {
                    dismiss(session);
                    throw error;
                }
            }
            // Never expose tokens, account names, requests or fingerprints to a page.
            return { success: true };
        } catch (error) {
            discard(session);
            throw error;
        }
    }
    function observe(request, sender) {
        if (
            !Number.isInteger(sender?.tab?.id) ||
            !Number.isInteger(sender?.frameId) ||
            typeof sender.documentId !== "string"
        ) {
            return Promise.reject(new Error("Invalid Duo page request"));
        }
        const key = keyFor(sender);
        if (observers.has(key)) return observers.get(key);
        const work = beginObserve(request, sender).finally(() => {
            if (observers.get(key) === work) observers.delete(key);
        });
        observers.set(key, work);
        return work;
    }
    function authorize(request, sender) {
        if (!trusted(sender)) throw new Error("Invalid Duo window sender");
        const session = windows.get(request.token);
        if (!session || session.expiresAt <= Date.now()) throw new Error("Duo window expired");
        return session;
    }
    async function data(request, sender) {
        const session = authorize(request, sender);
        if (session.decision.phase !== "deciding") await poll(session);
        if (windows.get(request.token) !== session) throw new Error("Duo window expired");
        return {
            success: true,
            origin: session.origin,
            topOrigin: session.topOrigin,
            sourceOrigin: session.sourceOrigin,
            requests: session.requests,
        };
    }
    async function complete(request, sender) {
        const session = authorize(request, sender);
        if (session.decision.phase === "deciding") throw new Error("Duo decision is already in progress");
        if (request.cancel === true) {
            dismiss(session);
            return { success: true };
        }
        if (session.decision.phase === "failed") throw new Error(session.decision.error);
        const r = session.requests.find(
            r =>
                r.entryId === request.entryId && r.id === request.requestId && r.fingerprint === request.fingerprint
        );
        if (!r || r.expires_at * 1000 <= Date.now())
            throw new Error("Duo request changed or expired; review it again");
        if (typeof request.approve !== "boolean") throw new Error("Choose approve or deny");
        if (request.approve && r.unsupported) throw new Error(r.unsupported);
        const code = request.approve ? request.verificationCode || "" : "";
        if (
            typeof code !== "string" ||
            (request.approve && r.code_digits && !new RegExp(`^[0-9]{${r.code_digits}}$`).test(code)) ||
            (!r.code_digits && code !== "")
        )
            throw new Error("Enter the verification code shown on the login page");
        session.decision = { phase: "deciding" };
        try {
            if (!(await current(session)) || windows.get(request.token) !== session) {
                discard(session);
                throw new Error("Duo login page is no longer active");
            }
            const response = await nativeRequest("duoRespond", {
                entryId: r.entryId,
                requestId: r.id,
                expectedSession: r.sessionId,
                fingerprint: r.fingerprint,
                approve: request.approve,
                verificationCode: code,
            });
            if (!response.success) throw new Error(response.error || "Duo decision failed");
            session.dismissed.add(requestKey(r));
            session.requests = session.requests.filter(other => requestKey(other) !== requestKey(r));
            if (!session.requests.length) dismiss(session);
            return { success: true, remaining: session.requests.length };
        } catch (error) {
            // A timeout may have answered the request. Show the error, remove
            // decision controls, and require a new page/review before retrying.
            if (windows.get(request.token) === session) {
                session.decision = {
                    phase: "failed",
                    error: `${error.message || "Duo decision failed"}. Check the login before retrying.`,
                };
                session.requests = [];
                throw new Error(session.decision.error);
            }
            throw error;
        } finally {
            if (session.decision.phase === "deciding") session.decision = { phase: "reviewing" };
        }
    }
    const windowRemoved = windows.windowRemoved;
    return { observe, data, complete, rememberLogin, armState, statusChanged, invalidate, windowRemoved };
};
