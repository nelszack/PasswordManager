// Browser passkeys: WebAuthn requests relayed by webauthn_bridge.js become one
// explicit decision in passkey_prompt.html. The site is the browser-reported
// origin of the top-level document, never a value the page supplied, and the
// vault checks the relying party against it again. Requests this vault cannot
// serve are returned to the browser's own WebAuthn.
const { lockedError } = require("./native_protocol.js");
const vaultStatus = require("./background_state.js");
// A request's phases: "prechecking" (looking up choices and status, no window
// yet), "ready" (the window shows it), "confirming" (asking the desktop app and
// the vault), then it ends and leaves the registry. It is registered before any
// native I/O, so cancelling the page's request or invalidating (lock,
// disconnect) during a lookup ends it, and nothing opens afterwards. Its expiry
// runs from registration too: a lookup that outlasts it ends the request as
// timed out and frees the tab.
const PasswordManagerBackgroundPasskeys = {
    create({
        chrome,
        security,
        nativeRequest,
        // The worker's status record (background_status.js current()): pushed
        // status while it is live, else a fresh answer.
        currentStatus,
        crypto,
        setTimeout,
        clearTimeout,
        lifetimeMs = 180_000,
    }) {
        const FALLBACK = Object.freeze({ fallback: true });
        const ENDINGS = {
            expired: { error: "NotAllowedError", message: "The passkey request timed out." },
            closed: { error: "NotAllowedError" },
            invalidated: { error: "NotAllowedError" },
        };
        const decisions = require("./background_windows.js").create({
            chrome,
            security,
            page: "passkey_prompt.html",
            setTimeout,
            clearTimeout,
            unavailable: "Could not open passkey prompt",
            onEnd: (record, outcome, token) => {
                if (byTab.get(record.tabId) === token) byTab.delete(record.tabId);
                record.phase = "finished";
                record.resolve(typeof outcome === "string" ? ENDINGS[outcome] : outcome);
            },
        });
        // One request per tab: tab ID -> token.
        const byTab = new Map();

        const promptSender = decisions.owns;

        function finish(token, result) {
            decisions.end(token, result);
        }

        // WebAuthn's default is "preferred".
        function requestedVerification(kind, options) {
            const requested =
                kind === "create" ? options.authenticatorSelection?.userVerification : options.userVerification;
            return ["required", "discouraged"].includes(requested) ? requested : "preferred";
        }

        // Requests the vault cannot serve go straight back to the browser.
        function supported(kind, options) {
            if (Array.isArray(options.hints) && options.hints.some(hint => hint !== "client-device")) return false;
            const extensions = options.extensions && typeof options.extensions === "object" ? options.extensions : {};
            if (kind === "get") return Object.keys(extensions).length === 0;
            return (
                Array.isArray(options.pubKeyCredParams) &&
                options.pubKeyCredParams.some(param => param?.type === "public-key" && param?.alg === -7) &&
                options.authenticatorSelection?.authenticatorAttachment !== "cross-platform" &&
                Object.keys(extensions).every(name => name === "credProps") &&
                typeof options.rp?.id === "string" &&
                typeof options.user?.name === "string"
            );
        }

        async function request(message, sender) {
            const origin = security.senderOrigin(sender);
            const tabId = sender?.tab?.id;
            if (
                !origin?.startsWith("https://") ||
                sender?.frameId !== 0 ||
                !Number.isInteger(tabId) ||
                typeof sender?.documentId !== "string" ||
                !sender.documentId ||
                !["create", "get"].includes(message?.kind) ||
                typeof message.requestId !== "string" ||
                message.requestId.length > 64 ||
                typeof message.options !== "string" ||
                message.options.length > 64 * 1024
            ) {
                throw new Error("Invalid passkey request");
            }
            let options;
            try {
                options = JSON.parse(message.options);
            } catch (_) {
                throw new Error("Invalid passkey request");
            }
            if (!options || typeof options !== "object" || Array.isArray(options)) {
                throw new Error("Invalid passkey request");
            }
            if (!supported(message.kind, options)) return FALLBACK;
            // One decision per tab; a second concurrent request is refused.
            if (byTab.has(tabId)) return { error: "NotAllowedError", message: "Another passkey request is waiting." };
            const token = crypto.randomUUID();
            return new Promise(resolve => {
                const record = {
                    token,
                    phase: "prechecking",
                    tabId,
                    documentId: sender.documentId,
                    requestId: message.requestId,
                    origin,
                    kind: message.kind,
                    options: message.options,
                    rp: message.kind === "create" ? options.rp.id : options.rpId,
                    verification: requestedVerification(message.kind, options),
                    user: message.kind === "create" ? options.user.name : "",
                    choices: [],
                    sessionId: null,
                    locked: false,
                    // Whether the desktop app can confirm it is you: the vault has a
                    // master password or a passkey PIN on this device.
                    canConfirm: false,
                    resolve,
                };
                decisions.add(token, record, { expiresAt: Date.now() + lifetimeMs });
                byTab.set(tabId, token);
                // A failed lookup or window hands the request back to the browser.
                prepare(record).catch(() => finish(token, FALLBACK));
            });
        }

        // Whether the request is still the one registered under its token: every
        // continuation after native I/O checks this before acting.
        function live(record) {
            return decisions.get(record.token) === record;
        }

        // Look up what the prompt shows, then open it.
        async function prepare(record) {
            if (record.kind === "get") {
                const lookup = await nativeRequest("getPasskeys", {
                    domain: record.origin,
                    passkeyRequest: record.options,
                });
                if (!live(record)) return;
                if (!lookup.success) {
                    if (!lockedError(lookup.error)) return finish(record.token, FALLBACK);
                    record.locked = true;
                } else {
                    // Nothing saved for this site: the browser may have one.
                    if (!lookup.data.length) return finish(record.token, FALLBACK);
                    record.choices = lookup.data;
                    record.sessionId = lookup.sessionId;
                }
            }
            if (record.kind === "create" || !record.locked) {
                const status = await currentStatus();
                if (!live(record)) return;
                if (record.kind === "get") {
                    record.canConfirm = canConfirm(status);
                    // The choices came from a session that has since ended: show
                    // the locked prompt, which looks them up again after an unlock.
                    if (
                        vaultStatus.serving(status) &&
                        (status.locked === true || (status.sessionId && status.sessionId !== record.sessionId))
                    ) {
                        record.locked = true;
                        record.choices = [];
                        record.sessionId = null;
                        // Already unlocked again in a new session: look the
                        // choices up there now, since that unlock was announced
                        // before the prompt could listen for it.
                        if (status.locked !== true) {
                            await refreshLocked(record);
                            if (!live(record)) return;
                        }
                    }
                } else if (!vaultStatus.serving(status)) {
                    if (!lockedError(status.error)) return finish(record.token, FALLBACK);
                    record.locked = true;
                } else {
                    record.locked = status.locked === true;
                    record.sessionId = status.sessionId || null;
                    record.canConfirm = canConfirm(status);
                }
            }
            record.phase = "ready";
            // null: the request ended or expired before its window opened. The
            // registry has already ended it (an expired one as "expired"); ending
            // it again here is a no-op that keeps the page and tab from waiting.
            if ((await decisions.show(record.token)) === null) decisions.end(record.token, "expired");
        }

        function canConfirm(status) {
            return vaultStatus.serving(status) && status.passkeyVerification === true;
        }

        function current(message, sender) {
            if (!promptSender(sender)) throw new Error("Invalid passkey prompt");
            const record = decisions.current(message?.token);
            if (!record || record.phase === "prechecking") throw new Error("Passkey request expired");
            return record;
        }

        // After the vault unlocks elsewhere, a locked request looks up its choices again.
        async function refreshLocked(record) {
            if (!record.locked) return;
            if (record.kind === "get") {
                const lookup = await nativeRequest("getPasskeys", {
                    domain: record.origin,
                    passkeyRequest: record.options,
                });
                if (!lookup.success || !live(record)) return;
                // As on first lookup: with no passkey for this site, the browser's own
                // passkey options take over instead of an empty prompt.
                if (!Array.isArray(lookup.data) || !lookup.data.length) {
                    finish(record.token, FALLBACK);
                    return;
                }
                const status = await currentStatus();
                if (!live(record)) return;
                record.choices = lookup.data;
                record.sessionId = lookup.sessionId;
                record.canConfirm = canConfirm(status);
                record.locked = false;
            } else {
                const status = await currentStatus();
                if (!live(record) || !vaultStatus.serving(status) || status.locked) return;
                record.sessionId = status.sessionId || null;
                record.canConfirm = canConfirm(status);
                record.locked = false;
            }
        }

        function data(message, sender) {
            const record = current(message, sender);
            if (message?.refresh === true && record.locked)
                return refreshLocked(record).then(() => describe(record));
            return describe(record);
        }
        function describe(record) {
            return {
                success: true,
                kind: record.kind,
                origin: record.origin,
                rp: record.rp,
                user: record.user,
                locked: record.locked,
                verification: record.verification,
                canConfirm: record.canConfirm,
                choices: record.choices.map(choice => ({
                    id: choice.id,
                    userName: choice.user_name,
                    displayName: choice.display_name,
                })),
            };
        }

        // The page that asked must still be showing the same site.
        async function requireDestination(record) {
            const tab = await chrome.tabs.get(record.tabId).catch(() => null);
            if (!live(record) || security.urlOrigin(tab?.url) !== record.origin) {
                finish(record.token, { error: "NotAllowedError", message: "The page changed." });
                throw new Error("The page changed; the passkey request was cancelled");
            }
        }

        async function complete(message, sender) {
            const record = current(message, sender);
            const action = message.selection?.action;
            if (action === "fallback") {
                finish(record.token, FALLBACK);
                return { success: true };
            }
            if (action !== "confirm") {
                finish(record.token, { error: "NotAllowedError" });
                return { success: true };
            }
            if (record.phase !== "ready") throw new Error("This passkey request is already being confirmed.");
            if (record.locked) throw new Error("Unlock the vault in the desktop app, then try again.");
            const wantsProof = record.verification !== "discouraged" && message.selection?.confirmInDesktop === true;
            if (record.verification === "required" && !record.canConfirm) {
                throw new Error(
                    "This site requires proof that it is you. Set a passkey PIN in the desktop app (Settings → Security), or use another passkey provider."
                );
            }
            if (record.verification === "required" && !wantsProof) {
                throw new Error("This site requires you to confirm it is you in the desktop app.");
            }
            if (wantsProof && !record.canConfirm) throw new Error("This vault cannot confirm it is you.");
            const choice =
                record.kind === "get" ? record.choices.find(candidate => candidate.id === message.selection.id) : null;
            if (record.kind === "get" && !choice) throw new Error("Choose one of the listed passkeys");
            record.phase = "confirming";
            try {
                return await confirm(record, choice, wantsProof);
            } finally {
                // Still open (not confirmed, or a check failed): it can be tried again.
                if (record.phase === "confirming") record.phase = "ready";
            }
        }

        async function confirm(record, choice, wantsProof) {
            const ended = { success: false, error: "The passkey request ended." };
            await requireDestination(record);
            let verification = {};
            if (wantsProof) {
                // The service waits for the person to confirm in the desktop app.
                const confirmed = await nativeRequest("verifyPasskeyUser", {
                    domain: record.origin,
                    expectedSession: record.sessionId,
                });
                if (!live(record)) return ended;
                // Not confirmed: the window stays open to try again or cancel.
                if (!confirmed.success) return { success: false, error: confirmed.error || "Not confirmed" };
                verification = { verificationToken: confirmed.data };
                await requireDestination(record);
            }
            let response;
            if (record.kind === "create") {
                response = await nativeRequest("createPasskey", {
                    domain: record.origin,
                    passkeyRequest: record.options,
                    expectedSession: record.sessionId,
                    ...verification,
                });
            } else {
                response = await nativeRequest("getPasskeyAssertion", {
                    domain: record.origin,
                    entryId: choice.id,
                    expectedRevision: choice.revision,
                    expectedSession: record.sessionId,
                    passkeyRequest: record.options,
                    ...verification,
                });
            }
            if (!live(record)) return ended;
            if (!response.success) {
                const excluded = /CredentialExcluded/.test(response.error || "");
                finish(record.token, {
                    error: excluded ? "InvalidStateError" : "NotAllowedError",
                    message: excluded ? "A passkey for this account is already saved." : undefined,
                });
                return { success: false, error: response.error || "Passkey request failed" };
            }
            finish(record.token, { credential: response.data });
            return { success: true };
        }

        // The page aborted its request, in any phase, including the lookup.
        function cancel(message, sender) {
            const token = byTab.get(sender?.tab?.id);
            const record = token === undefined ? null : decisions.get(token);
            if (record && record.documentId === sender?.documentId && record.requestId === message?.requestId)
                finish(token, { error: "AbortError" });
            return { success: true };
        }

        return {
            request,
            data,
            complete,
            cancel,
            windowRemoved: decisions.windowRemoved,
            // A request still prechecking reads the vault's state after its own
            // lookups, so a lock seen meanwhile (often by that very status check)
            // turns it into a locked prompt instead of ending it.
            invalidate: () => decisions.invalidate(record => record.phase === "prechecking"),
        };
    },
};

module.exports = PasswordManagerBackgroundPasskeys;
