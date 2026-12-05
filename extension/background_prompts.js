// Own state per worker instance; browser services are supplied by background.js.
const vaultItems = require("./vault_items.js");
const credentialFields = require("./credential_fields.js");
const outcome = require("./operation_outcome.js");
const siteNames = require("./site_names.js");
const PasswordManagerBackgroundPrompts = {
    create({
        chrome,
        security,
        promptState,
        pendingCredentials,
        matchesFilledLogin,
        nativeRequest,
        reconcile,
        refreshStatus,
        crypto,
        setTimeout,
        clearTimeout,
        onLoginContext,
    }) {
        // Pending save prompts by token. A prompt ends with the action the page
        // hears ("save", "update", "cancel", "skipped"), or "failed" when its
        // window never opened (the page hears the error instead).
        const prompts = require("./background_windows.js").create({
            chrome,
            security,
            page: "credential_prompt.html",
            setTimeout,
            clearTimeout,
            unavailable: "Could not open credential prompt",
            onEnd: (pending, outcome, token) => {
                pending.state = { phase: "closed" };
                if (outcome === "failed") return;
                const dismissed = outcome === "expired" || outcome === "closed";
                notifyCredentialPrompt(token, pending, dismissed ? "cancel" : outcome);
            },
            // A closed window does not end a save in flight: its outcome is still
            // reconciled and the page still hears it.
            onWindowRemoved: (pending, token) => {
                if (!saving(pending)) prompts.end(token, "cancel", { closeWindow: false });
            },
        });
        let generation = 0;
        const credentialPromptSenderAllowed = prompts.owns;
        const saving = pending => ["saving", "invalidatedSaving"].includes(pending.state.phase);

        function notifyCredentialPrompt(token, pending, action) {
            chrome.tabs.sendMessage(
                pending.tabId,
                { action: "credentialPromptResult", token, result: { action } },
                { documentId: pending.documentId },
                () => void chrome.runtime.lastError
            );
        }

        function discardCredentialPrompt(token, action = "cancel", closeWindow = true) {
            prompts.end(token, action, { closeWindow });
        }

        // Origins where the user chose "Never for this site". Missing storage
        // (tests, restricted contexts) means nothing is excluded.
        function neverSaveSites() {
            return new Promise(resolve => {
                const local = chrome.storage?.local;
                if (typeof local?.get !== "function") return resolve([]);
                local.get(siteNames.NEVER_SAVE_KEY, result =>
                    resolve(siteNames.neverSaveSites(result?.[siteNames.NEVER_SAVE_KEY]))
                );
            });
        }

        // Whether the vault already holds this sign-in for the site. The desktop
        // service compares and answers with summaries only, so no saved secret
        // reaches the browser. Hosts without the command answer with an error,
        // which keeps the prompt.
        async function alreadySaved(domain, username, password) {
            try {
                const response = await nativeRequest("checkSavedLogin", { domain, username, password });
                return response?.success === true && Array.isArray(response.data) && response.data.length > 0;
            } catch (_) {
                return false;
            }
        }

        // Saves in flight and outcomes under review survive: their result still
        // has to reach the person. A save in flight forgets its password.
        function invalidateCredentialPrompts() {
            generation++;
            prompts.invalidate(pending => {
                if (pending.state.phase === "saving") pending.state = { phase: "invalidatedSaving" };
                return ["reviewingOutcome", "invalidatedSaving"].includes(pending.state.phase);
            }, "skipped");
        }

        async function openCredentialPrompt(request, sender) {
            const epoch = generation;
            const domain = security.senderOrigin(sender);
            const tabId = sender?.tab?.id;
            const frameId = sender?.frameId;
            const documentId = sender?.documentId;
            let username = request?.username;
            const password = request?.password;
            if (
                !domain ||
                !Number.isInteger(tabId) ||
                !Number.isInteger(frameId) ||
                typeof documentId !== "string" ||
                !documentId ||
                typeof username !== "string" ||
                typeof password !== "string" ||
                !password ||
                // Limits are the command contract's (credential_fields.js).
                credentialFields.problem({ username, password })
            ) {
                throw new Error("Invalid credential prompt request");
            }
            if ((await neverSaveSites()).includes(domain)) return { success: true, skipped: true };
            // Only a record for this origin within pending_credentials.js's age
            // limit is returned.
            const remembered = await pendingCredentials.takeRemembered(sender);
            if (epoch !== generation) return { success: true, skipped: true };
            if (!username && remembered) username = remembered.username;

            // The background owns this request across page navigation. Only open an
            // automatic prompt after an authenticated lookup confirms that the vault
            // is available; a new site answers with an empty list.
            let accounts, sessionId;
            try {
                const response = await nativeRequest("getLoginItems", { domain });
                accounts = promptState.accountsFromLookup(response);
                sessionId = response.sessionId;
                if (typeof sessionId !== "string" || !/^[a-fA-F0-9]{64}$/.test(sessionId))
                    return { success: true, skipped: true };
            } catch (_) {
                return { success: true, skipped: true };
            }
            if (epoch !== generation) return { success: true, skipped: true };
            // Compare only with a login explicitly released to this tab/frame/origin.
            // Never fetch unselected secrets to test passwords supplied by a page.
            const matched = await matchesFilledLogin(sender, username, password);
            if (epoch !== generation) return { success: true, skipped: true };
            onLoginContext?.({
                sender,
                accounts: (username ? accounts.filter(account => account.username === username) : accounts).map(
                    account => ({ ...account, sessionId })
                ),
            });
            if (matched) {
                return { success: true, skipped: true };
            }
            // Typed, reloaded or filled by the browser: still unchanged if saved.
            if (accounts.length && (await alreadySaved(domain, username, password)))
                return { success: true, skipped: true };
            if (epoch !== generation) return { success: true, skipped: true };
            const token = crypto.randomUUID();
            const pending = {
                tabId,
                frameId,
                documentId,
                sessionId,
                domain,
                username,
                state: { phase: "ready", password },
                accounts,
                searchResults: new Map(),
                data: promptState.describe(accounts, username, domain),
                expiresAt: Date.now() + 2 * 60_000,
            };
            prompts.add(token, pending, { expiresAt: pending.expiresAt });

            let windowId;
            try {
                windowId = await prompts.show(token);
            } catch (error) {
                prompts.end(token, "failed");
                throw error;
            }
            if (windowId === null) {
                discardCredentialPrompt(token, "skipped");
                return { success: true, skipped: true };
            }
            return { success: true, token };
        }

        async function completeCredentialPrompt(request, sender) {
            if (!credentialPromptSenderAllowed(sender)) throw new Error("Invalid credential prompt sender");
            const pending = prompts.current(request?.token);
            if (!pending) {
                discardCredentialPrompt(request?.token);
                throw new Error("Credential prompt expired");
            }
            if (saving(pending)) throw new Error("Credential operation is already in progress");
            if (request.selection?.action === "cancel") {
                discardCredentialPrompt(request.token, "cancel", false);
                return { success: true };
            }
            if (request.selection?.action === "never") {
                const sites = await neverSaveSites();
                if (!sites.includes(pending.domain) && typeof chrome.storage?.local?.set === "function")
                    chrome.storage.local.set({ [siteNames.NEVER_SAVE_KEY]: siteNames.withNeverSave(sites, pending.domain) });
                discardCredentialPrompt(request.token, "cancel", false);
                return { success: true };
            }
            if (pending.state.phase === "reviewingOutcome") throw new Error(pending.state.error);
            const operation = promptState.operation(
                { ...pending, password: pending.state.password },
                request.selection
            );

            const nativeAction = operation.action === "update" ? "updateCredentials" : "saveCredentials";
            pending.state = { phase: "saving", password: pending.state.password };
            let response;
            try {
                response = await nativeRequest(nativeAction, operation.fields);
                if (!response.success) {
                    const error = new Error(response.error || "Could not save credentials");
                    error.uncertain = Boolean(response.uncertain);
                    error.operationId = response.operationId;
                    throw error;
                }
            } catch (error) {
                const shown = prompts.windowOf(request.token) !== null;
                if (error.uncertain && shown) {
                    // An accepted operation is now an outcome review, not a secret
                    // decision. It can survive transport recovery without its password.
                    pending.state = {
                        phase: "reviewingOutcome",
                        operationId: error.operationId,
                        operationAction: operation.action,
                        error: error.message,
                    };
                } else if (pending.state.phase !== "saving" || !shown) {
                    discardCredentialPrompt(request.token, "skipped");
                } else {
                    pending.state = { phase: "ready", password: pending.state.password };
                }
                throw error;
            }
            discardCredentialPrompt(request.token, operation.action, false);
            refreshStatus();
            return { success: true };
        }

        async function review(request, sender) {
            if (!credentialPromptSenderAllowed(sender)) throw new Error("Invalid credential prompt sender");
            const pending = prompts.get(request?.token);
            if (!pending || pending.state.phase !== "reviewingOutcome")
                throw new Error("Credential operation is unavailable");
            const response = await reconcile(pending.state.operationId);
            if (!response.success) return response;
            const state = response.data.state;
            if (outcome.settled(state)) {
                discardCredentialPrompt(
                    request.token,
                    outcome.committed(state) ? pending.state.operationAction : "skipped",
                    false
                );
                refreshStatus();
            }
            return response;
        }

        function data(request, sender) {
            if (!credentialPromptSenderAllowed(sender))
                return { success: false, error: "Invalid credential prompt sender" };
            const pending = prompts.current(request.token);
            return pending && !["invalidatedSaving", "closed"].includes(pending.state.phase)
                ? {
                      success: true,
                      data: { ...pending.data, passwordLength: pending.state.password?.length || 0 },
                      error: pending.state.error || null,
                  }
                : { success: false, error: "Credential prompt expired" };
        }
        function readyPrompt(request, sender) {
            if (!credentialPromptSenderAllowed(sender)) throw new Error("Invalid credential prompt sender");
            const pending = prompts.current(request?.token);
            if (!pending || pending.state.phase !== "ready") throw new Error("Credential prompt expired");
            return pending;
        }

        // Search every saved login, not only those for this site, so a new
        // password can go to the right one when its saved address differs. The
        // service returns names, usernames and addresses only, never a secret.
        async function search(request, sender) {
            const pending = readyPrompt(request, sender);
            const result = await vaultItems.search(nativeRequest, request.query, { logins: true, limit: 20 });
            if (!result) return { success: true, items: [] };
            // IDs and revisions are only meaningful in the session this prompt reviewed.
            if (result.sessionId !== undefined && result.sessionId !== pending.sessionId)
                throw new Error("The vault was locked or switched; sign in on the page again to save");
            pending.searchResults = new Map(result.items.map(item => [item.id, item]));
            return {
                success: true,
                items: result.items.map(({ id, name, username, site }) => ({ id, name, username, site })),
            };
        }

        // Make a login from the latest search (or saved for this site) the one to update.
        function choose(request, sender) {
            const pending = readyPrompt(request, sender);
            const id = request.entryId;
            const item =
                pending.searchResults.get(id) || pending.accounts.find(account => account?.id === id) || null;
            if (!item) throw new Error("Search for the login again, then choose it");
            pending.data = promptState.chooseTarget(pending.data, item, pending.accounts, pending.username);
            return { success: true, data: { ...pending.data, passwordLength: pending.state.password?.length || 0 } };
        }

        // The captured password, shown only when the person asks to review it.
        function reveal(request, sender) {
            if (!credentialPromptSenderAllowed(sender))
                return { success: false, error: "Invalid credential prompt sender" };
            const pending = prompts.current(request?.token);
            if (!pending || pending.state.phase !== "ready")
                return { success: false, error: "Credential prompt expired" };
            return { success: true, password: pending.state.password };
        }
        const windowRemoved = prompts.windowRemoved;

        return {
            review,
            open: openCredentialPrompt,
            complete: completeCredentialPrompt,
            invalidate: invalidateCredentialPrompts,
            data,
            reveal,
            search,
            choose,
            windowRemoved,
        };
    },
};

module.exports = PasswordManagerBackgroundPrompts;
