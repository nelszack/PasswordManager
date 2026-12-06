const vaultItems = require("./vault_items.js");
const credentialFields = require("./credential_fields.js");
module.exports = (function () {
    "use strict";

    function accountUsername(account) {
        return account?.username ? String(account.username) : "";
    }

    // The service's save review (reviewLoginSave), decided from one vault
    // snapshot: the logins saved for the site as vault_items.js summaries,
    // whether one already holds the captured sign-in, and which one an update
    // would change. The matching rule (usernames ignore case and surrounding
    // space) is the vault's, shared with Android; this only reads it.
    function reviewFromLookup(response) {
        if (!response?.success) throw new Error(response?.error || "Vault items unavailable");
        const data = response.data;
        if (!data || typeof data !== "object" || !Array.isArray(data.candidates))
            throw new Error("Invalid vault item response");
        const accounts = vaultItems.list({ success: true, data: data.candidates });
        const matches = new Set(Array.isArray(data.usernameMatches) ? data.usernameMatches : []);
        const target = accounts.find(account => account.id === data.target?.id) || null;
        return {
            accounts,
            alreadySaved: Boolean(data.alreadySaved),
            // Saved logins with the captured username; none when none was captured.
            sameUsername: accounts.filter(account => matches.has(account.id)),
            target,
            // No username was captured and the site has one login: the new
            // password almost certainly belongs to it (change-password forms).
            preferUpdate: data.preferUpdate === true && target !== null,
        };
    }

    function describe(review, username, domain) {
        const accounts = review.accounts;
        const updateTarget = review.target;
        const existing = updateTarget && review.sameUsername.includes(updateTarget) ? updateTarget : null;
        const preferUpdate = review.preferUpdate;
        let site = String(domain || "");
        let suggestedName = String(updateTarget?.name || "").trim();
        try {
            site = new URL(domain).origin;
        } catch (_) {
            // The background already validates page origins.
        }
        if (!suggestedName) {
            try {
                suggestedName = new URL(domain).hostname;
            } catch (_) {
                suggestedName = "";
            }
        }
        const message = existing
            ? "An account with this username already exists. Update it or save a new account."
            : preferUpdate
              ? `Update the saved password for “${String(updateTarget.name || accountUsername(updateTarget) || "this login")}”, or save a new account.`
              : accounts.length
              ? "No saved account has this username. Update an existing account or save a new one."
              : "Would you like to save these credentials?";
        const targetUsername = updateTarget ? accountUsername(updateTarget) : "";
        const updateNote = noteFor(updateTarget, username, false);
        return {
            message,
            site,
            hasAccounts: accounts.length > 0,
            suggestedName,
            username: String(username || ""),
            askForUsername: !username,
            preferUpdate,
            updateNote,
            updateTarget: updateTarget
                ? {
                      id: updateTarget.id,
                      ...(updateTarget.revision === undefined ? {} : { revision: updateTarget.revision }),
                      name: String(updateTarget.name || ""),
                      username: targetUsername,
                  }
                : null,
        };
    }

    // Updating a different account replaces only its password. Say so, because
    // the captured username is hidden and would otherwise look like it applies.
    // A login saved for another site also gains this site's address.
    function noteFor(target, username, addSite) {
        if (!target) return "";
        const targetUsername = accountUsername(target);
        const label = String(target.name || targetUsername || "this login");
        const notes = [];
        if (username && targetUsername !== username) {
            notes.push(
                `Updating “${label}” changes only its password` +
                    (targetUsername ? ` and keeps the username “${targetUsername}”.` : ".")
            );
        }
        if (addSite) notes.push(`This site's address will be added to “${label}”.`);
        return notes.join(" ");
    }

    // The person picked a saved login from a vault search, possibly one saved
    // for another site. `siteAccounts` are the logins already saved for this site.
    function chooseTarget(data, item, siteAccounts, username) {
        if (!Number.isSafeInteger(item?.id) || item.id <= 0) throw new Error("Choose a saved login");
        const addSite = !(Array.isArray(siteAccounts) && siteAccounts.some(account => account?.id === item.id));
        const target = {
            id: item.id,
            ...(item.revision === undefined ? {} : { revision: item.revision }),
            name: String(item.name || ""),
            username: accountUsername(item),
            addSite,
        };
        return {
            ...data,
            hasAccounts: true,
            preferUpdate: true,
            updateTarget: target,
            updateNote: noteFor(target, username, addSite),
            message: `Update the saved password for “${String(target.name || target.username || "this login")}”.`,
        };
    }

    function operation(pending, request) {
        const action = request?.action;
        if (action === "cancel") return { action };
        if (action !== "add" && action !== "update") {
            throw new Error("Invalid credential prompt action");
        }
        const username = typeof request.username === "string" ? request.username.trim() : pending.username;
        const name = typeof request.name === "string" ? request.name.trim() : "";
        if (!name) throw new Error("Enter a name for these credentials");
        // The person may correct the captured password after revealing it.
        let password = pending.password;
        if (request.password !== undefined) {
            if (typeof request.password !== "string" || !request.password) throw new Error("Enter the password to save");
            password = request.password;
        }
        // Limits are the command contract's; say which field breaks them.
        const problem = credentialFields.problem({ name, username, password });
        if (problem) throw new Error(problem);
        const fields = {
            domain: pending.domain,
            expectedSession: pending.sessionId,
            username,
            password,
            name,
        };
        if (action === "update") {
            const entryId = pending.data?.updateTarget?.id;
            if (!Number.isSafeInteger(entryId) || entryId <= 0) {
                throw new Error("No credential is available to update");
            }
            delete fields.name;
            // Keep the target's stored username unless the user explicitly entered
            // a different one; a captured username for another account must never
            // silently rename the account being updated.
            const targetUsername = pending.data.updateTarget.username;
            const captured = String(pending.username || "").trim();
            if (typeof targetUsername === "string" && username === captured) fields.username = targetUsername;
            fields.entryId = entryId;
            fields.expectedRevision = pending.data.updateTarget.revision;
            if (pending.data.updateTarget.addSite === true) fields.addDomain = true;
        }
        return { action, fields };
    }

    return { accountUsername, reviewFromLookup, chooseTarget, describe, operation };
})();
