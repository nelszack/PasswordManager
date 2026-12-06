const siteNames = require("./site_names.js");
const vaultStatus = require("./background_state.js");
var PasswordManagerPopupState = (() => {
    // The worker's status state (background_state.js), with the popup's own
    // "lost the worker" case in front of it.
    function stateOf(status = {}) {
        return status.transportError ? "transport" : vaultStatus.stateOf(status);
    }
    // `tone` selects a theme colour and dot shape in popup.css.
    function presentation(status = {}) {
        switch (stateOf(status)) {
            case "transport":
                return { tone: "warning", text: "Reconnecting…", canLock: false };
            case "missing":
                return { tone: "warning", text: "Not connected", canLock: false };
            case "incompatible":
                return { tone: "warning", text: "Update needed", canLock: false };
            case "stopped":
                return { tone: "muted", text: "Service stopped", canLock: false };
            case "attention":
                return { tone: "warning", text: "Needs attention", canLock: !status.locked };
            // Locked is a normal state, not a problem.
            case "locked":
                return { tone: "locked", text: "Locked", canLock: false };
            default:
                return { tone: "success", text: "Unlocked", canLock: true };
        }
    }
    // One sentence naming the next step; known problems in plain language.
    function hint(status = {}) {
        switch (stateOf(status)) {
            case "transport":
                return "The extension restarted; reconnecting automatically. Choose Reconnect if this persists.";
            case "missing":
                return "Connect this browser to the desktop app to fill and save logins.";
            case "incompatible":
                return `${vaultStatus.INCOMPATIBLE} Update the desktop app or this extension so their versions match.`;
            case "stopped":
                return "The background service isn't running. Open the desktop app to start it and unlock your vault.";
            case "attention":
                return `The desktop app reported: ${status.error}`;
            case "locked":
                return "Unlock your vault in the desktop app; this popup updates by itself.";
            default:
                return "";
        }
    }
    const ACTIONS = {
        saveCredentials: "A login save may not have finished",
        updateCredentials: "A login update may not have finished",
        lockVault: "Locking may not have finished",
    };
    // Plain-language label; the short ID suffix still distinguishes repeats.
    function operationLabel(record = {}) {
        const action =
            ACTIONS[record.action] ||
            String(record.action || "Change")
                .replace(/([a-z])([A-Z])/g, "$1 $2")
                .replace(/^./, c => c.toUpperCase());
        return `${action} (#${String(record.operationId || "").slice(-6)})`;
    }
    // Popup controls cover the common choices; everything else keeps its saved value.
    function generatorSettings(stored, changes = {}) {
        const settings = { ...(stored && typeof stored === "object" ? stored : {}), ...changes };
        if ("passphrase" in changes) {
            settings.mode = changes.passphrase ? "passphrase" : "password";
            delete settings.passphrase;
        }
        return settings;
    }
    // While locked, the desktop app is where you unlock.
    function desktopLabel(status = {}) {
        return vaultStatus.locked(status) ? "Unlock in desktop app" : "Open desktop app";
    }
    // The registration command for this browser family.
    function setupCommand(userAgent = "") {
        if (/Firefox\//.test(userAgent)) return "pm native-host install --browser firefox";
        if (/Chromium\//.test(userAgent)) return "pm native-host install --browser chromium";
        return "pm native-host install --browser chrome";
    }
    // Why a page has no logins listed, with what to do about it.
    function siteMessage(site = {}) {
        if (site.reason === "insecure")
            return `Autofill is off on ${site.host} because the page is not encrypted (http).`;
        if (site.reason === "unsupported") return "Open a website to see the logins saved for it.";
        if (site.error) return site.error;
        if (!site.items?.length)
            return `No logins are saved for ${hostOf(site.site)} yet. Use Add above, or search all items below.`;
        return "";
    }
    const hostOf = siteNames.hostOf;
    function filterLogins(items = [], query = "") {
        const needle = query.trim().toLowerCase();
        if (!needle) return items;
        return items.filter(item => `${item.name} ${item.username}`.toLowerCase().includes(needle));
    }
    // Whether every vault action is usable: connected, running, unlocked, current.
    function usable(status = {}) {
        return !status.transportError && vaultStatus.unlocked(status);
    }
    // Copying without the desktop service cannot clear the clipboard, so only an
    // unreachable service (never a refusal such as "copying is off") allows it.
    function canCopyLocally(status = {}) {
        return Boolean(status.transportError) || !vaultStatus.serving(status);
    }
    // Whether the worker reached the native host.
    function connected(status = {}) {
        return !["missing", "transport"].includes(stateOf(status));
    }
    // A readable shortcut list from chrome.commands.getAll().
    function shortcutText(commands = []) {
        const labels = { _execute_action: "Open", "fill-login": "Fill login" };
        const parts = commands
            .filter(command => labels[command.name] && command.shortcut)
            .map(command => `${labels[command.name]}: ${command.shortcut}`);
        return parts.length ? `Shortcuts — ${parts.join(" · ")}` : "";
    }
    return {
        stateOf,
        connected,
        presentation,
        hint,
        operationLabel,
        generatorSettings,
        neverSaveSites: siteNames.neverSaveSites,
        desktopLabel,
        setupCommand,
        siteMessage,
        hostOf,
        filterLogins,
        shortcutText,
        usable,
        canCopyLocally,
    };
})();

module.exports = PasswordManagerPopupState;
