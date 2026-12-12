module.exports = (function () {
    "use strict";

    const { loginHints, isCardCode, loginRole, withDescriptorCache } = require("./content_fields.js");
    const USERNAME_INPUT_TYPES = new Set(["text", "email", "tel"]);

    function inputDescriptors(input) {
        let descriptors = scanDescriptors?.get(input);
        if (descriptors) return descriptors;
        descriptors = [
            input.name,
            input.id,
            input.className,
            input.autocomplete,
            input.getAttribute("type"),
            input.getAttribute("placeholder"),
            input.getAttribute("aria-label"),
            input.getAttribute("role"),
            ...Array.from(labelsOf(input), label => label.textContent),
        ]
            .filter(Boolean)
            .map(String);
        scanDescriptors?.set(input, descriptors);
        return descriptors;
    }

    function autocompleteTokens(input) {
        let tokens = scanTokens?.get(input);
        if (!tokens) {
            tokens = (input.autocomplete || "").toLowerCase().split(/\s+/).filter(Boolean);
            scanTokens?.set(input, tokens);
        }
        return tokens;
    }

    let scanVisibility = null;
    let scanLabelTargets = null;
    let scanFieldLabels = null;
    let scanDescriptors = null;
    let scanTokens = null;
    // Cache only within one synchronous read phase; page changes never reuse it.
    function withVisibilityCache(action) {
        const previous = [scanVisibility, scanLabelTargets, scanFieldLabels, scanDescriptors, scanTokens];
        scanVisibility = new WeakMap();
        scanLabelTargets = new WeakMap();
        scanFieldLabels = new WeakMap();
        scanDescriptors = new WeakMap();
        scanTokens = new WeakMap();
        try {
            return withDescriptorCache(action);
        } finally {
            [scanVisibility, scanLabelTargets, scanFieldLabels, scanDescriptors, scanTokens] = previous;
        }
    }
    // HTMLInputElement.labels walks the whole tree scope for each field whose
    // cached list a structural change invalidated, so discovery of many fields
    // was quadratic in page size. The browser's list stays cached across
    // attribute churn, so a read phase uses it for a tree's first few fields
    // and then indexes the tree's labels that have a `for` attribute once. Each
    // label's live `control` keeps the browser's association rules; results
    // keep tree order. A tree with no structural change since its last read
    // phase still has the browser's lists cached, so it skips the index.
    const NATIVE_LABEL_LOOKUPS = 4;
    // Changes that invalidate the browser's cached label lists.
    const LABEL_STRUCTURE = { childList: true, subtree: true, attributes: true, attributeFilter: ["for", "id"] };
    // One observer for every tree read so far. Observers hold their nodes
    // weakly, so watching a tree never keeps it alive.
    let labelObserver;
    let labelsStopped = false;
    const watchedTrees = new WeakSet();
    const changedTrees = new WeakSet();
    function noteLabelChanges(records) {
        for (const record of records) changedTrees.add(record.target.getRootNode());
    }
    // Whether `root` changed structurally since its previous read phase (or was
    // never read). Pending records are taken synchronously, so a change made
    // just before this read phase counts.
    function structureChanged(root) {
        if (labelsStopped || typeof MutationObserver !== "function") return true;
        if (!labelObserver) labelObserver = new MutationObserver(noteLabelChanges);
        noteLabelChanges(labelObserver.takeRecords());
        if (!watchedTrees.has(root)) {
            watchedTrees.add(root);
            labelObserver.observe(root, LABEL_STRUCTURE);
            return true;
        }
        return changedTrees.delete(root);
    }
    function stopWatchingLabels() {
        labelsStopped = true;
        labelObserver?.disconnect();
    }
    function labelsOf(input) {
        if (!scanFieldLabels) return input.labels || [];
        let labels = scanFieldLabels.get(input);
        if (!labels) scanFieldLabels.set(input, (labels = Array.from(lookUpLabels(input))));
        return labels;
    }
    function lookUpLabels(input) {
        const root = input.isConnected ? input.getRootNode?.() : null;
        if (!root?.querySelectorAll) return input.labels || [];
        let byTarget = scanLabelTargets.get(root);
        if (byTarget === undefined) {
            byTarget = structureChanged(root) ? 0 : null;
            scanLabelTargets.set(root, byTarget);
        }
        if (byTarget === null) return input.labels || [];
        if (typeof byTarget === "number") {
            scanLabelTargets.set(root, byTarget + 1);
            if (byTarget < NATIVE_LABEL_LOOKUPS) return input.labels || [];
            byTarget = new Map();
            for (const label of root.querySelectorAll("label")) {
                if (!label.hasAttribute("for")) continue;
                const target = label.htmlFor;
                if (!byTarget.has(target)) byTarget.set(target, []);
                byTarget.get(target).push(label);
            }
            scanLabelTargets.set(root, byTarget);
        }
        const candidates = new Set(input.id ? byTarget.get(input.id) : []);
        for (let node = input.parentElement; node; node = node.parentElement) {
            if (node.localName === "label") candidates.add(node);
        }
        return [...candidates]
            .filter(label => label.control === input)
            .sort((a, b) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
    }
    function isElementVisible(element) {
        if (!element || !element.isConnected) return false;
        const visited = [];
        let visible = true;
        for (let node = element; node && node.nodeType === 1; node = node.parentElement || node.getRootNode?.().host) {
            if (scanVisibility?.has(node)) {
                visible = scanVisibility.get(node);
                break;
            }
            visited.push(node);
            const style = getComputedStyle(node);
            // Material-style fields (Vuetify, for one) keep the input itself
            // transparent until focused so a floating label shows through; only
            // a transparent container hides a field.
            const transparent = style.opacity === "0" && !(node === element && node instanceof HTMLInputElement);
            if (style.display === "none" || style.visibility === "hidden" || transparent) {
                visible = false;
                break;
            }
        }
        for (const node of visited) scanVisibility?.set(node, visible);
        return visible;
    }

    function isUsableInput(input) {
        return input instanceof HTMLInputElement && !input.disabled && !input.readOnly && isElementVisible(input);
    }

    function scopeInputs(scope) {
        if (scope instanceof HTMLFormElement) {
            return Array.from(scope.elements).filter(element => element instanceof HTMLInputElement);
        }
        return Array.from(scope.querySelectorAll("input"));
    }

    function hasUsernameHint(input) {
        return loginHints("usernameHints", inputDescriptors(input));
    }

    function hasSearchHint(input) {
        return (
            input.type === "search" ||
            input.getAttribute("role") === "searchbox" ||
            loginHints("searchHints", inputDescriptors(input))
        );
    }

    function isNewPasswordInput(input) {
        return loginRole(inputDescriptors(input), input.type === "password") === "new-password";
    }

    function isConfirmationPasswordInput(input) {
        return loginHints("confirmationHints", inputDescriptors(input));
    }

    function isLoginPasswordInput(input) {
        return isUsableInput(input) && input.type === "password" &&
            loginRole(inputDescriptors(input), true) === "current-password";
    }

    function usernameCandidates(fields) {
        return fields.filter(field => {
            if (
                !isUsableInput(field) ||
                !USERNAME_INPUT_TYPES.has(field.type) ||
                hasSearchHint(field) ||
                isTotpInput(field) ||
                isCardCode(inputDescriptors(field))
            )
                return false;
            const tokens = autocompleteTokens(field).filter(
                token =>
                    !token.startsWith("section-") && !["shipping", "billing", "on", "off", "webauthn"].includes(token)
            );
            return !tokens.length || tokens.some(token => ["username", "email", "tel"].includes(token));
        });
    }

    function credentialScope(input) {
        if (input.form) return input.form;
        const explicitScope = input.closest("[role='form'], dialog");
        if (explicitScope) return explicitScope;
        let candidate = input.parentElement;
        while (candidate && candidate !== document.body) {
            // Check cheap type tests first and stop as soon as both roles are
            // present; visibility checks read computed styles up the tree.
            let password = false;
            let username = false;
            for (const field of candidate.querySelectorAll("input")) {
                if (!password && field.type === "password") password = isUsableInput(field);
                else if (!username && USERNAME_INPUT_TYPES.has(field.type))
                    username = !hasSearchHint(field) && isUsableInput(field);
                if (password && username) return candidate;
            }
            candidate = candidate.parentElement;
        }
        return input.parentElement || document;
    }

    function chooseUsernameField(fields, anchor) {
        const candidates = usernameCandidates(fields);
        const preceding = anchor
            ? candidates.filter(field => fields.indexOf(field) < fields.indexOf(anchor))
            : candidates;
        const pool = preceding.length ? preceding.toReversed() : candidates;
        return (
            pool.find(field => autocompleteTokens(field).some(token => token === "username" || token === "email")) ||
            pool.find(hasUsernameHint) ||
            (preceding.length ? pool[0] : pool.at(-1)) ||
            null
        );
    }

    function choosePasswordField(fields, anchor) {
        const candidates = fields.filter(isLoginPasswordInput);
        return (
            (anchor && candidates.find(field => fields.indexOf(field) > fields.indexOf(anchor))) ||
            candidates.find(field => autocompleteTokens(field).includes("current-password")) ||
            candidates[0] ||
            null
        );
    }

    function credentialFields(input, scope = credentialScope(input)) {
        const fields = scopeInputs(scope);
        return {
            scope,
            usernameField: usernameCandidates(fields).includes(input) ? input : chooseUsernameField(fields, input),
            passwordField:
                fields.includes(input) && isLoginPasswordInput(input) ? input : choosePasswordField(fields, input),
        };
    }

    function isTotpInput(input) {
        return isUsableInput(input) && ["text", "email", "tel", "number", "password"].includes(input.type) &&
            loginRole(inputDescriptors(input), input.type === "password") === "one-time-code";
    }

    function isUsernameBeforePassword(input, formUsernames) {
        if (!input.form) return false;
        if (formUsernames?.has(input.form)) return formUsernames.get(input.form) === input;
        const fields = scopeInputs(input.form);
        const passwordIndex = fields.findIndex(isLoginPasswordInput);
        const username = passwordIndex < 0 ? null : usernameCandidates(fields.slice(0, passwordIndex)).at(-1);
        formUsernames?.set(input.form, username);
        return username === input;
    }

    function isCredentialInput(input, formUsernames) {
        if (!isUsableInput(input)) return false;
        if (input.type === "password") return isLoginPasswordInput(input);
        if (!usernameCandidates([input]).length) return false;
        return hasUsernameHint(input) || isUsernameBeforePassword(input, formUsernames);
    }

    // Buttons that only reveal or mask a password are not login steps.
    const VISIBILITY_TOGGLE_RE = /show|hide|reveal|unmask|toggle|visib|(?<![a-z])eye|eye(?![a-z])/i;
    function isVisibilityToggle(control) {
        if (!control?.getAttribute) return false;
        if (control.hasAttribute?.("aria-pressed")) return true;
        const text = String(control.textContent || "").trim();
        return [
            control.id,
            control.getAttribute("class"),
            control.getAttribute("name"),
            control.getAttribute("title"),
            control.getAttribute("aria-label"),
            control.getAttribute("data-testid"),
            control instanceof HTMLInputElement ? control.value : "",
            text.length <= 40 ? text : "",
        ].some(value => value && VISIBILITY_TOGGLE_RE.test(String(value)));
    }

    // Hosts of the extension's in-page controls. A registry rather than a class
    // name or tag, so pages cannot make their own elements look like ours.
    const extensionUi = new WeakSet();
    function markExtensionUi(element) {
        extensionUi.add(element);
        return element;
    }
    function isExtensionUi(node) {
        return Boolean(node) && extensionUi.has(node);
    }

    return {
        USERNAME_INPUT_TYPES,
        isExtensionUi,
        isVisibilityToggle,
        markExtensionUi,
        autocompleteTokens,
        credentialFields,
        credentialScope,
        hasSearchHint,
        hasUsernameHint,
        inputDescriptors,
        isCredentialInput,
        isElementVisible,
        isLoginPasswordInput,
        isConfirmationPasswordInput,
        isNewPasswordInput,
        isTotpInput,
        isUsableInput,
        scopeInputs,
        stopWatchingLabels,
        usernameCandidates,
        withVisibilityCache,
    };
})();
