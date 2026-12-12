const { autofill: rules } = require("./shared_rules.js");

// Login, card and identity roles guessed from a field's names and labels, using the
// same Rust tables as Android autofill (pm-contracts autofill.rs).
var PasswordManagerContentFields = (() => {
    function normalize(value) {
        return String(value || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    }

    let descriptions = null;
    // A discovery/event read phase shares immutable descriptor arrays. Never
    // retain classifications across a page mutation or an autofill write.
    function withDescriptorCache(action) {
        const previous = descriptions;
        descriptions = new WeakMap();
        try { return action(); }
        finally { descriptions = previous; }
    }
    function describe(descriptors) {
        let result = descriptions?.get(descriptors);
        if (!result) {
            const text = descriptors.filter(Boolean).join(" ").toLowerCase();
            result = { text, normalized: normalize(text), roles: [] };
            descriptions?.set(descriptors, result);
        }
        return result;
    }
    function hints(key, description) {
        return rules.login[key].some(hint => description.normalized.includes(hint));
    }
    function infer(guesses, descriptors) {
        const { normalized } = describe(descriptors);
        const match = guesses.find(guess =>
            guess.any.some(fragments => fragments.every(fragment => normalized.includes(fragment)))
        );
        return match ? match.role : null;
    }
    const inferCard = descriptors => infer(rules.cardGuesses, descriptors);
    const inferIdentity = descriptors => infer(rules.identityGuesses, descriptors);
    function loginHints(key, descriptors) {
        return hints(key, describe(descriptors));
    }
    function cardCode(description) {
        return description.text.split(/\s+/).some(token => rules.login.cardTokens.includes(token)) ||
            description.text.split(/[^a-z0-9]+/).some(word => rules.login.cardCodeWords.includes(word)) ||
            hints("cardCodeHints", description);
    }
    function isCardCode(descriptors) { return cardCode(describe(descriptors)); }

    function loginRole(descriptors, passwordInput = false) {
        const description = describe(descriptors);
        const key = passwordInput ? 1 : 0;
        if (description.roles[key] !== undefined) return description.roles[key];
        const words = description.text.split(/[^a-z0-9]+/);
        const password = passwordInput || hints("passwordHints", description);
        for (const role of rules.login.priority) {
            let matches;
            switch (role) {
                case "card-code": matches = cardCode(description); break;
                case "one-time-code":
                    matches = words.some(word => rules.login.otpWords.includes(word)) || hints("otpHints", description);
                    break;
                case "new-password": matches = password && hints("newPasswordHints", description); break;
                case "current-password": matches = password; break;
                case "search": matches = hints("searchHints", description); break;
                case "username": matches = hints("usernameHints", description); break;
                default: throw new Error(`Unknown login rule: ${role}`);
            }
            if (matches) return description.roles[key] = role === "card-code" || role === "search" ? null : role;
        }
        return description.roles[key] = null;
    }
    return { inferCard, inferIdentity, normalize, loginHints, isCardCode, loginRole, withDescriptorCache };
})();
module.exports = PasswordManagerContentFields;
