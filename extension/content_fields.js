const { autofill: rules } = require("./shared_rules.js");

// Login, card and identity roles guessed from a field's names and labels, using the
// same Rust tables as Android autofill (pm-contracts autofill.rs).
var PasswordManagerContentFields = (() => {
    function normalize(value) {
        return String(value || "")
            .toLowerCase()
            .replace(/[^a-z0-9]/g, "");
    }

    function infer(guesses, descriptors) {
        const description = normalize(descriptors.filter(Boolean).join(" "));
        const match = guesses.find(guess =>
            guess.any.some(fragments => fragments.every(fragment => description.includes(fragment)))
        );
        return match ? match.role : null;
    }

    const inferCard = descriptors => infer(rules.cardGuesses, descriptors);
    const inferIdentity = descriptors => infer(rules.identityGuesses, descriptors);

    function loginHints(key, descriptors) {
        const description = normalize(descriptors.filter(Boolean).join(" "));
        return rules.login[key].some(hint => description.includes(hint));
    }

    function isCardCode(descriptors) {
        const description = descriptors.filter(Boolean).join(" ").toLowerCase();
        return description.split(/\s+/).some(token => rules.login.cardTokens.includes(token)) ||
            description.split(/[^a-z0-9]+/).some(word => rules.login.cardCodeWords.includes(word)) ||
            loginHints("cardCodeHints", descriptors);
    }

    function loginRole(descriptors, passwordInput = false) {
        const description = descriptors.filter(Boolean).join(" ").toLowerCase();
        const words = description.split(/[^a-z0-9]+/);
        const password = passwordInput || loginHints("passwordHints", descriptors);
        for (const role of rules.login.priority) {
            let matches;
            switch (role) {
                case "card-code": matches = isCardCode(descriptors); break;
                case "one-time-code":
                    matches = words.some(word => rules.login.otpWords.includes(word)) || loginHints("otpHints", descriptors);
                    break;
                case "new-password": matches = password && loginHints("newPasswordHints", descriptors); break;
                case "current-password": matches = password; break;
                case "search": matches = loginHints("searchHints", descriptors); break;
                case "username": matches = loginHints("usernameHints", descriptors); break;
                default: throw new Error(`Unknown login rule: ${role}`);
            }
            if (matches) return role === "card-code" || role === "search" ? null : role;
        }
        return null;
    }

    return { inferCard, inferIdentity, normalize, loginHints, isCardCode, loginRole };
})();

module.exports = PasswordManagerContentFields;
