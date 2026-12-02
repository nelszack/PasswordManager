const { generator: policy } = require("./shared_rules.js");

// Generation runs in the page, but every limit, default and word list comes
// from the shared Rust policy (generator.rs) through generated shared rules.
const PasswordManagerGenerator = (() => {
    const defaults = Object.freeze({
        mode: "password",
        length: policy.length.default,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        symbolSet: policy.symbols.default,
        excludeAmbiguous: policy.excludeAmbiguous,
        words: policy.words.default,
        separator: policy.separator.default,
    });
    const within = (value, { min, max }) => Number.isInteger(value) && value >= min && value <= max;
    // UTF-8 length, matching the Rust byte limits.
    const bytes = value =>
        [...value].reduce((total, c) => {
            const point = c.codePointAt(0);
            return total + (point < 0x80 ? 1 : point < 0x800 ? 2 : point < 0x10000 ? 3 : 4);
        }, 0);
    function groups(settings) {
        const ambiguous = new Set(policy.ambiguous);
        return [
            [settings.uppercase, policy.uppercase],
            [settings.lowercase, policy.lowercase],
            [settings.digits, policy.digits],
            [settings.symbols, settings.symbolSet],
        ]
            .filter(([enabled]) => enabled)
            .map(([, value]) =>
                [...new Set(value)].filter(c => !settings.excludeAmbiguous || !ambiguous.has(c)).join("")
            )
            .filter(Boolean);
    }
    function validate(input = {}) {
        const settings = { ...defaults, ...input };
        if (
            !["password", "passphrase"].includes(settings.mode) ||
            !within(settings.length, policy.length) ||
            !within(settings.words, policy.words) ||
            typeof settings.separator !== "string" ||
            bytes(settings.separator) > policy.separator.maxBytes ||
            /[\x00-\x1f\x7f-\x9f]/.test(settings.separator) ||
            typeof settings.symbolSet !== "string" ||
            settings.symbolSet.length > policy.symbols.maxBytes ||
            /[^\x21-\x7e]/.test(settings.symbolSet) ||
            ["uppercase", "lowercase", "digits", "symbols", "excludeAmbiguous"].some(
                key => typeof settings[key] !== "boolean"
            )
        ) {
            throw new Error("Invalid generator settings");
        }
        if (settings.mode === "password" && groups(settings).length === 0)
            throw new Error("Enable at least one non-empty character set");
        return settings;
    }
    function randomIndex(limit) {
        const ceiling = Math.floor(0x100000000 / limit) * limit;
        const value = new Uint32Array(1);
        do {
            crypto.getRandomValues(value);
        } while (value[0] >= ceiling);
        return value[0] % limit;
    }
    function generate(input = {}) {
        const settings = validate(input);
        if (settings.mode === "passphrase") {
            return Array.from(
                { length: settings.words },
                () =>
                    policy.adjectives[randomIndex(policy.adjectives.length)] +
                    policy.nouns[randomIndex(policy.nouns.length)]
            ).join(settings.separator);
        }
        const classes = groups(settings),
            all = classes.join("");
        const characters =
            settings.length >= classes.length ? classes.map(group => group[randomIndex(group.length)]) : [];
        while (characters.length < settings.length) characters.push(all[randomIndex(all.length)]);
        for (let i = characters.length - 1; i > 0; i--) {
            const j = randomIndex(i + 1);
            [characters[i], characters[j]] = [characters[j], characters[i]];
        }
        return characters.join("");
    }
    // The one stored setting (pmGenerator), shared by the popup and the in-page
    // ✨ button. Invalid stored settings (from an older version or manual edits)
    // fall back to the defaults.
    function stored(value) {
        try {
            return validate(value && typeof value === "object" ? value : {});
        } catch (_) {
            return defaults;
        }
    }
    return { defaults, validate, generate, stored };
})();
module.exports = PasswordManagerGenerator;
