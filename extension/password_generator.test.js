const test = require("node:test");
const assert = require("node:assert/strict");
const generator = require("./password_generator.js");

test("configured generation honors exact lengths, enabled sets, and ambiguity filtering", () => {
    for (const length of [8, 9, 37, 255]) {
        const password = generator.generate({ length, symbols: false });
        assert.equal(password.length, length);
        assert.match(password, /^[A-HJ-NP-Za-km-np-z2-9]+$/);
        assert.match(password, /[A-Z]/); assert.match(password, /[a-z]/); assert.match(password, /[2-9]/);
    }
    assert.match(generator.generate({ uppercase: false, lowercase: false, digits: false, symbolSet: "?!", length: 12 }), /^[?!]{12}$/);
    assert.throws(() => generator.generate({ uppercase: false, lowercase: false, digits: false, symbols: false }), /Enable/);
    for (const options of [{ length: 0 }, { length: 7 }, { length: 256 }, { length: 8.5 }, { words: 2 }, { words: 65 }, { symbolSet: "é" }, { separator: "\n" }, { separator: "-".repeat(33) }, { separator: "é".repeat(17) }, { separator: "\u0085" }, { separator: "\u009f" }, { digits: "yes" }]) {
        assert.throws(() => generator.validate(options), /Invalid/);
    }
});

test("passphrases use the configured word count and separator", () => {
    const result = generator.generate({ mode: "passphrase", words: 7, separator: "." });
    assert.equal(result.split(".").length, 7);
    assert.match(result, /^[a-z]+(?:\.[a-z]+){6}$/);
    assert.equal(generator.generate({ mode: "passphrase", words: 3 }).split("-").length, 3);
});

test("limits and defaults come from the shared Rust policy", () => {
    const { generator: generatorPolicy } = require("./shared_rules.js");
    assert.equal(generator.defaults.length, generatorPolicy.length.default);
    assert.equal(generator.defaults.words, generatorPolicy.words.default);
    assert.equal(generator.defaults.excludeAmbiguous, generatorPolicy.excludeAmbiguous);
    assert.equal(generator.defaults.symbolSet, generatorPolicy.symbols.default);
    const word = new RegExp(`^(${generatorPolicy.adjectives.join("|")})(${generatorPolicy.nouns.join("|")})$`);
    for (const part of generator.generate({ mode: "passphrase", words: 10 }).split("-")) assert.match(part, word);
});

test("the stored setting applies everywhere and invalid values fall back to defaults", () => {
    assert.equal(generator.stored({ length: 25 }).length, 25);
    assert.equal(generator.stored({ length: 0 }), generator.defaults);
    assert.deepEqual(generator.stored(undefined), generator.defaults);
    assert.deepEqual(generator.stored("nonsense"), generator.defaults);
    assert.equal("settingsForSite" in generator, false, "per-site overrides are gone");
});
