const test = require("node:test");
const assert = require("node:assert/strict");
const fields = require("./content_fields.js");

test("read-phase classifications distinguish password fields and discard cached misses", () => {
    const descriptors = ["unrelated"];
    fields.withDescriptorCache(() => {
        assert.equal(fields.loginRole(descriptors), null);
        assert.equal(fields.loginRole(descriptors), null);
        assert.equal(fields.loginRole(descriptors, true), "current-password");
        assert.equal(fields.loginRole(descriptors, true), "current-password");
        assert.equal(fields.inferCard(descriptors), null);
    });
    descriptors[0] = "one-time-code";
    assert.equal(fields.loginRole(descriptors), "one-time-code");
    descriptors[0] = "username";
    assert.equal(fields.loginRole(descriptors), "username", "uncached calls inspect current descriptors");
});

test("card fields are inferred from common accessible descriptors", () => {
    assert.equal(fields.inferCard(["Card number"]), "cc-number");
    assert.equal(fields.inferCard(["expiration month"]), "cc-exp-month");
    assert.equal(fields.inferCard(["CVV security code"]), "cc-csc");
    assert.equal(fields.inferCard(["unrelated"]), null);
});

test("identity inference covers names, addresses, and contact details", () => {
    for (const [label, expected] of [
        ["Given name", "given-name"], ["Apartment or suite", "address-line2"],
        ["ZIP code", "postal-code"], ["Telephone", "tel"],
        ["County", "address-level3"], ["State", "address-level1"],
        ["Country name", "country-name"], ["Middle name", "additional-name"],
        ["address1", "address-line1"], ["address2", "address-line2"], ["address3", "address-line3"]
    ]) assert.equal(fields.inferIdentity([label]), expected, label);
});

test("descriptions are normalized as the Rust rules expect", () => {
    assert.equal(fields.normalize(" Address_Line 1 "), "addressline1");
    // Fragments may appear in any order, and punctuation is ignored.
    assert.equal(fields.inferCard(["Month of expiry"]), "cc-exp-month");
    assert.equal(fields.inferIdentity(["E-mail"]), "email");
});

test("guesses come from the shared Rust tables", () => {
    const { autofill } = require("./shared_rules.js");
    assert.ok(autofill.cardGuesses.some(guess => guess.role === "cc-csc"));
    assert.ok(Object.isFrozen(autofill.identityGuesses[0].any));
    // "unit" is not an address-line-2 guess: it also matches "United States".
    assert.notEqual(fields.inferIdentity(["United Kingdom"]), "address-line2");
});

test("login roles use the shared priority and keyword tables", () => {
    const corpus = [
        ["account identifier", false, "username"],
        ["Login", false, "username"],
        ["Find account", false, null],
        ["current-password", false, "current-password"],
        ["PIN", true, "current-password"],
        ["new_password", true, "new-password"],
        ["Confirm", true, "new-password"],
        ["Repeat password", true, "new-password"],
        ["Create password", true, "new-password"],
        ["Confirm account", false, "username"],
        ["one-time-password", true, "one-time-code"],
        ["Security code", false, "one-time-code"],
        ["mfa", false, "one-time-code"],
        ["2fa_pin", true, "one-time-code"],
        ["verification PIN", true, "one-time-code"],
        ["totpPin", true, "one-time-code"],
        ["smsOTPCode", false, "one-time-code"],
        ["one-time-code CVV2", true, null],
        ["cc-csc otp", false, null],
        ["Card verification code", true, null],
        ["adoption", false, null],
        ["coupon code", false, null],
        ["pin", false, null],
    ];
    for (const [description, password, role] of corpus) {
        assert.equal(fields.loginRole([description], password), role, description);
    }
    assert.equal(fields.loginRole([null, "", "e-mail"]), "username");
    assert.equal(fields.inferCard(["Security code"]), null);
});
