// Credential field limits have one home: the generated command contract
// (name and username at most 4096 single-line bytes, password at most 65536
// bytes), which background_native.js enforces on every request. This only asks
// the contract which field breaks them, so forms can say which one to fix.
const contract = require("./command_contract.js");

// Valid values for every other saveCredentials field, so one field is judged alone.
const VALID = Object.freeze({
    domain: "https://example.invalid",
    name: "name",
    password: "password",
    expectedSession: "0".repeat(64),
    operationId: "field-check",
});
const MESSAGES = Object.freeze({
    name: "The name is too long or has a line break",
    username: "The username is too long or has a line break",
    password: "The password is too long or has a line break",
});

// A plain-language problem with these fields, or "" when they are acceptable.
function problem(fields) {
    for (const key of ["name", "username", "password"]) {
        const value = fields[key];
        if (value === undefined) continue;
        // Browser password inputs are single-line; a line break did not come from one.
        if (key === "password" && /[\0\r\n]/.test(value)) return MESSAGES.password;
        try {
            contract.validateRequest("saveCredentials", { ...VALID, [key]: value });
        } catch (_) {
            return MESSAGES[key];
        }
    }
    return "";
}

module.exports = { problem };
