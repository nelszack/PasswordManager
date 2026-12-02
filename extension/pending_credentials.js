// A username remembered between the steps of a multi-page sign-in. This is the
// one validation and the one age limit for those records.
const credentialFields = require("./credential_fields.js");
module.exports = (function () {
    "use strict";

    const MAX_AGE_MS = 60_000;

    // Username limits are the command contract's (credential_fields.js).
    function validUsername(value) {
        return typeof value === "string" && value.length > 0 && !credentialFields.problem({ username: value });
    }

    function create(pending, domain, now = Date.now()) {
        if (
            !pending ||
            typeof pending !== "object" ||
            Array.isArray(pending) ||
            !validUsername(pending.username) ||
            "password" in pending ||
            typeof domain !== "string"
        ) {
            throw new Error("Invalid pending credentials");
        }
        return {
            domain,
            username: String(pending.username || ""),
            time: now,
        };
    }

    function usable(record, domain, now = Date.now()) {
        return (
            Boolean(record) &&
            typeof record === "object" &&
            !Array.isArray(record) &&
            record.domain === domain &&
            validUsername(record.username) &&
            !("password" in record) &&
            Number.isFinite(record.time) &&
            now >= record.time &&
            now - record.time < MAX_AGE_MS
        );
    }

    return { MAX_AGE_MS, create, usable };
})();
