// Generated from Rust native-operation policy; do not edit by hand.
module.exports = (function () {
    "use strict";
    const protocolVersion = 12;
    const operations = Object.freeze({
  "cancel": {
    "mutates": false,
    "lane": "control",
    "timeoutMs": 5000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "target"
    ],
    "optionalFields": [],
    "resultShape": "message"
  },
  "copyGenerated": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "password"
    ],
    "optionalFields": [],
    "resultShape": "message"
  },
  "copyItem": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "entryId",
      "field",
      "expectedRevision",
      "expectedSession"
    ],
    "optionalFields": [],
    "resultShape": "message"
  },
  "copyLoginValue": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "entryId",
      "field",
      "expectedRevision",
      "expectedSession"
    ],
    "optionalFields": [],
    "resultShape": "message"
  },
  "createPasskey": {
    "mutates": true,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "passkeyRequest",
      "expectedSession"
    ],
    "optionalFields": [
      "verificationToken"
    ],
    "resultShape": "passkeyCredential"
  },
  "duoRequests": {
    "mutates": false,
    "lane": "duo",
    "timeoutMs": 65000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "entryId",
      "expectedSession"
    ],
    "optionalFields": [],
    "resultShape": "duoArray"
  },
  "duoRespond": {
    "mutates": true,
    "lane": "duo",
    "timeoutMs": 65000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "entryId",
      "requestId",
      "fingerprint",
      "approve",
      "expectedSession"
    ],
    "optionalFields": [
      "verificationCode"
    ],
    "resultShape": "message"
  },
  "getAutofillItem": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "entryId",
      "expectedRevision",
      "expectedSession"
    ],
    "optionalFields": [],
    "resultShape": "autofill"
  },
  "getAutofillItems": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "kind"
    ],
    "optionalFields": [
      "query",
      "fields",
      "cursor"
    ],
    "resultShape": "itemPage"
  },
  "getDuoItems": {
    "mutates": false,
    "lane": "duo",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain"
    ],
    "optionalFields": [],
    "resultShape": "summaryArray"
  },
  "getLoginItem": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "entryId",
      "expectedRevision",
      "expectedSession"
    ],
    "optionalFields": [],
    "resultShape": "login"
  },
  "getLoginItems": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain"
    ],
    "optionalFields": [
      "query",
      "fields",
      "cursor",
      "authenticator"
    ],
    "resultShape": "itemPage"
  },
  "getPasskeyAssertion": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "entryId",
      "passkeyRequest",
      "expectedRevision",
      "expectedSession"
    ],
    "optionalFields": [
      "verificationToken"
    ],
    "resultShape": "passkeyCredential"
  },
  "getPasskeys": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "passkeyRequest"
    ],
    "optionalFields": [],
    "resultShape": "passkeyArray"
  },
  "getTotp": {
    "mutates": true,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "entryId",
      "expectedRevision",
      "expectedSession"
    ],
    "optionalFields": [],
    "resultShape": "authenticator"
  },
  "lock": {
    "mutates": true,
    "lane": "control",
    "timeoutMs": 15000,
    "allowedSenders": [
      "popup",
      "background"
    ],
    "requiredFields": [],
    "optionalFields": [],
    "resultShape": "message"
  },
  "openDesktop": {
    "mutates": false,
    "lane": "control",
    "timeoutMs": 15000,
    "allowedSenders": [
      "popup",
      "picker",
      "background"
    ],
    "requiredFields": [],
    "optionalFields": [
      "entryId"
    ],
    "resultShape": "message"
  },
  "operationStatus": {
    "mutates": false,
    "lane": "control",
    "timeoutMs": 15000,
    "allowedSenders": [
      "popup",
      "prompt",
      "background"
    ],
    "requiredFields": [
      "operationId"
    ],
    "optionalFields": [],
    "resultShape": "receipt"
  },
  "reviewLoginSave": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "password"
    ],
    "optionalFields": [
      "username"
    ],
    "resultShape": "loginSaveReview"
  },
  "saveCredentials": {
    "mutates": true,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "password",
      "name",
      "expectedSession"
    ],
    "optionalFields": [
      "username"
    ],
    "resultShape": "message"
  },
  "searchItems": {
    "mutates": false,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "query"
    ],
    "optionalFields": [
      "logins"
    ],
    "resultShape": "itemPage"
  },
  "status": {
    "mutates": false,
    "lane": "control",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [],
    "optionalFields": [],
    "resultShape": "status"
  },
  "statusEvents": {
    "mutates": false,
    "lane": "events",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [],
    "optionalFields": [],
    "resultShape": "status"
  },
  "updateCredentials": {
    "mutates": true,
    "lane": "work",
    "timeoutMs": 15000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "entryId",
      "password",
      "expectedRevision",
      "expectedSession"
    ],
    "optionalFields": [
      "username",
      "addDomain"
    ],
    "resultShape": "message"
  },
  "verifyPasskeyUser": {
    "mutates": false,
    "lane": "approval",
    "timeoutMs": 100000,
    "allowedSenders": [
      "background"
    ],
    "requiredFields": [
      "domain",
      "expectedSession"
    ],
    "optionalFields": [],
    "resultShape": "message"
  }
});
    // Per-type labels shared with the desktop app, CLI and Android (item_profile.rs).
    const itemProfiles = Object.freeze({
  "api-secret": {
    "owner": "Account or service",
    "secret": "API key or token",
    "title": "API secret"
  },
  "identity": {
    "owner": "Full name",
    "secret": "Identity number",
    "title": "Identity"
  },
  "login": {
    "owner": "Username or email",
    "secret": "Password",
    "title": "Login"
  },
  "payment-card": {
    "owner": "Cardholder",
    "secret": "Card number",
    "title": "Payment card"
  },
  "secure-note": {
    "owner": "Owner",
    "secret": "Private content",
    "title": "Secure note"
  },
  "software-license": {
    "owner": "Licensed to",
    "secret": "License key",
    "title": "Software license"
  },
  "ssh-key": {
    "owner": "User or host",
    "secret": "Private key",
    "title": "SSH key"
  },
  "wifi": {
    "owner": "Network name",
    "secret": "Wi-Fi password",
    "title": "Wi-Fi"
  }
});
    const kinds = new Set(["login", "secure-note", "payment-card", "identity", "wifi", "software-license", "ssh-key", "api-secret"]);
    // How each OperationState classifies (protocol.rs); operation_outcome.js mirrors it.
    const operationStates = Object.freeze({
  "committed": {
    "committed": true,
    "needsReview": false,
    "settled": true
  },
  "committed_durability_unknown": {
    "committed": true,
    "needsReview": true,
    "settled": true
  },
  "failed": {
    "committed": false,
    "needsReview": false,
    "settled": true
  },
  "pending": {
    "committed": false,
    "needsReview": false,
    "settled": false
  },
  "unknown": {
    "committed": false,
    "needsReview": true,
    "settled": false
  }
});
    const outcomeStates = new Set(Object.keys(operationStates));
    const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
    const integer = value => Number.isSafeInteger(value) && value >= 0;
    const positive = value => integer(value) && value > 0;
    const text = value => typeof value === "string";
    const nullableText = value => value === null || text(value);
    const unsigned64 = value => text(value) && /^(0|[1-9]\d{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n;
    const identifier = value => text(value) && /^[a-zA-Z0-9_-]{1,128}$/.test(value);
    function bounded(value, limit, singleLine = false) {
        return text(value) && new TextEncoder().encode(value).length <= limit && (!singleLine || !/[\0\r\n]/.test(value));
    }
    function fail(message) { throw new Error(message); }
    function validateRequest(action, fields = {}) {
        const policy = operations[action];
        if (!policy || !object(fields)) fail("Unsupported native operation");
        const allowed = new Set([...policy.requiredFields, ...policy.optionalFields, ...(policy.mutates ? ["operationId"] : [])]);
        for (const [key, value] of Object.entries(fields)) {
            if (value === undefined) continue;
            if (!allowed.has(key)) fail("Unexpected native request field");
            let valid;
            switch (key) {
                case "operationId": valid = identifier(value); break;
                case "expectedSession": valid = text(value) && /^[a-fA-F0-9]{64}$/.test(value); break;
                case "entryId": valid = positive(value); break;
                case "expectedRevision": valid = integer(value); break;
                case "approve": case "addDomain": case "logins": case "authenticator": valid = typeof value === "boolean"; break;
                case "target": valid = positive(value); break;
                case "kind": valid = ["payment-card", "identity"].includes(value); break;
                case "fields": valid = Array.isArray(value) && value.length <= 3 && new Set(value).size === value.length
                    && value.every(field => ["username", "urls", "tags"].includes(field)); break;
                case "cursor": valid = text(value) && /^[0-9a-f]{1,8}\.[0-9a-f]{32}$/.test(value); break;
                case "domain": valid = bounded(value, 2048, true) && value.length > 0; break;
                case "password": valid = bounded(value, 65536); break;
                case "username": case "name": valid = bounded(value, 4096, true); break;
                case "requestId": valid = bounded(value, 256, true) && /^[a-zA-Z0-9_-]+$/.test(value); break;
                case "fingerprint": valid = text(value) && /^[a-fA-F0-9]{128}$/.test(value); break;
                case "verificationCode": valid = text(value) && /^\d{0,6}$/.test(value); break;
                case "verificationToken": valid = text(value) && /^[a-f0-9]{64}$/.test(value); break;
                case "passkeyRequest": valid = bounded(value, 65536) && value.startsWith("{"); break;
                case "field": valid = ["username", "password", "totp"].includes(value); break;
                case "query": valid = bounded(value, 256, true) && value.trim().length > 0; break;
                default: valid = false;
            }
            if (!valid) fail("Invalid native request field");
        }
        for (const key of policy.requiredFields) if (fields[key] === undefined || fields[key] === null) fail("Missing native request field");
        if (policy.mutates && !identifier(fields.operationId)) fail("Mutation requires an operation ID");
        if (action === "duoRespond" && !fields.approve && fields.verificationCode) fail("Denial cannot include a verification code");
        return fields;
    }
    function summary(item) {
        return object(item) && positive(item.id) && integer(item.revision) && text(item.name)
            && nullableText(item.username) && kinds.has(item.kind) && Array.isArray(item.urls) && item.urls.every(text)
            && typeof item.has_totp === "boolean" && typeof item.has_duo === "boolean";
    }
    function receipt(value) {
        return object(value) && identifier(value.operationId) && outcomeStates.has(value.state)
            && (value.revision === null || integer(value.revision));
    }
    function authenticator(value) {
        return object(value) && text(value.code) && /^\d{6,8}$/.test(value.code)
            && (value.mode === "totp" && positive(value.expires_in) && value.counter === null
                || value.mode === "hotp" && value.expires_in === null && unsigned64(value.counter));
    }
    function duoRequest(value) {
        return object(value) && text(value.id) && text(value.application) && text(value.username)
            && text(value.location) && text(value.summary) && integer(value.expires_at)
            && (value.code_digits === null || positive(value.code_digits)) && nullableText(value.unsupported)
            && text(value.fingerprint) && /^[a-fA-F0-9]{128}$/.test(value.fingerprint);
    }
    function validateResult(action, data) {
        const policy = operations[action];
        if (!policy) fail("Unsupported native operation");
        // A committed result may have been discarded on lock; the receipt remains.
        if (policy.mutates && receipt(data)) return data;
        let valid = false;
        switch (policy.resultShape) {
            case "message": valid = text(data); break;
            case "status": valid = object(data) && typeof data.locked === "boolean" && text(data.version) && nullableText(data.warning); break;
            case "summaryArray": valid = Array.isArray(data) && data.every(summary); break;
            case "login": valid = object(data) && positive(data.id) && integer(data.revision) && text(data.name) && nullableText(data.username) && text(data.password) && typeof data.has_totp === "boolean"; break;
            case "autofill": valid = object(data) && positive(data.id) && integer(data.revision) && text(data.name) && kinds.has(data.kind) && nullableText(data.username) && object(data.values) && Object.entries(data.values).every(([role, value]) => bounded(role, 64, true) && bounded(value, 65536)); break;
            case "authenticator": valid = authenticator(data); break;
            case "duoArray": valid = Array.isArray(data) && data.every(duoRequest); break;
            case "receipt": valid = receipt(data); break;
            case "passkeyArray": valid = Array.isArray(data) && data.every(choice => object(choice) && positive(choice.id) && integer(choice.revision) && text(choice.rp_id) && typeof choice.user_name === "string" && typeof choice.display_name === "string"); break;
            case "loginSaveReview": valid = object(data) && (data.alreadySaved === null || summary(data.alreadySaved)) && Array.isArray(data.candidates) && data.candidates.every(summary) && Array.isArray(data.usernameMatches) && data.usernameMatches.every(positive) && (data.target === null || summary(data.target)) && typeof data.preferUpdate === "boolean"; break;
            case "itemPage": valid = object(data) && Array.isArray(data.items) && data.items.every(summary) && integer(data.total)
                && (data.cursor === undefined || data.cursor === null || text(data.cursor))
                && (data.truncated === undefined || typeof data.truncated === "boolean"); break;
            case "passkeyCredential": valid = object(data) && text(data.id) && data.rawId === data.id && data.type === "public-key" && object(data.response) && text(data.response.clientDataJSON) && object(data.clientExtensionResults); break;
        }
        if (!valid) fail("Invalid native operation result");
        return data;
    }
    return { protocolVersion, operations, itemProfiles, operationStates, validateRequest, validateResult };
})();
