"use strict";
const { autocompleteTokens, inputDescriptors, isElementVisible } = require("./content_detection.js");
const { setControlValue } = require("./content_value.js");
const PasswordManagerContentFields = require("./content_fields.js");
const { autofill: rules } = require("./shared_rules.js");
module.exports.create = function create({ bridge }) {
    const CARD_AUTOCOMPLETE_FIELDS = new Set(rules.cardRoles);
    // Name and address fields establish identity context for email/phone fields.
    const IDENTITY_CONTEXT_FIELDS = new Set(rules.identityContextRoles);
    const IDENTITY_AUTOCOMPLETE_FIELDS = new Set([...rules.identityContextRoles, ...rules.contactRoles]);
    const LOGIN_TOKENS = new Set(rules.loginTokens);

    function formScope(input) {
        return input.form || input.closest("[role='form'], dialog, form") || input.parentElement || document;
    }

    // Whether formControls(scope) would list control, without listing them all.
    function inFormScope(scope, control) {
        if (!control.isConnected) return false;
        return scope instanceof HTMLFormElement ? control.form === scope : scope.contains(control) && control !== scope;
    }

    function formControls(scope) {
        const controls =
            scope instanceof HTMLFormElement
                ? Array.from(scope.elements)
                : Array.from(scope.querySelectorAll("input, select, textarea"));
        return controls.filter(
            control =>
                control instanceof HTMLInputElement ||
                control instanceof HTMLSelectElement ||
                control instanceof HTMLTextAreaElement
        );
    }

    function inferredCardField(control) {
        return PasswordManagerContentFields.inferCard(inputDescriptors(control));
    }

    function inferredIdentityField(control) {
        return PasswordManagerContentFields.inferIdentity(inputDescriptors(control));
    }

    function autofillField(control, kind) {
        if (control instanceof HTMLInputElement && !["text", "email", "tel", "number", "month"].includes(control.type))
            return null;
        const tokens = autocompleteTokens(control);
        const explicit = tokens.find(
            token =>
                CARD_AUTOCOMPLETE_FIELDS.has(token) ||
                IDENTITY_AUTOCOMPLETE_FIELDS.has(token) ||
                LOGIN_TOKENS.has(token)
        );
        const fields = kind === "payment-card" ? CARD_AUTOCOMPLETE_FIELDS : IDENTITY_AUTOCOMPLETE_FIELDS;
        // Explicit field roles override guesses from names, labels and classes.
        if (explicit) return fields.has(explicit) ? explicit : null;
        const loginRole = PasswordManagerContentFields.loginRole(inputDescriptors(control));
        if (["one-time-code", "new-password", "current-password"].includes(loginRole)) return null;
        return kind === "payment-card" ? inferredCardField(control) : inferredIdentityField(control);
    }

    function fieldGroup(control) {
        const tokens = autocompleteTokens(control);
        return JSON.stringify([
            tokens.find(token => token.startsWith("section-")) || "",
            tokens.find(token => token === "shipping" || token === "billing") || "",
        ]);
    }

    function typedAutofillKind(input, context = new WeakMap()) {
        if (input.disabled || input.readOnly || !isElementVisible(input)) return null;
        if (autofillField(input, "payment-card")) return "payment-card";

        const identityField = autofillField(input, "identity");
        if (!identityField) return null;
        if (identityField !== "email" && identityField !== "tel") return "identity";

        // Email and phone fields are common on login and search forms. Only attach
        // an identity picker when another address/name field establishes context.
        const scope = formScope(input);
        let groups = context.get(scope);
        if (!groups) {
            groups = new Set();
            for (const control of formControls(scope)) {
                if (control.disabled || control.readOnly || !isElementVisible(control)) continue;
                if (IDENTITY_CONTEXT_FIELDS.has(autofillField(control, "identity"))) groups.add(fieldGroup(control));
            }
            context.set(scope, groups);
        }
        return groups.has(fieldGroup(input)) ? "identity" : null;
    }

    // The vault computes each role's value (custom-field aliases, split
    // expiry dates, names), exactly as it does for Android autofill.
    function autofillValue(item, field) {
        return Object.hasOwn(item.values || {}, field) ? String(item.values[field]) : "";
    }

    function fillFormControl(control, value) {
        if (!control || control.disabled || control.readOnly || !isElementVisible(control)) return;
        if (control instanceof HTMLSelectElement) {
            const wanted = String(value).trim().toLowerCase();
            const option = Array.from(control.options).find(
                candidate =>
                    candidate.value.trim().toLowerCase() === wanted || candidate.text.trim().toLowerCase() === wanted
            );
            if (!option) return;
            setControlValue(control, option.value);
        } else {
            setControlValue(control, value);
        }
    }

    function typedFillContext(input) {
        return { scope: formScope(input), group: fieldGroup(input) };
    }

    function fillTypedItem(anchor, item, context = typedFillContext(anchor)) {
        const { scope, group } = context;
        if (!scope.isConnected) return;
        const kind = item.kind;
        const targets = formControls(scope).map((control, index) => ({
            control,
            index,
            id: control.id,
            name: control.name,
            field: fieldGroup(control) === group ? autofillField(control, kind) : null,
        }));
        for (const target of targets) {
            const { index, field, id, name } = target;
            if (!scope.isConnected) return;
            if (!field) continue;
            // Prefer the original control or a unique stable identifier when a
            // page replaces/reorders fields; use position only for unnamed fields.
            // Rescan the form only once the original has gone, so large forms
            // stay linear when nothing was replaced.
            let control = target.control;
            if (!inFormScope(scope, control)) {
                const current = formControls(scope);
                const matches = current.filter(
                    candidate =>
                        (id ? candidate.id === id : name && candidate.name === name) &&
                        fieldGroup(candidate) === group &&
                        autofillField(candidate, kind) === field
                );
                control = matches.length === 1 ? matches[0] : !id && !name ? current[index] : null;
            }
            if (!control || fieldGroup(control) !== group || autofillField(control, kind) !== field) continue;
            const value = autofillValue(item, field);
            if (value) fillFormControl(control, value);
        }
        if (anchor.isConnected) anchor.focus();
    }

    return { typedAutofillKind, fillTypedItem, typedFillContext };
};
