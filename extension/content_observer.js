"use strict";
const {
    isTotpInput,
    isCredentialInput,
    isUsableInput,
    isNewPasswordInput,
    isExtensionUi = () => false,
    withVisibilityCache = action => action(),
} = require("./content_detection.js");
// The one subtree observer per frame. Discovery uses it directly; other page
// mutations (control layout, Duo text) are dispatched through onMutations.
module.exports.create = function create({
    controls,
    generator,
    autofill,
    onRoot = () => {},
    onRemoveRoot = () => {},
    onMutations = () => {},
    observeText = false,
}) {
    const { createSecureTotpButton, createSecureTypedButton, createSecureCredentialButton, removeSecurePickerButton } =
        controls;
    const { createGeneratorButton, removeGeneratorButton } = generator;
    const { typedAutofillKind } = autofill;
    let observer;
    let handleMutations = () => {};
    let scan = () => {};
    let disposed = false;
    const registeredRoots = new Set();
    // Attribute churn does not change subtree membership. Keep a small LRU of
    // static discovery snapshots; child-list mutations invalidate affected trees.
    const snapshots = new Map();
    function snapshot(root) {
        let result = snapshots.get(root);
        snapshots.delete(root);
        if (!result) {
            const elements = [...(root.querySelectorAll?.("*") || [])];
            result = { elements, inputs: elements.filter(isFormControl) };
        }
        snapshots.set(root, result);
        if (snapshots.size > 8) snapshots.delete(snapshots.keys().next().value);
        return result;
    }
    function dispose() {
        disposed = true;
        observer?.disconnect();
        for (const root of registeredRoots) onRemoveRoot(root);
        registeredRoots.clear();
        snapshots.clear();
    }
    function isFormControl(element) {
        return (
            element instanceof HTMLInputElement ||
            element instanceof HTMLSelectElement ||
            element instanceof HTMLTextAreaElement
        );
    }
    // Classify one control (style and layout reads only) and queue the matching
    // control changes, so a scan never interleaves page writes with later reads.
    function attachInput(input, formUsernames, typedContext, writes) {
        // Ignore extension UI elements
        if (!isFormControl(input) || isExtensionUi(input)) return;
        const typedKind = typedAutofillKind(input, typedContext);
        if (isTotpInput(input)) {
            writes.push(() => createSecureTotpButton(input));
        } else if (typedKind) {
            writes.push(() => createSecureTypedButton(input, typedKind));
        } else if (isCredentialInput(input, formUsernames)) {
            writes.push(() => createSecureCredentialButton(input));
        } else {
            writes.push(() => removeSecurePickerButton(input));
        }
        if (isUsableInput(input) && input.type === "password" && isNewPasswordInput(input)) {
            writes.push(() => createGeneratorButton(input));
        } else {
            writes.push(() => removeGeneratorButton(input));
        }
    }

    // Visit each light DOM / open shadow DOM subtree once for both discovery and
    // observation. No credentials are fetched during this scan.
    function attachToInputs(root = document, observeRoot = () => {}) {
        return withVisibilityCache(() => {
            const roots = [root];
            // Form classification is shared within this scan, then discarded so later
            // DOM changes and user interactions always inspect the current fields.
            const formUsernames = new WeakMap();
            const typedContext = new WeakMap();
            const writes = [];
            for (let index = 0; index < roots.length; index++) {
                const openRoot = roots[index];
                observeRoot(openRoot);
                if (isFormControl(openRoot)) attachInput(openRoot, formUsernames, typedContext, writes);
                if (openRoot.shadowRoot) roots.push(openRoot.shadowRoot);
                // Ordinary controls are leaves; unusual author-created descendants
                // still receive full discovery.
                if (isFormControl(openRoot) && !openRoot.children?.length && !openRoot.shadowRoot) continue;
                const discovered = snapshot(openRoot);
                for (const input of discovered.inputs) attachInput(input, formUsernames, typedContext, writes);
                // Inspect existing elements even on cache hits: a page may attach an
                // open shadow root without a child-list mutation on its host.
                for (const candidate of discovered.elements) {
                    if (candidate.shadowRoot) roots.push(candidate.shadowRoot);
                }
            }
            for (const write of writes) write();
        });
    }

    // Follow shadow hosts too: Node.contains does not cross shadow boundaries.
    function coveredByPendingRoot(root, pendingRoots) {
        for (let parent = root.parentNode || root.host; parent; parent = parent.parentNode || parent.host) {
            if (pendingRoots.has(parent)) return true;
        }
        return false;
    }

    function observeInputs() {
        const pendingRoots = new Set();
        let attachScheduled = false;
        handleMutations = mutations => {
            // Ignore the extension's own controls being added, removed or moved.
            mutations = mutations.filter(mutation => {
                if (mutation.type === "attributes") return !isExtensionUi(mutation.target);
                if (mutation.type !== "childList") return true;
                const changed = [...(mutation.addedNodes || []), ...(mutation.removedNodes || [])];
                return !changed.length || !changed.every(isExtensionUi);
            });
            if (!mutations.length) return;
            for (const mutation of mutations) {
                if (mutation.type !== "childList") continue;
                // Mutation targets invalidate ancestor snapshots, including across shadow hosts.
                if (!mutation.target) {
                    snapshots.clear();
                    continue;
                }
                for (let node = mutation.target; node; node = node.parentNode || node.host) snapshots.delete(node);
                // Detached trees may change outside observation. Invalidate cached
                // descendants too when they leave or reenter an observed tree.
                const changedRoots = new Set([...(mutation.addedNodes || []), ...(mutation.removedNodes || [])]);
                for (const root of snapshots.keys()) {
                    if (changedRoots.has(root) || coveredByPendingRoot(root, changedRoots)) snapshots.delete(root);
                }
            }
            let removedRoot = false;
            for (const root of registeredRoots) {
                if (root.host && !root.host.isConnected) {
                    onRemoveRoot(root);
                    registeredRoots.delete(root);
                    removedRoot = true;
                }
            }
            if (removedRoot) {
                observer.disconnect();
                for (const root of registeredRoots) observer.observe(root, observationOptions);
            }
            for (const mutation of mutations) {
                if (mutation.type === "attributes") {
                    if (
                        isFormControl(mutation.target) ||
                        ["class", "style", "hidden", "open"].includes(mutation.attributeName)
                    ) {
                        scheduleAttach(mutation.target);
                    }
                }
                for (const node of mutation.addedNodes || []) {
                    if (node.nodeType === 1) scheduleAttach(node);
                }
            }
            onMutations(mutations);
        };
        observer = new MutationObserver(records => handleMutations(records));
        const observationOptions = {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: [
                "class",
                "style",
                "hidden",
                "open",
                "type",
                "autocomplete",
                "disabled",
                "readonly",
                "id",
                "name",
                "placeholder",
                "aria-label",
                "role",
            ],
            ...(observeText ? { characterData: true } : {}),
        };
        const observeRoot = root => {
            if (disposed || (root !== document && !root.host) || registeredRoots.has(root)) return;
            registeredRoots.add(root);
            onRoot(root);
            observer.observe(root, observationOptions);
        };
        const scheduleAttach = root => {
            if (disposed) return;
            pendingRoots.add(root);
            if (attachScheduled) return;
            attachScheduled = true;
            requestAnimationFrame(() => {
                attachScheduled = false;
                if (disposed) {
                    pendingRoots.clear();
                    return;
                }
                for (const pending of pendingRoots) {
                    if (!pending.isConnected || coveredByPendingRoot(pending, pendingRoots)) continue;
                    attachToInputs(pending, observeRoot);
                }
                pendingRoots.clear();
            });
        };

        scan = root => {
            snapshots.clear();
            attachToInputs(root, observeRoot);
        };
        scan(document);
    }

    // Deliver queued records now, for readers that must not use stale state.
    function flush() {
        const records = observer?.takeRecords?.() || [];
        if (records.length) handleMutations(records);
    }

    return { attachToInputs, coveredByPendingRoot, observeInputs, dispose, flush, scan: root => scan(root) };
};
