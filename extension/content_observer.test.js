const test = require("node:test");
const assert = require("node:assert/strict");
const { loadScript } = require("./test_harness.cjs");

class Element {
    constructor(children = []) {
        this.nodeType = 1;
        this.isConnected = true;
        this.children = children;
        this.scans = 0;
        for (const child of children) child.parentNode = this;
    }
    querySelectorAll(selector) {
        assert.equal(selector, "*");
        this.scans++;
        return this.children.flatMap(child => [child, ...child.descendants()]);
    }
    descendants() { return this.children.flatMap(child => [child, ...child.descendants()]); }
}
class Input extends Element {
    constructor(kind = "login") {
        super();
        this.kind = kind;
        this.localName = "input";
        this.type = "text";
        this.classList = { contains: () => false };
    }
}

const ownUi = new WeakSet();
function extensionHost() {
    const host = new Element();
    ownUi.add(host);
    return host;
}

function environment(children = [], { observeText = false } = {}) {
    const document = new Element(children);
    const frames = [];
    const controls = [];
    const order = [];
    const observed = [];
    let notify, disconnects = 0, queued = [];
    const dispatched = [];
    const registered = [], removed = [];
    const context = {
        module: { exports: {} },
        document,
        HTMLInputElement: Input,
        HTMLSelectElement: class {},
        HTMLTextAreaElement: class {},
        MutationObserver: class {
            constructor(callback) { notify = callback; }
            observe(root, options) { observed.push({ root, options }); }
            takeRecords() { const records = queued; queued = []; return records; }
            disconnect() { disconnects++; }
        },
        requestAnimationFrame: callback => frames.push(callback),
        typedAutofillKind: input => input.kind === "card" ? "payment-card" : null,
        isTotpInput: input => input.kind === "totp",
        isCredentialInput: input => { order.push("read"); return input.kind === "login"; },
        isUsableInput: input => input.isConnected && !input.disabled,
        isNewPasswordInput: () => false,
        isExtensionUi: node => ownUi.has(node),
        createSecureTotpButton: input => controls.push([input, "totp"]),
        createSecureTypedButton: input => controls.push([input, "card"]),
        createSecureCredentialButton: input => { order.push("write"); controls.push([input, "login"]); },
        removeSecurePickerButton: input => controls.push([input, "remove"]),
        createGeneratorButton: () => assert.fail("unexpected generator"),
        removeGeneratorButton: () => {}
    };
    context.require = () => context;
    loadScript("content_observer.js", context);
    Object.assign(context, context.module.exports.create({ controls: context, generator: context, autofill: context, onRoot: root => registered.push(root), onRemoveRoot: root => removed.push(root),
        onMutations: mutations => dispatched.push(mutations), observeText }));
    context.observeInputs();
    return {
        document, controls, order, observed, frames, registered, removed, dispose: context.dispose, disconnects: () => disconnects,
        notify: mutations => notify(mutations),
        queue: mutations => { queued.push(...mutations); },
        flushRecords: () => context.flush(),
        dispatched,
        flush: () => frames.shift()()
    };
}

function added(...nodes) { return { type: "childList", addedNodes: nodes }; }

test("initial discovery visits nested open shadow roots and preserves control classification", () => {
    const login = new Input();
    const totp = new Input("totp");
    const card = new Input("card");
    const other = new Input("other");
    const nestedHost = new Element();
    nestedHost.shadowRoot = new Element([totp, card]);
    nestedHost.shadowRoot.host = nestedHost;
    const host = new Element([login]);
    host.shadowRoot = new Element([nestedHost, other]);
    host.shadowRoot.host = host;
    const env = environment([host]);
    assert.deepEqual(env.controls, [[login, "login"], [other, "remove"], [totp, "totp"], [card, "card"]]);
    assert.deepEqual(env.observed.map(item => item.root), [env.document, host.shadowRoot, nestedHost.shadowRoot]);
    for (const item of env.observed) {
        assert.equal(item.root.scans, 1);
        assert.equal(item.options.subtree, true);
        assert.ok(item.options.attributeFilter.includes("readonly"));
    }
});

test("a scan classifies every control before changing the page", () => {
    const first = new Input();
    const second = new Input();
    const env = environment([new Element([first]), new Element([second])]);
    assert.deepEqual(env.order, ["read", "read", "write", "write"]);
    assert.deepEqual(env.controls, [[first, "login"], [second, "login"]]);
});

test("one mutation frame coalesces overlapping roots across shadow boundaries in either order", () => {
    for (const parentFirst of [false, true]) {
        const env = environment();
        const input = new Input();
        const child = new Element([input]);
        const host = new Element();
        host.shadowRoot = new Element([child]);
        host.shadowRoot.host = host;
        host.parentNode = env.document;
        env.document.children.push(host);
        env.notify([added(...(parentFirst ? [host, child, input] : [input, child, host]))]);
        assert.equal(env.frames.length, 1);
        env.flush();
        assert.deepEqual(env.controls, [[input, "login"]]);
        assert.equal(host.scans, 1);
        assert.equal(host.shadowRoot.scans, 1);
        assert.equal(child.scans, 0);
        assert.equal(input.scans, 0);
    }
});

test("input attribute changes reclassify controls and detached additions are skipped", () => {
    const input = new Input();
    const env = environment([input]);
    env.controls.length = 0;
    input.kind = "other";
    const detached = new Input();
    detached.isConnected = false;
    env.notify([{ type: "attributes", target: input, addedNodes: [] }, added(detached)]);
    env.flush();
    assert.deepEqual(env.controls, [[input, "remove"]]);
    assert.equal(detached.scans, 0);
});

test("ancestor visibility changes rescan descendants and ignore extension style writes", () => {
    for (const attributeName of ["class", "style", "hidden", "open"]) {
        const input = new Input();
        const container = new Element([input]);
        const env = environment([container]);
        env.controls.length = 0;
        env.notify([{ type: "attributes", target: container, attributeName, addedNodes: [] }]);
        assert.equal(env.frames.length, 1);
        env.flush();
        assert.deepEqual(env.controls, [[input, "login"]]);
        const extensionButton = extensionHost();
        const lookalike = new Element();
        lookalike.classList = { contains: value => value === "my-extension-ui" };
        env.dispatched.length = 0;
        env.notify([{ type: "attributes", target: extensionButton, attributeName: "style", addedNodes: [] }]);
        assert.equal(env.frames.length, 0);
        assert.deepEqual(env.dispatched, [], "own style writes reach no other subscriber either");
        env.notify([{ type: "attributes", target: lookalike, attributeName: "style", addedNodes: [] }]);
        assert.equal(env.frames.length, 1, "page elements cannot opt out by copying a class name");
        assert.equal(env.dispatched.length, 1);
    }
});

test("detaching a shadow root releases its listeners and observation; reinsertion creates one new root controller", () => {
    const host = new Element(); host.shadowRoot = new Element([new Input()]); host.shadowRoot.host = host;
    const env = environment([host]);
    assert.deepEqual(env.registered, [env.document, host.shadowRoot]);
    host.isConnected = false;
    env.notify([{ type: "childList", addedNodes: [] }]);
    assert.deepEqual(env.removed, [host.shadowRoot]); assert.equal(env.disconnects(), 1);
    host.isConnected = true; env.notify([added(host)]); env.flush();
    assert.deepEqual(env.registered, [env.document, host.shadowRoot, host.shadowRoot]);
    env.dispose(); assert.equal(env.disconnects(), 2);
    assert.deepEqual(env.removed, [host.shadowRoot, env.document, host.shadowRoot]);
});

test("disposing a document cancels deferred discovery rather than recreating controls after navigation", () => {
    const env = environment(); const input = new Input(); input.parentNode = env.document;
    env.document.children.push(input); env.notify([added(input)]);
    env.dispose(); env.flush();
    assert.deepEqual(env.controls, []);
});


test("repeated visibility changes reuse discovery but still find late shadow roots", () => {
    const input = new Input();
    const host = new Element();
    const container = new Element([input, host]);
    const env = environment([container]);
    const change = () => { env.notify([{ type: "attributes", target: container, attributeName: "class", addedNodes: [] }]); env.flush(); };
    change();
    assert.equal(container.scans, 1);
    change();
    assert.equal(container.scans, 1, "attribute-only churn avoids another subtree query");
    const otp = new Input("totp");
    host.shadowRoot = new Element([otp]); host.shadowRoot.host = host;
    change();
    assert.ok(env.controls.some(([input, kind]) => input === otp && kind === "totp"));
    const addedInput = new Input("card"); addedInput.parentNode = container; container.children.push(addedInput);
    env.notify([added(addedInput)]); env.flush();
    change();
    assert.equal(container.scans, 2, "structural changes invalidate cached membership");
    assert.ok(env.controls.some(([input, kind]) => input === addedInput && kind === "card"));
});

test("extension child mutations preserve snapshots and unrelated subtree edits keep cached discovery", () => {
    const left = new Element([new Input()]), right = new Element([new Input()]);
    const env = environment([left, right]);
    const attribute = root => ({ type: "attributes", target: root, attributeName: "class", addedNodes: [] });
    env.notify([attribute(left), attribute(right)]); env.flush();
    const leftScans = left.scans, rightScans = right.scans;
    const own = extensionHost();
    env.notify([{ type: "childList", target: left, addedNodes: [own], removedNodes: [] }]);
    assert.equal(env.frames.length, 0);
    env.notify([attribute(left)]); env.flush();
    assert.equal(left.scans, leftScans);
    const span = new Element(); span.parentNode = left; left.children.push(span);
    env.notify([{ type: "childList", target: left, addedNodes: [span], removedNodes: [] }]); env.flush();
    env.notify([attribute(left), attribute(right)]); env.flush();
    assert.equal(left.scans, leftScans + 1);
    assert.equal(right.scans, rightScans);
});

test("reinserting a subtree discovers controls changed while it was detached", () => {
    const first = new Input();
    const subtree = new Element([first]);
    const env = environment([subtree]);
    env.notify([{ type:"attributes",target:subtree,attributeName:"class",addedNodes:[] }]); env.flush();
    env.document.children=[]; subtree.parentNode=null; subtree.isConnected=false;
    env.notify([{type:"childList",target:env.document,addedNodes:[],removedNodes:[subtree]}]);
    const replacement = new Input("totp"); replacement.parentNode=subtree;
    subtree.children=[replacement]; first.isConnected=false;
    subtree.parentNode=env.document; subtree.isConnected=true; env.document.children=[subtree];
    env.controls.length=0;
    env.notify([{type:"childList",target:env.document,addedNodes:[subtree],removedNodes:[]}]); env.flush();
    assert.deepEqual(env.controls,[[replacement,"totp"]]);
});

test("one observer dispatches page mutations, including text when requested, and flushes queued records", () => {
    const input = new Input();
    const container = new Element([input]);
    const env = environment([container], { observeText: true });
    assert.equal(env.observed[0].options.characterData, true);
    assert.equal(environment().observed[0].options.characterData, undefined, "text is observed only on request");
    const text = { type: "characterData", target: container, addedNodes: [] };
    env.notify([text]);
    assert.deepEqual(env.dispatched, [[text]]);
    assert.equal(env.frames.length, 0, "text changes never rerun discovery");
    env.queue([text]);
    env.flushRecords();
    assert.equal(env.dispatched.length, 2);
    env.flushRecords();
    assert.equal(env.dispatched.length, 2, "an empty queue dispatches nothing");
    env.notify([{ type: "childList", target: container, addedNodes: [extensionHost()], removedNodes: [] }]);
    assert.equal(env.dispatched.length, 2, "adding the extension's own controls is not a page change");
});

test("one hundred small shadow trees stay cached across repeated attribute changes", () => {
    const hosts = Array.from({ length: 100 }, () => {
        const host = new Element();
        host.shadowRoot = new Element([new Input()]); host.shadowRoot.host = host;
        return host;
    });
    const env = environment(hosts);
    for (let i = 0; i < 3; i++) {
        env.notify([{ type: "attributes", target: env.document, attributeName: "class" }]); env.flush();
    }
    assert.equal(env.document.scans, 1);
    for (const host of hosts) assert.equal(host.shadowRoot.scans, 1);
    assert.equal(env.controls.length, 400);
});

test("the snapshot element budget evicts old trees and does not retain an oversized tree", () => {
    const first = new Element(Array.from({ length: 17000 }, () => new Element()));
    const second = new Element(Array.from({ length: 17000 }, () => new Element()));
    const env = environment([first, second]);
    const change = root => { env.notify([{ type: "attributes", target: root, attributeName: "class" }]); env.flush(); };
    change(first); change(second); change(first);
    assert.equal(first.scans, 2, "the older 17k snapshot was evicted");
    change(env.document); change(env.document);
    assert.equal(env.document.scans, 3, "a 34k tree is queried without retaining it");
    env.dispose();
});
