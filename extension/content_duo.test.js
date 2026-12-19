const test = require("node:test");
const assert = require("node:assert/strict");
const { loadScript } = require("./test_harness.cjs");

function environment({ text = "Ordinary page", href = "https://example.com/", top = true } = {}) {
    const state = { text, innerReads: 0, textReads: 0, sent: 0, asks: 0, armAnswer: { armed: false }, listener: null, removed: false, observers: [] };
    const timers = new Map(),
        events = {};
    let nextTimer = 0,
        now = 1_000_000;
    const document = {
        visibilityState: "visible",
        body: {
            get innerText() {
                state.innerReads++;
                // Hidden markup is in textContent but not in the rendered text.
                return state.rendered ?? state.text;
            },
            get textContent() {
                state.textReads++;
                return state.text;
            },
        },
        addEventListener(name, handler) {
            events[name] = handler;
        },
        removeEventListener(name) {
            delete events[name];
        },
    };
    const window = {};
    window.top = top ? window : {};
    const context = {
        module: { exports: {} },
        require: () => require("./duo_detection.js"),
        document,
        window,
        location: { href, origin: new URL(href).origin },
        MutationObserver: class {
            constructor(callback) {
                this.callback = callback;
                this.connected = false;
                state.observers.push(this);
            }
            observe(target, options) {
                assert.equal(target, document);
                assert.equal(JSON.stringify(options), JSON.stringify({ childList: true, subtree: true, characterData: true,
                    attributes: true, attributeFilter: ["class", "style", "hidden", "aria-hidden", "open"] }));
                this.connected = true;
            }
            disconnect() {
                this.connected = false;
            }
        },
        setTimeout(handler, delay) {
            const id = ++nextTimer;
            timers.set(id, { handler, delay, at: now + delay });
            return id;
        },
        clearTimeout(id) {
            timers.delete(id);
        },
        Date: { now: () => now },
        chrome: {
            runtime: {
                id: "extension-id",
                onMessage: {
                    addListener(handler) {
                        state.listener = handler;
                    },
                    removeListener() {
                        state.removed = true;
                    },
                },
                sendMessage(message, callback) {
                    if (message.action === "duoArmState") {
                        state.asks++;
                        callback(state.armAnswer);
                        return;
                    }
                    assert.equal(message.action, "observeDuoChallenge");
                    state.sent++;
                    callback();
                },
            },
        },
    };
    loadScript("content_duo.js", context);
    const observer = () => state.observers.find(o => o.connected);
    return {
        state,
        timers,
        events,
        document,
        context,
        observer,
        create: options => context.module.exports.create(options),
        // Run every timer due within `ms`, in order.
        advance(ms) {
            const until = now + ms;
            for (;;) {
                const due = [...timers.entries()].filter(([, t]) => t.at <= until).sort((a, b) => a[1].at - b[1].at)[0];
                if (!due) break;
                timers.delete(due[0]);
                now = Math.max(now, due[1].at);
                due[1].handler();
            }
            now = until;
        },
        mutate(next) {
            if (next !== undefined) state.text = next;
            observer()?.callback([{ type: "characterData" }]);
        },
        ask() {
            let result;
            state.listener({ action: "getDuoChallengeState" }, {}, response => (result = response));
            return result;
        },
        // An automatic arm is a notice; the page asks back, and `answer` is
        // what the background tells it (armed, by default).
        arm(message = {}, sender = { id: "extension-id" }, answer = { armed: true, remainingMs: 5 * 60_000 }) {
            let result;
            if (!message.manual) state.armAnswer = answer;
            state.listener({ action: "pmDuoArm", ...message }, sender, response => (result = response));
            return result;
        },
    };
}

test("ordinary pages register a listener and nothing else", () => {
    const env = environment({ text: "Duo Push: Check your phone" });
    const duo = env.create();
    assert.equal(env.state.observers.length, 0, "no observer");
    assert.equal(env.timers.size, 0, "no timer");
    assert.equal(env.state.textReads + env.state.innerReads, 0, "no text read");
    assert.equal(env.state.asks, 1, "the top frame asks once whether its tab is armed");
    assert.equal(env.ask().active, false, "an unarmed page reports no challenge");
    assert.equal(env.state.textReads + env.state.innerReads, 0);
    // Only the extension can arm a page.
    assert.equal(env.arm({}, { id: "another-extension" }), undefined);
    assert.equal(env.state.observers.length, 0);
    duo.dispose();
    assert.equal(env.state.removed, true);

    const embedded = environment({ top: false });
    embedded.create();
    assert.equal(embedded.state.listener, null, "embedded non-Duo frames do not even listen");
    assert.equal(embedded.state.asks, 0);
});

test("a pushed arm is only a notice: the background's answer to the page's question decides", () => {
    // The background refuses an origin that is not the sign-in's (it compares
    // the browser-reported origins, so a trailing dot or an opaque origin is
    // judged there, not here).
    for (const href of ["https://example.com./login", "https://sandboxed.example/"]) {
        const env = environment({ href, text: "Duo Push: Check your phone" });
        env.create();
        const asked = env.state.asks;
        assert.equal(env.arm({ origin: "https://example.com", remainingMs: 5 * 60_000 }, undefined, { armed: false }).success, true,
            "the top frame still answers, so nothing retries");
        assert.equal(env.state.asks, asked + 1, "the notice makes the page ask");
        assert.equal(env.observer(), undefined, "a refused page does not watch, whatever the notice said");
        // Accepted, it watches only for the time left (a replaced tab keeps its expiry).
        env.arm({}, undefined, { armed: true, remainingMs: 30_000 });
        assert.equal(env.state.sent, 1);
        env.advance(30_000);
        assert.equal(env.observer(), undefined);
    }
    // Embedded Duo frames do not ask; they watch by themselves.
    const frame = environment({ top: false, href: "https://api-test.duosecurity.com/frame" });
    frame.create();
    frame.arm();
    assert.equal(frame.state.asks, 0);
});

test("a prerendered page asks once it is shown", () => {
    const env = environment({ text: "Duo Push: Check your phone" });
    env.state.armAnswer = { armed: true, remainingMs: 60_000 };
    env.document.prerendering = true;
    const duo = env.create();
    assert.equal(env.state.asks, 0, "a prerendered page is not yet the tab's top-level document");
    assert.equal(typeof env.events.prerenderingchange, "function");
    env.document.prerendering = false;
    env.events.prerenderingchange();
    assert.equal(env.state.asks, 1);
    assert.equal(env.state.sent, 1, "the activated page watches");
    duo.dispose();
    assert.equal(env.events.prerenderingchange, undefined);
});

test("a top-level document of an armed tab watches for the rest of the arming", () => {
    const env = environment({ text: "Duo Push: Check your phone" });
    env.state.armAnswer = { armed: true, remainingMs: 60_000 };
    env.create();
    assert.equal(env.state.sent, 1, "a document that starts in an armed tab watches at once");
    env.advance(60_000);
    assert.equal(env.observer(), undefined, "until the tab's arming ends, not five minutes after the page started");
    // A Duo-hosted frame watches by itself and never asks.
    const frame = environment({ top: false, href: "https://api-test.duosecurity.com/frame" });
    frame.create();
    assert.equal(frame.state.asks, 0);
    // A stale script ignores the answer.
    const stale = environment({ text: "Duo Push: Check your phone" });
    stale.state.armAnswer = { armed: true, remainingMs: 60_000 };
    stale.create({ alive: () => false });
    assert.equal(stale.observer(), undefined);
});

test("an armed page scans coalesced mutations and polls remote state only while a challenge shows", () => {
    const env = environment();
    env.create();
    assert.equal(env.arm().success, true);
    assert.equal(env.state.textReads, 1, "arming scans once");
    assert.equal(env.state.innerReads, 0, "pages that never mention Duo skip the rendered-text read");
    assert.equal(env.timers.size, 1, "only the armed watch's expiry is pending");
    env.mutate();
    env.mutate();
    env.mutate();
    env.advance(300);
    assert.equal(env.state.textReads, 2, "a mutation burst coalesces into one scan");
    env.advance(60_000);
    assert.equal(env.state.textReads, 2, "a quiet page is not scanned on a timer");
    assert.equal(env.state.sent, 0);
    env.mutate("Duo Push: Check your phone");
    env.advance(300);
    assert.equal(env.state.innerReads, 1);
    assert.equal(env.state.sent, 1, "a challenge is reported at once");
    env.advance(5000);
    assert.equal(env.state.sent, 2, "and polled while it shows");
    assert.equal(env.ask().active, true);
    env.mutate("Signed in");
    env.advance(300);
    env.advance(30_000);
    assert.equal(env.state.sent, 2, "remote polling stops with the challenge");
    assert.equal(env.ask().active, false, "authorization reads the live page");
});

test("an armed page notices hidden challenge markup revealed by an attribute change alone", () => {
    const env = environment({ text: "Duo Push: Check your phone" });
    env.state.rendered = "Sign in";
    env.create();
    env.arm();
    assert.equal(env.state.sent, 0, "hidden markup is not a shown challenge");
    // The site removes `hidden`: no text or child change, only an attribute.
    env.state.rendered = env.state.text;
    env.observer().callback([{ type: "attributes", attributeName: "hidden" }]);
    env.observer().callback([{ type: "attributes", attributeName: "class" }]);
    env.advance(300);
    assert.equal(env.state.sent, 1, "the reveal is scanned once and reported");
});

test("an armed watch ends after five minutes", () => {
    const env = environment({ text: "Duo Push: Check your phone" });
    const duo = env.create();
    env.arm();
    assert.equal(env.state.sent, 1);
    env.advance(5 * 60_000);
    const sent = env.state.sent;
    assert.ok(sent > 1);
    assert.equal(env.observer(), undefined, "the observer is released");
    assert.equal(env.timers.size, 0);
    assert.equal(env.events.visibilitychange, undefined);
    assert.equal(env.ask().active, false);
    env.mutate();
    env.advance(60_000);
    assert.equal(env.state.sent, sent);
    // A new arm starts a new watch; disposal releases everything.
    env.arm();
    assert.ok(env.observer());
    duo.dispose();
    assert.equal(env.observer(), undefined);
    assert.equal(env.timers.size, 0);
});

test("Duo-hosted frames watch from the start without a prefilter", () => {
    const frame = environment({ top: false, href: "https://api-test.duosecurity.com/frame", text: "Loading" });
    const duo = frame.create();
    assert.ok(frame.observer());
    assert.equal(frame.state.textReads, 0, "Duo's own pages skip the Duo-name prefilter");
    assert.equal(frame.state.innerReads, 1);
    assert.equal(frame.state.sent, 0);
    frame.mutate("Push sent");
    frame.advance(300);
    assert.equal(frame.state.sent, 1);
    // A Duo frame does not answer arming, so the top frame's answer is the one heard.
    assert.equal(frame.arm(), undefined);
    // A challenge stays reported for at most five minutes on the same page.
    frame.advance(5 * 60_000);
    const sent = frame.state.sent;
    frame.advance(60_000);
    assert.equal(frame.state.sent, sent);
    assert.ok(frame.observer(), "the frame still watches for a new challenge");
    duo.dispose();
});

test("a manual check reports a custom integration the text rules miss, for two minutes", () => {
    const env = environment({ text: "Approve the sign-in on your phone" });
    env.create();
    env.arm();
    assert.equal(env.state.sent, 0, "the text rules do not recognize this page");
    // Embedded frames ignore the manual flag; the top frame honours it.
    assert.equal(env.arm({ manual: true }).success, true);
    assert.equal(env.state.sent, 1);
    assert.equal(env.ask().active, true);
    env.advance(2 * 60_000);
    assert.equal(env.ask().active, false, "the manual window ends");
    const sent = env.state.sent;
    env.advance(60_000);
    assert.equal(env.state.sent, sent, "and so does remote polling, though the armed watch continues");
    assert.ok(env.observer());
});

test("hidden pages stop reporting until they become visible again", () => {
    const env = environment({ text: "Duo Push: Check your phone" });
    env.create();
    env.arm();
    assert.equal(env.state.sent, 1);
    env.document.visibilityState = "hidden";
    env.events.visibilitychange();
    env.advance(30_000);
    assert.equal(env.state.sent, 1, "no remote poll while hidden");
    assert.equal(env.ask().active, false);
    env.document.visibilityState = "visible";
    env.events.visibilitychange();
    assert.equal(env.state.sent, 2);
});

test("a script left behind by an extension reload stops watching", () => {
    const env = environment({ text: "Duo Push: Check your phone" });
    let valid = true;
    env.create({ alive: () => valid });
    env.arm();
    assert.equal(env.state.sent, 1);
    valid = false;
    env.advance(5000);
    assert.equal(env.state.sent, 1);
    env.mutate();
    env.advance(300);
    assert.equal(env.observer(), undefined);
    assert.equal(env.arm(), undefined, "a stale script ignores arming");
});
