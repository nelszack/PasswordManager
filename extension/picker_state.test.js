const test = require("node:test");
const assert = require("node:assert/strict");
const picker = require("./picker_state.js");

test("picker derives safe titles, labels, and empty states", () => {
    assert.equal(picker.title("payment-card"), "Choose a payment card");
    assert.equal(picker.title("unknown"), "Password Manager");
    assert.equal(picker.itemLabel({ name: "Primary", username: "alice" }), "Primary");
    assert.equal(picker.itemLabel({ username: "alice" }), "alice");
    assert.equal(picker.itemLabel({}), "Unnamed item");
    assert.match(picker.status([]), /No saved login matches this site/);
    assert.match(picker.status([], "payment-card"), /No payment cards/);
    assert.match(picker.status([], "identity"), /No identities/);
    assert.match(picker.status([], "totp"), /one-time code/);
    assert.match(picker.status([], "unknown"), /No saved login/);
    // Each failure gets the recovery that can fix it.
    assert.equal(picker.failure("The vault is locked. Unlock it, then try again."), "locked");
    assert.equal(picker.failure("Secure picker expired"), "expired");
    assert.equal(picker.failure("Native host has exited"), "disconnected");
    assert.equal(picker.failure("Selection failed"), "other");
    assert.equal(picker.failure(), "other");
    assert.match(picker.status([{}]), /Enter/);
    assert.equal(picker.initial({ name: " émile" }), "É");
    assert.equal(picker.initial({ name: "!!" }), "•");
});

test("picker ranks name prefixes before substrings and usernames", () => {
    const items = [
        { id: 1, name: "Work mail", username: "git@corp" },
        { id: 2, name: "My GitHub", username: "me" },
        { id: 3, name: "GitLab", username: "me" },
        { id: 4, name: "Bank", username: "x" },
    ];
    assert.deepEqual(picker.rank(items, " git ").map(item => item.id), [3, 2, 1]);
    assert.deepEqual(picker.rank(items, "").map(item => item.id), [1, 2, 3, 4]);
    assert.deepEqual(picker.rank(undefined, "x"), []);
    // The server's results for a query keep its address matches, after the ranked ones.
    const prepared = picker.prepare(items);
    const kept = picker.rankPrepared(prepared, "git", { keepAll: true }).map(entry => entry.item.id);
    assert.deepEqual(kept, [3, 2, 1, 4]);
    assert.deepEqual(picker.rankPrepared(prepared, "", { keepAll: true }).length, 4);
    assert.match(picker.progress(2, 9), /^Showing 2 of 9\. /);
});

test("picker keyboard movement wraps and supports Home/End", () => {
    assert.equal(picker.move(-1, 0, "ArrowDown"), -1);
    assert.equal(picker.move(-1, 3, "ArrowDown"), 0);
    assert.equal(picker.move(2, 3, "ArrowDown"), 0);
    assert.equal(picker.move(0, 3, "ArrowUp"), 2);
    assert.equal(picker.move(-1, 3, "ArrowUp"), 2);
    assert.equal(picker.move(2, 3, "ArrowUp"), 1);
    assert.equal(picker.move(1, 3, "Home"), 0);
    assert.equal(picker.move(1, 3, "End"), 2);
    assert.equal(picker.move(1, 3, "Tab"), 1);
});

test("bucketed ranking equals the previous sort-based ranking", () => {
    // The ranking before precomputed keys: score every item, then stable-sort.
    const reference = (items, query) => {
        const needle = query.trim().toLowerCase();
        if (!needle) return items.slice();
        const score = item => {
            const name = picker.itemLabel(item).toLowerCase();
            const username = String(item.username || "").toLowerCase();
            if (name.startsWith(needle)) return 0;
            if (name.includes(needle)) return 1;
            if (username.includes(needle)) return 2;
            return -1;
        };
        return items
            .map((item, index) => ({ item, index, score: score(item) }))
            .filter(entry => entry.score >= 0)
            .sort((a, b) => a.score - b.score || a.index - b.index)
            .map(entry => entry.item);
    };
    let seed = 7;
    const random = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
    const alphabet = ["a", "b", "ab", "Ä", "ba", " ", "1"];
    const word = () => Array.from({ length: 1 + Math.floor(random() * 4) }, () => alphabet[Math.floor(random() * alphabet.length)]).join("");
    const items = Array.from({ length: 300 }, (_, id) => ({
        id,
        ...(random() < 0.8 ? { name: word() } : {}),
        ...(random() < 0.7 ? { username: word() } : {}),
    }));
    for (const query of ["", " a ", "ab", "B", "ä", "1", "zz", "a b", "Unnamed"]) {
        assert.deepEqual(picker.rank(items, query).map(item => item.id), reference(items, query).map(item => item.id), query);
    }
    const prepared = picker.prepare(items);
    assert.equal(prepared[5].key, 5);
    assert.deepEqual(picker.prepare("not a list"), []);
});

test("virtual list geometry finds the rows that intersect a band", () => {
    const offsets = picker.layout(5, index => (index % 2 ? 20 : 10), 5, 2);
    assert.deepEqual([...offsets], [2, 17, 42, 57, 82, 97]);
    assert.deepEqual(picker.windowRange(offsets, 5, -100, 0), { start: 0, end: 0 });
    assert.deepEqual(picker.windowRange(offsets, 5, 0, 20), { start: 0, end: 2 });
    assert.deepEqual(picker.windowRange(offsets, 5, 45, 60), { start: 2, end: 4 });
    assert.deepEqual(picker.windowRange(offsets, 5, 90, 1000), { start: 4, end: 5 });
    assert.deepEqual(picker.windowRange(picker.layout(0, () => 1, 1, 0), 0, 0, 10), { start: 0, end: 0 });
});
