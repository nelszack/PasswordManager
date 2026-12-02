const test = require("node:test");
const assert = require("node:assert/strict");
const sites = require("./site_names.js");

test("sites are named by host and the never-save list is normalized once", () => {
    assert.equal(sites.hostOf("https://login.example.com:8443/path"), "login.example.com:8443");
    assert.equal(sites.hostOf("not a url"), "this site");
    assert.equal(sites.hostOf("not a url", "not a url"), "not a url");
    assert.equal(sites.hostOf("about:blank"), "this site");
    assert.equal(sites.NEVER_SAVE_KEY, "pmNeverSave");
    assert.deepEqual(sites.neverSaveSites(["https://a.example", "", 4, null, "https://b.example"]), ["https://a.example", "https://b.example"]);
    assert.deepEqual(sites.neverSaveSites("corrupt"), []);
    assert.deepEqual(sites.withNeverSave(["https://a.example"], "https://a.example"), ["https://a.example"]);
    const full = Array.from({ length: 500 }, (_, index) => `https://${index}.example`);
    const added = sites.withNeverSave(full, "https://new.example");
    assert.equal(added.length, 500);
    assert.equal(added.at(-1), "https://new.example");
    assert.equal(added[0], "https://1.example");
});
