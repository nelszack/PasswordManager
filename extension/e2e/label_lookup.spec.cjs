const { test, expect, chromium } = require("@playwright/test");
const { bundleSource } = require("../../scripts/build_extension.cjs");

// Discovery indexes labels once per read phase instead of using
// HTMLInputElement.labels per field, unless the tree is unchanged since its
// last read phase. Every path must give identical results.
test("indexed label lookup matches HTMLInputElement.labels", async () => {
    const browser = await chromium.launch({ channel: "chromium", headless: true });
    try {
        const page = await browser.newPage();
        await page.setContent(`<!doctype html><body>
            <label>Wrapped <input id="wrapped" name="a"></label>
            <label for="byId">By id</label><input id="byId"><label for="byId">Second</label>
            <label for="other">Points away <input id="nestedAway"></label><input id="other">
            <label for="dupe">First duplicate</label><input id="dupe" name="first"><input id="dupe" name="second">
            <label for="notInput">Not labelable</label><div id="notInput"></div><input id="notInput2">
            <label>Two <input id="firstOfTwo"><input id="secondOfTwo"></label>
            <label for="">Empty for <input id="emptyFor"></label>
            <label>Hidden <input type="hidden" id="hidden"></label>
            <label>Outer <span><label>Inner <input id="nested"></label></span></label>
            <label for="shadowed">Light label for a shadow field</label>
            <div id="host"></div>
            <form><label for="formField">Form label</label><input id="formField"></form>
        </body>`);
        await page.addScriptTag({ content: bundleSource("content_entry.js", { benchmark: true, start: false }) });
        const results = await page.evaluate(() => {
            const shadow = document.getElementById("host").attachShadow({ mode: "open" });
            shadow.innerHTML = `<label for="shadowed">Shadow label</label><input id="shadowed">
                <label>Shadow wrap <input id="shadowWrapped"></label>`;
            const detached = document.createElement("label");
            detached.innerHTML = "Detached <input id='detached'>";
            const detection = window.__pmBenchmark.load("content_detection.js");
            const inputs = [...document.querySelectorAll("input"), ...shadow.querySelectorAll("input"), detached.querySelector("input")];
            const reference = inputs.map(input => detection.inputDescriptors(input));
            let labelQueries = 0;
            const query = Document.prototype.querySelectorAll;
            Document.prototype.querySelectorAll = function (selector) {
                if (selector === "label") labelQueries++;
                return query.call(this, selector);
            };
            const readPhase = () => {
                const before = labelQueries;
                const descriptors = detection.withVisibilityCache(() => inputs.map(input => detection.inputDescriptors(input)));
                return { descriptors, indexed: labelQueries > before };
            };
            // A tree's first read phase indexes it; an unchanged tree then
            // keeps the browser's lists until a structural change.
            const first = readPhase();
            const unchanged = readPhase();
            const late = document.createElement("label");
            late.htmlFor = "other";
            late.textContent = "Late";
            document.body.append(late);
            const changed = readPhase();
            const changedReference = inputs.map(input => detection.inputDescriptors(input));
            Document.prototype.querySelectorAll = query;
            const labels = inputs.map(input => Array.from(input.labels || [], label => label.textContent));
            return { reference, first, unchanged, changed, changedReference, labels, count: inputs.length };
        });
        expect(results.count).toBe(16);
        expect(results.first).toEqual({ descriptors: results.reference, indexed: true });
        expect(results.unchanged).toEqual({ descriptors: results.reference, indexed: false });
        expect(results.changed).toEqual({ descriptors: results.changedReference, indexed: true });
        expect(results.changedReference).not.toEqual(results.reference);
        // The fixture exercises real associations, not just empty label lists.
        expect(results.labels.filter(list => list.length).length).toBeGreaterThan(8);
    } finally {
        await browser.close();
    }
});
