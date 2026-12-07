const { test, expect, chromium } = require("@playwright/test");
const { bundleSource } = require("../../scripts/build_extension.cjs");

// Discovery indexes labels once per read phase instead of using
// HTMLInputElement.labels per field. Both paths must give identical results.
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
            const indexed = detection.withVisibilityCache(() => inputs.map(input => detection.inputDescriptors(input)));
            const labels = inputs.map(input => Array.from(input.labels || [], label => label.textContent));
            return { reference, indexed, labels, count: inputs.length };
        });
        expect(results.count).toBe(16);
        expect(results.indexed).toEqual(results.reference);
        // The fixture exercises real associations, not just empty label lists.
        expect(results.labels.filter(list => list.length).length).toBeGreaterThan(8);
    } finally {
        await browser.close();
    }
});
