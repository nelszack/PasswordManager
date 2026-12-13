"use strict";
// Two parts: production observer/detection modules in a plain page, with button
// rendering replaced by counters (controls_position measures real button
// geometry), and the real unpacked extension on script-free fixture pages.
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("@playwright/test");
const root = path.resolve(__dirname, "..");
const { bundleSource } = require("./build_extension.cjs");
// The 8/9 boundary was the old observer snapshot cap; 100 roots stress per-root work.
const MICRO_SHADOW_ROOTS = [1, 9, 100];
const EXTENSION_KINDS = ["no_form", "login", "checkout", "shadow", "iframes"];
const EXTENSION_PHASES = ["load", "attributes", "structural", "text"];
module.exports = { MICRO_SHADOW_ROOTS, EXTENSION_KINDS, EXTENSION_PHASES };
// Lets a developer compare two extension trees with the same harness.
module.exports.extensionWorkloads = (...args) => extensionWorkloads(...args);
module.exports.fixturePage = (...args) => fixturePage(...args);
module.exports.mutations = () => MUTATIONS;
async function main() {
    const sizes = (process.env.PM_BENCH_SIZES || "100,1000,10000").split(",").map(Number);
    const samples = Number(process.env.PM_BENCH_SAMPLES || 9);
    const sampleMs = Number(process.env.PM_BENCH_SAMPLE_MS || 20);
    if (sizes.some(n => !Number.isInteger(n) || n < 1 || n > 100000) || !Number.isInteger(samples) || samples < 3 || samples > 100 || !Number.isInteger(sampleMs) || sampleMs < 1 || sampleMs > 1000) throw new Error("Invalid browser benchmark configuration");
    if (!process.env.PM_BENCH_OUTPUT) throw new Error("Use npm run bench -- --suite browser to choose a report destination");
    const browser = await chromium.launch({ channel: "chromium", headless: true });
    try {
        const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
        const page = await context.newPage();
        page.setDefaultTimeout(120000);
        await page.setContent("<!doctype html><html><body></body></html>");
        // Use the production CommonJS packer. Hooks exist only in this benchmark
        // build, never in the shipped artifact or a page-accessible global.
        const discoverySource = bundleSource("content_entry.js", { benchmark: true, start: false });
        await page.addScriptTag({ content: discoverySource });
        await page.evaluate(() => {
            const load = window.__pmBenchmark.load;
            window.createObserver = load("content_observer.js").create;
            window.createControls = load("content_controls.js").create;
            window.createAutofill = load("content_autofill.js").create;
            window.PasswordManagerContentDetection = load("content_detection.js");
        });
        for (const size of sizes) for (const shadowRoots of MICRO_SHADOW_ROOTS) {
            const records = await page.evaluate(async ({ size, samples, sampleMs, shadowRoots }) => {
                const mount = document.createElement("main");
                document.body.replaceChildren(mount);
                const fragment = document.createDocumentFragment();
                for (let i = 0; i < size; i++) fragment.append(document.createElement("span"));
                mount.append(fragment);
                let fields = 0;
                const makeForm = parent => {
                    const form = document.createElement("form");
                    for (const [type, autocomplete] of [["text", "username"], ["password", "current-password"], ["text", "cc-number"], ["text", "given-name"]]) {
                        const input = document.createElement("input"); input.type = type; input.autocomplete = autocomplete;
                        form.append(input); fields++;
                    }
                    parent.append(form);
                };
                for (let i = 0; i < Math.max(1, Math.floor(size / 100)); i++) makeForm(mount);
                for (let i = 0; i < shadowRoots; i++) {
                    const host = document.createElement("div"); mount.append(host);
                    makeForm(host.attachShadow({ mode: "open" }));
                }
                const classified = new Map();
                const controls = {
                    createSecureTotpButton: input => classified.set(input, "totp"),
                    createSecureTypedButton: input => classified.set(input, "typed"),
                    createSecureCredentialButton: input => classified.set(input, "login"),
                    removeSecurePickerButton: input => classified.delete(input)
                };
                const create = () => window.createObserver({ controls,
                    generator: { createGeneratorButton() {}, removeGeneratorButton() {} },
                    autofill: window.createAutofill({ bridge: {} })
                });
                let queries = 0;
                const originals = [Element.prototype.querySelectorAll, Document.prototype.querySelectorAll, DocumentFragment.prototype.querySelectorAll];
                Element.prototype.querySelectorAll = function (selector) { if (selector === "*") queries++; return originals[0].call(this, selector); };
                Document.prototype.querySelectorAll = function (selector) { if (selector === "*") queries++; return originals[1].call(this, selector); };
                DocumentFragment.prototype.querySelectorAll = function (selector) { if (selector === "*") queries++; return originals[2].call(this, selector); };
                const originalFrame = window.requestAnimationFrame;
                let pending;
                window.requestAnimationFrame = callback => originalFrame.call(window, timestamp => {
                    const start = performance.now();
                    try { callback(timestamp); }
                    catch (error) { pending?.reject(error); return; }
                    if (pending) { const current = pending; pending = null; current.resolve((performance.now() - start) * 1e6); }
                });
                let observer;
                let marker;
                let turn = 0;
                async function update(structural) {
                    queries = 0;
                    const start = performance.now();
                    let timeout;
                    const duration_ns = await new Promise((resolve, reject) => {
                        timeout = setTimeout(() => { pending = null; reject(new Error("Observer did not process benchmark mutation")); }, 5000);
                        pending = { resolve, reject };
                        if (structural) { marker?.remove(); marker = document.createElement("span"); mount.append(marker); }
                        mount.className = `benchmark-${++turn % 2}`;
                    }).finally(() => clearTimeout(timeout));
                    if (classified.size !== fields) throw new Error(`Lost controls: ${classified.size}/${fields}`);
                    return { duration_ns, wall_ns: (performance.now() - start) * 1e6, queries };
                }
                const results = [];
                try {
                    for (const name of ["dom_initial", "dom_attributes", "dom_structural"]) {
                        if (name !== "dom_initial") { classified.clear(); observer = create(); observer.observeInputs(); }
                        const operation = name === "dom_initial" ? async () => {
                            classified.clear(); const next = create(); queries = 0;
                            const start = performance.now(); next.observeInputs(); const duration_ns = (performance.now() - start) * 1e6;
                            const count = queries; next.dispose();
                            if (classified.size !== fields) throw new Error(`Initial discovery missed controls: ${classified.size}/${fields}`);
                            return { duration_ns, wall_ns: duration_ns, queries: count };
                        } : () => update(name === "dom_structural");
                        let warm;
                        for (let i = 0; i < 3; i++) warm = await operation();
                        const iterations = Math.min(20, Math.max(1, Math.ceil(sampleMs * 1e6 / Math.max(1, warm.duration_ns))));
                        const means = [], wall = [], queryCounts = [];
                        for (let sample = 0; sample < samples; sample++) {
                            let cpuSum = 0, wallSum = 0, querySum = 0;
                            for (let i = 0; i < iterations; i++) {
                                const measured = await operation(); cpuSum += measured.duration_ns; wallSum += measured.wall_ns; querySum += measured.queries;
                            }
                            means.push(Math.max(1, cpuSum / iterations)); wall.push(wallSum / iterations); queryCounts.push(querySum / iterations);
                        }
                        const sampleOrder = [...means];
                        means.sort((a, b) => a - b); wall.sort((a, b) => a - b);
                        results.push({ schema_version: 1, suite: "browser", name: `${name}_shadow_${shadowRoots}`, size, unit: "ns/op", samples,
                            iterations_per_sample: iterations, median_ns: (means[Math.floor((samples - 1) / 2)] + means[Math.floor(samples / 2)]) / 2, p95_ns: means[Math.ceil(samples * .95) - 1], min_ns: means[0], sample_means_ns: sampleOrder,
                            wall_median_ns: (wall[Math.floor((samples - 1) / 2)] + wall[Math.floor(samples / 2)]) / 2, descendant_queries_per_op: queryCounts.reduce((a, b) => a + b, 0) / samples,
                            controls: fields, shadow_roots: shadowRoots, optimized: null });
                        observer?.dispose(); observer = null;
                    }
                    // Real production controls and their animation-frame read/write batch.
                    const controls = window.createControls({ bridge:{}, credentials:{}, autofill:{} });
                    const inputs = [mount, ...mount.querySelectorAll("*")].flatMap(root =>
                        root.shadowRoot ? [...root.shadowRoot.querySelectorAll("input")] : root instanceof HTMLInputElement ? [root] : []);
                    try {
                        for (const input of inputs) controls.createSecureCredentialButton(input);
                        await new Promise(resolve => originalFrame.call(window, resolve));
                        const means=[], wall=[];
                        for (let sample=0;sample<samples;sample++) {
                            let timeout;
                            const start=performance.now();
                            const duration=await new Promise((resolve,reject)=> {
                                timeout=setTimeout(()=>{pending=null;reject(new Error("Position frame missing"));},5000);
                                pending={resolve,reject};
                                mount.style.paddingLeft=(sample%2)+"px";
                                window.dispatchEvent(new Event("resize"));
                            }).finally(()=>clearTimeout(timeout));
                            means.push(duration);wall.push((performance.now()-start)*1e6);
                        }
                        const ordered=[...means].sort((a,b)=>a-b);
                        wall.sort((a,b)=>a-b);
                        // Document queries do not cross the open shadow roots in this fixture.
                        if (inputs.some(input => !window.PasswordManagerContentDetection.isExtensionUi(input.nextElementSibling)
                            )) throw new Error("Missing rendered controls");
                        results.push({schema_version:1,suite:"browser",name:`controls_position_shadow_${shadowRoots}`,size,unit:"ns/op",samples,
                            iterations_per_sample:1,median_ns:(ordered[Math.floor((samples-1)/2)]+ordered[Math.floor(samples/2)])/2,
                            min_ns:ordered[0],p95_ns:ordered[Math.ceil(samples*.95)-1],sample_means_ns:means,
                            wall_median_ns:wall[Math.floor(samples/2)],controls:inputs.length,optimized:null});
                    } finally { controls.dispose(); }
                    return results;
                } finally {
                    observer?.dispose(); pending = null;
                    Element.prototype.querySelectorAll = originals[0]; Document.prototype.querySelectorAll = originals[1]; DocumentFragment.prototype.querySelectorAll = originals[2];
                    window.requestAnimationFrame = originalFrame; document.body.replaceChildren();
                }
            }, { size, samples, sampleMs, shadowRoots });
            for (const record of records) {
                record.browser = browser.version();
                fs.appendFileSync(process.env.PM_BENCH_OUTPUT, JSON.stringify(record) + "\n");
                console.log(`BENCH ${JSON.stringify(record)}`);
            }
        }
        await context.close();
    } finally { await browser.close(); }
    await extensionWorkloads({ sizes, samples });
}
// Server-rendered fixtures contain no page scripts. Forms come first, so their
// first controls are on screen as on a real sign-in or checkout page.
function fixturePage(kind, size) {
    const rows = count => Array.from({ length: count }, (_, i) =>
        `<div class="row r${i % 10}"><span>Item ${i} of the synthetic page</span></div>`).join("");
    const login = `<form action="/done"><label>Email <input name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label><button>Sign in</button></form>`;
    const checkout = Array.from({ length: Math.max(1, Math.floor(size / 200)) }, () => `<form action="/pay">
<input name="given" autocomplete="given-name"><input name="family" autocomplete="family-name"><input name="email" autocomplete="email">
<input name="card" autocomplete="cc-number"><input name="exp" autocomplete="cc-exp"><input name="cvc" placeholder="Security code">
<input type="password" name="new" autocomplete="new-password"><button>Pay</button></form>`).join("");
    const shadow = Array.from({ length: 20 }, () => `<div><template shadowrootmode="open">${login}</template></div>`).join("");
    const frames = Array.from({ length: 20 }, () => `<iframe src="/frame?size=${Math.max(1, Math.floor(size / 20))}"></iframe>`).join("");
    const body = { no_form: "", login, checkout, shadow, iframes: frames }[kind];
    return `<!doctype html><html><head><title>Benchmark</title></head><body>${body}<main id="rows">${rows(Math.floor(size / 2))}</main><section id="churn"></section></body></html>`;
}
function expectedControls(kind, size) {
    return { no_form: 0, login: 2, checkout: Math.max(1, Math.floor(size / 200)) * 7, shadow: 40, iframes: 0 }[kind];
}
// Real unpacked extension: production manifest, bundle, injection timing,
// isolated world and iframe coverage.
function median(values) {
    const ordered = [...values].sort((a, b) => a - b);
    return (ordered[Math.floor((ordered.length - 1) / 2)] + ordered[Math.floor(ordered.length / 2)]) / 2;
}
async function extensionWorkloads({ sizes, samples, source = path.join(root, "extension"), kinds = EXTENSION_KINDS }) {
    const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "pm-bench-extension-"));
    const extensionPath = path.join(temporary, "extension");
    fs.cpSync(source, extensionPath, { recursive: true });
    const manifest = JSON.parse(fs.readFileSync(path.join(extensionPath, "manifest.json"), "utf8"));
    const injectedBytes = Object.fromEntries(["top", "frame"].map(where => [where, manifest.content_scripts
        .filter(entry => where === "top" || entry.all_frames === true)
        .flatMap(entry => entry.js).reduce((sum, file) => sum + fs.statSync(path.join(extensionPath, file)).size, 0)]));
    const context = await chromium.launchPersistentContext(path.join(temporary, "profile"), {
        channel: "chromium", headless: true, viewport: { width: 1280, height: 900 },
        args: [`--disable-extensions-except=${extensionPath}`, `--load-extension=${extensionPath}`],
    });
    try {
        if (!context.serviceWorkers().length) await context.waitForEvent("serviceworker");
        await context.route("https://benchmark.invalid/**", route => {
            const url = new URL(route.request().url());
            const size = Number(url.searchParams.get("size"));
            const body = url.pathname === "/frame"
                ? `<!doctype html><html><body>${Array.from({ length: size }, (_, i) => `<p>Frame item ${i}</p>`).join("")}</body></html>`
                : fixturePage(url.searchParams.get("kind"), size);
            return route.fulfill({ contentType: "text/html", body });
        });
        const versionPage = await context.newPage();
        await versionPage.goto("https://benchmark.invalid/page?kind=no_form&size=1");
        const browserVersion = await versionPage.evaluate(() => navigator.userAgent.match(/Chrome\/([\d.]+)/)?.[1] || null);
        await versionPage.close();
        for (const size of sizes) for (const kind of kinds) {
            const rows = Object.fromEntries(EXTENSION_PHASES.map(phase => [phase, []]));
            const taskRows = Object.fromEntries(EXTENSION_PHASES.map(phase => [phase, []]));
            // Two warm-up loads fill V8 and HTTP caches as a browsing session would.
            for (let sample = -2; sample < samples; sample++) {
                const measured = await measurePage(context, kind, size);
                if (sample >= 0) for (const phase of EXTENSION_PHASES) {
                    rows[phase].push(measured.result[phase]);
                    taskRows[phase].push(measured.tasks[phase]);
                }
            }
            for (const phase of EXTENSION_PHASES) {
                const values = rows[phase].map(value => Math.max(1, value));
                const ordered = [...values].sort((a, b) => a - b);
                const record = { schema_version: 1, suite: "browser", name: `extension_${phase}_${kind}`, size, unit: "ns/op", samples,
                    iterations_per_sample: phase === "load" ? 1 : MUTATION_ROUNDS,
                    median_ns: (ordered[Math.floor((samples - 1) / 2)] + ordered[Math.floor(samples / 2)]) / 2,
                    p95_ns: ordered[Math.ceil(samples * .95) - 1], min_ns: ordered[0], sample_means_ns: values,
                    renderer_task_median_ns: median(taskRows[phase]), frames: kind === "iframes" ? 21 : 1, controls: expectedControls(kind, size),
                    injected_bytes: phase === "load" ? injectedBytes.top + (kind === "iframes" ? 20 * injectedBytes.frame : 0) : null,
                    optimized: null, browser: browserVersion };
                fs.appendFileSync(process.env.PM_BENCH_OUTPUT, JSON.stringify(record) + "\n");
                console.log(`BENCH ${JSON.stringify(record)}`);
            }
        }
    } finally {
        await context.close();
        fs.rmSync(temporary, { recursive: true, force: true });
    }
}
const MUTATION_ROUNDS = 10;
// Page mutations run from the harness; their own frames are not extension code.
const MUTATIONS = {
    attributes: round => {
        const rows = document.getElementById("rows");
        rows.className = `turn-${round % 2}`;
        rows.style.paddingTop = `${round % 2}px`;
        const children = rows.children;
        for (let i = round % 10; i < children.length; i += 10) children[i].classList.toggle("selected");
    },
    structural: round => {
        const churn = document.getElementById("churn");
        const block = document.createElement("div");
        for (let i = 0; i < 25; i++) {
            const item = document.createElement("article");
            item.append(document.createElement("h3"), `Card ${round}-${i}`);
            block.append(item);
        }
        churn.replaceChildren(block);
    },
    text: round => {
        const spans = document.querySelectorAll("#rows span");
        for (let i = round % 10; i < spans.length; i += 50) spans[i].firstChild.data = `Updated ${round} ${i}`;
    },
};
// Sampled CPU whose JavaScript stack contains an extension frame. Unlike CDP
// ScriptDuration (which omits content-script injection), this includes native
// work the extension triggers: label lookup, forced style/layout, DOM writes.
function extensionCpuNs(profile) {
    const parents = new Map();
    for (const node of profile.nodes) for (const child of node.children || []) parents.set(child, node.id);
    const byId = new Map(profile.nodes.map(node => [node.id, node]));
    const owned = new Map();
    const isOwned = id => {
        if (owned.has(id)) return owned.get(id);
        const node = byId.get(id);
        const result = node.callFrame.url.startsWith("chrome-extension://") || (parents.has(id) && isOwned(parents.get(id)));
        owned.set(id, result);
        return result;
    };
    let total = 0;
    // timeDeltas[i + 1] is the time spent in sample i.
    for (let i = 0; i + 1 < profile.samples.length; i++) if (isOwned(profile.samples[i])) total += profile.timeDeltas[i + 1];
    return total * 1e3;
}
async function measurePage(context, kind, size) {
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    try {
        await cdp.send("Profiler.enable");
        await cdp.send("Profiler.setSamplingInterval", { interval: 100 });
        await cdp.send("Performance.enable");
        const taskTime = async () => (await cdp.send("Performance.getMetrics")).metrics.find(metric => metric.name === "TaskDuration").value * 1e9;
        const tasks = {};
        // Also record all renderer main-thread time (page parsing, style, layout
        // and paint included) so moving work between tasks cannot hide its cost.
        const sampled = async (phase, action) => {
            // Start each mutation phase with an empty heap. Otherwise garbage
            // left by an earlier phase is collected wherever the allocation
            // schedule happens to land, and a build that allocates less can
            // look slower in the phase that inherits the collection.
            if (phase !== "load") {
                await cdp.send("HeapProfiler.collectGarbage");
                await page.waitForTimeout(50);
            }
            const before = await taskTime();
            await cdp.send("Profiler.start");
            await action();
            const cpu = extensionCpuNs((await cdp.send("Profiler.stop")).profile);
            tasks[phase] = await taskTime() - before;
            return cpu;
        };
        // Covers document_idle injection, frame work and the background round trip.
        // Duo's 5 s poll falls outside these windows.
        const result = {
            load: await sampled("load", async () => {
                await page.goto(`https://benchmark.invalid/page?kind=${kind}&size=${size}`, { waitUntil: "load" });
                await page.waitForTimeout(500);
            }),
        };
        const controls = await page.evaluate(() => {
            const roots = [document, ...Array.from(document.querySelectorAll("div"), host => host.shadowRoot).filter(Boolean)];
            return roots.flatMap(root => [...root.querySelectorAll("input")])
                .filter(input => input.nextElementSibling?.localName === "pm-field-control").length;
        });
        if (controls < expectedControls(kind, size)) throw new Error(`Extension rendered ${controls}/${expectedControls(kind, size)} controls on ${kind}/${size}`);
        // Waiting between rounds lets the extension's coalesced frame work run.
        for (const [phase, mutate] of Object.entries(MUTATIONS)) {
            result[phase] = await sampled(phase, async () => {
                for (let round = 0; round < MUTATION_ROUNDS; round++) {
                    await page.evaluate(mutate, round);
                    await page.waitForTimeout(35);
                }
                await page.waitForTimeout(150);
            }) / MUTATION_ROUNDS;
            tasks[phase] /= MUTATION_ROUNDS;
        }
        return { result, tasks };
    } finally {
        await cdp.detach().catch(() => {});
        await page.close();
    }
}
if (require.main === module) main().catch(error => { console.error(error); process.exitCode = 1; });
