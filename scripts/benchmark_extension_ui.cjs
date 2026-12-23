#!/usr/bin/env node
// Opt-in synthetic Chromium benchmark; no personal profile, vault, or network.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const cp = require('node:child_process');
const { performance } = require('node:perf_hooks');
const { launchExtension, readNativeRequests } = require('../extension/e2e/harness.cjs');
const argv = process.argv.slice(2);
const option = (key, fallback) => argv.includes(key) ? argv[argv.indexOf(key) + 1] : fallback;
const sizes = option('--sizes', '100,1000,10000').split(',').map(Number);
const samples = Number(option('--samples', '9'));
const output = path.resolve(option('--output', `test-results/benchmarks/ui-${Date.now()}`));
if (!sizes.length || sizes.some(n => !Number.isInteger(n) || n < 2 || n > 10000) || !Number.isInteger(samples) || samples < 3) throw new Error('Use sizes 2..10000 and at least 3 samples');
const sourceFiles = [...fs.readdirSync('extension').filter(f => /\.(js|html|css)$/.test(f)).map(f => path.join('extension', f)), __filename].sort();
const fingerprint = () => crypto.createHash('sha256').update(sourceFiles.map(f => f + fs.readFileSync(f)).join('')).digest('hex');
const source = fingerprint();
const rows = [];
// Chromium caps each native-host response at 1 MiB. The largest case exercises
// production UI code with synthetic metadata at its message boundary: a script
// added to the copied extension's popup and picker pages, before their own,
// answers their listing requests (native cold/warm costs are reported only at
// smaller sizes). Pages, not init scripts, carry it: Playwright's init scripts
// never reach the action popup.
function listingFixture(accounts) {
    const items = accounts.map(({id, name, username}) => ({id, name, username, hasTotp: false}));
    const fixture = items => {
        const send = chrome.runtime.sendMessage.bind(chrome.runtime);
        chrome.runtime.sendMessage = (message, callback) => {
            if (message.action === 'popupLogins') return callback({success: true, site: 'https://bench.invalid', items});
            // The combined popup bootstrap keeps its real status; only the listing is replaced.
            if (message.action === 'popupOpen') return send(message, response => callback(response?.site?.success ? {...response, site: {...response.site, items}} : response));
            if (message.action === 'getSecurePickerData') return callback({success: true, origin: 'https://bench.invalid', topOrigin: 'https://bench.invalid', kind: 'login', crossOrigin: false, items});
            return send(message, callback);
        };
    };
    return directory => {
        fs.writeFileSync(path.join(directory, 'bench_fixture.js'), `(${fixture})(${JSON.stringify(items)});\n`);
        for (const page of ['popup', 'picker']) {
            const file = path.join(directory, `${page}.html`);
            const script = `<script src="${page}_runtime.js"></script>`;
            const html = fs.readFileSync(file, 'utf8');
            if (!html.includes(script)) throw new Error(`${page}.html no longer loads ${page}_runtime.js`);
            fs.writeFileSync(file, html.replace(script, `<script src="bench_fixture.js"></script>${script}`));
        }
    };
}
function record(name, size, values) {
    const sorted = [...values].sort((a,b) => a-b);
    const row = { name: size > 1000 ? name + '_renderer_fixture' : name, size, median_ms: sorted[Math.floor(sorted.length / 2)], p95_ms: sorted[Math.ceil(sorted.length * .95) - 1], samples_ms: values };
    rows.push(row);
    console.log(JSON.stringify(row));
}
(async () => {
    fs.mkdirSync(output, { recursive: true });
    if (fs.readdirSync(output).length) throw new Error('Choose a fresh output directory');
    for (const size of sizes) {
        const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-ui-bench-'));
        // A file avoids the OS environment-size limit for 10,000 synthetic accounts.
        const accounts = Array.from({length: size}, (_, i) => ({ id: i + 1, name: `Account ${String(i).padStart(5, '0')}`, username: `user${i}@example.test`, password: 'synthetic-only', domain: 'https://bench.invalid' }));
        const fixture = path.join(temp, 'accounts.json');
        fs.writeFileSync(fixture, JSON.stringify(accounts.slice(0, 1000)));
        const host = path.join(temp, 'host.cjs');
        fs.writeFileSync(host, `#!${process.execPath}\nprocess.env.PM_E2E_NATIVE_STATUS_EVENTS = '1';\nprocess.env.PM_E2E_NATIVE_ACCOUNTS = require('node:fs').readFileSync(${JSON.stringify(fixture)}, 'utf8');\nrequire(${JSON.stringify(path.resolve('extension/e2e/native_host_mock.cjs'))});\n`, {mode: 0o755});
        let browser;
        try {
            browser = await launchExtension({ hostPath: host, prepare: size > 1000 ? listingFixture(accounts) : undefined });
            // Renderer-side readiness: milliseconds from the page's navigation start
            // until its list is actionable, without Playwright polling overhead.
            await browser.context.addInitScript(() => {
                if (location.protocol !== 'chrome-extension:') return;
                const observer = new MutationObserver(() => {
                    const popupReady = document.querySelector('#siteList button') && !document.querySelector('#siteSection')?.hidden;
                    if (!popupReady && !document.querySelector('#items button')) return;
                    window.__pmActionable = performance.now();
                    observer.disconnect();
                });
                observer.observe(document, {subtree: true, childList: true, attributes: true});
            });
            await browser.context.route('https://bench.invalid/**', route => route.fulfill({contentType: 'text/html', body: '<!doctype html><form><label>Username<input id="username" autocomplete="username"></label><label>Password<input id="password" type="password" autocomplete="current-password"></label><button type="submit">Sign in</button></form>'}));
            const site = await browser.context.newPage();
            await site.goto('https://bench.invalid/');
            const control = await browser.context.newPage();
            await control.goto(`chrome-extension://${browser.extensionId}/help.html`);
            await site.bringToFront();
            const cdp = await browser.context.newCDPSession(site);
            await cdp.send('ServiceWorker.enable');
            const popupInPage = [], reopenInPage = [], warmInPage = [], pickerInPage = [];
            const popupTimes = [], popupPaints = [], reopenTimes = [], pickerTimes = [], filterTimes = [], narrowTimes = [], arrowTimes = [], fillTimes = [], guardTimes = [], coldWorkerTimes = [], coldPortTimes = [], warmPortTimes = [];
            async function popup() {
                // The real action popup over the website's tab: popup actions are
                // answered only for it. Playwright does not expose action popups as
                // pages, so the extension's help page (same renderer) finds it and
                // watches it with the popup's own observer, without polling. Wall
                // time runs from openPopup() to actionable.
                await site.bringToFront();
                const result = await control.evaluate(async () => {
                    const ready = d => d.querySelector('#siteList button') && !d.querySelector('#siteSection').hidden;
                    const start = performance.now();
                    await chrome.action.openPopup();
                    let view = chrome.extension.getViews({type: 'popup'})[0];
                    if (!view) await new Promise((resolve, reject) => {
                        const deadline = Date.now() + 30000;
                        const channel = new MessageChannel();
                        channel.port1.onmessage = () => {
                            view = chrome.extension.getViews({type: 'popup'})[0];
                            if (view) resolve(); else if (Date.now() > deadline) reject(new Error('no popup view')); else channel.port2.postMessage(0);
                        };
                        channel.port2.postMessage(0);
                    });
                    if (!view.document.querySelector('#siteSection')) await new Promise(resolve => view.addEventListener('DOMContentLoaded', resolve, {once: true}));
                    let actionable = ready(view.document) ? view.performance.now() : null;
                    if (actionable === null) await new Promise((resolve, reject) => {
                        const timer = setTimeout(() => reject(new Error('popup diagnostic ' + view.document.querySelector('#statusText')?.textContent + ': ' + view.document.querySelector('#siteEmpty')?.textContent)), 30000);
                        const observer = new view.MutationObserver(() => {
                            if (!ready(view.document)) return;
                            actionable = view.performance.now();
                            observer.disconnect(); clearTimeout(timer); resolve();
                        });
                        observer.observe(view.document, {subtree: true, childList: true, attributes: true});
                    });
                    const wall = performance.now() - start;
                    // The logins the popup lists: rows shown plus "(N not shown)".
                    const more = view.document.querySelector('#siteMore');
                    const accounts = view.document.querySelectorAll('#siteList li').length + (more.hidden ? 0 : Number(/\((\d+) not shown\)/.exec(more.textContent)?.[1]));
                    const paint = view.performance.getEntriesByName('first-contentful-paint')[0]?.startTime ?? null;
                    const closed = new Promise(resolve => view.addEventListener('pagehide', resolve, {once: true}));
                    view.close();
                    await closed;
                    return {wall, paint, inPage: actionable, accounts};
                });
                if (result.accounts !== size) throw new Error(`The popup listed ${result.accounts} logins, not ${size}: its timings would be mislabelled`);
                return result;
            }
            for (let sample = 0; sample < samples; sample++) {
                await cdp.send('ServiceWorker.stopAllWorkers');
                coldWorkerTimes.push((await popup()).wall);
                const first = await popup();
                popupTimes.push(first.wall); popupInPage.push(first.inPage); if (first.paint !== null) popupPaints.push(first.paint);
                const reopen = await popup();
                reopenTimes.push(reopen.wall); reopenInPage.push(reopen.inPage);
                // A retained view keeps the native lanes warm in both revisions.
                await control.evaluate(() => { window.benchLease = chrome.runtime.connect({name: 'pm-ui'}); });
                const warm = await popup();
                warmPortTimes.push(warm.wall); warmInPage.push(warm.inPage);
                await control.evaluate(() => window.benchLease.disconnect());
                await site.bringToFront();
                await site.locator('#username').fill('');
                await site.locator('#password').fill('');
                const button = site.getByRole('button', {name: 'Choose saved credentials'}).first();
                await button.waitFor();
                const opened = browser.context.waitForEvent('page', p => p.url().includes('picker.html'));
                const start = performance.now();
                await button.click();
                const picker = await opened;
                await picker.waitForFunction(() => document.querySelector('#items button'));
                pickerTimes.push(performance.now() - start);
                pickerInPage.push(await picker.evaluate(() => window.__pmActionable));
                // Dispatch input inside the renderer to exclude Playwright transport.
                filterTimes.push(await picker.evaluate(() => {
                    const input = document.querySelector('#search');
                    const start = performance.now();
                    input.value = 'Account'; input.dispatchEvent(new Event('input', {bubbles: true}));
                    document.querySelector('#items').getBoundingClientRect();
                    return performance.now() - start;
                }));
                // A narrowing query (ten matches) and back, as typing does.
                narrowTimes.push(await picker.evaluate(() => {
                    const input = document.querySelector('#search');
                    const start = performance.now();
                    input.value = 'Account 0000'; input.dispatchEvent(new Event('input', {bubbles: true}));
                    document.querySelector('#items').getBoundingClientRect();
                    input.value = 'Account'; input.dispatchEvent(new Event('input', {bubbles: true}));
                    document.querySelector('#items').getBoundingClientRect();
                    return performance.now() - start;
                }));
                // Trusted keys retain production event checks; CDP overhead is excluded
                // by event capture and a following renderer evaluation.
                await picker.evaluate(() => document.addEventListener('keydown', () => { window.benchKeyStart = performance.now(); }, {capture: true, once: true}));
                await picker.locator('#search').press('ArrowDown');
                arrowTimes.push(await picker.evaluate(() => { document.querySelector('#items').getBoundingClientRect(); return performance.now() - window.benchKeyStart; }));
                const guardStart = performance.now();
                await picker.waitForFunction(() => !document.querySelector('#items button').disabled);
                guardTimes.push(performance.now() - guardStart);
                const fillStart = performance.now();
                // The picker closes as it fills, which can end the press itself; the
                // page's field value below is what confirms the fill.
                await picker.locator('#search').press('Enter').catch(() => {});
                await site.waitForFunction(() => document.querySelector('#password').value === 'synthetic-only', null, {timeout: 5000}).catch(async error => { console.error('fill diagnostic', await picker.locator('#status').textContent().catch(() => 'closed'), readNativeRequests(browser.nativeLog).slice(-8)); throw error; });
                fillTimes.push(performance.now() - fillStart);
            }
            // Once per size, wait out the existing 20s idle lifetime. Keep this
            // separate from per-sample reopen measurements.
            await new Promise(resolve => setTimeout(resolve, 20_100));
            for (let sample = 0; sample < samples; sample++) {
                await cdp.send('ServiceWorker.stopAllWorkers');
                coldPortTimes.push((await popup()).wall);
            }
            record('popup_cold_worker_cold_port', size, coldWorkerTimes);
            record('popup_warm_worker_warm_port', size, warmPortTimes);
            record('popup_after_idle_and_worker_restart', size, coldPortTimes);
            record('popup_open_actionable', size, popupTimes);
            record('popup_reopen_within_20s', size, reopenTimes);
            record('popup_open_in_page', size, popupInPage);
            record('popup_reopen_in_page', size, reopenInPage);
            record('popup_warm_port_in_page', size, warmInPage);
            if (popupPaints.length) record('popup_first_contentful_paint', size, popupPaints);
            record('picker_open_list', size, pickerTimes);
            record('picker_open_in_page', size, pickerInPage);
            record('picker_filter_processing', size, filterTimes);
            record('picker_filter_narrow_and_back', size, narrowTimes);
            record('picker_arrow_renderer_roundtrip', size, arrowTimes);
            record('picker_guard_remaining_wait', size, guardTimes);
            record('repeat_fill_after_guard', size, fillTimes);
            fs.writeFileSync(path.join(output, `native-${size}.json`), JSON.stringify(readNativeRequests(browser.nativeLog), null, 2));
        } finally { await browser?.close(); fs.rmSync(temp, {recursive: true, force: true}); }
    }
    if (fingerprint() !== source) throw new Error('Sources changed during benchmark');
    fs.writeFileSync(path.join(output, 'summary.json'), JSON.stringify({workload_version: 1, node: process.version, platform: process.platform, machine: {cpu: os.cpus()[0].model, cores: os.cpus().length, memory: os.totalmem()}, source, head: cp.execFileSync('git', ['rev-parse', 'HEAD'], {encoding: 'utf8'}).trim(), samples, rows}, null, 2));
})().catch(error => { console.error(error); process.exitCode = 1; });
