// Watches for a Duo challenge only where one is expected, and asks the
// background to check for a pending request while one is shown. Request
// details and decisions stay in extension pages; verification numbers are
// never extracted from this page.
//
// A document watches when it is:
//  - Duo-hosted (*.duosecurity.com: the Universal Prompt or an embedded Duo
//    frame), for as long as it is open;
//  - the top-level document of a tab the background armed after a Duo-enrolled
//    login was selected or submitted there, for five minutes. It asks
//    ("duoArmState") when it starts and again when the background notifies it
//    ("pmDuoArm"); the background checks its origin each time;
//  - the top-level document the user asked to check from the popup ("pmDuoArm"
//    with manual: true). That covers custom Duo integrations the text rules
//    miss: the page counts as showing a challenge for two minutes.
// Every other document registers one message listener and, in the top frame,
// asks that one question: no observer, no timer and no text reads.
const PasswordManagerDuoDetection = require("./duo_detection.js");
const SCAN_DELAY_MS = 300;
const REMOTE_POLL_MS = 5000;
const ARMED_MS = 5 * 60_000;
const MANUAL_MS = 2 * 60_000;
// One shown challenge is reported for at most this long.
const CHALLENGE_MS = 5 * 60_000;
// A challenge can be in the page already and revealed by a visibility change
// alone; those attribute changes share the same coalesced scan.
const OBSERVED = {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: ["class", "style", "hidden", "aria-hidden", "open"],
};
const inactive = { dispose() {} };
module.exports.create = function create({
    alive = () => true,
    duoFrame = PasswordManagerDuoDetection.duoOrigin(location.href),
    top = window === window.top,
} = {}) {
    // Challenges appear in the top-level page or a Duo-hosted frame. Other
    // embedded frames (ads, widgets) never watch.
    if (!top && !duoFrame) return inactive;
    let disposed = false,
        observer = null,
        scanTimer = null,
        pollTimer = null,
        expiryTimer = null,
        checking = false,
        shown = false,
        challengeSince = 0,
        watchUntil = 0,
        manualUntil = 0;
    const hidden = () => document.visibilityState === "hidden";
    const watching = () => !disposed && (duoFrame || Date.now() < watchUntil);
    function showsChallenge() {
        if (Date.now() < manualUntil) return true;
        const body = document.body;
        if (!body) return false;
        const url = location.href;
        // textContent needs no layout. Outside Duo's own pages a challenge always
        // names Duo, so skip the rendered-text read for every other page.
        if (!PasswordManagerDuoDetection.duoOrigin(url) && !/duo/i.test(body.textContent || "")) return false;
        return PasswordManagerDuoDetection.challenge(body.innerText, url);
    }
    // Mutation bursts share one scan: the first schedules it, later ones wait for it.
    function scheduleScan() {
        if (scanTimer === null) scanTimer = setTimeout(scan, SCAN_DELAY_MS);
    }
    function scan() {
        clearTimeout(scanTimer);
        scanTimer = null;
        if (!alive() || !watching()) return stop();
        // A hidden page reports nothing; becoming visible scans again.
        if (hidden()) return stopReporting();
        if (!showsChallenge()) return stopReporting();
        shown = true;
        if (!challengeSince) challengeSince = Date.now();
        if (pollTimer === null && !checking) report(true);
    }
    // The background polls the desktop service for requests only while a
    // challenge is on screen, every few seconds.
    function report(confirmed = false) {
        pollTimer = null;
        if (!alive() || !watching() || hidden() || checking) return;
        // Each later poll confirms the challenge is still shown (a manual
        // window ends without a page change).
        if (!confirmed && !showsChallenge()) return stopReporting();
        if (Date.now() - challengeSince >= CHALLENGE_MS) return;
        checking = true;
        chrome.runtime.sendMessage({ action: "observeDuoChallenge" }, () => {
            void chrome.runtime.lastError;
            checking = false;
            if (!disposed && shown && pollTimer === null) pollTimer = setTimeout(() => report(), REMOTE_POLL_MS);
        });
    }
    function stopReporting() {
        shown = false;
        challengeSince = 0;
        clearTimeout(pollTimer);
        pollTimer = null;
    }
    function stop() {
        stopReporting();
        clearTimeout(scanTimer);
        clearTimeout(expiryTimer);
        scanTimer = expiryTimer = null;
        observer?.disconnect();
        observer = null;
        document.removeEventListener("visibilitychange", visibilityChanged);
    }
    function visibilityChanged() {
        if (hidden()) stopReporting();
        else scan();
    }
    function watch(until) {
        if (until > watchUntil) {
            watchUntil = until;
            clearTimeout(expiryTimer);
            expiryTimer = Number.isFinite(until) ? setTimeout(scan, until - Date.now()) : null;
        }
        if (!observer) {
            observer = new MutationObserver(scheduleScan);
            observer.observe(document, OBSERVED);
            document.addEventListener("visibilitychange", visibilityChanged);
        }
        scan();
    }
    function armFor(remainingMs) {
        const ms = Math.min(ARMED_MS, Math.max(0, Number(remainingMs) || 0));
        if (ms > 0) watch(Date.now() + ms);
    }
    function askArmed() {
        if (!alive()) return;
        chrome.runtime.sendMessage({ action: "duoArmState" }, response => {
            void chrome.runtime.lastError;
            if (response?.armed === true && alive()) armFor(response.remainingMs);
        });
    }
    const listener = (message, sender, respond) => {
        if (message?.action === "getDuoChallengeState") {
            // Authorization always reads the live page, never a cached result.
            respond({ active: watching() && !hidden() && showsChallenge() });
            return;
        }
        if (message?.action !== "pmDuoArm" || sender?.id !== chrome.runtime.id || !alive()) return;
        if (message.manual === true && top) {
            // The user asked: report even a challenge the text rules do not recognize.
            manualUntil = Date.now() + MANUAL_MS;
            challengeSince = 0;
            watch(Date.now() + MANUAL_MS);
        } else if (top) {
            // A sign-in's notice: ask, as at start, so the background checks this
            // document's browser-reported origin and gives the time left. One
            // rule for both ways in, with no origin comparison here.
            askArmed();
        }
        // The top frame answers, so the background knows the page was reached.
        if (top) respond({ success: true });
    };
    chrome.runtime.onMessage.addListener(listener);
    if (duoFrame) watch(Infinity);
    // A top-level document asks once whether a Duo-enrolled sign-in armed its
    // tab; the answer survives a worker restart and needs no native request. A
    // prerendered page is not yet the tab's top-level document (frame 0), so it
    // asks when it is shown.
    else if (document.prerendering) document.addEventListener("prerenderingchange", askArmed, { once: true });
    else askArmed();
    return {
        dispose() {
            disposed = true;
            stop();
            document.removeEventListener("prerenderingchange", askArmed);
            chrome.runtime.onMessage.removeListener(listener);
        },
    };
};
