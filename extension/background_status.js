// Own state per worker instance; browser services are supplied by background.js.
const vaultState = require("./background_state.js");

// The service's status reply as the fields of a status record.
function parseServerStatus(value) {
    if (value && typeof value === "object" && !Array.isArray(value)) {
        if (
            typeof value.locked !== "boolean" ||
            typeof value.version !== "string" ||
            !value.version ||
            (value.warning != null && typeof value.warning !== "string")
        ) {
            throw new Error("Invalid server status");
        }
        return {
            locked: value.locked,
            serverVersion: value.version,
            // The unlocked vault can confirm a passkey request in the desktop
            // app (master password or passkey PIN). Always false while locked.
            passkeyVerification: value.passkey_verification === true,
            ...(value.warning ? { error: value.warning } : {}),
        };
    }
    throw new Error("Invalid server status");
}

function badge(status) {
    switch (vaultState.stateOf(status)) {
        case "missing":
            return { text: "?", color: "#f59e0b", title: "Password Manager: native messaging host not installed" };
        case "incompatible":
            return { text: "!", color: "#f59e0b", title: `Password Manager: ${vaultState.INCOMPATIBLE}` };
        case "stopped":
            return { text: "N", color: "#6b7280", title: "Password Manager: server not running" };
        case "attention":
            return { text: "!", color: "#f59e0b", title: `Password Manager: ${status.error}` };
        case "locked":
            return { text: "L", color: "#ef4444", title: "Password Manager: vault locked" };
        default:
            return { text: "U", color: "#22c55e", title: "Password Manager: vault unlocked" };
    }
}

function equal(left, right) {
    return (
        vaultState.stateOf(left) === vaultState.stateOf(right) &&
        left?.native === right?.native &&
        left?.running === right?.running &&
        left?.locked === right?.locked &&
        left?.sessionId === right?.sessionId &&
        left?.error === right?.error &&
        left?.passkeyVerification === right?.passkeyVerification &&
        left?.extensionVersion === right?.extensionVersion &&
        left?.nativeVersion === right?.nativeVersion &&
        left?.protocolVersion === right?.protocolVersion &&
        left?.serverVersion === right?.serverVersion
    );
}

const PasswordManagerBackgroundStatus = {
    parseServerStatus,
    badge,
    equal,
    create({
        chrome,
        nativeRequest,
        // Pushed status while extension views are open; polling is the fallback.
        subscribeStatus = null,
        version,
        invalidate,
        cleanupExpired,
        setInterval,
        clearInterval = globalThis.clearInterval,
        closeIdle = () => {},
        setTimeout = globalThis.setTimeout,
        clearTimeout = globalThis.clearTimeout,
        protocolVersion,
        // The operations that need review (background_native.js); every status
        // broadcast carries them so open popups list them without asking.
        pendingOperations = () => [],
        now = Date.now,
    }) {
        const STATUS_POLL_ALARM = "status-poll";
        const LIVE_STATUS_POLL_MS = 2000;
        // A subscription that delivers nothing (an older native host, or the
        // server's subscriber limit) is retried only this often.
        const EVENTS_RETRY_MS = 30_000;
        // After the last view closes, native lanes and the subscription stay open
        // this long, so reopening the popup or the next picker skips process
        // start-up and a status round trip. Idle lanes send nothing, so they
        // never extend the vault's inactivity timeout.
        const LANE_GRACE_MS = 10_000;
        // How long a view waits for a new subscription's first record before
        // asking for status separately.
        const FIRST_RECORD_MS = 2000;
        let graceTimer = null;
        // Resolves with a new subscription's first status, or null if it ended first.
        let firstRecord = null;
        let settleFirst = () => {};
        let cachedStatus = null;
        let lastStatus = null;
        let lastStatusAt = -Infinity;
        let statusRefresh = null;
        let liveTimer = null;
        let subscription = null;
        // A subscription that has delivered a record: lastStatus is current and
        // follows every change, so nothing needs to ask the service again.
        let live = false;
        let retryEventsAt = -Infinity;
        let pollSawRunning = false;
        // Counts pushed records, so a poll already in flight cannot replace newer pushed status.
        let pushes = 0;
        const views = new Set();
        chrome.runtime.onConnect?.addListener(port => {
            if (port.name !== "pm-ui") return;
            views.add(port);
            clearTimeout(graceTimer);
            graceTimer = null;
            startLive();
            // A live subscription is current; a new one's first record is the status.
            if (!subscription) refreshStatus();
            port.onDisconnect.addListener(() => {
                views.delete(port);
                if (views.size) return;
                stopPolling();
                clearTimeout(graceTimer);
                graceTimer = setTimeout(() => {
                    graceTimer = null;
                    if (views.size) return;
                    subscription?.close();
                    subscription = null;
                    live = false;
                    settleFirst(null);
                    closeIdle();
                }, LANE_GRACE_MS);
            });
        });

        function startPolling() {
            if (liveTimer === null) liveTimer = setInterval(poll, LIVE_STATUS_POLL_MS);
        }

        function stopPolling() {
            clearInterval(liveTimer);
            liveTimer = null;
        }

        // Open views follow pushed status; each change arrives as it happens
        // instead of within the next poll, and an idle vault costs no requests.
        function startLive() {
            if (!views.size || subscription) return;
            if (!subscribeStatus || now() < retryEventsAt) {
                startPolling();
                return;
            }
            stopPolling();
            firstRecord = new Promise(resolve => {
                settleFirst = status => {
                    firstRecord = null;
                    settleFirst = () => {};
                    resolve(status);
                };
            });
            subscription = subscribeStatus({
                onStatus: response => {
                    pushes++;
                    try {
                        publishStatus(statusFrom(response));
                        live = true;
                        settleFirst(lastStatus);
                    } catch (_) {
                        live = false;
                        settleFirst(null);
                        refreshStatus();
                    }
                },
                onEnd: ({ received }) => {
                    subscription = null;
                    live = false;
                    settleFirst(null);
                    if (!received) retryEventsAt = now() + EVENTS_RETRY_MS;
                    if (!views.size) return;
                    // The server may have stopped: show that now, then poll until it returns.
                    // Only a later not-running to running change resets the retry delay.
                    pollSawRunning = vaultState.serving(lastStatus);
                    refreshStatus();
                    startPolling();
                },
            });
        }

        function poll() {
            refreshStatus().then(status => {
                if (!vaultState.serving(status)) {
                    pollSawRunning = false;
                    return;
                }
                // A server that just started gets a fresh subscription attempt.
                if (!pollSawRunning) retryEventsAt = -Infinity;
                pollSawRunning = true;
                if (subscribeStatus && now() >= retryEventsAt) startLive();
            });
        }
        chrome.runtime.onInstalled.addListener(() => {
            startStatusMonitoring();
        });

        chrome.runtime.onStartup.addListener(() => {
            startStatusMonitoring();
        });

        function startStatusMonitoring() {
            // Re-creating an existing alarm restarts its period, so a worker that
            // restarts more often than once a minute would never reach the alarm.
            const create = () => chrome.alarms.create(STATUS_POLL_ALARM, { periodInMinutes: 1 });
            if (typeof chrome.alarms.get !== "function") create();
            else
                chrome.alarms.get(STATUS_POLL_ALARM, alarm => {
                    void chrome.runtime.lastError;
                    if (alarm?.periodInMinutes !== 1) create();
                });
            refreshStatus();
        }

        chrome.alarms.onAlarm.addListener(alarm => {
            if (alarm.name === STATUS_POLL_ALARM) {
                cleanupExpired();
                // A live subscription already reports every change.
                if (!live) refreshStatus();
            }
        });

        function setBadge(status) {
            const { text, color, title } = badge(status);
            chrome.action.setBadgeText({ text });
            chrome.action.setBadgeBackgroundColor({ color });
            chrome.action.setTitle({ title });
        }

        const available = status => vaultState.unlocked(status);

        function broadcast(status) {
            chrome.runtime.sendMessage(
                { action: "statusChanged", status: { ...status, pendingOperations: pendingOperations() } },
                () => void chrome.runtime.lastError
            );
        }

        function publishStatus(status) {
            lastStatus = status;
            lastStatusAt = now();
            const previous = cachedStatus;
            // Invalidate only when the vault becomes unavailable or the unlock session
            // changes. A picker opened while already locked stays open with its
            // unlock guidance instead of being closed by every later refresh.
            if (
                (!available(status) && (previous === null || available(previous))) ||
                (previous?.sessionId && previous.sessionId !== status.sessionId)
            ) {
                invalidate();
            }
            if (equal(previous, status)) return;

            cachedStatus = status;
            setBadge(status);
            chrome.storage.local.set({ pmStatus: status });
            broadcast(status);
        }

        // The list of operations to review changed: open views hear it with the
        // current status, as they hear a status change.
        function operationsChanged() {
            if (cachedStatus) broadcast(cachedStatus);
        }

        // The versions a status record reports, from a response or protocol error.
        const versions = source => ({
            extensionVersion: version,
            nativeVersion: source.nativeVersion,
            protocolVersion: source.protocolVersion,
            extensionProtocolVersion: protocolVersion,
        });

        // A successful status response, polled or pushed.
        function statusFrom(response) {
            return vaultState.withState({
                native: true,
                running: true,
                sessionId: response.sessionId || null,
                ...versions(response),
                ...parseServerStatus(response.data),
            });
        }

        async function serverStatus() {
            try {
                const response = await nativeRequest("status");
                if (!response.success) {
                    return vaultState.withState({
                        native: true,
                        running: false,
                        locked: false,
                        error: response.error,
                        ...versions(response),
                    });
                }
                return statusFrom(response);
            } catch (error) {
                // The host answered with another protocol version: it is installed
                // and reachable but unusable until both sides are updated.
                if (error.code === "protocol_mismatch") {
                    return { native: true, running: false, locked: false, state: "incompatible", ...versions(error) };
                }
                return vaultState.withState({
                    native: false,
                    running: false,
                    locked: false,
                    error: error.message,
                    extensionVersion: version,
                });
            }
        }

        function refreshStatus() {
            if (statusRefresh) return statusRefresh;
            const pushesBefore = pushes;
            statusRefresh = serverStatus()
                .then(status => {
                    if (pushes === pushesBefore) publishStatus(status);
                    return status;
                })
                .finally(() => {
                    statusRefresh = null;
                });
            return statusRefresh;
        }

        function start() {
            // Quiet browsers wake only for an alarm; open extension views opt into live updates.
            startStatusMonitoring();
        }

        // Reuse a recent result for frequent background checks, such as Duo page polls.
        function recentStatus(maxAgeMs) {
            if (lastStatus && (live || now() - lastStatusAt < maxAgeMs)) return Promise.resolve(lastStatus);
            return refreshStatus();
        }

        // The current status: the pushed record while a subscription is live,
        // otherwise a fresh answer from the service.
        function currentStatus() {
            if (live && lastStatus) return Promise.resolve(lastStatus);
            // A subscription is starting: its first record answers, unless it ends
            // or stays silent, when the service is asked directly.
            if (firstRecord) {
                let timer;
                const deadline = new Promise(resolve => {
                    timer = setTimeout(() => resolve(null), FIRST_RECORD_MS);
                });
                return Promise.race([firstRecord, deadline]).then(status => {
                    clearTimeout(timer);
                    return status || refreshStatus();
                });
            }
            return refreshStatus();
        }

        // The last published status, without asking; null before the first.
        function knownStatus() {
            return cachedStatus;
        }

        return {
            refresh: refreshStatus,
            recent: recentStatus,
            current: currentStatus,
            known: knownStatus,
            operationsChanged,
            start,
        };
    },
};

module.exports = PasswordManagerBackgroundStatus;
