// Own state per worker instance; browser services are supplied by background.js.
const PasswordManagerBackgroundStatus = {
    create({
        chrome,
        nativeRequest,
        // Pushed status while extension views are open; polling is the fallback.
        subscribeStatus = null,
        state,
        version,
        invalidate,
        cleanupExpired,
        setInterval,
        clearInterval = globalThis.clearInterval,
        closeIdle = () => {},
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
            refreshStatus();
            startLive();
            port.onDisconnect.addListener(() => {
                views.delete(port);
                if (!views.size) {
                    stopPolling();
                    subscription?.close();
                    subscription = null;
                    live = false;
                    closeIdle();
                }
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
            subscription = subscribeStatus({
                onStatus: response => {
                    pushes++;
                    try {
                        publishStatus(statusFrom(response));
                        live = true;
                    } catch (_) {
                        live = false;
                        refreshStatus();
                    }
                },
                onEnd: ({ received }) => {
                    subscription = null;
                    live = false;
                    if (!received) retryEventsAt = now() + EVENTS_RETRY_MS;
                    if (!views.size) return;
                    // The server may have stopped: show that now, then poll until it returns.
                    // Only a later not-running to running change resets the retry delay.
                    pollSawRunning = state.serving(lastStatus);
                    refreshStatus();
                    startPolling();
                },
            });
        }

        function poll() {
            refreshStatus().then(status => {
                if (!state.serving(status)) {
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
            const { text, color, title } = state.badge(status);
            chrome.action.setBadgeText({ text });
            chrome.action.setBadgeBackgroundColor({ color });
            chrome.action.setTitle({ title });
        }

        function sameStatus(left, right) {
            return state.equal(left, right);
        }

        const available = status => state.unlocked(status);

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
            if (sameStatus(previous, status)) return;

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

        // A successful status response, polled or pushed.
        function statusFrom(response) {
            const status = {
                native: true,
                running: true,
                sessionId: response.sessionId || null,
                extensionVersion: version,
                nativeVersion: response.nativeVersion,
                protocolVersion: response.protocolVersion,
                extensionProtocolVersion: protocolVersion,
                ...state.parseServerStatus(response.data),
            };
            return state.withState(status);
        }

        async function serverStatus() {
            try {
                const response = await nativeRequest("status");
                if (!response.success) {
                    const status = {
                        native: true,
                        running: false,
                        locked: false,
                        error: response.error,
                        extensionVersion: version,
                        nativeVersion: response.nativeVersion,
                        protocolVersion: response.protocolVersion,
                        extensionProtocolVersion: protocolVersion,
                    };
                    return state.withState(status);
                }
                return statusFrom(response);
            } catch (error) {
                // The host answered with another protocol version: it is installed
                // and reachable but unusable until both sides are updated.
                if (error.code === "protocol_mismatch") {
                    return {
                        native: true,
                        running: false,
                        locked: false,
                        state: "incompatible",
                        extensionVersion: version,
                        nativeVersion: error.nativeVersion,
                        protocolVersion: error.protocolVersion,
                        extensionProtocolVersion: protocolVersion,
                    };
                }
                return state.withState({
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
            return live && lastStatus ? Promise.resolve(lastStatus) : refreshStatus();
        }

        return { refresh: refreshStatus, recent: recentStatus, current: currentStatus, operationsChanged, start };
    },
};

module.exports = PasswordManagerBackgroundStatus;
