"use strict";
// Views own their live-status lease. Reconnection also wakes a restarted worker,
// whose startup gate invalidates orphan decisions before accepting new work.
// After a reconnect the view hears "pm-worker-connected" and asks for fresh
// status; the first connection is the page's own startup and is not announced.
(() => {
    let lease,
        disposed = false,
        reconnecting = false,
        timer;
    function connect() {
        if (disposed) return;
        try {
            lease = chrome.runtime.connect({ name: "pm-ui" });
        } catch (_) {
            // The extension context is gone (reloaded or removed): nothing to reconnect to.
            return;
        }
        lease.onDisconnect.addListener(() => {
            if (disposed) return;
            reconnecting = true;
            timer = setTimeout(connect, 250);
        });
        if (reconnecting) window.dispatchEvent(new Event("pm-worker-connected"));
        reconnecting = false;
    }
    window.addEventListener(
        "pagehide",
        () => {
            disposed = true;
            clearTimeout(timer);
            lease?.disconnect();
        },
        { once: true }
    );
    connect();
})();
