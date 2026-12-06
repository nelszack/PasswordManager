// The daemon owns mutation identity. Timeouts never replay a sent operation.
const outcome = require("./operation_outcome.js");
const PasswordManagerBackgroundNative = {
    create({
        chrome,
        protocol,
        contract = require("./command_contract.js"),
        onDisconnect,
        // Runs when the list of operations to review gains or loses an entry.
        onUnresolvedChange = () => {},
        setTimeout,
        clearTimeout,
        crypto = globalThis.crypto,
        idleTimeoutMs = 20_000,
        recoveryGraceMs = 1000,
    }) {
        const NATIVE_HOST = "com.myproject.password_manager";
        const channels = new Map(
            ["control", "work", "duo", "approval"].map(name => [
                name,
                { name, port: null, active: null, queue: [], idleTimer: null, recoveryTimer: null },
            ])
        );
        const unresolved = new Map();
        const observedUnknown = new Set();
        // Unresolved operations open views have been told about. An identity saved
        // before sending is listed but not yet announced.
        const announced = new Set();
        const storageKey = "pmUnresolvedOperations";
        let nextRequestId = 1;
        const session = chrome.storage?.session;
        let initialized = !session,
            restoreError = null;
        let storageOperations = Promise.resolve();
        const ready = session
            ? new Promise(resolve =>
                  session.get(storageKey, stored => {
                      if (chrome.runtime.lastError)
                          restoreError = new Error("Could not restore operation recovery state");
                      for (const record of Array.isArray(stored?.[storageKey]) ? stored[storageKey] : []) {
                          // Retired operations still need review after an extension upgrade.
                          // Restore identities only; never replay their old command payloads.
                          if (
                              typeof record?.operationId === "string" &&
                              /^[a-zA-Z0-9_-]{1,128}$/.test(record.operationId) &&
                              typeof record.action === "string" &&
                              /^[a-zA-Z][a-zA-Z0-9]{0,127}$/.test(record.action)
                          ) {
                              announced.add(record.operationId);
                              unresolved.set(record.operationId, {
                                  operationId: record.operationId,
                                  action: record.action,
                              });
                          }
                      }
                      initialized = true;
                      resolve();
                  })
              )
            : Promise.resolve();
        function persist() {
            if (!session) return Promise.resolve();
            const snapshot = [...unresolved.values()];
            const write = storageOperations
                .catch(() => {})
                .then(
                    () =>
                        new Promise((resolve, reject) => {
                            session.set({ [storageKey]: snapshot }, () => {
                                const message = chrome.runtime.lastError?.message;
                                if (message) reject(new Error(message));
                                else resolve();
                            });
                        })
                );
            storageOperations = write;
            return write;
        }
        // The operation became uncertain: list it and announce it once, even when
        // its identity was already listed before sending.
        function remember(pending) {
            if (!pending.operationId) return;
            unresolved.set(pending.operationId, { operationId: pending.operationId, action: pending.action });
            persist().catch(() => {});
            if (announced.has(pending.operationId)) return;
            announced.add(pending.operationId);
            onUnresolvedChange();
        }
        function forget(operationId) {
            observedUnknown.delete(operationId);
            announced.delete(operationId);
            if (!unresolved.delete(operationId)) return;
            persist().catch(() => {});
            onUnresolvedChange();
        }
        function failure(pending, message) {
            const uncertain = pending.phase === "sent" && pending.policy.mutates;
            if (uncertain) remember(pending);
            else if (pending.operationId) forget(pending.operationId);
            const error = new Error(
                uncertain
                    ? `${message}. The operation may still complete. Review its outcome before retrying.`
                    : message
            );
            Object.assign(error, {
                uncertain,
                operationId: uncertain ? pending.operationId : undefined,
                operationAction: uncertain ? pending.action : undefined,
            });
            return error;
        }
        function clearTimers(channel) {
            clearTimeout(channel.idleTimer);
            clearTimeout(channel.recoveryTimer);
            channel.idleTimer = channel.recoveryTimer = null;
        }
        function release(channel, pending) {
            clearTimeout(pending.timer);
            if (channel.active === pending) channel.active = null;
            pending.phase = "settled";
            pending.fields = null;
        }
        function disconnected(channel, port, message, intentional = false) {
            if (channel.port !== port) return;
            channel.port = null;
            clearTimers(channel);
            const requests = [channel.active, ...channel.queue].filter(Boolean);
            channel.active = null;
            channel.queue = [];
            for (const pending of requests) {
                pending.reject(failure(pending, message || "Native messaging host disconnected"));
                release(channel, pending);
            }
            if (!intentional && channel.name !== "duo") onDisconnect();
        }
        function close(channel, reason, intentional = false) {
            const port = channel.port;
            if (!port) return;
            disconnected(channel, port, reason, intentional);
            try {
                port.disconnect();
            } catch (_) {
                /* Already closed. */
            }
        }
        function idle(channel) {
            if (!idleTimeoutMs || channel.active || channel.queue.length || !channel.port) return;
            clearTimeout(channel.idleTimer);
            channel.idleTimer = setTimeout(() => close(channel, "Idle native connection closed", true), idleTimeoutMs);
        }
        function connect(channel) {
            clearTimeout(channel.idleTimer);
            channel.idleTimer = null;
            if (channel.port) return channel.port;
            const port = chrome.runtime.connectNative(NATIVE_HOST);
            channel.port = port;
            port.onMessage.addListener(response => {
                const pending = channel.active;
                if (channel.port !== port || !pending || pending.id !== response?.id) return;
                clearTimeout(pending.timer);
                clearTimeout(channel.recoveryTimer);
                channel.recoveryTimer = null;
                channel.active = null;
                try {
                    protocol.validateResponse(response, contract.protocolVersion, pending.operationId);
                    if (response.success) contract.validateResult(pending.action, response.data);
                    // A caller that timed out was already told the outcome is
                    // uncertain and to review it: a late answer keeps the entry
                    // listed until that review settles it, instead of silently
                    // removing what the person was sent to look at.
                    if (response.uncertain || pending.callerTimedOut) remember(pending);
                    else if (pending.operationId) forget(pending.operationId);
                    pending.resolve({
                        ...response,
                        ...(response.uncertain
                            ? { operationId: pending.operationId, operationAction: pending.action }
                            : {}),
                    });
                } catch (error) {
                    const mismatch = error.code === "protocol_mismatch";
                    const rejected = failure(pending, mismatch ? error.message : "Invalid native host response");
                    // Keep the versions so status can say "Update needed", not "not installed".
                    if (mismatch) {
                        const { code, protocolVersion, nativeVersion } = error;
                        Object.assign(rejected, { code, protocolVersion, nativeVersion });
                    }
                    pending.reject(rejected);
                }
                release(channel, pending);
                pump(channel);
            });
            port.onDisconnect.addListener(() => disconnected(channel, port, chrome.runtime.lastError?.message));
            return port;
        }
        function pump(channel) {
            if (channel.active) return;
            if (!channel.queue.length) {
                idle(channel);
                return;
            }
            const pending = channel.queue.shift();
            if (pending.policy.mutates && pending.action !== "lock" && unresolved.size) {
                clearTimeout(pending.timer);
                pending.reject(
                    Object.assign(new Error("A previous operation must be reconciled before another change"), {
                        uncertain: true,
                        operationId: unresolved.keys().next().value,
                        operationAction: unresolved.values().next().value.action,
                    })
                );
                release(channel, pending);
                pump(channel);
                return;
            }
            channel.active = pending;
            function send() {
                if (channel.active !== pending || pending.callerTimedOut) return;
                try {
                    const port = connect(channel);
                    port.postMessage({ ...pending.fields, id: pending.id, action: pending.action });
                    pending.phase = "sent";
                    pending.fields = null;
                } catch (error) {
                    pending.reject(failure(pending, error.message));
                    release(channel, pending);
                    pump(channel);
                }
            }
            if (pending.operationId && session) {
                pending.phase = "persistingIdentity";
                // Persist identity before sending; browser crashes must not erase an
                // accepted mutation's reconciliation obligation. No secrets are stored.
                unresolved.set(pending.operationId, { operationId: pending.operationId, action: pending.action });
                persist().then(send, () => {
                    if (channel.active !== pending) return;
                    pending.reject(failure(pending, "Could not retain operation identity"));
                    release(channel, pending);
                    pump(channel);
                });
            } else send();
        }
        function enqueue(action, fields) {
            const policy = contract.operations[action];
            if (!policy || !channels.has(policy.lane || "work"))
                return Promise.reject(new Error("Unsupported native operation"));
            if (policy.mutates && restoreError) return Promise.reject(restoreError);
            const channel = channels.get(policy.lane || "work");
            if (channel.queue.length >= 32) return Promise.reject(new Error("Too many pending native requests"));
            const operationId = policy.mutates ? fields.operationId || crypto.randomUUID() : undefined;
            fields = Object.fromEntries(
                Object.entries({ ...fields, ...(operationId ? { operationId } : {}) }).filter(
                    ([key, value]) => value !== undefined && !["id", "action"].includes(key)
                )
            );
            try {
                contract.validateRequest(action, fields);
            } catch (error) {
                return Promise.reject(error);
            }
            return new Promise((resolve, reject) => {
                const pending = {
                    id: nextRequestId++,
                    action,
                    policy,
                    operationId,
                    fields: { ...fields, ...(operationId ? { operationId } : {}) },
                    phase: "queued",
                    resolve,
                    reject,
                };
                pending.timer = setTimeout(() => {
                    // Caller lifetime is independent of a sent operation's lifetime.
                    pending.callerTimedOut = true;
                    const queued = channel.queue.indexOf(pending);
                    if (queued >= 0) channel.queue.splice(queued, 1);
                    pending.fields = null;
                    reject(
                        failure(
                            pending,
                            pending.phase === "sent"
                                ? "Native messaging request timed out"
                                : "Native request expired before it was sent"
                        )
                    );
                    if (queued >= 0) release(channel, pending);
                    if (channel.active === pending && pending.phase !== "sent") {
                        release(channel, pending);
                        pump(channel);
                    } else if (channel.active === pending && !channel.recoveryTimer) {
                        // Bound a silent live port without assuming its mutation failed.
                        channel.recoveryTimer = setTimeout(
                            () => close(channel, "Native connection recovery deadline elapsed"),
                            recoveryGraceMs
                        );
                    }
                }, policy.timeoutMs);
                channel.queue.push(pending);
                pump(channel);
            });
        }
        function request(action, fields = {}) {
            return initialized ? enqueue(action, fields) : ready.then(() => enqueue(action, fields));
        }
        async function reconcile(operationId) {
            const response = await request("operationStatus", { operationId });
            if (response.success) {
                if (response.data.operationId !== operationId)
                    throw new Error("Operation review returned a different identity");
                if (outcome.settled(response.data.state)) forget(operationId);
                else if (outcome.awaitsAcknowledgement(response.data.state)) observedUnknown.add(operationId);
                else observedUnknown.delete(operationId);
            }
            return response;
        }
        // Pushed status on a port of its own. The host sends a record whenever
        // status changes and at least every 20 seconds, and exits once this port
        // closes. onEnd reports why an unrequested end happened and how many
        // records arrived, so callers can tell an unsupported host from a stop.
        function subscribeStatus({ onStatus, onEnd }) {
            const id = nextRequestId++;
            let port = null;
            let ended = false;
            let received = 0;
            function stop() {
                ended = true;
                try {
                    port?.disconnect();
                } catch (_) {
                    /* Already closed. */
                }
            }
            function finish(error) {
                if (ended) return;
                stop();
                onEnd({ error, received });
            }
            try {
                port = chrome.runtime.connectNative(NATIVE_HOST);
                port.onMessage.addListener(response => {
                    if (ended) return;
                    try {
                        // An older host cannot parse this action and answers with ID 0.
                        if (response?.id !== id) throw new Error("Native host does not support status events");
                        protocol.validateResponse(response, contract.protocolVersion);
                        if (!response.success) throw new Error(response.error);
                        contract.validateResult("statusEvents", response.data);
                    } catch (error) {
                        finish(error.message || "Invalid native host response");
                        return;
                    }
                    received++;
                    onStatus(response);
                });
                port.onDisconnect.addListener(() =>
                    finish(chrome.runtime.lastError?.message || "Status subscription ended")
                );
                port.postMessage({ id, action: "statusEvents" });
            } catch (error) {
                // Report asynchronously, like every other end of the stream.
                setTimeout(() => finish(error.message), 0);
            }
            return { close: stop };
        }
        function acknowledgeUnknown(operationId) {
            if (!unresolved.has(operationId) || !observedUnknown.has(operationId))
                throw new Error("Only an explicitly reviewed unknown operation can be acknowledged");
            forget(operationId);
            return { success: true };
        }
        return {
            request,
            reconcile,
            subscribeStatus,
            acknowledgeUnknown,
            unresolved: () => [...unresolved.values()],
            closeIdle: () => {
                for (const channel of channels.values())
                    if (!channel.active && !channel.queue.length) close(channel, "Idle native connection closed", true);
            },
        };
    },
};
module.exports = PasswordManagerBackgroundNative;
