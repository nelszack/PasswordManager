// One native port to pm-bridge carries every request and the status
// subscription. Requests are tagged with IDs and answered in any order; the
// bridge keeps lock, status and cancel ahead of bulk work and answers each
// request by its policy deadline. The daemon owns mutation identity, and a
// timeout never replays a sent operation.
const outcome = require("./operation_outcome.js");
module.exports.create = function create({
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
    // The bridge answers every request by its deadline; a port silent for
    // this long beyond it is stuck and is closed.
    recoveryGraceMs = 5000,
}) {
    const NATIVE_HOST = "com.myproject.password_manager";
    // The bridge refuses work beyond its lanes; this bounds memory here.
    const MAX_PENDING = 64;
    let port = null;
    let idleTimer = null;
    // Requests sent or waiting to be sent, by ID.
    const pending = new Map();
    // Mutations run one at a time, each after the last is known to be settled.
    const mutations = [];
    let activeMutation = null;
    const subscriptions = new Map();
    const unresolved = new Map();
    const observedUnknown = new Set();
    // Unresolved operations open views have been told about. An identity saved
    // before sending is listed but not yet announced.
    const announced = new Set();
    const storageKey = "pmUnresolvedOperations";
    // IDs are never reused on a port, so a late answer cannot settle a newer request.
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
    function remember(request) {
        if (!request.operationId) return;
        unresolved.set(request.operationId, { operationId: request.operationId, action: request.action });
        persist().catch(() => {});
        if (announced.has(request.operationId)) return;
        announced.add(request.operationId);
        onUnresolvedChange();
    }
    function forget(operationId) {
        observedUnknown.delete(operationId);
        announced.delete(operationId);
        if (!unresolved.delete(operationId)) return;
        persist().catch(() => {});
        onUnresolvedChange();
    }
    function failure(request, message) {
        const uncertain = request.phase === "sent" && request.policy.mutates;
        if (uncertain) remember(request);
        else if (request.operationId) forget(request.operationId);
        const error = new Error(
            uncertain
                ? `${message}. The operation may still complete. Review its outcome before retrying.`
                : message
        );
        Object.assign(error, {
            uncertain,
            operationId: uncertain ? request.operationId : undefined,
            operationAction: uncertain ? request.action : undefined,
        });
        return error;
    }
    // Settle a request once: later answers for its ID are stale and ignored.
    function settle(request) {
        clearTimeout(request.timer);
        pending.delete(request.id);
        request.phase = "settled";
        request.fields = null;
        if (activeMutation === request) {
            activeMutation = null;
            pumpMutations();
        }
        idle();
    }
    function busy() {
        return pending.size > 0 || subscriptions.size > 0;
    }
    function idle() {
        clearTimeout(idleTimer);
        idleTimer = null;
        if (!idleTimeoutMs || !port || busy()) return;
        idleTimer = setTimeout(() => close("Idle native connection closed", true), idleTimeoutMs);
    }
    function disconnected(closing, message, intentional = false) {
        if (port !== closing) return;
        port = null;
        clearTimeout(idleTimer);
        idleTimer = null;
        const reason = message || "Native messaging host disconnected";
        // Sent mutations become uncertain; anything not sent yet just fails,
        // and nothing waiting starts on a new port meanwhile.
        const requests = [...pending.values()];
        mutations.length = 0;
        activeMutation = null;
        for (const request of requests) {
            request.reject(failure(request, reason));
            settle(request);
        }
        for (const subscription of [...subscriptions.values()]) subscription.finish(reason);
        if (!intentional) onDisconnect();
    }
    function close(reason, intentional = false) {
        const closing = port;
        if (!closing) return;
        disconnected(closing, reason, intentional);
        try {
            closing.disconnect();
        } catch (_) {
            /* Already closed. */
        }
    }
    function receive(from, response) {
        if (port !== from) return;
        const subscription = subscriptions.get(response?.id);
        if (subscription) {
            subscription.record(response);
            return;
        }
        const request = pending.get(response?.id);
        // Unknown IDs: an answer after a cancel, or the bridge refusing a frame.
        if (!request || request.phase !== "sent") return;
        try {
            protocol.validateResponse(response, contract.protocolVersion, request.operationId);
            if (response.success) contract.validateResult(request.action, response.data);
            if (response.uncertain) remember(request);
            else if (request.operationId) forget(request.operationId);
            request.resolve({
                ...response,
                ...(response.uncertain ? { operationId: request.operationId, operationAction: request.action } : {}),
            });
        } catch (error) {
            const mismatch = error.code === "protocol_mismatch";
            const rejected = failure(request, mismatch ? error.message : "Invalid native host response");
            // Keep the versions so status can say "Update needed", not "not installed".
            if (mismatch) {
                const { code, protocolVersion, nativeVersion } = error;
                Object.assign(rejected, { code, protocolVersion, nativeVersion });
            }
            request.reject(rejected);
        }
        settle(request);
    }
    function connect() {
        clearTimeout(idleTimer);
        idleTimer = null;
        if (port) return port;
        const opened = chrome.runtime.connectNative(NATIVE_HOST);
        port = opened;
        opened.onMessage.addListener(response => receive(opened, response));
        opened.onDisconnect.addListener(() => disconnected(opened, chrome.runtime.lastError?.message));
        return opened;
    }
    function post(message) {
        connect().postMessage(message);
    }
    function send(request) {
        if (request.phase === "settled") return;
        try {
            post({ ...request.fields, id: request.id, action: request.action });
        } catch (error) {
            request.reject(failure(request, error.message));
            settle(request);
            return;
        }
        request.phase = "sent";
        request.fields = null;
        clearTimeout(request.timer);
        // The bridge answers by the deadline; silence well past it means
        // the port is stuck, and closing it settles everything sent on it.
        request.timer = setTimeout(
            () => close("Native connection recovery deadline elapsed"),
            request.policy.timeoutMs + recoveryGraceMs
        );
    }
    function start(request) {
        if (!request.operationId || !session) {
            send(request);
            return;
        }
        request.phase = "persistingIdentity";
        // Persist identity before sending; browser crashes must not erase an
        // accepted mutation's reconciliation obligation. No secrets are stored.
        unresolved.set(request.operationId, { operationId: request.operationId, action: request.action });
        persist().then(
            () => send(request),
            () => {
                if (request.phase === "settled") return;
                request.reject(failure(request, "Could not retain operation identity"));
                settle(request);
            }
        );
    }
    function pumpMutations() {
        while (!activeMutation && mutations.length) {
            const request = mutations.shift();
            if (request.phase === "settled") continue;
            if (unresolved.size) {
                request.reject(
                    Object.assign(new Error("A previous operation must be reconciled before another change"), {
                        uncertain: true,
                        operationId: unresolved.keys().next().value,
                        operationAction: unresolved.values().next().value.action,
                    })
                );
                settle(request);
                continue;
            }
            activeMutation = request;
            start(request);
        }
    }
    function enqueue(action, fields) {
        const policy = contract.operations[action];
        if (!policy || action === "statusEvents" || action === "cancel")
            return Promise.reject(new Error("Unsupported native operation"));
        if (policy.mutates && restoreError) return Promise.reject(restoreError);
        if (pending.size >= MAX_PENDING) return Promise.reject(new Error("Too many pending native requests"));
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
            const request = {
                id: nextRequestId++,
                action,
                policy,
                operationId,
                fields,
                phase: "queued",
                resolve,
                reject,
            };
            pending.set(request.id, request);
            // Only a request still waiting here expires on this timer; once
            // sent, the bridge's own deadline answers it.
            request.timer = setTimeout(() => {
                if (request.phase === "sent") return;
                request.reject(failure(request, "Native request expired before it was sent"));
                settle(request);
            }, policy.timeoutMs);
            // Lock is never held behind another change or its review.
            if (policy.mutates && action !== "lock") {
                mutations.push(request);
                pumpMutations();
            } else start(request);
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
    // Pushed status under one request ID on the shared port. The bridge
    // forwards a record whenever status changes and at least every 20
    // seconds. onEnd reports why an unrequested end happened and how many
    // records arrived, so callers can tell a refused subscription from a stop.
    function subscribeStatus({ onStatus, onEnd }) {
        const id = nextRequestId++;
        let received = 0;
        const subscription = {
            record(response) {
                try {
                    protocol.validateResponse(response, contract.protocolVersion);
                    if (!response.success) throw new Error(response.error);
                    contract.validateResult("statusEvents", response.data);
                } catch (error) {
                    subscription.finish(error.message || "Invalid native host response", true);
                    return;
                }
                received++;
                onStatus(response);
            },
            finish(error, cancel = false) {
                if (!subscriptions.delete(id)) return;
                if (cancel) withdraw();
                onEnd({ error, received });
                idle();
            },
        };
        function withdraw() {
            if (!port) return;
            try {
                // Its answer carries an ID nothing waits for, and is ignored.
                post({ id: nextRequestId++, action: "cancel", target: id });
            } catch (_) {
                /* The port is closing, which ends the subscription too. */
            }
        }
        subscriptions.set(id, subscription);
        try {
            post({ id, action: "statusEvents" });
        } catch (error) {
            // Report asynchronously, like every other end of the stream.
            setTimeout(() => subscription.finish(error.message), 0);
        }
        return {
            close() {
                if (!subscriptions.delete(id)) return;
                withdraw();
                idle();
            },
        };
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
            if (!busy()) close("Idle native connection closed", true);
        },
    };
};
