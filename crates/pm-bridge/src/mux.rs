//! One native port, many requests. The browser tags each request with an ID
//! and may send the next before the last is answered; every ID is answered
//! exactly once (a status subscription is answered once per record).
//!
//! - Lanes: each action belongs to a lane with its own workers and bounded
//!   queue, so lock, cancel and status never wait behind bulk reads or a Duo
//!   wait. A full queue is answered at once as busy, never sent.
//! - Deadlines: each request is answered by its policy deadline. A request
//!   still queued then never reaches the service; one already running is
//!   answered as timed out (uncertain when it may have changed the vault) and
//!   its late reply is discarded.
//! - Cancel: withdraws a queued request or ends a status subscription.
//! - Status: pushed records stream under the subscription's ID on the same
//!   port, from a thread of their own.
//! - Output: answers are queued for one writer thread, control answers
//!   first, so a browser that stops reading blocks only that thread. One that
//!   stays stuck (or falls too far behind) ends the bridge; the browser
//!   reconnects.
//!
//! Workers across the lanes equal the service channel's in-flight limit, so
//! the bridge never has more requests outstanding than one channel carries.
use crate::{
    frame::{encode_message, read_message},
    request::{NativeRequest, NativeResponse},
};
use pm_contracts::protocol::{channel::MAX_CHANNEL_IN_FLIGHT, native_contract::NativeAction};
use std::{
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    sync::{Arc, Condvar, Mutex, MutexGuard, mpsc},
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

/// What the bridge runs requests against: the service, or a test double.
pub(crate) trait Backend: Send + Sync + 'static {
    /// Validate and run one request, answering it under its own ID.
    fn handle(&self, request: NativeRequest) -> NativeResponse;
    /// Open a status subscription.
    fn subscribe(&self) -> Result<Box<dyn Subscription>, String>;
}

/// Pushed status records from the service.
pub(crate) trait Subscription: Send {
    /// A function that makes a blocked [`Subscription::next`] return at once.
    fn stopper(&self) -> Result<Box<dyn Fn() + Send + Sync>, String>;
    /// The next record and its unlock session. An error ends the subscription.
    fn next(&mut self) -> Result<(serde_json::Value, Option<String>), String>;
}

/// Subscriptions one port may hold: the extension needs one; a second covers
/// a replacement that opens before the old one's cancel lands.
const MAX_SUBSCRIPTIONS: usize = 2;

/// Urgent answers the writer sends in a row while an ordinary one waits; then
/// the oldest ordinary answer goes, so a stream of control answers and status
/// records cannot hold back a bulk answer whose request is no longer pending
/// (and so no longer expires).
pub(crate) const URGENT_RUN: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    /// Status, lock, operation status, open desktop: small and urgent.
    Control,
    /// Duo and passkey user verification, which wait for a person.
    Long,
    /// Everything else: item reads, saves, copies.
    Bulk,
}

impl Lane {
    const ALL: [Self; 3] = [Self::Control, Self::Long, Self::Bulk];

    fn of(action: NativeAction) -> Self {
        match action.policy().lane {
            "control" => Self::Control,
            "duo" | "approval" => Self::Long,
            _ => Self::Bulk,
        }
    }

    /// Workers, and requests that may wait for one.
    const fn capacity(self) -> (usize, usize) {
        match self {
            Self::Control => (2, 16),
            Self::Long => (2, 8),
            Self::Bulk => (4, 32),
        }
    }
}

const _: () = assert!(
    Lane::Control.capacity().0 + Lane::Long.capacity().0 + Lane::Bulk.capacity().0
        == MAX_CHANNEL_IN_FLIGHT
);

pub(crate) struct Limits {
    /// How long a request may take, from when the bridge reads it.
    pub(crate) deadline: fn(NativeAction) -> Duration,
    /// How long one write to the browser may stay blocked.
    pub(crate) stall: Duration,
    /// Bytes of answers that may wait for the browser to read them.
    pub(crate) backlog: usize,
    /// Called once the browser stopped reading (see `stall` and `backlog`),
    /// after every request was dropped. The bridge exits there, so the
    /// browser sees the port close and reconnects.
    pub(crate) stalled: fn(),
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            deadline: |action| Duration::from_millis(action.policy().timeout_ms),
            stall: Duration::from_secs(30),
            // Every running request's largest answer, twice over.
            backlog: 2 * MAX_CHANNEL_IN_FLIGHT * crate::frame::MAX_NATIVE_MESSAGE,
            stalled: || {
                eprintln!("pm-bridge: the browser stopped reading answers; exiting");
                std::process::exit(1);
            },
        }
    }
}

enum Phase {
    Queued,
    Running,
    /// A status subscription; the stopper arrives once its connection opens.
    Streaming(Option<Box<dyn Fn() + Send + Sync>>),
}

struct Pending {
    phase: Phase,
    deadline: Option<Instant>,
    mutates: bool,
    /// Its answers go ahead of bulk ones.
    urgent: bool,
    operation_id: Option<String>,
}

#[derive(Default)]
struct State {
    pending: HashMap<u64, Pending>,
    streams: usize,
    closed: bool,
}

/// Encoded answers waiting for the writer thread.
#[derive(Default)]
struct Outbox {
    urgent: VecDeque<Zeroizing<Vec<u8>>>,
    ordinary: VecDeque<Zeroizing<Vec<u8>>>,
    bytes: usize,
    /// When the write in progress began.
    writing_since: Option<Instant>,
    /// More waited than [`Limits::backlog`] allows.
    overflowed: bool,
    /// The port closed: write what is queued, then stop.
    ending: bool,
    /// The writer stopped; nothing more is written.
    closed: bool,
}

struct Shared {
    /// Lock order: `state`, then `outbox`. Neither is held during I/O.
    state: Mutex<State>,
    changed: Condvar,
    outbox: Mutex<Outbox>,
    /// The outbox changed: an answer was queued, or a write began or ended.
    output: Condvar,
    backlog: usize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A queued request; wiped if it is dropped without running.
struct Job(Option<NativeRequest>);

impl Drop for Job {
    fn drop(&mut self) {
        if let Some(request) = self.0.as_mut() {
            request.zeroize();
        }
    }
}

fn encode(mut response: NativeResponse) -> Option<Zeroizing<Vec<u8>>> {
    let message = encode_message(&response).ok();
    response.zeroize();
    message
}

impl Shared {
    /// Queue an encoded answer for the writer thread. Never blocks: a
    /// browser too far behind marks the port stalled instead.
    fn push(&self, message: Zeroizing<Vec<u8>>, urgent: bool) -> bool {
        let mut outbox = lock(&self.outbox);
        if outbox.closed || outbox.overflowed {
            return false;
        }
        if outbox.bytes + message.len() > self.backlog {
            outbox.overflowed = true;
            drop(outbox);
            self.output.notify_all();
            return false;
        }
        outbox.bytes += message.len();
        if urgent {
            outbox.urgent.push_back(message);
        } else {
            outbox.ordinary.push_back(message);
        }
        drop(outbox);
        self.output.notify_all();
        true
    }

    /// Answer a request no one else has registered: validation errors, busy
    /// refusals, cancel results.
    fn reply(&self, response: NativeResponse) -> bool {
        encode(response).is_some_and(|message| self.push(message, true))
    }

    /// Answer `id` if it is still pending; with `finish`, it then is not.
    /// Queuing under the state lock orders this answer before any later
    /// cancel or deadline answer for the same ID.
    fn answer(&self, id: u64, response: NativeResponse, finish: bool) -> bool {
        // Encoded first, so the state lock is never held for long.
        let message = encode(response).or_else(|| {
            encode(NativeResponse::error(
                id,
                "could not encode native response",
            ))
        });
        let state = &mut *lock(&self.state);
        let urgent = if finish {
            state.pending.remove(&id).map(|pending| pending.urgent)
        } else {
            state.pending.get(&id).map(|pending| pending.urgent)
        };
        // None: cancelled, expired or the port closed; a stale reply.
        match (urgent, message) {
            (Some(urgent), Some(message)) => self.push(message, urgent),
            _ => false,
        }
    }

    /// Mark a queued request as running; false if it was withdrawn or its
    /// deadline passed. Checked together, under one lock, so a request that
    /// expired while it waited is never sent.
    fn start(&self, id: u64) -> bool {
        let mut state = lock(&self.state);
        if state.closed {
            return false;
        }
        let Some(pending) = state.pending.get_mut(&id) else {
            return false;
        };
        if pending.deadline.is_some_and(|at| at <= Instant::now()) {
            let pending = state.pending.remove(&id).expect("pending request");
            let urgent = pending.urgent;
            if let Some(message) = encode(timed_out(id, pending)) {
                self.push(message, urgent);
            }
            return false;
        }
        pending.phase = Phase::Running;
        true
    }

    /// Write queued answers, control ones first (at most [`URGENT_RUN`] in a
    /// row while an ordinary one waits), until the port ends.
    fn write_out(&self, mut writer: impl Write) {
        let mut urgent_run = 0;
        loop {
            let message = {
                let mut outbox = lock(&self.outbox);
                loop {
                    if outbox.closed {
                        return;
                    }
                    let ordinary_turn = urgent_run >= URGENT_RUN || outbox.urgent.is_empty();
                    let next = if ordinary_turn {
                        outbox.ordinary.pop_front().map(|message| (message, false))
                    } else {
                        None
                    };
                    let next =
                        next.or_else(|| outbox.urgent.pop_front().map(|message| (message, true)));
                    if let Some((message, urgent)) = next {
                        urgent_run = if urgent { urgent_run + 1 } else { 0 };
                        outbox.writing_since = Some(Instant::now());
                        break message;
                    }
                    if outbox.ending {
                        outbox.closed = true;
                        drop(outbox);
                        self.output.notify_all();
                        return;
                    }
                    outbox = self.output.wait(outbox).unwrap_or_else(|e| e.into_inner());
                }
            };
            self.output.notify_all();
            let written = writer.write_all(&message).and_then(|()| writer.flush());
            let mut outbox = lock(&self.outbox);
            outbox.writing_since = None;
            outbox.bytes -= message.len();
            drop(message);
            if written.is_err() {
                // The browser is gone; it will not read anything else.
                outbox.closed = true;
                outbox.urgent.clear();
                outbox.ordinary.clear();
                outbox.bytes = 0;
            }
            drop(outbox);
            self.output.notify_all();
        }
    }

    /// Wait while answers are written; true once the browser stopped reading
    /// them: one write blocked for `stall`, or the backlog overflowed.
    fn watch_output(&self, stall: Duration) -> bool {
        let mut outbox = lock(&self.outbox);
        loop {
            if outbox.overflowed {
                return true;
            }
            if outbox.closed {
                return false;
            }
            outbox = match outbox.writing_since {
                Some(since) if since.elapsed() >= stall => return true,
                Some(since) => {
                    self.output
                        .wait_timeout(outbox, stall - since.elapsed())
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None => self.output.wait(outbox).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    fn close(&self) {
        let stoppers: Vec<_> = {
            let mut state = lock(&self.state);
            state.closed = true;
            state
                .pending
                .drain()
                .filter_map(|(_, pending)| match pending.phase {
                    Phase::Streaming(stop) => stop,
                    _ => None,
                })
                .collect()
        };
        self.changed.notify_all();
        for stop in stoppers {
            stop();
        }
    }

    /// Answer every request whose deadline passes, until the port closes.
    fn watch(&self) {
        let mut state = lock(&self.state);
        loop {
            if state.closed {
                return;
            }
            let now = Instant::now();
            let expired: Vec<u64> = state
                .pending
                .iter()
                .filter(|(_, pending)| pending.deadline.is_some_and(|at| at <= now))
                .map(|(id, _)| *id)
                .collect();
            if !expired.is_empty() {
                for id in expired {
                    let pending = state.pending.remove(&id).expect("expired request");
                    let urgent = pending.urgent;
                    if let Some(message) = encode(timed_out(id, pending)) {
                        self.push(message, urgent);
                    }
                }
                continue;
            }
            let next = state.pending.values().filter_map(|p| p.deadline).min();
            state = match next {
                Some(at) => {
                    self.changed
                        .wait_timeout(state, at.saturating_duration_since(now))
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None => self.changed.wait(state).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    fn cancel(&self, id: u64, target: u64) {
        let mut state = lock(&self.state);
        let message = match state.pending.get(&target).map(|pending| &pending.phase) {
            None => "Nothing to cancel: that request was already answered.",
            Some(Phase::Running) => "That request is already running; its answer follows.",
            Some(Phase::Queued) => {
                let withdrawn = state.pending.remove(&target).expect("queued request");
                // Queued before the state lock is released, so a worker that
                // finds the request gone cannot answer it first.
                if let Some(message) = encode(NativeResponse::error(
                    target,
                    "Cancelled before it was sent.",
                )) {
                    self.push(message, withdrawn.urgent);
                }
                drop(state);
                self.reply(NativeResponse::success(id, "Cancelled.".into()));
                return;
            }
            Some(Phase::Streaming(_)) => {
                let Some(Pending {
                    phase: Phase::Streaming(stop),
                    ..
                }) = state.pending.remove(&target)
                else {
                    unreachable!("checked above")
                };
                drop(state);
                if let Some(stop) = stop {
                    stop();
                }
                self.reply(NativeResponse::success(
                    id,
                    "Status updates stopped.".into(),
                ));
                return;
            }
        };
        drop(state);
        self.reply(NativeResponse::success(id, message.into()));
    }

    /// Register `request` and queue it on its lane.
    fn enqueue(&self, request: NativeRequest, deadline: Duration, lane: &mpsc::SyncSender<Job>) {
        let id = request.id;
        let policy = request.action.policy();
        {
            let mut state = lock(&self.state);
            state.pending.insert(
                id,
                Pending {
                    phase: Phase::Queued,
                    deadline: Some(Instant::now() + deadline),
                    mutates: policy.mutates,
                    urgent: Lane::of(request.action) == Lane::Control,
                    operation_id: request.operation_id.clone(),
                },
            );
        }
        self.changed.notify_all();
        if lane.try_send(Job(Some(request))).is_err() {
            // Nothing was sent: the browser may retry, even a mutation.
            self.answer(
                id,
                NativeResponse::error(id, "The password manager is busy. Try again."),
                true,
            );
        }
    }

    fn subscribe(self: &Arc<Self>, id: u64, backend: &Arc<dyn Backend>) {
        {
            let mut state = lock(&self.state);
            if state.streams >= MAX_SUBSCRIPTIONS {
                drop(state);
                self.reply(NativeResponse::error(
                    id,
                    "Too many status subscriptions on this connection.",
                ));
                return;
            }
            state.streams += 1;
            state.pending.insert(
                id,
                Pending {
                    phase: Phase::Streaming(None),
                    deadline: None,
                    mutates: false,
                    urgent: true,
                    operation_id: None,
                },
            );
        }
        let (shared, backend) = (self.clone(), backend.clone());
        thread::spawn(move || {
            let ended = shared.stream(id, &*backend);
            lock(&shared.state).streams -= 1;
            if let Err(error) = ended {
                // A server at its subscriber limit ends here too; the
                // extension falls back to asking for status.
                shared.answer(id, NativeResponse::error(id, error), true);
            }
        });
    }

    /// Forward records until the subscription is cancelled or fails.
    fn stream(&self, id: u64, backend: &dyn Backend) -> Result<(), String> {
        let mut events = backend.subscribe()?;
        let stop = events.stopper()?;
        {
            let mut state = lock(&self.state);
            match state.pending.get_mut(&id) {
                Some(pending) => pending.phase = Phase::Streaming(Some(stop)),
                None => {
                    drop(state);
                    stop();
                    return Ok(());
                }
            }
        }
        loop {
            let (data, session_id) = match events.next() {
                Ok(record) => record,
                // Stopped by a cancel or the port closing: nothing to answer.
                Err(_) if !lock(&self.state).pending.contains_key(&id) => return Ok(()),
                Err(error) => return Err(error),
            };
            let mut message = NativeResponse::success(id, data);
            message.session_id = session_id;
            if !self.answer(id, message, false) {
                return Ok(());
            }
        }
    }
}

fn timed_out(id: u64, pending: Pending) -> NativeResponse {
    let started = matches!(pending.phase, Phase::Running);
    let uncertain = started && pending.mutates;
    let mut response = NativeResponse::error(
        id,
        if uncertain {
            "The password manager did not answer in time. The change may have completed; review \
             the operation outcome before retrying."
        } else if started {
            "The password manager did not answer in time."
        } else {
            "The password manager was too busy to start this request in time. It was not sent."
        },
    );
    response.uncertain = uncertain;
    response.operation_id = pending.operation_id;
    response
}

fn start_lane(
    lane: Lane,
    shared: &Arc<Shared>,
    backend: &Arc<dyn Backend>,
) -> mpsc::SyncSender<Job> {
    let (workers, queue) = lane.capacity();
    let (sender, receiver) = mpsc::sync_channel::<Job>(queue);
    let receiver = Arc::new(Mutex::new(receiver));
    for _ in 0..workers {
        let (shared, backend, receiver) = (shared.clone(), backend.clone(), receiver.clone());
        thread::spawn(move || {
            loop {
                let next = lock(&receiver).recv();
                let Ok(mut job) = next else { return };
                let request = job.0.take().expect("queued request");
                let id = request.id;
                if !shared.start(id) {
                    drop(Job(Some(request)));
                    continue;
                }
                let response = backend.handle(request);
                shared.answer(id, response, true);
            }
        });
    }
    sender
}

/// Serve requests from `reader` until it ends, answering on `writer`.
pub(crate) fn serve(
    backend: Arc<dyn Backend>,
    mut reader: impl Read,
    writer: impl Write + Send + 'static,
    limits: Limits,
) -> Result<(), String> {
    let shared = Arc::new(Shared {
        state: Mutex::default(),
        changed: Condvar::new(),
        outbox: Mutex::default(),
        output: Condvar::new(),
        backlog: limits.backlog,
    });
    {
        let shared = shared.clone();
        thread::spawn(move || shared.write_out(writer));
    }
    {
        let (shared, stall, stalled) = (shared.clone(), limits.stall, limits.stalled);
        thread::spawn(move || {
            if shared.watch_output(stall) {
                shared.close();
                let mut outbox = lock(&shared.outbox);
                outbox.closed = true;
                outbox.urgent.clear();
                outbox.ordinary.clear();
                drop(outbox);
                shared.output.notify_all();
                stalled();
            }
        });
    }
    let lanes = Lane::ALL.map(|lane| start_lane(lane, &shared, &backend));
    let watchdog = {
        let shared = shared.clone();
        thread::spawn(move || shared.watch())
    };
    let result = loop {
        let mut payload = match read_message(&mut reader) {
            Ok(Some(payload)) => payload,
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        };
        let parsed = serde_json::from_slice::<NativeRequest>(&payload);
        payload.zeroize();
        let mut request = match parsed {
            Ok(request) => request,
            // Deserialization errors can contain rejected string values. Keep
            // credential material out of errors returned to the browser.
            Err(error) => {
                shared.reply(NativeResponse::error(
                    0,
                    format!(
                        "invalid request at line {}, column {}",
                        error.line(),
                        error.column()
                    ),
                ));
                continue;
            }
        };
        let id = request.id;
        if let Err(error) = request.validate() {
            request.zeroize();
            let id = if id == 0 || id > 9_007_199_254_740_991 {
                0
            } else {
                id
            };
            shared.reply(NativeResponse::error(id, error));
            continue;
        }
        if lock(&shared.state).pending.contains_key(&id) {
            request.zeroize();
            // Not under `id`: that would answer the request already using it.
            shared.reply(NativeResponse::error(
                0,
                "duplicate native request identifier",
            ));
            continue;
        }
        match request.action {
            NativeAction::Cancel => {
                let target = request.target.expect("validated target");
                shared.cancel(id, target);
            }
            NativeAction::StatusEvents => shared.subscribe(id, &backend),
            action => {
                let lane = &lanes[Lane::ALL
                    .iter()
                    .position(|lane| *lane == Lane::of(action))
                    .expect("known lane")];
                shared.enqueue(request, (limits.deadline)(action), lane);
            }
        }
    };
    shared.close();
    // The writer finishes what is queued; the browser has stopped listening.
    lock(&shared.outbox).ending = true;
    shared.output.notify_all();
    let _ = watchdog.join();
    // Idle workers exit with their queues; busy ones end with the process.
    drop(lanes);
    result
}

#[cfg(test)]
#[path = "mux_tests.rs"]
mod tests;
