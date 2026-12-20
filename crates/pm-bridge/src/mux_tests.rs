use super::*;
use crate::test_port::{Port, WAIT};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// A service whose bulk and long work waits until the test releases it.
#[derive(Default)]
struct Fake {
    held: Mutex<bool>,
    released: Condvar,
    handled: Mutex<Vec<u64>>,
    entered: AtomicUsize,
    streams: Mutex<Vec<mpsc::Sender<Option<Value>>>>,
    stops: Arc<AtomicUsize>,
    refuse_streams: AtomicBool,
}

impl Fake {
    fn holding() -> Arc<Self> {
        let fake = Self::default();
        *fake.held.lock().unwrap() = true;
        Arc::new(fake)
    }

    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.released.notify_all();
    }

    /// Wait until `count` requests have reached the service.
    fn wait_entered(&self, count: usize) {
        let deadline = Instant::now() + WAIT;
        while self.entered.load(Ordering::SeqCst) < count {
            assert!(Instant::now() < deadline, "{count} requests started");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn handled(&self) -> Vec<u64> {
        self.handled.lock().unwrap().clone()
    }

    fn push(&self, stream: usize, record: Value) -> bool {
        self.streams.lock().unwrap()[stream]
            .send(Some(record))
            .is_ok()
    }
}

impl Backend for Fake {
    fn handle(&self, request: NativeRequest) -> NativeResponse {
        self.entered.fetch_add(1, Ordering::SeqCst);
        if Lane::of(request.action) != Lane::Control {
            let mut held = self.held.lock().unwrap();
            while *held {
                held = self.released.wait(held).unwrap();
            }
        }
        self.handled.lock().unwrap().push(request.id);
        NativeResponse::success(request.id, json!({ "ran": request.id }))
    }

    fn subscribe(&self) -> Result<Box<dyn Subscription>, String> {
        if self.refuse_streams.load(Ordering::SeqCst) {
            return Err("too many status subscribers".into());
        }
        let (sender, records) = mpsc::channel();
        self.streams.lock().unwrap().push(sender.clone());
        Ok(Box::new(FakeStream {
            records,
            stop: sender,
            stops: self.stops.clone(),
        }))
    }
}

struct FakeStream {
    records: mpsc::Receiver<Option<Value>>,
    stop: mpsc::Sender<Option<Value>>,
    stops: Arc<AtomicUsize>,
}

impl Subscription for FakeStream {
    fn stopper(&self) -> Result<Box<dyn Fn() + Send + Sync>, String> {
        let (stop, stops) = (self.stop.clone(), self.stops.clone());
        Ok(Box::new(move || {
            stops.fetch_add(1, Ordering::SeqCst);
            let _ = stop.send(None);
        }))
    }

    fn next(&mut self) -> Result<(Value, Option<String>), String> {
        match self.records.recv() {
            Ok(Some(record)) => Ok((record, Some("a".repeat(64)))),
            _ => Err("status subscription ended".into()),
        }
    }
}

/// A valid request for `action`, its required fields filled in.
fn request(id: u64, action: NativeAction) -> Value {
    let mut request = json!({ "id": id, "action": action });
    let policy = action.policy();
    for field in policy.required_fields {
        request[*field] = match *field {
            "entryId" | "expectedRevision" | "target" => json!(1),
            "expectedSession" => json!("a".repeat(64)),
            "domain" => json!("https://example.com"),
            "field" => json!("password"),
            "kind" => json!("payment-card"),
            "approve" => json!(true),
            other => json!(other),
        };
    }
    if policy.mutates {
        request["operationId"] = json!(format!("operation-{id}"));
    }
    request
}

fn open(fake: &Arc<Fake>) -> Port {
    Port::open(fake.clone(), Limits::default())
}

const BULK: NativeAction = NativeAction::GetAutofillItems;

#[test]
fn control_requests_are_answered_while_bulk_work_fills_its_lane() {
    let fake = Fake::holding();
    let mut port = open(&fake);
    let (workers, queue) = Lane::Bulk.capacity();
    let bulk = (workers + queue) as u64;
    for id in 1..=workers as u64 {
        port.send(request(id, BULK));
    }
    fake.wait_entered(workers);
    for id in workers as u64 + 1..=bulk {
        port.send(request(id, BULK));
    }
    // The lane is full: the next is refused at once, never sent.
    port.send(request(bulk + 1, BULK));
    let busy = port.answer(bulk + 1);
    assert_eq!(busy["success"], false);
    assert!(busy["error"].as_str().unwrap().contains("busy"));
    assert!(busy.get("uncertain").is_none());

    port.send(request(100, NativeAction::Status));
    port.send(request(101, NativeAction::Lock));
    assert_eq!(port.answer(100)["data"]["ran"], 100);
    assert_eq!(port.answer(101)["data"]["ran"], 101);
    assert!(
        port.next(Duration::from_millis(50)).is_none(),
        "bulk work still waits"
    );
    // Two control workers: either may reach the service first.
    let mut handled = fake.handled();
    handled.sort_unstable();
    assert_eq!(handled, [100, 101]);

    fake.release();
    for id in 1..=bulk {
        assert_eq!(port.answer(id)["data"]["ran"], id);
    }
    assert!(port.next(Duration::from_millis(50)).is_none());
    port.close().unwrap();
}

#[test]
fn deadlines_answer_once_and_late_replies_are_discarded() {
    let fake = Fake::holding();
    let mut port = Port::open(
        fake.clone(),
        Limits {
            deadline: |_| Duration::from_millis(200),
        },
    );
    let workers = Lane::Bulk.capacity().0 as u64;
    // A running mutation, running reads, and one read still queued.
    port.send(request(1, NativeAction::SaveCredentials));
    for id in 2..=workers {
        port.send(request(id, BULK));
    }
    fake.wait_entered(workers as usize);
    port.send(request(workers + 1, BULK));
    let mutation = port.answer(1);
    assert_eq!(mutation["success"], false);
    assert_eq!(mutation["uncertain"], true);
    assert_eq!(mutation["operationId"], "operation-1");
    assert!(
        mutation["error"]
            .as_str()
            .unwrap()
            .contains("review the operation outcome")
    );
    let read = port.answer(2);
    assert!(read.get("uncertain").is_none());
    assert!(read["error"].as_str().unwrap().contains("in time"));
    let queued = port.answer(workers + 1);
    assert!(queued["error"].as_str().unwrap().contains("was not sent"));
    for id in 3..=workers {
        port.answer(id);
    }

    fake.release();
    assert!(
        port.next(Duration::from_millis(300)).is_none(),
        "late replies are stale"
    );
    let handled = fake.handled();
    assert!(
        !handled.contains(&(workers + 1)),
        "an expired request is never sent: {handled:?}"
    );
    port.close().unwrap();
}

#[test]
fn cancel_withdraws_queued_requests_and_leaves_running_ones() {
    let fake = Fake::holding();
    let mut port = open(&fake);
    let workers = Lane::Bulk.capacity().0 as u64;
    for id in 1..=workers {
        port.send(request(id, BULK));
    }
    fake.wait_entered(workers as usize);
    let queued = workers + 1;
    port.send(request(queued, BULK));
    let cancel = |id: u64, target: u64| json!({ "id": id, "action": "cancel", "target": target });
    port.send(cancel(50, queued));
    let withdrawn = port.answer(queued);
    assert_eq!(withdrawn["success"], false);
    assert!(
        withdrawn["error"]
            .as_str()
            .unwrap()
            .contains("before it was sent")
    );
    assert_eq!(port.answer(50)["data"], "Cancelled.");
    port.send(cancel(51, 1));
    assert!(
        port.answer(51)["data"]
            .as_str()
            .unwrap()
            .contains("running")
    );
    port.send(cancel(52, 999));
    assert!(
        port.answer(52)["data"]
            .as_str()
            .unwrap()
            .contains("already answered")
    );

    fake.release();
    for id in 1..=workers {
        assert_eq!(port.answer(id)["success"], true);
    }
    assert!(port.next(Duration::from_millis(50)).is_none());
    assert!(!fake.handled().contains(&queued));
    port.close().unwrap();
}

#[test]
fn status_streams_share_the_port_until_cancelled_or_closed() {
    let fake = Arc::new(Fake::default());
    let mut port = open(&fake);
    port.send(request(1, NativeAction::StatusEvents));
    let wait_for_stream = |count: usize| {
        let deadline = Instant::now() + WAIT;
        while fake.streams.lock().unwrap().len() < count {
            assert!(Instant::now() < deadline, "subscription opened");
            thread::sleep(Duration::from_millis(5));
        }
    };
    wait_for_stream(1);
    assert!(fake.push(0, json!({ "locked": true })));
    let record = port.answer(1);
    assert_eq!(record["data"]["locked"], true);
    assert_eq!(record["sessionId"], "a".repeat(64));
    // Requests are answered while the stream stays open.
    port.send(request(2, NativeAction::Status));
    assert_eq!(port.answer(2)["data"]["ran"], 2);
    fake.push(0, json!({ "locked": false }));
    assert_eq!(port.answer(1)["data"]["locked"], false);

    port.send(json!({ "id": 3, "action": "cancel", "target": 1 }));
    assert_eq!(port.answer(3)["data"], "Status updates stopped.");
    assert_eq!(fake.stops.load(Ordering::SeqCst), 1);
    fake.push(0, json!({ "locked": true }));
    assert!(port.next(Duration::from_millis(50)).is_none());

    // At most two per port; the port closing ends the rest.
    port.send(request(4, NativeAction::StatusEvents));
    port.send(request(5, NativeAction::StatusEvents));
    wait_for_stream(3);
    port.send(request(6, NativeAction::StatusEvents));
    let refused = port.answer(6);
    assert!(refused["error"].as_str().unwrap().contains("Too many"));
    port.close().unwrap();
    assert_eq!(fake.stops.load(Ordering::SeqCst), 3);
}

#[test]
fn a_refused_subscription_is_answered_under_its_id() {
    let fake = Arc::new(Fake::default());
    fake.refuse_streams.store(true, Ordering::SeqCst);
    let mut port = open(&fake);
    port.send(request(7, NativeAction::StatusEvents));
    let refused = port.answer(7);
    assert_eq!(refused["success"], false);
    assert_eq!(refused["error"], "too many status subscribers");
    // The slot is free again once the refusal is answered.
    fake.refuse_streams.store(false, Ordering::SeqCst);
    for id in [8, 9] {
        port.send(request(id, NativeAction::StatusEvents));
    }
    port.send(request(10, NativeAction::Status));
    assert_eq!(port.answer(10)["success"], true);
    port.close().unwrap();
}

#[test]
fn invalid_duplicate_and_malformed_requests_never_run() {
    let fake = Fake::holding();
    let mut port = open(&fake);
    port.send_bytes(b"not json");
    let invalid = port.next(WAIT).unwrap();
    assert_eq!(invalid["id"], 0);
    assert!(
        invalid["error"]
            .as_str()
            .unwrap()
            .starts_with("invalid request")
    );

    port.send(json!({ "id": 0, "action": "status" }));
    assert_eq!(port.next(WAIT).unwrap()["id"], 0);
    port.send(json!({ "id": 4, "action": "cancel" }));
    assert_eq!(port.answer(4)["success"], false);

    port.send(request(1, BULK));
    port.send(request(1, BULK));
    let duplicate = port.next(WAIT).unwrap();
    assert_eq!(duplicate["id"], 0);
    assert!(duplicate["error"].as_str().unwrap().contains("duplicate"));
    fake.release();
    assert_eq!(port.answer(1)["success"], true);
    assert!(port.next(Duration::from_millis(50)).is_none());
    assert_eq!(fake.handled(), [1]);
    port.close().unwrap();
}

#[test]
fn closing_the_port_returns_without_waiting_for_running_work() {
    let fake = Fake::holding();
    let port = open(&fake);
    port.send(request(1, BULK));
    let started = Instant::now();
    port.close().unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    fake.release();
}

#[test]
fn a_truncated_frame_ends_the_bridge_with_an_error() {
    let fake = Arc::new(Fake::default());
    let port = open(&fake);
    // A header promising more than arrives before the browser closes.
    let mut short = 64u32.to_ne_bytes().to_vec();
    short.extend_from_slice(b"{}");
    port.send_raw(short);
    let error = port.close().unwrap_err();
    assert!(error.contains("could not read native message"), "{error}");
}
