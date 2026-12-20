//! A bridge running on in-memory pipes, for tests: frames go in as JSON and
//! answers come out in the order the bridge wrote them.
use crate::{
    frame::read_message,
    mux::{self, Backend, Limits},
};
use serde_json::Value;
use std::{
    collections::VecDeque,
    io::{self, Cursor, Read, Write},
    sync::{Arc, Condvar, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

struct Input {
    frames: mpsc::Receiver<Vec<u8>>,
    current: Cursor<Vec<u8>>,
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let read = self.current.read(buf)?;
            if read > 0 || buf.is_empty() {
                return Ok(read);
            }
            match self.frames.recv() {
                Ok(bytes) => self.current = Cursor::new(bytes),
                Err(_) => return Ok(0),
            }
        }
    }
}

#[derive(Clone, Default)]
struct Output(Arc<(Mutex<Vec<u8>>, Condvar)>, Gate);

/// While closed, writes block: a browser that stopped reading.
#[derive(Clone, Default)]
struct Gate(Arc<(Mutex<bool>, Condvar)>);

impl Gate {
    fn set(&self, held: bool) {
        *self.0.0.lock().unwrap() = held;
        self.0.1.notify_all();
    }
    fn pass(&self) {
        let mut held = self.0.0.lock().unwrap();
        while *held {
            held = self.0.1.wait(held).unwrap();
        }
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.1.pass();
        self.0.0.lock().unwrap().extend_from_slice(buf);
        self.0.1.notify_all();
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct Port {
    input: Option<mpsc::Sender<Vec<u8>>>,
    output: Output,
    consumed: usize,
    unclaimed: VecDeque<Value>,
    bridge: Option<JoinHandle<Result<(), String>>>,
}

pub(crate) const WAIT: Duration = Duration::from_secs(10);

impl Port {
    pub(crate) fn open(backend: Arc<dyn Backend>, limits: Limits) -> Self {
        let (input, frames) = mpsc::channel();
        let output = Output::default();
        let writer = output.clone();
        let bridge = thread::spawn(move || {
            mux::serve(
                backend,
                Input {
                    frames,
                    current: Cursor::default(),
                },
                writer,
                limits,
            )
        });
        Self {
            input: Some(input),
            output,
            consumed: 0,
            unclaimed: VecDeque::new(),
            bridge: Some(bridge),
        }
    }

    pub(crate) fn send_bytes(&self, payload: &[u8]) {
        let mut framed = (payload.len() as u32).to_ne_bytes().to_vec();
        framed.extend_from_slice(payload);
        self.send_raw(framed);
    }

    pub(crate) fn send_raw(&self, bytes: Vec<u8>) {
        self.input.as_ref().unwrap().send(bytes).unwrap();
    }

    pub(crate) fn send(&self, request: Value) {
        self.send_bytes(&serde_json::to_vec(&request).unwrap());
    }

    /// The next frame the bridge writes that nothing claimed yet.
    pub(crate) fn next(&mut self, wait: Duration) -> Option<Value> {
        if let Some(value) = self.unclaimed.pop_front() {
            return Some(value);
        }
        self.read_frame(wait)
    }

    fn read_frame(&mut self, wait: Duration) -> Option<Value> {
        let deadline = Instant::now() + wait;
        let (bytes, written) = &*self.output.0;
        let mut bytes = bytes.lock().unwrap();
        loop {
            let available = &bytes[self.consumed..];
            if available.len() >= 4 {
                let length = u32::from_ne_bytes(available[..4].try_into().unwrap()) as usize;
                if available.len() >= 4 + length {
                    let payload = read_message(&mut Cursor::new(&available[..4 + length]))
                        .unwrap()
                        .unwrap();
                    self.consumed += 4 + length;
                    return Some(serde_json::from_slice(&payload).unwrap());
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            bytes = written.wait_timeout(bytes, deadline - now).unwrap().0;
        }
    }

    /// The first answer for `id`; other frames stay for [`Port::next`].
    pub(crate) fn answer(&mut self, id: u64) -> Value {
        if let Some(index) = self.unclaimed.iter().position(|v| v["id"] == id) {
            return self.unclaimed.remove(index).unwrap();
        }
        loop {
            let value = self
                .read_frame(WAIT)
                .unwrap_or_else(|| panic!("no answer for request {id}"));
            if value["id"] == id {
                return value;
            }
            self.unclaimed.push_back(value);
        }
    }

    /// Stop reading answers: the bridge's next write blocks until
    /// [`Port::resume_reading`].
    pub(crate) fn stop_reading(&self) {
        self.output.1.set(true);
    }

    pub(crate) fn resume_reading(&self) {
        self.output.1.set(false);
    }

    /// Everything written so far, as text.
    pub(crate) fn written(&self) -> String {
        String::from_utf8_lossy(&self.output.0.0.lock().unwrap()).into_owned()
    }

    /// End the browser's side and wait for the bridge to exit.
    pub(crate) fn close(mut self) -> Result<(), String> {
        self.input.take();
        self.bridge.take().unwrap().join().unwrap()
    }
}
