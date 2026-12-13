//! Client side of persistent authenticated channels. Clones of one
//! [`super::AuthenticatedClient`] share one channel; requests from several
//! threads are multiplexed by request ID. See docs/development.md,
//! "Persistent channels".
use crate::protocol::{
    ProtocolResponse, RequestEnvelope, SECURE_RECORD_HEADER_LEN,
    channel::{
        ChannelFrame, Direction, MAX_CHANNEL_IN_FLIGHT, channel_record_key, decode_channel_frame,
    },
    decrypt_record, encrypt_record,
};
use std::{
    collections::HashMap,
    fmt,
    io::{Read, Write},
    net::{Shutdown, TcpStream},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

/// After a server refuses a channel (at its limit, or too old to know them),
/// requests use one connection each for this long before trying again.
const REFUSED_BACKOFF: Duration = Duration::from_secs(30);

/// Opt-in shared channel. The default sends every request on its own connection.
#[derive(Clone, Default)]
pub struct Persistent(Option<Arc<Mutex<Slot>>>);

impl fmt::Debug for Persistent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Persistent(enabled)"
        } else {
            "Persistent(disabled)"
        })
    }
}

impl Persistent {
    pub fn enabled() -> Self {
        Self(Some(Arc::default()))
    }
    pub(super) fn slot(&self) -> Option<&Mutex<Slot>> {
        self.0.as_deref()
    }
}

#[derive(Default)]
pub(super) struct Slot {
    channel: Option<Arc<Channel>>,
    refused_until: Option<Instant>,
}

/// How a request on a channel ended.
pub(super) enum Exchange {
    Reply(Box<ProtocolResponse>),
    /// The server provably never executed it; sending it again is safe.
    NotSent,
    /// The request may have reached the server.
    Failed(String),
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct State {
    waiting: HashMap<String, Waiter>,
    in_flight: usize,
    /// `Some(Some(n))`: the server closed it and accepted request records
    /// `0..n`. `Some(None)`: the connection ended without saying so.
    closed: Option<Option<u64>>,
    reason: String,
}

struct Waiter {
    sequence: u64,
    reply: Option<ProtocolResponse>,
}

struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn close(&self, accepted: Option<u64>, reason: &str) {
        let mut state = lock(&self.state);
        if state.closed.is_none() {
            state.closed = Some(accepted);
            state.reason = reason.to_owned();
        }
        drop(state);
        self.changed.notify_all();
    }
}

struct Writer {
    stream: TcpStream,
    key: Zeroizing<[u8; 32]>,
    sequence: u64,
}

pub(super) struct Channel {
    port: u16,
    token_path: PathBuf,
    writer: Mutex<Writer>,
    shared: Arc<Shared>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        // Wakes the reader thread, which then ends.
        let _ = lock(&self.writer).stream.shutdown(Shutdown::Both);
    }
}

/// Read one record and return its decrypted plaintext.
fn read_record(
    stream: &mut TcpStream,
    key: &[u8; 32],
    sequence: u64,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut header = [0u8; SECURE_RECORD_HEADER_LEN];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("the server closed the connection: {e}"))?;
    let length = u32::from_be_bytes(header[24..].try_into().expect("four length bytes")) as usize;
    // One tag byte precedes the response and the AEAD adds 16.
    if !(17..=maximum.saturating_add(17)).contains(&length) {
        return Err("server sent an invalid channel record".into());
    }
    let mut ciphertext = vec![0u8; length];
    stream
        .read_exact(&mut ciphertext)
        .map_err(|e| format!("the server closed the connection: {e}"))?;
    let key = channel_record_key(key, Direction::Response, sequence);
    let plaintext = decrypt_record(&key, &header[..24], &ciphertext)
        .map(Zeroizing::new)
        .ok_or_else(|| "server sent an unauthenticated channel record".to_string());
    ciphertext.zeroize();
    plaintext
}

fn read_loop(mut stream: TcpStream, key: Zeroizing<[u8; 32]>, shared: Arc<Shared>, maximum: usize) {
    // Record 0 was the opening acknowledgement.
    let mut sequence = 1u64;
    let ended = loop {
        let frame = read_record(&mut stream, &key, sequence, maximum)
            .and_then(|plaintext| decode_channel_frame(&plaintext));
        sequence += 1;
        match frame {
            Ok(ChannelFrame::Response(response)) => {
                let Some(id) = response.request_id.clone() else {
                    break (None, "server sent a reply without a request".to_owned());
                };
                let mut state = lock(&shared.state);
                // A reply for a request that timed out is no longer awaited.
                if let Some(waiter) = state.waiting.get_mut(&id) {
                    waiter.reply = Some(*response);
                    drop(state);
                    shared.changed.notify_all();
                }
            }
            Ok(ChannelFrame::Closed(closed)) => break (Some(closed.accepted), closed.reason),
            Ok(ChannelFrame::Opened(_)) => {
                break (None, "server sent an unexpected channel record".to_owned());
            }
            Err(error) => break (None, error),
        }
    };
    shared.close(ended.0, &ended.1);
    let _ = stream.shutdown(Shutdown::Both);
}

impl Channel {
    fn alive(&self, client: &super::AuthenticatedClient) -> bool {
        self.port == client.port
            && self.token_path == client.token_path
            && lock(&self.shared.state).closed.is_none()
    }

    /// Authenticate exactly like a one-shot request, then ask for a channel.
    /// `Ok(None)` means the server refused (or predates) channels.
    fn open(
        client: &super::AuthenticatedClient,
        kind: &mut super::RequestFailureKind,
    ) -> Result<Option<Arc<Self>>, String> {
        let (mut stream, keys) = client.open_secure(client.io_timeout, kind)?;
        let envelope = RequestEnvelope::new(crate::types::ServerCommand::OpenChannel);
        let mut data = crate::secret::SecretBuffer::with_capacity(256);
        rmp_serde::encode::write_named(&mut data, &envelope)
            .map_err(|e| format!("could not encode command: {e}"))?;
        let request = encrypt_record(&keys.request, &data)
            .ok_or_else(|| "could not encrypt command".to_string())?;
        drop(data);
        if stream
            .write_all(&request)
            .and_then(|_| stream.flush())
            .is_err()
        {
            return Ok(None);
        }
        // An older server cannot decode the request and closes the connection.
        let opened = read_record(&mut stream, &keys.response, 0, 64 * 1024)
            .and_then(|plaintext| decode_channel_frame(&plaintext));
        if !matches!(opened, Ok(ChannelFrame::Opened(_))) {
            return Ok(None);
        }
        stream
            .set_read_timeout(None)
            .map_err(|e| format!("could not configure server connection: {e}"))?;
        let reader = stream
            .try_clone()
            .map_err(|e| format!("could not share the server connection: {e}"))?;
        let shared = Arc::new(Shared {
            state: Mutex::default(),
            changed: Condvar::new(),
        });
        let response_key = Zeroizing::new(keys.response);
        let maximum = client.max_response;
        let thread_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("pm-channel".into())
            .spawn(move || read_loop(reader, response_key, thread_shared, maximum))
            .map_err(|e| format!("could not start the channel reader: {e}"))?;
        Ok(Some(Arc::new(Self {
            port: client.port,
            token_path: client.token_path.clone(),
            writer: Mutex::new(Writer {
                stream,
                key: Zeroizing::new(keys.request),
                sequence: 0,
            }),
            shared,
        })))
    }

    /// Send one request and wait up to `wait` for its reply. `None` means the
    /// channel is already at its in-flight limit; nothing was sent.
    pub(super) fn exchange(&self, envelope: &RequestEnvelope, wait: Duration) -> Option<Exchange> {
        let mut data = crate::secret::SecretBuffer::with_capacity(256);
        if let Err(e) = rmp_serde::encode::write_named(&mut data, envelope) {
            return Some(Exchange::Failed(format!("could not encode command: {e}")));
        }
        let id = envelope.request_id.clone();
        {
            let mut state = lock(&self.shared.state);
            if state.closed.is_some() {
                return Some(Exchange::NotSent);
            }
            if state.in_flight >= MAX_CHANNEL_IN_FLIGHT || state.waiting.contains_key(&id) {
                return None;
            }
            state.in_flight += 1;
        }
        let written = {
            let mut writer = lock(&self.writer);
            let sequence = writer.sequence;
            let key = channel_record_key(&writer.key, Direction::Request, sequence);
            let Some(mut record) = encrypt_record(&key, &data) else {
                return Some(
                    self.finish(&id, Exchange::Failed("could not encrypt command".into())),
                );
            };
            drop(data);
            {
                let mut state = lock(&self.shared.state);
                if state.closed.is_some() {
                    state.in_flight -= 1;
                    return Some(Exchange::NotSent);
                }
                state.waiting.insert(
                    id.clone(),
                    Waiter {
                        sequence,
                        reply: None,
                    },
                );
            }
            writer.sequence += 1;
            let written = writer
                .stream
                .write_all(&record)
                .and_then(|_| writer.stream.flush());
            record.zeroize();
            if written.is_err() {
                let _ = writer.stream.shutdown(Shutdown::Both);
            }
            written
        };
        if let Err(error) = written {
            self.shared
                .close(None, &format!("could not send the request: {error}"));
        }
        let deadline = Instant::now() + wait;
        let mut state = lock(&self.shared.state);
        loop {
            let waiter = state.waiting.get_mut(&id).expect("registered waiter");
            let (reply, sequence) = (waiter.reply.take(), waiter.sequence);
            if let Some(reply) = reply {
                state.waiting.remove(&id);
                state.in_flight -= 1;
                return Some(Exchange::Reply(Box::new(reply)));
            }
            if let Some(accepted) = state.closed {
                let reason = state.reason.clone();
                state.waiting.remove(&id);
                state.in_flight -= 1;
                return Some(match accepted {
                    Some(accepted) if sequence >= accepted => Exchange::NotSent,
                    _ => Exchange::Failed(format!(
                        "The connection to the password manager server ended before it replied: {reason}"
                    )),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                state.waiting.remove(&id);
                state.in_flight -= 1;
                return Some(Exchange::Failed("server response timed out".into()));
            }
            state = self
                .shared
                .changed
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn finish(&self, id: &str, outcome: Exchange) -> Exchange {
        let mut state = lock(&self.shared.state);
        state.waiting.remove(id);
        state.in_flight -= 1;
        outcome
    }
}

impl Slot {
    /// The open channel, opening one if needed. `Ok(None)`: use one-shot.
    pub(super) fn channel(
        &mut self,
        client: &super::AuthenticatedClient,
        kind: &mut super::RequestFailureKind,
    ) -> Result<Option<Arc<Channel>>, String> {
        if let Some(channel) = self.channel.as_ref().filter(|c| c.alive(client)) {
            return Ok(Some(Arc::clone(channel)));
        }
        self.channel = None;
        if self
            .refused_until
            .is_some_and(|until| Instant::now() < until)
        {
            return Ok(None);
        }
        let opened = Channel::open(client, kind)?;
        if opened.is_none() {
            self.refused_until = Some(Instant::now() + REFUSED_BACKOFF);
        }
        self.channel.clone_from(&opened);
        Ok(opened)
    }
}
