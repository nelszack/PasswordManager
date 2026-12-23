//! Client side of persistent channels. Clones of one
//! [`super::AuthenticatedClient`] share one channel; requests from several
//! threads are multiplexed by request ID. See docs/development.md,
//! "Persistent channels".
use crate::{
    endpoint::LocalStream,
    protocol::{
        ProtocolResponse, RequestEnvelope,
        channel::{ChannelFrame, MAX_CHANNEL_IN_FLIGHT, decode_channel_frame},
        request_frame,
    },
};
use std::{
    collections::HashMap,
    fmt,
    io::Write,
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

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
    /// `None` once the connection ended: the reader releases it then.
    stream: Option<LocalStream>,
    /// Request frames written so far; the next one's position.
    sequence: u64,
}

pub(super) struct Channel {
    endpoint: PathBuf,
    writer: Arc<Mutex<Writer>>,
    shared: Arc<Shared>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        // Wakes the reader thread, which then ends.
        if let Some(stream) = lock(&self.writer).stream.take() {
            stream.shutdown();
        }
    }
}

/// Read one server frame. One tag byte precedes a response.
fn read_frame(stream: &mut LocalStream, maximum: usize) -> Result<ChannelFrame, String> {
    let body = super::transport::read_frame(stream, maximum.saturating_add(1))
        .map_err(|e| format!("the server closed the connection: {e}"))?;
    decode_channel_frame(&body)
}

/// How writing one request frame ended.
#[derive(Debug)]
enum Sending {
    Sent,
    /// Nothing of the frame reached the connection.
    NotSent(std::io::Error),
    /// The write failed after some of the frame (perhaps all of it) went out.
    Uncertain(std::io::Error),
}

/// Write `frame`: it is provably unsent only when no byte of it was written
/// and the failed write never started ([`crate::endpoint::possibly_delivered`]).
/// A write the OS accepted can deliver bytes it does not report (on Windows a
/// cancelled pipe write may report none after the reader took a prefix), so
/// any other failure leaves the outcome unknown.
fn send_frame(stream: &mut impl Write, frame: &[u8]) -> Sending {
    let mut written = 0;
    while written < frame.len() {
        match stream.write(&frame[written..]) {
            Ok(0) => {
                let error = std::io::ErrorKind::WriteZero.into();
                return if written == 0 {
                    Sending::NotSent(error)
                } else {
                    Sending::Uncertain(error)
                };
            }
            Ok(count) => written += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if written == 0 && !crate::endpoint::possibly_delivered(&error) => {
                return Sending::NotSent(error);
            }
            Err(error) => return Sending::Uncertain(error),
        }
    }
    match stream.flush() {
        Ok(()) => Sending::Sent,
        Err(error) => Sending::Uncertain(error),
    }
}

fn read_loop(
    mut stream: LocalStream,
    shared: Arc<Shared>,
    writer: std::sync::Weak<Mutex<Writer>>,
    maximum: usize,
) {
    let ended = loop {
        match read_frame(&mut stream, maximum) {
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
    stream.shutdown();
    drop(stream);
    // Release the connection now rather than when the channel is next used:
    // on Windows a pipe name stays taken while any client holds an end of it,
    // so a restarted service could not create its pipe again.
    if let Some(writer) = writer.upgrade()
        && let Some(stream) = lock(&writer).stream.take()
    {
        stream.shutdown();
    }
}

impl Channel {
    fn alive(&self, client: &super::AuthenticatedClient) -> bool {
        self.endpoint == client.endpoint && lock(&self.shared.state).closed.is_none()
    }

    /// Connect exactly like a one-shot request, then ask for a channel.
    /// `Ok(None)` means the server refused (or predates) channels.
    fn open(
        client: &super::AuthenticatedClient,
        kind: &mut super::RequestFailureKind,
    ) -> Result<Option<Arc<Self>>, String> {
        let mut stream = client.open(client.io_timeout, kind)?;
        let envelope = RequestEnvelope::new(crate::types::ServerCommand::OpenChannel);
        let request = request_frame(&envelope)?;
        if stream
            .write_all(&request)
            .and_then(|_| stream.flush())
            .is_err()
        {
            return Ok(None);
        }
        // A server that refuses channels closes the connection.
        if !matches!(
            read_frame(&mut stream, 64 * 1024),
            Ok(ChannelFrame::Opened(_))
        ) {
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
        let maximum = client.max_response;
        let thread_shared = Arc::clone(&shared);
        let writer = Arc::new(Mutex::new(Writer {
            stream: Some(stream),
            sequence: 0,
        }));
        let thread_writer = Arc::downgrade(&writer);
        std::thread::Builder::new()
            .name("pm-channel".into())
            .spawn(move || read_loop(reader, thread_shared, thread_writer, maximum))
            .map_err(|e| format!("could not start the channel reader: {e}"))?;
        Ok(Some(Arc::new(Self {
            endpoint: client.endpoint.clone(),
            writer,
            shared,
        })))
    }

    /// Send one request and wait up to `wait` for its reply. `None` means the
    /// channel is already at its in-flight limit; nothing was sent.
    pub(super) fn exchange(&self, envelope: &RequestEnvelope, wait: Duration) -> Option<Exchange> {
        let frame = match request_frame(envelope) {
            Ok(frame) => frame,
            Err(error) => return Some(Exchange::Failed(error)),
        };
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
            let sending = match writer.stream.as_mut() {
                Some(stream) => send_frame(stream, &frame),
                None => Sending::NotSent(std::io::ErrorKind::NotConnected.into()),
            };
            drop(frame);
            if !matches!(sending, Sending::Sent)
                && let Some(stream) = writer.stream.take()
            {
                stream.shutdown();
            }
            sending
        };
        let outcome = match written {
            Sending::Sent => None,
            // Not one byte of it left: the server cannot have run it. This
            // is how a server that has just gone away usually shows itself
            // (a local socket refuses the write before the reader sees the
            // end), so the request is sent again on a new connection.
            Sending::NotSent(error) => Some((error, Exchange::NotSent)),
            // Part of it, or all of it, may have arrived: whether the server
            // ran it is unknown, so it must not be sent again.
            Sending::Uncertain(error) => Some((
                error,
                Exchange::Failed(
                    "The connection to the password manager server failed while sending the request"
                        .into(),
                ),
            )),
        };
        if let Some((error, exchange)) = outcome {
            self.shared
                .close(None, &format!("could not send the request: {error}"));
            let mut state = lock(&self.shared.state);
            state.waiting.remove(&id);
            state.in_flight -= 1;
            return Some(exchange);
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

#[cfg(test)]
mod sending_tests {
    use super::{Sending, send_frame};
    use std::io::{self, Write};

    /// A connection that accepts `limit` bytes in pieces of at most `chunk`,
    /// then fails the way a timed-out or broken write does: with `accepted`,
    /// after the OS took the write (as a cancelled Windows pipe write does,
    /// tested against real pipes in `pm_platform::endpoint`).
    struct Endpoint {
        received: Vec<u8>,
        chunk: usize,
        limit: usize,
        accepted: Option<io::Error>,
    }

    impl Write for Endpoint {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            let room = self.limit - self.received.len();
            if room == 0 {
                return Err(self
                    .accepted
                    .take()
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "timed out")));
            }
            let count = buffer.len().min(self.chunk).min(room);
            self.received.extend_from_slice(&buffer[..count]);
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn endpoint(chunk: usize, limit: usize) -> Endpoint {
        Endpoint {
            received: Vec::new(),
            chunk,
            limit,
            accepted: None,
        }
    }

    #[test]
    fn only_a_frame_with_no_byte_written_is_sent_again() {
        let frame = vec![7u8; 100];

        let mut whole = endpoint(30, 1000);
        assert!(matches!(send_frame(&mut whole, &frame), Sending::Sent));
        assert_eq!(whole.received, frame);

        // Nothing went out: provably unsent, safe to send again.
        let mut refused = endpoint(30, 0);
        assert!(matches!(
            send_frame(&mut refused, &frame),
            Sending::NotSent(_)
        ));

        // The first write failed after the OS accepted it: the peer may have
        // read part of it although no byte is reported.
        let mut accepted = endpoint(30, 0);
        accepted.accepted = Some(crate::endpoint::possibly_delivered_error(io::Error::new(
            io::ErrorKind::TimedOut,
            "pipe operation timed out",
        )));
        assert!(matches!(
            send_frame(&mut accepted, &frame),
            Sending::Uncertain(_)
        ));

        // Part of the frame went out before a write timed out: the server
        // may hold it all (the last piece may have completed after its
        // cancel), so it is never resent.
        let mut partial = endpoint(30, 45);
        assert!(matches!(
            send_frame(&mut partial, &frame),
            Sending::Uncertain(_)
        ));
        assert_eq!(partial.received.len(), 45);

        // A write that completed after its cancel reports its bytes: sent.
        let mut completed = endpoint(100, 100);
        assert!(matches!(send_frame(&mut completed, &frame), Sending::Sent));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::transport::tests::{accept, fake_endpoint, read_request};
    use super::super::*;
    use super::lock;
    use crate::protocol::{
        RequestEnvelope, ResponseCode, RpcResponse,
        channel::{ChannelClosed, ChannelFrame, ChannelOpened, encode_channel_frame},
        response_frame,
    };
    use crate::types::*;
    use std::time::{Duration, Instant};
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
        thread,
    };

    /// The server half of a persistent channel, driven by a test script.
    struct FakeChannel(UnixStream);

    impl FakeChannel {
        /// Accept and read the client's first request (`OpenChannel`).
        fn accept(listener: &UnixListener) -> (Self, RequestEnvelope) {
            let mut stream = accept(listener);
            let first = read_request(&mut stream).unwrap();
            (Self(stream), first)
        }
        fn send(&mut self, frame: &ChannelFrame) {
            self.0
                .write_all(&encode_channel_frame(frame).unwrap())
                .unwrap();
        }
        fn open(&mut self) {
            self.send(&ChannelFrame::Opened(ChannelOpened {
                max_in_flight: 8,
                idle_timeout_seconds: 60,
            }));
        }
        fn request(&mut self) -> RequestEnvelope {
            read_request(&mut self.0).unwrap()
        }
        fn close(&mut self, accepted: u64) {
            self.send(&ChannelFrame::Closed(ChannelClosed {
                accepted,
                reason: "The vault was locked".into(),
            }));
            let _ = self.0.shutdown(std::net::Shutdown::Write);
            let _ = self.0.read_to_end(&mut Vec::new());
        }
    }

    fn persistent_client() -> (AuthenticatedClient, UnixListener, tempfile::TempDir) {
        let (root, endpoint, listener) = fake_endpoint();
        (
            AuthenticatedClient::at(endpoint).persistent(),
            listener,
            root,
        )
    }

    #[test]
    fn requests_the_server_never_accepted_are_sent_again_on_a_new_channel() {
        let (client, listener, _root) = persistent_client();
        let server = thread::spawn(move || {
            let (mut first, open) = FakeChannel::accept(&listener);
            assert!(matches!(open.command, ServerCommand::OpenChannel));
            first.open();
            let refused = first.request();
            first.close(0);
            let (mut second, _) = FakeChannel::accept(&listener);
            second.open();
            let resent = second.request();
            assert_eq!(resent.request_id, refused.request_id);
            assert_eq!(resent.operation_id, refused.operation_id);
            let mut response = RpcResponse::message(ResponseCode::Success, "done");
            response.request_id = Some(resent.request_id);
            second.send(&ChannelFrame::Response(Box::new(response)));
            second
        });
        let envelope = RequestEnvelope::new(ServerCommand::Lock(false));
        // Session commands never use the channel; use a mutation that does.
        assert!(envelope.command.needs_own_connection());
        let envelope = RequestEnvelope::new(ServerCommand::Trash);
        assert_eq!(
            client.request_envelope_tracked(envelope).ok().unwrap().code,
            0
        );
        drop(server.join().unwrap());
    }

    #[test]
    fn a_server_that_went_away_is_let_go_and_the_next_request_uses_a_new_channel() {
        let (client, listener, _root) = persistent_client();
        let reply = |channel: &mut FakeChannel, request: RequestEnvelope| {
            let mut response = RpcResponse::message(ResponseCode::Success, "done");
            response.request_id = Some(request.request_id);
            channel.send(&ChannelFrame::Response(Box::new(response)));
        };
        let (gone, gone_signal) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let (mut first, _) = FakeChannel::accept(&listener);
            first.open();
            let request = first.request();
            reply(&mut first, request);
            // The server process ends without a word.
            drop(first);
            gone.send(()).unwrap();
            let (mut second, _) = FakeChannel::accept(&listener);
            second.open();
            let request = second.request();
            reply(&mut second, request);
            second
        });
        let ask = || {
            client
                .request_response_tracked(ServerCommand::Trash)
                .ok()
                .unwrap()
                .code
        };
        assert_eq!(ask(), 0);
        gone_signal.recv().unwrap();
        // The reader sees the end and releases the connection by itself.
        let slot = client.persistent.slot().unwrap();
        let channel = lock(slot).channel.clone().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while lock(&channel.writer).stream.is_some() {
            assert!(
                Instant::now() < deadline,
                "the dead connection was released"
            );
            thread::sleep(Duration::from_millis(5));
        }
        drop(channel);
        assert_eq!(ask(), 0, "the next request goes to a new channel");
        drop(server.join().unwrap());
    }

    #[test]
    fn accepted_requests_without_a_reply_are_uncertain_and_never_resent() {
        let (client, listener, _root) = persistent_client();
        let server = thread::spawn(move || {
            let (mut channel, _) = FakeChannel::accept(&listener);
            channel.open();
            channel.request();
            channel.close(1);
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err(), "the mutation was not resent");
        });
        let envelope = RequestEnvelope::new(ServerCommand::Duo(DuoCommand::Remove {
            target: Target::Id(9),
        }));
        let operation = envelope.operation_id.clone();
        let failure = client.request_envelope_tracked(envelope).err().unwrap();
        assert!(failure.sent);
        assert_eq!(
            failure.uncertain_operation(operation.as_deref()),
            operation.as_deref()
        );
        server.join().unwrap();
    }

    #[test]
    fn replies_for_requests_nobody_awaits_are_dropped_not_misdelivered() {
        let (client, listener, _root) = persistent_client();
        let server = thread::spawn(move || {
            let (mut channel, _) = FakeChannel::accept(&listener);
            channel.open();
            let request = channel.request();
            // A stale reply (an earlier request that timed out) arrives first.
            let mut stale = RpcResponse::message(ResponseCode::Success, "stale");
            stale.request_id = Some("0123456789abcdef".into());
            channel.send(&ChannelFrame::Response(Box::new(stale)));
            let mut fresh = RpcResponse::message(ResponseCode::Success, "fresh");
            fresh.request_id = Some(request.request_id);
            channel.send(&ChannelFrame::Response(Box::new(fresh)));
            channel
        });
        let response = client
            .request_response_tracked(ServerCommand::Trash)
            .ok()
            .unwrap();
        assert!(matches!(
            response.payload,
            crate::protocol::ResponsePayload::Message(ref text) if text == "fresh"
        ));
        drop(server.join().unwrap());
    }

    #[test]
    fn servers_that_refuse_channels_get_one_shot_requests() {
        let (client, listener, _root) = persistent_client();
        let server = thread::spawn(move || {
            // Refuses OpenChannel: closes the connection.
            let (old, _) = FakeChannel::accept(&listener);
            drop(old);
            let (mut one_shot, request) = FakeChannel::accept(&listener);
            let mut response = RpcResponse::message(ResponseCode::Success, "ok");
            response.request_id = Some(request.request_id);
            one_shot
                .0
                .write_all(&response_frame(&response).unwrap())
                .unwrap();
        });
        assert_eq!(
            client.request_response(ServerCommand::Status).unwrap().code,
            0
        );
        server.join().unwrap();
    }
}
