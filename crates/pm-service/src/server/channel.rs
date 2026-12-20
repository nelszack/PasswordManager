//! Persistent channels: many requests over one connection, bound to the
//! unlock session current when the channel opened. See docs/development.md,
//! "Persistent channels".
use super::*;
use crate::protocol::channel::{
    ChannelClosed, ChannelFrame, ChannelOpened, MAX_CHANNEL_IN_FLIGHT, encode_channel_frame,
};
use tokio::io::{ReadHalf, WriteHalf};

/// A closing channel waits this long for the client to close its side, so the
/// final record is not lost to a reset caused by unread request bytes.
const LINGER: Duration = Duration::from_secs(2);

/// The server's side of the channel.
struct Records<S> {
    half: WriteHalf<S>,
    memory: Arc<admission::Memory>,
}

impl<S: Connection> Records<S> {
    /// Write one frame once reply memory for it is admitted. Only `control`
    /// frames (channel records and replies to control requests) may use the
    /// reserve, so stalled bulk replies cannot use it up.
    async fn send(&mut self, frame: &ChannelFrame, control: bool) -> std::io::Result<()> {
        // The frame header and its tag byte precede the encoded frame.
        let size = match frame {
            ChannelFrame::Response(response) => admission::encoded_len(&**response)?,
            ChannelFrame::Opened(opened) => admission::encoded_len(opened)?,
            ChannelFrame::Closed(closed) => admission::encoded_len(closed)?,
        } + crate::protocol::FRAME_HEADER_LEN
            + 1;
        let _memory = self
            .memory
            .replies
            .admit(size, control)
            .await
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::OutOfMemory,
                    "no reply memory became free in time",
                )
            })?;
        let record = encode_channel_frame(frame).map_err(std::io::Error::other)?;
        admission::write_frame(&mut self.half, &record).await
    }

    async fn close(&mut self, accepted: u64, reason: &str) {
        let _ = self
            .send(
                &ChannelFrame::Closed(ChannelClosed {
                    accepted,
                    reason: reason.to_owned(),
                }),
                true,
            )
            .await;
        let _ = self.half.shutdown().await;
    }
}

type Incoming = Result<(RequestEnvelope, Admission), &'static str>;

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reads request records in order until the client closes, a record is
/// invalid, or `stop` fires; then discards anything else the client sends
/// until it closes, so the server's final record reaches it.
async fn read_requests<S: Connection>(
    mut reader: ReadHalf<S>,
    memory: Arc<admission::Memory>,
    records: mpsc::Sender<Incoming>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) {
    loop {
        let mut first = [0u8; 1];
        let started = tokio::select! {
            read = reader.read(&mut first) => read,
            _ = &mut stop => break,
        };
        let incoming = match started {
            Ok(0) => Err("client closed the channel"),
            Err(_) => Err("channel connection failed"),
            Ok(_) => {
                match tokio::time::timeout(
                    CLIENT_IO_TIMEOUT,
                    read_rest(&mut reader, &memory.requests, first[0]),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err("channel record timed out"),
                }
            }
        };
        let failed = incoming.is_err();
        tokio::select! {
            sent = records.send(incoming) => if sent.is_err() { break },
            _ = &mut stop => break,
        }
        if failed {
            let _ = stop.await;
            break;
        }
    }
    let mut sink = [0u8; 4096];
    while matches!(reader.read(&mut sink).await, Ok(read) if read > 0) {}
}

/// The rest of a request frame whose first header byte has arrived.
async fn read_rest<S: Connection>(
    reader: &mut ReadHalf<S>,
    budget: &admission::Budget,
    first: u8,
) -> Incoming {
    let first = [first];
    let mut prefixed = (&first[..]).chain(reader);
    read_request(&mut prefixed, budget).await
}

fn refusal(request_id: &str, message: &str, session_id: Option<String>) -> RpcResponse {
    let mut response = RpcResponse::message(ResponseCode::Failure, message);
    response.request_id = Some(request_id.to_owned());
    response.session_id = session_id;
    response
}

pub(super) async fn serve(
    stream: impl Connection,
    mut state: ConnectionState,
    worker: VaultWorker,
) {
    // An open channel must not keep the data directory owned after the server
    // stops; each request holds it while it runs, as a one-shot request does.
    let directory = state.instance_lock.take().map(|lock| Arc::downgrade(&lock));
    let (reader, writer) = tokio::io::split(stream);
    let mut out = Records {
        half: writer,
        memory: Arc::clone(&state.memory),
    };
    let (stop, stop_reading) = tokio::sync::oneshot::channel();
    let (records_tx, mut records) = mpsc::channel::<Incoming>(1);
    let reading = tokio::spawn(read_requests(
        reader,
        Arc::clone(&state.memory),
        records_tx,
        stop_reading,
    ));
    // If this task is dropped (the runtime stops), the reader goes with it.
    let _reader = AbortOnDrop(reading.abort_handle());
    let finish = |stop: tokio::sync::oneshot::Sender<()>, reading: tokio::task::JoinHandle<()>| async move {
        let _ = stop.send(());
        let abort = reading.abort_handle();
        if tokio::time::timeout(LINGER, reading).await.is_err() {
            abort.abort();
        }
    };
    let Ok(permit) = Arc::clone(&state.channels).try_acquire_owned() else {
        out.close(0, "Too many open channels").await;
        finish(stop, reading).await;
        return;
    };
    let mut sessions = worker.changes().0;
    // Bound to the session as published now; any later change ends the channel.
    let bound = sessions.borrow_and_update().clone();
    let mut shutdown = state.shutdown.subscribe();
    if *shutdown.borrow_and_update()
        || out
            .send(
                &ChannelFrame::Opened(ChannelOpened {
                    max_in_flight: MAX_CHANNEL_IN_FLIGHT as u16,
                    idle_timeout_seconds: u32::try_from(state.channel_idle.as_secs())
                        .unwrap_or(u32::MAX),
                }),
                true,
            )
            .await
            .is_err()
    {
        finish(stop, reading).await;
        return;
    }
    // Each reply travels with its request's memory, returned once it is
    // written, and whether it answers control work.
    let (done_tx, mut done) =
        mpsc::channel::<(Option<RpcResponse>, Option<Admission>, bool)>(MAX_CHANNEL_IN_FLIGHT);
    let idle = state.channel_idle;
    let mut idle_deadline = tokio::time::Instant::now() + idle;
    let mut accepted = 0u64;
    let mut in_flight = 0usize;
    let reason: &str = loop {
        // Replies are written only while the bound session is still current.
        let reply = tokio::select! {
            biased;
            changed = sessions.changed() => {
                if changed.is_err() || *sessions.borrow_and_update() != bound {
                    break "The vault was locked or its unlock session changed";
                }
                continue;
            }
            stopped = shutdown.changed() => {
                let _ = stopped;
                break "Server is stopping";
            }
            Some((reply, memory, control)) = done.recv() => {
                in_flight -= 1;
                if in_flight == 0 {
                    idle_deadline = tokio::time::Instant::now() + idle;
                }
                match reply {
                    Some(reply) => (reply, memory, control),
                    None => continue,
                }
            }
            incoming = records.recv() => {
                let (request, memory) = match incoming {
                    Some(Ok(incoming)) => incoming,
                    Some(Err(reason)) => break reason,
                    None => break "channel ended",
                };
                let lock = directory.as_ref().map(std::sync::Weak::upgrade);
                if matches!(lock, Some(None)) || state.stopping.load(Ordering::Acquire) {
                    // Not accepted: the client may send it again elsewhere.
                    break "Server is stopping";
                }
                accepted += 1;
                idle_deadline = tokio::time::Instant::now() + idle;
                let control = is_control(&request.command);
                if request.command.needs_own_connection() {
                    (refusal(
                        &request.request_id,
                        "This request needs its own connection",
                        bound.clone(),
                    ), None, control)
                } else if in_flight >= MAX_CHANNEL_IN_FLIGHT {
                    (refusal(
                        &request.request_id,
                        "Server is busy; try again after an active request finishes",
                        bound.clone(),
                    ), None, control)
                } else {
                    in_flight += 1;
                    let mut request_state = state.clone();
                    request_state.instance_lock = lock.flatten();
                    let worker = worker.clone();
                    let done = done_tx.clone();
                    // Runs to completion even if the channel closes first, so the
                    // vault owner's receipts and session checks stay authoritative.
                    let bound = bound.clone();
                    tokio::spawn(async move {
                        // Admission settles off the channel's loop, so a wait
                        // for memory delays only this request.
                        match settle_admission(&request_state, &request, memory).await {
                            Ok(memory) => {
                                let (reply, _) = run_request(request, request_state, worker).await;
                                let _ = done.send((reply, Some(memory), control)).await;
                            }
                            Err(mut busy) => {
                                busy.session_id = bound;
                                let _ = done.send((Some(*busy), None, control)).await;
                            }
                        }
                    });
                    continue;
                }
            }
            () = tokio::time::sleep_until(idle_deadline), if in_flight == 0 => {
                break "The channel was idle";
            }
        };
        if *sessions.borrow() != bound {
            break "The vault was locked or its unlock session changed";
        }
        let (reply, memory, control) = reply;
        let sent = out
            .send(&ChannelFrame::Response(Box::new(reply)), control)
            .await;
        drop(memory);
        if sent.is_err() {
            break "channel connection failed";
        }
    };
    // The slot frees at once; lingering for the client's close does not hold it.
    drop(permit);
    out.close(accepted, reason).await;
    finish(stop, reading).await;
}
