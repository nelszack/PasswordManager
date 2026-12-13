//! Persistent authenticated channels: many requests over one connection,
//! bound to the unlock session current when the channel opened. See
//! docs/development.md, "Persistent channels", for the security argument.
use super::*;
use crate::protocol::channel::{
    ChannelClosed, ChannelFrame, ChannelOpened, Direction, MAX_CHANNEL_IN_FLIGHT,
    channel_record_key, encode_channel_frame,
};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// A closing channel waits this long for the client to close its side, so the
/// final record is not lost to a reset caused by unread request bytes.
const LINGER: Duration = Duration::from_secs(2);
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Server records: each one is encrypted under the key for its position.
struct Records {
    half: OwnedWriteHalf,
    key: Zeroizing<[u8; 32]>,
    sequence: u64,
}

impl Records {
    async fn send(&mut self, frame: &ChannelFrame) -> std::io::Result<()> {
        let plaintext = encode_channel_frame(frame).map_err(std::io::Error::other)?;
        let key = channel_record_key(&self.key, Direction::Response, self.sequence);
        let record = Zeroizing::new(
            encrypt_record(&key, &plaintext)
                .ok_or_else(|| std::io::Error::other("could not encrypt channel record"))?,
        );
        drop(plaintext);
        self.sequence += 1;
        tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, async {
            self.half.write_all(&record).await?;
            self.half.flush().await
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "channel write timed out"))?
    }

    async fn close(&mut self, accepted: u64, reason: &str) {
        let _ = self
            .send(&ChannelFrame::Closed(ChannelClosed {
                accepted,
                reason: reason.to_owned(),
            }))
            .await;
        let _ = self.half.shutdown().await;
    }
}

type Incoming = Result<RequestEnvelope, &'static str>;

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reads request records in order until the client closes, a record fails
/// authentication, or `stop` fires; then discards anything else the client
/// sends until it closes, so the server's final record reaches it.
async fn read_requests(
    mut reader: OwnedReadHalf,
    key: Zeroizing<[u8; 32]>,
    records: mpsc::Sender<Incoming>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) {
    let mut sequence = 0u64;
    loop {
        let mut header = [0u8; SECURE_RECORD_HEADER_LEN];
        let first = tokio::select! {
            read = reader.read(&mut header[..1]) => read,
            _ = &mut stop => break,
        };
        let incoming = match first {
            Ok(0) => Err("client closed the channel"),
            Err(_) => Err("channel connection failed"),
            Ok(_) => match tokio::time::timeout(
                CLIENT_IO_TIMEOUT,
                read_record(&mut reader, &mut header, &key, sequence),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => Err("channel record timed out"),
            },
        };
        let failed = incoming.is_err();
        sequence += 1;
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

async fn read_record(
    reader: &mut OwnedReadHalf,
    header: &mut [u8; SECURE_RECORD_HEADER_LEN],
    key: &[u8; 32],
    sequence: u64,
) -> Incoming {
    const INVALID: &str = "invalid channel record";
    reader
        .read_exact(&mut header[1..])
        .await
        .map_err(|_| INVALID)?;
    let length = u32::from_be_bytes(header[24..].try_into().map_err(|_| INVALID)?) as usize;
    if !(16..=MAX_TCP_MSG + 16).contains(&length) {
        return Err(INVALID);
    }
    let _memory = reserve_request_memory(&REQUEST_MEMORY, length).ok_or("server is busy")?;
    let mut ciphertext = Zeroizing::new(vec![0u8; length]);
    reader
        .read_exact(&mut ciphertext)
        .await
        .map_err(|_| INVALID)?;
    let key = channel_record_key(key, Direction::Request, sequence);
    let plaintext = Zeroizing::new(
        decrypt_record(&key, &header[..24], &ciphertext).ok_or("unauthenticated channel record")?,
    );
    drop(ciphertext);
    let mut cursor = Cursor::new(plaintext.as_slice());
    let mut deserializer = rmp_serde::Deserializer::new(&mut cursor);
    RequestEnvelope::deserialize(&mut deserializer)
        .ok()
        .filter(|_| cursor.position() == plaintext.len() as u64)
        .ok_or(INVALID)
}

fn refusal(request_id: &str, message: &str, session_id: Option<String>) -> RpcResponse {
    let mut response = RpcResponse::message(ResponseCode::Failure, message);
    response.request_id = Some(request_id.to_owned());
    response.session_id = session_id;
    response
}

pub(super) async fn serve(
    stream: TcpStream,
    mut state: ConnectionState,
    worker: VaultWorker,
    request_key: Zeroizing<[u8; 32]>,
    response_key: Zeroizing<[u8; 32]>,
) {
    // An open channel must not keep the data directory owned after the server
    // stops; each request holds it while it runs, as a one-shot request does.
    let directory = state.instance_lock.take().map(|lock| Arc::downgrade(&lock));
    let (reader, writer) = stream.into_split();
    let mut out = Records {
        half: writer,
        key: response_key,
        sequence: 0,
    };
    let (stop, stop_reading) = tokio::sync::oneshot::channel();
    let (records_tx, mut records) = mpsc::channel::<Incoming>(1);
    let reading = tokio::spawn(read_requests(reader, request_key, records_tx, stop_reading));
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
            .send(&ChannelFrame::Opened(ChannelOpened {
                max_in_flight: MAX_CHANNEL_IN_FLIGHT as u16,
                idle_timeout_seconds: u32::try_from(state.channel_idle.as_secs())
                    .unwrap_or(u32::MAX),
            }))
            .await
            .is_err()
    {
        finish(stop, reading).await;
        return;
    }
    let (done_tx, mut done) = mpsc::channel::<Option<RpcResponse>>(MAX_CHANNEL_IN_FLIGHT);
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
            Some(reply) = done.recv() => {
                in_flight -= 1;
                if in_flight == 0 {
                    idle_deadline = tokio::time::Instant::now() + idle;
                }
                match reply {
                    Some(reply) => reply,
                    None => continue,
                }
            }
            incoming = records.recv() => {
                let request = match incoming {
                    Some(Ok(request)) => request,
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
                if request.command.needs_own_connection() {
                    refusal(
                        &request.request_id,
                        "This request needs its own connection",
                        bound.clone(),
                    )
                } else if in_flight >= MAX_CHANNEL_IN_FLIGHT {
                    refusal(
                        &request.request_id,
                        "Server is busy; try again after an active request finishes",
                        bound.clone(),
                    )
                } else {
                    in_flight += 1;
                    let mut request_state = state.clone();
                    request_state.instance_lock = lock.flatten();
                    let worker = worker.clone();
                    let done = done_tx.clone();
                    // Runs to completion even if the channel closes first, so the
                    // vault owner's receipts and session checks stay authoritative.
                    tokio::spawn(async move {
                        let (reply, _) = run_request(request, request_state, worker).await;
                        let _ = done.send(reply).await;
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
        if out
            .send(&ChannelFrame::Response(Box::new(reply)))
            .await
            .is_err()
        {
            break "channel connection failed";
        }
    };
    // The slot frees at once; lingering for the client's close does not hold it.
    drop(permit);
    out.close(accepted, reason).await;
    finish(stop, reading).await;
}
