use crate::{
    file::{TOKEN_FILE, data_dir},
    protocol::{
        MAX_STATUS_EVENT_BYTES, ProtocolResponse, RequestEnvelope, ResponseCode, SECURE_HELLO_LEN,
        SECURE_PREFACE, SECURE_RECORD_HEADER_LEN, TransportKeys, decode_responses, decrypt_record,
        decrypt_record_stream, encrypt_record, server_addr, stream_record_key, verify_server_hello,
    },
    types::*,
};
use std::{
    fs,
    io::{self, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};

/// A sent request may have committed even when its reply was lost.
pub struct RequestFailure {
    pub message: String,
    pub sent: bool,
    pub kind: RequestFailureKind,
}

/// Where a request failed. Only [`Self::Connect`] proves the server never saw
/// the request; an authentication failure may mean a different program owns
/// the port, so callers must not treat it as a stopped server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestFailureKind {
    Connect(io::ErrorKind),
    Authentication,
    Other,
}

impl RequestFailure {
    /// No connection was established, so nothing was sent and the server is
    /// stopped or unreachable. Safe to start the server and send again.
    pub fn not_connected(&self) -> bool {
        !self.sent && matches!(self.kind, RequestFailureKind::Connect(_))
    }
    /// The operation whose outcome is unknown: a mutation that reached the
    /// server and lost its reply may have committed and must not be retried.
    pub fn uncertain_operation<'a>(&self, operation_id: Option<&'a str>) -> Option<&'a str> {
        operation_id.filter(|_| self.sent)
    }
    pub fn describe(self, operation_id: Option<&str>) -> String {
        if let Some(id) = self.uncertain_operation(operation_id) {
            format!(
                "{} The change may have completed. Do not retry blindly. Inspect the vault and run pm operation --id {id} to check its recorded outcome.",
                self.message
            )
        } else {
            self.message
        }
    }
}

/// An authenticated local connection with explicit resource and timeout limits.
#[derive(Clone, Debug)]
pub struct AuthenticatedClient {
    pub port: u16,
    pub token_path: PathBuf,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub max_response: usize,
    pub breach_timeout: Duration,
    /// Shared by clones: send requests over one persistent channel instead
    /// of a connection each. Disabled by default (one-shot CLI commands).
    pub persistent: super::Persistent,
}
impl AuthenticatedClient {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            token_path: data_dir().join(TOKEN_FILE),
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(5),
            // A reply can carry at most one whole vault-sized document.
            max_response: pm_contracts::vault::MAX_VAULT_BYTES as usize,
            breach_timeout: Duration::from_secs(5 * 60),
            persistent: Default::default(),
        }
    }
    /// Send requests over one shared persistent channel (long-lived clients:
    /// the desktop app and the native host). Commands that change the unlock
    /// session still use a connection of their own.
    pub fn persistent(mut self) -> Self {
        self.persistent = super::Persistent::enabled();
        self
    }
    pub fn probe(port: u16) -> Self {
        Self {
            port,
            token_path: data_dir().join(TOKEN_FILE),
            connect_timeout: Duration::from_millis(500),
            io_timeout: Duration::from_millis(500),
            max_response: 1024 * 1024,
            breach_timeout: Duration::from_millis(500),
            persistent: Default::default(),
        }
    }
    pub fn request(&self, command: ServerCommand) -> Result<String, String> {
        let response = self.request_response(command)?;
        if response.code == ResponseCode::Success as i32 {
            match response.payload {
                crate::protocol::ResponsePayload::Message(value) => Ok(value),
                _ => Err("expected a mutation acknowledgement".into()),
            }
        } else {
            Err(response.error_message())
        }
    }

    pub fn request_response(&self, command: ServerCommand) -> Result<ProtocolResponse, String> {
        let envelope = RequestEnvelope::new(command);
        let operation_id = envelope.operation_id.clone();
        self.request_envelope_tracked(envelope)
            .map_err(|error| error.describe(operation_id.as_deref()))
    }

    pub fn request_response_tracked(
        &self,
        command: ServerCommand,
    ) -> Result<ProtocolResponse, RequestFailure> {
        self.request_envelope_tracked(RequestEnvelope::new(command))
    }
    pub fn request_envelope_tracked(
        &self,
        envelope: RequestEnvelope,
    ) -> Result<ProtocolResponse, RequestFailure> {
        self.request_envelope_ref_tracked(&Zeroizing::new(envelope))
    }

    /// Borrow the command so callers can retry after a definite connect
    /// failure without cloning its secrets. Never retry a sent mutation.
    pub fn request_envelope_ref_tracked(
        &self,
        envelope: &RequestEnvelope,
    ) -> Result<ProtocolResponse, RequestFailure> {
        if let Some(slot) = self.persistent.slot()
            && !envelope.command.needs_own_connection()
            && let Some(result) = self.channel_exchange(slot, envelope)
        {
            return result;
        }
        let mut sent = false;
        let mut kind = RequestFailureKind::Other;
        self.exchange_response(envelope, &mut sent, &mut kind)
            .map_err(|message| RequestFailure {
                message,
                sent,
                kind,
            })
    }

    /// Send on the shared channel. `None`: use a one-shot connection, which
    /// is safe because nothing was sent on the channel.
    fn channel_exchange(
        &self,
        slot: &std::sync::Mutex<super::channel::Slot>,
        envelope: &RequestEnvelope,
    ) -> Option<Result<ProtocolResponse, RequestFailure>> {
        let failure = |message: String, sent, kind| RequestFailure {
            message,
            sent,
            kind,
        };
        if let Err(message) = envelope.validate() {
            return Some(Err(failure(message, false, RequestFailureKind::Other)));
        }
        let wait = self.reply_timeout(&envelope.command);
        // A request the server provably never ran (it closed the channel
        // first, for example on a lock) goes once more on a new channel.
        for _ in 0..2 {
            let mut kind = RequestFailureKind::Other;
            let channel = slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .channel(self, &mut kind);
            let channel = match channel {
                Ok(Some(channel)) => channel,
                Ok(None) => return None,
                // Nothing was sent, exactly as for a one-shot connection.
                Err(message) => return Some(Err(failure(message, false, kind))),
            };
            match channel.exchange(envelope, wait)? {
                super::channel::Exchange::Reply(response) => return Some(Ok(*response)),
                super::channel::Exchange::NotSent => continue,
                super::channel::Exchange::Failed(message) => {
                    return Some(Err(failure(message, true, RequestFailureKind::Other)));
                }
            }
        }
        None
    }

    fn reply_timeout(&self, command: &ServerCommand) -> Duration {
        if matches!(
            command,
            ServerCommand::Audit(AuditOptions {
                check_breaches: true,
                ..
            })
        ) {
            self.breach_timeout
        } else if matches!(command, ServerCommand::PasskeyVerification { .. }) {
            // The service waits up to 90 seconds for the person to confirm.
            Duration::from_secs(100)
        } else if matches!(command, ServerCommand::Cloud(_)) {
            Duration::from_secs(120)
        } else if matches!(
            command,
            ServerCommand::Duo(_) | ServerCommand::Totp(TotpCommand::Duo { .. })
        ) {
            Duration::from_secs(60)
        } else {
            self.io_timeout
        }
    }

    fn exchange_response(
        &self,
        envelope: &RequestEnvelope,
        sent: &mut bool,
        kind: &mut RequestFailureKind,
    ) -> Result<ProtocolResponse, String> {
        envelope.validate()?;
        let command = &envelope.command;
        let read_timeout = self.reply_timeout(command);
        let (mut connection, keys) = self.open_secure(read_timeout, kind)?;
        #[cfg(target_os = "windows")]
        let shutdown_wait = if matches!(command, ServerCommand::Kill) {
            super::shutdown::ShutdownWait::capture(&self.token_path)?
        } else {
            None
        };
        let mut data = crate::secret::SecretBuffer::with_capacity(256);
        rmp_serde::encode::write_named(&mut data, envelope)
            .map_err(|e| format!("could not encode command: {e}"))?;
        let mut encrypted_request = encrypt_record(&keys.request, &data)
            .ok_or_else(|| "could not encrypt command".to_string())?;
        drop(data);
        *sent = true;
        let send_result = connection
            .write_all(&encrypted_request)
            .and_then(|_| connection.flush())
            .map_err(|e| format!("could not send encrypted command: {e}"));
        encrypted_request.zeroize();
        send_result?;

        // This holds ciphertext only. Small replies need no 64 KiB heap
        // allocation; large replies keep the same aggregate response limit.
        let mut buf = [0u8; 8 * 1024];
        let mut total = Vec::new();
        loop {
            match connection.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if total.len().saturating_add(n) > self.max_response {
                        total.zeroize();
                        return Err(format!(
                            "server response exceeds the {} byte limit",
                            self.max_response
                        ));
                    }
                    total.extend_from_slice(&buf[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err("server response timed out".to_string());
                }
                Err(e) => return Err(format!("could not read server response: {e}")),
            }
        }
        let mut plaintext = decrypt_record_stream(&keys.response, &total, self.max_response)?;
        total.zeroize();
        let response = decode_responses(&plaintext).and_then(|response| {
            if response
                .request_id
                .as_ref()
                .is_some_and(|id| id != &envelope.request_id)
            {
                Err("server response refers to a different request".to_string())
            } else {
                Ok(response)
            }
        });
        plaintext.zeroize();
        #[cfg(target_os = "windows")]
        let response = response.and_then(|mut response| {
            if matches!(command, ServerCommand::Kill) && response.code == 0 {
                if let Some(waiter) = shutdown_wait {
                    waiter.wait()?;
                } else {
                    response.payload = crate::protocol::ResponsePayload::Message(
                        "Server shutdown requested. This older server does not support process-exit verification; restart it to enable shutdown waiting.".into(),
                    );
                }
            }
            Ok(response)
        });
        response
    }
}
impl AuthenticatedClient {
    /// Connect and authenticate the server, returning the connection's keys.
    pub(super) fn open_secure(
        &self,
        read_timeout: Duration,
        kind: &mut RequestFailureKind,
    ) -> Result<(TcpStream, TransportKeys), String> {
        let address = server_addr(self.port);
        let mut connection =
            TcpStream::connect_timeout(&address, self.connect_timeout).map_err(|e| {
                *kind = RequestFailureKind::Connect(e.kind());
                format!("could not connect to the password manager server: {e}")
            })?;
        connection
            .set_read_timeout(Some(read_timeout))
            .map_err(|e| format!("could not configure server connection: {e}"))?;
        connection
            .set_write_timeout(Some(self.io_timeout))
            .map_err(|e| format!("could not configure server connection: {e}"))?;
        *kind = RequestFailureKind::Authentication;
        let token = server_token(&self.token_path)?;
        connection
            .write_all(SECURE_PREFACE)
            .and_then(|_| connection.flush())
            .map_err(|e| format!("could not start secure server handshake: {e}"))?;
        let mut hello = [0u8; SECURE_HELLO_LEN];
        connection
            .read_exact(&mut hello)
            .map_err(|e| format!("could not authenticate the password manager server: {e}"))?;
        let keys = verify_server_hello(&token, &hello)
            .ok_or_else(|| "password manager server authentication failed".to_string())?;
        *kind = RequestFailureKind::Other;
        Ok((connection, keys))
    }

    /// Subscribe to pushed status records. Older servers close the connection,
    /// which surfaces as an error from the first [`StatusEvents::recv`].
    pub fn status_events(&self) -> Result<StatusEvents, String> {
        let envelope = RequestEnvelope::new(ServerCommand::StatusEvents);
        let (mut connection, keys) =
            self.open_secure(STATUS_EVENT_TIMEOUT, &mut RequestFailureKind::Other)?;
        let mut data = crate::secret::SecretBuffer::with_capacity(256);
        rmp_serde::encode::write_named(&mut data, &envelope)
            .map_err(|e| format!("could not encode command: {e}"))?;
        let request = encrypt_record(&keys.request, &data)
            .ok_or_else(|| "could not encrypt command".to_string())?;
        drop(data);
        connection
            .write_all(&request)
            .and_then(|_| connection.flush())
            .map_err(|e| format!("could not subscribe to server status: {e}"))?;
        Ok(StatusEvents {
            connection,
            response_key: Zeroizing::new(keys.response),
            sequence: 0,
            request_id: envelope.request_id,
        })
    }
}

/// The server sends a record at least every 20 seconds; silence beyond this
/// means it stopped or the connection broke.
const STATUS_EVENT_TIMEOUT: Duration = Duration::from_secs(45);

/// Authenticated, ordered status records pushed by the server.
pub struct StatusEvents {
    connection: TcpStream,
    response_key: Zeroizing<[u8; 32]>,
    sequence: u64,
    request_id: String,
}

/// Closes a [`StatusEvents`] connection from another thread, so a blocked
/// [`StatusEvents::recv`] returns at once instead of at the next heartbeat.
/// Linux wakes the read directly. Windows does not, but the server ends a
/// subscription when its client closes the send side, and that close wakes it.
pub struct StatusEventsShutdown(TcpStream);

impl StatusEventsShutdown {
    pub fn shutdown(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

impl StatusEvents {
    /// A handle that ends this subscription from another thread.
    pub fn shutdown_handle(&self) -> Result<StatusEventsShutdown, String> {
        self.connection
            .try_clone()
            .map(StatusEventsShutdown)
            .map_err(|e| format!("could not share the status connection: {e}"))
    }

    /// Block until the next status record. Any error ends the subscription.
    pub fn recv(&mut self) -> Result<ProtocolResponse, String> {
        let mut header = [0u8; SECURE_RECORD_HEADER_LEN];
        self.connection
            .read_exact(&mut header)
            .map_err(|e| format!("status subscription ended: {e}"))?;
        let length =
            u32::from_be_bytes(header[24..].try_into().expect("four length bytes")) as usize;
        if !(16..=MAX_STATUS_EVENT_BYTES + 16).contains(&length) {
            return Err("server sent an invalid status record".into());
        }
        let mut ciphertext = vec![0u8; length];
        self.connection
            .read_exact(&mut ciphertext)
            .map_err(|e| format!("status subscription ended: {e}"))?;
        let key = stream_record_key(&self.response_key, self.sequence);
        let plaintext = Zeroizing::new(
            decrypt_record(&key, &header[..24], &ciphertext)
                .ok_or_else(|| "server sent an unauthenticated status record".to_string())?,
        );
        self.sequence += 1;
        let response = decode_responses(&plaintext)?;
        if response.request_id.as_deref() != Some(self.request_id.as_str()) {
            return Err("status record refers to a different request".into());
        }
        if response.code != ResponseCode::Success as i32 {
            return Err(response.error_message());
        }
        if !matches!(
            response.payload,
            crate::protocol::ResponsePayload::Status(_)
        ) {
            return Err("server sent a status record without status".into());
        }
        Ok(response)
    }
}

fn server_token(path: &Path) -> Result<Zeroizing<String>, String> {
    let contents = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("could not read session token at {}: {e}", path.display()))?,
    );
    let token = Zeroizing::new(contents.trim().to_string());
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("invalid session token at {}", path.display()));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        ResponsePayload, RpcResponse, SECURE_RECORD_HEADER_LEN, decrypt_record,
        encode_rpc_response, server_hello,
    };
    use std::{net::TcpListener, thread};

    #[test]
    fn shutdown_handle_wakes_a_blocked_status_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let connection = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        // Like the real server: silent between heartbeats, but it ends the
        // subscription once the client closes its side.
        let (mut server, _) = listener.accept().unwrap();
        let server = thread::spawn(move || {
            let _ = server.read(&mut [0u8; 1]);
        });
        let mut events = StatusEvents {
            connection,
            response_key: Zeroizing::new([0; 32]),
            sequence: 0,
            request_id: "status".into(),
        };
        let handle = events.shutdown_handle().unwrap();
        let reader = thread::spawn(move || events.recv().map(|_| ()));
        thread::sleep(Duration::from_millis(100));
        handle.shutdown();
        let started = std::time::Instant::now();
        while !reader.is_finished() {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "the blocked read must return once the connection is shut down"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(reader.join().unwrap().is_err());
        server.join().unwrap();
    }

    fn fixture(
        reply: impl FnOnce(&RequestEnvelope) -> Option<RpcResponse> + Send + 'static,
    ) -> (
        AuthenticatedClient,
        thread::JoinHandle<()>,
        tempfile::TempDir,
    ) {
        let root = tempfile::tempdir().unwrap();
        let token = "ab".repeat(32);
        let token_path = root.path().join("token");
        fs::write(&token_path, &token).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = AuthenticatedClient::new(listener.local_addr().unwrap().port());
        client.token_path = token_path;
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut preface = [0; 4];
            stream.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, SECURE_PREFACE);
            let (hello, keys) = server_hello(&token).unwrap();
            stream.write_all(&hello).unwrap();
            let mut header = [0; SECURE_RECORD_HEADER_LEN];
            if stream.read_exact(&mut header).is_err() {
                return;
            }
            let len = u32::from_be_bytes(header[24..].try_into().unwrap()) as usize;
            let mut bytes = vec![0; len];
            stream.read_exact(&mut bytes).unwrap();
            let plaintext =
                Zeroizing::new(decrypt_record(&keys.request, &header[..24], &bytes).unwrap());
            let envelope: RequestEnvelope = rmp_serde::from_slice(&plaintext).unwrap();
            envelope.validate().unwrap();
            if let Some(response) = reply(&envelope) {
                let response = encode_rpc_response(&response).unwrap();
                stream
                    .write_all(&encrypt_record(&keys.response, &response).unwrap())
                    .unwrap();
            }
        });
        (client, worker, root)
    }
    #[test]
    fn authenticated_exchange_carries_named_envelope_and_exact_typed_secrets() {
        let (client, worker, _root) = fixture(|envelope| {
            assert!(matches!(
                envelope.command,
                ServerCommand::GetSecret(Target::Id(9))
            ));
            let mut response =
                RpcResponse::success(ResponsePayload::Secret(" \nprivate key\n\n".into()));
            response.request_id = Some(envelope.request_id.clone());
            Some(response)
        });
        let response = client
            .request_response(ServerCommand::GetSecret(Target::Id(9)))
            .unwrap();
        assert_eq!(response.code, 0);
        assert!(
            matches!(response.payload,ResponsePayload::Secret(ref value)if value.expose()==" \nprivate key\n\n")
        );
        worker.join().unwrap();
    }
    #[test]
    fn lost_mutation_reply_is_uncertain_and_preserves_operation_identity() {
        let (client, worker, _root) = fixture(|envelope| {
            assert_eq!(envelope.operation_id.as_deref(), Some("stable-operation"));
            None
        });
        let envelope = RequestEnvelope::new(ServerCommand::Lock(true))
            .with_operation(Some("stable-operation".into()), None);
        let result = client.request_envelope_tracked(envelope);
        assert!(result.is_err());
        assert!(result.err().unwrap().sent);
        worker.join().unwrap();
    }
    #[test]
    fn convenience_requests_keep_duo_mutation_uncertainty_and_identity() {
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
        let recorded = captured.clone();
        let (client, worker, _root) = fixture(move |envelope| {
            *recorded.lock().unwrap() = envelope.operation_id.clone();
            None
        });
        let error = client
            .request(ServerCommand::Duo(DuoCommand::Remove {
                target: Target::Id(9),
            }))
            .unwrap_err();
        worker.join().unwrap();
        let id = captured.lock().unwrap().clone().unwrap();
        assert!(error.contains(&id));
        assert!(error.contains("Do not retry blindly"));
    }

    #[test]
    fn correlation_mismatch_is_rejected_after_send() {
        let (client, worker, _root) = fixture(|_| {
            let mut response = RpcResponse::message(ResponseCode::Success, "ok");
            response.request_id = Some("different-request".into());
            Some(response)
        });
        let error = client
            .request_response_tracked(ServerCommand::Status)
            .err()
            .unwrap();
        assert!(error.sent);
        assert!(error.message.contains("different request"));
        worker.join().unwrap();
    }
    #[test]
    fn only_a_sent_mutation_is_uncertain() {
        let failure = |sent| RequestFailure {
            message: "reply lost.".into(),
            sent,
            kind: RequestFailureKind::Other,
        };
        assert_eq!(failure(true).uncertain_operation(Some("op")), Some("op"));
        assert_eq!(failure(true).uncertain_operation(None), None);
        assert_eq!(failure(false).uncertain_operation(Some("op")), None);
        assert!(
            failure(true)
                .describe(Some("op"))
                .contains("pm operation --id op")
        );
        assert_eq!(failure(false).describe(Some("op")), "reply lost.");
    }
    #[test]
    fn invalid_request_is_rejected_before_connecting() {
        let mut request = RequestEnvelope::new(ServerCommand::Lock(true));
        request.operation_id = None;
        let error = AuthenticatedClient::new(1)
            .request_envelope_tracked(request)
            .err()
            .unwrap();
        assert!(!error.sent);
        assert!(error.message.contains("operation identifier"));
    }
    #[test]
    fn session_tokens_validate_without_exposing_contents_in_errors() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("token");
        fs::write(&path, "  ".to_owned() + &"ab".repeat(32) + "\n").unwrap();
        assert_eq!(server_token(&path).unwrap().as_str(), "ab".repeat(32));
        fs::write(&path, "synthetic-secret").unwrap();
        let error = server_token(&path).unwrap_err();
        assert!(!error.contains("synthetic-secret"));
    }

    /// The server half of a persistent channel, driven by a test script.
    struct FakeChannel {
        stream: TcpStream,
        keys: crate::protocol::TransportKeys,
        sent: u64,
        received: u64,
    }

    impl FakeChannel {
        /// Authenticate and read the client's first request (`OpenChannel`).
        fn accept(listener: &TcpListener, token: &str) -> (Self, RequestEnvelope) {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut preface = [0; 4];
            stream.read_exact(&mut preface).unwrap();
            let (hello, keys) = server_hello(token).unwrap();
            stream.write_all(&hello).unwrap();
            let first = read_plain(&mut stream, &keys.request);
            (
                Self {
                    stream,
                    keys,
                    sent: 0,
                    received: 0,
                },
                first,
            )
        }
        fn send(&mut self, frame: &crate::protocol::channel::ChannelFrame) {
            use crate::protocol::channel::{Direction, channel_record_key, encode_channel_frame};
            let key = channel_record_key(&self.keys.response, Direction::Response, self.sent);
            self.sent += 1;
            let record = encrypt_record(&key, &encode_channel_frame(frame).unwrap()).unwrap();
            self.stream.write_all(&record).unwrap();
        }
        fn open(&mut self) {
            self.send(&crate::protocol::channel::ChannelFrame::Opened(
                crate::protocol::channel::ChannelOpened {
                    max_in_flight: 8,
                    idle_timeout_seconds: 60,
                },
            ));
        }
        fn request(&mut self) -> RequestEnvelope {
            use crate::protocol::channel::{Direction, channel_record_key};
            let key = channel_record_key(&self.keys.request, Direction::Request, self.received);
            self.received += 1;
            read_plain(&mut self.stream, &key)
        }
        fn close(&mut self, accepted: u64) {
            self.send(&crate::protocol::channel::ChannelFrame::Closed(
                crate::protocol::channel::ChannelClosed {
                    accepted,
                    reason: "The vault was locked".into(),
                },
            ));
            let _ = self.stream.shutdown(std::net::Shutdown::Write);
            let _ = self.stream.read_to_end(&mut Vec::new());
        }
    }

    fn read_plain(stream: &mut TcpStream, key: &[u8; 32]) -> RequestEnvelope {
        let mut header = [0; SECURE_RECORD_HEADER_LEN];
        stream.read_exact(&mut header).unwrap();
        let len = u32::from_be_bytes(header[24..].try_into().unwrap()) as usize;
        let mut bytes = vec![0; len];
        stream.read_exact(&mut bytes).unwrap();
        let plaintext = Zeroizing::new(decrypt_record(key, &header[..24], &bytes).unwrap());
        rmp_serde::from_slice(&plaintext).unwrap()
    }

    fn persistent_client() -> (AuthenticatedClient, TcpListener, String, tempfile::TempDir) {
        let root = tempfile::tempdir().unwrap();
        let token = "ab".repeat(32);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client =
            AuthenticatedClient::new(listener.local_addr().unwrap().port()).persistent();
        client.token_path = root.path().join("token");
        fs::write(&client.token_path, &token).unwrap();
        (client, listener, token, root)
    }

    #[test]
    fn requests_the_server_never_accepted_are_sent_again_on_a_new_channel() {
        let (client, listener, token, _root) = persistent_client();
        let server = thread::spawn(move || {
            let (mut first, open) = FakeChannel::accept(&listener, &token);
            assert!(matches!(open.command, ServerCommand::OpenChannel));
            first.open();
            let refused = first.request();
            first.close(0);
            let (mut second, _) = FakeChannel::accept(&listener, &token);
            second.open();
            let resent = second.request();
            assert_eq!(resent.request_id, refused.request_id);
            assert_eq!(resent.operation_id, refused.operation_id);
            let mut response = RpcResponse::message(ResponseCode::Success, "done");
            response.request_id = Some(resent.request_id);
            second.send(&crate::protocol::channel::ChannelFrame::Response(Box::new(
                response,
            )));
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
    fn accepted_requests_without_a_reply_are_uncertain_and_never_resent() {
        let (client, listener, token, _root) = persistent_client();
        let server = thread::spawn(move || {
            let (mut channel, _) = FakeChannel::accept(&listener, &token);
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
    fn older_servers_without_channels_get_one_shot_requests() {
        let (client, listener, token, _root) = persistent_client();
        let server = thread::spawn(move || {
            // Cannot decode OpenChannel: closes the connection.
            let (old, _) = FakeChannel::accept(&listener, &token);
            drop(old);
            let (mut one_shot, request) = FakeChannel::accept(&listener, &token);
            let mut response = RpcResponse::message(ResponseCode::Success, "ok");
            response.request_id = Some(request.request_id);
            let encoded = encode_rpc_response(&response).unwrap();
            one_shot
                .stream
                .write_all(&encrypt_record(&one_shot.keys.response, &encoded).unwrap())
                .unwrap();
        });
        assert_eq!(
            client.request_response(ServerCommand::Status).unwrap().code,
            0
        );
        server.join().unwrap();
    }
}
