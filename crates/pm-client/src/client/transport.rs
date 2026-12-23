use crate::{
    endpoint::{LocalStream, service_endpoint},
    protocol::{
        FRAME_HEADER_LEN, HELLO_LEN, MAX_STATUS_EVENT_BYTES, PREFACE, PROTOCOL_VERSION,
        ProtocolResponse, RequestEnvelope, ResponseCode, decode_responses, frame_length,
        hello_version, request_frame,
    },
    types::*,
};
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    time::Duration,
};
use zeroize::Zeroizing;

/// A sent request may have committed even when its reply was lost.
pub struct RequestFailure {
    pub message: String,
    pub sent: bool,
    pub kind: RequestFailureKind,
}

/// Where a request failed. Only [`Self::Connect`] proves the server never saw
/// the request; an authentication failure means the endpoint belongs to
/// another user or program (or a service of another version), so callers
/// must not treat it as a stopped server.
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

/// A connection to the service's private local endpoint, which both ends
/// verify belongs to the same user, with explicit resource and timeout limits.
#[derive(Clone, Debug)]
pub struct AuthenticatedClient {
    /// The socket path or pipe name (`pm_platform::endpoint`).
    pub endpoint: PathBuf,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub max_response: usize,
    pub breach_timeout: Duration,
    /// Shared by clones: send requests over one persistent channel instead
    /// of a connection each. Disabled by default (one-shot CLI commands).
    pub persistent: super::Persistent,
}
impl AuthenticatedClient {
    /// The service for the default data directory.
    pub fn new() -> Self {
        Self::at(service_endpoint())
    }
    /// The service listening at `endpoint`.
    pub fn at(endpoint: PathBuf) -> Self {
        Self {
            endpoint,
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
    /// Short timeouts, for checking whether the service answers.
    pub fn probe() -> Self {
        Self {
            endpoint: service_endpoint(),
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
        let mut connection = self.open(read_timeout, kind)?;
        #[cfg(target_os = "windows")]
        let shutdown_wait = if matches!(command, ServerCommand::Kill) {
            Some(super::shutdown::ShutdownWait::capture(&connection)?)
        } else {
            None
        };
        let frame = request_frame(envelope)?;
        *sent = true;
        connection
            .write_all(&frame)
            .and_then(|_| connection.flush())
            .map_err(|e| format!("could not send command: {e}"))?;
        drop(frame);
        let response = read_frame(&mut connection, self.max_response).and_then(|body| {
            let response = decode_responses(&body)?;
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
        #[cfg(target_os = "windows")]
        let response = response.and_then(|response| {
            if response.code == 0
                && let Some(waiter) = shutdown_wait
            {
                waiter.wait()?;
            }
            Ok(response)
        });
        response
    }
}

/// Read one frame's body (wiped on drop), refusing bodies over `maximum`.
pub(super) fn read_frame(
    connection: &mut LocalStream,
    maximum: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    connection.read_exact(&mut header).map_err(read_error)?;
    let length = frame_length(header);
    if length > maximum {
        return Err(format!("server response exceeds the {maximum} byte limit"));
    }
    let mut body = Zeroizing::new(vec![0u8; length]);
    connection.read_exact(&mut body).map_err(read_error)?;
    Ok(body)
}

fn read_error(error: io::Error) -> String {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            "server response timed out".to_string()
        }
        io::ErrorKind::UnexpectedEof => "the server closed the connection".to_string(),
        _ => format!("could not read server response: {error}"),
    }
}
impl AuthenticatedClient {
    /// Connect, verify the endpoint's owner, and check the server's opening.
    /// Nothing is sent before this succeeds.
    pub(super) fn open(
        &self,
        read_timeout: Duration,
        kind: &mut RequestFailureKind,
    ) -> Result<LocalStream, String> {
        let mut connection = crate::endpoint::connect(&self.endpoint, self.connect_timeout)
            .map_err(|e| {
                *kind = match e.kind() {
                    io::ErrorKind::PermissionDenied => RequestFailureKind::Authentication,
                    other => RequestFailureKind::Connect(other),
                };
                format!("could not connect to the password manager server: {e}")
            })?;
        *kind = RequestFailureKind::Authentication;
        // The opening is answered at once; a slow reply is not worth waiting
        // the whole reply timeout for.
        connection
            .set_read_timeout(Some(self.io_timeout))
            .and_then(|()| connection.set_write_timeout(Some(self.io_timeout)))
            .map_err(|e| format!("could not configure server connection: {e}"))?;
        connection
            .write_all(PREFACE)
            .and_then(|_| connection.flush())
            .map_err(|e| format!("could not start the server handshake: {e}"))?;
        let mut hello = [0u8; HELLO_LEN];
        connection
            .read_exact(&mut hello)
            .map_err(|e| format!("the password manager server did not answer: {e}"))?;
        match hello_version(&hello) {
            Some(PROTOCOL_VERSION) => {}
            Some(version) => {
                return Err(format!(
                    "the running server speaks local protocol {version}, but this program needs \
                     {PROTOCOL_VERSION}; stop it with the program that started it, then start it \
                     again"
                ));
            }
            None => return Err("the endpoint is not a password manager server".into()),
        }
        connection
            .set_read_timeout(Some(read_timeout))
            .map_err(|e| format!("could not configure server connection: {e}"))?;
        *kind = RequestFailureKind::Other;
        Ok(connection)
    }

    /// Subscribe to pushed status records. A server at its subscriber limit
    /// answers with a refusal, which surfaces as an error from the first
    /// [`StatusEvents::recv`].
    pub fn status_events(&self) -> Result<StatusEvents, String> {
        let envelope = RequestEnvelope::new(ServerCommand::StatusEvents);
        let mut connection = self.open(STATUS_EVENT_TIMEOUT, &mut RequestFailureKind::Other)?;
        let request = request_frame(&envelope)?;
        connection
            .write_all(&request)
            .and_then(|_| connection.flush())
            .map_err(|e| format!("could not subscribe to server status: {e}"))?;
        Ok(StatusEvents {
            connection,
            request_id: envelope.request_id,
        })
    }
}

/// The server sends a record at least every 20 seconds; silence beyond this
/// means it stopped or the connection broke.
const STATUS_EVENT_TIMEOUT: Duration = Duration::from_secs(45);

/// Ordered status records pushed by the server.
pub struct StatusEvents {
    connection: LocalStream,
    request_id: String,
}

/// Closes a [`StatusEvents`] connection from another thread, so a blocked
/// [`StatusEvents::recv`] returns at once instead of at the next heartbeat.
pub struct StatusEventsShutdown(LocalStream);

impl StatusEventsShutdown {
    pub fn shutdown(&self) {
        self.0.shutdown();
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
        let body = read_frame(&mut self.connection, MAX_STATUS_EVENT_BYTES)
            .map_err(|e| format!("status subscription ended: {e}"))?;
        let response = decode_responses(&body)?;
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

impl Default for AuthenticatedClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use crate::protocol::{
        FRAME_HEADER_LEN, ResponsePayload, RpcResponse, decode_request, frame_length, hello,
        response_frame,
    };
    use std::{
        os::unix::net::{UnixListener, UnixStream},
        thread,
    };

    /// A private endpoint directory and a listener in it, like the server's.
    pub(in crate::client) fn fake_endpoint() -> (tempfile::TempDir, PathBuf, UnixListener) {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("run");
        crate::endpoint::prepare_private_dir(&directory).unwrap();
        let endpoint = directory.join("service.sock");
        let listener = UnixListener::bind(&endpoint).unwrap();
        (root, endpoint, listener)
    }

    /// Accept one connection and answer its opening like the server does.
    pub(in crate::client) fn accept(listener: &UnixListener) -> UnixStream {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut preface = [0; 4];
        stream.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, PREFACE);
        stream.write_all(&hello()).unwrap();
        stream
    }

    pub(in crate::client) fn read_body(stream: &mut UnixStream) -> Option<Vec<u8>> {
        let mut header = [0; FRAME_HEADER_LEN];
        stream.read_exact(&mut header).ok()?;
        let mut body = vec![0; frame_length(header)];
        stream.read_exact(&mut body).ok()?;
        Some(body)
    }

    pub(in crate::client) fn read_request(stream: &mut UnixStream) -> Option<RequestEnvelope> {
        read_body(stream).map(|body| decode_request(&body).unwrap())
    }

    #[test]
    fn shutdown_handle_wakes_a_blocked_status_read() {
        let (_root, endpoint, listener) = fake_endpoint();
        let server = thread::spawn(move || {
            let mut server = accept(&listener);
            // Like the real server: silent between heartbeats, but it ends
            // the subscription once the client closes its side.
            read_request(&mut server).unwrap();
            let _ = server.read(&mut [0u8; 1]);
        });
        let mut events = AuthenticatedClient::at(endpoint).status_events().unwrap();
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
        let (root, endpoint, listener) = fake_endpoint();
        let client = AuthenticatedClient::at(endpoint);
        let worker = thread::spawn(move || {
            let mut stream = accept(&listener);
            let Some(envelope) = read_request(&mut stream) else {
                return;
            };
            envelope.validate().unwrap();
            if let Some(response) = reply(&envelope) {
                stream
                    .write_all(&response_frame(&response).unwrap())
                    .unwrap();
            }
        });
        (client, worker, root)
    }
    #[test]
    fn exchange_carries_named_envelope_and_exact_typed_secrets() {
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
    fn a_stopped_service_is_a_definite_connect_failure() {
        let (_root, endpoint, listener) = fake_endpoint();
        drop(listener);
        std::fs::remove_file(&endpoint).unwrap();
        let failure = AuthenticatedClient::at(endpoint)
            .request_envelope_tracked(RequestEnvelope::new(ServerCommand::Trash))
            .err()
            .unwrap();
        assert!(failure.not_connected(), "{}", failure.message);
        // No directory at all: no service ever ran in this session.
        let failure = AuthenticatedClient::at(PathBuf::from("/nonexistent/pm/service.sock"))
            .request_response_tracked(ServerCommand::Status)
            .err()
            .unwrap();
        assert!(failure.not_connected(), "{}", failure.message);
    }

    #[test]
    fn endpoints_in_directories_others_can_enter_are_refused_before_sending() {
        use std::os::unix::fs::PermissionsExt;
        let (_root, endpoint, _listener) = fake_endpoint();
        std::fs::set_permissions(
            endpoint.parent().unwrap(),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let failure = AuthenticatedClient::at(endpoint)
            .request_envelope_tracked(RequestEnvelope::new(ServerCommand::Trash))
            .err()
            .unwrap();
        assert!(!failure.sent);
        assert_eq!(failure.kind, RequestFailureKind::Authentication);
        assert!(!failure.not_connected());
    }

    #[test]
    fn servers_of_another_protocol_or_program_are_refused_before_sending() {
        for opening in [*b"PMS3\x00\x0b", *b"SSH-2."] {
            let (_root, endpoint, listener) = fake_endpoint();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut preface = [0; 4];
                stream.read_exact(&mut preface).unwrap();
                stream.write_all(&opening).unwrap();
                // Nothing else may arrive: the client gave up before sending.
                assert!(read_body(&mut stream).is_none());
            });
            let failure = AuthenticatedClient::at(endpoint)
                .request_envelope_tracked(RequestEnvelope::new(ServerCommand::Trash))
                .err()
                .unwrap();
            assert!(!failure.sent, "{}", failure.message);
            assert_eq!(failure.kind, RequestFailureKind::Authentication);
            server.join().unwrap();
        }
    }

    #[test]
    fn oversized_replies_are_refused_without_reading_them() {
        let (mut client, worker, _root) = fixture(|envelope| {
            let mut response = RpcResponse::message(ResponseCode::Success, "x".repeat(4096));
            response.request_id = Some(envelope.request_id.clone());
            Some(response)
        });
        client.max_response = 1024;
        let error = client
            .request_response_tracked(ServerCommand::Status)
            .err()
            .unwrap();
        assert!(error.message.contains("byte limit"), "{}", error.message);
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
        let error = AuthenticatedClient::at(PathBuf::from("/nonexistent"))
            .request_envelope_tracked(request)
            .err()
            .unwrap();
        assert!(!error.sent);
        assert!(error.message.contains("operation identifier"));
    }
}
