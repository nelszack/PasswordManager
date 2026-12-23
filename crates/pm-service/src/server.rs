use crate::{
    file::data_dir,
    protocol::{
        FRAME_HEADER_LEN, MAX_REQUEST_FRAME, PREFACE, RequestEnvelope, ResponseCode,
        ResponsePayload, RpcResponse, decode_request, frame_length, hello,
    },
    types::*,
    vault::{
        Vault, VaultCredentials, VaultSession, create_vault, delete_vault, restore_encrypted_backup,
    },
};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, Semaphore, mpsc},
};
use zeroize::{Zeroize, Zeroizing};

mod channel;
mod cloud;
mod commands;
use commands::execute_command;
mod outcome;
mod response;
use response::deliver_responses;
mod worker;
use worker::VaultWorker;
mod admission;
mod instance_lock;
mod listener;
use admission::{Admission, is_control};
mod system_lock;
use instance_lock::{STOPPING_SERVER_WAIT, acquire_server_lock_after_stop};
mod ssh_agent;
pub use ssh_agent::socket_path as ssh_agent_socket;
mod approvals;
mod passkey_approvals;
mod startup;
mod unlock_throttle;

/// Report why a server started by [`start`] exits before it is ready,
/// including configuration and runtime failures before the listener exists.
/// Does nothing in processes not started that way.
pub fn notify_startup_failure(error: &str) {
    startup::notify(startup::Startup::Failed {
        error: error.chars().take(2048).collect(),
    });
}

pub use crate::vault::VaultCredentials as ServerInfo;

/// Any byte stream a client connection arrives on.
pub(crate) trait Connection: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Connection for T {}

const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CLIENT_CONNECTIONS: usize = 128;

#[derive(Default)]
enum CommandEffect {
    #[default]
    None,
    StopServer,
    /// Network or CPU work finished outside the vault queue (never `Deferred::None`).
    Deferred(crate::operations::Deferred),
}

impl From<crate::operations::Deferred> for CommandEffect {
    fn from(deferred: crate::operations::Deferred) -> Self {
        match deferred {
            crate::operations::Deferred::None => Self::None,
            work => Self::Deferred(work),
        }
    }
}

/// The vault worker as seen by deferred work and cloud sync running outside
/// its queue. Nothing is applied once the server starts stopping.
struct DesktopHost<'a> {
    worker: &'a VaultWorker,
    stopping: Arc<AtomicBool>,
}

impl crate::operations::VaultHost for DesktopHost<'_> {
    fn with_session<T: Send + 'static>(
        &self,
        expected: Option<String>,
        apply: impl FnOnce(&mut Vault, &mut VaultCredentials) -> Result<T, crate::vault::VaultError>
        + Send
        + 'static,
    ) -> impl std::future::Future<Output = Result<Result<T, crate::vault::VaultError>, String>> + Send
    {
        let stopping = self.stopping.clone();
        let applied = self.worker.with_session(move |session| {
            if stopping.load(Ordering::Acquire) {
                return Err("Server is stopping; the vault was not changed".to_owned());
            }
            if expected.is_none() || session.session_id() != expected {
                return Err(SESSION_CHANGED.to_owned());
            }
            Ok(session.with_unlocked(apply))
        });
        async move { applied.await? }
    }

    fn staleness(
        &self,
        session: Option<String>,
        revision: Option<u64>,
    ) -> crate::operations::Stale {
        let worker = self.worker.clone();
        Arc::new(move || {
            session.is_none()
                || worker.session_id() != session
                || revision.is_some_and(|revision| worker.vault_revision() != Some(revision))
        })
    }

    fn invalidated(
        &self,
        session: Option<String>,
        revision: Option<u64>,
    ) -> impl std::future::Future<Output = ()> + Send {
        self.worker.invalidated(session, revision)
    }

    fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> crate::operations::Blocking<T> {
        // One CPU-heavy strength scoring at a time, outside the vault queue.
        static SCORING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        Box::pin(async move {
            let _permit = SCORING.acquire().await.ok()?;
            tokio::task::spawn_blocking(work).await.ok()
        })
    }
}

/// Reported when deferred work returns to a vault that was locked or replaced.
pub(crate) use crate::operations::HOST_SESSION_CHANGED as SESSION_CHANGED;

/// Whether the service for the default data directory answers a status request.
pub fn is_running() -> bool {
    answers_at(crate::endpoint::service_endpoint())
}

/// Whether a service answers a status request at `endpoint`.
fn answers_at(endpoint: PathBuf) -> bool {
    crate::client::AuthenticatedClient {
        endpoint,
        ..crate::client::AuthenticatedClient::probe()
    }
    .request_response(ServerCommand::Status)
    .is_ok_and(|response| {
        response.code == ResponseCode::Success as i32
            && matches!(response.payload, ResponsePayload::Status(_))
    })
}

pub fn start() -> Result<String, String> {
    // A running server holds the directory lock, so a free lock proves none
    // is running without probing the endpoint. The child acquires and holds
    // the authoritative lock itself, closing the race between this check and
    // spawn. A server that was just told to stop may still own it for a
    // moment after it stopped answering.
    let Some(lock) = acquire_server_lock_after_stop(&data_dir(), STOPPING_SERVER_WAIT, is_running)?
    else {
        return Ok("Server is already running.".to_string());
    };
    drop(lock);
    let executable = std::env::current_exe()
        .map_err(|error| format!("could not locate the pm executable: {error}"))?;
    let mut command = Command::new(executable);
    command
        .arg("run")
        .env(startup::NOTIFY_ENV, "1")
        .stdin(Stdio::null())
        // Carries exactly one startup record; the server then detaches it.
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(crate::file::WINDOWS_CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return Err(format!("failed to start background process: {error}")),
    };
    let pid = child.id();
    let pipe = child.stdout.take().expect("piped server stdout");
    // The record arrives once the authenticated listener is bound, or the
    // pipe closes if the child exits first, so no polling interval applies.
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = send.send(startup::read(pipe));
    });
    let ready = match receive.recv_timeout(STARTUP_TIMEOUT) {
        Ok(Ok(startup::Startup::Ready { pid: ready })) if ready == pid => Ok(()),
        Ok(Ok(startup::Startup::Ready { .. })) => {
            Err("server startup signal belongs to a different process".to_string())
        }
        Ok(Ok(startup::Startup::Failed { error })) => Err(error),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(format!(
            "server did not become ready within {} seconds",
            STARTUP_TIMEOUT.as_secs()
        )),
    }
    // The record is unauthenticated; one status exchange over the verified
    // endpoint confirms that this server answers there.
    .and_then(|()| {
        is_running()
            .then_some(())
            .ok_or_else(|| "server started but does not answer at its endpoint".to_string())
    });
    if let Err(error) = ready {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(format!("Server started (PID {pid})"))
}

/// Startup normally takes milliseconds; this only bounds a wedged child.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Run the service at `endpoint` (normally
/// [`crate::endpoint::service_endpoint`]) until a stop request.
pub async fn server(
    endpoint: PathBuf,
    password_history_limit: usize,
    trash_retention_days: u64,
    ssh_agent: bool,
) -> Result<(), String> {
    let directory = data_dir();
    let (lock_directory, probe) = (directory.clone(), endpoint.clone());
    let instance_lock = tokio::task::spawn_blocking(move || {
        acquire_server_lock_after_stop(&lock_directory, STOPPING_SERVER_WAIT, || {
            answers_at(probe.clone())
        })
    })
    .await
    .map_err(|error| format!("could not lock server data directory: {error}"))??
    .ok_or_else(|| instance_lock::OWNED.to_string())?;
    let instance_lock = Arc::new(instance_lock);
    crate::password::warm_estimator();
    let listener = listener::Listener::open(&endpoint).await?;
    // Protocol 11 and older authenticated with a bearer token kept here.
    let _ = fs::remove_file(directory.join(crate::file::LEGACY_TOKEN_FILE));

    let inactivity_timeout = Arc::new(AtomicU64::new(0));
    let stopping = Arc::new(AtomicBool::new(false));
    let background_error = Arc::new(Mutex::new(None));
    let worker = VaultWorker::start(
        VaultSession::default(),
        Arc::clone(&inactivity_timeout),
        Arc::clone(&background_error),
    );
    let system_lock =
        system_lock::Monitor::start(worker.system_lock_handler(), worker.unlocked_probe());
    let ssh_approvals: Arc<ssh_agent::SshApprovals> = Arc::default();
    let passkey_approvals: Arc<passkey_approvals::PasskeyApprovals> = Arc::default();
    let cloud_task = cloud::start(worker.clone(), stopping.clone());
    // An agent failure is reported, not fatal: the vault service still runs.
    #[cfg(any(unix, windows))]
    let agent = match ssh_agent
        .then(|| ssh_agent::Agent::start(worker.clone(), Arc::clone(&ssh_approvals)))
    {
        Some(Ok(agent)) => Some(agent),
        Some(Err(error)) => {
            let _ = ssh_agent::UNAVAILABLE.set(format!("SSH agent unavailable: {error}"));
            None
        }
        None => None,
    };
    #[cfg(not(any(unix, windows)))]
    if ssh_agent {
        let _ = ssh_agent::UNAVAILABLE
            .set("The SSH agent is not available on this platform yet.".into());
    }
    let (stop_requests, stop_rx) = mpsc::channel::<StopRequest>(1);
    let stop = Stopper {
        requests: stop_requests,
        endpoint: Some(listener.address()),
        close_within: ENDPOINT_CLOSE_TIMEOUT,
    };
    let connections =
        admission::Connections::new(MAX_CLIENT_CONNECTIONS, admission::RESERVED_CONNECTIONS);
    let memory = Arc::new(admission::Memory::default());
    let status_subscribers = Arc::new(Semaphore::new(MAX_STATUS_SUBSCRIBERS));
    let budgets = Arc::new(RequestBudgets::default());
    let channels = Arc::new(Semaphore::new(crate::protocol::channel::MAX_CHANNELS));
    let shutdown = Arc::new(tokio::sync::watch::Sender::new(false));
    let unlock_throttle = Arc::default();

    // Clients can now connect.
    startup::notify(startup::Startup::Ready {
        pid: std::process::id(),
    });

    let replied = accept_until_stopped(listener, stop_rx, |stream| {
        // Waiting here would also stop the accept loop from seeing a stop
        // request, so refuse a connection beyond the limit.
        let Some(slot) = connections.try_slot() else {
            return;
        };
        let state = ConnectionState {
            instance_lock: Some(Arc::clone(&instance_lock)),
            stop: stop.clone(),
            inactivity_timeout: Arc::clone(&inactivity_timeout),
            stopping: Arc::clone(&stopping),
            background_error: Arc::clone(&background_error),
            system_lock: Some(Arc::clone(&system_lock)),
            password_history_limit,
            trash_retention_days,
            status_subscribers: Arc::clone(&status_subscribers),
            budgets: Arc::clone(&budgets),
            memory: Arc::clone(&memory),
            channels: Arc::clone(&channels),
            shutdown: Arc::clone(&shutdown),
            channel_idle: Duration::from_secs(crate::protocol::channel::CHANNEL_IDLE_SECONDS),
            unlock_throttle: Arc::clone(&unlock_throttle),
            ssh_approvals: Arc::clone(&ssh_approvals),
            passkey_approvals: Arc::clone(&passkey_approvals),
        };
        let connection_worker = worker.clone();
        tokio::spawn(async move {
            let reserved = slot.reserved;
            let _slot = slot;
            handle_connection(stream, state, connection_worker, reserved).await;
        });
    })
    .await;
    stopping.store(true, Ordering::Release);
    shutdown.send_replace(true);
    cloud_task.abort();
    #[cfg(any(unix, windows))]
    if let Some(agent) = agent {
        agent.stop();
    }
    system_lock.stop();
    // The lock also clears the clipboard; repeat that only if it failed.
    let locked = worker.lock().await;
    if locked
        .reply
        .is_none_or(|reply| reply.code != ResponseCode::Success as i32)
    {
        let _ = crate::clipboard::clear_owned();
    }
    // Applied cloud changes whose checkpoint is still being flushed.
    let _ = tokio::task::spawn_blocking(crate::cloud::finish_saves).await;
    // Exiting would cancel the stop request's connection before its reply is
    // written, so wait for it (bounded, like any reply).
    if let Some(replied) = replied {
        let _ = tokio::time::timeout(CLIENT_IO_TIMEOUT, replied).await;
    }
    Ok(())
}

/// Sent by the connection whose request stops the server.
struct StopRequest {
    /// Answered once the endpoint is closed.
    closed: tokio::sync::oneshot::Sender<()>,
    /// Ends once the stop reply is written; the server exits only then.
    replied: tokio::sync::oneshot::Receiver<()>,
}

/// Closing the endpoint takes no I/O wait; this only bounds how long a stop
/// reply waits for it if the accept loop is held up, for example by
/// failing accepts.
const ENDPOINT_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Reported when the endpoint did not close in time. The vault is locked and
/// the server keeps stopping, but a client may still reach it for a moment.
const STILL_STOPPING: &str = "The vault is locked and the server is stopping, but it did not stop accepting connections within 2 seconds. Run `pm status` in a moment to check that it has stopped.";

/// How a connection's stop request reaches the accept loop.
#[derive(Clone)]
struct Stopper {
    requests: mpsc::Sender<StopRequest>,
    /// Taken away from new clients by the stop request itself, so even an
    /// accept loop that is held up sends no new client to this server.
    endpoint: Option<listener::Address>,
    close_within: Duration,
}

impl Stopper {
    /// Stop the server, ending `replied` once the reply is written. True
    /// once the endpoint is closed; false if that was not confirmed within
    /// `close_within`, while the server still stops.
    async fn stop(&self, replied: tokio::sync::oneshot::Receiver<()>) -> bool {
        if let Some(endpoint) = &self.endpoint {
            endpoint.withdraw();
        }
        let (closed, confirmed) = tokio::sync::oneshot::channel();
        // Never waits: only one request can stop the server (it sets
        // `stopping` first), so the channel has room unless it is gone.
        if self
            .requests
            .try_send(StopRequest { closed, replied })
            .is_err()
        {
            return false;
        }
        matches!(
            tokio::time::timeout(self.close_within, confirmed).await,
            Ok(Ok(()))
        )
    }
}

/// Write a diagnostic to stderr from one thread. When stderr is a pipe
/// nobody reads, messages are dropped instead of blocking the accept loop
/// or a connection.
fn log(message: String) {
    static LOG: std::sync::OnceLock<Option<std::sync::mpsc::SyncSender<String>>> =
        std::sync::OnceLock::new();
    let log = LOG.get_or_init(|| {
        let (send, receive) = std::sync::mpsc::sync_channel::<String>(64);
        std::thread::Builder::new()
            .name("pm-log".into())
            .spawn(move || {
                for message in receive {
                    eprintln!("{message}");
                }
            })
            .ok()
            .map(|_| send)
    });
    if let Some(log) = log {
        let _ = log.try_send(message);
    }
}

/// Accept connections and pass each to `serve` until a stop request. Then
/// close the endpoint, passing on the connections that had already arrived,
/// and only then let the stop request reply: once its client hears that the
/// server stopped, no new connection can reach this server, so the next
/// command finds no server (or a new one) rather than one that no longer
/// accepts. The shutdown work comes after this.
/// Returns the stop request's `replied`, so the server exits only after its
/// reply is written.
async fn accept_until_stopped(
    mut listener: listener::Listener,
    mut stop: mpsc::Receiver<StopRequest>,
    mut serve: impl FnMut(listener::Stream),
) -> Option<tokio::sync::oneshot::Receiver<()>> {
    let request = loop {
        tokio::select! {
            request = stop.recv() => break request,
            accepted = listener.accept() => match accepted {
                // The listener already checked that the peer is this user;
                // anyone else was closed unread.
                Ok(Some(stream)) => serve(stream),
                Ok(None) => {}
                Err(error) => {
                    log(format!("Could not accept server connection: {error}"));
                    // A persistent error (no free handles) must not spin.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
        }
    };
    // These connections ask a stopping server, which refuses their work.
    for stream in listener.close().await {
        serve(stream);
    }
    let request = request?;
    let _ = request.closed.send(());
    Some(request.replied)
}

/// Concurrent requests per class. The accept loop only bounds connections; a
/// request then holds a permit from its class, so long waits for
/// a person or the network cannot starve ordinary requests, and neither can
/// keep a lock or stop command out. Excess requests fail at once with a busy
/// reply instead of queueing.
struct RequestBudgets {
    requests: Semaphore,
    control: Semaphore,
    long_waits: Semaphore,
}

impl Default for RequestBudgets {
    fn default() -> Self {
        Self {
            requests: Semaphore::new(MAX_CLIENT_CONNECTIONS),
            control: Semaphore::new(8),
            long_waits: Semaphore::new(16),
        }
    }
}

impl RequestBudgets {
    fn for_command(&self, command: &ServerCommand) -> &Semaphore {
        match command {
            ServerCommand::Kill | ServerCommand::Lock(_) | ServerCommand::OperationStatus(_) => {
                &self.control
            }
            ServerCommand::PasskeyVerification { .. }
            | ServerCommand::Cloud(_)
            | ServerCommand::Duo(_)
            | ServerCommand::Totp(TotpCommand::Duo { .. })
            | ServerCommand::Audit(_) => &self.long_waits,
            _ => &self.requests,
        }
    }
}

#[derive(Clone)]
struct ConnectionState {
    // Accepted commands retain directory ownership through blocking work and
    // response delivery, even if the listener has already stopped.
    instance_lock: Option<Arc<fs::File>>,
    stop: Stopper,
    inactivity_timeout: Arc<AtomicU64>,
    stopping: Arc<AtomicBool>,
    background_error: Arc<Mutex<Option<String>>>,
    system_lock: Option<Arc<system_lock::Monitor>>,
    password_history_limit: usize,
    trash_retention_days: u64,
    /// Bounds long-lived status subscriptions for this server.
    status_subscribers: Arc<Semaphore>,
    /// Bounds requests by class once they have arrived.
    budgets: Arc<RequestBudgets>,
    /// Request and reply memory, held from admission until the reply is written.
    memory: Arc<admission::Memory>,
    /// Bounds open persistent channels.
    channels: Arc<Semaphore>,
    /// Set once the server stops accepting connections; closes channels.
    shutdown: Arc<tokio::sync::watch::Sender<bool>>,
    /// A channel with nothing in flight closes after this long without a request.
    channel_idle: Duration,
    /// Shared by every connection so repeated wrong passwords slow down.
    unlock_throttle: Arc<std::sync::Mutex<unlock_throttle::UnlockThrottle>>,
    /// SSH agent signatures waiting for a decision.
    ssh_approvals: Arc<ssh_agent::SshApprovals>,
    /// Browser passkey requests waiting for the person's confirmation.
    passkey_approvals: Arc<passkey_approvals::PasskeyApprovals>,
}

/// A failure for a request that never ran, so the client may send it again.
fn busy_reply(request_id: &str, message: &str) -> RpcResponse {
    let mut response = RpcResponse::message(ResponseCode::Failure, message);
    response.request_id = Some(request_id.to_owned());
    response
}

/// Keep the request's memory only once it is known to be control work or
/// general memory is free; `Err`: the busy reply to send instead.
async fn settle_admission(
    state: &ConnectionState,
    request: &RequestEnvelope,
    memory: Admission,
) -> Result<Admission, Box<RpcResponse>> {
    state
        .memory
        .requests
        .settle(memory, is_control(&request.command))
        .await
        .ok_or_else(|| {
            Box::new(busy_reply(
                &request.request_id,
                "Server is busy; try again after an active request finishes",
            ))
        })
}

/// Serve one accepted connection. A `reserved` slot (taken when every
/// ordinary one is busy) carries only control requests.
async fn handle_connection(
    mut stream: impl Connection,
    mut state: ConnectionState,
    worker: VaultWorker,
    reserved: bool,
) {
    let instance_lock = state.instance_lock.clone();
    let Ok(Some((request, memory))) = tokio::time::timeout(
        CLIENT_IO_TIMEOUT,
        read_first(&mut stream, &state.memory.requests),
    )
    .await
    else {
        return;
    };
    let control = is_control(&request.command);
    let refused = if reserved && !control {
        drop(memory);
        Err(Box::new(busy_reply(
            &request.request_id,
            "Server is busy; too many connections are open",
        )))
    } else {
        settle_admission(&state, &request, memory).await
    };
    let memory = match refused {
        Ok(memory) => memory,
        Err(busy) => {
            let _ =
                deliver_responses(Some(*busy), &mut stream, &state.memory.replies, control).await;
            let _ = stream.shutdown().await;
            return;
        }
    };
    if matches!(
        request.command,
        ServerCommand::StatusEvents | ServerCommand::OpenChannel
    ) {
        // Subscriptions and channels are long-lived, so they must not keep the
        // data directory owned after the server stops; channel requests take
        // the lock for their own duration. Each channel request is admitted
        // on its own, so the opening request's memory is returned now.
        drop(instance_lock);
        drop(memory);
        if request.validate().is_err() {
            return;
        }
        if matches!(request.command, ServerCommand::OpenChannel) {
            channel::serve(stream, state, worker).await;
        } else {
            state.instance_lock = None;
            stream_status(stream, &state, &worker, &request.request_id).await;
        }
        return;
    }
    let _instance_lock = instance_lock;
    let stopper = state.stop.clone();
    let replies = Arc::clone(&state.memory);
    let request_id = request.request_id.clone();
    let (mut reply, stop_server) = run_request(request, state, worker).await;
    // Held until this function returns, after the reply is written.
    let mut _replied = None;
    if stop_server {
        let (written, replied) = tokio::sync::oneshot::channel();
        _replied = Some(written);
        // Success means the next command finds no server, so it is
        // reported only once the endpoint is closed.
        if !stopper.stop(replied).await {
            let mut failure = RpcResponse::message(ResponseCode::Failure, STILL_STOPPING);
            failure.request_id = Some(request_id);
            reply = Some(failure);
        }
    }
    if let Err(error) = deliver_responses(reply, &mut stream, &replies.replies, control).await {
        log(format!("Could not deliver response: {error}"));
    }
    // The request's memory is returned only once its reply is written.
    drop(memory);
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

/// Run one request under its class budget, returning its reply
/// (bound to the request ID) and whether it asked the server to stop.
async fn run_request(
    request: RequestEnvelope,
    state: ConnectionState,
    worker: VaultWorker,
) -> (Option<RpcResponse>, bool) {
    let busy = |message: &str, session_id: Option<String>| {
        let mut response = RpcResponse::message(ResponseCode::Failure, message);
        response.request_id = Some(request.request_id.clone());
        response.session_id = session_id;
        (Some(response), false)
    };
    let budgets = Arc::clone(&state.budgets);
    let budget = budgets.for_command(&request.command);
    let Ok(_request_permit) = budget.try_acquire() else {
        return busy(
            "Server is busy; try again after an active request finishes",
            None,
        );
    };
    // Bound audit-owned cold-password snapshots before the vault clones them.
    static AUDIT_REQUEST: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _audit_permit = if matches!(request.command, ServerCommand::Audit(_)) {
        match AUDIT_REQUEST.try_acquire() {
            Ok(permit) => Some(permit),
            Err(_) => {
                return busy(
                    "An audit is already running; try again after it finishes",
                    worker.session_id(),
                );
            }
        }
    } else {
        None
    };
    let operation_id = request.operation_id.clone();
    let stopping = state.stopping.clone();
    let request_id = request.request_id.clone();
    let mut result =
        if matches!(request.command, ServerCommand::Status) && request.validate().is_ok() {
            // Status is nonsecret published state; it remains responsive while
            // the owner finishes a filesystem commit or derives a key.
            outcome::CommandOutcome {
                reply: Some(current_status(&state, &worker).await),
                effect: CommandEffect::None,
                ..Default::default()
            }
        } else if let ServerCommand::PasskeyVerification { origin } = &request.command {
            // Waits for the person, so it never occupies the vault worker.
            let session = worker.session_id();
            let result = if let Err(e) = request.validate() {
                Err(e)
            } else if session.is_none() {
                Err(crate::protocol::VAULT_LOCKED.into())
            } else if request.expected_session.is_some() && request.expected_session != session {
                Err("Unlock session changed; try the passkey request again".into())
            } else if !worker.passkey_confirmation().0 {
                Err("This vault has no master password or passkey PIN to confirm with.".into())
            } else {
                // Locking (or any session change) ends the wait at once.
                let asked = session.clone().unwrap_or_default();
                state
                    .passkey_approvals
                    .ask(origin.clone(), asked.clone(), worker.session_ended(asked))
                    .await
            };
            let mut response = match result {
                Ok(token) => RpcResponse::success(ResponsePayload::Message(token)),
                Err(error) => RpcResponse::message(ResponseCode::Failure, error),
            };
            response.session_id = session;
            outcome::CommandOutcome {
                reply: Some(response),
                ..Default::default()
            }
        } else if let ServerCommand::Cloud(action) = &request.command {
            let result = if state.stopping.load(Ordering::Acquire) {
                Err("Server is stopping".into())
            } else if let Err(e) = request.validate() {
                Err(e)
            } else if request
                .expected_session
                .as_ref()
                .is_some_and(|s| worker.session_id().as_ref() != Some(s))
            {
                Err("Unlock session changed; reopen the vault before syncing".into())
            } else {
                cloud::command(
                    &worker,
                    action.clone(),
                    request
                        .expected_session
                        .clone()
                        .or_else(|| worker.session_id()),
                    state.stopping.clone(),
                )
                .await
            };
            let mut response = match result {
                Ok(payload) => RpcResponse::success(payload),
                Err(error) => RpcResponse::message(ResponseCode::Failure, error),
            };
            response.session_id = worker.session_id();
            outcome::CommandOutcome {
                reply: Some(response),
                ..Default::default()
            }
        } else {
            worker.execute(state, request).await
        };
    let stop_server = matches!(result.effect, CommandEffect::StopServer);
    if !matches!(
        result.effect,
        CommandEffect::None | CommandEffect::StopServer
    ) {
        result = finish_external_effect(result, worker, stopping, operation_id).await;
    }
    if let Some(response) = result.reply.as_mut() {
        response.request_id = Some(request_id.clone());
    }
    (result.reply, stop_server)
}

/// Finish asynchronous work through the same session check and response
/// binding for Duo polling, decisions, enrollment, and audit reports.
async fn finish_external_effect(
    mut result: outcome::CommandOutcome,
    worker: VaultWorker,
    stopping: Arc<AtomicBool>,
    operation_id: Option<String>,
) -> outcome::CommandOutcome {
    if let CommandEffect::Deferred(work) = std::mem::take(&mut result.effect) {
        let host = DesktopHost {
            worker: &worker,
            stopping,
        };
        let session = result.session_id.clone();
        crate::operations::finish_deferred(work, &host, session, &mut result.reply).await;
    }
    worker.finish_external(result, operation_id).await
}

/// Nonsecret published state. Reading it never touches the vault queue or
/// counts as activity, so it cannot keep a vault unlocked.
async fn current_status(state: &ConnectionState, worker: &VaultWorker) -> RpcResponse {
    let published = worker.published();
    let warnings = [
        published.warning,
        state
            .system_lock
            .as_deref()
            .and_then(system_lock::Monitor::warning),
        ssh_agent::UNAVAILABLE.get().cloned(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
    let session = published.session.as_deref();
    let mut status = crate::protocol::ServerStatus::new(session.is_none(), warning);
    status.vault_revision = published.revision;
    status.cloud_warning = worker.cloud_warning().await;
    status.ssh_requests = state.ssh_approvals.list_for(session);
    status.passkey_verification = published.can_confirm;
    status.passkey_pin = published.pin_set;
    status.passkey_requests = state.passkey_approvals.list_for(session);
    let mut response = RpcResponse::success(ResponsePayload::Status(status));
    response.session_id = published.session;
    response
}

/// Concurrent status subscribers, outside the request budgets.
const MAX_STATUS_SUBSCRIBERS: usize = 8;
/// An unchanged stream still sends a record this often, so clients detect a
/// stopped server and refresh anything outside the published status.
const STATUS_HEARTBEAT: Duration = Duration::from_secs(20);

/// Change signals for everything a status record shows. ssh_agent::UNAVAILABLE
/// is set once before the server accepts connections, so it needs none.
struct StatusSignals {
    worker: tokio::sync::watch::Receiver<worker::Published>,
    cloud: tokio::sync::watch::Receiver<Option<String>>,
    monitor: Option<tokio::sync::watch::Receiver<std::collections::BTreeMap<&'static str, String>>>,
    ssh: tokio::sync::watch::Receiver<u64>,
    passkey: tokio::sync::watch::Receiver<u64>,
}

impl StatusSignals {
    fn new(state: &ConnectionState, worker: &VaultWorker) -> Self {
        Self {
            worker: worker.subscribe(),
            cloud: worker.cloud_warnings(),
            monitor: state
                .system_lock
                .as_deref()
                .map(system_lock::Monitor::subscribe),
            ssh: state.ssh_approvals.subscribe(),
            passkey: state.passkey_approvals.subscribe(),
        }
    }

    /// Marks every source seen. Called before reading the state a record
    /// shows, so a change made while it is built still wakes [`Self::changed`].
    fn mark_seen(&mut self) {
        self.worker.mark_unchanged();
        self.cloud.mark_unchanged();
        if let Some(monitor) = self.monitor.as_mut() {
            monitor.mark_unchanged();
        }
        self.ssh.mark_unchanged();
        self.passkey.mark_unchanged();
    }

    /// Waits for any change; false once the vault worker has stopped.
    async fn changed(&mut self) -> bool {
        /// A source that has gone away never changes again.
        async fn or_never<T>(receiver: Option<&mut tokio::sync::watch::Receiver<T>>) {
            if let Some(receiver) = receiver
                && receiver.changed().await.is_ok()
            {
                return;
            }
            std::future::pending().await
        }
        tokio::select! {
            changed = self.worker.changed() => changed.is_ok(),
            () = or_never(Some(&mut self.cloud)) => true,
            () = or_never(self.monitor.as_mut()) => true,
            () = or_never(Some(&mut self.ssh)) => true,
            () = or_never(Some(&mut self.passkey)) => true,
        }
    }
}

/// Push a status record whenever the session, revision, warnings, or waiting
/// requests change, and at least every [`STATUS_HEARTBEAT`].
async fn stream_status(
    stream: impl Connection,
    state: &ConnectionState,
    worker: &VaultWorker,
    request_id: &str,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let Ok(_subscriber) = state.status_subscribers.try_acquire() else {
        let mut response = RpcResponse::message(
            ResponseCode::Failure,
            "Too many status subscribers; poll status instead",
        );
        response.request_id = Some(request_id.to_owned());
        let _ = write_status_record(&mut writer, &response).await;
        return;
    };
    let mut signals = StatusSignals::new(state, worker);
    let mut last_sent: Option<Zeroizing<Vec<u8>>> = None;
    let mut last_write = tokio::time::Instant::now();
    let mut probe = [0u8; 1];
    loop {
        if state.stopping.load(Ordering::Acquire) {
            return;
        }
        signals.mark_seen();
        let mut response = current_status(state, worker).await;
        response.request_id = Some(request_id.to_owned());
        let Ok(encoded) = crate::protocol::encode_rpc_response(&response) else {
            return;
        };
        if last_sent.as_ref() != Some(&encoded) || last_write.elapsed() >= STATUS_HEARTBEAT {
            if write_status_record(&mut writer, &response).await.is_err() {
                return;
            }
            last_sent = Some(encoded);
            last_write = tokio::time::Instant::now();
        }
        tokio::select! {
            changed = signals.changed() => if !changed { return },
            () = tokio::time::sleep_until(last_write + STATUS_HEARTBEAT) => {}
            // Clients never write after subscribing: data or EOF ends it.
            _ = reader.read(&mut probe) => return,
        }
    }
}

async fn write_status_record(
    stream: &mut (impl AsyncWrite + Unpin),
    response: &RpcResponse,
) -> std::io::Result<()> {
    let frame = crate::protocol::response_frame(response).map_err(std::io::Error::other)?;
    tokio::time::timeout(Duration::from_secs(2), async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "status write timed out"))?
}

/// Answer the client's opening, then read its first request. `None` for
/// anything that is not a current client.
async fn read_first(
    stream: &mut impl Connection,
    budget: &admission::Budget,
) -> Option<(RequestEnvelope, Admission)> {
    let mut preface = [0u8; PREFACE.len()];
    if stream.read_exact(&mut preface).await.is_err() || &preface != PREFACE {
        return None;
    }
    if stream.write_all(&hello()).await.is_err() || stream.flush().await.is_err() {
        return None;
    }
    read_request(stream, budget).await.ok()
}

/// Read one request frame under the shared memory budget. The admission
/// covers the frame and its decoded form (twice its size); the caller keeps
/// it until the reply is written.
async fn read_request(
    stream: &mut (impl AsyncRead + Unpin),
    budget: &admission::Budget,
) -> Result<(RequestEnvelope, Admission), &'static str> {
    const INVALID: &str = "invalid request";
    let mut header = [0u8; FRAME_HEADER_LEN];
    stream.read_exact(&mut header).await.map_err(|_| INVALID)?;
    let length = frame_length(header);
    if length > MAX_REQUEST_FRAME {
        return Err(INVALID);
    }
    let memory = budget
        .admit(length.saturating_mul(2), true)
        .await
        .ok_or("server is busy")?;
    let mut body = Zeroizing::new(vec![0u8; length]);
    stream.read_exact(&mut body).await.map_err(|_| INVALID)?;
    Ok((decode_request(&body)?, memory))
}

fn lock_session(session: &mut VaultSession) -> Result<(), crate::vault::VaultError> {
    session.lock();
    crate::clipboard::clear_owned().map_err(|error| {
        crate::vault::VaultError::Persistence(format!(
            "vault locked, but clipboard cleanup failed: {error}"
        ))
    })
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod test;
