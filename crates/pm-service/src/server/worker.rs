//! One owner for live vault state. Connections never borrow or lock the vault.
use super::*;
use crate::protocol::{
    OperationReceipt, OperationState, RequestEnvelope, ResponsePayload, RpcResponse,
};
use std::collections::VecDeque;
use tokio::sync::{oneshot, watch};

const QUEUE_CAPACITY: usize = 32;
const CONTROL_CAPACITY: usize = 8;
const RESULT_CAPACITY: usize = 256;
const RESULT_BYTES: usize = 64 * 1024;

type Action = Box<dyn FnOnce(&mut Owner) -> outcome::CommandOutcome + Send>;
struct Job {
    action: Action,
    reply: oneshot::Sender<outcome::CommandOutcome>,
    activity: bool,
}

struct Operation {
    id: String,
    vault_id: Option<[u8; 16]>,
    fingerprint: [u8; 32],
    receipt: OperationReceipt,
    reply: Option<RpcResponse>,
    /// The unlock session `reply` was produced in; it is kept only there.
    epoch: Option<[u8; 16]>,
}
impl Drop for Operation {
    fn drop(&mut self) {
        if let Some(response) = self.reply.as_mut() {
            response.zeroize();
        }
    }
}

/// Whether a passkey PIN is set, for one unlock session and vault key.
struct PinCache {
    epoch: [u8; 16],
    scope: [u8; 32],
    set: bool,
}

pub(super) struct Owner {
    pub session: VaultSession,
    operations: VecDeque<Operation>,
    fingerprint_key: Zeroizing<[u8; 32]>,
    /// Avoids reading the PIN file after every job; see [`Owner::published`].
    pin: Option<PinCache>,
}
impl Owner {
    fn new(session: VaultSession) -> Self {
        Self {
            session,
            operations: VecDeque::new(),
            fingerprint_key: Zeroizing::new(rand::random()),
            pin: None,
        }
    }
    fn clear_results(&mut self) {
        // Keep nonsecret receipts for reconciliation, but never retain unlocked
        // response material after a lock or a change of unlock session.
        let epoch = self.session.epoch();
        for operation in &mut self.operations {
            if operation.epoch != epoch
                && let Some(mut response) = operation.reply.take()
            {
                response.zeroize();
            }
        }
    }
    /// The nonsecret state published after a job. Whether a passkey PIN is set
    /// is read from disk only when the unlock session or vault key changed,
    /// or after the PIN itself was set or removed.
    fn published(&mut self, warning: Option<String>) -> Published {
        let session = &self.session;
        let pin_set = match (session.epoch(), session.passkey_pin_scope()) {
            (Some(epoch), Some(scope)) => match &self.pin {
                Some(cached) if cached.epoch == epoch && cached.scope == scope => cached.set,
                _ => {
                    let set = session.passkey_pin(&crate::file::data_dir());
                    self.pin = Some(PinCache { epoch, scope, set });
                    set
                }
            },
            _ => {
                self.pin = None;
                false
            }
        };
        Published {
            session: session.session_id(),
            revision: session.vault().map(Vault::vault_revision),
            can_confirm: pin_set || session.password_check(),
            pin_set,
            warning,
        }
    }
    fn receipt(&self, id: &str) -> OperationReceipt {
        self.operations
            .iter()
            .find(|op| op.id == id)
            .map(|op| op.receipt.clone())
            .unwrap_or_else(|| OperationReceipt {
                operation_id: id.to_owned(),
                state: OperationState::Unknown,
                revision: None,
            })
    }
    fn remember(&mut self, operation: Operation) -> Result<(), &'static str> {
        if self.operations.len() >= RESULT_CAPACITY {
            // In-flight effects must not fall out of the deduplication window.
            let Some(index) = self
                .operations
                .iter()
                .position(|op| op.receipt.state != OperationState::Pending)
            else {
                return Err("Too many operations awaiting reconciliation");
            };
            self.operations.remove(index);
        }
        self.operations.push_back(operation);
        Ok(())
    }
    fn complete(&mut self, id: &str, reply: &mut Option<RpcResponse>, external: bool) {
        let revision = self.session.vault().map(Vault::vault_revision);
        if let Some(operation) = self.operations.iter_mut().find(|op| op.id == id) {
            let code = reply.as_ref().map_or(0, |r| r.code);
            operation.receipt.state = if code == ResponseCode::Durability as i32 {
                OperationState::CommittedDurabilityUnknown
            } else if code == ResponseCode::Success as i32 {
                OperationState::Committed
            } else if external {
                OperationState::Unknown
            } else {
                OperationState::Failed
            };
            operation.receipt.revision = revision;
            operation.epoch = self.session.epoch();
            // Retain small mutation results, particularly consumed HOTP codes.
            // Details/reports can be large and are recoverable through reads;
            // retain their receipt rather than multiplying secret snapshots.
            operation.reply = reply.as_mut().and_then(|response| {
                response.operation = Some(operation.receipt.clone());
                let size = match &response.payload {
                    ResponsePayload::Message(message) => message.len(),
                    ResponsePayload::Authenticator(code) => code.code.len() + code.mode.len(),
                    ResponsePayload::Vault(vault) => vault.vault_file.len(),
                    ResponsePayload::CreatedVault(vault) => {
                        vault.vault_file.len()
                            + vault.session_id.as_ref().map_or(0, String::len)
                            + vault.open_error.as_ref().map_or(0, String::len)
                    }
                    ResponsePayload::Operation(receipt) => receipt.operation_id.len(),
                    _ => return None,
                };
                (size + 512 <= RESULT_BYTES).then(|| {
                    // Deltas are disposable metadata, not part of retry receipts,
                    // so set them aside rather than cloning them with the reply.
                    let changes = response.changes.take();
                    let retained = response.clone();
                    response.changes = changes;
                    retained
                })
            });
        }
    }
    fn execute(
        &mut self,
        state: ConnectionState,
        mut request: RequestEnvelope,
    ) -> outcome::CommandOutcome {
        if let Err(error) = request.validate() {
            return one(RpcResponse::message(ResponseCode::InvalidInput, error));
        }
        if let ServerCommand::OperationStatus(id) = &request.command {
            return one(RpcResponse::success(ResponsePayload::Operation(
                self.receipt(id),
            )));
        }
        if state.stopping.load(Ordering::Acquire) {
            return one(RpcResponse::message(
                ResponseCode::Failure,
                "Server is stopping.",
            ));
        }
        if !crate::operations::expected_session_matches(
            self.session.session_id().as_deref(),
            request.expected_session.as_deref(),
        ) {
            return one(RpcResponse::message(
                ResponseCode::Conflict,
                crate::operations::SESSION_CHANGED,
            ));
        }
        let operation_id = request.operation_id.take();
        let fingerprint = operation_id.as_ref().map(|_| {
            let mut bytes = crate::secret::SecretBuffer::default();
            rmp_serde::encode::write_named(
                &mut bytes,
                &(
                    &request.command,
                    request.expected_revision,
                    &request.expected_session,
                ),
            )
            .expect("commands serialize");
            *blake3::keyed_hash(&self.fingerprint_key, &bytes).as_bytes()
        });
        if let (Some(id), Some(fingerprint)) = (&operation_id, fingerprint) {
            if let Some(previous) = self.operations.iter().find(|op| op.id == *id) {
                if previous.vault_id.is_some()
                    && self.session.vault().is_some()
                    && previous.vault_id != self.session.vault().map(Vault::vault_id)
                {
                    return one(RpcResponse::message(
                        ResponseCode::Conflict,
                        "Operation belongs to a different vault",
                    ));
                }
                if previous.fingerprint != fingerprint {
                    return one(RpcResponse::message(
                        ResponseCode::Conflict,
                        "Operation ID was already used for different arguments",
                    ));
                }
                if previous.reply.is_none() {
                    return one(RpcResponse::success(ResponsePayload::Operation(
                        previous.receipt.clone(),
                    )));
                }
                return outcome::CommandOutcome {
                    reply: previous.reply.clone(),
                    effect: CommandEffect::None,
                    ..Default::default()
                };
            }
            let receipt = OperationReceipt {
                operation_id: id.clone(),
                state: OperationState::Pending,
                revision: None,
            };
            if let Err(error) = self.remember(Operation {
                id: id.clone(),
                vault_id: self.session.vault().map(Vault::vault_id),
                fingerprint,
                receipt,
                reply: None,
                epoch: self.session.epoch(),
            }) {
                return one(RpcResponse::message(ResponseCode::Conflict, error));
            }
        }
        if let Some(expected) = request.expected_revision
            && !crate::operations::expected_revision_matches(
                self.session.vault(),
                &request.command,
                expected,
            )
        {
            let mut rejected = one(RpcResponse::message(
                ResponseCode::Conflict,
                "Item changed since it was opened; reopen it before continuing",
            ));
            // The session is unchanged: say so, so clients keep unsaved edits for
            // review rather than treating the conflict as a relock.
            rejected.session_id = self.session.session_id();
            if let Some(response) = rejected.reply.as_mut() {
                response.session_id = rejected.session_id.clone();
            }
            if let Some(id) = operation_id.as_ref() {
                self.complete(id, &mut rejected.reply, false);
            }
            return rejected;
        }
        let mutating = request.command.is_mutation();
        if matches!(request.command, ServerCommand::SetPasskeyPin(_)) {
            self.pin = None;
        }
        if mutating {
            let _ = self.session.with_unlocked(|vault, _| {
                vault.reset_mutation_changes();
                Ok(())
            });
        }
        let before = self.session.epoch();
        let before_revision = self.session.vault().map(Vault::vault_revision);
        let mut result = execute_command(state, request.command, &mut self.session);
        debug_assert!(
            mutating
                || before != self.session.epoch()
                || before_revision == self.session.vault().map(Vault::vault_revision),
            "read-only command changed the vault revision"
        );
        result.session_id = self.session.session_id();
        if let Some(response) = result.reply.as_mut() {
            response.session_id = result.session_id.clone();
            response.vault_revision = self.session.vault().map(Vault::vault_revision);
            response.changes = if mutating {
                self.session.vault().and_then(Vault::mutation_changes)
            } else {
                None
            };
        }
        if let Some(id) = operation_id {
            if matches!(
                result.effect,
                CommandEffect::None | CommandEffect::StopServer
            ) {
                self.complete(&id, &mut result.reply, false);
            } else {
                let receipt = self.receipt(&id);
                if let Some(response) = result.reply.as_mut() {
                    response.operation = Some(receipt.clone());
                }
            }
        }
        result
    }
}
fn one(response: RpcResponse) -> outcome::CommandOutcome {
    outcome::CommandOutcome {
        reply: Some(response),
        effect: CommandEffect::None,
        ..Default::default()
    }
}

/// Nonsecret worker state, published after every job and read as one
/// snapshot by status, the SSH agent, passkey waits, and deferred work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Published {
    pub session: Option<String>,
    pub revision: Option<u64>,
    /// The unlocked vault can confirm a person for a passkey request: it has
    /// a master password or a passkey PIN on this device.
    pub can_confirm: bool,
    /// A passkey PIN is set for the unlocked vault on this device.
    pub pin_set: bool,
    /// Background warning, such as a lock cleanup or trash purge failure.
    pub warning: Option<String>,
}

/// The worker task's senders. Only the task writes them, so subscribers see
/// the channels close when the worker ends.
struct Publisher {
    published: watch::Sender<Published>,
    sessions: watch::Sender<Option<String>>,
    revisions: watch::Sender<Option<u64>>,
}
impl Publisher {
    /// The snapshot is stored first: a receiver woken by the session or
    /// revision watch must already read the new state through `session_id()`
    /// and friends, or it could act on the old one and miss the change.
    fn publish(&self, state: Published) {
        let (session, revision) = (state.session.clone(), state.revision);
        publish(&self.published, state);
        publish(&self.sessions, session);
        publish(&self.revisions, revision);
    }
}

/// Stores `value` and wakes receivers only when it differs from the current one.
fn publish<T: PartialEq>(sender: &watch::Sender<T>, value: T) {
    sender.send_if_modified(|current| {
        let changed = *current != value;
        if changed {
            *current = value;
        }
        changed
    });
}

type Warning = Arc<Mutex<Option<String>>>;

/// The one lock path behind the inactivity deadline, OS lock events, and
/// [`VaultWorker::lock`]. With `warning`, a cleanup failure is recorded under
/// its label; locking an open session also retires an older warning, while a
/// lock that finds the vault already locked leaves unrelated warnings alone.
/// The worker's common post-job path then discards retained results and
/// publishes the locked state.
fn lock_action(warning: Option<(Warning, &'static str)>) -> Action {
    Box::new(move |owner| {
        let was_locked = owner.session.is_locked();
        let result = lock_session(&mut owner.session);
        if let Some((background, label)) = warning {
            let mut current = background.blocking_lock();
            match &result {
                Err(error) => *current = Some(format!("{label}: {error}")),
                Ok(()) if !was_locked => *current = None,
                Ok(()) => {}
            }
        }
        one(match result {
            Ok(()) => RpcResponse::message(ResponseCode::Success, "Vault locked."),
            Err(error) => RpcResponse::message(ResponseCode::Failure, error.to_string()),
        })
    })
}

/// A job nobody waits for, such as an automatic lock.
fn unattended(action: Action) -> Job {
    Job {
        action,
        reply: oneshot::channel().0,
        activity: false,
    }
}

#[derive(Clone)]
pub(super) struct VaultWorker {
    normal: mpsc::Sender<Job>,
    control: mpsc::Sender<Job>,
    published: watch::Receiver<Published>,
    sessions: watch::Receiver<Option<String>>,
    revisions: watch::Receiver<Option<u64>>,
    background: Warning,
    cloud_warning: Arc<watch::Sender<Option<String>>>,
}
impl VaultWorker {
    /// Session and vault-revision receivers. The worker notifies only when a
    /// value changes. [`Self::subscribe`] covers all published state.
    pub(super) fn changes(
        &self,
    ) -> (
        watch::Receiver<Option<String>>,
        watch::Receiver<Option<u64>>,
    ) {
        (self.sessions.clone(), self.revisions.clone())
    }
    /// Every published change, including the background warning.
    pub(super) fn subscribe(&self) -> watch::Receiver<Published> {
        self.published.clone()
    }
    /// Cloud sync warning changes.
    pub(super) fn cloud_warnings(&self) -> watch::Receiver<Option<String>> {
        self.cloud_warning.subscribe()
    }
    /// The current published state; locked once the worker has stopped.
    pub(super) fn published(&self) -> Published {
        self.read(Published::clone)
    }
    fn read<T>(&self, read: impl FnOnce(&Published) -> T) -> T {
        if self.published.has_changed().is_err() {
            read(&Published::default())
        } else {
            read(&self.published.borrow())
        }
    }
    pub fn start(session: VaultSession, timeout: Arc<AtomicU64>, background: Warning) -> Self {
        let (normal_tx, mut normal) = mpsc::channel::<Job>(QUEUE_CAPACITY);
        let (control_tx, mut control) = mpsc::channel::<Job>(CONTROL_CAPACITY);
        let mut owner = Owner::new(session);
        let initial = owner.published(background.try_lock().ok().and_then(|w| w.clone()));
        let (sessions_tx, sessions) = watch::channel(initial.session.clone());
        let (revisions_tx, revisions) = watch::channel(initial.revision);
        let (published_tx, published) = watch::channel(initial);
        let publisher = Publisher {
            published: published_tx,
            sessions: sessions_tx,
            revisions: revisions_tx,
        };
        let task_background = background.clone();
        tokio::spawn(async move {
            let mut owner = Some(owner);
            let mut deadline: Option<tokio::time::Instant> = None;
            loop {
                let far_future =
                    tokio::time::Instant::now() + Duration::from_secs(365 * 24 * 60 * 60);
                let job = tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(deadline.unwrap_or(far_future)), if deadline.is_some() => {
                        unattended(lock_action(Some((
                            task_background.clone(),
                            "Automatic lock cleanup warning",
                        ))))
                    }
                    job = control.recv() => match job { Some(job) => job, None => break },
                    job = normal.recv() => match job { Some(job) => job, None => break },
                };
                let Job {
                    action,
                    reply,
                    activity,
                } = job;
                let mut current = owner.take().expect("worker owns its session between jobs");
                let background = task_background.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let epoch = current.session.epoch();
                    let outcome = action(&mut current);
                    if current.session.epoch() != epoch {
                        current.clear_results();
                    }
                    let state = current.published(background.blocking_lock().clone());
                    (current, outcome, state)
                })
                .await;
                let Ok((returned, outcome, state)) = result else {
                    let _ = reply.send(one(RpcResponse::message(
                        ResponseCode::Failure,
                        "Vault worker failed; session discarded",
                    )));
                    publisher.publish(Published::default());
                    break;
                };
                let locked = state.session.is_none();
                publisher.publish(state);
                owner = Some(returned);
                if locked {
                    deadline = None;
                } else if activity {
                    let seconds = timeout.load(Ordering::Acquire);
                    // Configured seconds cover the full u64 range. A deadline
                    // beyond the monotonic clock's range cannot expire during
                    // this process, but must not panic and discard the worker.
                    deadline = (seconds > 0)
                        .then(|| {
                            tokio::time::Instant::now().checked_add(Duration::from_secs(seconds))
                        })
                        .flatten();
                }
                let _ = reply.send(outcome);
            }
            // Dropping owner discards all keys and vault data. Clipboard cleanup
            // is independent of whether shutdown can write the vault file.
            drop(owner);
            let _ = tokio::task::spawn_blocking(crate::clipboard::clear_owned).await;
        });
        Self {
            normal: normal_tx,
            control: control_tx,
            published,
            sessions,
            revisions,
            background,
            cloud_warning: Arc::new(watch::Sender::new(None)),
        }
    }
    /// (can confirm a passkey request, a passkey PIN is set) for the unlocked vault.
    pub fn passkey_confirmation(&self) -> (bool, bool) {
        self.read(|state| (state.can_confirm, state.pin_set))
    }
    pub fn vault_revision(&self) -> Option<u64> {
        self.read(|state| state.revision)
    }
    pub async fn cloud_warning(&self) -> Option<String> {
        self.cloud_warning.borrow().clone()
    }
    pub async fn set_cloud_warning(&self, warning: Option<String>) {
        publish(&self.cloud_warning, warning);
    }
    #[cfg(test)]
    pub fn is_locked(&self) -> bool {
        self.session_id().is_none()
    }
    pub fn session_id(&self) -> Option<String> {
        self.read(|state| state.session.clone())
    }
    /// Resolves once `session` is no longer open or, when `revision` is
    /// given, the vault is no longer at that revision (or the worker stopped).
    pub(super) fn invalidated(
        &self,
        session: Option<String>,
        revision: Option<u64>,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut published = self.published.clone();
        async move {
            let _ = published
                .wait_for(|state| {
                    session.is_none()
                        || state.session != session
                        || revision.is_some_and(|revision| state.revision != Some(revision))
                })
                .await;
        }
    }
    /// Resolves once unlock `session` ends.
    pub(super) fn session_ended(
        &self,
        session: String,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        self.invalidated(Some(session), None)
    }
    async fn submit(
        &self,
        priority: bool,
        activity: bool,
        action: Action,
    ) -> outcome::CommandOutcome {
        let (reply, receive) = oneshot::channel();
        let job = Job {
            action,
            reply,
            activity,
        };
        let sender = if priority {
            &self.control
        } else {
            &self.normal
        };
        if sender.send(job).await.is_err() {
            return one(RpcResponse::message(
                ResponseCode::Failure,
                "Vault worker is unavailable",
            ));
        }
        receive.await.unwrap_or_else(|_| {
            one(RpcResponse::message(
                ResponseCode::Failure,
                "Vault worker stopped before replying",
            ))
        })
    }
    pub async fn execute(
        &self,
        state: ConnectionState,
        request: RequestEnvelope,
    ) -> outcome::CommandOutcome {
        let priority = matches!(
            request.command,
            ServerCommand::Lock(_) | ServerCommand::Kill | ServerCommand::OperationStatus(_)
        );
        let activity = request.command.extends_unlock();
        self.submit(
            priority,
            activity,
            Box::new(move |owner| owner.execute(state, request)),
        )
        .await
    }
    #[cfg(test)]
    pub(super) fn pending_jobs(&self, priority: bool) -> usize {
        if priority {
            CONTROL_CAPACITY - self.control.capacity()
        } else {
            QUEUE_CAPACITY - self.normal.capacity()
        }
    }
    pub async fn with_session<T: Send + 'static>(
        &self,
        action: impl FnOnce(&mut VaultSession) -> T + Send + 'static,
    ) -> Result<T, String> {
        let (send, receive) = oneshot::channel();
        let outcome = self
            .submit(
                false,
                false,
                Box::new(move |owner| {
                    let result = action(&mut owner.session);
                    let _ = send.send(result);
                    outcome::CommandOutcome::default()
                }),
            )
            .await;
        receive.await.map_err(|_| {
            outcome
                .reply
                .as_ref()
                .map(RpcResponse::error_message)
                .unwrap_or_else(|| "Vault worker stopped before completing the operation".into())
        })
    }
    pub async fn finish_external(
        &self,
        mut result: outcome::CommandOutcome,
        operation_id: Option<String>,
    ) -> outcome::CommandOutcome {
        self.submit(
            false,
            false,
            Box::new(move |owner| {
                // Revalidate on the owner queue. A lock or another unlock while
                // network work was in flight must discard its old payload.
                if owner.session.session_id() != result.session_id {
                    result.reply = None;
                    outcome::respond_conflict(
                        "Unlock session changed; reopen the selection before continuing",
                        &mut result.reply,
                    );
                }
                if let Some(response) = result.reply.as_mut() {
                    response.session_id = result.session_id.clone();
                }
                if let Some(id) = operation_id {
                    owner.complete(&id, &mut result.reply, true);
                }
                result
            }),
        )
        .await
    }
    pub async fn lock(&self) -> outcome::CommandOutcome {
        self.submit(true, false, lock_action(None)).await
    }
    /// Locks from an OS event, recording a cleanup failure as the background
    /// warning. A lock that finds the vault already locked changes nothing
    /// but repeats the clipboard cleanup.
    pub fn system_lock_handler(&self) -> Arc<dyn Fn() + Send + Sync> {
        let control = self.control.clone();
        let background = self.background.clone();
        Arc::new(move || {
            let action = lock_action(Some((background.clone(), "System lock cleanup warning")));
            // OS callbacks are blocking monitor threads. Use a bounded control
            // mailbox and never take ownership of the session from this thread.
            let _ = control.blocking_send(unattended(action));
        })
    }
    /// Whether a session is open, for OS monitors that poll: they idle while
    /// locked. It is published state, so it never waits for the worker.
    pub fn unlocked_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        let handle = self.clone();
        Arc::new(move || handle.read(|state| state.session.is_some()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    fn live() -> VaultSession {
        VaultSession::unlock(
            Vault::memory(),
            VaultCredentials::Session {
                encryption_key: [42; 32],
                salt: [42; 16],
                kdf: 1,
                memory_kib: 8192,
                iterations: 1,
                parallelism: 1,
            },
        )
    }
    fn worker() -> VaultWorker {
        VaultWorker::start(
            live(),
            Arc::new(AtomicU64::new(1)),
            Arc::new(Mutex::new(None)),
        )
    }
    #[tokio::test]
    async fn maximum_inactivity_timeout_keeps_the_worker_available() {
        let worker = VaultWorker::start(
            live(),
            Arc::new(AtomicU64::new(u64::MAX)),
            Arc::new(Mutex::new(None)),
        );
        worker
            .submit(
                false,
                true,
                Box::new(|_| outcome::CommandOutcome::default()),
            )
            .await;
        assert!(
            !worker
                .with_session(|session| session.is_locked())
                .await
                .unwrap()
        );
        assert!(!worker.is_locked());
    }

    #[tokio::test]
    async fn status_receivers_wake_only_when_session_or_revision_changes() {
        let worker = VaultWorker::start(
            live(),
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
        );
        let (mut sessions, mut revisions) = worker.changes();
        sessions.mark_unchanged();
        revisions.mark_unchanged();
        worker.with_session(|_| ()).await.unwrap();
        assert!(!sessions.has_changed().unwrap());
        assert!(!revisions.has_changed().unwrap());
        worker.with_session(VaultSession::lock).await.unwrap();
        assert!(sessions.has_changed().unwrap());
        assert!(revisions.has_changed().unwrap());
        assert_eq!(*sessions.borrow_and_update(), None);
        assert_eq!(*revisions.borrow_and_update(), None);
    }
    #[tokio::test]
    async fn lock_deadline_is_not_extended_by_passive_jobs() {
        let worker = worker();
        worker
            .submit(
                false,
                true,
                Box::new(|_| outcome::CommandOutcome::default()),
            )
            .await;
        let started = tokio::time::Instant::now();
        while started.elapsed() < Duration::from_millis(1150) {
            worker
                .submit(
                    true,
                    false,
                    Box::new(|_| outcome::CommandOutcome::default()),
                )
                .await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            worker
                .with_session(|session| session.is_locked())
                .await
                .unwrap()
        );
        assert!(worker.is_locked());
    }
    #[tokio::test]
    async fn inactivity_lock_takes_the_common_path_and_publishes_everything() {
        let background: Warning = Arc::new(Mutex::new(None));
        let worker =
            VaultWorker::start(live(), Arc::new(AtomicU64::new(1)), Arc::clone(&background));
        let (mut sessions, mut revisions) = worker.changes();
        let mut published = worker.subscribe();
        sessions.mark_unchanged();
        revisions.mark_unchanged();
        published.mark_unchanged();
        // A small retained mutation result from the unlocked session.
        worker
            .submit(
                false,
                true,
                Box::new(|owner| {
                    owner
                        .remember(Operation {
                            id: "hotp".into(),
                            vault_id: None,
                            fingerprint: [0; 32],
                            receipt: OperationReceipt {
                                operation_id: "hotp".into(),
                                state: OperationState::Pending,
                                revision: None,
                            },
                            reply: None,
                            epoch: None,
                        })
                        .unwrap();
                    let mut reply = Some(RpcResponse::message(
                        ResponseCode::Success,
                        "synthetic result",
                    ));
                    owner.complete("hotp", &mut reply, false);
                    assert!(owner.operations[0].reply.is_some());
                    outcome::CommandOutcome::default()
                }),
            )
            .await;
        *background.lock().await = Some("stale warning".into());
        tokio::time::timeout(Duration::from_secs(5), sessions.changed())
            .await
            .expect("the deadline locks")
            .unwrap();
        assert!(
            revisions.has_changed().unwrap(),
            "the deadline lock publishes the revision too"
        );
        assert_eq!(*revisions.borrow_and_update(), None);
        let state = published.borrow_and_update().clone();
        assert_eq!(state, Published::default(), "a clean lock retires warnings");
        assert_eq!(*background.lock().await, None);
        let retained = worker
            .with_session(|session| session.is_locked())
            .await
            .unwrap();
        assert!(retained);
        let reply = worker
            .submit(
                false,
                false,
                Box::new(|owner| {
                    assert!(owner.operations[0].reply.is_none(), "results cleared");
                    outcome::CommandOutcome::default()
                }),
            )
            .await;
        assert!(reply.reply.is_none());
    }

    #[test]
    fn passkey_pin_file_is_read_only_when_the_session_key_or_pin_changes() {
        let _file = crate::vault::passkey_pin::TEST_FILE.blocking_lock();
        crate::file::init_test_data_dir();
        let dir = crate::file::data_dir();
        let mut owner = Owner::new(live());
        assert!(!owner.published(None).pin_set);
        let (id, key) = (owner.session.vault().unwrap().vault_id(), [42u8; 32]);
        // Written behind the cache's back: still the cached answer.
        crate::vault::passkey_pin::set_for_tests(&dir, &id, &key, Some("246810")).unwrap();
        let cached = owner.published(None);
        assert!(!cached.pin_set);
        // SetPasskeyPin drops the cache, as does a new session or key.
        owner.pin = None;
        let state = owner.published(None);
        assert!(state.pin_set && state.can_confirm);
        crate::vault::passkey_pin::set_for_tests(&dir, &id, &key, None).unwrap();
        owner.session = live();
        assert!(!owner.published(None).pin_set, "a new session rereads");
        owner.session.lock();
        assert_eq!(owner.published(None), Published::default());
        assert!(owner.pin.is_none());
    }

    #[tokio::test]
    async fn queued_control_is_processed_before_ordinary_work() {
        let worker = worker();
        let (started, ready) = oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let handle = worker.clone();
        let blocked = tokio::spawn(async move {
            handle
                .with_session(move |_| {
                    started.send(()).unwrap();
                    wait.recv().unwrap();
                })
                .await
        });
        ready.await.unwrap();
        let order = Arc::new(StdMutex::new(Vec::new()));
        let handle = worker.clone();
        let normal_order = order.clone();
        let normal = tokio::spawn(async move {
            handle
                .submit(
                    false,
                    false,
                    Box::new(move |_| {
                        normal_order.lock().unwrap().push("normal");
                        outcome::CommandOutcome::default()
                    }),
                )
                .await
        });
        let handle = worker.clone();
        let control_order = order.clone();
        let control = tokio::spawn(async move {
            handle
                .submit(
                    true,
                    false,
                    Box::new(move |_| {
                        control_order.lock().unwrap().push("control");
                        outcome::CommandOutcome::default()
                    }),
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while worker.normal.capacity() == QUEUE_CAPACITY
                || worker.control.capacity() == CONTROL_CAPACITY
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        release.send(()).unwrap();
        blocked.await.unwrap().unwrap();
        normal.await.unwrap();
        control.await.unwrap();
        assert_eq!(*order.lock().unwrap(), ["control", "normal"]);
    }
    #[test]
    fn locking_discards_cached_secrets_but_keeps_nonsecret_receipts() {
        let mut owner = Owner::new(live());
        owner
            .remember(Operation {
                id: "retained".into(),
                vault_id: None,
                fingerprint: [0; 32],
                receipt: OperationReceipt {
                    operation_id: "retained".into(),
                    state: OperationState::Committed,
                    revision: Some(1),
                },
                reply: Some(RpcResponse::success(ResponsePayload::Secret(
                    "synthetic-code".into(),
                ))),
                epoch: owner.session.epoch(),
            })
            .unwrap();
        owner.session.lock();
        owner.clear_results();
        assert!(owner.operations[0].reply.is_none());
        assert_eq!(owner.receipt("retained").state, OperationState::Committed);
    }
    #[test]
    fn in_flight_operations_are_never_evicted_and_external_errors_remain_unknown() {
        let mut owner = Owner::new(live());
        for i in 0..RESULT_CAPACITY {
            let id = format!("pending-{i}");
            owner
                .remember(Operation {
                    id: id.clone(),
                    vault_id: None,
                    fingerprint: [0; 32],
                    receipt: OperationReceipt {
                        operation_id: id,
                        state: OperationState::Pending,
                        revision: None,
                    },
                    reply: None,
                    epoch: None,
                })
                .unwrap();
        }
        assert!(
            owner
                .remember(Operation {
                    id: "overflow".into(),
                    vault_id: None,
                    fingerprint: [0; 32],
                    receipt: OperationReceipt {
                        operation_id: "overflow".into(),
                        state: OperationState::Pending,
                        revision: None
                    },
                    reply: None,
                    epoch: None,
                })
                .is_err()
        );
        let mut reply = Some(RpcResponse::message(
            ResponseCode::Failure,
            "Duo response lost",
        ));
        owner.complete("pending-0", &mut reply, true);
        assert_eq!(owner.receipt("pending-0").state, OperationState::Unknown);
        let mut large = Some(RpcResponse::message(
            ResponseCode::Success,
            "x".repeat(RESULT_BYTES + 1),
        ));
        owner.complete("pending-1", &mut large, false);
        assert_eq!(owner.receipt("pending-1").state, OperationState::Committed);
        assert!(
            owner.operations[1].reply.is_none(),
            "large results retain only a receipt"
        );
        assert!(
            matches!(&large.as_ref().unwrap().payload,ResponsePayload::Message(message) if message.len()==RESULT_BYTES+1),
            "the original reply is still delivered intact"
        );
    }
}
