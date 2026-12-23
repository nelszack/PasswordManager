//! Desktop host for the shared sync engine. Network transfers never hold the
//! vault owner or extend its unlock timeout.
use super::*;
use crate::cloud::engine::{self, Bind, FileStamp, Snapshot, SyncHost};
use crate::cloud::{Binding, CloudClient, binding};
use crate::config::try_read_config;
use crate::file::{config_dir, data_dir};
use std::path::PathBuf;
static SYNC: Mutex<()> = Mutex::const_new(());
struct AbortTask(tokio::task::JoinHandle<()>);
impl Drop for AbortTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl SyncHost for DesktopHost<'_> {
    fn client(&self) -> impl std::future::Future<Output = Result<CloudClient, String>> + Send {
        client()
    }
    fn snapshot(&self) -> impl std::future::Future<Output = Result<Snapshot, String>> + Send {
        let snapshot = self.worker.with_session(|session| {
            let vault = session.vault().ok_or("Unlock a vault first")?;
            let id = session.session_id().ok_or(crate::protocol::VAULT_LOCKED)?;
            Snapshot::of(vault, id)
        });
        async move { snapshot.await? }
    }
    fn directory(&self) -> PathBuf {
        data_dir()
    }
}

/// Installs on the owner queue, so shutdown, lock, and unlock cannot interleave.
async fn install(host: &DesktopHost<'_>, download: engine::Download) -> Result<String, String> {
    let stopping = host.stopping.clone();
    host.worker
        .with_session(move |_| {
            if stopping.load(Ordering::Acquire) {
                return Err("Server is stopping; download was not installed".into());
            }
            download.install(&data_dir())
        })
        .await?
}

/// The local state automatic sync compares between checks, read without
/// decrypting or reading the vault file.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Probe {
    session: String,
    revision: u64,
    path: PathBuf,
    binding: Option<Binding>,
    configured_server: String,
    file: FileStamp,
}

impl Probe {
    /// The state a successful sync started after this probe left
    /// synchronized: its checkpoint and, if it replaced the vault, the new
    /// file. An edit made while the sync ran still differs from the result.
    /// `None` when the replaced file could not be inspected.
    fn after(mut self, synced: &engine::Synced) -> Option<Self> {
        self.binding = Some(synced.binding.clone());
        if let engine::Local::Replaced { revision, file } = synced.local {
            self.revision = revision;
            self.file = file?;
        }
        Some(self)
    }
}

/// The open session's sync path and the file each of its commits replaces,
/// asked of the worker once per session.
#[derive(Default)]
struct SessionPath(Option<(String, PathBuf, PathBuf)>);

impl SessionPath {
    async fn get(
        &mut self,
        worker: &VaultWorker,
        session: &str,
    ) -> Result<(PathBuf, PathBuf), String> {
        if let Some((known, path, committed)) = &self.0
            && known == session
        {
            return Ok((path.clone(), committed.clone()));
        }
        let (current, path, committed) = worker
            .with_session(|session| {
                let vault = session.vault().ok_or(crate::protocol::VAULT_LOCKED)?;
                Ok::<_, String>((
                    session.session_id().ok_or(crate::protocol::VAULT_LOCKED)?,
                    vault.sync_path()?,
                    vault.committed_file()?,
                ))
            })
            .await??;
        self.0 = Some((current.clone(), path.clone(), committed.clone()));
        if current != session {
            return Err("Unlock session changed".into());
        }
        Ok((path, committed))
    }
}

async fn probe(
    worker: &VaultWorker,
    paths: &mut SessionPath,
    configured_server: String,
) -> Result<Probe, String> {
    // Built from the worker's published session and revision, so a periodic
    // probe never queues work in front of a user or extension request.
    let session = worker.session_id().ok_or(crate::protocol::VAULT_LOCKED)?;
    let (path, committed) = paths.get(worker, &session).await?;
    let revision = worker
        .vault_revision()
        .ok_or(crate::protocol::VAULT_LOCKED)?;
    blocking(move || {
        Ok(Probe {
            session,
            revision,
            binding: binding(&path)?,
            configured_server,
            file: FileStamp::of(&committed).map_err(|e| e.to_string())?,
            path,
        })
    })
    .await
}
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}
async fn client() -> Result<CloudClient, String> {
    blocking(|| CloudClient::new(&try_read_config(&config_dir().join("config.toml"))?.sync)).await
}
pub(super) async fn command(
    worker: &VaultWorker,
    action: crate::cloud::Action,
    expected_session: Option<String>,
    stopping: Arc<AtomicBool>,
) -> Result<ResponsePayload, String> {
    use crate::cloud::Action;
    let ready = || {
        if stopping.load(Ordering::Acquire) {
            return Err("Server is stopping".to_owned());
        }
        if expected_session.is_some() && worker.session_id() != expected_session {
            return Err("Unlock session changed before sync could start".into());
        }
        Ok(())
    };
    // Listing only reads remote metadata, so it does not wait behind a transfer.
    if matches!(action, Action::List) {
        ready()?;
        return Ok(ResponsePayload::CloudVaults(client().await?.list().await?));
    }
    let _guard = SYNC.lock().await;
    ready()?;
    let host = DesktopHost { worker, stopping };
    let expected = expected_session.as_deref();
    let message = match action {
        // Handled by the early return above, before the sync lock is taken.
        Action::List => unreachable!("listed above without the sync lock"),
        Action::Pull(id) | Action::PullCopy(id) if !crate::cloud::valid_id(&id) => {
            return Err("Invalid cloud vault ID".into());
        }
        Action::Pull(id) => {
            downloaded(install(&host, engine::download(&host, &id, false).await?).await?)
        }
        Action::PullCopy(id) => {
            downloaded(install(&host, engine::download(&host, &id, true).await?).await?)
        }
        Action::Conflicts => {
            let expected = expected.ok_or("Unlock session changed before conflict review")?;
            return Ok(ResponsePayload::CloudConflicts(
                engine::review(&host, Some(expected)).await?,
            ));
        }
        Action::Resolve(resolution) => {
            let expected = expected.ok_or("Unlock session changed before conflict review")?;
            let resolved = engine::resolve(&host, Some(expected), resolution)
                .await
                .map_err(engine::SyncError::into_message)?;
            if resolved.synced {
                worker.set_cloud_warning(resolved.notice).await;
            }
            resolved.message
        }
        Action::Disable => {
            engine::set_enabled(&host, expected, false, Bind::Existing).await?;
            "Sync disabled for this vault".to_owned()
        }
        Action::Status => {
            let status = engine::status(&host, false).await?;
            let notice = status.notice;
            let message = match status.binding {
                Some(s) => format!(
                    "Vault: {}\nServer: {}\nEnabled: {}\nRemote version: {}\nLocal changes: {}",
                    s.vault_id,
                    s.server_url,
                    s.enabled,
                    s.version.as_deref().unwrap_or("not uploaded"),
                    status.local_changed,
                ),
                None if !crate::cloud::device_connected() => crate::cloud::NOT_CONNECTED.into(),
                None => NOT_BOUND_HINT.into(),
            };
            match notice {
                Some(notice) => format!("{message}\n{notice}"),
                None => message,
            }
        }
        Action::Check => check(&host).await?,
        Action::RecoveryCopies => {
            let (copies, notice) = worker
                .with_session(|session| {
                    let vault = session.vault().ok_or("Unlock a vault first")?;
                    let copies = pm_core::vault::recovery_copies(&data_dir(), vault)?;
                    Ok::<_, String>((
                        copies,
                        pm_core::cloud::recovery_notice(&data_dir(), session),
                    ))
                })
                .await??;
            match notice {
                Some(notice) => format!("{}\n{notice}", recovery_summary(&copies)),
                None => recovery_summary(&copies),
            }
        }
        Action::DismissNotice => {
            let dismissed = worker
                .with_session(|session| {
                    pm_core::cloud::dismiss_recovery_notice(&data_dir(), session, None)
                })
                .await??;
            clear_notice(worker).await;
            format!(
                "Dismissed the notice for {dismissed} recovery copies; they stay until you delete \
                 them."
            )
        }
        Action::DeleteRecoveryCopies => {
            // Under the sync lock, so no sync installs a copy meanwhile.
            let deleted = worker
                .with_session(|session| {
                    let vault = session.vault().ok_or("Unlock a vault first")?;
                    pm_core::vault::delete_recovery_copies(&data_dir(), vault)
                })
                .await??;
            clear_notice(worker).await;
            format!("Deleted {deleted} recovery copies of this vault.")
        }
        Action::Enable => engine::sync(&host, expected, Bind::Enable).await?,
        Action::Now => engine::sync(&host, expected, Bind::Existing)
            .await
            .map_err(|error| match error.as_str() {
                engine::NOT_BOUND => NOT_BOUND_HINT.to_owned(),
                _ => error,
            })?,
    };
    // The binding or local state may have changed: let automatic sync
    // re-arm its waiting download now rather than at its next check.
    KICK.notify_one();
    Ok(ResponsePayload::Message(message))
}

/// Drops the credential notice from the cloud warning, keeping any error.
async fn clear_notice(worker: &VaultWorker) {
    let warning = worker.cloud_warning().await.and_then(|warning| {
        warning
            .find(SYNC_WARNING)
            .map(|at| warning[at..].to_owned())
    });
    worker.set_cloud_warning(warning).await;
}

/// The open vault's recovery copies, and what keeping them means.
fn recovery_summary(copies: &[String]) -> String {
    if copies.is_empty() {
        return "This vault has no recovery copies on this device.".into();
    }
    format!(
        "{} recovery copies of this vault: {}. Each opens with the password or key file it was \
         saved under, which may be an earlier one; delete them once you no longer need them.",
        copies.len(),
        copies.join(", ")
    )
}

/// The engine's refusal for an unconnected vault, with the desktop's way to connect it.
const NOT_BOUND_HINT: &str =
    "This vault is not connected to sync; turn it on in Settings > Sync or run pm sync enable";

fn downloaded(filename: String) -> String {
    format!(
        "Downloaded encrypted vault as {filename}. Unlock it with its existing password or \
         external key."
    )
}

async fn check(host: &DesktopHost<'_>) -> Result<String, String> {
    let status = engine::status(host, true).await?;
    let state = status.binding.ok_or(if crate::cloud::device_connected() {
        NOT_BOUND_HINT
    } else {
        crate::cloud::NOT_CONNECTED
    })?;
    if !state.enabled {
        return Err("Sync is disabled for this vault".into());
    }
    let remote_changed = status.remote.as_ref().map(|v| &v.version) != state.version.as_ref();
    Ok(format!(
        "Local changes: {}\nCloud changes: {remote_changed}\nCloud vault exists: {}",
        status.local_changed,
        status.remote.is_some()
    ))
}
/// How long the waiting downloads of [`remote_watch`] ask the server to
/// hold them.
#[derive(Clone, Copy, Debug)]
struct Waits {
    /// The normal wait: the server's maximum.
    long: Duration,
    /// The fallback after a long wait was cut off before its end.
    short: Duration,
    /// How long the fallback lasts before a long wait is tried again.
    retry_long: Duration,
}

impl Waits {
    const SERVER: Self = Self {
        long: crate::cloud::WAIT,
        short: SHORT_WAIT,
        retry_long: LONG_WAIT_RETRY,
    };
}

/// Waits for the cloud copy of the armed vault to change, one waiting
/// download (`Prefer: wait`) at a time, and hands each change to the sync
/// loop through `found`. A disarmed receiver owns no pending request: a new
/// binding (or none) cancels the request in flight before credentials for
/// the next one are loaded.
///
/// `wait(binding, known, wait)` resolves to `None` when the cloud stayed at
/// `known` for `wait`, or to the new cloud version (`None` when the vault is
/// gone) and what was downloaded.
///
/// - A wait that ends without progress after at least `waits.short` but
///   before its end was cut by something in between, typically a reverse
///   proxy's idle timeout: the watcher waits `waits.short` at a time for
///   `waits.retry_long`, then tries a long wait again. That is not a failure.
/// - An answer in less than half the wait without progress (a server that
///   does not hold requests) is paced like a failure, so it never becomes a
///   request loop.
/// - `resumed()` resolves after the computer was suspended and resumed: the
///   connection may not have survived, so the wait starts again at once.
async fn remote_watch<T, F, Fut, R, RFut>(
    mut armed: tokio::sync::watch::Receiver<Option<Binding>>,
    found: Arc<std::sync::Mutex<Option<T>>>,
    wake: Arc<tokio::sync::Notify>,
    waits: Waits,
    wait: F,
    resumed: R,
) where
    F: Fn(Binding, String, Duration) -> Fut,
    Fut: std::future::Future<Output = Result<Option<(Option<String>, T)>, String>>,
    R: Fn() -> RFut,
    RFut: std::future::Future<Output = ()>,
{
    let mut watched: Option<Binding> = None;
    // The newest version seen, so a change the sync loop could not apply
    // (a conflict) is reported once, not on every request.
    let mut known = None;
    let mut failures = 0u32;
    // Until when waits are short after a long one was cut off.
    let mut short_until: Option<tokio::time::Instant> = None;
    loop {
        let current = armed.borrow_and_update().clone();
        if current != watched {
            known = current.as_ref().and_then(|binding| binding.version.clone());
            watched = current;
            failures = 0;
        }
        let (Some(binding), Some(version)) = (watched.clone(), known.clone()) else {
            // Nothing uploaded yet (or gone): the next sync publishes a version.
            if armed.changed().await.is_err() {
                return;
            }
            continue;
        };
        let started = tokio::time::Instant::now();
        let requested = match short_until {
            Some(until) if started < until => waits.short,
            _ => waits.long,
        };
        let result = tokio::select! {
            changed = armed.changed() => {
                if changed.is_err() { return; }
                continue;
            }
            () = resumed() => continue,
            result = wait(binding, version.clone(), requested) => result,
        };
        let backoff = |failures: &mut u32| {
            *failures = failures.saturating_add(1);
            WATCH_RETRY
                .saturating_mul(1 << (*failures).min(8))
                .min(MAX_BACKOFF)
        };
        let elapsed = started.elapsed();
        let progressed =
            matches!(&result, Ok(Some((next, _))) if next.as_deref() != Some(version.as_str()));
        if !progressed && requested > waits.short && elapsed >= waits.short && elapsed < requested {
            short_until = Some(tokio::time::Instant::now() + waits.retry_long);
            failures = 0;
            continue;
        }
        let quick = elapsed < requested / 2;
        let pause = match result {
            Ok(None) if quick => backoff(&mut failures),
            Ok(None) => {
                failures = 0;
                continue;
            }
            Ok(Some(_)) if quick && !progressed => backoff(&mut failures),
            Ok(Some((next, payload))) => {
                failures = 0;
                let gone = next.is_none();
                // Not a change for the sync loop when it already synchronized it.
                let synced = armed
                    .borrow()
                    .as_ref()
                    .is_some_and(|binding| binding.version.is_some() && binding.version == next);
                known = next;
                if !synced {
                    *found.lock().unwrap_or_else(|e| e.into_inner()) = Some(payload);
                    wake.notify_one();
                }
                if !gone {
                    continue;
                }
                MAX_BACKOFF
            }
            Err(_) => backoff(&mut failures),
        };
        tokio::select! {
            changed = armed.changed() => { if changed.is_err() { return; } }
            _ = tokio::time::sleep(pause) => {}
        }
    }
}

/// Resolves after the computer was suspended and resumed: the wall clock
/// then moves ahead of the monotonic clock, which stops while suspended
/// (Linux, macOS). Elsewhere a connection lost meanwhile is still noticed by
/// keepalive. A forward jump of the wall clock looks the same, and only
/// restarts a wait.
async fn suspend_resumed() {
    loop {
        let (wall, monotonic) = (std::time::SystemTime::now(), tokio::time::Instant::now());
        tokio::time::sleep(SUSPEND_CHECK).await;
        let wall = std::time::SystemTime::now()
            .duration_since(wall)
            .unwrap_or_default();
        if wall > monotonic.elapsed() + SUSPEND_CHECK {
            return;
        }
    }
}

/// How often [`suspend_resumed`] compares the clocks.
const SUSPEND_CHECK: Duration = Duration::from_secs(15);
/// The wait after a long one was cut off before its end; most reverse
/// proxies allow at least 60 s for an idle request.
const SHORT_WAIT: Duration = Duration::from_secs(25);
/// How long waits stay short before a long one is tried again.
const LONG_WAIT_RETRY: Duration = Duration::from_secs(60 * 60);

/// First pause after a failed waiting download; doubles per failure.
const WATCH_RETRY: Duration = Duration::from_secs(5);
/// How often the loop looks for local changes made by other processes. A
/// local check only stats the vault file: no network request.
const LOCAL_RECHECK: Duration = Duration::from_secs(25);
/// First retry after a failed sync; doubles per failure. A healthy loop
/// makes no request of its own: the waiting download reports cloud changes.
const RETRY: Duration = Duration::from_secs(30);
/// Upper bound for the backoff after repeated transient failures.
const MAX_BACKOFF: Duration = Duration::from_secs(15 * 60);
/// A stuck sync is retried in full at least this often, even when neither
/// copy reported a change, in case a failure was misclassified.
const STUCK_FULL_RETRY: Duration = Duration::from_secs(30 * 60);

/// Failure memory for automatic sync. A stuck failure (conflict, undecryptable
/// or rolled-back cloud copy) cannot succeed until either copy changes, so it
/// is not repeated while both stay the same. Other failures back off.
#[derive(Default)]
struct Retry {
    failures: u32,
    stuck: Option<(engine::Stuck, std::time::Instant)>,
}

impl Retry {
    /// Minimum time between retries of a failed sync.
    fn delay(&self) -> Duration {
        let factor = 1u32 << self.failures.min(10);
        RETRY.saturating_mul(factor).min(MAX_BACKOFF)
    }
    /// Whether a sync with no new local or cloud change is due.
    fn due(&self, since_last: Duration, now: std::time::Instant) -> bool {
        match &self.stuck {
            // Only a change can unstick it, but retry in full occasionally.
            Some(_) => self.stuck(now).is_none(),
            None => self.failures > 0 && since_last >= self.delay(),
        }
    }
    fn record<T>(&mut self, result: &Result<T, engine::SyncError>, now: std::time::Instant) {
        match result {
            Ok(_) => *self = Self::default(),
            Err(engine::SyncError {
                stuck: Some(stuck), ..
            }) => {
                self.failures = 0;
                self.stuck = Some((stuck.clone(), now));
            }
            Err(_) => {
                self.failures = self.failures.saturating_add(1);
                self.stuck = None;
            }
        }
    }
    /// When the backoff after a failed sync that ended at `last_sync` ends;
    /// `None` without a failure.
    fn backoff_end(&self, last_sync: Option<tokio::time::Instant>) -> Option<tokio::time::Instant> {
        last_sync
            .filter(|_| self.failures > 0)
            .map(|end| end + self.delay())
    }
    /// How long after the last sync ended a local edit's sync waits: the
    /// settle window, growing with the backoff after failures (at most
    /// [`RETRY`]), so editing never retries a failing sync faster.
    fn local_window(&self) -> Duration {
        LOCAL_CHANGE_SETTLE
            .saturating_mul(1 << self.failures.min(8))
            .min(RETRY)
    }
    /// The stuck state to verify cheaply instead of syncing again, if any.
    fn stuck(&self, now: std::time::Instant) -> Option<&engine::Stuck> {
        self.stuck
            .as_ref()
            .filter(|(_, since)| now.duration_since(*since) < STUCK_FULL_RETRY)
            .map(|(stuck, _)| stuck)
    }
}

/// Rereads config.toml only when its metadata changes, off the async threads.
#[derive(Default)]
struct ConfigCache {
    stamp: Option<FileStamp>,
    sync: Option<crate::config::SyncConfig>,
}

impl ConfigCache {
    async fn load(&mut self, path: PathBuf) -> Option<crate::config::SyncConfig> {
        let known = self.stamp;
        let (stamp, sync) = blocking(move || {
            let stat = || FileStamp::of(&path).ok();
            let stamp = stat();
            if stamp.is_some() && stamp == known {
                return Ok((stamp, None));
            }
            let sync = try_read_config(&path).ok().map(|c| c.sync);
            // Reading a missing file writes the defaults; record that file.
            Ok((stamp.or_else(stat), Some(sync)))
        })
        .await
        .ok()?;
        if let Some(sync) = sync {
            self.sync = sync;
        }
        self.stamp = stamp;
        self.sync.clone()
    }
}

/// Edits that follow a sync this closely share the next upload.
const LOCAL_CHANGE_SETTLE: Duration = Duration::from_millis(250);

/// Resolves once a local edit's sync is due: at once for the first edit
/// after a quiet period, else `window` after the last sync ended
/// (`last_sync`), so the edits of a burst share one upload. The deadline is
/// fixed by the last sync, not by the latest edit, so a steady stream of
/// edits still uploads once per window. Edits made meanwhile are taken in:
/// the sync reads the state it uploads when it starts.
///
/// Cancel-safe: `seen` moves only when the edit is due, so a select that
/// another wake wins keeps the edit pending.
async fn edits_due<T: Clone + PartialEq>(
    revisions: &mut tokio::sync::watch::Receiver<T>,
    seen: &mut T,
    last_sync: Option<tokio::time::Instant>,
    window: Duration,
) {
    while *revisions.borrow_and_update() == *seen {
        if revisions.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
    if let Some(last_sync) = last_sync {
        tokio::time::sleep_until(last_sync + window).await;
    }
    seen.clone_from(&revisions.borrow_and_update());
}

/// Resolve once the watched value differs from `seen` (recording it), or
/// never if the worker has stopped publishing.
async fn changed_from<T: Clone + PartialEq>(
    receiver: &mut tokio::sync::watch::Receiver<T>,
    seen: &mut T,
) {
    loop {
        if receiver.changed().await.is_err() {
            return std::future::pending().await;
        }
        let current = receiver.borrow_and_update().clone();
        if current != *seen {
            *seen = current;
            return;
        }
    }
}

/// The current local state to keep synchronized, or `None` while automatic
/// sync is off: locked, not configured, or this vault is not bound to the
/// configured server. Configuration is not read while locked.
async fn armed(
    worker: &VaultWorker,
    config: &mut ConfigCache,
    paths: &mut SessionPath,
) -> Option<Probe> {
    worker.session_id()?;
    let config = config.load(config_dir().join("config.toml")).await?;
    if !config.automatic || config.server_url.is_empty() {
        return None;
    }
    let current = probe(worker, paths, config.server_url).await.ok()?;
    current
        .binding
        .as_ref()
        .is_some_and(|state| {
            state.enabled && state.server_url == current.configured_server.trim_end_matches('/')
        })
        .then_some(current)
}

/// Wakes the automatic loop after a command changed what it keeps in sync.
static KICK: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(super) fn start(worker: VaultWorker, stopping: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let wake = Arc::new(tokio::sync::Notify::new());
        let found = Arc::new(std::sync::Mutex::new(None::<engine::Prefetched>));
        let (watch_armed, armed_receiver) = tokio::sync::watch::channel(None);
        let watcher = AbortTask(tokio::spawn(remote_watch(
            armed_receiver,
            found.clone(),
            wake.clone(),
            Waits::SERVER,
            |state: Binding, known, wait| async move {
                let client = client().await?;
                if client.url != state.server_url {
                    return Err("Sync connection changed".into());
                }
                Ok(engine::wait_remote(&client, &state.vault_id, &known, wait)
                    .await?
                    .map(|prefetched| (prefetched.version().map(str::to_owned), prefetched)))
            },
            suspend_resumed,
        )));
        // Edits, unlocks, and switches made through this server start a check
        // at once; the local recheck catches changes made by other processes.
        let (sessions, revisions) = worker.changes();
        let wakes = Wakes {
            watcher: wake,
            command: &KICK,
            sessions,
            revisions,
            found,
            armed: watch_armed,
        };
        let host = DesktopLoop {
            worker: &worker,
            stopping: stopping.clone(),
            config: ConfigCache::default(),
            paths: SessionPath::default(),
        };
        automatic(host, wakes, &stopping).await;
        drop(watcher);
    })
}

/// What the automatic loop asks of its host: on the desktop the vault
/// worker, config.toml and the engine; scripted in tests.
trait LoopHost {
    type Prefetched: Send;
    fn unlocked(&self) -> bool;
    /// The local state to keep synchronized, or `None` while automatic sync
    /// is off ([`armed`]).
    fn armed(&mut self) -> impl std::future::Future<Output = Option<Probe>> + Send;
    fn sync(
        &mut self,
        prefetched: Option<Self::Prefetched>,
    ) -> impl std::future::Future<Output = Result<engine::Synced, engine::SyncError>> + Send;
}

struct DesktopLoop<'a> {
    worker: &'a VaultWorker,
    stopping: Arc<AtomicBool>,
    config: ConfigCache,
    paths: SessionPath,
}

impl LoopHost for DesktopLoop<'_> {
    type Prefetched = engine::Prefetched;
    fn unlocked(&self) -> bool {
        self.worker.session_id().is_some()
    }
    fn armed(&mut self) -> impl std::future::Future<Output = Option<Probe>> + Send {
        armed(self.worker, &mut self.config, &mut self.paths)
    }
    fn sync(
        &mut self,
        prefetched: Option<engine::Prefetched>,
    ) -> impl std::future::Future<Output = Result<engine::Synced, engine::SyncError>> + Send {
        let (worker, stopping) = (self.worker, self.stopping.clone());
        async move {
            let _guard = SYNC.lock().await;
            let host = DesktopHost { worker, stopping };
            let result = match prefetched {
                Some(prefetched) => Box::pin(engine::sync_prefetched(&host, prefetched)).await,
                None => Box::pin(engine::sync_checked(&host, None, Bind::Existing)).await,
            };
            worker.set_cloud_warning(background_warning(&result)).await;
            result
        }
    }
}

/// What wakes the automatic loop.
struct Wakes<P> {
    /// The waiting download found a cloud change (in `found`).
    watcher: Arc<tokio::sync::Notify>,
    /// A command changed what is kept in sync ([`KICK`]).
    command: &'static tokio::sync::Notify,
    sessions: tokio::sync::watch::Receiver<Option<String>>,
    revisions: tokio::sync::watch::Receiver<Option<u64>>,
    found: Arc<std::sync::Mutex<Option<P>>>,
    /// What the waiting download watches: the armed checkpoint.
    armed: tokio::sync::watch::Sender<Option<Binding>>,
}

/// The automatic sync loop. A sync starts for a local change (paced by
/// [`edits_due`]), a cloud change the waiting download reported, or a retry.
/// After a failure no wake starts one before the backoff ends: the check at
/// its end finds what changed meanwhile, and a reported cloud change waits
/// in `found`. A command (it ran its own sync, or changed what is kept in
/// sync) and an unlock or session switch (another state) are the person's
/// own actions: they start over without the earlier backoff.
async fn automatic<H: LoopHost>(
    mut host: H,
    mut wakes: Wakes<H::Prefetched>,
    stopping: &AtomicBool,
) {
    let mut last_probe = None;
    // When the last sync ended (none yet): paces edits and the backoff.
    let mut last_sync: Option<tokio::time::Instant> = None;
    let mut retry = Retry::default();
    let mut seen_session = wakes.sessions.borrow_and_update().clone();
    let mut seen_revision = *wakes.revisions.borrow_and_update();
    let mut next_check = tokio::time::Instant::now();
    while !stopping.load(Ordering::Acquire) {
        let fresh = if !host.unlocked() {
            // Nothing can sync while locked: wait for an unlock instead of ticking.
            changed_from(&mut wakes.sessions, &mut seen_session).await;
            true
        } else {
            tokio::select! {
                _ = tokio::time::sleep_until(next_check) => false,
                _ = wakes.watcher.notified() => false,
                _ = wakes.command.notified() => true,
                _ = edits_due(
                    &mut wakes.revisions,
                    &mut seen_revision,
                    last_sync,
                    retry.local_window(),
                ) => false,
                _ = changed_from(&mut wakes.sessions, &mut seen_session) => true,
            }
        };
        if fresh {
            retry = Retry::default();
        }
        next_check = tokio::time::Instant::now() + LOCAL_RECHECK;
        let Some(current) = host.armed().await else {
            wakes.armed.send_if_modified(|value| value.take().is_some());
            last_probe = None;
            continue;
        };
        wakes.armed.send_if_modified(|value| {
            if *value == current.binding {
                false
            } else {
                value.clone_from(&current.binding);
                true
            }
        });
        if let Some(end) = retry.backoff_end(last_sync)
            && tokio::time::Instant::now() < end
        {
            next_check = end;
            continue;
        }
        let prefetched = wakes.found.lock().unwrap_or_else(|e| e.into_inner()).take();
        // A full snapshot is needed only for a local change, a cloud
        // change the watcher reported, or a retry. The local check also
        // covers external writes whose timestamps/size happen to match
        // the previous file, because the revision then moves.
        let local_changed = last_probe.as_ref() != Some(&current);
        let since_last = last_sync.map_or(Duration::MAX, |end| end.elapsed());
        if !local_changed
            && prefetched.is_none()
            && !retry.due(since_last, std::time::Instant::now())
        {
            continue;
        }
        let result = host.sync(prefetched).await;
        retry.record(&result, std::time::Instant::now());
        // What the sync itself wrote is not a new local change; anything
        // edited while it ran still differs from this baseline.
        last_probe = match &result {
            Ok(synced) => {
                // Wait on the version just synchronized at once.
                wakes.armed.send_if_modified(|value| {
                    let next = Some(synced.binding.clone());
                    (*value != next).then(|| *value = next).is_some()
                });
                current.after(synced)
            }
            Err(_) => Some(current),
        };
        last_sync = Some(tokio::time::Instant::now());
    }
}

/// Prefix of a background sync's error in the cloud warning.
const SYNC_WARNING: &str = "Cloud sync: ";

/// The cloud warning after a background sync: the credential notice it
/// reported (recomputed by every sync until the person dismisses it or
/// deletes the copies), then its error, if any.
fn background_warning(result: &Result<engine::Synced, engine::SyncError>) -> Option<String> {
    let (notice, error) = match result {
        Ok(synced) => (synced.notice.clone(), None),
        Err(error) => (
            error.notice.clone(),
            Some(format!("{SYNC_WARNING}{}", error.message)),
        ),
    };
    match (notice, error) {
        (Some(notice), Some(error)) => Some(format!("{notice}\n{error}")),
        (notice, error) => notice.or(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::save_binding;

    #[test]
    fn the_cloud_warning_shows_each_syncs_notice_before_its_error() {
        let binding = Binding {
            server_url: "https://one.example".into(),
            vault_id: "b".repeat(32),
            version: None,
            digest: None,
            history: None,
            enabled: true,
            write_key: None,
            pending: Vec::new(),
        };
        let synced = |notice: Option<&str>| {
            Ok(engine::Synced {
                message: String::new(),
                notice: notice.map(str::to_owned),
                binding: binding.clone(),
                local: engine::Local::Unchanged,
            })
        };
        let failed = |notice: Option<&str>| {
            Err(engine::SyncError {
                message: "offline".into(),
                stuck: None,
                notice: notice.map(str::to_owned),
            })
        };
        assert_eq!(background_warning(&synced(None)), None);
        assert_eq!(
            background_warning(&failed(None)).as_deref(),
            Some("Cloud sync: offline")
        );
        assert_eq!(
            background_warning(&synced(Some("Copies"))).as_deref(),
            Some("Copies")
        );
        assert_eq!(
            background_warning(&failed(Some("Copies"))).as_deref(),
            Some("Copies\nCloud sync: offline")
        );
    }

    #[tokio::test]
    async fn idle_probe_tracks_file_binding_session_and_configuration_without_decryption() {
        crate::file::init_test_data_dir();
        let vault = Vault::from_entries(vec![], Some("probe.enc".into()));
        let path = vault.sync_path().unwrap();
        let committed = vault.committed_file().unwrap();
        // Probing must work without opening or decoding the vault.
        std::fs::write(&committed, b"synthetic ciphertext").unwrap();
        let session = VaultSession::unlock(vault, crate::encryption::synthetic_session(42, true));
        let worker = VaultWorker::start(
            session,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
        );
        let mut paths = SessionPath::default();
        let first = probe(&worker, &mut paths, "https://one.example".into())
            .await
            .unwrap();
        assert_eq!(
            first,
            probe(&worker, &mut paths, "https://one.example".into())
                .await
                .unwrap()
        );
        assert_ne!(
            first,
            probe(&worker, &mut paths, "https://two.example".into())
                .await
                .unwrap()
        );
        std::fs::write(&committed, b"a changed encrypted vault").unwrap();
        assert_ne!(
            first,
            probe(&worker, &mut paths, "https://one.example".into())
                .await
                .unwrap()
        );
        let changed = probe(&worker, &mut paths, "https://one.example".into())
            .await
            .unwrap();
        save_binding(
            &path,
            &Binding {
                server_url: "https://one.example".into(),
                vault_id: "b".repeat(32),
                version: None,
                digest: None,
                history: None,
                enabled: false,
                write_key: None,
                pending: Vec::new(),
            },
        )
        .unwrap();
        assert_ne!(
            changed,
            probe(&worker, &mut paths, "https://one.example".into())
                .await
                .unwrap()
        );
        worker
            .with_session(|session| *session = VaultSession::Locked)
            .await
            .unwrap();
        assert!(
            probe(&worker, &mut paths, "https://one.example".into())
                .await
                .is_err()
        );
        // A known session's path is not asked of the worker again: the
        // worker here is locked and would refuse.
        let cached = (
            PathBuf::from("/cached/vault.snapshot"),
            PathBuf::from("/cached/vault.enc"),
        );
        paths.0 = Some(("known".into(), cached.0.clone(), cached.1.clone()));
        assert_eq!(paths.get(&worker, "known").await.unwrap(), cached);
        assert!(paths.get(&worker, "other").await.is_err());
    }

    #[test]
    fn a_sync_advances_the_baseline_only_to_what_it_processed() {
        let before = Probe {
            session: "session".into(),
            revision: 4,
            path: "/vault.enc".into(),
            binding: None,
            configured_server: "https://one.example".into(),
            file: FileStamp::of(std::path::Path::new("Cargo.toml")).unwrap(),
        };
        let binding = Binding {
            server_url: "https://one.example".into(),
            vault_id: "b".repeat(32),
            version: Some("c".repeat(32)),
            digest: Some("d".repeat(64)),
            history: None,
            enabled: true,
            write_key: None,
            pending: Vec::new(),
        };
        let synced = |local| engine::Synced {
            message: String::new(),
            notice: None,
            binding: binding.clone(),
            local,
        };
        // An upload keeps the local file: only the checkpoint moves.
        let uploaded = before
            .clone()
            .after(&synced(engine::Local::Unchanged))
            .unwrap();
        assert_eq!(uploaded.binding.as_ref(), Some(&binding));
        assert_eq!((uploaded.revision, uploaded.file), (4, before.file));
        // A download moves the baseline to the replaced file and revision.
        let file = FileStamp::of(std::path::Path::new("src/lib.rs")).unwrap();
        let downloaded = before
            .clone()
            .after(&synced(engine::Local::Replaced {
                revision: 9,
                file: Some(file),
            }))
            .unwrap();
        assert_eq!((downloaded.revision, downloaded.file), (9, file));
        assert_eq!(downloaded.session, before.session);
        // An uninspectable replacement leaves no baseline: check again.
        assert!(
            before
                .after(&synced(engine::Local::Replaced {
                    revision: 9,
                    file: None
                }))
                .is_none()
        );
    }
}

#[cfg(test)]
mod event_tests {
    use super::*;

    #[test]
    fn automatic_sync_backs_off_and_waits_for_a_change_when_stuck() {
        let start = std::time::Instant::now();
        let mut retry = Retry::default();
        assert_eq!(retry.delay(), RETRY);
        // A healthy loop makes no request of its own.
        assert!(!retry.due(MAX_BACKOFF, start));
        let transient = Err::<(), _>(engine::SyncError::from("Sync request timed out"));
        let mut previous = retry.delay();
        for _ in 0..12 {
            retry.record(&transient, start);
            assert!(retry.delay() >= previous && retry.delay() <= MAX_BACKOFF);
            previous = retry.delay();
        }
        assert_eq!(retry.delay(), MAX_BACKOFF);
        assert!(!retry.due(MAX_BACKOFF - Duration::from_secs(1), start));
        assert!(retry.due(MAX_BACKOFF, start));
        assert!(retry.stuck(start).is_none());
        let stuck = engine::Stuck {
            remote: Some("a".repeat(32)),
            local: "b".repeat(64),
        };
        retry.record(
            &Err::<(), _>(engine::SyncError {
                message: "conflict".into(),
                stuck: Some(stuck.clone()),
                notice: None,
            }),
            start,
        );
        assert_eq!(retry.delay(), RETRY);
        assert_eq!(retry.stuck(start), Some(&stuck));
        // Stuck: only a change retries, and a full retry is still made
        // occasionally in case of misclassification.
        assert!(!retry.due(MAX_BACKOFF, start));
        assert!(retry.stuck(start + STUCK_FULL_RETRY).is_none());
        assert!(retry.due(Duration::ZERO, start + STUCK_FULL_RETRY));
        retry.record(&transient, start);
        assert!(retry.stuck(start).is_none());
        retry.record(&Ok::<_, engine::SyncError>(()), start);
        assert_eq!(retry.delay(), RETRY);
        assert!(retry.stuck.is_none());
    }

    #[tokio::test]
    async fn configuration_is_reread_only_after_the_file_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        let mut cache = ConfigCache::default();
        let first = cache
            .load(path.clone())
            .await
            .expect("default configuration");
        assert!(cache.stamp.is_some());
        // Same metadata: the cached value is served without parsing.
        cache.sync = Some(crate::config::SyncConfig {
            server_url: "https://cached.example".into(),
            automatic: false,
        });
        assert_eq!(
            cache.load(path.clone()).await.unwrap().server_url,
            "https://cached.example"
        );
        // A replaced file is read again.
        let text = std::fs::read_to_string(&path).unwrap();
        let temporary = path.with_extension("replacement");
        std::fs::write(&temporary, text + "\n").unwrap();
        std::fs::rename(&temporary, &path).unwrap();
        assert_eq!(cache.load(path).await.unwrap(), first);
    }

    #[tokio::test]
    async fn local_change_wakes_only_for_a_different_value() {
        let (sender, mut receiver) = tokio::sync::watch::channel(Some(1u64));
        let mut seen = *receiver.borrow_and_update();
        // Every worker job republishes; an unchanged revision must not wake sync.
        sender.send_replace(Some(1));
        {
            let wait = changed_from(&mut receiver, &mut seen);
            tokio::pin!(wait);
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut wait)
                    .await
                    .is_err()
            );
            sender.send_replace(Some(2));
            tokio::time::timeout(Duration::from_secs(1), &mut wait)
                .await
                .expect("a new revision wakes the sync loop");
        }
        assert_eq!(seen, Some(2));
        drop(sender);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                changed_from(&mut receiver, &mut seen)
            )
            .await
            .is_err(),
            "a stopped worker must not spin the loop"
        );
    }

    /// The automatic loop's pacing of local edits against a counted server:
    /// `edits` are made `gap` apart while the loop uploads, each upload
    /// taking `upload`. Returns, per upload, when it started (from the first
    /// edit) and the revision it carried.
    async fn paced_uploads(
        edits: Vec<(Duration, u64)>,
        upload: Duration,
        retry: &Retry,
        last_sync_end: Option<tokio::time::Instant>,
    ) -> Vec<(Duration, u64)> {
        let (editor, mut revisions) = tokio::sync::watch::channel(0u64);
        let mut seen = *revisions.borrow_and_update();
        let last = edits.last().map(|(_, revision)| *revision).unwrap();
        let start = tokio::time::Instant::now();
        tokio::spawn(async move {
            for (at, revision) in edits {
                tokio::time::sleep_until(start + at).await;
                editor.send_replace(revision);
            }
            // Keep the channel open: a closed one never wakes again.
            std::future::pending::<()>().await;
        });
        let mut last_sync_end = last_sync_end;
        let mut uploads = Vec::new();
        while uploads.last().is_none_or(|(_, carried)| *carried != last) {
            tokio::time::timeout(
                Duration::from_secs(600),
                edits_due(
                    &mut revisions,
                    &mut seen,
                    last_sync_end,
                    retry.local_window(),
                ),
            )
            .await
            .expect("every edit is uploaded");
            // A sync reads the state it uploads when it starts.
            let carried = *revisions.borrow();
            uploads.push((start.elapsed(), carried));
            tokio::time::sleep(upload).await;
            last_sync_end = Some(tokio::time::Instant::now());
        }
        uploads
    }

    #[tokio::test(start_paused = true)]
    async fn an_edit_uploads_at_once_and_a_burst_shares_uploads() {
        let healthy = Retry::default();
        let upload = Duration::from_millis(30);
        // The first edit after a quiet period uploads at once.
        let single = paced_uploads(vec![(Duration::ZERO, 1)], upload, &healthy, None).await;
        assert_eq!(single, [(Duration::ZERO, 1)]);
        // 50 edits 20 ms apart (one second): the leading upload at once,
        // then one per settle window, never one per edit; the last is sent.
        let burst: Vec<_> = (1..=50)
            .map(|n| (Duration::from_millis(20 * (n - 1)), n))
            .collect();
        let uploads = paced_uploads(burst, upload, &healthy, None).await;
        assert_eq!(uploads[0], (Duration::ZERO, 1));
        let span = Duration::from_millis(20 * 49);
        let grouped = span.as_millis() / (LOCAL_CHANGE_SETTLE + upload).as_millis() + 1;
        assert!(
            uploads.len() as u128 <= 1 + grouped,
            "{} uploads for 50 edits: {uploads:?}",
            uploads.len()
        );
        for pair in uploads.windows(2) {
            assert!(pair[1].0 >= pair[0].0 + upload + LOCAL_CHANGE_SETTLE);
        }
        // An edit made while an upload runs goes out after it, one window
        // after it ended; the upload in flight carried only the first.
        let slow = Duration::from_millis(400);
        let during = vec![(Duration::ZERO, 1), (Duration::from_millis(100), 2)];
        let uploads = paced_uploads(during, slow, &healthy, None).await;
        assert_eq!(
            uploads,
            [(Duration::ZERO, 1), (slow + LOCAL_CHANGE_SETTLE, 2)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn edits_never_retry_a_failing_sync_faster_than_its_backoff() {
        let mut failing = Retry::default();
        let error = Err::<(), _>(engine::SyncError::from("Sync request timed out"));
        for _ in 0..3 {
            failing.record(&error, std::time::Instant::now());
        }
        let window = failing.local_window();
        assert_eq!(window, LOCAL_CHANGE_SETTLE * 8);
        // The last attempt just failed: an edit waits out the window.
        let just_failed = Some(tokio::time::Instant::now());
        let uploads = paced_uploads(
            vec![(Duration::from_millis(10), 1)],
            Duration::from_millis(30),
            &failing,
            just_failed,
        )
        .await;
        assert_eq!(uploads, [(window, 1)]);
        // The window never exceeds the first sync retry.
        for _ in 0..20 {
            failing.record(&error, std::time::Instant::now());
        }
        assert_eq!(failing.local_window(), RETRY);
        failing.record(&Ok::<_, engine::SyncError>(()), std::time::Instant::now());
        assert_eq!(failing.local_window(), LOCAL_CHANGE_SETTLE);
    }

    fn bound(server: &str, version: Option<&str>) -> Binding {
        Binding {
            server_url: server.into(),
            vault_id: "b".repeat(32),
            version: version.map(str::to_owned),
            digest: None,
            history: None,
            enabled: true,
            write_key: None,
            pending: Vec::new(),
        }
    }

    #[tokio::test]
    async fn disarming_cancels_the_waiting_download_and_changes_are_reported_once() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (armed, receiver) = tokio::sync::watch::channel(None);
            let (calls, mut started) = tokio::sync::mpsc::unbounded_channel();
            let wake = Arc::new(tokio::sync::Notify::new());
            let found = Arc::new(std::sync::Mutex::new(None));
            let timeouts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let task = tokio::spawn(remote_watch(
                receiver,
                found.clone(),
                wake.clone(),
                Waits {
                    long: Duration::ZERO,
                    short: Duration::ZERO,
                    retry_long: Duration::ZERO,
                },
                move |state: Binding, known: String, _| {
                    let calls = calls.clone();
                    let timeouts = timeouts.clone();
                    async move {
                        struct Cancel(Option<tokio::sync::oneshot::Sender<()>>);
                        impl Drop for Cancel {
                            fn drop(&mut self) {
                                if let Some(sender) = self.0.take() {
                                    let _ = sender.send(());
                                }
                            }
                        }
                        let (cancel, cancelled) = tokio::sync::oneshot::channel();
                        let _cancel = Cancel(Some(cancel));
                        calls
                            .send((state.server_url, known.clone(), cancelled))
                            .unwrap();
                        match known.as_str() {
                            // The cloud moved on, once.
                            "v1" => Ok(Some((Some("v2".to_owned()), "chain to v2"))),
                            // One timed-out wait, then none returns.
                            "s1" if timeouts.fetch_add(1, Ordering::SeqCst) == 0 => Ok(None),
                            _ => std::future::pending().await,
                        }
                    }
                },
                std::future::pending,
            ));
            tokio::task::yield_now().await;
            assert!(
                started.try_recv().is_err(),
                "a disarmed watcher must not load credentials or wait"
            );
            // Nothing uploaded yet: nothing to wait on.
            armed.send(Some(bound("first", None))).unwrap();
            tokio::task::yield_now().await;
            assert!(started.try_recv().is_err());
            armed.send(Some(bound("first", Some("v1")))).unwrap();
            let (url, known, _) = started.recv().await.unwrap();
            assert_eq!((url.as_str(), known.as_str()), ("first", "v1"));
            wake.notified().await;
            assert_eq!(found.lock().unwrap().take(), Some("chain to v2"));
            // The next wait starts from the version seen, so a change the
            // loop could not apply is not reported again.
            let (_, known, cancelled) = started.recv().await.unwrap();
            assert_eq!(known, "v2");
            armed.send(None).unwrap();
            cancelled.await.unwrap();
            tokio::task::yield_now().await;
            assert!(started.try_recv().is_err());
            // A new binding waits from its own version; a timeout waits again.
            armed.send(Some(bound("second", Some("s1")))).unwrap();
            let (url, known, _) = started.recv().await.unwrap();
            assert_eq!((url.as_str(), known.as_str()), ("second", "s1"));
            let (_, known, cancelled) = started.recv().await.unwrap();
            assert_eq!(known, "s1");
            assert!(found.lock().unwrap().is_none());
            drop(armed);
            cancelled.await.unwrap();
            task.await.unwrap();
        })
        .await
        .expect("the watcher must respond to binding changes");
    }

    #[tokio::test]
    async fn a_server_that_does_not_hold_waits_is_paced_not_looped() {
        let (armed, receiver) = tokio::sync::watch::channel(Some(bound("s", Some("s1"))));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let task = tokio::spawn(remote_watch(
            receiver,
            Arc::new(std::sync::Mutex::new(None::<()>)),
            Arc::new(tokio::sync::Notify::new()),
            Waits {
                long: Duration::from_secs(7200),
                short: Duration::from_secs(3600),
                retry_long: Duration::from_secs(3600),
            },
            move |_: Binding, _: String, _| {
                counted.fetch_add(1, Ordering::SeqCst);
                async { Ok(None) }
            },
            std::future::pending,
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "an instant 304 backs off");
        drop(armed);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("dropping the binding stops the watcher")
            .unwrap();
    }

    /// A watcher over a scripted server: `answer(requested)` is how long a
    /// wait of `requested` is held and how it ends. Returns, per wait, when
    /// it started and what it asked for, until `until`.
    async fn scripted_waits(
        waits: Waits,
        answer: impl Fn(Duration) -> (Duration, Result<Option<(Option<String>, ())>, String>)
        + Send
        + Sync
        + 'static,
        resume: Arc<tokio::sync::Notify>,
        until: Duration,
    ) -> Vec<(Duration, Duration)> {
        let (armed, receiver) = tokio::sync::watch::channel(Some(bound("s", Some("v1"))));
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let start = tokio::time::Instant::now();
        let recorded = calls.clone();
        let answer = Arc::new(answer);
        let task = tokio::spawn(remote_watch(
            receiver,
            Arc::new(std::sync::Mutex::new(None::<()>)),
            Arc::new(tokio::sync::Notify::new()),
            waits,
            move |_: Binding, _: String, requested| {
                recorded.lock().unwrap().push((start.elapsed(), requested));
                let answer = answer.clone();
                async move {
                    let (held, result) = answer(requested);
                    tokio::time::sleep(held).await;
                    result
                }
            },
            move || {
                let resume = resume.clone();
                async move { resume.notified().await }
            },
        ));
        tokio::time::sleep(until).await;
        drop(armed);
        task.await.unwrap();
        Arc::try_unwrap(calls).unwrap().into_inner().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_wait_cut_by_a_proxy_falls_back_to_short_waits() {
        let waits = Waits {
            long: Duration::from_secs(270),
            short: Duration::from_secs(25),
            retry_long: Duration::from_secs(3600),
        };
        // A proxy ends every request idle for 60 s (as an error); shorter
        // waits run their course.
        let calls = scripted_waits(
            waits,
            |requested| {
                if requested > Duration::from_secs(60) {
                    (Duration::from_secs(60), Err("HTTP 504".into()))
                } else {
                    (requested, Ok(None))
                }
            },
            Arc::new(tokio::sync::Notify::new()),
            Duration::from_secs(3600 + 200),
        )
        .await;
        // The cut is not a failure: short waits follow at once, back to back.
        assert_eq!(calls[0], (Duration::ZERO, waits.long));
        assert_eq!(calls[1], (Duration::from_secs(60), waits.short));
        assert_eq!(calls[2], (Duration::from_secs(85), waits.short));
        // About an hour later a long wait is tried again, and cut again.
        let retried = calls
            .iter()
            .skip(1)
            .position(|(_, requested)| *requested == waits.long);
        let retried = retried.expect("a long wait is tried again") + 1;
        assert!(calls[retried].0 >= Duration::from_secs(60 + 3600));
        assert!(calls[retried].0 < Duration::from_secs(60 + 3600 + 30));
        assert_eq!(calls[retried + 1].1, waits.short);
        assert!(
            calls[1..retried]
                .iter()
                .all(|(_, requested)| *requested == waits.short)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn waits_restart_after_a_resume_and_fast_answers_back_off() {
        let waits = Waits::SERVER;
        let resume = Arc::new(tokio::sync::Notify::new());
        let notify = resume.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(100)).await;
            notify.notify_one();
        });
        // A healthy server holds every wait for its whole length; the
        // resume at 100 s abandons the first one and waits again at once.
        let calls = scripted_waits(
            waits,
            |requested| (requested, Ok(None)),
            resume,
            Duration::from_secs(400),
        )
        .await;
        assert_eq!(
            calls,
            [
                (Duration::ZERO, waits.long),
                (Duration::from_secs(100), waits.long),
                (Duration::from_secs(370), waits.long),
            ]
        );
        // A long wait refused at once (no proxy cut: too quick) backs off.
        let calls = scripted_waits(
            waits,
            |_| (Duration::from_secs(1), Err("HTTP 429".into())),
            Arc::new(tokio::sync::Notify::new()),
            Duration::from_secs(60),
        )
        .await;
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(calls[1].0, Duration::from_secs(1) + WATCH_RETRY * 2);
        assert!(calls.iter().all(|(_, requested)| *requested == waits.long));
    }

    /// The automatic loop with a scripted host: a probe the test edits, and
    /// syncs that record when they ran and fail while `failing` lasts. A
    /// failed sync rewrote the checkpoint (its pending upload), which the
    /// probe sees, as a real one does.
    struct ScriptedLoop {
        probe: Arc<std::sync::Mutex<Probe>>,
        syncs: Arc<std::sync::Mutex<Vec<(Duration, bool)>>>,
        failing: Arc<std::sync::Mutex<u32>>,
        start: tokio::time::Instant,
    }

    impl LoopHost for ScriptedLoop {
        type Prefetched = ();
        fn unlocked(&self) -> bool {
            true
        }
        fn armed(&mut self) -> impl std::future::Future<Output = Option<Probe>> + Send {
            let probe = self.probe.lock().unwrap().clone();
            async move { Some(probe) }
        }
        fn sync(
            &mut self,
            prefetched: Option<()>,
        ) -> impl std::future::Future<Output = Result<engine::Synced, engine::SyncError>> + Send
        {
            let mut syncs = self.syncs.lock().unwrap();
            syncs.push((self.start.elapsed(), prefetched.is_some()));
            let fail = {
                let mut failing = self.failing.lock().unwrap();
                let fail = *failing > 0;
                *failing = failing.saturating_sub(1);
                fail
            };
            let mut probe = self.probe.lock().unwrap();
            let binding = probe.binding.as_mut().unwrap();
            if fail {
                binding.digest = Some(format!("pending upload {}", syncs.len()));
            }
            let binding = binding.clone();
            async move {
                if fail {
                    return Err(engine::SyncError::from("Sync request timed out"));
                }
                Ok(engine::Synced {
                    message: String::new(),
                    notice: None,
                    binding,
                    local: engine::Local::Unchanged,
                })
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_wake_source_starts_a_sync_inside_the_failure_backoff() {
        let start = tokio::time::Instant::now();
        let probe = Arc::new(std::sync::Mutex::new(Probe {
            session: "one".into(),
            revision: 1,
            path: PathBuf::from("vault"),
            binding: Some(bound("https://one.example", Some("v1"))),
            configured_server: "https://one.example".into(),
            file: FileStamp::of(&std::env::current_exe().unwrap()).unwrap(),
        }));
        let syncs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let host = ScriptedLoop {
            probe: probe.clone(),
            syncs: syncs.clone(),
            failing: Arc::new(std::sync::Mutex::new(3)),
            start,
        };
        let (session, sessions) = tokio::sync::watch::channel(Some("one".to_owned()));
        let (editor, revisions) = tokio::sync::watch::channel(Some(1));
        let watcher = Arc::new(tokio::sync::Notify::new());
        let command: &'static tokio::sync::Notify = Box::leak(Box::new(tokio::sync::Notify::new()));
        let found = Arc::new(std::sync::Mutex::new(None));
        let (armed, _watched) = tokio::sync::watch::channel(None);
        let wakes = Wakes {
            watcher: watcher.clone(),
            command,
            sessions,
            revisions,
            found: found.clone(),
            armed,
        };
        let stopping = Arc::new(AtomicBool::new(false));
        let running = tokio::spawn({
            let stopping = stopping.clone();
            async move { automatic(host, wakes, &stopping).await }
        });
        let at = |seconds: u64| tokio::time::sleep_until(start + Duration::from_secs(seconds));
        let edit = |revision: u64| {
            probe.lock().unwrap().revision = revision;
            editor.send_replace(Some(revision));
        };
        let report = || {
            *found.lock().unwrap() = Some(());
            watcher.notify_one();
        };
        let ran = || syncs.lock().unwrap().clone();
        let secs = Duration::from_secs;
        // The first check syncs and fails: a minute of backoff.
        let backoff = {
            let mut retry = Retry::default();
            retry.record(
                &Err::<(), _>(engine::SyncError::from("x")),
                std::time::Instant::now(),
            );
            retry.delay().as_secs()
        };
        assert_eq!(backoff, 60);
        at(1).await;
        assert_eq!(ran(), [(secs(0), false)]);
        // An edit, a cloud change and the local rechecks every 25 s all
        // fall inside it.
        edit(2);
        at(5).await;
        report();
        at(59).await;
        assert_eq!(ran(), [(secs(0), false)], "a sync inside the backoff");
        // At its end one sync takes the reported change; it fails: two
        // minutes.
        at(61).await;
        assert_eq!(ran(), [(secs(0), false), (secs(60), true)]);
        edit(3);
        report();
        at(100).await;
        assert_eq!(ran().len(), 2, "a sync inside the second backoff");
        // A command starts over at once (it ran its own sync); this sync
        // fails as well.
        command.notify_one();
        at(101).await;
        assert_eq!(ran()[2], (secs(100), true));
        // So does an unlock or a session switch.
        at(105).await;
        assert_eq!(ran().len(), 3);
        session.send_replace(Some("two".to_owned()));
        at(106).await;
        assert_eq!(ran()[3], (secs(105), false));
        stopping.store(true, Ordering::Release);
        running.abort();
    }

    /// Another wake that wins the loop's select while an edit waits out its
    /// pause leaves the edit pending: it is still due at the same deadline.
    #[tokio::test(start_paused = true)]
    async fn an_edit_waiting_out_its_pause_survives_a_cancelled_wait() {
        let (editor, mut revisions) = tokio::sync::watch::channel(1u64);
        let mut seen = *revisions.borrow_and_update();
        let last_sync = tokio::time::Instant::now();
        editor.send_replace(2);
        tokio::select! {
            () = edits_due(&mut revisions, &mut seen, Some(last_sync), LOCAL_CHANGE_SETTLE) => {
                panic!("due before its pause ended")
            }
            () = tokio::time::sleep(LOCAL_CHANGE_SETTLE / 2) => {}
        }
        assert_eq!(seen, 1, "a cancelled wait took the edit");
        tokio::time::timeout(
            LOCAL_CHANGE_SETTLE,
            edits_due(
                &mut revisions,
                &mut seen,
                Some(last_sync),
                LOCAL_CHANGE_SETTLE,
            ),
        )
        .await
        .expect("the edit is still due");
        assert_eq!(tokio::time::Instant::now(), last_sync + LOCAL_CHANGE_SETTLE);
        assert_eq!(seen, 2);
    }
}
