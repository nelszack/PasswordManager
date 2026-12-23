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
/// A disabled receiver owns no pending network request. Changes cancel the old
/// request before credentials for the next connection are loaded.
async fn event_loop<F, Fut>(
    mut enabled: tokio::sync::watch::Receiver<Option<String>>,
    wake: Arc<tokio::sync::Notify>,
    fetch: F,
) where
    F: Fn(String, String) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    let mut endpoint = None;
    let mut generation = String::new();
    loop {
        let current = enabled.borrow_and_update().clone();
        if current != endpoint {
            endpoint = current;
            generation.clear();
        }
        let Some(server) = endpoint.clone() else {
            if enabled.changed().await.is_err() {
                return;
            }
            continue;
        };
        let result = tokio::select! {
            changed = enabled.changed() => {
                if changed.is_err() { return; }
                continue;
            }
            result = fetch(server, generation.clone()) => result,
        };
        match result {
            Ok(next) => {
                if next != generation {
                    generation = next;
                    wake.notify_one();
                }
            }
            Err(_) => {
                tokio::select! {
                    changed = enabled.changed() => { if changed.is_err() { return; } }
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
            }
        }
    }
}

/// How often an idle, healthy loop rechecks the cloud.
const REMOTE_RECHECK: Duration = Duration::from_secs(30);
/// Upper bound for the backoff after repeated transient failures.
const MAX_BACKOFF: Duration = Duration::from_secs(15 * 60);
/// A stuck sync is retried in full at least this often, even when the cheap
/// check sees no change, in case a failure was misclassified.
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
    /// Minimum time between unprompted cloud checks.
    fn delay(&self) -> Duration {
        let factor = 1u32 << self.failures.min(10);
        REMOTE_RECHECK.saturating_mul(factor).min(MAX_BACKOFF)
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

/// Wait for a burst of local edits to finish before uploading.
const LOCAL_CHANGE_SETTLE: Duration = Duration::from_millis(250);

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

pub(super) fn start(worker: VaultWorker, stopping: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let wake = Arc::new(tokio::sync::Notify::new());
        let (events_enabled, enabled) = tokio::sync::watch::channel(None);
        let events = AbortTask(tokio::spawn(event_loop(
            enabled,
            wake.clone(),
            |url, generation| async move {
                let client = client().await?;
                if client.url != url {
                    return Err("Sync connection changed".into());
                }
                client.events(&generation).await
            },
        )));
        let mut last_probe = None;
        let mut last_remote = std::time::Instant::now();
        let mut retry = Retry::default();
        let mut config_cache = ConfigCache::default();
        let mut paths = SessionPath::default();
        // Edits, unlocks, and switches made through this server start a check
        // at once; the timer still catches changes made by other processes.
        let (mut sessions, mut revisions) = worker.changes();
        let mut seen_session = sessions.borrow_and_update().clone();
        let mut seen_revision = *revisions.borrow_and_update();
        while !stopping.load(Ordering::Acquire) {
            let notified = if worker.session_id().is_none() {
                // Nothing can sync while locked: wait for an unlock instead of ticking.
                changed_from(&mut sessions, &mut seen_session).await;
                false
            } else {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => false,
                    _ = wake.notified() => true,
                    _ = changed_from(&mut revisions, &mut seen_revision) => {
                        // Coalesce a burst of edits into one upload.
                        tokio::time::sleep(LOCAL_CHANGE_SETTLE).await;
                        seen_revision = *revisions.borrow_and_update();
                        false
                    }
                    _ = changed_from(&mut sessions, &mut seen_session) => false,
                }
            };
            let Some(current) = armed(&worker, &mut config_cache, &mut paths).await else {
                events_enabled.send_if_modified(|current| current.take().is_some());
                last_probe = None;
                continue;
            };
            events_enabled.send_if_modified(|value| {
                let next = Some(current.configured_server.trim_end_matches('/').to_owned());
                if *value == next {
                    false
                } else {
                    *value = next;
                    true
                }
            });
            // A full snapshot is needed only for a change, notification, or
            // bounded remote recheck. The recheck also covers external writes
            // whose timestamps/size happen to match the previous file.
            let local_changed = last_probe.as_ref() != Some(&current);
            if local_changed {
                // New local state deserves a prompt attempt and a fresh backoff.
                retry.failures = 0;
            } else if !notified && last_remote.elapsed() < retry.delay() {
                continue;
            }
            let _guard = SYNC.lock().await;
            let host = DesktopHost {
                worker: &worker,
                stopping: stopping.clone(),
            };
            let now = std::time::Instant::now();
            if !local_changed && let Some(stuck) = retry.stuck(now) {
                // Repeating the same download would fail the same way.
                let unchanged = engine::still_stuck(&host, stuck).await;
                last_remote = now;
                match unchanged {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(_) => {
                        retry.failures = retry.failures.saturating_add(1);
                        continue;
                    }
                }
            }
            let result = engine::sync_checked(&host, None, Bind::Existing).await;
            worker.set_cloud_warning(background_warning(&result)).await;
            retry.record(&result, std::time::Instant::now());
            // What the sync itself wrote is not a new local change; anything
            // edited while it ran still differs from this baseline.
            last_probe = match &result {
                Ok(synced) => current.after(synced),
                Err(_) => Some(current),
            };
            last_remote = std::time::Instant::now();
        }
        drop(events);
    })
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
        assert_eq!(retry.delay(), REMOTE_RECHECK);
        let transient = Err::<(), _>(engine::SyncError::from("Sync request timed out"));
        let mut previous = retry.delay();
        for _ in 0..12 {
            retry.record(&transient, start);
            assert!(retry.delay() >= previous && retry.delay() <= MAX_BACKOFF);
            previous = retry.delay();
        }
        assert_eq!(retry.delay(), MAX_BACKOFF);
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
        assert_eq!(retry.delay(), REMOTE_RECHECK);
        assert_eq!(retry.stuck(start), Some(&stuck));
        // A full retry is still made occasionally in case of misclassification.
        assert!(retry.stuck(start + STUCK_FULL_RETRY).is_none());
        retry.record(&transient, start);
        assert!(retry.stuck(start).is_none());
        retry.record(&Ok::<_, engine::SyncError>(()), start);
        assert_eq!(retry.delay(), REMOTE_RECHECK);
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

    #[tokio::test]
    async fn disabled_events_cancel_requests_and_connection_changes_reset_the_cursor() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (enabled, receiver) = tokio::sync::watch::channel(None);
            let (calls, mut started) = tokio::sync::mpsc::unbounded_channel();
            let wake = Arc::new(tokio::sync::Notify::new());
            let task = tokio::spawn(event_loop(receiver, wake.clone(), move |url, cursor| {
                let calls = calls.clone();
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
                    calls.send((url, cursor.clone(), cancelled)).unwrap();
                    if cursor.is_empty() {
                        Ok("generation".into())
                    } else {
                        std::future::pending().await
                    }
                }
            }));
            tokio::task::yield_now().await;
            assert!(
                started.try_recv().is_err(),
                "disabled events must not load credentials or request events"
            );
            enabled.send(Some("first".into())).unwrap();
            let (url, cursor, _) = started.recv().await.unwrap();
            assert_eq!(url, "first");
            assert!(cursor.is_empty());
            let (_, cursor, cancelled) = started.recv().await.unwrap();
            assert_eq!(cursor, "generation");
            wake.notified().await;
            enabled.send(None).unwrap();
            cancelled.await.unwrap();
            tokio::task::yield_now().await;
            assert!(started.try_recv().is_err());
            enabled.send(Some("second".into())).unwrap();
            let (url, cursor, _) = started.recv().await.unwrap();
            assert_eq!(url, "second");
            assert!(
                cursor.is_empty(),
                "a new connection cannot reuse the old event cursor"
            );
            let (_, _, cancelled) = started.recv().await.unwrap();
            drop(enabled);
            cancelled.await.unwrap();
            task.await.unwrap();
        })
        .await
        .expect("event loop must respond to configuration changes");
    }
}
