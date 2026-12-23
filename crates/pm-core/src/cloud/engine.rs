//! One synchronization state machine for every client. A host supplies the
//! unlocked vault and its encrypted file; the engine owns comparison, conflict
//! review, recovery copies, and checkpoint updates. Network transfers never
//! hold the vault: every change is rechecked against the snapshot it came from.
use super::{
    Binding, BlobStored, CREATE_REFUSED, CloudClient, ConflictReview, DIRECT_UPLOAD_BYTES,
    DeltaUploaded, Fetched, MAX_BYTES, MAX_PENDING, PendingUpload, Remote, RemoteVault, Resolution,
    StagedCheckpoint, Uploaded, WRITE_REFUSED, WriteAuth, base_path, binding, digest,
    install_download, read_base, recovery, replace_binding, save_binding, saving, version,
};
use crate::encryption::{KeyChoice, file_key_block, key_block};
use crate::operations::VaultHost;
use crate::vault::{
    BaseState, BlobId, ChainError, Outgoing, Received, SyncState, Vault, VaultCredentials,
    VaultError, declared_blobs, write_key_id,
};
use std::{
    future::Future,
    path::{Path, PathBuf},
};

/// The local vault and its sync checkpoint as seen by one unlock session.
/// Cheap: it reads neither the vault nor its portable snapshot, which is
/// materialized only when a sync uploads or preserves the whole vault
/// ([`Vault::sync_snapshot`]).
pub struct Snapshot {
    /// Where the portable snapshot and the checkpoint beside it are kept.
    pub path: PathBuf,
    /// Hex vault identity, shared by every copy of this vault.
    pub id: String,
    pub session: String,
    /// Identifies the committed local state ([`Vault::state_token`]); the
    /// checkpoint records it once the state is synchronized.
    pub token: String,
    /// Cloud version (SHA-256) and size of the cached portable snapshot
    /// when its authenticated record names this state, as after a download
    /// that installed the cloud's. Read from the record: nothing is hashed.
    pub cached: Option<(String, usize)>,
    /// Digest of the session's key block.
    pub key: Option<[u8; 32]>,
    /// The storage history of this state, which a sync base sealed for it
    /// records.
    pub history: Option<[u8; 32]>,
    /// The history storage last recorded as synchronized: the checkpoint's
    /// ([`Binding::history`]) while the vault descends from it.
    pub synced: Option<[u8; 32]>,
    pub state: Option<Binding>,
}

impl Snapshot {
    /// The open `vault`'s state and checkpoint for unlock `session`.
    pub fn of(vault: &Vault, session: String) -> Result<Self, String> {
        let path = vault.sync_path()?;
        let sync = vault.sync_state()?;
        let id = hex::encode(vault.vault_id());
        let state = loop {
            let saved = binding(&path)?;
            let mut state = saved.clone();
            // Another process may change the checkpoint meanwhile, such as
            // its sync setting: that stays, and is read again.
            if !state
                .as_mut()
                .is_some_and(|state| state.vault_id == id && catch_up(state, &sync))
                || replace_binding(&path, &saved, &state)?
            {
                break state;
            }
        };
        Ok(Self {
            path,
            id,
            session,
            token: sync.token,
            cached: sync.cached,
            key: sync.key,
            history: sync.history,
            synced: sync.synced,
            state,
        })
    }
    /// Whether a checkpoint's `digest` names this local state: its token,
    /// or the version of the cached snapshot that holds it (a download's
    /// checkpoint, written before the vault was opened).
    fn names(&self, digest: Option<&str>) -> bool {
        digest.is_some_and(|digest| {
            digest == self.token
                || self
                    .cached
                    .as_ref()
                    .is_some_and(|(cached, _)| cached == digest)
        })
    }
}

/// Moves checkpoint `state` to the cloud version that storage applied last,
/// if a crash came between that commit and the checkpoint that names it.
/// Storage recorded the step in the commit itself ([`Received`]), so it is
/// as certain as the saved checkpoint would have been, also after later
/// edits. Only from exactly the version the step started at: a checkpoint
/// that is already past it (a restored older layout) stays as it is.
fn catch_up(state: &mut Binding, sync: &SyncState) -> bool {
    let (Some(received), Some(synced)) = (sync.received, sync.synced) else {
        return false;
    };
    if state.version != Some(hex::encode(received.after)) || recorded(state) == Some(synced) {
        return false;
    }
    state.version = Some(hex::encode(received.version));
    // Edited since: the state no longer is the one that was synchronized.
    state.digest = (sync.history == Some(synced)).then(|| sync.token.clone());
    state.history = Some(hex::encode(synced));
    state.write_key = None;
    state.pending.clear();
    true
}

pub trait SyncHost: VaultHost {
    fn client(&self) -> impl Future<Output = Result<CloudClient, String>> + Send;
    fn snapshot(&self) -> impl Future<Output = Result<Snapshot, String>> + Send;
    /// Where downloads and recovery copies are installed.
    fn directory(&self) -> PathBuf;
}

/// Runs `apply` on the host's unlocked vault only while `session` is still open.
async fn with_unlocked<T: Send + 'static>(
    host: &impl SyncHost,
    session: String,
    apply: impl FnOnce(&mut Vault, &mut VaultCredentials) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    host.with_session(Some(session), move |vault, credentials| {
        apply(vault, credentials).map_err(VaultError::Persistence)
    })
    .await?
    .map_err(|error| error.to_string())
}

/// How a sync treats a vault that has no checkpoint yet. Sync is opt-in on
/// every client: only an explicit enable connects a vault, so new vaults,
/// recovery copies and comparison copies never start syncing by themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bind {
    /// Require an existing checkpoint.
    Existing,
    /// Connect or re-enable explicitly.
    Enable,
}

/// The refusal for a vault that was never connected; each client names its
/// own way to enable sync.
pub const NOT_BOUND: &str = "This vault is not connected to sync";

fn new_binding(server_url: &str, vault_id: &str, enabled: bool) -> Binding {
    Binding {
        server_url: server_url.to_owned(),
        vault_id: vault_id.to_owned(),
        version: None,
        digest: None,
        history: None,
        enabled,
        write_key: None,
        pending: Vec::new(),
    }
}

async fn current<H: SyncHost>(host: &H, expected: Option<&str>) -> Result<Snapshot, String> {
    let snap = host.snapshot().await?;
    if expected.is_some_and(|session| session != snap.session) {
        return Err("Unlock session changed before sync could start".into());
    }
    Ok(snap)
}

/// Before uploading a changed local vault too large to risk a doomed
/// transfer: whether to try the conditional upload (`Some(true)`), or skip it
/// and compare with the cloud copy (`Some(false)`, the cloud moved past
/// `base`). `None` means the cloud vault this one synced with is missing.
fn upload_first(base: Option<&str>, remote: Option<&str>) -> Option<bool> {
    match (base, remote) {
        (Some(_), None) => None,
        (base, Some(remote)) => Some(base == Some(remote)),
        (None, None) => Some(true),
    }
}

/// A fetched cloud copy against the local file. A comparison is required
/// before declaring a conflict: independently uploaded ciphertext may already
/// be byte-for-byte equal to the local vault.
#[derive(Debug, PartialEq, Eq)]
enum Comparison {
    Same,
    Conflict,
    Download,
}

/// How a changed local state stands to the one its checkpoint synchronized
/// ([`Binding::history`]), by the history storage records as synchronized
/// ([`Snapshot::synced`]). A restored backup carries the marker it was
/// backed up with, so it never passes for a successor of a newer checkpoint.
/// Only [`Lineage::Descends`] may replace the cloud copy: everything else
/// compares with it first.
#[derive(Debug, PartialEq, Eq)]
enum Lineage {
    /// Proven: storage still records the checkpoint's history as synced (the
    /// state went on from it), the state is exactly the one the checkpoint
    /// names (a resolution's merge), or the checkpoint names no cloud
    /// version, so an upload can only create the cloud vault.
    Descends,
    /// An earlier synchronized state, unchanged since: everything in it
    /// reached the cloud, so the cloud copy replaces it like an unchanged
    /// vault's.
    Behind,
    /// Changed since an earlier synchronized state: the cloud copy may hold
    /// changes this state never saw, so the two are compared like
    /// concurrent edits, never replaced unseen.
    Diverged,
    /// The checkpoint names a cloud version but no well-formed history (the
    /// session ended before it could be recorded, storage could not mark
    /// it, or the file was damaged): compared like [`Lineage::Diverged`].
    Unknown,
}

/// The storage history checkpoint `state` names ([`Binding::history`]).
fn recorded(state: &Binding) -> Option<[u8; 32]> {
    hex::decode(state.history.as_deref()?).ok()?.try_into().ok()
}

fn lineage(snap: &Snapshot, state: &Binding) -> Lineage {
    if state.version.is_none() {
        return Lineage::Descends;
    }
    let Some(recorded) = recorded(state) else {
        return Lineage::Unknown;
    };
    if [snap.synced, snap.history].contains(&Some(recorded)) {
        Lineage::Descends
    } else if snap.synced.is_some() && snap.synced == snap.history {
        Lineage::Behind
    } else {
        Lineage::Diverged
    }
}

fn compare_snapshot(local_changed: bool, same_contents: bool) -> Comparison {
    if same_contents {
        Comparison::Same
    } else if local_changed {
        Comparison::Conflict
    } else {
        Comparison::Download
    }
}

/// Identity and size of a local file, to notice changes without reading it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    created: Option<std::time::SystemTime>,
    #[cfg(unix)]
    inode: u64,
}

impl FileStamp {
    pub fn of(path: &Path) -> std::io::Result<Self> {
        let metadata = std::fs::metadata(path)?;
        Ok(Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            created: metadata.created().ok(),
            #[cfg(unix)]
            inode: {
                use std::os::unix::fs::MetadataExt;
                metadata.ino()
            },
        })
    }
}

/// A successful sync and the local state it leaves synchronized, so a caller
/// watching for local changes can treat exactly that state as processed.
#[derive(Debug)]
pub struct Synced {
    /// What the sync did, including [`Synced::notice`] when there is one.
    pub message: String,
    /// Something the person must be told even after a background sync:
    /// recovery copies open with a password or key file this vault no
    /// longer uses (`recovery::notice`). Every reply recomputes it.
    pub notice: Option<String>,
    /// The checkpoint on disk after the sync.
    pub binding: Binding,
    pub local: Local,
}

/// What a successful sync did to the local vault file.
#[derive(Debug, PartialEq, Eq)]
pub enum Local {
    /// Still the file the sync read; any later edit is not synchronized.
    Unchanged,
    /// Replaced by the cloud copy: the vault revision and the stamp of its
    /// [`Vault::committed_file`] right after the replacement (`file` is
    /// `None` if it could not be inspected).
    Replaced {
        revision: u64,
        file: Option<FileStamp>,
    },
}

/// Under the vault owner: fails if the vault's committed state or its sync
/// checkpoint changed since `snap` was taken.
fn unchanged(vault: &Vault, snap: &Snapshot) -> Result<(), String> {
    unchanged_from(vault, &snap.path, &snap.token, snap.state.as_ref())
}
fn unchanged_from(
    vault: &Vault,
    path: &Path,
    token: &str,
    state: Option<&Binding>,
) -> Result<(), String> {
    if binding(path)?.as_ref() != state || vault.sync_token() != token {
        return Err("Local vault or sync settings changed; review again".into());
    }
    Ok(())
}

/// Under the vault owner, for a sync that uploads or preserves the whole
/// vault: the portable snapshot of exactly the state `snap` names.
fn whole(vault: &Vault, snap: &Snapshot) -> Result<Vec<u8>, String> {
    unchanged(vault, snap)?;
    vault.sync_snapshot()
}

/// A failed sync. `stuck` is set when retrying cannot succeed until the local
/// vault or the cloud version changes (a conflict, a missing cloud vault, or a
/// cloud snapshot this session cannot or must not apply).
#[derive(Debug)]
pub struct SyncError {
    pub message: String,
    pub stuck: Option<Stuck>,
    /// The credential notice, as on [`Synced::notice`]: a failure may come
    /// after a credential change committed, and the notice is due anyway.
    pub notice: Option<String>,
}

impl SyncError {
    /// The message, followed by the notice if there is one.
    pub fn into_message(self) -> String {
        match self.notice {
            Some(notice) => format!("{}\n{notice}", self.message),
            None => self.message,
        }
    }
}

/// The two copies a stuck sync compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stuck {
    /// Cloud version, or `None` when the cloud vault is missing.
    pub remote: Option<String>,
    /// Digest of the local encrypted vault file.
    pub local: String,
}

impl From<String> for SyncError {
    fn from(message: String) -> Self {
        Self {
            message,
            stuck: None,
            notice: None,
        }
    }
}
impl From<&str> for SyncError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

const REMOTE_MISSING: &str = "Cloud vault is missing; local vault preserved";
const UP_TO_DATE: &str = "Vault is up to date";
const CONFLICT: &str = "Sync conflict: local and cloud vaults both changed. Both copies are \
                        preserved; review the conflicts before synchronizing again.";

pub async fn sync<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    bind: Bind,
) -> Result<String, String> {
    sync_checked(host, expected, bind)
        .await
        .map(|synced| synced.message)
        .map_err(SyncError::into_message)
}

/// The credential notice for the vault of unlock `session`
/// (`recovery::notice`), computed under the vault owner; `None` once the
/// session ended.
async fn notice_of<H: SyncHost>(host: &H, session: String) -> Option<String> {
    let directory = host.directory();
    with_unlocked(host, session, move |vault, credentials| {
        Ok(recovery::notice(&directory, vault, credentials))
    })
    .await
    .ok()
    .flatten()
}

/// `message`, followed by `notice` if there is one.
fn with_notice(message: String, notice: Option<&String>) -> String {
    match notice {
        Some(notice) => format!("{message}\n{notice}"),
        None => message,
    }
}

/// What a waiting download returned for the version a vault last
/// synchronized: hand it to [`sync_prefetched`].
pub struct Prefetched {
    known: String,
    fetched: Fetched,
}

impl Prefetched {
    /// The cloud version it carries, or `None` when the cloud vault is gone.
    pub fn version(&self) -> Option<&str> {
        match &self.fetched {
            Fetched::Remote(remote) => Some(&remote.version),
            _ => None,
        }
    }
}

/// Waits up to `wait` (at most [`super::WAIT`]) for cloud vault `id` to
/// move past version `known`. `None` means it did not; otherwise the records
/// already downloaded, which [`sync_prefetched`] applies instead of
/// downloading them again when `known` is still the version the vault last
/// synchronized.
pub async fn wait_remote(
    client: &CloudClient,
    id: &str,
    known: &str,
    wait: std::time::Duration,
) -> Result<Option<Prefetched>, String> {
    match client.fetch(id, Some(known), Some(wait)).await? {
        Fetched::NotModified => Ok(None),
        fetched => Ok(Some(Prefetched {
            known: known.to_owned(),
            fetched,
        })),
    }
}

/// One request in the common cases: a conditional download (If-None-Match)
/// when only the cloud may have changed, or a conditional upload (If-Match)
/// when the local vault changed. With a server that stores delta chains
/// (docs/sync-deltas.md), the upload is an encrypted delta of the changed
/// items and the download only the records after the synchronized version.
/// A rejected upload downloads for comparison.
pub async fn sync_checked<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    bind: Bind,
) -> Result<Synced, SyncError> {
    // Boxed: the sync state machine is large, and debug builds move futures
    // by value (a spawned host task would otherwise copy it on the stack).
    Box::pin(sync_inner(host, expected, bind, None)).await
}

/// [`sync_checked`] after a waiting download: `prefetched` stands in for the
/// download when the local vault is still at the version it was fetched
/// for, and is discarded otherwise.
pub async fn sync_prefetched<H: SyncHost>(
    host: &H,
    prefetched: Prefetched,
) -> Result<Synced, SyncError> {
    Box::pin(sync_inner(host, None, Bind::Existing, Some(prefetched))).await
}

/// How often a sync starts over because the vault's credentials changed
/// between reading its snapshot and preparing the upload.
const RESTARTS: usize = 3;

async fn sync_inner<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    bind: Bind,
    prefetched: Option<Prefetched>,
) -> Result<Synced, SyncError> {
    let mut session = None;
    let mut result = sync_restarting(host, expected, bind, prefetched, &mut session).await;
    // Success or not, every reply reports the notice the copies call for
    // (none when no snapshot could be read).
    if let Some(session) = session {
        let notice = notice_of(host, session).await;
        match &mut result {
            Ok(synced) => {
                synced.message = with_notice(std::mem::take(&mut synced.message), notice.as_ref());
                synced.notice = notice;
            }
            Err(error) => error.notice = notice,
        }
    }
    result
}

/// Sync attempts until one finishes, each from a fresh read; `session` is
/// the unlock session of the last snapshot read.
async fn sync_restarting<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    bind: Bind,
    mut prefetched: Option<Prefetched>,
    session: &mut Option<String>,
) -> Result<Synced, SyncError> {
    for _ in 0..RESTARTS {
        let snap = current(host, expected).await?;
        *session = Some(snap.session.clone());
        if let Some(synced) = sync_attempt(host, snap, bind, &mut prefetched).await? {
            return Ok(synced);
        }
    }
    Err("The vault's credentials changed during sync; try again".into())
}

/// One sync of `snap`, read by [`sync_inner`]; `None` asks to start over
/// from a fresh read.
async fn sync_attempt<H: SyncHost>(
    host: &H,
    snap: Snapshot,
    bind: Bind,
    prefetched: &mut Option<Prefetched>,
) -> Result<Option<Synced>, SyncError> {
    let client = host.client().await?;
    let mut state = match snap.state.clone() {
        Some(state) => state,
        None if bind == Bind::Existing => return Err(NOT_BOUND.into()),
        None => new_binding(&client.url, &snap.id, true),
    };
    if state.server_url != client.url || state.vault_id != snap.id {
        return Err(
            "Sync binding belongs to a different server or vault; local copy preserved".into(),
        );
    }
    // The checkpoint a download must find unchanged on disk.
    let mut checkpoint = snap.state.clone();
    if bind == Bind::Enable && checkpoint.as_ref() != Some(&enabled(&state)) {
        state.enabled = true;
        save_binding(&snap.path, &state)?;
        checkpoint = Some(state.clone());
    }
    if !state.enabled {
        return Err("Sync is disabled for this vault".into());
    }
    // What the checkpoint records once this state is synchronized.
    let local_digest = snap.token.clone();
    let local_changed = !snap.names(state.digest.as_deref());
    let lineage = if local_changed {
        lineage(&snap, &state)
    } else {
        Lineage::Descends
    };
    // An unchanged earlier state takes the full cloud copy, as an unchanged
    // vault takes the records after its version.
    let local_changed = local_changed && lineage != Lineage::Behind;
    let in_place = |message: &str, binding: &Binding| Synced {
        message: message.to_owned(),
        notice: None,
        binding: binding.clone(),
        local: Local::Unchanged,
    };
    let stuck = |remote: Option<&str>, message: String| SyncError {
        message,
        stuck: Some(Stuck {
            remote: remote.map(str::to_owned),
            local: local_digest.clone(),
        }),
        notice: None,
    };
    let fetched = if local_changed {
        // Without proof that it descends from the checkpoint, the state
        // uploads nothing: comparing it with the cloud copy finds it equal or
        // reports the conflict, whose resolution keeps both in recovery copies.
        if lineage == Lineage::Descends {
            // The upload's authorization belongs to the snapshot's own data
            // key: if the session's credentials no longer are the snapshot's,
            // start over rather than mix one with the other.
            let Some(outgoing) = prepare(host, &snap, checkpoint.clone(), &state).await? else {
                return Ok(None);
            };
            let keys = outgoing
                .write
                .ok_or("Unlock the vault before synchronizing it")?;
            // Every recorded attempt may still be the cloud head: before one
            // more, see which (none is ever dropped unseen). A full download
            // (no If-None-Match) is a fence for this device's earlier uploads:
            // the server answers it only after a commit in progress, and none
            // that arrived before it commits afterwards, so what it shows is
            // final for every recorded attempt (all of which ended here first).
            if state.pending.len() >= MAX_PENDING {
                let fetched = client.fetch(&snap.id, None, None).await?;
                if binding(&snap.path)? == checkpoint {
                    match own_upload(&state, &fetched) {
                        Some(own) => adopt(host, &snap, &mut state, own).await,
                        // None is the head, and none can commit any more (the
                        // fence). Either none committed, or another device has
                        // written after one that did: then the head is an
                        // ordinary concurrent change (compared, with a
                        // comparison copy if this data key cannot open it),
                        // and the records hold no key, so forgetting them
                        // loses nothing.
                        None => state.pending.clear(),
                    }
                    save_binding(&snap.path, &state)?;
                }
                return Ok(None);
            }
            // The key the server last confirmed holding (an earlier data
            // key's after a rotation), else this data key's.
            let mut authorize = state
                .write_key
                .as_deref()
                .and_then(|id| keys.find(id))
                .unwrap_or(keys.current());
            let installed = write_key_id(keys.current());
            let mut delta = outgoing.delta;
            // The portable snapshot, built (or read from its cache) and
            // hashed only once a full upload is needed.
            let mut full: Option<FullUpload> = None;
            let mut retried = false;
            loop {
                // A new data key's write key reaches the server only with a
                // full snapshot, which replaces the key it authorizes with.
                let replace = (authorize != keys.current()).then(|| keys.current());
                let auth = WriteAuth {
                    key: authorize,
                    replace,
                };
                let mut stale = false;
                let mut refusal = None;
                if replace.is_none()
                    && let (Some(outgoing), Some(base)) = (delta.take(), state.version.clone())
                {
                    let after = outgoing.after.clone();
                    let sent = version(&outgoing.bytes);
                    let (saved, fresh) = remember(
                        &snap.path,
                        &mut state,
                        &sent,
                        &local_digest,
                        &installed,
                        snap.history,
                    )?;
                    checkpoint = Some(saved);
                    let uploaded =
                        Box::pin(upload_delta(host, &client, &snap, &base, outgoing, &auth))
                            .await?;
                    // Any reply but a commit settles the attempt: nothing was
                    // stored. Without a reply (an error) it stays pending, and
                    // so does an earlier unanswered attempt with these bytes
                    // (which may be the head this reply refused).
                    if fresh && !matches!(uploaded, DeltaUploaded::Committed(_)) {
                        checkpoint = Some(settle(&snap.path, &mut state, &sent)?);
                    }
                    match uploaded {
                        DeltaUploaded::Committed(version) => {
                            state.version = Some(version);
                            state.digest = Some(local_digest.clone());
                            state.write_key = Some(installed);
                            state.pending.clear();
                            commit(host, &snap, &mut state, Some(after), snap.key).await?;
                            return Ok(Some(in_place("Uploaded encrypted vault changes", &state)));
                        }
                        DeltaUploaded::Stale => stale = true,
                        DeltaUploaded::Refused(named) => refusal = Some(named),
                        DeltaUploaded::Snapshot | DeltaUploaded::MissingBlobs(_) => {}
                        DeltaUploaded::Rejected(message) => return Err(message.into()),
                    }
                }
                if !stale && refusal.is_none() {
                    let mut upload = match full.take() {
                        Some(upload) if !upload.bytes.is_empty() => upload,
                        _ => full_upload(host, &snap, checkpoint.clone()).await?,
                    };
                    // Large bodies check the version first instead of risking
                    // a doomed transfer.
                    let attempt = if upload.bytes.len() > DIRECT_UPLOAD_BYTES {
                        let remote = client.head(&snap.id).await?.map(|remote| remote.version);
                        upload_first(state.version.as_deref(), remote.as_deref())
                            .ok_or_else(|| stuck(None, REMOTE_MISSING.into()))?
                    } else {
                        true
                    };
                    if attempt {
                        // Kept for one retry with another key only when the
                        // vault holds another.
                        let body = if keys.has_older() && !retried {
                            upload.bytes.clone()
                        } else {
                            std::mem::take(&mut upload.bytes)
                        };
                        let (saved, fresh) = remember(
                            &snap.path,
                            &mut state,
                            &upload.version,
                            &local_digest,
                            &installed,
                            snap.history,
                        )?;
                        checkpoint = Some(saved);
                        // The server compares the base version atomically
                        // before committing: If-Match on the version the
                        // checkpoint names, or create-only without one.
                        let uploaded = client
                            .try_upload(
                                &snap.id,
                                state.version.as_deref(),
                                (body, &upload.version),
                                &auth,
                            )
                            .await?;
                        if fresh && !matches!(uploaded, Uploaded::Committed(_)) {
                            checkpoint = Some(settle(&snap.path, &mut state, &upload.version)?);
                        }
                        match uploaded {
                            Uploaded::Committed(version) => {
                                state.version = Some(version);
                                state.digest = Some(local_digest.clone());
                                state.write_key = Some(installed);
                                state.pending.clear();
                                commit(host, &snap, &mut state, upload.base, upload.key).await?;
                                return Ok(Some(in_place(
                                    "Uploaded encrypted vault changes",
                                    &state,
                                )));
                            }
                            // The cloud changed or vanished: compare before
                            // declaring a conflict.
                            Uploaded::Stale => {}
                            Uploaded::Refused(named) => refusal = Some(named),
                            Uploaded::Rejected(message) => return Err(message.into()),
                        }
                    }
                    full = Some(upload);
                }
                let Some(named) = refusal else { break };
                // The server names the key it holds (after a lost reply, or a
                // rotation elsewhere): retry once with it if this vault keeps it.
                if let Some(key) = named.as_deref().and_then(|id| keys.find(id))
                    && key != authorize
                    && !retried
                {
                    authorize = key;
                    retried = true;
                    continue;
                }
                if state.version.is_none() {
                    return Err(stuck(None, CREATE_REFUSED.into()));
                }
                // A refused write key on the version this vault synchronized
                // stays refused: the cloud vault belongs to another vault key.
                // If the cloud moved on, compare as for any concurrent change.
                let remote = client.head(&snap.id).await?.map(|remote| remote.version);
                if remote == state.version {
                    return Err(stuck(remote.as_deref(), WRITE_REFUSED.into()));
                }
                break;
            }
        }
        let fetched = client.fetch(&snap.id, None, None).await?;
        // A cloud head that is one of this device's pending uploads is its
        // own commit whose reply was lost (versions are content digests):
        // the checkpoint moves to it, and the sync starts over from there
        // instead of comparing copies (a later rotation may no longer open
        // that upload). Anything after it is a concurrent change as usual.
        if let Some(own) = own_upload(&state, &fetched) {
            // Only over the checkpoint this sync read and recorded; a
            // concurrent change to it makes the restart re-read instead.
            if binding(&snap.path)? == checkpoint {
                adopt(host, &snap, &mut state, own).await;
                save_binding(&snap.path, &state)?;
            }
            return Ok(None);
        }
        fetched
    } else if lineage == Lineage::Behind {
        client.fetch(&snap.id, None, None).await?
    } else {
        match prefetched.take() {
            Some(prefetched) if state.version.as_ref() == Some(&prefetched.known) => {
                prefetched.fetched
            }
            _ => {
                client
                    .fetch(&snap.id, state.version.as_deref(), None)
                    .await?
            }
        }
    };
    let mut remote = match fetched {
        Fetched::NotModified => {
            // The unchanged state is the cloud's version: record it as
            // synchronized if the checkpoint does not say so yet.
            if recorded(&state) != snap.history || snap.synced != snap.history {
                repair(host, &snap, &mut state, checkpoint).await;
            }
            return Ok(Some(in_place(UP_TO_DATE, &state)));
        }
        Fetched::Missing if state.version.is_none() && !local_changed => {
            return Ok(Some(in_place(UP_TO_DATE, &state)));
        }
        Fetched::Missing => return Err(stuck(None, REMOTE_MISSING.into())),
        Fetched::Remote(remote) => remote,
    };
    if remote.snapshot.is_none() {
        // Only the records after the synchronized version: apply them in
        // place, or download the full chain when they do not continue it.
        if local_changed {
            return Err("Unexpected cloud response".into());
        }
        let blobs = Box::pin(fetch_blobs(host, &client, &snap, &remote.deltas)).await?;
        match Box::pin(apply_deltas(
            host,
            &snap,
            checkpoint.clone(),
            &state,
            remote,
            blobs,
        ))
        .await?
        {
            Ok(synced) => return Ok(Some(synced)),
            Err((version, ChainError::Rejected(message))) => {
                return Err(stuck(Some(&version), message));
            }
            Err((_, ChainError::Gap)) => {}
        }
        remote = match client.fetch(&snap.id, None, None).await? {
            Fetched::Remote(remote) if remote.snapshot.is_some() => remote,
            Fetched::Missing => return Err(stuck(None, REMOTE_MISSING.into())),
            _ => return Err("Unexpected cloud response".into()),
        };
    }
    let version = remote.version;
    let (_, bytes) = remote.snapshot.expect("a full cloud copy");
    let deltas = remote.deltas;
    // A comparison is required before declaring a conflict: independently
    // uploaded ciphertext may already be byte-for-byte equal to the local
    // vault's cached snapshot (whose record names exactly this state). Both
    // are named by their SHA-256 (the cloud version, which the client checked
    // against the bytes downloaded), so nothing is hashed here.
    let anchor = (version.clone(), bytes.len());
    let same = deltas.is_empty() && snap.cached.as_ref() == Some(&anchor);
    match compare_snapshot(local_changed, same) {
        Comparison::Same => {
            state.version = Some(version);
            state.digest = Some(local_digest.clone());
            state.pending.clear();
            commit_at(host, &snap, &mut state, anchor).await?;
            return Ok(Some(in_place(UP_TO_DATE, &state)));
        }
        Comparison::Conflict => return Err(stuck(Some(&version), CONFLICT.into())),
        Comparison::Download => {}
    }
    let blobs = fetch_blobs(host, &client, &snap, &deltas).await?;
    let step = Received::step(state.version.as_deref(), &version);
    // The version arrived with these records, so a concurrent upload cannot mismatch them.
    state.version = Some(version.clone());
    // The cloud copy's own data key is the one its uploader installed.
    state.write_key = None;
    state.pending.clear();
    let path = snap.path;
    let unchanged = local_digest.clone();
    let (directory, url, id) = (host.directory(), client.url, snap.id);
    let applied = with_unlocked(host, snap.session, move |vault, key| {
        // The step this commit records starts at the checkpoint on disk.
        saving::flush(&path)?;
        unchanged_from(vault, &path, &unchanged, checkpoint.as_ref())
            .map_err(|_| "Local vault changed during download; both copies preserved")?;
        // Applying replaces this device's key block with the cloud's. When
        // that settles concurrent credential changes against this device,
        // its own credentials are kept in a recovery copy before anything is
        // replaced. Once the apply commits, the copy's credentials differ
        // from the vault's, and the notice lists it (`recovery::notice`).
        let concurrent = match (key_block(key), file_key_block(&bytes)) {
            (Some(local), Some(cloud)) => {
                KeyChoice::between(&local, &cloud) == KeyChoice::Cloud { concurrent: true }
            }
            _ => false,
        };
        // An unchanged retry reuses the copy an earlier attempt made (the
        // cached snapshot stays the same until the vault changes).
        let kept = if concurrent {
            let local_bytes = vault.sync_snapshot()?;
            Some(recovery::keep_credentials(
                &directory,
                &url,
                &id,
                &local_bytes,
            )?)
        } else {
            None
        };
        // A chain that cannot be applied stays unapplicable until it changes.
        // Nothing was replaced then: this device's credentials still open the
        // vault, so the copy is not announced, but the error names it. It is
        // never removed automatically (another session may have opened it);
        // it stays listed until the person deletes recovery copies.
        let applied = match vault.apply_cloud_chain(key, &bytes, &deltas, &blobs, step) {
            Ok(applied) => applied,
            Err(error) => {
                return Ok(Err(match kept {
                    Some(name) => format!(
                        "{error}. This vault, with its current password or key file, is \
                         also kept in recovery copy {name}"
                    ),
                    None => error,
                }));
            }
        };
        // From here on the cloud copy is active. Every later failure keeps
        // the recovery copy, which the notice on this reply already lists.
        state.digest = Some(vault.sync_token());
        let base = session_key(key).map(|adopted| (applied.base, adopted));
        record(vault, key, &path, &mut state, vault.sync_history(), base)?;
        if let Some(unconfirmed) = applied.unconfirmed {
            return Err(format!(
                "Downloaded and applied cloud changes, but {unconfirmed}"
            ));
        }
        // Read under the vault owner, so no later edit can be mistaken for it.
        let local = Local::Replaced {
            revision: vault.vault_revision(),
            file: vault
                .committed_file()
                .ok()
                .and_then(|file| FileStamp::of(&file).ok()),
        };
        Ok(Ok(Synced {
            message: "Downloaded and applied cloud changes".to_owned(),
            notice: None,
            binding: state,
            local,
        }))
    })
    .await?;
    applied
        .map(Some)
        .map_err(|message| stuck(Some(&version), message))
}

/// Records, durably before it is sent, an upload of record `sent` carrying
/// the local state with digest `digest` that installs write key `installed`,
/// and returns the checkpoint as saved, and whether the record is new (not
/// an earlier unanswered attempt with the same bytes). A record is removed
/// only once the attempt that added it is settled (any reply but a lost one)
/// or seen as the cloud head, never to make room: [`sync_attempt`]
/// reconciles a full list first.
///
/// The checkpoint is replaced without a comparison: engine operations on
/// one vault are serialized (the host's sync lock), and every later step
/// still checks the checkpoint against the one saved here.
fn remember(
    path: &Path,
    state: &mut Binding,
    sent: &str,
    digest: &str,
    installed: &str,
    history: Option<[u8; 32]>,
) -> Result<(Binding, bool), String> {
    let fresh = !state.pending.iter().any(|pending| pending.version == sent);
    if fresh {
        if state.pending.len() >= MAX_PENDING {
            return Err("Too many unconfirmed uploads; synchronize again".into());
        }
        state.pending.push(PendingUpload {
            version: sent.to_owned(),
            digest: digest.to_owned(),
            write_key: installed.to_owned(),
            history: history.map(hex::encode),
        });
    }
    save_binding(path, state)?;
    Ok((state.clone(), fresh))
}

/// Forgets the attempt to upload record `sent` after a reply that stored
/// nothing; returns the checkpoint as saved.
fn settle(path: &Path, state: &mut Binding, sent: &str) -> Result<Binding, String> {
    let before = state.pending.len();
    state.pending.retain(|pending| pending.version != sent);
    if state.pending.len() != before {
        save_binding(path, state)?;
    }
    Ok(state.clone())
}

/// The pending upload of this device that the fetched cloud head is: its
/// own commit whose reply was lost (versions are content digests).
fn own_upload(state: &Binding, fetched: &Fetched) -> Option<PendingUpload> {
    let Fetched::Remote(remote) = fetched else {
        return None;
    };
    state
        .pending
        .iter()
        .find(|pending| pending.version == remote.version)
        .cloned()
}

/// Moves checkpoint `state` to its own upload `own`, now the cloud head.
/// The checkpoint names the uploaded state's history only once storage
/// recorded it as synced, which it does only for an ancestor of the
/// session's state (`Vault::mark_synced`); otherwise the next changed sync
/// compares first.
async fn adopt<H: SyncHost>(host: &H, snap: &Snapshot, state: &mut Binding, own: PendingUpload) {
    let history: Option<[u8; 32]> = own
        .history
        .as_deref()
        .and_then(|history| hex::decode(history).ok()?.try_into().ok());
    state.version = Some(own.version);
    state.digest = Some(own.digest);
    state.write_key = Some(own.write_key);
    state.pending.clear();
    state.history = None;
    if history.is_some() {
        let mut next = state.clone();
        if let Ok(marked) = with_unlocked(host, snap.session.clone(), move |vault, _| {
            mark_synced(vault, &mut next, history);
            Ok(next.history)
        })
        .await
        {
            state.history = marked;
        }
    }
}

/// Uploads a delta, first storing any blob it references that the server
/// lacks (one retry: the server names them).
async fn upload_delta<H: SyncHost>(
    host: &H,
    client: &CloudClient,
    snap: &Snapshot,
    base: &str,
    delta: crate::vault::OutgoingDelta,
    auth: &WriteAuth<'_>,
) -> Result<DeltaUploaded, String> {
    let mut sent_blobs = false;
    loop {
        match client
            .try_upload_delta(&snap.id, base, delta.bytes.clone(), auth)
            .await?
        {
            DeltaUploaded::MissingBlobs(missing) if !sent_blobs => {
                let references = missing
                    .iter()
                    .map(|id| delta.blobs.iter().find(|r| &r.id == id).copied())
                    .collect::<Option<Vec<_>>>()
                    .ok_or("Sync server asked for an attachment this change does not use")?;
                let sealed = with_unlocked(host, snap.session.clone(), move |vault, _| {
                    references
                        .iter()
                        .map(|reference| {
                            vault
                                .export_blob(reference)
                                .map(|bytes| (reference.id, bytes))
                                .map_err(|error| error.to_string())
                        })
                        .collect::<Result<Vec<_>, String>>()
                })
                .await?;
                for (id, bytes) in sealed {
                    // A full attachment store takes a snapshot (attachments
                    // inline), which supersedes the deltas that fill it.
                    if client.put_blob(&snap.id, &id, bytes, auth).await? == BlobStored::Full {
                        return Ok(DeltaUploaded::Snapshot);
                    }
                }
                sent_blobs = true;
            }
            DeltaUploaded::MissingBlobs(_) => {
                return Err("Sync server did not keep this change's attachments".into());
            }
            other => return Ok(other),
        }
    }
}

/// Downloads the blobs `records` declare that this device does not hold.
async fn fetch_blobs<H: SyncHost>(
    host: &H,
    client: &CloudClient,
    snap: &Snapshot,
    records: &[Vec<u8>],
) -> Result<Vec<(BlobId, Vec<u8>)>, String> {
    let declared = declared_blobs(records);
    if declared.is_empty() {
        return Ok(Vec::new());
    }
    let missing = with_unlocked(host, snap.session.clone(), move |vault, credentials| {
        vault
            .missing_blobs(credentials, &declared)
            .map_err(|error| error.to_string())
    })
    .await?;
    let mut blobs = Vec::with_capacity(missing.len());
    let mut total = 0u64;
    for id in missing {
        let sealed = client.get_blob(&snap.id, &id).await?;
        total += sealed.len() as u64;
        if total > 2 * MAX_BYTES {
            return Err("Cloud changes reference too many attachments".into());
        }
        blobs.push((id, sealed));
    }
    Ok(blobs)
}

/// Records in storage that the state with storage `history` is synchronized
/// ([`Vault::mark_synced`]) and, once it does, names that history in
/// checkpoint `state`, which is saved after it. A later sync then takes the
/// vault for a successor of the checkpoint only while storage still records
/// that history ([`Lineage`]); a checkpoint without one is never compared.
fn mark_synced(vault: &Vault, state: &mut Binding, history: Option<[u8; 32]>) {
    state.history = history
        .filter(|history| vault.mark_synced(*history).unwrap_or(false))
        .map(hex::encode);
}

/// Under the vault owner: records the state `snap` names, unchanged and
/// found to be the cloud's version of checkpoint `state`, as synchronized,
/// and saves the checkpoint with its history. Best effort: without it the
/// next changed sync compares first.
async fn repair<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    state: &mut Binding,
    checkpoint: Option<Binding>,
) {
    let (path, token, history) = (snap.path.clone(), snap.token.clone(), snap.history);
    let mut next = state.clone();
    let repaired = with_unlocked(host, snap.session.clone(), move |vault, _| {
        unchanged_from(vault, &path, &token, checkpoint.as_ref())?;
        mark_synced(vault, &mut next, history);
        if next.history.is_none() {
            return Err("not recorded".into());
        }
        save_binding(&path, &next).map(|()| next)
    })
    .await;
    if let Ok(repaired) = repaired {
        *state = repaired;
    }
}

/// Seals `base` as the sync base of checkpoint `state`, at which the cloud
/// holds the key block with digest `cloud_key`. Only for a checkpoint whose
/// history storage records as synced ([`mark_synced`]), so deltas are
/// derived from the base only while the vault descends from it. Best effort:
/// a missing base only costs a full transfer (it has no say in which
/// credentials a merge keeps).
fn seal_base(
    vault: &Vault,
    credentials: &VaultCredentials,
    state: &Binding,
    (base, cloud_key): (BaseState, [u8; 32]),
) -> Option<Vec<u8>> {
    let (version, digest) = (state.version.as_ref()?, state.digest.as_ref()?);
    let history = recorded(state)?;
    vault
        .seal_sync_base(credentials, version, digest, (base, history), cloud_key)
        .ok()
}

/// Under the vault owner: records in storage that the state with storage
/// `history` is synchronized ([`Vault::mark_synced`]) and saves checkpoint
/// `state`, which then names that history, with `base` (and the digest of
/// the cloud's key block) as its sync base. Without a recorded history the
/// checkpoint names none and has no base.
///
/// The manifest, the base and the checkpoint are written first and flushed
/// at once. The marker is then made durable before the checkpoint is
/// installed: a checkpoint naming a history that storage does not record
/// would make an edit made after a crash a needless conflict. The base and
/// the checkpoint need no order ([`StagedCheckpoint::install`]).
fn record(
    vault: &Vault,
    credentials: &VaultCredentials,
    path: &Path,
    state: &mut Binding,
    history: Option<[u8; 32]>,
    base: Option<(BaseState, [u8; 32])>,
) -> Result<(), String> {
    saving::discard(path);
    if let Some(history) = history {
        state.history = Some(hex::encode(history));
        let base = base.and_then(|base| seal_base(vault, credentials, state, base));
        let staged = StagedCheckpoint::new(path, state, base.as_deref())?;
        if vault
            .mark_synced_beside(history, &staged.files())
            .unwrap_or(false)
        {
            return staged.install();
        }
    }
    state.history = None;
    let _ = std::fs::remove_file(base_path(path));
    save_binding(path, state)
}

/// The session's key block digest, which a download or apply just adopted.
fn session_key(credentials: &VaultCredentials) -> Option<[u8; 32]> {
    key_block(credentials).map(|block| block.digest())
}

/// Saves checkpoint `state` after a sync that left the state `snap` names
/// synchronized, with `base` as its sync base (`None` removes the base, so
/// the next upload is a full snapshot). `state` becomes the saved
/// checkpoint, which names the state's history if storage recorded it
/// ([`mark_synced`]).
///
/// `uploaded_key` names the key block of the synchronized state, and the
/// base records it. A rewrap or rotation that finished during the transfer
/// has not reached the cloud: the session then holds another key block, so
/// no base is kept and the next upload is a full snapshot with the new key
/// block (a delta carries none).
///
/// The checkpoint's write key is the one the server now holds: the vault
/// then keeps no earlier write key than it (pruned at its next commit).
async fn commit<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    state: &mut Binding,
    base: Option<BaseState>,
    uploaded_key: Option<[u8; 32]>,
) -> Result<(), String> {
    seal(host, snap, state, Base::Known(base), uploaded_key).await
}

/// [`commit`] for a local state found equal to the cloud's full snapshot
/// (digest and size `anchor`): its base is that anchor, if the session still
/// holds exactly the state `snap` names.
async fn commit_at<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    state: &mut Binding,
    anchor: (String, usize),
) -> Result<(), String> {
    seal(host, snap, state, Base::Anchor(anchor), snap.key).await
}

/// The base a [`commit`] keeps.
enum Base {
    Known(Option<BaseState>),
    /// The state `snap` names, at the full snapshot with this digest and size.
    Anchor((String, usize)),
}

async fn seal<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    state: &mut Binding,
    base: Base,
    uploaded_key: Option<[u8; 32]>,
) -> Result<(), String> {
    let (path, mut saved, token) = (snap.path.clone(), state.clone(), snap.token.clone());
    let history = snap.history;
    let written = with_unlocked(host, snap.session.clone(), move |vault, credentials| {
        if let Some(installed) = &saved.write_key {
            vault.confirm_write_key(installed);
        }
        let base = uploaded_key
            .filter(|uploaded| session_key(credentials) == Some(*uploaded))
            .and_then(|uploaded| {
                let base = match base {
                    Base::Known(base) => base,
                    // The same state means the session holds exactly the
                    // synchronized one.
                    Base::Anchor((digest, len)) => (vault.sync_token() == token)
                        .then(|| vault.sync_base_at_anchor(&digest, len))
                        .flatten(),
                };
                Some((base?, uploaded))
            });
        // Also with another key block: the state reached the cloud.
        record(vault, credentials, &path, &mut saved, history, base).map(|()| saved)
    })
    .await;
    match written {
        Ok(saved) => {
            *state = saved;
            Ok(())
        }
        // The upload committed: the checkpoint is saved even if the session
        // ended, without a history storage may not have recorded.
        Err(_) => {
            state.history = None;
            save_binding(&snap.path, state)
        }
    }
}

/// Under the vault owner: the delta to upload for the state `snap` names,
/// if one can be derived from the sealed sync base, and the write keys any
/// upload of it needs. `None` when the session's credentials are no longer
/// those of the snapshot (key block `snap.key`): its write keys would not be
/// the snapshot's, so the sync starts over. Fails if the vault or its
/// checkpoint changed otherwise since `snap` was taken (the next sync sees
/// it).
async fn prepare<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
) -> Result<Option<Outgoing>, String> {
    let (path, token, key) = (snap.path.clone(), snap.token.clone(), snap.key);
    let (version, digest) = (state.version.clone(), state.digest.clone());
    with_unlocked(host, snap.session.clone(), move |vault, credentials| {
        if session_key(credentials) != key {
            return Ok(None);
        }
        unchanged_from(vault, &path, &token, checkpoint.as_ref())
            .map_err(|_| "Local vault changed while syncing; it syncs again next time")?;
        let base = read_base(&path);
        Ok(Some(vault.prepare_sync_upload(
            credentials,
            base.as_deref(),
            (version.as_deref(), digest.as_deref()),
        )))
    })
    .await
}

/// A full upload of the state a [`Snapshot`] names.
struct FullUpload {
    /// Its portable snapshot.
    bytes: Vec<u8>,
    /// The snapshot's cloud version (SHA-256), which the acknowledgement
    /// must name.
    version: String,
    /// The base the upload leaves once committed.
    base: Option<BaseState>,
    /// The key block the snapshot is encrypted under.
    key: Option<[u8; 32]>,
}

/// Under the vault owner: the full upload of the state `snap` names. Only a
/// full upload builds the portable snapshot (or reads its cache), and that
/// hashes it once.
async fn full_upload<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
) -> Result<FullUpload, String> {
    let (path, token) = (snap.path.clone(), snap.token.clone());
    with_unlocked(host, snap.session.clone(), move |vault, _| {
        unchanged_from(vault, &path, &token, checkpoint.as_ref())
            .map_err(|_| "Local vault changed while syncing; it syncs again next time")?;
        let (bytes, version) = vault.sync_snapshot_versioned()?;
        let base = vault.sync_base_at_anchor(&version, bytes.len());
        let key = file_key_block(&bytes).map(|block| block.digest());
        Ok(FullUpload {
            bytes,
            version,
            base,
            key,
        })
    })
    .await
}

/// Applies delta records that follow the synchronized version, from the
/// sealed base or the cached snapshot of this state. `Err` with
/// [`ChainError::Gap`] asks for the full chain.
///
/// The change is visible once its storage commit is durable: the vault owner
/// is released then, and the base and the checkpoint are saved a moment later
/// ([`saving`]). The commit marks the state as synced and names the step it
/// made ([`Received`]), from which the next sync restores a checkpoint that a
/// crash lost ([`catch_up`]).
async fn apply_deltas<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
    remote: crate::cloud::Remote,
    blobs: Vec<(BlobId, Vec<u8>)>,
) -> Result<Result<Synced, (String, ChainError)>, String> {
    let (path, token, cached) = (snap.path.clone(), snap.token.clone(), snap.cached.clone());
    let mut next = state.clone();
    let applied = with_unlocked(host, snap.session.clone(), move |vault, key| {
        // The step this commit records starts at the checkpoint on disk.
        saving::flush(&path)?;
        unchanged_from(vault, &path, &token, checkpoint.as_ref())
            .map_err(|_| "Local vault changed during download; both copies preserved")?;
        let base = read_base(&path);
        // Without a base, a cached snapshot of this state that the cloud
        // holds as a full copy anchors the records (`sync_base_at_anchor`).
        let anchor = cached.as_ref().map(|(digest, len)| (digest.as_str(), *len));
        let applied = match vault.apply_cloud_deltas(
            key,
            base.as_deref(),
            (next.version.as_deref(), next.digest.as_deref()),
            anchor,
            &remote.deltas,
            &blobs,
        ) {
            Ok(applied) => applied,
            Err(error) => return Ok(Err((remote.version, error))),
        };
        next.version = Some(remote.version);
        next.digest = Some(applied.digest);
        next.write_key = None;
        next.pending.clear();
        mark_synced(vault, &mut next, vault.sync_history());
        let base = session_key(key)
            .and_then(|adopted| seal_base(vault, key, &next, (applied.base, adopted)));
        let local = Local::Replaced {
            revision: vault.vault_revision(),
            file: vault
                .committed_file()
                .ok()
                .and_then(|file| FileStamp::of(&file).ok()),
        };
        saving::hold(&path, next.clone(), base, checkpoint);
        Ok(Ok((next, local, applied.unconfirmed)))
    })
    .await?;
    let (binding, local, unconfirmed) = match applied {
        Ok(applied) => applied,
        Err(error) => return Ok(Err(error)),
    };
    if let Some(unconfirmed) = unconfirmed {
        return Err(format!(
            "Downloaded and applied cloud changes, but {unconfirmed}"
        ));
    }
    Ok(Ok(Synced {
        message: "Downloaded and applied cloud changes".to_owned(),
        notice: None,
        binding,
        local,
    }))
}

/// Whether both copies a stuck sync compared are still unchanged. Costs one
/// metadata request instead of a full download.
pub async fn still_stuck<H: SyncHost>(host: &H, stuck: &Stuck) -> Result<bool, String> {
    let snap = current(host, None).await?;
    if snap.token != stuck.local {
        return Ok(false);
    }
    let remote = host.client().await?.head(&snap.id).await?;
    Ok(remote.map(|remote| remote.version) == stuck.remote)
}

pub struct Status {
    pub binding: Option<Binding>,
    pub local_changed: bool,
    /// The cloud head, when requested.
    pub remote: Option<RemoteVault>,
    /// The credential notice, as on [`Synced::notice`].
    pub notice: Option<String>,
}

pub async fn status<H: SyncHost>(host: &H, check_remote: bool) -> Result<Status, String> {
    let snap = current(host, None).await?;
    let remote = if check_remote {
        host.client().await?.head(&snap.id).await?
    } else {
        None
    };
    Ok(Status {
        local_changed: !snap.names(snap.state.as_ref().and_then(|b| b.digest.as_deref())),
        notice: notice_of(host, snap.session).await,
        binding: snap.state,
        remote,
    })
}

fn enabled(state: &Binding) -> Binding {
    Binding {
        enabled: true,
        ..state.clone()
    }
}

/// Turns sync on or off for this vault without transferring anything. A vault
/// without a checkpoint is refused for [`Bind::Existing`]; otherwise it gets a
/// new checkpoint (so a recovery copy can be marked disabled before any sync).
pub async fn set_enabled<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    enabled: bool,
    bind: Bind,
) -> Result<Binding, String> {
    let snap = current(host, expected).await?;
    let state = match snap.state.clone() {
        Some(mut state) => {
            if enabled && state.server_url != host.client().await?.url {
                return Err("Sync server differs from this vault's binding".into());
            }
            state.enabled = enabled;
            state
        }
        None if bind == Bind::Existing => return Err(NOT_BOUND.into()),
        None => new_binding(&host.client().await?.url, &snap.id, enabled),
    };
    let (saved, session) = (state.clone(), snap.session.clone());
    with_unlocked(host, session, move |vault, _| {
        unchanged(vault, &snap)?;
        save_binding(&snap.path, &saved)
    })
    .await?;
    Ok(state)
}

/// A cloud vault fetched for installation as a new local file.
pub struct Download {
    url: String,
    id: String,
    version: String,
    bytes: Vec<u8>,
    independent_copy: bool,
}

impl Download {
    /// Installs into `directory` and returns the new filename. An independent
    /// copy is a `comparison-` file that never syncs until enabled.
    pub fn install(self, directory: &Path) -> Result<String, String> {
        let prefix = if self.independent_copy {
            "comparison-"
        } else {
            ""
        };
        install_download(
            directory,
            prefix,
            &self.url,
            &self.id,
            Some(self.version),
            self.bytes,
            self.independent_copy,
        )
    }
}

/// Downloads a cloud vault. The host installs it while it can still accept files.
pub async fn download<H: SyncHost>(
    host: &H,
    id: &str,
    independent_copy: bool,
) -> Result<Download, String> {
    let client = host.client().await?;
    // A delta chain installs its full snapshot; the first sync after unlock
    // applies the records after it.
    let (version, bytes) = client
        .download(id)
        .await?
        .snapshot
        .ok_or("Unexpected cloud response")?;
    Ok(Download {
        url: client.url,
        id: id.to_owned(),
        version,
        bytes,
        independent_copy,
    })
}

/// Binds consent to the exact local state and cloud records, connection,
/// and unlock session.
fn review_token(snap: &Snapshot, server: &str, remote: &Remote) -> String {
    digest(
        &serde_json::to_vec(&(
            &snap.session,
            &snap.id,
            server,
            &snap.token,
            &remote.version,
            remote.digest(),
        ))
        .expect("strings serialize"),
    )
}

/// The cloud state of a full download as one portable encrypted snapshot.
fn materialize(
    vault: &Vault,
    credentials: &VaultCredentials,
    remote: &Remote,
    blobs: &[(BlobId, Vec<u8>)],
) -> Result<Vec<u8>, String> {
    let (_, snapshot) = remote
        .snapshot
        .as_ref()
        .ok_or("Unexpected cloud response")?;
    vault.materialize_cloud(credentials, snapshot, &remote.deltas, blobs)
}

/// Downloads the cloud copy and lists the fields that differ.
pub async fn review<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
) -> Result<ConflictReview, String> {
    let (snap, url, remote, blobs) = fetch_for_review(host, expected).await?;
    let token = review_token(&snap, &url, &remote);
    let session = snap.session.clone();
    with_unlocked(host, session, move |vault, credentials| {
        unchanged(vault, &snap)?;
        let bytes = materialize(vault, credentials, &remote, &blobs)?;
        let items = vault.cloud_conflicts(credentials, &bytes)?;
        Ok(ConflictReview { token, items })
    })
    .await
}

#[derive(Debug)]
pub struct Resolved {
    /// What the resolution did, including [`Resolved::notice`].
    pub message: String,
    /// The credential notice, as on [`Synced::notice`]: set when a recovery
    /// copy opens with other credentials than the vault now does.
    pub notice: Option<String>,
    /// Whether the follow-up sync after applying the resolution succeeded.
    pub synced: bool,
}

/// Applies reviewed choices, preserving both full encrypted copies first, then
/// syncs. The reply, success or not, carries the credential notice.
pub async fn resolve<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    resolution: Resolution,
) -> Result<Resolved, SyncError> {
    let (snap, url, remote, blobs) = fetch_for_review(host, expected).await?;
    if resolution.token != review_token(&snap, &url, &remote) {
        return Err(
            "Local or cloud vault changed since review; refresh conflicts and choose again".into(),
        );
    }
    let directory = host.directory();
    let session = snap.session.clone();
    let result = with_unlocked(host, session.clone(), move |vault, credentials| {
        let local_bytes = whole(vault, &snap)?;
        let version = remote.version.clone();
        let bytes = materialize(vault, credentials, &remote, &blobs)?;
        let merged = vault.merge_cloud(credentials, &bytes, &resolution.choices)?;
        // Preserve both complete encrypted snapshots, including history and
        // trash, before committing any decision. Recovery copies never auto-sync.
        let local_copy = install_download(
            &directory,
            &recovery::copy_prefix("recovery-local-", &snap.id),
            &url,
            &snap.id,
            None,
            local_bytes,
            true,
        )?;
        let remote_digest = digest(&bytes);
        let remote_copy = install_download(
            &directory,
            &recovery::copy_prefix("recovery-cloud-", &snap.id),
            &url,
            &snap.id,
            Some(version.clone()),
            bytes,
            true,
        )?;
        let copies =
            format!("Encrypted recovery copies: {local_copy} (local), {remote_copy} (cloud).");
        let unconfirmed = match vault.apply_prepared_cloud(credentials, merged) {
            Ok(()) => None,
            Err(error) if error.committed() => Some(error.to_string()),
            Err(error) => return Err(format!("Resolution not saved: {error}. {copies}")),
        };
        // Committed: the resolution is active from here on.
        let mut state = snap.state.ok_or("Sync binding removed")?;
        // The remote remains the upload's CAS base. A concurrent upload
        // after review will cause normal sync to preserve both versions.
        state.version = Some(version);
        state.digest = Some(remote_digest);
        state.pending.clear();
        // The merged state descends from both, but has not reached the
        // cloud: the checkpoint names its history without marking it synced,
        // so exactly this state may replace the reviewed version (the
        // follow-up upload), while any later edit compares first.
        state.history = vault.sync_history().map(hex::encode);
        save_binding(&snap.path, &state).map_err(|error| {
            format!("Resolution saved, but its sync checkpoint was not: {error}. {copies}")
        })?;
        match unconfirmed {
            Some(unconfirmed) => Err(format!("Resolution saved, but {unconfirmed}. {copies}")),
            None => Ok(format!("Resolution saved. {copies}")),
        }
    })
    .await;
    let saved = match result {
        Ok(saved) => saved,
        Err(message) => {
            return Err(SyncError {
                message,
                stuck: None,
                notice: notice_of(host, session).await,
            });
        }
    };
    // The notice is added once, below.
    let synced = Box::pin(sync_restarting(
        host,
        expected,
        Bind::Existing,
        None,
        &mut None,
    ))
    .await;
    let (message, synced) = match synced {
        Ok(synced) => (format!("{saved}\n{}", synced.message), true),
        Err(error) => (
            format!(
                "{saved}\nSync pending: {}. Review current state before retrying.",
                error.message
            ),
            false,
        ),
    };
    let notice = notice_of(host, session).await;
    Ok(Resolved {
        message: with_notice(message, notice.as_ref()),
        notice,
        synced,
    })
}

type Review = (Snapshot, String, Remote, Vec<(BlobId, Vec<u8>)>);

async fn fetch_for_review<H: SyncHost>(host: &H, expected: Option<&str>) -> Result<Review, String> {
    let snap = current(host, expected).await?;
    let client = host.client().await?;
    let state = snap.state.as_ref().ok_or(NOT_BOUND)?;
    if !state.enabled || state.server_url != client.url || state.vault_id != snap.id {
        return Err("Sync binding or connection changed; review again".into());
    }
    let remote = client.download(&snap.id).await?;
    let blobs = fetch_blobs(host, &client, &snap, &remote.deltas).await?;
    Ok((snap, client.url, remote, blobs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconciliation_preserves_both_copies_until_a_comparison_is_known() {
        // A changed local vault is uploaded only onto the version it synced with.
        for (base, remote, expected) in [
            (Some("a"), Some("a"), Some(true)),
            (None, None, Some(true)),
            (Some("a"), Some("b"), Some(false)),
            (None, Some("a"), Some(false)),
            (Some("a"), None, None),
        ] {
            assert_eq!(upload_first(base, remote), expected, "{base:?} {remote:?}");
        }
        assert_eq!(compare_snapshot(true, true), Comparison::Same);
        assert_eq!(compare_snapshot(false, true), Comparison::Same);
        assert_eq!(compare_snapshot(true, false), Comparison::Conflict);
        assert_eq!(compare_snapshot(false, false), Comparison::Download);
    }
}
