//! One synchronization state machine for every client. A host supplies the
//! unlocked vault and its encrypted file; the engine owns comparison, conflict
//! review, recovery copies, and checkpoint updates. Network transfers never
//! hold the vault: every change is rechecked against the snapshot it came from.
use super::{
    Binding, BlobStored, CREATE_REFUSED, CloudClient, ConflictReview, DIRECT_UPLOAD_BYTES,
    DeltaUploaded, Fetched, MAX_BYTES, MAX_PENDING, PendingUpload, Remote, RemoteVault, Resolution,
    Uploaded, WRITE_REFUSED, WriteAuth, base_path, binding, digest, install_download, read_base,
    recovery, save_binding, version,
};
use crate::encryption::{KeyChoice, file_key_block, key_block};
use crate::file::read_bounded_file;
use crate::operations::VaultHost;
use crate::vault::{
    BaseState, BlobId, ChainError, Outgoing, Vault, VaultCredentials, VaultError, declared_blobs,
    write_key_id,
};
use std::{
    future::Future,
    path::{Path, PathBuf},
    sync::OnceLock,
};

/// The encrypted vault file and checkpoint as seen by one unlock session.
pub struct Snapshot {
    pub path: PathBuf,
    /// Hex vault identity, shared by every copy of this vault.
    pub id: String,
    pub session: String,
    pub bytes: Vec<u8>,
    /// `bytes.len()`, kept after the bytes move into an upload.
    pub len: usize,
    pub state: Option<Binding>,
    /// The file identity while `bytes` were read (`None` if it changed).
    pub stamp: Option<FileStamp>,
    /// [`Snapshot::version`], once computed.
    version: OnceLock<String>,
}

impl Snapshot {
    /// The open `vault`'s encrypted file and checkpoint for unlock `session`.
    pub fn of(vault: &Vault, session: String) -> Result<Self, String> {
        let path = vault.sync_path()?;
        let state = binding(&path)?;
        Self::read(path, hex::encode(vault.vault_id()), session, state)
    }
    pub fn read(
        path: PathBuf,
        id: String,
        session: String,
        state: Option<Binding>,
    ) -> Result<Self, String> {
        let before = FileStamp::of(&path).ok();
        let mut bytes = read_bounded_file(&path, MAX_BYTES).map_err(|e| e.to_string())?;
        let stamp = before.filter(|before| FileStamp::of(&path).ok() == Some(*before));
        Ok(Self {
            id,
            session,
            len: bytes.len(),
            bytes: std::mem::take(&mut *bytes),
            state,
            stamp,
            path,
            version: OnceLock::new(),
        })
    }

    /// The local file's cloud version: the SHA-256 of `bytes`, equal to the
    /// checkpoint's version exactly when the local file is the cloud
    /// snapshot itself. Hashing the whole file is the costliest step of an
    /// idle sync, so only the paths that need the version (a full upload,
    /// and an apply that has no sealed base) compute it, at most once.
    pub(crate) fn version(&self) -> &str {
        self.version.get_or_init(|| {
            #[cfg(test)]
            hash_counts::counted(&self.path);
            version(&self.bytes)
        })
    }

    /// The bytes, for an upload that no longer needs them here: their
    /// version is fixed first.
    fn take_bytes(&mut self) -> Vec<u8> {
        self.version();
        std::mem::take(&mut self.bytes)
    }
}

/// Test-only count of [`Snapshot::version`] hashes per vault path, so tests
/// running in parallel never see each other's.
#[cfg(test)]
pub(crate) mod hash_counts {
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        sync::Mutex,
    };
    static COUNTS: Mutex<Option<HashMap<PathBuf, usize>>> = Mutex::new(None);
    pub(super) fn counted(path: &Path) {
        *COUNTS
            .lock()
            .unwrap()
            .get_or_insert_default()
            .entry(path.to_owned())
            .or_default() += 1;
    }
    /// How many snapshots of `path` were hashed so far.
    pub(crate) fn of(path: &Path) -> usize {
        COUNTS
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|counts| counts.get(path).copied())
            .unwrap_or(0)
    }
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
    /// Replaced by the cloud copy: the vault revision and file right after
    /// the replacement (`file` is `None` if it could not be inspected).
    Replaced {
        revision: u64,
        file: Option<FileStamp>,
    },
}

/// Fails if the vault file or its checkpoint changed since `snapshot`.
fn unchanged_since(path: &Path, bytes_digest: &str, state: Option<&Binding>) -> Result<(), String> {
    let current = read_bounded_file(path, MAX_BYTES).map_err(|e| e.to_string())?;
    if binding(path)?.as_ref() != state || digest(&current) != bytes_digest {
        return Err("Local vault or sync settings changed; review again".into());
    }
    Ok(())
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

/// Waits (at most [`super::WAIT`]) for cloud vault `id` to move past version
/// `known`. `None` means it did not; otherwise the records already
/// downloaded, which [`sync_prefetched`] applies instead of downloading them
/// again when `known` is still the version the vault last synchronized.
pub async fn wait_remote(
    client: &CloudClient,
    id: &str,
    known: &str,
) -> Result<Option<Prefetched>, String> {
    match client.fetch(id, Some(known), Some(super::WAIT)).await? {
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
    mut snap: Snapshot,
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
    let local_digest = digest(&snap.bytes);
    // The credentials whatever this sync uploads is encrypted under.
    let uploaded_key = file_key_block(&snap.bytes).map(|block| block.digest());
    let local_changed = state.digest.as_deref() != Some(&local_digest);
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
        // The upload's authorization belongs to the snapshot's own data key:
        // if the session's credentials no longer are the snapshot's, start
        // over rather than mix one with the other.
        let Some(outgoing) = prepare(host, &snap, checkpoint.clone(), &state, uploaded_key).await
        else {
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
                    Some(own) => adopt(&mut state, own),
                    // None is the head, and none can commit any more (the
                    // fence). Either none committed, or another device has
                    // written after one that did: then the head is an
                    // ordinary concurrent change (compared, with a
                    // comparison copy if this data key cannot open it),
                    // and the records hold no key, so forgetting them loses
                    // nothing.
                    None => state.pending.clear(),
                }
                save_binding(&snap.path, &state)?;
            }
            return Ok(None);
        }
        // The key the server last confirmed holding (an earlier data key's
        // after a rotation), else this data key's.
        let mut authorize = state
            .write_key
            .as_deref()
            .and_then(|id| keys.find(id))
            .unwrap_or(keys.current());
        let installed = write_key_id(keys.current());
        let mut delta = outgoing.delta;
        let mut full = outgoing.full;
        let mut retried = false;
        loop {
            // A new data key's write key reaches the server only with a full
            // snapshot, which replaces the key it authorizes with.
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
                let (saved, fresh) =
                    remember(&snap.path, &mut state, &sent, &local_digest, &installed)?;
                checkpoint = Some(saved);
                let uploaded =
                    Box::pin(upload_delta(host, &client, &snap, &base, outgoing, &auth)).await?;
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
                        commit(host, &snap, &state, Some(after), uploaded_key).await?;
                        return Ok(Some(in_place("Uploaded encrypted vault changes", &state)));
                    }
                    DeltaUploaded::Stale => stale = true,
                    DeltaUploaded::Refused(named) => refusal = Some(named),
                    DeltaUploaded::Snapshot | DeltaUploaded::MissingBlobs(_) => {}
                    DeltaUploaded::Rejected(message) => return Err(message.into()),
                }
            }
            // Large bodies check the version first instead of risking a doomed transfer.
            let attempt = if stale || refusal.is_some() {
                false
            } else if snap.len > DIRECT_UPLOAD_BYTES {
                let remote = client.head(&snap.id).await?.map(|remote| remote.version);
                upload_first(state.version.as_deref(), remote.as_deref())
                    .ok_or_else(|| stuck(None, REMOTE_MISSING.into()))?
            } else {
                true
            };
            if attempt {
                // Kept for one retry with another key only when the vault
                // holds another.
                let body = if keys.has_older() && !retried {
                    snap.bytes.clone()
                } else {
                    snap.take_bytes()
                };
                let local_version = snap.version().to_owned();
                let (saved, fresh) = remember(
                    &snap.path,
                    &mut state,
                    &local_version,
                    &local_digest,
                    &installed,
                )?;
                checkpoint = Some(saved);
                // The server compares the base version atomically before committing.
                let uploaded = client
                    .try_upload(
                        &snap.id,
                        state.version.as_deref(),
                        (body, &local_version),
                        &auth,
                    )
                    .await?;
                if fresh && !matches!(uploaded, Uploaded::Committed(_)) {
                    checkpoint = Some(settle(&snap.path, &mut state, &local_version)?);
                }
                match uploaded {
                    Uploaded::Committed(version) => {
                        // The acknowledgement is the version of what was sent.
                        let base = full.take().and_then(|full| full.at(&version, snap.len));
                        state.version = Some(version);
                        state.digest = Some(local_digest.clone());
                        state.write_key = Some(installed);
                        state.pending.clear();
                        commit(host, &snap, &state, base, uploaded_key).await?;
                        return Ok(Some(in_place("Uploaded encrypted vault changes", &state)));
                    }
                    // The cloud changed or vanished: compare before declaring a conflict.
                    Uploaded::Stale => {}
                    Uploaded::Refused(named) => refusal = Some(named),
                    Uploaded::Rejected(message) => return Err(message.into()),
                }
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
                adopt(&mut state, own);
                save_binding(&snap.path, &state)?;
            }
            return Ok(None);
        }
        fetched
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
        Fetched::NotModified => return Ok(Some(in_place(UP_TO_DATE, &state))),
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
        let mut applied = Box::pin(apply_deltas(
            host,
            &snap,
            checkpoint.clone(),
            &state,
            (&local_digest, None),
            remote,
            blobs,
        ))
        .await?;
        // Without a usable sealed base the records can only follow the local
        // snapshot itself, which needs its version: only then is it hashed.
        if let Err(Unapplied::Unanchored(remote, blobs)) = applied {
            applied = Box::pin(apply_deltas(
                host,
                &snap,
                checkpoint.clone(),
                &state,
                (&local_digest, Some(snap.version())),
                remote,
                blobs,
            ))
            .await?;
        }
        match applied {
            Ok(synced) => return Ok(Some(synced)),
            Err(Unapplied::Chain(version, ChainError::Rejected(message))) => {
                return Err(stuck(Some(&version), message));
            }
            Err(Unapplied::Chain(..) | Unapplied::Unanchored(..)) => {}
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
    // uploaded ciphertext may already be byte-for-byte equal to the local vault.
    let remote_digest = digest(&bytes);
    let same = deltas.is_empty() && remote_digest == local_digest;
    match compare_snapshot(local_changed, same) {
        Comparison::Same => {
            state.version = Some(version);
            state.digest = Some(local_digest.clone());
            state.pending.clear();
            commit(host, &snap, &state, None, uploaded_key).await?;
            return Ok(Some(in_place(UP_TO_DATE, &state)));
        }
        Comparison::Conflict => return Err(stuck(Some(&version), CONFLICT.into())),
        Comparison::Download => {}
    }
    let blobs = fetch_blobs(host, &client, &snap, &deltas).await?;
    // The version arrived with these records, so a concurrent upload cannot mismatch them.
    state.version = Some(version.clone());
    // The cloud copy's own data key is the one its uploader installed.
    state.write_key = None;
    state.pending.clear();
    let path = snap.path;
    let unchanged = local_digest.clone();
    let (directory, url, id, local_bytes) = (host.directory(), client.url, snap.id, snap.bytes);
    let applied = with_unlocked(host, snap.session, move |vault, key| {
        unchanged_since(&path, &unchanged, checkpoint.as_ref())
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
        // An unchanged retry reuses the copy an earlier attempt made.
        let kept = if concurrent {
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
        let applied = match vault.apply_cloud_chain(key, &bytes, &deltas, &blobs) {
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
        state.digest = Some(applied.digest);
        if let Some(adopted) = session_key(key) {
            write_base(vault, key, &path, &state, applied.base, adopted);
        }
        save_binding(&path, &state)?;
        if let Some(unconfirmed) = applied.unconfirmed {
            return Err(format!(
                "Downloaded and applied cloud changes, but {unconfirmed}"
            ));
        }
        // Read under the vault owner, so no later edit can be mistaken for it.
        let local = Local::Replaced {
            revision: vault.vault_revision(),
            file: FileStamp::of(&path).ok(),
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
fn adopt(state: &mut Binding, own: PendingUpload) {
    state.version = Some(own.version);
    state.digest = Some(own.digest);
    state.write_key = Some(own.write_key);
    state.pending.clear();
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

/// Seals `base` as the sync base of checkpoint `state`, at which the cloud
/// holds the key block with digest `cloud_key`. Best effort: a missing base
/// only costs a full transfer (it has no say in which credentials a merge
/// keeps). Written before the checkpoint, so a base never names a checkpoint
/// that was not saved after it.
fn write_base(
    vault: &Vault,
    credentials: &VaultCredentials,
    path: &Path,
    state: &Binding,
    base: BaseState,
    cloud_key: [u8; 32],
) {
    if let (Some(version), Some(digest)) = (&state.version, &state.digest)
        && let Ok(sealed) = vault.seal_sync_base(credentials, version, digest, base, cloud_key)
    {
        let _ = crate::file::write_private(&base_path(path), &sealed, true);
    }
}

/// The session's key block digest, which a download or apply just adopted.
fn session_key(credentials: &VaultCredentials) -> Option<[u8; 32]> {
    key_block(credentials).map(|block| block.digest())
}

/// Saves checkpoint `state` after a sync that left the local snapshot
/// synchronized, with `base` (or, for `None`, the base of the local snapshot
/// as a full cloud snapshot when the session still holds exactly it).
///
/// `uploaded_key` names the key block of the synchronized snapshot, and the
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
    state: &Binding,
    base: Option<BaseState>,
    uploaded_key: Option<[u8; 32]>,
) -> Result<(), String> {
    let (path, saved, stamp) = (snap.path.clone(), state.clone(), snap.stamp);
    let len = snap.len;
    let written = with_unlocked(host, snap.session.clone(), move |vault, credentials| {
        if let Some(installed) = &saved.write_key {
            vault.confirm_write_key(installed);
        }
        let Some(uploaded) = uploaded_key else {
            let _ = std::fs::remove_file(base_path(&path));
            return save_binding(&path, &saved);
        };
        let base = (session_key(credentials) == Some(uploaded))
            .then(|| {
                base.or_else(|| {
                    let version = saved.version.as_deref()?;
                    // The same file means the session holds exactly the
                    // uploaded state.
                    (stamp.is_some() && FileStamp::of(&path).ok() == stamp)
                        .then(|| vault.sync_base_at_anchor(version, len))
                        .flatten()
                })
            })
            .flatten();
        match base {
            Some(base) => write_base(vault, credentials, &path, &saved, base, uploaded),
            None => {
                let _ = std::fs::remove_file(base_path(&path));
            }
        }
        save_binding(&path, &saved)
    })
    .await;
    // The upload committed: the checkpoint is saved even if the session ended.
    written.or_else(|_| save_binding(&snap.path, state))
}

/// Under the vault owner: whether the session's state is the local snapshot
/// this sync read, and if so the delta (or full-snapshot base) to upload,
/// and the write keys either needs. `None` when the session's credentials
/// are no longer those of the snapshot (key block `uploaded_key`): its
/// write keys would not be the snapshot's, so the sync starts over.
async fn prepare<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
    uploaded_key: Option<[u8; 32]>,
) -> Option<Outgoing> {
    let (path, stamp) = (snap.path.clone(), snap.stamp);
    let (version, digest) = (state.version.clone(), state.digest.clone());
    let empty = || Outgoing {
        delta: None,
        full: None,
        write: None,
    };
    with_unlocked(host, snap.session.clone(), move |vault, credentials| {
        if session_key(credentials) != uploaded_key {
            return Ok(None);
        }
        let mut outgoing = vault.prepare_sync_upload(
            credentials,
            read_base(&path).as_deref(),
            (version.as_deref(), digest.as_deref()),
        );
        if stamp.is_none() || FileStamp::of(&path).ok() != stamp || binding(&path)? != checkpoint {
            // The session no longer holds the file this sync read (but
            // under the same credentials): upload it, but record no base.
            outgoing.delta = None;
            outgoing.full = None;
        }
        Ok(Some(outgoing))
    })
    .await
    .unwrap_or_else(|_| Some(empty()))
}

/// Why [`apply_deltas`] applied nothing.
enum Unapplied {
    /// The records at this cloud version did not apply: [`ChainError::Gap`]
    /// asks for the full chain.
    Chain(String, ChainError),
    /// No sealed base is usable, and the local snapshot's version was not
    /// given: apply these again with it.
    Unanchored(crate::cloud::Remote, Vec<(BlobId, Vec<u8>)>),
}

/// Applies delta records that follow the synchronized version, from the
/// sealed base or (given `local_version`) from the local snapshot itself.
async fn apply_deltas<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
    (local_digest, local_version): (&str, Option<&str>),
    remote: crate::cloud::Remote,
    blobs: Vec<(BlobId, Vec<u8>)>,
) -> Result<Result<Synced, Unapplied>, String> {
    let (path, len, stamp) = (snap.path.clone(), snap.len, snap.stamp);
    let unchanged = local_digest.to_owned();
    let local_version = local_version.map(str::to_owned);
    let mut next = state.clone();
    with_unlocked(host, snap.session.clone(), move |vault, key| {
        // Every vault write replaces the file, so the same file identity,
        // size and times as around the read mean the same bytes; anything
        // else is compared by content.
        let same_file = stamp.is_some() && FileStamp::of(&path).ok() == stamp;
        if !same_file || binding(&path)? != checkpoint {
            unchanged_since(&path, &unchanged, checkpoint.as_ref())
                .map_err(|_| "Local vault changed during download; both copies preserved")?;
        }
        let base = read_base(&path);
        let applied = match vault.apply_cloud_deltas(
            key,
            base.as_deref(),
            (next.version.as_deref(), next.digest.as_deref()),
            (local_version.as_deref(), len),
            &remote.deltas,
            &blobs,
        ) {
            Ok(applied) => applied,
            // Refused before anything was imported or written.
            Err(ChainError::Unanchored) => return Ok(Err(Unapplied::Unanchored(remote, blobs))),
            Err(error) => return Ok(Err(Unapplied::Chain(remote.version, error))),
        };
        next.version = Some(remote.version);
        next.digest = Some(applied.digest);
        next.write_key = None;
        next.pending.clear();
        if let Some(adopted) = session_key(key) {
            write_base(vault, key, &path, &next, applied.base, adopted);
        }
        save_binding(&path, &next)?;
        if let Some(unconfirmed) = applied.unconfirmed {
            return Err(format!(
                "Downloaded and applied cloud changes, but {unconfirmed}"
            ));
        }
        let local = Local::Replaced {
            revision: vault.vault_revision(),
            file: FileStamp::of(&path).ok(),
        };
        Ok(Ok(Synced {
            message: "Downloaded and applied cloud changes".to_owned(),
            notice: None,
            binding: next,
            local,
        }))
    })
    .await
}

/// Whether both copies a stuck sync compared are still unchanged. Costs one
/// local read and one metadata request instead of a full download.
pub async fn still_stuck<H: SyncHost>(host: &H, stuck: &Stuck) -> Result<bool, String> {
    let snap = current(host, None).await?;
    if digest(&snap.bytes) != stuck.local {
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
        local_changed: snap.state.as_ref().and_then(|b| b.digest.as_deref())
            != Some(&digest(&snap.bytes)),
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
    let saved = state.clone();
    with_unlocked(
        host,
        snap.session,
        move |_: &mut Vault, _: &mut VaultCredentials| {
            unchanged_since(&snap.path, &digest(&snap.bytes), snap.state.as_ref())?;
            save_binding(&snap.path, &saved)
        },
    )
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

/// Binds consent to the exact local ciphertext and cloud records,
/// connection, and unlock session.
fn review_token(snap: &Snapshot, server: &str, remote: &Remote) -> String {
    digest(
        &serde_json::to_vec(&(
            &snap.session,
            &snap.id,
            server,
            digest(&snap.bytes),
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
    let local_digest = digest(&snap.bytes);
    with_unlocked(host, snap.session, move |vault, credentials| {
        unchanged_since(&snap.path, &local_digest, snap.state.as_ref())?;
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
    let local_digest = digest(&snap.bytes);
    let session = snap.session.clone();
    let result = with_unlocked(host, session.clone(), move |vault, credentials| {
        unchanged_since(&snap.path, &local_digest, snap.state.as_ref())?;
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
            snap.bytes,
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
