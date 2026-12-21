//! One synchronization state machine for every client. A host supplies the
//! unlocked vault and its encrypted file; the engine owns comparison, conflict
//! review, recovery copies, and checkpoint updates. Network transfers never
//! hold the vault: every change is rechecked against the snapshot it came from.
use super::{
    Binding, CloudClient, ConflictReview, DIRECT_UPLOAD_BYTES, DeltaUploaded, Fetched, MAX_BYTES,
    Remote, RemoteVault, Resolution, Uploaded, add_notice, base_path, binding, digest,
    install_download, read_base, save_binding, withdraw_notice,
};
use crate::encryption::{KeyChoice, file_key_block, key_block};
use crate::file::read_bounded_file;
use crate::operations::VaultHost;
use crate::vault::{BaseState, ChainError, Outgoing, Vault, VaultCredentials, VaultError};
use std::{
    future::Future,
    path::{Path, PathBuf},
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
        })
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
    /// Something the person must be told even after a background sync: the
    /// vault's password or key file changed (see [`credential_notice`]).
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
    /// A credential notice the person must still be told, as on
    /// [`Synced::notice`]: the failure may come after the change it
    /// describes committed (a checkpoint write or directory sync failed).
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

/// The credential notices pending for the vault at `path` (see
/// [`crate::cloud::add_notice`]), taken for a reply that delivers them. Each
/// is recorded before the change it describes commits, so the first reply
/// after that change delivers it, even an error reply, and so does any reply
/// after a crash. Taken under the vault owner so a concurrent sync's new
/// notice is never removed unseen; a session that ended leaves them pending.
async fn pending_notice<H: SyncHost>(host: &H, session: String, path: PathBuf) -> Option<String> {
    if !crate::cloud::has_notices(&path) {
        return None;
    }
    with_unlocked(host, session, move |_, _| {
        Ok(crate::cloud::take_notices(&path))
    })
    .await
    .ok()
    .flatten()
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
    let snap = current(host, expected).await?;
    let (path, session) = (snap.path.clone(), snap.session.clone());
    let mut result = sync_snapshot(host, snap, bind).await;
    if let Some(notice) = pending_notice(host, session, path).await {
        match &mut result {
            Ok(synced) => {
                synced.message = format!("{}\n{notice}", synced.message);
                synced.notice = Some(notice);
            }
            Err(error) => error.notice = Some(notice),
        }
    }
    result
}

async fn sync_snapshot<H: SyncHost>(
    host: &H,
    mut snap: Snapshot,
    bind: Bind,
) -> Result<Synced, SyncError> {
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
        let outgoing = prepare(host, &snap, checkpoint.clone(), &state, &local_digest).await;
        let mut stale = false;
        if let (Some((delta, after)), Some(base)) = (outgoing.delta, state.version.clone()) {
            match client.try_upload_delta(&snap.id, &base, delta).await? {
                DeltaUploaded::Committed(version) => {
                    state.version = Some(version);
                    state.digest = Some(local_digest.clone());
                    commit(host, &snap, &state, Some(after), uploaded_key).await?;
                    return Ok(in_place("Uploaded encrypted vault changes", &state));
                }
                DeltaUploaded::Stale => stale = true,
                DeltaUploaded::Snapshot => {}
            }
        }
        // Large bodies check the version first instead of risking a doomed transfer.
        let attempt = if stale {
            false
        } else if snap.bytes.len() > DIRECT_UPLOAD_BYTES {
            let remote = client.head(&snap.id).await?.map(|remote| remote.version);
            upload_first(state.version.as_deref(), remote.as_deref())
                .ok_or_else(|| stuck(None, REMOTE_MISSING.into()))?
        } else {
            true
        };
        if attempt {
            // The server compares the base version atomically before committing.
            match client
                .try_upload(
                    &snap.id,
                    state.version.as_deref(),
                    std::mem::take(&mut snap.bytes),
                )
                .await?
            {
                Uploaded::Committed(version) => {
                    state.version = Some(version);
                    state.digest = Some(local_digest.clone());
                    commit(host, &snap, &state, outgoing.full, uploaded_key).await?;
                    return Ok(in_place("Uploaded encrypted vault changes", &state));
                }
                // The cloud changed or vanished: compare before declaring a conflict.
                Uploaded::Stale => {}
            }
        }
        client.fetch(&snap.id, None).await?
    } else {
        client.fetch(&snap.id, state.version.as_deref()).await?
    };
    let mut remote = match fetched {
        Fetched::NotModified => return Ok(in_place(UP_TO_DATE, &state)),
        Fetched::Missing if state.version.is_none() && !local_changed => {
            return Ok(in_place(UP_TO_DATE, &state));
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
        match apply_deltas(
            host,
            &snap,
            checkpoint.clone(),
            &state,
            &local_digest,
            remote,
        )
        .await?
        {
            Ok(synced) => return Ok(synced),
            Err((version, ChainError::Rejected(message))) => {
                return Err(stuck(Some(&version), message));
            }
            Err((_, ChainError::Gap)) => {}
        }
        remote = match client.fetch(&snap.id, None).await? {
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
            commit(host, &snap, &state, None, uploaded_key).await?;
            return Ok(in_place(UP_TO_DATE, &state));
        }
        Comparison::Conflict => return Err(stuck(Some(&version), CONFLICT.into())),
        Comparison::Download => {}
    }
    // The version arrived with these records, so a concurrent upload cannot mismatch them.
    state.version = Some(version.clone());
    let path = snap.path;
    let unchanged = local_digest.clone();
    let (directory, url, id, local_bytes) = (host.directory(), client.url, snap.id, snap.bytes);
    let applied = with_unlocked(host, snap.session, move |vault, key| {
        unchanged_since(&path, &unchanged, checkpoint.as_ref())
            .map_err(|_| "Local vault changed during download; both copies preserved")?;
        // Applying replaces this device's key block with the cloud's. When
        // that settles concurrent credential changes against this device,
        // its own credentials are kept in a recovery copy, and the notice
        // naming it is recorded, before anything is replaced.
        let concurrent = match (key_block(key), file_key_block(&bytes)) {
            (Some(local), Some(cloud)) => {
                KeyChoice::between(&local, &cloud) == KeyChoice::Cloud { concurrent: true }
            }
            _ => false,
        };
        let recovery = if concurrent {
            let copy = install_download(
                &directory,
                "recovery-local-",
                &url,
                &id,
                None,
                local_bytes,
                true,
            )?;
            let notice = credential_notice(KeyChoice::Cloud { concurrent: true }, &copy, "")
                .expect("a credential change");
            if let Err(error) = add_notice(&path, &notice) {
                remove_copy(&directory, &copy);
                return Err(error);
            }
            Some((copy, notice))
        } else {
            None
        };
        // A chain that cannot be applied stays unapplicable until it changes.
        let applied = match vault.apply_cloud_chain(key, &bytes, &deltas) {
            Ok(applied) => applied,
            Err(error) => {
                // Nothing was replaced: this device's credentials still
                // open the vault, so the copy and notice are withdrawn.
                if let Some((copy, notice)) = &recovery {
                    withdraw_notice(&path, notice);
                    remove_copy(&directory, copy);
                }
                return Ok(Err(error));
            }
        };
        // From here on the cloud copy is active. Every later failure keeps
        // the recovery copy and leaves the notice pending for delivery.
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
    applied.map_err(|message| stuck(Some(&version), message))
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

/// Removes a recovery copy this sync made before an apply that did not commit.
fn remove_copy(directory: &Path, copy: &str) {
    let copy = directory.join(copy);
    let _ = std::fs::remove_file(&copy);
    let _ = super::remove_binding(&copy);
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
        let Some(uploaded) = uploaded_key else {
            let _ = std::fs::remove_file(base_path(&path));
            return save_binding(&path, &saved);
        };
        let base = (session_key(credentials) == Some(uploaded))
            .then(|| {
                base.or_else(|| {
                    let digest = saved.digest.as_deref()?;
                    // The same file means the session holds exactly the
                    // uploaded state.
                    (stamp.is_some() && FileStamp::of(&path).ok() == stamp)
                        .then(|| vault.sync_base_at_anchor(digest, len))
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
/// this sync read, and if so the delta (or full-snapshot base) to upload.
async fn prepare<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
    local_digest: &str,
) -> Outgoing {
    let (path, stamp, len) = (snap.path.clone(), snap.stamp, snap.len);
    let (version, digest) = (state.version.clone(), state.digest.clone());
    let local = local_digest.to_owned();
    with_unlocked(host, snap.session.clone(), move |vault, credentials| {
        if stamp.is_none() || FileStamp::of(&path).ok() != stamp || binding(&path)? != checkpoint {
            return Ok(Outgoing {
                delta: None,
                full: None,
            });
        }
        let base = read_base(&path);
        Ok(vault.prepare_sync_upload(
            credentials,
            base.as_deref(),
            (version.as_deref(), digest.as_deref()),
            (&local, len),
        ))
    })
    .await
    .unwrap_or(Outgoing {
        delta: None,
        full: None,
    })
}

/// Applies delta records that follow the synchronized version. `Err` with
/// [`ChainError::Gap`] asks for the full chain.
async fn apply_deltas<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
    local_digest: &str,
    remote: crate::cloud::Remote,
) -> Result<Result<Synced, (String, ChainError)>, String> {
    let (path, len, stamp) = (snap.path.clone(), snap.len, snap.stamp);
    let unchanged = local_digest.to_owned();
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
            (&unchanged, len),
            &remote.deltas,
        ) {
            Ok(applied) => applied,
            Err(error) => return Ok(Err((remote.version, error))),
        };
        next.version = Some(remote.version);
        next.digest = Some(applied.digest);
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
) -> Result<Vec<u8>, String> {
    let (_, snapshot) = remote
        .snapshot
        .as_ref()
        .ok_or("Unexpected cloud response")?;
    vault.materialize_cloud(credentials, snapshot, &remote.deltas)
}

/// Downloads the cloud copy and lists the fields that differ.
pub async fn review<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
) -> Result<ConflictReview, String> {
    let (snap, url, remote) = fetch_for_review(host, expected).await?;
    let token = review_token(&snap, &url, &remote);
    let local_digest = digest(&snap.bytes);
    with_unlocked(host, snap.session, move |vault, credentials| {
        unchanged_since(&snap.path, &local_digest, snap.state.as_ref())?;
        let bytes = materialize(vault, credentials, &remote)?;
        let items = vault.cloud_conflicts(credentials, &bytes)?;
        Ok(ConflictReview { token, items })
    })
    .await
}

#[derive(Debug)]
pub struct Resolved {
    /// What the resolution did, including [`Resolved::notice`].
    pub message: String,
    /// Set when the resolution changed which password or key file opens the
    /// vault here, or kept this device's over another device's.
    pub notice: Option<String>,
    /// Whether the follow-up sync after applying the resolution succeeded.
    pub synced: bool,
}

/// Applies reviewed choices, preserving both full encrypted copies first, then
/// syncs. A credential notice is recorded before the resolution commits and
/// delivered with this reply, or with the next one if this one fails.
pub async fn resolve<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    resolution: Resolution,
) -> Result<Resolved, SyncError> {
    let (snap, url, remote) = fetch_for_review(host, expected).await?;
    if resolution.token != review_token(&snap, &url, &remote) {
        return Err(
            "Local or cloud vault changed since review; refresh conflicts and choose again".into(),
        );
    }
    let directory = host.directory();
    let local_digest = digest(&snap.bytes);
    let (path, session) = (snap.path.clone(), snap.session.clone());
    let result = with_unlocked(host, session.clone(), move |vault, credentials| {
        unchanged_since(&snap.path, &local_digest, snap.state.as_ref())?;
        let version = remote.version.clone();
        let bytes = materialize(vault, credentials, &remote)?;
        let merged = vault.merge_cloud(credentials, &bytes, &resolution.choices)?;
        let key_choice = merged.key_choice;
        // Preserve both complete encrypted snapshots, including history and
        // trash, before committing any decision. Recovery copies never auto-sync.
        let local_copy = install_download(
            &directory,
            "recovery-local-",
            &url,
            &snap.id,
            None,
            snap.bytes,
            true,
        )?;
        let remote_digest = digest(&bytes);
        let remote_copy = install_download(
            &directory,
            "recovery-cloud-",
            &url,
            &snap.id,
            Some(version.clone()),
            bytes,
            true,
        )?;
        let copies =
            format!("Encrypted recovery copies: {local_copy} (local), {remote_copy} (cloud).");
        let notice = credential_notice(key_choice, &local_copy, &remote_copy);
        if let Some(notice) = &notice {
            add_notice(&snap.path, notice).map_err(|error| format!("{error}. {copies}"))?;
        }
        let unconfirmed = match vault.apply_prepared_cloud(credentials, merged) {
            Ok(()) => None,
            Err(error) if error.committed() => Some(error.to_string()),
            Err(error) => {
                if let Some(notice) = &notice {
                    withdraw_notice(&snap.path, notice);
                }
                return Err(format!("Resolution not saved: {error}. {copies}"));
            }
        };
        // Committed: the resolution is active from here on.
        let mut state = snap.state.ok_or("Sync binding removed")?;
        // The remote remains the upload's CAS base. A concurrent upload
        // after review will cause normal sync to preserve both versions.
        state.version = Some(version);
        state.digest = Some(remote_digest);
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
                notice: pending_notice(host, session, path).await,
            });
        }
    };
    let (mut message, synced, mut notice) = match sync_checked(host, expected, Bind::Existing).await
    {
        // A delivered notice is already part of the sync's message.
        Ok(synced) => (format!("{saved}\n{}", synced.message), true, synced.notice),
        Err(error) => {
            let message = format!(
                "{saved}\nSync pending: {}. Review current state before retrying.",
                error.message
            );
            match error.notice {
                Some(notice) => (format!("{message}\n{notice}"), false, Some(notice)),
                None => (message, false, None),
            }
        }
    };
    if notice.is_none() {
        // The follow-up sync could not start: deliver it here instead.
        notice = pending_notice(host, session, path).await;
        if let Some(notice) = &notice {
            message = format!("{message}\n{notice}");
        }
    }
    Ok(Resolved {
        message,
        notice,
        synced,
    })
}

/// What to tell the person when two copies' key blocks met and differed
/// ([`KeyChoice`]): which credentials now open the vault here, and which
/// recovery copy (`local_copy` holds this device's previous state,
/// `cloud_copy` the cloud's) the other credentials still open.
fn credential_notice(choice: KeyChoice, local_copy: &str, cloud_copy: &str) -> Option<String> {
    Some(match choice {
        KeyChoice::Same => return None,
        KeyChoice::Cloud { concurrent: true } => format!(
            "The vault password or key file was also changed on another device at the same \
             time, and that change now applies here: unlock with the other device's password \
             or key file. This device's password or key file opens recovery copy {local_copy}."
        ),
        KeyChoice::Cloud { concurrent: false } => format!(
            "The vault password or key file was changed on another device and now applies \
             here. This device's previous password or key file opens recovery copy \
             {local_copy}."
        ),
        KeyChoice::Local { concurrent: true } => format!(
            "The vault password or key file was also changed on another device at the same \
             time; this device's change is kept and will apply there too. The other device's \
             password or key file opens recovery copy {cloud_copy}."
        ),
        KeyChoice::Local { concurrent: false } => format!(
            "This device's newer password or key file is kept and will apply on other devices. \
             The cloud copy's older password or key file opens recovery copy {cloud_copy}."
        ),
    })
}

async fn fetch_for_review<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
) -> Result<(Snapshot, String, Remote), String> {
    let snap = current(host, expected).await?;
    let client = host.client().await?;
    let state = snap.state.as_ref().ok_or(NOT_BOUND)?;
    if !state.enabled || state.server_url != client.url || state.vault_id != snap.id {
        return Err("Sync binding or connection changed; review again".into());
    }
    let remote = client.download(&snap.id).await?;
    Ok((snap, client.url, remote))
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
