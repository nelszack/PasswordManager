//! One synchronization state machine for every client. A host supplies the
//! unlocked vault and its encrypted file; the engine owns comparison, conflict
//! review, recovery copies, and checkpoint updates. Network transfers never
//! hold the vault: every change is rechecked against the snapshot it came from.
use super::{
    Binding, CloudClient, ConflictReview, DIRECT_UPLOAD_BYTES, DeltaUploaded, Fetched, Remote,
    RemoteVault, Resolution, Uploaded, base_path, binding, digest, install_download, read_base,
    recovery, save_binding,
};
use crate::encryption::{KeyChoice, file_key_block, key_block};
use crate::operations::VaultHost;
use crate::vault::{BaseState, ChainError, Vault, VaultCredentials, VaultError};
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
    /// Digest and size of the cached portable snapshot when its
    /// authenticated record names this state, as after a download that
    /// installed the cloud's.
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
        let state = binding(&path)?;
        let sync = vault.sync_state()?;
        Ok(Self {
            path,
            id: hex::encode(vault.vault_id()),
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
    /// or the digest of the cached snapshot that holds it.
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
    let session = snap.session.clone();
    let mut result = sync_snapshot(host, snap, bind).await;
    // Success or not, every reply reports the notice the copies call for.
    let notice = notice_of(host, session).await;
    match &mut result {
        Ok(synced) => {
            synced.message = with_notice(std::mem::take(&mut synced.message), notice.as_ref());
            synced.notice = notice;
        }
        Err(error) => error.notice = notice,
    }
    result
}

async fn sync_snapshot<H: SyncHost>(
    host: &H,
    snap: Snapshot,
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
        let mut stale = matches!(lineage, Lineage::Diverged | Lineage::Unknown);
        if !stale
            && let (Some((delta, after)), Some(base)) = (
                prepare(host, &snap, checkpoint.clone(), &state).await?,
                state.version.clone(),
            )
        {
            match client.try_upload_delta(&snap.id, &base, delta).await? {
                DeltaUploaded::Committed(version) => {
                    state.version = Some(version);
                    state.digest = Some(local_digest.clone());
                    commit(host, &snap, &mut state, Some(after), snap.key).await?;
                    return Ok(in_place("Uploaded encrypted vault changes", &state));
                }
                DeltaUploaded::Stale => stale = true,
                DeltaUploaded::Snapshot => {}
            }
        }
        if !stale {
            // Only a full upload needs the portable snapshot.
            let (bytes, full) = full_upload(host, &snap, checkpoint.clone()).await?;
            // The credentials the snapshot is encrypted under.
            let uploaded_key = file_key_block(&bytes).map(|block| block.digest());
            // Large bodies check the version first instead of risking a doomed transfer.
            let attempt = if bytes.len() > DIRECT_UPLOAD_BYTES {
                let remote = client.head(&snap.id).await?.map(|remote| remote.version);
                upload_first(state.version.as_deref(), remote.as_deref())
                    .ok_or_else(|| stuck(None, REMOTE_MISSING.into()))?
            } else {
                true
            };
            if attempt {
                // The server compares the base version atomically before committing.
                match client
                    .try_upload(&snap.id, state.version.as_deref(), bytes)
                    .await?
                {
                    Uploaded::Committed(version) => {
                        state.version = Some(version);
                        state.digest = Some(local_digest.clone());
                        commit(host, &snap, &mut state, full, uploaded_key).await?;
                        return Ok(in_place("Uploaded encrypted vault changes", &state));
                    }
                    // The cloud changed or vanished: compare before declaring a conflict.
                    Uploaded::Stale => {}
                }
            }
        }
        client.fetch(&snap.id, None).await?
    } else if lineage == Lineage::Behind {
        client.fetch(&snap.id, None).await?
    } else {
        client.fetch(&snap.id, state.version.as_deref()).await?
    };
    let mut remote = match fetched {
        Fetched::NotModified => {
            // The unchanged state is the cloud's version: record it as
            // synchronized if the checkpoint does not say so yet.
            if recorded(&state) != snap.history || snap.synced != snap.history {
                repair(host, &snap, &mut state, checkpoint).await;
            }
            return Ok(in_place(UP_TO_DATE, &state));
        }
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
        match apply_deltas(host, &snap, checkpoint.clone(), &state, remote).await? {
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
    // uploaded ciphertext may already be byte-for-byte equal to the local
    // vault's cached snapshot (whose record names exactly this state).
    let remote_digest = digest(&bytes);
    let same = deltas.is_empty()
        && snap
            .cached
            .as_ref()
            .is_some_and(|(cached, len)| *cached == remote_digest && *len == bytes.len());
    match compare_snapshot(local_changed, same) {
        Comparison::Same => {
            state.version = Some(version);
            state.digest = Some(local_digest.clone());
            let anchor = (remote_digest, bytes.len());
            commit_at(host, &snap, &mut state, anchor).await?;
            return Ok(in_place(UP_TO_DATE, &state));
        }
        Comparison::Conflict => return Err(stuck(Some(&version), CONFLICT.into())),
        Comparison::Download => {}
    }
    // The version arrived with these records, so a concurrent upload cannot mismatch them.
    state.version = Some(version.clone());
    let path = snap.path;
    let unchanged = local_digest.clone();
    let (directory, url, id) = (host.directory(), client.url, snap.id);
    let applied = with_unlocked(host, snap.session, move |vault, key| {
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
        let applied = match vault.apply_cloud_chain(key, &bytes, &deltas) {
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
        mark_synced(vault, &mut state, vault.sync_history());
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
    applied.map_err(|message| stuck(Some(&version), message))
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
/// credentials a merge keeps). Written before the checkpoint, so a base
/// never names a checkpoint that was not saved after it.
fn write_base(
    vault: &Vault,
    credentials: &VaultCredentials,
    path: &Path,
    state: &Binding,
    base: BaseState,
    cloud_key: [u8; 32],
) {
    if let (Some(version), Some(digest), Some(history)) =
        (&state.version, &state.digest, recorded(state))
        && let Ok(sealed) =
            vault.seal_sync_base(credentials, version, digest, (base, history), cloud_key)
        && crate::file::write_private(&base_path(path), &sealed, true).is_ok()
    {
        return;
    }
    let _ = std::fs::remove_file(base_path(path));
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
        // Also with another key block: the state reached the cloud.
        mark_synced(vault, &mut saved, history);
        let Some(uploaded) = uploaded_key else {
            let _ = std::fs::remove_file(base_path(&path));
            return save_binding(&path, &saved).map(|()| saved);
        };
        let base = (session_key(credentials) == Some(uploaded))
            .then(|| match base {
                Base::Known(base) => base,
                // The same state means the session holds exactly the
                // synchronized one.
                Base::Anchor((digest, len)) => (vault.sync_token() == token)
                    .then(|| vault.sync_base_at_anchor(&digest, len))
                    .flatten(),
            })
            .flatten();
        match base {
            Some(base) => write_base(vault, credentials, &path, &saved, base, uploaded),
            None => {
                let _ = std::fs::remove_file(base_path(&path));
            }
        }
        save_binding(&path, &saved).map(|()| saved)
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
/// if one can be derived from the sealed sync base; fails if the vault or
/// its checkpoint changed since `snap` was taken (the next sync sees it).
async fn prepare<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
) -> Result<Option<(Vec<u8>, BaseState)>, String> {
    let (path, token) = (snap.path.clone(), snap.token.clone());
    let (version, digest) = (state.version.clone(), state.digest.clone());
    with_unlocked(host, snap.session.clone(), move |vault, credentials| {
        unchanged_from(vault, &path, &token, checkpoint.as_ref())
            .map_err(|_| "Local vault changed while syncing; it syncs again next time")?;
        let base = read_base(&path);
        Ok(vault.prepare_sync_upload(
            credentials,
            base.as_deref(),
            (version.as_deref(), digest.as_deref()),
        ))
    })
    .await
}

/// Under the vault owner: the portable snapshot of the state `snap` names,
/// and the base a full upload of it leaves.
async fn full_upload<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
) -> Result<(Vec<u8>, Option<BaseState>), String> {
    let (path, token) = (snap.path.clone(), snap.token.clone());
    with_unlocked(host, snap.session.clone(), move |vault, _| {
        unchanged_from(vault, &path, &token, checkpoint.as_ref())
            .map_err(|_| "Local vault changed while syncing; it syncs again next time")?;
        let bytes = vault.sync_snapshot()?;
        let base = vault.sync_base_at_anchor(&digest(&bytes), bytes.len());
        Ok((bytes, base))
    })
    .await
}

/// Applies delta records that follow the synchronized version. `Err` with
/// [`ChainError::Gap`] asks for the full chain.
async fn apply_deltas<H: SyncHost>(
    host: &H,
    snap: &Snapshot,
    checkpoint: Option<Binding>,
    state: &Binding,
    remote: crate::cloud::Remote,
) -> Result<Result<Synced, (String, ChainError)>, String> {
    let (path, token, cached) = (snap.path.clone(), snap.token.clone(), snap.cached.clone());
    let mut next = state.clone();
    with_unlocked(host, snap.session.clone(), move |vault, key| {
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
        ) {
            Ok(applied) => applied,
            Err(error) => return Ok(Err((remote.version, error))),
        };
        next.version = Some(remote.version);
        next.digest = Some(applied.digest);
        mark_synced(vault, &mut next, vault.sync_history());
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
            file: vault
                .committed_file()
                .ok()
                .and_then(|file| FileStamp::of(&file).ok()),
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
    let session = snap.session.clone();
    with_unlocked(host, session, move |vault, credentials| {
        unchanged(vault, &snap)?;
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
    let (snap, url, remote) = fetch_for_review(host, expected).await?;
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
        let bytes = materialize(vault, credentials, &remote)?;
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
    let synced = match current(host, expected).await {
        Ok(snap) => sync_snapshot(host, snap, Bind::Existing).await,
        Err(error) => Err(error.into()),
    };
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
