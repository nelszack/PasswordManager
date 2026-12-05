//! One synchronization state machine for every client. A host supplies the
//! unlocked vault and its encrypted file; the engine owns comparison, conflict
//! review, recovery copies, and checkpoint updates. Network transfers never
//! hold the vault: every change is rechecked against the snapshot it came from.
use super::{
    Binding, CloudClient, ConflictReview, DIRECT_UPLOAD_BYTES, Fetched, MAX_BYTES, RemoteVault,
    Resolution, Uploaded, binding, digest, install_download, save_binding,
};
use crate::file::read_bounded_file;
use crate::operations::VaultHost;
use crate::vault::{Vault, VaultCredentials, VaultError};
use std::{
    future::Future,
    path::{Path, PathBuf},
};

/// The encrypted vault file and checkpoint as seen by one unlock session.
pub(crate) struct Snapshot {
    pub path: PathBuf,
    /// Hex vault identity, shared by every copy of this vault.
    pub id: String,
    pub session: String,
    pub bytes: Vec<u8>,
    pub state: Option<Binding>,
}

impl Snapshot {
    /// The open `vault`'s encrypted file and checkpoint for unlock `session`.
    pub(crate) fn of(vault: &Vault, session: String) -> Result<Self, String> {
        let path = vault.sync_path()?;
        let state = binding(&path)?;
        let mut bytes = read_bounded_file(&path, MAX_BYTES).map_err(|e| e.to_string())?;
        Ok(Self {
            id: hex::encode(vault.vault_id()),
            session,
            bytes: std::mem::take(&mut *bytes),
            state,
            path,
        })
    }
}

pub(crate) trait SyncHost: VaultHost {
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
pub(crate) enum Bind {
    /// Require an existing checkpoint.
    Existing,
    /// Connect or re-enable explicitly.
    Enable,
}

/// The refusal for a vault that was never connected; each client names its
/// own way to enable sync.
pub(crate) const NOT_BOUND: &str = "This vault is not connected to sync";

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
pub(crate) struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    created: Option<std::time::SystemTime>,
    #[cfg(unix)]
    inode: u64,
}

impl FileStamp {
    pub(crate) fn of(path: &Path) -> std::io::Result<Self> {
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
pub(crate) struct Synced {
    pub message: String,
    /// The checkpoint on disk after the sync.
    pub binding: Binding,
    pub local: Local,
}

/// What a successful sync did to the local vault file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Local {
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
pub(crate) struct SyncError {
    pub message: String,
    pub stuck: Option<Stuck>,
}

/// The two copies a stuck sync compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stuck {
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

pub(crate) async fn sync<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    bind: Bind,
) -> Result<String, String> {
    sync_checked(host, expected, bind)
        .await
        .map(|synced| synced.message)
        .map_err(|error| error.message)
}

/// One request in the common cases: a conditional download (If-None-Match)
/// when only the cloud may have changed, or a conditional upload (If-Match)
/// when the local vault changed. A rejected upload downloads for comparison.
pub(crate) async fn sync_checked<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    bind: Bind,
) -> Result<Synced, SyncError> {
    let mut snap = current(host, expected).await?;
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
    let local_changed = state.digest.as_deref() != Some(&local_digest);
    let in_place = |message: &str, binding: &Binding| Synced {
        message: message.to_owned(),
        binding: binding.clone(),
        local: Local::Unchanged,
    };
    let stuck = |remote: Option<&str>, message: String| SyncError {
        message,
        stuck: Some(Stuck {
            remote: remote.map(str::to_owned),
            local: local_digest.clone(),
        }),
    };
    let fetched = if local_changed {
        // Large bodies check the version first instead of risking a doomed transfer.
        let attempt = if snap.bytes.len() > DIRECT_UPLOAD_BYTES {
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
                    save_binding(&snap.path, &state)?;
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
    let (version, bytes) = match fetched {
        Fetched::NotModified => return Ok(in_place(UP_TO_DATE, &state)),
        Fetched::Missing if state.version.is_none() && !local_changed => {
            return Ok(in_place(UP_TO_DATE, &state));
        }
        Fetched::Missing => return Err(stuck(None, REMOTE_MISSING.into())),
        Fetched::Snapshot { version, bytes } => (version, bytes),
    };
    // A comparison is required before declaring a conflict: independently
    // uploaded ciphertext may already be byte-for-byte equal to the local vault.
    let remote_digest = digest(&bytes);
    match compare_snapshot(local_changed, remote_digest == local_digest) {
        Comparison::Same => {
            state.version = Some(version);
            state.digest = Some(local_digest.clone());
            save_binding(&snap.path, &state)?;
            return Ok(in_place(UP_TO_DATE, &state));
        }
        Comparison::Conflict => return Err(stuck(Some(&version), CONFLICT.into())),
        Comparison::Download => {}
    }
    // The version arrived with these bytes, so a concurrent upload cannot mismatch them.
    state.version = Some(version.clone());
    state.digest = Some(remote_digest);
    let path = snap.path;
    let unchanged = local_digest.clone();
    let applied = with_unlocked(host, snap.session, move |vault, key| {
        unchanged_since(&path, &unchanged, checkpoint.as_ref())
            .map_err(|_| "Local vault changed during download; both copies preserved")?;
        // A snapshot that cannot be applied stays unapplicable until it changes.
        if let Err(error) = vault.apply_cloud(key, &bytes) {
            return Ok(Err(error));
        }
        save_binding(&path, &state)?;
        // Read under the vault owner, so no later edit can be mistaken for it.
        let local = Local::Replaced {
            revision: vault.vault_revision(),
            file: FileStamp::of(&path).ok(),
        };
        Ok(Ok(Synced {
            message: "Downloaded and applied cloud changes".to_owned(),
            binding: state,
            local,
        }))
    })
    .await?;
    applied.map_err(|message| stuck(Some(&version), message))
}

/// Whether both copies a stuck sync compared are still unchanged. Costs one
/// local read and one metadata request instead of a full download.
pub(crate) async fn still_stuck<H: SyncHost>(host: &H, stuck: &Stuck) -> Result<bool, String> {
    let snap = current(host, None).await?;
    if digest(&snap.bytes) != stuck.local {
        return Ok(false);
    }
    let remote = host.client().await?.head(&snap.id).await?;
    Ok(remote.map(|remote| remote.version) == stuck.remote)
}

pub(crate) struct Status {
    pub binding: Option<Binding>,
    pub local_changed: bool,
    /// The cloud head, when requested.
    pub remote: Option<RemoteVault>,
}

pub(crate) async fn status<H: SyncHost>(host: &H, check_remote: bool) -> Result<Status, String> {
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
pub(crate) async fn set_enabled<H: SyncHost>(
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
pub(crate) struct Download {
    url: String,
    id: String,
    version: String,
    bytes: Vec<u8>,
    independent_copy: bool,
}

impl Download {
    /// Installs into `directory` and returns the new filename. An independent
    /// copy is a `comparison-` file that never syncs until enabled.
    pub(crate) fn install(self, directory: &Path) -> Result<String, String> {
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
pub(crate) async fn download<H: SyncHost>(
    host: &H,
    id: &str,
    independent_copy: bool,
) -> Result<Download, String> {
    let client = host.client().await?;
    let (version, bytes) = client.download(id).await?;
    Ok(Download {
        url: client.url,
        id: id.to_owned(),
        version,
        bytes,
        independent_copy,
    })
}

/// Binds consent to the exact two ciphertexts, connection, and unlock session.
fn review_token(snap: &Snapshot, server: &str, version: &str, bytes: &[u8]) -> String {
    digest(
        &serde_json::to_vec(&(
            &snap.session,
            &snap.id,
            server,
            digest(&snap.bytes),
            version,
            digest(bytes),
        ))
        .expect("strings serialize"),
    )
}

/// Downloads the cloud copy and lists the fields that differ.
pub(crate) async fn review<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
) -> Result<ConflictReview, String> {
    let (snap, url, version, bytes) = fetch_for_review(host, expected).await?;
    let token = review_token(&snap, &url, &version, &bytes);
    let local_digest = digest(&snap.bytes);
    with_unlocked(host, snap.session, move |vault, credentials| {
        unchanged_since(&snap.path, &local_digest, snap.state.as_ref())?;
        let items = vault.cloud_conflicts(credentials, &bytes)?;
        Ok(ConflictReview { token, items })
    })
    .await
}

pub(crate) struct Resolved {
    pub message: String,
    /// Whether the follow-up sync after applying the resolution succeeded.
    pub synced: bool,
}

/// Applies reviewed choices, preserving both full encrypted copies first, then syncs.
pub(crate) async fn resolve<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
    resolution: Resolution,
) -> Result<Resolved, String> {
    let (snap, url, version, bytes) = fetch_for_review(host, expected).await?;
    if resolution.token != review_token(&snap, &url, &version, &bytes) {
        return Err(
            "Local or cloud vault changed since review; refresh conflicts and choose again".into(),
        );
    }
    let directory = host.directory();
    let local_digest = digest(&snap.bytes);
    let session = snap.session.clone();
    let result = with_unlocked(host, session, move |vault, credentials| {
        unchanged_since(&snap.path, &local_digest, snap.state.as_ref())?;
        let merged = vault.merge_cloud(credentials, &bytes, &resolution.choices)?;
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
        vault
            .apply_prepared_cloud(credentials, merged)
            .map_err(|error| error.to_string())?;
        let mut state = snap.state.ok_or("Sync binding removed")?;
        // The remote remains the upload's CAS base. A concurrent upload
        // after review will cause normal sync to preserve both versions.
        state.version = Some(version);
        state.digest = Some(remote_digest);
        save_binding(&snap.path, &state)?;
        Ok(format!(
            "Resolution saved. Encrypted recovery copies: {local_copy} (local), \
                 {remote_copy} (cloud)."
        ))
    })
    .await?;
    Ok(match sync(host, expected, Bind::Existing).await {
        Ok(message) => Resolved {
            message: format!("{result}\n{message}"),
            synced: true,
        },
        Err(error) => Resolved {
            message: format!(
                "{result}\nSync pending: {error}. Review current state before retrying."
            ),
            synced: false,
        },
    })
}

async fn fetch_for_review<H: SyncHost>(
    host: &H,
    expected: Option<&str>,
) -> Result<(Snapshot, String, String, Vec<u8>), String> {
    let snap = current(host, expected).await?;
    let client = host.client().await?;
    let state = snap.state.as_ref().ok_or(NOT_BOUND)?;
    if !state.enabled || state.server_url != client.url || state.vault_id != snap.id {
        return Err("Sync binding or connection changed; review again".into());
    }
    let (version, bytes) = client.download(&snap.id).await?;
    Ok((snap, client.url, version, bytes))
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
