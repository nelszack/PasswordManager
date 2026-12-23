//! Encrypted snapshot transport and durable synchronization checkpoints.
//! No password or decrypted entry is sent to the server.
pub mod engine;
pub(crate) mod recovery;
pub(crate) mod saving;
use crate::{
    config::SyncConfig,
    file::{
        AtomicWriteMode, StagedFile, config_dir, flush_together, read_bounded_file,
        set_private_perms, sync_parent, write_private,
    },
};
pub use recovery::{dismiss_recovery_notice, recovery_notice};
pub use saving::finish_saves;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

pub use pm_contracts::cloud::{
    Action, Choice, ConflictField, ConflictItem, ConflictReview, RemoteVault, Resolution, Side,
};

pub const MAX_BYTES: u64 = pm_contracts::vault::MAX_VAULT_BYTES;
/// Total deadline for small requests (metadata, acknowledgements).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
/// How long a waiting download asks the server to hold the request
/// (`Prefer: wait`): the server's maximum (`maxWait` in
/// `sync-server/main.go`; a test checks). Only that request allows for it:
/// its reply may take `wait` plus [`REQUEST_TIMEOUT`].
pub const WAIT: Duration = Duration::from_secs(270);
/// Keepalive on the waiting download's connection, so a connection that died
/// without a close (sleep, a network change, a NAT timeout) fails within
/// about 45 s instead of at the end of the wait. Probes are TCP packets on
/// that one idle connection, not requests.
const WAIT_KEEPALIVE_IDLE: Duration = Duration::from_secs(15);
const WAIT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const WAIT_KEEPALIVE_PROBES: u32 = 3;
/// A vault transfer fails only when no progress is made for this long, so a
/// large vault on a slow link is not cut off by a fixed total deadline.
const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(35);
/// Uploads cannot observe write progress, so their deadline grows with size.
const MIN_UPLOAD_BYTES_PER_SECOND: u64 = 32 * 1024;
/// Bodies up to this size are sent with their precondition in one request.
/// Larger uploads check the cloud version first, so a body that would be
/// rejected as stale is not transferred (and servers that close early cannot
/// lose the rejection).
pub(crate) const DIRECT_UPLOAD_BYTES: usize = 192 * 1024;

/// Sync protocol (docs/sync-deltas.md), requested on every download.
const PROTOCOL: &str = "sync-v2";
const ACCEPT_HEADER: &str = "pm-sync-accept";
/// Write authorization: the vault's write key, and on a rotation the key
/// that replaces it (docs/sync-deltas.md, "Write key").
const WRITE_KEY_HEADER: &str = "pm-write-key";
const NEW_WRITE_KEY_HEADER: &str = "pm-new-write-key";
/// The server's limit on records after one full snapshot.
const MAX_CHAIN: usize = 2048;
/// The most blobs one delta may reference (the server's `maxDeltaBlobs`).
pub(crate) const MAX_DELTA_BLOBS: usize = 1024;
/// The longest missing-blob list (`{"missing":["<64 hex>",...]}`), at 67
/// bytes per blob.
const MAX_MISSING_BODY: u64 = 67 * MAX_DELTA_BLOBS as u64 + 64;
/// The largest chain download: its snapshot, deltas that never exceed it
/// (the server refuses more), and the framing of every record.
const MAX_CHAIN_BODY: u64 = 2 * MAX_BYTES + 4 + 41 * (MAX_CHAIN as u64 + 1);
/// The largest sealed attachment blob: a 5 MiB attachment and its seal.
const MAX_BLOB: u64 =
    crate::vault::attachments::MAX_ATTACHMENT_BYTES as u64 + crate::vault::BLOB_OVERHEAD;

/// The cloud version of record bytes: their SHA-256, as the server names
/// every record it stores.
pub(crate) fn version_of(bytes: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("a SHA-256 digest")
}
/// [`version_of`] in hex, as the server reports it.
pub fn version(bytes: &[u8]) -> String {
    hex::encode(version_of(bytes))
}
/// Whether `version` is a cloud version (64 lowercase hex digits).
pub fn valid_version(version: &str) -> bool {
    version.len() == 64
        && version
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The write keys an upload presents.
pub(crate) struct WriteAuth<'a> {
    pub key: &'a [u8; 32],
    /// A new write key that replaces `key` (full snapshots only).
    pub replace: Option<&'a [u8; 32]>,
}

/// The cloud records a download returned.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Remote {
    /// The cloud version (the newest record).
    pub version: String,
    /// The full snapshot the delta chain starts from, with its own version;
    /// `None` when only records after the requested version were sent.
    pub snapshot: Option<(String, Vec<u8>)>,
    /// Encrypted delta records after the snapshot or requested version.
    pub deltas: Vec<Vec<u8>>,
}

impl Remote {
    /// Binds a review to exactly these records.
    pub(crate) fn digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        if let Some((version, bytes)) = &self.snapshot {
            hasher.update(version.as_bytes());
            hasher.update(blake3::hash(bytes).as_bytes());
        }
        for delta in &self.deltas {
            hasher.update(blake3::hash(delta).as_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }
}

/// A conditional download.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fetched {
    /// The cloud version still equals the one supplied.
    NotModified,
    Missing,
    Remote(Remote),
}

/// A conditional delta upload.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DeltaUploaded {
    Committed(String),
    /// The cloud version no longer matches the base; nothing was stored.
    Stale,
    /// Upload a full snapshot instead (server policy).
    Snapshot,
    /// The server refused the write key, naming the one it holds.
    Refused(Option<String>),
    /// The server lacks these blobs the delta references.
    MissingBlobs(Vec<crate::vault::BlobId>),
    /// Refused for good (another 4xx): nothing was stored.
    Rejected(String),
}

/// The outcome of storing an attachment blob.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BlobStored {
    Stored,
    /// The vault's attachment storage is full: upload a full snapshot.
    Full,
}

/// An optional anchor snapshot (version, bytes) and the delta records after it.
type Chain = (Option<(String, Vec<u8>)>, Vec<Vec<u8>>);

/// Parses a sync-v2 chain body: `PMC2`, then per record kind (1 snapshot, 2
/// delta) ‖ version[32] ‖ length u64 BE ‖ bytes. Every record must hash to
/// its version, a snapshot may only come first, and the last record must be
/// the cloud version.
fn parse_chain(mut body: Vec<u8>, head: &str) -> Result<Chain, String> {
    const INVALID: &str = "Invalid cloud change chain";
    if !body.starts_with(b"PMC2") {
        return Err(INVALID.into());
    }
    let mut rest = &body[4..];
    let mut snapshot = None;
    let mut deltas = Vec::new();
    let mut last = None;
    while !rest.is_empty() {
        let (prefix, tail) = rest.split_at_checked(41).ok_or(INVALID)?;
        let length = usize::try_from(u64::from_be_bytes(prefix[33..41].try_into().expect("8")))
            .map_err(|_| INVALID)?;
        let (bytes, tail) = tail.split_at_checked(length).ok_or(INVALID)?;
        if version_of(bytes)[..] != prefix[1..33] {
            return Err(INVALID.into());
        }
        let version = hex::encode(&prefix[1..33]);
        match prefix[0] {
            1 if last.is_none() => {
                crate::encryption::validate_vault_header(bytes).map_err(str::to_owned)?;
                snapshot = Some((version.clone(), bytes.to_vec()));
            }
            2 if crate::vault::is_delta(bytes) && deltas.len() < MAX_CHAIN => {
                deltas.push(bytes.to_vec())
            }
            _ => return Err(INVALID.into()),
        }
        last = Some(version);
        rest = tail;
    }
    body.clear();
    if last.as_deref() != Some(head) {
        return Err(INVALID.into());
    }
    Ok((snapshot, deltas))
}

/// A conditional upload.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Uploaded {
    Committed(String),
    /// The cloud version no longer matches the base; nothing was replaced.
    Stale,
    /// The server refused the write key, naming the one it holds.
    Refused(Option<String>),
    /// Refused for good (another 4xx): nothing was stored.
    Rejected(String),
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub server_url: String,
    pub vault_id: String,
    pub version: Option<String>,
    pub digest: Option<String>,
    /// Hex storage history of the synchronized state, set once storage
    /// recorded that state as synced (`Vault::mark_synced`), or of the state
    /// a conflict resolution merged onto `version`. A changed vault may
    /// replace the cloud copy only while storage still names this history as
    /// synced, or while it is exactly that state. Without a well-formed
    /// history it compares with the cloud copy instead (docs/sync-deltas.md).
    /// The checkpoint is not authenticated: damage to it can only cause a
    /// comparison, never a replacement.
    pub history: Option<String>,
    pub enabled: bool,
    /// The ID of the write key the server confirmed it holds
    /// (`PM-Write-Key-Id`), which the next upload presents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_key: Option<String>,
    /// Uploads sent since the last confirmed checkpoint, recorded before
    /// each one is sent: a cloud head equal to one of them is this device's
    /// own commit whose reply was lost (versions are content digests).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<PendingUpload>,
}

/// An upload that may have committed without its reply arriving.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingUpload {
    /// The version (SHA-256) of the record sent.
    pub version: String,
    /// The state token of the local state the record carries.
    pub digest: String,
    /// The ID of the write key the upload installs if it committed.
    pub write_key: String,
    /// The storage history of that state: adopting the upload records it
    /// as synchronized only if storage proves it an ancestor of the vault
    /// ([`Binding::history`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<String>,
}

/// At most this many pending uploads are remembered; at the bound the next
/// sync reconciles them through a fenced full download before uploading.
pub(crate) const MAX_PENDING: usize = 8;

pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn digest(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
pub fn validate_server_url(value: &str) -> Result<(), String> {
    let url = url::Url::parse(value)
        .map_err(|_| "Sync server must be a complete HTTPS URL".to_owned())?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if (url.scheme() != "https" && !(url.scheme() == "http" && local))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err("Use an HTTPS server origin, or HTTP on localhost for testing; no credentials, path, query, or fragment".into());
    }
    Ok(())
}
pub(crate) fn binding_path(vault: &Path) -> PathBuf {
    vault.with_extension("sync.json")
}
/// The sealed sync base beside a vault's checkpoint (docs/sync-deltas.md).
pub(crate) fn base_path(vault: &Path) -> PathBuf {
    vault.with_extension("sync-base")
}
/// The sealed sync base, if any. A missing or unreadable base only means the
/// next transfer is a full snapshot.
pub(crate) fn read_base(vault: &Path) -> Option<Vec<u8>> {
    if let Some(held) = saving::checkpoint(vault)
        && saved_binding(vault).is_ok_and(|saved| held.continues(&saved))
    {
        return held.base.map(Arc::unwrap_or_clone);
    }
    read_bounded_file(&base_path(vault), 64 * 1024 * 1024)
        .ok()
        .map(|mut bytes| std::mem::take(&mut *bytes))
}
/// The recovery copies whose notice the person dismissed
/// (`recovery::dismiss_notice`), beside the vault's checkpoint.
fn dismissed_path(vault: &Path) -> PathBuf {
    vault.with_extension("sync-dismissed")
}
/// Deletes a vault's sync checkpoint, if any, once the vault itself is gone,
/// so a later vault with the same file name never inherits its binding.
/// Every client's vault deletion calls this.
pub(crate) fn remove_binding(vault: &Path) -> Result<(), String> {
    saving::discard(vault);
    remove_saved(vault)
}
/// Removes the checkpoint on disk and the files that belong to it.
pub(crate) fn remove_saved(vault: &Path) -> Result<(), String> {
    let _lock = lock_checkpoints(vault)
        .map_err(|_| "Vault removed, but its sync settings could not be removed")?;
    for path in [base_path(vault), dismissed_path(vault)] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err("Vault removed, but its sync settings could not be removed".into());
            }
        }
    }
    match fs::remove_file(binding_path(vault)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("Vault removed, but its sync settings could not be removed".into()),
    }
}
/// The vault's checkpoint: the one on disk, or the one that this process is
/// about to replace it with ([`saving`]).
pub fn binding(vault: &Path) -> Result<Option<Binding>, String> {
    let held = saving::checkpoint(vault);
    let saved = saved_binding(vault)?;
    Ok(match held {
        Some(held) if held.replaces == saved => Some(held.state),
        _ => saved,
    })
}
/// The checkpoint on disk.
fn saved_binding(vault: &Path) -> Result<Option<Binding>, String> {
    let path = binding_path(vault);
    let bytes = match read_bounded_file(&path, 16 * 1024) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let state: Binding =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid sync checkpoint: {e}"))?;
    validate_server_url(&state.server_url)?;
    if !valid_id(&state.vault_id) || state.version.as_ref().is_some_and(|v| !valid_version(v)) {
        return Err("Invalid vault identity/version in sync checkpoint".into());
    }
    if state.pending.len() > MAX_PENDING
        || state
            .pending
            .iter()
            .any(|pending| !valid_version(&pending.version))
    {
        return Err("Invalid pending uploads in sync checkpoint".into());
    }
    Ok(Some(state))
}
/// The checkpoints' lock file in a vault directory. It stays in place:
/// removing it would let two processes lock different files.
const LOCK_FILE: &str = "sync.lock";
/// Excludes every other process (and thread) that installs or removes a
/// checkpoint in the directory of `vault`, until dropped. A checkpoint saved
/// in the background ([`saving`]) can then not replace one that another
/// process wrote after the comparison with the disk. Only renames happen
/// under this lock, never a flush, so nobody waits noticeably.
fn lock_checkpoints(vault: &Path) -> Result<fs::File, String> {
    let path = vault.with_file_name(LOCK_FILE);
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let failed = |error| format!("Could not lock the sync checkpoint: {error}");
    let file = options.open(&path).map_err(failed)?;
    for _ in 0..2000 {
        match file.try_lock() {
            Ok(()) => {
                set_private_perms(&path).map_err(failed)?;
                return Ok(file);
            }
            Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
            Err(fs::TryLockError::Error(error)) => return Err(failed(error)),
        }
    }
    Err("Another process is saving the sync checkpoint".into())
}
pub fn save_binding(vault: &Path, state: &Binding) -> Result<(), String> {
    saving::supersede(vault, state, || write_binding(vault, state))
}
/// Saves the restored checkpoint `state`, unless the one on disk no longer
/// is `saved`, from which it was restored: `false`, and nothing is written.
fn replace_binding(
    vault: &Path,
    saved: &Option<Binding>,
    state: &Option<Binding>,
) -> Result<bool, String> {
    let Some(state) = state else {
        return Ok(saved.is_none());
    };
    saving::discard(vault);
    write_binding_if(vault, state, || Ok(saved_binding(vault)? == *saved))
}
pub(crate) fn write_binding(vault: &Path, state: &Binding) -> Result<(), String> {
    write_binding_if(vault, state, || Ok(true)).map(drop)
}
/// Saves `state` if `valid` still holds once it is flushed and no other
/// process can change the checkpoint. Whether it was saved.
fn write_binding_if(
    vault: &Path,
    state: &Binding,
    valid: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, String> {
    #[cfg(test)]
    if test_faults::binding_save_fails(vault) {
        return Err("injected checkpoint write failure".into());
    }
    let path = binding_path(vault);
    let staged = StagedFile::new(&path, &binding_bytes(state)?).map_err(|e| e.to_string())?;
    flush_together(&[staged.file()]).map_err(|e| e.to_string())?;
    #[cfg(test)]
    test_faults::reached(vault, test_faults::Step::Flushed(1));
    let lock = lock_checkpoints(vault)?;
    if !valid()? {
        return Ok(false);
    }
    install_binding(vault, staged, lock).map(|()| true)
}
/// Renames a flushed checkpoint of `vault` into place, releases `lock` and
/// flushes the directory.
fn install_binding(vault: &Path, staged: StagedFile, lock: fs::File) -> Result<(), String> {
    staged
        .install(AtomicWriteMode::Replace)
        .map_err(|e| e.to_string())?;
    #[cfg(test)]
    test_faults::reached(vault, test_faults::Step::Changed("sync.json"));
    drop(lock);
    sync_parent(&binding_path(vault))
        .map_err(|e| format!("file saved but durability uncertain: {e}"))?;
    #[cfg(test)]
    test_faults::reached(vault, test_faults::Step::DirectorySynced);
    Ok(())
}
fn binding_bytes(state: &Binding) -> Result<Vec<u8>, String> {
    serde_json::to_vec(state).map_err(|e| e.to_string())
}

/// A checkpoint and its sync base, written beside their destinations and
/// not yet flushed or installed (docs/sync-deltas.md, "Flushes and
/// crashes").
pub(crate) struct StagedCheckpoint {
    vault: PathBuf,
    binding: StagedFile,
    base: Option<StagedFile>,
}
impl StagedCheckpoint {
    /// Writes `state`, and `base` as its sync base. Without one the old base
    /// is removed by [`Self::install`], so the next upload is a full
    /// snapshot. A base that cannot be written is left out the same way.
    pub(crate) fn new(vault: &Path, state: &Binding, base: Option<&[u8]>) -> Result<Self, String> {
        Ok(Self {
            vault: vault.to_owned(),
            binding: StagedFile::new(&binding_path(vault), &binding_bytes(state)?)
                .map_err(|e| e.to_string())?,
            base: base.and_then(|bytes| StagedFile::new(&base_path(vault), bytes).ok()),
        })
    }
    /// The files to flush before [`Self::install`]. The caller may flush
    /// others with them.
    pub(crate) fn files(&self) -> Vec<&fs::File> {
        std::iter::once(&self.binding)
            .chain(&self.base)
            .map(StagedFile::file)
            .collect()
    }
    /// Flushes both files at once.
    pub(crate) fn flush(&self) -> Result<(), String> {
        let files = self.files();
        flush_together(&files).map_err(|e| e.to_string())?;
        #[cfg(test)]
        test_faults::reached(&self.vault, test_faults::Step::Flushed(files.len()));
        Ok(())
    }
    /// Installs the flushed files with one directory flush. A crash before
    /// it may keep either file without the other, whichever was renamed
    /// first. Both cases are safe: a base is used only with the checkpoint
    /// it names, so the pair is then a checkpoint without a base.
    pub(crate) fn install(self) -> Result<(), String> {
        let lock = lock_checkpoints(&self.vault)?;
        self.install_locked(lock)
    }
    /// [`Self::install`], unless the checkpoint on disk no longer is
    /// `replaces`: another process then synchronized the vault, changed its
    /// sync setting or deleted it, and that stays.
    pub(crate) fn install_over(self, replaces: &Option<Binding>) -> Result<(), String> {
        let lock = lock_checkpoints(&self.vault)?;
        if saved_binding(&self.vault)? != *replaces {
            return Ok(());
        }
        self.install_locked(lock)
    }
    fn install_locked(self, lock: fs::File) -> Result<(), String> {
        #[cfg(test)]
        if test_faults::binding_save_fails(&self.vault) {
            return Err("injected checkpoint write failure".into());
        }
        if !self
            .base
            .is_some_and(|base| base.install(AtomicWriteMode::Replace).is_ok())
        {
            let _ = fs::remove_file(base_path(&self.vault));
        }
        #[cfg(test)]
        test_faults::reached(&self.vault, test_faults::Step::Changed("sync-base"));
        install_binding(&self.vault, self.binding, lock)
    }
}
pub(crate) fn verify_identity(vault: &Path, id: [u8; 16]) -> Result<(), String> {
    if let Some(state) = binding(vault)?
        && state.vault_id != hex::encode(id)
    {
        return Err("Downloaded vault identity does not match its sync binding".into());
    }
    Ok(())
}
/// Whether `vault`'s checkpoint names exactly `bytes` at a cloud version, as
/// [`install_download`] writes it: the portable snapshot at that name is
/// then a cloud state, unchanged since it was downloaded.
pub(crate) fn names_download(vault: &Path, bytes: &[u8]) -> bool {
    binding(vault).ok().flatten().is_some_and(|state| {
        state.version.is_some() && state.digest.as_deref() == Some(version(bytes).as_str())
    })
}
/// Records `history`, the storage history of the layout a download (`bytes`)
/// converted to, which storage already marks as synced, in the checkpoint
/// that still names that download ([`Binding::history`]). Best effort: a
/// checkpoint without a history only makes the next changed sync compare
/// before it uploads.
pub(crate) fn record_download_history(vault: &Path, bytes: &[u8], history: [u8; 32]) {
    if let Ok(Some(mut state)) = binding(vault)
        && state.version.is_some()
        && state.digest.as_deref() == Some(version(bytes).as_str())
    {
        state.history = Some(hex::encode(history));
        let _ = save_binding(vault, &state);
    }
}
fn valid_device_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub fn install_token(token: &str) -> Result<(), String> {
    let token = token.trim();
    if !valid_device_token(token) {
        return Err("Device token must contain 64 lowercase hexadecimal characters".into());
    }
    write_private(&config_dir().join("sync-token"), token.as_bytes(), true)
}
pub fn read_token_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let mut bytes = read_bounded_file(path, 128).map_err(|e| e.to_string())?;
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|_| "Device credential must be UTF-8".into())
}

/// Verify replacement credentials before changing an existing connection.
pub async fn connect_with_token(
    current: crate::config::Config,
    url: &str,
    token: &str,
    path: &Path,
) -> Result<crate::config::Config, String> {
    CloudClient::with_token(url, Zeroizing::new(token.trim().to_owned()))?
        .list()
        .await?;
    let previous_config = fs::read(path).map_err(|e| e.to_string())?;
    let token_path = config_dir().join("sync-token");
    let previous = match read_token_file(&token_path) {
        Ok(token) => Some(token),
        Err(_) if !token_path.exists() => None,
        Err(e) => return Err(e),
    };
    let saved = install_token(token).and_then(|()| {
        crate::config::try_update(
            current,
            crate::config::ConfigChanges {
                sync_server_url: Some(url.into()),
                ..Default::default()
            },
            path,
        )
    });
    if saved.is_err() {
        if let Some(previous) = previous {
            write_private(&token_path, previous.as_bytes(), true)?;
        } else if token_path.exists() {
            fs::remove_file(&token_path).map_err(|e| e.to_string())?;
        }
        // A directory-sync error can be reported after config replacement.
        write_private(path, &previous_config, true)?;
    }
    saved
}
#[derive(Clone)]
pub struct CloudClient {
    pub url: String,
    token: std::sync::Arc<Zeroizing<String>>,
    http: reqwest::Client,
    /// The pool for waiting downloads (TCP keepalive).
    waits: reqwest::Client,
}

const TIMED_OUT: &str = "Sync request timed out";
const UNREACHABLE: &str = "Could not connect to sync server";

/// Whether a sync failure means the server could not be reached, so a client
/// can say the local vault still works rather than show transport details.
pub(crate) fn unreachable(message: &str) -> bool {
    message.starts_with(TIMED_OUT) || message.starts_with(UNREACHABLE)
}

fn transport_error(error: reqwest::Error) -> String {
    let summary = if error.is_timeout() {
        TIMED_OUT
    } else if error.is_connect() {
        UNREACHABLE
    } else {
        "Sync request failed"
    };
    // Display alone hides DNS, socket, and certificate failures. Include their
    // causes, but never format Debug (which may contain request details) or URLs.
    let error = error.without_url();
    let mut message = format!("{summary}: {error}");
    let mut cause = std::error::Error::source(&error);
    for _ in 0..8 {
        let Some(current) = cause else { break };
        message.push_str(": ");
        message.push_str(&current.to_string());
        cause = current.source();
    }
    message.chars().take(2048).collect()
}

/// Whether `pm sync connect` has stored this device's sync credential.
pub fn device_connected() -> bool {
    config_dir().join("sync-token").is_file()
}

pub const NOT_CONNECTED: &str =
    "This device is not connected to a sync server. Run pm sync connect first.";

impl CloudClient {
    pub fn new(config: &SyncConfig) -> Result<Self, String> {
        if !device_connected() {
            return Err(NOT_CONNECTED.into());
        }
        let token = read_token_file(&config_dir().join("sync-token"))
            .map_err(|e| format!("Read sync credential: {e}; run pm sync connect"))?;
        Self::with_token(&config.server_url, token)
            .map_err(|error| format!("{error}; run pm sync connect"))
    }
    pub fn with_token(url: &str, token: Zeroizing<String>) -> Result<Self, String> {
        validate_server_url(url)?;
        if !valid_device_token(&token) {
            return Err("Invalid sync device credential".into());
        }
        // The transport holds no credentials: authorization is attached per
        // request. Reuse pools while rereading tokens for every new CloudClient.
        static HTTP: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        // Deadlines are per request: small requests have a total limit,
        // transfers an idle limit (see `transfer` and `upload_deadline`).
        // `validate_server_url` admits plain HTTP only on loopback.
        let http = crate::http::pooled(&HTTP, || {
            crate::http::client(false)
                .connect_timeout(Duration::from_secs(5))
                .no_proxy()
        })
        .map_err(transport_error)?;
        // Waiting downloads have their own pool, so keepalive probes go only
        // over connections that sit idle in a wait.
        static WAITS: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        let waits = crate::http::pooled(&WAITS, || {
            let builder = crate::http::client(false)
                .connect_timeout(Duration::from_secs(5))
                .no_proxy()
                .tcp_keepalive(WAIT_KEEPALIVE_IDLE)
                .tcp_keepalive_interval(WAIT_KEEPALIVE_INTERVAL)
                .tcp_keepalive_retries(WAIT_KEEPALIVE_PROBES);
            // Unacknowledged data (a request sent into a dead connection)
            // fails as quickly where the platform supports it.
            #[cfg(any(target_os = "android", target_os = "linux"))]
            let builder = builder.tcp_user_timeout(
                WAIT_KEEPALIVE_IDLE + WAIT_KEEPALIVE_INTERVAL * WAIT_KEEPALIVE_PROBES,
            );
            builder
        })
        .map_err(transport_error)?;
        Ok(Self {
            url: url.trim_end_matches('/').into(),
            token: std::sync::Arc::new(token),
            http,
            waits,
        })
    }
    fn request(&self, method: reqwest::Method, suffix: &str) -> reqwest::RequestBuilder {
        self.transfer(method, suffix).timeout(REQUEST_TIMEOUT)
    }
    /// A request whose caller bounds it with `idle` (download) or a size-based deadline.
    fn transfer(&self, method: reqwest::Method, suffix: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{suffix}", self.url))
            .bearer_auth(self.token.as_str())
    }
    fn checked(response: reqwest::Response) -> Result<reqwest::Response, String> {
        match response.status().as_u16() {
            200..=299 => Ok(response),
            401 => Err("Sync device is unauthorized or revoked".into()),
            403 => Err(WRITE_REFUSED.into()),
            412 => Err(
                "Sync conflict: another device uploaded changes; both copies have been preserved"
                    .into(),
            ),
            408 => Err("Sync server timed out waiting for the upload".into()),
            413 => Err("Vault exceeds the sync server's size limit".into()),
            507 => Err("Sync server storage is full or its quota is reached".into()),
            code => Err(format!("Sync server returned HTTP {code}")),
        }
    }
    async fn read(mut response: reqwest::Response, limit: u64) -> Result<Vec<u8>, String> {
        use crate::http::BodyError;
        match crate::http::read_limited(&mut response, limit, Some(TRANSFER_IDLE_TIMEOUT)).await {
            // Snapshots are already encrypted; the caller owns the bytes.
            Ok(mut bytes) => Ok(std::mem::take(&mut *bytes)),
            Err(BodyError::TooLarge) => Err("Sync response exceeds size limit".into()),
            Err(BodyError::Idle) => Err(IDLE_TIMEOUT_MESSAGE.into()),
            Err(BodyError::Read(error)) => Err(transport_error(error)),
        }
    }
    pub async fn list(&self) -> Result<Vec<RemoteVault>, String> {
        let response = Self::checked(
            self.request(reqwest::Method::GET, "/v1/vaults")
                .send()
                .await
                .map_err(transport_error)?,
        )?;
        let vaults: Vec<RemoteVault> =
            serde_json::from_slice(&Self::read(response, 1024 * 1024).await?)
                .map_err(|e| e.to_string())?;
        if vaults.iter().any(|v| {
            !valid_id(&v.id) || !valid_version(&v.version) || v.size == 0 || v.size > MAX_BYTES
        }) {
            return Err("Invalid cloud vault metadata".into());
        }
        Ok(vaults)
    }
    fn response_version(response: &reqwest::Response) -> Result<String, String> {
        response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix('"'))
            .and_then(|v| v.strip_suffix('"'))
            .filter(|v| valid_version(v))
            .map(str::to_owned)
            .ok_or_else(|| "Missing or invalid cloud version".into())
    }
    pub async fn head(&self, id: &str) -> Result<Option<RemoteVault>, String> {
        if !valid_id(id) {
            return Err("Invalid cloud vault ID".into());
        }
        let response = self
            .request(reqwest::Method::HEAD, &format!("/v1/vaults/{id}"))
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let response = Self::checked(response)?;
        let version = Self::response_version(&response)?;
        let size = response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|size| *size > 0 && *size <= MAX_BYTES)
            .ok_or("Missing or invalid cloud size")?;
        Ok(Some(RemoteVault {
            id: id.to_owned(),
            version,
            size,
        }))
    }
    /// Downloads the complete cloud copy: one snapshot, or a full snapshot
    /// and the delta records after it.
    pub(crate) async fn download(&self, id: &str) -> Result<Remote, String> {
        match self.fetch(id, None, None).await? {
            Fetched::Remote(remote) if remote.snapshot.is_some() => Ok(remote),
            Fetched::Missing => Err("Sync server returned HTTP 404".into()),
            _ => Err("Unexpected cloud response".into()),
        }
    }
    /// Downloads what changed since `known` (If-None-Match) in one
    /// response: nothing, the delta records after it, or the full copy.
    /// With `wait`, the server holds the request until the vault changes or
    /// `wait` passes (at most [`WAIT`]); only this request's deadline allows
    /// for it, and it goes over the keepalive pool.
    pub(crate) async fn fetch(
        &self,
        id: &str,
        known: Option<&str>,
        wait: Option<Duration>,
    ) -> Result<Fetched, String> {
        if !valid_id(id) || known.is_some_and(|v| !valid_version(v)) {
            return Err("Invalid cloud vault ID".into());
        }
        let wait = known
            .and(wait)
            .map(|wait| wait.clamp(Duration::from_secs(1), WAIT));
        let http = if wait.is_some() {
            &self.waits
        } else {
            &self.http
        };
        let mut request = http
            .get(format!("{}/v1/vaults/{id}", self.url))
            .bearer_auth(self.token.as_str())
            .header(ACCEPT_HEADER, PROTOCOL);
        if let Some(known) = known {
            request = request.header(reqwest::header::IF_NONE_MATCH, format!("\"{known}\""));
        }
        let response = match wait {
            Some(wait) => {
                request = request.header("prefer", format!("wait={}", wait.as_secs()));
                tokio::time::timeout(wait_deadline(wait), request.send())
                    .await
                    .map_err(|_| IDLE_TIMEOUT_MESSAGE.to_owned())?
                    .map_err(transport_error)?
            }
            None => idle(request.send()).await?,
        };
        match response.status() {
            reqwest::StatusCode::NOT_FOUND => return Ok(Fetched::Missing),
            reqwest::StatusCode::NOT_MODIFIED if known.is_some() => {
                return Ok(Fetched::NotModified);
            }
            _ => {}
        }
        let response = Self::checked(response)?;
        let version = Self::response_version(&response)?;
        let bytes = Self::read(response, MAX_CHAIN_BODY).await?;
        let (snapshot, deltas) = parse_chain(bytes, &version)?;
        Ok(Fetched::Remote(Remote {
            version,
            snapshot,
            deltas,
        }))
    }
    /// Appends one encrypted delta record after cloud version `version`.
    pub(crate) async fn try_upload_delta(
        &self,
        id: &str,
        version: &str,
        bytes: Vec<u8>,
        write: &WriteAuth<'_>,
    ) -> Result<DeltaUploaded, String> {
        if !valid_id(id) || !valid_version(version) || bytes.len() as u64 > MAX_BYTES {
            return Err("Invalid sync upload".into());
        }
        let expected = self::version(&bytes);
        let response = self
            .transfer(reqwest::Method::PUT, &format!("/v1/vaults/{id}/delta"))
            .timeout(upload_deadline(bytes.len()))
            .header(reqwest::header::IF_MATCH, format!("\"{version}\""))
            .header(WRITE_KEY_HEADER, write_header(write.key).as_str())
            .body(bytes)
            .send()
            .await
            .map_err(transport_error)?;
        match response.status().as_u16() {
            412 => return Ok(DeltaUploaded::Stale),
            409 => return Ok(DeltaUploaded::Snapshot),
            403 => return Ok(DeltaUploaded::Refused(installed_key(&response))),
            424 => {
                let ids = missing_blobs(&Self::read(response, MAX_MISSING_BODY).await?)
                    .ok_or("Invalid missing-blob list")?;
                return Ok(DeltaUploaded::MissingBlobs(ids));
            }
            400..=499 => return Ok(DeltaUploaded::Rejected(refusal(response))),
            _ => {}
        }
        let response = Self::checked(response)?;
        Self::acknowledged(response, &expected)
            .await
            .map(DeltaUploaded::Committed)
    }
    /// Replaces the snapshot only if the cloud version still equals `version`
    /// (or, without one, if no snapshot exists yet). `bytes` go with
    /// their own version `expected` (the caller hashed them already), which
    /// the acknowledgement must name.
    pub(crate) async fn try_upload(
        &self,
        id: &str,
        version: Option<&str>,
        (bytes, expected): (Vec<u8>, &str),
        write: &WriteAuth<'_>,
    ) -> Result<Uploaded, String> {
        if !valid_id(id)
            || bytes.len() as u64 > MAX_BYTES
            || version.is_some_and(|v| !valid_version(v))
        {
            return Err("Invalid sync upload".into());
        }
        debug_assert_eq!(expected, self::version(&bytes));
        let mut request = self
            .transfer(reqwest::Method::PUT, &format!("/v1/vaults/{id}"))
            .timeout(upload_deadline(bytes.len()))
            .header(WRITE_KEY_HEADER, write_header(write.key).as_str());
        if let Some(replace) = write.replace {
            request = request.header(NEW_WRITE_KEY_HEADER, write_header(replace).as_str());
        }
        request = if let Some(version) = version {
            request.header(reqwest::header::IF_MATCH, format!("\"{version}\""))
        } else {
            request.header(reqwest::header::IF_NONE_MATCH, "*")
        };
        let response = request.body(bytes).send().await.map_err(transport_error)?;
        match response.status().as_u16() {
            412 => return Ok(Uploaded::Stale),
            403 => return Ok(Uploaded::Refused(installed_key(&response))),
            400..=499 => return Ok(Uploaded::Rejected(refusal(response))),
            _ => {}
        }
        let response = Self::checked(response)?;
        Self::acknowledged(response, expected)
            .await
            .map(Uploaded::Committed)
    }
    /// The version an upload acknowledgement names, which must be the
    /// content digest of what was sent.
    async fn acknowledged(response: reqwest::Response, expected: &str) -> Result<String, String> {
        let value: serde_json::Value = serde_json::from_slice(&Self::read(response, 4096).await?)
            .map_err(|e| e.to_string())?;
        value
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|v| *v == expected)
            .map(str::to_owned)
            .ok_or("Invalid upload acknowledgement".into())
    }
    /// Stores one sealed attachment blob of vault `id`.
    pub(crate) async fn put_blob(
        &self,
        id: &str,
        blob: &crate::vault::BlobId,
        sealed: Vec<u8>,
        write: &WriteAuth<'_>,
    ) -> Result<BlobStored, String> {
        if !valid_id(id) || sealed.len() as u64 > MAX_BLOB {
            return Err("Invalid sync upload".into());
        }
        let response = self
            .transfer(
                reqwest::Method::PUT,
                &format!("/v1/vaults/{id}/blobs/{}", hex::encode(blob)),
            )
            .timeout(upload_deadline(sealed.len()))
            .header(WRITE_KEY_HEADER, write_header(write.key).as_str())
            .body(sealed)
            .send()
            .await
            .map_err(transport_error)?;
        // 409: the vault's attachment storage is full until a snapshot
        // supersedes the deltas that keep it (sync-server/blobs.go).
        if response.status() == reqwest::StatusCode::CONFLICT {
            return Ok(BlobStored::Full);
        }
        Self::checked(response).map(|_| BlobStored::Stored)
    }
    /// Downloads one sealed attachment blob of vault `id` (verified when it
    /// is imported).
    pub(crate) async fn get_blob(
        &self,
        id: &str,
        blob: &crate::vault::BlobId,
    ) -> Result<Vec<u8>, String> {
        if !valid_id(id) {
            return Err("Invalid cloud vault ID".into());
        }
        let response = idle(
            self.transfer(
                reqwest::Method::GET,
                &format!("/v1/vaults/{id}/blobs/{}", hex::encode(blob)),
            )
            .send(),
        )
        .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err("Sync server is missing an attachment of this vault".into());
        }
        Self::read(Self::checked(response)?, MAX_BLOB).await
    }
}

/// The blobs a refused delta still needs, from the server's `424` body.
fn missing_blobs(body: &[u8]) -> Option<Vec<crate::vault::BlobId>> {
    #[derive(Deserialize)]
    struct Missing {
        missing: Vec<String>,
    }
    let body: Missing = serde_json::from_slice(body).ok()?;
    body.missing
        .iter()
        .map(|id| hex::decode(id).ok()?.try_into().ok())
        .collect::<Option<Vec<_>>>()
        .filter(|ids| !ids.is_empty() && ids.len() <= MAX_DELTA_BLOBS)
}

/// The message for an upload refused with a 4xx status.
fn refusal(response: reqwest::Response) -> String {
    CloudClient::checked(response).map_or_else(|message| message, |_| String::new())
}

/// The installed write key a reply names (`PM-Write-Key-Id`, 16 hex digits).
fn installed_key(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("pm-write-key-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            v.len() == 16
                && v.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .map(str::to_owned)
}

/// A write key as a request header value.
fn write_header(key: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(key))
}

/// The server refused this vault's write key.
pub(crate) const WRITE_REFUSED: &str = "The sync server refused this vault's write key: the \
cloud copy belongs to another vault key (rotated or re-created on another device); local vault \
preserved";

/// The server refused to create this vault.
pub(crate) const CREATE_REFUSED: &str = "The sync server refused to create this vault: \
creating a vault needs a creation permit for this device from the server's administrator (pm-sync \
--allow-create DEVICE_ID; see docs/cloud-sync-admin.md); local vault preserved";

/// Fails a transfer step that makes no progress within the idle limit.
async fn idle<T>(
    step: impl std::future::Future<Output = Result<T, reqwest::Error>>,
) -> Result<T, String> {
    tokio::time::timeout(TRANSFER_IDLE_TIMEOUT, step)
        .await
        .map_err(|_| IDLE_TIMEOUT_MESSAGE.to_owned())?
        .map_err(transport_error)
}
const IDLE_TIMEOUT_MESSAGE: &str = "Sync request timed out: no progress from the server";

/// How long a waiting download's reply may take: the wait, then an
/// ordinary request's time.
fn wait_deadline(wait: Duration) -> Duration {
    wait + REQUEST_TIMEOUT
}

fn upload_deadline(len: usize) -> Duration {
    REQUEST_TIMEOUT + Duration::from_secs(len as u64 / MIN_UPLOAD_BYTES_PER_SECOND)
}

/// A new download never overwrites an existing local vault. Its encrypted
/// identity is checked at first unlock before any entries become available.
/// `prefix` names recovery and comparison copies so people can recognize them.
pub(crate) fn install_download(
    directory: &Path,
    prefix: &str,
    server_url: &str,
    id: &str,
    version: Option<String>,
    bytes: Vec<u8>,
    independent_copy: bool,
) -> Result<String, String> {
    if !independent_copy {
        let existing = match crate::file::list_vault_files(directory) {
            Ok(files) => files,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(error) => return Err(format!("could not list vault directory: {error}")),
        };
        for filename in existing {
            if let Some(state) = binding(&directory.join(&filename))?
                && state.vault_id == id
                && state.server_url == server_url
            {
                return Err(format!(
                    "Vault already exists locally as {filename}; unlock it and sync it instead"
                ));
            }
        }
    }
    let filename = format!("{prefix}{}.enc", hex::encode(rand::random::<[u8; 16]>()));
    install_copy(
        &directory.join(&filename),
        server_url,
        id,
        version,
        &bytes,
        independent_copy,
    )?;
    Ok(filename)
}

/// Installs `bytes` at `path`, which must not exist yet, with its sync
/// checkpoint ([`install_download`]).
pub(crate) fn install_copy(
    path: &Path,
    server_url: &str,
    id: &str,
    version: Option<String>,
    bytes: &[u8],
    independent_copy: bool,
) -> Result<(), String> {
    // Install identity binding first: a crash must never leave an unbound download.
    save_binding(
        path,
        &Binding {
            server_url: server_url.to_owned(),
            vault_id: id.into(),
            // A local recovery snapshot has no shared remote baseline. It
            // must compare on re-enabling sync rather than claim to be current.
            // A download names its bytes by their content version, which the
            // snapshot cache installed from them then records too.
            digest: version.as_ref().map(|_| self::version(bytes)),
            write_key: None,
            pending: Vec::new(),
            version,
            history: None,
            enabled: !independent_copy,
        },
    )?;
    write_private(path, bytes, false)
}
/// Test-only failures of a named vault's checkpoint writes. Keyed by path, so
/// tests running in parallel never see each other's faults.
#[cfg(test)]
pub(crate) mod test_faults {
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        sync::Mutex,
    };
    static BINDING_SAVES: Mutex<Option<HashMap<PathBuf, usize>>> = Mutex::new(None);

    /// A physical step of saving a vault's synchronized state, reported
    /// right after it happened.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Step {
        /// This many files staged for the changes that follow are flushed.
        Flushed(usize),
        /// The file with this extension beside the vault was replaced or
        /// removed (`enc` for the manifest); not durable yet.
        Changed(&'static str),
        /// The directory was flushed: every change so far is durable.
        DirectorySynced,
    }
    type Observer = std::sync::Arc<dyn Fn(Step) + Send + Sync>;
    static OBSERVERS: Mutex<Option<HashMap<PathBuf, Observer>>> = Mutex::new(None);
    /// Calls `observer` at every [`Step`] of saving `vault`, on the thread
    /// that makes it (which waits), until it is replaced or `None`.
    pub(crate) fn observe(vault: &Path, observer: Option<Observer>) {
        let mut observers = OBSERVERS.lock().unwrap();
        let observers = observers.get_or_insert_default();
        match observer {
            Some(observer) => observers.insert(vault.to_owned(), observer),
            None => observers.remove(vault),
        };
    }
    pub(crate) fn reached(vault: &Path, step: Step) {
        let observer = OBSERVERS
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|observers| observers.get(vault).cloned());
        if let Some(observer) = observer {
            observer(step);
        }
    }
    static SAVE_DELAYS: Mutex<Option<HashMap<PathBuf, std::time::Duration>>> = Mutex::new(None);
    /// Holds checkpoints of received changes for `delay`, as outside tests.
    /// Without this they are saved at once, so that tests find them on disk.
    pub(crate) fn delay_saves(vault: &Path, delay: std::time::Duration) {
        let mut delays = SAVE_DELAYS.lock().unwrap();
        delays
            .get_or_insert_default()
            .insert(vault.to_owned(), delay);
    }
    pub(crate) fn save_delay(vault: &Path) -> Option<std::time::Duration> {
        SAVE_DELAYS.lock().unwrap().as_ref()?.get(vault).copied()
    }
    /// Fails the next `count` checkpoint writes of `vault`.
    pub(crate) fn fail_binding_saves(vault: &Path, count: usize) {
        BINDING_SAVES
            .lock()
            .unwrap()
            .get_or_insert_default()
            .insert(vault.to_owned(), count);
    }
    pub(super) fn binding_save_fails(vault: &Path) -> bool {
        let mut faults = BINDING_SAVES.lock().unwrap();
        match faults.as_mut().and_then(|faults| faults.get_mut(vault)) {
            Some(count) if *count > 0 => {
                *count -= 1;
                true
            }
            _ => false,
        }
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn the_sync_server_enforces_the_shared_vault_limit() {
        let server = include_str!("../../../sync-server/main.go");
        let declared = server
            .lines()
            .find_map(|line| line.trim().strip_prefix("const maxVault = "))
            .expect("sync-server declares maxVault");
        let (megabytes, shift) = declared.split_once(" << ").expect("a shifted constant");
        assert_eq!(
            megabytes.parse::<u64>().unwrap() << shift.parse::<u32>().unwrap(),
            MAX_BYTES,
            "sync-server/main.go maxVault must equal pm_contracts::vault::MAX_VAULT_BYTES"
        );
        let max_wait = server
            .lines()
            .find_map(|line| line.trim().strip_prefix("const maxWait = "))
            .and_then(|value| value.strip_suffix(" * time.Second"))
            .and_then(|seconds| seconds.parse::<u64>().ok())
            .expect("sync-server/main.go declares maxWait in seconds");
        assert_eq!(
            WAIT,
            Duration::from_secs(max_wait),
            "clients ask for the whole wait"
        );
        assert!(
            wait_deadline(WAIT) > WAIT + Duration::from_secs(10),
            "a waiting download's deadline must leave time for the reply"
        );
        let blobs = include_str!("../../../sync-server/blobs.go");
        assert!(
            blobs.contains("maxBlob = 5<<20 + 48") && MAX_BLOB == (5 << 20) + 48,
            "sync-server/blobs.go maxBlob must equal the client's sealed attachment limit"
        );
        let records = include_str!("../../../sync-server/records.go");
        let max_chain = records
            .lines()
            .find_map(|line| line.trim().strip_prefix("maxChain = "))
            .and_then(|value| value.parse::<usize>().ok())
            .expect("sync-server/records.go declares maxChain");
        assert_eq!(
            MAX_CHAIN, max_chain,
            "clients accept the server's whole chain"
        );
        let max_delta = records
            .lines()
            .find_map(|line| line.trim().strip_prefix("maxDelta = "))
            .and_then(|value| value.split_once(" << "))
            .and_then(|(n, shift)| Some(n.parse::<u64>().ok()? << shift.parse::<u32>().ok()?))
            .expect("sync-server/records.go declares maxDelta");
        assert_eq!(
            crate::vault::MAX_DELTA,
            max_delta,
            "clients never send a delta the server refuses for its size"
        );
        assert!(
            records.contains(&format!("maxDeltaBlobs = {MAX_DELTA_BLOBS}\n")),
            "sync-server/records.go maxDeltaBlobs must equal MAX_DELTA_BLOBS"
        );
    }

    /// A delta that references as many blobs as allowed, all missing, gets a
    /// list the client reads: refusing it would fail every retry too.
    #[test]
    fn the_longest_missing_blob_list_fits_its_limit() {
        // As Go's json.Encoder writes it: compact, with a final newline.
        let list = |count: usize| {
            let ids: Vec<_> = (0..count).map(|n| format!("\"{n:064x}\"")).collect();
            format!("{{\"missing\":[{}]}}\n", ids.join(","))
        };
        let longest = list(MAX_DELTA_BLOBS);
        assert!(longest.len() as u64 <= MAX_MISSING_BODY);
        assert_eq!(
            missing_blobs(longest.as_bytes()).map(|ids| ids.len()),
            Some(MAX_DELTA_BLOBS)
        );
        assert_eq!(missing_blobs(list(MAX_DELTA_BLOBS + 1).as_bytes()), None);
        assert_eq!(missing_blobs(list(0).as_bytes()), None);
        assert_eq!(missing_blobs(b"{\"missing\":[\"00\"]}"), None);
    }

    /// The longest chain the server serves parses within the download limit,
    /// and one record more is refused.
    #[test]
    fn a_whole_chain_of_max_chain_deltas_parses_within_the_body_limit() {
        // A delta header (sync_delta.rs) without blobs, then an opaque
        // sealed body: parse_chain only checks the framing and the header.
        let delta = |n: usize| {
            let mut record = b"PMSD\x03\0\0\0".to_vec();
            record.extend_from_slice(&[0; 86]);
            record.extend_from_slice(&[0; 80]);
            record.extend_from_slice(&(n as u64).to_be_bytes());
            assert!(crate::vault::is_delta(&record));
            record
        };
        let chain = |count: usize| {
            let mut body = b"PMC2".to_vec();
            let mut head = String::new();
            for n in 0..count {
                let record = delta(n);
                let version = version_of(&record);
                body.push(2);
                body.extend_from_slice(&version);
                body.extend_from_slice(&(record.len() as u64).to_be_bytes());
                body.extend_from_slice(&record);
                head = hex::encode(version);
            }
            (body, head)
        };
        let (body, head) = chain(MAX_CHAIN);
        let framing = 4 + 41 * (MAX_CHAIN as u64 + 1);
        assert!(MAX_CHAIN_BODY - 2 * MAX_BYTES >= framing);
        let (snapshot, deltas) = parse_chain(body, &head).expect("a whole chain");
        assert!(snapshot.is_none());
        assert_eq!(deltas.len(), MAX_CHAIN);
        let (body, head) = chain(MAX_CHAIN + 1);
        assert!(parse_chain(body, &head).is_err(), "a chain past MAX_CHAIN");
    }

    use super::*;

    #[tokio::test]
    async fn transport_failure_preserves_cause_without_request_secrets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket
                .write_all(b"invalid HTTP response\r\n\r\n")
                .await
                .unwrap();
        });
        let request_url = format!("http://{address}/private-vault?token=synthetic-query-secret");
        let error = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .get(&request_url)
            .bearer_auth("synthetic-bearer-secret")
            .send()
            .await
            .unwrap_err();
        let mut cause = std::error::Error::source(&error).unwrap();
        while let Some(next) = cause.source() {
            cause = next;
        }
        let root_cause = cause.to_string();
        let message = transport_error(error);
        assert!(message.contains(&root_cause), "Missing cause: {message}");
        assert!(!message.contains("synthetic-query-secret"));
        assert!(!message.contains("synthetic-bearer-secret"));
        assert!(!message.contains("private-vault"));
        assert!(!message.contains(&address.to_string()));
        server.await.unwrap();
    }

    #[test]
    fn validates_origins_and_ids() {
        for url in [
            "https://sync-server.example.ts.net",
            "http://127.0.0.1:8788",
        ] {
            assert!(validate_server_url(url).is_ok());
        }
        for url in [
            "http://example.com",
            "https://user:secret@example.com",
            "https://example.com/path",
            "https://example.com?token=secret",
            "file:///etc/passwd",
        ] {
            assert!(validate_server_url(url).is_err());
        }
        assert!(valid_id(&"a".repeat(32)));
        assert!(!valid_id("../vault"));
    }
    #[test]
    fn bound_identity_must_match_after_decryption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.enc");
        let state = Binding {
            server_url: "https://example.com".into(),
            vault_id: hex::encode([1; 16]),
            version: None,
            digest: None,
            history: None,
            enabled: true,
            write_key: None,
            pending: Vec::new(),
        };
        save_binding(&path, &state).unwrap();
        assert!(verify_identity(&path, [1; 16]).is_ok());
        assert!(verify_identity(&path, [2; 16]).is_err());
        assert!(!path.exists());
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn response_client(
        method: &str,
        status: &str,
        headers: String,
    ) -> (CloudClient, tokio::task::JoinHandle<()>) {
        let status = status.to_owned();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected_path = format!("{method} /v1/vaults/{} HTTP/1.1", "a".repeat(32));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
                if bytes.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                String::from_utf8(bytes)
                    .unwrap()
                    .starts_with(&expected_path)
            );
            socket
                .write_all(
                    format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
        });
        let client =
            CloudClient::with_token(&format!("http://{address}"), Zeroizing::new("c".repeat(64)))
                .unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn single_vault_head_validates_metadata_and_handles_missing_vaults() {
        let id = "a".repeat(32);
        for (status, headers, expected) in [
            (
                "200 OK",
                format!("ETag: \"{}\"\r\nContent-Length: 42\r\n", "b".repeat(64)),
                1,
            ),
            ("404 Not Found", "Content-Length: 0\r\n".into(), 0),
            (
                "200 OK",
                "ETag: invalid\r\nContent-Length: 42\r\n".into(),
                -1,
            ),
            (
                "200 OK",
                format!("ETag: \"{}\"\r\nContent-Length: 0\r\n", "b".repeat(64)),
                -1,
            ),
        ] {
            let (client, server) = response_client("HEAD", status, headers).await;
            match (expected, client.head(&id).await) {
                (1, Ok(Some(value))) => {
                    assert_eq!(value.id, id);
                    assert_eq!(value.size, 42);
                }
                (0, Ok(None)) | (-1, Err(_)) => {}
                (_, result) => panic!("unexpected metadata result: {result:?}"),
            }
            server.await.unwrap();
        }
    }
    #[tokio::test]
    async fn downloads_reject_unquoted_weak_and_repeatedly_quoted_versions() {
        let hash = "b".repeat(64);
        for etag in [
            hash.clone(),
            format!("W/\"{hash}\""),
            format!("\"\"{hash}\"\""),
        ] {
            let (client, server) = response_client(
                "GET",
                "200 OK",
                format!("ETag: {etag}\r\nContent-Length: 0\r\n"),
            )
            .await;
            assert_eq!(
                client.download(&"a".repeat(32)).await.unwrap_err(),
                "Missing or invalid cloud version"
            );
            server.await.unwrap();
        }
    }
}
