//! Attachment content as immutable encrypted blobs in
//! `<name>.enc.storage/blobs/` (docs/storage-log.md, *Attachment blobs*).
//!
//! Items reference a blob by `(id, size)`. The ID is a keyed BLAKE3 digest of
//! the plaintext under the data key's `attachment blob id` subkey, so equal
//! content within a vault shares one file, the same content gets the same ID
//! on every device of the vault, and the name reveals nothing without the data
//! key. Each blob is sealed on its own under the `attachment blob` subkey with
//! the vault ID, blob ID and size as associated data, and read (and verified)
//! only when its content is needed.
//!
//! Blobs are written only under the layout's writer lock, before the manifest
//! that first references them, and removed only after a durable commit whose
//! state no longer references them.
use super::*;
use crate::encryption::{Purpose, open_storage_in_place, seal_storage, subkey};
use crate::vault::attachments::{AttachmentBytes, MAX_ATTACHMENT_BYTES};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Keyed BLAKE3 digest of a blob's plaintext; its file name in hex.
pub(crate) type BlobId = [u8; 32];

/// `"PMBLOB\0"` and blob format 1.
const MAGIC: &[u8; 8] = b"PMBLOB\0\x01";
const NONCE: usize = 24;
const TAG: usize = 16;
/// Bytes of a blob file besides its ciphertext: magic, nonce and tag.
pub(crate) const BLOB_OVERHEAD: u64 = (MAGIC.len() + NONCE + TAG) as u64;

/// What an item stores for an attachment's content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct BlobRef {
    pub(crate) id: BlobId,
    /// Plaintext bytes, checked against the attachment limit before any read.
    pub(crate) size: u64,
}

struct Keys {
    id: Zeroizing<[u8; 32]>,
    seal: Zeroizing<[u8; 32]>,
}

/// One layout's blob directory and the subkeys of one data key that read and
/// write it. Every stored attachment holds this handle, so its content can be
/// loaded wherever the item travels; locking the vault wipes the keys.
pub(crate) struct BlobDir {
    root: PathBuf,
    vault_id: [u8; 16],
    /// Identifies the subkeys without revealing them.
    fingerprint: [u8; 32],
    keys: RwLock<Option<Keys>>,
    /// Plaintext of blobs referenced by a change that has not committed yet.
    /// The commit publishes those it references and drops the rest.
    pending: Mutex<HashMap<BlobId, AttachmentBytes>>,
}

impl std::fmt::Debug for BlobDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobDir").finish_non_exhaustive()
    }
}

fn missing() -> VaultError {
    invalid(
        "attachment content is missing from vault storage (removed, or the vault changed in \
         another process: reopen it)",
    )
}
fn damaged() -> VaultError {
    invalid("attachment content in vault storage is damaged or has the wrong size")
}

impl BlobDir {
    /// The blob directory of the layout rooted at `storage` (`<name>.enc.storage`).
    pub(crate) fn new(
        storage: &Path,
        vault_id: [u8; 16],
        credentials: &VaultCredentials,
    ) -> Result<Arc<Self>, VaultError> {
        let id = subkey(credentials, Purpose::AttachmentBlobId, &vault_id)
            .map_err(|_| VaultError::Locked)?;
        let seal = subkey(credentials, Purpose::AttachmentBlob, &vault_id)
            .map_err(|_| VaultError::Locked)?;
        let fingerprint = *blake3::keyed_hash(&id, b"PMBLOB key fingerprint").as_bytes();
        Ok(Arc::new(Self {
            root: storage.join("blobs"),
            vault_id,
            fingerprint,
            keys: RwLock::new(Some(Keys { id, seal })),
            pending: Mutex::default(),
        }))
    }
    pub(crate) fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }
    fn with_keys<T>(&self, use_keys: impl FnOnce(&Keys) -> T) -> Result<T, VaultError> {
        let keys = self.keys.read().map_err(|_| VaultError::Locked)?;
        keys.as_ref().map(use_keys).ok_or(VaultError::Locked)
    }
    /// Same data key and vault, so equal IDs mean equal content.
    pub(crate) fn same_keys(&self, other: &Self) -> bool {
        self.vault_id == other.vault_id && self.fingerprint == other.fingerprint
    }
    /// Same keys and the same directory: a reference is valid in both.
    pub(crate) fn same_store(&self, other: &Self) -> bool {
        std::ptr::eq(self, other) || (self.same_keys(other) && self.root == other.root)
    }
    pub(crate) fn content_id(&self, plaintext: &[u8]) -> Result<BlobId, VaultError> {
        self.with_keys(|keys| *blake3::keyed_hash(&keys.id, plaintext).as_bytes())
    }
    /// Name `bytes` and hold them until the next commit publishes them.
    pub(crate) fn stage(&self, bytes: AttachmentBytes) -> Result<BlobRef, VaultError> {
        let reference = BlobRef {
            id: self.content_id(&bytes)?,
            size: bytes.len() as u64,
        };
        self.pending
            .lock()
            .map_err(|_| VaultError::Locked)?
            .insert(reference.id, bytes);
        Ok(reference)
    }
    /// Wipe the subkeys and any pending plaintext; later reads fail as locked.
    pub(crate) fn wipe(&self) {
        if let Ok(mut keys) = self.keys.write() {
            *keys = None;
        }
        if let Ok(mut pending) = self.pending.lock() {
            pending.clear();
        }
    }
    #[cfg(test)]
    pub(crate) fn pending_bytes(&self) -> usize {
        self.pending
            .lock()
            .unwrap()
            .values()
            .map(|bytes| bytes.len())
            .sum()
    }

    fn path(&self, id: &BlobId) -> PathBuf {
        self.root.join(hex::encode(id))
    }
    /// Whether a blob with this ID is stored (not verified: reading it is).
    pub(crate) fn contains(&self, id: &BlobId) -> bool {
        self.path(id).is_file()
    }
    fn aad(&self, reference: &BlobRef) -> [u8; 64] {
        let mut aad = [0u8; 64];
        aad[..8].copy_from_slice(MAGIC);
        aad[8..24].copy_from_slice(&self.vault_id);
        aad[24..56].copy_from_slice(&reference.id);
        aad[56..].copy_from_slice(&reference.size.to_be_bytes());
        aad
    }
    fn seal(&self, reference: &BlobRef, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        let sealed =
            self.with_keys(|keys| seal_storage(&keys.seal, &self.aad(reference), plaintext))?;
        let sealed = sealed.map_err(VaultError::Persistence)?;
        let mut file = Vec::with_capacity(MAGIC.len() + sealed.len());
        file.extend_from_slice(MAGIC);
        file.extend_from_slice(&sealed);
        Ok(file)
    }
    /// Authenticate a sealed blob and return its plaintext, decrypted in place.
    fn open(
        &self,
        reference: &BlobRef,
        mut sealed: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if sealed.len() as u64 != BLOB_OVERHEAD + reference.size || sealed[..8] != MAGIC[..] {
            return Err(damaged());
        }
        let aad = self.aad(reference);
        let len = self
            .with_keys(|keys| {
                open_storage_in_place(&keys.seal, &aad, &mut sealed[MAGIC.len()..]).map(<[u8]>::len)
            })?
            .ok_or_else(|| {
                invalid(
                    "attachment content failed authentication (modified, swapped, or from \
                     another vault)",
                )
            })?;
        let start = MAGIC.len() + NONCE;
        sealed.copy_within(start..start + len, 0);
        sealed.truncate(len);
        if self.content_id(&sealed)? != reference.id {
            return Err(invalid("attachment content does not match its reference"));
        }
        Ok(sealed)
    }
    /// A blob file's bytes, size-checked against `reference` before reading.
    fn read_sealed(&self, reference: &BlobRef) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if reference.size > MAX_ATTACHMENT_BYTES as u64 {
            return Err(invalid("an attachment exceeds the 5 MiB limit"));
        }
        let path = self.path(&reference.id);
        let expected = BLOB_OVERHEAD + reference.size;
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(invalid("attachment blobs must be regular files"));
            }
            Ok(metadata) if metadata.len() != expected => return Err(damaged()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(missing()),
            Err(error) => return Err(io("inspect attachment blob")(error)),
        }
        let sealed = crate::file::read_bounded_file(&path, expected).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                missing()
            } else {
                io("read attachment blob")(error)
            }
        })?;
        if sealed.len() as u64 != expected {
            return Err(damaged());
        }
        Ok(sealed)
    }
    /// The plaintext of `reference`: pending content, or the verified file.
    /// The caller owns (and wipes) the only copy.
    pub(crate) fn read(&self, reference: &BlobRef) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if let Some(bytes) = self
            .pending
            .lock()
            .map_err(|_| VaultError::Locked)?
            .get(&reference.id)
        {
            return Ok(Zeroizing::new(bytes.to_vec()));
        }
        run_blocking_io(|| {
            let sealed = self.read_sealed(reference)?;
            self.open(reference, sealed)
        })
    }

    /// Under the writer lock, before the manifest commit: make every pending
    /// blob in `contents` durable, wherever it was staged (each stored
    /// attachment names the handle that holds its pending content). A valid
    /// existing file is reused (blobs are immutable); a damaged one is
    /// replaced, which cannot break any valid state because only this exact
    /// content authenticates under this ID. Either way the directory entries
    /// are synced before returning: a reused file may come from an attempt
    /// that failed after its rename but before its directory sync, and the
    /// commit that follows must not name a blob a power loss can still drop.
    pub(super) fn publish<'a>(
        &self,
        contents: impl IntoIterator<Item = (&'a BlobRef, &'a Arc<BlobDir>)>,
    ) -> Result<(), VaultError> {
        let mut staged: Vec<(BlobRef, AttachmentBytes)> = Vec::new();
        let mut seen = HashSet::new();
        for (reference, source) in contents {
            if !source.same_store(self) {
                return Err(invalid(
                    "attachment content was not stored in this vault before saving",
                ));
            }
            if seen.contains(&reference.id) {
                continue;
            }
            let bytes = source
                .pending
                .lock()
                .map_err(|_| VaultError::Locked)?
                .get(&reference.id)
                .cloned();
            if let Some(bytes) = bytes {
                seen.insert(reference.id);
                staged.push((*reference, bytes));
            }
        }
        if staged.is_empty() {
            return Ok(());
        }
        self.ensure_root()?;
        for (reference, bytes) in &staged {
            if self
                .read_sealed(reference)
                .and_then(|sealed| self.open(reference, sealed))
                .is_ok()
            {
                continue;
            }
            let file = self.seal(reference, bytes)?;
            install(&self.path(&reference.id), &file, true)?;
        }
        self.make_durable()
    }
    /// Sync `blobs/` (its entries) and the storage directory (the entry of
    /// `blobs/` itself), so every blob file present is durable.
    fn make_durable(&self) -> Result<(), VaultError> {
        sync_directory(&self.root)?;
        sync_directory(self.root.parent().expect("blob directories have a parent"))
    }
    /// Create `blobs/` (private) if needed; [`Self::make_durable`] then
    /// syncs the storage directory that holds its entry.
    fn ensure_root(&self) -> Result<(), VaultError> {
        match fs::symlink_metadata(&self.root) {
            Ok(metadata) if metadata.file_type().is_dir() => Ok(()),
            Ok(_) => Err(invalid("attachment blob storage must be a real directory")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                step()?;
                fs::create_dir(&self.root).map_err(io("create attachment blob directory"))?;
                crate::file::set_private_dir_perms(&self.root)
                    .map_err(io("protect attachment blob directory"))
            }
            Err(error) => Err(io("inspect attachment blob directory")(error)),
        }
    }
    /// Drop pending content once a commit attempt is over.
    pub(crate) fn clear_pending(&self) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.clear();
        }
    }
    /// Whether `blobs/` exists: without it there is nothing to collect.
    pub(super) fn exists(&self) -> bool {
        fs::symlink_metadata(&self.root).is_ok_and(|m| m.file_type().is_dir())
    }
    /// Under the writer lock, after a durable commit: remove every blob (and
    /// interrupted temporary file) that the committed state does not
    /// reference. Best effort; an interruption only keeps encrypted files for
    /// the next collection. Returns whether every stale file is gone.
    pub(super) fn sweep(&self, reachable: &HashSet<BlobId>) -> bool {
        if !self.exists() {
            return true;
        }
        let Ok(entries) = fs::read_dir(&self.root) else {
            return false;
        };
        let (mut removed, mut complete) = (false, true);
        for entry in entries {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let id = parse_id(&name);
            let stale = name.starts_with(".tmp") || id.is_some_and(|id| !reachable.contains(&id));
            if stale && entry.file_type().is_ok_and(|t| t.is_file()) {
                if step().is_ok() && fs::remove_file(entry.path()).is_ok() {
                    removed = true;
                } else {
                    complete = false;
                }
            }
        }
        if removed && sync_directory(&self.root).is_err() {
            complete = false;
        }
        complete
    }
    /// Blob files and their bytes, for `pm storage status`.
    pub(super) fn footprint(&self) -> u64 {
        fs::read_dir(&self.root).map_or(0, |entries| {
            entries
                .flatten()
                .filter_map(|e| e.metadata().ok())
                .filter(fs::Metadata::is_file)
                .map(|m| m.len())
                .sum()
        })
    }

    /// The stored, verified file of `reference`, exactly as another device of
    /// this vault can import it (the key and associated data are device
    /// independent). The seam for transferring only missing blobs.
    pub(crate) fn export_sealed(&self, reference: &BlobRef) -> Result<Vec<u8>, VaultError> {
        run_blocking_io(|| {
            let sealed = self.read_sealed(reference)?;
            self.open(reference, Zeroizing::new(sealed.to_vec()))?;
            Ok(sealed.to_vec())
        })
    }
    /// Under the writer lock: verify a sealed blob from another device of
    /// this vault and store it unless a valid copy exists, then make it
    /// durable either way (a copy may be left by an interrupted import). It
    /// stays only if the next commit references it (a sweep removes
    /// unreferenced blobs).
    pub(super) fn import_sealed(
        &self,
        reference: &BlobRef,
        sealed: &[u8],
    ) -> Result<(), VaultError> {
        self.open(reference, Zeroizing::new(sealed.to_vec()))?;
        self.ensure_root()?;
        if self
            .read_sealed(reference)
            .and_then(|existing| self.open(reference, existing))
            .is_err()
        {
            install(&self.path(&reference.id), sealed, true)?;
        }
        self.make_durable()
    }
}

/// The pending content of one adopt-and-commit attempt. Dropping it (after
/// the commit, on any error, or in a panic) drops everything staged in the
/// handles it covers, so no decrypted or added content outlives the attempt.
#[derive(Default)]
#[must_use = "staged content is dropped with the guard; hold it until the commit"]
pub(crate) struct Staging(Vec<Arc<BlobDir>>);
impl Staging {
    pub(crate) fn cover(&mut self, blobs: &Arc<BlobDir>) {
        if !self.0.iter().any(|held| Arc::ptr_eq(held, blobs)) {
            self.0.push(blobs.clone());
        }
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        for blobs in &self.0 {
            blobs.clear_pending();
        }
    }
}

fn parse_id(name: &str) -> Option<BlobId> {
    let mut id = [0u8; 32];
    (name.len() == 64 && hex::decode_to_slice(name, &mut id).is_ok()).then_some(id)
}

/// Every blob referenced by `items`.
pub(super) fn references<'a>(items: impl IntoIterator<Item = &'a Item>) -> HashSet<BlobId> {
    items
        .into_iter()
        .flat_map(|item| &item.attachments)
        .filter_map(|attachment| attachment.content.reference())
        .map(|reference| reference.id)
        .collect()
}

/// The fuzz target `attachment_blobs`: no file is touched.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz(data: &[u8]) {
    let session = crate::encryption::synthetic_session(42, true);
    let blobs = BlobDir::new(Path::new("fuzz-storage"), [7; 16], &session)
        .expect("a synthetic session derives blob keys");
    // Arbitrary bytes never authenticate as a blob.
    if let Some(id) = data.first_chunk::<32>() {
        let reference = BlobRef {
            id: *id,
            size: (data.len() as u64).saturating_sub(BLOB_OVERHEAD),
        };
        assert!(
            blobs
                .open(&reference, Zeroizing::new(data.to_vec()))
                .is_err()
        );
    }
    // Sealed content round-trips; any flipped bit is refused.
    let content = &data[..data.len().min(MAX_ATTACHMENT_BYTES)];
    let reference = BlobRef {
        id: blobs.content_id(content).expect("unwiped keys"),
        size: content.len() as u64,
    };
    let mut sealed = blobs.seal(&reference, content).expect("sealing succeeds");
    let opened = blobs
        .open(&reference, Zeroizing::new(sealed.clone()))
        .expect("a sealed blob opens");
    assert_eq!(&opened[..], content);
    let index = data.first().copied().unwrap_or(0) as usize % sealed.len();
    sealed[index] ^= 1;
    assert!(blobs.open(&reference, Zeroizing::new(sealed)).is_err());
    // Storage records that reference blobs decode or fail, never panic.
    let _ = super::decode_stored_record(data, [7; 16], &blobs);
}
