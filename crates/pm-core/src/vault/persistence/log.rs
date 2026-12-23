//! Transaction storage, the only local vault format; see docs/storage-log.md.
//!
//! `<name>.enc` is a small authenticated manifest (encrypted file kind 2)
//! carrying the vault's key block and naming a checkpoint and the committed
//! prefix of an append-only transaction log in `<name>.enc.storage/`, and
//! carrying the newest frames itself until they spill to the log. Every
//! checkpoint and log frame is an independent AEAD object under a subkey of
//! the data key, bound to the vault identity, storage epoch, generation,
//! absolute sequence, and the previous frame's digest. Only the atomic
//! replacement of the manifest commits; bytes past the committed position are
//! ignored and truncated before the next append.
use super::*;
use crate::encryption::{
    Purpose, decrypt_storage_manifest, encrypt_storage_manifest, is_storage_manifest, open_storage,
    open_storage_in_place, same_data_key, seal_storage, subkey,
};
use std::{
    fs::OpenOptions,
    io::{Seek, SeekFrom},
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};
#[path = "blobs.rs"]
pub(crate) mod blobs;
#[cfg(test)]
use crate::cloud::test_faults::{Step, reached};
use crate::file::flush_together;
use blobs::BlobDir;

/// Layout format; bumped for any incompatible change to files or framing.
/// Format 2: every key is a subkey of the wrapped data key (encryption format 3).
/// Format 3: records reference attachment blobs instead of carrying content.
const FORMAT: u16 = 3;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// Frames ride inside the manifest until they exceed this, so a typical
/// commit costs one fsync; larger tails spill to the log file in one append.
const MAX_TAIL_BYTES: usize = 16 * 1024;
/// Compaction bounds the replay work at unlock: at most this many frames, and
/// a log no larger than a quarter of the checkpoint (or this floor). Each
/// compaction rewrites the whole vault, so rarer ones save more writing than
/// the longer replay costs (docs/storage-log.md, *Compaction and retention*).
const COMPACT_RECORDS: u64 = 1024;
const MIN_COMPACT_BYTES: u64 = 256 * 1024;
/// Nonce and tag of a sealed storage object.
const SEAL_OVERHEAD: u64 = 40;
const KIND_CHECKPOINT: u8 = 1;
const KIND_TRANSACTION: u8 = 2;
const KIND_SNAPSHOT: u8 = 3;
const CHANGED: &str = "vault storage changed outside this session (another writer, or a \
                       restored older copy); reopen the vault before saving";

/// Which cloud version the synced state is, recorded by the commit that
/// applied it. The sync checkpoint is saved after that commit; if a crash
/// loses it, this takes its place ([`crate::cloud::engine`]). Only a
/// checkpoint still at `after` may be moved to `version`: a restored older
/// layout names an earlier step, which proves nothing about a newer
/// checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Received {
    /// The cloud version (SHA-256) the checkpoint named before.
    pub after: [u8; 32],
    /// The cloud version whose state was applied.
    pub version: [u8; 32],
}
impl Received {
    /// The step from the checkpoint's version `after` to the cloud's
    /// `version` (both hex).
    pub(crate) fn step(after: Option<&str>, version: &str) -> Option<Self> {
        let bytes = |version: &str| hex::decode(version).ok()?.try_into().ok();
        Some(Self {
            after: bytes(after?)?,
            version: bytes(version)?,
        })
    }
}

/// The authenticated commit point. Everything else on disk is trusted only
/// through the identities and digests named here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u16,
    /// Document schema of every record.
    schema: u16,
    vault_id: [u8; 16],
    /// Random per data key: a data-key rotation starts a new epoch and
    /// rewrites everything; a credential change keeps it.
    epoch: [u8; 16],
    /// Random per checkpoint: names the checkpoint and log files.
    generation: [u8; 16],
    checkpoint_bytes: u64,
    checkpoint_digest: [u8; 32],
    base_sequence: u64,
    base_revision: u64,
    /// Committed log state: last sequence, byte length, and chain digest.
    sequence: u64,
    position: u64,
    digest: [u8; 32],
    revision: u64,
    next_item_id: u64,
    /// Size accounting of the equivalent portable snapshot, so the portable
    /// size limit is enforced without serializing the whole vault.
    item_count: u64,
    item_bytes: u64,
    /// Total attachment bytes of every item, kept like the size accounting
    /// so a commit checks the vault limit without visiting every item.
    attachment_bytes: u64,
    /// Identifies the history of committed changes that led here: a chain
    /// over every commit since the layout was created ([`next_history`]).
    /// Authenticated with the manifest, kept by compaction, and different
    /// for any other sequence of commits, such as edits made after
    /// restoring an older copy of the layout. Sync uses it to tell states
    /// apart ([`LogStore::history`]).
    history: [u8; 32],
    /// The history of the newest synchronized state on this line of
    /// commits ([`LogStore::mark_synced`]; zero for none). Ordinary commits
    /// carry it, so it equals the history the checkpoint and sync base
    /// record only while the state descends from theirs. A restored older
    /// layout carries an older value, and sync then never takes it for a
    /// successor of the newer checkpoint.
    synced: [u8; 32],
    /// Set with `synced` by applied cloud changes; a merge or a marker for
    /// another state clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received: Option<Received>,
    /// Committed frames after `position`, carried in the manifest itself
    /// (same `len ‖ sealed` encoding and chain as the log file).
    #[serde(with = "tail_bytes")]
    tail: Vec<u8>,
    /// Sync write keys of earlier data keys, newest first, which a sync
    /// server may still hold (docs/sync-deltas.md, "Write key"). A commit
    /// that changes the data key adds the previous one in the same manifest
    /// replacement, so a rotation never loses the key that authorizes its
    /// first upload.
    #[serde(default, skip_serializing_if = "WriteKeys::is_empty")]
    write_keys: WriteKeys,
}

/// At most this many earlier write keys are kept (32 bytes each). None is
/// ever evicted (the server may still hold it): a data-key change that would
/// need one more is refused until a sync confirms a key and prunes.
pub(crate) const MAX_WRITE_KEYS: usize = 16;

/// The refusal for a data-key change past [`MAX_WRITE_KEYS`].
pub(crate) const SYNC_BEFORE_ROTATING: &str = "this vault's data key changed too often since its \
sync server last confirmed a write key; synchronize it before rotating again";

/// Earlier sync write keys, newest first. Secret: never printed, wiped on
/// drop, and stored only inside the encrypted manifest.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct WriteKeys(Vec<[u8; 32]>);
impl Drop for WriteKeys {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl std::fmt::Debug for WriteKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WriteKeys({} redacted)", self.0.len())
    }
}
impl WriteKeys {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Adds `key` as the newest entry; refused when the history is full,
    /// since every key in it may be the one the server holds.
    fn push(&mut self, key: &[u8; 32]) -> Result<(), VaultError> {
        if self.0.contains(key) {
            self.0.retain(|entry| entry != key);
        } else if self.0.len() >= MAX_WRITE_KEYS {
            return Err(VaultError::Conflict(SYNC_BEFORE_ROTATING.into()));
        }
        self.0.insert(0, *key);
        Ok(())
    }
    /// After the server confirmed that it holds the key with ID `installed`:
    /// keys older than it are no longer needed, and none are when it is
    /// `current` (the session's own).
    fn confirm(&mut self, installed: &str, current: &[u8; 32]) {
        let keep = if crate::vault::write_key_id(current) == installed {
            0
        } else {
            match self
                .0
                .iter()
                .position(|key| crate::vault::write_key_id(key) == installed)
            {
                Some(position) => position + 1,
                None => return,
            }
        };
        if let Some(dropped) = self.0.get_mut(keep..) {
            dropped.iter_mut().for_each(Zeroize::zeroize);
        }
        self.0.truncate(keep);
    }
    pub(crate) fn keys(&self) -> Vec<Zeroizing<[u8; 32]>> {
        self.0.iter().map(|key| Zeroizing::new(*key)).collect()
    }
}
impl Serialize for WriteKeys {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = Zeroizing::new(self.0.concat());
        serializer.serialize_bytes(&bytes)
    }
}
impl<'de> Deserialize<'de> for WriteKeys {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Keys;
        impl serde::de::Visitor<'_> for Keys {
            type Value = WriteKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("write keys")
            }
            fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<WriteKeys, E> {
                let (keys, rest) = value.as_chunks::<32>();
                if !rest.is_empty() || keys.len() > MAX_WRITE_KEYS {
                    return Err(E::custom("invalid write keys"));
                }
                Ok(WriteKeys(keys.to_vec()))
            }
            fn visit_byte_buf<E: serde::de::Error>(self, value: Vec<u8>) -> Result<WriteKeys, E> {
                let value = Zeroizing::new(value);
                self.visit_bytes(&value)
            }
        }
        deserializer.deserialize_byte_buf(Keys)
    }
}

/// Raw MessagePack bytes for the frame tail (an integer array would double it).
mod tail_bytes {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct Bytes;
        impl de::Visitor<'_> for Bytes {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("frame bytes")
            }
            fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Vec<u8>, E> {
                Ok(value.to_vec())
            }
            fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(value)
            }
        }
        deserializer.deserialize_byte_buf(Bytes)
    }
}

/// The identity of one committed state. Equal identities imply equal content,
/// because the digest chains every committed frame back to the checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Commit {
    epoch: [u8; 16],
    generation: [u8; 16],
    sequence: u64,
    digest: [u8; 32],
    history: [u8; 32],
    synced: [u8; 32],
    received: Option<Received>,
}

impl Manifest {
    fn commit(&self) -> Commit {
        Commit {
            epoch: self.epoch,
            generation: self.generation,
            sequence: self.sequence,
            digest: self.digest,
            history: self.history,
            synced: self.synced,
            received: self.received,
        }
    }
    fn validate(&self) -> Result<(), VaultError> {
        let frames = self.sequence.checked_sub(self.base_sequence);
        let valid = self.format == FORMAT
            && self.schema == DOCUMENT_VERSION
            && self.vault_id != [0; 16]
            && self.epoch != [0; 16]
            && self.generation != [0; 16]
            && self.checkpoint_bytes <= MAX_VAULT_BYTES
            // Every frame advances the vault revision: a local transaction
            // by exactly one, applied cloud changes to the sender's revision.
            && frames.is_some_and(|frames| {
                frames <= COMPACT_RECORDS
                    && self
                        .revision
                        .checked_sub(self.base_revision)
                        .is_some_and(|advanced| advanced >= frames && (frames > 0 || advanced == 0))
            })
            && self.revision <= MAX_ITEM_ID
            && self.position <= MAX_VAULT_BYTES.saturating_mul(2)
            && self.tail.len() <= MAX_TAIL_BYTES
            && (1..=MAX_ITEM_ID + 1).contains(&self.next_item_id)
            && self.item_count < self.next_item_id
            && self.attachment_bytes <= attachments::MAX_VAULT_ATTACHMENT_BYTES as u64
            && self.portable_len() <= MAX_VAULT_BYTES;
        if valid {
            Ok(())
        } else {
            Err(invalid(
                "unsupported or invalid transaction storage manifest",
            ))
        }
    }
    /// Exact length of the portable schema-3 document for this state.
    fn portable_len(&self) -> u64 {
        portable_len(
            self.vault_id,
            self.next_item_id,
            self.revision,
            self.item_count,
            self.item_bytes,
        )
    }
}

/// Canonical fixed-width associated data for every storage object.
fn aad(manifest: &Manifest, kind: u8, sequence: u64, previous: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(101);
    aad.extend_from_slice(b"PMSTORE\0");
    aad.extend_from_slice(&FORMAT.to_be_bytes());
    aad.extend_from_slice(&DOCUMENT_VERSION.to_be_bytes());
    aad.push(kind);
    aad.extend_from_slice(&manifest.vault_id);
    aad.extend_from_slice(&manifest.epoch);
    aad.extend_from_slice(&manifest.generation);
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad.extend_from_slice(previous);
    aad
}

/// The subkey for `purpose` objects of this layout's storage epoch.
fn storage_key(
    credentials: &VaultCredentials,
    purpose: Purpose,
    manifest: &Manifest,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let mut context = [0u8; 32];
    context[..16].copy_from_slice(&manifest.vault_id);
    context[16..].copy_from_slice(&manifest.epoch);
    subkey(credentials, purpose, &context).map_err(|_| VaultError::Locked)
}

#[derive(Serialize)]
struct RecordRef<'a> {
    document: VaultDocumentRef<'a>,
    removed: &'a [ItemId],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<A> {
    document: VaultDocument<A>,
    removed: Vec<ItemId>,
}

pub(super) fn encode_record(
    vault_id: [u8; 16],
    next_item_id: u64,
    revision: u64,
    items: DocumentItems<'_>,
    removed: &[ItemId],
) -> Result<SecretBuffer, VaultError> {
    let record = RecordRef {
        document: VaultDocumentRef {
            schema_version: DOCUMENT_VERSION,
            vault_id,
            next_item_id,
            revision,
            items,
        },
        removed,
    };
    let mut bytes = SecretBuffer::default();
    encoding(|| {
        rmp_serde::encode::write_named(&mut bytes, &record)
            .map_err(|e| VaultError::Persistence(format!("could not encode storage record: {e}")))
    })?;
    Ok(bytes)
}

/// A cloud delta record: attachments reference blobs of `blobs`.
pub(super) fn decode_sync_record(
    plain: &[u8],
    vault_id: [u8; 16],
    blobs: &Arc<BlobDir>,
) -> Result<(VaultData, Vec<ItemId>), VaultError> {
    decode_stored_record(plain, vault_id, blobs)
}
/// A storage record: attachments reference blobs of `blobs`.
fn decode_stored_record(
    plain: &[u8],
    vault_id: [u8; 16],
    blobs: &Arc<BlobDir>,
) -> Result<(VaultData, Vec<ItemId>), VaultError> {
    decode::<StoredAttachment>(plain, vault_id, Some(blobs))
}
fn decode<A: AttachmentDocument + serde::de::DeserializeOwned>(
    plain: &[u8],
    vault_id: [u8; 16],
    blobs: Option<&Arc<BlobDir>>,
) -> Result<(VaultData, Vec<ItemId>), VaultError> {
    let record: Record<A> = rmp_serde::from_slice(plain)
        .map_err(|e| invalid(format!("authenticated storage record is invalid: {e}")))?;
    let data = document_data(record.document, blobs)?;
    if data.vault_id != vault_id {
        return Err(invalid("storage record belongs to another vault"));
    }
    Ok((data, record.removed))
}

/// Counts serialized bytes without storing them.
struct Count(u64);
impl Write for Count {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
/// Serialized length of one item in the portable document, without reading
/// any attachment blob.
fn item_len(id: ItemId, item: &Item) -> Result<u64, VaultError> {
    let mut count = Count(0);
    rmp_serde::encode::write_named(&mut count, &item_ref(id, item, Encoding::Sizing))
        .map_err(|e| VaultError::Persistence(format!("could not size vault item: {e}")))?;
    Ok(item
        .attachments
        .iter()
        .map(|a| portable_attachment_extra(a.content.size()))
        .fold(count.0, u64::saturating_add))
}
fn array_header(len: u64) -> u64 {
    match len {
        0..16 => 1,
        16..=0xffff => 3,
        _ => 5,
    }
}
/// The portable document is a fixed named header, then the item array.
fn portable_len(
    vault_id: [u8; 16],
    next_item_id: u64,
    revision: u64,
    count: u64,
    bytes: u64,
) -> u64 {
    #[derive(Serialize)]
    struct Header {
        schema_version: u16,
        vault_id: [u8; 16],
        next_item_id: u64,
        revision: u64,
        items: [u8; 0],
    }
    let mut header = Count(0);
    rmp_serde::encode::write_named(
        &mut header,
        &Header {
            schema_version: DOCUMENT_VERSION,
            vault_id,
            next_item_id,
            revision,
            items: [],
        },
    )
    .expect("fixed header serializes");
    (header.0 - 1)
        .saturating_add(array_header(count))
        .saturating_add(bytes)
}
/// The manifest's accounting of a set of items.
#[derive(Clone, Copy, Default)]
struct Sizes {
    count: u64,
    /// Portable encoded size.
    bytes: u64,
    attachments: u64,
}

fn sizes<'a>(mut items: impl Iterator<Item = (ItemId, &'a Item)>) -> Result<Sizes, VaultError> {
    items.try_fold(Sizes::default(), |sizes, (id, item)| {
        Ok(Sizes {
            count: sizes.count + 1,
            bytes: sizes.bytes + item_len(id, item)?,
            attachments: sizes.attachments + item.attachment_bytes() as u64,
        })
    })
}

/// The history after a commit that leaves `manifest` (see
/// [`Manifest::history`]): BLAKE3 over the previous history and the new
/// commit point, whose chain digest covers a freshly sealed frame or
/// checkpoint, so no other commit leads to the same value.
fn next_history(previous: &[u8; 32], manifest: &Manifest) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("password-manager 2026-12 storage history v1");
    hasher.update(previous);
    hasher.update(&manifest.epoch);
    hasher.update(&manifest.generation);
    hasher.update(&manifest.sequence.to_be_bytes());
    hasher.update(&manifest.digest);
    *hasher.finalize().as_bytes()
}

fn invalid(message: impl Into<String>) -> VaultError {
    VaultError::Validation(message.into())
}
fn io(context: &str) -> impl Fn(std::io::Error) -> VaultError + '_ {
    move |error| VaultError::Persistence(format!("transaction storage: {context}: {error}"))
}
/// A checkpoint's identity: its length, nonce and tag. Hashing the whole
/// (possibly large) object adds nothing: the AEAD tag, checked before use,
/// authenticates every byte under a session-only key, and the writer never
/// reuses a nonce, so no other authentic checkpoint shares this identity.
fn checkpoint_identity(sealed: &[u8]) -> [u8; 32] {
    let len = (sealed.len() as u64).to_be_bytes();
    let (nonce, tail) = (
        &sealed[..sealed.len().min(24)],
        &sealed[sealed.len().saturating_sub(16)..],
    );
    digest(&[b"PMSTORE checkpoint identity\0", &len, nonce, tail])
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
thread_local! {
    /// Fail the n-th storage write/fsync/rename boundary (counted from zero).
    static FAULT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LOCK_WAIT: std::cell::Cell<u32> = const { std::cell::Cell::new(200) };
    static TAIL_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_TAIL_BYTES) };
    static WRITTEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static REFERENCE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Directory syncs and manifest replacements, in order.
    static DURABLE: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    /// A directory whose next sync fails.
    static FAIL_SYNC: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static COMPACT_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(MIN_COMPACT_BYTES) };
    static COMPACT_FRAMES: std::cell::Cell<u64> = const { std::cell::Cell::new(COMPACT_RECORDS) };
    /// Removal and directory-sync events, while a test records them.
    static TRACE: std::cell::RefCell<Option<Vec<&'static str>>> =
        const { std::cell::RefCell::new(None) };
}
/// Take the directory syncs and manifest replacements this thread made.
#[cfg(test)]
pub(in crate::vault) fn take_durability_events() -> Vec<PathBuf> {
    DURABLE.take()
}
/// Fail the next sync of directory `path` like an I/O error.
#[cfg(test)]
pub(in crate::vault) fn fail_next_sync_of(path: &Path) {
    FAIL_SYNC.set(Some(path.to_owned()));
}
/// Bytes this thread wrote to vault files (manifests, checkpoints, frames,
/// blobs, snapshot caches), for tests that measure what an edit costs.
#[cfg(test)]
pub(in crate::vault) fn bytes_written() -> u64 {
    WRITTEN.get()
}
fn count_written(_bytes: usize) {
    #[cfg(test)]
    WRITTEN.set(WRITTEN.get() + _bytes as u64);
}
fn trace(_event: &'static str) {
    #[cfg(test)]
    TRACE.with_borrow_mut(|trace| {
        if let Some(trace) = trace {
            trace.push(_event);
        }
    });
}
/// Runs `operation` and returns the removals and directory syncs it made,
/// in order.
#[cfg(test)]
pub(in crate::vault) fn with_trace<T>(operation: impl FnOnce() -> T) -> (T, Vec<&'static str>) {
    TRACE.set(Some(Vec::new()));
    let result = operation();
    (result, TRACE.take().unwrap_or_default())
}
/// Tests that exercise the log file itself send every frame there.
#[cfg(test)]
pub(in crate::vault) fn spill_frames(limit: usize) {
    TAIL_LIMIT.set(limit);
}
/// Tests of the frame bound lift the byte floor that small vaults reach first.
#[cfg(test)]
pub(in crate::vault) fn compact_bytes_floor(floor: u64) {
    COMPACT_BYTES.set(floor);
}
/// Tests that reach the frame bound with a few commits lower it.
#[cfg(test)]
pub(in crate::vault) fn compact_frames(limit: u64) {
    COMPACT_FRAMES.set(limit);
}
/// One injectable physical boundary: a fault behaves like a full disk or I/O error.
fn step() -> Result<(), VaultError> {
    #[cfg(test)]
    {
        let at = STEPS.get();
        STEPS.set(at + 1);
        if FAULT.get() == Some(at) {
            return Err(VaultError::Persistence(
                "transaction storage: injected I/O failure (no space left on device)".into(),
            ));
        }
    }
    Ok(())
}
/// Full scans of a committed state's blob references, for tests that check a
/// commit otherwise looks only at the items it changed.
#[cfg(test)]
pub(in crate::vault) fn take_reference_scans() -> usize {
    REFERENCE_SCANS.take()
}
/// Run `operation` with a storage fault at boundary `at`, returning its result
/// and how many boundaries it reached.
#[cfg(test)]
pub(in crate::vault) fn with_storage_fault<T>(
    at: Option<usize>,
    operation: impl FnOnce() -> T,
) -> (T, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FAULT.set(None);
        }
    }
    let _reset = Reset;
    FAULT.set(at);
    STEPS.set(0);
    let result = operation();
    (result, STEPS.get())
}
/// Run `operation` trying the writer lock `attempts` more times (10 ms apart).
#[cfg(test)]
pub(in crate::vault) fn with_lock_attempts<T>(attempts: u32, operation: impl FnOnce() -> T) -> T {
    let previous = LOCK_WAIT.replace(attempts);
    let result = operation();
    LOCK_WAIT.set(previous);
    result
}

/// Paths of one layout. `<name>.snapshot` sits beside the manifest so cloud
/// bindings (`<name>.sync.json`) keep their location after migration.
struct Paths {
    manifest: PathBuf,
    root: PathBuf,
    snapshot: PathBuf,
}
impl Paths {
    fn new(directory: &Path, filename: &str) -> Self {
        let stem = Path::new(filename)
            .file_stem()
            .map_or_else(|| filename.to_owned(), |s| s.to_string_lossy().into_owned());
        Self {
            manifest: directory.join(filename),
            root: directory.join(format!("{filename}.storage")),
            snapshot: directory.join(format!("{stem}.snapshot")),
        }
    }
    fn checkpoint(&self, manifest: &Manifest) -> PathBuf {
        self.root
            .join(format!("{}.checkpoint", hex::encode(manifest.generation)))
    }
    fn log(&self, manifest: &Manifest) -> PathBuf {
        self.root
            .join(format!("{}.log", hex::encode(manifest.generation)))
    }
    fn snapshot_cache(&self) -> PathBuf {
        self.root.join("snapshot-cache")
    }
    fn strength(&self) -> PathBuf {
        self.root.join("strength")
    }
    fn check_root(&self) -> Result<(), VaultError> {
        let metadata = fs::symlink_metadata(&self.root).map_err(io("open storage directory"))?;
        if metadata.file_type().is_dir() {
            Ok(())
        } else {
            Err(invalid("transaction storage must be a real directory"))
        }
    }
}

/// The layout's writer lock. The lock file is never replaced or removed while
/// the layout exists, so every process contends on the same file.
fn lock(paths: &Paths) -> Result<fs::File, VaultError> {
    lock_layout(paths, true)
}
/// [`lock`], creating the lock file only with `create`.
fn lock_layout(paths: &Paths, create: bool) -> Result<fs::File, VaultError> {
    let path = paths.root.join("lock");
    if fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
        return Err(invalid("transaction storage lock must be a regular file"));
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path).map_err(io("open storage lock"))?;
    #[cfg(test)]
    let attempts = LOCK_WAIT.get();
    #[cfg(not(test))]
    let attempts = 200;
    for attempt in 0..=attempts {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) if attempt < attempts => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(fs::TryLockError::WouldBlock) => break,
            Err(fs::TryLockError::Error(error)) => return Err(io("lock storage")(error)),
        }
    }
    Err(VaultError::Conflict(
        "another process is saving this vault; try again".into(),
    ))
}

/// Install `bytes` privately and atomically: temporary file, fsync, rename.
fn install(path: &Path, bytes: &[u8], replace: bool) -> Result<(), VaultError> {
    let parent = path.parent().expect("storage paths have a parent");
    step()?;
    let mut file = NamedTempFile::new_in(parent).map_err(io("create temporary file"))?;
    set_private_perms(file.path()).map_err(io("protect temporary file"))?;
    step()?;
    file.write_all(bytes).map_err(io("write"))?;
    count_written(bytes.len());
    step()?;
    file.as_file().sync_all().map_err(io("sync"))?;
    step()?;
    if replace {
        file.persist(path).map_err(|e| io("install")(e.error))?;
    } else {
        file.persist_noclobber(path)
            .map_err(|e| io("install")(e.error))?;
    }
    Ok(())
}
fn sync_directory(path: &Path) -> Result<(), VaultError> {
    step()?;
    #[cfg(test)]
    if FAIL_SYNC.with_borrow(|fail| fail.as_deref() == Some(path)) {
        FAIL_SYNC.set(None);
        return Err(VaultError::Persistence(
            "transaction storage: injected directory sync failure".into(),
        ));
    }
    trace("sync directory");
    // `sync_parent` syncs the directory containing its argument.
    sync_parent(&path.join("entry")).map_err(io("sync directory"))?;
    #[cfg(test)]
    DURABLE.with_borrow_mut(|events| events.push(path.to_owned()));
    Ok(())
}

/// After a durable commit of `change` (applied to `live`), remove blobs the
/// committed state no longer references.
///
/// Whether anything can have become garbage is decided from the items the
/// change touched: a transaction can release only references its replaced
/// or removed items held and its staged items do not. Only then, or when a
/// compaction finds `blobs/` possibly holding leftovers (`blobs_unswept`),
/// or for a full replacement or compaction, is the whole committed state
/// scanned; the sweep keeps every blob that state references (live and
/// trashed items alike), so a blob shared with an untouched item stays.
fn collect_blobs(
    state: &mut State,
    blobs: &BlobDir,
    live: &VaultData,
    change: Change<'_>,
    new_generation: bool,
) {
    let (released, full) = match change {
        Change::Overlay(staged, selected) | Change::Apply(staged, selected, _) => {
            let before = blobs::references(
                selected
                    .iter()
                    .chain(staged.items.keys())
                    .filter_map(|id| live.items.get(id)),
            );
            let after = blobs::references(staged.items.values());
            let released: Vec<_> = before.difference(&after).copied().collect();
            (released, new_generation && state.blobs_unswept)
        }
        Change::Replace(..) | Change::Adopt(..) | Change::Compact => (Vec::new(), true),
    };
    if released.is_empty() && !full {
        return;
    }
    if !blobs.exists() {
        state.blobs_unswept = false;
        return;
    }
    #[cfg(test)]
    REFERENCE_SCANS.set(REFERENCE_SCANS.get() + 1);
    let reachable = match change {
        Change::Overlay(staged, selected) | Change::Apply(staged, selected, _) => {
            blobs::references(
                live.items
                    .iter()
                    .filter(|(id, _)| !selected.contains(id) && !staged.items.contains_key(id))
                    .map(|(_, item)| item)
                    .chain(staged.items.values()),
            )
        }
        Change::Replace(data, _) | Change::Adopt(data, ..) => {
            blobs::references(data.items.values())
        }
        Change::Compact => blobs::references(live.items.values()),
    };
    // A released reference another item still holds frees nothing.
    if full || released.iter().any(|id| !reachable.contains(id)) {
        state.blobs_unswept = !blobs.sweep(&reachable);
    }
}

/// The commit point: replace the manifest atomically, then sync its directory.
/// Once replaced, every error reports a committed state.
/// With `create`, the manifest must not exist yet (a new vault). `beside`
/// are other files to flush at the same time as the manifest, which the
/// caller installs after this commit.
fn commit_manifest(
    paths: &Paths,
    manifest: &Manifest,
    credentials: &VaultCredentials,
    create: bool,
    beside: &[&fs::File],
) -> Result<(), VaultError> {
    let mut plain = SecretBuffer::default();
    rmp_serde::encode::write_named(&mut plain, manifest)
        .map_err(|e| VaultError::Persistence(format!("could not encode manifest: {e}")))?;
    let bytes = encrypt_storage_manifest(credentials, &plain)?;
    let parent = paths.manifest.parent().expect("vault paths have a parent");
    step()?;
    let mut file = NamedTempFile::new_in(parent).map_err(io("create manifest"))?;
    set_private_perms(file.path()).map_err(io("protect manifest"))?;
    step()?;
    file.write_all(&bytes).map_err(io("write manifest"))?;
    count_written(bytes.len());
    step()?;
    let flushing: Vec<_> = std::iter::once(file.as_file())
        .chain(beside.iter().copied())
        .collect();
    flush_together(&flushing).map_err(io("sync manifest"))?;
    #[cfg(test)]
    reached(&paths.snapshot, Step::Flushed(flushing.len()));
    step()?;
    before_vault_replace()?;
    if create {
        file.persist_noclobber(&paths.manifest)
            .map_err(|e| io("create vault")(e.error))?;
    } else {
        file.persist(&paths.manifest)
            .map_err(|e| io("commit manifest")(e.error))?;
    }
    #[cfg(test)]
    {
        DURABLE.with_borrow_mut(|events| events.push(paths.manifest.clone()));
        reached(&paths.snapshot, Step::Changed("enc"));
    }
    step()
        .and_then(|()| sync_vault_parent(&paths.manifest).map_err(io("sync vault directory")))
        .map_err(|error| {
            VaultError::Durability(format!(
                "vault change committed, but durability could not be confirmed: {error}; the new \
                 state is active; do not blindly retry this operation"
            ))
        })?;
    #[cfg(test)]
    reached(&paths.snapshot, Step::DirectorySynced);
    Ok(())
}

fn read_manifest(
    paths: &Paths,
    credentials: &mut VaultCredentials,
) -> Result<Manifest, VaultError> {
    let bytes = crate::file::read_bounded_file(&paths.manifest, MAX_MANIFEST_BYTES)
        .map_err(io("read manifest"))?;
    parse_manifest(&bytes, credentials)
}
fn parse_manifest(
    bytes: &[u8],
    credentials: &mut VaultCredentials,
) -> Result<Manifest, VaultError> {
    if bytes.len() as u64 > MAX_MANIFEST_BYTES || !is_storage_manifest(bytes) {
        return Err(VaultError::Conflict(CHANGED.into()));
    }
    let plain = decrypt_storage_manifest(credentials, bytes)?;
    let manifest: Manifest = rmp_serde::from_slice(&plain)
        .map_err(|e| invalid(format!("authenticated storage manifest is invalid: {e}")))?;
    manifest.validate()?;
    Ok(manifest)
}

/// Rebuild the committed state: the checkpoint, then every committed frame.
fn load(
    paths: &Paths,
    manifest: &Manifest,
    credentials: &VaultCredentials,
    blobs: &Arc<BlobDir>,
) -> Result<VaultData, VaultError> {
    let mut checkpoint =
        crate::file::read_bounded_file(&paths.checkpoint(manifest), MAX_VAULT_BYTES)
            .map_err(io("read checkpoint"))?;
    if checkpoint.len() as u64 != manifest.checkpoint_bytes
        || checkpoint_identity(&checkpoint) != manifest.checkpoint_digest
    {
        return Err(invalid(
            "transaction storage checkpoint is missing or modified",
        ));
    }
    let key = storage_key(credentials, Purpose::StorageCheckpoint, manifest)?;
    let aad_bytes = aad(manifest, KIND_CHECKPOINT, manifest.base_sequence, &[0; 32]);
    // Decrypted in place: `checkpoint` is wiped when dropped.
    let plain = open_storage_in_place(&key, &aad_bytes, &mut checkpoint)
        .ok_or_else(|| invalid("transaction storage checkpoint failed authentication"))?;
    let (mut data, removed) = decode_stored_record(plain, manifest.vault_id, blobs)?;
    drop(checkpoint);
    if !removed.is_empty() || data.revision != manifest.base_revision {
        return Err(invalid(
            "transaction storage checkpoint does not match its manifest",
        ));
    }
    let (sequence, previous) = for_each_frame(paths, manifest, credentials, |_, plain| {
        let (mut delta, removed) = decode_stored_record(plain, manifest.vault_id, blobs)?;
        // An applied cloud delta commits at the sender's revision, so a
        // frame may raise the revision by more than one.
        if delta.revision <= data.revision
            || delta.revision > MAX_ITEM_ID
            || delta.next_item_id < data.next_item_id
        {
            return Err(invalid(
                "transaction frame does not follow the previous revision",
            ));
        }
        let mut seen = HashSet::new();
        for id in &removed {
            if !seen.insert(*id) || delta.items.contains_key(id) || data.items.remove(id).is_none()
            {
                return Err(invalid("transaction frame has an invalid deletion"));
            }
        }
        if delta.items.iter().any(|(id, item)| {
            data.items
                .get(id)
                .is_some_and(|old| item.revision < old.revision)
        }) {
            return Err(invalid("transaction frame regresses an item revision"));
        }
        data.items.append(&mut delta.items);
        data.revision = delta.revision;
        data.next_item_id = delta.next_item_id;
        Ok(())
    })?;
    let highest = data.items.keys().next_back().map_or(0, |id| id.0);
    if sequence != manifest.sequence
        || previous != manifest.digest
        || data.revision != manifest.revision
        || data.next_item_id != manifest.next_item_id
        || highest >= data.next_item_id
        || data.items.len() as u64 != manifest.item_count
        || data
            .items
            .values()
            .map(|item| item.attachment_bytes() as u64)
            .sum::<u64>()
            != manifest.attachment_bytes
    {
        return Err(invalid("transaction log does not match its commit point"));
    }
    Ok(data)
}

/// Authenticates every committed frame of `manifest` in order (the log's
/// committed prefix, then the manifest's tail) and hands each one's sequence
/// and plaintext to `visit`. Returns the last sequence and chain digest.
fn for_each_frame(
    paths: &Paths,
    manifest: &Manifest,
    credentials: &VaultCredentials,
    mut visit: impl FnMut(u64, &[u8]) -> Result<(), VaultError>,
) -> Result<(u64, [u8; 32]), VaultError> {
    // Only the committed prefix is read; later bytes are uncommitted. An
    // empty committed log (every frame is in the manifest) is not opened.
    let mut committed = Vec::new();
    if manifest.position > 0 {
        let mut file = fs::File::open(paths.log(manifest)).map_err(io("open log"))?;
        let metadata = file.metadata().map_err(io("inspect log"))?;
        if !metadata.is_file() {
            return Err(invalid("transaction log must be a regular file"));
        }
        if metadata.len() < manifest.position {
            return Err(invalid("committed transaction log is truncated"));
        }
        committed
            .try_reserve_exact(manifest.position as usize)
            .map_err(|_| invalid("transaction log is too large"))?;
        (&mut file)
            .take(manifest.position)
            .read_to_end(&mut committed)
            .map_err(io("read log"))?;
        if committed.len() as u64 != manifest.position {
            return Err(invalid("committed transaction log is truncated"));
        }
    }
    let key = storage_key(credentials, Purpose::StorageTransaction, manifest)?;
    let mut previous = manifest.checkpoint_digest;
    let mut sequence = manifest.base_sequence;
    for mut rest in [&committed[..], &manifest.tail[..]] {
        while !rest.is_empty() {
            let (length, tail) = rest
                .split_first_chunk::<8>()
                .ok_or_else(|| invalid("committed transaction frame is torn"))?;
            let len = u64::from_be_bytes(*length);
            if len < SEAL_OVERHEAD || len > tail.len() as u64 {
                return Err(invalid("committed transaction frame has an invalid length"));
            }
            let (frame, tail) = tail.split_at(len as usize);
            sequence += 1;
            let plain = open_storage(
                &key,
                &aad(manifest, KIND_TRANSACTION, sequence, &previous),
                frame,
            )
            .ok_or_else(|| {
                invalid(
                    "transaction frame failed authentication (modified, reordered, or replayed)",
                )
            })?;
            visit(sequence, &plain)?;
            drop(plain);
            previous = digest(&[&length[..], frame]);
            rest = tail;
        }
    }
    Ok((sequence, previous))
}

/// Cached session state: the credentials this unlocked vault already holds
/// and the commit it last observed. Wiped with the vault; never persisted.
struct State {
    credentials: VaultCredentials,
    commit: Commit,
    /// The blob directory under the session's data key, which every stored
    /// attachment of the live state holds.
    blobs: Arc<BlobDir>,
    /// The handle for a new data key whose commit is being prepared
    /// (rotation, or a cloud copy rotated elsewhere); adopted on commit.
    next_blobs: Option<Arc<BlobDir>>,
    /// The ID of the write key the sync server confirmed it holds: the next
    /// commit drops the earlier write keys it makes unnecessary.
    confirmed_write_key: Option<String>,
    /// `blobs/` may hold files no committed state references: leftovers of
    /// another process, a failed commit or an import. Set on open and by
    /// those, cleared by a complete sweep; a compaction then sweeps even
    /// when it released no reference itself.
    blobs_unswept: bool,
    /// The storage histories of the last [`LINEAGE`] commits this session
    /// observed, oldest first, ending with `commit`'s. The session commits on
    /// top of exactly the commit it last observed, so these are ancestors of
    /// the current state ([`LogStore::mark_synced`]).
    lineage: std::collections::VecDeque<[u8; 32]>,
}

/// How many of its own commits a session remembers as ancestors.
const LINEAGE: usize = 256;

impl State {
    fn new(credentials: VaultCredentials, commit: Commit, blobs: Arc<BlobDir>) -> Self {
        Self {
            credentials,
            commit,
            blobs,
            next_blobs: None,
            confirmed_write_key: None,
            blobs_unswept: true,
            lineage: std::collections::VecDeque::from([commit.history]),
        }
    }
    /// Adopts `commit` as the session's latest.
    fn observe(&mut self, commit: Commit) {
        self.commit = commit;
        if self.lineage.back() != Some(&commit.history) {
            if self.lineage.len() == LINEAGE {
                self.lineage.pop_front();
            }
            self.lineage.push_back(commit.history);
        }
    }
}

/// A vault saved in transaction storage. Owned by its `Vault`, so cached
/// credentials share the unlocked session's lifetime (lock, rekey, panic).
pub struct LogStore {
    directory: PathBuf,
    filename: String,
    state: Mutex<State>,
    /// Whether this session is still unlocked, shared with its pending
    /// strength-score writes ([`ScoreGuard`]). Cleared by a lock or when the
    /// session ends; a score write holds it, so none lands after either.
    unlocked: Arc<Mutex<bool>>,
}
impl Clone for LogStore {
    fn clone(&self) -> Self {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self {
            directory: self.directory.clone(),
            filename: self.filename.clone(),
            state: Mutex::new(State {
                credentials: state.credentials.clone(),
                commit: state.commit,
                blobs: state.blobs.clone(),
                next_blobs: state.next_blobs.clone(),
                confirmed_write_key: state.confirmed_write_key.clone(),
                blobs_unswept: state.blobs_unswept,
                lineage: state.lineage.clone(),
            }),
            unlocked: Arc::new(Mutex::new(state.credentials.cached())),
        }
    }
}
impl Drop for LogStore {
    fn drop(&mut self) {
        *self.unlocked.lock().unwrap_or_else(PoisonError::into_inner) = false;
    }
}
impl PartialEq for LogStore {
    fn eq(&self, other: &Self) -> bool {
        self.directory == other.directory && self.filename == other.filename
    }
}
impl std::fmt::Debug for LogStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogStore")
            .field("filename", &self.filename)
            .finish_non_exhaustive()
    }
}

/// What a commit writes.
#[derive(Clone, Copy)]
pub(super) enum Change<'a> {
    /// A transaction: staged complete items replace `selected` ones.
    Overlay(&'a VaultData, &'a HashSet<ItemId>),
    /// Cloud changes applied as one transaction, like [`Change::Overlay`]
    /// but advancing the revision to the sender's, which may be more than
    /// one ahead (a delta carries every change since the last sync).
    Apply(&'a VaultData, &'a HashSet<ItemId>, Option<Received>),
    /// A complete replacement (cloud apply, full save). With bytes, they are
    /// the portable snapshot of exactly this state and become the sync cache.
    Replace(&'a VaultData, Option<&'a [u8]>),
    /// [`Change::Replace`] with the cloud's own state and its snapshot.
    Adopt(&'a VaultData, &'a [u8], Option<Received>),
    /// Rewrite the current state as a fresh checkpoint.
    Compact,
}

impl LogStore {
    fn new(
        directory: &Path,
        filename: &str,
        credentials: VaultCredentials,
        commit: Commit,
        blobs: Arc<BlobDir>,
    ) -> Self {
        Self {
            directory: directory.to_owned(),
            filename: filename.to_owned(),
            state: Mutex::new(State::new(credentials, commit, blobs)),
            unlocked: Arc::new(Mutex::new(true)),
        }
    }
    fn paths(&self) -> Paths {
        Paths::new(&self.directory, &self.filename)
    }
    fn state(&self) -> Result<std::sync::MutexGuard<'_, State>, VaultError> {
        self.state.lock().map_err(|_| VaultError::Locked)
    }
    pub(crate) fn path(&self) -> PathBuf {
        self.directory.join(&self.filename)
    }
    #[cfg(test)]
    pub(super) fn holds_next_blobs(&self) -> bool {
        self.state.lock().unwrap().next_blobs.is_some()
    }
    /// Wipe a new data key's handle whose attempt ended before its commit.
    pub(super) fn discard_next_blobs(&self) {
        if let Ok(mut state) = self.state()
            && let Some(abandoned) = state.next_blobs.take()
        {
            abandoned.wipe();
        }
    }
    #[cfg(test)]
    pub(super) fn staged_bytes(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.blobs.pending_bytes()
            + state
                .next_blobs
                .as_ref()
                .map_or(0, |next| next.pending_bytes())
    }
    pub(super) fn wipe(&self) {
        // Waits for a score write in progress, so none follows the lock.
        *self.unlocked.lock().unwrap_or_else(PoisonError::into_inner) = false;
        if let Ok(mut state) = self.state.lock() {
            state.credentials = VaultCredentials::Locked;
            state.blobs.wipe();
            if let Some(next) = state.next_blobs.take() {
                next.wipe();
            }
        }
    }
    /// The blob directory for content committed under `credentials`: the
    /// session's, or (for a new data key) one the next commit adopts.
    pub(super) fn blob_dir(
        &self,
        credentials: &VaultCredentials,
    ) -> Result<Arc<BlobDir>, VaultError> {
        let mut state = self.state()?;
        if same_data_key(credentials, &state.credentials) {
            return Ok(state.blobs.clone());
        }
        let dir = BlobDir::new(&self.paths().root, state.blobs.vault_id(), credentials)?;
        if let Some(next) = &state.next_blobs
            && next.same_store(&dir)
        {
            return Ok(next.clone());
        }
        // A handle for another key is from an abandoned attempt.
        if let Some(abandoned) = state.next_blobs.replace(dir.clone()) {
            abandoned.wipe();
        }
        Ok(dir)
    }
    /// Store a sealed blob received from another device of this vault (the
    /// seam for transferring only missing blobs): verified, then kept only
    /// if the next commit references it.
    #[allow(dead_code)]
    pub(super) fn import_blob(
        &self,
        reference: &blobs::BlobRef,
        sealed: &[u8],
    ) -> Result<(), VaultError> {
        run_blocking_io(|| {
            let paths = self.paths();
            paths.check_root()?;
            let _lock = lock(&paths)?;
            let blobs = {
                let mut state = self.state()?;
                // Kept only if a later commit references it.
                state.blobs_unswept = true;
                state.blobs.clone()
            };
            blobs.import_sealed(reference, sealed)
        })
    }

    /// The sync write keys of earlier data keys this vault keeps, newest
    /// first (see [`WriteKeys`]).
    pub(super) fn write_keys(&self) -> Result<Vec<Zeroizing<[u8; 32]>>, VaultError> {
        run_blocking_io(|| {
            let paths = self.paths();
            let state = self.state()?;
            let mut key = state.credentials.clone();
            let manifest = read_manifest(&paths, &mut key)?;
            if manifest.commit() != state.commit {
                return Err(VaultError::Conflict(CHANGED.into()));
            }
            Ok(manifest.write_keys.keys())
        })
    }

    /// Records that the sync server holds the write key with ID `id`, so
    /// the next commit keeps no older write key.
    pub(super) fn confirm_write_key(&self, id: &str) {
        if let Ok(mut state) = self.state() {
            state.confirmed_write_key = Some(id.to_owned());
        }
    }

    /// Authenticate the manifest under the lock and require that it is still
    /// the commit this session last observed.
    fn current(
        &self,
        paths: &Paths,
        state: &State,
        live: &VaultData,
    ) -> Result<Manifest, VaultError> {
        let mut key = state.credentials.clone();
        let manifest = match read_manifest(paths, &mut key) {
            Err(VaultError::WrongKey) => return Err(VaultError::Conflict(CHANGED.into())),
            other => other?,
        };
        if manifest.commit() != state.commit
            || manifest.revision != live.revision
            || manifest.vault_id != live.vault_id
        {
            return Err(VaultError::Conflict(CHANGED.into()));
        }
        Ok(manifest)
    }

    /// Durably commit `change` under session `credentials`. New credentials
    /// (a credential change, an adopted cloud key block, or a rotated data
    /// key) are adopted only once the manifest replacement is visible. A new
    /// key block alone changes only the manifest; a new data key starts a new
    /// epoch and rewrites everything.
    pub(super) fn commit(
        &self,
        live: &VaultData,
        change: Change<'_>,
        credentials: &mut VaultCredentials,
        max_bytes: u64,
    ) -> Result<(), VaultError> {
        run_blocking_io(|| {
            let result = self.commit_locked(live, change, credentials, max_bytes);
            // Pending content belongs to this attempt only: published or
            // dropped. A new key's handle that this attempt did not adopt is
            // abandoned: a later attempt selects its own (`blob_dir`).
            if let Ok(mut state) = self.state() {
                state.blobs.clear_pending();
                // A failed attempt may have published blobs it never committed.
                state.blobs_unswept |= result.is_err();
            }
            self.discard_next_blobs();
            result
        })
    }
    fn commit_locked(
        &self,
        live: &VaultData,
        change: Change<'_>,
        credentials: &mut VaultCredentials,
        max_bytes: u64,
    ) -> Result<(), VaultError> {
        let paths = self.paths();
        paths.check_root()?;
        let _lock = lock(&paths)?;
        let mut state = self.state()?;
        let old = self.current(&paths, &state, live)?;
        let candidate = credentials.clone();
        if !candidate.cached() {
            return Err(VaultError::Locked);
        }
        let same_key = same_data_key(&candidate, &state.credentials);
        // A new data key gets the blob handle derived from exactly these
        // credentials (on every rotation, with or without attachments): the
        // one this change adopted its content into, or a fresh one. The
        // session keeps it once the commit lands, so a handle under any
        // other key would store later attachments unreadably.
        let blobs = if same_key {
            state.blobs.clone()
        } else {
            let fresh = BlobDir::new(&paths.root, old.vault_id, &candidate)?;
            match &state.next_blobs {
                Some(next) if next.same_store(&fresh) => next.clone(),
                _ => fresh,
            }
        };

        let mut next = old.clone();
        // The previous data key's write key joins the history in this same
        // manifest, so a committed rotation always keeps it; one that cannot
        // be derived fails the commit.
        let previous_write_key = crate::vault::write_key(&state.credentials, &old.vault_id)
            .map_err(|_| VaultError::Locked)?;
        if let Some(installed) = &state.confirmed_write_key {
            next.write_keys.confirm(installed, &previous_write_key);
        }
        if !same_key {
            next.write_keys.push(&previous_write_key)?;
        }
        drop(previous_write_key);
        let mut removed = Vec::new();
        let full = match change {
            Change::Overlay(staged, selected) | Change::Apply(staged, selected, _) => {
                let advances = match change {
                    Change::Overlay(..) => Some(staged.revision) == next_revision(old.revision),
                    _ => staged.revision > old.revision && staged.revision <= MAX_ITEM_ID,
                };
                if !advances {
                    return Err(invalid(
                        "a transaction must advance the vault revision once",
                    ));
                }
                // What replay checks after the last frame ([`load`]), so a
                // commit never makes the vault unopenable. Only the changed
                // items are visited: live IDs are below the old next item ID.
                let highest = staged.items.keys().next_back().map_or(0, |id| id.0);
                if staged.next_item_id < old.next_item_id || highest >= staged.next_item_id {
                    return Err(invalid("a transaction must keep the vault consistent"));
                }
                // Effective set: live minus selected, plus staged (staged wins).
                let replaced: Vec<_> = selected
                    .iter()
                    .chain(staged.items.keys())
                    .filter(|id| live.items.contains_key(id))
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let before = sizes(replaced.iter().map(|id| (*id, &live.items[id])))?;
                let after = sizes(staged.items.iter().map(|(id, i)| (*id, i)))?;
                let adjust = |total: u64, old: u64, new: u64| {
                    total
                        .checked_sub(old)
                        .and_then(|rest| rest.checked_add(new))
                        .ok_or_else(|| invalid("transaction storage size accounting is invalid"))
                };
                next.item_count = adjust(old.item_count, before.count, after.count)?;
                next.item_bytes = adjust(old.item_bytes, before.bytes, after.bytes)?;
                next.attachment_bytes =
                    adjust(old.attachment_bytes, before.attachments, after.attachments)?;
                if next.attachment_bytes > attachments::MAX_VAULT_ATTACHMENT_BYTES as u64 {
                    return Err(invalid("a transaction must keep the vault consistent"));
                }
                removed = replaced
                    .into_iter()
                    .filter(|id| !staged.items.contains_key(id))
                    .collect();
                next.revision = staged.revision;
                next.next_item_id = staged.next_item_id;
                false
            }
            Change::Replace(data, _) | Change::Adopt(data, ..) => {
                if data.vault_id != old.vault_id || data.revision < old.revision {
                    return Err(invalid(
                        "a replacement cannot move the vault revision backward",
                    ));
                }
                let all = sizes(data.items.iter().map(|(id, i)| (*id, i)))?;
                if all.attachments > attachments::MAX_VAULT_ATTACHMENT_BYTES as u64 {
                    return Err(invalid("a replacement must keep the vault consistent"));
                }
                (next.item_count, next.item_bytes, next.attachment_bytes) =
                    (all.count, all.bytes, all.attachments);
                next.revision = data.revision;
                next.next_item_id = data.next_item_id;
                true
            }
            Change::Compact => true,
        };
        validate_encrypted_size(next.portable_len() as usize, 0, max_bytes, "vault")?;
        #[cfg(test)]
        let floor = COMPACT_BYTES.get();
        #[cfg(not(test))]
        let floor = MIN_COMPACT_BYTES;
        #[cfg(test)]
        let frames = COMPACT_FRAMES.get();
        #[cfg(not(test))]
        let frames = COMPACT_RECORDS;
        let compact = full
            || !same_key
            || old.sequence - old.base_sequence >= frames
            || old.position + old.tail.len() as u64 >= floor.max(old.checkpoint_bytes / 4);
        let snapshot = match change {
            Change::Replace(_, snapshot) => snapshot,
            Change::Adopt(_, snapshot, _) => Some(snapshot),
            _ => None,
        };
        // The cached snapshot never outlives the commit it was made for (its
        // record stops authenticating anyway once the manifest changes).
        invalidate_snapshot(&paths)?;
        // Blobs first referenced by this change become durable before any
        // record names them.
        let changed: Box<dyn Iterator<Item = &Item>> = match change {
            Change::Overlay(staged, _) | Change::Apply(staged, ..) => {
                Box::new(staged.items.values())
            }
            Change::Replace(data, _) | Change::Adopt(data, ..) => Box::new(data.items.values()),
            Change::Compact => Box::new(live.items.values()),
        };
        blobs.publish(
            changed
                .flat_map(|item| &item.attachments)
                .filter_map(|attachment| attachment.content.stored()),
        )?;
        let encoding = Encoding::Stored(&blobs);
        if compact {
            next.generation = rand::random();
            if !same_key {
                next.epoch = rand::random();
            }
            next.base_sequence = old.sequence;
            next.base_revision = next.revision;
            next.position = 0;
            next.tail.clear();
            let items = match change {
                Change::Overlay(staged, selected) | Change::Apply(staged, selected, _) => {
                    DocumentItems {
                        live,
                        overlay: Some((staged, selected)),
                        encoding,
                    }
                }
                Change::Replace(data, _) | Change::Adopt(data, ..) => DocumentItems {
                    live: data,
                    overlay: None,
                    encoding,
                },
                Change::Compact => DocumentItems {
                    live,
                    overlay: None,
                    encoding,
                },
            };
            write_checkpoint(&paths, &mut next, items, &candidate)?;
        } else {
            let (Change::Overlay(staged, _) | Change::Apply(staged, ..)) = change else {
                unreachable!("only transactions append");
            };
            let plain = encode_record(
                staged.vault_id,
                staged.next_item_id,
                staged.revision,
                DocumentItems {
                    live: staged,
                    overlay: None,
                    encoding,
                },
                &removed,
            )?;
            next.sequence = old.sequence + 1;
            let key = storage_key(&candidate, Purpose::StorageTransaction, &old)?;
            let mut frame = vec![0; 8];
            frame.extend(seal_storage(
                &key,
                &aad(&old, KIND_TRANSACTION, next.sequence, &old.digest),
                &plain,
            )?);
            drop(plain);
            let sealed_len = frame.len() as u64 - 8;
            frame[..8].copy_from_slice(&sealed_len.to_be_bytes());
            next.digest = digest(&[&frame[..]]);
            #[cfg(test)]
            let limit = TAIL_LIMIT.get();
            #[cfg(not(test))]
            let limit = MAX_TAIL_BYTES;
            next.tail.extend_from_slice(&frame);
            if next.tail.len() > limit {
                // Spill the whole tail with one append; the manifest then
                // names the log length and carries no frames.
                append(&paths.log(&old), old.position, &next.tail)?;
                next.position = old.position + next.tail.len() as u64;
                next.tail.clear();
            }
        }
        // Compaction rewrites the same state, so it keeps the history.
        if !matches!(change, Change::Compact) {
            next.history = next_history(&old.history, &next);
        }
        match change {
            // Applied cloud changes are the state the sync base is sealed for
            // next, so they mark it at no extra write.
            Change::Apply(_, _, received) | Change::Adopt(_, _, received) => {
                next.synced = next.history;
                next.received = received;
            }
            // A merge with the cloud copy; a full save (such as a data-key
            // rotation) goes on from the same state.
            Change::Replace(_, Some(_)) => next.received = None,
            Change::Replace(_, None) | Change::Overlay(..) | Change::Compact => {}
        }
        if let Some(bytes) = snapshot {
            install_snapshot_cache(&paths, &next, &candidate, bytes)?;
        }
        let result = commit_manifest(&paths, &next, &candidate, false, &[]);
        if result.as_ref().map_or_else(VaultError::committed, |_| true) {
            state.credentials = candidate.clone();
            state.observe(next.commit());
            if !same_key {
                state.blobs = blobs.clone();
                state.next_blobs = None;
            }
            *credentials = candidate;
        }
        // After a rotation this also removes every object under the old data key.
        if result.is_ok() && next.generation != old.generation {
            collect(&paths, &next);
        }
        // Only a durable commit releases blobs: until the directory sync
        // succeeds, the previous manifest may still be the one on disk.
        if result.is_ok() {
            collect_blobs(
                &mut state,
                &blobs,
                live,
                change,
                next.generation != old.generation,
            );
        }
        result
    }

    /// The storage history of the commit this session last observed (and
    /// authenticated): see [`Manifest::history`].
    pub(super) fn history(&self) -> Option<[u8; 32]> {
        Some(self.state().ok()?.commit.history)
    }

    /// The history of the newest synchronized state, as the commit this
    /// session last observed records it ([`Manifest::synced`]).
    pub(super) fn synced(&self) -> Option<[u8; 32]> {
        Some(self.state().ok()?.commit.synced)
    }

    /// Which cloud version that synchronized state is, when applying it
    /// recorded so ([`Received`]).
    pub(super) fn received(&self) -> Option<Received> {
        self.state().ok()?.commit.received
    }

    /// Records that the state with this `history` is synchronized: one
    /// manifest write without a frame, which leaves the state and its
    /// history as they are. Only if the vault is that state or one of this
    /// session's own later commits (an edit made during the upload), so the
    /// current state descends from it; a marker that names `history` already
    /// proves the same, whichever session made the later commits. Returns
    /// whether the manifest records it.
    ///
    /// `beside` are the files that will name `history` as synchronized: the
    /// manifest write flushes them with its own file. The marker is durable
    /// when this returns `true`, so the caller may then install them. When
    /// the manifest records `history` already, nothing is written, and they
    /// are flushed here all the same.
    pub(super) fn mark_synced(
        &self,
        data: &VaultData,
        history: [u8; 32],
        beside: &[&fs::File],
    ) -> Result<bool, VaultError> {
        run_blocking_io(|| {
            let paths = self.paths();
            paths.check_root()?;
            let _lock = lock(&paths)?;
            let mut state = self.state()?;
            if !state.credentials.cached() {
                return Err(VaultError::Locked);
            }
            let manifest = self.current(&paths, &state, data)?;
            if manifest.synced == history {
                flush_together(beside).map_err(io("sync checkpoint"))?;
                #[cfg(test)]
                if !beside.is_empty() {
                    reached(&paths.snapshot, Step::Flushed(beside.len()));
                }
                return Ok(true);
            }
            if !state.lineage.contains(&history) {
                return Ok(false);
            }
            let mut next = manifest;
            next.synced = history;
            next.received = None;
            let result = commit_manifest(&paths, &next, &state.credentials, false, beside);
            if result.as_ref().map_or_else(VaultError::committed, |_| true) {
                state.observe(next.commit());
            }
            result.map(|()| true)
        })
    }

    /// The digest of the session's key block.
    pub(super) fn key_digest(&self) -> Option<[u8; 32]> {
        let state = self.state().ok()?;
        crate::encryption::key_block(&state.credentials).map(|block| block.digest())
    }

    /// Where the portable snapshot cache of this vault is kept. Its contents
    /// may be stale, empty or absent: only [`Self::snapshot_bytes`] vouches
    /// for them.
    pub(super) fn snapshot_file(&self) -> PathBuf {
        self.paths().snapshot
    }

    /// The manifest, which every commit replaces atomically.
    pub(super) fn manifest_file(&self) -> PathBuf {
        self.paths().manifest
    }

    /// The cloud version and size of the cached portable snapshot when the
    /// cache record names the committed state, without reading the snapshot: the
    /// record is AEAD-bound to that commit, so it vouches for the bytes
    /// installed for exactly this state (which are checked against it when
    /// read, and may since have been removed).
    pub(super) fn cached_snapshot(
        &self,
        data: &VaultData,
    ) -> Result<Option<([u8; 32], u64)>, VaultError> {
        run_blocking_io(|| {
            let paths = self.paths();
            paths.check_root()?;
            let _lock = lock(&paths)?;
            let state = self.state()?;
            if !state.credentials.cached() {
                return Err(VaultError::Locked);
            }
            let manifest = self.current(&paths, &state, data)?;
            cache_record(&paths, &manifest, &state.credentials)
        })
    }

    /// The portable schema-3 snapshot of the committed state for cloud sync
    /// and its cloud version, read once and checked against its cache
    /// record, or regenerated (and cached) when the committed state changed
    /// since it was written. Either way the snapshot is hashed once. Only a
    /// sync that uploads or preserves the whole vault needs it.
    pub(super) fn snapshot_bytes(
        &self,
        data: &VaultData,
    ) -> Result<(Vec<u8>, [u8; 32]), VaultError> {
        run_blocking_io(|| {
            let paths = self.paths();
            paths.check_root()?;
            let _lock = lock(&paths)?;
            let state = self.state()?;
            if !state.credentials.cached() {
                return Err(VaultError::Locked);
            }
            let manifest = self.current(&paths, &state, data)?;
            if let Some((expected, _)) = cache_record(&paths, &manifest, &state.credentials)?
                && let Ok(bytes) = read_ciphertext(&paths.snapshot)
                && snapshot_version(&paths, &bytes) == expected
            {
                return Ok((bytes, expected));
            }
            #[cfg(test)]
            snapshot_work::count(&paths.snapshot, snapshot_work::Work::Build);
            let mut plain = encode_document(data, None)?;
            validate_encrypted_size(plain.len(), 0, MAX_VAULT_BYTES, "cloud snapshot")?;
            let bytes = try_encrypt_file_in_place(
                &mut state.credentials.clone(),
                std::mem::take(&mut *plain),
            )?;
            let version = install_snapshot_cache(&paths, &manifest, &state.credentials, &bytes)?;
            Ok((bytes, version))
        })
    }

    /// The password-strength score file under this session's keys for the
    /// storage epoch it last observed, or `None` while locked. Scores are
    /// derived data outside every commit (no manifest or frame); they are
    /// written only through a [`ScoreGuard`].
    pub(super) fn strength_file(
        &self,
        vault_id: [u8; 16],
    ) -> Option<crate::vault::strength::StrengthFile> {
        let state = self.state.lock().ok()?;
        let key_block = crate::encryption::key_block(&state.credentials)?.digest();
        let mut context = [0u8; 32];
        context[..16].copy_from_slice(&vault_id);
        context[16..].copy_from_slice(&state.commit.epoch);
        let key = subkey(&state.credentials, Purpose::StorageStrength, &context).ok()?;
        let guard = ScoreGuard {
            directory: self.directory.clone(),
            filename: self.filename.clone(),
            unlocked: self.unlocked.clone(),
            key_block,
        };
        Some(crate::vault::strength::StrengthFile::new(
            self.paths().strength(),
            key,
            &context,
            state.commit.epoch,
            guard,
        ))
    }

    /// Bytes on disk, to size a writability probe.
    pub(super) fn footprint(&self) -> u64 {
        let paths = self.paths();
        fs::read_dir(&paths.root).map_or(0, |entries| {
            entries
                .flatten()
                .filter_map(|e| e.metadata().ok())
                .filter(fs::Metadata::is_file)
                .map(|m| m.len())
                .sum()
        })
    }

    /// For `pm storage status`: committed frames since the checkpoint and
    /// bytes on disk (manifest, storage directory, sync snapshot). Reads the
    /// manifest without the writer lock: it is replaced atomically and
    /// authenticated here.
    pub(super) fn status(&self) -> Result<(u64, u64), VaultError> {
        run_blocking_io(|| {
            let paths = self.paths();
            let mut key = self.state()?.credentials.clone();
            if !key.cached() {
                return Err(VaultError::Locked);
            }
            let manifest = read_manifest(&paths, &mut key)?;
            let beside: u64 = [&paths.manifest, &paths.snapshot]
                .into_iter()
                .filter_map(|path| fs::metadata(path).ok())
                .map(|metadata| metadata.len())
                .sum();
            let blobs = self.state()?.blobs.footprint();
            Ok((
                manifest.sequence - manifest.base_sequence,
                beside + self.footprint() + blobs,
            ))
        })
    }
}

fn write_checkpoint(
    paths: &Paths,
    manifest: &mut Manifest,
    items: DocumentItems<'_>,
    credentials: &VaultCredentials,
) -> Result<(), VaultError> {
    let plain = encode_record(
        manifest.vault_id,
        manifest.next_item_id,
        manifest.revision,
        items,
        &[],
    )?;
    let key = storage_key(credentials, Purpose::StorageCheckpoint, manifest)?;
    let sealed = seal_storage(
        &key,
        &aad(manifest, KIND_CHECKPOINT, manifest.base_sequence, &[0; 32]),
        &plain,
    )?;
    drop(plain);
    manifest.checkpoint_bytes = sealed.len() as u64;
    manifest.checkpoint_digest = checkpoint_identity(&sealed);
    manifest.digest = manifest.checkpoint_digest;
    install(&paths.checkpoint(manifest), &sealed, false)?;
    install(&paths.log(manifest), &[], false)?;
    sync_directory(&paths.root)
}

/// Discard any uncommitted tail, append one frame, and fsync the log.
fn append(path: &Path, position: u64, frame: &[u8]) -> Result<(), VaultError> {
    if !fs::symlink_metadata(path)
        .map_err(io("inspect log"))?
        .file_type()
        .is_file()
    {
        return Err(invalid("transaction log must be a regular file"));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(io("open log"))?;
    if file.metadata().map_err(io("inspect log"))?.len() < position {
        return Err(invalid("committed transaction log is truncated"));
    }
    step()?;
    file.set_len(position)
        .map_err(io("truncate uncommitted log tail"))?;
    file.seek(SeekFrom::Start(position))
        .map_err(io("seek log"))?;
    step()?;
    file.write_all(frame).map_err(io("append log"))?;
    count_written(frame.len());
    step()?;
    file.sync_all().map_err(io("sync log"))
}

/// Make the cached snapshot differ from every earlier one (empty) unless it
/// already is. It is a cache; correctness never depends on its contents.
fn invalidate_snapshot(paths: &Paths) -> Result<(), VaultError> {
    match fs::symlink_metadata(&paths.snapshot) {
        Ok(m) if !m.file_type().is_file() => Err(invalid("vault snapshot must be a regular file")),
        Ok(m) if m.len() == 0 => Ok(()),
        Ok(_) => {
            step()?;
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&paths.snapshot)
                .map(drop)
                .map_err(io("invalidate snapshot"))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io("inspect snapshot")(e)),
    }
}

/// The cache record format: 3 names the padded portable snapshot of sync
/// protocol 2 by its cloud version (SHA-256) and size. A record of another
/// format (written by an earlier release: an unpadded snapshot other
/// devices cannot open, or one named by another digest) never validates, so
/// the snapshot is regenerated.
const SNAPSHOT_CACHE_FORMAT: u8 = 3;

/// The cloud version of portable snapshot `bytes` (its SHA-256,
/// docs/sync-deltas.md), which its cache record names. Computed only when a
/// snapshot is installed or read back, never to tell whether it changed.
fn snapshot_version(paths: &Paths, bytes: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    snapshot_work::count(&paths.snapshot, snapshot_work::Work::Hash);
    #[cfg(not(test))]
    let _ = paths;
    crate::cloud::version_of(bytes)
}

/// Test-only count, per snapshot path, of the portable snapshots built
/// (encoded and encrypted) and hashed, so a test can show that a sync did
/// neither. Keyed by path, so tests running in parallel never see each
/// other's.
#[cfg(test)]
pub(crate) mod snapshot_work {
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        sync::Mutex,
    };
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub(crate) enum Work {
        Build,
        Hash,
    }
    static COUNTS: Mutex<Option<HashMap<(PathBuf, Work), usize>>> = Mutex::new(None);
    pub(super) fn count(path: &Path, work: Work) {
        *COUNTS
            .lock()
            .unwrap()
            .get_or_insert_default()
            .entry((path.to_owned(), work))
            .or_default() += 1;
    }
    /// How many snapshots at `path` were built and hashed so far.
    pub(crate) fn of(path: &Path) -> (usize, usize) {
        let counts = COUNTS.lock().unwrap();
        let get = |work| {
            counts
                .as_ref()
                .and_then(|counts| counts.get(&(path.to_owned(), work)).copied())
                .unwrap_or(0)
        };
        (get(Work::Build), get(Work::Hash))
    }
}

/// Install `bytes` as the snapshot of the commit `manifest` names, and
/// return its cloud version. The cache record is AEAD-bound to that commit,
/// so it validates for no other state.
fn install_snapshot_cache(
    paths: &Paths,
    manifest: &Manifest,
    credentials: &VaultCredentials,
    bytes: &[u8],
) -> Result<[u8; 32], VaultError> {
    install(&paths.snapshot, bytes, true)?;
    let key = storage_key(credentials, Purpose::StorageSnapshotCache, manifest)?;
    let version = snapshot_version(paths, bytes);
    let mut named = vec![SNAPSHOT_CACHE_FORMAT];
    named.extend_from_slice(&version);
    named.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    let record = seal_storage(
        &key,
        &aad(manifest, KIND_SNAPSHOT, manifest.sequence, &manifest.digest),
        &named,
    )?;
    install(&paths.snapshot_cache(), &record, true)?;
    Ok(version)
}
/// The snapshot version and size the cache record names for the commit
/// `manifest` describes, if the record is for exactly that commit.
fn cache_record(
    paths: &Paths,
    manifest: &Manifest,
    credentials: &VaultCredentials,
) -> Result<Option<([u8; 32], u64)>, VaultError> {
    let Ok(record) = crate::file::read_bounded_file(&paths.snapshot_cache(), 1024) else {
        return Ok(None);
    };
    let key = storage_key(credentials, Purpose::StorageSnapshotCache, manifest)?;
    Ok(open_storage(
        &key,
        &aad(manifest, KIND_SNAPSHOT, manifest.sequence, &manifest.digest),
        &record,
    )
    .and_then(|named| {
        let named = named.strip_prefix(&[SNAPSHOT_CACHE_FORMAT])?;
        let (version, len) = named.split_first_chunk::<32>()?;
        Some((*version, u64::from_be_bytes(len.try_into().ok()?)))
    }))
}

/// A regular file of at most the vault size limit, read in one pass. The
/// bytes are ciphertext, so they are not wiped when dropped.
fn read_ciphertext(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_VAULT_BYTES {
        return Err(std::io::Error::other("not a snapshot"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    (&mut file)
        .take(MAX_VAULT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_VAULT_BYTES {
        return Err(std::io::Error::other("snapshot too large"));
    }
    Ok(bytes)
}

/// Best-effort removal of superseded generations, a strength-score file of
/// another epoch (sealed under a data key that was rotated away) and
/// interrupted temporary files, after the new manifest is durable.
/// Interruption only retains encrypted files; the next compaction retries.
fn collect(paths: &Paths, manifest: &Manifest) {
    let keep = [paths.checkpoint(manifest), paths.log(manifest)];
    let Ok(entries) = fs::read_dir(&paths.root) else {
        return;
    };
    let strength = paths.strength();
    let mut removed = false;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let stale = name.ends_with(".checkpoint")
            || name.ends_with(".log")
            || name.starts_with(".tmp")
            || (path == strength
                && !crate::vault::strength::StrengthFile::of_epoch(&path, &manifest.epoch));
        if stale && !keep.contains(&path) && entry.file_type().is_ok_and(|t| t.is_file()) {
            removed |= step().is_ok() && fs::remove_file(&path).is_ok();
        }
    }
    if removed {
        let _ = sync_directory(&paths.root);
    }
}

/// Open a vault from its manifest. `credentials` become session credentials.
/// Open from the manifest bytes the caller already read. No lock and no
/// write: the manifest is replaced atomically, checkpoints are immutable and
/// the committed log prefix is append-only. If a concurrent compaction removed
/// this generation meanwhile, retry once under the writer lock.
pub(super) fn open(
    directory: &Path,
    filename: &str,
    manifest_bytes: &[u8],
    credentials: &mut VaultCredentials,
) -> Result<(VaultData, LogStore), VaultError> {
    run_blocking_io(|| {
        let paths = Paths::new(directory, filename);
        paths.check_root()?;
        let mut candidate = credentials.clone();
        let manifest = parse_manifest(manifest_bytes, &mut candidate)?;
        let blobs = BlobDir::new(&paths.root, manifest.vault_id, &candidate)?;
        let (manifest, data) = match load(&paths, &manifest, &candidate, &blobs) {
            Ok(data) => (manifest, data),
            Err(_) => {
                let _lock = lock(&paths)?;
                let manifest = read_manifest(&paths, &mut candidate)?;
                let data = load(&paths, &manifest, &candidate, &blobs)?;
                (manifest, data)
            }
        };
        *credentials = candidate;
        let store = LogStore::new(
            directory,
            filename,
            credentials.clone(),
            manifest.commit(),
            blobs,
        );
        Ok((data, store))
    })
}

/// How [`create`] finds `<name>.enc`.
pub(super) enum Origin<'a> {
    /// A new vault: the name must be free.
    New,
    /// A portable snapshot already at that name (a cloud download, picked
    /// file or recovery copy) whose decrypted contents are the state to
    /// store. Its bytes stay the sync snapshot, so a cloud binding stays current.
    /// `synchronized` when its checkpoint names exactly these bytes at a
    /// cloud version (a download): the new layout is then marked synced
    /// ([`Manifest::synced`]) from its first commit.
    Snapshot { bytes: &'a [u8], synchronized: bool },
}

/// Store `data` as a new transaction-storage layout under session
/// `credentials`. Returns the store whenever the manifest became visible,
/// including with a durability error; `data`'s attachments then reference
/// the new layout's blobs (and are untouched otherwise).
pub(super) fn create(
    directory: &Path,
    filename: &str,
    data: &mut VaultData,
    credentials: &VaultCredentials,
    origin: Origin<'_>,
) -> (Option<LogStore>, Result<(), VaultError>) {
    let mut store = None;
    let result = run_blocking_io(|| {
        create_locked(directory, filename, data, credentials, &origin, &mut store)
    });
    (store, result)
}
fn create_locked(
    directory: &Path,
    filename: &str,
    live: &mut VaultData,
    credentials: &VaultCredentials,
    origin: &Origin<'_>,
    store: &mut Option<LogStore>,
) -> Result<(), VaultError> {
    if !credentials.cached() {
        return Err(VaultError::Locked);
    }
    let paths = Paths::new(directory, filename);
    let created_root = match fs::symlink_metadata(&paths.root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            step()?;
            fs::create_dir(&paths.root).map_err(io("create storage directory"))?;
            crate::file::set_private_dir_perms(&paths.root)
                .map_err(io("protect storage directory"))?;
            sync_directory(directory)?;
            true
        }
        Err(e) => return Err(io("inspect storage directory")(e)),
        // A directory left by an interrupted creation or conversion; its
        // stray files are collected after the commit.
        Ok(_) => {
            paths.check_root()?;
            false
        }
    };
    let result = create_layout(&paths, live, credentials, origin, store);
    if result.is_err() && store.is_none() && created_root && matches!(origin, Origin::New) {
        let _ = fs::remove_dir_all(&paths.root);
    }
    result
}
fn create_layout(
    paths: &Paths,
    data: &mut VaultData,
    credentials: &VaultCredentials,
    origin: &Origin<'_>,
    store: &mut Option<LogStore>,
) -> Result<(), VaultError> {
    let _lock = lock(paths)?;
    if let Origin::Snapshot {
        bytes: original, ..
    } = origin
    {
        // Under the lock: another process may have converted it meanwhile.
        let current = crate::file::read_bounded_file(&paths.manifest, MAX_VAULT_BYTES)
            .map_err(io("read vault"))?;
        if current[..] != original[..] {
            return Err(VaultError::Conflict(
                "vault file changed while it was opened; open it again".into(),
            ));
        }
    }
    // Store attachments in this layout's blobs, on copies of the items so a
    // failed creation leaves `data` as it was.
    let blobs = BlobDir::new(&paths.root, data.vault_id, credentials)?;
    let mut staging = blobs::Staging::default();
    staging.cover(&blobs);
    let mut adopted = VaultData::default();
    adopted.vault_id = data.vault_id;
    adopted.next_item_id = data.next_item_id;
    adopted.revision = data.revision;
    for (id, item) in &data.items {
        let mut item = item.clone();
        for attachment in &mut item.attachments {
            attachment.content.adopt(&blobs)?;
        }
        adopted.items.insert(*id, item);
    }
    let live = &adopted;
    let all = sizes(live.items.iter().map(|(id, i)| (*id, i)))?;
    let mut manifest = Manifest {
        format: FORMAT,
        schema: DOCUMENT_VERSION,
        vault_id: live.vault_id,
        epoch: rand::random(),
        generation: rand::random(),
        checkpoint_bytes: 0,
        checkpoint_digest: [0; 32],
        base_sequence: 0,
        base_revision: live.revision,
        sequence: 0,
        position: 0,
        digest: [0; 32],
        revision: live.revision,
        next_item_id: live.next_item_id,
        item_count: all.count,
        item_bytes: all.bytes,
        attachment_bytes: all.attachments,
        history: [0; 32],
        synced: [0; 32],
        received: None,
        tail: Vec::new(),
        write_keys: WriteKeys::default(),
    };
    validate_encrypted_size(
        manifest.portable_len() as usize,
        0,
        active_vault_limit(),
        "vault",
    )?;
    blobs.publish(
        live.items
            .values()
            .flat_map(|item| &item.attachments)
            .filter_map(|attachment| attachment.content.stored()),
    )?;
    drop(staging);
    write_checkpoint(
        paths,
        &mut manifest,
        DocumentItems {
            live,
            overlay: None,
            encoding: Encoding::Stored(&blobs),
        },
        credentials,
    )?;
    manifest.history = next_history(&[0; 32], &manifest);
    if let Origin::Snapshot {
        bytes: original,
        synchronized,
    } = origin
    {
        if *synchronized {
            manifest.synced = manifest.history;
        }
        install_snapshot_cache(paths, &manifest, credentials, original)?;
    }
    let result = commit_manifest(
        paths,
        &manifest,
        credentials,
        matches!(origin, Origin::New),
        &[],
    );
    if result.as_ref().map_or_else(VaultError::committed, |_| true) {
        let directory = paths.manifest.parent().expect("vault paths have a parent");
        let filename = paths
            .manifest
            .file_name()
            .expect("vault paths name a file")
            .to_string_lossy();
        *store = Some(LogStore::new(
            directory,
            &filename,
            credentials.clone(),
            manifest.commit(),
            blobs.clone(),
        ));
        data.items = std::mem::take(&mut adopted.items);
    }
    if result.is_ok() {
        collect(paths, &manifest);
        blobs.sweep(&blobs::references(data.items.values()));
    }
    result
}

/// What a strength-score write (vault/strength.rs) must find to proceed:
/// the layout's writer lock, the session that read the scores still
/// unlocked, and the manifest still present under the key block that
/// session opened it with. A lock, sign-out, deletion, rotation or
/// credential change, here or in another process, therefore leaves the
/// score file as it was. Nothing is created but the score file itself.
#[derive(Clone)]
pub(in crate::vault) struct ScoreGuard {
    directory: PathBuf,
    filename: String,
    unlocked: Arc<Mutex<bool>>,
    key_block: [u8; 32],
}
impl ScoreGuard {
    /// Run `write` if the layout is still the session's; returns whether it
    /// ran and succeeded.
    pub(in crate::vault) fn write(&self, write: impl FnOnce() -> bool) -> bool {
        run_blocking_io(|| {
            let paths = Paths::new(&self.directory, &self.filename);
            if paths.check_root().is_err() {
                return false;
            }
            let Ok(_lock) = lock_layout(&paths, false) else {
                return false;
            };
            // Held through the write: a lock or sign-out waits for it.
            let unlocked = self.unlocked.lock().unwrap_or_else(PoisonError::into_inner);
            let current = crate::file::read_bounded_file(&paths.manifest, MAX_MANIFEST_BYTES)
                .ok()
                .and_then(|bytes| crate::encryption::file_key_block(&bytes))
                .is_some_and(|block| block.digest() == self.key_block);
            *unlocked && current && write()
        })
    }
}

/// Remove a deleted vault's storage directory and snapshot cache. Both are
/// attempted even when one fails, and the first failure is returned. On
/// success the directory is synced, also when a retry found either already
/// gone, so a caller that removes the manifest next never persists that
/// removal ahead of these.
pub(super) fn remove(directory: &Path, filename: &str) -> Result<(), VaultError> {
    let paths = Paths::new(directory, filename);
    let snapshot = match fs::remove_file(&paths.snapshot) {
        Ok(()) => {
            trace("remove snapshot");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io("remove snapshot")(e)),
    };
    let storage = match fs::symlink_metadata(&paths.root) {
        Ok(m) if m.file_type().is_dir() => fs::remove_dir_all(&paths.root)
            .map(|()| trace("remove storage"))
            .map_err(io("remove storage directory")),
        Ok(_) => Err(invalid("transaction storage must be a real directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io("inspect storage directory")(e)),
    };
    snapshot.and(storage)?;
    sync_directory(directory)
}

/// Remove a vault's manifest (or portable file). The caller syncs the
/// directory ([`sync_directory_of`]) before it reports the removal.
pub(super) fn remove_manifest(directory: &Path, filename: &str) -> Result<(), VaultError> {
    match fs::remove_file(directory.join(filename)) {
        Ok(()) => trace("remove manifest"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io("remove manifest")(e)),
    }
    Ok(())
}

/// Sync `directory`, so removals in it are durable. A no-op where the
/// platform cannot sync a directory (`sync_parent`; Windows).
pub(super) fn sync_directory_of(directory: &Path) -> Result<(), VaultError> {
    sync_directory(directory)
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "log_benchmarks.rs"]
mod benchmarks;
