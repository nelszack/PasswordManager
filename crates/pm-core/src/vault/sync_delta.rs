//! Encrypted delta sync records and the local sync base (docs/sync-deltas.md).
//!
//! A delta carries the items that the transactions committed since this
//! device last synchronized changed, sealed under a key derived from the
//! vault's data key and chained to the full snapshot it follows by the
//! server's content-addressed versions, so the server stores it opaquely and
//! cannot reorder, drop, splice or replay records without detection.
//! Attachments travel as blob references; the blobs themselves are
//! transferred separately and only when the other side lacks them.
use super::*;
use crate::encryption::{
    DELTA_PAD_FLOOR, Purpose, key_block, open_storage, pad, same_data_key, seal_storage, subkey,
    unpadded_len,
};
use persistence::{BlobDir, BlobId, BlobRef, CommitPoint};
use std::collections::BTreeSet;
use std::sync::Arc;

const DELTA_MAGIC: &[u8; 4] = b"PMSD";
const BASE_MAGIC: &[u8; 4] = b"PMSB";
/// Format 3: versions are SHA-256 record digests (the server's versions),
/// the header lists the referenced blobs, and the plaintext is padded.
const FORMAT: u8 = 3;
const SUMMARY_KEY: &str = "password-manager 2026-12 sync state summary v1";
/// Fixed part of the cleartext delta header (all of it AEAD associated
/// data): magic, format, three reserved bytes, vault ID, sequence, anchor
/// and previous-record versions, and the number of blob IDs that follow.
const FIXED: usize = 4 + 4 + 16 + 4 + 32 + 32 + 2;
/// Nonce and tag.
const SEAL: usize = 40;
/// base_revision and summary before the record in the plaintext.
const PREFIX: usize = 8 + 32;
/// The most blobs one delta may reference (the server's limit too).
const MAX_BLOBS: usize = 1024;
/// A client uploads a full snapshot instead of a delta once the chain holds
/// this many records (the server refuses more than 64).
const SOFT_CHAIN: u32 = 32;

/// A cloud version: the SHA-256 of a record's bytes.
pub(crate) type Version = [u8; 32];

/// Where a synchronized state sits in the cloud chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Position {
    /// The anchor snapshot's version.
    anchor: Version,
    /// The last delta record's version, or the anchor's.
    last: Version,
    seq: u32,
    delta_bytes: u64,
    anchor_bytes: u64,
}

impl Position {
    /// The position of a full snapshot with this hex version and size.
    pub(crate) fn anchor(version: &str, len: usize) -> Option<Self> {
        let anchor: Version = hex::decode(version).ok()?.try_into().ok()?;
        Some(Self {
            anchor,
            last: anchor,
            seq: 0,
            delta_bytes: 0,
            anchor_bytes: len as u64,
        })
    }
    fn after(&self, record: &[u8]) -> Self {
        Self {
            last: crate::cloud::version_of(record),
            seq: self.seq + 1,
            delta_bytes: self.delta_bytes + record.len() as u64,
            ..self.clone()
        }
    }
    /// Whether one more record of `len` bytes keeps the chain cheap to
    /// download: short, and its deltas well below one full snapshot.
    fn room_for(&self, len: usize) -> bool {
        let len = len as u64;
        self.seq < SOFT_CHAIN
            && len <= self.anchor_bytes / 4
            && self.delta_bytes + len <= self.anchor_bytes / 2
    }
}

/// A synchronized state: where it is in the chain, its revision, and where
/// it is in this device's transaction log (the next delta is built from
/// the frames committed after it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BaseState {
    position: Position,
    revision: u64,
    next_item_id: u64,
    commit: Option<CommitPoint>,
}

impl BaseState {
    fn of(vault: &Vault, position: Position) -> Self {
        Self {
            position,
            revision: vault.data.revision,
            next_item_id: vault.data.next_item_id,
            commit: vault.store.commit_point(),
        }
    }
}

/// The sealed local sync base: a [`BaseState`] for the checkpoint
/// `(version, digest)` it was written with, and the digest of the key block
/// the cloud held at that checkpoint. Any other checkpoint makes it stale,
/// and a stale or unreadable base only costs a full transfer.
///
/// After a data-key rotation it carries `write_key`, the write key the
/// server still expects (the previous data key's), until a full snapshot
/// under the new key has replaced it on the server. Such a base is never a
/// delta base, and it names the previous key block, so a merge reads it as
/// a credential change made here.
#[derive(Clone, Debug)]
pub(crate) struct SyncBase {
    version: String,
    digest: String,
    /// Authenticated: the sealing key is derived from it and the data key.
    key_block: [u8; 32],
    state: BaseState,
    write_key: Option<Zeroizing<[u8; 32]>>,
}

/// What this device knows about the credentials it last synchronized, for a
/// conflict merge (which cannot merge credentials).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Provenance {
    /// This device synchronized its current key block at this authenticated
    /// revision.
    Synced(u64),
    /// This device changed credentials since it last synchronized.
    ChangedHere,
    /// No usable base for the current checkpoint.
    Unknown,
}

/// An empty state with this identity, revision and next item ID.
fn empty(vault_id: [u8; 16], revision: u64, next_item_id: u64) -> VaultData {
    VaultData {
        items: BTreeMap::new(),
        vault_id,
        next_item_id,
        revision,
        name_order: query::CachedNameOrder::default(),
        list_results: list_cache::CachedResults::default(),
        search_columns: query::CachedColumns::default(),
    }
}

/// The delta key depends only on the data key and vault, so a credential
/// change (a new key block) keeps every chain readable.
fn sync_key(
    credentials: &VaultCredentials,
    purpose: Purpose,
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, String> {
    subkey(credentials, purpose, vault_id)
}

/// The local base binds the key block it was synchronized under: the sealing
/// key is derived from it. Only a base for the session's own key block is
/// used for deltas, so after a credential change the next upload is a full
/// snapshot that carries the new key block to the cloud anchor (and to
/// devices that download it).
fn base_key(
    credentials: &VaultCredentials,
    vault_id: &[u8; 16],
    key_block: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut context = [0u8; 48];
    context[..16].copy_from_slice(vault_id);
    context[16..].copy_from_slice(key_block);
    subkey(credentials, Purpose::SyncBase, &context)
}

/// The digest of the session's key block.
fn current_key_block(credentials: &VaultCredentials) -> Option<[u8; 32]> {
    key_block(credentials).map(|block| block.digest())
}

/// The vault's write key (`sync-write v1` subkey, context: vault ID): proof
/// of the data key that the server checks before any write, knowing only
/// its hash (docs/sync-deltas.md, "Write key").
pub(crate) fn write_key(
    credentials: &VaultCredentials,
    vault_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, String> {
    sync_key(credentials, Purpose::SyncWrite, vault_id)
}

/// BLAKE3 over a state's identity, revision, next item ID and item revisions.
fn summary(
    vault_id: &[u8; 16],
    revision: u64,
    next_item_id: u64,
    items: impl Iterator<Item = (u64, u64)>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(SUMMARY_KEY);
    hasher.update(vault_id);
    hasher.update(&revision.to_be_bytes());
    hasher.update(&next_item_id.to_be_bytes());
    let mut chunk = Vec::with_capacity(16 * 256);
    for (id, item_revision) in items {
        chunk.extend_from_slice(&id.to_be_bytes());
        chunk.extend_from_slice(&item_revision.to_be_bytes());
        if chunk.len() == chunk.capacity() {
            hasher.update(&chunk);
            chunk.clear();
        }
    }
    hasher.update(&chunk);
    *hasher.finalize().as_bytes()
}

fn header(
    vault_id: &[u8; 16],
    seq: u32,
    anchor: &Version,
    prev: &Version,
    blobs: &[BlobId],
) -> Vec<u8> {
    let mut header = Vec::with_capacity(FIXED + 32 * blobs.len());
    header.extend_from_slice(DELTA_MAGIC);
    header.extend_from_slice(&[FORMAT, 0, 0, 0]);
    header.extend_from_slice(vault_id);
    header.extend_from_slice(&seq.to_be_bytes());
    header.extend_from_slice(anchor);
    header.extend_from_slice(prev);
    header.extend_from_slice(&(blobs.len() as u16).to_be_bytes());
    for id in blobs {
        header.extend_from_slice(id);
    }
    header
}

/// A parsed cleartext delta header.
struct Header {
    len: usize,
    vault_id: [u8; 16],
    seq: u32,
    anchor: Version,
    prev: Version,
    blobs: Vec<BlobId>,
}

fn parse_header(record: &[u8]) -> Option<Header> {
    if record.len() < FIXED + SEAL + PREFIX
        || !record.starts_with(DELTA_MAGIC)
        || record[4..8] != [FORMAT, 0, 0, 0]
    {
        return None;
    }
    let count = usize::from(u16::from_be_bytes([record[92], record[93]]));
    let len = FIXED + 32 * count;
    if count > MAX_BLOBS || record.len() < len + SEAL + PREFIX {
        return None;
    }
    let blobs: Vec<BlobId> = record[FIXED..len].as_chunks::<32>().0.to_vec();
    if blobs.iter().collect::<BTreeSet<_>>().len() != blobs.len() {
        return None;
    }
    Some(Header {
        len,
        vault_id: record[8..24].try_into().expect("16 bytes"),
        seq: u32::from_be_bytes(record[24..28].try_into().expect("4 bytes")),
        anchor: record[28..60].try_into().expect("32 bytes"),
        prev: record[60..92].try_into().expect("32 bytes"),
        blobs,
    })
}

/// Whether `record` could be a delta record of this format (never a vault).
pub(crate) fn is_delta(record: &[u8]) -> bool {
    parse_header(record).is_some()
}

/// The blob IDs the cleartext headers of `records` declare (unauthenticated
/// until each record is opened; only used to fetch missing blobs, which are
/// verified on import).
pub(crate) fn declared_blobs(records: &[Vec<u8>]) -> BTreeSet<BlobId> {
    records
        .iter()
        .filter_map(|record| parse_header(record))
        .flat_map(|header| header.blobs)
        .collect()
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}
fn take_varint(bytes: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first()?;
        *bytes = rest;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}
fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = bytes.split_first_chunk::<N>()?;
    *bytes = rest;
    Some(*head)
}

/// Magic, format, vault ID and the synchronized key block's digest.
fn base_aad(vault_id: &[u8; 16], key_block: &[u8; 32]) -> [u8; 56] {
    let mut aad = [0u8; 56];
    aad[..4].copy_from_slice(BASE_MAGIC);
    aad[4] = FORMAT;
    aad[8..24].copy_from_slice(vault_id);
    aad[24..].copy_from_slice(key_block);
    aad
}

fn hex32(value: &str) -> Option<[u8; 32]> {
    hex::decode(value).ok()?.try_into().ok()
}

impl SyncBase {
    pub(crate) fn seal(
        &self,
        credentials: &VaultCredentials,
        vault_id: &[u8; 16],
    ) -> Result<Vec<u8>, String> {
        let version = hex32(&self.version).ok_or("invalid sync version")?;
        let digest = hex32(&self.digest).ok_or("invalid sync digest")?;
        let state = &self.state;
        let mut plain = Zeroizing::new(Vec::with_capacity(256));
        plain.extend_from_slice(&version);
        plain.extend_from_slice(&digest);
        plain.extend_from_slice(&state.position.anchor);
        plain.extend_from_slice(&state.position.last);
        plain.extend_from_slice(&state.position.seq.to_be_bytes());
        for value in [
            state.position.delta_bytes,
            state.position.anchor_bytes,
            state.revision,
            state.next_item_id,
        ] {
            plain.extend_from_slice(&value.to_be_bytes());
        }
        match &state.commit {
            Some(commit) => {
                plain.push(1);
                plain.extend_from_slice(&commit.epoch);
                plain.extend_from_slice(&commit.generation);
                put_varint(&mut plain, commit.sequence);
            }
            None => plain.push(0),
        }
        match &self.write_key {
            Some(key) => {
                plain.push(1);
                plain.extend_from_slice(&key[..]);
            }
            None => plain.push(0),
        }
        let key = base_key(credentials, vault_id, &self.key_block)?;
        let aad = base_aad(vault_id, &self.key_block);
        let mut file = aad.to_vec();
        file.extend(seal_storage(&key, &aad, &plain)?);
        Ok(file)
    }
    pub(crate) fn open(
        credentials: &VaultCredentials,
        vault_id: &[u8; 16],
        file: &[u8],
    ) -> Option<Self> {
        let key_block: [u8; 32] = file.get(24..56)?.try_into().ok()?;
        let aad = base_aad(vault_id, &key_block);
        let sealed = file.strip_prefix(&aad[..])?;
        let key = base_key(credentials, vault_id, &key_block).ok()?;
        let plain = open_storage(&key, &aad, sealed)?;
        let mut bytes = &plain[..];
        let version = hex::encode(take::<32>(&mut bytes)?);
        let digest = hex::encode(take::<32>(&mut bytes)?);
        let anchor = take::<32>(&mut bytes)?;
        let last = take::<32>(&mut bytes)?;
        let seq = u32::from_be_bytes(take(&mut bytes)?);
        let mut numbers = [0u64; 4];
        for value in &mut numbers {
            *value = u64::from_be_bytes(take(&mut bytes)?);
        }
        let [delta_bytes, anchor_bytes, revision, next_item_id] = numbers;
        let commit = match take::<1>(&mut bytes)? {
            [0] => None,
            [1] => Some(CommitPoint {
                epoch: take(&mut bytes)?,
                generation: take(&mut bytes)?,
                sequence: take_varint(&mut bytes)?,
            }),
            _ => return None,
        };
        let write_key = match take::<1>(&mut bytes)? {
            [0] => None,
            [1] => Some(Zeroizing::new(take::<32>(&mut bytes)?)),
            _ => return None,
        };
        bytes.is_empty().then_some(Self {
            version,
            digest,
            key_block,
            state: BaseState {
                position: Position {
                    anchor,
                    last,
                    seq,
                    delta_bytes,
                    anchor_bytes,
                },
                revision,
                next_item_id,
                commit,
            },
            write_key,
        })
    }
}

/// Items a chain of records changes on top of a live state. Removed IDs are
/// absent from the result; staged items replace live ones.
#[derive(Default)]
struct Overlay {
    items: BTreeMap<ItemId, Item>,
    removed: BTreeSet<ItemId>,
}

impl Overlay {
    /// `(id, revision)` of `live` with this overlay applied, ascending.
    fn listing<'a>(&'a self, live: &'a VaultData) -> impl Iterator<Item = (u64, u64)> + 'a {
        let mut live = live
            .items
            .iter()
            .filter(|(id, _)| !self.removed.contains(id))
            .peekable();
        let mut staged = self.items.iter().peekable();
        std::iter::from_fn(move || {
            let next = match (live.peek(), staged.peek()) {
                (Some((left, _)), Some((right, _))) if left < right => live.next(),
                (Some((left, _)), Some((right, _))) => {
                    if left == right {
                        live.next();
                    }
                    staged.next()
                }
                (Some(_), None) => live.next(),
                (None, _) => staged.next(),
            };
            next.map(|(id, item)| (id.0, item.revision))
        })
    }
    fn current<'a>(&'a self, live: &'a VaultData, id: &ItemId) -> Option<&'a Item> {
        if self.removed.contains(id) {
            return None;
        }
        self.items.get(id).or_else(|| live.items.get(id))
    }
    fn selected(&self) -> HashSet<ItemId> {
        self.items.keys().chain(&self.removed).copied().collect()
    }
}

/// Why records could not be applied.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChainError {
    /// They do not continue this device's position (a gap, a broken or
    /// spliced chain, an unknown base, or another key): download the full
    /// chain instead.
    Gap,
    /// The data cannot be applied; nothing changed.
    Rejected(String),
}
impl From<VaultError> for ChainError {
    fn from(error: VaultError) -> Self {
        Self::Rejected(error.to_string())
    }
}

/// Verifies `records` against `position` and folds them into an overlay on
/// `live` (whose revision is the position's). Attachments decode as
/// references to `blobs`. Returns the final position, revision and next
/// item ID.
fn fold(
    live: &VaultData,
    credentials: &VaultCredentials,
    blobs: &Arc<BlobDir>,
    mut position: Position,
    records: &[Vec<u8>],
) -> Result<(Overlay, Position, u64, u64), ChainError> {
    let key =
        sync_key(credentials, Purpose::SyncDelta, &live.vault_id).map_err(|_| ChainError::Gap)?;
    let mut overlay = Overlay::default();
    let (mut revision, mut next_item_id) = (live.revision, live.next_item_id);
    for record in records {
        let header = parse_header(record).ok_or(ChainError::Gap)?;
        if header.vault_id != live.vault_id
            || header.seq != position.seq + 1
            || header.anchor != position.anchor
            || header.prev != position.last
        {
            return Err(ChainError::Gap);
        }
        let plain = open_storage(&key, &record[..header.len], &record[header.len..])
            .ok_or(ChainError::Gap)?;
        let len = unpadded_len(&plain)
            .filter(|len| *len >= PREFIX)
            .ok_or_else(|| ChainError::Rejected("Cloud change has invalid padding".into()))?;
        let base_revision = u64::from_be_bytes(plain[..8].try_into().expect("prefix"));
        let expected_summary: [u8; 32] = plain[8..PREFIX].try_into().expect("prefix");
        let (mut delta, removed) =
            persistence::decode_sync_record(&plain[PREFIX..len], live.vault_id, blobs)?;
        drop(plain);
        if base_revision != revision
            || delta.revision <= revision
            || delta.next_item_id < next_item_id
        {
            return Err(ChainError::Rejected(
                "Cloud change does not follow this vault's revision".into(),
            ));
        }
        // The server keeps exactly the blobs that headers declare.
        let declared: BTreeSet<&BlobId> = header.blobs.iter().collect();
        if delta
            .items
            .values()
            .flat_map(|item| &item.attachments)
            .filter_map(|attachment| attachment.content.reference())
            .any(|reference| !declared.contains(&reference.id))
        {
            return Err(ChainError::Rejected(
                "Cloud change references an undeclared attachment".into(),
            ));
        }
        let mut seen = HashSet::new();
        for id in &removed {
            if !seen.insert(*id)
                || delta.items.contains_key(id)
                || overlay.current(live, id).is_none()
            {
                return Err(ChainError::Rejected(
                    "Cloud change deletes an unknown item".into(),
                ));
            }
            overlay.items.remove(id);
            overlay.removed.insert(*id);
        }
        for (id, item) in std::mem::take(&mut delta.items) {
            if overlay.removed.contains(&id)
                || overlay
                    .current(live, &id)
                    .is_some_and(|old| item.revision < old.revision)
            {
                return Err(ChainError::Rejected(
                    "Cloud change regresses or restores an item".into(),
                ));
            }
            overlay.items.insert(id, item);
        }
        revision = delta.revision;
        next_item_id = delta.next_item_id;
        if summary(
            &live.vault_id,
            revision,
            next_item_id,
            overlay.listing(live),
        ) != expected_summary
        {
            return Err(ChainError::Rejected(
                "Cloud change does not reproduce the sender's vault state".into(),
            ));
        }
        position = position.after(record);
    }
    Ok((overlay, position, revision, next_item_id))
}

/// Applies `overlay` to `data` in place (after it was committed).
fn adopt(data: &mut VaultData, overlay: Overlay, revision: u64, next_item_id: u64) {
    let selected = overlay.selected();
    data.search_columns
        .changed(&data.items, &selected, &overlay.items);
    for id in &selected {
        if let Some(mut old) = data.items.remove(id) {
            old.wipe();
        }
    }
    data.name_order.0.take();
    data.list_results.clear();
    let mut items = overlay.items;
    data.items.append(&mut items);
    data.revision = revision;
    data.next_item_id = next_item_id;
}

/// Write keys for one upload.
pub(crate) struct WriteKeys {
    /// The key the server holds now: this data key's, or after a local
    /// data-key rotation the previous one's.
    pub authorize: Zeroizing<[u8; 32]>,
    /// This data key's write key when it replaces `authorize` (a rotation).
    pub replace: Option<Zeroizing<[u8; 32]>>,
}

/// An encrypted delta record ready to upload.
pub(crate) struct OutgoingDelta {
    pub bytes: Vec<u8>,
    /// The blobs it references, which the server must hold first.
    pub blobs: Vec<BlobRef>,
    /// The base it leaves once committed.
    pub after: BaseState,
}

/// What a changed local vault uploads.
pub(crate) struct Outgoing {
    /// A delta record, unless a full snapshot is needed.
    pub delta: Option<OutgoingDelta>,
    /// The base a full snapshot upload of the local file leaves.
    pub full: Option<BaseState>,
    pub write: Option<WriteKeys>,
}

/// The local state after applying cloud records.
pub(crate) struct Applied {
    /// Digest of the local encrypted snapshot now on disk.
    pub digest: String,
    pub base: BaseState,
}

impl Vault {
    /// The vault's own file (`<name>.enc`), beside which its sync binding
    /// and base live.
    fn store_path(&self) -> Result<std::path::PathBuf, String> {
        match &self.store {
            VaultStore::Log(store) => Ok(store.path()),
            _ => Err("Only saved vaults can synchronize".into()),
        }
    }

    /// The sync base to keep for this state if a sync leaves it synchronized
    /// at the full snapshot with this version and size.
    pub(crate) fn sync_base_at_anchor(&self, version: &str, len: usize) -> Option<BaseState> {
        Position::anchor(version, len).map(|position| BaseState::of(self, position))
    }

    /// Seals `state` as the base of checkpoint `(version, digest)`, at which
    /// the cloud held the key block with digest `key_block`. `escrow` keeps a
    /// rotation's previous write key while the server still expects it.
    pub(crate) fn seal_sync_base(
        &self,
        credentials: &VaultCredentials,
        version: &str,
        digest: &str,
        state: BaseState,
        key_block: [u8; 32],
        escrow: Option<Zeroizing<[u8; 32]>>,
    ) -> Result<Vec<u8>, String> {
        SyncBase {
            version: version.to_owned(),
            digest: digest.to_owned(),
            key_block,
            state,
            write_key: escrow,
        }
        .seal(credentials, &self.data.vault_id)
    }

    /// The sealed base `base_file` if it belongs to checkpoint
    /// `(version, digest)`.
    fn checkpoint_base(
        &self,
        credentials: &VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
    ) -> Option<SyncBase> {
        base_file
            .and_then(|file| SyncBase::open(credentials, &self.data.vault_id, file))
            .filter(|base| checkpoint == (Some(base.version.as_str()), Some(base.digest.as_str())))
    }

    /// What this device last synchronized, from the sealed sync base
    /// `base_file` of checkpoint `(version, digest)`. The base opens with the
    /// data key and authenticates the key block synchronized with it, so a
    /// local credential change is told apart from a missing base. A
    /// rotation's interim base is a change made here.
    pub(crate) fn sync_provenance(
        &self,
        credentials: &VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
    ) -> Provenance {
        match self.checkpoint_base(credentials, base_file, checkpoint) {
            None => Provenance::Unknown,
            Some(base)
                if base.write_key.is_none()
                    && Some(base.key_block) == current_key_block(credentials) =>
            {
                Provenance::Synced(base.state.revision)
            }
            Some(_) => Provenance::ChangedHere,
        }
    }

    /// The sync base for this unchanged local state, if the cloud chain
    /// (`snapshot` and `records`) opens to exactly it under this session's own
    /// key block: the same data key and wrapping, revision and contents. A
    /// position is never guessed, because other devices verify every
    /// record's chain position. Blobs the records reference must already be
    /// local, as they are for a state equal to the chain's.
    pub(crate) fn verified_cloud_base(
        &self,
        credentials: &VaultCredentials,
        snapshot: &[u8],
        records: &[Vec<u8>],
    ) -> Option<BaseState> {
        let (data, position, key) = self.open_chain(credentials, snapshot, records, &[]).ok()?;
        let same_key = matches!(
            (key_block(&key), key_block(credentials)),
            (Some(cloud), Some(local)) if cloud.digest() == local.digest()
        );
        (same_key
            && data.revision == self.data.revision
            && super::conflicts::equivalent(&self.data, &data))
        .then(|| BaseState::of(self, position))
    }

    /// The previous write key a rotation's base (`base_file`, opened under
    /// this session) escrows, which the server still expects until a full
    /// snapshot under the new data key replaces it.
    pub(crate) fn escrowed_write_key(
        &self,
        credentials: &VaultCredentials,
        base_file: Option<&[u8]>,
    ) -> Option<Zeroizing<[u8; 32]>> {
        base_file
            .and_then(|file| SyncBase::open(credentials, &self.data.vault_id, file))
            .and_then(|base| base.write_key)
    }

    /// After a data-key rotation committed (`old` held the previous data
    /// key): if this vault is on a sync server, the base beside `path`
    /// keeps the previous write key under the new credentials, so the next
    /// full snapshot can prove it and replace it (docs/sync-deltas.md).
    pub(crate) fn carry_write_key(&self, old: &VaultCredentials, credentials: &VaultCredentials) {
        if same_data_key(old, credentials) {
            return;
        }
        let Ok(path) = self.store_path() else { return };
        let Ok(Some(binding)) = crate::cloud::binding(&path) else {
            return;
        };
        let Some(version) = binding.version else {
            return;
        };
        let vault_id = self.data.vault_id;
        let previous =
            crate::cloud::read_base(&path).and_then(|file| SyncBase::open(old, &vault_id, &file));
        // The cloud still holds the previous key block (and, after a rotation
        // that never reached it, the write key escrowed before that).
        let Some(cloud_block) = previous
            .as_ref()
            .map(|base| base.key_block)
            .or_else(|| current_key_block(old))
        else {
            return;
        };
        let Some(key) = previous
            .and_then(|base| base.write_key)
            .or_else(|| write_key(old, &vault_id).ok())
        else {
            return;
        };
        let base = SyncBase {
            version,
            digest: binding.digest.unwrap_or_else(|| "0".repeat(64)),
            key_block: cloud_block,
            state: BaseState {
                position: Position {
                    anchor: [0; 32],
                    last: [0; 32],
                    seq: 0,
                    delta_bytes: 0,
                    anchor_bytes: 0,
                },
                revision: 0,
                next_item_id: 0,
                commit: None,
            },
            write_key: Some(key),
        };
        if let Ok(sealed) = base.seal(credentials, &vault_id) {
            let _ = crate::file::write_private(&crate::cloud::base_path(&path), &sealed, true);
        }
    }

    /// Prepares the upload of this (committed, changed) state. `base_file`
    /// is the sealed sync base, `checkpoint` the binding's version and
    /// digest, and `local` the version and size of the local snapshot that
    /// holds this state. A delta is built from the transactions committed
    /// since the base, and only while the chain stays short.
    pub(crate) fn prepare_sync_upload(
        &self,
        credentials: &VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
        local: (&str, usize),
    ) -> Outgoing {
        let full = self.sync_base_at_anchor(local.0, local.1);
        // A rotation's escrowed write key is read from any base that opens:
        // the server holds it until a snapshot under the new key replaces it.
        let escrowed = self.escrowed_write_key(credentials, base_file);
        let current = write_key(credentials, &self.data.vault_id).ok();
        let write = match (escrowed, current) {
            (Some(previous), Some(current)) => Some(WriteKeys {
                authorize: previous,
                replace: Some(current),
            }),
            (None, Some(current)) => Some(WriteKeys {
                authorize: current,
                replace: None,
            }),
            (_, None) => None,
        };
        let delta = self
            .checkpoint_base(credentials, base_file, checkpoint)
            .filter(|base| {
                base.write_key.is_none()
                    && Some(base.key_block) == current_key_block(credentials)
                    && base.state.revision < self.data.revision
                    && base.state.next_item_id <= self.data.next_item_id
            })
            .and_then(|base| self.encode_delta(credentials, base.state).ok().flatten());
        Outgoing { delta, full, write }
    }

    /// The delta from `base` to this state: every item a transaction
    /// committed since `base` touched (from the local log, not by comparing
    /// vaults). `None` when the log no longer holds those transactions.
    fn encode_delta(
        &self,
        credentials: &VaultCredentials,
        base: BaseState,
    ) -> Result<Option<OutgoingDelta>, VaultError> {
        let Some(since) = base.commit else {
            return Ok(None);
        };
        let Some(touched) = self.store.changed_since(since)? else {
            return Ok(None);
        };
        let blobs = self.store.blob_dir(credentials)?;
        let mut staged = empty(
            self.data.vault_id,
            self.data.revision,
            self.data.next_item_id,
        );
        let mut removed = Vec::new();
        for id in touched {
            match self.data.items.get(&id) {
                Some(item) => {
                    staged.items.insert(id, item.clone());
                }
                // An item created after the base and removed again never
                // reached the cloud.
                None if id.0 < base.next_item_id => removed.push(id),
                None => {}
            }
        }
        let references: BTreeSet<BlobRef> = staged
            .items
            .values()
            .flat_map(|item| &item.attachments)
            .filter_map(|attachment| attachment.content.reference())
            .collect();
        let ids: Vec<BlobId> = references
            .iter()
            .map(|reference| reference.id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if ids.len() > MAX_BLOBS {
            return Ok(None);
        }
        let record = persistence::encode_sync_record(&staged, &removed, &blobs)?;
        let position = base.position;
        let header = header(
            &self.data.vault_id,
            position.seq + 1,
            &position.anchor,
            &position.last,
            &ids,
        );
        let mut plain = SecretBuffer::with_capacity(PREFIX + record.len() + DELTA_PAD_FLOOR);
        plain.extend_from_slice(&base.revision.to_be_bytes());
        plain.extend_from_slice(&summary(
            &self.data.vault_id,
            self.data.revision,
            self.data.next_item_id,
            self.data
                .items
                .iter()
                .map(|(id, item)| (id.0, item.revision)),
        ));
        plain.extend_from_slice(&record);
        drop(record);
        pad(&mut plain, header.len() + SEAL, DELTA_PAD_FLOOR);
        if !position.room_for(header.len() + SEAL + plain.len()) {
            return Ok(None);
        }
        let key = sync_key(credentials, Purpose::SyncDelta, &self.data.vault_id)
            .map_err(VaultError::Persistence)?;
        let mut bytes = header.clone();
        bytes.extend(seal_storage(&key, &header, &plain).map_err(VaultError::Persistence)?);
        let after = BaseState::of(self, position.after(&bytes));
        Ok(Some(OutgoingDelta {
            bytes,
            blobs: references.into_iter().collect(),
            after,
        }))
    }

    /// The blobs among `ids` that this vault's storage does not hold.
    pub(crate) fn missing_blobs(
        &self,
        credentials: &VaultCredentials,
        ids: &BTreeSet<BlobId>,
    ) -> Result<Vec<BlobId>, VaultError> {
        let blobs = self.store.blob_dir(credentials)?;
        Ok(ids
            .iter()
            .filter(|id| !blobs.contains(id))
            .copied()
            .collect())
    }

    /// Stores sealed blobs received from the server. Each is verified
    /// against its ID; the commit that follows must reference it.
    fn import_blobs(&self, blobs: &[(BlobId, Vec<u8>)]) -> Result<(), VaultError> {
        for (id, sealed) in blobs {
            let size = (sealed.len() as u64)
                .checked_sub(persistence::BLOB_OVERHEAD)
                .ok_or_else(|| VaultError::Persistence("invalid attachment blob".into()))?;
            self.import_blob(&BlobRef { id: *id, size }, sealed)?;
        }
        Ok(())
    }

    /// Applies delta `records` that follow this device's synchronized state:
    /// the sealed `base_file` for `checkpoint`, or the local snapshot itself
    /// (version and size `local`) when the records start at it. `blobs` are
    /// the sealed blobs they need that this device lacked. The caller has
    /// checked that the local snapshot is unchanged since that checkpoint.
    pub(crate) fn apply_cloud_deltas(
        &mut self,
        credentials: &mut VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
        local: (&str, usize),
        records: &[Vec<u8>],
        blobs: &[(BlobId, Vec<u8>)],
    ) -> Result<Applied, ChainError> {
        let base = self
            .checkpoint_base(credentials, base_file, checkpoint)
            .filter(|base| {
                base.write_key.is_none()
                    && Some(base.key_block) == current_key_block(credentials)
                    && base.state.revision == self.data.revision
                    && base.state.next_item_id == self.data.next_item_id
            });
        let position = match base {
            Some(base) => base.state.position,
            None => Position::anchor(local.0, local.1).ok_or(ChainError::Gap)?,
        };
        self.import_blobs(blobs)?;
        let blob_dir = self.store.blob_dir(credentials)?;
        let (mut overlay, position, revision, next_item_id) =
            fold(&self.data, credentials, &blob_dir, position, records)?;
        let selected = overlay.selected();
        let mut staged = empty(self.data.vault_id, revision, next_item_id);
        staged.items = std::mem::take(&mut overlay.items);
        let encoded = persistence::encode_document(&self.data, Some((&staged, &selected)));
        overlay.items = std::mem::take(&mut staged.items);
        let mut plaintext = encoded?;
        persistence::validate_encrypted_size(
            plaintext.len(),
            0,
            persistence::active_vault_limit(),
            "vault",
        )?;
        let mut candidate = credentials.clone();
        let bytes = try_encrypt_file_in_place(&mut candidate, std::mem::take(&mut *plaintext))
            .map_err(|e| ChainError::Rejected(e.to_string()))?;
        let digest = crate::cloud::digest(&bytes);
        let staging = self.store.adopt(overlay.items.values_mut(), &candidate)?;
        let result = match &self.store {
            VaultStore::Log(_) => {
                // Transaction storage replaces its committed state and caches
                // these bytes as its snapshot (docs/storage-log.md).
                let mut full = empty(self.data.vault_id, revision, next_item_id);
                full.items = self
                    .data
                    .items
                    .iter()
                    .filter(|(id, _)| !selected.contains(id))
                    .map(|(id, item)| (*id, item.clone()))
                    .collect();
                full.items
                    .extend(overlay.items.iter().map(|(id, item)| (*id, item.clone())));
                self.store
                    .replace(&self.data, &full, &bytes, &mut candidate)
            }
            _ => Err(VaultError::Persistence(
                "Only saved vaults can synchronize".into(),
            )),
        };
        drop(staging);
        if result.as_ref().map_or_else(|e| e.committed(), |_| true) {
            let ids = selected.len();
            let changes = (ids <= 256).then(|| {
                let mut public: Vec<usize> =
                    selected.iter().filter_map(|id| id.public().ok()).collect();
                public.sort_unstable();
                (self.data.revision, revision, public)
            });
            adopt(&mut self.data, overlay, revision, next_item_id);
            for item in self.data.items.values_mut() {
                if let Some(duo) = &mut item.duo {
                    duo.review_key.zeroize();
                }
            }
            self.metadata.duo_session.zeroize();
            self.metadata.changes = changes;
            *credentials = candidate;
        }
        result?;
        Ok(Applied {
            digest,
            base: BaseState::of(self, position),
        })
    }

    /// Decrypts a full chain (anchor snapshot and every delta) into the
    /// state it describes, its position, and the session credentials with
    /// the anchor's key block adopted. A credential change travels only in
    /// the anchor (deltas carry no key block), so whatever persists or
    /// re-encrypts this state must use the returned credentials, exactly as
    /// [`Vault::apply_cloud`] does for a bare snapshot.
    fn open_chain(
        &self,
        credentials: &VaultCredentials,
        snapshot: &[u8],
        records: &[Vec<u8>],
        blobs: &[(BlobId, Vec<u8>)],
    ) -> Result<(VaultData, Position, VaultCredentials), String> {
        let mut key = credentials.clone();
        let plaintext = decrypt_file(&mut key, snapshot).map_err(|_| sync::ROTATED_ELSEWHERE)?;
        let mut data = persistence::decode_document(&plaintext).map_err(|e| e.to_string())?;
        drop(plaintext);
        if data.vault_id != self.vault_id() {
            return Err("Cloud update has the wrong encrypted vault identity".into());
        }
        let anchor = Position::anchor(&crate::cloud::version(snapshot), snapshot.len())
            .expect("a SHA-256 version");
        self.import_blobs(blobs).map_err(|e| e.to_string())?;
        let blob_dir = self.store.blob_dir(&key).map_err(|e| e.to_string())?;
        let (overlay, position, revision, next_item_id) =
            fold(&data, &key, &blob_dir, anchor, records).map_err(|error| match error {
                ChainError::Gap => "Cloud changes failed verification (a missing, reordered, \
                                   modified or foreign record, or other credentials); local \
                                   vault preserved"
                    .to_owned(),
                ChainError::Rejected(message) => message,
            })?;
        adopt(&mut data, overlay, revision, next_item_id);
        Ok((data, position, key))
    }

    /// The cloud state of a full chain as one portable encrypted snapshot,
    /// for conflict review and recovery copies.
    pub(crate) fn materialize_cloud(
        &self,
        credentials: &VaultCredentials,
        snapshot: &[u8],
        records: &[Vec<u8>],
        blobs: &[(BlobId, Vec<u8>)],
    ) -> Result<Vec<u8>, String> {
        if records.is_empty() {
            return Ok(snapshot.to_vec());
        }
        let (data, _, mut key) = self.open_chain(credentials, snapshot, records, blobs)?;
        let mut plaintext = persistence::encode_document(&data, None).map_err(|e| e.to_string())?;
        persistence::validate_encrypted_size(
            plaintext.len(),
            0,
            persistence::active_vault_limit(),
            "vault",
        )
        .map_err(|e| e.to_string())?;
        try_encrypt_file_in_place(&mut key, std::mem::take(&mut *plaintext))
            .map_err(|e| e.to_string())
    }

    /// Applies a full chain with the same freshness rule as a snapshot
    /// ([`Vault::apply_cloud`]): it must advance the authenticated revision.
    pub(crate) fn apply_cloud_chain(
        &mut self,
        credentials: &mut VaultCredentials,
        snapshot: &[u8],
        records: &[Vec<u8>],
        blobs: &[(BlobId, Vec<u8>)],
    ) -> Result<Applied, String> {
        if records.is_empty() {
            self.apply_cloud(credentials, snapshot)?;
            let base = self
                .sync_base_at_anchor(&crate::cloud::version(snapshot), snapshot.len())
                .expect("a SHA-256 version");
            return Ok(Applied {
                digest: crate::cloud::digest(snapshot),
                base,
            });
        }
        let (data, position, mut key) = self.open_chain(credentials, snapshot, records, blobs)?;
        sync::check_fresh(&self.data, &data)?;
        let mut plaintext = persistence::encode_document(&data, None).map_err(|e| e.to_string())?;
        persistence::validate_encrypted_size(
            plaintext.len(),
            0,
            persistence::active_vault_limit(),
            "vault",
        )
        .map_err(|e| e.to_string())?;
        let bytes = try_encrypt_file_in_place(&mut key, std::mem::take(&mut *plaintext))
            .map_err(|e| e.to_string())?;
        self.persist_cloud_data(credentials, data, key, &bytes)
            .map_err(|e| e.to_string())?;
        Ok(Applied {
            digest: crate::cloud::digest(&bytes),
            base: BaseState::of(self, position),
        })
    }
}

#[cfg(test)]
#[path = "sync_delta_tests.rs"]
mod tests;
