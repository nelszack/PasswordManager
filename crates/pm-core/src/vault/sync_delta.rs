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
    DELTA_PAD_FLOOR, Purpose, key_block, open_storage, pad, seal_storage, subkey, unpadded_len,
};
use persistence::{BlobDir, BlobId, BlobRef};
use std::collections::BTreeSet;
use std::sync::Arc;

const DELTA_MAGIC: &[u8; 4] = b"PMSD";
const BASE_MAGIC: &[u8; 4] = b"PMSB";
/// Format 3: versions are SHA-256 record digests (the server's versions),
/// the header lists the referenced blobs, and the plaintext is padded.
const FORMAT: u8 = 3;
const SUMMARY_KEY: &str = "password-manager 2026-12 sync state summary v1";
const TOKEN_KEY: &str = "password-manager 2026-12 local sync state token v1";
/// Fixed part of the cleartext delta header (all of it AEAD associated
/// data): magic, format, three reserved bytes, vault ID, sequence, anchor
/// and previous-record versions, and the number of blob IDs that follow.
const FIXED: usize = 4 + 4 + 16 + 4 + 32 + 32 + 2;
/// Nonce and tag.
const SEAL: usize = 40;
/// base_revision and summary before the record in the plaintext.
const PREFIX: usize = 8 + 32;
/// The most blobs one delta may reference (the server's limit too).
const MAX_BLOBS: usize = crate::cloud::MAX_DELTA_BLOBS;
/// The largest delta record a client sends (the server's limit too): a
/// larger change travels as a full snapshot.
pub(crate) const MAX_DELTA: u64 = 16 << 20;
/// A client uploads a full snapshot instead of a delta once the chain holds
/// this many records (the server refuses more than 2,048). The byte bounds
/// of [`Position::room_for`] keep a chain cheaper to download than its
/// anchor long before that.
const SOFT_CHAIN: u32 = 1024;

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
    /// download (short, and its deltas well below one full snapshot) and
    /// within what the server accepts.
    fn room_for(&self, len: usize) -> bool {
        let len = len as u64;
        self.seq < SOFT_CHAIN
            && len <= MAX_DELTA
            && len <= self.anchor_bytes / 4
            && self.delta_bytes + len <= self.anchor_bytes / 2
    }
}

/// A synchronized state: where it is in the chain, its revision, and the
/// revision of each item it held (the next delta carries the items whose
/// revision differs, whatever storage did in between).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BaseState {
    position: Position,
    revision: u64,
    next_item_id: u64,
    /// `(item ID, item revision)`, ascending by ID.
    items: Vec<(u64, u64)>,
}

impl BaseState {
    fn of(vault: &Vault, position: Position) -> Self {
        Self {
            position,
            revision: vault.data.revision,
            next_item_id: vault.data.next_item_id,
            items: vault
                .data
                .items
                .iter()
                .map(|(id, item)| (id.0, item.revision))
                .collect(),
        }
    }
}

/// The sealed local sync base: a [`BaseState`] for the checkpoint
/// `(version, digest)` it was written with, and the digest of the key block
/// the cloud held at that checkpoint. Any other checkpoint makes it stale,
/// and a stale or unreadable base only costs a full transfer.
///
/// After a data-key rotation the base is resealed under the new data key,
/// still naming the cloud's previous key block, so a merge reads it as a
/// credential change made here and it is never a delta base.
#[derive(Clone, Debug)]
pub(crate) struct SyncBase {
    version: String,
    digest: String,
    /// Authenticated: the sealing key is derived from it and the data key.
    key_block: [u8; 32],
    /// The local storage history of the synchronized state. A delta is
    /// derived only while the manifest's synced marker names it, that is,
    /// while the local state descends from this one.
    history: [u8; 32],
    state: BaseState,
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

/// The local base binds the key block the cloud held at its checkpoint: the
/// sealing key is derived from it. Only a base for the session's own key
/// block is used for deltas (which carry no key block), so after a
/// credential change the next upload is a full snapshot that carries the new
/// key block to the cloud anchor (and to devices that download it). The base
/// never decides which credentials a merge keeps: the key block's credential
/// generation does ([`crate::encryption::KeyChoice`]).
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

/// The ID the sync server names write key `key` by (`PM-Write-Key-Id`): the
/// first 8 bytes, in hex, of the SHA-256 of the SHA-256 it stores.
pub(crate) fn write_key_id(key: &[u8; 32]) -> String {
    let stored = crate::cloud::version_of(key);
    hex::encode(&crate::cloud::version_of(&stored)[..8])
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
        let mut plain = Zeroizing::new(Vec::with_capacity(256 + 4 * state.items.len()));
        plain.extend_from_slice(&version);
        plain.extend_from_slice(&digest);
        plain.extend_from_slice(&self.history);
        plain.extend_from_slice(&state.position.anchor);
        plain.extend_from_slice(&state.position.last);
        plain.extend_from_slice(&state.position.seq.to_be_bytes());
        for value in [
            state.position.delta_bytes,
            state.position.anchor_bytes,
            state.revision,
            state.next_item_id,
            state.items.len() as u64,
        ] {
            plain.extend_from_slice(&value.to_be_bytes());
        }
        let mut previous = 0;
        for &(id, revision) in &state.items {
            put_varint(&mut plain, id - previous);
            put_varint(&mut plain, revision);
            previous = id;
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
        let history = take::<32>(&mut bytes)?;
        let anchor = take::<32>(&mut bytes)?;
        let last = take::<32>(&mut bytes)?;
        let seq = u32::from_be_bytes(take(&mut bytes)?);
        let mut numbers = [0u64; 5];
        for value in &mut numbers {
            *value = u64::from_be_bytes(take(&mut bytes)?);
        }
        let [delta_bytes, anchor_bytes, revision, next_item_id, count] = numbers;
        // Every entry takes at least two bytes, so the file bounds the count.
        if count > (bytes.len() / 2) as u64 {
            return None;
        }
        let mut items = Vec::with_capacity(count as usize);
        let mut id = 0u64;
        for _ in 0..count {
            // Strictly ascending: every ID after the first is larger.
            let step = take_varint(&mut bytes)?;
            if step == 0 && !items.is_empty() {
                return None;
            }
            id = id.checked_add(step)?;
            items.push((id, take_varint(&mut bytes)?));
        }
        bytes.is_empty().then_some(Self {
            version,
            digest,
            key_block,
            history,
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
                items,
            },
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

/// The write keys an upload may present: this data key's, and those of
/// earlier data keys the vault keeps (newest first), one of which the
/// server may still hold after a rotation (docs/sync-deltas.md).
pub(crate) struct WriteKeys {
    current: Zeroizing<[u8; 32]>,
    older: Vec<Zeroizing<[u8; 32]>>,
}

impl WriteKeys {
    pub(crate) fn new(current: Zeroizing<[u8; 32]>, older: Vec<Zeroizing<[u8; 32]>>) -> Self {
        let older = older.into_iter().filter(|key| **key != *current).collect();
        Self { current, older }
    }
    /// This data key's write key.
    pub(crate) fn current(&self) -> &[u8; 32] {
        &self.current
    }
    /// The key with ID `id`, if this vault holds it.
    pub(crate) fn find(&self, id: &str) -> Option<&[u8; 32]> {
        std::iter::once(&self.current)
            .chain(&self.older)
            .map(|key| &**key)
            .find(|key| write_key_id(key) == id)
    }
    /// Whether any key but the current one could authorize an upload.
    pub(crate) fn has_older(&self) -> bool {
        !self.older.is_empty()
    }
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
    pub write: Option<WriteKeys>,
}

/// The local state after applying cloud records. Returned whenever the
/// replacement committed (it is then active), even if its durability could
/// not be confirmed: an `Err` from an apply always means nothing was replaced.
pub(crate) struct Applied {
    /// What the sync checkpoint records for the local state now committed:
    /// its [`Vault::state_token`].
    pub digest: String,
    pub base: BaseState,
    /// Why the committed replacement may not survive a crash (a directory
    /// sync failed), if so. Report it, but never undo or repeat the apply.
    pub unconfirmed: Option<String>,
}

/// Splits a replacement's result into committed (with any durability
/// warning) and not replaced.
pub(super) fn commit_status(result: Result<(), VaultError>) -> Result<Option<String>, VaultError> {
    match result {
        Ok(()) => Ok(None),
        Err(error) if error.committed() => Ok(Some(error.to_string())),
        Err(error) => Err(error),
    }
}

impl Vault {
    /// Identifies this committed state for cloud sync's change detection:
    /// BLAKE3 (its own context) over the [`summary`] of the vault identity,
    /// revision, next item ID and every item's revision, the session's key
    /// block digest, and the storage history of the commit (authenticated in
    /// the manifest, advanced by every commit). Counters alone could repeat
    /// for different contents, for example after restoring an older copy of
    /// the layout and editing it; the history never does. Cheap: no snapshot
    /// is read or materialized, and nothing beyond the summary is hashed.
    pub(crate) fn state_token(&self) -> String {
        let (key_block, history) = self.store.sync_identity();
        let summary = summary(
            &self.data.vault_id,
            self.data.revision,
            self.data.next_item_id,
            self.data
                .items
                .iter()
                .map(|(id, item)| (id.0, item.revision)),
        );
        let mut hasher = blake3::Hasher::new_derive_key(TOKEN_KEY);
        hasher.update(&summary);
        hasher.update(key_block.as_ref().unwrap_or(&[0; 32]));
        hasher.update(history.as_ref().unwrap_or(&[0; 32]));
        hasher.finalize().to_hex().to_string()
    }

    /// The sync base to keep for this state if a sync leaves it synchronized
    /// at the full snapshot with this version and size.
    pub(crate) fn sync_base_at_anchor(&self, version: &str, len: usize) -> Option<BaseState> {
        Position::anchor(version, len).map(|position| BaseState::of(self, position))
    }

    /// Seals `state`, whose local storage history is `history`, as the base
    /// of checkpoint `(version, digest)`, at which the cloud held the key
    /// block with digest `key_block`.
    pub(crate) fn seal_sync_base(
        &self,
        credentials: &VaultCredentials,
        version: &str,
        digest: &str,
        (state, history): (BaseState, [u8; 32]),
        key_block: [u8; 32],
    ) -> Result<Vec<u8>, String> {
        SyncBase {
            version: version.to_owned(),
            digest: digest.to_owned(),
            key_block,
            history,
            state,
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

    /// The write keys an upload of this session's state may present.
    pub(crate) fn sync_write_keys(&self, credentials: &VaultCredentials) -> Option<WriteKeys> {
        let current = write_key(credentials, &self.data.vault_id).ok()?;
        let older = self.store.write_keys().ok()?;
        Some(WriteKeys::new(current, older))
    }

    /// Records that the sync server holds the write key with ID `id`: the
    /// next commit drops the earlier write keys this makes unnecessary.
    pub(crate) fn confirm_write_key(&self, id: &str) {
        self.store.confirm_write_key(id);
    }

    /// The upload of this (committed, changed) state: the delta record and
    /// the base it leaves, and the write keys either it or a full snapshot
    /// needs. `base_file` is the sealed sync base and `checkpoint` the
    /// binding's version and digest. A delta carries what changed since the
    /// base, only from a base that belongs to the checkpoint, only while the
    /// local state descends from the base's (the manifest's synced marker
    /// names the base's history: item revisions alone cannot tell a restored
    /// older layout, edited since, from one that went on from the base), and
    /// only while the chain stays cheap to download;
    /// otherwise the state travels as a full snapshot.
    pub(crate) fn prepare_sync_upload(
        &self,
        credentials: &VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
    ) -> Outgoing {
        let write = self.sync_write_keys(credentials);
        let delta = self
            .checkpoint_base(credentials, base_file, checkpoint)
            .filter(|base| {
                Some(base.key_block) == current_key_block(credentials)
                    && Some(base.history) == self.store.synced()
                    && base.state.revision < self.data.revision
                    && base.state.next_item_id <= self.data.next_item_id
            })
            .and_then(|base| self.encode_delta(credentials, base.state).ok().flatten());
        Outgoing { delta, write }
    }

    /// The delta from `base` to this state: every item whose revision
    /// differs from the base's (item revisions only grow, and IDs are never
    /// reused), and a deletion for every base item that is gone. Storage
    /// history is not consulted, so a compaction in between costs nothing.
    fn encode_delta(
        &self,
        credentials: &VaultCredentials,
        base: BaseState,
    ) -> Result<Option<OutgoingDelta>, VaultError> {
        let blobs = self.store.blob_dir(credentials)?;
        let mut staged = empty(
            self.data.vault_id,
            self.data.revision,
            self.data.next_item_id,
        );
        let mut removed = Vec::new();
        let mut old = base.items.iter().copied().peekable();
        for (id, item) in &self.data.items {
            while let Some((gone, _)) = old.next_if(|(old_id, _)| *old_id < id.0) {
                removed.push(ItemId(gone));
            }
            match old.next_if(|(old_id, _)| *old_id == id.0) {
                Some((_, revision)) if revision == item.revision => {}
                _ => {
                    staged.items.insert(*id, item.clone());
                }
            }
        }
        removed.extend(old.map(|(id, _)| ItemId(id)));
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
    /// the sealed `base_file` for `checkpoint`, or, without a usable base,
    /// the full cloud snapshot with version and size `anchor` when the
    /// records start at it (the cached portable snapshot of this state, whose
    /// authenticated cache record names its version: nothing is read or
    /// hashed). `blobs` are the sealed blobs they need that this device
    /// lacked. The caller has checked that the vault and its checkpoint are
    /// unchanged since the sync read them.
    pub(crate) fn apply_cloud_deltas(
        &mut self,
        credentials: &mut VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
        anchor: Option<(&str, usize)>,
        records: &[Vec<u8>],
        blobs: &[(BlobId, Vec<u8>)],
    ) -> Result<Applied, ChainError> {
        let base = self
            .checkpoint_base(credentials, base_file, checkpoint)
            .filter(|base| {
                Some(base.key_block) == current_key_block(credentials)
                    && Some(base.history) == self.store.history()
                    && base.state.revision == self.data.revision
                    && base.state.next_item_id == self.data.next_item_id
            });
        let position = match base {
            Some(base) => base.state.position,
            None => anchor
                .and_then(|(digest, len)| Position::anchor(digest, len))
                .ok_or(ChainError::Gap)?,
        };
        self.import_blobs(blobs)?;
        let blob_dir = self.store.blob_dir(credentials)?;
        let (mut overlay, position, revision, next_item_id) =
            fold(&self.data, credentials, &blob_dir, position, records)?;
        // One storage transaction, like a local edit: only the changed items
        // are written, and the commit is atomic (nothing is replaced unless
        // the manifest naming it is). The portable snapshot is materialized
        // only if a later sync needs it.
        let selected = overlay.selected();
        let mut staged = empty(self.data.vault_id, revision, next_item_id);
        staged.items = std::mem::take(&mut overlay.items);
        let mut candidate = credentials.clone();
        // Incoming attachments become pending blobs of this store, published
        // under the lock before the record that names them; the guard drops
        // whatever this attempt did not publish.
        let staging = self.store.adopt(staged.items.values_mut(), &candidate)?;
        let received = Received::step(checkpoint.0, &hex::encode(position.last));
        let result = self
            .store
            .apply(&self.data, &staged, &selected, received, &mut candidate);
        drop(staging);
        overlay.items = std::mem::take(&mut staged.items);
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
        let unconfirmed = commit_status(result)?;
        Ok(Applied {
            digest: self.state_token(),
            base: BaseState::of(self, position),
            unconfirmed,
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
        received: Option<Received>,
    ) -> Result<Applied, String> {
        if records.is_empty() {
            let unconfirmed = self.apply_cloud_snapshot(credentials, snapshot, received)?;
            let base = self
                .sync_base_at_anchor(&crate::cloud::version(snapshot), snapshot.len())
                .expect("a SHA-256 version");
            return Ok(Applied {
                digest: self.state_token(),
                base,
                unconfirmed,
            });
        }
        let (data, position, mut key) = self.open_chain(credentials, snapshot, records, blobs)?;
        sync::check_fresh(&self.data, &data)?;
        sync::check_cloud_key(credentials, &key)?;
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
        let unconfirmed =
            commit_status(self.persist_cloud_data(credentials, data, key, &bytes, Some(received)))
                .map_err(|e| e.to_string())?;
        Ok(Applied {
            digest: self.state_token(),
            base: BaseState::of(self, position),
            unconfirmed,
        })
    }
}

#[cfg(test)]
#[path = "sync_delta_tests.rs"]
mod tests;
