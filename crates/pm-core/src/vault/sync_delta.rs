//! Encrypted delta sync records and the local sync base (docs/sync-deltas.md).
//!
//! A delta carries the items that changed since the state a device last
//! synchronized, sealed under a key derived from the vault key and chained to
//! the full snapshot it follows, so the server stores it opaquely and cannot
//! reorder, drop, splice or replay records without detection.
use super::*;
use crate::encryption::{Purpose, key_block, open_storage, seal_storage, subkey};
use std::collections::BTreeSet;

const DELTA_MAGIC: &[u8; 4] = b"PMSD";
const BASE_MAGIC: &[u8; 4] = b"PMSB";
/// Format 2: keys are subkeys of the vault's data key (encryption format 3).
const FORMAT: u8 = 2;
const SUMMARY_KEY: &str = "password-manager 2026-12 sync state summary v1";
const TOKEN_KEY: &str = "password-manager 2026-12 local sync state token v1";
/// Cleartext delta header (the AEAD associated data): magic, format, three
/// reserved bytes, vault ID, sequence, anchor and previous-record digests.
const HEADER: usize = 4 + 4 + 16 + 4 + 32 + 32;
/// Nonce and tag.
const SEAL: usize = 40;
/// base_revision and summary before the record in the plaintext.
const PREFIX: usize = 8 + 32;
/// A client uploads a full snapshot instead of a delta once the chain holds
/// this many records (the server refuses more than 64).
const SOFT_CHAIN: u32 = 32;

/// Where a synchronized state sits in the cloud chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Position {
    /// BLAKE3 of the anchor snapshot's ciphertext.
    anchor: [u8; 32],
    /// BLAKE3 of the last delta record, or the anchor digest.
    last: [u8; 32],
    seq: u32,
    delta_bytes: u64,
    anchor_bytes: u64,
}

impl Position {
    /// The position of a full snapshot with this hex digest and size.
    pub(crate) fn anchor(digest: &str, len: usize) -> Option<Self> {
        let anchor: [u8; 32] = hex::decode(digest).ok()?.try_into().ok()?;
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
            last: *blake3::hash(record).as_bytes(),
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

/// A synchronized state: where it is in the chain and what it contained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BaseState {
    position: Position,
    revision: u64,
    next_item_id: u64,
    /// `(item ID, item revision)`, ascending by ID.
    items: Vec<(u64, u64)>,
}

impl BaseState {
    fn of(data: &VaultData, position: Position) -> Self {
        Self {
            position,
            revision: data.revision,
            next_item_id: data.next_item_id,
            items: listing(data),
        }
    }
}

/// The sealed local sync base: a [`BaseState`] for the checkpoint
/// `(version, digest)` it was written with, and the digest of the key block
/// the cloud held at that checkpoint. Any other checkpoint makes it stale,
/// and a stale or unreadable base only costs a full transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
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

fn listing(data: &VaultData) -> Vec<(u64, u64)> {
    data.items
        .iter()
        .map(|(id, item)| (id.0, item.revision))
        .collect()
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

fn header(vault_id: &[u8; 16], seq: u32, anchor: &[u8; 32], prev: &[u8; 32]) -> [u8; HEADER] {
    let mut header = [0u8; HEADER];
    header[..4].copy_from_slice(DELTA_MAGIC);
    header[4] = FORMAT;
    header[8..24].copy_from_slice(vault_id);
    header[24..28].copy_from_slice(&seq.to_be_bytes());
    header[28..60].copy_from_slice(anchor);
    header[60..92].copy_from_slice(prev);
    header
}

/// Whether `record` could be a delta record of this format (never a vault).
pub(crate) fn is_delta(record: &[u8]) -> bool {
    record.len() >= HEADER + SEAL + PREFIX && record.starts_with(DELTA_MAGIC)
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

impl SyncBase {
    pub(crate) fn seal(
        &self,
        credentials: &VaultCredentials,
        vault_id: &[u8; 16],
    ) -> Result<Vec<u8>, String> {
        let version: [u8; 16] = hex::decode(&self.version)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or("invalid sync version")?;
        let digest: [u8; 32] = hex::decode(&self.digest)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or("invalid sync digest")?;
        let state = &self.state;
        let mut plain = Zeroizing::new(Vec::with_capacity(200 + state.items.len() * 4));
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
        let version = hex::encode(take::<16>(&mut bytes)?);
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
        let mut items = Vec::with_capacity(usize::try_from(count).ok()?.min(1 << 20));
        let mut id = 0u64;
        for _ in 0..count {
            id = id.checked_add(take_varint(&mut bytes)?)?;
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
/// `live` (whose revision is the position's). Returns the final position,
/// revision and next item ID.
fn fold(
    live: &VaultData,
    credentials: &VaultCredentials,
    mut position: Position,
    records: &[Vec<u8>],
) -> Result<(Overlay, Position, u64, u64), ChainError> {
    let key =
        sync_key(credentials, Purpose::SyncDelta, &live.vault_id).map_err(|_| ChainError::Gap)?;
    let mut overlay = Overlay::default();
    let (mut revision, mut next_item_id) = (live.revision, live.next_item_id);
    for record in records {
        if !is_delta(record) {
            return Err(ChainError::Gap);
        }
        let expected = header(
            &live.vault_id,
            position.seq + 1,
            &position.anchor,
            &position.last,
        );
        if record[..HEADER] != expected {
            return Err(ChainError::Gap);
        }
        let plain =
            open_storage(&key, &record[..HEADER], &record[HEADER..]).ok_or(ChainError::Gap)?;
        let base_revision = u64::from_be_bytes(plain[..8].try_into().expect("prefix"));
        let expected_summary: [u8; 32] = plain[8..PREFIX].try_into().expect("prefix");
        let (mut delta, removed) =
            persistence::decode_sync_record(&plain[PREFIX..], live.vault_id)?;
        drop(plain);
        if base_revision != revision
            || delta.revision <= revision
            || delta.next_item_id < next_item_id
        {
            return Err(ChainError::Rejected(
                "Cloud change does not follow this vault's revision".into(),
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

/// The local state after applying cloud records. Returned whenever the
/// replacement committed (it is then active), even if its durability could
/// not be confirmed: an `Err` from an apply always means nothing was replaced.
pub(crate) struct Applied {
    /// What the sync checkpoint records for the local state now committed:
    /// its [`Vault::state_token`] (or, after a full chain, the digest of
    /// the cloud snapshot it installed).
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
    /// at the full snapshot with this digest and size.
    pub(crate) fn sync_base_at_anchor(&self, digest: &str, len: usize) -> Option<BaseState> {
        Position::anchor(digest, len).map(|position| BaseState::of(&self.data, position))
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

    /// The delta record that uploads this (committed, changed) state, and
    /// the base it leaves. `base_file` is the sealed sync base and
    /// `checkpoint` the binding's version and digest. A delta is derived only
    /// from a base that belongs to the checkpoint, only while the local state
    /// descends from the base's (the manifest's synced marker names the
    /// base's history: item revisions alone cannot tell a restored older
    /// layout, edited since, from one that went on from the base), and only
    /// while the chain stays short; otherwise the state travels as a full
    /// snapshot.
    pub(crate) fn prepare_sync_upload(
        &self,
        credentials: &VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
    ) -> Option<(Vec<u8>, BaseState)> {
        self.checkpoint_base(credentials, base_file, checkpoint)
            .filter(|base| {
                Some(base.key_block) == current_key_block(credentials)
                    && Some(base.history) == self.store.synced()
                    && base.state.revision < self.data.revision
                    && base.state.next_item_id <= self.data.next_item_id
            })
            .and_then(|base| self.encode_delta(credentials, base.state).ok().flatten())
    }

    fn encode_delta(
        &self,
        credentials: &VaultCredentials,
        base: BaseState,
    ) -> Result<Option<(Vec<u8>, BaseState)>, VaultError> {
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
        let record = persistence::encode_sync_record(&staged, &removed)?;
        let mut plain = Zeroizing::new(Vec::with_capacity(PREFIX + record.len()));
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
        let position = base.position;
        if !position.room_for(HEADER + SEAL + plain.len()) {
            return Ok(None);
        }
        let key = sync_key(credentials, Purpose::SyncDelta, &self.data.vault_id)
            .map_err(VaultError::Persistence)?;
        let header = header(
            &self.data.vault_id,
            position.seq + 1,
            &position.anchor,
            &position.last,
        );
        let mut bytes = header.to_vec();
        bytes.extend(seal_storage(&key, &header, &plain).map_err(VaultError::Persistence)?);
        let after = BaseState::of(&self.data, position.after(&bytes));
        Ok(Some((bytes, after)))
    }

    /// Applies delta `records` that follow this device's synchronized state:
    /// the sealed `base_file` for `checkpoint`, or the local snapshot itself
    /// (digest and size `local`) when the records start at it. The caller
    /// has checked that the local snapshot is unchanged since that checkpoint.
    pub(crate) fn apply_cloud_deltas(
        &mut self,
        credentials: &mut VaultCredentials,
        base_file: Option<&[u8]>,
        checkpoint: (Option<&str>, Option<&str>),
        anchor: Option<(&str, usize)>,
        records: &[Vec<u8>],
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
        let (mut overlay, position, revision, next_item_id) =
            fold(&self.data, credentials, position, records)?;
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
        let result = self
            .store
            .apply(&self.data, &staged, &selected, &mut candidate);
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
            base: BaseState::of(&self.data, position),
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
    ) -> Result<(VaultData, Position, VaultCredentials), String> {
        let mut key = credentials.clone();
        let plaintext = decrypt_file(&mut key, snapshot).map_err(|_| sync::ROTATED_ELSEWHERE)?;
        let mut data = persistence::decode_document(&plaintext).map_err(|e| e.to_string())?;
        drop(plaintext);
        if data.vault_id != self.vault_id() {
            return Err("Cloud update has the wrong encrypted vault identity".into());
        }
        let anchor = Position::anchor(&crate::cloud::digest(snapshot), snapshot.len())
            .expect("a BLAKE3 digest");
        let (overlay, position, revision, next_item_id) = fold(&data, credentials, anchor, records)
            .map_err(|error| match error {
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
    ) -> Result<Vec<u8>, String> {
        if records.is_empty() {
            return Ok(snapshot.to_vec());
        }
        let (data, _, mut key) = self.open_chain(credentials, snapshot, records)?;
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
    ) -> Result<Applied, String> {
        if records.is_empty() {
            let unconfirmed = self.apply_cloud_snapshot(credentials, snapshot)?;
            let digest = crate::cloud::digest(snapshot);
            let base = self
                .sync_base_at_anchor(&digest, snapshot.len())
                .expect("a BLAKE3 digest");
            return Ok(Applied {
                digest,
                base,
                unconfirmed,
            });
        }
        let (data, position, mut key) = self.open_chain(credentials, snapshot, records)?;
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
        let unconfirmed = commit_status(self.persist_cloud_data(credentials, data, key, &bytes))
            .map_err(|e| e.to_string())?;
        Ok(Applied {
            digest: crate::cloud::digest(&bytes),
            base: BaseState::of(&self.data, position),
            unconfirmed,
        })
    }
}

#[cfg(test)]
#[path = "sync_delta_tests.rs"]
mod tests;
