use super::*;

mod log;
pub use log::LogStore;
pub(crate) use log::Received;
pub(super) use log::ScoreGuard;
pub(crate) use log::blobs::BLOB_OVERHEAD;
#[cfg(feature = "fuzzing")]
pub(super) use log::blobs::fuzz as fuzz_attachment_blobs;
pub(crate) use log::blobs::{BlobDir, BlobId, BlobRef, Staging};
/// Storage fault injection for hosts' tests (mobile).
#[cfg(test)]
pub(super) use log::{
    bytes_written, compact_frames, fail_next_sync_of, snapshot_work, spill_frames,
    take_durability_events, take_reference_scans, with_lock_attempts, with_storage_fault,
    with_trace,
};

/// New saves always use schema 3. Schema 2 remains readable for existing
/// vaults, encrypted backups, and synced snapshots.
const DOCUMENT_VERSION: u16 = 3;
const MIN_DOCUMENT_VERSION: u16 = 2;
#[derive(Debug, Clone, PartialEq)]
pub enum VaultStore {
    Detached,
    Memory,
    /// Authenticated transaction storage, the only local format
    /// (docs/storage-log.md). It holds the unlocked session's cached
    /// credentials for snapshot materialization; they drop with the vault.
    Log(Box<LogStore>),
}
/// A decoded vault document; `A` is how attachments are encoded: inline
/// content in portable documents, blob references in storage records.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultDocument<A> {
    schema_version: u16,
    vault_id: [u8; 16],
    next_item_id: u64,
    revision: u64,
    items: Vec<ItemDocument<A>>,
}
#[derive(Serialize)]
struct VaultDocumentRef<'a> {
    schema_version: u16,
    vault_id: [u8; 16],
    next_item_id: u64,
    revision: u64,
    items: DocumentItems<'a>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryDocument {
    name: String,
    username: Option<String>,
    password: SecretString,
    url: Option<String>,
    notes: Option<SecretString>,
    created: Timestamp,
    modified: Timestamp,
}
#[derive(Serialize)]
struct EntryDocumentRef<'a> {
    name: &'a str,
    username: Option<&'a str>,
    password: &'a SecretString,
    url: Option<&'a str>,
    notes: Option<&'a SecretString>,
    created: &'a Timestamp,
    modified: &'a Timestamp,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ItemDocument<A> {
    id: ItemId,
    revision: u64,
    entry: EntryDocument,
    metadata: EntryMetadata,
    history: Vec<PasswordRevision>,
    authenticator: Option<SecretString>,
    duo: Option<DuoCredentials>,
    lifecycle: Lifecycle,
    #[serde(default = "Vec::new")]
    attachments: Vec<A>,
}
#[derive(Serialize)]
struct ItemDocumentRef<'a> {
    id: ItemId,
    revision: u64,
    entry: EntryDocumentRef<'a>,
    metadata: &'a EntryMetadata,
    history: &'a [PasswordRevision],
    authenticator: Option<&'a SecretString>,
    duo: Option<&'a DuoCredentials>,
    lifecycle: &'a Lifecycle,
    attachments: AttachmentsRef<'a>,
}

/// A portable attachment: its content inline as MessagePack `bin`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortableAttachment {
    name: String,
    added: Timestamp,
    #[serde(with = "attachments::raw_bytes")]
    data: attachments::AttachmentBytes,
}
/// A stored attachment: the reference to its blob (docs/storage-log.md).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAttachment {
    name: String,
    added: Timestamp,
    #[serde(with = "blob_id")]
    blob: BlobId,
    size: u64,
}
/// A blob ID as 32-byte MessagePack `bin`.
mod blob_id {
    use serde::{Deserializer, Serializer, de};
    pub fn serialize<S: Serializer>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        struct Id;
        impl de::Visitor<'_> for Id {
            type Value = [u8; 32];
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 32-byte attachment blob ID")
            }
            fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<[u8; 32], E> {
                value
                    .try_into()
                    .map_err(|_| E::invalid_length(value.len(), &self))
            }
        }
        deserializer.deserialize_bytes(Id)
    }
}
/// Turns a decoded attachment into the in-memory one.
trait AttachmentDocument {
    fn attachment(self, blobs: Option<&std::sync::Arc<BlobDir>>) -> Result<Attachment, VaultError>;
}
impl AttachmentDocument for PortableAttachment {
    fn attachment(self, _: Option<&std::sync::Arc<BlobDir>>) -> Result<Attachment, VaultError> {
        Ok(Attachment::inline(self.name, self.added, self.data))
    }
}
impl AttachmentDocument for StoredAttachment {
    fn attachment(self, blobs: Option<&std::sync::Arc<BlobDir>>) -> Result<Attachment, VaultError> {
        let blobs = blobs.ok_or_else(|| {
            VaultError::Validation("attachment references need a vault's blob storage".into())
        })?;
        Ok(Attachment {
            name: self.name,
            added: self.added,
            content: attachments::Content::Stored(
                BlobRef {
                    id: self.blob,
                    size: self.size,
                },
                blobs.clone(),
            ),
        })
    }
}

/// How a document encodes attachments.
#[derive(Clone, Copy)]
pub(super) enum Encoding<'a> {
    /// Content inline, read from its blob while encoding (portable
    /// snapshots, backups, sync records).
    Portable,
    /// References to blobs of this directory (storage records). Content that
    /// is not stored there is an error: callers adopt it before committing.
    Stored(&'a BlobDir),
    /// Inline with empty content, to size a portable item without reading
    /// any blob; [`portable_attachment_extra`] adds the content's bytes.
    Sizing,
}
thread_local! {
    /// The first attachment error of the current encoding, reported instead
    /// of the serializer's generic one.
    static ENCODING_ERROR: std::cell::RefCell<Option<VaultError>> =
        const { std::cell::RefCell::new(None) };
}
/// Run an encoding, returning the attachment error that stopped it, if any.
pub(super) fn encoding<T>(encode: impl FnOnce() -> Result<T, VaultError>) -> Result<T, VaultError> {
    ENCODING_ERROR.with_borrow_mut(Option::take);
    let result = encode();
    match ENCODING_ERROR.with_borrow_mut(Option::take) {
        Some(error) if result.is_err() => Err(error),
        _ => result,
    }
}
fn encoding_failed<E: serde::ser::Error>(error: VaultError) -> E {
    let message = error.to_string();
    ENCODING_ERROR.with_borrow_mut(|slot| {
        slot.get_or_insert(error);
    });
    E::custom(message)
}
#[derive(Clone, Copy)]
struct AttachmentsRef<'a> {
    list: &'a [Attachment],
    encoding: Encoding<'a>,
}
impl Serialize for AttachmentsRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        #[derive(Serialize)]
        struct Inline<'a> {
            name: &'a str,
            added: &'a Timestamp,
            #[serde(with = "serde_bytes_ref")]
            data: &'a [u8],
        }
        #[derive(Serialize)]
        struct Stored<'a> {
            name: &'a str,
            added: &'a Timestamp,
            #[serde(with = "blob_id")]
            blob: &'a BlobId,
            size: u64,
        }
        let mut sequence = serializer.serialize_seq(Some(self.list.len()))?;
        for attachment in self.list {
            let (name, added) = (attachment.name.as_str(), &attachment.added);
            match self.encoding {
                Encoding::Portable => attachment
                    .content
                    .with_plaintext(|data| {
                        sequence.serialize_element(&Inline { name, added, data })
                    })
                    .map_err(encoding_failed)??,
                Encoding::Sizing => sequence.serialize_element(&Inline {
                    name,
                    added,
                    data: &[],
                })?,
                Encoding::Stored(blobs) => match &attachment.content {
                    attachments::Content::Stored(reference, stored) if stored.same_store(blobs) => {
                        sequence.serialize_element(&Stored {
                            name,
                            added,
                            blob: &reference.id,
                            size: reference.size,
                        })?
                    }
                    _ => {
                        return Err(encoding_failed(VaultError::Persistence(
                            "attachment content was not stored in this vault before saving".into(),
                        )));
                    }
                },
            }
        }
        sequence.end()
    }
}
/// `bin` for a borrowed slice (a plain slice would be an integer array).
mod serde_bytes_ref {
    pub fn serialize<S: serde::Serializer>(
        value: &&[u8],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }
}
/// Bytes a portable attachment of `size` adds to its [`Encoding::Sizing`]
/// form: the content and the wider `bin` length prefix.
pub(super) fn portable_attachment_extra(size: u64) -> u64 {
    let prefix = match size {
        0..256 => 2,
        256..65_536 => 3,
        _ => 5,
    };
    size + prefix - 2
}
/// Serialize the ordered overlay directly. No full-vault reference map or
/// document vector is needed; the staged records win duplicate IDs.
struct DocumentItems<'a> {
    live: &'a VaultData,
    overlay: Option<(&'a VaultData, &'a HashSet<ItemId>)>,
    encoding: Encoding<'a>,
}
impl Serialize for DocumentItems<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let selected = self.overlay.map(|(_, selected)| selected);
        let staged = self.overlay.map(|(data, _)| &data.items);
        let removed = selected.map_or(0, |ids| {
            ids.iter()
                .filter(|id| self.live.items.contains_key(id))
                .count()
        });
        let added = staged.map_or(0, |items| {
            items
                .keys()
                .filter(|id| {
                    selected.is_some_and(|ids| ids.contains(id))
                        || !self.live.items.contains_key(id)
                })
                .count()
        });
        let mut sequence =
            serializer.serialize_seq(Some(self.live.items.len() - removed + added))?;
        let mut live = self
            .live
            .items
            .iter()
            .filter(|(id, _)| selected.is_none_or(|ids| !ids.contains(id)))
            .peekable();
        let mut staged = staged.into_iter().flat_map(|items| items.iter()).peekable();
        loop {
            let next = match (live.peek(), staged.peek()) {
                (Some((left, _)), Some((right, _))) if left < right => live.next(),
                (Some((left, _)), Some((right, _))) => {
                    if left == right {
                        live.next();
                    }
                    staged.next()
                }
                (Some(_), None) => live.next(),
                (None, Some(_)) => staged.next(),
                (None, None) => break,
            };
            if let Some((id, item)) = next {
                sequence.serialize_element(&item_ref(*id, item, self.encoding))?;
            }
        }
        sequence.end()
    }
}
fn item_ref<'a>(id: ItemId, item: &'a Item, encoding: Encoding<'a>) -> ItemDocumentRef<'a> {
    let e = &item.entry;
    ItemDocumentRef {
        id,
        revision: item.revision,
        entry: EntryDocumentRef {
            name: &e.name,
            username: e.username.as_deref(),
            password: &e.password,
            url: e.url.as_deref(),
            notes: e.notes.as_ref(),
            created: &e.created,
            modified: &e.modified,
        },
        metadata: &item.metadata,
        history: &item.history,
        authenticator: item.authenticator.as_ref().map(|a| &a.configuration),
        duo: item.duo.as_ref().map(|d| &d.credentials),
        lifecycle: &item.lifecycle,
        attachments: AttachmentsRef {
            list: &item.attachments,
            encoding,
        },
    }
}
pub(super) fn encode_document(
    data: &VaultData,
    overlay: Option<(&VaultData, &HashSet<ItemId>)>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    // Reserve the expected size once: growing would copy and wipe every
    // intermediate buffer, and the drop-time wipe covers the whole capacity.
    // The hint comes from this document's own lengths, so it stays a close
    // upper bound whatever was encoded before. Staged replacements are counted
    // twice, which at worst over-reserves by the staged items' size.
    let capacity = encoded_size_hint(data)
        .saturating_add(overlay.map_or(0, |(staged, _)| encoded_size_hint(staged)));
    let mut bytes = SecretBuffer::with_capacity(capacity);
    encoding(|| write_document(&mut bytes, data, overlay))?;
    Ok(bytes.into_inner())
}
/// A close upper estimate of the named MessagePack document size, from
/// lengths only (no plaintext is read or copied). Only sizes a buffer.
pub(super) fn encoded_size_hint(data: &VaultData) -> usize {
    // A MessagePack string, binary, or array header plus its payload.
    fn sized(len: usize) -> usize {
        len + match len {
            0..32 => 1,
            32..256 => 2,
            256..65_536 => 3,
            _ => 5,
        }
    }
    fn text(value: Option<&str>) -> usize {
        value.map_or(1, |value| sized(value.len()))
    }
    // Map headers, field names, and scalar values of `ItemDocumentRef`, its
    // entry, metadata (the longest kind name), and an active lifecycle, with
    // 64-bit integers at their widest. Nested records add their own names.
    const ITEM: usize = 264;
    const TRASHED: usize = 32;
    const FIELD: usize = 20;
    const REVISION: usize = 18;
    const ATTACHMENT: usize = 17;
    const DUO: usize = 28;
    let mut total: usize = 128;
    for item in data.items.values() {
        let e = &item.entry;
        let m = &item.metadata;
        total = total
            .saturating_add(ITEM)
            .saturating_add(sized(e.name.len()))
            .saturating_add(text(e.username.as_deref()))
            .saturating_add(sized(e.password.expose().len()))
            .saturating_add(text(e.url.as_deref()))
            .saturating_add(text(e.notes.as_ref().map(SecretString::expose)))
            .saturating_add(sized(e.created.len()))
            .saturating_add(sized(e.modified.len()))
            .saturating_add(text(m.password_changed.as_deref().map(String::as_str)));
        if let Lifecycle::Trashed { deleted_at } = &item.lifecycle {
            total = total
                .saturating_add(TRASHED)
                .saturating_add(sized(deleted_at.len()));
        }
        for value in m.additional_urls.iter().chain(&m.tags) {
            total = total.saturating_add(sized(value.len()));
        }
        for field in &m.custom_fields {
            total = total
                .saturating_add(FIELD)
                .saturating_add(sized(field.name.len()))
                .saturating_add(sized(field.value.expose().len()));
        }
        for revision in &item.history {
            total = total
                .saturating_add(REVISION)
                .saturating_add(sized(revision.password.expose().len()))
                .saturating_add(sized(revision.changed.len()));
        }
        for attachment in &item.attachments {
            total = total
                .saturating_add(ATTACHMENT)
                .saturating_add(sized(attachment.name.len()))
                .saturating_add(sized(attachment.added.len()))
                .saturating_add(sized(
                    usize::try_from(attachment.content.size()).unwrap_or(usize::MAX),
                ));
        }
        if let Some(authenticator) = &item.authenticator {
            total = total.saturating_add(sized(authenticator.configuration.expose().len()));
        }
        if let Some(duo) = &item.duo {
            let c = &duo.credentials;
            total = total
                .saturating_add(DUO)
                .saturating_add(sized(c.host.len()))
                .saturating_add(sized(c.akey.len()))
                .saturating_add(sized(c.pkey.len()))
                .saturating_add(sized(c.private_key.expose().len()));
        }
    }
    total
}
fn write_document(
    out: &mut SecretBuffer,
    data: &VaultData,
    overlay: Option<(&VaultData, &HashSet<ItemId>)>,
) -> Result<(), VaultError> {
    let (next_item_id, revision) = overlay
        .map_or((data.next_item_id, data.revision), |(staged, _)| {
            (staged.next_item_id, staged.revision)
        });
    let document = VaultDocumentRef {
        schema_version: DOCUMENT_VERSION,
        vault_id: data.vault_id,
        next_item_id,
        revision,
        items: DocumentItems {
            live: data,
            overlay,
            encoding: Encoding::Portable,
        },
    };
    // Named fields preserve the durable schema independently of Rust field order.
    rmp_serde::encode::write_named(out, &document)
        .map_err(|e| VaultError::Persistence(format!("could not encode vault document: {e}")))
}
/// Decode a portable document; attachments stay inline until a commit
/// stores them.
pub(super) fn decode_document(bytes: &[u8]) -> Result<VaultData, VaultError> {
    let document: VaultDocument<PortableAttachment> =
        rmp_serde::from_slice(bytes).map_err(|e| {
            VaultError::Validation(format!("authenticated vault document is invalid: {e}"))
        })?;
    document_data(document, None)
}
/// Validate a decoded document (portable documents and storage records,
/// whose attachments reference `blobs`).
fn document_data<A: AttachmentDocument>(
    document: VaultDocument<A>,
    blobs: Option<&std::sync::Arc<BlobDir>>,
) -> Result<VaultData, VaultError> {
    if !(MIN_DOCUMENT_VERSION..=DOCUMENT_VERSION).contains(&document.schema_version) {
        return Err(VaultError::Validation("unsupported vault document schema; export development vaults with their original binary".into()));
    }
    if document.vault_id == [0; 16] {
        return Err(VaultError::Validation(
            "vault document identity cannot be zero".into(),
        ));
    }
    if document.revision > MAX_ITEM_ID {
        return Err(VaultError::Validation(
            "vault revision exceeds the supported range".into(),
        ));
    }
    let mut data = VaultData {
        name_order: query::CachedNameOrder::default(),
        list_results: list_cache::CachedResults::default(),
        search_columns: query::CachedColumns::default(),
        items: BTreeMap::new(),
        vault_id: document.vault_id,
        next_item_id: document.next_item_id,
        revision: document.revision,
    };
    for item in document.items {
        let id = item.id.public()?;
        if item.revision == 0 || item.revision > MAX_ITEM_ID {
            return Err(VaultError::Validation(
                "item revision must be a positive safe integer".into(),
            ));
        }
        if let Some(ref credentials) = item.duo {
            crate::duo::validate_credentials(credentials)?;
        }
        let attachments = item
            .attachments
            .into_iter()
            .map(|attachment| attachment.attachment(blobs))
            .collect::<Result<Vec<_>, _>>()?;
        attachments::check_stored(&attachments)?;
        let authenticator = item
            .authenticator
            .as_ref()
            .map(|a| Authenticator::parse(a))
            .transpose()?;
        let e = item.entry;
        let entry = VaultEntry {
            id,
            name: e.name,
            username: e.username,
            password: e.password,
            url: e.url,
            notes: e.notes,
            created: e.created,
            modified: e.modified,
        };
        let value = Item {
            revision: item.revision,
            history: item.history,
            authenticator: authenticator.map(Box::new),
            duo: item.duo.map(|credentials| {
                Box::new(DuoRecord {
                    credentials,
                    review_key: None,
                })
            }),
            lifecycle: item.lifecycle,
            attachments,
            ..Item::new(entry, item.metadata)
        };
        if data.items.insert(item.id, value).is_some() {
            return Err(VaultError::Validation(
                "duplicate item ID in vault document".into(),
            ));
        }
    }
    let highest = data.items.keys().next_back().map_or(0, |id| id.0);
    if data.next_item_id == 0 || data.next_item_id <= highest || data.next_item_id > MAX_ITEM_ID + 1
    {
        return Err(VaultError::Validation(
            "invalid next item ID in vault document".into(),
        ));
    }
    Ok(data)
}
/// Cloud delta records (crates/pm-core/src/vault/sync_delta.rs) reuse the transaction
/// record encoding: complete changed items plus explicit deletions.
/// A cloud delta record: changed items with attachments as references to
/// blobs of `blobs`, which travel separately (docs/sync-deltas.md).
pub(super) fn encode_sync_record(
    data: &VaultData,
    removed: &[ItemId],
    blobs: &BlobDir,
) -> Result<SecretBuffer, VaultError> {
    log::encode_record(
        data.vault_id,
        data.next_item_id,
        data.revision,
        DocumentItems {
            live: data,
            overlay: None,
            encoding: Encoding::Stored(blobs),
        },
        removed,
    )
}
pub(super) fn decode_sync_record(
    plain: &[u8],
    vault_id: [u8; 16],
    blobs: &std::sync::Arc<BlobDir>,
) -> Result<(VaultData, Vec<ItemId>), VaultError> {
    log::decode_sync_record(plain, vault_id, blobs)
}
impl VaultStore {
    /// Where scores computed for this vault's passwords are kept, if anywhere.
    pub(super) fn strength_file(&self, vault_id: [u8; 16]) -> Option<strength::StrengthFile> {
        match self {
            Self::Log(store) => store.strength_file(vault_id),
            Self::Memory | Self::Detached => None,
        }
    }
    /// Plaintext bytes staged in the session's blob handles (current and
    /// next data key), for tests that check nothing outlives an attempt.
    #[cfg(test)]
    pub(super) fn staged_bytes(&self) -> usize {
        match self {
            Self::Log(store) => store.staged_bytes(),
            _ => 0,
        }
    }
    /// Whether a new data key's blob handle is held for a coming commit.
    #[cfg(test)]
    pub(super) fn holds_next_blobs(&self) -> bool {
        matches!(self, Self::Log(store) if store.holds_next_blobs())
    }
    pub(super) fn commit_overlay(
        &self,
        live: &VaultData,
        staged: &VaultData,
        selected: &HashSet<ItemId>,
        credentials: &mut VaultCredentials,
    ) -> Result<(), VaultError> {
        if !matches!(self, Self::Memory) && credentials.is_locked() {
            return Err(VaultError::Locked);
        }
        self.persist(
            live,
            Some((staged, selected)),
            credentials,
            active_vault_limit(),
        )
    }
    /// Confirm a later save could write its replacement file, without
    /// rewriting the vault: a fresh encryption nonce would change the file
    /// digest and make cloud sync see a local edit. The probe is as large as
    /// the vault plus headroom and is flushed to disk, so a nearly full disk
    /// fails here, before work that cannot be repeated (a Duo activation).
    pub(super) fn check_writable(&self) -> Result<(), VaultError> {
        const HEADROOM: u64 = 64 * 1024;
        match self {
            Self::Memory => Ok(()),
            Self::Detached => Err(VaultError::Persistence("vault has no durable store".into())),
            Self::Log(store) => run_blocking_io(|| {
                let failed = |e: std::io::Error| {
                    VaultError::Persistence(format!("vault directory is not writable: {e}"))
                };
                let path = store.path();
                let directory = path.parent().expect("vault paths have a parent");
                let mut left = store.footprint() + HEADROOM;
                let mut probe = NamedTempFile::new_in(directory).map_err(failed)?;
                let chunk = [0u8; 64 * 1024];
                while left > 0 {
                    let len = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    probe.write_all(&chunk[..len]).map_err(failed)?;
                    left -= len as u64;
                }
                probe.as_file().sync_all().map_err(failed)
            }),
        }
    }
    /// Make every attachment of `items` a blob of this vault's storage under
    /// `credentials`, pending until the next commit publishes it. Memory
    /// vaults keep content inline. Every change that brings in content (an
    /// added attachment, an import, a cloud copy, a merge) passes through here
    /// before it commits.
    ///
    /// The returned guard owns what was staged: hold it until the commit has
    /// run. Dropping it, including on an error here (a blob that cannot be
    /// read for re-encryption) or a panic, drops every staged buffer.
    pub(super) fn adopt<'a>(
        &self,
        items: impl IntoIterator<Item = &'a mut Item>,
        credentials: &VaultCredentials,
    ) -> Result<Staging, VaultError> {
        let mut staging = Staging::default();
        let Self::Log(store) = self else {
            return Ok(staging);
        };
        let mut blobs = None;
        let adopted = items.into_iter().try_for_each(|item| {
            item.attachments.iter_mut().try_for_each(|attachment| {
                if blobs.is_none() {
                    let dir = store.blob_dir(credentials)?;
                    staging.cover(&dir);
                    blobs = Some(dir);
                }
                attachment.content.adopt(blobs.as_ref().expect("set above"))
            })
        });
        // A failed adoption abandons a new key's handle along with its content.
        adopted.inspect_err(|_| store.discard_next_blobs())?;
        Ok(staging)
    }
    /// The session's blob directory (transaction storage only).
    pub(super) fn blob_dir(
        &self,
        credentials: &VaultCredentials,
    ) -> Result<std::sync::Arc<BlobDir>, VaultError> {
        match self {
            Self::Log(store) => store.blob_dir(credentials),
            _ => Err(VaultError::Persistence(
                "Only saved vaults can synchronize".into(),
            )),
        }
    }
    /// Sync write keys of earlier data keys, newest first (transaction
    /// storage only; see [`log::WriteKeys`]).
    pub(super) fn write_keys(&self) -> Result<Vec<Zeroizing<[u8; 32]>>, VaultError> {
        match self {
            Self::Log(store) => store.write_keys(),
            _ => Ok(Vec::new()),
        }
    }
    /// See [`LogStore::confirm_write_key`].
    pub(super) fn confirm_write_key(&self, id: &str) {
        if let Self::Log(store) = self {
            store.confirm_write_key(id);
        }
    }
    /// Store a sealed blob from another device of this vault (see
    /// [`Vault::import_blob`]).
    pub(super) fn import_blob(&self, reference: &BlobRef, sealed: &[u8]) -> Result<(), VaultError> {
        match self {
            Self::Log(store) => store.import_blob(reference, sealed),
            _ => Err(VaultError::Persistence("vault has no blob storage".into())),
        }
    }
    /// Memory stores keep nothing durable; a detached handle cannot be written.
    fn persist(
        &self,
        data: &VaultData,
        overlay: Option<(&VaultData, &HashSet<ItemId>)>,
        credentials: &mut VaultCredentials,
        max_bytes: u64,
    ) -> Result<(), VaultError> {
        match self {
            Self::Memory => Ok(()),
            Self::Detached => Err(VaultError::Persistence("vault has no durable store".into())),
            Self::Log(store) => {
                let change = match overlay {
                    Some((staged, selected)) => log::Change::Overlay(staged, selected),
                    None => log::Change::Replace(data, None),
                };
                store.commit(data, change, credentials, max_bytes)
            }
        }
    }
    /// The manifest of a saved vault.
    pub(super) fn path(&self) -> Option<std::path::PathBuf> {
        match self {
            Self::Log(store) => Some(store.path()),
            _ => None,
        }
    }
    /// Replace the committed state with a complete document; `snapshot` is
    /// its portable encrypted form.
    /// `applied` if it is the cloud's own state (not a merge that is still
    /// to be uploaded).
    pub(super) fn replace(
        &self,
        live: &VaultData,
        data: &VaultData,
        snapshot: &[u8],
        applied: Option<Option<log::Received>>,
        credentials: &mut VaultCredentials,
    ) -> Result<(), VaultError> {
        match self {
            Self::Log(store) => store.commit(
                live,
                match applied {
                    Some(received) => log::Change::Adopt(data, snapshot, received),
                    None => log::Change::Replace(data, Some(snapshot)),
                },
                credentials,
                active_vault_limit(),
            ),
            _ => Err(VaultError::Persistence("vault has no durable store".into())),
        }
    }
    /// Applies cloud changes as one transaction: `staged` items replace the
    /// `selected` ones, and the revision moves to `staged`'s.
    pub(super) fn apply(
        &self,
        live: &VaultData,
        staged: &VaultData,
        selected: &HashSet<ItemId>,
        received: Option<log::Received>,
        credentials: &mut VaultCredentials,
    ) -> Result<(), VaultError> {
        match self {
            Self::Log(store) => store.commit(
                live,
                log::Change::Apply(staged, selected, received),
                credentials,
                active_vault_limit(),
            ),
            _ => Err(VaultError::Persistence("vault has no durable store".into())),
        }
    }
    fn log(&self) -> Result<&log::LogStore, VaultError> {
        match self {
            Self::Log(store) => Ok(store),
            _ => Err(VaultError::Persistence(
                "Only saved vaults can synchronize".into(),
            )),
        }
    }
    /// The digest of the session's key block, if this store has one.
    pub(super) fn key_digest(&self) -> Option<[u8; 32]> {
        self.log().ok()?.key_digest()
    }
    /// The storage history of the commit this session last observed.
    pub(super) fn history(&self) -> Option<[u8; 32]> {
        self.log().ok()?.history()
    }
    /// The manifest's synced marker ([`log::LogStore::synced`]).
    pub(super) fn synced(&self) -> Option<[u8; 32]> {
        self.log().ok()?.synced()
    }
    pub(super) fn received(&self) -> Option<log::Received> {
        self.log().ok()?.received()
    }
    /// See [`log::LogStore::mark_synced`].
    pub(super) fn mark_synced(
        &self,
        data: &VaultData,
        history: [u8; 32],
        beside: &[&fs::File],
    ) -> Result<bool, VaultError> {
        self.log()?.mark_synced(data, history, beside)
    }
    /// The session's key block digest and the storage history of the
    /// commit it last observed ([`log::LogStore::history`]).
    pub(super) fn sync_identity(&self) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        match self.log() {
            Ok(store) => (store.key_digest(), store.history()),
            Err(_) => (None, None),
        }
    }
    /// Where the vault's portable snapshot is cached (see
    /// [`log::LogStore::snapshot_file`]).
    pub(super) fn snapshot_file(&self) -> Result<std::path::PathBuf, VaultError> {
        Ok(self.log()?.snapshot_file())
    }
    pub(super) fn manifest_file(&self) -> Result<std::path::PathBuf, VaultError> {
        Ok(self.log()?.manifest_file())
    }
    pub(super) fn cached_snapshot(
        &self,
        data: &VaultData,
    ) -> Result<Option<([u8; 32], u64)>, VaultError> {
        self.log()?.cached_snapshot(data)
    }
    pub(super) fn snapshot_bytes(
        &self,
        data: &VaultData,
    ) -> Result<(Vec<u8>, [u8; 32]), VaultError> {
        self.log()?.snapshot_bytes(data)
    }
    pub(super) fn wipe(&self) {
        if let Self::Log(store) = self {
            store.wipe();
        }
    }
}
pub(super) fn active_vault_limit() -> u64 {
    #[cfg(test)]
    {
        TEST_MAX_VAULT_BYTES.get()
    }
    #[cfg(not(test))]
    {
        MAX_VAULT_BYTES
    }
}
impl Vault {
    /// Change the vault's credentials: the data key is rewrapped under
    /// `new_key` and only the small manifest is rewritten, so storage, sync
    /// anchors and passkey PINs stay valid. Anyone who already captured the
    /// data key keeps it; see [`Self::rotate_data_key`].
    pub fn rekey(
        &mut self,
        credentials: &mut VaultCredentials,
        new_key: PasswordType,
    ) -> Result<(), VaultError> {
        if !matches!(self.store, VaultStore::Memory) && credentials.is_locked() {
            return Err(VaultError::Locked);
        }
        if let PasswordType::Password(password) = &new_key {
            validate_new_password(password).map_err(|e| VaultError::Validation(e.into()))?;
        }
        let generated = match &new_key {
            PasswordType::Key(path) => Some(new_key_file_path(path)?),
            _ => None,
        };
        if let Some(path) = &generated {
            if path.exists() {
                return Err(VaultError::Conflict("new key file already exists".into()));
            }
            if let PasswordType::Key(key) = &new_key {
                let mut material = try_keyfile_master_key(key, true)?;
                material.zeroize();
            }
        }
        let result = crate::encryption::rewrap(credentials, &VaultCredentials::from(new_key))
            .and_then(|replacement| self.rekey_credentials(credentials, replacement));
        if result.as_ref().is_err_and(|e| !e.committed())
            && let Some(path) = generated
        {
            let _ = fs::remove_file(path);
        }
        result
    }
    /// Rotate the data key: a new random key wrapped under `credential`,
    /// which must be this vault's own password or key file, and every stored
    /// object rewritten under it. Revokes anyone holding the old data key from
    /// this device's storage and from snapshots made from now on; copies made
    /// before (backups, other devices, old server snapshots) keep the old key.
    pub fn rotate_data_key(
        &mut self,
        credentials: &mut VaultCredentials,
        credential: &PasswordType,
    ) -> Result<(), VaultError> {
        self.rotate_data_key_with(credentials, &VaultCredentials::Unlock(credential.clone()))
    }
    /// [`Self::rotate_data_key`] for credentials a host supplied, such as the
    /// contents of a picked key file.
    pub(crate) fn rotate_data_key_with(
        &mut self,
        credentials: &mut VaultCredentials,
        credential: &VaultCredentials,
    ) -> Result<(), VaultError> {
        if credentials.is_locked() {
            return Err(VaultError::Locked);
        }
        // The commit keeps the previous data key's sync write key in the
        // storage manifest's write-key history (docs/sync-deltas.md), and
        // refuses a change past its bound (the server may hold any key in
        // it) until a sync confirms one. Only a vault that is certainly on
        // no sync server restarts its history: an unreadable checkpoint
        // refuses the rotation rather than drop a key the server may hold.
        let checkpoint = match self.store.path() {
            Some(path) => crate::cloud::binding(&path).map_err(|error| {
                VaultError::Conflict(format!(
                    "{error}; repair or remove the sync checkpoint before rotating the data key"
                ))
            })?,
            None => None,
        };
        let rotated = crate::encryption::rotate(credentials, credential)?;
        match checkpoint {
            None => {
                let current = crate::vault::write_key(credentials, &self.data.vault_id)
                    .map_err(|_| VaultError::Locked)?;
                self.store
                    .confirm_write_key(&crate::vault::write_key_id(&current));
            }
            // The key the server last confirmed holding, from the durable
            // checkpoint, so a session opened after that sync still prunes
            // the keys older than it in this commit.
            Some(checkpoint) => {
                if let Some(installed) = &checkpoint.write_key {
                    self.store.confirm_write_key(installed);
                }
            }
        }
        self.rekey_credentials(credentials, rotated)
    }
    /// Commit session `replacement` (a rewrapped or rotated data key) as one
    /// revision. The store rewrites everything only when the data key changed.
    pub(crate) fn rekey_credentials(
        &mut self,
        credentials: &mut VaultCredentials,
        mut replacement: VaultCredentials,
    ) -> Result<(), VaultError> {
        if !matches!(self.store, VaultStore::Memory) && credentials.is_locked() {
            return Err(VaultError::Locked);
        }
        if !replacement.cached() {
            return Err(VaultError::Locked);
        }
        let next_revision = next_revision(self.data.revision)
            .ok_or_else(|| VaultError::Conflict("vault revision exhausted".into()))?;
        if matches!(self.store, VaultStore::Log(_))
            && !crate::encryption::same_data_key(credentials, &replacement)
        {
            return self.rotate_stored(credentials, replacement, next_revision);
        }
        let staged = VaultData {
            name_order: query::CachedNameOrder::default(),
            list_results: list_cache::CachedResults::default(),
            search_columns: query::CachedColumns::default(),
            items: BTreeMap::new(),
            vault_id: self.data.vault_id,
            next_item_id: self.data.next_item_id,
            revision: next_revision,
        };
        let result =
            self.store
                .commit_overlay(&self.data, &staged, &HashSet::new(), &mut replacement);
        if result.as_ref().map_or_else(|e| e.committed(), |_| true) {
            self.data.revision = next_revision;
            *credentials = std::mem::take(&mut replacement);
        }
        result
    }
    /// Commit a new data key: every attachment is re-encrypted as a blob
    /// under it (new IDs; the old blobs stay until the commit is durable) and
    /// everything else is rewritten in a new storage epoch.
    fn rotate_stored(
        &mut self,
        credentials: &mut VaultCredentials,
        mut replacement: VaultCredentials,
        revision: u64,
    ) -> Result<(), VaultError> {
        let mut data = VaultData::default();
        data.items = self.data.items.clone();
        data.vault_id = self.data.vault_id;
        data.next_item_id = self.data.next_item_id;
        data.revision = revision;
        let staging = self.store.adopt(data.items.values_mut(), &replacement)?;
        let VaultStore::Log(store) = &self.store else {
            unreachable!("only stored vaults rotate their blobs");
        };
        let result = store.commit(
            &self.data,
            log::Change::Replace(&data, None),
            &mut replacement,
            active_vault_limit(),
        );
        drop(staging);
        if result.as_ref().map_or_else(|e| e.committed(), |_| true) {
            let old = std::mem::replace(&mut self.data.items, std::mem::take(&mut data.items));
            for mut item in old.into_values() {
                item.wipe();
            }
            self.data.revision = revision;
            self.data.name_order.0.take();
            self.data.search_columns.0.take();
            self.data.list_results.clear();
            *credentials = replacement;
        }
        result
    }
    /// Store this vault as a new transaction-storage layout `filename` in
    /// `directory`, under `credentials` (supplied ones get a new data key).
    pub(crate) fn install_new(
        &mut self,
        directory: &Path,
        filename: &str,
        credentials: &mut VaultCredentials,
    ) -> Result<(), VaultError> {
        validate_vault_filename(filename)?;
        let mut candidate = credentials.clone();
        crate::encryption::ensure_session(&mut candidate)?;
        let (store, result) = log::create(
            directory,
            filename,
            &mut self.data,
            &candidate,
            log::Origin::New,
        );
        if let Some(store) = store {
            self.store = VaultStore::Log(Box::new(store));
            self.metadata.filename = filename.to_owned();
            *credentials = candidate;
        }
        result
    }
    /// Rewrite transaction storage as one fresh checkpoint, removing the
    /// superseded log.
    pub fn compact_storage(
        &mut self,
        credentials: &mut VaultCredentials,
    ) -> Result<(), VaultError> {
        match &self.store {
            VaultStore::Log(store) => store.commit(
                &self.data,
                log::Change::Compact,
                credentials,
                active_vault_limit(),
            ),
            _ => Ok(()),
        }
    }
    #[cfg(test)]
    pub(crate) fn uses_transaction_storage(&self) -> bool {
        matches!(self.store, VaultStore::Log(_))
    }
    /// How this vault is saved on disk (`pm storage status`).
    pub fn storage_status(&self) -> Result<crate::vault::StorageStatus, VaultError> {
        let VaultStore::Log(store) = &self.store else {
            return Err(VaultError::Persistence("vault has no durable store".into()));
        };
        let vault_file = store
            .path()
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (frames, footprint_bytes) = store.status()?;
        Ok(crate::vault::StorageStatus {
            vault_file,
            frames,
            footprint_bytes,
        })
    }
}
/// A vault in use is a manifest beside a storage directory, so its `.enc`
/// file alone holds no items and is refused.
pub(super) const MANIFEST_IMPORT: &str = "this file is only part of a vault: its items are in the \
folder beside it. Make an encrypted backup of that vault where it opens, then restore the backup \
here";

/// List opaque vault IDs without opening or decrypting their contents.
pub fn list_vaults() -> Result<Vec<String>, VaultError> {
    list_vaults_in(&data_dir())
}

fn list_vaults_in(directory: &Path) -> Result<Vec<String>, VaultError> {
    crate::file::list_vault_files(directory).map_err(|error| {
        VaultError::Persistence(format!("could not list vault directory: {error}"))
    })
}

/// Add a copy of the portable encrypted vault file at `path` to this device,
/// under a new vault ID. It is not decrypted: its own master password or key
/// file opens it later.
pub fn import_vault_file(path: &Path) -> Result<String, VaultError> {
    let bytes = crate::file::read_bounded_file(path, MAX_VAULT_BYTES)
        .map_err(|error| VaultError::InvalidInput(format!("could not read that file: {error}")))?;
    import_vault_bytes(&data_dir(), &bytes)
}

/// [`import_vault_file`] for bytes a host already read.
pub(super) fn import_vault_bytes(directory: &Path, bytes: &[u8]) -> Result<String, VaultError> {
    if crate::encryption::is_storage_manifest(bytes) {
        return Err(VaultError::InvalidInput(MANIFEST_IMPORT.into()));
    }
    if super::backup::is_backup(bytes) {
        return Err(VaultError::InvalidInput(
            "this file is an encrypted backup; restore it as a backup instead".into(),
        ));
    }
    crate::encryption::validate_vault_header(bytes)
        .map_err(|error| VaultError::InvalidInput(error.into()))?;
    let name = format!("{}.enc", hex::encode(rand::random::<[u8; 16]>()));
    crate::file::write_private(&directory.join(&name), bytes, false)
        .map_err(VaultError::Persistence)?;
    Ok(name)
}

pub fn validate_vault_filename(name: &str) -> Result<(), VaultError> {
    if name.is_empty()
        || !name.ends_with(".enc")
        || name.contains(['/', '\\', ':', '\0'])
        || Path::new(name).components().count() != 1
    {
        return Err(VaultError::InvalidInput(
            "vault ID must be a single .enc filename from `pm vaults`".into(),
        ));
    }
    Ok(())
}

/// Desktop lookup (CLI and server) in the data directory.
pub(super) fn lookup_vault(
    key_pass: &mut VaultCredentials,
    selected: Option<&str>,
) -> Result<Option<(String, Vault)>, VaultError> {
    lookup_vault_in(&data_dir(), key_pass, selected)
}

pub(super) fn lookup_vault_in(
    directory: &Path,
    key_pass: &mut VaultCredentials,
    selected: Option<&str>,
) -> Result<Option<(String, Vault)>, VaultError> {
    // Read the key file before the vault so its errors stay specific; its
    // digest is reused for every vault tried instead of reading it again.
    if let VaultCredentials::Unlock(PasswordType::Key(key)) = &*key_pass {
        *key_pass = VaultCredentials::KeyFile(Zeroizing::new(
            try_keyfile_master_key(key, false).map_err(VaultError::Persistence)?,
        ));
    }
    let keyfile = matches!(key_pass, VaultCredentials::KeyFile(_));
    let filename = match selected {
        Some(name) => {
            validate_vault_filename(name)?;
            name.to_owned()
        }
        None => {
            let names = list_vaults_in(directory)?;
            match names.as_slice() {
                [] => return Ok(None),
                [name] => name.clone(),
                many if keyfile => {
                    // A key file opens exactly one vault; find it instead of asking.
                    // A wrong key is expected for the others, but any other problem
                    // (unreadable file, identity mismatch, damage) is the real answer.
                    let mut other_problem = None;
                    for name in many {
                        let mut candidate = key_pass.clone();
                        let opened = validate_vault_filename(name).and_then(|()| {
                            open_vault_file(directory, name.clone(), &mut candidate)
                        });
                        match opened {
                            Ok(Some(found)) => {
                                *key_pass = candidate;
                                return Ok(Some(found));
                            }
                            Err(error)
                                if other_problem.is_none() && error != VaultError::WrongKey =>
                            {
                                other_problem = Some(error);
                            }
                            _ => {}
                        }
                    }
                    return Err(other_problem.unwrap_or_else(|| {
                        VaultError::Validation(
                            "this key file does not open any vault on this device".into(),
                        )
                    }));
                }
                _ => {
                    return Err(VaultError::InvalidInput(
                        "several vaults exist; choose which one to open".into(),
                    ));
                }
            }
        }
    };
    open_vault_file(directory, filename, key_pass)
}

/// Open one named vault file.
fn open_vault_file(
    directory: &Path,
    filename: String,
    key_pass: &mut VaultCredentials,
) -> Result<Option<(String, Vault)>, VaultError> {
    let contents = read_vault_contents(directory, &filename)?;
    let mut candidate = key_pass.clone();
    let vault = open_vault_contents(directory, &filename, &contents, &mut candidate)?;
    *key_pass = candidate;
    Ok(Some((filename, vault)))
}

/// Read a vault's file (its manifest, or a portable snapshot not yet opened) once: a regular
/// file, never a symlink, at most `MAX_VAULT_BYTES`. Hosts that inspect the
/// header before unlocking (mobile key files and biometrics) pass these same
/// bytes to [`open_vault_contents`] instead of reading the file again.
pub(super) fn read_vault_contents(
    directory: &Path,
    filename: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    validate_vault_filename(filename)?;
    let path = directory.join(filename);
    let metadata = fs::symlink_metadata(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            VaultError::NotFound(format!("vault {filename:?} does not exist"))
        } else {
            VaultError::Persistence(e.to_string())
        }
    })?;
    if !metadata.file_type().is_file() {
        return Err(VaultError::Validation(
            "vault must be a regular file".into(),
        ));
    }
    crate::file::read_bounded_file(&path, MAX_VAULT_BYTES)
        .map_err(|e| VaultError::Persistence(format!("could not read vault {filename:?}: {e}")))
}

/// Open `filename` in `directory` from `contents`, its bytes as returned by
/// [`read_vault_contents`]. The header is validated before any key
/// derivation. On success `candidate` holds the session credentials; on
/// failure the caller discards it.
///
/// A portable snapshot at a vault name (a cloud download, a picked file, a
/// recovery copy) is converted to transaction storage on its first unlock;
/// no vault is ever saved as a single file.
pub(super) fn open_vault_contents(
    directory: &Path,
    filename: &str,
    contents: &[u8],
    candidate: &mut VaultCredentials,
) -> Result<Vault, VaultError> {
    let path = directory.join(filename);
    crate::encryption::validate_stored_vault_header(contents)
        .map_err(|e| VaultError::Validation(e.into()))?;
    if crate::encryption::is_storage_manifest(contents) {
        let (data, store) = log::open(directory, filename, contents, candidate)?;
        crate::cloud::verify_identity(&path, data.vault_id).map_err(VaultError::Validation)?;
        return Ok(Vault::stored(data, store, filename));
    }
    let plaintext = decrypt_file(candidate, contents)?;
    let mut data = decode_document(&plaintext)?;
    drop(plaintext);
    crate::cloud::verify_identity(&path, data.vault_id).map_err(VaultError::Validation)?;
    // A download: its checkpoint names exactly these bytes at a cloud
    // version. The layout starts synchronized, and the checkpoint then
    // names its history, so the first edit may replace that version.
    let synchronized = crate::cloud::names_download(&path, contents);
    let (store, result) = log::create(
        directory,
        filename,
        &mut data,
        candidate,
        log::Origin::Snapshot {
            bytes: contents,
            synchronized,
        },
    );
    match (store, result) {
        (Some(store), Ok(()) | Err(VaultError::Durability(_))) => {
            if synchronized && let Some(history) = store.history() {
                crate::cloud::record_download_history(&path, contents, history);
            }
            Ok(Vault::stored(data, store, filename))
        }
        // Another process converted it first: open what it stored.
        (_, Err(VaultError::Conflict(_))) => {
            let contents = read_vault_contents(directory, filename)?;
            if !crate::encryption::is_storage_manifest(&contents) {
                return Err(VaultError::Conflict(
                    "vault file changed while it was opened; open it again".into(),
                ));
            }
            let (data, store) = log::open(directory, filename, &contents, candidate)?;
            crate::cloud::verify_identity(&path, data.vault_id).map_err(VaultError::Validation)?;
            Ok(Vault::stored(data, store, filename))
        }
        (_, Err(error)) => Err(error),
        (None, Ok(())) => unreachable!("a committed layout returns its store"),
    }
}

#[cfg(any(test, feature = "fixtures"))]
thread_local! {
    static WRITE_FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

fn before_vault_replace() -> Result<(), VaultError> {
    #[cfg(any(test, feature = "fixtures"))]
    if WRITE_FAULT.get() == 3 {
        std::process::exit(71);
    }
    #[cfg(any(test, feature = "fixtures"))]
    if WRITE_FAULT.get() == 1 {
        return Err(VaultError::Persistence(
            "injected failure before replacement".into(),
        ));
    }
    Ok(())
}

fn sync_vault_parent(path: &Path) -> std::io::Result<()> {
    #[cfg(any(test, feature = "fixtures"))]
    if WRITE_FAULT.get() == 4 {
        std::process::exit(72);
    }
    #[cfg(any(test, feature = "fixtures"))]
    if WRITE_FAULT.get() == 2 {
        return Err(std::io::Error::other("injected failure after replacement"));
    }
    sync_parent(path)
}

#[cfg(any(test, feature = "fixtures"))]
pub fn with_write_fault<T>(fault: u8, operation: impl FnOnce() -> T) -> T {
    struct Reset(u8);
    impl Drop for Reset {
        fn drop(&mut self) {
            WRITE_FAULT.set(self.0);
        }
    }
    let _reset = Reset(WRITE_FAULT.replace(fault));
    operation()
}

/// [`with_write_fault`] for the current thread until the guard drops, so a
/// test can hold a fault across awaits (the test hosts run vault work on
/// the thread that polls the sync).
#[cfg(test)]
pub(crate) fn write_fault_guard(fault: u8) -> impl Drop {
    struct Guard(u8);
    impl Drop for Guard {
        fn drop(&mut self) {
            WRITE_FAULT.set(self.0);
        }
    }
    Guard(WRITE_FAULT.replace(fault))
}

/// Lowers this thread's vault size limit until the guard drops, so a test
/// can make every commit fail before it changes anything.
#[cfg(test)]
pub(crate) fn vault_limit_guard(limit: u64) -> impl Drop {
    struct Guard(u64);
    impl Drop for Guard {
        fn drop(&mut self) {
            TEST_MAX_VAULT_BYTES.set(self.0);
        }
    }
    Guard(TEST_MAX_VAULT_BYTES.replace(limit))
}

/// Creates a vault file and returns its name, so every client can name and
/// open exactly the vault it created.
pub fn create_vault(
    vault: &mut Option<Vault>,
    credentials: &mut VaultCredentials,
    lock: bool,
) -> Result<String, VaultError> {
    if credentials.is_locked() {
        return Err(VaultError::Locked);
    }
    if let VaultCredentials::Unlock(PasswordType::Password(password)) = credentials {
        validate_new_password(password).map_err(|e| VaultError::Validation(e.into()))?;
    }
    let generated = match credentials {
        VaultCredentials::Unlock(PasswordType::Key(path)) => Some(new_key_file_path(path)?),
        _ => None,
    };
    if generated.is_some()
        && let VaultCredentials::Unlock(PasswordType::Key(key)) = &*credentials
    {
        let mut material = try_keyfile_master_key(key, true)?;
        material.zeroize();
    }
    let mut data = VaultData::with_random_id();
    let filename = loop {
        let name = format!("{}.enc", hex::encode(data.vault_id));
        if !data_dir().join(&name).exists() {
            break name;
        }
        data.vault_id = rand::random();
    };
    let mut created = Vault {
        data,
        ..Vault::memory()
    };
    let result = created.install_new(&data_dir(), &filename, credentials);
    if let Err(error) = result {
        if !error.committed()
            && let Some(path) = generated
        {
            let _ = fs::remove_file(path);
        }
        *credentials = VaultCredentials::Locked;
        return Err(error);
    }
    if lock {
        *credentials = VaultCredentials::Locked;
    } else {
        *vault = Some(created);
    }
    Ok(filename)
}
#[cfg(test)]
pub(super) fn write_vault(
    vault: &Vault,
    credentials: &mut VaultCredentials,
) -> Result<(), VaultError> {
    if !matches!(vault.store, VaultStore::Memory) && credentials.is_locked() {
        return Err(VaultError::Locked);
    }
    vault
        .store
        .persist(&vault.data, None, credentials, active_vault_limit())
}
#[cfg(test)]
thread_local! {static TEST_MAX_VAULT_BYTES:std::cell::Cell<u64>=const {std::cell::Cell::new(MAX_VAULT_BYTES)};}
#[cfg(test)]
fn write_vault_with_limit(
    vault: &Vault,
    key: &mut VaultCredentials,
    max_bytes: u64,
) -> Result<(), VaultError> {
    vault.store.persist(&vault.data, None, key, max_bytes)
}

pub(super) fn validate_encrypted_size(
    plaintext_bytes: usize,
    prefix_bytes: usize,
    max_bytes: u64,
    label: &str,
) -> Result<(), VaultError> {
    let encrypted_bytes = plaintext_bytes
        .checked_add(crate::encryption::ENCRYPTED_FILE_OVERHEAD)
        .and_then(|size| size.checked_add(prefix_bytes));
    if encrypted_bytes.is_none_or(|size| size as u64 > max_bytes) {
        return Err(VaultError::Validation(format!(
            "{label} exceeds the {max_bytes} byte encrypted-file limit; reduce its size before saving"
        )));
    }
    Ok(())
}

// Buffered streaming without leaving plaintext in an ordinary BufWriter allocation.
struct PrivateWriter<'a> {
    file: &'a mut fs::File,
    buffer: Zeroizing<Vec<u8>>,
}
impl Write for PrivateWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        const CAPACITY: usize = 64 * 1024;
        // An empty buffer has nothing to write or wipe; large writes (for
        // example a caller's own full chunks) then go straight to the file.
        if !self.buffer.is_empty() && self.buffer.len().saturating_add(bytes.len()) > CAPACITY {
            self.flush()?;
        }
        if bytes.len() >= CAPACITY {
            self.file.write_all(bytes)?;
        } else {
            self.buffer.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.write_all(&self.buffer)?;
        self.buffer.zeroize();
        self.file.flush()
    }
}

pub(super) fn persist_private_stream(
    path: &Path,
    force: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<(), VaultError>,
) -> Result<(), VaultError> {
    crate::file::validate_external_output_path(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidInput {
            VaultError::InvalidInput(error.to_string())
        } else {
            VaultError::Persistence(format!("could not validate destination: {error}"))
        }
    })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    run_blocking_io(|| {
        let mut temporary = NamedTempFile::new_in(parent).map_err(|error| {
            VaultError::Persistence(format!("could not create private temp file: {error}"))
        })?;
        set_private_perms(temporary.path()).map_err(|error| {
            VaultError::Persistence(format!("could not protect private temp file: {error}"))
        })?;
        let mut writer = PrivateWriter {
            file: temporary.as_file_mut(),
            buffer: Zeroizing::new(Vec::with_capacity(64 * 1024)),
        };
        write(&mut writer)?;
        writer
            .flush()
            .map_err(|e| VaultError::Persistence(format!("could not flush private file: {e}")))?;
        drop(writer);
        temporary.as_file().sync_all().map_err(|error| {
            VaultError::Persistence(format!("could not write private file: {error}"))
        })?;
        if force {
            temporary.persist(path).map_err(|error| {
                VaultError::Persistence(format!("could not replace private file: {}", error.error))
            })?;
        } else {
            temporary.persist_noclobber(path).map_err(|error| {
                if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                    VaultError::Conflict(format!(
                        "destination file {:?} already exists; use --force to replace it",
                        path
                    ))
                } else {
                    VaultError::Persistence(format!(
                        "could not create private file: {}",
                        error.error
                    ))
                }
            })?;
        }
        sync_parent(path).map_err(|error| {
            VaultError::Durability(format!("file replacement committed, but durability could not be confirmed: {error}; do not blindly retry"))
        })?;
        Ok(())
    })
}

pub fn unlock_selected_vault(
    key_pass: &mut VaultCredentials,
    selected: Option<&str>,
) -> Result<Vault, VaultError> {
    if key_pass.is_locked() {
        return Err(VaultError::Locked);
    }
    let (_, vault) = lookup_vault(key_pass, selected)?.ok_or_else(|| VaultError::Validation(
        "no matching vault: incorrect password/key, no vault exists, or encrypted contents were modified; use `pm vaults` and `pm unlock --vault-file ID` to inspect a specific vault".into()
    ))?;

    Ok(vault)
}

pub fn delete_vault(
    key: PasswordType,
    keep_key: bool,
    selected: Option<&str>,
) -> Result<(), VaultError> {
    let data = data_dir();
    let key_to_remove = match &key {
        PasswordType::Key(path) if !keep_key => Some(path.clone()),
        _ => None,
    };
    if let PasswordType::Key(key_path) = &key
        && !key_file_path(key_path)?.is_file()
    {
        return Err(("key file does not exist or is not a regular file".to_string()).into());
    }
    let (filename, mut vault) = lookup_vault(&mut key.into(), selected)?
        .ok_or_else(|| "could not delete vault (is the key correct?)".to_string())?;
    vault.zeroize();
    drop(vault);
    let path = data.join(&filename);
    fs::remove_file(&path).map_err(|e| {
        VaultError::Persistence(format!("could not delete vault (is the key correct?): {e}"))
    })?;
    // Removing the manifest deleted the vault; then remove its storage.
    let storage = log::remove(&data, &filename);
    remove_deleted_vault_files(&path, key_to_remove)?;
    storage
}

/// After a vault's manifest was removed (the vault is deleted),
/// remove its storage directory and snapshot cache.
pub(super) fn remove_transaction_storage(
    directory: &Path,
    filename: &str,
) -> Result<(), VaultError> {
    log::remove(directory, filename)
}

/// Removes a vault's manifest (or portable file). Not durable until
/// [`sync_vault_directory`] returns.
pub(super) fn remove_vault_manifest(directory: &Path, filename: &str) -> Result<(), VaultError> {
    log::remove_manifest(directory, filename)
}

/// Syncs a vault directory, so removals in it are durable (a no-op where the
/// platform cannot sync a directory).
pub(super) fn sync_vault_directory(directory: &Path) -> Result<(), VaultError> {
    log::sync_directory_of(directory)
}

/// Prefix of the copy Android keeps before a credential change: the vault as
/// it was, still opened by the old password or key file.
pub(crate) const REKEY_RECOVERY_PREFIX: &str = "rekey-recovery-";
/// Prefixes of the copies sync keeps (`cloud::recovery`): this device's and
/// the cloud's vault before a conflict resolution, and this device's vault
/// before a sync applied another device's credential change. Each keeps the
/// credentials of its side, which may be an older password or key file.
pub(crate) const SYNC_RECOVERY_PREFIXES: [&str; 3] = [
    "recovery-local-",
    "recovery-cloud-",
    "recovery-credentials-",
];

/// The names of vault `id`'s (hex) copies in `directory` whose prefix is one
/// of `prefixes`, except the open vault's own file (`open`), which may itself
/// be a copy unlocked with the old credentials. Every recovery copy is named
/// exactly `<prefix><vault id>-<random hex>.enc` (16 random hex digits for a
/// rekey copy, 32 for a sync copy), so it is attributed by its name alone
/// and stays listed whichever of its other files a cleanup already removed.
fn copies_named(
    directory: &Path,
    id: &str,
    open: &str,
    prefixes: &[&str],
) -> Result<Vec<String>, String> {
    let names = match crate::file::list_vault_files(directory) {
        Ok(names) => names,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![],
        Err(error) => return Err(format!("could not list vault directory: {error}")),
    };
    Ok(names
        .into_iter()
        .filter(|name| name != open)
        .filter(|name| {
            prefixes.iter().any(|prefix| {
                let random = if *prefix == REKEY_RECOVERY_PREFIX {
                    16
                } else {
                    32
                };
                name.strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix(id))
                    .and_then(|rest| rest.strip_prefix('-'))
                    .and_then(|rest| rest.strip_suffix(".enc"))
                    .is_some_and(|hex| {
                        hex.len() == random
                            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    })
            })
        })
        .collect())
}

/// `vault`'s recovery copies in `directory`: its rekey copies and the copies
/// sync keeps ([`SYNC_RECOVERY_PREFIXES`]).
pub fn recovery_copies(directory: &Path, vault: &Vault) -> Result<Vec<String>, String> {
    let mut prefixes = vec![REKEY_RECOVERY_PREFIX];
    prefixes.extend(SYNC_RECOVERY_PREFIXES);
    copies_named(
        directory,
        &hex::encode(vault.vault_id()),
        &vault.metadata.filename,
        &prefixes,
    )
}

/// Only the copies sync keeps, of `recovery_copies`.
pub(crate) fn sync_recovery_copies(directory: &Path, vault: &Vault) -> Result<Vec<String>, String> {
    copies_named(
        directory,
        &hex::encode(vault.vault_id()),
        &vault.metadata.filename,
        &SYNC_RECOVERY_PREFIXES,
    )
}

#[cfg(test)]
thread_local! {
    /// The cleanup step a test crashes at: nothing from it on runs.
    static CLEANUP_CRASH: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}
/// Reaching cleanup step `at` (0 checkpoint, 1 storage, 2 manifest, 3 the
/// final directory sync); a test's injected crash stops there.
fn cleanup_step(_at: usize) -> Result<(), String> {
    #[cfg(test)]
    if CLEANUP_CRASH.get() == Some(_at) {
        return Err("injected crash".into());
    }
    Ok(())
}
/// Runs `operation` as if the process died on reaching cleanup step `at`.
#[cfg(test)]
pub(crate) fn with_cleanup_crash<T>(at: usize, operation: impl FnOnce() -> T) -> T {
    CLEANUP_CRASH.set(Some(at));
    let result = operation();
    CLEANUP_CRASH.set(None);
    result
}

/// Deletes recovery copy `name` in `directory`. A copy that was unlocked
/// became transaction storage. Its manifest goes last: first its sync
/// checkpoint (if that fails, nothing else is removed, so no copy keeps its
/// checkpoint without its storage), then its storage directory and snapshot
/// cache (each attempted
/// even if the other fails, and made durable by a directory sync), so a
/// crash cannot persist the manifest's removal ahead of theirs. A copy whose
/// files could not all be removed keeps its manifest and stays listed, so a
/// retry finds and finishes it. Not durable until the caller syncs the
/// directory.
fn delete_recovery_copy(directory: &Path, name: &str) -> Result<(), String> {
    cleanup_step(0)?;
    // Stops at a checkpoint that cannot be removed: a copy is never left
    // with its checkpoint but without its storage.
    crate::cloud::remove_binding(&directory.join(name))?;
    cleanup_step(1)?;
    remove_transaction_storage(directory, name).map_err(|e| e.to_string())?;
    cleanup_step(2)?;
    remove_vault_manifest(directory, name).map_err(|e| e.to_string())
}

/// Deletes `vault`'s recovery copies ([`recovery_copies`]), which keep
/// earlier passwords and key files usable until they are gone, and returns
/// how many ([`delete_recovery_copy`]). Success is reported only after a
/// final directory sync, which runs on every call, so a retry after that sync
/// failed (and no copy is listed any more) still makes the earlier removals
/// durable before it succeeds.
pub fn delete_recovery_copies(directory: &Path, vault: &Vault) -> Result<usize, String> {
    let (mut deleted, mut failed) = (0, false);
    for name in recovery_copies(directory, vault)? {
        match delete_recovery_copy(directory, &name) {
            Ok(()) => deleted += 1,
            Err(_) => failed = true,
        }
    }
    cleanup_step(3)?;
    if sync_vault_directory(directory).is_err() {
        failed = true;
    }
    if failed {
        return Err(format!(
            "Deleted {deleted} recovery copies; some files could not be removed. Try again."
        ));
    }
    Ok(deleted)
}

/// The vault at `path` is gone: clean up its sync checkpoint and key file even
/// if one of them fails, then report what is left behind.
fn remove_deleted_vault_files(path: &Path, key: Option<String>) -> Result<(), VaultError> {
    let binding = crate::cloud::remove_binding(path);
    if let Some(mut key) = key {
        let removed = key_file_path(&key)
            .map_err(VaultError::from)
            .and_then(|key_path| {
                fs::remove_file(key_path).map_err(|e| {
                    VaultError::Persistence(format!(
                        "vault deleted, but could not delete its key file: {e}"
                    ))
                })
            });
        key.zeroize();
        removed?;
    }
    binding.map_err(VaultError::Persistence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::test::{key as session, persist_fixture};
    #[test]
    fn size_hint_is_a_close_upper_bound_of_the_encoded_document() {
        for (size, seed) in [(0, 1), (1, 2), (40, 3), (500, 4)] {
            let mut vault = crate::vault::query::read_reference::read_fixture(size, seed);
            for (n, item) in vault.data.items.values_mut().enumerate() {
                if n % 3 == 0 {
                    item.history = vec![PasswordRevision {
                        password: "older synthetic password".into(),
                        changed: "2026-02-03T04:05:06.789Z".into(),
                    }];
                    item.metadata.password_changed = Some("2026-02-03T04:05:06Z".into());
                }
                if n % 7 == 0 {
                    item.attachments = vec![Attachment::inline(
                        "file.bin".into(),
                        "2026-02-03T04:05:06Z".into(),
                        vec![n as u8; 300 + n].into(),
                    )];
                }
                if n % 11 == 0 {
                    item.lifecycle = Lifecycle::Trashed {
                        deleted_at: "2026-02-03T04:05:06Z".into(),
                    };
                    item.entry.notes = Some("x".repeat(70_000).into());
                }
            }
            let actual = encode_document(&vault.data, None).unwrap().len();
            let hint = encoded_size_hint(&vault.data);
            assert!(hint >= actual, "{size}: hint {hint} < actual {actual}");
            assert!(
                hint <= actual + actual / 8 + 128,
                "{size}: hint {hint} far above actual {actual}"
            );
        }
    }
    #[test]
    fn reservation_follows_each_document_not_the_previous_one() {
        // One item with a large attachment, then many small items: an estimate
        // carried over from the first document would reserve about item count
        // times the attachment size for the second.
        let mut large = crate::vault::query::read_reference::read_fixture(1, 5);
        for item in large.data.items.values_mut() {
            item.attachments = vec![Attachment::inline(
                "large.bin".into(),
                "2026-02-03T04:05:06Z".into(),
                vec![7; 256 * 1024].into(),
            )];
        }
        let small = crate::vault::query::read_reference::read_fixture(500, 6);
        for data in [&large.data, &small.data, &large.data] {
            let encoded = encode_document(data, None).unwrap();
            assert!(
                encoded.capacity() <= encoded.len() + encoded.len() / 8 + 128,
                "reserved {} for {} bytes",
                encoded.capacity(),
                encoded.len()
            );
        }
    }
    #[test]
    fn overlay_preserves_document_bytes_for_replacements_deletions_and_insertions() {
        let entry = |id, name: &str| VaultEntry {
            id,
            name: name.into(),
            ..Default::default()
        };
        let live = Vault::from_entries(
            vec![entry(1, "old"), entry(2, "deleted"), entry(4, "last")],
            None,
        );
        let mut staged =
            Vault::from_entries(vec![entry(1, "replacement"), entry(3, "inserted")], None);
        staged.data.next_item_id = 5;
        staged.data.revision = 9;
        let selected = HashSet::from([ItemId::from_public(2).unwrap()]);
        let mut expected = live.data.clone();
        expected.items.remove(&ItemId::from_public(2).unwrap());
        expected.items.extend(staged.data.items.clone());
        expected.next_item_id = 5;
        expected.revision = 9;
        let bytes = encode_document(&live.data, Some((&staged.data, &selected))).unwrap();
        assert_eq!(*bytes, *encode_document(&expected, None).unwrap());
        assert_eq!(decode_document(&bytes).unwrap(), expected);
        // The serializer must keep the existing named-field/vector wire shape.
        let document: VaultDocument<PortableAttachment> = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(*bytes, rmp_serde::to_vec_named(&document).unwrap());
    }
    #[test]
    fn streaming_overlays_keep_the_collected_wire_shape_for_every_small_overlay() {
        let live = Vault::from_entries(
            (1..=4)
                .map(|id| VaultEntry {
                    id,
                    name: format!("live-{id}"),
                    ..Default::default()
                })
                .collect(),
            None,
        );
        for mask in 0..16 {
            let selected: HashSet<_> = (1..=4)
                .filter(|id| mask & (1 << (id - 1)) != 0)
                .map(|id| ItemId::from_public(id).unwrap())
                .collect();
            for staged_mask in 0..16 {
                let staged = Vault::from_entries(
                    (2..=5)
                        .filter(|id| staged_mask & (1 << (id - 2)) != 0)
                        .map(|id| VaultEntry {
                            id,
                            name: format!("staged-{id}"),
                            ..Default::default()
                        })
                        .collect(),
                    None,
                );
                let bytes = encode_document(&live.data, Some((&staged.data, &selected))).unwrap();
                let document: VaultDocument<PortableAttachment> =
                    rmp_serde::from_slice(&bytes).unwrap();
                assert_eq!(*bytes, rmp_serde::to_vec_named(&document).unwrap());
                let mut expected = live.data.items.clone();
                expected.retain(|id, _| !selected.contains(id));
                expected.extend(staged.data.items.clone());
                let ids: Vec<_> = document.items.iter().map(|item| item.id).collect();
                assert_eq!(ids, expected.keys().copied().collect::<Vec<_>>());
                assert_eq!(
                    document
                        .items
                        .iter()
                        .map(|item| item.entry.name.as_str())
                        .collect::<Vec<_>>(),
                    expected
                        .values()
                        .map(|item| item.entry.name.as_str())
                        .collect::<Vec<_>>()
                );
            }
        }
    }
    fn stored() -> (tempfile::TempDir, Vault, VaultCredentials) {
        persist_fixture(
            Vault::from_entries(
                vec![VaultEntry {
                    id: 1,
                    name: "Example".into(),
                    password: "before".into(),
                    ..Default::default()
                }],
                None,
            ),
            "vault.enc",
        )
    }
    #[test]
    fn deleted_vault_cleanup_removes_the_sync_checkpoint_even_when_the_key_file_stays() {
        let directory = tempfile::tempdir().unwrap();
        let vault = directory.path().join("vault.enc");
        let checkpoint = vault.with_extension("sync.json");
        // A directory cannot be removed as a file on any platform.
        let key = directory.path().join("vault.key");
        fs::create_dir(&key).unwrap();
        fs::write(&checkpoint, b"{}").unwrap();
        let error = remove_deleted_vault_files(&vault, Some(key.to_str().unwrap().into()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("could not delete its key file"), "{error}");
        assert!(!checkpoint.exists());
        assert!(key.is_dir());
        // With nothing left to fail, cleanup removes the key file too.
        fs::remove_dir(&key).unwrap();
        fs::write(&key, b"synthetic key").unwrap();
        fs::write(&checkpoint, b"{}").unwrap();
        remove_deleted_vault_files(&vault, Some(key.to_str().unwrap().into())).unwrap();
        assert!(!checkpoint.exists() && !key.exists());
    }
    #[test]
    fn size_limits_include_authenticated_encryption_and_backup_overhead() {
        let overhead = crate::encryption::ENCRYPTED_FILE_OVERHEAD as u64;
        assert!(validate_encrypted_size(10, 0, overhead + 10, "vault").is_ok());
        assert!(validate_encrypted_size(10, 0, overhead + 9, "vault").is_err());
        assert!(validate_encrypted_size(10, 9, overhead + 19, "backup").is_ok());
        assert!(validate_encrypted_size(10, 9, overhead + 18, "backup").is_err());
        assert!(validate_encrypted_size(usize::MAX, 9, u64::MAX, "backup").is_err());
    }
    #[test]
    fn oversized_staged_change_and_rekey_leave_file_key_and_live_state_unchanged() {
        let (directory, mut vault, mut credentials) = stored();
        let before = vault.clone();
        // The limit applies to the portable size before padding (padding
        // never counts against it), whatever the storage layout.
        let portable = crate::encryption::decrypt_file(
            &mut credentials.clone(),
            &vault.sync_snapshot().unwrap(),
        )
        .unwrap()
        .len()
            + crate::encryption::ENCRYPTED_FILE_OVERHEAD;
        let bytes = fs::read(directory.path().join("vault.enc")).unwrap();
        struct Restore(u64);
        impl Drop for Restore {
            fn drop(&mut self) {
                TEST_MAX_VAULT_BYTES.set(self.0);
            }
        }
        let _restore = Restore(TEST_MAX_VAULT_BYTES.replace(portable as u64));
        let result = vault.transaction(TransactionScope::Entry(1), &mut credentials, |v| {
            v.item_mut(1).unwrap().entry.notes = Some("x".repeat(1024).into());
            Ok((true, ()))
        });
        assert!(matches!(result, Err(VaultError::Validation(_))));
        assert_eq!(vault, before);
        assert_eq!(fs::read(directory.path().join("vault.enc")).unwrap(), bytes);
        let mut replacement =
            VaultCredentials::from(PasswordType::Password("Cedar-Lantern-Quartz-9274!".into()));
        assert!(write_vault_with_limit(&vault, &mut replacement, 1).is_err());
        assert!(matches!(
            replacement,
            VaultCredentials::Unlock(PasswordType::Password(_))
        ));
        write_vault_with_limit(&vault, &mut credentials, portable as u64).unwrap();
    }
    /// The checkpoint and log files of the layout, with their bytes.
    fn data_files(directory: &Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
        fs::read_dir(directory.join("vault.enc.storage"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext == "checkpoint" || ext == "log")
            })
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect()
    }
    fn opens(directory: &Path, credential: &PasswordType) -> Option<VaultData> {
        let mut credentials = VaultCredentials::from(credential.clone());
        lookup_vault_in(directory, &mut credentials, Some("vault.enc"))
            .ok()
            .flatten()
            .map(|(_, vault)| vault.data)
    }
    #[test]
    fn rekey_rewrites_only_the_manifest_and_every_crash_leaves_exactly_one_credential() {
        let (directory, mut vault, mut credentials) = stored();
        let old = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
        let new = PasswordType::Password("Harbor-Violet-Ember-6153!".into());
        vault.rekey(&mut credentials, old.clone()).unwrap();
        let data_key = credentials.clone();
        let data = data_files(directory.path());
        // A credential change is a tiny header write: the checkpoint and log
        // keep their bytes and the vault keeps its data key.
        let (result, steps) =
            log::with_storage_fault(None, || vault.rekey(&mut credentials, new.clone()));
        result.unwrap();
        assert_eq!(data_files(directory.path()), data);
        assert!(crate::encryption::same_data_key(&credentials, &data_key));
        assert_eq!(opens(directory.path(), &new).unwrap(), vault.data);
        assert!(opens(directory.path(), &old).is_none());
        vault.rekey(&mut credentials, old.clone()).unwrap();
        // A failure at any storage boundary, or before or after the atomic
        // manifest replacement, opens with exactly one of the two credentials.
        let faults = (0..steps)
            .map(|at| (Some(at), 0))
            .chain([(None, 1), (None, 2)]);
        for (at, write) in faults {
            let (result, _) = log::with_storage_fault(at, || {
                with_write_fault(write, || vault.rekey(&mut credentials, new.clone()))
            });
            let committed = result.as_ref().map_or_else(VaultError::committed, |_| true);
            let with_old = opens(directory.path(), &old);
            let with_new = opens(directory.path(), &new);
            assert_eq!(
                (with_old.is_some(), with_new.is_some()),
                (!committed, committed),
                "fault {at:?}/{write}: {result:?}"
            );
            assert_eq!(with_old.or(with_new).unwrap(), vault.data, "{at:?}/{write}");
            assert!(crate::encryption::same_data_key(&credentials, &data_key));
            if committed {
                vault.rekey(&mut credentials, old.clone()).unwrap();
            }
        }
        // A key file replaces the password the same way, and a failed attempt
        // removes the key file it generated.
        let key_path = directory.path().join("replacement.key");
        let key = PasswordType::Key(key_path.display().to_string());
        let error = with_write_fault(1, || vault.rekey(&mut credentials, key.clone())).unwrap_err();
        assert!(!error.committed());
        assert!(!key_path.exists());
        vault.rekey(&mut credentials, key.clone()).unwrap();
        assert!(key_path.exists());
        assert_eq!(data_files(directory.path()), data);
        assert_eq!(opens(directory.path(), &key).unwrap(), vault.data);
        assert!(opens(directory.path(), &old).is_none());
    }
    #[test]
    fn key_file_lookup_without_selection_skips_other_vaults_and_reports_the_real_problem() {
        let (directory, mut vault, mut credentials) = stored();
        // A portable vault under another key (the fixture's synthetic one).
        let other_key = vault.sync_snapshot().unwrap();
        let key_path = directory.path().join("vault.key").display().to_string();
        vault
            .rekey(&mut credentials, PasswordType::Key(key_path.clone()))
            .unwrap();
        // Vaults are tried in sorted filename order, so these two come before
        // the vault the key file opens on every run.
        fs::write(directory.path().join("a-damaged.enc"), b"broken").unwrap();
        fs::write(directory.path().join("b-other-key.enc"), &other_key).unwrap();
        let lookup = || {
            lookup_vault_in(
                directory.path(),
                &mut PasswordType::Key(key_path.clone()).into(),
                None,
            )
        };
        let (name, found) = lookup().unwrap().unwrap();
        assert_eq!(name, "vault.enc");
        assert_eq!(found.data, vault.data);
        // Without a match, the damaged vault is the answer, not the wrong key.
        fs::remove_file(directory.path().join("vault.enc")).unwrap();
        let damaged = lookup().unwrap_err().to_string();
        assert!(
            damaged.contains("truncated encrypted vault header"),
            "{damaged}"
        );
        fs::write(directory.path().join("a-damaged.enc"), &other_key).unwrap();
        let unmatched = lookup().unwrap_err().to_string();
        assert!(unmatched.contains("does not open any vault"), "{unmatched}");
    }
    #[test]
    fn selected_lookup_checks_structure_authentication_and_independent_document_schema() {
        let (directory, vault, _) = stored();
        // Portable copies: each converts to its own layout when it opens.
        let valid = vault.sync_snapshot().unwrap();
        fs::write(directory.path().join("broken.enc"), b"broken").unwrap();
        assert!(
            lookup_vault_in(directory.path(), &mut session(42), None).is_err(),
            "selection is required with multiple identities"
        );
        assert_eq!(
            lookup_vault_in(directory.path(), &mut session(42), Some("vault.enc"))
                .unwrap()
                .unwrap()
                .1
                .data,
            vault.data
        );
        assert!(lookup_vault_in(directory.path(), &mut session(43), Some("vault.enc")).is_err());
        assert!(lookup_vault_in(directory.path(), &mut session(42), Some("broken.enc")).is_err());
        for name in [
            "../vault.enc",
            "/vault.enc",
            "x\\vault.enc",
            "C:vault.enc",
            "vault",
            "",
        ] {
            assert!(lookup_vault_in(directory.path(), &mut session(42), Some(name)).is_err());
        }
        let mut tampered = valid.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        fs::write(directory.path().join("tampered.enc"), tampered).unwrap();
        assert!(lookup_vault_in(directory.path(), &mut session(42), Some("tampered.enc")).is_err());
        let mut future = valid;
        future[8] = 99;
        fs::write(directory.path().join("future.enc"), future).unwrap();
        assert!(
            lookup_vault_in(directory.path(), &mut session(42), Some("future.enc"))
                .unwrap_err()
                .to_string()
                .contains("unsupported")
        );
        let mut document: serde_json::Value =
            rmp_serde::from_slice(&encode_document(&vault.data, None).unwrap()).unwrap();
        document["schema_version"] = 99.into();
        let future = try_encrypt_file_in_place(
            &mut session(42),
            rmp_serde::to_vec_named(&document).unwrap(),
        )
        .unwrap();
        fs::write(directory.path().join("schema.enc"), future).unwrap();
        assert!(
            lookup_vault_in(directory.path(), &mut session(42), Some("schema.enc"))
                .unwrap_err()
                .to_string()
                .contains("schema")
        );
    }
    #[test]
    fn document_validation_rejects_duplicates_zero_ids_unsafe_counters_and_invalid_authenticators()
    {
        let (_directory, vault, _) = stored();
        let bytes = encode_document(&vault.data, None).unwrap();
        let original: serde_json::Value = rmp_serde::from_slice(&bytes).unwrap();
        for kind in 0..5 {
            let mut doc = original.clone();
            match kind {
                0 => {
                    let item = doc["items"][0].clone();
                    doc["items"].as_array_mut().unwrap().push(item);
                }
                1 => doc["items"][0]["id"] = 0.into(),
                2 => doc["next_item_id"] = 1.into(),
                3 => doc["items"][0]["authenticator"] = "invalid seed".into(),
                _ => doc["items"][0]["entry"]["created"] = "yesterday".into(),
            }
            assert!(
                decode_document(&rmp_serde::to_vec_named(&doc).unwrap()).is_err(),
                "invalid document {kind}"
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn encrypted_files_are_private_and_symlinks_are_never_selected() {
        use std::os::unix::fs::PermissionsExt;
        let (directory, _, _) = stored();
        let path = directory.path().join("vault.enc");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::os::unix::fs::symlink(&path, directory.path().join("link.enc")).unwrap();
        fs::create_dir(directory.path().join("directory.enc")).unwrap();
        assert_eq!(list_vaults_in(directory.path()).unwrap(), vec!["vault.enc"]);
        assert!(lookup_vault_in(directory.path(), &mut session(42), Some("link.enc")).is_err());
    }
    #[test]
    fn a_portable_vault_file_is_added_as_its_own_vault() {
        let (source, vault, mut key) = stored();
        let snapshot = vault.sync_snapshot().unwrap();
        let target = tempfile::tempdir().unwrap();
        let name = import_vault_bytes(target.path(), &snapshot).unwrap();
        assert_eq!(list_vaults_in(target.path()).unwrap(), vec![name.clone()]);
        let (_, opened) = lookup_vault_in(target.path(), &mut key, Some(&name))
            .unwrap()
            .unwrap();
        assert_eq!(opened.data.items, vault.data.items);
        // A vault in use is a manifest whose items live beside it.
        let manifest = fs::read(source.path().join("vault.enc")).unwrap();
        for refused in [&manifest[..], b"", b"not a vault", &snapshot[..40]] {
            assert!(import_vault_bytes(target.path(), refused).is_err());
        }
        assert_eq!(list_vaults_in(target.path()).unwrap(), vec![name]);
    }
    #[test]
    fn rekey_process_crash_helper() {
        let Ok(directory) = std::env::var("PM_TEST_REKEY_CRASH_DATA") else {
            return;
        };
        let key_path = std::env::var("PM_TEST_REKEY_CRASH_KEY").unwrap();
        let fault = std::env::var("PM_TEST_REKEY_CRASH_STAGE")
            .unwrap()
            .parse()
            .unwrap();
        let (_, mut vault) =
            lookup_vault_in(Path::new(&directory), &mut session(42), Some("vault.enc"))
                .unwrap()
                .unwrap();
        let mut credentials = session(42);
        with_write_fault(fault, || {
            vault.rekey(&mut credentials, PasswordType::Key(key_path))
        })
        .unwrap();
        panic!("crash injection did not exit");
    }
    #[test]
    fn abrupt_process_exit_during_rekey_leaves_one_complete_old_or_new_document() {
        for (fault, code) in [(3, 71), (4, 72)] {
            let (directory, vault, _) = stored();
            let original = fs::read(directory.path().join("vault.enc")).unwrap();
            let key_path = directory.path().join("replacement.key");
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "vault::persistence::tests::rekey_process_crash_helper",
                ])
                .env("PM_TEST_REKEY_CRASH_DATA", directory.path())
                .env("PM_TEST_REKEY_CRASH_KEY", &key_path)
                .env("PM_TEST_REKEY_CRASH_STAGE", fault.to_string())
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(code),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(list_vaults_in(directory.path()).unwrap(), vec!["vault.enc"]);
            let reopened = if fault == 3 {
                assert_eq!(
                    fs::read(directory.path().join("vault.enc")).unwrap(),
                    original
                );
                assert!(
                    lookup_vault_in(
                        directory.path(),
                        &mut PasswordType::Key(key_path.display().to_string()).into(),
                        Some("vault.enc")
                    )
                    .is_err()
                );
                lookup_vault_in(directory.path(), &mut session(42), Some("vault.enc"))
            } else {
                // The data key is unchanged; only its wrapping moved to the key file.
                assert!(
                    lookup_vault_in(directory.path(), &mut session(42), Some("vault.enc")).is_ok()
                );
                lookup_vault_in(
                    directory.path(),
                    &mut PasswordType::Key(key_path.display().to_string()).into(),
                    Some("vault.enc"),
                )
            };
            let reopened = reopened.unwrap().unwrap().1;
            assert_eq!(reopened.data.items, vault.data.items);
            assert_eq!(
                reopened.data.revision,
                vault.data.revision + u64::from(fault == 4)
            );
        }
    }
}
