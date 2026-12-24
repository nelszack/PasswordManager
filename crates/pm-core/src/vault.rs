use crate::secret::{SecretBuffer, SecretString};
#[cfg(any(test, feature = "fixtures"))]
use crate::types::EntryUpdate;
#[cfg(test)]
use crate::types::PasswordEntry;
use crate::{
    encryption::{
        KeyChoice, decrypt_file, key_block, try_encrypt_file_in_place, try_keyfile_master_key,
        validate_new_password,
    },
    file::{data_dir, key_file_path, new_key_file_path, set_private_perms, sync_parent},
    types::{
        AuditOptions, ConflictPolicy, CustomField, DuoCredentials, EntryChanges, ItemKind,
        ListOptions, PasswordType, SearchFilter, SortField, Target, TypedEntry, TypedUpdate,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::{Digest, Sha1};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::{Read, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use totp_rs::{Builder as TotpBuilder, Secret as TotpSecret, Totp, TotpError};
use zeroize::{Zeroize, Zeroizing};

pub(crate) mod mobile;
mod session;
pub use session::{VaultCredentials, VaultSession};
mod error;
pub use error::VaultError;
mod duo;
pub(crate) use duo::DuoPollResult;
pub use duo::{PreparedDuoEnrollment, PreparedDuoPoll};
mod recovery;
mod totp;
pub use totp::AuthenticatorCode;

mod browser;
mod list_cache;
mod management;
pub use pm_contracts::vault::{
    AttachmentInfo, HistoryPage, ItemChanges, ItemDetail, ItemField, ItemPage, ItemSummary,
    StorageStatus, TrashPage, TrashSummary,
};
pub use pm_contracts::vault::{AutofillItem, BrowserLogin};
#[cfg(test)]
mod profile;
mod query;
use browser::hostname;
#[cfg(test)]
use browser::hosts_match;
mod backup;
pub use backup::restore_encrypted_backup;
mod entries;
mod export;
pub(crate) mod item_rules;

mod conflicts;
mod persistence;
mod sync;
mod sync_delta;
pub use persistence::unlock_selected_vault;
#[cfg(test)]
pub(crate) use persistence::with_cleanup_crash;
#[cfg(any(test, feature = "fixtures"))]
pub use persistence::with_write_fault;
#[cfg(test)]
use persistence::write_vault;
pub(crate) use persistence::{BLOB_OVERHEAD, BlobId, Received};
pub use persistence::{LogStore, VaultStore};
pub(crate) use persistence::{SYNC_RECOVERY_PREFIXES, sync_recovery_copies};
pub use persistence::{create_vault, delete_recovery_copies, delete_vault, recovery_copies};
pub use persistence::{import_vault_file, list_vaults, validate_vault_filename};
pub(crate) use sync::SyncState;
#[cfg(test)]
pub(crate) use sync_delta::MAX_DELTA;
pub(crate) use sync_delta::{
    BaseState, ChainError, Outgoing, OutgoingDelta, declared_blobs, is_delta, write_key,
    write_key_id,
};
mod transaction;
use transaction::TransactionScope;

/// Borrowed domain records; rendering does not require cloning vault secrets.
pub struct EntryView<'a> {
    pub entry: &'a VaultEntry,
    pub metadata: Option<&'a EntryMetadata>,
    pub has_totp: bool,
    pub urls: Vec<&'a str>,
}

pub struct TrashView<'a> {
    pub entry: EntryView<'a>,
    pub deleted: &'a str,
}

pub(crate) struct AuditOutcome {
    pub report: AuditReport,
    pub incomplete: bool,
}

pub use pm_contracts::vault::{AuditLabel, AuditReport, ImportReport};
impl AuditEntrySnapshot {
    fn label(&self) -> AuditLabel {
        AuditLabel {
            id: self.id,
            name: self.name.clone(),
            username: self.username.clone(),
            password_changed: self.password_changed.clone(),
        }
    }
}

mod audit;
mod strength;
pub use audit::{PendingAudit, PendingScores};
pub(crate) mod attachments;
pub mod passkey_pin;
pub(crate) mod passkeys;
pub mod ssh_agent;
pub(crate) mod typed_fill;
use attachments::Attachment;
pub use passkeys::PasskeyChoice;

mod import;

/// A fixed-width, nonzero identity in the durable domain. Public adapters perform
/// checked conversion to their presentation ID; zero is never a valid item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct ItemId(u64);
const MAX_ITEM_ID: u64 = 9_007_199_254_740_991;
impl TryFrom<u64> for ItemId {
    type Error = &'static str;
    fn try_from(value: u64) -> Result<Self, Self::Error> {
        if value == 0 || value > MAX_ITEM_ID {
            Err("item ID must be a positive safe integer")
        } else {
            Ok(Self(value))
        }
    }
}
impl From<ItemId> for u64 {
    fn from(value: ItemId) -> u64 {
        value.0
    }
}
impl ItemId {
    fn from_public(value: usize) -> Result<Self, VaultError> {
        Self::try_from(
            u64::try_from(value)
                .map_err(|_| VaultError::InvalidInput("item ID is out of range".into()))?,
        )
        .map_err(|e| VaultError::InvalidInput(e.into()))
    }
    fn public(self) -> Result<usize, VaultError> {
        usize::try_from(self.0).map_err(|_| {
            VaultError::Validation("item ID exceeds this platform's supported range".into())
        })
    }
}

/// Validated UTC timestamp, kept in canonical RFC3339 form for borrowed views.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Timestamp(String);
impl Timestamp {
    pub fn now() -> Self {
        Self(crate::clock::rfc3339(crate::clock::now()))
    }
    pub fn parse(value: &str) -> Result<Self, VaultError> {
        crate::clock::parse(value)
            .map(|v| Self(crate::clock::rfc3339(v)))
            .ok_or_else(|| VaultError::Validation("invalid item timestamp".into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl Default for Timestamp {
    fn default() -> Self {
        Self("1970-01-01T00:00:00+00:00".into())
    }
}
impl std::ops::Deref for Timestamp {
    type Target = String;
    fn deref(&self) -> &String {
        &self.0
    }
}
impl std::fmt::Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
#[cfg(any(test, feature = "fixtures"))]
impl From<String> for Timestamp {
    fn from(value: String) -> Self {
        Self::parse(&value).expect("valid fixture timestamp")
    }
}
#[cfg(any(test, feature = "fixtures"))]
impl From<&str> for Timestamp {
    fn from(value: &str) -> Self {
        Self::parse(value).expect("valid fixture timestamp")
    }
}
impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct TimestampVisitor;
        impl serde::de::Visitor<'_> for TimestampVisitor {
            type Value = Timestamp;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                // The same expectation `String::deserialize` reported.
                f.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Timestamp, E> {
                Timestamp::parse(value).map_err(E::custom)
            }
            // `String::deserialize` also accepted UTF-8 byte strings (for
            // example a MessagePack bin or a str with a bin marker).
            fn visit_bytes<E: serde::de::Error>(self, value: &[u8]) -> Result<Timestamp, E> {
                let value = std::str::from_utf8(value)
                    .map_err(|_| E::invalid_value(serde::de::Unexpected::Bytes(value), &self))?;
                self.visit_str(value)
            }
        }
        // JSON and MessagePack can lend unescaped strings directly, without an
        // owned copy. Parsing and canonicalization still apply to every value.
        d.deserialize_str(TimestampVisitor)
    }
}
impl Zeroize for Timestamp {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Serialize, Deserialize, Default, PartialEq, Clone, zeroize::Zeroize)]
pub struct VaultEntry {
    pub id: usize,
    pub name: String,
    pub username: Option<String>,
    pub password: SecretString,
    pub url: Option<String>,
    pub notes: Option<SecretString>,
    pub created: Timestamp,
    pub modified: Timestamp,
}
impl std::fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .field("created", &self.created)
            .field("modified", &self.modified)
            .finish()
    }
}
#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone, zeroize::Zeroize)]
pub struct PasswordRevision {
    pub password: SecretString,
    pub changed: Timestamp,
}
#[derive(Serialize, Deserialize, Debug, Default, PartialEq, Clone, zeroize::Zeroize)]
pub struct EntryMetadata {
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub additional_urls: Vec<String>,
    pub password_changed: Option<Timestamp>,
    pub custom_fields: Vec<CustomField>,
    /// Organization labels. Defaulted when reading schema 2 documents.
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub favorite: bool,
}
impl EntryMetadata {
    pub(crate) fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t.eq_ignore_ascii_case(tag.trim()))
    }
}
#[derive(
    Serialize, Deserialize, Default, PartialEq, Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
pub struct DuoRecord {
    pub credentials: DuoCredentials,
    #[serde(skip)]
    pub(crate) review_key: Option<[u8; 32]>,
}
impl std::fmt::Debug for DuoRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DuoRecord").finish_non_exhaustive()
    }
}

/// Validated at ingestion; durable text is a transport representation only.
#[derive(Debug, Clone, PartialEq)]
struct Authenticator {
    configuration: SecretString,
    state: AuthenticatorState,
}
#[derive(Debug, Clone, PartialEq)]
enum AuthenticatorState {
    Totp(Totp),
    Hotp { generator: Totp, counter: u64 },
}
impl Authenticator {
    fn parse(value: &str) -> Result<Self, VaultError> {
        let (configuration, state, _) = totp::parse_authenticator_configuration(value)?;
        Ok(Self {
            configuration: configuration.into(),
            state,
        })
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Lifecycle {
    Active,
    Trashed { deleted_at: Timestamp },
}
#[derive(Debug, Clone, PartialEq)]
struct Item {
    entry: VaultEntry,
    revision: u64,
    metadata: EntryMetadata,
    history: Vec<PasswordRevision>,
    authenticator: Option<Box<Authenticator>>,
    duo: Option<Box<DuoRecord>>,
    attachments: Vec<Attachment>,
    lifecycle: Lifecycle,
    strength: CachedStrength,
    sites: browser::CachedSites,
    search: query::CachedSearch,
    ssh: ssh_agent::CachedSshKey,
}
// Derived runtime data never affects item equality, revisions, or persistence.
#[derive(Debug, Default, Clone)]
struct CachedStrength(std::sync::Arc<std::sync::OnceLock<zxcvbn::Score>>);
impl PartialEq for CachedStrength {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Item {
    /// Wipe the entry and metadata in place. History passwords, authenticator
    /// configuration, and Duo records already wipe themselves on drop.
    fn wipe(&mut self) {
        self.entry.zeroize();
        self.metadata.zeroize();
    }
    fn urls(&self) -> impl Iterator<Item = &str> {
        self.entry
            .url
            .as_deref()
            .into_iter()
            .chain(self.metadata.additional_urls.iter().map(String::as_str))
    }
    fn password_changed(&self) -> &str {
        self.metadata
            .password_changed
            .as_ref()
            .map_or(self.entry.created.as_str(), Timestamp::as_str)
    }
    fn password_score(&self) -> zxcvbn::Score {
        *self.strength.0.get_or_init(|| {
            #[cfg(test)]
            audit::SCORED.set(audit::SCORED.get() + 1);
            run_blocking_io(|| zxcvbn::zxcvbn(&self.entry.password, &[]).score())
        })
    }
    fn view(&self) -> EntryView<'_> {
        EntryView {
            entry: &self.entry,
            metadata: Some(&self.metadata),
            has_totp: self.authenticator.is_some(),
            urls: self.urls().collect(),
        }
    }
    /// Only time-based codes can be produced without advancing a counter.
    fn has_time_otp(&self) -> bool {
        matches!(
            self.authenticator.as_ref().map(|a| &a.state),
            Some(AuthenticatorState::Totp(_))
        )
    }
    fn active(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Active)
    }
    fn new(entry: VaultEntry, metadata: EntryMetadata) -> Self {
        Self {
            entry,
            revision: 0,
            metadata,
            history: Vec::new(),
            authenticator: None,
            duo: None,
            attachments: Vec::new(),
            lifecycle: Lifecycle::Active,
            strength: CachedStrength::default(),
            sites: browser::CachedSites::default(),
            search: query::CachedSearch::default(),
            ssh: ssh_agent::CachedSshKey::default(),
        }
    }
}
/// Pure domain state: no paths, keys, runtime handles, or storage operations.
#[derive(Debug, PartialEq)]
#[cfg_attr(any(test, feature = "fixtures"), derive(Clone))]
pub struct VaultData {
    items: BTreeMap<ItemId, Item>,
    vault_id: [u8; 16],
    next_item_id: u64,
    revision: u64,
    name_order: query::CachedNameOrder,
    list_results: list_cache::CachedResults,
    search_columns: query::CachedColumns,
}
impl VaultData {
    fn with_random_id() -> Self {
        let mut data = Self::default();
        data.vault_id = rand::random();
        data
    }
    /// Wipe item text that `SecretString` does not already cover (names,
    /// usernames, URLs, custom-field names) before freeing the items.
    fn wipe_items(&mut self) {
        self.name_order.0.take();
        self.search_columns.0.take();
        self.list_results.clear();
        for item in self.items.values_mut() {
            item.wipe();
        }
        self.items.clear();
    }
}
// `VaultEntry` deliberately has no `Drop`: decoding and import move its fields.
impl Drop for VaultData {
    fn drop(&mut self) {
        self.wipe_items();
    }
}
impl Default for VaultData {
    fn default() -> Self {
        Self {
            items: BTreeMap::new(),
            vault_id: [0; 16],
            next_item_id: 1,
            revision: 0,
            name_order: query::CachedNameOrder::default(),
            list_results: list_cache::CachedResults::default(),
            search_columns: query::CachedColumns::default(),
        }
    }
}

#[derive(Default, Clone)]
pub struct VaultMetadata {
    pub filename: String,
    pub(crate) duo_session: Option<[u8; 32]>,
    pub(crate) changes: Option<(u64, u64, Vec<usize>)>,
    /// Signs browser listing cursors (`browser.rs`). Random for each loaded
    /// vault, so a cursor dies with the unlock session that issued it.
    pub(crate) listing_key: Option<[u8; 32]>,
}
impl PartialEq for VaultMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.filename == other.filename && self.duo_session == other.duo_session
    }
}
impl std::fmt::Debug for VaultMetadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultMetadata")
            .field("filename", &self.filename)
            .finish_non_exhaustive()
    }
}
impl Zeroize for VaultMetadata {
    fn zeroize(&mut self) {
        self.filename.zeroize();
        self.duo_session.zeroize();
        self.changes = None;
        self.listing_key.zeroize();
    }
}
impl Drop for VaultMetadata {
    fn drop(&mut self) {
        self.zeroize();
    }
}
/// Runtime handle. Only the store knows the durable location; no runtime fields
/// are part of VaultDocument. A default handle is deliberately not writable.
#[derive(Debug, PartialEq)]
#[cfg_attr(any(test, feature = "fixtures"), derive(Clone))]
pub struct Vault {
    data: VaultData,
    store: VaultStore,
    pub metadata: VaultMetadata,
}
impl Default for Vault {
    fn default() -> Self {
        Self {
            data: VaultData::default(),
            store: VaultStore::Detached,
            metadata: VaultMetadata::default(),
        }
    }
}
impl Vault {
    pub fn memory() -> Self {
        Self {
            data: VaultData::with_random_id(),
            store: VaultStore::Memory,
            ..Self::default()
        }
    }
    fn stored(data: VaultData, store: LogStore, filename: &str) -> Self {
        Self {
            data,
            store: VaultStore::Log(Box::new(store)),
            metadata: VaultMetadata {
                filename: filename.to_owned(),
                duo_session: None,
                changes: None,
                listing_key: None,
            },
        }
    }
    fn item(&self, id: usize) -> Option<&Item> {
        self.data.items.get(&ItemId::from_public(id).ok()?)
    }
    fn item_mut(&mut self, id: usize) -> Option<&mut Item> {
        self.data.name_order.0.take();
        self.data.search_columns.0.take();
        self.data.list_results.clear();
        let item = self.data.items.get_mut(&ItemId::from_public(id).ok()?)?;
        item.strength = CachedStrength::default();
        item.sites = browser::CachedSites::default();
        item.search.0.take();
        item.ssh = ssh_agent::CachedSshKey::default();
        Some(item)
    }
    /// Mutable access to an item's runtime Duo state. Duo records feed none of
    /// the derived strength, site, or search caches, so unlike `item_mut` this
    /// keeps them.
    fn duo_mut(&mut self, id: usize) -> Option<&mut Option<Box<DuoRecord>>> {
        let item = self.data.items.get_mut(&ItemId::from_public(id).ok()?)?;
        Some(&mut item.duo)
    }
    fn active_items(&self) -> impl Iterator<Item = &Item> {
        self.data.items.values().filter(|i| i.active())
    }
    fn active_entries(&self) -> impl Iterator<Item = &VaultEntry> {
        self.active_items().map(|i| &i.entry)
    }
    /// Resolve an ID or name. Names match exactly first, then ignoring case;
    /// a name shared by several items is an error rather than a silent pick.
    fn resolve_target(&self, target: &Target) -> Result<Option<&Item>, VaultError> {
        let name = match target {
            Target::Id(id) => return Ok(self.item(*id).filter(|i| i.active())),
            Target::Name(name) => name,
            _ => return Ok(None),
        };
        let exact: Vec<_> = self
            .active_items()
            .filter(|i| i.entry.name == *name)
            .collect();
        let matches = if exact.is_empty() {
            let name = Zeroizing::new(name.to_lowercase());
            self.active_items()
                .filter(|i| i.search_metadata().name.as_str() == name.as_str())
                .collect()
        } else {
            exact
        };
        match matches.as_slice() {
            [] => Ok(None),
            [item] => Ok(Some(item)),
            items => Err(VaultError::InvalidInput(format!(
                "{} items are named {name:?} (IDs {}); pick one by ID, for example `--id {}`",
                items.len(),
                items
                    .iter()
                    .map(|i| i.entry.id.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                items[0].entry.id
            ))),
        }
    }
    /// Lenient lookup for checks that only need a unique match.
    fn target_item(&self, target: &Target) -> Option<&Item> {
        self.resolve_target(target).ok().flatten()
    }
    fn require_target(&self, target: &Target) -> Result<&Item, VaultError> {
        self.resolve_target(target)?
            .ok_or_else(|| VaultError::NotFound(not_found(target)))
    }
    fn entry_id(&self, target: &Target) -> Result<Option<usize>, VaultError> {
        Ok(self.resolve_target(target)?.map(|i| i.entry.id))
    }
    #[cfg(test)]
    fn metadata(&self, id: usize) -> Option<&EntryMetadata> {
        self.item(id).map(|i| &i.metadata)
    }
    pub fn revision(&self, id: usize) -> Option<u64> {
        self.item(id).map(|i| i.revision)
    }
    pub fn vault_id(&self) -> [u8; 16] {
        self.data.vault_id
    }
    pub fn vault_revision(&self) -> u64 {
        self.data.revision
    }
}
struct MetadataUpdate<'a> {
    kind: Option<ItemKind>,
    add_tags: &'a [String],
    remove_tags: &'a [String],
    clear_tags: bool,
    favorite: Option<bool>,
    add_urls: &'a [String],
    remove_urls: &'a [String],
    clear_urls: bool,
    primary_url: Option<&'a str>,
    password_changed: bool,
    set_fields: &'a [CustomField],
    remove_fields: &'a [String],
    clear_fields: bool,
}

pub(crate) struct AuditSnapshot {
    cached: Option<std::sync::Arc<audit::CachedAuditReport>>,
    entries: Vec<AuditEntrySnapshot>,
}

/// Labels and verifiers of one audited item revision. The session's audit
/// facts and every snapshot built from them share one copy, so a snapshot
/// copies no strings; the last owner to drop wipes it.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct AuditLabels {
    name: String,
    username: Option<String>,
    password_hash: String,
    password_changed: String,
    identity: (String, String),
}
#[derive(zeroize::Zeroize)]
struct AuditEntrySnapshot {
    id: usize,
    #[zeroize(skip)]
    labels: std::sync::Arc<AuditLabels>,
    weak: bool,
    stale: bool,
    missing_totp: bool,
}
impl std::ops::Deref for AuditEntrySnapshot {
    type Target = AuditLabels;
    fn deref(&self) -> &AuditLabels {
        &self.labels
    }
}

impl Drop for AuditSnapshot {
    fn drop(&mut self) {
        self.entries.zeroize();
    }
}

const PORTABLE_FORMAT: &str = "password-manager-portable";
const PORTABLE_VERSION: u8 = 1;

/// The portable export document, for tests that build one; imports stream
/// its items (`vault/import/json.rs`) and exports write `PortableExportRef`.
#[cfg(test)]
#[derive(Serialize, zeroize::Zeroize)]
struct PortableExport {
    format: String,
    version: u8,
    exported_at: String,
    items: Vec<PortableItem>,
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
struct PortableItem {
    id: usize,
    name: String,
    username: Option<String>,
    password: SecretString,
    url: Option<String>,
    notes: Option<SecretString>,
    created: Timestamp,
    modified: Timestamp,
    #[serde(rename = "type")]
    #[zeroize(skip)]
    kind: ItemKind,
    additional_urls: Vec<String>,
    custom_fields: Vec<CustomField>,
    password_changed: Option<Timestamp>,
    password_history: Vec<PortableRevision>,
    totp: Option<SecretString>,
    #[serde(default)]
    duo: Option<DuoCredentials>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    #[zeroize(skip)]
    favorite: bool,
    #[serde(default)]
    attachments: Vec<PortableAttachment>,
}

/// Portable attachments carry their content as standard base64.
#[derive(Serialize, Deserialize, zeroize::Zeroize)]
struct PortableAttachment {
    name: String,
    added: Timestamp,
    data: SecretString,
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
struct PortableRevision {
    password: SecretString,
    changed: Timestamp,
}

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct ImportedItem {
    portable: bool,
    entry: VaultEntry,
    #[zeroize(skip)]
    kind: ItemKind,
    additional_urls: Vec<String>,
    custom_fields: Vec<CustomField>,
    password_changed: Option<Timestamp>,
    password_history: Vec<PortableRevision>,
    totp: Option<SecretString>,
    duo: Option<DuoCredentials>,
    tags: Vec<String>,
    #[zeroize(skip)]
    favorite: bool,
    attachments: Vec<Attachment>,
}

impl ImportedItem {
    fn login(entry: VaultEntry) -> Self {
        Self {
            portable: false,
            entry,
            kind: ItemKind::Login,
            additional_urls: Vec::new(),
            custom_fields: Vec::new(),
            password_changed: None,
            password_history: Vec::new(),
            totp: None,
            duo: None,
            tags: Vec::new(),
            favorite: false,
            attachments: Vec::new(),
        }
    }
    /// Add a label from another manager (a folder, collection, or tag). Source
    /// labels may contain characters tags reserve, so they are adapted rather
    /// than rejecting the item.
    fn add_tag(&mut self, label: &str) {
        let mut tag: String = label
            .chars()
            .map(|c| if c == ',' || c.is_control() { ' ' } else { c })
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        while tag.len() > item_rules::MAX_TAG_BYTES {
            tag.pop();
        }
        let tag = tag.trim_end().to_owned();
        if !tag.is_empty()
            && self.tags.len() < item_rules::MAX_TAGS
            && !self.tags.iter().any(|t| t.eq_ignore_ascii_case(&tag))
        {
            self.tags.push(tag);
        }
    }
}

const BACKUP_MAGIC: &[u8; 8] = b"PMBACKUP";
/// An encrypted backup is a whole encrypted vault.
const MAX_BACKUP_BYTES: u64 = MAX_VAULT_BYTES;
use pm_contracts::vault::{MAX_MOBILE_TRANSFER_BYTES, MAX_VAULT_BYTES};
const MAX_IMPORT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_IMPORT_ITEMS: usize = 100_000;

/// The next vault or item revision, kept within the safe-integer range that
/// every client can represent.
fn next_revision(revision: u64) -> Option<u64> {
    revision
        .checked_add(1)
        .filter(|value| *value <= MAX_ITEM_ID)
}

fn run_blocking_io<T>(operation: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(operation)
    } else {
        operation()
    }
}

fn password_is_stale_at(changed: &str, days: u64, now: jiff::Timestamp) -> bool {
    let Some(changed) = crate::clock::parse(changed) else {
        return false;
    };
    let Some(threshold) = crate::clock::days(days) else {
        // Such a threshold exceeds every representable timestamp's age.
        return false;
    };
    now.duration_since(changed) >= threshold
}

impl Zeroize for Vault {
    fn zeroize(&mut self) {
        self.store.wipe();
        self.data.wipe_items();
        self.metadata.zeroize();
        self.data.next_item_id = 1;
        self.data.revision = 0;
    }
}
#[cfg(test)]
#[path = "vault/attachment_blob_tests.rs"]
mod attachment_blob_tests;
#[cfg(test)]
#[path = "vault_tests.rs"]
mod test;
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_attachment_blobs(data: &[u8]) {
    persistence::fuzz_attachment_blobs(data);
}
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_imports(text: &str) {
    for items in [
        import::import_csv(text, "synthetic.csv"),
        import::import_json(text, "synthetic.json"),
    ]
    .into_iter()
    .flatten()
    {
        drop(items);
    }
}

#[cfg(any(test, feature = "fixtures"))]
impl Vault {
    pub fn from_entries(entries: Vec<VaultEntry>, filename: Option<String>) -> Self {
        let mut vault = Self::memory();
        for mut entry in entries {
            if entry.id == 0 {
                entry.id = vault.data.next_item_id as usize;
            }
            let id = ItemId::from_public(entry.id).expect("valid fixture ID");
            vault.data.next_item_id = vault.data.next_item_id.max(id.0 + 1);
            let mut item = Item::new(entry, EntryMetadata::default());
            item.revision = 1;
            vault.data.items.insert(id, item);
        }
        if let Some(filename) = filename {
            vault.install_test_fixture(&filename);
        }
        vault
    }
    /// Save this fixture as a new vault `filename` in the data directory under
    /// the synthetic session `crate::encryption::synthetic_session(42, true)`.
    /// Edit an unsaved fixture (`from_entries(.., None)`) first: saved state
    /// changes only through transactions.
    pub fn install_test_fixture(&mut self, filename: &str) {
        self.install_new(
            &data_dir(),
            filename,
            &mut crate::encryption::synthetic_session(42, true),
        )
        .expect("fixture vault saves");
    }
    pub fn set_test_totp(&mut self, id: usize, value: &str) {
        self.item_mut(id).unwrap().authenticator = Some(Box::new(
            Authenticator::parse(value).expect("valid fixture authenticator"),
        ));
    }
    pub fn set_test_metadata(
        &mut self,
        id: usize,
        kind: ItemKind,
        urls: Vec<String>,
        fields: Vec<CustomField>,
    ) {
        self.item_mut(id).unwrap().metadata = EntryMetadata {
            kind,
            additional_urls: urls,
            password_changed: None,
            custom_fields: fields,
            ..EntryMetadata::default()
        };
    }
    pub fn set_test_trashed(&mut self, id: usize, deleted_at: &str) {
        self.item_mut(id).unwrap().lifecycle = Lifecycle::Trashed {
            deleted_at: deleted_at.into(),
        };
    }
    pub fn set_test_duo(&mut self, id: usize, credentials: DuoCredentials) {
        self.item_mut(id).unwrap().duo = Some(Box::new(DuoRecord {
            credentials,
            review_key: None,
        }));
    }
}

#[cfg(test)]
mod benchmarks;

/// A not-found message that names what was looked up.
fn not_found(target: &Target) -> String {
    match target {
        Target::Id(id) => format!("no item has ID {id}"),
        Target::Name(name) => format!("no item is named {name:?}"),
        _ => "item not found".into(),
    }
}
