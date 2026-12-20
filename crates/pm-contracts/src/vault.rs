use crate::{secret::SecretString, types::ItemKind};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: usize,
    pub revision: u64,
    pub name: String,
    pub username: Option<String>,
    pub kind: ItemKind,
    pub urls: Vec<String>,
    pub has_totp: bool,
    pub has_duo: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
}
/// How a captured sign-in relates to the logins saved for its site, decided
/// from one vault snapshot so every client only renders it. Metadata only:
/// the password comparison happens in the vault and no secret is returned.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginSaveReview {
    /// A login that already holds this password and, when one was captured,
    /// this username. Saving would change nothing.
    pub already_saved: Option<ItemSummary>,
    /// Every login saved for the site, in vault order.
    pub candidates: Vec<ItemSummary>,
    /// IDs of candidates whose saved username is the captured one, ignoring
    /// case and surrounding space. Empty when no username was captured.
    pub username_matches: Vec<usize>,
    /// The login an update would change: the first username match, otherwise
    /// the first candidate. Updating it keeps its saved username.
    pub target: Option<ItemSummary>,
    /// No username was captured and the site has exactly one login: the new
    /// password almost certainly belongs to it (change-password forms).
    pub prefer_update: bool,
}
/// How the unlocked vault is stored on disk. Metadata only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageStatus {
    pub vault_file: String,
    pub format: crate::types::StorageFormat,
    /// Saves committed since the last compaction (transaction storage only).
    pub frames: u64,
    /// Bytes on disk: the vault file, plus its storage directory and sync
    /// snapshot for transaction storage.
    pub footprint_bytes: u64,
    /// An encrypted copy of the vault from before migration still exists.
    pub recovery_copy: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemPage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Identifies the vault snapshot so clients can restart changed page sequences.
    #[serde(default)]
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facets: Option<ListFacets>,
    pub items: Vec<ItemSummary>,
    pub total: usize,
    /// Some summary shows only a preview of a value (browser listings bound
    /// each one), so a search over these summaries can miss: search on the
    /// server instead. Unrelated to `cursor`: a complete listing can be
    /// truncated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}
/// Minimal replacement for a client's already loaded prefix, after one commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListRefresh {
    pub cursor: String,
    pub revision: u64,
    pub total: usize,
    pub order: Vec<usize>,
    pub items: Vec<ItemSummary>,
    pub facets: Option<ListFacets>,
}
/// Public navigation metadata independent of the current page and filters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListFacets {
    pub total: usize,
    pub tags: Vec<String>,
    pub duo_accounts: Vec<ItemLabel>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemLabel {
    pub id: usize,
    pub name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryPage {
    pub history: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashSummary {
    pub id: usize,
    pub name: String,
    pub kind: ItemKind,
    pub username: Option<String>,
    pub deleted: String,
    pub has_totp: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashPage {
    pub trash: Vec<TrashSummary>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemField {
    pub name: String,
    pub secret: bool,
    pub value: Option<SecretString>,
}
/// A passkey a person can choose for a sign-in; no key material.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasskeyChoice {
    pub id: usize,
    pub revision: u64,
    pub rp_id: String,
    pub user_name: String,
    pub display_name: String,
}
/// An attachment's metadata; its content is fetched or saved separately.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentInfo {
    pub name: String,
    pub size: u64,
    pub added: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemDetail {
    pub id: usize,
    pub revision: u64,
    pub name: String,
    pub username: Option<String>,
    pub kind: ItemKind,
    pub urls: Vec<String>,
    pub notes: Option<SecretString>,
    pub password: Option<SecretString>,
    pub has_secret: bool,
    pub fields: Vec<ItemField>,
    pub has_totp: bool,
    pub has_duo: bool,
    /// Whether the authenticator is time-based or counter-based, without reading a code.
    #[serde(default)]
    pub otp_mode: Option<crate::types::OtpMode>,
    /// Passkey records hide their key material and cannot be edited as ordinary items.
    #[serde(default)]
    pub is_passkey: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub attachments: Vec<AttachmentInfo>,
    pub created: String,
    pub modified: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserLogin {
    pub id: usize,
    pub revision: u64,
    pub name: String,
    pub username: Option<String>,
    pub password: SecretString,
    pub has_totp: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutofillItem {
    pub id: usize,
    pub revision: u64,
    pub name: String,
    pub kind: ItemKind,
    pub username: Option<String>,
    /// Values by autofill role (`cc-number`, `given-name`, ...), computed by
    /// the vault as for Android; other custom fields never leave it.
    pub values: std::collections::BTreeMap<String, SecretString>,
}
/// Public audit findings contain labels and counts, never password hashes or secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLabel {
    pub id: usize,
    pub name: String,
    pub username: Option<String>,
    pub password_changed: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub total: usize,
    pub healthy: usize,
    pub score: usize,
    pub weak: Vec<AuditLabel>,
    pub reused: Vec<Vec<AuditLabel>>,
    pub duplicates: Vec<Vec<AuditLabel>>,
    pub stale: Vec<AuditLabel>,
    pub missing_totp: Vec<AuditLabel>,
    pub breached: Vec<(AuditLabel, u64)>,
    pub breach_error: Option<String>,
    pub unchecked: Vec<AuditLabel>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub total: usize,
    pub added: usize,
    pub replaced: usize,
    pub skipped: usize,
    pub renamed: usize,
    pub preview: bool,
    pub unsupported: usize,
    pub loss_count: usize,
    /// Bounded, secret-free descriptions indexed by source row/item.
    pub losses: Vec<String>,
    /// From a preview: pass it back as the import's `review` to apply exactly
    /// what was previewed (same file, duplicate policy and vault state).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<String>,
    /// From an import into a new vault: the vault file it created, so the
    /// client selects exactly that vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_file: Option<String>,
}

/// The largest encrypted vault any client stores, backs up, or syncs. The
/// sync server (`sync-server/main.go`, `maxVault`) enforces the same value;
/// a test checks they agree.
pub const MAX_VAULT_BYTES: u64 = 128 * 1024 * 1024;

/// The largest file the Android app exchanges with the vault in one transfer
/// (imports, exports, backups, vault files and snapshots).
pub const MAX_MOBILE_TRANSFER_BYTES: usize = 16 * 1024 * 1024;

/// Bounded mutation delta, valid only against the stated vault revision/session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemChanges {
    pub base_revision: u64,
    pub revision: u64,
    pub items: Vec<ItemSummary>,
    pub removed: Vec<usize>,
}

/// Active members of a UI selection at one atomic vault snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemSelection {
    pub revision: u64,
    pub ids: Vec<usize>,
}
