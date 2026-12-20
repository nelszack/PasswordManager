use crate::secret::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub enum PasswordType {
    Password(String),
    Key(String),
}

impl std::fmt::Debug for PasswordType {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password(_) => formatter.write_str("Password(<redacted>)"),
            Self::Key(_) => formatter.write_str("Key(<redacted>)"),
        }
    }
}

impl Zeroize for PasswordEntry {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.url.zeroize();
        self.notes.zeroize();
        self.copy.zeroize();
    }
}

impl Zeroize for TypedEntry {
    fn zeroize(&mut self) {
        self.entry.zeroize();
        self.additional_urls.zeroize();
        self.custom_fields.zeroize();
        self.tags.zeroize();
    }
}

impl Zeroize for UnlockInfo {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.timeout.zeroize();
        self.vault_file.zeroize();
    }
}

impl Zeroize for Target {
    fn zeroize(&mut self) {
        match self {
            Self::Id(id) => id.zeroize(),
            Self::Name(name) | Self::Url(name) => name.zeroize(),
            Self::Vault { key, .. } => key.zeroize(),
        }
    }
}

impl Zeroize for EntryUpdate {
    fn zeroize(&mut self) {
        self.target.zeroize();
        self.update.name.zeroize();
        self.update.username.zeroize();
        self.update.url.zeroize();
        self.update.notes.zeroize();
        self.password.zeroize();
    }
}

impl Zeroize for TypedUpdate {
    fn zeroize(&mut self) {
        self.entry.zeroize();
        self.add_url.zeroize();
        self.remove_url.zeroize();
        self.set_fields.zeroize();
        self.remove_fields.zeroize();
        self.add_tags.zeroize();
        self.remove_tags.zeroize();
    }
}

impl Zeroize for ServerCommand {
    fn zeroize(&mut self) {
        match self {
            Self::Unlock(info) => info.zeroize(),
            Self::Add { entry, .. } => entry.zeroize(),
            Self::Get { target, .. }
            | Self::GetSecret(target)
            | Self::AuthenticatorData(target)
            | Self::Delete(target)
            | Self::History(target) => target.zeroize(),
            Self::GetField { target, name, .. } => {
                target.zeroize();
                name.zeroize();
            }
            Self::Update(update) => update.zeroize(),
            Self::Bulk {
                action: BulkAction::AddTags { tags },
                ..
            } => tags.zeroize(),
            Self::New(key) | Self::Rekey(key) => key.zeroize(),
            Self::Storage(command) => command.zeroize(),
            Self::CreateAndOpen { key, .. } => key.zeroize(),
            Self::Backup(request) | Self::RestoreBackup(request) => request.zeroize(),
            Self::Import(request) => request.zeroize(),
            Self::Totp(command) => command.zeroize(),
            Self::Duo(command) => command.zeroize(),
            Self::BrowserDuoItems(origin) => origin.zeroize(),
            Self::BrowserItems(query) => query.zeroize(),
            Self::BrowserLogin { domain, .. }
            | Self::BrowserAuthenticatorData { domain, .. }
            | Self::BrowserCopy { domain, .. } => domain.zeroize(),
            Self::CopyGenerated { value, .. } => value.zeroize(),
            Self::RestorePassword { target, .. } => target.zeroize(),
            Self::BrowserPasskeyCreate { verification, .. }
            | Self::BrowserPasskeyGet { verification, .. } => verification.zeroize(),
            Self::PasskeyDecision { secret, .. } | Self::SetPasskeyPin(secret) => secret.zeroize(),
            _ => {}
        }
    }
}

/// Canonical application operations. Wire tags and field names are explicit.
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "operation", content = "arguments", rename_all = "snake_case")]
pub enum ServerCommand {
    Kill,
    Lock(bool),
    Unlock(UnlockInfo),
    /// Allow or refuse a pending SSH agent signature.
    SshDecision {
        id: String,
        allow: bool,
    },
    /// Wait for the person to confirm a browser passkey request in the desktop
    /// app or CLI. Succeeds with a one-time verification token for `origin`.
    PasskeyVerification {
        origin: String,
    },
    /// Answer a waiting passkey confirmation: the master password or passkey
    /// PIN confirms it, `None` refuses it.
    PasskeyDecision {
        id: String,
        #[serde(default)]
        secret: Option<SecretString>,
    },
    /// Set (or with `None`, remove) this device's passkey PIN for the
    /// unlocked vault.
    SetPasskeyPin(Option<SecretString>),
    Status,
    Cloud(crate::cloud::Action),
    /// One page of the items a browser picker or the popup lists.
    BrowserItems(BrowserItemQuery),
    BrowserAutofillItem(usize),
    Add {
        entry: TypedEntry,
        copy_timeout: u8,
    },
    Get {
        target: Target,
        copy_timeout: u8,
        reveal_secrets: bool,
    },
    GetSecret(Target),
    Delete(Target),
    /// Apply a selection atomically against the displayed vault revision.
    Bulk {
        ids: Vec<usize>,
        base_revision: u64,
        action: BulkAction,
    },
    History(Target),
    RestorePassword {
        target: Target,
        revision: usize,
    },
    Trash,
    RestoreTrash(usize),
    PurgeTrash(Option<usize>),
    Audit(AuditOptions),
    Totp(TotpCommand),
    Backup(BackupRequest),
    RestoreBackup(BackupRequest),
    Update(TypedUpdate),
    Export {
        path: String,
        force: bool,
    },
    Import(ImportRequest),
    New(PasswordType),
    /// Create durably and install the cached credentials without deriving the
    /// key again. The reply distinguishes creation from opening the session.
    CreateAndOpen {
        key: PasswordType,
        timeout: u64,
    },
    Rekey(PasswordType),
    BrowserLogin {
        domain: String,
        id: usize,
    },
    /// How a captured sign-in relates to the site's saved logins: already
    /// saved, or which login an update would change (`LoginSaveReview`).
    /// Returns metadata only; the comparison happens here and no secret leaves.
    BrowserLoginSaveReview {
        domain: String,
        username: String,
        password: SecretString,
    },
    GetField {
        target: Target,
        name: String,
        copy_timeout: Option<u8>,
    },
    List(SearchFilter),
    /// Reconcile a bounded UI selection without transferring item contents.
    Selection {
        ids: Vec<usize>,
    },
    /// Refresh a previously unfiltered list using its session-bound cursor.
    RefreshList {
        cursor: String,
        loaded: usize,
    },
    ManagementItem {
        id: usize,
        reveal: bool,
    },
    ManagementCopy {
        id: usize,
        timeout: u8,
    },
    Duo(DuoCommand),
    AuthenticatorData(Target),
    BrowserAuthenticatorData {
        domain: String,
        id: usize,
    },
    /// Copy a site-matched login's value with timed clipboard clearing, so the
    /// browser never holds the secret. Counter-based codes are refused.
    /// `timeout: None` uses the configured clipboard timeout.
    BrowserCopy {
        domain: String,
        id: usize,
        field: BrowserCopyField,
        timeout: Option<u8>,
    },
    /// Copy any item's main secret (chosen in the popup's vault search) with
    /// timed clearing; the value never reaches the browser.
    BrowserCopyItem {
        id: usize,
        field: BrowserCopyField,
        timeout: Option<u8>,
    },
    /// Copy a value the browser generated, with timed clipboard clearing.
    CopyGenerated {
        value: SecretString,
        timeout: Option<u8>,
    },
    BrowserDuoItems(String),
    /// WebAuthn for a browser-verified origin; `request` is the page's options
    /// as WebAuthn JSON.
    BrowserPasskeys {
        origin: String,
        request: String,
    },
    /// `verification` is a token from `PasskeyVerification` for this origin.
    /// The service redeems it once and sets `verified`, which never comes from
    /// a client; only then does the vault report user verification.
    BrowserPasskeyCreate {
        origin: String,
        request: String,
        #[serde(default)]
        verification: Option<String>,
        #[serde(skip)]
        verified: bool,
    },
    BrowserPasskeyGet {
        origin: String,
        id: usize,
        request: String,
        #[serde(default)]
        verification: Option<String>,
        #[serde(skip)]
        verified: bool,
    },
    OperationStatus(String),
    Attachment(AttachmentCommand),
    /// Keep the connection open and receive a status record whenever the
    /// lock state, vault revision, or warnings change. Carries no secrets.
    StatusEvents,
    /// How the unlocked vault is stored on disk (docs/storage-log.md).
    Storage(StorageCommand),
    /// Keep this connection open as a persistent channel bound to the current
    /// unlock session (see `protocol::channel`). Carries no secrets.
    OpenChannel,
}

impl ServerCommand {
    /// Commands that start, end or replace the unlock session, stop the server,
    /// or take over their connection. They always use a connection of their
    /// own: a persistent channel is bound to one session and refuses them.
    pub fn needs_own_connection(&self) -> bool {
        matches!(
            self,
            Self::Kill
                | Self::Lock(_)
                | Self::Unlock(_)
                | Self::New(_)
                | Self::CreateAndOpen { .. }
                | Self::Delete(Target::Vault { .. })
                | Self::Import(ImportRequest { new: true, .. })
                | Self::StatusEvents
                | Self::OpenChannel
        )
    }
    /// Includes externally visible effects such as HOTP consumption and copies.
    pub fn is_mutation(&self) -> bool {
        !matches!(
            self,
            Self::Status
                | Self::StatusEvents
                | Self::OpenChannel
                | Self::SshDecision { .. }
                | Self::PasskeyVerification { .. }
                | Self::PasskeyDecision { .. }
                | Self::Cloud(_)
                | Self::History(_)
                | Self::Trash
                | Self::Audit(_)
                | Self::BrowserItems(_)
                | Self::BrowserAutofillItem(_)
                | Self::BrowserLogin { .. }
                | Self::BrowserLoginSaveReview { .. }
                // Copies leave the vault unchanged and are safe to repeat.
                | Self::BrowserCopy { .. }
                | Self::BrowserCopyItem { .. }
                | Self::CopyGenerated { .. }
                | Self::BrowserDuoItems(_)
                | Self::BrowserPasskeys { .. }
                | Self::BrowserPasskeyGet { .. }
                | Self::List(_)
                | Self::Selection { .. }
                | Self::RefreshList { .. }
                | Self::ManagementItem { .. }
                | Self::GetSecret(_)
                | Self::OperationStatus(_)
                | Self::Storage(StorageCommand::Status)
                | Self::Duo(DuoCommand::Requests { .. })
                | Self::Get {
                    copy_timeout: 0,
                    ..
                }
                | Self::GetField {
                    copy_timeout: None,
                    ..
                }
                | Self::Totp(TotpCommand::Watch {
                    copy_timeout: None,
                    ..
                })
        )
    }
    pub fn extends_unlock(&self) -> bool {
        !matches!(
            self,
            Self::Kill
                | Self::Lock(_)
                | Self::SshDecision { .. }
                | Self::PasskeyVerification { .. }
                | Self::Status
                | Self::OpenChannel
                | Self::Cloud(_)
                | Self::OperationStatus(_)
                | Self::BrowserDuoItems(_)
                | Self::BrowserItems(_)
                | Self::Duo(DuoCommand::Requests { .. })
                | Self::Totp(TotpCommand::Watch { .. })
        )
    }
    pub fn revision_target(&self) -> Option<&Target> {
        match self {
            Self::Update(update) => Some(&update.entry.target),
            Self::Delete(target)
            | Self::GetSecret(target)
            | Self::History(target)
            | Self::AuthenticatorData(target)
            | Self::Get { target, .. }
            | Self::GetField { target, .. }
            | Self::RestorePassword { target, .. } => Some(target),
            Self::Totp(
                TotpCommand::Set { target, .. }
                | TotpCommand::Remove { target }
                | TotpCommand::Show { target, .. }
                | TotpCommand::Watch { target, .. }
                | TotpCommand::Duo { target, .. },
            ) => Some(target),
            Self::Duo(
                DuoCommand::Enroll { target, .. }
                | DuoCommand::Requests { target }
                | DuoCommand::Respond { target, .. }
                | DuoCommand::Remove { target },
            ) => Some(target),
            Self::Attachment(
                AttachmentCommand::Add { target, .. }
                | AttachmentCommand::Save { target, .. }
                | AttachmentCommand::Remove { target, .. },
            ) => Some(target),
            _ => None,
        }
    }
    /// The item ID a command names directly. Unlike [`Self::revision_target`],
    /// whose lookup only resolves active items, revision checks use this to
    /// reach trashed items too, so the overlapping variants are intentional.
    pub fn target_id(&self) -> Option<usize> {
        let target = match self {
            Self::Update(update) => Some(&update.entry.target),
            Self::Delete(target)
            | Self::GetSecret(target)
            | Self::History(target)
            | Self::AuthenticatorData(target)
            | Self::Get { target, .. }
            | Self::GetField { target, .. }
            | Self::RestorePassword { target, .. } => Some(target),
            _ => None,
        };
        match target {
            Some(Target::Id(id)) => Some(*id),
            _ => match self {
                Self::ManagementItem { id, .. }
                | Self::ManagementCopy { id, .. }
                | Self::BrowserLogin { id, .. }
                | Self::BrowserAuthenticatorData { id, .. }
                | Self::BrowserCopy { id, .. }
                | Self::BrowserCopyItem { id, .. }
                | Self::BrowserPasskeyGet { id, .. }
                | Self::BrowserAutofillItem(id) => Some(*id),
                _ => None,
            },
        }
    }
}

/// Storage format management for the unlocked vault. Migration and discarding
/// the recovery copy are irreversible, so `key` must re-verify the person: the
/// unlocked vault's own master password or key file, checked against the
/// session (never stored). The service applies the unlock throttle.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum StorageCommand {
    Status,
    /// Move a single-file vault to authenticated transaction storage.
    Migrate {
        key: PasswordType,
    },
    /// Rewrite transaction storage as one fresh checkpoint.
    Compact,
    /// Delete the encrypted pre-migration copy.
    DiscardRecovery {
        key: PasswordType,
    },
}
impl Zeroize for StorageCommand {
    fn zeroize(&mut self) {
        if let Self::Migrate { key } | Self::DiscardRecovery { key } = self {
            key.zeroize();
        }
    }
}

/// How a desktop vault is saved on disk (docs/storage-log.md).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageFormat {
    /// One encrypted file, rewritten on every save. Every client opens it.
    #[default]
    SingleFile,
    /// Authenticated transaction storage: small encrypted records per save.
    /// Older releases cannot open it; other devices receive portable copies.
    Transaction,
}
impl StorageFormat {
    pub const ALL: [Self; 2] = [Self::SingleFile, Self::Transaction];
    /// The configuration and JSON spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::SingleFile => "single-file",
            Self::Transaction => "transaction",
        }
    }
}
impl std::fmt::Display for StorageFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SingleFile => "Single file (every release)",
            Self::Transaction => "Transaction storage (faster saves)",
        })
    }
}

/// File attachments. Paths are read and written by the local service; the
/// mobile bridge transfers bytes through its own requests instead.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum AttachmentCommand {
    Add {
        target: Target,
        path: String,
        /// Defaults to the file's name.
        name: Option<String>,
    },
    Save {
        target: Target,
        name: String,
        path: String,
        force: bool,
    },
    Remove {
        target: Target,
        name: String,
    },
}

#[derive(
    Serialize, Deserialize, Clone, Default, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
pub struct DuoCredentials {
    pub host: String,
    pub akey: String,
    pub pkey: String,
    pub private_key: SecretString,
}

impl std::fmt::Debug for DuoCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DuoCredentials(<redacted>)")
    }
}

#[derive(Serialize, Deserialize, zeroize::Zeroize)]
pub enum DuoCommand {
    Enroll {
        target: Target,
        activation: SecretString,
        mode: Option<OtpMode>,
        replace: bool,
    },
    Requests {
        target: Target,
    },
    Respond {
        target: Target,
        request_id: String,
        fingerprint: String,
        approve: bool,
        code: SecretString,
    },
    Remove {
        target: Target,
    },
}

impl std::fmt::Debug for DuoCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Enroll { target, .. } => f
                .debug_struct("DuoEnroll")
                .field("target", target)
                .finish_non_exhaustive(),
            Self::Requests { target } => f
                .debug_struct("DuoRequests")
                .field("target", target)
                .finish(),
            Self::Respond {
                target, approve, ..
            } => f
                .debug_struct("DuoRespond")
                .field("target", target)
                .field("approve", approve)
                .finish_non_exhaustive(),
            Self::Remove { target } => f.debug_struct("DuoRemove").field("target", target).finish(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DuoPushRequest {
    pub id: String,
    pub application: String,
    pub username: String,
    pub location: String,
    pub summary: String,
    pub expires_at: u64,
    pub code_digits: Option<usize>,
    pub unsupported: Option<String>,
    pub fingerprint: String,
}

impl DuoPushRequest {
    /// Whether the request can still be answered at `now` (Unix seconds).
    pub fn is_current(&self, now: u64) -> bool {
        self.expires_at > now
    }
}

/// A summary field a browser listing may leave out; the ID, revision, name,
/// kind and authenticator flags are always present.
#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SummaryField {
    Username,
    Urls,
    Tags,
}

/// What a browser listing holds. With `origin`, the logins saved for that
/// site; without it, only payment cards and identities (the browser never
/// lists every login). Pages are byte-bounded; `cursor` continues the listing
/// from the page that returned it ([`crate::vault::ItemPage::cursor`]) and is
/// refused once the unlock session or vault revision changes.
#[derive(Clone, Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
pub struct BrowserItemQuery {
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub kind: Option<ItemKind>,
    /// Only items with an authenticator (TOTP or HOTP).
    #[serde(default)]
    pub authenticator: bool,
    /// Matches names, usernames and addresses, ignoring case; empty matches all.
    #[serde(default)]
    pub search: String,
    /// Summary fields to fill in; empty fills every field.
    #[serde(default)]
    pub fields: Vec<SummaryField>,
    #[serde(default)]
    pub cursor: Option<String>,
}

impl Zeroize for BrowserItemQuery {
    fn zeroize(&mut self) {
        self.origin.zeroize();
        self.search.zeroize();
        self.cursor.zeroize();
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    /// Website or application credentials with username, password, and optional TOTP.
    #[default]
    Login,
    /// Free-form confidential text.
    SecureNote,
    /// Credit, debit, or other payment-card details.
    PaymentCard,
    /// Personal identity or contact information.
    Identity,
    /// Wireless network credentials.
    Wifi,
    /// Software product key and license details.
    SoftwareLicense,
    /// SSH private key or related connection details.
    SshKey,
    /// API token, client secret, or other service credential.
    ApiSecret,
}

/// A plaintext export format. The file name decides it, so every client
/// writes the same format for the same name and a typo such as `.jsn` is
/// refused instead of silently producing a lossy CSV file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    /// This application's portable JSON, with every detail.
    Json,
    /// Interoperable CSV for other password managers.
    Csv,
}

impl std::fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Json => "Portable JSON (keeps every detail)",
            Self::Csv => "CSV (for other password managers)",
        })
    }
}

impl ExportFormat {
    pub const ALL: [Self; 2] = [Self::Json, Self::Csv];

    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }

    /// The format a file name asks for, or why it asks for none. With
    /// `wanted`, the name must also match that choice.
    pub fn of_path(path: &str, wanted: Option<Self>) -> Result<Self, String> {
        let extension = std::path::Path::new(path)
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or_default();
        let found = Self::ALL
            .into_iter()
            .find(|format| extension.eq_ignore_ascii_case(format.extension()))
            .ok_or(
                "Choose a file name ending in .json (portable, keeps every detail) or .csv \
                 (for other password managers).",
            )?;
        match wanted {
            Some(wanted) if wanted != found => Err(format!(
                "The {} format needs a .{} file name.",
                wanted.extension().to_ascii_uppercase(),
                wanted.extension()
            )),
            _ => Ok(found),
        }
    }

    /// `path` with its extension replaced by this format's, for a picker.
    /// An empty path stays empty.
    pub fn with_extension(self, path: &str) -> String {
        if path.trim().is_empty() {
            return path.to_owned();
        }
        std::path::Path::new(path)
            .with_extension(self.extension())
            .to_string_lossy()
            .into_owned()
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ConflictPolicy {
    /// Leave the existing item unchanged and omit the imported duplicate.
    #[default]
    Skip,
    /// Replace the existing item with the imported item.
    Replace,
    /// Import the duplicate as another item with a distinct name.
    KeepBoth,
}

#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub value: SecretString,
    pub secret: bool,
}

impl std::fmt::Debug for CustomField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CustomField")
            .field("name", &self.name)
            .field("value", &"<redacted>")
            .field("secret", &self.secret)
            .finish()
    }
}

impl Zeroize for CustomField {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
        self.secret.zeroize();
        *self = Self::default();
    }
}

impl ItemKind {
    /// Kinds whose main secret is a password someone chose, so a weak-password
    /// search without a kind checks these (a card number is not a password).
    pub const PASSWORD_KINDS: [ItemKind; 3] =
        [ItemKind::Login, ItemKind::ApiSecret, ItemKind::Wifi];
}

impl std::fmt::Display for ItemKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::Login => "login",
            Self::SecureNote => "secure-note",
            Self::PaymentCard => "payment-card",
            Self::Identity => "identity",
            Self::Wifi => "wifi",
            Self::SoftwareLicense => "software-license",
            Self::SshKey => "ssh-key",
            Self::ApiSecret => "api-secret",
        };
        formatter.write_str(label)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SortField {
    /// Stable numeric entry ID.
    #[default]
    Id,
    /// Item name, compared case-insensitively.
    Name,
    /// Creation time.
    Created,
    /// Last modification time.
    Modified,
    /// Age of the current password.
    PasswordAge,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BulkAction {
    AddTags { tags: Vec<String> },
    Trash,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct ListOptions {
    /// Session-bound ordered result set, returned by an initial cached page.
    #[serde(default)]
    pub cursor: Option<String>,
    /// Retain only the matching IDs for subsequent pages (bounded, in-memory).
    #[serde(default)]
    pub cache_results: bool,
    /// Skip this many matches after filtering and sorting.
    #[serde(default)]
    pub offset: usize,
    /// Optional page size (1..=1000). Omitted means return every match.
    #[serde(default)]
    pub limit: Option<usize>,
    /// Return global tag and Duo navigation labels with this response.
    #[serde(default)]
    pub include_facets: bool,
    pub kind: Option<ItemKind>,
    pub has_totp: Option<bool>,
    pub weak: bool,
    pub stale_days: Option<u64>,
    pub sort: SortField,
    pub descending: bool,
    /// Keep only items carrying every listed tag (case-insensitive).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Keep only favorites (`true`) or only non-favorites (`false`).
    #[serde(default)]
    pub favorite: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct AuditOptions {
    /// Report login passwords at least this many days old.
    pub stale_days: Option<u64>,
    /// Check SHA-1 hash prefixes against the Pwned Passwords range API.
    pub check_breaches: bool,
    /// Treat logins without an authenticator as a health finding.
    pub require_totp: bool,
}

#[derive(Serialize, Deserialize)]
pub struct BackupRequest {
    pub path: String,
    pub key_pass: PasswordType,
    pub force: bool,
}

impl std::fmt::Debug for BackupRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BackupRequest")
            .field("path", &self.path)
            .field("key_pass", &"<redacted>")
            .field("force", &self.force)
            .finish()
    }
}

impl Zeroize for BackupRequest {
    fn zeroize(&mut self) {
        self.path.zeroize();
        self.key_pass.zeroize();
        self.force.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
pub struct UnlockInfo {
    pub key: PasswordType,
    pub timeout: u64,
    #[serde(default)]
    pub vault_file: Option<String>,
}

impl std::fmt::Debug for UnlockInfo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UnlockInfo")
            .field("vault_file", &self.vault_file)
            .field("key", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct PasswordEntry {
    pub name: String,
    pub username: Option<String>,
    pub password: SecretString,
    pub url: Option<String>,
    pub notes: Option<SecretString>,
    pub copy: bool,
}

/// Metadata changes supplied by any client. Secret replacement lives in EntryUpdate.
#[derive(Default, Serialize, Deserialize)]
pub struct EntryChanges {
    pub name: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<SecretString>,
}

impl std::fmt::Debug for EntryChanges {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EntryChanges")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("url", &self.url)
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl std::fmt::Debug for PasswordEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasswordEntry")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("url", &self.url)
            .field("notes", &self.notes.as_ref().map(|_| "<redacted>"))
            .field("copy", &self.copy)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
pub struct TypedEntry {
    pub entry: PasswordEntry,
    pub kind: ItemKind,
    pub additional_urls: Vec<String>,
    pub custom_fields: Vec<CustomField>,
    /// Free-form labels used to organize and filter items.
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
}

impl std::fmt::Debug for TypedEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TypedEntry")
            .field("name", &self.entry.name)
            .field("kind", &self.kind)
            .field("additional_urls", &self.additional_urls)
            .field("custom_field_count", &self.custom_fields.len())
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct SearchFilter {
    pub query: Option<String>,
    pub name: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<SecretString>,
    pub list: ListOptions,
}

#[derive(Serialize, Deserialize)]
pub enum TotpCommand {
    Set {
        target: Target,
        configuration: SecretString,
    },
    Show {
        target: Target,
        copy_timeout: Option<u8>,
    },
    Remove {
        target: Target,
    },
    Duo {
        target: Target,
        activation: SecretString,
        mode: OtpMode,
    },
    Watch {
        target: Target,
        copy_timeout: Option<u8>,
    },
}

/// What the browser popup may copy from a login matched to the current site.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BrowserCopyField {
    Username,
    Password,
    /// The current time-based code.
    Totp,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpMode {
    Hotp,
    Totp,
}

impl Zeroize for OtpMode {
    fn zeroize(&mut self) {
        *self = Self::Hotp;
    }
}

impl std::fmt::Debug for TotpCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Set { target, .. } => formatter
                .debug_struct("Set")
                .field("target", target)
                .field("configuration", &"<redacted>")
                .finish(),
            Self::Show {
                target,
                copy_timeout,
            } => formatter
                .debug_struct("Show")
                .field("target", target)
                .field("copy_timeout", copy_timeout)
                .finish(),
            Self::Watch {
                target,
                copy_timeout,
            } => formatter
                .debug_struct("Watch")
                .field("target", target)
                .field("copy_timeout", copy_timeout)
                .finish(),
            Self::Remove { target } => formatter
                .debug_struct("Remove")
                .field("target", target)
                .finish(),
            Self::Duo { target, mode, .. } => formatter
                .debug_struct("Duo")
                .field("target", target)
                .field("mode", mode)
                .field("activation", &"<redacted>")
                .finish(),
        }
    }
}

impl Zeroize for TotpCommand {
    fn zeroize(&mut self) {
        if let Self::Set { configuration, .. } = self {
            configuration.zeroize();
        }
        if let Self::Duo { activation, .. } = self {
            activation.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Target {
    Id(usize),
    Name(String),
    Url(String),
    Vault {
        key: PasswordType,
        keep_key: bool,
        vault_file: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
pub struct EntryUpdate {
    pub target: Target,
    pub update: EntryChanges,
    pub password: Option<SecretString>,
}

impl std::fmt::Debug for EntryUpdate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EntryUpdate")
            .field("target", &self.target)
            .field("changes_name", &self.update.name.is_some())
            .field("changes_username", &self.update.username.is_some())
            .field("changes_password", &self.password.is_some())
            .field("changes_url", &self.update.url.is_some())
            .field("changes_notes", &self.update.notes.is_some())
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
pub struct TypedUpdate {
    pub entry: EntryUpdate,
    pub kind: Option<ItemKind>,
    pub add_url: Vec<String>,
    pub remove_url: Vec<String>,
    pub clear_urls: bool,
    pub set_fields: Vec<CustomField>,
    pub remove_fields: Vec<String>,
    pub clear_fields: bool,
    #[serde(default)]
    pub add_tags: Vec<String>,
    #[serde(default)]
    pub remove_tags: Vec<String>,
    /// Remove every tag before applying `add_tags`.
    #[serde(default)]
    pub clear_tags: bool,
    /// Mark (`true`) or unmark (`false`) the item as a favorite.
    #[serde(default)]
    pub favorite: Option<bool>,
}

/// An entry edit that leaves the item's kind, websites, and custom fields alone.
impl From<EntryUpdate> for TypedUpdate {
    fn from(entry: EntryUpdate) -> Self {
        Self {
            entry,
            kind: None,
            add_url: vec![],
            remove_url: vec![],
            clear_urls: false,
            set_fields: vec![],
            remove_fields: vec![],
            clear_fields: false,
            add_tags: vec![],
            remove_tags: vec![],
            clear_tags: false,
            favorite: None,
        }
    }
}

impl std::fmt::Debug for TypedUpdate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TypedUpdate")
            .field("target", &self.entry.target)
            .field("kind", &self.kind)
            .field("add_url", &self.add_url)
            .field("remove_url", &self.remove_url)
            .field("clear_urls", &self.clear_urls)
            .field("custom_field_count", &self.set_fields.len())
            .field("remove_fields", &self.remove_fields)
            .field("clear_fields", &self.clear_fields)
            .field("add_tags", &self.add_tags)
            .field("remove_tags", &self.remove_tags)
            .field("clear_tags", &self.clear_tags)
            .field("favorite", &self.favorite)
            .field(
                "secret",
                &self.entry.password.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}
#[derive(Serialize, Deserialize)]
pub struct ImportRequest {
    pub path: String,
    pub new: bool,
    pub key_pass: Option<PasswordType>,
    pub preview: bool,
    pub conflicts: ConflictPolicy,
    pub password_history_limit: usize,
    /// A preview's `ImportReport::review`: the import is refused unless the
    /// file, duplicate policy and vault are unchanged since that preview.
    /// Without it (the CLI's direct import) the file is imported as found.
    #[serde(default)]
    pub review: Option<String>,
}

impl std::fmt::Debug for ImportRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ImportRequest")
            .field("path", &self.path)
            .field("new", &self.new)
            .field("key_pass", &"<redacted>")
            .field("preview", &self.preview)
            .field("conflicts", &self.conflicts)
            .field("password_history_limit", &self.password_history_limit)
            .field("review", &self.review)
            .finish()
    }
}

impl Zeroize for ImportRequest {
    fn zeroize(&mut self) {
        self.path.zeroize();
        self.key_pass.zeroize();
        self.password_history_limit.zeroize();
    }
}

impl Zeroize for PasswordType {
    fn zeroize(&mut self) {
        match self {
            PasswordType::Key(k) => {
                k.zeroize();
            }
            PasswordType::Password(p) => {
                p.zeroize();
            }
        }
    }
}

impl Drop for PasswordType {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;
    #[test]
    fn secret_commands_redact_debug_but_preserve_explicit_serialization() {
        let secret = " padded\ncommand-secret\n ";
        for command in [
            ServerCommand::Totp(TotpCommand::Set {
                target: Target::Id(1),
                configuration: secret.into(),
            }),
            ServerCommand::Totp(TotpCommand::Duo {
                target: Target::Id(1),
                activation: secret.into(),
                mode: OtpMode::Hotp,
            }),
            ServerCommand::Duo(DuoCommand::Respond {
                target: Target::Id(1),
                request_id: "request".into(),
                fingerprint: "a".repeat(128),
                approve: true,
                code: secret.into(),
            }),
        ] {
            assert!(!format!("{command:?}").contains("command-secret"));
            let encoded = serde_json::to_string(&command).unwrap();
            assert!(encoded.contains("command-secret"));
            let mut decoded: ServerCommand = serde_json::from_str(&encoded).unwrap();
            decoded.zeroize();
            assert!(
                !serde_json::to_string(&decoded)
                    .unwrap()
                    .contains("command-secret")
            );
        }
    }
    #[test]
    fn metadata_secret_updates_have_one_canonical_named_representation() {
        let command = ServerCommand::Update(TypedUpdate::from(EntryUpdate {
            target: Target::Id(7),
            update: EntryChanges {
                notes: Some("private note".into()),
                ..Default::default()
            },
            password: Some("".into()),
        }));
        let wire = serde_json::to_value(&command).unwrap();
        assert_eq!(wire["operation"], "update");
        assert_eq!(wire["arguments"]["entry"]["password"], "");
        assert!(
            wire["arguments"]["entry"]["update"]
                .get("generate_password")
                .is_none()
        );
        assert!(!format!("{command:?}").contains("private note"));
    }

    #[test]
    fn export_file_names_choose_one_format_for_every_client() {
        use ExportFormat::*;
        assert_eq!(ExportFormat::of_path("vault.JSON", None), Ok(Json));
        assert_eq!(
            ExportFormat::of_path("dir.v1/vault.csv", Some(Csv)),
            Ok(Csv)
        );
        for name in ["vault.jsn", "vault", "vault.json.txt"] {
            assert!(ExportFormat::of_path(name, None).is_err(), "{name}");
        }
        assert!(ExportFormat::of_path("vault.csv", Some(Json)).is_err());
        assert_eq!(Csv.with_extension("/tmp/vault.json"), "/tmp/vault.csv");
        assert_eq!(Json.with_extension("export"), "export.json");
        assert_eq!(Json.with_extension(""), "");
    }
}
