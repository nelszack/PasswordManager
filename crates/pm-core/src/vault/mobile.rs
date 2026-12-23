//! Android/iOS bridge over the shared vault. Vault management uses the same
//! typed `ServerCommand`s as the desktop service; only work that is genuinely
//! mobile (byte-based files, biometrics, passkeys, platform autofill, and
//! local settings) has its own request types.
use super::*;
use crate::{
    cloud::{
        Choice, CloudClient, Resolution,
        engine::{self, Bind, Snapshot, SyncHost},
    },
    operations::{self, Deferred, Stale, VaultHost},
    passkey::{self, Passkey, PasskeyIdentity},
    protocol::{ResponseCode, ResponsePayload, RpcResponse},
    secret::SecretString,
    types::{ServerCommand, TotpCommand},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[path = "mobile_tools.rs"]
mod tools;

const LOCKED: &str = "Vault is locked";
const ITEM_CHANGED: &str = "Item changed since it was opened; reopen it before continuing";
const INTERRUPTED: &str = "Operation interrupted; vault locked. A remote change may have \
                           completed; inspect before retrying";
const SYNC_BUSY: &str = "A background sync is still running; try again shortly";
/// How long a request from the app waits for a running background sync.
const SYNC_TURN_WAIT: Duration = Duration::from_secs(15);
/// Largest request accepted over the FFI boundary (encoded imports and backups).
const MAX_REQUEST_BYTES: usize = 180 * 1024 * 1024;
/// Largest key material: key files are small, and a password is far shorter.
const MAX_KEY_BYTES: usize = 1024 * 1024;
/// Biometric material is the vault's 32-byte data key followed by its 16-byte
/// vault ID. It opens the vault until the data key is rotated; a credential
/// change (a new key block) leaves it valid, though the app asks for a new
/// enrollment after one.
const KEY_BYTES: usize = 32;
const MATERIAL_BYTES: usize = KEY_BYTES + 16;
/// A system file picker hands over one document; local storage is a
/// manifest plus a directory, so its manifest alone is refused.
const MANIFEST_IMPORT: &str = "This file is the manifest of a vault's local storage and cannot \
be imported on its own. On the desktop, export an encrypted vault snapshot or an encrypted \
backup and import that file instead";

/// File content sent with a request: raw bytes from [`MobileVault::call_binary`],
/// or the base64url `data` field of a JSON request, decoded before routing.
/// Key material uses the same type but only ever arrives as raw bytes.
type Payload = Zeroizing<Vec<u8>>;

/// The raw bytes beside a [`MobileVault::call_binary`] request: file
/// content, and key material for the requests that take one.
#[derive(Default)]
pub struct Binary {
    pub data: Option<Payload>,
    pub key: Option<Payload>,
}

#[cfg(test)]
impl Binary {
    /// File content only, without key material.
    fn content(data: Option<Payload>) -> Self {
        Self { data, key: None }
    }
}

/// What a request's key material is: the UTF-8 bytes of a password, or the
/// raw bytes of a key file.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
enum Credential {
    Password,
    KeyFile,
}

thread_local! {
    /// File content a handler returns, collected by the call on this thread.
    /// Handlers producing it run synchronously on the calling thread.
    static OUTGOING: std::cell::RefCell<Option<Payload>> = const { std::cell::RefCell::new(None) };
}

/// Return file content beside the reply instead of base64 inside it.
fn binary_reply(bytes: Payload) -> Value {
    OUTGOING.with(|slot| *slot.borrow_mut() = Some(bytes));
    json!({})
}

fn take_outgoing() -> Option<Payload> {
    OUTGOING.with(|slot| slot.borrow_mut().take())
}

#[cfg(test)]
thread_local! {
    /// Benchmarks and differential tests: take the generic request parser and
    /// always enter the runtime, as before the JNI fast paths.
    static REFERENCE_PATH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn reference_path() -> bool {
    REFERENCE_PATH.with(std::cell::Cell::get)
}

#[cfg(not(test))]
const fn reference_path() -> bool {
    false
}

/// One request from the app. The JSON envelope is process-local; never log it.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    // Available while locked.
    Lock,
    Status,
    Vaults,
    // Key material (`key` fields) never appears in the JSON request: it
    // arrives as raw bytes beside it (see `MobileVault::call_binary`).
    Unlock {
        vault: String,
        credential: Credential,
        #[serde(skip)]
        key: Payload,
    },
    /// `key` is the material `biometric_material` returned.
    BiometricUnlock {
        vault: String,
        #[serde(skip)]
        key: Payload,
    },
    /// `key` is the new master password.
    Create {
        #[serde(skip)]
        key: Payload,
    },
    /// `key` is the new vault's key file.
    CreateKey {
        #[serde(skip)]
        key: Payload,
    },
    /// A new random key file, returned as raw bytes.
    NewKeyFile,
    ImportVault {
        #[serde(skip)]
        data: Payload,
    },
    RestoreBackup {
        #[serde(skip)]
        data: Payload,
        credential: Credential,
        #[serde(skip)]
        key: Payload,
    },
    SettingsGet,
    SettingsSave {
        settings: tools::MobileSettings,
    },
    Generate(tools::GeneratorOptions),
    /// `key` is the password to assess.
    Passcheck {
        #[serde(skip)]
        key: Payload,
    },
    /// Per-type editor labels and suggested custom fields, shared with the desktop.
    ItemProfiles,
    /// Password generator limits and defaults, shared with every client.
    GeneratorPolicy,
    /// Field-classification rules shared with the browser extension
    /// (`pm_contracts::autofill::rules_json`).
    AutofillRules,
    /// Mobile setting ranges and defaults and file-size limits.
    MobilePolicy,
    /// The user is active in the app: extends the idle timeout. Status reads
    /// never do, so background checks cannot keep a vault unlocked.
    Touch,
    CloudList {
        server: String,
        token: SecretString,
    },
    CloudDownload {
        server: String,
        token: SecretString,
        id: String,
        #[serde(default)]
        copy: bool,
    },
    // Require an unlocked vault.
    Vault {
        command: Box<ServerCommand>,
        expected_revision: Option<u64>,
        /// The session the app read its item IDs in (from a reply's
        /// `session`); the command is refused after a lock and unlock.
        #[serde(default)]
        expected_session: Option<String>,
        /// The user confirmed an irreversible command (see `confirmation`).
        #[serde(default)]
        confirmed: bool,
        /// With a `list` command only: item IDs the app has selected. The
        /// reply's `selected` lists those still active in the same snapshot
        /// as the page, so the selection and the page's revision agree.
        #[serde(default)]
        selected: Option<Vec<usize>>,
    },
    Logins {
        origin: String,
    },
    LoginSuggestions {
        origin: String,
        #[serde(default)]
        hostname_only: bool,
        #[serde(default)]
        otp_only: bool,
        limit: usize,
        expected_session: String,
    },
    HostnameLogins {
        origin: String,
    },
    /// Whether a captured sign-in is already saved and which login an update
    /// would change, from one snapshot (`LoginSaveReview`). `candidates` are
    /// the `logins` (or, with `hostname_only`, `hostname_logins`) choices.
    LoginSaveReview {
        origin: String,
        #[serde(default)]
        hostname_only: bool,
        #[serde(default)]
        username: String,
        password: SecretString,
    },
    OtpLogins {
        origin: String,
        #[serde(default)]
        hostname_only: bool,
    },
    Login {
        id: usize,
        origin: String,
    },
    /// Roles of described form fields for card and identity autofill. Pure
    /// classification; available while locked.
    TypedFields {
        fields: Vec<String>,
    },
    /// Cards or identities to choose from (names only).
    TypedChoices {
        kind: ItemKind,
    },
    /// The chosen item's values for the form's roles.
    TypedValues {
        id: usize,
        kind: ItemKind,
        roles: Vec<String>,
    },
    SiteOtp {
        id: usize,
        origin: String,
    },
    Snapshot,
    /// The open vault's key and authenticated header prefix, returned as raw
    /// bytes, for the app to wrap with a biometric-bound device key.
    BiometricMaterial,
    Passkeys {
        request: Option<Value>,
    },
    PasskeyValidate {
        id: usize,
        request: Value,
    },
    PasskeyCreate {
        request: Value,
        origin: String,
        client_hash: Option<String>,
    },
    PasskeyGet {
        id: usize,
        request: Value,
        origin: String,
        client_hash: Option<String>,
    },
    Sync {
        server: String,
        token: SecretString,
        /// Report a disabled vault as `{"synced": false, "disabled": true}`
        /// instead of failing, so background syncs need no status read first.
        #[serde(default)]
        if_enabled: bool,
        /// A follow-up sync after a change. It runs to completion even if the
        /// app locks meanwhile: it can upload only the encrypted snapshot taken
        /// while unlocked, and its apply step still needs that same session.
        #[serde(default)]
        background: bool,
    },
    SyncStatus,
    SyncCheck {
        server: String,
        token: SecretString,
    },
    SyncEnabled {
        server: String,
        token: SecretString,
        enabled: bool,
    },
    CloudConflicts {
        server: String,
        token: SecretString,
    },
    CloudResolve {
        server: String,
        token: SecretString,
        review_token: String,
        choices: Vec<Choice>,
    },
    ExportItems {
        format: Option<String>,
        #[serde(default)]
        confirmed: bool,
    },
    /// Attach a file chosen with the system picker (base64url content).
    AttachmentAdd {
        id: usize,
        name: String,
        #[serde(skip)]
        data: Payload,
        expected_revision: Option<u64>,
    },
    /// An attachment's content as base64url, for saving with the system picker.
    AttachmentData {
        id: usize,
        name: String,
    },
    ImportItems {
        #[serde(skip)]
        data: Payload,
        conflicts: Option<ConflictPolicy>,
        preview: Option<bool>,
        review_token: Option<String>,
    },
    BackupCreate {
        credential: Credential,
        #[serde(skip)]
        key: Payload,
    },
    Rekey {
        credential: Credential,
        #[serde(skip)]
        key: Payload,
    },
    /// Counts this vault's recovery copies still encrypted with old credentials.
    RekeyRecovery,
    DeleteRekeyRecovery {
        #[serde(default)]
        confirmed: bool,
    },
    /// Stops showing a credential notice the person saw (`notice`, as a
    /// reply carried it) for the recovery copies it names.
    DismissCredentialNotice {
        notice: String,
    },
    DeleteVault {
        #[serde(default)]
        confirmed: bool,
    },
    PurgeExpired,
}

impl Request {
    fn needs_unlock(&self) -> bool {
        !matches!(
            self,
            Self::Lock
                | Self::Status
                | Self::Vaults
                | Self::Unlock { .. }
                | Self::BiometricUnlock { .. }
                | Self::Create { .. }
                | Self::CreateKey { .. }
                | Self::NewKeyFile
                | Self::ImportVault { .. }
                | Self::RestoreBackup { .. }
                | Self::SettingsGet
                | Self::SettingsSave { .. }
                | Self::Generate(_)
                | Self::Passcheck { .. }
                | Self::ItemProfiles
                | Self::GeneratorPolicy
                | Self::AutofillRules
                | Self::MobilePolicy
                | Self::Touch
                | Self::CloudList { .. }
                | Self::CloudDownload { .. }
                | Self::TypedFields { .. }
        )
    }

    /// Requests that open a new unlock session.
    fn opens_session(&self) -> bool {
        matches!(
            self,
            Self::Unlock { .. }
                | Self::BiometricUnlock { .. }
                | Self::Create { .. }
                | Self::CreateKey { .. }
        )
    }
}

/// The app's lock signal. It is raised without the vault mutex, so it can wake
/// network waits at once. New requests are refused until the app sends `lock`;
/// requests already running when it was raised stay cancelled even after that
/// `lock` clears it.
pub struct Cancellation {
    raised: AtomicBool,
    generation: AtomicU64,
    notify: tokio::sync::Notify,
}

impl Cancellation {
    pub const fn new() -> Self {
        Self {
            raised: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            notify: tokio::sync::Notify::const_new(),
        }
    }

    /// Raised on background, screen-off, or an explicit lock in the app.
    pub fn signal(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.raised.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    fn clear(&self) {
        self.raised.store(false, Ordering::SeqCst);
    }
}

impl Default for Cancellation {
    fn default() -> Self {
        Self::new()
    }
}

/// One request's view of the lock signal.
#[derive(Clone, Copy)]
struct Ticket {
    flag: Option<&'static Cancellation>,
    generation: u64,
}

impl Ticket {
    fn new(flag: Option<&'static Cancellation>) -> Self {
        Self {
            flag,
            generation: flag.map_or(0, |f| f.generation.load(Ordering::SeqCst)),
        }
    }

    fn cancelled(&self) -> bool {
        self.flag.is_some_and(|f| {
            f.raised.load(Ordering::SeqCst)
                || f.generation.load(Ordering::SeqCst) != self.generation
        })
    }

    /// Completes once this request is cancelled; never without a signal.
    async fn wait(&self) {
        let Some(flag) = self.flag else {
            return std::future::pending().await;
        };
        loop {
            // Register before checking, so a signal in between still wakes us.
            let mut notified = std::pin::pin!(flag.notify.notified());
            notified.as_mut().enable();
            if self.cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// One vault per app process. Vault state has its own mutex, held only for
/// local work: sync, Duo, and breach-check network transfers run without it,
/// and anything they bring back is re-checked against the unlock session (and,
/// for sync, the file and checkpoint) they started from. Adapters must also
/// signal [`Cancellation`] on background/screen lock.
pub struct MobileVault {
    state: Arc<Mutex<MobileState>>,
    /// Serializes sync-engine operations that write checkpoints or files.
    /// Async, so a waiting request wakes when it is released or cancelled.
    sync: tokio::sync::Mutex<()>,
    cancellation: Option<&'static Cancellation>,
}

/// Everything that requires the vault mutex.
struct MobileState {
    directory: PathBuf,
    /// The same locked/unlocked capability the desktop worker owns. Its
    /// session ID keeps reviews and late network replies from crossing unlocks.
    session: VaultSession,
    /// What belongs to the open session; see [`MobileState::opened`].
    opened: Option<Opened>,
    settings: tools::MobileSettings,
    /// The last reply generation handed out (see [`envelope`]). Bumped while
    /// the session is read, so a larger generation always reports a later
    /// session state.
    generation: u64,
}

/// State that lives exactly as long as one unlock session. It counts only
/// while `epoch` is the session's, so however the session ends (lock, idle
/// timeout, or a failed change that drops its credentials) none of it
/// carries over to a later session.
struct Opened {
    epoch: [u8; 16],
    touched: Instant,
    /// True only when unlocked with the original password or key file, not biometrics.
    primary: bool,
    /// The last import preview's review token (see `Vault::import_contents`),
    /// so an import must follow a preview in this session.
    import_review: Option<String>,
    /// Stored passkey identities grouped by relying party (see
    /// [`MobileState::passkey_identities`]). No signing keys; dropped on lock.
    passkeys: Option<PasskeyIndex>,
}

/// Public passkey identities by RP ID, for the vault snapshot `key` names.
/// Any vault change moves the revision; changes that arrive without a local
/// commit (sync, deferred work, credential changes) also drop it explicitly.
struct PasskeyIndex {
    key: ([u8; 16], u64),
    by_rp: std::collections::BTreeMap<String, Vec<(usize, PasskeyIdentity)>>,
}

impl Drop for PasskeyIndex {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (mut rp, identities) in std::mem::take(&mut self.by_rp) {
            rp.zeroize();
            for (_, mut identity) in identities {
                identity.credential_id.zeroize();
                identity.rp_id.zeroize();
                identity.user_name.zeroize();
                identity.display_name.zeroize();
            }
        }
    }
}

/// One autofill chip: the public fields of an `otp_logins`, `hostname_logins`
/// or `logins` entry that the chip and its selection token use.
#[derive(Serialize)]
struct LoginChip {
    id: usize,
    name: String,
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
}

/// A bounded prefix of the autofill choices, serialized without a JSON tree.
#[derive(Serialize)]
struct LoginSuggestions {
    items: Vec<LoginChip>,
    has_more: bool,
}

#[derive(Serialize)]
#[serde(untagged)]
enum MobileReply {
    Json(Value),
    Suggestions(LoginSuggestions),
}

impl MobileReply {
    fn into_json(self) -> Value {
        match self {
            Self::Json(value) => value,
            Self::Suggestions(value) => serde_json::to_value(value).expect("chip serialization"),
        }
    }

    fn wipe(&mut self) {
        if let Self::Json(value) = self {
            crate::secret::wipe_json(value);
        }
    }
}

/// A shared vault command after its vault step, waiting for deferred work.
struct PreparedCommand {
    reply: Option<RpcResponse>,
    deferred: Deferred,
    existing_update: bool,
    session: Option<String>,
    /// The requested selection's surviving IDs, read with the list.
    selected: Option<Vec<usize>>,
}

impl Drop for MobileState {
    fn drop(&mut self) {
        self.lock();
    }
}

/// Locks the vault state. A panic while it was held may have interrupted a
/// change, so a poisoned state is locked before anyone uses it again.
fn guard(state: &Mutex<MobileState>) -> MutexGuard<'_, MobileState> {
    state.lock().unwrap_or_else(|poisoned| {
        state.clear_poison();
        let mut owner = poisoned.into_inner();
        owner.lock();
        owner
    })
}

impl Request {
    /// Where this request keeps its file content, for those that take one.
    fn payload_mut(&mut self) -> Option<&mut Payload> {
        match self {
            Self::ImportVault { data }
            | Self::RestoreBackup { data, .. }
            | Self::AttachmentAdd { data, .. }
            | Self::ImportItems { data, .. } => Some(data),
            _ => None,
        }
    }

    /// Where this request keeps its key material, for those that take one.
    fn key_mut(&mut self) -> Option<&mut Payload> {
        match self {
            Self::Unlock { key, .. }
            | Self::BiometricUnlock { key, .. }
            | Self::Create { key }
            | Self::CreateKey { key }
            | Self::RestoreBackup { key, .. }
            | Self::Passcheck { key }
            | Self::BackupCreate { key, .. }
            | Self::Rekey { key, .. } => Some(key),
            _ => None,
        }
    }

    /// Requests whose reply content is key material. They are refused on the
    /// JSON text path, which would carry it base64-encoded inside a string.
    fn returns_key(&self) -> bool {
        matches!(self, Self::BiometricMaterial | Self::NewKeyFile)
    }
}

impl MobileVault {
    pub fn new(directory: PathBuf) -> Result<Self, String> {
        if !directory.is_absolute() {
            return Err("Mobile storage path must be absolute".into());
        }
        fs::create_dir_all(&directory).map_err(|_| "Could not create mobile storage")?;
        crate::file::set_private_dir_perms(&directory)
            .map_err(|_| "Could not protect mobile storage")?;
        let settings = tools::MobileSettings::load(&directory)?;
        crate::password::warm_estimator();
        Ok(Self {
            state: Arc::new(Mutex::new(MobileState {
                directory,
                session: VaultSession::Locked,
                opened: None,
                settings,
                generation: 0,
            })),
            sync: tokio::sync::Mutex::new(()),
            cancellation: None,
        })
    }

    /// Android's lock signal is independent of the vault mutex.
    pub fn set_cancellation(&mut self, flag: &'static Cancellation) {
        self.cancellation = Some(flag);
    }

    pub fn lock(&self) {
        self.state().lock();
    }

    fn state(&self) -> MutexGuard<'_, MobileState> {
        guard(&self.state)
    }

    /// The current unlock session, if any (see [`envelope`]).
    pub fn session(&self) -> Option<String> {
        self.state().session_id()
    }

    /// The current unlock session, whether it was opened with the original
    /// password or key file, and a new reply generation, all read under one
    /// hold of the state lock (see [`envelope`]).
    fn session_report(&self) -> (Option<String>, bool, u64) {
        let mut state = self.state();
        state.generation += 1;
        (state.session_id(), state.primary_unlock(), state.generation)
    }

    /// Held for one sync-engine operation; never while holding the vault state.
    /// A background sync can hold it for a long upload and ignores the lock
    /// signal, so a request from the app stops waiting at the lock signal or
    /// after [`SYNC_TURN_WAIT`] instead of blocking its request thread. A
    /// background sync (`patient`) waits for the turn however long it takes.
    /// Request threads are never runtime threads, so both waits may block.
    fn sync_turn(
        &self,
        ticket: &Ticket,
        patient: bool,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, String> {
        if patient {
            return Ok(self.sync.blocking_lock());
        }
        mobile_runtime()?.block_on(async {
            tokio::select! {
                // A free turn is taken even after the lock signal, as before.
                biased;
                turn = tokio::time::timeout(SYNC_TURN_WAIT, self.sync.lock()) => {
                    turn.map_err(|_| SYNC_BUSY.to_owned())
                }
                () = ticket.wait() => Err(INTERRUPTED.to_owned()),
            }
        })
    }

    /// JSON is only a process-local FFI envelope. Never log requests or results.
    /// Safe to call from several threads: local work is serialized by the vault
    /// mutex, and network work runs between its snapshot and apply steps.
    /// File content travels base64url-encoded in the JSON `data` field, both
    /// ways. [`Self::call_binary`] passes it as raw bytes instead.
    /// Key material never travels this way: requests that take or return it
    /// are refused here (see [`Self::call_binary`]).
    pub fn call(&self, input: &str) -> Result<Value, String> {
        let (value, outgoing) = self.call_inner(input, None)?;
        let mut value = value.into_json();
        if let (Some(bytes), Value::Object(reply)) = (outgoing, &mut value) {
            reply.insert("data".into(), Value::String(passkey::encode(&*bytes)));
        }
        Ok(value)
    }

    /// Like [`Self::call`], with imports, backups and attachments as raw bytes
    /// beside a JSON request without `data`, and file content in replies
    /// returned the same way. Avoids base64 and the large text copies it
    /// causes on both sides of the FFI boundary.
    ///
    /// This is also the only route for key material: passwords (as UTF-8),
    /// key files and biometric material arrive as `bytes.key`, and key
    /// material a request returns (biometric material, a new key file) comes
    /// back as the reply content. None of it ever becomes JSON text.
    pub fn call_binary(
        &self,
        input: &str,
        bytes: Binary,
    ) -> Result<(Value, Option<Payload>), String> {
        if bytes
            .data
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_REQUEST_BYTES)
            || bytes
                .key
                .as_ref()
                .is_some_and(|key| key.len() > MAX_KEY_BYTES)
        {
            return Err("Mobile request exceeds limit".into());
        }
        self.call_inner(input, Some(bytes))
            .map(|(value, content)| (value.into_json(), content))
    }

    /// JNI text path: serialize hot replies directly, without a generic JSON tree.
    pub fn call_json(&self, input: &str) -> Zeroizing<String> {
        let result = self.call_inner(input, None).map(|(value, outgoing)| {
            if let Some(bytes) = outgoing {
                let mut value = value.into_json();
                if let Value::Object(reply) = &mut value {
                    reply.insert("data".into(), Value::String(passkey::encode(&*bytes)));
                }
                MobileReply::Json(value)
            } else {
                value
            }
        });
        let (session, primary, generation) = self.session_report();
        #[derive(Serialize)]
        struct Envelope<'a> {
            ok: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            data: Option<&'a MobileReply>,
            #[serde(skip_serializing_if = "Option::is_none")]
            code: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            notice: Option<String>,
            session: Option<String>,
            primary: bool,
            generation: u64,
        }
        let notice = take_reply_notice();
        let (data, code, error, notice) = match &result {
            Ok(data) => (Some(data), None, None, None),
            Err(error) => (None, Some(error_code(error)), Some(error.as_str()), notice),
        };
        let text = Zeroizing::new(
            serde_json::to_string(&Envelope {
                ok: result.is_ok(),
                data,
                code,
                error,
                notice,
                session,
                primary,
                generation,
            })
            .expect("mobile reply serialization"),
        );
        if let Ok(mut reply) = result {
            reply.wipe();
        }
        text
    }

    /// `binary` holds the raw bytes of a [`Self::call_binary`] request, or
    /// `None` on the JSON text path, where content arrives as a JSON field
    /// and key material cannot arrive or leave at all.
    fn call_inner(
        &self,
        input: &str,
        binary: Option<Binary>,
    ) -> Result<(MobileReply, Option<Payload>), String> {
        if input.len() > MAX_REQUEST_BYTES {
            return Err("Mobile request exceeds limit".into());
        }
        let text_path = binary.is_none();
        let request = parse_request(input, binary)?;
        if text_path && request.returns_key() {
            return Err(KEY_TEXT_PATH.into());
        }
        let ticket = Ticket::new(self.cancellation);
        if matches!(request, Request::Lock) {
            if let Some(flag) = self.cancellation {
                flag.clear();
            }
            self.lock();
            return Ok((MobileReply::Json(json!({})), None));
        }
        if ticket.cancelled() {
            self.lock();
            return Err(LOCKED.into());
        }
        // A background sync is not interrupted by the lock signal (see `Sync`).
        let ticket = if matches!(
            request,
            Request::Sync {
                background: true,
                ..
            }
        ) {
            Ticket::new(None)
        } else {
            ticket
        };
        let opens_session = request.opens_session();
        let epoch = self.state().session.epoch();
        drop(take_outgoing());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.dispatch(request, &ticket)
        }));
        // Taken whatever happened, so content never outlives its call.
        let outgoing = take_outgoing();
        if ticket.cancelled() {
            if let Ok(Ok(mut value)) = result {
                value.wipe();
            }
            drop(outgoing);
            // A session another request opened after the app's `lock` is not ours to end.
            let mut state = self.state();
            if opens_session || state.session.epoch() == epoch {
                state.lock();
            }
            return Err(INTERRUPTED.into());
        }
        match result {
            Ok(Ok(value)) => Ok((value, outgoing)),
            Ok(Err(error)) => Err(error),
            Err(_) => {
                self.lock();
                Err("Mobile operation failed; vault locked".into())
            }
        }
    }

    /// Routes network requests to handlers that release the vault between
    /// steps; everything else runs once under the vault mutex.
    fn dispatch(&self, request: Request, ticket: &Ticket) -> Result<MobileReply, String> {
        if let Request::LoginSuggestions {
            origin,
            hostname_only,
            otp_only,
            limit,
            expected_session,
        } = request
        {
            let mut state = self.state();
            state.open()?;
            return state
                .login_suggestions(&origin, hostname_only, otp_only, limit, &expected_session)
                .map(MobileReply::Suggestions);
        }
        let result = match request {
            Request::Vault {
                command,
                expected_revision,
                expected_session,
                confirmed,
                selected,
            } => self.run_command(
                ticket,
                *command,
                expected_revision,
                expected_session,
                confirmed,
                selected,
            ),
            request @ (Request::CloudList { .. }
            | Request::CloudDownload { .. }
            | Request::Sync { .. }
            | Request::SyncStatus
            | Request::SyncCheck { .. }
            | Request::SyncEnabled { .. }
            | Request::CloudConflicts { .. }
            | Request::CloudResolve { .. }) => {
                if request.needs_unlock() {
                    self.state().open()?;
                }
                self.cloud_request(request, ticket)
            }
            // A sync running alongside would write the deleted vault's
            // checkpoint back, so deletion waits for the sync turn.
            request @ (Request::DeleteVault { .. } | Request::DeleteRekeyRecovery { .. }) => {
                let _turn = self.sync_turn(ticket, false)?;
                self.state().dispatch(request)
            }
            request => self.state().dispatch(request),
        };
        result.map(MobileReply::Json)
    }

    fn cloud_request(&self, request: Request, ticket: &Ticket) -> Result<Value, String> {
        match request {
            Request::CloudList { server, token } => {
                let client = client(&server, token)?;
                Ok(json!(block_on(ticket, client.list())??))
            }
            Request::CloudDownload {
                server,
                token,
                id,
                copy,
            } => {
                let _turn = self.sync_turn(ticket, false)?;
                let download =
                    self.run_sync(ticket, Some(client(&server, token)?), async |host| {
                        engine::download(host, &id, copy).await
                    })?;
                // Installed under the vault mutex, so lock and unlock cannot interleave.
                let name = download.install(&self.state().directory)?;
                Ok(json!({ "vault": name }))
            }
            Request::Sync {
                server,
                token,
                if_enabled,
                background,
            } => {
                if if_enabled && !self.state().sync_enabled()? {
                    return Ok(json!({
                        "synced": false,
                        "disabled": true,
                        "message": "Sync is disabled for this vault",
                    }));
                }
                let _turn = self.sync_turn(ticket, background)?;
                let synced = self
                    .run_sync(ticket, Some(client(&server, token)?), async |host| {
                        Ok(engine::sync_checked(host, None, Bind::Existing).await)
                    })
                    .map_err(|error| match error.as_str() {
                        engine::NOT_BOUND => NOT_BOUND_HINT.to_owned(),
                        _ => error,
                    })?
                    .map_err(failed_sync)?;
                // The vault revision afterwards, so a list opened before the sync
                // reloads only when the sync actually changed the vault.
                let revision = self.state().session.vault().map(Vault::vault_revision);
                // `notice`: recovery copies open with a password or key file
                // the vault no longer uses; the app shows it, even after a
                // background sync, until the person dismisses it.
                Ok(json!({
                    "synced": true,
                    "message": synced.message,
                    "notice": synced.notice,
                    "revision": revision,
                }))
            }
            Request::SyncStatus => self.sync_status(ticket, None, false),
            Request::SyncCheck { server, token } => {
                self.sync_status(ticket, Some(client(&server, token)?), true)
            }
            Request::SyncEnabled {
                server,
                token,
                enabled,
            } => {
                let client = client(&server, token)?;
                let notice = {
                    let _turn = self.sync_turn(ticket, false)?;
                    // Enabling connects and synchronizes at once, as on the
                    // desktop; disabling needs an existing connection.
                    self.run_sync(ticket, Some(client.clone()), async |host| {
                        if enabled {
                            Ok(engine::sync_checked(host, None, Bind::Enable)
                                .await
                                .map(|synced| synced.notice))
                        } else {
                            engine::set_enabled(host, None, false, Bind::Existing)
                                .await
                                .map(|_| Ok(None))
                        }
                    })?
                    .map_err(failed_sync)?
                };
                enabled_reply(notice, || self.sync_status(ticket, Some(client), false))
            }
            Request::CloudConflicts { server, token } => {
                let _turn = self.sync_turn(ticket, false)?;
                let review =
                    self.run_sync(ticket, Some(client(&server, token)?), async |host| {
                        engine::review(host, None).await
                    })?;
                Ok(json!(review))
            }
            Request::CloudResolve {
                server,
                token,
                review_token,
                choices,
            } => {
                let resolution = Resolution {
                    token: review_token,
                    choices,
                };
                let _turn = self.sync_turn(ticket, false)?;
                let resolved = self
                    .run_sync(ticket, Some(client(&server, token)?), async |host| {
                        Ok(engine::resolve(host, None, resolution).await)
                    })?
                    .map_err(failed_sync)?;
                Ok(json!({
                    "synced": resolved.synced,
                    "message": resolved.message,
                    "notice": resolved.notice,
                }))
            }
            _ => Err(MISROUTED.into()),
        }
    }

    /// Runs a shared vault command exactly as the desktop service would. Its
    /// deferred network or long CPU work runs after the vault mutex is
    /// released and may re-enter only the session that prepared it.
    fn run_command(
        &self,
        ticket: &Ticket,
        command: ServerCommand,
        expected_revision: Option<u64>,
        expected_session: Option<String>,
        confirmed: bool,
        selected: Option<Vec<usize>>,
    ) -> Result<Value, String> {
        let PreparedCommand {
            mut reply,
            deferred,
            existing_update,
            session,
            selected,
        } = self.state().prepare_command(
            command,
            expected_revision,
            expected_session,
            confirmed,
            selected,
        )?;
        // Most commands (lists, reads, local edits) defer nothing: they need
        // neither the runtime nor its construction on first use.
        if !matches!(deferred, Deferred::None) || reference_path() {
            let host = self.host(ticket, None);
            block_on(
                ticket,
                operations::finish_deferred(deferred, &host, session, &mut reply),
            )?;
        }
        let mut value = response_value(reply, existing_update)?;
        if let (Some(ids), Some(page)) = (selected, value.as_object_mut()) {
            page.insert("selected".into(), json!(ids));
        }
        Ok(value)
    }

    /// Lends the vault state to the shared sync engine or deferred work.
    fn host(&self, ticket: &Ticket, client: Option<CloudClient>) -> MobileHost<'_> {
        MobileHost {
            ticket: *ticket,
            client,
            owner: &self.state,
        }
    }

    /// Runs one sync-engine operation; the app's lock signal aborts its network work.
    fn run_sync<T>(
        &self,
        ticket: &Ticket,
        client: Option<CloudClient>,
        operation: impl AsyncFnOnce(&MobileHost<'_>) -> Result<T, String>,
    ) -> Result<T, String> {
        let host = self.host(ticket, client);
        block_on(ticket, operation(&host))?
    }

    fn sync_status(
        &self,
        ticket: &Ticket,
        client: Option<CloudClient>,
        check: bool,
    ) -> Result<Value, String> {
        let status = self.run_sync(ticket, client, async |host| {
            engine::status(host, check).await
        })?;
        Ok(json!({
            "enabled": status.binding.as_ref().is_some_and(|b| b.enabled),
            "configured": status.binding.is_some(),
            "local_changed": status.local_changed,
            "remote": status.remote,
            "binding": status.binding,
            "notice": status.notice,
        }))
    }
}

/// The reply to turning sync on or off: the status afterwards (`status`),
/// with the credential notice the sync reported (`notice`) unless the status
/// has a newer one. If reading the status fails, the error reply still
/// carries that notice.
fn enabled_reply(
    notice: Option<String>,
    status: impl FnOnce() -> Result<Value, String>,
) -> Result<Value, String> {
    REPLY_NOTICE.set(notice.clone());
    let mut status = status()?;
    REPLY_NOTICE.take();
    if status["notice"].is_null() {
        status["notice"] = json!(notice);
    }
    Ok(status)
}

/// Requests on the app's hot paths (status, list/search pages, autofill and
/// passkey lookups) carry no secrets or file content, so they deserialize
/// straight from the text. Anything else, and any text the typed parse
/// refuses, takes [`parse_payload_request`], so every reply and error stays
/// exactly as before.
fn parse_request(input: &str, binary: Option<Binary>) -> Result<Request, String> {
    #[derive(Deserialize)]
    struct Command<'a> {
        #[serde(borrow)]
        operation: Option<&'a str>,
    }
    #[derive(Deserialize)]
    struct Kind<'a> {
        #[serde(borrow)]
        op: Option<&'a str>,
        #[serde(borrow)]
        command: Option<Command<'a>>,
        /// Any `data` key, even null: the typed parse would ignore it on
        /// operations without fields, where the general parser refuses it.
        #[serde(default, deserialize_with = "present")]
        data: bool,
    }
    fn present<'de, D: serde::Deserializer<'de>>(value: D) -> Result<bool, D::Error> {
        serde::de::IgnoredAny::deserialize(value).map(|_| true)
    }
    let direct = binary
        .as_ref()
        .is_none_or(|bytes| bytes.data.is_none() && bytes.key.is_none())
        && !reference_path()
        && serde_json::from_str::<Kind<'_>>(input).is_ok_and(|kind| {
            !kind.data
                && match kind.op {
                    Some(
                        "status" | "touch" | "logins" | "hostname_logins" | "otp_logins"
                        | "login_suggestions" | "passkeys" | "passkey_validate",
                    ) => true,
                    Some("vault") => kind
                        .command
                        .and_then(|command| command.operation)
                        .is_some_and(|operation| matches!(operation, "list" | "refresh_list")),
                    _ => false,
                }
        });
    if direct && let Ok(request) = serde_json::from_str::<Request>(input) {
        return Ok(request);
    }
    parse_payload_request(input, binary)
}

/// The general parser: takes file content out of the envelope, then wipes
/// the generic JSON tree that held any secrets.
fn parse_payload_request(input: &str, binary: Option<Binary>) -> Result<Request, String> {
    let mut envelope: Value = serde_json::from_str(input).map_err(|_| "Invalid mobile request")?;
    let op = envelope
        .get("op")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let invalid = || format!("Invalid or unsupported mobile request: {op}");
    // File content is taken out of the envelope before typed parsing,
    // so the request owns the decoded bytes and nothing is copied twice.
    let field = envelope.as_object_mut().and_then(|o| o.remove("data"));
    let (binary, key) = match binary {
        Some(Binary { data, key }) => (Some(data), key),
        None => (None, None),
    };
    let payload = match (binary, field) {
        (Some(bytes), None) => bytes,
        (None, None) => None,
        (None, Some(Value::String(text))) => {
            let text = Zeroizing::new(text);
            Some(Zeroizing::new(
                passkey::decode(&text).map_err(|_| invalid())?,
            ))
        }
        (_, Some(mut other)) => {
            crate::secret::wipe_json(&mut other);
            crate::secret::wipe_json(&mut envelope);
            return Err(invalid());
        }
    };
    // Deserialization errors can echo rejected values; report only the operation.
    let request = Request::deserialize(&envelope).map_err(|_| invalid());
    crate::secret::wipe_json(&mut envelope);
    let mut request = request?;
    match (request.payload_mut(), payload) {
        (Some(slot), Some(bytes)) => *slot = bytes,
        (None, None) => {}
        _ => return Err(invalid()),
    }
    // Key material is required exactly where a request takes one; on the
    // text path there is none, so those requests are refused.
    match (request.key_mut(), key) {
        (Some(slot), Some(bytes)) => *slot = bytes,
        (None, None) => {}
        (Some(_), None) => return Err(KEY_TEXT_PATH.into()),
        (None, Some(_)) => return Err(invalid()),
    }
    Ok(request)
}

const MISROUTED: &str = "Mobile request was routed incorrectly";
const KEY_TEXT_PATH: &str = "Key material travels only as raw bytes beside the request";
/// The engine's refusal for an unconnected vault, with Android's way to connect it.
const NOT_BOUND_HINT: &str =
    "This vault is not connected to sync; turn it on in Tools > Sync controls";

impl MobileState {
    fn lock(&mut self) {
        self.session.lock();
        self.opened = None;
    }

    /// The open session's own state; `None` while locked.
    fn opened(&self) -> Option<&Opened> {
        let epoch = self.session.epoch()?;
        self.opened.as_ref().filter(|opened| opened.epoch == epoch)
    }

    fn opened_mut(&mut self) -> Option<&mut Opened> {
        let epoch = self.session.epoch()?;
        self.opened.as_mut().filter(|opened| opened.epoch == epoch)
    }

    /// Whether the open session was unlocked with the original password or
    /// key file (not biometrics).
    fn primary_unlock(&self) -> bool {
        self.opened().is_some_and(|opened| opened.primary)
    }

    fn status_json(&self, unlocked: bool) -> Value {
        json!({
            "unlocked": unlocked,
            "unlock_seconds": self.settings.unlock_seconds,
            "clipboard_seconds": self.settings.clipboard_seconds,
            "leave_lock_seconds": self.settings.leave_lock_seconds,
        })
    }

    /// Applies the idle timeout without counting as activity, then requires
    /// an open vault.
    fn expire_idle(&mut self) -> Result<(), String> {
        let limit = Duration::from_secs(self.settings.unlock_seconds);
        if self
            .opened()
            .is_none_or(|opened| opened.touched.elapsed() >= limit)
        {
            self.lock();
        }
        self.vault().map(|_| ())
    }

    /// Applies the idle timeout, then requires an open vault and counts the
    /// request as activity.
    fn open(&mut self) -> Result<(), String> {
        self.expire_idle()?;
        if let Some(opened) = self.opened_mut() {
            opened.touched = Instant::now();
        }
        Ok(())
    }

    fn vault(&self) -> Result<&Vault, String> {
        self.session.vault().ok_or_else(|| LOCKED.into())
    }

    /// Runs a mutation with the vault and its credentials. A change that leaves
    /// the credentials unusable locks the session, as on the desktop.
    fn with_unlocked<T>(
        &mut self,
        action: impl FnOnce(&mut Vault, &mut VaultCredentials) -> Result<T, VaultError>,
    ) -> Result<T, String> {
        self.forget_derived();
        self.session
            .with_unlocked(action)
            .map_err(|error| match error {
                VaultError::Locked => LOCKED.into(),
                error => error.to_string(),
            })
    }

    fn session_id(&self) -> Option<String> {
        self.session.session_id()
    }

    /// Drops indexes derived from the vault before it may change.
    fn forget_derived(&mut self) {
        if let Some(opened) = self.opened.as_mut() {
            opened.passkeys = None;
        }
    }

    fn path(&self, name: &str) -> Result<PathBuf, String> {
        validate_vault_filename(name).map_err(|e| e.to_string())?;
        Ok(self.directory.join(name))
    }

    /// A vault's file in app-private storage (its manifest, or a portable
    /// snapshot not opened yet): a regular file, never a symlink, read once
    /// per unlock.
    fn read_vault_file(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        persistence::read_vault_contents(&self.directory, name).map_err(|error| match error {
            VaultError::NotFound(_) => "Vault not found".into(),
            VaultError::InvalidInput(message) => message,
            _ => "Could not read vault".into(),
        })
    }

    /// Opens `name` from `contents`, the bytes `read_vault_file` returned.
    /// App-private vaults use transaction storage (docs/storage-log.md): only
    /// this process's Rust core ever reads or writes that directory. A
    /// downloaded, picked or restored portable file is converted on its first
    /// unlock.
    fn unlock_contents(
        &mut self,
        name: &str,
        contents: &[u8],
        mut key: VaultCredentials,
        primary: bool,
    ) -> Result<(), String> {
        self.lock();
        let vault = persistence::open_vault_contents(&self.directory, name, contents, &mut key)
            .map_err(|e| e.to_string())?;
        self.adopt(vault, key, primary).map_err(|e| e.to_string())
    }

    /// Replaces any open session with `vault`.
    fn adopt(
        &mut self,
        vault: Vault,
        key: VaultCredentials,
        primary: bool,
    ) -> Result<(), VaultError> {
        self.lock();
        self.session.install(vault, key)?;
        self.opened = Some(Opened {
            epoch: self.session.epoch().ok_or(VaultError::Locked)?,
            touched: Instant::now(),
            primary,
            import_review: None,
            passkeys: None,
        });
        Ok(())
    }

    /// Writes a new, empty vault and opens it as a primary unlock.
    fn create_with_key(&mut self, mut key: VaultCredentials) -> Result<Value, VaultError> {
        let mut vault = Vault::memory();
        let name = format!("{}.enc", hex::encode(vault.vault_id()));
        vault.install_new(&self.directory, &name, &mut key)?;
        self.adopt(vault, key, true)?;
        Ok(json!({ "vault": name }))
    }

    /// Whether a sync of this vault would run. Sync is opt-in, so an unbound
    /// vault never syncs. Reads only the small checkpoint file, never the vault.
    fn sync_enabled(&self) -> Result<bool, String> {
        let path = self.vault()?.sync_path()?;
        Ok(crate::cloud::binding(&path)?.is_some_and(|binding| binding.enabled))
    }

    /// Runs one local request; the caller has applied the idle timeout.
    fn dispatch(&mut self, request: Request) -> Result<Value, String> {
        if request.needs_unlock() {
            self.open()?;
        }
        match request {
            request @ (Request::Status
            | Request::Touch
            | Request::Vaults
            | Request::Unlock { .. }
            | Request::BiometricUnlock { .. }
            | Request::Create { .. }
            | Request::CreateKey { .. }
            | Request::NewKeyFile
            | Request::ImportVault { .. }
            | Request::RestoreBackup { .. }
            | Request::BiometricMaterial) => self.session_request(request),
            request @ (Request::SettingsGet
            | Request::SettingsSave { .. }
            | Request::Generate(_)
            | Request::Passcheck { .. }
            | Request::ItemProfiles
            | Request::GeneratorPolicy
            | Request::AutofillRules
            | Request::MobilePolicy) => self.settings_request(request),
            request @ (Request::Logins { .. }
            | Request::HostnameLogins { .. }
            | Request::LoginSaveReview { .. }
            | Request::OtpLogins { .. }
            | Request::Login { .. }
            | Request::SiteOtp { .. }
            | Request::TypedFields { .. }
            | Request::TypedChoices { .. }
            | Request::TypedValues { .. }) => self.autofill_request(request),
            request @ (Request::Passkeys { .. }
            | Request::PasskeyValidate { .. }
            | Request::PasskeyCreate { .. }
            | Request::PasskeyGet { .. }) => self.passkey_request(request),
            request => self.file_request(request),
        }
    }

    /// Vault files, unlocking, and the biometric key.
    fn session_request(&mut self, request: Request) -> Result<Value, String> {
        match request {
            Request::Status => {
                let unlocked = self.expire_idle().is_ok();
                Ok(self.status_json(unlocked))
            }
            Request::Touch => {
                let unlocked = self.open().is_ok();
                Ok(self.status_json(unlocked))
            }
            Request::Vaults => Ok(json!(self.vault_names()?)),
            Request::Unlock {
                vault,
                credential,
                key,
            } => {
                self.lock();
                // One read: the same bytes are checked and decrypted.
                let encrypted = self.read_vault_file(&vault)?;
                let key = tools::existing_credentials(credential, key)?;
                self.unlock_contents(&vault, &encrypted, key, true)?;
                Ok(json!({}))
            }
            Request::BiometricUnlock { vault, key } => {
                self.biometric_unlock(&vault, &key)?;
                Ok(json!({}))
            }
            Request::Create { key } => {
                let key = tools::new_credentials(Credential::Password, key)?;
                self.create_with_key(key).map_err(|e| e.to_string())
            }
            Request::CreateKey { key } => {
                let key = tools::new_credentials(Credential::KeyFile, key)?;
                self.create_with_key(key).map_err(|e| e.to_string())
            }
            Request::NewKeyFile => Ok(tools::new_key_file()),
            Request::ImportVault { data } => {
                // A picked document is one portable file. A transaction-storage
                // manifest is meaningless without its storage directory.
                if crate::encryption::is_storage_manifest(&data) {
                    return Err(MANIFEST_IMPORT.into());
                }
                crate::encryption::validate_vault_header(&data)?;
                if data.len() > MAX_MOBILE_TRANSFER_BYTES {
                    return Err("Vault exceeds the 16 MiB mobile transfer limit".into());
                }
                let name = format!("{}.enc", hex::encode(rand::random::<[u8; 16]>()));
                crate::file::write_private(&self.path(&name)?, &data, false)?;
                Ok(json!({ "vault": name }))
            }
            Request::RestoreBackup {
                data,
                credential,
                key,
            } => self.restore_backup(&data, credential, key),
            Request::BiometricMaterial => self.biometric_material(),
            _ => Err(MISROUTED.into()),
        }
    }

    /// Device-local preferences and tools that never touch the vault.
    fn settings_request(&mut self, request: Request) -> Result<Value, String> {
        match request {
            Request::SettingsGet => Ok(json!(self.settings)),
            Request::SettingsSave { settings } => {
                settings.save(&self.directory)?;
                self.settings = settings;
                Ok(json!(self.settings))
            }
            Request::Generate(options) => options.generate(&self.settings),
            Request::Passcheck { key } => {
                let password = tools::password(key)?;
                let assessment = crate::password::assess(&password);
                Ok(json!({
                    "assessment": assessment.report,
                    "score": assessment.score,
                    "rating": assessment.rating,
                    // The same rule vault creation applies, for live feedback.
                    "master_problem": crate::encryption::validate_new_password(&password).err(),
                }))
            }
            Request::ItemProfiles => Ok(crate::item_profile::profiles_json()),
            Request::GeneratorPolicy => Ok(crate::password::policy_json()),
            Request::AutofillRules => Ok(pm_contracts::autofill::rules_json()),
            Request::MobilePolicy => Ok(tools::policy_json()),
            _ => Err(MISROUTED.into()),
        }
    }

    /// Platform autofill: logins and codes only for an origin the app verified.
    fn autofill_request(&mut self, request: Request) -> Result<Value, String> {
        match request {
            Request::Logins { origin } => {
                let vault = self.vault()?;
                let logins: Vec<_> = self
                    .login_ids(&origin)
                    .into_iter()
                    .filter_map(|id| vault.item(id))
                    .map(|item| vault.summary(item))
                    .collect();
                Ok(json!(logins))
            }
            Request::HostnameLogins { origin } => self.browser_choices(&origin, true, false),
            Request::LoginSaveReview {
                origin,
                hostname_only,
                username,
                password,
            } => self.login_save_review(&origin, hostname_only, &username, &password),
            Request::OtpLogins {
                origin,
                hostname_only,
            } => self.browser_choices(&origin, hostname_only, true),
            Request::Login { id, origin } => self.login(id, &origin),
            Request::SiteOtp { id, origin } => self.site_otp(id, &origin),
            Request::TypedFields { fields } => {
                if fields.len() > 1000 || fields.iter().any(|f| f.len() > 4096) {
                    return Err("Too many or too long field descriptions".into());
                }
                Ok(json!(typed_fill::classify(&fields)))
            }
            Request::TypedChoices { kind } => Ok(json!(self.vault()?.typed_fill_choices(kind))),
            Request::TypedValues { id, kind, roles } => {
                if roles.len() > 64 {
                    return Err("Too many fields".into());
                }
                let values = self
                    .vault()?
                    .typed_fill_values(id, kind, &roles)
                    .map_err(|e| e.to_string())?;
                Ok(json!(values))
            }
            _ => Err(MISROUTED.into()),
        }
    }

    /// The platform credential provider's passkeys.
    fn passkey_request(&mut self, request: Request) -> Result<Value, String> {
        match request {
            Request::Passkeys { request } => {
                let passkeys: Vec<_> = self
                    .passkey_identities(request.as_ref().and_then(|q| q["rpId"].as_str()))?
                    .iter()
                    .filter(|(_, p)| request.as_ref().is_none_or(|q| p.matches(q)))
                    .map(|(id, p)| {
                        json!({
                            "id": id,
                            "credential_id": p.credential_id,
                            "rp_id": p.rp_id,
                            "user_name": p.user_name,
                            "display_name": p.display_name,
                        })
                    })
                    .collect();
                Ok(json!(passkeys))
            }
            // The chosen credential alone, before consent; no vault-wide scan.
            Request::PasskeyValidate { id, request } => {
                let identity = self.vault()?.passkey_identity(id)?;
                if !identity.matches(&request) {
                    return Err("Selected passkey does not match the request".into());
                }
                Ok(json!({ "id": id }))
            }
            Request::PasskeyCreate {
                request,
                origin,
                client_hash,
            } => {
                let existing: Vec<_> = self
                    .passkey_identities(request["rp"]["id"].as_str())?
                    .into_iter()
                    .map(|(_, p)| p)
                    .collect();
                let hash = client_hash.as_deref().map(passkey::decode).transpose()?;
                // The provider activity requires a fresh unlock (password or
                // biometric) before every passkey operation.
                let (p, response) =
                    passkey::create(&request, &origin, hash.as_deref(), &existing, true)?;
                self.save_passkey(&p)?;
                Ok(response)
            }
            Request::PasskeyGet {
                id,
                request,
                origin,
                client_hash,
            } => {
                let p = self.passkey(id)?;
                let hash = client_hash.as_deref().map(passkey::decode).transpose()?;
                p.authenticate(&request, &origin, hash.as_deref(), true)
            }
            _ => Err(MISROUTED.into()),
        }
    }

    /// Snapshots, transfers, credentials, and retention.
    fn file_request(&mut self, request: Request) -> Result<Value, String> {
        match request {
            Request::Snapshot => {
                let bytes = self
                    .vault()?
                    .sync_snapshot()
                    .ok()
                    .filter(|bytes| bytes.len() <= MAX_MOBILE_TRANSFER_BYTES)
                    .ok_or("Encrypted vault exceeds mobile transfer limit or could not be read")?;
                Ok(binary_reply(bytes.into()))
            }
            Request::ExportItems { format, confirmed } => {
                self.export_items(format.as_deref() != Some("csv"), confirmed)
            }
            Request::AttachmentAdd {
                id,
                name,
                data,
                expected_revision,
            } => {
                let target = Target::Id(id);
                self.with_unlocked(|vault, credentials| {
                    if let Some(expected) = expected_revision
                        && vault.target_revision(&target) != Some(expected)
                    {
                        return Err(VaultError::Conflict(ITEM_CHANGED.into()));
                    }
                    vault.add_attachment(&target, &name, data, credentials)
                })?;
                Ok(json!({ "message": "Attachment added." }))
            }
            Request::AttachmentData { id, name } => {
                let data = self
                    .vault()?
                    .attachment_data(&Target::Id(id), &name)
                    .map_err(|e| e.to_string())?;
                Ok(binary_reply(data))
            }
            Request::ImportItems {
                data,
                conflicts,
                preview,
                review_token,
            } => self.import_items(
                &data,
                conflicts.unwrap_or(ConflictPolicy::Skip),
                preview.unwrap_or(true),
                review_token,
            ),
            Request::BackupCreate { credential, key } => {
                self.backup_create(tools::new_credentials(credential, key)?)
            }
            Request::Rekey { credential, key } => {
                self.rekey(tools::new_credentials(credential, key)?)
            }
            Request::RekeyRecovery => self.rekey_recovery(),
            Request::DeleteRekeyRecovery { confirmed } => self.delete_rekey_recovery(confirmed),
            Request::DismissCredentialNotice { notice } => {
                let dismissed = crate::cloud::dismiss_recovery_notice(
                    &self.directory,
                    &self.session,
                    Some(&notice),
                )?;
                Ok(json!({ "dismissed": dismissed }))
            }
            Request::DeleteVault { confirmed } => self.delete_vault(confirmed),
            Request::PurgeExpired => {
                let days = self.settings.trash_days;
                let removed = self.with_unlocked(|vault, credentials| {
                    vault.purge_expired_trash(days, credentials)
                })?;
                Ok(json!({ "removed": removed }))
            }
            _ => Err(MISROUTED.into()),
        }
    }

    /// The vault step of a shared command, including the idle timeout. Any
    /// deferred work is returned for the caller to finish without the mutex.
    fn prepare_command(
        &mut self,
        mut command: ServerCommand,
        expected_revision: Option<u64>,
        expected_session: Option<String>,
        confirmed: bool,
        selected: Option<Vec<usize>>,
    ) -> Result<PreparedCommand, String> {
        self.open()?;
        if let Err(error) = mobile_command(&command) {
            command.zeroize();
            return Err(error.into());
        }
        if selected.is_some() && !matches!(command, ServerCommand::List(_)) {
            command.zeroize();
            return Err("Only a list request can check selected items".into());
        }
        let history_limit = self.settings.history_limit;
        let session = self.session_id();
        if !operations::expected_session_matches(session.as_deref(), expected_session.as_deref()) {
            command.zeroize();
            return Err(operations::SESSION_CHANGED.into());
        }
        let mut reply = None;
        let mut existing_update = false;
        let mut survivors = None;
        let ran = self.session.with_unlocked(|vault, credentials| {
            if let Some(required) = confirmation(vault, &command)
                && !confirmed
            {
                command.zeroize();
                return Err(VaultError::Validation(required.into()));
            }
            // Saving an item without changes succeeds, as the app has always shown.
            existing_update = matches!(&command, ServerCommand::Update(u) if vault.entry_id(&u.entry.target).ok().flatten().is_some());
            if let Some(expected) = expected_revision
                && !operations::expected_revision_matches(Some(vault), &command, expected)
            {
                command.zeroize();
                return Err(VaultError::Conflict(ITEM_CHANGED.into()));
            }
            // A list leaves the vault as it is, so this is the page's snapshot.
            if let Some(ids) = &selected {
                survivors = Some(vault.selection(ids)?.ids);
            }
            Ok(operations::execute_unlocked(
                &mut reply,
                command,
                vault,
                credentials,
                history_limit,
            ))
        });
        let deferred = match ran {
            Ok(deferred) => deferred,
            // The command ran, then left the credentials unusable and the
            // session locked: keep its result, which may record a change.
            Err(error) if reply.is_some() => {
                operations::report_beside_result(&error, &mut reply);
                Deferred::None
            }
            Err(VaultError::Locked) => return Err(LOCKED.into()),
            Err(error) => return Err(error.to_string()),
        };
        Ok(PreparedCommand {
            reply,
            deferred,
            existing_update,
            session,
            selected: survivors,
        })
    }

    fn vault_names(&self) -> Result<Vec<String>, String> {
        let names =
            crate::file::list_vault_files(&self.directory).map_err(|_| "Could not list vaults")?;
        Ok(names
            .into_iter()
            .filter(|name| validate_vault_filename(name).is_ok())
            .collect())
    }

    /// Reads the vault once: the header check and the decryption use the
    /// same bytes, so no other file can be swapped in between them. No key
    /// derivation runs: the material is the data key itself.
    fn biometric_unlock(&mut self, name: &str, data: &[u8]) -> Result<(), String> {
        const STALE: &str = "Biometric key is stale; use password or key file";
        self.lock();
        let encrypted = self.read_vault_file(name)?;
        crate::encryption::validate_stored_vault_header(&encrypted)?;
        if data.len() != MATERIAL_BYTES {
            return Err(STALE.into());
        }
        let key = crate::encryption::data_key_session(
            &encrypted,
            data[..KEY_BYTES].try_into().map_err(|_| "Invalid key")?,
        )?;
        // Benchmarks: the reference route read the file a second time to open it.
        let encrypted = if reference_path() {
            self.read_vault_file(name)?
        } else {
            encrypted
        };
        // A rotated data key no longer authenticates the vault.
        self.unlock_contents(name, &encrypted, key, false)
            .map_err(|_| STALE.to_owned())?;
        if self.vault()?.vault_id()[..] != data[KEY_BYTES..] {
            self.lock();
            return Err(STALE.into());
        }
        Ok(())
    }

    fn biometric_material(&self) -> Result<Value, String> {
        if !self.primary_unlock() {
            return Err(
                "Unlock with the original password or key file before enabling biometrics".into(),
            );
        }
        let vault = self.vault()?;
        let Some(VaultCredentials::Session { data_key, .. }) = self.session.credentials() else {
            return Err(LOCKED.into());
        };
        let mut material = Zeroizing::new(Vec::with_capacity(MATERIAL_BYTES));
        material.extend_from_slice(&data_key[..]);
        material.extend_from_slice(&vault.vault_id());
        let mut reply = binary_reply(material);
        reply["vault"] = json!(vault.metadata.filename);
        Ok(reply)
    }

    /// IDs of logins with a password that may be filled for `origin`.
    fn login_ids(&self, origin: &str) -> Vec<usize> {
        let Some(vault) = self.session.vault() else {
            return vec![];
        };
        if origin.starts_with("https://") {
            return vault.site_login_ids(origin);
        }
        vault
            .active_items()
            .filter(|item| login_matches(vault, item, origin))
            .map(|item| item.entry.id)
            .collect()
    }

    fn login_suggestions(
        &self,
        origin: &str,
        hostname_only: bool,
        otp_only: bool,
        limit: usize,
        expected_session: &str,
    ) -> Result<LoginSuggestions, String> {
        if !(1..=20).contains(&limit) {
            return Err("Suggestion limit must be between 1 and 20".into());
        }
        let session = self.session_id().ok_or(LOCKED)?;
        if session != expected_session {
            return Err(operations::SESSION_CHANGED.into());
        }
        let vault = self.vault()?;
        let mut items = Vec::with_capacity(limit + 1);
        // The same sources, in the same order, as `otp_logins`, `hostname_logins`
        // and `logins`; only the first `limit + 1` are kept.
        if hostname_only || otp_only {
            // Lazy: only the first `limit + 1` matches are formatted, and no
            // summaries (URLs, tags) are built for chips.
            if reference_path() {
                for (item, saved_origin) in vault
                    .mobile_browser_choices(origin, hostname_only, otp_only)
                    .into_iter()
                    .take(limit + 1)
                {
                    items.push(LoginChip {
                        id: item.id,
                        name: item.name,
                        username: item.username,
                        origin: Some(saved_origin),
                    });
                }
            } else {
                for (item, saved_origin) in vault
                    .mobile_browser_matches_iter(origin, hostname_only, otp_only)
                    .take(limit + 1)
                {
                    items.push(LoginChip {
                        id: item.entry.id,
                        name: item.entry.name.clone(),
                        username: item.entry.username.clone(),
                        origin: Some(saved_origin),
                    });
                }
            }
        } else {
            for id in self.login_ids(origin) {
                let Some(item) = vault.item(id) else { continue };
                items.push(LoginChip {
                    id,
                    name: item.entry.name.clone(),
                    username: item.entry.username.clone(),
                    origin: None,
                });
                if items.len() > limit {
                    break;
                }
            }
        }
        let has_more = items.len() > limit;
        items.truncate(limit);
        Ok(LoginSuggestions { items, has_more })
    }

    /// Whether one item is a login matching `origin`, without scanning the vault.
    fn login_matches_id(&self, id: usize, origin: &str) -> bool {
        self.session.vault().is_some_and(|vault| {
            vault
                .item(id)
                .is_some_and(|item| item.active() && login_matches(vault, item, origin))
        })
    }

    /// The shared save rule over the logins the app would list for `origin`.
    /// With `hostname_only`, a login is listed once per matching saved origin
    /// and each candidate (and the target) names its `origin`, as
    /// `hostname_logins` does; the rule itself sees each login once.
    fn login_save_review(
        &self,
        origin: &str,
        hostname_only: bool,
        username: &str,
        password: &str,
    ) -> Result<Value, String> {
        let vault = self.vault()?;
        let entries: Vec<(usize, Option<String>)> = if hostname_only {
            vault
                .mobile_browser_matches_iter(origin, true, false)
                .map(|(item, origin)| (item.entry.id, Some(origin)))
                .collect()
        } else {
            self.login_ids(origin)
                .into_iter()
                .map(|id| (id, None))
                .collect()
        };
        let mut items: Vec<&Item> = Vec::new();
        for (id, _) in &entries {
            if !items.iter().any(|item| item.entry.id == *id)
                && let Some(item) = vault.item(*id)
            {
                items.push(item);
            }
        }
        let review = vault.login_save_review(&items, username, password);
        let mut reply = json!(&review);
        if hostname_only {
            let entry = |id: usize, origin: &Option<String>| {
                let mut value = json!(vault.summary(vault.item(id)?));
                value["origin"] = json!(origin);
                Some(value)
            };
            reply["candidates"] = entries
                .iter()
                .filter_map(|(id, origin)| entry(*id, origin))
                .collect();
            if let Some(target) = &review.target {
                reply["target"] = entries
                    .iter()
                    .find(|(id, _)| *id == target.id)
                    .and_then(|(id, origin)| entry(*id, origin))
                    .into();
            }
        }
        Ok(reply)
    }

    fn browser_choices(
        &self,
        origin: &str,
        hostname_only: bool,
        otp_only: bool,
    ) -> Result<Value, String> {
        let choices: Vec<_> = self
            .vault()?
            .mobile_browser_choices(origin, hostname_only, otp_only)
            .into_iter()
            .map(|(item, origin)| {
                json!({
                    "id": item.id,
                    "name": item.name,
                    "username": item.username,
                    "origin": origin,
                    "has_totp": item.has_totp,
                })
            })
            .collect();
        Ok(json!(choices))
    }

    fn login(&self, id: usize, origin: &str) -> Result<Value, String> {
        if !self.login_matches_id(id, origin) {
            return Err("No matching login".into());
        }
        let item = self.vault()?.item(id).ok_or("No matching login")?;
        Ok(json!(BrowserLogin {
            id,
            revision: item.revision,
            name: item.entry.name.clone(),
            username: item.entry.username.clone(),
            password: item.entry.password.clone(),
            has_totp: item.authenticator.is_some(),
        }))
    }

    /// A time-based code for a login the platform has matched to `origin`.
    /// Counter-based codes are never consumed by autofill.
    fn site_otp(&self, id: usize, origin: &str) -> Result<Value, String> {
        let vault = self.vault()?;
        let matches = if origin.starts_with("androidapp://") {
            self.login_matches_id(id, origin)
                && vault.item(id).is_some_and(|item| {
                    matches!(
                        item.authenticator.as_ref().map(|auth| &auth.state),
                        Some(AuthenticatorState::Totp(_))
                    )
                })
        } else {
            vault.mobile_browser_offers(id, origin, false, true)
        };
        if !matches {
            return Err("No matching authenticator".into());
        }
        let (code, expires) = vault
            .current_totp(Target::Id(id))
            .map_err(|e| e.to_string())?;
        Ok(json!({ "code": code, "expires_in": expires }))
    }

    /// Public identities of stored passkeys. Private keys are neither parsed
    /// nor copied, and a damaged record is skipped instead of hiding the rest.
    /// With `rp`, only that relying party's, from an index built once per
    /// vault revision in this unlock session.
    fn passkey_identities(
        &mut self,
        rp: Option<&str>,
    ) -> Result<Vec<(usize, PasskeyIdentity)>, String> {
        let key = {
            let vault = self.vault()?;
            (vault.vault_id(), vault.vault_revision())
        };
        if self
            .opened()
            .and_then(|o| o.passkeys.as_ref())
            .is_none_or(|index| index.key != key)
        {
            let (identities, skipped) = self.vault()?.passkey_identities();
            if skipped > 0 {
                // A count only: never log a record, identity, or key.
                eprintln!("pm-mobile: skipped {skipped} invalid stored passkey record(s)");
            }
            let mut by_rp = std::collections::BTreeMap::<_, Vec<_>>::new();
            for (id, identity) in identities {
                by_rp
                    .entry(identity.rp_id.clone())
                    .or_default()
                    .push((id, identity));
            }
            self.opened_mut().ok_or(LOCKED)?.passkeys = Some(PasskeyIndex { key, by_rp });
        }
        let index = self
            .opened()
            .and_then(|o| o.passkeys.as_ref())
            .ok_or(LOCKED)?;
        Ok(match rp {
            Some(rp) => index.by_rp.get(rp).cloned().unwrap_or_default(),
            None => {
                let mut all: Vec<_> = index.by_rp.values().flatten().cloned().collect();
                all.sort_by_key(|(id, _)| *id);
                all
            }
        })
    }

    /// One stored passkey with its signing key, fully validated before use.
    fn passkey(&self, id: usize) -> Result<Passkey, String> {
        self.vault()?.stored_passkey(id)
    }

    fn save_passkey(&mut self, p: &Passkey) -> Result<(), String> {
        self.with_unlocked(|vault, credentials| {
            vault
                .save_passkey(p, credentials)
                .map_err(VaultError::Persistence)
        })
    }
}

/// An active login with a password whose saved app or website matches `origin`.
fn login_matches(vault: &Vault, item: &Item, origin: &str) -> bool {
    if item.entry.password.is_empty() {
        return false;
    }
    if origin.starts_with("androidapp://") {
        item.metadata.kind == ItemKind::Login && item.urls().any(|url| url == origin)
    } else if origin.starts_with("https://") {
        vault
            .browser_login_revision(origin, item.entry.id)
            .is_some()
    } else {
        false
    }
}

/// Vault commands the app may send. Session lifecycle and file paths belong to
/// the mobile requests above; clipboard copies belong to the app.
fn mobile_command(command: &ServerCommand) -> Result<(), &'static str> {
    use ServerCommand as C;
    let allowed = match command {
        C::List(_)
        | C::RefreshList { .. }
        | C::Bulk { .. }
        | C::ManagementItem { .. }
        | C::Update(_)
        | C::History(_)
        | C::RestorePassword { .. }
        | C::Trash
        | C::RestoreTrash(_)
        | C::PurgeTrash(_)
        | C::Audit(_)
        | C::AuthenticatorData(_)
        | C::Duo(_)
        | C::Totp(TotpCommand::Set { .. } | TotpCommand::Remove { .. } | TotpCommand::Duo { .. }) => {
            true
        }
        // The app shows its own strength meter; replies carry no score.
        C::Add {
            entry,
            copy_timeout,
            check_strength,
        } => !entry.entry.copy && *copy_timeout == 0 && !check_strength,
        C::Delete(target) => !matches!(target, Target::Vault { .. }),
        // Adding and saving use the mobile byte requests instead of paths.
        C::Attachment(crate::types::AttachmentCommand::Remove { .. }) => true,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err("Unsupported mobile vault command")
    }
}

/// Irreversible commands the app must confirm with the user first, and why.
fn confirmation(vault: &Vault, command: &ServerCommand) -> Option<&'static str> {
    match command {
        ServerCommand::PurgeTrash(_) => Some("Confirm permanent deletion"),
        ServerCommand::AuthenticatorData(target)
            if vault
                .target_item(target)
                .and_then(|item| item.authenticator.as_ref())
                .is_some_and(|a| matches!(a.state, AuthenticatorState::Hotp { .. })) =>
        {
            Some("Confirm generation; HOTP advances its counter")
        }
        _ => None,
    }
}

/// Converts the shared command reply into the app's reply. Failures are
/// plain messages; an incomplete audit still returns its partial report. With
/// `existing_update`, "not found or unchanged" means the item was unchanged.
fn response_value(reply: Option<RpcResponse>, existing_update: bool) -> Result<Value, String> {
    let response = reply.ok_or("Vault command produced no response")?;
    if existing_update && response.code == ResponseCode::NotFound as i32 {
        return Ok(json!({ "changed": false }));
    }
    let notice = response.notice;
    match response.payload {
        ResponsePayload::Message(message) if response.code != ResponseCode::Success as i32 => {
            Err(message)
        }
        // The app shows result messages, so the notice follows the message.
        ResponsePayload::Message(message) => Ok(Value::String(match notice {
            Some(notice) => format!("{message} {notice}"),
            None => message,
        })),
        payload => Ok(payload.into_json()),
    }
}

/// Mobile host for the shared sync engine and deferred work. Each step takes
/// the vault mutex only for itself, so network transfers never hold it.
struct MobileHost<'a> {
    owner: &'a Arc<Mutex<MobileState>>,
    /// The request's view of the app's lock signal.
    ticket: Ticket,
    client: Option<CloudClient>,
}

impl VaultHost for MobileHost<'_> {
    fn with_session<T: Send + 'static>(
        &self,
        session: Option<String>,
        apply: impl FnOnce(&mut Vault, &mut VaultCredentials) -> Result<T, VaultError> + Send + 'static,
    ) -> impl std::future::Future<Output = Result<Result<T, VaultError>, String>> + Send {
        let result = (|| {
            let mut owner = guard(self.owner);
            if session.is_none() || owner.session_id() != session {
                return Err(crate::operations::HOST_SESSION_CHANGED.to_owned());
            }
            // Sync may install remote items without a local revision step.
            owner.forget_derived();
            Ok(owner.session.with_unlocked(apply))
        })();
        async move { result }
    }

    fn staleness(&self, session: Option<String>, revision: Option<u64>) -> Stale {
        let (owner, ticket) = (Arc::clone(self.owner), self.ticket);
        Arc::new(move || {
            if ticket.cancelled() || session.is_none() {
                return true;
            }
            let owner = guard(&owner);
            owner.session_id() != session
                || revision.is_some_and(|revision| {
                    owner.session.vault().map(Vault::vault_revision) != Some(revision)
                })
        })
    }

    /// Runs on the calling thread, which the app already keeps off its UI.
    fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> operations::Blocking<T> {
        let result = work();
        Box::pin(async move { Some(result) })
    }
}

impl SyncHost for MobileHost<'_> {
    fn client(&self) -> impl std::future::Future<Output = Result<CloudClient, String>> + Send {
        let client = self
            .client
            .clone()
            .ok_or_else(|| "Missing server".to_owned());
        async move { client }
    }
    fn snapshot(&self) -> impl std::future::Future<Output = Result<Snapshot, String>> + Send {
        let snapshot = (|| {
            let owner = guard(self.owner);
            Snapshot::of(owner.vault()?, owner.session_id().ok_or(LOCKED)?)
        })();
        async move { snapshot }
    }
    fn directory(&self) -> PathBuf {
        guard(self.owner).directory.clone()
    }
}

fn mobile_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    if let Some(runtime) = RUNTIME.get() {
        return Ok(runtime);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| "Could not start sync")?;
    let _ = RUNTIME.set(runtime);
    RUNTIME
        .get()
        .ok_or_else(|| "Could not initialize sync runtime".into())
}

/// Runs network work on the shared runtime; the app's lock signal aborts it.
fn block_on<T>(ticket: &Ticket, future: impl std::future::Future<Output = T>) -> Result<T, String> {
    Ok(mobile_runtime()?.block_on(interruptible(ticket, future))?)
}

fn client(server: &str, token: SecretString) -> Result<CloudClient, String> {
    CloudClient::with_token(server, Zeroizing::new(token.expose_owned()))
}

pub fn wipe_response(value: &mut Value) {
    crate::secret::wipe_json(value);
}

thread_local! {
    /// The credential notice of the failed sync request this thread is
    /// answering (`SyncError::notice`): the reply envelope, built on the same
    /// thread right after, carries it as `notice` beside `error`.
    static REPLY_NOTICE: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// A sync failure as an error reply that still delivers its notice.
fn failed_sync(error: engine::SyncError) -> String {
    REPLY_NOTICE.set(error.notice);
    match error.message.as_str() {
        engine::NOT_BOUND => NOT_BOUND_HINT.to_owned(),
        _ => error.message,
    }
}

fn take_reply_notice() -> Option<String> {
    REPLY_NOTICE.take()
}

/// A stable class for an error message, so the app chooses its wording by
/// code instead of matching text. Unlisted errors are shown as written.
fn error_code(message: &str) -> &'static str {
    if message == LOCKED {
        "locked"
    } else if message == ITEM_CHANGED || message == operations::SESSION_CHANGED {
        "changed"
    } else if message == VaultError::WrongKey.to_string() {
        "wrong_key"
    } else if message == VaultError::Busy.to_string() {
        // Too many key derivations at once: retry, nothing was checked.
        "busy"
    } else if crate::cloud::unreachable(message) {
        "unreachable"
    } else {
        "error"
    }
}

/// The reply the app reads: `data`, or `error` with its `code`. `session`
/// names the unlock session current after the request; the app sends it
/// back as a command's `expected_session`. `primary` is true only while that
/// session was opened with the original password or key file (not biometrics).
///
/// `generation` orders replies: it grows with every reply and is read under
/// the same lock as `session` and `primary`. Replies from several threads can
/// reach the app out of order, so the app applies a reply's session only when
/// its generation is newer than any it already applied; a stale reply then
/// cannot report a newer session as ended. Without a vault it is 0, older
/// than any real reply.
pub fn envelope(vault: Option<&MobileVault>, result: Result<Value, String>) -> Value {
    let (session, primary, generation) =
        vault.map_or((None, false, 0), MobileVault::session_report);
    let notice = take_reply_notice();
    match result {
        Ok(data) => json!({
            "ok": true,
            "data": data,
            "session": session,
            "primary": primary,
            "generation": generation,
        }),
        Err(error) => {
            let mut reply = json!({
                "ok": false,
                "code": error_code(&error),
                "error": error,
                "session": session,
                "primary": primary,
                "generation": generation,
            });
            if let Some(notice) = notice {
                reply["notice"] = notice.into();
            }
            reply
        }
    }
}

async fn interruptible<T>(
    ticket: &Ticket,
    future: impl std::future::Future<Output = T>,
) -> Result<T, &'static str> {
    tokio::select! {
        result = future => Ok(result),
        () = ticket.wait() => Err("Operation interrupted; inspect any remote change before retrying"),
    }
}

#[cfg(test)]
pub(super) mod test_support {
    //! Builds the app's requests from typed commands, as the Kotlin layer does.
    use super::*;

    /// A new, unlocked vault in a temporary directory that lives as long as the guard.
    pub fn created_vault() -> (tempfile::TempDir, MobileVault) {
        let temp = tempfile::tempdir().unwrap();
        let api = MobileVault::new(temp.path().into()).unwrap();
        keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        (temp, api)
    }

    /// Sends `request` over the byte channel, as the app does. For brevity a
    /// test writes key material into the request, and this moves it out:
    /// `password` (text), `key_file` and `material` (base64url) become the
    /// raw key bytes, with `credential` set for requests that need it. A
    /// base64url `data` field becomes the raw content, and reply content
    /// comes back base64url-encoded as `data`, as [`MobileVault::call`] does.
    pub fn keyed(api: &MobileVault, mut request: Value) -> Result<Value, String> {
        let fields = request.as_object_mut().expect("request object");
        let op = fields["op"].as_str().unwrap_or_default().to_owned();
        let decode =
            |value: Value| Zeroizing::new(passkey::decode(value.as_str().unwrap()).unwrap());
        let mut key = None;
        if let Some(password) = fields.remove("password") {
            key = Some(Zeroizing::new(
                password.as_str().unwrap().as_bytes().to_vec(),
            ));
            fields.insert("credential".into(), json!("password"));
        }
        if let Some(file) = fields.remove("key_file") {
            key = Some(decode(file));
            fields.insert("credential".into(), json!("key_file"));
        }
        if let Some(material) = fields.remove("material") {
            key = Some(decode(material));
        }
        if matches!(op.as_str(), "create" | "create_key" | "passcheck") {
            fields.remove("credential");
        }
        let data = fields.remove("data").map(decode);
        let (mut reply, content) = api.call_binary(&request.to_string(), Binary { data, key })?;
        if let (Some(bytes), Value::Object(reply)) = (content, &mut reply) {
            reply.insert("data".into(), json!(passkey::encode(&*bytes)));
        }
        Ok(reply)
    }

    pub fn vault_command(api: &mut MobileVault, command: ServerCommand) -> Result<Value, String> {
        api.call(&json!({ "op": "vault", "command": command }).to_string())
    }

    /// A command the user confirmed in the app (see `confirmation`).
    pub fn confirmed_command(
        api: &mut MobileVault,
        command: ServerCommand,
    ) -> Result<Value, String> {
        api.call(&json!({ "op": "vault", "command": command, "confirmed": true }).to_string())
    }

    pub fn vault_command_at(
        api: &mut MobileVault,
        command: ServerCommand,
        revision: u64,
    ) -> Result<Value, String> {
        api.call(
            &json!({ "op": "vault", "command": command, "expected_revision": revision })
                .to_string(),
        )
    }

    pub fn save(
        api: &mut MobileVault,
        name: &str,
        username: &str,
        password: &str,
        url: &str,
    ) -> Result<Value, String> {
        let entry = TypedEntry {
            entry: crate::types::PasswordEntry {
                name: name.into(),
                username: Some(username.into()),
                password: password.into(),
                url: Some(url.into()),
                notes: None,
                copy: false,
            },
            kind: ItemKind::Login,
            additional_urls: vec![],
            custom_fields: vec![],
            tags: vec![],
            favorite: false,
        };
        vault_command(
            api,
            ServerCommand::Add {
                entry,
                copy_timeout: 0,
                check_strength: false,
            },
        )
    }

    pub fn update(
        api: &mut MobileVault,
        id: usize,
        name: &str,
        password: &str,
    ) -> Result<Value, String> {
        vault_command(api, ServerCommand::Update(change(id, name, password)))
    }

    pub fn change(id: usize, name: &str, password: &str) -> TypedUpdate {
        TypedUpdate::from(EntryUpdate {
            target: Target::Id(id),
            update: EntryChanges {
                name: Some(name.into()),
                ..Default::default()
            },
            password: Some(password.into()),
        })
    }

    pub fn list(api: &mut MobileVault) -> Result<Value, String> {
        vault_command(api, ServerCommand::List(SearchFilter::default()))
    }

    pub fn item(api: &mut MobileVault, id: usize) -> Result<Value, String> {
        vault_command(api, ServerCommand::ManagementItem { id, reveal: true })
    }

    pub fn delete(api: &mut MobileVault, id: usize) -> Result<Value, String> {
        vault_command(api, ServerCommand::Delete(Target::Id(id)))
    }
}

#[cfg(test)]
#[path = "mobile_sync_tests.rs"]
mod sync_tests;

#[cfg(test)]
#[path = "mobile_latency_tests.rs"]
mod latency_tests;

#[cfg(test)]
#[path = "mobile_storage_tests.rs"]
mod storage_tests;

#[cfg(test)]
mod tests {
    use super::test_support::*;

    /// The Android app writes request JSON by hand (VaultApplication.kt and
    /// VaultCommands.kt). Every operation name it sends must still exist here,
    /// so a rename or removal fails this test instead of at runtime on a phone.
    #[test]
    fn android_app_sends_only_known_operations() {
        let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../android/app/src/main/java/dev/nelszack/passwordmanager");
        let mut checked = 0;
        for entry in std::fs::read_dir(&sources).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|extension| extension != "kt") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (call, tag) in [
                ("request(", "op"),
                ("json(", "op"),
                ("transfer(", "op"),
                ("command(", "operation"),
            ] {
                for (start, _) in text.match_indices(call) {
                    let rest = text[start + call.len()..].trim_start();
                    let Some(literal) = rest.strip_prefix('"') else {
                        continue;
                    };
                    let name = &literal[..literal.find('"').unwrap()];
                    let error = if tag == "op" {
                        serde_json::from_value::<Request>(json!({ tag: name })).err()
                    } else {
                        serde_json::from_value::<ServerCommand>(json!({ tag: name })).err()
                    };
                    assert!(
                        !error.is_some_and(|e| e.to_string().contains("unknown variant")),
                        "{} sends unknown {tag} {name:?}",
                        path.display()
                    );
                    checked += 1;
                }
            }
        }
        assert!(
            checked > 40,
            "found only {checked} operations in the Android sources"
        );
    }

    #[test]
    fn waiting_for_a_background_sync_ends_at_the_lock_signal() {
        use super::*;
        let temp = tempfile::tempdir().unwrap();
        let api = MobileVault::new(temp.path().into()).unwrap();
        let flag: &'static Cancellation = Box::leak(Box::new(Cancellation::new()));
        // A background sync holds the turn through a long upload.
        let _background = api.sync.try_lock().unwrap();
        let ticket = Ticket::new(Some(flag));
        let started = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                flag.signal();
            });
            assert_eq!(
                api.sync_turn(&ticket, false).err().as_deref(),
                Some(INTERRUPTED)
            );
        });
        assert!(started.elapsed() < SYNC_TURN_WAIT);
    }

    #[test]
    fn a_waiting_sync_turn_is_granted_as_soon_as_it_is_released() {
        use super::*;
        let temp = tempfile::tempdir().unwrap();
        let api = MobileVault::new(temp.path().into()).unwrap();
        let ticket = Ticket::new(None);
        for patient in [false, true] {
            let held = api.sync.try_lock().unwrap();
            let started = Instant::now();
            std::thread::scope(|scope| {
                scope.spawn(move || {
                    std::thread::sleep(Duration::from_millis(50));
                    drop(held);
                });
                assert!(api.sync_turn(&ticket, patient).is_ok(), "{patient}");
            });
            let waited = started.elapsed();
            assert!(waited >= Duration::from_millis(40), "{patient}");
            assert!(waited < SYNC_TURN_WAIT, "{patient}");
        }
    }

    /// A sync that fails after its credential change committed still tells
    /// the app: the error reply carries the notice beside `error`, once, on
    /// the JSON path too; replies without one have no `notice` field.
    #[test]
    fn a_failed_sync_reply_carries_its_credential_notice_once() {
        use super::*;
        let failed = |notice: Option<&str>| {
            failed_sync(engine::SyncError {
                message: "checkpoint not saved".into(),
                stuck: None,
                notice: notice.map(str::to_owned),
            })
        };
        let reply = envelope(None, Err(failed(Some("Password changed"))));
        assert_eq!(reply["error"], "checkpoint not saved");
        assert_eq!(reply["notice"], "Password changed");
        assert!(envelope(None, Err("later".into())).get("notice").is_none());
        assert!(envelope(None, Err(failed(None))).get("notice").is_none());
        let not_bound = failed_sync(engine::SyncError::from(engine::NOT_BOUND));
        assert_eq!(not_bound, NOT_BOUND_HINT);

        let temp = tempfile::tempdir().unwrap();
        let api = MobileVault::new(temp.path().into()).unwrap();
        REPLY_NOTICE.set(Some("Password changed".into()));
        let text = api.call_json(r#"{"op":"no_such_operation"}"#);
        let reply: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["notice"], "Password changed");
        let text = api.call_json(r#"{"op":"no_such_operation"}"#);
        let reply: Value = serde_json::from_str(&text).unwrap();
        assert!(reply.get("notice").is_none(), "delivered once");
    }

    /// Round-6 P2: turning sync on reads the status after the sync. If that
    /// read fails, the error reply still carries the sync's notice; if it
    /// succeeds, the status's own (newer) notice wins, or the sync's fills in.
    #[test]
    fn enabling_sync_never_drops_the_notice_its_sync_reported() {
        use super::*;
        let notice = || Some("Copies".to_owned());
        let failed = enabled_reply(notice(), || Err("status failed".into()));
        let reply = envelope(None, failed);
        assert_eq!(reply["error"], "status failed");
        assert_eq!(reply["notice"], "Copies");
        let quiet = enabled_reply(notice(), || Ok(json!({"enabled": true, "notice": null})));
        let reply = envelope(None, quiet);
        assert_eq!(reply["data"]["notice"], "Copies");
        assert!(reply.get("notice").is_none(), "nothing left over");
        let newer = enabled_reply(notice(), || Ok(json!({"notice": "Newer"}))).unwrap();
        assert_eq!(newer["notice"], "Newer");
        assert!(take_reply_notice().is_none());
    }

    #[test]
    fn every_envelope_carries_a_generation_that_only_grows() {
        use super::*;
        let temp = tempfile::tempdir().unwrap();
        let api = MobileVault::new(temp.path().into()).unwrap();
        let generation = |reply: &Value| reply["generation"].as_u64().expect("generation");
        assert_eq!(generation(&envelope(None, Ok(json!({})))), 0);
        assert_eq!(generation(&envelope(None, Err("refused".into()))), 0);
        let mut last = 0;
        let mut next = |reply: Value| {
            let current = generation(&reply);
            assert!(current > last, "{current} after {last}");
            last = current;
            reply
        };
        let locked = next(envelope(Some(&api), Err(LOCKED.into())));
        assert!(locked["session"].is_null());
        let created = keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        let first = next(envelope(Some(&api), Ok(json!({}))))["session"].clone();
        assert!(first.is_string());
        assert_eq!(next(envelope(Some(&api), Ok(json!({}))))["session"], first);
        api.lock();
        assert!(next(envelope(Some(&api), Err("refused".into())))["session"].is_null());
        keyed(
            &api,
            json!({"op":"unlock","vault":created["vault"],"password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        let second = next(envelope(Some(&api), Ok(json!({}))))["session"].clone();
        assert!(second.is_string() && second != first);
        // Replies built on several threads at once still get distinct generations.
        let mut seen: Vec<u64> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        (0..50)
                            .map(|_| generation(&envelope(Some(&api), Ok(json!({})))))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect()
        });
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 200);
        assert!(seen[0] > last);
    }

    #[test]
    fn per_session_state_ends_with_its_session_however_it_ends() {
        use super::*;
        let temp = tempfile::tempdir().unwrap();
        let api = MobileVault::new(temp.path().into()).unwrap();
        let created = keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        {
            let mut state = api.state();
            assert!(state.primary_unlock());
            state.opened_mut().unwrap().import_review = Some("review".into());
            // As when a failed change drops the session's credentials
            // (`VaultSession::with_unlocked`), bypassing `MobileState::lock`.
            state.session.lock();
            assert!(!state.primary_unlock());
            assert!(state.opened().is_none());
        }
        assert_eq!(envelope(Some(&api), Ok(json!({})))["primary"], json!(false));
        let material = {
            keyed(&api, json!({"op":"unlock","vault":created["vault"],"password":"Cedar-Lantern-Quartz-9274!"}))
                .unwrap();
            keyed(&api, json!({"op":"biometric_material"})).unwrap()
        };
        keyed(
            &api,
            json!({"op":"biometric_unlock","vault":created["vault"],"material":material["data"]}),
        )
        .unwrap();
        let state = api.state();
        let opened = state.opened().unwrap();
        assert!(!opened.primary && opened.import_review.is_none());
    }

    #[test]
    fn website_otp_supports_code_only_items_and_rejects_wrong_origins_and_hotp() {
        let (_temp, mut api) = created_vault();
        for (name, origin) in [
            ("Login", "https://accounts.example.com"),
            ("Code only", "https://accounts.example.com:8443"),
            ("HOTP", "https://accounts.example.com"),
        ] {
            save(&mut api, name, "synthetic-user", "", origin).unwrap();
        }
        {
            let mut state = api.state();
            state
                .with_unlocked(|vault, _| {
                    for id in [1, 2] {
                        vault.set_test_totp(
                            id,
                            "otpauth://totp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                        );
                    }
                    vault.set_test_totp(
                        3,
                        "otpauth://hotp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0",
                    );
                    Ok(())
                })
                .unwrap();
        }
        let choices = api.call(r#"{"op":"otp_logins","origin":"https://accounts.example.com","hostname_only":true}"#).unwrap();
        assert_eq!(choices.as_array().unwrap().len(), 2);
        assert!(!choices.to_string().contains("GEZDGNBV"));
        assert_eq!(
            api.call(r#"{"op":"otp_logins","origin":"https://accounts.example.com"}"#)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(
            api.call(r#"{"op":"site_otp","origin":"https://accounts.example.com","id":2}"#)
                .is_err()
        );
        assert!(
            api.call(r#"{"op":"site_otp","origin":"https://evil.example.com","id":1}"#)
                .is_err()
        );
        assert!(
            api.call(r#"{"op":"site_otp","origin":"https://accounts.example.com","id":3}"#)
                .is_err()
        );
        let code = api
            .call(r#"{"op":"site_otp","origin":"https://accounts.example.com:8443","id":2}"#)
            .unwrap();
        assert_eq!(code["code"].as_str().unwrap().len(), 6);
        assert!((1..=30).contains(&code["expires_in"].as_u64().unwrap()));
        api.lock();
        assert!(
            api.call(r#"{"op":"site_otp","origin":"https://accounts.example.com","id":1}"#)
                .is_err()
        );
    }

    /// The exact JSON shapes the Android app sends (`VaultCommands.kt`).
    #[test]
    fn android_tag_and_favorite_requests_match_the_shared_contract() {
        use super::*;
        let (_temp, mut api) = created_vault();
        let vault = |command: Value| json!({ "op": "vault", "command": command }).to_string();
        api.call(&vault(json!({ "operation": "add", "arguments": {
            "entry": { "entry": { "name": "Tagged", "username": null, "password": "synthetic",
                "url": null, "notes": null, "copy": false },
                "kind": "login", "additional_urls": [], "custom_fields": [],
                "tags": ["Work", "Cloud"], "favorite": false },
            "copy_timeout": 0 } })))
            .unwrap();
        save(
            &mut api,
            "Untagged",
            "user",
            "synthetic",
            "https://example.com",
        )
        .unwrap();
        // The favorite toggle sends only the mark.
        api.call(&vault(json!({ "operation": "update", "arguments": {
            "entry": { "target": { "Id": 1 }, "update": {} }, "kind": null,
            "add_url": [], "remove_url": [], "clear_urls": false, "set_fields": [],
            "remove_fields": [], "clear_fields": false, "favorite": true } })))
            .unwrap();
        let detail = item(&mut api, 1).unwrap();
        assert_eq!(detail["favorite"], true);
        assert_eq!(detail["tags"], json!(["Work", "Cloud"]));
        assert_eq!(detail["password"], "synthetic");
        // A full edit replaces the tags; an edit without tag fields keeps them.
        api.call(&vault(json!({ "operation": "update", "arguments": {
            "entry": { "target": { "Id": 1 }, "update": { "name": "Tagged", "username": null,
                "url": null, "notes": null }, "password": "synthetic" },
            "kind": "login", "add_url": [], "remove_url": [], "clear_urls": true,
            "set_fields": [], "remove_fields": [], "clear_fields": true,
            "add_tags": ["Home"], "remove_tags": [], "clear_tags": true, "favorite": true } })))
            .unwrap();
        assert_eq!(item(&mut api, 1).unwrap()["tags"], json!(["Home"]));
        update(&mut api, 1, "Tagged", "synthetic").unwrap();
        assert_eq!(item(&mut api, 1).unwrap()["tags"], json!(["Home"]));
        let favorites = api
            .call(&vault(json!({ "operation": "list", "arguments": {
                "query": null, "name": null, "username": null, "url": null, "notes": null,
                "list": { "kind": null, "has_totp": null, "weak": false, "stale_days": null,
                    "sort": "name", "descending": false, "tags": [], "favorite": true } } })))
            .unwrap();
        let items = favorites["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "Tagged");
        assert_eq!(items[0]["favorite"], true);
    }

    #[test]
    fn binary_calls_carry_file_content_beside_the_json_both_ways() {
        use super::*;
        let (_temp, mut api) = created_vault();
        save(
            &mut api,
            "Holder",
            "user",
            "synthetic",
            "https://example.com",
        )
        .unwrap();
        let revision = item(&mut api, 1).unwrap()["revision"].as_u64().unwrap();
        let content = vec![0u8, 1, 2, 250, 255];
        let add = json!({ "op": "attachment_add", "id": 1, "name": "scan.png",
            "expected_revision": revision })
        .to_string();
        // Content must come from one place: bytes, or a JSON field, never neither or both.
        let invalid = |result: Result<(Value, Option<Payload>), String>| {
            assert!(
                result
                    .unwrap_err()
                    .contains("Invalid or unsupported mobile request")
            );
        };
        invalid(api.call_binary(&add, Binary::content(None)));
        invalid(
            api.call_binary(
                &json!({ "op": "attachment_add", "id": 1, "name": "scan.png",
                "data": passkey::encode(&content) })
                .to_string(),
                Binary::content(Some(Zeroizing::new(content.clone()))),
            ),
        );
        invalid(api.call_binary(
            r#"{"op":"status"}"#,
            Binary::content(Some(Zeroizing::new(vec![1]))),
        ));
        let (reply, outgoing) = api
            .call_binary(&add, Binary::content(Some(Zeroizing::new(content.clone()))))
            .unwrap();
        assert!(outgoing.is_none());
        assert_eq!(reply["message"], "Attachment added.");
        // Content comes back as bytes, and the JSON call still encodes it.
        let (reply, outgoing) = api
            .call_binary(
                r#"{"op":"attachment_data","id":1,"name":"scan.png"}"#,
                Binary::default(),
            )
            .unwrap();
        assert_eq!(reply, json!({}));
        assert_eq!(*outgoing.unwrap(), content);
        let encoded = api
            .call(r#"{"op":"attachment_data","id":1,"name":"scan.png"}"#)
            .unwrap();
        assert_eq!(encoded["data"], passkey::encode(&content));
        // A round trip of the encrypted snapshot, imported as a separate vault file.
        let (_, snapshot) = api
            .call_binary(r#"{"op":"snapshot"}"#, Binary::content(None))
            .unwrap();
        let (imported, _) = api
            .call_binary(r#"{"op":"import_vault"}"#, Binary::content(snapshot))
            .unwrap();
        assert!(imported["vault"].as_str().unwrap().ends_with(".enc"));
        // A failed request returns no content.
        api.lock();
        assert!(
            api.call_binary(
                r#"{"op":"attachment_data","id":1,"name":"scan.png"}"#,
                Binary::default()
            )
            .is_err()
        );
        assert!(take_outgoing().is_none());
    }

    #[test]
    fn android_attachments_transfer_bytes_and_respect_revisions_and_limits() {
        use super::*;
        let (_temp, mut api) = created_vault();
        save(
            &mut api,
            "Holder",
            "user",
            "synthetic",
            "https://example.com",
        )
        .unwrap();
        let content = passkey::encode([0u8, 1, 2, 250, 255]);
        let add = |revision: u64| {
            json!({ "op": "attachment_add", "id": 1, "name": "scan.png",
                "data": content, "expected_revision": revision })
            .to_string()
        };
        assert!(api.call(&add(99)).unwrap_err().contains("changed"));
        let revision = item(&mut api, 1).unwrap()["revision"].as_u64().unwrap();
        api.call(&add(revision)).unwrap();
        let detail = item(&mut api, 1).unwrap();
        assert_eq!(detail["attachments"][0]["name"], "scan.png");
        assert_eq!(detail["attachments"][0]["size"], 5);
        let data = api
            .call(r#"{"op":"attachment_data","id":1,"name":"SCAN.png"}"#)
            .unwrap();
        assert_eq!(data["data"], content);
        let oversized = passkey::encode(vec![0u8; attachments::MAX_ATTACHMENT_BYTES + 1]);
        assert!(
            api.call(
                &json!({ "op": "attachment_add", "id": 1, "name": "big", "data": oversized })
                    .to_string()
            )
            .is_err()
        );
        // Path-based commands are desktop-only; removal goes through the vault command.
        for command in [
            json!({ "Add": { "target": { "Id": 1 }, "path": "/etc/hosts", "name": null } }),
            json!({ "Save": { "target": { "Id": 1 }, "name": "scan.png",
                "path": "/tmp/out", "force": true } }),
        ] {
            assert!(
                vault_command(
                    &mut api,
                    serde_json::from_value(
                        json!({ "operation": "attachment", "arguments": command })
                    )
                    .unwrap()
                )
                .is_err()
            );
        }
        vault_command(
            &mut api,
            ServerCommand::Attachment(crate::types::AttachmentCommand::Remove {
                target: Target::Id(1),
                name: "scan.png".into(),
            }),
        )
        .unwrap();
        assert!(
            item(&mut api, 1).unwrap()["attachments"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        api.lock();
        assert!(
            api.call(r#"{"op":"attachment_data","id":1,"name":"scan.png"}"#)
                .is_err()
        );
    }

    #[test]
    fn android_card_and_identity_requests_classify_while_locked_and_fill_while_unlocked() {
        use super::*;
        let temp = tempfile::tempdir().unwrap();
        let mut api = MobileVault::new(temp.path().into()).unwrap();
        // Classification needs no vault.
        let roles = api
            .call(r#"{"op":"typed_fields","fields":["creditCardNumber","cc-csc","username"]}"#)
            .unwrap();
        assert_eq!(roles[0]["role"], "cc-number");
        assert_eq!(roles[0]["kind"], "payment-card");
        assert_eq!(roles[1]["role"], "cc-csc");
        assert!(roles[2].is_null());
        assert!(
            api.call(r#"{"op":"typed_choices","kind":"payment-card"}"#)
                .is_err()
        );
        keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        vault_command(
            &mut api,
            ServerCommand::Add {
                entry: TypedEntry {
                    entry: PasswordEntry {
                        name: "Visa".into(),
                        username: Some("Alex Example".into()),
                        password: "4111111111111111".into(),
                        url: None,
                        notes: None,
                        copy: false,
                    },
                    kind: ItemKind::PaymentCard,
                    additional_urls: vec![],
                    custom_fields: vec![CustomField {
                        name: "Security code".into(),
                        value: "123".into(),
                        secret: true,
                    }],
                    tags: vec![],
                    favorite: false,
                },
                copy_timeout: 0,
                check_strength: false,
            },
        )
        .unwrap();
        save(
            &mut api,
            "Login",
            "user",
            "synthetic",
            "https://example.com",
        )
        .unwrap();
        let choices = api
            .call(r#"{"op":"typed_choices","kind":"payment-card"}"#)
            .unwrap();
        assert_eq!(choices.as_array().unwrap().len(), 1);
        assert!(
            !choices.to_string().contains("4111"),
            "choices carry no secrets"
        );
        let values = api
            .call(r#"{"op":"typed_values","id":1,"kind":"payment-card","roles":["cc-number","cc-csc","cc-name"]}"#)
            .unwrap();
        assert_eq!(values["cc-number"], "4111111111111111");
        assert_eq!(values["cc-csc"], "123");
        assert_eq!(values["cc-name"], "Alex Example");
        assert!(
            api.call(r#"{"op":"typed_values","id":2,"kind":"payment-card","roles":["cc-number"]}"#)
                .is_err(),
            "a login is never filled as a card"
        );
        assert!(
            api.call(r#"{"op":"typed_choices","kind":"login"}"#)
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn hostname_choices_require_unlock_and_do_not_relax_secret_origin_checks() {
        use super::*;
        let temp = tempfile::tempdir().unwrap();
        let mut api = MobileVault::new(temp.path().into()).unwrap();
        let request = r#"{"op":"hostname_logins","origin":"https://accounts.example.com"}"#;
        assert!(api.call(request).is_err());
        keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        for (name, url) in [
            ("Default", "https://accounts.example.com/login"),
            ("Other port", "https://accounts.example.com:8443"),
            ("Other host", "https://example.com"),
            ("Lookalike", "https://accounts.example.com.evil.test"),
            ("HTTP", "http://accounts.example.com"),
            ("Wildcard", "https://*.example.com"),
            ("Deleted", "https://accounts.example.com"),
        ] {
            save(&mut api, name, "synthetic-user", "synthetic-secret", url).unwrap();
        }
        delete(&mut api, 7).unwrap();
        let choices = api.call(request).unwrap();
        let entries = choices.as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["origin"], "https://accounts.example.com");
        assert_eq!(entries[1]["origin"], "https://accounts.example.com:8443");
        assert!(!choices.to_string().contains("synthetic-secret"));
        assert!(
            api.call(r#"{"op":"hostname_logins","origin":"http://accounts.example.com"}"#)
                .unwrap()
                .as_array()
                .unwrap()
                .is_empty()
        );
        let exact = api
            .call(r#"{"op":"logins","origin":"https://accounts.example.com"}"#)
            .unwrap();
        assert!(
            exact
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["id"] == 1)
        );
        // Existing explicit wildcard rules remain supported by the exact-origin
        // path, but the alternate port must not be authorized there.
        assert!(
            exact
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["id"] != 2)
        );
        assert!(
            api.call(r#"{"op":"login","origin":"https://accounts.example.com","id":2}"#)
                .is_err()
        );
        assert!(
            api.call(r#"{"op":"login","origin":"https://accounts.example.com:8443","id":2}"#)
                .is_ok()
        );
        api.lock();
        assert!(api.call(request).is_err());
    }

    #[test]
    fn login_save_review_decides_add_or_update_from_one_snapshot() {
        use super::*;
        let temp = tempfile::tempdir().unwrap();
        let mut api = MobileVault::new(temp.path().into()).unwrap();
        let request = |origin: &str, hostname_only: bool, username: &str, password: &str| {
            json!({
                "op": "login_save_review",
                "origin": origin,
                "hostname_only": hostname_only,
                "username": username,
                "password": password,
            })
            .to_string()
        };
        let review = |api: &MobileVault, request: &str| {
            let reply = api.call(request).unwrap();
            assert!(!reply.to_string().contains("synthetic-secret"));
            reply
        };
        let ids = |value: &Value| -> Vec<u64> {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry.get("id").unwrap_or(entry).as_u64().unwrap())
                .collect()
        };
        assert!(
            api.call(&request("https://example.com", false, "", "x"))
                .is_err(),
            "requires an unlocked vault"
        );
        keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        for (name, username, password, origin) in [
            (
                "Site",
                "alex@example.com",
                "synthetic-secret",
                "https://example.com",
            ),
            (
                "Other",
                "Sam@Example.com",
                "synthetic-secret",
                "https://example.com",
            ),
            (
                "Port",
                "alex@example.com",
                "synthetic-secret-port",
                "https://example.com:8443",
            ),
            (
                "Elsewhere",
                "alex@example.com",
                "synthetic-secret",
                "https://other.test",
            ),
        ] {
            save(&mut api, name, username, password, origin).unwrap();
        }
        // Unchanged sign-in, username case and space ignored.
        let saved = review(
            &api,
            &request(
                "https://example.com",
                false,
                " ALEX@example.com ",
                "synthetic-secret",
            ),
        );
        assert_eq!(saved["alreadySaved"]["id"], 1);
        // Without a captured username, any listed login holding the password
        // is already saved; hostname-only forms also see other ports.
        let password_only = review(
            &api,
            &request("https://example.com", false, "", "synthetic-secret"),
        );
        assert_eq!(password_only["alreadySaved"]["id"], 1);
        let port_secret = |hostname_only| {
            review(
                &api,
                &request(
                    "https://example.com",
                    hostname_only,
                    "alex@example.com",
                    "synthetic-secret-port",
                ),
            )["alreadySaved"]
                .clone()
        };
        assert!(port_secret(false).is_null());
        assert_eq!(port_secret(true)["id"], 3);
        // A new password for an existing username targets that login, keeping
        // its saved username.
        let update = review(
            &api,
            &request("https://example.com", false, "sam@example.com", "changed"),
        );
        assert!(update["alreadySaved"].is_null());
        assert_eq!(ids(&update["candidates"]), vec![1, 2]);
        assert_eq!(ids(&update["usernameMatches"]), vec![2]);
        assert_eq!(update["target"]["id"], 2);
        assert_eq!(update["target"]["username"], "Sam@Example.com");
        assert!(update["target"]["revision"].is_u64());
        assert_eq!(update["preferUpdate"], false);
        // Hostname-only: each candidate names its saved origin, as
        // hostname_logins does, and the target carries one too.
        let hostname = review(&api, &request("https://example.com", true, "", "changed"));
        assert_eq!(ids(&hostname["candidates"]), vec![1, 2, 3]);
        assert_eq!(
            hostname["candidates"][2]["origin"],
            "https://example.com:8443"
        );
        assert_eq!(hostname["target"]["origin"], "https://example.com");
        assert_eq!(hostname["preferUpdate"], false);
        // One login and no username: prefer updating it.
        let port = review(
            &api,
            &request("https://example.com:8443", false, "", "changed"),
        );
        assert_eq!(port["target"]["id"], 3);
        assert_eq!(port["preferUpdate"], true);
    }

    #[test]
    fn list_reports_surviving_selected_ids_from_the_same_snapshot() {
        use super::*;
        let (_temp, mut api) = created_vault();
        for name in ["One", "Two", "Three"] {
            save(
                &mut api,
                name,
                "alex",
                "synthetic-secret",
                "https://example.com",
            )
            .unwrap();
        }
        delete(&mut api, 2).unwrap();
        let call = |api: &MobileVault, command: ServerCommand, selected: Value| {
            api.call(
                &json!({ "op": "vault", "command": command, "selected": selected }).to_string(),
            )
        };
        let all = || ServerCommand::List(SearchFilter::default());
        let page = call(&api, all(), json!([3, 2, 1, 99])).unwrap();
        // Trashed and unknown IDs drop out; order follows the request.
        assert_eq!(page["selected"], json!([3, 1]));
        assert!(page["revision"].is_u64());
        assert_eq!(page["total"], 2);
        // Without a selection the page is unchanged.
        assert!(list(&mut api).unwrap().get("selected").is_none());
        assert!(
            call(&api, all(), json!([1, 1])).is_err(),
            "duplicates are refused like the selection command"
        );
        assert!(call(&api, all(), json!((0..1001).collect::<Vec<_>>())).is_err());
        assert!(
            call(&api, ServerCommand::Trash, json!([1])).is_err(),
            "only a list checks a selection"
        );
    }

    use super::*;
    #[test]
    fn external_key_contents_unlock_without_desktop_paths() {
        let directory = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let material: [u8; 32] = rand::random();
        let key_path = external.path().join("external.key");
        fs::write(&key_path, material).unwrap();
        let mut vault = Vault::memory();
        let mut key =
            VaultCredentials::from(PasswordType::Key(key_path.to_string_lossy().into_owned()));
        vault
            .install_new(directory.path(), "key-vault.enc", &mut key)
            .unwrap();
        let mut mobile = MobileVault::new(directory.path().into()).unwrap();
        keyed(
            &mobile,
            json!({"op":"unlock","vault":"key-vault.enc","key_file":passkey::encode(material)}),
        )
        .unwrap();
        assert!(keyed(&mobile, json!({"op":"biometric_material"})).is_ok());
        assert!(
            keyed(
                &mobile,
                json!({"op":"unlock","vault":"key-vault.enc","key_file":passkey::encode([0;32])})
            )
            .is_err()
        );
        assert!(list(&mut mobile).is_err());
    }
    #[test]
    fn passkeys_survive_desktop_documents_backups_and_portable_exports() {
        let temp = tempfile::tempdir().unwrap();
        let mut api = MobileVault::new(temp.path().into()).unwrap();
        let created = keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        let registration = json!({"op":"passkey_create","origin":"https://example.com","request":{"rp":{"id":"example.com","name":"Example"},"user":{"id":passkey::encode(b"alice"),"name":"alice","displayName":"Alice"},"challenge":passkey::encode([4;32]),"pubKeyCredParams":[{"type":"public-key","alg":-7}]}});
        let response = api.call(&registration.to_string()).unwrap();
        assert!(
            temp.path()
                .join(created["vault"].as_str().unwrap())
                .is_file()
        );
        let raw = api.state().vault().unwrap().sync_snapshot().unwrap();
        assert!(
            !raw.windows(b"private_key".len())
                .any(|w| w == b"private_key")
        );
        let mut key = api.state().session.credentials().unwrap().clone();
        let plain = decrypt_file(&mut key, &raw).unwrap();
        let document = persistence::decode_document(&plain).unwrap();
        assert_eq!(document.items.len(), 1);
        let record = document.items.values().next().unwrap();
        let stored: Passkey =
            serde_json::from_str(&record.metadata.custom_fields[0].value).unwrap();
        assert_eq!(stored.credential_id, response["id"]);
        assert!(api.state().save_passkey(&stored).is_err());
        assert!(
            api.state()
                .vault()
                .unwrap()
                .browser_logins("https://example.com")
                .is_empty()
        );
        assert!(
            item(&mut api, 1).unwrap()["fields"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let export = temp.path().join("portable.json");
        api.state()
            .vault()
            .unwrap()
            .export(export.to_string_lossy().into_owned(), false)
            .unwrap();
        let imported =
            import::import_json(&fs::read_to_string(export).unwrap(), "synthetic.json").unwrap();
        assert_eq!(
            imported[0].custom_fields[0].value,
            record.metadata.custom_fields[0].value
        );
        assert!(
            api.state()
                .vault()
                .unwrap()
                .export(
                    temp.path().join("lossy.csv").to_string_lossy().into_owned(),
                    false
                )
                .is_err()
        );
        let backup = temp.path().join("vault.pmbackup");
        api.state()
            .vault()
            .unwrap()
            .encrypted_backup(
                backup.to_string_lossy().into_owned(),
                &mut PasswordType::Password("Cedar-Lantern-Quartz-9274!".into()),
                false,
            )
            .unwrap();
        let backed = fs::read(backup).unwrap();
        let mut key =
            VaultCredentials::from(PasswordType::Password("Cedar-Lantern-Quartz-9274!".into()));
        let document =
            persistence::decode_document(&decrypt_file(&mut key, &backed[9..]).unwrap()).unwrap();
        assert_eq!(
            document
                .items
                .values()
                .next()
                .unwrap()
                .metadata
                .custom_fields[0]
                .value,
            record.metadata.custom_fields[0].value
        );
        api.lock();
        keyed(
            &api,
            json!({"op":"unlock","vault":created["vault"],"password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        assert_eq!(
            api.call(r#"{"op":"passkeys"}"#)
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let assertion = json!({"op":"passkey_get","id":1,"origin":"https://example.com","request":{"rpId":"example.com","challenge":passkey::encode([3;32])}});
        assert!(api.call(&assertion.to_string()).is_ok());
        // A damaged record is skipped by listing and registration and fails
        // only when it is the passkey being used.
        {
            let mut state = api.state();
            let damaged = TypedEntry {
                entry: crate::types::PasswordEntry {
                    name: "Damaged passkey".into(),
                    username: None,
                    password: "".into(),
                    url: Some("https://example.com".into()),
                    notes: None,
                    copy: false,
                },
                kind: ItemKind::Login,
                additional_urls: vec![],
                custom_fields: vec![CustomField {
                    name: passkey::FIELD.into(),
                    value: "not a passkey".into(),
                    secret: true,
                }],
                tags: vec![],
                favorite: false,
            };
            assert!(
                state
                    .with_unlocked(
                        |vault, credentials| vault.add_passkey_entry(damaged, credentials)
                    )
                    .unwrap()
            );
        }
        let listed = api.call(r#"{"op":"passkeys"}"#).unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["id"], 1);
        assert!(api.call(&assertion.to_string()).is_ok());
        let mut damaged = assertion.clone();
        damaged["id"] = json!(2);
        assert!(api.call(&damaged.to_string()).is_err());
        let mut second = registration.clone();
        second["request"]["user"] =
            json!({"id":passkey::encode(b"bob"),"name":"bob","displayName":"Bob"});
        assert!(api.call(&second.to_string()).is_ok());
        let mut excluded = registration;
        excluded["request"]["excludeCredentials"] =
            json!([{"type":"public-key","id":response["id"]}]);
        assert_eq!(
            api.call(&excluded.to_string()).unwrap_err(),
            "CredentialExcluded"
        );
    }
    #[test]
    fn key_material_travels_only_as_raw_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let api = MobileVault::new(temp.path().into()).unwrap();
        let binary = |request: Value, key: Option<&[u8]>| {
            api.call_binary(
                &request.to_string(),
                Binary {
                    data: None,
                    key: key.map(|key| Zeroizing::new(key.to_vec())),
                },
            )
        };
        let password = "Cedar-Lantern-Quartz-9274!".as_bytes();
        // Requests that take key material refuse it in the JSON text…
        for request in [
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
            json!({"op":"passcheck","password":"Cedar-Lantern-Quartz-9274!"}),
        ] {
            let error = api.call(&request.to_string()).unwrap_err();
            assert!(!error.contains("Cedar"), "{error}");
        }
        // …and without the bytes, even on the byte channel.
        for request in [
            json!({"op":"create"}),
            json!({"op":"unlock","vault":"a.enc","credential":"password"}),
        ] {
            assert_eq!(api.call(&request.to_string()).unwrap_err(), KEY_TEXT_PATH);
            assert_eq!(binary(request, None).unwrap_err(), KEY_TEXT_PATH);
        }
        // Key bytes for a request that takes none are refused, not ignored.
        assert!(binary(json!({"op":"status"}), Some(password)).is_err());
        assert!(binary(json!({"op":"vaults"}), Some(password)).is_err());
        // A password must be UTF-8; the request is refused without echoing it.
        let error = binary(json!({"op":"create"}), Some(&[0xff, 0xfe, b'x'])).unwrap_err();
        assert_eq!(error, "Password is not valid UTF-8");
        assert!(binary(json!({"op":"create"}), Some(&vec![b'a'; MAX_KEY_BYTES + 1])).is_err());

        let (created, _) = binary(json!({"op":"create"}), Some(password)).unwrap();
        let vault = created["vault"].as_str().unwrap().to_owned();
        let (assessed, _) = binary(json!({"op":"passcheck"}), Some(password)).unwrap();
        assert!(assessed["master_problem"].is_null());
        // Key material a request returns never comes back in JSON text.
        for op in ["biometric_material", "new_key_file"] {
            let request = json!({ "op": op }).to_string();
            assert_eq!(api.call(&request).unwrap_err(), KEY_TEXT_PATH);
            assert!(api.call_json(&request).contains(KEY_TEXT_PATH));
        }
        let (reply, material) = binary(json!({"op":"biometric_material"}), None).unwrap();
        assert_eq!(reply, json!({ "vault": vault }));
        let material = material.unwrap();
        assert_eq!(material.len(), MATERIAL_BYTES);
        let (reply, key_file) = binary(json!({"op":"new_key_file"}), None).unwrap();
        assert_eq!((reply, key_file.unwrap().len()), (json!({}), 32));

        api.lock();
        binary(
            json!({"op":"biometric_unlock","vault":vault}),
            Some(&material),
        )
        .unwrap();
        api.lock();
        assert!(
            binary(
                json!({"op":"unlock","vault":vault,"credential":"key_file"}),
                Some(password)
            )
            .is_err()
        );
        binary(
            json!({"op":"unlock","vault":vault,"credential":"password"}),
            Some(password),
        )
        .unwrap();
        assert_eq!(envelope(Some(&api), Ok(json!({})))["primary"], json!(true));
    }

    #[test]
    fn key_material_converts_to_credentials_without_leaking() {
        let wiped =
            tools::password(Zeroizing::new("Pässwörd-ünïcode".as_bytes().to_vec())).unwrap();
        assert_eq!(wiped.as_str(), "Pässwörd-ünïcode");
        assert!(tools::password(Zeroizing::new(vec![0xc3])).is_err());
        assert!(
            tools::new_credentials(Credential::Password, Zeroizing::new(b"short".to_vec()))
                .is_err()
        );
        assert!(tools::new_credentials(Credential::KeyFile, Zeroizing::new(vec![7; 32])).is_ok());
    }

    #[test]
    fn mobile_persists_existing_format_and_biometric_unlock_rejects_wrong_keys() {
        let temp = tempfile::tempdir().unwrap();
        let mut api = MobileVault::new(temp.path().into()).unwrap();
        let created = keyed(
            &api,
            json!({"op":"create","password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        save(
            &mut api,
            "Example",
            "alice",
            "synthetic-secret",
            "https://example.com",
        )
        .unwrap();
        let primary = |api: &MobileVault| envelope(Some(api), Ok(json!({})))["primary"].clone();
        assert_eq!(
            primary(&api),
            json!(true),
            "a created vault is a primary unlock"
        );
        let material = keyed(&api, json!({"op":"biometric_material"})).unwrap();
        api.lock();
        assert_eq!(primary(&api), json!(false), "locked");
        assert!(list(&mut api).is_err());
        keyed(
            &api,
            json!({"op":"biometric_unlock","vault":created["vault"],"material":material["data"]}),
        )
        .unwrap();
        assert_eq!(list(&mut api).unwrap()["total"], 1);
        let reply = envelope(Some(&api), Err("refused".into()));
        assert!(reply["session"].is_string());
        assert_eq!(reply["primary"], json!(false), "biometric is not primary");
        assert_eq!(envelope(None, Ok(json!({})))["primary"], json!(false));
        // Biometric sessions cannot re-export the key or replace/delete the vault.
        for request in [
            json!({"op":"biometric_material"}),
            json!({"op":"rekey","password":"Replacement-Lantern-Quartz-9274!"}),
            json!({"op":"delete_vault","confirmed":true}),
        ] {
            assert!(keyed(&api, request.clone()).is_err(), "{request}");
        }
        assert_eq!(list(&mut api).unwrap()["total"], 1);
        api.lock();
        let mut bad = passkey::decode(material["data"].as_str().unwrap()).unwrap();
        bad[0] ^= 1;
        assert!(keyed(&api, json!({"op":"biometric_unlock","vault":created["vault"],"material":passkey::encode(bad)})).is_err());
        assert!(list(&mut api).is_err());
        keyed(
            &api,
            json!({"op":"unlock","vault":created["vault"],"password":"Cedar-Lantern-Quartz-9274!"}),
        )
        .unwrap();
        assert_eq!(primary(&api), json!(true), "password unlock is primary");
        assert_eq!(
            api.call(r#"{"op":"login","origin":"https://evil.com","id":1}"#)
                .unwrap_err(),
            "No matching login"
        );
        // Passive status reads never extend the idle timeout; only `touch`
        // (real use of the app) and vault requests do.
        let idle = |api: &MobileVault| api.state().opened().unwrap().touched.elapsed();
        api.state().opened_mut().unwrap().touched = Instant::now() - Duration::from_secs(200);
        let status = api.call(r#"{"op":"status"}"#).unwrap();
        assert_eq!(status["unlocked"], true);
        assert!(idle(&api) >= Duration::from_secs(200));
        api.call(r#"{"op":"touch"}"#).unwrap();
        assert!(idle(&api) < Duration::from_secs(5));
        api.state().opened_mut().unwrap().touched = Instant::now() - Duration::from_secs(301);
        assert_eq!(api.call(r#"{"op":"status"}"#).unwrap()["unlocked"], false);
        assert!(list(&mut api).is_err());
    }
}
