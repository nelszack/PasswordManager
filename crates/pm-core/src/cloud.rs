//! Encrypted snapshot transport and durable synchronization checkpoints.
//! No password or decrypted entry is sent to the server.
pub mod engine;
pub(crate) mod recovery;
use crate::{
    config::SyncConfig,
    file::{config_dir, read_bounded_file, write_private},
};
pub use recovery::{dismiss_recovery_notice, recovery_notice};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

pub use pm_contracts::cloud::{
    Action, Choice, ConflictField, ConflictItem, ConflictReview, RemoteVault, Resolution, Side,
};

pub const MAX_BYTES: u64 = pm_contracts::vault::MAX_VAULT_BYTES;
/// Total deadline for small requests (metadata, acknowledgements, events).
/// It must exceed the sync server's event long-poll (`eventsLongPoll` in
/// `sync-server/main.go`, 25 s), so a quiet wait ends normally; a test checks.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
/// A vault transfer fails only when no progress is made for this long, so a
/// large vault on a slow link is not cut off by a fixed total deadline.
const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(35);
/// Uploads cannot observe write progress, so their deadline grows with size.
const MIN_UPLOAD_BYTES_PER_SECOND: u64 = 32 * 1024;
/// Bodies up to this size are sent with their precondition in one request.
/// Larger uploads check the cloud version first, so a body that would be
/// rejected as stale is not transferred (and servers that close early cannot
/// lose the rejection).
pub(crate) const DIRECT_UPLOAD_BYTES: usize = 192 * 1024;

/// Delta sync format (docs/sync-deltas.md), requested on every download.
const CHAIN: &str = "chain-v1";
const ACCEPT_HEADER: &str = "pm-sync-accept";
/// The server's limit on records after one full snapshot.
const MAX_CHAIN: usize = 64;

/// The cloud records a download returned.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Remote {
    /// The cloud version (the newest record).
    pub version: String,
    /// The full snapshot the delta chain starts from, with its own version;
    /// `None` when only records after the requested version were sent.
    pub snapshot: Option<(String, Vec<u8>)>,
    /// Encrypted delta records after the snapshot or requested version.
    pub deltas: Vec<Vec<u8>>,
}

impl Remote {
    /// Binds a review to exactly these records.
    pub(crate) fn digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        if let Some((version, bytes)) = &self.snapshot {
            hasher.update(version.as_bytes());
            hasher.update(blake3::hash(bytes).as_bytes());
        }
        for delta in &self.deltas {
            hasher.update(blake3::hash(delta).as_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }
}

/// A conditional download.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fetched {
    /// The cloud version still equals the one supplied.
    NotModified,
    Missing,
    Remote(Remote),
}

/// A conditional delta upload.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DeltaUploaded {
    Committed(String),
    /// The cloud version no longer matches the base; nothing was stored.
    Stale,
    /// Upload a full snapshot instead (server policy).
    Snapshot,
}

/// An optional anchor snapshot (version, bytes) and the delta records after it.
type Chain = (Option<(String, Vec<u8>)>, Vec<Vec<u8>>);

/// Parses a chain-v1 body: `PMC1`, then per record kind (1 snapshot, 2
/// delta) ‖ version[16] ‖ length u64 BE ‖ bytes. A snapshot may only come
/// first, and the last record must be the cloud version.
fn parse_chain(mut body: Vec<u8>, head: &str) -> Result<Chain, String> {
    const INVALID: &str = "Invalid cloud change chain";
    if !body.starts_with(b"PMC1") {
        return Err(INVALID.into());
    }
    let mut rest = &body[4..];
    let mut snapshot = None;
    let mut deltas = Vec::new();
    let mut last = None;
    while !rest.is_empty() {
        let (prefix, tail) = rest.split_at_checked(25).ok_or(INVALID)?;
        let length = usize::try_from(u64::from_be_bytes(prefix[17..25].try_into().expect("8")))
            .map_err(|_| INVALID)?;
        let (bytes, tail) = tail.split_at_checked(length).ok_or(INVALID)?;
        let version = hex::encode(&prefix[1..17]);
        match prefix[0] {
            1 if last.is_none() => {
                crate::encryption::validate_vault_header(bytes).map_err(str::to_owned)?;
                snapshot = Some((version.clone(), bytes.to_vec()));
            }
            2 if crate::vault::is_delta(bytes) && deltas.len() < MAX_CHAIN => {
                deltas.push(bytes.to_vec())
            }
            _ => return Err(INVALID.into()),
        }
        last = Some(version);
        rest = tail;
    }
    body.clear();
    if last.as_deref() != Some(head) {
        return Err(INVALID.into());
    }
    Ok((snapshot, deltas))
}

/// A conditional upload.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Uploaded {
    Committed(String),
    /// The cloud version no longer matches the base; nothing was replaced.
    Stale,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub server_url: String,
    pub vault_id: String,
    pub version: Option<String>,
    pub digest: Option<String>,
    /// Hex storage history of the synchronized state, set once storage
    /// recorded that state as synced (`Vault::mark_synced`), or of the state
    /// a conflict resolution merged onto `version`. A changed vault may
    /// replace the cloud copy only while storage still names this history as
    /// synced, or while it is exactly that state. Without a well-formed
    /// history it compares with the cloud copy instead (docs/sync-deltas.md).
    /// The checkpoint is not authenticated: damage to it can only cause a
    /// comparison, never a replacement.
    pub history: Option<String>,
    pub enabled: bool,
}
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub fn digest(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}
pub fn validate_server_url(value: &str) -> Result<(), String> {
    let url = url::Url::parse(value)
        .map_err(|_| "Sync server must be a complete HTTPS URL".to_owned())?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if (url.scheme() != "https" && !(url.scheme() == "http" && local))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err("Use an HTTPS server origin, or HTTP on localhost for testing; no credentials, path, query, or fragment".into());
    }
    Ok(())
}
pub(crate) fn binding_path(vault: &Path) -> PathBuf {
    vault.with_extension("sync.json")
}
/// The sealed sync base beside a vault's checkpoint (docs/sync-deltas.md).
pub(crate) fn base_path(vault: &Path) -> PathBuf {
    vault.with_extension("sync-base")
}
/// The sealed sync base, if any. A missing or unreadable base only means the
/// next transfer is a full snapshot.
pub(crate) fn read_base(vault: &Path) -> Option<Vec<u8>> {
    read_bounded_file(&base_path(vault), 64 * 1024 * 1024)
        .ok()
        .map(|mut bytes| std::mem::take(&mut *bytes))
}
/// The recovery copies whose notice the person dismissed
/// (`recovery::dismiss_notice`), beside the vault's checkpoint.
fn dismissed_path(vault: &Path) -> PathBuf {
    vault.with_extension("sync-dismissed")
}
/// Deletes a vault's sync checkpoint, if any, once the vault itself is gone,
/// so a later vault with the same file name never inherits its binding.
/// Every client's vault deletion calls this.
pub(crate) fn remove_binding(vault: &Path) -> Result<(), String> {
    for path in [base_path(vault), dismissed_path(vault)] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err("Vault removed, but its sync settings could not be removed".into());
            }
        }
    }
    match fs::remove_file(binding_path(vault)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("Vault removed, but its sync settings could not be removed".into()),
    }
}
pub fn binding(vault: &Path) -> Result<Option<Binding>, String> {
    let path = binding_path(vault);
    let bytes = match read_bounded_file(&path, 16 * 1024) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let state: Binding =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid sync checkpoint: {e}"))?;
    validate_server_url(&state.server_url)?;
    if !valid_id(&state.vault_id) || state.version.as_ref().is_some_and(|v| !valid_id(v)) {
        return Err("Invalid vault identity/version in sync checkpoint".into());
    }
    Ok(Some(state))
}
pub fn save_binding(vault: &Path, state: &Binding) -> Result<(), String> {
    #[cfg(test)]
    if test_faults::binding_save_fails(vault) {
        return Err("injected checkpoint write failure".into());
    }
    write_private(
        &binding_path(vault),
        &serde_json::to_vec(state).map_err(|e| e.to_string())?,
        true,
    )
}
pub(crate) fn verify_identity(vault: &Path, id: [u8; 16]) -> Result<(), String> {
    if let Some(state) = binding(vault)?
        && state.vault_id != hex::encode(id)
    {
        return Err("Downloaded vault identity does not match its sync binding".into());
    }
    Ok(())
}
/// Whether `vault`'s checkpoint names exactly `bytes` at a cloud version, as
/// [`install_download`] writes it: the portable snapshot at that name is
/// then a cloud state, unchanged since it was downloaded.
pub(crate) fn names_download(vault: &Path, bytes: &[u8]) -> bool {
    binding(vault).ok().flatten().is_some_and(|state| {
        state.version.is_some() && state.digest.as_deref() == Some(digest(bytes).as_str())
    })
}
/// Records `history`, the storage history of the layout a download (`bytes`)
/// converted to, which storage already marks as synced, in the checkpoint
/// that still names that download ([`Binding::history`]). Best effort: a
/// checkpoint without a history only makes the next changed sync compare
/// before it uploads.
pub(crate) fn record_download_history(vault: &Path, bytes: &[u8], history: [u8; 32]) {
    if let Ok(Some(mut state)) = binding(vault)
        && state.version.is_some()
        && state.digest.as_deref() == Some(digest(bytes).as_str())
    {
        state.history = Some(hex::encode(history));
        let _ = save_binding(vault, &state);
    }
}
fn valid_device_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
pub fn install_token(token: &str) -> Result<(), String> {
    let token = token.trim();
    if !valid_device_token(token) {
        return Err("Device token must contain 64 lowercase hexadecimal characters".into());
    }
    write_private(&config_dir().join("sync-token"), token.as_bytes(), true)
}
pub fn read_token_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let mut bytes = read_bounded_file(path, 128).map_err(|e| e.to_string())?;
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(Zeroizing::new)
        .map_err(|_| "Device credential must be UTF-8".into())
}

/// Verify replacement credentials before changing an existing connection.
pub async fn connect_with_token(
    current: crate::config::Config,
    url: &str,
    token: &str,
    path: &Path,
) -> Result<crate::config::Config, String> {
    CloudClient::with_token(url, Zeroizing::new(token.trim().to_owned()))?
        .list()
        .await?;
    let previous_config = fs::read(path).map_err(|e| e.to_string())?;
    let token_path = config_dir().join("sync-token");
    let previous = match read_token_file(&token_path) {
        Ok(token) => Some(token),
        Err(_) if !token_path.exists() => None,
        Err(e) => return Err(e),
    };
    let saved = install_token(token).and_then(|()| {
        crate::config::try_update(
            current,
            crate::config::ConfigChanges {
                sync_server_url: Some(url.into()),
                ..Default::default()
            },
            path,
        )
    });
    if saved.is_err() {
        if let Some(previous) = previous {
            write_private(&token_path, previous.as_bytes(), true)?;
        } else if token_path.exists() {
            fs::remove_file(&token_path).map_err(|e| e.to_string())?;
        }
        // A directory-sync error can be reported after config replacement.
        write_private(path, &previous_config, true)?;
    }
    saved
}
#[derive(Clone)]
pub struct CloudClient {
    pub url: String,
    token: std::sync::Arc<Zeroizing<String>>,
    http: reqwest::Client,
}

const TIMED_OUT: &str = "Sync request timed out";
const UNREACHABLE: &str = "Could not connect to sync server";

/// Whether a sync failure means the server could not be reached, so a client
/// can say the local vault still works rather than show transport details.
pub(crate) fn unreachable(message: &str) -> bool {
    message.starts_with(TIMED_OUT) || message.starts_with(UNREACHABLE)
}

fn transport_error(error: reqwest::Error) -> String {
    let summary = if error.is_timeout() {
        TIMED_OUT
    } else if error.is_connect() {
        UNREACHABLE
    } else {
        "Sync request failed"
    };
    // Display alone hides DNS, socket, and certificate failures. Include their
    // causes, but never format Debug (which may contain request details) or URLs.
    let error = error.without_url();
    let mut message = format!("{summary}: {error}");
    let mut cause = std::error::Error::source(&error);
    for _ in 0..8 {
        let Some(current) = cause else { break };
        message.push_str(": ");
        message.push_str(&current.to_string());
        cause = current.source();
    }
    message.chars().take(2048).collect()
}

/// Whether `pm sync connect` has stored this device's sync credential.
pub fn device_connected() -> bool {
    config_dir().join("sync-token").is_file()
}

pub const NOT_CONNECTED: &str =
    "This device is not connected to a sync server. Run pm sync connect first.";

impl CloudClient {
    pub fn new(config: &SyncConfig) -> Result<Self, String> {
        if !device_connected() {
            return Err(NOT_CONNECTED.into());
        }
        let token = read_token_file(&config_dir().join("sync-token"))
            .map_err(|e| format!("Read sync credential: {e}; run pm sync connect"))?;
        Self::with_token(&config.server_url, token)
            .map_err(|error| format!("{error}; run pm sync connect"))
    }
    pub fn with_token(url: &str, token: Zeroizing<String>) -> Result<Self, String> {
        validate_server_url(url)?;
        if !valid_device_token(&token) {
            return Err("Invalid sync device credential".into());
        }
        // The transport holds no credentials: authorization is attached per
        // request. Reuse pools while rereading tokens for every new CloudClient.
        static HTTP: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        // Deadlines are per request: small requests have a total limit,
        // transfers an idle limit (see `transfer` and `upload_deadline`).
        // `validate_server_url` admits plain HTTP only on loopback.
        let http = crate::http::pooled(&HTTP, || {
            crate::http::client(false)
                .connect_timeout(Duration::from_secs(5))
                .no_proxy()
        })
        .map_err(transport_error)?;
        Ok(Self {
            url: url.trim_end_matches('/').into(),
            token: std::sync::Arc::new(token),
            http,
        })
    }
    fn request(&self, method: reqwest::Method, suffix: &str) -> reqwest::RequestBuilder {
        self.transfer(method, suffix).timeout(REQUEST_TIMEOUT)
    }
    /// A request whose caller bounds it with `idle` (download) or a size-based deadline.
    fn transfer(&self, method: reqwest::Method, suffix: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}{suffix}", self.url))
            .bearer_auth(self.token.as_str())
    }
    fn checked(response: reqwest::Response) -> Result<reqwest::Response, String> {
        match response.status().as_u16() {
            200..=299 => Ok(response),
            401 | 403 => Err("Sync device is unauthorized or revoked".into()),
            412 => Err(
                "Sync conflict: another device uploaded changes; both copies have been preserved"
                    .into(),
            ),
            408 => Err("Sync server timed out waiting for the upload".into()),
            413 => Err("Vault exceeds the sync server's size limit".into()),
            507 => Err("Sync server storage is full or its quota is reached".into()),
            code => Err(format!("Sync server returned HTTP {code}")),
        }
    }
    async fn read(mut response: reqwest::Response, limit: u64) -> Result<Vec<u8>, String> {
        use crate::http::BodyError;
        match crate::http::read_limited(&mut response, limit, Some(TRANSFER_IDLE_TIMEOUT)).await {
            // Snapshots are already encrypted; the caller owns the bytes.
            Ok(mut bytes) => Ok(std::mem::take(&mut *bytes)),
            Err(BodyError::TooLarge) => Err("Sync response exceeds size limit".into()),
            Err(BodyError::Idle) => Err(IDLE_TIMEOUT_MESSAGE.into()),
            Err(BodyError::Read(error)) => Err(transport_error(error)),
        }
    }
    pub async fn list(&self) -> Result<Vec<RemoteVault>, String> {
        let response = Self::checked(
            self.request(reqwest::Method::GET, "/v1/vaults")
                .send()
                .await
                .map_err(transport_error)?,
        )?;
        let vaults: Vec<RemoteVault> =
            serde_json::from_slice(&Self::read(response, 1024 * 1024).await?)
                .map_err(|e| e.to_string())?;
        if vaults
            .iter()
            .any(|v| !valid_id(&v.id) || !valid_id(&v.version) || v.size == 0 || v.size > MAX_BYTES)
        {
            return Err("Invalid cloud vault metadata".into());
        }
        Ok(vaults)
    }
    fn response_version(response: &reqwest::Response) -> Result<String, String> {
        response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix('"'))
            .and_then(|v| v.strip_suffix('"'))
            .filter(|v| valid_id(v))
            .map(str::to_owned)
            .ok_or_else(|| "Missing or invalid cloud version".into())
    }
    pub async fn head(&self, id: &str) -> Result<Option<RemoteVault>, String> {
        if !valid_id(id) {
            return Err("Invalid cloud vault ID".into());
        }
        let response = self
            .request(reqwest::Method::HEAD, &format!("/v1/vaults/{id}"))
            .send()
            .await
            .map_err(transport_error)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let response = Self::checked(response)?;
        let version = Self::response_version(&response)?;
        let size = response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|size| *size > 0 && *size <= MAX_BYTES)
            .ok_or("Missing or invalid cloud size")?;
        Ok(Some(RemoteVault {
            id: id.to_owned(),
            version,
            size,
        }))
    }
    /// Downloads the complete cloud copy: one snapshot, or a full snapshot
    /// and the delta records after it.
    pub(crate) async fn download(&self, id: &str) -> Result<Remote, String> {
        match self.fetch(id, None).await? {
            Fetched::Remote(remote) if remote.snapshot.is_some() => Ok(remote),
            Fetched::Missing => Err("Sync server returned HTTP 404".into()),
            _ => Err("Unexpected cloud response".into()),
        }
    }
    /// Downloads what changed since `known` (If-None-Match) in one
    /// response: nothing, the delta records after it, or the full copy.
    pub(crate) async fn fetch(&self, id: &str, known: Option<&str>) -> Result<Fetched, String> {
        if !valid_id(id) || known.is_some_and(|v| !valid_id(v)) {
            return Err("Invalid cloud vault ID".into());
        }
        let mut request = self
            .transfer(reqwest::Method::GET, &format!("/v1/vaults/{id}"))
            .header(ACCEPT_HEADER, CHAIN);
        if let Some(known) = known {
            request = request.header(reqwest::header::IF_NONE_MATCH, format!("\"{known}\""));
        }
        let response = idle(request.send()).await?;
        match response.status() {
            reqwest::StatusCode::NOT_FOUND => return Ok(Fetched::Missing),
            reqwest::StatusCode::NOT_MODIFIED if known.is_some() => {
                return Ok(Fetched::NotModified);
            }
            _ => {}
        }
        let response = Self::checked(response)?;
        let version = Self::response_version(&response)?;
        let bytes = Self::read(response, 2 * MAX_BYTES + 4096).await?;
        let (snapshot, deltas) = parse_chain(bytes, &version)?;
        Ok(Fetched::Remote(Remote {
            version,
            snapshot,
            deltas,
        }))
    }
    /// Appends one encrypted delta record after cloud version `version`.
    pub(crate) async fn try_upload_delta(
        &self,
        id: &str,
        version: &str,
        bytes: Vec<u8>,
    ) -> Result<DeltaUploaded, String> {
        if !valid_id(id) || !valid_id(version) || bytes.len() as u64 > MAX_BYTES {
            return Err("Invalid sync upload".into());
        }
        let response = self
            .transfer(reqwest::Method::PUT, &format!("/v1/vaults/{id}/delta"))
            .timeout(upload_deadline(bytes.len()))
            .header(reqwest::header::IF_MATCH, format!("\"{version}\""))
            .body(bytes)
            .send()
            .await
            .map_err(transport_error)?;
        match response.status() {
            reqwest::StatusCode::PRECONDITION_FAILED => return Ok(DeltaUploaded::Stale),
            reqwest::StatusCode::CONFLICT => return Ok(DeltaUploaded::Snapshot),
            _ => {}
        }
        let response = Self::checked(response)?;
        let value: serde_json::Value = serde_json::from_slice(&Self::read(response, 4096).await?)
            .map_err(|e| e.to_string())?;
        value
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|v| valid_id(v))
            .map(|v| DeltaUploaded::Committed(v.to_owned()))
            .ok_or("Invalid upload acknowledgement".into())
    }
    /// Replaces the snapshot only if the cloud version still equals `version`
    /// (or, without one, if no snapshot exists yet).
    pub(crate) async fn try_upload(
        &self,
        id: &str,
        version: Option<&str>,
        bytes: Vec<u8>,
    ) -> Result<Uploaded, String> {
        if !valid_id(id) || bytes.len() as u64 > MAX_BYTES || version.is_some_and(|v| !valid_id(v))
        {
            return Err("Invalid sync upload".into());
        }
        let mut request = self
            .transfer(reqwest::Method::PUT, &format!("/v1/vaults/{id}"))
            .timeout(upload_deadline(bytes.len()));
        request = if let Some(version) = version {
            request.header(reqwest::header::IF_MATCH, format!("\"{version}\""))
        } else {
            request.header(reqwest::header::IF_NONE_MATCH, "*")
        };
        let response = request.body(bytes).send().await.map_err(transport_error)?;
        if response.status() == reqwest::StatusCode::PRECONDITION_FAILED {
            return Ok(Uploaded::Stale);
        }
        let response = Self::checked(response)?;
        let value: serde_json::Value = serde_json::from_slice(&Self::read(response, 4096).await?)
            .map_err(|e| e.to_string())?;
        value
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|v| valid_id(v))
            .map(|v| Uploaded::Committed(v.to_owned()))
            .ok_or("Invalid upload acknowledgement".into())
    }
    pub async fn events(&self, since: &str) -> Result<String, String> {
        if !since.is_empty() && !valid_id(since) {
            return Err("Invalid event cursor".into());
        }
        let response = Self::checked(
            self.request(reqwest::Method::GET, &format!("/v1/events?since={since}"))
                .send()
                .await
                .map_err(transport_error)?,
        )?;
        let value: serde_json::Value = serde_json::from_slice(&Self::read(response, 4096).await?)
            .map_err(|e| e.to_string())?;
        value
            .get("generation")
            .and_then(|v| v.as_str())
            .filter(|v| valid_id(v))
            .map(str::to_owned)
            .ok_or("Invalid change notification".into())
    }
}

/// Fails a transfer step that makes no progress within the idle limit.
async fn idle<T>(
    step: impl std::future::Future<Output = Result<T, reqwest::Error>>,
) -> Result<T, String> {
    tokio::time::timeout(TRANSFER_IDLE_TIMEOUT, step)
        .await
        .map_err(|_| IDLE_TIMEOUT_MESSAGE.to_owned())?
        .map_err(transport_error)
}
const IDLE_TIMEOUT_MESSAGE: &str = "Sync request timed out: no progress from the server";

fn upload_deadline(len: usize) -> Duration {
    REQUEST_TIMEOUT + Duration::from_secs(len as u64 / MIN_UPLOAD_BYTES_PER_SECOND)
}

/// A new download never overwrites an existing local vault. Its encrypted
/// identity is checked at first unlock before any entries become available.
/// `prefix` names recovery and comparison copies so people can recognize them.
pub(crate) fn install_download(
    directory: &Path,
    prefix: &str,
    server_url: &str,
    id: &str,
    version: Option<String>,
    bytes: Vec<u8>,
    independent_copy: bool,
) -> Result<String, String> {
    if !independent_copy {
        let existing = match crate::file::list_vault_files(directory) {
            Ok(files) => files,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(error) => return Err(format!("could not list vault directory: {error}")),
        };
        for filename in existing {
            if let Some(state) = binding(&directory.join(&filename))?
                && state.vault_id == id
                && state.server_url == server_url
            {
                return Err(format!(
                    "Vault already exists locally as {filename}; unlock it and sync it instead"
                ));
            }
        }
    }
    let filename = format!("{prefix}{}.enc", hex::encode(rand::random::<[u8; 16]>()));
    install_copy(
        &directory.join(&filename),
        server_url,
        id,
        version,
        &bytes,
        independent_copy,
    )?;
    Ok(filename)
}

/// Installs `bytes` at `path`, which must not exist yet, with its sync
/// checkpoint ([`install_download`]).
pub(crate) fn install_copy(
    path: &Path,
    server_url: &str,
    id: &str,
    version: Option<String>,
    bytes: &[u8],
    independent_copy: bool,
) -> Result<(), String> {
    // Install identity binding first: a crash must never leave an unbound download.
    save_binding(
        path,
        &Binding {
            server_url: server_url.to_owned(),
            vault_id: id.into(),
            // A local recovery snapshot has no shared remote baseline. It
            // must compare on re-enabling sync rather than claim to be current.
            digest: version.as_ref().map(|_| digest(bytes)),
            version,
            history: None,
            enabled: !independent_copy,
        },
    )?;
    write_private(path, bytes, false)
}
/// Test-only failures of a named vault's checkpoint writes. Keyed by path, so
/// tests running in parallel never see each other's faults.
#[cfg(test)]
pub(crate) mod test_faults {
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
        sync::Mutex,
    };
    static BINDING_SAVES: Mutex<Option<HashMap<PathBuf, usize>>> = Mutex::new(None);
    /// Fails the next `count` checkpoint writes of `vault`.
    pub(crate) fn fail_binding_saves(vault: &Path, count: usize) {
        BINDING_SAVES
            .lock()
            .unwrap()
            .get_or_insert_default()
            .insert(vault.to_owned(), count);
    }
    pub(super) fn binding_save_fails(vault: &Path) -> bool {
        let mut faults = BINDING_SAVES.lock().unwrap();
        match faults.as_mut().and_then(|faults| faults.get_mut(vault)) {
            Some(count) if *count > 0 => {
                *count -= 1;
                true
            }
            _ => false,
        }
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn the_sync_server_enforces_the_shared_vault_limit() {
        let server = include_str!("../../../sync-server/main.go");
        let declared = server
            .lines()
            .find_map(|line| line.trim().strip_prefix("const maxVault = "))
            .expect("sync-server declares maxVault");
        let (megabytes, shift) = declared.split_once(" << ").expect("a shifted constant");
        assert_eq!(
            megabytes.parse::<u64>().unwrap() << shift.parse::<u32>().unwrap(),
            MAX_BYTES,
            "sync-server/main.go maxVault must equal pm_contracts::vault::MAX_VAULT_BYTES"
        );
        let long_poll = server
            .lines()
            .find_map(|line| line.trim().strip_prefix("const eventsLongPoll = "))
            .and_then(|value| value.strip_suffix(" * time.Second"))
            .and_then(|seconds| seconds.parse::<u64>().ok())
            .expect("sync-server/main.go declares eventsLongPoll in seconds");
        assert!(
            Duration::from_secs(long_poll) < REQUEST_TIMEOUT,
            "the server's event long-poll must end before the client's request timeout"
        );
    }

    use super::*;

    #[tokio::test]
    async fn transport_failure_preserves_cause_without_request_secrets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            assert!(socket.read(&mut request).await.unwrap() > 0);
            socket
                .write_all(b"invalid HTTP response\r\n\r\n")
                .await
                .unwrap();
        });
        let request_url = format!("http://{address}/private-vault?token=synthetic-query-secret");
        let error = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .get(&request_url)
            .bearer_auth("synthetic-bearer-secret")
            .send()
            .await
            .unwrap_err();
        let mut cause = std::error::Error::source(&error).unwrap();
        while let Some(next) = cause.source() {
            cause = next;
        }
        let root_cause = cause.to_string();
        let message = transport_error(error);
        assert!(message.contains(&root_cause), "Missing cause: {message}");
        assert!(!message.contains("synthetic-query-secret"));
        assert!(!message.contains("synthetic-bearer-secret"));
        assert!(!message.contains("private-vault"));
        assert!(!message.contains(&address.to_string()));
        server.await.unwrap();
    }

    #[test]
    fn validates_origins_and_ids() {
        for url in [
            "https://sync-server.example.ts.net",
            "http://127.0.0.1:8788",
        ] {
            assert!(validate_server_url(url).is_ok());
        }
        for url in [
            "http://example.com",
            "https://user:secret@example.com",
            "https://example.com/path",
            "https://example.com?token=secret",
            "file:///etc/passwd",
        ] {
            assert!(validate_server_url(url).is_err());
        }
        assert!(valid_id(&"a".repeat(32)));
        assert!(!valid_id("../vault"));
    }
    #[test]
    fn bound_identity_must_match_after_decryption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.enc");
        let state = Binding {
            server_url: "https://example.com".into(),
            vault_id: hex::encode([1; 16]),
            version: None,
            digest: None,
            history: None,
            enabled: true,
        };
        save_binding(&path, &state).unwrap();
        assert!(verify_identity(&path, [1; 16]).is_ok());
        assert!(verify_identity(&path, [2; 16]).is_err());
        assert!(!path.exists());
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn response_client(
        method: &str,
        status: &str,
        headers: String,
    ) -> (CloudClient, tokio::task::JoinHandle<()>) {
        let status = status.to_owned();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected_path = format!("{method} /v1/vaults/{} HTTP/1.1", "a".repeat(32));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
                if bytes.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                String::from_utf8(bytes)
                    .unwrap()
                    .starts_with(&expected_path)
            );
            socket
                .write_all(
                    format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
        });
        let client =
            CloudClient::with_token(&format!("http://{address}"), Zeroizing::new("c".repeat(64)))
                .unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn single_vault_head_validates_metadata_and_handles_missing_vaults() {
        let id = "a".repeat(32);
        for (status, headers, expected) in [
            (
                "200 OK",
                format!("ETag: \"{}\"\r\nContent-Length: 42\r\n", "b".repeat(32)),
                1,
            ),
            ("404 Not Found", "Content-Length: 0\r\n".into(), 0),
            (
                "200 OK",
                "ETag: invalid\r\nContent-Length: 42\r\n".into(),
                -1,
            ),
            (
                "200 OK",
                format!("ETag: \"{}\"\r\nContent-Length: 0\r\n", "b".repeat(32)),
                -1,
            ),
        ] {
            let (client, server) = response_client("HEAD", status, headers).await;
            match (expected, client.head(&id).await) {
                (1, Ok(Some(value))) => {
                    assert_eq!(value.id, id);
                    assert_eq!(value.size, 42);
                }
                (0, Ok(None)) | (-1, Err(_)) => {}
                (_, result) => panic!("unexpected metadata result: {result:?}"),
            }
            server.await.unwrap();
        }
    }
    #[tokio::test]
    async fn downloads_reject_unquoted_weak_and_repeatedly_quoted_versions() {
        let hash = "b".repeat(32);
        for etag in [
            hash.clone(),
            format!("W/\"{hash}\""),
            format!("\"\"{hash}\"\""),
        ] {
            let (client, server) = response_client(
                "GET",
                "200 OK",
                format!("ETag: {etag}\r\nContent-Length: 0\r\n"),
            )
            .await;
            assert_eq!(
                client.download(&"a".repeat(32)).await.unwrap_err(),
                "Missing or invalid cloud version"
            );
            server.await.unwrap();
        }
    }
}
