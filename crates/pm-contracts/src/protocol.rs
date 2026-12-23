//! Local wire format (protocol 12). The service listens only on a private OS
//! endpoint that both ends verify belongs to the same user
//! (`pm_platform::endpoint`), so messages travel as plain frames: a 4-byte
//! big-endian length, then a MessagePack body. A connection starts with the
//! client sending [`PREFACE`] and the server answering [`hello`], which names
//! its protocol version before anything else is sent.
pub mod channel;
pub mod native_contract;
use zeroize::Zeroize;

/// The first bytes of every connection, in both directions.
pub const PREFACE: &[u8; 4] = b"PMS3";
/// The server's opening: [`PREFACE`] then its protocol version (big-endian).
pub const HELLO_LEN: usize = PREFACE.len() + 2;
pub const FRAME_HEADER_LEN: usize = 4;
/// Largest request body. Replies may be larger (a whole vault document).
pub const MAX_REQUEST_FRAME: usize = 16 * 1024 * 1024;

/// The server's opening bytes.
pub fn hello() -> [u8; HELLO_LEN] {
    let mut hello = [0; HELLO_LEN];
    hello[..4].copy_from_slice(PREFACE);
    hello[4..].copy_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    hello
}

/// The protocol version a server announced, or `None` when the bytes are
/// not a password manager service at all.
pub fn hello_version(hello: &[u8; HELLO_LEN]) -> Option<u16> {
    (&hello[..4] == PREFACE).then(|| u16::from_be_bytes([hello[4], hello[5]]))
}

/// The body length a frame header announces.
pub fn frame_length(header: [u8; FRAME_HEADER_LEN]) -> usize {
    u32::from_be_bytes(header) as usize
}

/// One frame (header and body) in a buffer that is wiped on growth and drop.
/// `write` appends the body.
pub fn framed(
    capacity: usize,
    write: impl FnOnce(&mut crate::secret::SecretBuffer) -> Result<(), String>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let mut bytes = crate::secret::SecretBuffer::with_capacity(capacity.max(FRAME_HEADER_LEN));
    bytes.extend_from_slice(&[0; FRAME_HEADER_LEN]);
    write(&mut bytes)?;
    let mut bytes = bytes.into_inner();
    let length = u32::try_from(bytes.len() - FRAME_HEADER_LEN)
        .map_err(|_| "message exceeds the frame size limit".to_string())?;
    bytes[..FRAME_HEADER_LEN].copy_from_slice(&length.to_be_bytes());
    Ok(bytes)
}

/// A request frame.
pub fn request_frame(envelope: &RequestEnvelope) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    framed(256, |bytes| {
        rmp_serde::encode::write_named(bytes, envelope)
            .map_err(|error| format!("could not encode command: {error}"))
    })
}

/// A response frame.
pub fn response_frame(response: &RpcResponse) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    framed(512, |bytes| write_rpc_response(bytes, response))
}

/// Decode exactly one request envelope. Errors never echo the body, which
/// may hold secrets.
pub fn decode_request(bytes: &[u8]) -> Result<RequestEnvelope, &'static str> {
    use serde::Deserialize;
    let mut cursor = std::io::Cursor::new(bytes);
    let mut deserializer = rmp_serde::Deserializer::new(&mut cursor);
    let request = RequestEnvelope::deserialize(&mut deserializer).map_err(|_| "invalid request")?;
    if cursor.position() != bytes.len() as u64 {
        return Err("invalid request");
    }
    Ok(request)
}

/// Largest status-stream record; status carries no item data.
pub const MAX_STATUS_EVENT_BYTES: usize = 64 * 1024;

pub const PROTOCOL_VERSION: u16 = 12;
/// Failure text for commands that need an unlocked vault. Clients may append
/// their own next step (the CLI names `pm unlock`).
pub const VAULT_LOCKED: &str = "The vault is locked. Unlock it, then try again.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum ResponseCode {
    Success = 0,
    Failure = 1,
    InvalidInput = 2,
    NotFound = 3,
    Conflict = 4,
    Durability = 5,
    /// A shared resource (the key-derivation budget) is saturated. Nothing
    /// was checked or changed and the session is unaffected: retry shortly.
    Busy = 6,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub protocol_version: u16,
    pub request_id: String,
    pub operation_id: Option<String>,
    pub expected_revision: Option<u64>,
    #[serde(default)]
    pub expected_session: Option<String>,
    pub command: crate::types::ServerCommand,
}
impl RequestEnvelope {
    pub fn new(command: crate::types::ServerCommand) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id: hex::encode(rand::random::<[u8; 16]>()),
            operation_id: command
                .is_mutation()
                .then(|| hex::encode(rand::random::<[u8; 16]>())),
            expected_revision: None,
            expected_session: None,
            command,
        }
    }
    pub fn with_operation(
        mut self,
        operation_id: Option<String>,
        expected_revision: Option<u64>,
    ) -> Self {
        self.operation_id = operation_id;
        self.expected_revision = expected_revision;
        self
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported protocol version {}; expected {}",
                self.protocol_version, PROTOCOL_VERSION
            ));
        }
        if matches!(
            self.command,
            crate::types::ServerCommand::BrowserLogin { .. }
                | crate::types::ServerCommand::BrowserAutofillItem(_)
                | crate::types::ServerCommand::BrowserAuthenticatorData { .. }
                | crate::types::ServerCommand::BrowserCopy { .. }
                | crate::types::ServerCommand::BrowserCopyItem { .. }
        ) && (self.expected_session.is_none() || self.expected_revision.is_none())
        {
            return Err(
                "browser selections require the reviewed unlock session and item revision".into(),
            );
        }
        if self
            .expected_session
            .as_ref()
            .is_some_and(|id| id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err("invalid unlock session identifier".into());
        }
        for id in std::iter::once(&self.request_id).chain(self.operation_id.iter()) {
            if id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err("invalid request or operation identifier".into());
            }
        }
        if self.command.is_mutation() && self.operation_id.is_none() {
            return Err("mutations require an operation identifier".into());
        }
        Ok(())
    }
}
impl Zeroize for RequestEnvelope {
    fn zeroize(&mut self) {
        self.command.zeroize();
    }
}

/// The recorded outcome of a mutation, as the daemon retains it by operation ID.
///
/// Every frontend classifies a state only through [`Self::is_settled`],
/// [`Self::needs_review`] and [`Self::committed`] (mirrored for the browser
/// extension in `extension/operation_outcome.js`, checked against the
/// generated `operationStates` table in `command_contract.js`), and words it
/// through [`Self::description`].
///
/// What a frontend does with a state that needs review is its own policy, and
/// the frontends deliberately differ on `CommittedDurabilityUnknown`
/// (settled, committed, needs review):
/// - the desktop app keeps it in its operation journal and blocks until the
///   user acknowledges it, exactly like `Unknown` (crates/pm-desktop/src/gui/backend.rs,
///   crates/pm-desktop/src/gui/mod.rs);
/// - the native host returns it as a success and the extension forgets it
///   after showing the durability warning; only an unsettled `Unknown` waits
///   for acknowledgement (crates/pm-service/src/native_messaging.rs,
///   extension/operation_outcome.js `awaitsAcknowledgement`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Pending,
    Committed,
    CommittedDurabilityUnknown,
    Failed,
    Unknown,
}
impl OperationState {
    pub const ALL: [Self; 5] = [
        Self::Pending,
        Self::Committed,
        Self::CommittedDurabilityUnknown,
        Self::Failed,
        Self::Unknown,
    ];
    /// The outcome is known and final: asking again will not change it.
    /// `Pending` may still change, and `Unknown` has no retained outcome.
    pub fn is_settled(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::CommittedDurabilityUnknown | Self::Failed
        )
    }
    /// The user should inspect the vault before deciding on another change,
    /// because the change may or may not be (durably) stored.
    pub fn needs_review(self) -> bool {
        matches!(self, Self::CommittedDurabilityUnknown | Self::Unknown)
    }
    /// The change is in the vault, perhaps not yet durably stored.
    pub fn committed(self) -> bool {
        matches!(self, Self::Committed | Self::CommittedDurabilityUnknown)
    }
    /// The one plain-language sentence for this state, shared by the CLI and
    /// the desktop app.
    pub fn description(self) -> &'static str {
        match self {
            Self::Committed => "The change completed; do not repeat it.",
            Self::CommittedDurabilityUnknown => {
                "The change committed, but storage durability is uncertain. Inspect the vault \
                 and storage before continuing."
            }
            Self::Pending => {
                "The change is still running. Check again before making another change."
            }
            Self::Failed => "The change failed. Inspect the vault before trying again.",
            Self::Unknown => {
                "The server has no retained outcome. Inspect the vault; do not assume the \
                 change failed."
            }
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationReceipt {
    pub operation_id: String,
    pub state: OperationState,
    pub revision: Option<u64>,
}

/// Dynamically structured reports still own the cleanup of every string.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct SecretJson(serde_json::Value);
impl SecretJson {
    pub fn expose_owned(mut self) -> serde_json::Value {
        std::mem::take(&mut self.0)
    }
}
impl From<serde_json::Value> for SecretJson {
    fn from(value: serde_json::Value) -> Self {
        Self(value)
    }
}
impl std::ops::Deref for SecretJson {
    type Target = serde_json::Value;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::fmt::Debug for SecretJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}
impl Zeroize for SecretJson {
    fn zeroize(&mut self) {
        crate::secret::wipe_json(&mut self.0);
    }
}
impl Drop for SecretJson {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultReference {
    pub vault_file: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatedVault {
    pub vault_file: String,
    pub session_id: Option<String>,
    /// Creation succeeded durably, but installing the session failed. The
    /// caller must preserve the file and report this rather than create again.
    pub open_error: Option<String>,
}

/// Responses carry records; terminal and browser formatting live in adapters.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ResponsePayload {
    Message(String),
    Secret(crate::secret::SecretString),
    Status(ServerStatus),
    Authenticator(AuthenticatorResponse),
    Vault(VaultReference),
    CreatedVault(CreatedVault),
    ItemPage(crate::vault::ItemPage),
    ListRefresh(Option<crate::vault::ListRefresh>),
    Selection(crate::vault::ItemSelection),
    Item(crate::vault::ItemDetail),
    Summaries(Vec<crate::vault::ItemSummary>),
    LoginSaveReview(crate::vault::LoginSaveReview),
    Login(crate::vault::BrowserLogin),
    Autofill(crate::vault::AutofillItem),
    Operation(OperationReceipt),
    Audit(crate::vault::AuditReport),
    ImportReport(crate::vault::ImportReport),
    DuoRequests(Vec<crate::types::DuoPushRequest>),
    History(crate::vault::HistoryPage),
    Trash(crate::vault::TrashPage),
    CloudVaults(Vec<crate::cloud::RemoteVault>),
    CloudConflicts(crate::cloud::ConflictReview),
    Passkeys(Vec<crate::vault::PasskeyChoice>),
    /// A WebAuthn `PublicKeyCredential` in its `toJSON()` form, as JSON text.
    PasskeyCredential(String),
    Storage(crate::vault::StorageStatus),
}
impl ResponsePayload {
    pub fn into_json(self) -> serde_json::Value {
        match self {
            Self::Message(value) => serde_json::Value::String(value),
            Self::Secret(value) => serde_json::to_value(value).expect("secret is serializable"),
            Self::Status(value) => serde_json::to_value(value).expect("status is serializable"),
            Self::Authenticator(value) => {
                serde_json::to_value(value).expect("code is serializable")
            }
            Self::Vault(value) => serde_json::to_value(value).expect("vault reference serializes"),
            Self::CreatedVault(value) => {
                serde_json::to_value(value).expect("created vault serializes")
            }
            Self::Selection(value) => {
                serde_json::to_value(value).expect("selection is serializable")
            }
            Self::ItemPage(value) => serde_json::to_value(value).expect("page is serializable"),
            Self::ListRefresh(value) => {
                serde_json::to_value(value).expect("list refresh serializes")
            }
            Self::Item(value) => serde_json::to_value(value).expect("item is serializable"),
            Self::Summaries(value) => {
                serde_json::to_value(value).expect("summaries are serializable")
            }
            Self::LoginSaveReview(value) => {
                serde_json::to_value(value).expect("login save review serializes")
            }
            Self::Login(value) => serde_json::to_value(value).expect("login is serializable"),
            Self::Autofill(value) => serde_json::to_value(value).expect("autofill is serializable"),
            Self::Operation(value) => serde_json::to_value(value).expect("receipt is serializable"),
            Self::DuoRequests(value) => serde_json::to_value(value).expect("requests serialize"),
            Self::ImportReport(value) => {
                serde_json::to_value(value).expect("import report serializes")
            }
            Self::Audit(value) => serde_json::to_value(value).expect("audit is serializable"),
            Self::History(value) => serde_json::to_value(value).expect("history serializes"),
            Self::Trash(value) => serde_json::to_value(value).expect("trash serializes"),
            Self::CloudVaults(value) => {
                serde_json::to_value(value).expect("cloud vaults serialize")
            }
            Self::CloudConflicts(value) => {
                serde_json::to_value(value).expect("cloud conflicts serialize")
            }
            Self::Passkeys(value) => serde_json::to_value(value).expect("passkeys serialize"),
            Self::PasskeyCredential(value) => {
                serde_json::from_str(&value).unwrap_or(serde_json::Value::Null)
            }
            Self::Storage(value) => serde_json::to_value(value).expect("storage status serializes"),
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcResponse {
    pub protocol_version: u16,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    pub code: i32,
    pub payload: ResponsePayload,
    pub operation: Option<OperationReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<crate::vault::ItemChanges>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_revision: Option<u64>,
    /// Something the person should know about a successful change, shown in
    /// addition to its result (for example, a vault format upgrade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// The zxcvbn score (0–4) of a login password just added, only when the
    /// `add` asked for it (`check_strength`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_score: Option<u8>,
}
impl RpcResponse {
    pub fn new(code: ResponseCode, payload: ResponsePayload) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id: None,
            session_id: None,
            code: code as i32,
            payload,
            operation: None,
            changes: None,
            vault_revision: None,
            notice: None,
            password_score: None,
        }
    }
    pub fn success(payload: ResponsePayload) -> Self {
        Self::new(ResponseCode::Success, payload)
    }
    pub fn message(code: ResponseCode, message: impl Into<String>) -> Self {
        Self::new(code, ResponsePayload::Message(message.into()))
    }
    pub fn error_message(&self) -> String {
        match &self.payload {
            ResponsePayload::Message(s) => s.clone(),
            ResponsePayload::Audit(report) => report
                .breach_error
                .clone()
                .unwrap_or_else(|| "Audit checks are incomplete".into()),
            _ => "operation failed".into(),
        }
    }
}
impl Zeroize for RpcResponse {
    fn zeroize(&mut self) {
        match &mut self.payload {
            ResponsePayload::Message(s) => s.zeroize(),
            ResponsePayload::Secret(s) => s.zeroize(),
            ResponsePayload::Authenticator(a) => a.zeroize(),
            // Typed DTO secret fields own their cleanup. Replacing drops them.
            _ => {}
        }
        self.payload = ResponsePayload::Message(String::new());
        self.changes = None;
    }
}
// Responses are often moved into adapters; secret fields have their own Drop.
pub type ProtocolResponse = RpcResponse;

/// Encode a response that may carry secrets into a buffer wiped on growth and drop.
pub fn encode_rpc_response(response: &RpcResponse) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let mut bytes = crate::secret::SecretBuffer::with_capacity(512);
    write_rpc_response(&mut bytes, response)?;
    Ok(bytes.into_inner())
}

pub(crate) fn write_rpc_response(
    bytes: &mut crate::secret::SecretBuffer,
    response: &RpcResponse,
) -> Result<(), String> {
    rmp_serde::encode::write_named(bytes, response)
        .map_err(|_| "could not encode server response".to_string())
}
pub fn decode_responses(bytes: &[u8]) -> Result<RpcResponse, String> {
    use serde::Deserialize;
    let mut cursor = std::io::Cursor::new(bytes);
    let mut deserializer = rmp_serde::Deserializer::new(&mut cursor);
    let response = RpcResponse::deserialize(&mut deserializer)
        .map_err(|_| "server returned an invalid response".to_string())?;
    if cursor.position() != bytes.len() as u64 {
        return Err("server returned trailing response data".into());
    }
    if response.protocol_version != PROTOCOL_VERSION {
        return Err("server uses an incompatible protocol version".into());
    }
    if let ResponsePayload::Authenticator(code) = &response.payload
        && !code.valid()
    {
        return Err("server returned invalid authenticator data".into());
    }
    if !(0..=ResponseCode::Busy as i32).contains(&response.code) {
        return Err("server returned an unknown response code".into());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn frames_carry_their_length_and_one_exact_body() {
        let envelope = RequestEnvelope::new(crate::types::ServerCommand::Status);
        let frame = request_frame(&envelope).unwrap();
        let body = &frame[FRAME_HEADER_LEN..];
        assert_eq!(frame_length(frame[..4].try_into().unwrap()), body.len());
        let decoded = decode_request(body).unwrap();
        assert_eq!(decoded.request_id, envelope.request_id);
        let mut trailing = body.to_vec();
        trailing.push(0);
        assert!(decode_request(&trailing).is_err());
        assert!(decode_request(&body[..body.len() - 1]).is_err());
    }

    #[test]
    fn hello_names_the_protocol_and_rejects_other_services() {
        let opening = hello();
        assert_eq!(hello_version(&opening), Some(PROTOCOL_VERSION));
        let mut other = opening;
        other[0] = b'X';
        assert_eq!(hello_version(&other), None);
        // Protocol 11 servers spoke "PMS2" over TCP with a token handshake.
        let mut legacy = opening;
        legacy[..4].copy_from_slice(b"PMS2");
        assert_eq!(hello_version(&legacy), None);
    }

    #[test]
    fn operation_states_have_one_classification_and_description() {
        use OperationState::*;
        let pick = |predicate: fn(OperationState) -> bool| {
            OperationState::ALL
                .into_iter()
                .filter(|state| predicate(*state))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            pick(OperationState::is_settled),
            [Committed, CommittedDurabilityUnknown, Failed]
        );
        assert_eq!(
            pick(OperationState::needs_review),
            [CommittedDurabilityUnknown, Unknown]
        );
        assert_eq!(
            pick(OperationState::committed),
            [Committed, CommittedDurabilityUnknown]
        );
        // Every state is told apart by the three predicates alone.
        let signatures: std::collections::BTreeSet<_> = OperationState::ALL
            .into_iter()
            .map(|s| (s.is_settled(), s.needs_review(), s.committed()))
            .collect();
        assert_eq!(signatures.len(), OperationState::ALL.len());
        let descriptions: std::collections::BTreeSet<_> = OperationState::ALL
            .into_iter()
            .map(OperationState::description)
            .collect();
        assert_eq!(descriptions.len(), OperationState::ALL.len());
        assert!(
            CommittedDurabilityUnknown
                .description()
                .contains("durability is uncertain")
        );
        assert!(
            Unknown
                .description()
                .contains("do not assume the change failed")
        );
    }

    #[test]
    fn cloud_records_roundtrip_without_embedded_json_strings() {
        let cases = [
            (
                ResponsePayload::CloudVaults(vec![crate::cloud::RemoteVault {
                    id: "a".repeat(32),
                    version: "b".repeat(32),
                    size: 123,
                }]),
                serde_json::json!([{ "id": "a".repeat(32), "version": "b".repeat(32), "size": 123 }]),
            ),
            (
                ResponsePayload::CloudConflicts(crate::cloud::ConflictReview {
                    token: "review".into(),
                    items: vec![],
                }),
                serde_json::json!({ "token": "review", "items": [] }),
            ),
        ];
        for (payload, expected) in cases {
            let response = RpcResponse::success(payload);
            let decoded = decode_responses(&encode_rpc_response(&response).unwrap()).unwrap();
            assert_eq!(decoded.payload.into_json(), expected);
        }
    }

    #[test]
    fn authenticator_responses_preserve_codes_lifetimes_and_full_u64_counters() {
        for counter in [0, (1 << 53) - 1, 1 << 53, u64::MAX] {
            let authenticator = AuthenticatorResponse {
                code: "123456".into(),
                expires_in: None,
                counter: Some(counter),
                mode: "hotp".into(),
            };
            assert!(authenticator.valid());
            let json = serde_json::to_value(&authenticator).unwrap();
            assert_eq!(json["counter"], counter.to_string());
            assert_eq!(json["code"], "123456");
            assert_eq!(json["mode"], "hotp");
            assert!(json["expires_in"].is_null());
            assert_eq!(
                serde_json::from_value::<AuthenticatorResponse>(json.clone())
                    .unwrap()
                    .counter,
                Some(counter)
            );
            let encoded = rmp_serde::to_vec_named(&authenticator).unwrap();
            let wire: serde_json::Value = rmp_serde::from_slice(&encoded).unwrap();
            assert_eq!(wire["counter"].as_u64(), Some(counter));
            let response = RpcResponse::success(ResponsePayload::Authenticator(authenticator));
            let decoded = decode_responses(&encode_rpc_response(&response).unwrap()).unwrap();
            assert_eq!(decoded.payload.into_json(), json);
        }
        let totp = AuthenticatorResponse {
            code: "123456".into(),
            expires_in: Some(30),
            counter: None,
            mode: "totp".into(),
        };
        assert!(totp.valid());
        let json = serde_json::json!({
            "code": "123456", "expires_in": 30, "counter": null, "mode": "totp"
        });
        let response = RpcResponse::success(ResponsePayload::Authenticator(totp));
        let decoded = decode_responses(&encode_rpc_response(&response).unwrap()).unwrap();
        assert_eq!(decoded.payload.into_json(), json);
        assert!(
            serde_json::from_value::<AuthenticatorResponse>(json)
                .unwrap()
                .valid()
        );
    }

    #[test]
    fn json_hotp_counters_reject_lossy_or_noncanonical_values() {
        for counter in [
            serde_json::json!(0),
            serde_json::json!(9007199254740992u64),
            serde_json::json!(""),
            serde_json::json!("00"),
            serde_json::json!("+1"),
            serde_json::json!("-1"),
            serde_json::json!(" 1"),
            serde_json::json!("1.0"),
            serde_json::json!("1e3"),
            serde_json::json!("18446744073709551616"),
        ] {
            assert!(
                serde_json::from_value::<AuthenticatorResponse>(serde_json::json!({
                    "code": "123456", "mode": "hotp", "expires_in": null, "counter": counter
                }))
                .is_err()
            );
        }
    }
    proptest! {
        #[test]
        fn secret_payloads_preserve_every_byte(secret in ".{0,2048}") {
            let original = RpcResponse::success(ResponsePayload::Secret(secret.as_str().into()));
            let encoded = encode_rpc_response(&original).unwrap();
            let response = decode_responses(&encoded).unwrap();
            match response.payload {
                ResponsePayload::Secret(value) => prop_assert_eq!(value.expose(), secret),
                _ => prop_assert!(false, "expected a typed secret payload"),
            }
        }
        #[test]
        fn arbitrary_responses_never_panic(bytes in proptest::collection::vec(any::<u8>(),0..4096)) {
            let _=decode_responses(&bytes);
        }
    }
    #[test]
    fn explicit_versions_and_single_response_reject_ambiguity() {
        let mut response = RpcResponse::message(ResponseCode::Success, "one");
        response.protocol_version += 1;
        assert!(decode_responses(&encode_rpc_response(&response).unwrap()).is_err());
        let mut encoded =
            encode_rpc_response(&RpcResponse::message(ResponseCode::Success, "one")).unwrap();
        encoded.extend_from_slice(
            &encode_rpc_response(&RpcResponse::message(ResponseCode::Success, "two")).unwrap(),
        );
        assert!(decode_responses(&encoded).is_err());
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerStatus {
    pub locked: bool,
    #[serde(default)]
    pub vault_revision: Option<u64>,
    #[serde(default)]
    pub cloud_warning: Option<String>,
    pub version: String,
    pub warning: Option<String>,
    /// SSH signatures waiting for the person's decision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_requests: Vec<SshRequest>,
    /// The unlocked vault can confirm a passkey request: it uses a master
    /// password or has a passkey PIN on this device. False while locked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passkey_verification: bool,
    /// A passkey PIN is set for the unlocked vault on this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passkey_pin: bool,
    /// Browser passkey requests waiting for confirmation in the desktop app.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkey_requests: Vec<PasskeyRequest>,
}
/// A browser passkey request waiting for the person to confirm it is them.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PasskeyRequest {
    pub id: String,
    /// The browser-reported site, such as `https://login.example.com`.
    pub site: String,
}
/// An SSH agent signature that needs confirmation. No key material.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct SshRequest {
    pub id: String,
    /// The vault item's name.
    pub key: String,
    /// The destination host as the SSH client reported it, or its key fingerprint.
    pub host: String,
}
impl ServerStatus {
    pub fn new(locked: bool, warning: Option<String>) -> Self {
        Self {
            locked,
            version: env!("CARGO_PKG_VERSION").into(),
            vault_revision: None,
            cloud_warning: None,
            warning,
            ssh_requests: Vec::new(),
            passkey_verification: false,
            passkey_pin: false,
            passkey_requests: Vec::new(),
        }
    }
}
#[derive(
    Clone, Debug, serde::Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatorResponse {
    pub code: crate::secret::SecretString,
    pub expires_in: Option<u64>,
    #[serde(with = "optional_json_u64")]
    pub counter: Option<u64>,
    pub mode: String,
}
impl AuthenticatorResponse {
    pub fn valid(&self) -> bool {
        (6..=8).contains(&self.code.len())
            && self.code.bytes().all(|b| b.is_ascii_digit())
            && match self.mode.as_str() {
                "hotp" => self.counter.is_some() && self.expires_in.is_none(),
                "totp" => self.counter.is_none() && self.expires_in.is_some(),
                _ => false,
            }
    }
}

// JSON numbers cannot preserve every HOTP counter in JavaScript. Keep the full
// domain range as decimal text there, while MessagePack retains its typed u64.
mod optional_json_u64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            value
                .map(|counter| counter.to_string())
                .serialize(serializer)
        } else {
            value.serialize(serializer)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        if !deserializer.is_human_readable() {
            return Option::<u64>::deserialize(deserializer);
        }
        Option::<String>::deserialize(deserializer)?
            .map(|counter| {
                if counter.is_empty()
                    || counter.len() > 20
                    || !counter.bytes().all(|byte| byte.is_ascii_digit())
                    || counter.len() > 1 && counter.starts_with('0')
                {
                    return Err(serde::de::Error::custom("invalid decimal u64 counter"));
                }
                counter.parse().map_err(serde::de::Error::custom)
            })
            .transpose()
    }
}
