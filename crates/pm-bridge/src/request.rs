//! Browser requests: validation against the generated operation policy, and
//! translation into service commands. The browser is untrusted input: every
//! field is checked here before anything reaches the service, and nothing a
//! request supplied is echoed back in an error.
use pm_client::AuthenticatedClient;
use pm_contracts::{
    protocol::{
        OperationReceipt, OperationState, RequestEnvelope, ResponsePayload,
        native_contract::NativeAction,
    },
    secret::SecretString,
    types::{DuoCommand, EntryChanges, EntryUpdate, PasswordEntry, ServerCommand, Target},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

/// Search results returned to the extension popup, which renders no more.
const SEARCH_RESULT_LIMIT: usize = 50;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeRequest {
    pub(crate) id: u64,
    pub(crate) action: NativeAction,
    #[serde(default, rename = "operationId")]
    pub(crate) operation_id: Option<String>,
    #[serde(default, rename = "expectedRevision")]
    expected_revision: Option<u64>,
    #[serde(default, rename = "expectedSession")]
    expected_session: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "entryId")]
    entry_id: Option<usize>,
    #[serde(default, rename = "requestId")]
    request_id: Option<String>,
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    approve: Option<bool>,
    #[serde(default, rename = "verificationCode")]
    verification_code: Option<SecretString>,
    #[serde(default, rename = "passkeyRequest")]
    passkey_request: Option<String>,
    #[serde(default, rename = "verificationToken")]
    verification_token: Option<String>,
    #[serde(default)]
    field: Option<pm_contracts::types::BrowserCopyField>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default, rename = "addDomain")]
    add_domain: Option<bool>,
    #[serde(default)]
    logins: Option<bool>,
    /// The request a `cancel` is about.
    #[serde(default)]
    pub(crate) target: Option<u64>,
    #[serde(default)]
    kind: Option<pm_contracts::types::ItemKind>,
    #[serde(default)]
    fields: Option<Vec<pm_contracts::types::SummaryField>>,
    /// Continues a listing from the page that returned it.
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    authenticator: Option<bool>,
}

impl NativeRequest {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let policy = self.action.policy();
        let supplied = [
            ("operationId", self.operation_id.is_some()),
            ("expectedRevision", self.expected_revision.is_some()),
            ("expectedSession", self.expected_session.is_some()),
            ("domain", self.domain.is_some()),
            ("username", self.username.is_some()),
            ("password", self.password.is_some()),
            ("name", self.name.is_some()),
            ("entryId", self.entry_id.is_some()),
            ("requestId", self.request_id.is_some()),
            ("fingerprint", self.fingerprint.is_some()),
            ("approve", self.approve.is_some()),
            ("verificationCode", self.verification_code.is_some()),
            ("passkeyRequest", self.passkey_request.is_some()),
            ("verificationToken", self.verification_token.is_some()),
            ("field", self.field.is_some()),
            ("query", self.query.is_some()),
            ("addDomain", self.add_domain.is_some()),
            ("logins", self.logins.is_some()),
            ("target", self.target.is_some()),
            ("kind", self.kind.is_some()),
            ("fields", self.fields.is_some()),
            ("cursor", self.cursor.is_some()),
            ("authenticator", self.authenticator.is_some()),
        ];
        if self
            .expected_session
            .as_ref()
            .is_some_and(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("invalid unlock session identifier".into());
        }
        if self.id == 0 || self.id > 9_007_199_254_740_991 {
            return Err("invalid native request identifier".into());
        }
        for (field, present) in supplied {
            if present
                && !(policy.required_fields.contains(&field)
                    || policy.optional_fields.contains(&field)
                    || policy.mutates && field == "operationId")
            {
                return Err("unexpected field for native operation".into());
            }
        }
        for required in policy.required_fields {
            if !supplied
                .iter()
                .any(|(field, present)| field == required && *present)
            {
                return Err("missing field for native operation".into());
            }
        }
        if policy.mutates && self.operation_id.is_none() {
            return Err("mutations require an operation identifier".into());
        }
        if self
            .entry_id
            .is_some_and(|id| id == 0 || id as u64 > 9_007_199_254_740_991)
        {
            return Err("invalid item identifier".into());
        }
        if self
            .passkey_request
            .as_ref()
            .is_some_and(|r| r.len() > 64 * 1024)
        {
            return Err("WebAuthn request exceeds limit".into());
        }
        if self
            .target
            .is_some_and(|id| id == 0 || id > 9_007_199_254_740_991)
        {
            return Err("invalid native request identifier".into());
        }
        if self.cursor.as_ref().is_some_and(|cursor| {
            cursor.len() > 41
                || !cursor
                    .bytes()
                    .all(|b| b == b'.' || b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }) {
            return Err("invalid listing cursor".into());
        }
        if self.fields.as_ref().is_some_and(|fields| fields.len() > 3) {
            return Err("invalid listing fields".into());
        }
        if self.verification_token.as_ref().is_some_and(|token| {
            token.len() != 64
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }) {
            return Err("invalid passkey verification token".into());
        }
        Ok(())
    }
}

impl Zeroize for NativeRequest {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.action.zeroize();
        self.domain.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.name.zeroize();
        self.entry_id.zeroize();
        self.request_id.zeroize();
        self.fingerprint.zeroize();
        self.verification_code.zeroize();
        self.approve.zeroize();
        self.passkey_request.zeroize();
        self.verification_token.zeroize();
        self.query.zeroize();
        self.add_domain.zeroize();
        self.target.zeroize();
        self.cursor.zeroize();
        *self = Self::default();
    }
}

#[derive(Serialize)]
pub(crate) struct NativeResponse {
    pub(crate) id: u64,
    pub(crate) success: bool,
    #[serde(rename = "nativeVersion")]
    pub(crate) native_version: String,
    #[serde(rename = "sessionId", skip_serializing_if = "Option::is_none")]
    pub(crate) session_id: Option<String>,
    #[serde(rename = "protocolVersion")]
    pub(crate) protocol_version: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) uncertain: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) operation: Option<OperationReceipt>,
    #[serde(rename = "operationId", skip_serializing_if = "Option::is_none")]
    pub(crate) operation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) code: Option<i32>,
}

impl Zeroize for NativeResponse {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.native_version.zeroize();
        if let Some(data) = self.data.as_mut() {
            pm_contracts::secret::wipe_json(data);
        }
        self.data = None;
        self.error.zeroize();
        self.success.zeroize();
        self.uncertain.zeroize();
    }
}

impl NativeResponse {
    pub(crate) fn success(id: u64, data: Value) -> Self {
        Self {
            id,
            success: true,
            native_version: env!("CARGO_PKG_VERSION").to_string(),
            session_id: None,
            protocol_version: pm_contracts::protocol::PROTOCOL_VERSION,
            data: Some(data),
            error: None,
            uncertain: false,
            operation: None,
            operation_id: None,
            code: None,
        }
    }

    pub(crate) fn error(id: u64, error: impl Into<String>) -> Self {
        Self {
            id,
            success: false,
            native_version: env!("CARGO_PKG_VERSION").to_string(),
            session_id: None,
            protocol_version: pm_contracts::protocol::PROTOCOL_VERSION,
            data: None,
            error: Some(error.into()),
            uncertain: false,
            operation: None,
            operation_id: None,
            code: None,
        }
    }
}

fn required(value: Option<String>, field: &str, max_length: usize) -> Result<String, String> {
    let value = value.ok_or_else(|| format!("missing {field}"))?;
    if value.is_empty() || value.len() > max_length || value.contains(['\0', '\r', '\n']) {
        return Err(format!("invalid {field}"));
    }
    Ok(value)
}

fn optional_text(value: Option<String>, field: &str, max_length: usize) -> Result<String, String> {
    let value = value.unwrap_or_default();
    if value.len() > max_length || value.contains(['\0', '\r', '\n']) {
        return Err(format!("invalid {field}"));
    }
    Ok(value)
}

/// Run one validated request against the service; `launch` opens the
/// desktop app for `openDesktop`.
pub(crate) fn handle_request(
    client: &AuthenticatedClient,
    mut request: NativeRequest,
    launch: impl FnOnce(Option<usize>) -> Result<(), String>,
) -> NativeResponse {
    let id = request.id;
    let operation_id = request.operation_id.clone();
    let mut uncertain = false;
    let mut receipt = None;
    let mut error_code = None;
    let mut session_id = None;
    let result = (|| {
        request.validate()?;
        if request.action == NativeAction::OpenDesktop {
            launch(request.entry_id)?;
            return Ok(json!(if request.entry_id.is_some() {
                "Opening the item in the desktop app."
            } else {
                "Desktop app launch requested."
            }));
        }
        command_for_request(&mut request).and_then(|command| {
            let mut envelope = RequestEnvelope::new(command)
                .with_operation(operation_id.clone(), request.expected_revision);
            envelope.expected_session = request.expected_session.clone();
            envelope.validate()?;
            if matches!(request.action, NativeAction::UpdateCredentials)
                && request.expected_revision.is_none()
            {
                return Err("item edits require the revision that was reviewed".into());
            }
            client
                .request_envelope_tracked(envelope)
                .map_err(|e| {
                    uncertain = e.sent && request.action.policy().mutates;
                    e.message
                })
                .and_then(|response| {
                    session_id = response.session_id.clone();
                    receipt = response.operation.clone();
                    if let ResponsePayload::Operation(operation) = &response.payload
                        && request.action.policy().mutates
                    {
                        receipt = Some(operation.clone());
                        replayed_outcome(operation.state).map_err(|(error, unresolved)| {
                            uncertain = unresolved;
                            error.to_owned()
                        })?;
                    }
                    if response.code != 0 {
                        error_code = Some(response.code);
                        uncertain = response.code
                            == pm_contracts::protocol::ResponseCode::Durability as i32
                            && request.action.policy().mutates;
                        return Err(
                            if response.code
                                == pm_contracts::protocol::ResponseCode::Durability as i32
                            {
                                format!(
                                    "{} The operation committed; durability could not be \
                                     confirmed.",
                                    response.error_message()
                                )
                            } else {
                                response.error_message()
                            },
                        );
                    }
                    Ok(response.payload.into_json())
                })
        })
    })();
    request.zeroize();
    let mut response = match result {
        Ok(data) => NativeResponse::success(id, data),
        Err(error) => {
            let mut response = NativeResponse::error(
                id,
                if uncertain {
                    format!("{error}. Review the operation outcome before retrying.")
                } else {
                    error
                },
            );
            response.uncertain = uncertain;
            response
        }
    };
    response.session_id = session_id;
    response.code = error_code;
    response.operation = receipt;
    response.operation_id = operation_id;
    response
}

/// A mutation replayed under an operation ID the daemon already knows answers
/// with that operation's receipt. Extension policy: only an unsettled outcome
/// is uncertain; a settled `CommittedDurabilityUnknown` passes as success and
/// the extension shows its durability warning instead of blocking (the desktop
/// app blocks on it; see [`OperationState`]). `Err((message, uncertain))`.
fn replayed_outcome(state: OperationState) -> Result<(), (&'static str, bool)> {
    if !state.is_settled() {
        Err((
            "Operation outcome is unresolved. Review before another change.",
            true,
        ))
    } else if !state.committed() {
        Err((
            "The previous operation failed. Refresh before retrying.",
            false,
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn command_for_request(request: &mut NativeRequest) -> Result<ServerCommand, String> {
    match request.action {
        NativeAction::Status => Ok(ServerCommand::Status),
        NativeAction::OperationStatus => Ok(ServerCommand::OperationStatus(
            request.operation_id.clone().ok_or("missing operation ID")?,
        )),
        NativeAction::DuoRequests => Ok(ServerCommand::Duo(DuoCommand::Requests {
            target: Target::Id(item_id(request)?),
        })),
        NativeAction::DuoRespond => {
            let target = Target::Id(item_id(request)?);
            let id = request
                .request_id
                .take()
                .ok_or("missing Duo request identifier")?;
            let fingerprint = request
                .fingerprint
                .take()
                .ok_or("missing Duo review fingerprint")?;
            let approve = request.approve.ok_or("missing Duo decision")?;
            let code = Zeroizing::new(request.verification_code.take().unwrap_or_default());
            if id.is_empty()
                || id.len() > 256
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                || fingerprint.len() != 128
                || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
                || code.len() > 6
                || !code.bytes().all(|b| b.is_ascii_digit())
                || (!approve && !code.is_empty())
            {
                return Err("invalid Duo decision fields".into());
            }
            Ok(ServerCommand::Duo(DuoCommand::Respond {
                target,
                request_id: id,
                fingerprint,
                approve,
                code: code.expose().to_owned().into(),
            }))
        }
        NativeAction::GetAutofillItems => {
            let kind = request.kind.ok_or("missing item kind")?;
            if !matches!(
                kind,
                pm_contracts::types::ItemKind::PaymentCard
                    | pm_contracts::types::ItemKind::Identity
            ) {
                return Err("the browser lists only payment cards and identities".into());
            }
            Ok(ServerCommand::BrowserItems(listing(
                request,
                None,
                Some(kind),
            )?))
        }
        NativeAction::GetLoginItems => {
            let origin = required(request.domain.take(), "domain", 2048)?;
            // Whatever is saved for the site, as the vault matches it.
            Ok(ServerCommand::BrowserItems(listing(
                request,
                Some(origin),
                None,
            )?))
        }
        NativeAction::GetDuoItems => Ok(ServerCommand::BrowserDuoItems(required(
            request.domain.take(),
            "domain",
            2048,
        )?)),
        NativeAction::ReviewLoginSave => Ok(ServerCommand::BrowserLoginSaveReview {
            domain: domain(request)?,
            username: optional_text(request.username.take(), "username", 4096)?,
            password: required(
                request.password.take().map(SecretString::expose_owned),
                "password",
                64 * 1024,
            )?
            .into(),
        }),
        NativeAction::GetLoginItem => Ok(ServerCommand::BrowserLogin {
            domain: domain(request)?,
            id: request
                .entry_id
                .filter(|id| *id > 0)
                .ok_or_else(|| "invalid entry ID".to_string())?,
        }),
        NativeAction::GetAutofillItem => Ok(ServerCommand::BrowserAutofillItem(
            request
                .entry_id
                .ok_or_else(|| "missing entry ID".to_string())?,
        )),
        NativeAction::GetTotp => Ok(ServerCommand::BrowserAuthenticatorData {
            domain: domain(request)?,
            id: request
                .entry_id
                .ok_or_else(|| "missing entry ID".to_string())?,
        }),
        NativeAction::SaveCredentials => Ok(ServerCommand::Add {
            entry: pm_contracts::types::TypedEntry {
                entry: PasswordEntry {
                    name: required(request.name.take(), "name", 4096)?,
                    username: Some(optional_text(request.username.take(), "username", 4096)?),
                    password: required(
                        request.password.take().map(SecretString::expose_owned),
                        "password",
                        64 * 1024,
                    )?
                    .into(),
                    url: Some(domain(request)?),
                    notes: None,
                    copy: false,
                },
                kind: pm_contracts::types::ItemKind::Login,
                additional_urls: vec![],
                custom_fields: vec![],
                tags: vec![],
                favorite: false,
            },
            copy_timeout: 0,
            check_strength: false,
        }),
        NativeAction::UpdateCredentials => {
            // The page origin authorizes the browser selection; updating a
            // password must not replace the item's saved primary URL. A login
            // chosen for another site gains this site as an additional address.
            let domain = domain(request)?;
            let entry_id = request
                .entry_id
                .ok_or_else(|| "missing entry ID".to_string())?;
            let mut update = pm_contracts::types::TypedUpdate::from(EntryUpdate {
                target: Target::Id(entry_id),
                update: EntryChanges {
                    name: None,
                    username: Some(optional_text(request.username.take(), "username", 4096)?),
                    url: None,
                    notes: None,
                },
                password: Some(
                    required(
                        request.password.take().map(SecretString::expose_owned),
                        "password",
                        64 * 1024,
                    )?
                    .into(),
                ),
            });
            if request.add_domain == Some(true) {
                update.add_url = vec![domain];
            }
            Ok(ServerCommand::Update(update))
        }
        NativeAction::Lock => Ok(ServerCommand::Lock(true)),
        NativeAction::GetPasskeys => Ok(ServerCommand::BrowserPasskeys {
            origin: domain(request)?,
            request: passkey_request(request)?,
        }),
        NativeAction::CreatePasskey => Ok(ServerCommand::BrowserPasskeyCreate {
            origin: domain(request)?,
            request: passkey_request(request)?,
            verification: request.verification_token.take(),
            verified: false,
        }),
        NativeAction::VerifyPasskeyUser => Ok(ServerCommand::PasskeyVerification {
            origin: domain(request)?,
        }),
        NativeAction::GetPasskeyAssertion => Ok(ServerCommand::BrowserPasskeyGet {
            origin: domain(request)?,
            id: item_id(request)?,
            request: passkey_request(request)?,
            verification: request.verification_token.take(),
            verified: false,
        }),
        NativeAction::CopyLoginValue => Ok(ServerCommand::BrowserCopy {
            domain: domain(request)?,
            id: item_id(request)?,
            field: request.field.ok_or("missing copy field")?,
            timeout: None,
        }),
        NativeAction::SearchItems => Ok(ServerCommand::List(pm_contracts::types::SearchFilter {
            query: Some(required(request.query.take(), "query", 256)?),
            list: pm_contracts::types::ListOptions {
                sort: pm_contracts::types::SortField::Name,
                // The save prompt offers only logins; filter before the limit
                // so other kinds sorting first cannot crowd them out.
                kind: (request.logins == Some(true))
                    .then_some(pm_contracts::types::ItemKind::Login),
                // The popup shows at most this many; `total` still counts every match.
                limit: Some(SEARCH_RESULT_LIMIT),
                ..Default::default()
            },
            ..Default::default()
        })),
        NativeAction::CopyItem => Ok(ServerCommand::BrowserCopyItem {
            id: item_id(request)?,
            field: request.field.ok_or("missing copy field")?,
            timeout: None,
        }),
        NativeAction::CopyGenerated => Ok(ServerCommand::CopyGenerated {
            value: required(
                request.password.take().map(SecretString::expose_owned),
                "password",
                64 * 1024,
            )?
            .into(),
            timeout: None,
        }),
        // Answered by the bridge itself before a server command is built.
        NativeAction::OpenDesktop | NativeAction::StatusEvents | NativeAction::Cancel => {
            Err("unsupported native messaging action".to_string())
        }
    }
}

/// A browser listing page: the search, projection and cursor of `request`.
fn listing(
    request: &mut NativeRequest,
    origin: Option<String>,
    kind: Option<pm_contracts::types::ItemKind>,
) -> Result<pm_contracts::types::BrowserItemQuery, String> {
    Ok(pm_contracts::types::BrowserItemQuery {
        origin,
        kind,
        authenticator: request.authenticator == Some(true),
        search: optional_text(request.query.take(), "query", 256)?,
        fields: request.fields.take().unwrap_or_default(),
        cursor: request.cursor.take(),
    })
}

/// The page origin a browser request applies to.
fn domain(request: &mut NativeRequest) -> Result<String, String> {
    required(request.domain.take(), "domain", 2048)
}

fn passkey_request(request: &mut NativeRequest) -> Result<String, String> {
    required(
        request.passkey_request.take(),
        "WebAuthn request",
        64 * 1024,
    )
}

fn item_id(request: &NativeRequest) -> Result<usize, String> {
    request
        .entry_id
        .filter(|id| *id > 0)
        .ok_or_else(|| "invalid entry ID".into())
}

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;
