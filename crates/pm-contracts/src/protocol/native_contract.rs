//! One operation policy feeds the native host and generated browser contract.
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NativeAction {
    #[default]
    Status,
    Lock,
    OpenDesktop,
    DuoRequests,
    DuoRespond,
    GetAutofillItems,
    GetLoginItems,
    GetDuoItems,
    GetLoginItem,
    GetAutofillItem,
    GetTotp,
    SaveCredentials,
    UpdateCredentials,
    OperationStatus,
    GetPasskeys,
    CreatePasskey,
    GetPasskeyAssertion,
    VerifyPasskeyUser,
    CopyLoginValue,
    CopyGenerated,
    SearchItems,
    CopyItem,
    ReviewLoginSave,
    /// A stream, not a request: one status message per pushed server record,
    /// under the subscription's request ID, until it is cancelled, the server
    /// ends it, or the port closes.
    StatusEvents,
    /// Withdraw request `target`: a queued request is answered as never sent,
    /// a status subscription ends; a request already running completes.
    Cancel,
}
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativePolicy {
    pub mutates: bool,
    pub lane: &'static str,
    pub timeout_ms: u64,
    pub allowed_senders: &'static [&'static str],
    pub required_fields: &'static [&'static str],
    pub optional_fields: &'static [&'static str],
    pub result_shape: &'static str,
}
impl NativeAction {
    pub const ALL: [Self; 25] = [
        Self::Status,
        Self::Lock,
        Self::OpenDesktop,
        Self::DuoRequests,
        Self::DuoRespond,
        Self::GetAutofillItems,
        Self::GetLoginItems,
        Self::GetDuoItems,
        Self::GetLoginItem,
        Self::GetAutofillItem,
        Self::GetTotp,
        Self::SaveCredentials,
        Self::UpdateCredentials,
        Self::OperationStatus,
        Self::GetPasskeys,
        Self::CreatePasskey,
        Self::GetPasskeyAssertion,
        Self::VerifyPasskeyUser,
        Self::CopyLoginValue,
        Self::CopyGenerated,
        Self::SearchItems,
        Self::CopyItem,
        Self::ReviewLoginSave,
        Self::StatusEvents,
        Self::Cancel,
    ];
    /// The wire name, as serde writes it, so it cannot drift from parsing.
    pub fn name(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(name)) => name,
            _ => unreachable!("unit variants serialize as strings"),
        }
    }
    pub fn policy(self) -> NativePolicy {
        let mutates = matches!(
            self,
            Self::Lock
                | Self::DuoRespond
                | Self::GetTotp
                | Self::SaveCredentials
                | Self::UpdateCredentials
                | Self::CreatePasskey
        );
        let lane = match self {
            // The bridge keeps workers for these that bulk work never takes.
            Self::Status
            | Self::Lock
            | Self::OpenDesktop
            | Self::OperationStatus
            | Self::Cancel => "control",
            Self::DuoRequests | Self::DuoRespond | Self::GetDuoItems => "duo",
            // Waits for the person in the desktop app; never blocks other lanes.
            Self::VerifyPasskeyUser => "approval",
            // A long-lived subscription on the same port, outside the lanes.
            Self::StatusEvents => "events",
            _ => "work",
        };
        // Extension pages that ask for an action directly; the browser router
        // enforces these, and extension/background_windows.js maps pages to roles
        // ("picker" covers the login/card picker and the passkey chooser).
        let allowed_senders: &[&str] = match self {
            Self::Lock => &["popup", "background"],
            // Pickers offer "Open desktop app" to unlock and continue.
            Self::OpenDesktop => &["popup", "picker", "background"],
            // The popup and the save prompt review uncertain saves.
            Self::OperationStatus => &["popup", "prompt", "background"],
            _ => &["background"],
        };
        let (required_fields, optional_fields, result_shape): (&[&str], &[&str], &str) = match self
        {
            Self::Status | Self::StatusEvents => (&[], &[], "status"),
            Self::Cancel => (&["target"], &[], "message"),
            Self::Lock => (&[], &[], "message"),
            // With an item ID, the desktop app opens showing that item.
            Self::OpenDesktop => (&[], &["entryId"], "message"),
            Self::DuoRequests => (&["entryId", "expectedSession"], &[], "duoArray"),
            Self::DuoRespond => (
                &[
                    "entryId",
                    "requestId",
                    "fingerprint",
                    "approve",
                    "expectedSession",
                ],
                &["verificationCode"],
                "message",
            ),
            // Paged listings (`BrowserItemQuery`): `cursor` continues from the
            // page that returned it; `query` searches every matching item.
            Self::GetAutofillItems => (&["kind"], &["query", "fields", "cursor"], "itemPage"),
            Self::GetLoginItems => (
                &["domain"],
                &["query", "fields", "cursor", "authenticator"],
                "itemPage",
            ),
            Self::GetDuoItems => (&["domain"], &[], "summaryArray"),
            Self::GetLoginItem => (
                &["domain", "entryId", "expectedRevision", "expectedSession"],
                &[],
                "login",
            ),
            Self::GetAutofillItem => (
                &["entryId", "expectedRevision", "expectedSession"],
                &[],
                "autofill",
            ),
            Self::GetTotp => (
                &["domain", "entryId", "expectedRevision", "expectedSession"],
                &[],
                "authenticator",
            ),
            Self::SaveCredentials => (
                &["domain", "password", "name", "expectedSession"],
                &["username"],
                "message",
            ),
            // `addDomain` also saves the page's address on the item, for a
            // login the person chose although it was not saved for this site.
            Self::UpdateCredentials => (
                &[
                    "domain",
                    "entryId",
                    "password",
                    "expectedRevision",
                    "expectedSession",
                ],
                &["username", "addDomain"],
                "message",
            ),
            Self::OperationStatus => (&["operationId"], &[], "receipt"),
            Self::GetPasskeys => (&["domain", "passkeyRequest"], &[], "passkeyArray"),
            // `verificationToken` comes from verifyPasskeyUser after the
            // person confirmed in the desktop app.
            Self::CreatePasskey => (
                &["domain", "passkeyRequest", "expectedSession"],
                &["verificationToken"],
                "passkeyCredential",
            ),
            Self::GetPasskeyAssertion => (
                &[
                    "domain",
                    "entryId",
                    "passkeyRequest",
                    "expectedRevision",
                    "expectedSession",
                ],
                &["verificationToken"],
                "passkeyCredential",
            ),
            Self::VerifyPasskeyUser => (&["domain", "expectedSession"], &[], "message"),
            // The desktop service copies with timed clearing; the value never
            // reaches the browser.
            Self::CopyLoginValue => (
                &[
                    "domain",
                    "entryId",
                    "field",
                    "expectedRevision",
                    "expectedSession",
                ],
                &[],
                "message",
            ),
            Self::CopyGenerated => (&["password"], &[], "message"),
            // Metadata only (names, usernames, addresses); the popup searches
            // the whole vault without receiving any secret. `logins` keeps only
            // logins, before the result limit, for the save prompt.
            Self::SearchItems => (&["query"], &["logins"], "itemPage"),
            Self::CopyItem => (
                &["entryId", "field", "expectedRevision", "expectedSession"],
                &[],
                "message",
            ),
            // Whether a captured sign-in is already saved and which saved login
            // an update would change, from one vault snapshot. The service
            // compares and returns summaries only, never a secret.
            Self::ReviewLoginSave => (&["domain", "password"], &["username"], "loginSaveReview"),
        };
        NativePolicy {
            mutates,
            lane,
            allowed_senders,
            required_fields,
            optional_fields,
            result_shape,
            timeout_ms: match self {
                Self::Cancel => 5_000,
                Self::DuoRequests | Self::DuoRespond => 65_000,
                // The service waits up to 90 seconds for the person.
                Self::VerifyPasskeyUser => 100_000,
                _ => 15_000,
            },
        }
    }
}
impl zeroize::Zeroize for NativeAction {
    fn zeroize(&mut self) {
        *self = Self::Status;
    }
}

pub fn browser_contract() -> String {
    let operations: std::collections::BTreeMap<_, _> = NativeAction::ALL
        .into_iter()
        .map(|a| (a.name(), a.policy()))
        .collect();
    use crate::types::ItemKind;
    let profiles: std::collections::BTreeMap<String, serde_json::Value> = [
        ItemKind::Login,
        ItemKind::SecureNote,
        ItemKind::PaymentCard,
        ItemKind::Identity,
        ItemKind::Wifi,
        ItemKind::SoftwareLicense,
        ItemKind::SshKey,
        ItemKind::ApiSecret,
    ]
    .into_iter()
    .map(|kind| {
        let profile = crate::item_profile::profile(kind);
        let owner = profile.owner.split(" (").next().unwrap_or(profile.owner);
        (
            kind.to_string(),
            serde_json::json!({
                "title": profile.title,
                "owner": owner,
                "secret": profile.secret_name(),
            }),
        )
    })
    .collect();
    include_str!("native_contract.template.js")
        .replace("__PROTOCOL_VERSION__", &super::PROTOCOL_VERSION.to_string())
        .replace(
            "__ITEM_PROFILES__",
            &serde_json::to_string_pretty(&profiles).expect("profiles serialize"),
        )
        .replace(
            "__OPERATIONS__",
            &serde_json::to_string_pretty(&operations).expect("policies serialize"),
        )
        .replace(
            "__OPERATION_STATES__",
            &serde_json::to_string_pretty(&operation_states()).expect("states serialize"),
        )
}
fn operation_state_name(state: super::OperationState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .expect("operation states serialize as strings")
}
/// The extension's copy of the OperationState predicates is tested against this table.
fn operation_states() -> std::collections::BTreeMap<String, serde_json::Value> {
    super::OperationState::ALL
        .into_iter()
        .map(|state| {
            (
                operation_state_name(state),
                serde_json::json!({
                    "settled": state.is_settled(),
                    "needsReview": state.needs_review(),
                    "committed": state.committed(),
                }),
            )
        })
        .collect()
}
/// Declarations and runtime validation are generated from the same action policy.
pub fn browser_declarations() -> String {
    let mut requests = String::new();
    let mut results = String::new();
    for action in NativeAction::ALL {
        let policy = action.policy();
        requests.push_str(&format!("    {}: {{", action.name()));
        if policy.mutates {
            requests.push_str(" operationId: string;");
        }
        for field in policy.required_fields {
            requests.push_str(&format!(" {field}: {};", typescript_field(field)));
        }
        for field in policy.optional_fields {
            requests.push_str(&format!(" {field}?: {};", typescript_field(field)));
        }
        requests.push_str(" };\n");
        let result = match policy.result_shape {
            "message" => "string",
            "status" => "ServerStatus",
            "summaryArray" => "ItemSummary[]",
            "login" => "BrowserLogin",
            "autofill" => "AutofillItem",
            "authenticator" => "Authenticator",
            "duoArray" => "DuoRequest[]",
            "receipt" => "OperationReceipt",
            "passkeyArray" => "PasskeyChoice[]",
            "passkeyCredential" => "PasskeyCredentialJSON",
            "itemPage" => "ItemPage",
            "loginSaveReview" => "LoginSaveReview",
            _ => unreachable!(),
        };
        results.push_str(&format!(
            "    {}: {}{};\n",
            action.name(),
            result,
            if policy.mutates {
                " | OperationReceipt"
            } else {
                ""
            }
        ));
    }
    let states = super::OperationState::ALL
        .into_iter()
        .map(|state| format!("\"{}\"", operation_state_name(state)))
        .collect::<Vec<_>>()
        .join(" | ");
    include_str!("native_contract.template.d.ts")
        .replace("__PROTOCOL_VERSION__", &super::PROTOCOL_VERSION.to_string())
        .replace("__OPERATION_STATES__", &states)
        .replace("__REQUESTS__", &requests)
        .replace("__RESULTS__", &results)
}
/// Generator and autofill field rules that run inside web pages, where
/// loading the whole command contract would slow every page. Generated from
/// the same Rust tables the CLI, desktop app and Android use.
pub fn browser_shared_rules() -> String {
    let rules = serde_json::json!({
        "generator": crate::generator::policy_json(),
        "autofill": crate::autofill::rules_json(),
    });
    format!(
        "// Generated from Rust shared rules (pm-contracts generator.rs and autofill.rs); do not edit by hand.\n\
         // Run `pm generate-command-contract` after changing them.\n\
         \"use strict\";\n\
         function freeze(value) {{\n    if (value && typeof value === \"object\") Object.values(Object.freeze(value)).forEach(freeze);\n    return value;\n}}\n\
         module.exports = freeze({});\n",
        serde_json::to_string(&rules).expect("rules serialize")
    )
}
fn typescript_field(field: &str) -> &'static str {
    match field {
        "entryId" | "expectedRevision" | "target" => "number",
        "approve" | "addDomain" | "logins" | "authenticator" => "boolean",
        "kind" => "\"payment-card\" | \"identity\"",
        "fields" => "Array<\"username\" | \"urls\" | \"tags\">",
        _ => "string",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn checked_in_browser_types_match_rust_policy() {
        assert_eq!(
            super::browser_declarations(),
            include_str!("../../../../extension/command_contract.d.ts")
        );
    }
    #[test]
    fn checked_in_shared_rules_match_rust_tables() {
        assert_eq!(
            super::browser_shared_rules(),
            include_str!("../../../../extension/shared_rules.js"),
            "Regenerate extension/shared_rules.js using generate-command-contract"
        );
    }
    #[test]
    fn checked_in_browser_contract_matches_rust_policy() {
        assert_eq!(
            super::browser_contract(),
            include_str!("../../../../extension/command_contract.js"),
            "Regenerate extension/command_contract.js using generate-command-contract"
        );
    }
}
