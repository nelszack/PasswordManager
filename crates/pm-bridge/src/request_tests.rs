use super::*;
use crate::frame::{MAX_NATIVE_MESSAGE, read_message, write_message};
use pm_contracts::protocol::OperationReceipt;
use proptest::prelude::*;
use std::io::Cursor;
#[cfg(unix)]
use std::io::{Read, Write};

fn read_json_frame(reader: &mut impl std::io::Read) -> Value {
    serde_json::from_slice(&read_message(reader).unwrap().unwrap()).unwrap()
}

proptest! {
    #[test]
    fn arbitrary_native_frames_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..8192)) {
        let _ = read_message(&mut Cursor::new(bytes));
    }
}

#[test]
fn native_message_round_trip_uses_native_endian_framing() {
    let response = NativeResponse::success(7, json!({ "ok": true }));
    let mut encoded = Vec::new();
    write_message(&mut encoded, &response).unwrap();
    let length = u32::from_ne_bytes(encoded[..4].try_into().unwrap()) as usize;
    assert_eq!(length, encoded.len() - 4);
    let decoded: Value = serde_json::from_slice(&encoded[4..]).unwrap();
    assert_eq!(decoded["id"], 7);
    assert_eq!(decoded["nativeVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(decoded["data"]["ok"], true);

    let payload = read_message(&mut Cursor::new(&encoded)).unwrap().unwrap();
    assert_eq!(payload.as_slice(), &encoded[4..]);
}

#[test]
fn malformed_authenticator_data_fails_without_exposing_code_material() {
    for payload in [
        r#"{"code":"secret","expires_in":19,"counter":null,"mode":"totp"}"#,
        r#"{"code":"287082","expires_in":null,"counter":null,"mode":"totp"}"#,
        r#"{"code":"755224","expires_in":null,"counter":0,"mode":"unknown"}"#,
        r#"{"code":"755224","expires_in":null,"counter":0,"mode":"hotp"}"#,
        r#"{"code":"755224","expires_in":19,"counter":"0","mode":"hotp"}"#,
        "TOTP: 287082 (19s remaining)",
    ] {
        let parsed = serde_json::from_str::<pm_contracts::protocol::AuthenticatorResponse>(payload);
        assert!(parsed.is_err() || !parsed.unwrap().valid());
    }
}

#[test]
fn native_requests_are_whitelisted_and_use_stable_ids() {
    let mut duo = NativeRequest {
        action: NativeAction::GetDuoItems,
        domain: Some("https://api-test.duosecurity.com".into()),
        ..NativeRequest::default()
    };
    assert!(
        matches!(command_for_request(&mut duo).unwrap(), ServerCommand::BrowserDuoItems(domain) if domain == "https://api-test.duosecurity.com")
    );
    let mut logins = NativeRequest {
        action: NativeAction::GetLoginItems,
        domain: Some("https://example.com".into()),
        ..NativeRequest::default()
    };
    assert!(
        matches!(command_for_request(&mut logins).unwrap(), ServerCommand::BrowserItems(query) if query.origin.as_deref() == Some("https://example.com") && query.kind.is_none() && query.search.is_empty() && query.cursor.is_none())
    );
    let mut login = NativeRequest {
        action: NativeAction::GetLoginItem,
        domain: Some("https://example.com".into()),
        entry_id: Some(7),
        ..NativeRequest::default()
    };
    assert!(
        matches!(command_for_request(&mut login).unwrap(), ServerCommand::BrowserLogin { domain, id: 7 } if domain == "https://example.com")
    );
    for id in [None, Some(0)] {
        let mut invalid = NativeRequest {
            action: NativeAction::GetLoginItem,
            domain: Some("https://example.com".into()),
            entry_id: id,
            ..NativeRequest::default()
        };
        assert!(command_for_request(&mut invalid).is_err());
    }
    let mut autofill = NativeRequest {
        action: NativeAction::GetAutofillItems,
        ..NativeRequest::default()
    };
    assert!(
        command_for_request(&mut autofill).is_err(),
        "a kind is required"
    );
    for (kind, allowed) in [("payment-card", true), ("identity", true), ("login", false)] {
        let mut request: NativeRequest = serde_json::from_value(json!({
            "id": 1, "action": "getAutofillItems", "kind": kind, "query": "visa",
            "fields": ["username"], "cursor": format!("1f.{}", "a".repeat(32)),
        }))
        .unwrap();
        request.validate().unwrap();
        let command = command_for_request(&mut request);
        assert_eq!(command.is_ok(), allowed, "{kind}");
        if let Ok(ServerCommand::BrowserItems(query)) = command {
            assert!(query.origin.is_none());
            assert_eq!(query.search, "visa");
            assert_eq!(query.fields, [pm_contracts::types::SummaryField::Username]);
            assert_eq!(query.cursor, Some(format!("1f.{}", "a".repeat(32))));
        }
    }
    // Cursors are short lowercase hex; nothing else reaches the service.
    for cursor in ["1F.AAAA", "../etc", &"a".repeat(42)] {
        let request: NativeRequest = serde_json::from_value(json!({
            "id": 1, "action": "getLoginItems", "domain": "https://example.com", "cursor": cursor,
        }))
        .unwrap();
        assert!(request.validate().is_err(), "{cursor}");
    }
    let mut totp: NativeRequest = serde_json::from_value(json!({
        "id": 1, "action": "getLoginItems", "domain": "https://example.com", "authenticator": true,
    }))
    .unwrap();
    totp.validate().unwrap();
    assert!(
        matches!(command_for_request(&mut totp).unwrap(), ServerCommand::BrowserItems(query) if query.authenticator)
    );

    let mut selected_autofill = NativeRequest {
        action: NativeAction::GetAutofillItem,
        entry_id: Some(9),
        ..NativeRequest::default()
    };
    assert!(matches!(
        command_for_request(&mut selected_autofill).unwrap(),
        ServerCommand::BrowserAutofillItem(9)
    ));

    let mut search = NativeRequest {
        action: NativeAction::SearchItems,
        query: Some("example".into()),
        ..NativeRequest::default()
    };
    assert!(
        matches!(command_for_request(&mut search).unwrap(), ServerCommand::List(filter) if filter.list.limit == Some(SEARCH_RESULT_LIMIT) && filter.list.kind.is_none() && filter.query.as_deref() == Some("example"))
    );
    // The save prompt's login-only search filters before the result limit.
    let mut logins = serde_json::from_value::<NativeRequest>(
        json!({"id":1,"action":"searchItems","query":"example","logins":true}),
    )
    .unwrap();
    logins.validate().unwrap();
    assert!(
        matches!(command_for_request(&mut logins).unwrap(), ServerCommand::List(filter) if filter.list.limit == Some(SEARCH_RESULT_LIMIT) && filter.list.kind == Some(pm_contracts::types::ItemKind::Login))
    );

    let mut request = NativeRequest {
        action: NativeAction::GetTotp,
        domain: Some("https://example.com".into()),
        entry_id: Some(17),
        ..NativeRequest::default()
    };
    assert!(matches!(
        command_for_request(&mut request).unwrap(),
        ServerCommand::BrowserAuthenticatorData { id: 17, .. }
    ));

    assert!(serde_json::from_value::<NativeRequest>(json!({"id":1,"action":"export"})).is_err());
    assert!(
        serde_json::from_value::<NativeRequest>(json!({"id":1,"action":"getCredentials"})).is_err()
    );
}

#[test]
fn native_bridge_rejects_oversized_and_truncated_frames() {
    assert!(read_message(&mut Cursor::new([])).unwrap().is_none());
    let header = 12u32.to_ne_bytes();
    for length in 1..=header.len() {
        let error = read_message(&mut Cursor::new(&header[..length])).unwrap_err();
        assert!(error.contains(if length < header.len() {
            "message length"
        } else {
            "native message"
        }));
    }
    for frame in [
        ((MAX_NATIVE_MESSAGE + 1) as u32).to_ne_bytes().to_vec(),
        [header.as_slice(), b"short"].concat(),
    ] {
        assert!(read_message(&mut Cursor::new(frame)).is_err());
    }

    let secret = "synthetic-response-secret";
    let response = Zeroizing::new(NativeResponse::success(
        1,
        Value::String(secret.repeat(MAX_NATIVE_MESSAGE / secret.len() + 1)),
    ));
    let mut output = Vec::new();
    write_message(&mut output, &response).unwrap();
    // Another frame remains usable after an oversized read result.
    write_message(&mut output, &NativeResponse::success(2, json!({"ok":true}))).unwrap();
    let mut frames = Cursor::new(output);
    let fallback = read_json_frame(&mut frames);
    assert_eq!(fallback["id"], 1);
    assert_eq!(fallback["success"], false);
    assert!(fallback["error"].as_str().unwrap().contains("1 MiB limit"));
    assert!(!fallback.to_string().contains(secret));
    let next = read_json_frame(&mut frames);
    assert_eq!(next["id"], 2);

    let mut mutation = response;
    mutation.operation_id = Some("oversized-result-operation".into());
    mutation.operation = Some(OperationReceipt {
        operation_id: "oversized-result-operation".into(),
        state: OperationState::Committed,
        revision: Some(8),
    });
    let mut output = Vec::new();
    write_message(&mut output, &mutation).unwrap();
    let fallback = read_json_frame(&mut Cursor::new(output));
    assert_eq!(fallback["uncertain"], true);
    assert_eq!(fallback["operationId"], "oversized-result-operation");
    assert_eq!(fallback["operation"]["revision"], 8);

    let response = Zeroizing::new(NativeResponse::success(1, json!({ "password": secret })));
    let mut header_only = [0u8; 4];
    let error = write_message(&mut header_only.as_mut_slice(), &response).unwrap_err();
    assert!(error.contains("could not write native response"));
    assert!(!error.contains(secret));
}

/// A browser save never asks for the password's strength score, so no
/// reply to the extension carries one.
#[test]
fn browser_saves_never_ask_for_a_strength_score() {
    let mut save = NativeRequest {
        action: NativeAction::SaveCredentials,
        domain: Some("https://example.com".into()),
        username: Some("alice".into()),
        password: Some("password".into()),
        name: Some("example".into()),
        ..NativeRequest::default()
    };
    let ServerCommand::Add { check_strength, .. } = command_for_request(&mut save).unwrap() else {
        panic!("a save is an add");
    };
    assert!(!check_strength);
}

#[test]
fn native_bridge_rejects_control_characters_and_oversized_fields() {
    let mut newline = NativeRequest {
        action: NativeAction::SaveCredentials,
        domain: Some("https://example.com\nforged".into()),
        username: Some("alice".into()),
        password: Some("secret".into()),
        name: Some("example".into()),
        ..NativeRequest::default()
    };
    assert!(command_for_request(&mut newline).is_err());

    let mut oversized = NativeRequest {
        action: NativeAction::GetLoginItems,
        domain: Some("x".repeat(2049)),
        ..NativeRequest::default()
    };
    assert!(command_for_request(&mut oversized).is_err());
}

#[test]
fn native_bridge_does_not_echo_validation_or_deserialization_inputs() {
    let secret = "never-echo-this-password";
    for (label, request, expected_id) in [
        (
            "command validation",
            json!({
                "id": 91, "action": "saveCredentials", "domain": "https://example.com\ninvalid",
                "username": "alice", "password": secret, "name": "example"
            }),
            91,
        ),
        (
            "invalid ID type",
            json!({ "id": secret, "action": "status" }),
            0,
        ),
        (
            "invalid decision type",
            json!({ "id": 1, "action": "duoRespond", "approve": secret }),
            0,
        ),
        (
            "invalid item kind",
            json!({ "id": 1, "action": "managerAdd", "item": { "name": "test", "kind": secret } }),
            0,
        ),
    ] {
        let mut port = crate::test_port::Port::open(
            std::sync::Arc::new(crate::Service {
                client: AuthenticatedClient::at("no-service-here".into()),
            }),
            Default::default(),
        );
        port.send(request);
        let response = port.next(crate::test_port::WAIT).unwrap();
        let output = port.written();
        port.close().unwrap();
        assert_eq!(response["id"], expected_id, "{label}");
        assert_eq!(response["success"], false, "{label}");
        if expected_id == 0 {
            assert!(
                response["error"]
                    .as_str()
                    .unwrap()
                    .starts_with("invalid request at line "),
                "{label}"
            );
        }
        assert!(!output.contains(secret), "{label}");
    }
}

#[cfg(unix)]
#[test]
fn native_mutations_report_committed_durability_as_uncertain() {
    use pm_contracts::protocol::{
        FRAME_HEADER_LEN, PREFACE, ResponseCode, RpcResponse, decode_request, frame_length, hello,
        response_frame,
    };
    use std::{os::unix::net::UnixListener, thread, time::Duration};

    let root = tempfile::tempdir().unwrap();
    // Clients refuse an endpoint whose directory others can open.
    let directory = root.path().join("run");
    pm_platform::endpoint::prepare_private_dir(&directory).unwrap();
    for code in [ResponseCode::Failure, ResponseCode::Durability] {
        let endpoint = directory.join(format!("{code:?}.sock"));
        let listener = UnixListener::bind(&endpoint).unwrap();
        let client = AuthenticatedClient::at(endpoint);
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut preface = [0; PREFACE.len()];
            stream.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, PREFACE);
            stream.write_all(&hello()).unwrap();
            let mut header = [0; FRAME_HEADER_LEN];
            stream.read_exact(&mut header).unwrap();
            let mut body = vec![0; frame_length(header)];
            stream.read_exact(&mut body).unwrap();
            assert!(matches!(
                decode_request(&body).unwrap().command,
                ServerCommand::Lock(true)
            ));
            // Identical wording proves uncertainty follows the error code,
            // rather than parsing a human-readable error.
            let response =
                response_frame(&RpcResponse::message(code, "synthetic persistence failure"))
                    .unwrap();
            stream.write_all(&response).unwrap();
        });
        let response = Zeroizing::new(handle_request(
            &client,
            NativeRequest {
                id: 77,
                action: NativeAction::Lock,
                operation_id: Some("test-delete-77".into()),
                ..Default::default()
            },
            |_| unreachable!("not a desktop request"),
        ));
        assert!(!response.success);
        assert_eq!(response.id, 77);
        assert_eq!(response.uncertain, code == ResponseCode::Durability);
        let mut output = Vec::new();
        write_message(&mut output, &response).unwrap();
        let payload: Value = serde_json::from_slice(&output[4..]).unwrap();
        if code == ResponseCode::Durability {
            assert_eq!(payload["uncertain"], true);
            assert!(
                response
                    .error
                    .as_ref()
                    .unwrap()
                    .contains("operation committed")
            );
            assert!(
                !response
                    .error
                    .as_ref()
                    .unwrap()
                    .contains("may still complete")
            );
        } else {
            assert!(payload.get("uncertain").is_none());
        }
        worker.join().unwrap();
    }
}

#[test]
fn native_status_requires_and_preserves_structured_server_state() {
    let status = pm_contracts::protocol::ServerStatus::new(false, Some("Lock failed".into()));
    let parsed = ResponsePayload::Status(status).into_json();
    assert_eq!(parsed["locked"], false);
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["warning"], "Lock failed");
    assert!(
        serde_json::from_str::<pm_contracts::protocol::ServerStatus>("Status: Unlocked").is_err()
    );
    assert!(
        serde_json::from_str::<pm_contracts::protocol::ServerStatus>(
            r#"{"locked":"false","version":"0.1.0"}"#
        )
        .is_err()
    );
}

#[test]
fn duo_decisions_require_exact_identifiers_boolean_and_bounded_code() {
    let base = json!({"id":1,"action":"duoRespond","entryId":4,"requestId":"test-request","fingerprint":"a".repeat(128),"approve":true,"verificationCode":"012"});
    let mut request: NativeRequest = serde_json::from_value(base.clone()).unwrap();
    let command = command_for_request(&mut request).unwrap();
    assert!(
        matches!(command,ServerCommand::Duo(DuoCommand::Respond {approve:true,ref code,..}) if code=="012")
    );
    assert!(request.verification_code.is_none());
    for (key, value) in [
        ("entryId", json!(0)),
        ("requestId", json!("../escape")),
        ("fingerprint", json!("short")),
        ("verificationCode", json!("1234567")),
        ("verificationCode", json!("12x")),
        ("approve", Value::Null),
    ] {
        let mut invalid = base.clone();
        invalid[key] = value;
        let mut request: NativeRequest = serde_json::from_value(invalid).unwrap();
        assert!(command_for_request(&mut request).is_err(), "{key}");
    }
    let mut denied = base;
    denied["approve"] = json!(false);
    let mut request: NativeRequest = serde_json::from_value(denied).unwrap();
    assert!(command_for_request(&mut request).is_err());
}

#[test]
fn native_policy_rejects_cross_operation_fields_and_requires_reviewed_revisions() {
    for request in [
        json!({"id":1,"action":"status","password":"must-not-appear"}),
        json!({"id":1,"action":"getTotp","entryId":0,"operationId":"otp-one"}),
    ] {
        let request: NativeRequest = serde_json::from_value(request).unwrap();
        let error = request.validate().unwrap_err();
        assert!(!error.contains("must-not-appear"));
    }
    let mut request: NativeRequest = serde_json::from_value(
        json!({"id":2,"action":"operationStatus","operationId":"delete-one"}),
    )
    .unwrap();
    request.validate().unwrap();
    assert!(
        matches!(command_for_request(&mut request).unwrap(),ServerCommand::OperationStatus(id) if id=="delete-one")
    );
}

#[test]
fn login_save_reviews_need_a_site_and_password_and_keep_them_secret() {
    let mut request: NativeRequest = serde_json::from_value(json!({
        "id":1,"action":"reviewLoginSave","domain":"https://example.com",
        "username":"alice","password":"captured-secret"
    }))
    .unwrap();
    request.validate().unwrap();
    let command = command_for_request(&mut request).unwrap();
    assert!(matches!(
        &command,
        ServerCommand::BrowserLoginSaveReview { domain, username, password }
            if domain == "https://example.com" && username == "alice" && password.expose() == "captured-secret"
    ));
    assert!(!command.is_mutation());
    assert!(!format!("{command:?}").contains("captured-secret"));
    for missing in ["domain", "password"] {
        let mut value = json!({"id":1,"action":"reviewLoginSave","domain":"https://example.com","password":"p"});
        value.as_object_mut().unwrap().remove(missing);
        let mut request: NativeRequest = serde_json::from_value(value).unwrap();
        assert!(
            request.validate().is_err() || command_for_request(&mut request).is_err(),
            "{missing}"
        );
    }
}

#[test]
fn browser_native_reads_require_session_revision_and_site_for_otp() {
    for action in ["getLoginItem", "getAutofillItem", "getTotp"] {
        let mut valid = json!({"id":1,"action":action,"entryId":1,"expectedRevision":2,"expectedSession":"a".repeat(64)});
        if action != "getAutofillItem" {
            valid["domain"] = json!("https://example.com");
        }
        if action == "getTotp" {
            valid["operationId"] = json!("otp-review");
        }
        let mut parsed: NativeRequest = serde_json::from_value(valid.clone()).unwrap();
        parsed.validate().unwrap();
        let command = command_for_request(&mut parsed).unwrap();
        if action == "getTotp" {
            assert!(
                matches!(command, ServerCommand::BrowserAuthenticatorData {ref domain, id:1} if domain == "https://example.com")
            );
        }
        for field in ["expectedSession", "expectedRevision"] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(field);
            let request: NativeRequest = serde_json::from_value(missing).unwrap();
            assert!(request.validate().is_err());
        }
        for session in ["", "short", &"z".repeat(64)] {
            let mut invalid = valid.clone();
            invalid["expectedSession"] = json!(session);
            let request: NativeRequest = serde_json::from_value(invalid).unwrap();
            assert!(request.validate().is_err());
        }
        if action == "getTotp" {
            valid.as_object_mut().unwrap().remove("domain");
            assert!(
                serde_json::from_value::<NativeRequest>(valid)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }
}

#[test]
fn browser_password_updates_preserve_saved_site_information() {
    let mut request = NativeRequest {
        action: NativeAction::UpdateCredentials,
        domain: Some("https://alternate.example.com".into()),
        entry_id: Some(7),
        username: Some("alice".into()),
        password: Some("new-password".into()),
        ..NativeRequest::default()
    };
    let ServerCommand::Update(update) = command_for_request(&mut request).unwrap() else {
        panic!("expected credential update");
    };
    assert_eq!(update.entry.update.username.as_deref(), Some("alice"));
    assert_eq!(update.entry.update.url, None);
    assert!(update.add_url.is_empty());
    assert_eq!(update.entry.password.unwrap().expose(), "new-password");

    // A login chosen although it was saved for another site keeps its primary
    // address and gains this one.
    let mut request: NativeRequest = serde_json::from_value(json!({
        "id": 1,
        "action": "updateCredentials",
        "domain": "https://alternate.example.com",
        "entryId": 7,
        "password": "new-password",
        "addDomain": true,
    }))
    .unwrap();
    let ServerCommand::Update(update) = command_for_request(&mut request).unwrap() else {
        panic!("expected credential update");
    };
    assert_eq!(update.entry.update.url, None);
    assert_eq!(update.add_url, ["https://alternate.example.com"]);
}

#[test]
fn desktop_launch_does_not_need_a_vault_server_and_preserves_errors() {
    let client = AuthenticatedClient::at("no-service-here".into());
    for outcome in [Ok(()), Err("synthetic launch failure".to_string())] {
        let expected = outcome.clone();
        let request: NativeRequest =
            serde_json::from_value(json!({"id": 91, "action": "openDesktop"})).unwrap();
        let response = handle_request(&client, request, |item| {
            assert_eq!(item, None);
            outcome
        });
        assert_eq!(response.id, 91);
        assert_eq!(response.success, expected.is_ok());
        assert_eq!(response.error, expected.err());
        assert!(!response.uncertain);
    }
    let request: NativeRequest = serde_json::from_value(
        json!({"id": 92, "action": "openDesktop", "domain": "https://example.com"}),
    )
    .unwrap();
    let response = handle_request(&client, request, |_| {
        panic!("invalid requests must not launch")
    });
    assert!(!response.success);
    // "Open in desktop app" passes the item ID to the launcher.
    let request: NativeRequest =
        serde_json::from_value(json!({"id": 93, "action": "openDesktop", "entryId": 7})).unwrap();
    let response = handle_request(&client, request, |item| {
        assert_eq!(item, Some(7));
        Ok(())
    });
    assert!(response.success);
}

#[test]
fn the_browser_cannot_unlock_or_choose_vaults() {
    // Unlocking happens only in the desktop app or CLI.
    for action in ["unlock", "vaults", "switchVault"] {
        assert!(
            serde_json::from_value::<NativeRequest>(
                json!({"id": 1, "action": action, "password": "synthetic-master"})
            )
            .is_err(),
            "{action}"
        );
    }
}

#[test]
fn passkey_requests_need_the_site_and_session_and_map_to_browser_commands() {
    let options = r#"{"rpId":"example.com","challenge":"AAAA"}"#;
    let mut list: NativeRequest = serde_json::from_value(json!({
        "id": 1, "action": "getPasskeys", "domain": "https://example.com", "passkeyRequest": options
    }))
    .unwrap();
    list.validate().unwrap();
    assert!(matches!(
        command_for_request(&mut list).unwrap(),
        ServerCommand::BrowserPasskeys { origin, request } if origin == "https://example.com" && request == options
    ));
    let mut get: NativeRequest = serde_json::from_value(json!({
        "id": 2, "action": "getPasskeyAssertion", "domain": "https://example.com", "entryId": 4,
        "passkeyRequest": options, "expectedRevision": 1, "expectedSession": "a".repeat(64)
    }))
    .unwrap();
    get.validate().unwrap();
    assert!(matches!(
        command_for_request(&mut get).unwrap(),
        ServerCommand::BrowserPasskeyGet { id: 4, .. }
    ));
    // A desktop-issued verification token passes through; `verified` is
    // never set by the native host, and passwords are not accepted.
    for (action, extra) in [
        (
            "createPasskey",
            json!({"expectedSession": "a".repeat(64), "operationId": "op-1"}),
        ),
        (
            "getPasskeyAssertion",
            json!({"entryId": 4, "expectedRevision": 1, "expectedSession": "a".repeat(64)}),
        ),
    ] {
        let mut value = json!({"id": 8, "action": action, "domain": "https://example.com",
            "passkeyRequest": options, "verificationToken": "c".repeat(64)});
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let mut request: NativeRequest = serde_json::from_value(value).unwrap();
        request.validate().unwrap();
        let (verification, verified) = match command_for_request(&mut request).unwrap() {
            ServerCommand::BrowserPasskeyCreate {
                verification,
                verified,
                ..
            }
            | ServerCommand::BrowserPasskeyGet {
                verification,
                verified,
                ..
            } => (verification, verified),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(verification, Some("c".repeat(64)), "{action}");
        assert!(!verified);
    }
    let session = "a".repeat(64);
    for (case, invalid) in [
        (
            "missing WebAuthn request",
            json!({"id": 3, "action": "getPasskeys", "domain": "https://example.com"}),
        ),
        (
            "registration without a session or operation",
            json!({"id": 4, "action": "createPasskey", "domain": "https://example.com", "passkeyRequest": options}),
        ),
        (
            "registration without an operation",
            json!({"id": 5, "action": "createPasskey", "domain": "https://example.com",
                "passkeyRequest": options, "expectedSession": session}),
        ),
        (
            "sign-in without the reviewed revision",
            json!({"id": 6, "action": "getPasskeyAssertion", "domain": "https://example.com", "entryId": 4,
                "passkeyRequest": options, "expectedSession": session}),
        ),
        (
            "oversized WebAuthn request",
            json!({"id": 7, "action": "getPasskeys", "domain": "https://example.com",
                "passkeyRequest": "x".repeat(64 * 1024 + 1)}),
        ),
        (
            "a password instead of a desktop confirmation",
            json!({"id": 9, "action": "createPasskey", "domain": "https://example.com", "passkeyRequest": options,
                "expectedSession": session, "operationId": "op-2", "password": "synthetic-master"}),
        ),
        (
            "malformed verification token",
            json!({"id": 10, "action": "createPasskey", "domain": "https://example.com", "passkeyRequest": options,
                "expectedSession": session, "operationId": "op-3", "verificationToken": "not-hex"}),
        ),
    ] {
        let request: NativeRequest = serde_json::from_value(invalid).unwrap();
        assert!(request.validate().is_err(), "{case}");
    }
    let mut verify: NativeRequest = serde_json::from_value(json!({
        "id": 11, "action": "verifyPasskeyUser", "domain": "https://example.com",
        "expectedSession": "a".repeat(64)
    }))
    .unwrap();
    verify.validate().unwrap();
    assert!(matches!(
        command_for_request(&mut verify).unwrap(),
        ServerCommand::PasskeyVerification { origin } if origin == "https://example.com"
    ));
    assert_eq!(NativeAction::VerifyPasskeyUser.policy().lane, "approval");
    assert!(
        NativeAction::CreatePasskey.policy().mutates,
        "registration needs an operation ID"
    );
    assert_eq!(
        NativeAction::GetPasskeys.policy().allowed_senders,
        ["background"]
    );
}

#[test]
fn popup_copies_are_site_bound_and_read_the_configured_timeout() {
    let valid = json!({
        "id": 1,
        "action": "copyLoginValue",
        "domain": "https://example.com",
        "entryId": 4,
        "field": "totp",
        "expectedRevision": 2,
        "expectedSession": "a".repeat(64),
    });
    let mut parsed: NativeRequest = serde_json::from_value(valid.clone()).unwrap();
    parsed.validate().unwrap();
    assert!(matches!(
        command_for_request(&mut parsed).unwrap(),
        ServerCommand::BrowserCopy {
            ref domain,
            id: 4,
            field: pm_contracts::types::BrowserCopyField::Totp,
            ..
        } if domain == "https://example.com"
    ));
    for field in ["domain", "field", "expectedSession", "expectedRevision"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        let request: NativeRequest = serde_json::from_value(missing).unwrap();
        assert!(request.validate().is_err(), "{field}");
    }
    let mut notes = valid.clone();
    notes["field"] = json!("notes");
    assert!(serde_json::from_value::<NativeRequest>(notes).is_err());
    // Copies never need an operation ID: repeating one changes nothing.
    let mut with_operation = valid;
    with_operation["operationId"] = json!("copy-1");
    let request: NativeRequest = serde_json::from_value(with_operation).unwrap();
    assert!(request.validate().is_err());

    let mut generated: NativeRequest = serde_json::from_value(
        json!({"id": 2, "action": "copyGenerated", "password": "generated"}),
    )
    .unwrap();
    generated.validate().unwrap();
    assert!(matches!(
        command_for_request(&mut generated).unwrap(),
        ServerCommand::CopyGenerated { ref value, .. } if value.expose() == "generated"
    ));
}

#[test]
fn replayed_mutation_outcomes_warn_rather_than_block_on_uncertain_durability() {
    for state in OperationState::ALL {
        let outcome = replayed_outcome(state);
        match state {
            OperationState::Pending | OperationState::Unknown => {
                let (error, uncertain) = outcome.unwrap_err();
                assert!(uncertain, "{state:?}");
                assert!(error.contains("unresolved"), "{state:?}");
            }
            OperationState::Failed => {
                let (error, uncertain) = outcome.unwrap_err();
                assert!(!uncertain);
                assert!(error.contains("failed"));
            }
            // Extension policy: settled durability-unknown passes; the
            // extension shows the warning (the desktop app blocks instead).
            OperationState::Committed | OperationState::CommittedDurabilityUnknown => {
                assert_eq!(outcome, Ok(()), "{state:?}")
            }
        }
    }
}
